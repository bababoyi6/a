"""Offline A/B: shape only the proxy hop on loopback in a disposable namespace."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import secrets
import ssl
import statistics
import subprocess
import sys
import tempfile
import time

from runtime_smoke import make_cert, model

HOST = "127.0.0.2"


def run(*args):
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE).stdout


def lab(bins, delay, size, repeats):
    if Path("/proc/1/ns/net").stat().st_ino == Path("/proc/self/ns/net").stat().st_ino:
        raise RuntimeError("only run with unshare -Urn")
    if {i["ifname"] for i in json.loads(run("ip", "-j", "link"))} - {"lo", "ip6tnl0", "tunl0", "sit0"}:
        raise RuntimeError("requires an empty network namespace")
    run("ip", "link", "set", "lo", "mtu", "1500", "up")
    run("tc", "qdisc", "add", "dev", "lo", "root", "handle", "1:", "prio", "bands", "3",
        "priomap", *(["0"] * 16))
    for field in ("src", "dst"):
        run("tc", "filter", "add", "dev", "lo", "parent", "1:", "protocol", "ip", "prio", "1",
            "u32", "match", "ip", field, HOST + "/32", "flowid", "1:3")
    run("tc", "qdisc", "add", "dev", "lo", "parent", "1:3", "handle", "30:", "netem",
        "limit", "50000", "delay", f"{delay}ms")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        ca = make_cert(root, "openssl")
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(ca.read_text())).hexdigest()
        sb = bins / "sing-box"
        keys = re.findall(r"Key:\s*(\S+)", run(sb, "generate", "reality-keypair"))
        node = model.new_node("node.example.com", *keys)
        web = root / "Caddyfile"
        web.write_text("{\n admin off\n auto_https off\n}\nhttps://node.example.com:8443 {\n"
                       " bind 127.0.0.1\n tls tls/fullchain.pem tls/key.pem\n root * public\n file_server\n}\n")
        (root / "public").mkdir()
        payload = secrets.token_bytes(size)
        (root / "public/blob").write_bytes(payload)
        (root / "public/tiny").write_bytes(payload[:1024])
        server = model.server_config(node, root.as_posix())
        for inbound in server["inbounds"][:2]:
            inbound["listen"] = HOST
        server["inbounds"][0]["tls"]["reality"]["handshake"].update(server="127.0.0.1", server_port=8443)
        server["inbounds"][1]["masquerade"]["directory"] = str(root / "public")
        server["route"]["rules"].insert(2, {"ip_cidr": ["127.0.0.1/32"], "port": 8443,
                                           "action": "route", "outbound": "direct"})
        (root / "server.json").write_text(json.dumps(server))
        template = model.clash_config(node).replace('server: "node.example.com"', f'server: "{HOST}"')
        template = template[:template.index("tun:")] + template[template.index("proxies:"):template.index("proxy-groups:")]
        template = template.replace("    skip-cert-verify: false", f'    skip-cert-verify: false\n    fingerprint: "{pin}"')
        template = template.replace("    tfo: true\n", "")
        cases = {
            "base": ("Hysteria2", ""),
            "wide": ("Hysteria2", "    max-stream-receive-window: 16777216\n    max-connection-receive-window: 33554432\n"),
            "tcp": ("VLESS", ""),
            "tfo": ("VLESS", "    tfo: true\n"),
        }
        procs = []

        def start(*args):
            proc = subprocess.Popen(args, cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            procs.append(proc)
            return proc

        def fetch(name):
            timing = run("curl", "-q", "-fsS", "--max-time", "35", "--proxy", "socks5h://127.0.0.1:7890",
                         "--cacert", ca, "--noproxy", "", "--connect-to", "node.example.com:8443:127.0.0.1:8443",
                         "-o", root / "received", "-w", "%{time_starttransfer} %{time_total}",
                         "https://node.example.com:8443/" + name)
            if (root / "received").read_bytes() != (root / "public" / name).read_bytes():
                raise AssertionError("incomplete payload")
            return [float(v) for v in timing.split()]

        stats = {k: [] for k in cases}
        try:
            start(bins / "caddy", "run", "--config", web)
            start(sb, "run", "-c", "server.json")
            for i in range(repeats):
                for case in (list(cases) if i % 2 == 0 else reversed(cases)):
                    name, extra = cases[case]
                    name = model.node_label(name, 4)
                    config = template.replace(f'  - name: "{name}"\n', f'  - name: "{name}"\n' + extra)
                    config += f"rules:\n  - MATCH,{name}\n  - MATCH,REJECT\n"
                    (root / "config.yaml").write_text(config)
                    mh = start(bins / "mihomo", "-d", root, "-f", root / "config.yaml")
                    time.sleep(.4)
                    if any(p.poll() is not None for p in procs):
                        raise RuntimeError("engine startup failed")
                    fetch("tiny")
                    ttfb = fetch("tiny")[0] * 1000
                    throughput = size * 8 / 1e6 / fetch("blob")[1]
                    stats[case].append((ttfb, throughput))
                    print(i, case, round(ttfb, 1), round(throughput, 2), flush=True)
                    mh.terminate()
                    mh.wait(timeout=5)
                    procs.remove(mh)
            print("Medians (warm first byte ms, payload Mbps)", {k: [round(statistics.median(v), 2)
                  for v in zip(*rows)] for k, rows in stats.items()})
        finally:
            for p in procs:
                p.terminate()
                p.wait(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("bins", type=Path)
    parser.add_argument("--delay", type=int, default=140)
    parser.add_argument("--mib", type=int, default=16)
    parser.add_argument("--repeats", type=int, default=3)
    args = parser.parse_args()
    lab(args.bins.resolve(), args.delay, args.mib * 1024**2, args.repeats)
