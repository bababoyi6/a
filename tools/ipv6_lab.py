"""Run only in a disposable, empty network namespace. No connection to HE."""
import argparse
import json
import socket
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from argosbx import tunnel, manager, model

CONFIG = {"server4": "8.8.8.8", "client4": "9.9.9.9", "client6": "2606:4700:10::2",
          "server6": "2606:4700:10::1", "prefix": "2606:4700:11::/64"}


def lab(nft):
    run = manager.run
    if Path("/proc/1/ns/net").stat().st_ino == Path("/proc/self/ns/net").stat().st_ino:
        raise RuntimeError("must run in an isolated network namespace")
    if {i["ifname"] for i in json.loads(run(["ip", "-j", "link"]).stdout)} - {"lo", "sit0", "ip6tnl0", "tunl0"}:
        raise RuntimeError("requires a fresh network namespace")
    fixed = {k: v for k, v in CONFIG.items() if k != "prefix"}
    state = {"uid": 0, "owner": "aaa-lab", "config": fixed}
    if nft:
        run([nft, "-f", "-"], input=manager.guard_rules(0, he=CONFIG))
        for port in (model.DNS_PORT, 53, model.DNS_PORT + 1):
            with socket.socket() as server, socket.socket() as client:
                server.bind((model.DNS_LOOP, port))
                server.listen()
                client.settimeout(2)
                if port == model.DNS_PORT:
                    client.connect(server.getsockname())
                    conn, _ = server.accept()
                    with conn:
                        conn.sendall(b"ok")
                        assert client.recv(2) == b"ok"
                else:
                    assert client.connect_ex(server.getsockname()) != 0
        print("nft dual-stack guard, local resolver allowed and unrelated ports blocked: PASS")
    tunnel.preflight(run, fixed)
    # A virtual link exercises the real kernel route and address operations
    # when (as on WSL) there is no SIT driver. No external traffic is sent.
    simulated = run(["ip", "tunnel", "add", tunnel.DEV, "mode", "sit", "local", CONFIG["client4"],
                     "remote", CONFIG["server4"], "ttl", "64"], check=False).returncode != 0
    if simulated:
        run(["ip", "link", "add", tunnel.DEV, "type", "dummy"])
    run(["ip", "link", "set", tunnel.DEV, "alias", state["owner"]])
    real_owned = tunnel.owned

    def check_owner(info, data):
        if simulated:
            return info["ifalias"] == data["owner"] and info["linkinfo"]["info_kind"] == "dummy"
        return real_owned(info, data)

    def current():
        return json.loads(run(["ip", "-6", "-j", "route", "get", "2606:4700:4700::1111", "uid", "0"]).stdout)[0]

    with patch.object(tunnel, "owned", check_owner), patch.object(tunnel, "probe", return_value=True) as probe:
        def update(when):
            return tunnel.update(run, state, lambda _: None, timestamp=when)

        assert update(500) and current()["prefsrc"] == fixed["client6"]
        assert update(750) and current()["prefsrc"] == fixed["client6"]
        tunnel.add_prefix(run, state, CONFIG["prefix"])
        assert update(1000) and current()["prefsrc"] != fixed["client6"]
        print("Fixed HE endpoint and optional rotation upgrade: PASS")
        old = state["address"]
        assert current()["prefsrc"] == old
        assert update(1300) and state["address"] == old
        probe.side_effect = [False, True]
        assert not update(87400) and state["address"] == old and current()["prefsrc"] == old
        probe.side_effect = None
        assert update(87700) and state["address"] != old and current()["prefsrc"] == state["address"]
        addresses = json.loads(run(["ip", "-6", "-j", "addr", "show", "dev", tunnel.DEV]).stdout)[0]["addr_info"]
        assert any(a["local"] == old and a["preferred_life_time"] == 0 for a in addresses)
        assert any(a["local"] == fixed["client6"] and a["preferred_life_time"] > 86400 for a in addresses)
        probe.return_value = False
        assert not update(88000) and not state["online"]
        assert not run(["ip", "-6", "route", "show", "table", tunnel.TABLE], check=False).stdout.strip()
        probe.return_value = True
        assert update(88400)
        wide = "2606:4700:ab::/48"
        assert tunnel.add_prefix(run, state, CONFIG["prefix"], wide)
        assert update(88700) and current()["prefsrc"] == state["address"]
        first = state["address"]
        assert first.startswith("2606:4700:ab:")
        assert update(89000) and current()["prefsrc"] == first
        assert update(175000) and current()["prefsrc"] == state["address"]
        assert int(tunnel.ipaddress.IPv6Address(first)) >> 64 != int(tunnel.ipaddress.IPv6Address(state["address"])) >> 64
        probe.side_effect = [False, True]
        assert update(261400) and current()["prefsrc"].startswith("2606:4700:11:")
        print("Live /64 to /48 upgrade, daily subnet changes and /64 fallback: PASS")
        tunnel.stop(run, state)
        assert not tunnel.link(run)
        assert tunnel.TABLE not in run(["ip", "-6", "rule", "show"]).stdout
    print("Source selection, rotation, rollback, failure, recovery and cleanup: PASS",
          "(dummy)" if simulated else "(SIT)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--nft")
    lab(parser.parse_args().nft)
