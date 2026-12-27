"""Ephemeral real-engine HTTPS/HY2 tests. Uses a LOCAL TEST CA, never production TLS."""
import argparse
import contextlib
import copy
import http.client
import http.server
import hashlib
import json
from pathlib import Path
import socket
import secrets
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import re

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from argosbx import model


def free_port(kind=socket.SOCK_STREAM):
    with socket.socket(type=kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def openssl_run(openssl, *args):
    subprocess.run([openssl, *map(str, args)], check=True, capture_output=True)


def make_cert(root, openssl):
    tls = root / "tls"
    tls.mkdir()
    ca, cakey = tls / "ca.pem", tls / "ca.key"
    openssl_run(openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", cakey,
                "-out", ca, "-days", "2", "-subj", "/CN=ArgoSBX ephemeral TEST CA",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    openssl_run(openssl, "req", "-newkey", "rsa:2048", "-nodes", "-keyout", tls / "key.pem",
                "-out", tls / "leaf.csr", "-subj", "/CN=node.example.com")
    (tls / "extensions.txt").write_text("subjectAltName=DNS:node.example.com,DNS:addons.mozilla.org\n"
                                       "basicConstraints=critical,CA:FALSE\n"
                                       "keyUsage=critical,digitalSignature,keyEncipherment\n"
                                       "subjectKeyIdentifier=hash\n"
                                       "authorityKeyIdentifier=keyid,issuer\n"
                                       "extendedKeyUsage=serverAuth\n")
    openssl_run(openssl, "x509", "-req", "-in", tls / "leaf.csr", "-CA", ca, "-CAkey", cakey,
                "-CAcreateserial", "-out", tls / "leaf.pem", "-days", "2", "-extfile", tls / "extensions.txt")
    (tls / "fullchain.pem").write_bytes((tls / "leaf.pem").read_bytes() + ca.read_bytes())
    return ca


def receive(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise OSError("Connection closed during SOCKS reply")
        data += chunk
    return data


@contextlib.contextmanager
def socks(port, host, target_port):
    with socket.create_connection(("127.0.0.1", port), timeout=15) as sock:
        sock.settimeout(20)
        sock.sendall(b"\x05\x01\x00")
        assert receive(sock, 2) == b"\x05\x00"
        encoded = host.encode("ascii")
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(encoded)]) + encoded + struct.pack("!H", target_port))
        header = receive(sock, 4)
        if header[1] != 0:
            raise ConnectionRefusedError("SOCKS target explicitly rejected")
        size = {1: 4, 4: 16}.get(header[3])
        if header[3] == 3:
            size = receive(sock, 1)[0]
        receive(sock, size + 2)
        yield sock


def dns_fixture(server, root, ca):
    """Real TLS resolver with deterministic answers, including a failed primary."""
    queries = []

    class DoH(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            data = self.rfile.read(int(self.headers["Content-Length"]))
            end = data.index(b"\x00", 12) + 5
            question = data[12:end]
            queries.append((self.path, question))
            if (self.path == "/primary" and b"fallback" in question) or b"both-down" in question:
                self.send_error(503)
                return
            answer = (b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton("127.0.0.1")
                      if question[-4:-2] == b"\x00\x01" else b"")
            body = data[:2] + struct.pack("!HHHHH", 0x8180, 1, int(bool(answer)), 0, 0) + question + answer
            self.send_response(200)
            self.send_header("Content-Type", "application/dns-message")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    fixture = http.server.ThreadingHTTPServer(("127.0.0.1", 0), DoH)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(root / "tls/fullchain.pem", root / "tls/key.pem")
    fixture.socket = context.wrap_socket(fixture.socket, server_side=True)
    for resolver in server["dns"]["servers"]:
        if resolver["tag"] == "handshake-dns":
            continue
        resolver.update(server="127.0.0.1", server_port=fixture.server_port, path="/" + resolver["tag"])
        resolver["tls"].update(server_name="node.example.com", certificate_path=ca.as_posix())
    threading.Thread(target=fixture.serve_forever, daemon=True).start()
    return fixture, queries


def smoke(sb, caddy, openssl, external=False, obfs="none", mihomo=None, dual=False, legacy=False):
    processes = []
    with tempfile.TemporaryDirectory(prefix="ahy2-runtime-") as tmp:
        root = Path(tmp)
        ca = make_cert(root, openssl)
        context = ssl.create_default_context(cafile=str(ca))
        pair = subprocess.run([sb, "generate", "reality-keypair"], check=True, capture_output=True, text=True).stdout
        node = model.new_node("node.example.com", re.search(r"PrivateKey:\s*(\S+)", pair)[1],
                              re.search(r"PublicKey:\s*(\S+)", pair)[1])
        if not legacy:
            node["local_reality"] = True
        if dual:
            if Path("/proc/1/ns/net").stat().st_ino == Path("/proc/self/ns/net").stat().st_ino:
                raise RuntimeError("dual-stack smoke test requires a private network namespace")
            from ipv6_lab import CONFIG
            node["he"] = CONFIG
        if mihomo:
            node.update(endpoint_ip="1.1.1.1", vless_udp_rate={"up_mbps": 12, "down_mbps": 30})
        if obfs == "salamander":
            node.update(obfs=obfs, obfs_password=secrets.token_urlsafe(32))
        tcp_port, udp_port, local_port, vless_port = free_port(), free_port(socket.SOCK_DGRAM), free_port(), free_port()
        echo = socket.socket(type=socket.SOCK_DGRAM)
        echo.bind(('127.0.0.1', 0))
        echo.settimeout(5)
        echo_port = echo.getsockname()[1]
        (root / "exports").mkdir()
        (root / "public").mkdir()
        (root / "public/index.html").write_text(model.PUBLIC_PAGE)
        for name, content in model.exports(node).items():
            (root / "exports" / name).write_text(content, encoding="utf-8")
        web = model.caddy_config(node, root.as_posix(), [{"pattern": "Verified-Mihomo/test*", "format": "clash"}])
        web = web.replace("https://node.example.com:8443 {", f"https://node.example.com:{tcp_port} {{\n  bind 127.0.0.1")
        web = web.replace("/var/lib/argosbx-hy2/public", (root / "public").as_posix())
        private_port = free_port()
        web = web.replace(f"https://node.example.com:{model.DNS_PORT} ", f"https://node.example.com:{private_port} ")
        if mihomo:
            probe_port = free_port()
            web += f"\nhttp://127.0.0.1:{probe_port} {{\n  bind 127.0.0.1\n  respond /generate_204 204\n}}\n"
        (root / "Caddyfile").write_text(web, encoding="utf-8")
        server = model.server_config(node, root.as_posix())
        server["inbounds"][0]["listen_port"] = free_port()
        server["inbounds"][1]["listen_port"] = udp_port
        for inbound in server["inbounds"][:2]:
            inbound["listen"] = "::" if dual else "127.0.0.1"
        handshake = server["inbounds"][0]["tls"]["reality"]["handshake"]
        if legacy:
            server["inbounds"][2]["listen_port"] = private_port
            server["dns"]["servers"][2]["server_port"] = private_port
            handshake.update(server="127.0.0.1" if external else "handshake-fallback.test", server_port=tcp_port)
        else:
            assert handshake == {"server": "127.0.0.1", "server_port": model.DNS_PORT}
            handshake["server_port"] = private_port
        after_resolve = 2 if legacy else 1
        server["inbounds"][1]["masquerade"]["directory"] = (root / "public").as_posix()
        # TEST FIXTURE ONLY: permit the local Caddy port to prove data transfer
        # without depending on an external network. Production has no such rule.
        server["route"]["rules"].insert(after_resolve, {"ip_cidr": ["127.0.0.1/32"], "port": tcp_port,
                                           "action": "route", "outbound": "direct"})
        if mihomo:
            server["route"]["rules"].insert(after_resolve, {"ip_cidr": ["127.0.0.1/32"],
                                               "port": [probe_port, server["inbounds"][0]["listen_port"]],
                                               "action": "route", "outbound": "direct"})
        server['route']['rules'].insert(after_resolve, {'ip_cidr': ['127.0.0.1/32'], 'port': echo_port,
                                           'action': 'route', 'outbound': 'direct'})
        vless_client = model.client_config(node)
        vless_client["inbounds"][0]["listen_port"] = vless_port
        vless_client["outbounds"] = [vless_client["outbounds"][0]]
        vless_client["route"]["final"] = model.VLESS
        vless_client["outbounds"][0].update(server="127.0.0.1", server_port=server["inbounds"][0]["listen_port"])
        client = model.client_config(node)
        client["outbounds"] = [client["outbounds"][1]]
        client["route"]["final"] = model.HYSTERIA2
        client["inbounds"][0]["listen_port"] = local_port
        outbound = client["outbounds"][0]
        outbound.update(server="127.0.0.1", server_port=udp_port)
        outbound["tls"]["certificate_path"] = ca.as_posix()
        if not external:
            fixture, queries = dns_fixture(server, root, ca)
        for name, content in [("server", server), ("client", client), ("vless-client", vless_client)]:
            (root / f"{name}.json").write_text(json.dumps(content), encoding="utf-8")
        try:
            for command in [[caddy, "run", "--config", str(root / "Caddyfile"), "--adapter", "caddyfile"],
                            [sb, "run", "-c", str(root / "server.json")],
                            [sb, "run", "-c", str(root / "client.json")],
                            [sb, "run", "-c", str(root / "vless-client.json")]]:
                processes.append(subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            def request(path, ua="Unknown/test", ctx=context, method="GET", port=tcp_port):
                conn = http.client.HTTPSConnection("node.example.com", port, context=ctx, timeout=5)
                conn._create_connection = lambda address, timeout, source_address=None: socket.create_connection(("127.0.0.1", port), timeout)
                try:
                    conn.request(method, path, headers={"User-Agent": ua})
                    res = conn.getresponse()
                    return res.status, dict((k.lower(), v) for k, v in res.getheaders()), res.read()
                finally:
                    conn.close()
            for _ in range(200):
                if any(p.poll() is not None for p in processes):
                    raise RuntimeError("A smoke-test engine exited unexpectedly")
                try:
                    request("/")
                    break
                except OSError:
                    time.sleep(0.1)
            path = "/s/" + node["token"]
            if not legacy:
                for port in (private_port, server["inbounds"][0]["listen_port"]):
                    assert request("/", port=port)[0] == 200
                    assert request(path + "?format=clash", port=port)[0] == 404
                print("Local TLS, regular HTTPS on REALITY and subscription isolation: PASS")
            for fmt, filename in [("clash", "clash.yaml"), ("shadowrocket", "shadowrocket.txt"), ("singbox", "singbox.json")]:
                status, headers, body = request(path + "?format=" + fmt)
                assert status == 200 and body == (root / "exports" / filename).read_bytes(), fmt
                assert "no-store" in headers["cache-control"] and "alt-svc" not in headers
            assert request(path)[2] == (root / "exports/index.html").read_bytes()
            for ua in ("clash-verge/v2.4.0", "Clash-Verge/v3.0.0", "Clash.Meta/1.19.32", "mihomo/1.19.32"):
                status, headers, body = request(path, ua)
                assert status == 200 and body == (root / "exports/clash.yaml").read_bytes(), ua
                assert "user-agent" in headers["vary"].lower() and "no-store" in headers["cache-control"]
            for ua in ("Shadowrocket/2.2.71", "shadowrocket/2.2.71 CFNetwork/1 Darwin/1", "Shadowrocket"):
                assert request(path, ua)[2] == (root / "exports/shadowrocket.txt").read_bytes(), ua
            for ua in ("Mozilla/5.0 Shadowrocket/2.2.71", "clash-verge-unknown/1", "ShadowrocketFake/1"):
                assert request(path, ua)[2] == (root / "exports/index.html").read_bytes(), ua
            assert request(path + "?format=clash", "Shadowrocket/2.2.71")[2] == (root / "exports/clash.yaml").read_bytes()
            assert request(path, "Verified-Mihomo/test1")[2] == (root / "exports/clash.yaml").read_bytes()
            assert request(path + "?format=shadowrocket", "Verified-Mihomo/test1")[2] == (root / "exports/shadowrocket.txt").read_bytes()
            assert request(path + "?format=unknown", "Verified-Mihomo/test1")[2] == (root / "exports/index.html").read_bytes()
            assert request(path, method="HEAD")[0] == 200
            assert request(path, method="POST")[0] == 404
            assert request(path.replace("/s/", "/S/"))[0] == 404
            for illegal in ("/s/bad", "/clash.yaml", "/exports/clash.yaml", "/tls/key.pem", "/node.json"):
                assert request(illegal)[0] == 404, illegal
            try:
                request("/", ctx=ssl.create_default_context())
                raise AssertionError("Untrusted test CA was accepted")
            except ssl.SSLCertVerificationError:
                pass
            with socks(local_port, "127.0.0.1", tcp_port) as raw:
                with context.wrap_socket(raw, server_hostname="node.example.com") as secure:
                    secure.sendall(b"GET / HTTP/1.1\r\nHost: node.example.com\r\nConnection: close\r\n\r\n")
                    response = b""
                    while True:
                        chunk = secure.recv(4096)
                        if not chunk:
                            break
                        response += chunk
                    assert b"200 OK" in response and b"This site is online" in response
            with socks(vless_port, "127.0.0.1", tcp_port) as raw:
                with context.wrap_socket(raw, server_hostname="node.example.com") as secure:
                    secure.sendall(b"GET / HTTP/1.1\r\nHost: node.example.com\r\nConnection: close\r\n\r\n")
                    assert b"200 OK" in secure.recv(4096)
            print("Real VLESS REALITY Vision local data relay: PASS")
            if not external:
                if legacy:
                    for path in ("/primary", "/secondary"):
                        assert any(p == path and b"handshake-fallback" in q for p, q in queries)
                    print("REALITY handshake when the primary DoH returns 503: PASS")
                else:
                    assert not queries, "Local REALITY should not need DNS"
                for host in ("primary.test", "fallback.test"):
                    with socks(local_port, host, tcp_port) as raw:
                        with context.wrap_socket(raw, server_hostname="node.example.com") as secure:
                            secure.sendall(b"GET / HTTP/1.1\r\nHost: node.example.com\r\nConnection: close\r\n\r\n")
                            assert b"200 OK" in secure.recv(4096)
                assert any(p == "/primary" and b"primary" in q for p, q in queries)
                assert not any(p == "/secondary" and b"primary" in q for p, q in queries)
                assert any(p == "/secondary" and b"\x08fallback" in q for p, q in queries)
                print("Real DoH primary and encrypted fallback: PASS")
                try:
                    with socks(local_port, "both-down.test", tcp_port) as raw:
                        with context.wrap_socket(raw, server_hostname="node.example.com"):
                            raise AssertionError("target reached with both resolvers offline")
                except (ConnectionError, ssl.SSLEOFError):
                    pass
                assert {p for p, q in queries if b"both-down" in q} == {"/primary", "/secondary"}
                print("Both encrypted DNS servers offline, request rejected: PASS")
            # Exercise real HY2 UDP relay via SOCKS5 UDP ASSOCIATE, not just TCP
            # over the QUIC transport. The echo exception exists only here.
            with socket.create_connection(('127.0.0.1', local_port), timeout=5) as control:
                control.settimeout(5)
                control.sendall(b'\x05\x01\x00')
                assert receive(control, 2) == b'\x05\x00'
                control.sendall(b'\x05\x03\x00\x01' + b'\x00' * 6)
                header = receive(control, 4)
                assert header[1] == 0 and header[3] == 1
                endpoint = receive(control, 6)
                relay_port = struct.unpack('!H', endpoint[4:])[0]
                payload = b'argosbx-udp-test-' + bytes(range(32))
                packet = b'\x00\x00\x00\x01\x7f\x00\x00\x01' + struct.pack('!H', echo_port) + payload
                with socket.socket(type=socket.SOCK_DGRAM) as datagram:
                    datagram.settimeout(5)
                    datagram.sendto(packet, ('127.0.0.1', relay_port))
                    data, sender = echo.recvfrom(4096)
                    assert data == payload
                    echo.sendto(data, sender)
                    returned, _ = datagram.recvfrom(4096)
                    assert returned[10:] == payload
            print('Real HY2 UDP relay: PASS')
            for fault in ('password', 'sni', 'ca', 'uuid', 'short_id'):
                bad = copy.deepcopy(vless_client if fault in ('uuid', 'short_id') else client)
                bad_port = free_port()
                bad['inbounds'][0]['listen_port'] = bad_port
                if fault == 'password': bad['outbounds'][0]['password'] = 'invalid-password'
                if fault == 'sni': bad['outbounds'][0]['tls']['server_name'] = 'wrong.example.com'
                if fault == 'ca': bad['outbounds'][0]['tls'].pop('certificate_path')
                if fault == 'uuid': bad['outbounds'][0]['uuid'] = '00000000-0000-4000-8000-000000000000'
                if fault == 'short_id': bad['outbounds'][0]['tls']['reality']['short_id'] = '0000000000000000'
                bad_path = root / ('negative-' + fault + '.json')
                bad_path.write_text(json.dumps(bad), encoding='utf-8')
                bad_proc = subprocess.Popen([sb, 'run', '-c', str(bad_path)],
                                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                processes.append(bad_proc)
                for _ in range(50):
                    assert bad_proc.poll() is None
                    try:
                        with socket.create_connection(('127.0.0.1', bad_port), timeout=.1): break
                    except OSError: time.sleep(.1)
                else:
                    raise RuntimeError('Invalid-credential test client never started: ' + fault)
                try:
                    with socks(bad_port, '127.0.0.1', tcp_port) as raw:
                        raw.settimeout(2)
                        raw.sendall(b'GET / HTTP/1.0\r\n\r\n')
                        assert not raw.recv(4096), 'Invalid credentials/TLS forwarded data: ' + fault
                except (OSError, EOFError):
                    pass
                bad_proc.terminate()
                bad_proc.wait(timeout=5)
            print('Real HY2 wrong password, wrong SNI and untrusted CA rejection: PASS')
            print('Real VLESS wrong UUID and REALITY short_id rejection: PASS')
            if mihomo:
                # Test-only CA pin verifies chain/name without changing system trust.
                pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(ca.read_text())).hexdigest()
                template = model.clash_config(node).replace('server: "1.1.1.1"', 'server: "127.0.0.1"')
                template = template.replace('https://www.gstatic.com/generate_204',
                                            f'http://127.0.0.1:{probe_port}/generate_204')
                template = template.replace('interval: 30', 'interval: 1').replace('timeout: 4000', 'timeout: 1000')
                # Never capture the host running an isolated SOCKS fixture.
                template = template.replace('tun:\n  enable: true', 'tun:\n  enable: false')
                template = template.replace('    skip-cert-verify: false',
                                            f'    skip-cert-verify: false\n    fingerprint: "{pin}"')
                if dual:
                    template = template.replace(CONFIG["client6"], "::1")
                reality_port = server["inbounds"][0]["listen_port"]

                def mihomo_request(label, ports, policy, should_connect=True):
                    if dual and len(ports) == 4:
                        # Force the IPv6 endpoints down to exercise IPv4 recovery.
                        ports = [free_port(), free_port(socket.SOCK_DGRAM), *ports]
                    mhport = free_port()
                    yaml = template.replace('mixed-port: 7890', f'mixed-port: {mhport}')
                    yaml = yaml.replace('  - MATCH,PROXY', f'  - MATCH,{policy}')
                    pieces = yaml.split('    port: 443\n')
                    assert len(pieces) == len(ports) + 1
                    yaml = pieces[0] + ''.join(f'    port: {port}\n{part}' for port, part in zip(ports, pieces[1:]))
                    path = root / f'{label}.yaml'
                    path.write_text(yaml, encoding='utf-8')
                    mh = subprocess.Popen([mihomo, '-d', str(root / label), '-f', str(path)],
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    processes.append(mh)
                    for _ in range(50):
                        if mh.poll() is not None:
                            raise RuntimeError(f'Mihomo runtime fixture exited ({label})')
                        try:
                            with socket.create_connection(('127.0.0.1', mhport), timeout=.1):
                                break
                        except OSError:
                            time.sleep(.1)
                    else:
                        raise RuntimeError(f'Mihomo runtime fixture never listened ({label})')
                    deadline = time.monotonic() + (12 if should_connect else 3)
                    while True:
                        try:
                            with socks(mhport, '127.0.0.1', tcp_port) as raw:
                                raw.settimeout(2)
                                with context.wrap_socket(raw, server_hostname='node.example.com') as secure:
                                    secure.sendall(b'GET / HTTP/1.1\r\nHost: node.example.com\r\nConnection: close\r\n\r\n')
                                    response = http.client.HTTPResponse(secure)
                                    response.begin()
                                    assert response.status == 200 and b'This site is online' in response.read()
                            assert should_connect, f"{label} unexpectedly bypassed its failed proxy"
                            break
                        except (OSError, EOFError):
                            if time.monotonic() >= deadline:
                                if not should_connect:
                                    break
                                raise
                            time.sleep(0.25)
                    mh.terminate()
                    mh.wait(timeout=5)

                unavailable = free_port(socket.SOCK_DGRAM)
                if dual:
                    ports = [reality_port, udp_port, free_port(), unavailable, unavailable, free_port()]
                    mihomo_request("v6-vless", ports, model.node_label(model.VLESS, 6))
                    mihomo_request("v6-hy2", ports, model.node_label(model.HYSTERIA2, 6))
                    print("Mihomo IPv6 VLESS + HY2 loopback: PASS")
                mihomo_request("hy2-fallback", [free_port(), udp_port, udp_port, reality_port], "PROXY")
                mihomo_request("both-offline", [free_port(), unavailable, unavailable, free_port()], "PROXY",
                               should_connect=False)
                print("Mihomo both proxies offline, no direct HTTPS fallback: PASS")
                print(f"Real Mihomo AUTO fallback to authenticated HY2 ({obfs}): PASS")
                mihomo_request("vless-udp", [reality_port, udp_port, udp_port, reality_port], model.VLESS_UDP)
                mihomo_request("carrier-offline", [reality_port, udp_port, unavailable, reality_port],
                               model.VLESS_UDP, should_connect=False)
                mihomo_request("tcp-fallback", [reality_port, udp_port, unavailable, reality_port],
                               model.VLESS_HIGH_LOSS)
                print("Real Mihomo VLESS over authenticated UDP and TCP fallback: PASS")
            # A reachable local sentinel distinguishes rejection from a closed port.
            with socket.socket() as sentinel:
                sentinel.bind(("127.0.0.1", 0))
                sentinel.listen()
                sentinel.settimeout(0.2)
                sentinel_port = sentinel.getsockname()[1]
                stopped = threading.Event()
                private_hits = []
                def answer():
                    while not stopped.is_set():
                        try:
                            conn, _ = sentinel.accept()
                            private_hits.append(True)
                            with conn:
                                conn.sendall(b"PRIVATE-SENTINEL")
                        except TimeoutError:
                            continue
                        except OSError:
                            break
                worker = threading.Thread(target=answer, daemon=True)
                worker.start()
                try:
                    with socket.create_connection(("127.0.0.1", sentinel_port)) as direct:
                        assert direct.recv(100) == b"PRIVATE-SENTINEL"
                    assert len(private_hits) == 1
                    for proxy_port in (local_port, vless_port):
                        for host, target in [("127.0.0.1", sentinel_port), ("localhost", sentinel_port),
                                         ("10.0.0.1", 80), ("169.254.169.254", 80)]:
                            try:
                                with socks(proxy_port, host, target) as raw:
                                    raw.settimeout(3)
                                    raw.sendall(b"GET / HTTP/1.0\r\n\r\n")
                                    assert not raw.recv(4096), "Private data forwarded: " + host
                            except (ConnectionRefusedError, ConnectionResetError, BrokenPipeError, TimeoutError):
                                pass
                            assert len(private_hits) == 1, "Private sentinel was reached: " + host
                finally:
                    stopped.set()
                    worker.join(timeout=1)
            if external:
                with socks(local_port, "example.com", 443) as raw:
                    with ssl.create_default_context().wrap_socket(raw, server_hostname="example.com") as secure:
                        secure.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
                        assert b"200" in secure.recv(4096).split(b"\r\n", 1)[0]
            print("HTTPS formats/token/UA/cache/TLS and both protocols' private-destination rejection: PASS")
            print("Real HY2 auth/TLS/data with isolated local fixture: PASS")
            if external:
                print("Real HY2 authentication + public HTTPS request: PASS")
        finally:
            if not external:
                fixture.shutdown()
                fixture.server_close()
            echo.close()
            for proc in reversed(processes):
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--sing-box", required=True)
    parser.add_argument("--caddy", required=True)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--external", action="store_true", help="Also request example.com through HY2")
    parser.add_argument("--obfs", choices=['none','salamander'], default='none')
    parser.add_argument('--dual', action='store_true')
    parser.add_argument('--legacy', action='store_true')
    parser.add_argument('--mihomo')
    args = parser.parse_args()
    smoke(str(Path(args.sing_box).resolve()), str(Path(args.caddy).resolve()), args.openssl, args.external,args.obfs,
          str(Path(args.mihomo).resolve()) if args.mihomo else None, args.dual, args.legacy)
