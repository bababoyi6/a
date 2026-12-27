"""Small checks for the dual-protocol contract and safe install decisions."""
import base64
import contextlib
import io
import json
from pathlib import Path
import types
import unittest
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, unquote, urlsplit

from argosbx import manager, model, network


PRIVATE = "UuMBgl7MXTPx9inmQp2UC7Jcnwc6XYbwDNebonM-FCc"
PUBLIC = "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0"


class DualTests(unittest.TestCase):
    def setUp(self):
        self.node = model.new_node("node.example.com", PRIVATE, PUBLIC)

    def test_local_reality_uses_one_name_and_isolated_site(self):
        node = dict(self.node, local_reality=True)
        domain = node["domain"]
        server = model.server_config(node)
        self.assertEqual(len(server["inbounds"]), 2)
        tls = server["inbounds"][0]["tls"]
        self.assertEqual(tls["server_name"], domain)
        self.assertEqual(tls["reality"]["handshake"], {"server": "127.0.0.1", "server_port": model.DNS_PORT})
        self.assertEqual([s["type"] for s in server["dns"]["servers"]], ["https", "https"])
        self.assertEqual(server["route"]["rules"][0]["action"], "resolve")
        self.assertIn(f"servername: {domain}", model.clash_config(node))
        self.assertEqual(parse_qs(urlsplit(model.vless_uri(node)).query)["sni"], [domain])
        self.assertEqual(model.client_config(node)["outbounds"][0]["tls"]["server_name"], domain)
        site, sub = model.caddy_config(node).split(f"https://{domain}:8443")
        self.assertIn("bind 127.0.0.1", site)
        self.assertNotIn("exports", site)
        self.assertNotIn(node["token"], site)
        self.assertIn(node["token"], sub)
        with self.assertRaises(ValueError):
            model.server_config(dict(node, local_reality="false"))

    def test_bbr_requires_explicit_kernel_evidence(self):
        version = MagicMock()
        version.read_text.side_effect = [FileNotFoundError(), "3.1-test", "3\n"]
        self.assertNotIn("v3", network.tcp_summary("bbr", version))
        self.assertNotIn("v3", network.tcp_summary("bbr", version))
        self.assertEqual(network.tcp_summary("bbr", version), "BBRv3")
        self.assertEqual(network.tcp_summary("cubic", version), "cubic")

    def test_subscription_contains_both_real_nodes(self):
        node = self.node
        server = model.server_config(node)
        self.assertEqual([(x["type"], x["listen_port"]) for x in server["inbounds"]],
                         [("vless", 443), ("hysteria2", 443), ("direct", model.DNS_PORT)])
        self.assertEqual(server["inbounds"][2]["listen"], "127.0.0.1")
        self.assertEqual(server["route"]["rules"][0], {"inbound": ["handshake-in"], "action": "hijack-dns"})
        self.assertEqual(server["inbounds"][0]["users"][0]["flow"], "xtls-rprx-vision")
        self.assertTrue(server["inbounds"][0]["tcp_fast_open"])
        self.assertNotIn("tcp_fast_open", server["inbounds"][1])
        self.assertEqual(model.subscription(node), f'https://node.example.com:8443/s/{node["token"]}')
        exports = model.exports(node)
        links = base64.b64decode(exports["shadowrocket.txt"]).decode().splitlines()
        self.assertEqual([link.split(":", 1)[0] for link in links], ["vless", "hysteria2"])
        self.assertIn(node["uuid"], links[0])
        self.assertIn(node["password"], links[1])
        self.assertEqual([unquote(urlsplit(link).fragment) for link in links], ["VLESS REALITY · IPv4", "Hysteria2 · IPv4"])
        self.assertEqual([x["type"] for x in json.loads(exports["singbox.json"])["outbounds"]],
                         ["vless", "hysteria2"])
        self.assertIn("packet-encoding: xudp", exports["clash.yaml"])
        self.assertIn('proxies: ["VLESS REALITY · IPv4", "Hysteria2 · IPv4"]', exports["clash.yaml"])
        self.assertIn('proxies: ["自动选择", "VLESS REALITY · IPv4", "Hysteria2 · IPv4"]', exports["clash.yaml"])
        self.assertEqual(exports["clash.yaml"].count('    tfo: true\n'), 1)
        self.assertIn('name: "自动选择"\n    type: url-test', exports["clash.yaml"])
        self.assertIn("tolerance: 150", exports["clash.yaml"])
        client = json.loads(exports["singbox.json"])
        self.assertEqual([item["tag"] for item in client["outbounds"]], ["VLESS", "Hysteria2"])
        self.assertNotIn("Fast Open", str(exports))
        self.assertNotIn("tcp_fast_open", str(client))
        self.assertEqual(client["route"]["final"], "VLESS")
        self.assertEqual(model.exports({**node, "name": "我的 HY2"}), exports)
        self.assertNotIn(node["token"], "".join(exports.values()))

    def test_fixed_endpoint_keeps_tls_names_and_subscription(self):
        fixed = {**self.node, "endpoint_ip": "1.1.1.1"}
        self.assertEqual(model.subscription(fixed), model.subscription(self.node))
        self.assertEqual(model.server_config(fixed), model.server_config(self.node))
        self.assertEqual(model.caddy_config(fixed), model.caddy_config(self.node))
        for build_uri, sni in ((model.vless_uri, "addons.mozilla.org"), (model.uri, self.node["domain"])):
            url = urlsplit(build_uri(fixed))
            self.assertEqual(url.hostname, fixed["endpoint_ip"])
            self.assertEqual(parse_qs(url.query)["sni"], [sni])
        for fixed_out, domain_out in zip(model.client_config(fixed)["outbounds"],
                                         model.client_config(self.node)["outbounds"]):
            self.assertEqual(fixed_out, {**domain_out, "server": fixed["endpoint_ip"]})
        self.assertEqual(model.clash_config(fixed), model.clash_config(self.node).replace(
            f'server: "{self.node["domain"]}"', f'server: "{fixed["endpoint_ip"]}"'))
        for address in ("127.0.0.1", "100.64.0.1", "224.0.0.1", "8.8.8.08", "::1"):
            with self.subTest(address=address), self.assertRaises(ValueError):
                model.endpoint_ipv4(address)

    def test_high_loss_profile_reuses_ports_and_keeps_tcp_fallback(self):
        rate = {"up_mbps": 12, "down_mbps": 30}
        with self.assertRaises(ValueError):
            model.validate_node({**self.node, "vless_udp_rate": rate})
        node = {**self.node, "endpoint_ip": "1.1.1.1", "vless_udp_rate": rate}
        inbounds = model.server_config(node)["inbounds"]
        original = model.server_config(self.node)["inbounds"]
        self.assertEqual(inbounds[0], original[0])
        hy2 = inbounds[1]
        self.assertEqual(hy2["listen_port"], original[1]["listen_port"])
        self.assertEqual((hy2["up_mbps"], hy2["down_mbps"]), (30, 12))
        self.assertNotIn("ignore_client_bandwidth", hy2)
        client = model.client_config(node)
        self.assertEqual(client["route"]["final"], model.VLESS)
        outbounds = {item["tag"]: item for item in client["outbounds"]}
        self.assertEqual(outbounds[model.VLESS_UDP]["detour"], model.HY2_RATE)
        self.assertEqual((outbounds[model.HY2_RATE]["up_mbps"], outbounds[model.HY2_RATE]["down_mbps"]), (12, 30))
        self.assertNotIn("up_mbps", outbounds[model.HYSTERIA2])
        config = model.clash_config(node)
        self.assertIn('dialer-proxy: "Hysteria2 Rate"', config)
        self.assertIn('proxies: ["VLESS over UDP", "VLESS REALITY · IPv4"]', config)
        self.assertIn('proxies: ["VLESS REALITY · IPv4", "Hysteria2 · IPv4"]', config)
        self.assertEqual(model.exports(node)["shadowrocket.txt"],
                         model.exports({**self.node, "endpoint_ip": "1.1.1.1"})["shadowrocket.txt"])
        with self.assertRaises(ValueError):
            model.validate_node({**node, "vless_udp_rate": {"up_mbps": True, "down_mbps": 30}})

    def test_reinstall_uses_existing_node_without_repair(self):
        current = MagicMock()
        current.is_symlink.return_value = True
        with patch.object(manager, "CURRENT", current), patch.object(manager, "current", return_value=current), \
             patch.object(manager, "read_json", side_effect=[self.node, model.server_config(self.node)]), \
             patch.object(manager, "probe"), \
             patch.object(manager, "pending_engine_updates", return_value={}), \
             patch.object(manager, "apt_policy"), patch.object(manager, "set_units", return_value=set()), \
             patch.object(manager, "enable_units"), patch.object(manager, "current_exports", return_value=True), \
             patch.object(manager, "preflight", side_effect=AssertionError("reinstall changed system")), \
             patch.object(manager, "subscription", return_value="existing"):
            self.assertEqual(manager.install(types.SimpleNamespace(obfs=None)), "existing")

    def test_qr_encoder_receives_exact_subscription_url(self):
        output = io.StringIO()
        with patch.object(manager, "current", return_value=MagicMock()), \
             patch.object(manager, "read_json", return_value=self.node), \
             patch.object(manager, "run", return_value=types.SimpleNamespace(stdout="QR")) as command, \
             contextlib.redirect_stdout(output):
            manager.subscription()
        url = model.subscription(self.node)
        self.assertIn(url, output.getvalue())
        self.assertEqual(command.call_args.kwargs["input"], url)

    def test_missing_bbr_preserves_tcp_and_does_not_abort_install(self):
        def fake_run(args, **kwargs):
            if args[:2] == ["sysctl", "-n"]:
                return types.SimpleNamespace(stdout="cubic reno\n" if args[2].endswith("available_congestion_control")
                                             else "cubic\n", returncode=0)
            return types.SimpleNamespace(stdout="", returncode=1)
        config = MagicMock()
        config.is_symlink.return_value = False
        config.exists.return_value = False
        with patch.object(network, "SYSCTL", config), patch.object(network, "load", side_effect=lambda p, d: d), \
                patch.object(network, "interfaces", return_value=[]):
            atomic = MagicMock()
            result = network.enable(Path.cwd(), fake_run, lambda *_: None, atomic)
            self.assertEqual(result["congestion"], "cubic")
            atomic.assert_not_called()

    def test_bbr_fq_restore_only_owned_changes(self):
        state = {"congestion": "cubic", "kind": "fq_codel"}
        saved = {}
        queue = {"root": True, "kind": "fq_codel", "handle": "0:", "options": {}}
        def fake_run(args, **kwargs):
            if args[:2] == ["sysctl", "-n"]:
                output = "cubic bbr" if args[2].endswith("available_congestion_control") else state["congestion"]
            elif args[:2] == ["sysctl", "-w"]:
                state["congestion"] = args[2].split("=", 1)[1]
                output = ""
            elif args[:2] == ["ip", "-j"]:
                output = json.dumps([{"dev": "eth0"}] if "-4" in args else [])
            elif args[:3] == ["tc", "-j", "qdisc"]:
                output = json.dumps([{**queue, "kind": state["kind"]}])
            elif args[:3] == ["tc", "qdisc", "replace"]:
                state["kind"] = args[-1]
                output = ""
            else:
                raise AssertionError(args)
            return types.SimpleNamespace(stdout=output, returncode=0)
        config = MagicMock()
        config.is_symlink.return_value = False
        config.exists.return_value = False
        root = Path.cwd() / ".network-test-unused"
        def save(path, value):
            saved[path.name] = value
        with patch.object(network, "SYSCTL", config), patch.object(network, "load", lambda p, default: saved.get(p.name, default)):
            result = network.enable(root, fake_run, save, lambda *_: None)
            self.assertEqual((result["congestion"], result["fq"]), ("bbr", True))
            network.undo(root, fake_run)
        self.assertEqual((state["congestion"], state["kind"]), ("cubic", "fq_codel"))

    def test_failed_fq_restore_keeps_journal(self):
        before = {"root": True, "kind": "fq_codel", "options": {}}
        saved = {"qdisc.json": [{"device": "eth0", "before": before}],
                 "sysctl.json": {"before": "cubic", "after": "bbr"}}
        def fake_run(args, **kwargs):
            self.assertEqual(args[:3], ["tc", "-j", "qdisc"])
            return types.SimpleNamespace(stdout="[]")
        with patch.object(network, "load", lambda p, default: saved.get(p.name, default)):
            with self.assertRaisesRegex(ValueError, "保留恢复记录"):
                network.undo(Path.cwd() / ".network-test-unused", fake_run,
                             pending=False)
        self.assertEqual(len(saved["qdisc.json"]), 1)


if __name__ == "__main__":
    unittest.main()
