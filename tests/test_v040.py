import base64
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import call, patch
from urllib.parse import unquote, urlsplit
from ipaddress import IPv6Address, IPv6Network

from argosbx import console, manager, model, tunnel
from test_dual import PRIVATE, PUBLIC

DETAILS = """IPv6 Tunnel Endpoints
Server IPv4 Address: 8.8.8.8
Server IPv6 Address: 2606:4700:10::1/64
Client IPv4 Address: 9.9.9.9
Client IPv6 Address: 2606:4700:10::2/64
Routed IPv6 Prefixes
Routed /64: 2606:4700:11::/64
"""

DEBIAN = """auto he-ipv6
iface he-ipv6 inet6 v4tunnel
        address 2606:4700:10::2
        netmask 64
        endpoint 8.8.8.8
        local 9.9.9.9
        ttl 255
        gateway 2606:4700:10::1"""

PAGE = """Account Menu
Main Page
Tunnel Details

IPv6 Tunnel   Example Configurations   Advanced
Tunnel ID: 12345   Delete Tunnel
Description:

""" + DETAILS + """
Routed /48:   Assign /48
DNS Resolvers
Anycast IPv6 Caching Nameserver: 2606:4700:12::2
Anycast IPv4 Caching Nameserver: 1.1.1.1
DNS over HTTPS / DNS over TLS: resolver.example

rDNS Delegations   Edit
rDNS Delegated NS1:
rDNS Delegated NS5: footer-must-not-leak
"""


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.cfg = tunnel.parse(DETAILS)
        self.node = model.new_node("node.example.com", PRIVATE, PUBLIC)

    def test_he_parse_separates_endpoints_and_prefix_and_ignores_secrets(self):
        self.assertEqual(tunnel.parse(DETAILS + "Update Key: do-not-copy\n"), self.cfg)
        self.assertEqual(tunnel.parse(DETAILS.replace(": ", ":")), self.cfg)
        self.assertEqual(self.cfg["client6"], "2606:4700:10::2")
        for bad in (DETAILS * 2, "", DETAILS.replace(":11::", ":10::"), DETAILS.replace("/64\n", "/48\n"),
                    DETAILS.replace("9.9.9.9", "127.0.0.1"), DETAILS.replace("::2", "::1"),
                    DETAILS.replace("8.8.8.8", "224.0.0.1")):
            with self.assertRaises(ValueError):
                tunnel.parse(bad)

    def test_single_paste_debian_or_details_no_confirmation(self):
        fixed = {k: v for k, v in self.cfg.items() if k != "prefix"}
        for block, expected in [(DEBIAN, fixed), (DEBIAN.replace("        ", "\t"), fixed),
                                ("\033[200~" + DEBIAN + "\n\033[201~", fixed),
                                ("\033[200~" + DEBIAN + "\033[201~", fixed), (DETAILS, self.cfg)]:
            with patch("sys.stdin", io.StringIO(block)), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(tunnel.prompt(), expected)
        self.assertEqual(model.exports({**self.node, "he": fixed}), model.exports({**self.node, "he": self.cfg}))
        self.assertEqual([p[0] for p in tunnel.policy(fixed, 1000)], [17639, 17641])

    def test_he_entire_page_formats_and_footer(self):
        for page in (PAGE, " ".join(PAGE.split()), PAGE.replace(": ", ":\t").replace("\n", "\r\n"),
                     PAGE.replace(": ", ":\n\n"), PAGE.replace(" ", "\xa0").replace("::2", ":\u200b:2"),
                     PAGE.replace("Routed /64:", "Routed /64：").replace("::/64", ":0:0:0:0:0/64")):
            stream, output = io.StringIO(page), io.StringIO()
            with patch("sys.stdin", stream), contextlib.redirect_stdout(output):
                self.assertEqual(tunnel.prompt(), self.cfg)
                self.assertEqual(stream.read(), "")
            self.assertNotIn("footer-must-not-leak", output.getvalue())
            self.assertNotIn(self.cfg["client4"], output.getvalue())
        for bad in (PAGE + PAGE, PAGE.replace("Routed /64:", "Other prefix:"),
                    PAGE.replace("Routed /64:", "Routed /64: invalid\nRouted /64:"),
                    PAGE.replace(":11::", ":10::"), PAGE.replace("::/64", "::/48")):
            with self.assertRaises(ValueError):
                tunnel.parse(bad)

    @unittest.skipUnless(os.name == "posix", "Linux terminal")
    def test_he_terminal_paste_reads_all_and_restores_tty(self):
        import pty
        import select
        import subprocess
        import termios
        for bracketed in (True, False):
            master, slave = pty.openpty()
            before = termios.tcgetattr(slave)
            try:
                script = ("from argosbx.tunnel import prompt; r=prompt(); "
                          "print('OK' if r and 'prefix' in r else 'BAD',flush=True); "
                          "print('READ=' + input(), flush=True)")
                with subprocess.Popen([sys.executable, "-B", "-c", script], stdin=slave, stdout=slave,
                                      stderr=slave) as proc:
                    def until(marker):
                        data = b""
                        while marker not in data:
                            self.assertTrue(select.select([master], [], [], 5)[0], data)
                            data += os.read(master, 4096)
                        return data
                    try:
                        until(b"\x1b[?2004h")
                        parts = PAGE.replace("\n", "\r").encode().split(b"Routed /48:")
                        os.write(master, (b"\x1b[200~" if bracketed else b"") + parts[0])
                        os.write(master, b"Routed /48:" + parts[1] + (b"\x1b[201~" if bracketed else b"\r"))
                        result = until(b"OK")
                        self.assertNotIn(b"footer-must-not-leak", result)
                        self.assertNotIn(self.cfg["client4"].encode(), result)
                        self.assertEqual(termios.tcgetattr(slave), before)
                        os.write(master, b"NEXT\r")
                        self.assertEqual(proc.wait(timeout=5), 0)
                        until(b"READ=NEXT")
                    finally:
                        if proc.poll() is None:
                            proc.kill()
            finally:
                os.close(master)
                os.close(slave)

    def test_he_paste_upgrade_without_reinstall_and_no_duplicate_rotation(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            stage = Path(tmp)
            fixed = tunnel.parse(DEBIAN)
            (stage / "node.json").write_text(json.dumps({"he": fixed}))
            state = {"owner": "known", "uid": 50, "config": fixed}
            path = stage / "he.json"
            path.write_text(json.dumps(state))
            args = SimpleNamespace(owner="known", mode="offer", details=tunnel.parse(PAGE))
            with patch.object(manager, "ETC", stage), patch.object(manager, "current", return_value=stage), \
                    patch.object(manager, "verify_firewall"), patch.object(manager, "maintain_he") as check, \
                    patch.object(manager, "save", side_effect=lambda p, obj: p.write_text(json.dumps(obj))), \
                    patch.object(manager, "run", return_value=SimpleNamespace(stdout="[]")), \
                    patch.object(manager, "activate") as activate:
                other = {**args.details, "client4": "1.1.1.1"}
                with self.assertRaises(manager.Error):
                    manager.configure_he(SimpleNamespace(owner="known", mode="setup", details=other))
                self.assertEqual(json.loads(path.read_text()), state)
                manager.configure_he(args)
                self.assertEqual(tunnel.routing_config(json.loads(path.read_text())), self.cfg)
                check.assert_called_once_with(stage, force=True, rotate=True)
                check.reset_mock()
                args.mode = "setup"
                manager.configure_he(args)
                check.assert_called_once_with(stage, force=True)
                activate.assert_not_called()

    def test_install_offer_prompts_for_fixed_only_and_skip_preserves_state(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()), \
                patch.object(manager, "root_platform", return_value="amd64"), \
                patch.object(manager, "ETC", Path(tmp)), patch.object(manager, "lock") as lock, \
                patch.object(tunnel, "prompt", return_value=None) as prompt, \
                patch.object(sys.stdin, "isatty", return_value=True):
            path = Path(tmp) / "he.json"
            fixed = {"owner": "known", "config": tunnel.parse(DEBIAN)}
            for state, count in ((None, 1), (fixed, 1), ({**fixed, "routed": self.cfg["prefix"]}, 0),
                                 ({"owner": "known", "config": self.cfg}, 0)):
                if state:
                    path.write_text(json.dumps(state))
                prompt.reset_mock()
                self.assertEqual(manager.main(["he", "offer"]), 0)
                self.assertEqual(prompt.call_count, count)
                self.assertEqual(manager.read_json(path), state)
                lock.assert_not_called()

    def test_debian_rejects_extra_commands_malformed_or_duplicate_stanzas(self):
        for bad in (DEBIAN + "\npost-up echo unsafe", DEBIAN + "\n" + DEBIAN,
                    DEBIAN.replace("ttl 255", "ttl 0"), DEBIAN.replace("netmask 64", "netmask 48"),
                    DEBIAN.replace("8.8.8.8", "localhost"), DEBIAN.replace("::1", "::2"),
                    DEBIAN.replace("local 9.9.9.9", "local 9.9.9.9\nlocal 8.8.4.4"),
                    DEBIAN.split("gateway")[0], DEBIAN + "; echo unsafe"):
            with self.assertRaises(ValueError):
                tunnel.parse(bad)

    def test_fixed_egress_then_opt_in_never_retires_client(self):
        cfg = tunnel.parse(DEBIAN)
        state = {"config": cfg}
        calls = []
        def run(cmd, **kwargs):
            calls.append(cmd)
            return SimpleNamespace(stdout="[]")
        with patch.object(tunnel, "ensure"), patch.object(tunnel, "probe", return_value=True), \
                patch.object(tunnel, "candidate", wraps=tunnel.candidate) as candidate:
            for when in (10, 90000):
                self.assertTrue(tunnel.update(run, state, lambda s: None, timestamp=when))
                self.assertEqual(state["address"], cfg["client6"])
            candidate.assert_not_called()
            with self.assertRaises(ValueError):
                tunnel.update(run, state, lambda s: None, rotate=True)
            with self.assertRaises(ValueError):
                tunnel.add_prefix(run, state, "2606:4700:10::/64")
            tunnel.add_prefix(run, state, self.cfg["prefix"])
            self.assertTrue(tunnel.update(run, state, lambda s: None, rotate=True))
            self.assertNotEqual(state["address"], cfg["client6"])
            self.assertFalse(any("change" in cmd for cmd in calls))
            self.assertNotIn("prefix", cfg)

    def test_subscription_is_single_and_rotation_is_independent(self):
        dual = {**self.node, "he": self.cfg}
        self.assertEqual(model.subscription(dual), model.subscription(self.node))
        self.assertEqual(model.caddy_config(dual), model.caddy_config(self.node))
        exported = model.exports(dual)
        names = ["VLESS REALITY · IPv6", "Hysteria2 · IPv6", "VLESS REALITY · IPv4", "Hysteria2 · IPv4"]
        self.assertIn('proxies: ' + json.dumps(["自动选择", *names], ensure_ascii=False), exported["clash.yaml"])
        links = base64.b64decode(exported["shadowrocket.txt"]).decode().splitlines()
        self.assertEqual([unquote(urlsplit(s).fragment) for s in links], names)
        self.assertEqual([urlsplit(s).hostname for s in links], [self.cfg["client6"]] * 2 + ["node.example.com"] * 2)
        self.assertNotIn(self.cfg["prefix"], str(exported))
        self.assertNotIn("Fast Open", str(exported))

    def test_dns_and_fail_closed(self):
        for node in (self.node, {**self.node, "he": self.cfg}):
            config = model.clash_config(node)
            self.assertIn('proxies: ["自动选择", "VLESS REALITY · IPv', config)
            self.assertIn("strict-route: true", config)
            self.assertIn("dns-hijack:", config)
            self.assertIn("fake-ip-range6:", config)
            self.assertEqual(config.count("#PROXY"), 2)
            self.assertIn("  - MATCH,PROXY\n  - MATCH,REJECT", config)
            self.assertNotIn("DIRECT", config)
            self.assertEqual(config.count("empty-fallback: REJECT"), config.count("    type: fallback") +
                             config.count("    type: url-test") + 1)
            for gen in model.server_config, model.client_config:
                servers = gen(node)["dns"]["servers"]
                if gen is model.server_config:
                    self.assertEqual(servers.pop(), {"type": "tcp", "tag": "handshake-dns",
                                                     "server": "127.0.0.1", "server_port": model.DNS_PORT})
                self.assertEqual([x["type"] for x in servers], ["https", "https"])
                self.assertTrue(all(x["tls"]["enabled"] for x in servers))
        guard = manager.guard_rules(1234, he=self.cfg)
        self.assertIn("th dport 53 reject", guard)
        self.assertIn(f'meta skuid 1234 ip daddr 127.0.0.1 tcp dport {model.DNS_PORT} accept', guard)
        self.assertIn(f'ip daddr 127.0.0.1 tcp dport {model.DNS_PORT} reject', guard)
        self.assertIn('iifname "aaa-he" drop', guard)
        self.assertNotIn("policy drop", guard)

    def test_daily_boundary_is_china_time(self):
        self.assertEqual(tunnel.period(71999), "1970-01-01")
        self.assertEqual(tunnel.period(72000), "1970-01-02")

    def test_setup_dns_only_retries_over_https(self):
        record = {"name": "node.example.com.", "type": 1, "data": "9.9.9.9"}
        a = SimpleNamespace(stdout=json.dumps({"Status": 0, "Answer": [record]}))
        empty = SimpleNamespace(stdout='{"Status": 0}')
        with patch.object(manager, "run", side_effect=[manager.Error("unreachable"), a, empty]) as run:
            self.assertEqual(manager.public_records(self.node["domain"]), [["9.9.9.9"], []])
            for request in run.call_args_list:
                self.assertIn("--resolve", request.args[0])
                self.assertTrue(request.args[0][-1].startswith("https://"))
        with patch.object(manager, "run", side_effect=[a, a, a, a]), self.assertRaises(manager.Error):
            manager.public_records(self.node["domain"])

    def test_reboot_with_recent_check_restores_link_and_daily_rotation_is_prompt(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp)
            (stage / "node.json").write_text(json.dumps({"he": self.cfg}))
            state = {"config": self.cfg, "checked": 71990, "period": tunnel.period(71990)}
            (stage / "he.json").write_text(json.dumps(state))
            with patch.object(manager, "ETC", stage), patch.object(manager.time, "time") as clock, \
                    patch.object(manager, "verify_firewall"), patch.object(tunnel, "link") as link, \
                    patch.object(tunnel, "owned", return_value=True), patch.object(tunnel, "update") as update:
                clock.return_value = 71999
                link.return_value = {"flags": ["UP"]}
                manager.maintain_he(stage)
                update.assert_not_called()
                link.return_value = None
                manager.maintain_he(stage)
                update.assert_called_once()
                update.reset_mock()
                link.return_value = {"flags": ["UP"]}
                clock.return_value = 72000
                manager.maintain_he(stage)
                update.assert_called_once()

    def test_failed_candidate_does_not_replace_source(self):
        old = "2606:4700:11::9"
        state = {"config": self.cfg, "address": old, "period": "1970-01-01"}
        with patch.object(tunnel, "ensure"), patch.object(tunnel, "route") as route, \
                patch.object(tunnel, "probe", side_effect=[False, True]):
            self.assertFalse(tunnel.update(lambda args, **kwargs: None, state, lambda state: None, timestamp=86400))
            route.assert_called_once()
            self.assertEqual(route.call_args.args[-1], old)
            self.assertTrue(state["online"])
            self.assertEqual(state["address"], old)
            self.assertNotEqual(state["pending"], old)

    def test_retry_manual_rotation_within_same_day(self):
        old = "2606:4700:11::9"
        state = {"config": self.cfg, "address": old, "period": tunnel.period(100)}
        def run(*args, **kwargs):
            return SimpleNamespace(returncode=0)
        with patch.object(tunnel, "ensure"), patch.object(tunnel, "probe", side_effect=[False, True, True]):
            self.assertFalse(tunnel.update(run, state, lambda _: None, rotate=True, timestamp=100))
            pending = state["pending"]
            self.assertTrue(tunnel.update(run, state, lambda _: None, timestamp=500))
            self.assertEqual(state["address"], pending)
            self.assertNotIn("pending", state)

    def test_failed_deprecation_retries_without_another_rotation(self):
        state = {"config": self.cfg, "address": "2606:4700:11::8", "retiring": "2606:4700:11::9",
                 "period": tunnel.period(100)}
        def run(cmd, **kwargs):
            if "show" in cmd:
                return SimpleNamespace(stdout=json.dumps([{"addr_info": [{"local": state["retiring"]}]}]))
            return SimpleNamespace(returncode=int("change" in cmd))
        with patch.object(tunnel, "ensure"), patch.object(tunnel, "probe", return_value=True):
            with self.assertRaisesRegex(ValueError, "旧出口"):
                tunnel.update(run, state, lambda _: None, timestamp=200)
            self.assertIn("retiring", state)
            self.assertTrue(tunnel.update(lambda *a, **kw: SimpleNamespace(returncode=0),
                                          state, lambda _: None, timestamp=700))
            self.assertNotIn("retiring", state)

    def test_wrong_he_tab_can_repaste_in_same_session(self):
        wrong = "Example Configurations\nPaste the following into /etc/network/interfaces:\n" + DEBIAN
        output = io.StringIO()
        with patch.object(tunnel, "read_block", side_effect=[wrong, PAGE]), \
                patch.object(sys.stdin, "isatty", return_value=True), contextlib.redirect_stdout(output):
            self.assertEqual(tunnel.prompt(), self.cfg)
        self.assertIn("左上角 IPv6 Tunnel", output.getvalue())
        self.assertNotIn(self.cfg["client4"], output.getvalue())

    def test_routed48_and_reserved_addresses(self):
        wide = "2606:4700:ab::/48"
        for suffix in ("", " [X]", "[X]", "\n[X]"):
            page = PAGE.replace("Assign /48", wide + suffix)
            self.assertEqual(tunnel.parse(page), {**self.cfg, "prefix48": wide})
        for value in ("2606:4700:10::/48", "2606:4700:11::/48", "fd00:1:2::/48", "bad", "2606:4700:ab::/64",
                      "2606:4700:ab:1::/48", wide + " Routed /48: " + wide):
            with self.assertRaises(ValueError):
                tunnel.parse(PAGE.replace("Assign /48", value))
        with self.assertRaisesRegex(ValueError, "密钥"):
            tunnel.parse("Example Update URL: https://example.net/nic/update")
        with patch.object(tunnel, "read_block", side_effect=[DEBIAN, page]), \
                patch.object(sys.stdin, "isatty", return_value=True), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(tunnel.prompt()["prefix48"], wide)

    def test_upgrade64_to48_exactly_once(self):
        wide = "2606:4700:ab::/48"
        state = {"config": self.cfg, "address": "2606:4700:11::9", "period": tunnel.period(100)}
        run = lambda *a, **kw: SimpleNamespace(returncode=0, stdout="[]")
        self.assertTrue(tunnel.add_prefix(run, state, self.cfg["prefix"], wide))
        self.assertNotIn("prefix48", state["config"])
        with patch.object(tunnel, "ensure"), patch.object(tunnel, "probe", return_value=True):
            def update(at):
                self.assertTrue(tunnel.update(run, state, lambda s: None, timestamp=at))
                return IPv6Address(state["address"])
            first = update(100)
            self.assertIn(first, IPv6Network(wide))
            self.assertFalse(tunnel.add_prefix(run, state, self.cfg["prefix"], wide))
            self.assertEqual(update(500), first)
            second = update(86400)
            self.assertNotEqual(int(first) >> 64, int(second) >> 64)
            self.assertIn(second, IPv6Network(wide))
            self.assertIn("/48", tunnel.exit_mode(state))
            with self.assertRaises(ValueError):
                tunnel.add_prefix(run, state, self.cfg["prefix"], "2606:4700:ac::/48")

    def test_wide_failure_uses_verified_64_then_returns_to_48(self):
        cfg = {**self.cfg, "prefix48": "2606:4700:ab::/48"}
        state = {"config": cfg}
        run = lambda *a, **kw: SimpleNamespace(returncode=0)
        with patch.object(tunnel, "ensure"), patch.object(tunnel, "probe", side_effect=[False, True, True]):
            self.assertTrue(tunnel.update(run, state, lambda _: None, timestamp=100))
            self.assertIn(IPv6Address(state["address"]), IPv6Network(cfg["prefix"]))
            self.assertIn("备用", tunnel.exit_mode(state))
            self.assertTrue(tunnel.update(run, state, lambda _: None, timestamp=86400))
            self.assertIn(IPv6Address(state["address"]), IPv6Network(cfg["prefix48"]))

    def test_foreign_tunnel_is_preserved(self):
        state = {"config": self.cfg, "owner": "owned", "uid": 50}
        with patch.object(tunnel, "link", return_value={"ifalias": "other"}), patch.object(tunnel, "rules") as rules:
            with self.assertRaises(ValueError):
                tunnel.stop(None, state)
            rules.assert_not_called()

    def test_conflicting_policy_is_preserved(self):
        state = {"config": self.cfg, "owner": "owned", "uid": 50}
        def runner(args):
            self.assertEqual(args[-1], "show")
            return SimpleNamespace(stdout=json.dumps([{"priority": 17639, "src": "all", "table": "1234"}]))
        with self.assertRaises(ValueError):
            tunnel.rules(runner, state)
        tunnel.rules(runner, state, remove=True)

    def test_console_prompt_never_holds_management_lock(self):
        with patch.object(manager, "root_platform", return_value="amd64"), patch.object(manager, "lock") as lock, \
                patch.object(console, "call", return_value=True) as run, \
                patch("builtins.input", side_effect=["", "", "4", "5", "", "", "0", "0"]), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(manager.main([]), 0)
            lock.assert_not_called()
            self.assertEqual(run.call_args_list, [call("summary"), call("subscription"), call("summary"), call("summary")])

    def test_cancelled_setup_never_touches_server(self):
        with patch.object(manager, "root_platform", return_value="amd64"), patch.object(manager, "lock") as lock, \
                patch("sys.stdin", io.StringIO("\n")), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(manager.main(["he", "setup"]), 0)
            lock.assert_not_called()

    def test_update_rechecks_confirmed_version(self):
        with patch.object(manager, "check_update", return_value={"version": "v1.14.13"}), \
                patch.object(manager, "current") as current:
            with self.assertRaises(manager.Error):
                manager.update(SimpleNamespace(expected="v1.14.12"))
            current.assert_not_called()

    def test_lego_upgrade_is_included(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "versions.json").write_text(json.dumps({"sing-box": "v1.14.11", "caddy": "v2.11.9",
                                                           "lego": "v5.5.2"}))
            self.assertEqual(list(manager.pending_engine_updates(root)), ["lego"])
