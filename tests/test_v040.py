import base64
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import call, patch
from urllib.parse import urlsplit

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
            lines = block.splitlines()
            with patch("builtins.input", side_effect=lines) as get, contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(tunnel.prompt(), expected)
                self.assertEqual(get.call_count, len(lines))
        self.assertEqual(model.exports({**self.node, "he": fixed}), model.exports({**self.node, "he": self.cfg}))
        self.assertEqual([p[0] for p in tunnel.policy(fixed, 1000)], [17639, 17641])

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
        for name in ("VLESS", "Hysteria2"):
            self.assertIn('proxies: ["' + name + ' 6", "' + name + ' 4"]', exported["clash.yaml"])
        links = base64.b64decode(exported["shadowrocket.txt"]).decode().splitlines()
        self.assertEqual([urlsplit(s).hostname for s in links], [self.cfg["client6"]] * 2 + ["node.example.com"] * 2)
        self.assertNotIn(self.cfg["prefix"], str(exported))
        self.assertNotIn("Fast Open", str(exported))

    def test_dns_and_fail_closed(self):
        for node in (self.node, {**self.node, "he": self.cfg}):
            config = model.clash_config(node)
            self.assertIn('proxies: ["自动选择", "VLESS", "Hysteria2"]', config)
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
                self.assertEqual([x["type"] for x in servers], ["https", "https"])
                self.assertTrue(all(x["tls"]["enabled"] for x in servers))
        guard = manager.guard_rules(1234, he=self.cfg)
        self.assertIn("th dport 53 reject", guard)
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
                patch("builtins.input", side_effect=[""]), contextlib.redirect_stdout(io.StringIO()):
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
