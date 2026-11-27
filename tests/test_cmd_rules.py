"""The `rules` report.

It reads the document through moatery's loader and answers from `Policy`, so
what is NOT tested here is ranking or deciding; moatery owns those. What is
tested is that the report asks the questions the listener asks, and says
which document it asked them of.
"""

import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

import cmd_rules


def rule(method, host, path, action="allow", **extra):
    return {"method": method, "host": host, "path": path, "action": action,
            **extra}


def doc(*rules, default=None, tls="inspect", internal=()):
    """A policy document, written out rather than rendered: a test that built
    its input with the renderer would follow a mistake there into a green run
    here."""
    return {"tls": tls, "default": default or {"action": "block"},
            "rules": list(rules), "internal_expected": list(internal)}


KEYED = doc(rule("POST", "api.example.com", "/v1/*", credential="broker-wl-tok"),
            rule("*", "*.example.com", "*"),
            rule("*", "sum.golang.org", "*", "splice"))


def policy(d=KEYED):
    return cmd_rules.load_policy(d, "/p/x.json")


class TheListOfRulesTest(unittest.TestCase):

    def test_most_specific_first_then_default(self):
        text = "\n".join(cmd_rules.render_all(policy(), "disk", "/p", "wl"))
        api = text.index("api.example.com")
        star = text.index("*.example.com")
        self.assertLess(api, star)
        self.assertLess(star, text.index("default"))

    def test_the_default_is_said(self):
        d = doc(rule("GET", "a.example.com", "*"), default={"action": "allow"})
        text = "\n".join(cmd_rules.render_all(policy(d), "disk", "/p", "wl"))
        self.assertIn("default    allow", text)


class OneHostTest(unittest.TestCase):

    def test_only_the_rules_matching_the_name(self):
        hosts = [r.host for r in cmd_rules.rules_for_host(policy(), "api.example.com")]
        self.assertEqual(hosts, ["api.example.com", "*.example.com"])

    def test_a_whole_host_splice_decides_every_request(self):
        text = "\n".join(cmd_rules.render_host(
            policy(), KEYED, "sum.golang.org", "disk", "/p", "wl"))
        self.assertIn("every request, by * sum.golang.org *: splice", text)

    def test_a_host_with_several_rules_is_decided_request_by_request(self):
        text = "\n".join(cmd_rules.render_host(
            policy(), KEYED, "api.example.com", "disk", "/p", "wl"))
        self.assertIn("request by request", text)

    def test_a_name_no_rule_matches_is_decided_by_default(self):
        text = "\n".join(cmd_rules.render_host(
            policy(), KEYED, "elsewhere.test", "disk", "/p", "wl"))
        self.assertIn("every request, by default: block 403", text)

    def test_a_brokered_host_says_only_its_keyed_rules_key(self):
        text = "\n".join(cmd_rules.render_host(
            policy(), KEYED, "api.example.com", "disk", "/p", "wl"))
        self.assertIn("credential broker", text)
        self.assertIn("keyed only where a rule naming broker-wl-tok", text)

    def test_an_internal_name_is_said_to_authorise_nothing(self):
        d = doc(rule("*", "git.example.com", "*"), internal=["git.example.com"])
        text = "\n".join(cmd_rules.render_host(
            policy(d), d, "git.example.com", "disk", "/p", "wl"))
        self.assertIn("authorises nothing", text)


class OneRequestTest(unittest.TestCase):

    def _lines(self, method, host, path):
        p = cmd_rules.request_path(path)
        return "\n".join(cmd_rules.render_request(
            policy().decide(method, host, p), method, host, p))

    def test_a_keyed_rule_keys_the_request(self):
        text = self._lines("POST", "api.example.com", "/v1/messages")
        self.assertIn("rule       POST api.example.com /v1/*", text)
        self.assertIn("keyed with broker-wl-tok", text)

    def test_a_request_no_keyed_rule_decides_goes_through_unkeyed(self):
        text = self._lines("GET", "api.example.com", "/v1/messages")
        self.assertIn("rule       * *.example.com *", text)
        self.assertIn("with no key", text)

    def test_readings_decided_differently_are_blocked_and_both_named(self):
        text = self._lines("POST", "api.example.com", "/v1%2fx")
        self.assertIn("decision   block", text)
        self.assertIn("readings decided differently", text)
        self.assertIn("also       POST api.example.com /v1/*", text)

    def test_the_query_is_not_part_of_the_path_decided(self):
        self.assertEqual(cmd_rules.request_path("/v1/a?b=c"), "/v1/a")

    def test_the_answer_says_it_assumes_no_override_headers(self):
        self.assertIn("method-override",
                      self._lines("GET", "api.example.com", "/"))


class TheListenersLoaderTest(unittest.TestCase):

    def test_a_document_the_listener_refuses_is_refused_here(self):
        bad = dict(KEYED, hosts=["a.example.com"])
        with self.assertRaises(RuntimeError) as caught:
            cmd_rules.load_policy(bad, "/p/x.json")
        self.assertIn("/p/x.json", str(caught.exception))
        self.assertIn("refuses", str(caught.exception))


class DocumentSourceTest(unittest.TestCase):
    """Which file the report read, said out loud."""

    class _Config:
        def __init__(self, config):
            self.config = config

    NET = {"egress": "filtered",
           "rule": [rule("*", "a.example.com", "*")]}

    def _config(self):
        return self._Config({"vm": {"network": dict(self.NET)}})

    def test_the_document_on_disk_wins(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "inspect.json"
            path.write_text(json.dumps(doc(rule("*", "ondisk.example.com", "*"))))
            with mock.patch.object(cmd_rules, "inspect_policy_path",
                                   return_value=str(path)):
                d, origin, got = cmd_rules.load_document("wl", self._config())
        self.assertEqual(origin, "disk")
        self.assertEqual(d["rules"][0]["host"], "ondisk.example.com")
        self.assertEqual(got, str(path))

    def test_a_missing_document_falls_back_to_the_toml(self):
        """A stopped VM has no document, and that is its ordinary state, not a
        fault -- `drift` makes the same distinction for the same reason."""
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "absent.json"
            with mock.patch.object(cmd_rules, "inspect_policy_path",
                                   return_value=str(path)):
                d, origin, got = cmd_rules.load_document("wl", self._config())
        self.assertEqual(origin, "config")
        self.assertIsNone(got)
        self.assertEqual([r["host"] for r in d["rules"]], ["a.example.com"])

    def test_a_malformed_document_is_an_error_not_a_re_render(self):
        """A document the listener could not parse is a document it did not
        load. Answering from the TOML instead would describe rules that are
        provably not in force."""
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "inspect.json"
            path.write_text("{not json")
            with mock.patch.object(cmd_rules, "inspect_policy_path",
                                   return_value=str(path)):
                with self.assertRaises(RuntimeError) as caught:
                    cmd_rules.load_document("wl", self._config())
        self.assertIn("not valid JSON", str(caught.exception))

    def test_an_unreadable_document_names_the_remedy(self):
        """write_policy() writes 0640 root:_wl-<name>, so an operator who is
        neither gets EACCES; a bare `Permission denied` sends them to the file
        rather than to their own uid."""
        with mock.patch.object(cmd_rules, "inspect_policy_path",
                               return_value="/p/x.json"), \
             mock.patch.object(cmd_rules.Path, "read_text",
                               side_effect=PermissionError(13, "denied")):
            with self.assertRaises(RuntimeError) as caught:
                cmd_rules.load_document("wl", self._config())
        self.assertIn("Re-run as root", str(caught.exception))

    def test_the_rendered_case_names_the_workload_and_says_it_is_a_render(self):
        text = "\n".join(cmd_rules.render_all(policy(), "config", None, "myvm"))
        self.assertIn("has not started this boot", text)
        self.assertIn("myvm", text)

    def test_the_disk_case_points_at_drift_for_the_other_question(self):
        text = "\n".join(cmd_rules.render_host(
            policy(), KEYED, "a.example.com", "disk", "/p/x.json", "myvm"))
        self.assertIn("/p/x.json", text)
        self.assertIn("drift", text)


class CommandTest(unittest.TestCase):
    """The verb: refusal for a workload with no inspected egress, the three
    forms, and the JSON shape."""

    NET = {"egress": "filtered",
           "rule": [rule("POST", "api.example.com", "/v1/*", credential="tok"),
                    rule("*", "*.example.com", "*")],
           "credential": [{"name": "tok", "placeholder": "PH", "env": "TOK"}]}

    def _args(self, **kw):
        fields = {"workload": "wl", "host": None, "path": None,
                  "method": None, "json": False}
        fields.update(kw)
        return mock.Mock(**fields)

    def _run(self, args, config=None, uses_inspect=True):
        if config is None:
            config = {"vm": {"network": self.NET}}
        cfg = mock.Mock()
        cfg.config = config
        buf = io.StringIO()
        with mock.patch.object(cmd_rules, "load_config_or_exit",
                               return_value=cfg), \
             mock.patch.object(cmd_rules, "vm_uses_inspect",
                               return_value=uses_inspect), \
             mock.patch.object(cmd_rules, "inspect_policy_path",
                               return_value="/nonexistent/inspect.json"), \
             redirect_stdout(buf):
            code = cmd_rules.cmd_rules(args, mock.Mock())
        return code, buf.getvalue()

    def test_an_unfiltered_workload_is_refused_with_a_nonzero_code(self):
        """RETURNED nonzero: main() exits with what a handler returns, and a
        handler that prints a diagnostic and returns 0 reports success."""
        code, _ = self._run(self._args(), uses_inspect=False)
        self.assertEqual(code, 1)

    def test_each_form_runs_on_what_is_given(self):
        _, every = self._run(self._args())
        _, one = self._run(self._args(host="API.example.com"))
        _, req = self._run(self._args(host="api.example.com",
                                      path="/v1/m", method="post"))
        self.assertIn("most specific first", every)
        self.assertIn("request by request", one)
        self.assertIn("keyed with broker-wl-tok", req)

    def test_a_method_without_a_path_is_refused(self):
        """The host view is not per-method, so answering it would read as
        the decision for that method."""
        code, out = self._run(self._args(host="api.example.com",
                                         method="DELETE"))
        self.assertEqual(code, 1)
        self.assertEqual(out, "")

    def test_a_path_the_listener_cannot_read_exits_nonzero(self):
        code, _ = self._run(self._args(host="api.example.com", path="/a#b"))
        self.assertEqual(code, 1)

    def test_a_container_renders_through_the_CONTAINER_renderer(self):
        """A container whose rules need nothing decrypted is "splice" by the
        container ladder, where the VM renderer would say "inspect". Both
        documents load and both look right, so only this tells them apart."""
        config = {"container": {"image": "localhost/app:latest"},
                  "network": {"rule": [rule("*", "a.example.com", "*",
                                            "splice", reason="r")]}}
        code, out = self._run(self._args(json=True), config=config,
                              uses_inspect=False)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["tls"], "splice")

    def test_json_lists_every_rule_and_the_default(self):
        _, out = self._run(self._args(json=True))
        payload = json.loads(out)
        self.assertEqual(payload["origin"], "config")
        self.assertEqual([r["host"] for r in payload["rules"]],
                         ["api.example.com", "*.example.com"])
        self.assertEqual(payload["default"]["action"], "block")

    def test_json_for_a_host_carries_its_rules_and_credential(self):
        _, out = self._run(self._args(host="api.example.com", json=True))
        payload = json.loads(out)
        self.assertEqual(payload["credential"], "broker-wl-tok")
        self.assertIsNone(payload["sole"])
        self.assertEqual(len(payload["rules"]), 2)

    def test_json_for_a_request_carries_the_decision(self):
        _, out = self._run(self._args(host="api.example.com", path="/v1/m?q=1",
                                      method="POST", json=True))
        request = json.loads(out)["request"]
        self.assertEqual(request["path"], "/v1/m")
        self.assertEqual(request["action"], "allow")
        self.assertTrue(request["keyed"])
        self.assertEqual(request["rule"]["name"], "POST api.example.com /v1/*")


if __name__ == "__main__":
    unittest.main()
