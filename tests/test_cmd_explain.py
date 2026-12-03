"""The `explain` report.

It reads the document through moatery's loader, lists the rules from `Policy`,
and hands a host to moatery's `inspect_explain`, so what is NOT tested here is
ranking, deciding, or the explainer's wording; moatery owns those. What is
tested is that the report asks moatery about what was asked, and says which
document it asked of.
"""

import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

import cmd_explain
from moatery.inspect_explain import document as explain_document, report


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
    return cmd_explain.load_policy(d, "/p/x.json")


class TheListOfRulesTest(unittest.TestCase):

    def test_most_specific_first_then_default(self):
        text = "\n".join(cmd_explain.render_all(policy(), "disk", "/p", "wl"))
        api = text.index("api.example.com")
        star = text.index("*.example.com")
        self.assertLess(api, star)
        self.assertLess(star, text.index("default"))

    def test_the_default_is_said(self):
        d = doc(rule("GET", "a.example.com", "*"), default={"action": "allow"})
        text = "\n".join(cmd_explain.render_all(policy(d), "disk", "/p", "wl"))
        self.assertIn("default    allow", text)


class OneHostTest(unittest.TestCase):
    """The host form is moatery's report, under the line saying which
    document it read."""

    def test_the_report_follows_the_document_line(self):
        lines = cmd_explain.render_host(policy(), "api.example.com", "disk",
                                      "/p/x.json", "wl")
        tail = report(policy(), "api.example.com")
        self.assertEqual(lines[-len(tail):], tail)
        self.assertIn("/p/x.json", "\n".join(lines[:-len(tail)]))

    def test_the_request_asked_is_the_request_reported(self):
        asked = {"method": "POST", "path": "/v1/m", "overrides": ("DELETE",)}
        lines = cmd_explain.render_host(policy(), "api.example.com", "disk",
                                      "/p/x.json", "wl", asked)
        tail = report(policy(), "api.example.com", **asked)
        self.assertEqual(lines[-len(tail):], tail)
        self.assertNotEqual(tail, report(policy(), "api.example.com"))


class TheListenersLoaderTest(unittest.TestCase):

    def test_a_document_the_listener_refuses_is_refused_here(self):
        bad = dict(KEYED, hosts=["a.example.com"])
        with self.assertRaises(RuntimeError) as caught:
            cmd_explain.load_policy(bad, "/p/x.json")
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
            with mock.patch.object(cmd_explain, "inspect_policy_path",
                                   return_value=str(path)):
                d, origin, got = cmd_explain.load_document("wl", self._config())
        self.assertEqual(origin, "disk")
        self.assertEqual(d["rules"][0]["host"], "ondisk.example.com")
        self.assertEqual(got, str(path))

    def test_a_missing_document_falls_back_to_the_toml(self):
        """A stopped VM has no document, and that is its ordinary state, not a
        fault -- `drift` makes the same distinction for the same reason."""
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "absent.json"
            with mock.patch.object(cmd_explain, "inspect_policy_path",
                                   return_value=str(path)):
                d, origin, got = cmd_explain.load_document("wl", self._config())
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
            with mock.patch.object(cmd_explain, "inspect_policy_path",
                                   return_value=str(path)):
                with self.assertRaises(RuntimeError) as caught:
                    cmd_explain.load_document("wl", self._config())
        self.assertIn("not valid JSON", str(caught.exception))

    def test_an_unreadable_document_names_the_remedy(self):
        """write_policy() writes 0640 root:_wl-<name>, so an operator who is
        neither gets EACCES; a bare `Permission denied` sends them to the file
        rather than to their own uid."""
        with mock.patch.object(cmd_explain, "inspect_policy_path",
                               return_value="/p/x.json"), \
             mock.patch.object(cmd_explain.Path, "read_text",
                               side_effect=PermissionError(13, "denied")):
            with self.assertRaises(RuntimeError) as caught:
                cmd_explain.load_document("wl", self._config())
        self.assertIn("Re-run as root", str(caught.exception))

    def test_config_asked_for_renders_the_toml_over_the_document_on_disk(self):
        """After an edit not yet applied, the document on disk is the old
        policy; the question "would my edit allow this" is the TOML's."""
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "inspect.json"
            path.write_text(json.dumps(doc(rule("*", "ondisk.example.com", "*"))))
            with mock.patch.object(cmd_explain, "inspect_policy_path",
                                   return_value=str(path)):
                d, origin, got = cmd_explain.load_document(
                    "wl", self._config(), from_config=True)
        self.assertEqual(origin, "config")
        self.assertIsNone(got)
        self.assertEqual([r["host"] for r in d["rules"]], ["a.example.com"])

    def test_the_asked_render_says_it_is_not_what_the_listener_was_given(self):
        """Asked for, a render is not "has not started this boot": the
        workload may be running on the other document."""
        text = "\n".join(cmd_explain.render_host(
            policy(), "a.example.com", "config", None, "myvm", asked=True))
        self.assertIn("--config", text)
        self.assertIn("not what the listener was given", text)
        self.assertNotIn("has not started this boot", text)

    def test_the_rendered_case_names_the_workload_and_says_it_is_a_render(self):
        text = "\n".join(cmd_explain.render_all(policy(), "config", None, "myvm"))
        self.assertIn("has not started this boot", text)
        self.assertIn("myvm", text)

    def test_the_disk_case_points_at_drift_for_the_other_question(self):
        text = "\n".join(cmd_explain.render_host(
            policy(), "a.example.com", "disk", "/p/x.json", "myvm"))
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
                  "method": None, "override": [], "config": False,
                  "json": False}
        fields.update(kw)
        return mock.Mock(**fields)

    def _run(self, args, config=None, uses_inspect=True,
             on_disk="/nonexistent/inspect.json"):
        if config is None:
            config = {"vm": {"network": self.NET}}
        cfg = mock.Mock()
        cfg.config = config
        buf = io.StringIO()
        with mock.patch.object(cmd_explain, "load_config_or_exit",
                               return_value=cfg), \
             mock.patch.object(cmd_explain, "vm_uses_inspect",
                               return_value=uses_inspect), \
             mock.patch.object(cmd_explain, "inspect_policy_path",
                               return_value=on_disk), \
             redirect_stdout(buf):
            code = cmd_explain.cmd_explain(args, mock.Mock())
        return code, buf.getvalue()

    def test_an_unfiltered_workload_is_refused_with_a_nonzero_code(self):
        """RETURNED nonzero: main() exits with what a handler returns, and a
        handler that prints a diagnostic and returns 0 reports success."""
        code, _ = self._run(self._args(), uses_inspect=False)
        self.assertEqual(code, 1)

    def test_each_form_runs_on_what_is_given(self):
        _, every = self._run(self._args())
        _, one = self._run(self._args(host="API.example.com"))
        self.assertIn("most specific first", every)
        self.assertTrue(one.startswith("wl\n"))
        self.assertIn("\napi.example.com\n", one)

    def _explain(self, **kw):
        code, out = self._run(self._args(json=True, **kw))
        self.assertEqual(code, 0)
        return json.loads(out)["explain"]

    def test_the_request_flags_reach_the_explainer(self):
        request = self._explain(host="api.example.com", path="/v1/m",
                                method="post", override=["DELETE"])["request"]
        self.assertEqual((request["method"], request["path"],
                          request["overrides"]), ("POST", "/v1/m", ["DELETE"]))

    def test_the_text_form_reports_the_request_asked(self):
        _, out = self._run(self._args(host="api.example.com", path="/v1/m",
                                      override=["DELETE"]))
        pol = cmd_explain.load_policy(
            cmd_explain.vm_inspect_policy("wl", self.NET), None)
        self.assertTrue(out.endswith("\n".join(report(
            pol, "api.example.com", path="/v1/m",
            overrides=("DELETE",))) + "\n"))

    def test_a_method_alone_asks_about_a_request(self):
        request = self._explain(host="api.example.com",
                                method="DELETE")["request"]
        self.assertEqual(request["method"], "DELETE")

    def test_a_request_flag_without_a_host_is_refused(self):
        for flags in ({"method": "POST"}, {"override": ["DELETE"]}):
            with self.subTest(flags=flags):
                code, out = self._run(self._args(**flags))
                self.assertEqual(code, 1)
                self.assertEqual(out, "")

    def test_what_cannot_be_one_request_head_is_refused(self):
        """Each is written into a request head the inspector's parser reads,
        where a line break is a header the operator did not ask about."""
        for kw in ({"host": "*.example.com"}, {"host": "a.example.com\r\nX: y"},
                   {"host": "a.example.com", "path": "v1/m"},
                   {"host": "a.example.com", "path": "/v1\r\nX: y"},
                   {"host": "a.example.com", "override": ["GET\r\nX: y"]}):
            with self.subTest(kw=kw):
                code, out = self._run(self._args(**kw))
                self.assertEqual(code, 1)
                self.assertEqual(out, "")

    def test_config_reaches_the_document_read(self):
        """--config is passed down as the question of which document; the
        JSON says it was the TOML's."""
        seen = []
        real = cmd_explain.load_document

        def spy(name, config, from_config=False, **kw):
            seen.append(from_config)
            return real(name, config, from_config, **kw)

        with mock.patch.object(cmd_explain, "load_document", side_effect=spy):
            code, out = self._run(self._args(host="api.example.com",
                                             config=True, json=True))
        self.assertEqual((code, seen), (0, [True]))
        self.assertEqual(json.loads(out)["origin"], "config")
        self.assertIs(json.loads(out)["asked_config"], True)

    def test_a_render_not_asked_for_says_so_in_json(self):
        """origin "config" is also a workload not started this boot;
        asked_config tells that from --config."""
        code, out = self._run(self._args(host="api.example.com", json=True))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["origin"], "config")
        self.assertIs(json.loads(out)["asked_config"], False)

    def test_a_toml_that_dropped_the_filter_still_has_its_document_read(self):
        """An edit not yet applied that removes the filter leaves the
        listener on the document it was given: that is still asked, with a
        warning, and --config, which asks of the TOML, is refused."""
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "inspect.json"
            path.write_text(json.dumps(doc(rule("*", "ondisk.example.com", "*"))))
            with mock.patch.object(cmd_explain.cli_log, "warn") as warned:
                code, out = self._run(self._args(json=True), uses_inspect=False,
                                      on_disk=str(path))
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["origin"], "disk")
            self.assertIn("inspects no egress", warned.call_args.args[0])
            code, out = self._run(self._args(config=True), uses_inspect=False,
                                  on_disk=str(path))
            self.assertEqual((code, out), (1, ""))

    def test_a_path_the_listener_cannot_read_is_reported_refused(self):
        request = self._explain(host="api.example.com", path="/a#b")["request"]
        self.assertIsNotNone(request["refused"])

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

    def test_json_for_a_host_is_the_explainers_document(self):
        _, out = self._run(self._args(host="api.example.com", json=True))
        payload = json.loads(out)
        self.assertEqual(payload["origin"], "config")
        self.assertEqual(payload["explain"], explain_document(
            cmd_explain.load_policy(cmd_explain.vm_inspect_policy("wl", self.NET),
                                  None), "api.example.com"))
        self.assertEqual(payload["explain"]["credential"]["id"],
                         "broker-wl-tok")


if __name__ == "__main__":
    unittest.main()
