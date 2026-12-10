"""`suggest` and `review`: the TOML an allow, a block or an edited draft
would add, through moatery's rule_writes and rule_draft; nothing written."""

import argparse
import contextlib
import io
import json
import os
import re
import tomllib
import unittest
from types import SimpleNamespace
from unittest import mock

import cmd_rule_writes
import edit_as_user

TOML = '''
[vm.network]
egress = "filtered"

[[vm.network.rule]]
method = "GET"
host = "api.example.com"
path = "*"
action = "allow"
reason = "the API, read only"

[[vm.network.rule]]
method = "*"
host = "keyed.example.com"
path = "*"
action = "allow"
credential = "token"
'''


def config(text=TOML):
    return SimpleNamespace(name="app", config=tomllib.loads(text),
                           is_vm=True)


def run(func, *, cfg=None, **kw):
    out = io.StringIO()
    with mock.patch.object(cmd_rule_writes, "load_config_or_exit",
                           return_value=cfg or config()), \
            contextlib.redirect_stdout(out):
        code = func(argparse.Namespace(workload="app", **kw), None)
    return code, out.getvalue()


def suggest(host, **kw):
    args = dict(host=host, method=[], path=[], block=False, status=None,
                credential=None, internal=False, reason=None, splice=False,
                json=False)
    args.update(kw)
    return run(cmd_rule_writes.cmd_suggest, **args)


def tables(text):
    """The tables the printed TOML adds, as the TOML would load them."""
    return tomllib.loads(text).get("vm", {}).get("network", {}).get(
        "rule", [])


class SuggestTest(unittest.TestCase):

    def test_an_allow_is_one_table_under_the_workload_s_section(self):
        code, out = suggest("new.example.com", method=["post"],
                            path=["/v1/*"])
        self.assertEqual(code, 0)
        self.assertIn("workloadctl edit app", out)
        self.assertEqual(tables(out), [
            {"method": "POST", "host": "new.example.com", "path": "/v1/*",
             "action": "allow"}])

    def test_a_rule_replaced_is_named_and_keeps_its_reason(self):
        code, out = suggest("api.example.com", method=["GET"], block=True,
                            status=404)
        self.assertEqual(code, 0)
        self.assertIn("#   GET api.example.com * allow", out)
        self.assertEqual(tables(out), [
            {"method": "GET", "host": "api.example.com", "path": "*",
             "action": "block", "status": 404,
             "reason": "the API, read only"}])

    def test_a_reason_given_is_on_the_table_added(self):
        code, out = suggest("new.example.com", method=["POST"],
                            reason="the form posts here")
        self.assertEqual(code, 0)
        self.assertEqual(tables(out), [
            {"method": "POST", "host": "new.example.com", "path": "*",
             "action": "allow", "reason": "the form posts here"}])

    def test_a_reason_given_wins_over_the_replaced_rule_s(self):
        """The reason asked for is the one the new rule is there for."""
        code, out = suggest("api.example.com", method=["GET"], block=True,
                            reason="read through the cache now")
        self.assertEqual(code, 0)
        self.assertEqual(tables(out)[0]["reason"],
                         "read through the cache now")

    def test_a_reason_is_on_every_table_added_and_in_the_json(self):
        """A path %2F reads differently is two rules; both carry it."""
        code, out = suggest("new.example.com", path=["/a%2Fb"],
                            reason="the one file", json=True)
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertGreater(len(payload["add"]), 1, payload)
        self.assertEqual({t["reason"] for t in payload["add"]},
                         {"the one file"})
        self.assertEqual({t["reason"] for t in tables(payload["toml"])},
                         {"the one file"})

    def test_a_splice_is_one_table_of_every_method_and_path(self):
        code, out = suggest("*.Cdn.example", splice=True,
                            reason="pins its own certificate")
        self.assertEqual(code, 0, out)
        self.assertEqual(tables(out), [
            {"method": "*", "host": "*.cdn.example", "path": "*",
             "action": "splice", "reason": "pins its own certificate"}])

    def test_a_splice_replaces_its_host_s_whole_host_rule(self):
        code, out = suggest("keyed.example.com", splice=True,
                            reason="its client pins", json=True)
        self.assertEqual(code, 0, out)
        payload = json.loads(out)
        self.assertEqual([t["action"] for t in payload["replaces"]],
                         ["allow"])
        self.assertEqual(payload["add"][0]["action"], "splice")

    def test_a_splice_with_internal_lists_the_host(self):
        code, out = suggest("nas.lan", splice=True, internal=True,
                            reason="a NAS with its own certificate")
        self.assertEqual(code, 0, out)
        self.assertEqual(tables(out)[0]["action"], "splice")
        self.assertIn("[[vm.network.internal]]", out)
        self.assertIn('host = "nas.lan"', out)

    def test_a_splice_over_rules_it_would_leave_unread_names_them(self):
        """Its whole-host rule aside, api.example.com's GET allow could
        never run beside a splice: the person deletes it first."""
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code, out = suggest("*.example.com", splice=True,
                                reason="no inspection")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("GET api.example.com *", err.getvalue())
        self.assertIn("keyed.example.com", err.getvalue())
        self.assertIn("workloadctl edit app", err.getvalue())

    def test_a_splice_takes_no_method_path_credential_or_block(self):
        for kw in ({"method": ["GET"]}, {"path": ["/a"]},
                   {"credential": "token"}, {"block": True},
                   {"status": 404}):
            with self.subTest(**kw):
                code, out = suggest("new.example.com", splice=True,
                                    reason="r", **kw)
                self.assertEqual((code, out), (1, ""))

    def test_a_splice_needs_a_reason(self):
        """validate refuses a splice without one."""
        code, out = suggest("new.example.com", splice=True)
        self.assertEqual((code, out), (1, ""))

    def test_a_blank_reason_is_refused(self):
        """validate refuses a reason that is not a sentence."""
        code, out = suggest("new.example.com", reason="  ")
        self.assertEqual(code, 1)
        self.assertEqual(out, "")

    def test_an_allow_already_there_adds_nothing(self):
        code, out = suggest("api.example.com", method=["GET"])
        self.assertEqual(code, 0)
        self.assertIn("nothing to add", out)

    def test_json_with_nothing_to_add_is_still_one_object(self):
        code, out = suggest("api.example.com", method=["GET"], json=True)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), {
            "workload": "app", "section": "vm.network", "add": [],
            "replaces": [], "internal": [], "toml": ""})

    def test_a_keyed_host_keeps_its_key_by_the_name_the_toml_gives_it(self):
        code, out = suggest("keyed.example.com", method=["GET"],
                            path=["/x"], credential="token")
        self.assertEqual(code, 0)
        self.assertEqual(tables(out)[0]["credential"], "token")

    def test_an_internal_host_gets_its_entry_with_a_reason_to_fill(self):
        code, out = suggest("git.lan.example", internal=True)
        self.assertEqual(code, 0)
        self.assertIn("[[vm.network.internal]]", out)
        self.assertIn('host = "git.lan.example"', out)

    def test_moatery_s_refusal_names_workloadctl_s_command(self):
        code, out = suggest("*.example.com")
        self.assertEqual(code, 1)

    def test_status_without_block_is_refused(self):
        code, out = suggest("a.example.com", status=404)
        self.assertEqual(code, 1)

    def test_json_carries_the_toml_text(self):
        code, out = suggest("new.example.com", json=True)
        payload = json.loads(out)
        self.assertEqual(payload["section"], "vm.network")
        self.assertEqual(tables(payload["toml"])[0]["host"],
                         "new.example.com")

    def test_a_workload_not_filtered_has_no_rules(self):
        code, out = suggest("a.example.com",
                            cfg=config('[vm.network]\negress = "open"\n'))
        self.assertEqual(code, 1)


RECORD = [
    {"method": "GET", "host": "api.example.com", "path": "/v1/a"},
    {"method": "POST", "host": "api.example.com", "path": "/v1/a"},
    {"method": "POST", "host": "api.example.com", "path": "/v1/a"},
    {"method": "GET", "host": "other.example.com", "path": "/"},
]


class RulesDraftTest(unittest.TestCase):

    def _review(self, edit, host=None, records=RECORD):
        seen = {}

        def editor(content, argv, **kw):
            seen["draft"] = content.decode()
            return 0, edit(content.decode()).encode()

        with mock.patch.object(cmd_rule_writes, "read_records",
                               return_value=(list(records), 0, [])), \
                mock.patch.object(cmd_rule_writes, "edit_copy", editor), \
                mock.patch.object(cmd_rule_writes, "_ask_again",
                                  return_value=False):
            code, out = run(cmd_review_func(), host=host, since=None)
        return code, out, seen.get("draft")

    def test_a_line_changed_in_the_draft_is_printed_as_toml(self):
        def allow_post(text):
            return re.sub(r"^block(\s+POST)", r"allow\1", text, count=1,
                          flags=re.M)

        code, out, draft = self._review(allow_post)
        self.assertEqual(code, 0, out)
        self.assertIn("# Add to", out, draft)
        self.assertIn("api.example.com", draft)
        added = tables(out[out.index("# Add to"):])
        self.assertEqual(len(added), 1)
        self.assertEqual(added[0]["method"], "POST")
        self.assertEqual(added[0]["action"], "allow")
        self.assertIn("allowed", out.split("# Add to")[0])

    def test_a_new_splice_comes_with_a_reason_to_fill_in(self):
        """validate refuses a splice without a reason, and the draft has
        nowhere to write one: the table says it is wanted, empty, so the
        TOML it is pasted into is refused until it is given."""
        def splice_other(text):
            return re.sub(r"^\S+(\s+)GET(\s+)other\.example\.com(\s+)/(\s)",
                          r"splice\1-\2other.example.com\3-\4", text,
                          count=1, flags=re.M)

        code, out, draft = self._review(splice_other)
        self.assertEqual(code, 0, out)
        toml = out[out.index("# Add to"):]
        self.assertEqual(tables(toml), [
            {"method": "*", "host": "other.example.com", "path": "*",
             "action": "splice", "reason": ""}])
        self.assertIn('reason = ""  # required', toml)

    def test_a_draft_left_as_it_was_adds_nothing(self):
        code, out, _ = self._review(lambda text: text)
        self.assertEqual(code, 0)
        self.assertIn("nothing to add", out)

    @unittest.skipIf(os.getuid() == 0, "needs a user sudo could have run for")
    def test_the_draft_s_editor_runs_as_the_sudo_user(self):
        seen = []

        def editor(argv, **kw):
            seen.append((argv[0], kw.get("user")))
            return mock.Mock(returncode=0)

        with mock.patch.dict(os.environ, {"SUDO_UID": str(os.getuid())}), \
                mock.patch.object(cmd_rule_writes, "read_records",
                                  return_value=(list(RECORD), 0, [])), \
                mock.patch.object(edit_as_user.subprocess, "run", editor), \
                mock.patch.object(cmd_rule_writes, "_ask_again",
                                  return_value=False):
            code, out = run(cmd_review_func(), host=None, since=None,
                            editor="myother")
        self.assertEqual(code, 0, out)
        self.assertEqual(seen, [("myother", os.getuid())])

    def test_an_empty_record_opens_no_editor(self):
        code, out, draft = self._review(lambda text: text, records=[])
        self.assertEqual(code, 0)
        self.assertIsNone(draft)
        self.assertIn("holds no request", out)

    def test_a_line_refused_is_named(self):
        code, out, _ = self._review(lambda text: text + "nonsense\n")
        self.assertEqual(code, 1)


def cmd_review_func():
    return cmd_rule_writes.cmd_review


if __name__ == "__main__":
    unittest.main()
