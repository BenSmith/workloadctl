"""Where workloadctl meets moatery, held from workloadctl's side.

The egress inspector, the credential broker and the DNS responder are
moatery's programs: workloadctl writes the policy document the inspector
reads, the static map the responder reads, and the units whose ExecStart=
hands each program its flags, reads the responder's status file, and
imports a published set of names. moatery's own suite holds its side of each of these (its
test_interface and test_closure); what can drift unseen is the half
written here, since a document key the reader ignores, a flag the program
does not take, or a name moatery does not publish all fail at a workload's
start or at import, long after the generator ran.

The programs are read from tests.MOATERY_LIBEXEC: the installed directory,
or a checkout's when MOATERY_CHECKOUT is set.
"""

import ast
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock
from pathlib import Path

from moatery.egress_record import DROP_REASONS
from moatery.inspect_policy import Policy, load_policy
from tests import MOATERY_CHECKOUT, MOATERY_LIBEXEC, REPO_ROOT, script_env

# moatery's interface document, "Imported names": what moatery keeps stable
# for workloadctl. Copied, not read, because an install without docs has no
# interface document to read; moatery's test_interface holds the list to
# its code.
PUBLISHED = {
    "moatery.broker_profiles": {
        "BROKER_DEFAULT_AUTH_FORMAT", "BROKER_DEFAULT_AUTH_HEADER"},
    "moatery.egress_ca": {
        "CA_DIR_NAME", "DENIAL_DIR_NAME", "LEAF_DIR_NAME", "ca_cert_path",
        "ca_dir", "ca_key_path", "ca_openssl_argv", "denial_dir",
        "leaf_dir"},
    "moatery.egress_mint": {"pem_fingerprint"},
    "moatery.egress_plane": {"CLEARTEXT", "PLANES", "TLS"},
    "moatery.egress_record": {
        "DROP_BLOCKED", "DROP_BROKER_UNREACHABLE", "DROP_MISDIRECTED",
        "DROP_MISDIRECTED_LISTED", "DROP_NOT_HTTP", "DROP_NOT_HTTP_POLICY",
        "DROP_READINGS_SPLIT", "DROP_REASONS", "LOG_ID_FIELD",
        "LOG_REQ_FIELD", "RECORD_DECISIONS", "RECORD_MODES"},
    "moatery.egress_status": {
        "BoundedCounts", "OTHER_KEY", "STATUS_TOP_N", "clear_status",
        "write_status"},
    "moatery.inspect_document": {
        "INSPECT_DIGEST_KEY", "RULE_ACTIONS", "Rule", "TLS_DEFAULT",
        "TLS_MODES", "host_matches", "hostname_control_character",
        "hostname_match", "inspect_policy_digest", "matching_rules",
        "normalise_path", "normalize_hostname", "parse_rule", "rule_host"},
    "moatery.inspect_explain": {"document", "report"},
    "moatery.inspect_policy": {"Policy", "policy_from_document"},
    "moatery.request_filter": {
        "REQUEST_FILTERS_DIGEST_KEY", "load_request_filters"},
    "moatery.rule_draft": {"LITERAL", "Wording", "draft", "groups",
                           "replay", "said", "written"},
    "moatery.rule_writes": {"RuleRefused", "allow", "block", "host_name",
                            "splice"},
    "moatery.sd_listen": {"NotSocketActivated",
                          "inherited_listening_sockets"},
}

INSPECT = MOATERY_LIBEXEC / "moat-inspect"
BROKER = MOATERY_LIBEXEC / "moat-broker"
RESOLVE = MOATERY_LIBEXEC / "moat-resolve"
MINT = MOATERY_LIBEXEC / "moat-mint-ca"

# moatery's interface document, "The responder's status file": the keys
# workloadctl may read from it. Copied for the reason PUBLISHED is.
RESOLVE_STATUS_PUBLISHED = frozenset({
    ("queries", "synthesised"), ("queries", "static"), ("queries", "nodata"),
    ("queries", "malformed"), ("unlisted",), ("unlisted_names",),
    ("written_at",)})
# moatery's interface document, "The inspector's status file". A path whose
# value is a map ({reason: count}) covers every key beneath it.
INSPECT_STATUS_PUBLISHED = frozenset({
    ("policy_digest",), ("request_filters_digest",),
    ("dispositions", "spliced"), ("dispositions", "terminated"),
    ("dispositions", "allowed"), ("dispositions", "blocked"),
    ("filtered", "passed"), ("filtered", "rewrote"),
    ("drop_reasons",), ("suspects",), ("per_host",), ("per_host_totals",),
    ("concurrency", "open"), ("concurrency", "refused"),
    ("internal_refusals_total",), ("caller_unresolved",), ("credentialed",),
    ("credential_unauthorized",), ("per_credential",),
    ("lists", "default"), ("lists", "rules"), ("lists", "credentials"),
    ("lists", "internal_addresses"), ("lists", "request_filters"), ("record_failures",), ("bumped",),
    ("ech", "seen"), ("ech", "alarm"),
    ("mint", "mints"), ("mint", "hits"), ("mint", "blocked_mints"),
    ("mint", "blocked_hits"), ("mint", "throttled"), ("mint", "failed"),
    ("mint", "working_set"), ("mint", "denials"), ("mint", "ca", "sha256"),
    ("mint", "ca", "not_after")})

# The inspector's flags the generator hands, exactly: one per value the
# inspector must be told and cannot derive. moat-inspect takes two more,
# --caller-uid and --netns-pid, for placements workloadctl does not use.
INSPECT_HANDED = frozenset({
    "--name",       # a label: the CA subject and the log lines
    "--policy",     # where the policy document is
    "--state-dir",  # where the CA and the leaf caches are
    "--status",     # where the counters go
    "--record",     # where the per-request record goes
    "--broker",     # what the uid became, and the broker's port
})
BROKER_REQUIRED = frozenset({"--name", "--listen", "--caller-uid", "--host"})
# The responder's, every one it takes but --address6, withheld because pasta
# and passt can copy the inspector's v6 address onto the workload itself
# (gen_egress.resolve_command).
RESOLVE_WITHHELD = frozenset({"--address6"})
RESOLVE_HANDED = frozenset({
    "--name",      # a label: the log lines
    "--address",   # the inspector's v4 address, every synthesised A
    "--policy",    # the inspector's document, read to count unlisted names
    "--static",    # the allow-by-name map
    "--status",    # where the counters go
})
# The CA mint's, every one it takes.
MINT_HANDED = frozenset({
    "--name",       # carried on the CA's subject
    "--state-dir",  # the inspector's --state-dir, where the CA goes
})
BROKER_HANDED = BROKER_REQUIRED | {
    "--placeholder", "--auth-header", "--auth-format"}

# Keys the document carries that the reader has no field for.
DOCUMENT_ONLY = frozenset()
# Reader fields no policy document carries: the digest is the status
# file's, the request filters come from their own document, the
# credentials are derived from the rules, and the internal addresses are
# what `internal_expected` resolved to at load.
READER_ONLY = frozenset({"digest", "request_filters", "credentials",
                         "internal_addresses"})

SHIPPED = ("lib", "bin", "libexec", "generators")


def _program_flags(path):
    """{flag: required} of every add_argument in a program's source."""
    flags = {}
    for node in ast.walk(ast.parse(path.read_text())):
        if (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "add_argument"
                and node.args and isinstance(node.args[0], ast.Constant)
                and str(node.args[0].value).startswith("--")):
            required = any(k.arg == "required"
                           and isinstance(k.value, ast.Constant)
                           and k.value.value is True for k in node.keywords)
            flags[node.args[0].value] = required
    return flags


def _shipped_sources():
    for top in SHIPPED:
        for path in sorted((Path(REPO_ROOT) / top).iterdir()):
            if not path.is_file():
                continue
            text = path.read_text(errors="replace")
            if path.suffix == ".py" or text.startswith("#!/usr/bin/python3") \
                    or text.startswith("#!/usr/bin/env python3"):
                yield path, text


class TestTheScannerSeesTheTree(unittest.TestCase):

    def test_the_programs_are_there(self):
        self.assertTrue(INSPECT.exists(), INSPECT)
        self.assertTrue(BROKER.exists(), BROKER)
        self.assertTrue(RESOLVE.exists(), RESOLVE)

    def test_the_flag_reader_finds_the_programs_flags(self):
        self.assertTrue(_program_flags(INSPECT)["--policy"])
        self.assertFalse(_program_flags(INSPECT)["--broker"])
        self.assertTrue(_program_flags(BROKER)["--listen"])
        self.assertFalse(_program_flags(RESOLVE)["--static"])

    def test_one_moatery_is_under_test(self):
        """This process, a child launched with script_env(), and the
        programs read from MOATERY_LIBEXEC are one moatery. With a checkout
        named on a host that also has moatery installed, a checkout behind
        site-packages splits them: the imports here are the installed
        release, the programs and the children the checkout."""
        import subprocess
        import sys

        import moatery
        here = Path(moatery.__file__).resolve()
        child = subprocess.run(
            [sys.executable, "-c", "import moatery; print(moatery.__file__)"],
            capture_output=True, text=True, check=True, env=script_env(),
            cwd="/")
        self.assertEqual(Path(child.stdout.strip()).resolve(), here)
        if MOATERY_CHECKOUT:
            self.assertEqual(here.parent.parent, Path(MOATERY_CHECKOUT))
            self.assertEqual(MOATERY_LIBEXEC, Path(MOATERY_CHECKOUT) / "libexec")

    def test_the_import_scan_finds_imports(self):
        found = [p for p, text in _shipped_sources()
                 if "from moatery.inspect_document import" in text]
        self.assertGreater(len(found), 5)


class TestWorkloadctlImportsOnlyWhatMoateryPublishes(unittest.TestCase):

    def test_every_name_imported_from_moatery_is_published(self):
        """A name moatery does not publish is one it may rename in any
        release, and the rename is an ImportError in workloadctl."""
        unpublished = []
        for path, text in _shipped_sources():
            for node in ast.walk(ast.parse(text)):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.split(".")[0] == "moatery":
                            unpublished.append((path.name, alias.name))
                if not isinstance(node, ast.ImportFrom) or not node.module:
                    continue
                if node.module == "moatery":
                    unpublished.extend(
                        (path.name, f"moatery.{a.name}") for a in node.names)
                elif node.module.startswith("moatery."):
                    for alias in node.names:
                        if alias.name not in PUBLISHED.get(node.module, ()):
                            unpublished.append(
                                (path.name, f"{node.module}.{alias.name}"))
        self.assertEqual(unpublished, [])

    def test_every_published_name_is_in_moatery(self):
        import importlib
        for module, names in PUBLISHED.items():
            mod = importlib.import_module(module)
            for name in sorted(names):
                with self.subTest(name=f"{module}.{name}"):
                    self.assertTrue(hasattr(mod, name))


class TestTheDocumentIsTheOneMoateryReads(unittest.TestCase):
    """Both renderers against moatery's reader, not against a literal:
    load_policy reads by key and ignores what it does not know, so a key
    written and never read loads clean and authorises nothing."""

    def _load(self, doc):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        path = os.path.join(d, "inspect.json")
        with open(path, "w") as f:
            json.dump(doc, f)
        return load_policy(path)

    NET = {
        "rule": [
            {"method": "POST", "host": "api.example.com", "path": "/v1/*",
             "action": "allow", "credential": "tok", "reason": "the API"},
            {"method": "*", "host": "nas.example.com", "path": "*",
             "action": "allow"},
            {"method": "*", "host": "sum.golang.org", "path": "*",
             "action": "splice"},
            {"method": "DELETE", "host": "*.example.com", "path": "*",
             "action": "block"}],
        "internal": [{"host": "nas.example.com", "reason": "nas"}],
        "credential": [{"name": "tok", "placeholder": "PH", "env": "TOK"}],
    }

    def test_every_key_written_is_a_key_read(self):
        from egress_policy import container_inspect_policy, vm_inspect_policy
        vm = vm_inspect_policy("web", self.NET)
        container = container_inspect_policy("web", self.NET)
        fields = set(Policy._fields) - READER_ONLY
        self.assertEqual(set(vm) | set(container), fields | DOCUMENT_ONLY)
        for doc in (vm, container):
            self.assertLessEqual(set(doc), fields | DOCUMENT_ONLY)
            for key in DOCUMENT_ONLY:
                self.assertEqual(doc[key], [])
            for key in READER_ONLY:
                self.assertNotIn(key, doc)

    def test_the_rules_arrive_in_the_order_written(self):
        from credential_entries import broker_credential
        from egress_policy import vm_inspect_policy
        policy = self._load(vm_inspect_policy("web", {**self.NET,
                                                      "tls": "inspect"}))
        self.assertEqual(policy.tls, "inspect")
        self.assertEqual(
            [(r.method, r.host, r.path, r.action, r.status, r.credential)
             for r in policy.rules],
            [("POST", "api.example.com", "/v1/*", "allow", None,
              broker_credential("web", "tok")[1]),
             ("*", "nas.example.com", "*", "allow", None, None),
             ("*", "sum.golang.org", "*", "splice", None, None),
             ("DELETE", "*.example.com", "*", "block", 403, None)])
        self.assertEqual(policy.internal_expected, ("nas.example.com",))

    def test_the_default_arrives(self):
        """Unwritten, it is a block: a document with no `default` is
        refused, so the renderer must never leave it out."""
        from egress_policy import vm_inspect_policy
        rule = self.NET["rule"][1]
        for net, action in (({"rule": [rule]}, "block"),
                            ({"rule": [rule], "default": {"action": "allow"}},
                             "allow")):
            with self.subTest(action):
                default = self._load(vm_inspect_policy("web", net)).default
                self.assertTrue(default.default)
                self.assertEqual(default.action, action)

    def test_a_container_is_spliced_exactly_where_the_loader_takes_splice(self):
        """container_effective_tls_mode reads, from the TOML, what moatery's
        loader accepts under tls "splice", so that a refusal is about the
        rules and not about a mode workloadctl chose. If the two part, a
        container is rendered spliced into a document the listener refuses,
        or terminated where nothing needed reading."""
        from container_network_config import container_effective_tls_mode
        from egress_policy import render_default, render_rules
        from moatery.inspect_policy import policy_from_document

        def r(action, method="*", path="*", host="b.example", **extra):
            return {"method": method, "host": host, "path": path,
                    "action": action, **extra}
        splice = r("splice", host="a.example", reason="no CA")
        for net in (
                {"rule": [splice]},
                {"rule": [splice, r("block")]},
                {"rule": [r("block", status=403)]},
                {"rule": [r("block", path="/x")]},
                {"rule": [r("block", method="GET")]},
                {"rule": [r("allow")]},
                {"rule": [splice], "default": {"action": "block"}},
                {"rule": [splice], "default": {"action": "block",
                                               "status": 403}},
                {"rule": [splice], "default": {"action": "allow"}},
                {"default": {"action": "block"}},
        ):
            with self.subTest(net=net):
                try:
                    policy_from_document({"tls": "splice",
                                          "default": render_default(net),
                                          "rules": render_rules(net)})
                    loads = True
                except ValueError:
                    loads = False
                self.assertEqual(container_effective_tls_mode(net) == "splice",
                                 loads)

    def test_the_internal_list_is_carried_under_its_new_name(self):
        """The rendered key is `internal_expected`, not `internal`.

        moatery renamed it because the list admits nothing -- it only
        attributes a failed private-address dial -- and the old name read
        like an allow-list. A non-empty legacy key now refuses the
        inspector's start, so a writer still emitting `internal` is not a
        cosmetic drift; it is a workload whose inspector will not run.
        """
        from egress_policy import container_inspect_policy, vm_inspect_policy
        for doc in (vm_inspect_policy("web", self.NET),
                    container_inspect_policy("web", self.NET)):
            self.assertEqual(doc["internal_expected"], ["nas.example.com"])
            self.assertNotIn("internal", doc)

    def test_a_key_left_out_of_a_rule_is_refused_not_widened(self):
        """A rule states method, host, path and action. A renderer that
        filled a missing one with `*` would allow more than was written;
        the loader refuses the rule instead."""
        from egress_policy import vm_inspect_policy
        doc = vm_inspect_policy("web", {"rule": [
            {"host": "a.example", "path": "*", "action": "allow"}]})
        self.assertNotIn("method", doc["rules"][0])
        with self.assertRaises(ValueError):
            self._load(doc)

    def test_a_key_moatery_does_not_take_is_refused(self):
        """moatery refuses a document key it does not take, so a key
        written here and not there stops every inspector at its start."""
        from egress_policy import vm_inspect_policy
        doc = vm_inspect_policy("web", self.NET)
        self.assertEqual(len(self._load(doc).rules), 4)
        with self.assertRaises(ValueError):
            self._load({**doc, "http2": []})


class TestTheInspectorNamesTheBrokersCredential(unittest.TestCase):
    """The credential a keyed rule names, as the inspector loads it, is the
    id after `=` in that host's `--host`: the inspector sends it as
    `Moat-Credential`, and the broker refuses any id but the one it holds
    for the host, so a mismatch is a 403 on a config `validate` passes."""

    RULES = [
        {"method": "POST", "host": "api.example.com", "path": "/v1/*",
         "action": "allow", "credential": "tok"},
        {"method": "GET", "host": "api.example.com", "path": "*",
         "action": "allow", "credential": "tok"},
        {"method": "*", "host": "other.example.com", "path": "*",
         "action": "allow", "credential": "key"},
    ]
    CREDENTIALS = [
        {"name": "tok", "placeholder": "p-tok", "env": "TOK"},
        {"name": "key", "placeholder": "p-key", "env": "KEY"},
    ]

    def _broker_hosts(self, cmd):
        return dict(cmd[i + 1].split("=", 1)
                    for i in range(len(cmd)) if cmd[i] == "--host")

    def test_both_substrates(self):
        from broker_config import container_broker_command, vm_broker_command
        from egress_policy import container_inspect_policy, vm_inspect_policy
        from moatery.inspect_policy import policy_from_document
        net = {"rule": self.RULES, "credential": self.CREDENTIALS}
        cases = {
            "vm": (vm_inspect_policy, vm_broker_command,
                   {"workload": {"name": "web"},
                    "vm": {"network": {"egress": "filtered", **net}}}),
            "container": (container_inspect_policy, container_broker_command,
                          {"workload": {"name": "web"},
                           "network": {"egress": "filtered", **net}}),
        }
        for substrate, (render, command, config) in cases.items():
            with self.subTest(substrate):
                section = (config["vm"]["network"] if substrate == "vm"
                           else config["network"])
                inspected = dict(policy_from_document(
                    render("web", section)).credentials)
                brokered = self._broker_hosts(command(config, 10004))
                self.assertEqual(set(inspected),
                                 {"api.example.com", "other.example.com"})
                self.assertEqual(inspected, brokered)


class TestTheGeneratorHandsMoateryItsFlags(unittest.TestCase):

    def test_the_inspector_is_handed_every_value(self):
        from egress_policy import (
            inspect_policy_path, inspect_record_path, inspect_status_path,
        )
        from gen_egress import inspect_listener_command
        from workload_addr import (
            BROKER_INSTANCE_PORT, INSPECT_LISTENER_BIN, broker_listen_address,
        )
        from workload_lib import workload_egress_dir
        cmd = inspect_listener_command("web", 10004)
        self.assertEqual(cmd[0], INSPECT_LISTENER_BIN)
        flags = {cmd[i]: cmd[i + 1] for i in range(1, len(cmd), 2)}
        self.assertEqual(flags, {
            "--name": "web",
            "--policy": inspect_policy_path("web"),
            "--state-dir": str(workload_egress_dir("web")),
            "--status": inspect_status_path("web"),
            "--record": str(inspect_record_path("web")),
            "--broker":
                f"{broker_listen_address(10004)}:{BROKER_INSTANCE_PORT}",
        })

    def test_the_inspector_takes_each_handed_flag_and_requires_no_other(self):
        """A flag it does not take is an argparse error at start; a
        required one not handed is a missing argument. Both fail the
        start, on the guest's first dial."""
        taken = _program_flags(INSPECT)
        self.assertLessEqual(INSPECT_HANDED, set(taken))
        required = {f for f, req in taken.items() if req}
        self.assertLessEqual(required, INSPECT_HANDED)

    def test_the_broker_is_handed_every_value(self):
        from broker_config import BROKER_BIN, broker_command
        from credential_entries import broker_credential
        from workload_addr import BROKER_INSTANCE_PORT, broker_listen_address

        from tests.test_broker import flags_of

        class Cred:
            def __init__(self, **kw):
                self.__dict__.update(
                    {"auth_header": None, "auth_format": None}, **kw)

        _path, cred_id = broker_credential("web", "tok")
        cmd = broker_command("web", 10004, [("api.x.test", "tok")],
                             [Cred(name="tok", placeholder="P")])
        self.assertEqual(cmd[0], BROKER_BIN)
        self.assertEqual(flags_of(cmd), {
            "--name": ["web"],
            "--listen":
                [f"{broker_listen_address(10004)}:{BROKER_INSTANCE_PORT}"],
            "--caller-uid": ["10004"],
            "--host": [f"api.x.test={cred_id}"],
            "--placeholder": [f"{cred_id}=P"],
        })
        cmd = broker_command("web", 10004, [("api.x.test", "tok")],
                             [Cred(name="tok", placeholder="P",
                                   auth_header="Authorization",
                                   auth_format="Bearer {secret}")])
        self.assertEqual(set(flags_of(cmd)), BROKER_HANDED)

    def test_the_broker_takes_each_handed_flag_and_requires_no_other(self):
        taken = _program_flags(BROKER)
        self.assertLessEqual(BROKER_HANDED, set(taken))
        required = {f for f, req in taken.items() if req}
        self.assertLessEqual(required, BROKER_REQUIRED)

    def test_the_responder_is_handed_every_value(self):
        from egress_policy import inspect_policy_path
        from gen_egress import resolve_command
        from nft_elements import resolve_status_path
        from egress_policy import resolve_static_path
        from workload_addr import RESOLVE_LISTENER_BIN, inspect_address
        cmd = resolve_command("web", 10004)
        self.assertEqual(cmd[0], RESOLVE_LISTENER_BIN)
        flags = {cmd[i]: cmd[i + 1] for i in range(1, len(cmd), 2)}
        self.assertEqual(flags, {
            "--name": "web",
            "--address": inspect_address(10004).v4,
            "--policy": inspect_policy_path("web"),
            "--static": resolve_static_path("web"),
            "--status": resolve_status_path("web"),
        })

    def test_the_responder_runs_with_the_user_site_off(self):
        """ExecStart= runs the program itself, so its shebang is the only
        thing keeping site.py from statting a site-packages dir under the
        workload's home, which wlresolve_t may not traverse
        (security/workload-resolve.cil). moatery 0.5.1 is the first whose
        shebang carries -s; the spec's floor is held to that."""
        shebang = RESOLVE.read_text().splitlines()[0]
        self.assertRegex(shebang, r"^#!\S*python3\S*(\s+-\w*s\w*)\b")

    def test_the_responder_takes_each_handed_flag_and_requires_no_other(self):
        taken = _program_flags(RESOLVE)
        self.assertEqual(set(taken), RESOLVE_HANDED | RESOLVE_WITHHELD)
        self.assertFalse(any(taken[f] for f in RESOLVE_WITHHELD), taken)


class TestTheResponderStatusIsReadByPublishedKeys(unittest.TestCase):

    def test_every_figure_read_is_a_published_key(self):
        """A key moatery does not publish is one it may rename, and a
        figure read from a missing key reads 0 -- a legal value, so the
        rename shows as a quiet responder."""
        from inspect_figures import FIGURES, NAMES
        read = {fig.path for fig in FIGURES
                if fig.group == NAMES and fig.derive is None}
        self.assertTrue(read)
        self.assertLessEqual(read, RESOLVE_STATUS_PUBLISHED)


class _Asked(dict):
    """A status document that records every path asked of it."""

    def __init__(self, data, asked, at=()):
        super().__init__(data)
        self._asked, self._at = asked, at

    def _wrap(self, key, value):
        path = self._at + (key,)
        self._asked.add(path)
        return _Asked(value, self._asked, path) if isinstance(value, dict) \
            else value

    def get(self, key, default=None):
        return self._wrap(key, super().get(key, default))

    def __getitem__(self, key):
        return self._wrap(key, super().__getitem__(key))


class TestTheInspectorStatusIsReadByPublishedKeys(unittest.TestCase):
    """Every path the figures and diagnose ask of the inspector's status
    file, recorded as they ask it, against the published list: a key moatery
    may rename reads as absent, and absent reads as 0 or as nothing found."""

    STATUS = {
        "policy_digest": "d", "dispositions": {
            "spliced": 1, "terminated": 1, "allowed": 1, "blocked": 4},
        "drop_reasons": dict.fromkeys(DROP_REASONS, 1),
        "per_host": {reason: {"a.example": 1} for reason in DROP_REASONS},
        "per_host_totals": dict.fromkeys(DROP_REASONS, 1),
        "concurrency": {"open": 1, "refused": 1},
        "internal_refusals_total": 1, "caller_unresolved": 1,
        "credentialed": 1, "credential_unauthorized": 1,
        "per_credential": {"tok": 1},
        "lists": {"rules": [], "credentials": {"a.example": "tok"},
                  "internal_addresses": {"nas.lan": ["192.168.0.5"]}},
        "record_failures": 1, "bumped": 1, "ech": {"seen": 1, "alarm": 1},
        "mint": {"mints": 1, "hits": 1, "blocked_mints": 1, "blocked_hits": 1,
                 "throttled": 1, "failed": 1, "working_set": 1,
                 "denials": 1},
    }

    def test_the_published_mint_keys_are_the_minters_own(self):
        """INSPECT_STATUS_PUBLISHED is a copy of moatery's interface document,
        which its RPM does not ship; the minter's snapshot is what the status
        file's `mint` holds, so a key moatery renames fails here and not as a
        figure that silently reads nothing."""
        from moatery.egress_mint import Minter
        state = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, state, ignore_errors=True)
        snapshot = Minter("seam", state).snapshot()
        copied = {k[1] for k in INSPECT_STATUS_PUBLISHED if k[0] == "mint"}
        self.assertEqual(copied - set(snapshot), set())

    def test_the_published_counter_keys_are_the_inspectors_own(self):
        """The rest of the copy, against the counters' snapshot and the two
        digest keys moatery names: the status file is that snapshot with
        `mint` and the digests added, so a key renamed there fails here."""
        from moatery.inspect_counters import Counters
        from moatery.inspect_document import INSPECT_DIGEST_KEY
        from moatery.request_filter import REQUEST_FILTERS_DIGEST_KEY
        snapshot = Counters().snapshot(open_now=0, refused=0)
        snapshot[INSPECT_DIGEST_KEY] = snapshot[REQUEST_FILTERS_DIGEST_KEY] = ""
        missing = []
        for path in INSPECT_STATUS_PUBLISHED:
            if path[0] == "mint":
                continue
            node = snapshot
            for key in path:
                if not isinstance(node, dict) or key not in node:
                    missing.append(path)
                    break
                node = node[key]
        self.assertEqual(missing, [])

    def test_every_path_read_is_a_published_key(self):
        import diagnose_inspect
        from diagnose_egress import pinned_addresses
        from inspect_figures import figures
        asked = set()
        status = _Asked(self.STATUS, asked)
        figures(status)
        pinned_addresses(status)
        for fragments in (
                diagnose_inspect._binding_fragments,
                diagnose_inspect._caller_identity_fragments,
                diagnose_inspect._readings_fragments,
                diagnose_inspect._not_http_fragments,
                diagnose_inspect._credential_usage_fragments,
                diagnose_inspect._ca_fragments):
            fragments(status)
        for path in (("dispositions", "allowed"), ("dispositions", "blocked"),
                     ("lists", "credentials"), ("lists", "internal_addresses")):
            self.assertIn(path, asked)
        unpublished = {p for p in asked
                       if not any(p[:len(k)] == k
                                  for k in INSPECT_STATUS_PUBLISHED)
                       and not any(k[:len(p)] == p
                                   for k in INSPECT_STATUS_PUBLISHED)}
        self.assertEqual(unpublished, set())


class TestTheCaMintIsHandedItsFlags(unittest.TestCase):
    """generate_egress_ca runs moat-mint-ca: a flag it does not take is
    a workload that cannot start, found at the first boot of a filtered
    one."""

    def _argv(self):
        """generate_egress_ca against a mint double that writes moatery's
        two files where it is told: the argv it ran, and the egress dir."""
        import ensure_common
        from moatery.egress_ca import ca_cert_path, ca_key_path
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        state = root / "state"
        state.mkdir()
        pw = type("pw", (), {"pw_uid": os.getuid(), "pw_gid": os.getgid()})
        ran = []

        def fake_run(argv, **kwargs):
            ran.append(argv)
            minted = argv[argv.index("--state-dir") + 1]
            ca_key_path(minted).parent.mkdir(parents=True)
            ca_key_path(minted).write_text("KEY")
            ca_cert_path(minted).write_text("CERT")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(ensure_common, "egress_anchor",
                               return_value=state), \
                mock.patch.object(ensure_common.os, "chown"), \
                mock.patch.object(ensure_common.subprocess, "run", fake_run):
            ensure_common.generate_egress_ca(pw, "web")
        self.assertEqual(len(ran), 1)
        return ran[0], state

    def test_the_command_is_the_program_and_its_two_flags(self):
        import ensure_common
        argv, state = self._argv()
        self.assertEqual(argv[0], ensure_common.CA_MINT_BIN)
        self.assertEqual(Path(argv[0]).name, MINT.name)
        self.assertEqual(Path(argv[0]).parent,
                         Path("/usr/libexec/moatery"))
        flags = {argv[i]: argv[i + 1] for i in range(1, len(argv), 2)}
        self.assertEqual(set(flags), {"--name", "--state-dir"})
        self.assertEqual(flags["--name"], "web")
        # Minted in a root-only directory beside ca/, not in the workload
        # user's ca/.
        self.assertEqual(Path(flags["--state-dir"]).parent, state)

    def test_the_ca_the_mint_writes_is_where_the_inspector_reads(self):
        """The CA the mint writes is the one the inspector signs with: it
        lands under moatery's names in the inspector's state dir."""
        from gen_egress import inspect_listener_command
        from moatery.egress_ca import ca_cert_path, ca_key_path
        argv, state = self._argv()
        with mock.patch("gen_egress.workload_egress_dir", return_value=state):
            cmd = inspect_listener_command("web", 10004)
        inspector_state = cmd[cmd.index("--state-dir") + 1]
        self.assertEqual(inspector_state, str(state))
        self.assertEqual(ca_key_path(inspector_state).read_text(), "KEY")
        self.assertEqual(ca_cert_path(inspector_state).read_text(), "CERT")

    def test_the_mint_takes_each_handed_flag_and_requires_it(self):
        taken = _program_flags(MINT)
        self.assertEqual(set(taken), MINT_HANDED)
        self.assertTrue(all(taken.values()), taken)


def _query(ident, name, qtype):
    labels = b"".join(bytes([len(part)]) + part.encode()
                      for part in name.split("."))
    return (struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0)
            + labels + b"\0" + struct.pack("!HH", qtype, 1))


def _addresses(reply):
    """The A/AAAA rdata of a reply to one of _query's questions."""
    ancount = struct.unpack("!H", reply[6:8])[0]
    offset = 12
    while reply[offset]:
        offset += reply[offset] + 1
    offset += 5
    out = []
    for _ in range(ancount):
        offset += 2    # a pointer back to the question
        rtype, _cls, _ttl, length = struct.unpack(
            "!HHIH", reply[offset:offset + 10])
        offset += 10
        rdata = reply[offset:offset + length]
        offset += length
        if rtype in (1, 28):
            out.append(str(ipaddress.ip_address(rdata)))
    return out


class TestTheResponderRunsOnWhatWorkloadctlWrites(unittest.TestCase):
    """moat-resolve started with the generator's command, on the
    inspector policy and static map workloadctl renders, and asked over a
    real socket. The rows above hold the flags and the keys one at a time;
    this is the only one that sees what the program makes of the files."""

    def test_static_synthesised_and_unlisted(self):
        from egress_policy import resolve_static, vm_inspect_policy_text
        from gen_egress import resolve_command
        from vm_network_config import VmAllowEntry
        from workload_addr import inspect_address

        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        paths = {flag: os.path.join(d, name) for flag, name in (
            ("--policy", "inspect.json"), ("--static", "static.json"),
            ("--status", "status.json"))}
        Path(paths["--policy"]).write_text(vm_inspect_policy_text("web", {
            "rule": [{"method": "*", "host": "listed.example", "path": "*",
                      "action": "allow"},
                     {"method": "GET", "host": "*.api.example", "path": "*",
                      "action": "allow"}]}))
        forge = VmAllowEntry(address=None, host="Git.Local", port=2222,
                             reason="forge")
        Path(paths["--static"]).write_text(json.dumps(resolve_static(
            [(forge, [ipaddress.IPv4Address("192.0.2.9")])])))
        _binary, *args = resolve_command("web", 10004)
        for i in range(0, len(args), 2):
            args[i + 1] = paths.get(args[i], args[i + 1])

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(sock.close)
        sock.bind(("127.0.0.1", 0))
        proc = subprocess.Popen(
            ["/bin/sh", "-c", 'LISTEN_PID=$$ LISTEN_FDS=1 exec "$@"', "sh",
             sys.executable, str(RESOLVE), *args],
            env=script_env(), pass_fds=(3,),
            preexec_fn=lambda: os.dup2(sock.fileno(), 3),
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.addCleanup(proc.stderr.close)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())

        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(client.close)
        client.settimeout(10)
        inspect = inspect_address(10004)
        asked = [("git.local", 1, ["192.0.2.9"]),
                 ("git.local", 28, []),
                 ("elsewhere.example", 1, [inspect.v4]),
                 ("elsewhere.example", 28, []),  # no --address6 handed
                 ("listed.example", 1, [inspect.v4]),
                 ("v1.api.example", 1, [inspect.v4]),
                 ("api.example", 1, [inspect.v4])]
        for ident, (name, qtype, want) in enumerate(asked, 1):
            client.sendto(_query(ident, name, qtype), sock.getsockname())
            try:
                reply = client.recv(512)
            except TimeoutError:
                proc.kill()
                self.fail(f"no answer for {name}: "
                          f"{proc.stderr.read().decode()}")
            self.assertEqual(struct.unpack("!H", reply[:2])[0], ident)
            self.assertEqual(_addresses(reply), want, (name, qtype))

        proc.send_signal(signal.SIGTERM)
        self.assertEqual(proc.wait(timeout=10), 0,
                         proc.stderr.read().decode())
        status = json.loads(Path(paths["--status"]).read_text())
        self.assertEqual(status["queries"]["static"], 2)
        # The four A answers; the AAAA had no address to synthesise.
        self.assertEqual(status["queries"]["synthesised"], 4)
        # A rule's name, a rule's wildcard and a static name are listed;
        # the wildcard's apex is not.
        self.assertEqual(status["unlisted"], 3)
        self.assertEqual(set(status["unlisted_names"]),
                         {"elsewhere.example", "api.example"})
        self.assertIn("written_at", status)



class TestTheBrokerSaysItIsReady(unittest.TestCase):
    """The broker's unit is Type=notify (gen_egress), so it is started only
    when moat-broker, run with the generator's command, sends READY=1.
    One that never sends it times out starting and takes the workload with
    it; one that sends it before binding lets the unit ordered after it
    reach a socket that is not there."""

    def test_ready_once_listening(self):
        from broker_config import broker_command
        from credential_entries import broker_credential

        class Cred:
            def __init__(self, **kw):
                self.__dict__.update(
                    {"auth_header": None, "auth_format": None}, **kw)

        uid = 10004 + os.getpid() % 1000
        _path, cred_id = broker_credential("web", "tok")
        _binary, *args = broker_command(
            "web", uid, [("api.x.test", "tok")],
            [Cred(name="tok", placeholder="P")])
        listen = args[args.index("--listen") + 1]
        host, port = listen.rsplit(":", 1)

        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        creds = Path(d, "creds")
        creds.mkdir()
        (creds / cred_id).write_text("secret")
        notify = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(notify.close)
        notify.bind(os.path.join(d, "notify"))
        notify.settimeout(10)

        env = dict(script_env(), NOTIFY_SOCKET=os.path.join(d, "notify"),
                   CREDENTIALS_DIRECTORY=str(creds))
        proc = subprocess.Popen(
            [sys.executable, str(BROKER), *args], env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.addCleanup(proc.stderr.close)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        try:
            message = notify.recv(64)
        except TimeoutError:
            proc.kill()
            self.fail(f"no READY=1: {proc.stderr.read().decode()}")
        self.assertEqual(message, b"READY=1")
        with socket.create_connection((host, int(port)), timeout=5):
            pass


class TestTheProgramsAreMoatery(unittest.TestCase):

    def test_the_units_name_moatery_programs(self):
        """The generated units run moatery's programs by the path its RPM
        installs them at, and the spec requires that RPM."""
        from broker_config import BROKER_BIN
        from workload_addr import (
            INSPECT_LISTENER_BIN, RESOLVE_LISTENER_BIN)
        self.assertEqual(INSPECT_LISTENER_BIN,
                         "/usr/libexec/moatery/moat-inspect")
        self.assertEqual(RESOLVE_LISTENER_BIN,
                         "/usr/libexec/moatery/moat-resolve")
        self.assertEqual(BROKER_BIN, "/usr/libexec/moatery/moat-broker")

    def test_the_spec_requires_a_moatery_with_everything_used_here(self):
        """0.3.0 is the first release whose moat-resolve takes --static;
        0.4.0 is the first whose policy document names internal_expected;
        0.5.0 is the first whose broker sends READY=1, which its Type=notify
        unit waits for; 0.6.0 is the first named moatery, the package the
        units' paths and lib/'s imports name. A lower floor installs against an older moatery, and
        the responder then fails its start on an unrecognised flag (at the
        guest's first query), the inspector refuses the rendered document (at
        its start), or the broker's start times out."""
        spec = (Path(REPO_ROOT) / "rpm" / "workloadctl.spec").read_text()
        minimum = re.search(
            r"(?m)^Requires:\s+moatery >= (\S+)$", spec).group(1)
        self.assertGreaterEqual(
            tuple(int(part) for part in minimum.split(".")), (0, 6, 0))


if __name__ == "__main__":
    unittest.main()
