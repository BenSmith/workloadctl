"""Validation of `[[rule]]` and `default`, on both substrates.

What moatery's loader refuses, validate refuses with the loader's text:
the document checked is the one rendered from the file, so a refusal here
is one the inspector would make at start. What workloadctl owns -- the
table's keys, `reason`, the methods its inspector sees, the credential
cross-references and `internal` -- it checks itself.
"""
import unittest

from container_validate import validate_container_network
from egress_policy import render_rules
from vm_validate import validate_vm_network, vm_network_warnings

CRED = {"name": "claude", "placeholder": "sk-placeholder",
        "env": "ANTHROPIC_API_KEY"}


def rule(**fields):
    return {"method": "*", "host": "pypi.org", "path": "*",
            "action": "allow", **fields}


class _Substrate:
    """Every case runs on both tables; each subclass names its own."""

    TABLE = SCALAR = None

    def errors(self, **net):
        raise NotImplementedError

    def assertRefused(self, net, text):
        errors = self.errors(**net)
        self.assertTrue(any(text in e for e in errors), errors)

    def assertClean(self, **net):
        self.assertEqual(self.errors(**net), [])

    # --- the loader's refusals, surfaced ---

    def test_two_credentials_for_one_host(self):
        self.assertRefused(dict(
            credential=[CRED, dict(CRED, name="other", env="OTHER_KEY")],
            rule=[rule(host="api.example.com", method="GET",
                       credential="claude"),
                  rule(host="api.example.com", method="POST",
                       credential="other")]),
            f"{self.TABLE} rules GET api.example.com * and POST "
            f"api.example.com * give api.example.com two credentials, "
            f"claude and other")

    def test_a_path_not_in_normalised_form(self):
        self.assertRefused(
            dict(rule=[rule(path="/v1/../v2")]),
            f"{self.TABLE} * pypi.org /v1/../v2: path '/v1/../v2' is "
            f"not in the form a request is matched in; it is written '/v2'")

    def test_a_rule_inside_a_splice(self):
        self.assertRefused(dict(rule=[
            rule(host="*.example.com", action="splice", reason="no CA"),
            rule(host="a.example.com", method="GET", path="/a")]),
            f"{self.TABLE} GET a.example.com /a is at or inside "
            f"splice * *.example.com *")

    def test_an_allow_under_tls_splice(self):
        self.assertRefused(
            dict(tls="splice", tls_reason="no CA", rule=[rule()]),
            f"{self.TABLE} * pypi.org *: under tls 'splice' nothing "
            f"is decrypted")

    def test_a_missing_field(self):
        self.assertRefused(
            dict(rule=[{"method": "*", "host": "a.example", "action": "allow"}]),
            f"{self.TABLE} 0 has no 'path'")

    def test_a_refusal_of_the_default_names_the_key(self):
        self.assertRefused(
            dict(rule=[rule()], default={"action": "splice"}),
            f"{self.SCALAR}.default is a splice")

    # --- workloadctl's own ---

    def test_a_rule_as_written_is_clean(self):
        self.assertClean(rule=[rule(method="get", reason="the index")])

    def test_the_old_schema_is_refused_as_an_unknown_key(self):
        for key, value in (("hosts", ["pypi.org"]),
                           ("policy", [{"host": "pypi.org"}]),
                           ("splice", [{"host": "pypi.org", "reason": "r"}])):
            with self.subTest(key=key):
                self.assertRefused(dict(rule=[rule()], **{key: value}),
                                   f"{self.SCALAR} has {key!r}, which it "
                                   f"does not take")

    def test_an_unknown_rule_key_lists_reason(self):
        self.assertRefused(dict(rule=[rule(reasn="x")]),
                           f"{self.TABLE} * pypi.org * has 'reasn', which it "
                           f"does not take; its keys are method, host, path, "
                           f"action, status, credential, reason")

    def test_a_splice_needs_a_reason(self):
        self.assertRefused(dict(rule=[rule(action="splice")]),
                           "is a splice with no `reason`")

    def test_a_splice_of_every_host_is_refused(self):
        # It would put the whole workload past inspection without the
        # tls_reason that `tls = "splice"` demands.
        self.assertRefused(
            dict(rule=[rule(host="*", action="splice", reason="no CA")]),
            'splices host "*", every destination')

    def test_a_wildcard_block_under_an_allowing_default_names_its_apex(self):
        # `*.d` never matches `d`: the apex would be allowed.
        self.assertRefused(
            dict(rule=[rule(host="*.tracker.example", action="block")],
                 default={"action": "allow"}),
            "but not tracker.example itself")
        self.assertClean(
            rule=[rule(host="*.tracker.example", action="block"),
                  rule(host="tracker.example", action="block")],
            default={"action": "allow"})
        self.assertClean(
            rule=[rule(host="*.tracker.example", action="block"),
                  rule(host="pypi.org")])

    def test_an_empty_reason_is_refused(self):
        self.assertRefused(dict(rule=[rule(reason=" ")]),
                           "reason ' ' is not a sentence")

    def test_a_method_the_inspector_never_sees(self):
        for method in ("CONNECT", "pri"):
            with self.subTest(method=method):
                self.assertRefused(dict(rule=[rule(method=method)]),
                                   f"the inspector never sees {method!r}")

    def test_a_misspelt_method_is_refused(self):
        # The loader takes any token; a block of one blocks nothing.
        self.assertRefused(dict(rule=[rule(method="GTE", action="block")]),
                           "'GTE' is not a registered HTTP method")

    def test_a_credential_no_block_declares(self):
        self.assertRefused(
            dict(rule=[rule(host="api.example.com", credential="nope")]),
            "names credential 'nope', which no")

    def test_a_credential_no_rule_names(self):
        self.assertRefused(dict(credential=[CRED], rule=[rule()]),
                           "'claude' is declared but no")

    def test_an_internal_entry_no_rule_allows(self):
        self.assertRefused(
            dict(rule=[rule()],
                 internal=[{"host": "nas.lan", "reason": "the NAS"}]),
            "'nas.lan' is allowed by no rule and not by `default`")

    def test_an_internal_entry_a_rule_allows(self):
        for internal, allowed in (("nas.lan", "nas.lan"),
                                  ("*.nas.lan", "a.nas.lan"),
                                  ("a.nas.lan", "*.nas.lan")):
            with self.subTest(internal=internal, allowed=allowed):
                self.assertClean(
                    rule=[rule(host=allowed)],
                    internal=[{"host": internal, "reason": "the NAS"}])

    def test_an_internal_entry_under_an_allowing_default(self):
        self.assertClean(default={"action": "allow"},
                         internal=[{"host": "nas.lan", "reason": "the NAS"}])


class TestVmRules(_Substrate, unittest.TestCase):
    TABLE, SCALAR = "[[vm.network.rule]]", "[vm.network]"

    def errors(self, **net):
        return validate_vm_network(net)

    def test_egress_open_refuses_rule_and_default(self):
        errors = self.errors(egress="open", rule=[rule()],
                             default={"action": "block"})
        for key in ("rule", "default"):
            self.assertIn(
                f"[vm.network].{key} has no effect with .egress = 'open'",
                "\n".join(errors))

    def test_a_filtered_vm_allowed_nothing_is_refused(self):
        self.assertRefused(dict(rule=[rule(action="block")]),
                           "so this VM could reach nothing at all")

    def test_a_registrable_suffix_wildcard_is_warned(self):
        warnings = vm_network_warnings(
            {"rule": [rule(host="*.github.io")]})
        self.assertIn("[vm.network].rule pattern '*.github.io'",
                      "\n".join(warnings))

    def test_a_block_under_a_registrable_suffix_is_not_warned(self):
        self.assertEqual(vm_network_warnings(
            {"rule": [rule(host="*.github.io", action="block")]}), [])


class TestContainerRules(_Substrate, unittest.TestCase):
    TABLE, SCALAR = "[[network.rule]]", "[network]"

    def errors(self, **net):
        net.setdefault("ca_delivery", "env")
        return validate_container_network(net)

    def test_ca_delivery_is_required_once_a_request_is_read(self):
        errors = validate_container_network({"rule": [rule()]})
        self.assertTrue(any("ca_delivery is required" in e for e in errors),
                        errors)

    def test_a_malformed_rule_key_is_no_trigger(self):
        # The runtime reads only rule tables, so neither does this.
        errors = validate_container_network({"rule": "oops", "tls": "inspect"})
        self.assertFalse(any("ca_delivery is required" in e for e in errors),
                         errors)

    def test_splices_alone_need_no_ca_delivery(self):
        self.assertEqual(validate_container_network(
            {"rule": [rule(action="splice", reason="no CA")]}), [])

    def test_a_scalar_below_an_entry_is_refused(self):
        # TOML puts a key written below [[network.allow]] in that entry, so
        # the [network] scalar it was meant to be would silently not apply.
        for table, entry in (
                ("allow", {"host": "db.example.com", "port": 5432,
                           "reason": "db"}),
                ("internal", {"host": "db.example.com", "reason": "db"})):
            with self.subTest(table=table):
                errors = validate_container_network({
                    "ca_delivery": "env", "rule": [rule()],
                    table: [dict(entry, default={"action": "allow"})]})
                self.assertTrue(any(
                    f"[[network.{table}]] has 'default'" in e
                    and "belong in [network]" in e for e in errors), errors)


class TestRenderedCredential(unittest.TestCase):

    def test_an_unmappable_credential_is_a_reported_error(self):
        # drift, doctor and rules render without validating first, and
        # report a RuntimeError; anything else is a traceback.
        with self.assertRaises(RuntimeError):
            render_rules({"rule": [rule(credential="my key")]},
                         broker_ids_for="wl")


if __name__ == "__main__":
    unittest.main()
