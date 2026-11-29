"""The rules a `[vm.network]` egress declaration must satisfy.

Everything a filtered or inspected VM may say about its egress -- `rule`,
`default`, `internal`, `credential`, `allow` -- and every way those
declarations can contradict each other or the substrate. The entry point is
validate_egress, called from vm_validate.validate_vm_network once the shape
of the section itself has been checked. The keys both substrates share
are rules_validate's, which reads the document vm_inspect_policy renders;
nothing here writes a unit, an nft element or a policy document.

Installed to /usr/libexec/workloadctl/vm_egress_validate.py.
"""

from broker_config import VmCredential
from config_parser import parse_rules
from egress_policy import vm_inspect_policy
from moatery.inspect_document import TLS_DEFAULT, TLS_MODES
from credential_entries import validate_credential_entries
from guest_ca import RESERVED_GUEST_ENV
from rules_validate import (
    default_reason_errors,
    http2_errors,
    tls_reason_errors,
    validate_internal,
    validate_rules,
)
from vm_defs import EGRESS_DEFAULT, EGRESS_MODES, TLS_UNBUILT
from vm_network_config import VM_NETWORK_KEYS, VmAllowEntry, parse_vm_allow


def _validate_credentials(net: dict) -> tuple[list[VmCredential], list[str]]:
    """Validate [[vm.network.credential]]. Returns (credentials, errors).

    The VM half of validate_credential_entries: it names the table this
    substrate spells the block under, the noun its messages use for the thing
    the placeholder is seeded into, and the variables workloadctl already puts
    there.
    """
    return validate_credential_entries(
        net, table="vm.network", noun="guest", credential_cls=VmCredential,
        reserved_env=RESERVED_GUEST_ENV)



def validate_egress(net: dict) -> list[str]:
    """Validate [vm.network]'s egress keys.

    `egress` defaults to "filtered" (ADR 006 §5.1): the usual argument for
    defaulting a new control off is protecting deployed workloads, and there
    are none — both VM bundles are templates. A secure default costs nothing
    now and is expensive to retrofit.

    `filtered` needs somewhere for the VM's traffic to go: an address
    allowlist, or a rule or `default` its inspector may allow by. Neither
    means a VM that can reach nothing at all, which is rejected. The failure
    is loud on purpose — silently treating an un-allowlisted VM as open is the
    misreported-confinement bug this whole layer exists to prevent.
    """
    errors: list[str] = []

    egress = net.get("egress", EGRESS_DEFAULT)
    if egress not in EGRESS_MODES:
        errors.append(
            f"[vm.network].egress must be one of "
            f"{', '.join(repr(m) for m in EGRESS_MODES)}, got {egress!r}")
        egress = EGRESS_DEFAULT

    allow = net.get("allow", [])
    allow_entries: list[VmAllowEntry] = []
    if not isinstance(allow, list):
        errors.append(
            f"[vm.network].allow must be an array of [[vm.network.allow]] "
            f"tables, got {type(allow).__name__}")
        allow = []
    else:
        for spec in allow:
            try:
                allow_entries.append(
                    parse_vm_allow(spec, filtered=egress == "filtered"))
            except ValueError as e:
                errors.append(f"[vm.network].allow: {e}")

    tls = net.get("tls")
    if tls is not None:
        if tls in TLS_UNBUILT:
            errors.append(
                f"[vm.network].tls = {tls!r} is not built yet — it lands in "
                f"{TLS_UNBUILT[tls]}. Accepting the word now would give "
                f"the connection one of the modes that IS built while the "
                f"config claimed the property of one that is not, which is the "
                f"misreported confinement this layer exists to prevent. Use "
                f"one of "
                f"{', '.join(repr(m) for m in TLS_MODES)} until then.")
        elif tls not in TLS_MODES:
            errors.append(
                f"[vm.network].tls must be one of "
                f"{', '.join(repr(m) for m in TLS_MODES)}, got {tls!r}")

    # ADR 008 decision 2: splicing is a named exemption carrying a written
    # reason, never a default and never implicit. A splice rule carries one;
    # so does the whole-workload hatch, which has no rule to hang it on.
    errors.extend(tls_reason_errors(
        net, "[vm.network]", tls if tls in TLS_MODES else TLS_DEFAULT))

    internal_hosts, internal_errors = validate_internal(
        net, scalar="[vm.network]", allow_table="[[vm.network.allow]]",
        section_keys=VM_NETWORK_KEYS)
    errors.extend(internal_errors)

    errors.extend(http2_errors(net, "[vm.network]"))

    credentials, credential_errors = _validate_credentials(net)
    errors.extend(credential_errors)

    policy, rule_errors = validate_rules(
        net, scalar="[vm.network]", document=vm_inspect_policy(None, net),
        tls=tls if tls in TLS_MODES else TLS_DEFAULT,
        internal=internal_hosts, credentials=credentials,
        credential_table="[[vm.network.credential]]",
        section_keys=VM_NETWORK_KEYS)
    errors.extend(rule_errors)

    # `internal` is accepted under tls = "splice": the internal-destination
    # check is on the inspector's upstream leg, which a spliced connection
    # still has.

    # `bridge` means a real LAN identity, and nothing of ours is in that
    # guest's data path — no host socket, so no uid to match on.
    if "bridge" in net:
        for key in ("egress", "allow", "tls", "tls_reason", "internal",
                    "rule", "default", "default_reason", "credential"):
            if key in net:
                errors.append(
                    f"[vm.network].{key} has no effect with .bridge set — a "
                    f"bridged VM sends from its own LAN address, not from a "
                    f"host socket owned by the workload user, so there is no "
                    f"uid for the filter to match")
        return errors

    rules = parse_rules(net)
    if (egress == "filtered" and policy is not None and not allow
            and not any(r.action != "block" for r in policy.rules)
            and policy.default.action == "block"):
        errors.append(
            "[vm.network].egress is 'filtered' (the default) but nothing is "
            "allowed: no .allow entry, no rule that allows or splices, and "
            "`default` blocks, so this VM could reach nothing at all. Write "
            "[[vm.network.rule]] tables for the hosts it needs (HTTP/HTTPS, "
            "via its own inspector), non-HTTP destinations as .allow entries "
            "('<addr>:<port>'), or set egress = 'open' to opt out of "
            "filtering.")

    # The redirect is what carries the guest's traffic to the inspector, and
    # it is armed only under 'filtered'. Under 'open' nothing is redirected:
    # the guest dials 443 and the packet leaves, so these keys would be read
    # by a process no connection ever reaches while the workload looked
    # configured. Refused rather than ignored: a key accepted and then not
    # applied is a config that reports a confinement it does not have.
    # `credential` is not in the list: a block no rule names is refused
    # already, and a rule naming one is refused here.
    if egress == "filtered":
        errors.extend(default_reason_errors(net, "[vm.network]"))
    else:
        for key in ("rule", "default", "default_reason", "tls", "tls_reason",
                    "internal"):
            if key in net:
                errors.append(
                    f"[vm.network].{key} has no effect with .egress = "
                    f"{egress!r} — nothing is redirected into the egress "
                    f"inspector, so there is no intercepted connection for it "
                    f"to describe. Set egress = 'filtered' to use it.")

    # Under a transparent redirect a guest that cannot resolve can only dial
    # literals, which reach the inspector with no name to match and are
    # dropped — so every name-based destination is unreachable while the
    # workload starts clean and reports healthy.
    #
    # An error only where the config itself contradicts it. A workload whose
    # destinations are all address-keyed `allow` elements needs no DNS, reaches
    # them through the filter chain without touching the inspector, and is
    # entitled to say so — that case is the warning in vm_network_warnings.
    if egress == "filtered" and net.get("resolver") == "none":
        named = []
        if rules:
            named.append(".rule")
        if internal_hosts:
            named.append(".internal")
        default = net.get("default")
        if isinstance(default, dict) and default.get("action") == "allow":
            named.append("an allow .default")
        if any(e.host for e in allow_entries):
            # An `allow` entry written by name is in the same position: its
            # answer comes from the static map the responder serves, and
            # "none" is what turns the responder off.
            named.append("an .allow entry written by name")
        if named:
            errors.append(
                f"[vm.network].resolver = 'none' with {', '.join(named)} set — "
                f"a guest that cannot resolve can only dial literals, which "
                f"reach the inspector with no name and are dropped, so every "
                f"host named there is unreachable. Drop resolver = 'none', or "
                f"drop the rules and reach the destinations as .allow "
                f"entries by address.")

    return errors
