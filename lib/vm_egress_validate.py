"""The rules a `[vm.network]` egress declaration must satisfy.

Everything a filtered or inspected VM may say about its egress -- `rule`,
`default`, `internal`, `credential`, `allow` -- and every way those
declarations can contradict each other or the substrate. The entry point is
validate_egress, called from vm_validate.validate_vm_network once the shape
of the section itself has been checked. The rules themselves are
rules_validate's; nothing here renders a unit, an nft element or a policy
document.

Installed to /usr/libexec/workloadctl/vm_egress_validate.py.
"""

from broker_config import VmCredential
from config_parser import parse_rules, validate_host_pattern
from moatery.inspect_document import TLS_DEFAULT, TLS_MODES
from credential_entries import validate_credential_entries
from guest_ca import RESERVED_GUEST_ENV
from rules_validate import internal_is_reachable, validate_rules
from vm_defs import EGRESS_DEFAULT, EGRESS_MODES, TLS_UNBUILT
from vm_network_config import VmAllowEntry, parse_vm_allow


def _validate_host_reason_entries(entries, key: str, reason_clause: str):
    """Shape-check an array of [[vm.network.<key>]] `host`/`reason` tables.

    Returns (hosts, errors). `hosts` holds the stripped `host` of every entry
    whose host was well-formed, in file order, for the caller's own rule.
    """
    errors: list[str] = []
    hosts: list[str] = []
    if not isinstance(entries, list):
        errors.append(
            f"[vm.network].{key} must be an array of [[vm.network.{key}]] "
            f"tables, got {type(entries).__name__}")
        return hosts, errors
    for item in entries:
        if not isinstance(item, dict):
            errors.append(
                f"[vm.network].{key} entries are tables with `host` and "
                f"`reason`, got {item!r}")
            continue
        unknown = sorted(set(item) - {"host", "reason"})
        if unknown:
            errors.append(
                f"[vm.network].{key}: unknown key(s) {', '.join(unknown)}; an "
                f"entry carries `host` and `reason` only")
        if "host" not in item:
            errors.append(f"[vm.network].{key}: entry {item!r} has no `host`")
            continue
        host = item.get("host")
        problems = _validate_proxy_host(host)
        if problems:
            errors.extend(f"[vm.network].{key}: {p}" for p in problems)
            continue
        host = host.strip()
        hosts.append(host)
        if not isinstance(item.get("reason"), str) or not item["reason"].strip():
            errors.append(f"[vm.network].{key}: {host!r} has no `reason`; "
                          f"{reason_clause}")
    return hosts, errors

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
    #
    # Ordered so a bad mode is reported alone: `tls = "splic"` is a typo, and
    # a second error telling the operator to justify a mode they did not ask
    # for is noise on top of the one line they need.
    tls_reason = net.get("tls_reason")
    has_reason = isinstance(tls_reason, str) and bool(tls_reason.strip())
    if tls == "splice" and not has_reason:
        errors.append(
            "[vm.network].tls = 'splice' has no `tls_reason` — this is the "
            "widest bypass in this schema: it splices EVERY host the workload "
            "reaches, not a named one, and .allow, .internal and every splice "
            "rule carry a written reason. "
            "Without one, nothing in this file distinguishes a workload "
            "spliced because its guest cannot be re-seeded with the CA from "
            "one spliced because nobody tried. Add "
            "tls_reason = \"why this guest cannot be terminated\" beside it, "
            "or leave the workload on the default tls = 'inspect' and splice "
            "only the hosts that need it with [[vm.network.rule]] tables of "
            "action = 'splice', which is the narrower hatch and the one to "
            "reach for first.")
    elif tls_reason is not None and tls != "splice":
        # Not merely inert: the key asserts the workload is spliced whole, and
        # it is not, which sends a reviewer looking for an exposure that is
        # not there.
        effective = tls if tls is not None else TLS_DEFAULT
        errors.append(
            f"[vm.network].tls_reason is set but .tls is {effective!r} — the "
            f"key records why a WHOLE workload skips termination, and this "
            f"one does not skip it. Set tls = 'splice' if that was the "
            f"intent, or drop tls_reason and put the justification on the "
            f"splice rules, which carry `reason` per host.")

    internal_hosts, internal_errors = _validate_host_reason_entries(
        net.get("internal", []), "internal",
        "it is a bypass of the internal-destination drop and carries one "
        "like `allow` does")
    errors.extend(internal_errors)

    # The inspector relays no HTTP/2: every terminated connection is offered
    # http/1.1 alone. A host that needs h2 is spliced, and saying so is the
    # operator's decision, since a splice is never decrypted and a
    # terminated host is.
    if "http2" in net:
        errors.append(
            "[[vm.network.http2]] is not accepted: the egress inspector "
            "relays no HTTP/2, so a terminated host is offered http/1.1 "
            "alone. A host that must keep h2 is spliced: write a "
            "[[vm.network.rule]] with action = 'splice' and the entry's "
            "reason, and it is not decrypted. Drop the entry if the host "
            "takes HTTP/1.1.")

    credentials, credential_errors = _validate_credentials(net)
    errors.extend(credential_errors)

    policy, rule_errors = validate_rules(
        net, scalar="[vm.network]",
        tls=tls if tls in TLS_MODES else TLS_DEFAULT,
        credentials=credentials, credential_table="[[vm.network.credential]]")
    errors.extend(rule_errors)

    if policy is not None:
        for host in internal_hosts:
            # A dead entry here fails in the direction nobody notices until
            # the host is needed: the guest gets `403 <host> resolves to an
            # internal address` on the one destination the entry existed to
            # permit.
            if not internal_is_reachable(policy, host):
                errors.append(
                    f"[vm.network].internal: {host!r} is allowed by no rule "
                    f"and not by `default`, so the entry excepts a "
                    f"destination the guest is refused before the exception "
                    f"is reached. Add a rule allowing it, or drop this entry")

    # `internal` is accepted under tls = "splice": the internal-destination
    # check is on the inspector's upstream leg, which a spliced connection
    # still has.

    # `bridge` means a real LAN identity, and nothing of ours is in that
    # guest's data path — no host socket, so no uid to match on.
    if "bridge" in net:
        for key in ("egress", "allow", "tls", "tls_reason", "internal",
                    "rule", "default", "credential"):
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
    if egress != "filtered":
        for key in ("rule", "default", "tls", "tls_reason", "internal"):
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


# Hostname patterns are matched by fnmatch against the host ALONE — the name the
# inspector read out of a Host header or an SNI, which carries no scheme, no
# path and no port. So a pattern carrying any of those never matches anything: a
# silent hole in an allowlist, which is the failure worth catching at validate
# time rather than at 3am.
def _validate_proxy_host(pattern) -> list[str]:
    """Validate one [[vm.network.internal]] `host` pattern. Returns error strings.

    The VM half of validate_host_pattern: it exists to state the two sentences
    the VM schema owns. `egress = "open"` is one of them, and it is a key only
    this substrate has.
    """
    return validate_host_pattern(
        pattern,
        allow_key=".allow",
        star_remedy=("which is the same as egress = 'open' but harder to "
                     "notice — set egress = 'open' if that is meant"))
