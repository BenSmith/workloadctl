"""The egress keys both substrates share, and what each must satisfy.

`rule`, `default` and `default_reason`, `internal`, `tls_reason` and the
refused `http2` take the same keys under `[vm.network]` and `[network]`,
so they are checked once, here, with the section named in each message.

workloadctl checks what is its own: the tables' keys, the reasons, the
methods its inspector can see, that each rule's credential is declared
and each declared one named, and that each `internal` entry names a host
a rule may allow. The rest is moatery's loader's: the substrate's own
renderer writes the document and policy_from_document reads it, and its
refusal is the error. A few refusals the loader would make too are made
here first, where the message can name workloadctl's remedy: a splice of
every host, whose remedy is `tls = "splice"`.

Installed to /usr/libexec/workloadctl/rules_validate.py.
"""

import re

from config_parser import RuleEntry, rule_credential
from egress_policy import POLICY_METHODS, POLICY_METHODS_REFUSED
from moatery.egress_plane import CLEARTEXT, TLS
from moatery.inspect_document import TLS_MODES, host_matches, normalize_hostname
from moatery.inspect_policy import policy_from_document

RULE_TABLE_KEYS = RuleEntry._fields
INTERNAL_TABLE_KEYS = ("host", "reason")

# Parents anyone can register a label under, where a wildcard in a rule
# authorises a name the workload chooses. Warning-only, deliberately: the
# list cannot be exhaustive, and a stale copy shipped in an RPM that
# hard-fails a valid config is worse than a line of output.
REGISTRATION_DOMAIN_PARENTS = (
    "github.io", "gitlab.io", "pages.dev", "workers.dev", "netlify.app",
    "vercel.app", "herokuapp.com", "azurewebsites.net", "cloudfront.net",
    "web.app", "firebaseapp.com", "blogspot.com", "wordpress.com",
    "s3.amazonaws.com", "r2.dev", "ngrok.io", "trycloudflare.com",
)

# What getaddrinfo is asked for: an `internal` host is resolved when the
# workload starts, and its addresses are the only ones excepted.
HOST_NAME_RE = re.compile(r"^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$")


def _section(scalar: str) -> str:
    return scalar[1:-1]


def _is_sentence(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def entry_key_errors(table: str, item: dict, keys, *, scalar: str,
                     section_keys=()) -> list[str]:
    """An entry's keys it does not take. A section's key written below a
    `[[<section>.<table>]]` header lands in that entry, not in the
    section, and the message says so."""
    unknown = sorted(set(item) - set(keys))
    if not unknown:
        return []
    misplaced = [k for k in unknown if k in section_keys]
    hint = (f"; {', '.join(map(repr, misplaced))} belong in {scalar}, "
            f"above the first [[{_section(scalar)}.*]] table"
            if misplaced else "")
    return [f"[[{_section(scalar)}.{table}]] has "
            f"{', '.join(map(repr, unknown))}, which it does not take; its "
            f"keys are {', '.join(keys)}{hint}"]


def validate_internal(net: dict, *, scalar: str, allow_table: str,
                      section_keys=()) -> tuple[list[str], list[str]]:
    """Validate `[[<section>.internal]]`. Returns (hosts, errors).

    `hosts` holds the stripped host of every entry whose host is a name,
    in file order, for validate_rules to check against the rules.
    """
    key = f"{scalar}.internal"
    raw = net.get("internal", [])
    if not isinstance(raw, list):
        return [], [f"{key} must be an array of "
                    f"[[{_section(scalar)}.internal]] tables, got "
                    f"{type(raw).__name__}"]
    hosts: list[str] = []
    errors: list[str] = []
    for item in raw:
        if not isinstance(item, dict):
            errors.append(f"{key} entries are tables with `host` and "
                          f"`reason`, got {item!r}")
            continue
        errors.extend(entry_key_errors("internal", item, INTERNAL_TABLE_KEYS,
                                       scalar=scalar,
                                       section_keys=section_keys))
        if "host" not in item:
            errors.append(f"{key}: entry {item!r} has no `host`")
            continue
        problems = host_name_errors(item["host"], allow_table=allow_table)
        if problems:
            errors.extend(f"{key}: {p}" for p in problems)
            continue
        host = item["host"].strip()
        hosts.append(host)
        if not _is_sentence(item.get("reason")):
            errors.append(
                f"{key}: {host!r} has no `reason`; it is a bypass of the "
                f"internal-destination drop and carries one like "
                f"{allow_table} does")
    return hosts, errors


def host_name_errors(value, *, allow_table: str) -> list[str]:
    """Why one `internal` host is not a host name, unprefixed; [] if it is.

    A name and not a pattern: it is resolved when the workload starts, and
    the kernel's exemption and the inspector's pin hold the addresses it
    resolved to, which a pattern has none of.
    """
    if not isinstance(value, str):
        return [f"entries must be strings, got {value!r}"]
    text = value.strip()
    if not text:
        return ["entries must not be empty"]
    if "://" in text:
        return [f"{value!r} looks like a URL -- an entry names the host "
                f"only, so drop the scheme"]
    if "/" in text:
        return [f"{value!r} contains a path -- an entry names the host only"]
    if ":" in text:
        return [f"{value!r} contains a port -- the inspector reaches it on "
                f"{CLEARTEXT.guest_port} and {TLS.guest_port}; use "
                f"{allow_table} for other ports"]
    if any(c in text for c in "*?[]!"):
        return [f"{value!r} is a pattern: an entry is resolved when the "
                f"workload starts and excepts the addresses it resolved to, "
                f"which a pattern has none of. Write an entry for each host"]
    if not HOST_NAME_RE.match(text.removesuffix(".")):
        return [f"{value!r} is not a host name"]
    return []


def validate_rules(net: dict, *, scalar: str, document: dict, tls: str,
                   internal=(), credentials=(), credential_table: str,
                   section_keys=()):
    """Validate `rule` and `default`, and that each `internal` host is one
    a rule may allow. Returns (Policy or None, errors).

    `scalar` is the section, `[vm.network]` or `[network]`. `document` is
    the substrate's own renderer's, with credentials as written, so a
    refusal names the credential the operator wrote. `tls` and `internal`
    replace its keys with the values the caller has already checked, so
    an error the caller reported is not reported again by the loader. The
    Policy is None when the loader was not reached or refused the document.
    """
    table = f"[[{_section(scalar)}.rule]]"
    errors: list[str] = []
    raw = net.get("rule", [])
    if not isinstance(raw, list):
        return None, [f"{scalar}.rule must be an array of {table} tables, "
                      f"got {type(raw).__name__}"]
    shape_errors: list[str] = []
    named: set[str] = set()
    declared = {c.name for c in credentials}
    for i, item in enumerate(raw):
        if not isinstance(item, dict):
            shape_errors.append(f"{table} {i} is not a table: {item!r}")
            continue
        where = _named(item, i)
        shape_errors.extend(
            f"{table} {where}" + e.removeprefix(table)
            for e in entry_key_errors("rule", item, RULE_TABLE_KEYS,
                                      scalar=scalar,
                                      section_keys=section_keys))
        reason = item.get("reason")
        if "reason" in item and not _is_sentence(reason):
            shape_errors.append(
                f"{table} {where}: reason {reason!r} is not a sentence")
        elif item.get("action") == "splice" and "reason" not in item:
            shape_errors.append(
                f"{table} {where} is a splice with no `reason`: it exempts "
                f"the names it covers from inspection, and carries one as "
                f"[[{_section(scalar)}.allow]] does")
        if _every_host(item) and item.get("action") == "splice":
            shape_errors.append(
                f"{table} {where} splices host \"*\", every destination; "
                f"name the hosts to splice, or set {scalar}.tls = \"splice\" "
                f"with a tls_reason")
        if _every_request(item) and item.get("action") == "allow":
            shape_errors.append(
                f"{table} {where} allows every request to every host, which "
                f"is what {scalar}.default = {{action = \"allow\"}} says; "
                f"write that, with a default_reason")
        method = item.get("method")
        if isinstance(method, str) and method != "*":
            if method.upper() in POLICY_METHODS_REFUSED:
                shape_errors.append(
                    f"{table} {where}: the inspector never sees "
                    f"{method!r} -- {POLICY_METHODS_REFUSED[method.upper()]}")
            elif method.upper() not in POLICY_METHODS:
                # The loader takes any token, and a block naming a method
                # nobody sends blocks nothing.
                shape_errors.append(
                    f"{table} {where}: {method!r} is not a registered HTTP "
                    f"method, so the rule matches no request")
        credential = rule_credential(item.get("credential"))
        if credential is not None:
            named.add(credential)
            if credential not in declared:
                errors.append(
                    f"{table} {where} names credential {credential!r}, which "
                    f"no {credential_table} declares, so the host it is "
                    f"meant for is not brokered")
    for name in sorted(declared - named):
        errors.append(
            f"{credential_table} {name!r} is declared but no {table} names "
            f"it, so it is sealed and loaded for no request. Add "
            f"`credential = {name!r}` to the rules for its host, or drop "
            f"the block")
    if shape_errors:
        return None, shape_errors + errors

    doc = dict(document, tls=tls, internal_expected=list(internal))
    try:
        policy = policy_from_document(doc)
    except ValueError as exc:
        return None, errors + [_refusal(str(exc), scalar, table)]
    errors += _apex_left_open(policy, table, scalar)
    for host in internal:
        # A dead entry fails in the direction nobody notices until the host
        # is needed: the workload gets `403 <host> resolves to an internal
        # address` on the one destination the entry existed to permit.
        if not policy.may_allow(normalize_hostname(host)):
            errors.append(
                f"{scalar}.internal: {host!r} is allowed by no rule and not "
                f"by `default`, so the entry excepts a destination the "
                f"workload is refused before the exception is reached. Add "
                f"a rule allowing it, or drop this entry")
    return policy, errors


def _every_host(item) -> bool:
    host = item.get("host")
    return isinstance(host, str) and host.strip() == "*"


def _every_request(item) -> bool:
    return _every_host(item) and all(
        isinstance(item.get(k), str) and item[k].strip() == "*"
        for k in ("method", "path"))


def default_reason_errors(net: dict, scalar: str) -> list[str]:
    """`default_reason` beside an allowing `default`, and nowhere else.

    An allowing default reaches every host on 80 and 443 that no rule
    blocks, the widest opening a filtered workload can write, so it
    carries a reason as a whole-workload splice carries `tls_reason`.
    """
    default = net.get("default")
    allows = isinstance(default, dict) and default.get("action") == "allow"
    if allows and not _is_sentence(net.get("default_reason")):
        return [
            f"{scalar}.default allows every request on 80 and 443 that no "
            f"rule blocks, to any host, and has no `default_reason`. Add "
            f"default_reason = \"why this workload needs every host\" beside "
            f"it, or write rules for the hosts it needs and leave `default` "
            f"a block"]
    if "default_reason" in net and not allows:
        return [
            f"{scalar}.default_reason is set but {scalar}.default does not "
            f"allow -- the key records why a workload reaches every host, "
            f"and this one does not"]
    return []


def tls_reason_errors(net: dict, scalar: str, effective: str) -> list[str]:
    """`tls_reason` beside a written `tls = "splice"`, and nowhere else.

    A written splice is the widest bypass of inspection: every host the
    workload reaches, not a named one, and every narrower one carries a
    reason. A `tls` the section does not take is its own error, reported
    alone. `effective` is the mode in force, which the message names.
    """
    tls = net.get("tls")
    if isinstance(tls, str) and not tls.strip():
        tls = None
    if tls is not None and tls not in TLS_MODES:
        return []
    reason = net.get("tls_reason")
    if tls == "splice" and not _is_sentence(reason):
        return [
            f"{scalar}.tls = 'splice' has no `tls_reason` -- it splices "
            f"every host the workload reaches, not a named one, and every "
            f"narrower opening carries a written reason. Without one, "
            f"nothing in this file tells a workload spliced because it "
            f"cannot take the CA from one spliced because nobody tried. Add "
            f"tls_reason = \"why this workload cannot be terminated\" beside "
            f"it, or set tls = 'inspect' and splice only the hosts that need "
            f"it with [[{_section(scalar)}.rule]] tables of action = "
            f"'splice', the narrower hatch and the one to reach for first"]
    if reason is not None and tls != "splice":
        return [
            f"{scalar}.tls_reason is set but tls = 'splice' is not written "
            f"(this workload's tls is {effective!r}) -- the key records why a "
            f"whole workload was chosen to skip termination, and this one "
            f"was not, which sends a reviewer looking for an exposure that "
            f"is not there. Set tls = 'splice' if that was meant, or drop "
            f"tls_reason and give the reason on the splice rules"]
    return []


def http2_errors(net: dict, scalar: str) -> list[str]:
    """A `[[<section>.http2]]` array, refused by name: the table is not
    read, and one accepted without a word reads as h2 kept for the host."""
    if "http2" not in net:
        return []
    section = _section(scalar)
    return [
        f"[[{section}.http2]] is not accepted: the egress inspector relays "
        f"no HTTP/2, so a terminated host is offered http/1.1 alone. A host "
        f"that must keep h2 is spliced: write a [[{section}.rule]] with "
        f"action = 'splice' and the entry's reason, and it is not decrypted. "
        f"Drop the entry if the host takes HTTP/1.1."]


def _apex_left_open(policy, table: str, scalar: str) -> list[str]:
    """`*.d` never matches `d`, so under a `default` that allows, a block
    of `*.d` alone leaves `d` itself open."""
    if policy.default.action == "block":
        return []
    errors = []
    for r in policy.rules:
        apex = r.host[2:]
        if (r.action == "block" and r.host.startswith("*.")
                and not any(host_matches(o.host, apex)
                            for o in policy.rules)):
            errors.append(
                f"{table} {r.method} {r.host} {r.path} blocks the names "
                f"under {apex} but not {apex} itself, which {scalar}.default "
                f"allows; add a rule for host {apex!r}")
    return errors


def _named(item, i):
    """A rule table as the loader names it: its three fields, or its
    place."""
    fields = [item.get(k) for k in ("method", "host", "path")]
    if all(isinstance(f, str) for f in fields):
        return " ".join(fields)
    return str(i)


def _refusal(text: str, scalar: str, table: str) -> str:
    if text.startswith("'default'"):
        return scalar + ".default" + text.removeprefix("'default'")
    if "'default'" in text:
        return f"{scalar}.default: {text}"
    return f"{table} {text.removeprefix('rule ')}"


def _registration_domain_parent(pattern: str) -> str | None:
    """The registration-domain parent this pattern wildcards under, or None.

    Only a leading `*.` counts. `*.github.io` lets the WORKLOAD pick the label, so
    the rule authorises a name it never saw and the inspector's own
    upstream lookup carries it to a nameserver somebody else controls — which
    is both the exfiltration channel the responder's synthesis removes and the route by
    which an allowed name points inside the LAN. `pages.github.io` names one
    site and is fine.
    """
    if not pattern.startswith("*."):
        return None
    parent = pattern[2:]
    return parent if parent in REGISTRATION_DOMAIN_PARENTS else None


def registrable_wildcard_warnings(net: dict, scalar: str) -> list[str]:
    """A warning per allowing or splicing rule whose host wildcards under a
    registration domain, on either substrate. Never an error: the list
    cannot be exhaustive, and an RPM's stale copy must not refuse a valid
    config."""
    warnings = []
    entries = net.get("rule", [])
    if not isinstance(entries, list):
        return warnings
    for item in entries:
        if not isinstance(item, dict) or item.get("action") == "block":
            continue
        pattern = item.get("host")
        if not isinstance(pattern, str):
            continue
        parent = _registration_domain_parent(pattern.strip())
        if parent:
            warnings.append(
                f"{scalar}.rule pattern {pattern!r} wildcards under "
                f"{parent}, where anyone can register a label — the "
                f"workload picks the name, the pattern authorises it, and "
                f"the lookup reaches a nameserver somebody else controls. "
                f"Name the hosts you need instead, if you can.")
    return warnings
