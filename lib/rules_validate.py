"""The rules a `[[rule]]` array and its `default` must satisfy, on either
substrate.

workloadctl checks what is its own: the table's keys, `reason`, the
methods its inspector can see, and that each rule's credential is
declared and each declared one named. The rest is moatery's loader's: the
document is rendered and handed to policy_from_document, and its refusal
is the error. A few refusals the loader would make too are made here
first, where the message can name workloadctl's remedy: a splice of every
host, whose remedy is `tls = "splice"`.

Installed to /usr/libexec/workloadctl/rules_validate.py.
"""

from config_parser import RuleEntry, rule_credential
from egress_policy import (
    POLICY_METHODS,
    POLICY_METHODS_REFUSED,
    render_default,
    render_rules,
)
from moatery.inspect_document import host_matches, normalize_hostname
from moatery.inspect_policy import policy_from_document

RULE_TABLE_KEYS = RuleEntry._fields


def validate_rules(net: dict, *, scalar: str, tls: str, credentials=(),
                   credential_table: str):
    """Validate `rule` and `default`. Returns (Policy or None, errors).

    `scalar` is the section, `[vm.network]` or `[network]`. The Policy is
    None when the loader was not reached or refused the document.
    """
    table = f"[[{scalar[1:-1]}.rule]]"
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
        unknown = sorted(set(item) - set(RULE_TABLE_KEYS))
        if unknown:
            shape_errors.append(
                f"{table} {where} has {', '.join(map(repr, unknown))}, which "
                f"it does not take; its keys are "
                f"{', '.join(RULE_TABLE_KEYS)}")
        reason = item.get("reason")
        if "reason" in item and not (isinstance(reason, str)
                                     and reason.strip()):
            shape_errors.append(
                f"{table} {where}: reason {reason!r} is not a sentence")
        elif item.get("action") == "splice" and "reason" not in item:
            shape_errors.append(
                f"{table} {where} is a splice with no `reason`: it exempts "
                f"the names it covers from inspection, and carries one as "
                f"[[{scalar[1:-1]}.allow]] does")
        if item.get("action") == "splice" and item.get("host") == "*":
            shape_errors.append(
                f"{table} {where} splices host \"*\", every destination; "
                f"name the hosts to splice, or set {scalar}.tls = \"splice\" "
                f"with a tls_reason")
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

    doc = {"tls": tls, "default": render_default(net),
           "rules": render_rules(net)}
    try:
        policy = policy_from_document(doc)
    except ValueError as exc:
        return None, errors + [_refusal(str(exc), scalar, table)]
    return policy, errors + _apex_left_open(policy, table, scalar)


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


def internal_is_reachable(policy, host: str) -> bool:
    """Whether some request to an `internal` entry's host could be allowed.

    A name is Policy.may_allow's. A `*.` pattern is reachable when
    `default` allows, or when some allow or splice rule's host and the
    pattern match a name in common: a block more specific than that rule
    is not weighed, so this errs toward accepting.
    """
    host = normalize_hostname(host)
    if not host.startswith("*"):
        return policy.may_allow(host)
    if policy.default.action != "block":
        return True
    return any(r.action != "block"
               and (host_matches(host, r.host) or host_matches(r.host, host))
               for r in policy.rules)
