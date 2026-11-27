"""
cmd_rules — what a workload's inspector policy document decides.

Three forms, by how much of a request is named:

  * `rules <workload>`: every rule, most specific first, then `default`.
  * `rules <workload> <host>`: the rules whose host matches the name, and
    the one rule that decides every request to it, where there is one.
  * `rules <workload> <host> <path> [--method M]`: the decision for that
    request, from `Policy.decide`, the listener's own.

The document is read through moatery's loader, so a document the listener
would refuse is refused here too.

WHAT IT REPORTS IS THE DOCUMENT, NOT THE PROCESS. The listener's loaded
document is `diagnose`'s business (`policy_digest` in the status file); the
difference between the document on disk and a re-render of the TOML is
`workloadctl drift`'s. This reads the file, says which file it read, and points
at those two rather than guessing at either.
"""

import argparse
import json
import os
from pathlib import Path

import cli_log
from cmd_validate import load_config_or_exit
from container_network_config import container_uses_inspect
from egress_policy import (
    container_inspect_policy,
    vm_inspect_policy,
    inspect_policy_path,
    vm_uses_inspect,
)
from moatery.inspect_document import (
    host_matches,
    normalise_path,
    normalize_hostname,
)
from moatery.inspect_policy import policy_from_document


def load_document(name: str, config) -> tuple:
    """(document, origin, path) for one workload, preferring what is on disk.

    "disk" is the document `workload-vm-inspect up` wrote at the last listener
    start: what the listener was given. "config" is rendered here from the TOML
    for a workload that has not started this boot, through its substrate's own
    renderer.

    Neither is "what the listener is enforcing right now": a listener started
    before an edit holds the previous document. That is the policy digest,
    which `diagnose` checks.
    """
    path = Path(inspect_policy_path(name))
    try:
        text = path.read_text()
    except FileNotFoundError:
        if container_uses_inspect(config.config):
            net = config.config.get("network") or {}
            return container_inspect_policy(name, net), "config", None
        net = (config.config.get("vm") or {}).get("network") or {}
        return vm_inspect_policy(name, net), "config", None
    except PermissionError:
        # Not a fall-back to the TOML render: that would answer a different
        # question than the one asked.
        raise RuntimeError(
            f"cannot read {path} as uid {os.geteuid()} — the policy document is "
            f"readable by root and the workload user only. Re-run as root."
        ) from None
    except OSError as exc:
        raise RuntimeError(f"could not read {path}: {exc}") from None
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{path} is not valid JSON: {exc}") from None
    if not isinstance(doc, dict):
        raise RuntimeError(f"{path} is not a policy document")
    return doc, "disk", str(path)


def load_policy(doc: dict, path):
    """The document as the listener reads it, or RuntimeError."""
    try:
        return policy_from_document(doc)
    except ValueError as exc:
        where = path or "the document rendered from the TOML"
        raise RuntimeError(
            f"{where} is one the listener refuses: {exc}") from None


def ranked(policy) -> list:
    """The rules most specific first, as the listener ranks them."""
    return sorted(policy.rules, key=lambda r: r.rank, reverse=True)


def rules_for_host(policy, host: str) -> list:
    """The rules whose host matches one name, most specific first."""
    return [r for r in ranked(policy) if host_matches(r.host, host)]


def request_path(path: str) -> str:
    """A path as `decide` takes it: normalised, without its query."""
    return normalise_path(path).partition("?")[0]


def _said(rule) -> str:
    """What a rule decides, in words."""
    out = rule.action
    if rule.status is not None:
        out += f" {rule.status}"
    if rule.credential is not None:
        out += f", keyed with {rule.credential}"
    return out


def _rule_lines(rules) -> list:
    """Rules as an aligned table: method, host, path, then what each does."""
    if not rules:
        return []
    mw = max(len(r.method) for r in rules)
    hw = max(len(r.host) for r in rules)
    pw = max(len(r.path) for r in rules)
    return [f"{r.method.ljust(mw)}  {r.host.ljust(hw)}  {r.path.ljust(pw)}  "
            f"{_said(r)}" for r in rules]


def _rule_json(rule) -> dict:
    return {"name": rule.name, "method": rule.method, "host": rule.host,
            "path": rule.path, "action": rule.action, "status": rule.status,
            "credential": rule.credential}


def _source_line(origin: str, path, name: str) -> str:
    if origin == "disk":
        return (f"document   {path}\n"
                f"           written at the last listener start; "
                f"`workloadctl drift` compares it against the TOML")
    return (f"document   none on disk — {name} has not started this boot.\n"
            f"           Rendered here from the TOML; this is what a start "
            f"would write.")


def _header(policy, origin, path, name) -> list:
    return [f"  {_source_line(origin, path, name)}".replace("\n", "\n  "),
            f"  tls        {policy.tls}"]


def render_all(policy, origin, path, name) -> list:
    """Every rule, most specific first, then `default`."""
    rules = ranked(policy)
    lines = [f"{name} — {len(rules)} rule{'' if len(rules) == 1 else 's'}, "
             f"most specific first"] + _header(policy, origin, path, name) + [""]
    lines += [f"  {line}" for line in _rule_lines(rules)]
    lines.append(f"  default    {_said(policy.default)}")
    return lines


def _credential_line(policy, host: str) -> list:
    credential = dict(policy.credentials).get(host)
    if credential is None:
        return []
    return [f"  broker     every allowed request goes through the credential "
            f"broker,\n             keyed only where a rule naming {credential} "
            f"decides it"]


def _internal_line(doc: dict, host: str) -> list:
    names = {normalize_hostname(str(h)) for h in doc.get("internal_expected") or []}
    if host not in names:
        return []
    return ["  internal   named by `internal` — excepts the inspector's upstream "
            "leg from the\n             internal drop. It authorises nothing."]


def render_host(policy, doc, host, origin, path, name) -> list:
    """The rules for one name, and the one that decides it, if one does."""
    rules = rules_for_host(policy, host)
    sole = policy.sole(host)
    lines = [host] + _header(policy, origin, path, name)
    if sole is not None:
        which = "default" if sole.default else sole.name
        lines.append(f"  decided    every request, by {which}: {_said(sole)}")
    else:
        lines.append("  decided    request by request, by the most specific "
                     "rule that matches it")
    lines += _credential_line(policy, host) + _internal_line(doc, host)
    lines.append("")
    lines += [f"  {line}" for line in _rule_lines(rules)]
    lines.append(f"  default    {_said(policy.default)}")
    return lines


def render_request(decision, method, host, req_path) -> list:
    """One request's decision."""
    lines = [f"{method} {host} {req_path}",
             f"  decision   {decision.action}"
             + (f" {decision.status}" if decision.status is not None else ""),
             f"  rule       {decision.rule.name}"]
    if decision.rule_split is not None:
        lines.append(f"  also       {decision.rule_split.name} decides another "
                     f"reading of it")
    if decision.reason:
        lines.append(f"  reason     {decision.reason}")
    if decision.credential is not None:
        if decision.keyed:
            lines.append(f"  broker     sent through the credential broker, "
                         f"keyed with {decision.credential}")
        else:
            lines.append(f"  broker     sent through the credential broker "
                         f"with no key: the deciding rule names no credential")
    lines.append("  (for a request without method-override headers)")
    return lines


def add_arguments(parser: argparse.ArgumentParser) -> None:
    """`rules`'s arguments. Which form runs turns on how many are given."""
    parser.add_argument("workload", help="Workload name")
    parser.add_argument("host", nargs="?", metavar="HOST",
                        help="A hostname to ask about. Omit to list every rule")
    parser.add_argument("path", nargs="?", metavar="PATH",
                        help="A request path, for the decision on one request")
    parser.add_argument("--method",
                        help="The request's method, with PATH (default GET)")
    parser.add_argument("--json", action="store_true",
                        help="Print the report as a JSON object")


def cmd_rules(args, manager):
    """Report the egress rules for one workload."""
    json_mode = bool(getattr(args, "json", False))
    workload = str(args.workload)
    config = load_config_or_exit(workload, json_mode=json_mode)

    if not (vm_uses_inspect(config.config)
            or container_uses_inspect(config.config)):
        cli_log.error(
            f"{workload} has no inspected egress, so there is no policy "
            "document. Egress filtering is a [network] trigger on a "
            "container, or [vm.network].egress = \"filtered\" on a VM "
            "without a bridge.")
        return 1

    try:
        doc, origin, path = load_document(workload, config)
        policy = load_policy(doc, path)
    except RuntimeError as exc:
        cli_log.error(str(exc))
        return 1

    host = getattr(args, "host", None)
    req = getattr(args, "path", None)
    method = str(getattr(args, "method", None) or "GET").upper()
    if host:
        host = normalize_hostname(host)
    if req is None and getattr(args, "method", None) is not None:
        cli_log.error("--method asks about one request, so it needs PATH")
        return 1
    decision = None
    if req is not None:
        try:
            req = request_path(req)
        except ValueError as exc:
            cli_log.error(f"{req!r} is not a request path the listener "
                          f"reads: {exc}")
            return 1
        decision = policy.decide(method, host, req)

    if json_mode:
        payload = {"workload": workload, "origin": origin, "path": path,
                   "tls": policy.tls, "default": _rule_json(policy.default)}
        if host:
            sole = policy.sole(host)
            payload["host"] = host
            payload["rules"] = [_rule_json(r) for r in rules_for_host(policy, host)]
            payload["sole"] = None if sole is None else _rule_json(sole)
            payload["credential"] = dict(policy.credentials).get(host)
        else:
            payload["rules"] = [_rule_json(r) for r in ranked(policy)]
        if decision is not None:
            payload["request"] = {
                "method": method, "path": req,
                "action": decision.action, "status": decision.status,
                "rule": _rule_json(decision.rule),
                "rule_split": (None if decision.rule_split is None
                               else _rule_json(decision.rule_split)),
                "reason": decision.reason,
                "credential": decision.credential,
                "keyed": decision.keyed,
            }
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0

    if decision is not None:
        lines = render_request(decision, method, host, req)
    elif host:
        lines = render_host(policy, doc, host, origin, path, workload)
    else:
        lines = render_all(policy, origin, path, workload)
    print("\n".join(lines))
    return 0
