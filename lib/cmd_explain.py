"""
cmd_explain — what a workload's inspector policy document decides, as
moathut's `explain` says it of a hut.

Two forms, by whether a host is named:

  * `explain <workload>`: every rule, most specific first, then `default`.
  * `explain <workload> <host> [<path>] [--method M] [--override M]`: what
    moatery's `inspect_explain` reports of the name, and of one request to
    it when a path, method or override is given.

Either form, with `--config`, asks of the TOML as it stands instead: the
document the next start would write, so an edit not yet applied can be
asked whether it allows a request.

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
from moatery.inspect_document import normalize_hostname
from moatery.inspect_explain import document as explain_document, report
from moatery.inspect_policy import policy_from_document
from rules_validate import HOST_NAME_RE


def render_document(name: str, config, broker_ids: bool = True) -> dict:
    """The document a start would write, rendered from the TOML through its
    substrate's own renderer; with `broker_ids` false, its credentials
    named as the TOML writes them."""
    if container_uses_inspect(config.config):
        net = config.config.get("network") or {}
        return container_inspect_policy(name, net, broker_ids=broker_ids)
    net = (config.config.get("vm") or {}).get("network") or {}
    return vm_inspect_policy(name, net, broker_ids=broker_ids)


def load_document(name: str, config, from_config: bool = False,
                  render: bool = True) -> tuple:
    """(document, origin, path) for one workload, preferring what is on disk
    unless `from_config` asks for the TOML. With `render` false (a TOML
    that inspects nothing), only what is on disk.

    "disk" is the document `workload-vm-inspect up` wrote at the last listener
    start: what the listener was given. "config" is rendered here from the TOML,
    for a workload that has not started this boot or when asked.

    Neither is "what the listener is enforcing right now": a listener started
    before an edit holds the previous document. That is the policy digest,
    which `diagnose` checks.
    """
    if from_config:
        return render_document(name, config), "config", None
    path = Path(inspect_policy_path(name))
    try:
        text = path.read_text()
    except FileNotFoundError:
        if not render:
            raise RuntimeError(f"{name} has no inspected egress, and no "
                               f"document at {path}") from None
        return render_document(name, config), "config", None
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


def _source_lines(origin: str, path, name: str, asked: bool = False) -> list:
    if origin == "disk":
        return [f"  document   {path}",
                "             written at the last listener start; "
                "`workloadctl drift` compares it against the TOML"]
    if asked:
        return [f"  document   rendered from {name}'s TOML as it stands "
                "(--config):",
                "             what the next start would write, not what the "
                "listener was given"]
    return [f"  document   none on disk — {name} has not started this boot.",
            "             Rendered here from the TOML; this is what a start "
            "would write."]


def render_all(policy, origin, path, name, asked=False) -> list:
    """Every rule, most specific first, then `default`."""
    rules = ranked(policy)
    lines = [f"{name} — {len(rules)} rule{'' if len(rules) == 1 else 's'}, "
             f"most specific first"]
    lines += _source_lines(origin, path, name, asked)
    lines += [f"  tls        {policy.tls}", ""]
    lines += [f"  {line}" for line in _rule_lines(rules)]
    lines.append(f"  default    {_said(policy.default)}")
    return lines


def render_host(policy, host, origin, path, name, request=None,
                asked=False) -> list:
    """Which document was read, then moatery's report on the name, and on
    `request` (report's method, path and overrides) where one is asked."""
    return ([name] + _source_lines(origin, path, name, asked) + [""]
            + report(policy, host, **(request or {})))


def _request_error(host, req_path, method, overrides):
    """Why the name or request cannot be asked about, or None. Each is
    written into one request head, so a line break would be a header."""
    if not HOST_NAME_RE.match(host):
        return (f"{host!r} is not a host name: explain is asked about one "
                f"name, which the rules' patterns are matched against")
    if req_path is not None and not req_path.startswith("/"):
        return f"{req_path!r} is a request's path, which begins with /"
    for what, value in (("path", req_path), ("--method", method),
                        *(("--override", m) for m in overrides)):
        if value is not None and any(c < " " or c == "\x7f" for c in value):
            return f"{what} {value!r} carries a control character"
    return None


def add_arguments(parser: argparse.ArgumentParser) -> None:
    """`explain`'s arguments. Which form runs turns on whether HOST is
    given."""
    parser.add_argument("workload", help="Workload name")
    parser.add_argument("host", nargs="?", metavar="HOST",
                        help="A hostname to ask about. Omit to list every rule")
    parser.add_argument("path", nargs="?", metavar="PATH",
                        help="A request path, for the decision on one request "
                             "(default / with --method or --override)")
    parser.add_argument("--method",
                        help="The request's method (default GET)")
    parser.add_argument("--override", action="append", default=[],
                        metavar="METHOD",
                        help="A method the request's method-override header "
                             "names; repeatable")
    parser.add_argument("--config", action="store_true",
                        help="Ask of the TOML as it stands, not the policy "
                             "the inspector was given at its last start")
    parser.add_argument("--json", action="store_true",
                        help="Print the report as a JSON object")


def cmd_explain(args, manager):
    """Report the egress rules for one workload."""
    json_mode = bool(getattr(args, "json", False))
    workload = str(args.workload)
    config = load_config_or_exit(workload, json_mode=json_mode)
    asked = bool(getattr(args, "config", False))

    # The TOML decides whether there is a document to render, not whether
    # there is one on disk: an edit not yet applied that drops the filter
    # leaves the listener on the document it was given.
    filtered = (vm_uses_inspect(config.config)
                or container_uses_inspect(config.config))
    if not filtered and (asked
                         or not Path(inspect_policy_path(workload)).exists()):
        cli_log.error(
            f"{workload} has no inspected egress, so there is no policy "
            "document. Egress filtering is a [network] trigger on a "
            "container, or [vm.network].egress = \"filtered\" on a VM "
            "without a bridge.")
        return 1

    host = getattr(args, "host", None)
    req = getattr(args, "path", None)
    method = getattr(args, "method", None)
    overrides = tuple(getattr(args, "override", None) or ())
    if not host and (method is not None or overrides):
        cli_log.error("--method and --override ask about one request, so "
                      "they need HOST")
        return 1
    if host:
        host = normalize_hostname(host)
        method = None if method is None else method.upper()
        refused = _request_error(host, req, method, overrides)
        if refused:
            cli_log.error(refused)
            return 1

    try:
        doc, origin, path = load_document(workload, config, asked,
                                          render=filtered)
        policy = load_policy(doc, path)
    except RuntimeError as exc:
        cli_log.error(str(exc))
        return 1
    if not filtered:
        cli_log.warn(
            f"{workload}'s TOML as it stands inspects no egress; this is the "
            "document its inspector was given at its last start this boot. "
            "Whether one still runs is `workloadctl diagnose`'s question.")

    request = {"method": method, "path": req, "overrides": overrides}
    if json_mode:
        payload = {"workload": workload, "origin": origin, "path": path,
                   "asked_config": asked, "tls": policy.tls,
                   "default": _rule_json(policy.default)}
        if host:
            payload["explain"] = explain_document(policy, host, **request)
        else:
            payload["rules"] = [_rule_json(r) for r in ranked(policy)]
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0

    if host:
        lines = render_host(policy, host, origin, path, workload, request,
                            asked)
    else:
        lines = render_all(policy, origin, path, workload, asked)
    print("\n".join(lines))
    return 0
