"""
cmd_rule_writes — `suggest` and `review`: the [[network.rule]] tables an
allow, a block, a splice, or an edited draft of the egress record would
add, as moathut's `rule allow`, `rule block`, `rule splice` and `review`
write them into a hut's policy.

Both print TOML and write nothing: the TOML is the operator's, comments
and all, and `edit` is how it changes (a change to the rules alone is
applied at once). What the tables say is moatery's (rule_writes,
rule_draft), over the document the TOML renders as it stands, so a
suggestion is the rules moathut would write, and it loads.

A table that replaces a rule says which, and carries that rule's
`reason`, which the document does not hold. A splice added with no
reason is printed with an empty one to fill in, since validate refuses
a splice without.
"""

import argparse
import json
import sys

import cli_log
from cmd_explain import render_document
from cmd_validate import load_config_or_exit
from config_parser import parse_rules
from container_network_config import container_uses_inspect
from edit_as_user import EditRefused, edit_copy, editor_argv
from egress_policy import inspect_record_path, vm_uses_inspect
from egress_record_query import EgressUsage, parse_when, read_records
from moatery.inspect_document import host_matches, parse_rule, rule_host
from moatery.inspect_policy import policy_from_document
from moatery.rule_draft import (Wording, draft, groups, replay, said,
                                written)
from moatery.rule_writes import RuleRefused, allow, block, host_name, splice


def wording(name: str) -> Wording:
    return Wording(
        edit_policy=f"workloadctl edit {name}",
        write_rule=f"workloadctl suggest {name}",
        keyed_rule=f"workloadctl suggest {name} HOST --credential ID",
        one_host=f"workloadctl review {name} HOST")


def _section(config) -> tuple[str, dict]:
    """(the TOML table the rules are in, that table)."""
    if config.is_vm:
        return "vm.network", (config.config.get("vm") or {}).get(
            "network") or {}
    return "network", config.config.get("network") or {}


def _document(name: str, config) -> dict:
    """The document the TOML renders as it stands, its credentials named
    as written: a suggestion is read against the TOML, not the broker."""
    return render_document(name, config, broker_ids=False)


def _key(table):
    try:
        return parse_rule(table)[:3]
    except ValueError:
        return None


def changes(config, before: dict, after: dict) -> dict:
    """What `after` adds to `before`'s rules, as the TOML would say it:
    {"section", "add": [table], "replaces": [table], "internal": [host]}.
    A table added for a rule already there replaces it, and carries its
    `reason`."""
    section, net = _section(config)
    reasons = {}
    for entry in parse_rules(net):
        key = _key({k: v for k, v in entry._asdict().items()
                    if k != "reason" and v is not None})
        if key is not None and entry.reason:
            reasons[key] = entry.reason
    held = {_key(t): t for t in before.get("rules") or []}
    add, replaces = [], []
    for table in after.get("rules") or []:
        key = _key(table)
        if held.get(key) == table:
            continue
        table = dict(table)
        if key in held:
            replaces.append(held[key])
            if key in reasons:
                table["reason"] = reasons[key]
        add.append(table)
    internal = [h for h in after.get("internal_expected") or []
                if h not in (before.get("internal_expected") or [])]
    return {"section": section, "add": add, "replaces": replaces,
            "internal": internal}


def _value(value) -> str:
    return str(value) if isinstance(value, int) else json.dumps(value)


def _words(table) -> str:
    return (f"{table.get('method')} {table.get('host')} {table.get('path')} "
            f"{table.get('action')}"
            + (f" {table['status']}" if table.get("status") else ""))


def toml_text(name: str, found: dict) -> str:
    """The tables to add, with what each replaces, as text to paste."""
    section = found["section"]
    lines = [f"# Add to {name}'s TOML with: workloadctl edit {name}"]
    if found["replaces"]:
        lines.append("# Delete the rules these replace:")
        lines += [f"#   {_words(t)}" for t in found["replaces"]]
    for table in found["add"]:
        lines += ["", f"[[{section}.rule]]"]
        lines += [f"{k} = {_value(table[k])}"
                  for k in ("method", "host", "path", "action", "status",
                            "credential", "reason") if k in table]
        if table.get("action") == "splice" and "reason" not in table:
            lines.append('reason = ""  # required: why it is not inspected')
    for host in found["internal"]:
        lines += ["", f"[[{section}.internal]]", f"host = {_value(host)}",
                  'reason = ""  # required: why it is in your network']
    return "\n".join(lines) + "\n"


def _filtered(config) -> bool:
    return (vm_uses_inspect(config.config)
            or container_uses_inspect(config.config))


def _not_filtered(name: str) -> int:
    cli_log.error(
        f"{name} has no inspected egress, so it has no rules. Egress "
        "filtering is a [network] trigger on a container, or "
        "[vm.network].egress = \"filtered\" on a VM without a bridge.")
    return 1


def _print(name: str, found: dict, json_mode: bool, replayed=None) -> None:
    if json_mode:
        payload = {"workload": name, **found, "toml": toml_text(name, found)}
        if replayed is not None:
            payload["replay"] = [
                {"n": n, "method": m, "where": w, "before": b, "after": a}
                for n, m, w, b, a in replayed]
        print(json.dumps(payload, indent=2))
        return
    if replayed is not None:
        print("\n".join(said(replayed)))
        print()
    print(toml_text(name, found), end="")


# ---------------------------------------------------------------------------
# suggest
# ---------------------------------------------------------------------------

def add_suggest_arguments(parser: argparse.ArgumentParser) -> None:
    """moathut's `rule allow`, `rule block` and `rule splice` flags, with
    --block and --splice for the action."""
    parser.add_argument("workload", help="Workload name")
    parser.add_argument("host", metavar="HOST",
                        help="The host: a name, or for --block or --splice "
                             "a *.SUFFIX pattern")
    parser.add_argument("--method", action="append", default=[],
                        help="a method; repeatable. Every method if none")
    parser.add_argument("--path", action="append", default=[],
                        metavar="PATH",
                        help="a path, or a prefix ending /*, which matches it "
                             "and everything under it; repeatable. Every "
                             "path if none")
    parser.add_argument("--block", action="store_true",
                        help="block it, rather than allow it")
    parser.add_argument("--splice", action="store_true",
                        help="splice it, rather than allow it: every method "
                             "and path, relayed undecrypted; needs --reason")
    parser.add_argument("--status", type=int,
                        help="with --block, what a blocked request is "
                             "answered: 403 if not given")
    parser.add_argument("--credential", metavar="NAME",
                        help="key the allow with this [[network.credential]]")
    parser.add_argument("--internal", action="store_true",
                        help="the host resolves into your network: an "
                             "[[network.internal]] entry too")
    parser.add_argument("--reason", metavar="TEXT",
                        help="the rule's reason, on each table added; a "
                             "table replacing a rule keeps that rule's if "
                             "none is given")
    parser.add_argument("--json", action="store_true",
                        help="Print the suggestion as a JSON object")


def cmd_suggest(args, manager):
    """The TOML that allows, blocks or splices a host, as moathut would
    write it."""
    json_mode = bool(args.json)
    name = str(args.workload)
    config = load_config_or_exit(name, json_mode=json_mode)
    if not _filtered(config):
        return _not_filtered(name)
    if not args.block and args.status is not None:
        cli_log.error("--status is a block's answer: it needs --block")
        return 1
    if args.block and (args.credential or args.internal):
        cli_log.error("--credential and --internal are an allow's: a block "
                      "sends nothing anywhere")
        return 1
    reason = getattr(args, "reason", None)
    if reason is not None and not reason.strip():
        cli_log.error("--reason is a sentence: why the rule is there")
        return 1
    spliced = getattr(args, "splice", False)
    if spliced:
        if args.block:
            cli_log.error("--block or --splice: a rule has one action")
            return 1
        if args.method or args.path or args.credential:
            cli_log.error("a splice is of every method and path, and "
                          "nothing is decrypted to key: no --method, "
                          "--path or --credential")
            return 1
        if reason is None:
            cli_log.error("a splice needs --reason: it exempts the names "
                          "it covers from inspection, and validate refuses "
                          "one without")
            return 1
    before = _document(name, config)
    try:
        policy = policy_from_document(before)
    except ValueError as exc:
        cli_log.error(f"{name}'s rules do not load as they stand: {exc}; "
                      f"workloadctl validate {name}")
        return 1
    edit = f"workloadctl edit {name}"
    try:
        if spliced:
            after = splice(before, policy, args.host, args.internal,
                           edit_policy=edit)
        elif args.block:
            after = block(before, policy, args.host, args.method, args.path,
                          args.status)
        else:
            host = host_name(args.host, edit_policy=edit)
            after = allow(before, policy, host, args.method, args.path,
                          args.credential, args.internal, edit_policy=edit)
    except RuleRefused as exc:
        cli_log.error(str(exc))
        return 1
    if after is None:
        if json_mode:
            section, _ = _section(config)
            print(json.dumps({"workload": name, "section": section, "add": [],
                              "replaces": [], "internal": [], "toml": ""},
                             indent=2))
        else:
            print(f"{name}'s rules say so already: nothing to add")
        return 0
    try:
        policy_from_document(after)
    except ValueError as exc:
        cli_log.error(f"the rules would not load: {exc}")
        return 1
    found = changes(config, before, after)
    if reason is not None:
        found["add"] = [{**table, "reason": reason} for table in found["add"]]
    _print(name, found, json_mode)
    return 0


# ---------------------------------------------------------------------------
# review
# ---------------------------------------------------------------------------

def add_review_arguments(parser: argparse.ArgumentParser) -> None:
    """moathut's `review` arguments."""
    parser.add_argument("workload", help="Workload name")
    parser.add_argument("host", nargs="?", metavar="HOST",
                        help="only the requests to this host, or a *.SUFFIX "
                             "pattern, every one of them shown")
    parser.add_argument("--since", metavar="WHEN",
                        help="only the requests since WHEN: a time, or a "
                             "window such as 90m, 12h, 7d or 2w")


def _ask_again() -> bool:
    if not sys.stdin.isatty():
        return False
    try:
        return input("Edit the draft again? [Y/n] ").strip().lower() in (
            "", "y", "yes")
    except EOFError:
        print()
        return False


def cmd_review(args, manager):
    """The workload's egress record as a draft of rules, opened in the
    editor; then what the edited draft would change, and its TOML."""
    name = str(args.workload)
    config = load_config_or_exit(name)
    if not _filtered(config):
        return _not_filtered(name)
    try:
        since = parse_when(args.since) if args.since else None
    except EgressUsage as exc:
        cli_log.error(f"--since: {exc}")
        return 1
    narrow = None
    if args.host:
        try:
            narrow = rule_host(args.host)
        except ValueError as exc:
            cli_log.error(str(exc))
            return 1
    before = _document(name, config)
    try:
        policy = policy_from_document(before)
    except ValueError as exc:
        cli_log.error(f"{name}'s rules do not load as they stand: {exc}; "
                      f"workloadctl validate {name}")
        return 1
    try:
        records, _, _ = read_records(inspect_record_path(name), since=since)
    except PermissionError:
        cli_log.error(f"cannot read {name}'s egress record: run as root")
        return 1
    grouped = groups(records)
    shown = [g for g in grouped
             if narrow is None or host_matches(narrow, g.host)]
    if not shown:
        print(f"{name}'s egress record holds no request"
              + ("" if narrow is None else f" to {narrow}")
              + ("" if since is None else f" since {args.since}"))
        return 0
    said_how = wording(name)
    text, original = draft(policy, grouped, narrow, wording=said_how)
    while True:
        try:
            code, edited = edit_copy(text.encode(), editor_argv(getattr(args, "editor", None)),
                                     prefix=f"{name}-", suffix="-rules.txt")
        except EditRefused as exc:
            cli_log.error(str(exc))
            return 1
        if code != 0 or edited is None:
            cli_log.error(f"Editor exited with error code {code}")
            return 1
        text = edited.decode(errors="replace")
        try:
            after = written(before, text, original, grouped,
                            wording=said_how)
            if after is not None:
                after_policy = policy_from_document(after)
        except ValueError as exc:
            cli_log.error(str(exc))
            if _ask_again():
                continue
            return 1
        break
    if after is None:
        print("The draft writes no rule: nothing to add")
        return 0
    _print(name, changes(config, before, after), False,
           replay(policy, after_policy, grouped))
    return 0
