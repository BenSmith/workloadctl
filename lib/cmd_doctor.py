"""
cmd_doctor — one-shot aggregate diagnosis for a workload.

Collapses the manual failure-diagnosis loop (generator journal → unit states
→ setup checks → drift → health) into a single skimmable report. Read-only:
doctor never mutates state. Leaf module: it imports collectors, reporters and
substrate primitives only, never another verb's cmd_* entry point, so it never
becomes a node in a cycle between the verb modules. (cmd_validate is already in
this graph transitively — cmd_diagnose imports the same reporter.)
"""

import json
import subprocess
import sys
import time

from diagnose_battery import collect_diagnose_checks, warning_count_text
from cmd_drift import collect_drift, collect_policy_drift
from cmd_validate import report_config_load_failure
from substrate import get_substrate
from diagnose_inspect import inspect_digest_short
from inspect_figures import (
    age_text,
    drop_reasons,
    figure_lines,
    figures,
    policy_digest,
    read_inspect_status,
    read_resolve_status,
    written_at,
)
from workload_lib import WORKLOADCTL_VERSION, workload_config_path
from run_files import (
    units_from_other_build, units_outdated, workload_run_files,
)
from workloadctl_core import WorkloadConfig, WorkloadMasked, require_root

JOURNAL_TAIL_LINES = 15
GENERATOR_LINES_CAP = 20

# Report order mirrors the generator's prereq chain: setup → build →
# virtiofs → net/pod → per-container → main.
_ROLE_ORDER = {
    "setup": 0, "build": 1, "virtiofs": 2, "net": 3, "pod": 3,
    "container": 4, "main": 5,
}


def _generator_lines(name: str) -> list[str]:
    """This boot's generate-step journal lines that mention <name> or look
    like errors, capped at GENERATOR_LINES_CAP.

    Greps MESSAGE, not SYSLOG_IDENTIFIER: the generator's early lines carry
    the tag ``workload-generate[EARLY]``, which journald won't parse as
    ``ident[pid]``. Kernel transport (-k, the /dev/kmsg lines) and the
    oneshot's own unit are both consulted.
    """
    lines: list[str] = []
    for cmd in (
        ["journalctl", "-b", "-k", "-g", "workload-generate",
         "-o", "cat", "--no-pager"],
        ["journalctl", "-b", "-u", "workload-generate.service",
         "-o", "cat", "--no-pager"],
    ):
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode == 0:
            lines.extend(result.stdout.splitlines())

    seen = set()
    kept = []
    for line in lines:
        if not line.strip() or line.startswith("--") or line in seen:
            continue
        if name in line or "error" in line.lower():
            seen.add(line)
            kept.append(line)
    return kept[-GENERATOR_LINES_CAP:]


def _journal_tail(unit: str, n: int = JOURNAL_TAIL_LINES) -> list[str]:
    result = subprocess.run(
        ["journalctl", "-u", unit, "-n", str(n), "-o", "cat", "--no-pager"],
        capture_output=True, text=True,
    )
    return result.stdout.splitlines() if result.returncode == 0 else []


def _unit_rows(config) -> list[dict]:
    """One row per emitted unit: systemd state props + a problem verdict.

    Unit names come from workload_run_files() — never a hand-written
    ``workload-<name>`` enumeration. An absent unit file counts as a problem
    only when the workload is enabled; absent-and-disabled is a finding
    ("not enabled"), not an error — doctor exists for the won't-come-up case.
    A journal tail is attached only to problem rows (skimmability rule).
    """
    unit_files = [
        f for f in workload_run_files(config)
        if f.kind == "unit" and f.emitted
    ]
    unit_files.sort(key=lambda f: _ROLE_ORDER.get(f.role, 9))

    rows = []
    for f in unit_files:
        unit = f.path.name
        row = {"unit": unit, "role": f.role, "present": f.path.exists()}
        if not row["present"]:
            row.update(active_state="absent", sub_state="", result="",
                       n_restarts=0, problem=config.enabled)
            rows.append(row)
            continue

        result = subprocess.run(
            ["systemctl", "show", unit,
             "-p", "ActiveState,SubState,Result,ExecMainStatus,NRestarts"],
            capture_output=True, text=True,
        )
        props = dict(
            line.split("=", 1)
            for line in result.stdout.splitlines() if "=" in line
        )
        active = props.get("ActiveState", "unknown")
        unit_result = props.get("Result", "")
        try:
            n_restarts = int(props.get("NRestarts") or 0)
        except ValueError:
            n_restarts = 0

        # NRestarts > 0 catches the silent-restart-loop class (pasta
        # stale-pause) that is-active alone hides; "activating" is a unit
        # stuck mid-start or flapping.
        problem = (
            active in ("failed", "activating")
            or n_restarts > 0
            or unit_result not in ("", "success")
        )
        row.update(active_state=active, sub_state=props.get("SubState", ""),
                   result=unit_result, n_restarts=n_restarts, problem=problem)
        if problem:
            row["journal_tail"] = _journal_tail(unit)
        rows.append(row)
    return rows


def cmd_doctor(args, manager):
    """Aggregate report: generator journal + unit states + setup checks +
    drift + health for one workload. Read-only. Exit 0 healthy, 1 problems
    found, 1 with a one-line reason if the config cannot be loaded at all."""
    require_root()
    try:
        config = WorkloadConfig(args.workload)
    except WorkloadMasked as e:
        # Masked is a deliberate operator state, not a fault.
        print(f"Workload masked: {e}")
        sys.exit(0)
    except Exception as e:
        # doctor is a report verb like validate/diagnose: a config that cannot
        # be loaded (name/directory mismatch, malformed TOML, missing file) is a
        # normal negative result, not a workloadctl bug, and must not escape to
        # the top-level "this looks like a workloadctl bug" traceback handler —
        # doctor is what an operator reaches for when something is *already*
        # broken, so that is exactly the case it has to survive. Shares the
        # reporter (not load_config_or_exit) so the message carries the failure
        # we actually caught; masked is handled above on its own terms, which is
        # why the whole load can't just be delegated.
        report_config_load_failure(args.workload, e, json_mode=args.json)
    name = config.name

    gen_lines = _generator_lines(name)
    unit_rows = _unit_rows(config)
    stale = units_outdated(name)
    # Independent of `stale`: an RPM upgrade moves the generator without
    # touching either file's mtime, so the mtime check stays quiet while the
    # running units are the previous build's output.
    other_build = units_from_other_build(name)
    checks, checks_ok = collect_diagnose_checks(config, manager)

    drift_error = None
    drifted: list[str] = []
    unit_drift = None
    try:
        # Both collectors, because a workload can be exactly in sync in the
        # unit tree and still have an inspector enforcing the previous start's
        # policy — the two have different producers and the unit-tree scan
        # cannot see /run/workload-vm at all.
        unit_drift = collect_drift(name)
        drifted = [fname for fname, _, _ in unit_drift]
        drifted += [fname for fname, _, _ in collect_policy_drift(name)]
    except RuntimeError as e:
        drift_error = str(e)

    # Another build's stamp on units this build would write the same, the
    # stamp aside, is not stale: recreating them would change only the
    # stamp. Where drift could not be run, it is taken as stale.
    other_build_stale = bool(other_build) and unit_drift != []
    # True or False only for another build's units, and drift ran.
    same_build_units = (None if not other_build or unit_drift is None
                        else not unit_drift)

    liveness = get_substrate(config, manager).liveness()
    # A stopped workload is a state, not a fault. Workloads that cannot run
    # at the same time (two that each want the GPU) are stopped in turn, and a
    # disabled one is stopped by definition. `inactive` is a service that
    # stopped cleanly or never started; one that failed is `failed`, and an
    # active service whose container is not running is not stopped either,
    # so both still count.
    stopped = liveness["service_state"] == "inactive"
    health_problem = not liveness["healthy"] and not stopped

    # The inspector's figures. The reason they are collected
    # here rather than folded into `checks` is that they carry NO VERDICT and
    # add NOTHING to `problems` below. Every one of them counts events, and a
    # guest being denied is the filter working: a doctor that reported
    # UNHEALTHY over a denial count would teach an operator that the feature
    # doing its job is a fault, which is how a report stops being read.
    #
    # The inspector's fault-shaped conditions are already here, through
    # `collect_diagnose_checks` — inspect_check compares the loaded policy
    # against disk, the minting CA against disk, and the nft maps against the
    # uid. A second pass/fail over the same document would be a second
    # definition of "is the inspector healthy" that agrees with the first only
    # until someone edits one of them.
    egress = None
    # Routed through the substrate predicate rather than
    # uses_inspect() directly: the
    # figures below are read purely off the on-disk status JSON keyed by
    # workload name (inspect_figures.read_inspect_status/read_resolve_status),
    # which carries nothing VM-specific, so this block already generalises.
    if get_substrate(config, manager).uses_inspect():
        status = read_inspect_status(name)
        resolve = read_resolve_status(name)
        egress = {
            "status_present": status is not None,
            # The counters are as of this write, not of the report.
            "written_at": written_at(status),
            "policy_digest": policy_digest(status),
            "figures": figures(status, resolve),
            "drop_reasons": drop_reasons(status),
        }

    gen_errors = [line for line in gen_lines if "error" in line.lower()]
    unit_problems = [r for r in unit_rows if r["problem"]]
    failing_checks = [c for c in checks if not c["passed"]]
    warned_checks = [c for c in checks if c.get("warning")]
    warning_note = (f" ({warning_count_text(len(warned_checks))})"
                    if warned_checks else "")
    # diagnose's config_current and units_current ask what `stale` and
    # `other_build` do, and a failing one is in failing_checks already. The
    # two count here only where diagnose did not ask, which it does not
    # without the service file.
    asked = {c["check"] for c in checks}
    problems = (
        len(gen_errors)
        + len(unit_problems)
        + len(failing_checks)
        + (1 if (drifted or drift_error) else 0)
        + (1 if health_problem else 0)
        + (1 if stale and "config_current" not in asked else 0)
        + (1 if other_build_stale and "units_current" not in asked else 0)
    )
    healthy = problems == 0

    if getattr(args, "json", False):
        print(json.dumps({
            "workload": name,
            "kind": config.kind,
            "mode": config.mode,
            "lifecycle": config.lifecycle,
            "enabled": config.enabled,
            "config_stale": stale,
            "units_build": {"running": WORKLOADCTL_VERSION,
                            "generated_by": other_build or WORKLOADCTL_VERSION,
                            "stale": other_build_stale,
                            "same_units": same_build_units},
            "generator": gen_lines,
            "units": unit_rows,
            "checks": checks,
            "drift": {"error": drift_error, "drifted_units": drifted},
            "health": {**liveness, "stopped": stopped},
            "egress": egress,
            "overall": {"healthy": healthy, "problems": problems,
                        "warnings": len(warned_checks)},
        }, indent=2))
        sys.exit(0 if healthy else 1)

    print(f"Workload: {name}  ({config.kind}, {config.mode}, "
          f"{config.lifecycle}, "
          f"{'enabled' if config.enabled else 'disabled'})")
    stale_note = "  [stale — edited since last enable]" if stale else ""
    print(f"Config:   {workload_config_path(name)}{stale_note}")
    if other_build_stale:
        print(f"Units:    generated by {other_build} — running "
              f"{WORKLOADCTL_VERSION}  [stale — run 'workloadctl recreate "
              f"{name}' to regenerate]")
    elif other_build:
        print(f"Units:    generated by {other_build} — running "
              f"{WORKLOADCTL_VERSION}, which generates the same units")
    print()

    print("Generator (this boot)")
    if gen_errors:
        for line in gen_lines:
            print(f"  ✗ {line}" if "error" in line.lower() else f"    {line}")
    elif gen_lines:
        print(f"  ✓ {len(gen_lines)} lines, no errors")
    else:
        print("  ✓ no messages for this workload")

    print("Units")
    for row in unit_rows:
        symbol = "✗" if row["problem"] else "✓"
        if not row["present"]:
            note = "absent" if config.enabled else "absent (not enabled)"
            print(f"  {symbol} {row['unit']:<44} {note}")
            continue
        detail = f"{row['active_state']} ({row['sub_state']})"
        if row["result"]:
            detail += f"  Result={row['result']}"
        if row["n_restarts"]:
            detail += f"  NRestarts={row['n_restarts']}"
        print(f"  {symbol} {row['unit']:<44} {detail}")
        for line in row.get("journal_tail", []):
            print(f"      │ {line}")

    print("Setup checks")
    if checks_ok:
        print(f"  ✓ {len(checks)} checks passed{warning_note}")
    else:
        for c in failing_checks:
            print(f"  ✗ {c['message']}")
            if "fix" in c:
                print(f"    Fix: {c['fix']}")
    for c in warned_checks:
        print(f"  ! {c['message']}")
        if "fix" in c:
            print(f"    Fix: {c['fix']}")
    if not checks_ok:
        print(f"  ({len(checks) - len(failing_checks)}/{len(checks)} passed)")

    print("Drift")
    if drift_error:
        print(f"  ✗ drift check failed: {drift_error.splitlines()[0]}")
    elif drifted:
        print(f"  ✗ {len(drifted)} file(s) drifted: {', '.join(drifted)}"
              f" — run `workloadctl drift {name}`")
    else:
        print("  ✓ running units match generated output")

    print("Health")
    if liveness["healthy"]:
        print(f"  ✓ healthy ({liveness['service_state']})")
    elif stopped:
        why = "" if config.enabled else ", not enabled"
        print(f"  · stopped (inactive{why})")
    else:
        detail = liveness["service_state"]
        if liveness.get("container_running") is False:
            detail += ", container not running"
        print(f"  ✗ UNHEALTHY: {detail}")

    if egress is not None:
        print("Egress (inspected)")
        if not egress["status_present"]:
            # Not a fault and deliberately not marked as one: the inspector is
            # socket-activated, so a guest that has dialled nothing has never
            # written the file. Saying which state this is beats printing a
            # screen of zeros that an operator would read as "nothing was
            # blocked" rather than as "nothing was measured".
            print("  · no counters yet — the inspector is socket-activated "
                  "and this guest has not dialled it since the VM started")
        else:
            digest = egress["policy_digest"]
            if digest:
                print(f"  · enforcing policy {inspect_digest_short(digest)}")
            if egress["written_at"] is not None:
                age = age_text(time.time() - egress["written_at"])
                print(f"  · counters as of {age} ago")
            for line in figure_lines(egress["figures"],
                                     egress["drop_reasons"]):
                print(line)
        # The filter's own count, diagnose's reading of it rather than a
        # second one.
        drops = next((c for c in checks if c.get("check") == "egress_drops"
                      and c["passed"]), None)
        if drops is not None:
            print(f"  · {drops['message']}")
        print("  (evidence, not a verdict — the inspector's faults are in "
              "Setup checks)")

    print()
    if healthy:
        print(f"Overall: HEALTHY{warning_note}")
        sys.exit(0)
    print(f"Overall: UNHEALTHY ({problems} "
          f"problem{'s' if problems != 1 else ''})")
    sys.exit(1)
