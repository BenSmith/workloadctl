"""
cmd_inspect — the workload state overview: `list` (every workload, one row
each) and `status` (one workload, in depth). Same view at two scopes, so
they share the state derivation and `status` falls back to `list` when no
workload is named.
"""

import json
import subprocess

import deployment
from config_parser import workload_root_dir
from workload_lib import (
    ENABLED_MARKER_NAME, HOST_USERNS_OPT_IN, WORKLOADCTL_VERSION,
    workload_config_dir, workload_service_name,
)
from cmd_drift import units_differ_from_this_build
from run_files import (
    units_outdated, units_from_other_build, workload_service_units,
)
from validation import uses_host_userns
from service_runtime import parse_active_since, systemctl_show
from substrate import get_substrate, service_active
from cmd_validate import load_config_or_exit
from workloadctl_core import (
    WorkloadManager,
    WorkloadUserNotFound,
)
from cmd_lifecycle import effective_state
from podman import PodmanError


# ---------------------------------------------------------------------------
# cmd_list
# ---------------------------------------------------------------------------

def _filtered(config, manager) -> bool:
    """Whether the workload's egress goes through an inspector: what `egress`
    and doctor's egress section ask, read off the TOML alone, so it needs no
    root and the workload need not be running."""
    return bool(get_substrate(config, manager).uses_inspect())


def _unreadable_rows(unreadable) -> list[dict]:
    """A row for each workload whose TOML will not load: what can be said
    without it. It may still be running, on the units its last good TOML
    made, so it is listed rather than left out."""
    rows = []
    for name, error in unreadable:
        enabled = (workload_config_dir() / name / ENABLED_MARKER_NAME).exists()
        state = service_active(workload_service_name(name))[1] or None
        rows.append({"name": name, "enabled": enabled, "state": state,
                     "error": error})
    return rows


def cmd_list(args, manager: WorkloadManager):
    """List all available workloads"""
    unreadable: list = []
    configs = manager.get_all_configs(unreadable=unreadable)

    if args.json:
        workloads = []
        for config in configs:
            try:
                uid = config.uid
            except WorkloadUserNotFound:
                uid = None

            # Get runtime state for enabled workloads
            state = None
            if config.enabled:
                state, _ = effective_state(config)

            # Get image ID if user exists
            image_id = None
            try:
                if manager.user_exists(config):
                    image_id = manager.get_image_id(config)
            except Exception:
                # Gracefully handle any errors (e.g., no sudo access)
                pass

            if config.is_vm:
                vm_cfg = config.config.get("vm", {})
                primary_image = (vm_cfg.get("cloud_image_url") or vm_cfg.get("local_image")
                                 or vm_cfg.get("image") or None)
            elif config.is_multi:
                images = [img for _, img in config.container_images()]
                primary_image = images[0] if images else None
            else:
                primary_image = config.image
            workloads.append({
                "name": config.name,
                "kind": config.kind,
                "enabled": config.enabled,
                "state": state,
                "mode": config.mode,
                "containers": None if config.is_vm else len(config.container_names()),
                "filtered": _filtered(config, manager),
                "image": primary_image,
                "image_id": image_id,
                "ports": config.get_ports(),
                "username": config.username,
                "uid": uid
            })
        # Not rows of "workloads": these have none of a row's other keys.
        print(json.dumps({"workloads": workloads,
                          "unreadable": _unreadable_rows(unreadable)},
                         indent=2))
        return

    print(f"Available workloads in {workload_config_dir()}:")
    print()

    if not configs and not unreadable:
        print("  No workload configs found")
        return

    # Size the NAME column to fit the longest name, within sensible bounds.
    # Names longer than the cap are elided with an ellipsis.
    NAME_MIN = 18
    NAME_MAX = 28
    longest = max((len(c.name) for c in configs), default=0)
    name_w = max(NAME_MIN, min(longest, NAME_MAX))

    # Print header
    print(f"  {'NAME':<{name_w}} {'STATUS':<10} {'STATE':<12} {'IMAGE_ID':<14} {'PORTS':<20} {'IMAGE':<30}")
    print(f"  {'-'*name_w} {'-'*10} {'-'*12} {'-'*14} {'-'*20} {'-'*30}")

    failed_workloads = []
    for config in configs:
        status = "enabled" if config.enabled else "disabled"

        # Get runtime state for enabled workloads. effective_state surfaces a
        # failed VM setup/build helper as 'failed' instead of a bland 'inactive'.
        if config.enabled:
            state, failed_unit = effective_state(config)
            if failed_unit:
                failed_workloads.append((config.name, failed_unit))
        else:
            state = "-"

        # Get image ID (short hash) if user exists
        image_id = "-"
        try:
            if manager.user_exists(config) and not config.is_multi:
                full_id = manager.get_image_id(config)
                if full_id:
                    image_id = full_id[:12]  # Show first 12 chars like docker
        except Exception:
            # Gracefully handle any errors (e.g., no sudo access)
            pass

        # Get ports
        ports = config.get_ports()
        ports_str = ", ".join(ports) if ports else "-"
        if len(ports_str) > 20:
            ports_str = ports_str[:17] + "..."

        # Image column: VM / multi-container / single
        if config.is_vm:
            vm_cfg = config.config.get("vm", {})
            image = (vm_cfg.get("cloud_image_url") or vm_cfg.get("local_image")
                     or vm_cfg.get("image") or "[vm]")
        elif config.is_multi:
            image = f"({len(config.container_names())} containers, {config.mode})"
        else:
            image = config.image
        if len(image) > 30:
            image = image[:27] + "..."

        # Elide long workload names so the column never overflows
        name = config.name
        if len(name) > name_w:
            name = name[:name_w - 3] + "..."

        print(f"  {name:<{name_w}} {status:<10} {state:<12} {image_id:<14} {ports_str:<20} {image:<30}")

    print()
    print("  Use 'workloadctl status <name>' for details on a specific workload.")

    for row in _unreadable_rows(unreadable):
        print()
        print(f"  WARNING: '{row['name']}' ({row['state'] or 'unknown'}) "
              f"is not listed: its TOML will not load: {row['error']}")
        print(f"           Run 'workloadctl validate {row['name']}' to see why.")

    if failed_workloads:
        print()
        for name, unit in failed_workloads:
            print(f"  WARNING: '{name}' is not running — {unit} failed.")
        print("           Run 'workloadctl status <name>' or "
              "'sudo journalctl -u <unit>' to see why.")

# ---------------------------------------------------------------------------
# cmd_status
# ---------------------------------------------------------------------------

def container_state(config, manager):
    """{"running", "status", "health"} for a single-container workload, or
    None where there is no one container to ask about or podman can't be
    asked. The unit is Type=exec, so its own state can't say this: it is
    active while podman is still pulling the image."""
    if manager is None or config.is_vm or config.is_multi \
            or not manager.user_exists(config):
        return None
    try:
        client = manager.podman(config)
        status = client.container_status(config.container_name)
        health = (client.container_health(config.container_name)
                  if status else None)
    except (PodmanError, OSError):
        return None
    return {"running": status is not None, "status": status,
            "health": health}


def container_line(state, unit_active) -> str:
    if state["running"]:
        health = f", health: {state['health']}" if state["health"] else ""
        return f"Container: running ({state['status']}){health}"
    if unit_active:
        return ("Container: none yet: the unit is active, but podman may "
                "still be pulling the image or creating the container")
    return "Container: not running"

def cmd_status(args, manager: WorkloadManager):
    """Show workload service status"""
    if not args.workload:
        cmd_list(args, manager)
        return

    # A workload that will not load is a report, as doctor's is: in JSON
    # under --json, not only a line on stderr.
    config = load_config_or_exit(args.workload, json_mode=args.json)

    if args.json:
        UINT64_MAX = 18446744073709551615
        props = systemctl_show(
            config.service_name,
            ["ActiveState", "UnitFileState", "MainPID", "MemoryCurrent",
             "TasksCurrent", "Result", "ActiveEnterTimestamp"],
            extra_args=["--timestamp=unix"],
        )

        def _int_or_null(v):
            if not v or v == "[n/a]":
                return None
            try:
                n = int(v)
                return None if n == UINT64_MAX else n
            except ValueError:
                return None

        enabled_result = subprocess.run(
            ["systemctl", "is-enabled", config.service_name],
            capture_output=True, text=True
        )
        out = {
            "workload": config.name,
            "service": config.service_name,
            "state": props.get("ActiveState") or None,
            "enabled": enabled_result.returncode == 0,
            "active_since": parse_active_since(props.get("ActiveEnterTimestamp", "")),
            "main_pid": _int_or_null(props.get("MainPID", "")),
            "memory_current": _int_or_null(props.get("MemoryCurrent", "")),
            "tasks_current": _int_or_null(props.get("TasksCurrent", "")),
            "result": props.get("Result") or None,
            "config_stale": units_outdated(config.name),
            "units_generated_by": units_from_other_build(config.name)
                                  or WORKLOADCTL_VERSION,
            "host_userns": uses_host_userns(config.config),
            "filtered": _filtered(config, manager),
            # Which ostree deployment last provisioned this workload's /var.
            # Null off ostree and before the workload's first start. Distinct
            # from units_generated_by: that names the workloadctl build, this
            # names the OS deployment whose /etc the state was created under —
            # the axis `cleanup` uses to tell a deleted TOML from a rollback.
            "state_deployment": (deployment.read_marker(workload_root_dir(config.name))
                                 or {}).get("deployment"),
        }
        state = container_state(config, manager)
        if state is not None:
            out["container"] = state
        if config.is_multi:
            out["mode"] = config.mode
            sub = []
            for cname, unit in zip(config.container_names(), config.sub_service_names()):
                sp = systemctl_show(unit, ["ActiveState", "Result"])
                sub.append({"name": cname, "service": unit,
                            "state": sp.get("ActiveState") or None,
                            "result": sp.get("Result") or None})
            out["containers"] = sub
        print(json.dumps(out, indent=2))
        return

    if units_outdated(config.name):
        # flush before the systemctl subprocess writes to the same fd, else the
        # hint (block-buffered when stdout is piped) lands after / behind it.
        print(f"⚠  config edited since last enable — units are stale. Run "
              f"'sudo workloadctl recreate {config.name}' to apply "
              f"(daemon-reload does not regenerate units).\n", flush=True)

    other_build = units_from_other_build(config.name)
    # Only where this build would write them differently: a rebuild, or a
    # build that changed nothing the generator writes, is not stale units.
    if other_build and units_differ_from_this_build(config.name) is not False:
        # Same buffering reason as above. Distinct from the staleness warning:
        # that one is "your TOML moved", this one is "workloadctl moved".
        print(f"⚠  units were generated by {other_build}, not the running "
              f"{WORKLOADCTL_VERSION}. Run "
              f"'sudo workloadctl recreate {config.name}' to regenerate.\n",
              flush=True)

    if uses_host_userns(config.config):
        # Surface the elevated trust: host userns dissolves the per-workload
        # isolation boundary. flush for the same buffering reason as above.
        print(f'⚠  elevated trust: security.userns="host" in effect '
              f'({HOST_USERNS_OPT_IN}=true) — per-workload isolation boundary '
              f'dissolved.\n', flush=True)

    if config.is_multi:
        units = workload_service_units(config)
        subprocess.run(["systemctl", "status", "--no-pager"] + units)
        return

    state = container_state(config, manager)
    if state is not None:
        active = subprocess.run(
            ["systemctl", "is-active", "--quiet", config.service_name],
            check=False).returncode == 0
        print(container_line(state, active) + "\n", flush=True)

    gating = get_substrate(config, None).gating_units()
    if gating:
        # Show setup/build units alongside the main one: when a workload fails
        # to start the cause is often in a gating unit, and the main unit only
        # reports a bland 'dependency failed'.
        units = gating + [config.service_name]
        subprocess.run(["systemctl", "status", "--no-pager"] + units)
        return

    subprocess.run(["systemctl", "status", config.service_name])
