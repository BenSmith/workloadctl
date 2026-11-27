"""
cmd_enable — enable and start a workload.

The order is load-bearing: mark enabled, pre-flight, host hook, SELinux type,
*then* generate (the single producer of the sysusers .conf, UID and units) and
provision the user from what the generator wrote. Every step that can fail
before anything is started reverts the enabled marker, so a workload that
didn't come up is left honestly disabled.
"""

import subprocess
import sys
import time

from cli_log import emit_result, error, info
from config_parser import workload_root_dir
from workload_lib import workload_config_path, workload_enabled_marker
from workloadctl_core import WorkloadConfig, WorkloadManager, require_root
from substrate import LifecycleError
from provisioning import (
    generate_units,
    ImageTransferError,
    preflight_checks,
    provision_user,
    start_service,
    transfer_image,
)
from cmd_health import failing_checks, health_report
from host_setup import run_host_setup
from shares_setup import apply_shares
from workload_selinux import (
    apply_selinux_policy,
    apply_vm_fcontext,
    SelinuxPolicyError,
)


def cmd_enable(args, manager: WorkloadManager):
    """Enable and start a workload"""
    require_root()

    config_path = workload_config_path(args.workload)
    if not config_path.exists():
        error(f"Error: Workload config not found: {config_path}")
        sys.exit(1)

    info(f"Enabling workload: {args.workload}")

    # Mark enabled before the daemon-reload below: the boot/CLI generator only
    # emits this workload's units when the marker is present.
    was_enabled = workload_enabled_marker(args.workload).exists()
    workload_enabled_marker(args.workload).touch()

    info("  Reloading systemd...")
    subprocess.run(["systemctl", "daemon-reload"], check=True)

    config = WorkloadConfig(args.workload)

    # Create workload home dir early so pre-flight copy instructions work verbatim
    config.home_dir.mkdir(parents=True, exist_ok=True)

    if not preflight_checks(config):
        info()
        info("Pre-flight checks failed. Fix the issues above, then re-run enable.")
        info(f"  Directories have been set up under {workload_root_dir(config.name)}; "
             "use the full paths listed above.")
        info(f"  Workload left disabled; re-run 'sudo workloadctl enable {args.workload}' when ready.")
        # Nothing was started, so revert to disabled by removing the marker.
        workload_enabled_marker(args.workload).unlink(missing_ok=True)
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        emit_result([{"workload": args.workload, "result": "failed",
                      "reason": "pre-flight checks failed"}], ok=False)
        sys.exit(1)

    # Run host setup script if configured
    run_host_setup(config, "enable")

    # Load the per-workload SELinux type (before the service starts, so the
    # container's label resolves). The error is already printed by
    # apply_selinux_policy(); exit without printing again.
    try:
        apply_selinux_policy(config, "enable")
    except SelinuxPolicyError as e:
        emit_result([{"workload": args.workload, "result": "failed",
                      "reason": str(e)}], ok=False)
        sys.exit(1)

    # Register a VM's whole-tree svirt_image_t rule. Enable is the right place
    # for it and a workload's ExecStartPre is not: at boot N workloads would
    # race the same semanage read lock, whereas an enable is one-time and
    # operator-initiated.
    apply_vm_fcontext(config, "enable")

    info()
    # Generate first: the generator is the single producer of the sysusers
    # .conf + UID + units, and provision_user consumes what it writes. If it
    # can't produce this workload's units (UID exhaustion), revert to disabled
    # so the "left disabled" message is true and the next boot doesn't retry.
    try:
        generate_units(config)
    except LifecycleError:
        if was_enabled:
            info("  The workload's enabled state and running units are unchanged.")
            raise
        info("  Workload left disabled.")
        workload_enabled_marker(args.workload).unlink(missing_ok=True)
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        raise
    provision_user(config)
    apply_shares(config, "enable")
    if not config.is_vm:
        # Same shape as the SELinux step: the diagnostic is the raiser's, the
        # machine-readable result is this layer's.
        try:
            transfer_image(config, manager)
        except ImageTransferError as e:
            error(str(e))
            emit_result([{"workload": args.workload, "result": "failed",
                          "reason": str(e)}], ok=False)
            sys.exit(1)
        manager.podman(config).prune_dangling()
    start_service(config)

    already_running = subprocess.run(
        ["systemctl", "is-active", "--quiet", config.service_name], check=False
    ).returncode == 0

    if getattr(args, "wait", None) is not None:
        _wait_healthy(config, manager, args.wait)

    if already_running:
        info(f"✓ Workload '{args.workload}' setup complete (already running)")
        info(f"  To apply config or image changes to the live container: sudo workloadctl recreate {args.workload}")
    else:
        info(f"✓ Workload '{args.workload}' enabled and starting")
        info(f"  Check status: workloadctl status {args.workload}")
        info(f"  Watch logs: sudo journalctl -fu {config.service_name}")

    emit_result([{
        "workload": args.workload,
        "result": "already-running" if already_running else "enabled",
        "service": config.service_name,
    }])



# How often --wait asks again.
WAIT_POLL = 2.0


def _wait_healthy(config, manager, timeout, clock=time.monotonic,
                  sleep=time.sleep):
    """Poll the health report until it passes or `timeout` seconds pass.
    The unit is Type=exec, so it is active from podman's exec on, while an
    image may still be pulling; health checks the container itself."""
    info(f"  Waiting up to {timeout}s for '{config.name}' to be healthy...")
    deadline = clock() + timeout
    while True:
        data, ok = health_report(config, manager)
        if ok:
            info(f"  ✓ '{config.name}' is healthy")
            return
        if clock() >= deadline:
            break
        sleep(WAIT_POLL)
    failing = failing_checks(data)
    reason = (f"not healthy after {timeout}s: " + "; ".join(failing)
              if failing else f"not healthy after {timeout}s")
    error(f"Error: '{config.name}' {reason}")
    info(f"  It stays enabled. Check: workloadctl health {config.name}; "
         f"sudo journalctl -u {config.service_name}")
    emit_result([{"workload": config.name, "result": "failed",
                  "reason": reason}], ok=False)
    sys.exit(1)
