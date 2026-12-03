"""
diagnose_battery — the checks `diagnose` runs, in the order an operator reads.

collect_diagnose_checks() is pure collection: no root check, no printing, no
exit, so `doctor` can run the same battery fleet-wide and render it its own way.
Where validate asks "is this config fit to enable", diagnose asks "this is
enabled and unhappy — what is wrong with it right now".

The battery is the order and the gating; each check's reading lives in the
function it calls, here for the checks with no family and in
lib/diagnose_selinux.py (labels, modules, confinement), lib/diagnose_inspect.py
(the inspector and the resolver), lib/diagnose_egress.py (the nft plane),
lib/diagnose_subid.py, lib/diagnose_ca_trust.py and lib/diagnose_provisioning.py
(host artifacts, cloud-init marker). The fold that hides a disabled workload's
consequences is here too, because the battery is its only caller.
"""
import os
from pathlib import Path
import shutil
import subprocess

import bundle_store
from diagnose_ca_trust import _ca_trust_facts, ca_trust_anchor_check
from config_parser import SOCKET_DIR, workload_root_dir
from diagnose_drops import egress_drops_check
from diagnose_egress import (
    allow_drift_check, capture_check, container_resolver_check,
    internal_destinations_check, vm_egress_check, vm_network_check,
)
from diagnose_image_age import image_age_check
from diagnose_image_shift import image_shift_facts
from shares import load_shares, memberships, shares_file
from diagnose_inspect import inspect_check
from diagnose_resolve import container_resolve_check, vm_resolve_check
from diagnose_provisioning import collect_host_artifact_checks, vm_provisioning_check
from diagnose_vm_clock import vm_guest_clock_check
from diagnose_selinux import (
    HOST_SELINUX_MODULES, _check_mcs_labels, _fcontext_rule_present,
    _getsebool, _gpu_vendors, _selinux_module_current,
    _selinux_module_enforced, _selinux_type, _workload_module_enforced,
    gpu_selinux_check, selinux_label_check, vm_confinement_check,
    vm_socket_dir_selinux_check,
)
from diagnose_subid import (
    image_shift_check, subid_derived_check, subid_overlap_check,
)
from ensure_container import subgid_delegation_check_for
from gpu_select import uses_cdi
from egress_selinux import (
    VM_SOCKET_FCONTEXT_PATTERN, VM_SOCKET_SELINUX_TYPE,
    VM_SOCKET_SELINUX_TYPE_REAL,
)
from podman import PodmanError
from workload_selinux import fcontext_pattern
from run_files import units_outdated, units_from_other_build
from cmd_drift import units_differ_from_this_build
from substrate import service_active
from validation import uses_host_userns
from vm_clock import guest_clock_offset
from vm_provision import (
    PROVISION_DONE, PROVISION_FAILED,
    read_provision_marker, record_guest_provision_result,
)
from recursive_readonly import (
    RRO_HOOKS_DIR, rro_volume_flag, rro_writable_mounts,
)
from workload_lib import (
    expand_volume_path, HOST_USERNS_OPT_IN, normalize_containers,
    selinux_module_name, selinux_type_name, workload_state_dir,
    WORKLOADCTL_VERSION,
)
from workload_uid import (
    derived_subid_range, login_defs_subid_window, read_subid_entry,
    subgid_file, subid_files_with_entries, subuid_file,
)
from workloadctl_core import WorkloadManager


# The runtime state `disable` tears down: linger, the runtime dir it implies,
# the per-workload SELinux module, the generated units and the service state.
# Every one of these is *supposed* to be absent on a disabled workload, so each
# reports its absence as a failure and a disabled workload came out of the
# battery carrying eight findings that were all the same fact — with fixes
# (`enable-linger`, `daemon-reload`, `workloadctl enable`) that an operator who
# stopped the workload on purpose must not follow.
#
# Deliberately NOT in this list: `selinux_labels`, `subid_*`, `home_dir`,
# `volume_paths`. Those describe on-disk state that must stay correct while the
# workload is off — it is what the next enable builds on — so their failures are
# real findings, not consequences. `user_session` is absent rather than
# excluded: it only runs when linger is on, which for a disabled workload it is
# not.
DISABLED_CONSEQUENCE_CHECKS = (
    "linger_enabled",
    "runtime_dir",
    "selinux_module",
    "podman_session",
    "service_file",
    "service_enabled",
    "service_active",
)

# A check that folds only where the workload's directory is gone too. Plain
# `disable` keeps the _wl- user, so on its own a missing user is a real finding
# (the data left behind is owned by a UID nobody has), and it stays out of the
# list above. `disable --purge` deletes the user and /var/lib/workloads/NAME
# together, keeping the TOML: a purged (or never enabled) workload is listed,
# disabled, with neither, and `enable` makes both. Without this every purged
# workload read UNHEALTHY for the one thing purge does.
PURGED_CONSEQUENCE_CHECKS = ("user_exists",)


def warning_count_text(count: int) -> str:
    """`1 warning`, `2 warnings`, for the renderers of the checks a pass
    carries a warning on."""
    return f"{count} warning{'s' if count != 1 else ''}"


def collapse_disabled_consequences(checks: list[dict], name: str) -> list[dict]:
    """Fold a disabled workload's expected absences into one check.

    Only ever called for a workload whose enable marker is gone. Returns a new
    list with the folded entries replaced, in place, by a single passing
    `workload_disabled` check — passing because a workload that is off is a
    state, not a fault, and eight absence failures would make the one finding
    that *is* real (a drifted subid range, say) the ninth item in a list of
    eight non-problems.

    Only absences fold. An entry in the list that *passed* is residue — linger
    still on, a unit still loaded after disable — which is a genuine anomaly and
    stays visible. `podman_session` inverts that: it is the skip line emitted
    when the workload's rootless podman cannot answer, so for a disabled
    workload its passing form IS the absence. It cannot be here in its failing
    form, which _podman_read only emits when the workload is enabled.
    """
    purged = not workload_root_dir(name).exists()
    folded = [
        c for c in checks
        if (c["check"] in DISABLED_CONSEQUENCE_CHECKS
            and (not c["passed"] or c["check"] == "podman_session"))
        or (purged and c["check"] in PURGED_CONSEQUENCE_CHECKS and not c["passed"])
    ]
    if not folded:
        return checks

    folded_ids = {id(c) for c in folded}
    kept = [c for c in checks if id(c) not in folded_ids]
    names = ", ".join(c["check"] for c in folded)
    summary = {
        "check": "workload_disabled",
        "passed": True,
        "message": (
            f"Workload is disabled, so its runtime state is absent as "
            f"expected — {len(folded)} checks folded into this one: {names}. "
            f"Run it with: sudo workloadctl enable {name}"
        ),
    }
    kept.insert(checks.index(folded[0]), summary)
    return kept


def collapse_stopped_consequences(checks: list[dict], name: str) -> list[dict]:
    """Fold an enabled workload's stopped service into one passing check.

    Only ever called for an enabled workload whose service is `inactive`:
    stopped with `workloadctl stop`, or not started yet. Workloads that cannot
    run at the same time (two that each want the GPU) are stopped in turn, so
    a stopped one is a state, not a fault, as a disabled one is. Its service
    not active and its container(s) not running are that one fact; they fold
    into a passing `workload_stopped` check, which names them. A service that
    `failed`, or is active with no container, is not `inactive` and is never
    folded. Everything else stays, the on-disk state above all: it is what the
    next start builds on.
    """
    folded = [
        c for c in checks
        if not c["passed"]
        and (c["check"] == "service_active"
             or c["check"] == "container_running"
             or c["check"].startswith("container_running["))
    ]
    if not folded:
        return checks

    folded_ids = {id(c) for c in folded}
    kept = [c for c in checks if id(c) not in folded_ids]
    names = ", ".join(c["check"] for c in folded)
    summary = {
        "check": "workload_stopped",
        "passed": True,
        "message": (
            f"Workload is stopped (service inactive), so it is not running as "
            f"expected — {len(folded)} checks folded into this one: {names}. "
            f"Start it with: sudo workloadctl start {name}"
        ),
    }
    kept.insert(checks.index(folded[0]), summary)
    return kept


class _PodmanReads:
    """Podman reads that must not abort the battery.

    The podman-backed checks (image inventory, container liveness) run
    under the workload's *own* rootless podman, which needs its user manager
    and /run/user/<uid> up. A disabled workload has neither — disable() drops
    linger, and logind GCs the runtime dir — so podman exits before it can
    answer anything and every such read raises. Unwrapped, that aborted the
    whole battery at the image check with a traceback, discarding the dozen
    checks after it including the ones that would have said *why* (the
    service checks: the workload is off). Diagnose is the first thing an
    operator reaches for on a workload that is not running, so that is
    exactly the case it must survive.

    podman.py's own self-heal does not cover this and should not: it is gated
    on linger already being enabled, because a read path must never be what
    turns linger on. For a disabled workload it correctly declines, so the
    error arrives here.

    A failed read *omits* its check rather than passing it — asserting an image
    is present in a store we could not open is the same guess ca_trust_anchors
    refuses to make. The omission is announced once, because a check that
    silently vanishes is indistinguishable from one that passed. Whether that
    announcement is a fault depends on enabled-ness: for a disabled workload an
    unreachable podman is the expected consequence of it being off; for an
    enabled one it is a real failure worth a fix.
    """

    def __init__(self, config, check):
        self.config = config
        self.check = check
        self.reported = False

    def __call__(self, fn, *args):
        """Run one podman read: (ok, value)."""
        try:
            return True, fn(*args)
        except PodmanError as e:
            if not self.reported:
                self.reported = True
                self._announce(e)
            return False, None

    def _announce(self, e):
        config = self.config
        # Last line, not str(e): the exception text carries the whole
        # argv, and the operator needs the reason, not the command.
        lines = e.stderr.strip().splitlines()
        detail = lines[-1].strip() if lines else f"exited {e.returncode}"
        if config.enabled:
            self.check("podman_session", False,
                       f"Rootless podman is not answering for "
                       f"{config.username}: {detail}",
                       fix=(f"Check the user manager: systemctl status "
                            f"user@{config.uid}.service, then "
                            f"sudo workloadctl restart {config.name}"))
        else:
            # Emitted, then folded away by collapse_disabled_consequences —
            # which is why this text is not what an operator sees for a
            # disabled workload; the fold names the check instead. The two
            # layers stay independent on purpose: this one knows only that
            # podman could not answer, and says so whoever is reading.
            self.check("podman_session", True,
                       f"Image and container checks skipped: "
                       f"{config.username} has no rootless podman session "
                       f"(workload disabled)")


def _user_exists_check(config, manager, _check) -> bool:
    user_exists = manager.user_exists(config)
    if user_exists:
        _check("user_exists", True, f"User exists: {config.username} (UID {config.uid})")
    else:
        _check("user_exists", False, f"User does not exist: {config.username}",
               fix="sudo workloadctl enable " + config.name)
    return user_exists


def _subid_checks(config, _check):
    """Subuid/subgid configured, derived from the uid, clear of login.defs, and delegating the groups the workload needs."""
    with_entries = subid_files_with_entries(config.username)
    subuid_exists = subuid_file() in with_entries
    subgid_exists = subgid_file() in with_entries

    if subuid_exists and subgid_exists:
        _check("subid_configured", True, "Subuid/subgid configured")
    else:
        _check("subid_configured", False, "Subuid/subgid not configured",
               fix=f"sudo /usr/libexec/workloadctl/workload-ensure-user {config.name}")

    # Is the configured range the *right* range? Presence (above) is not
    # enough — the grandfather in configure_subuid_subgid never corrects an
    # existing entry, so a range predating the derivation survives every
    # enable and every upgrade, silently.
    entries = [
        (str(path), read_subid_entry(config.username, path))
        for path in (subuid_file(), subgid_file())
    ]
    # No window means login.defs was unreadable or silent on the keys — omit
    # the check rather than pass it, so "clear of the window" is never
    # claimed on a guess about where the window is.
    window = login_defs_subid_window()
    if any(e is not None for _, e in entries):
        try:
            expected = derived_subid_range(config.uid)
        except ValueError:
            expected = None  # UID out of range: user_exists/enable's problem
        if expected:
            _check("subid_derived",
                   *subid_derived_check(entries, expected, config.uid))
        if window:
            _check("subid_overlap", *subid_overlap_check(entries, window))
    _check("subgid_delegations", *subgid_delegation_check_for(
        config.config, config.username, subgid_file()))


def _linger_check(config, _check) -> bool:
    linger_result = subprocess.run(
        ["loginctl", "show-user", str(config.uid), "--property=Linger", "--value"],
        capture_output=True, text=True
    )
    linger_enabled = linger_result.returncode == 0 and linger_result.stdout.strip() == "yes"
    if linger_enabled:
        _check("linger_enabled", True, "Linger enabled")
    else:
        _check("linger_enabled", False, "Linger not enabled",
               fix=f"sudo loginctl enable-linger {config.uid}")
    return linger_enabled


def _user_session_check(config, _check):
    """User manager session live.

    Rootless workloads need user@<uid> up (linger keeps it alive) for the
    user D-Bus that crun's cgroup manager talks to. If linger is on but the
    session is dead, the safe fix is to RESTART the user manager — never
    `loginctl terminate-user`, which also tears down /run/user/<uid> and
    leaves workloads failing with 226/NAMESPACE.
    """
    session_active = subprocess.run(
        ["systemctl", "is-active", f"user@{config.uid}.service"],
        capture_output=True, text=True,
    ).returncode == 0
    if session_active:
        _check("user_session", True, f"User manager session active: user@{config.uid}.service")
    else:
        _check("user_session", False,
               f"User manager session not active despite linger: user@{config.uid}.service",
               fix=f"sudo systemctl restart user@{config.uid}.service  "
                   f"(do NOT use 'loginctl terminate-user' — it removes /run/user/{config.uid} "
                   f"→ 226/NAMESPACE)")


def _workload_selinux_module_checks(config, _check):
    """The per-workload SELinux module is loaded, and is this build's."""
    module = selinux_module_name(config.name)
    if not shutil.which("semodule"):
        _check("selinux_module", False,
               "SELinux tooling (semodule) not found",
               fix="sudo dnf install policycoreutils")
        return
    loaded = subprocess.run(["semodule", "-l"], capture_output=True, text=True)
    if module in loaded.stdout.split():
        _check("selinux_module", True,
               f"SELinux module loaded: {module} "
               f"(type {selinux_type_name(config.name)})")
        # Loaded says nothing about WHICH version is loaded, and these
        # modules are locally-added files that no upgrade ever replaces.
        if _workload_module_enforced(config) is False:
            _check("workload_selinux_module_current", False,
                   f"{module} is loaded but does not grant everything "
                   f"this build's policy.cil asks for, so the module "
                   f"predates the bundle (an image upgrade never "
                   f"replaces it -- enable installed it, so /etc owns "
                   f"it)",
                   fix=f"sudo workloadctl enable {config.name}")
    else:
        _check("selinux_module", False,
               f"SELinux module not loaded: {module}",
               fix=f"sudo workloadctl enable {config.name}")


def _host_selinux_modules_check(_check):
    """The host-global SELinux modules match what the image ships.

    `semodule -l` only answers "present", and a module that is present but
    OLD is the expected state after a `bootc upgrade`, not an exotic one: the
    policy store lives in /etc, ostree 3-way-merges /etc, and every host that
    has enabled a workload has a locally-modified store because `semanage
    fcontext -a` rewrites it. So the image's new module is silently not
    applied while every existing check still passes. Measured on a live host:
    493 of ~639 diverged /etc paths were the policy store, the module
    directory itself among them.

    /usr is replaced wholesale, so the shipped .cil is authoritative and the
    loaded module is the thing that drifts.

    Two questions, and the order matters. "Does the live policy grant what
    this build's module asks for?" is the real one, answered against the
    kernel. The file comparison is only the fallback for when that cannot be
    asked, because it can be fooled in both directions: ostree may adopt a new
    module SOURCE while keeping the old COMPILED policy (looks current, is
    not), and a host whose loaded policy is a superset reads as differing
    while working perfectly.
    """
    stale = []
    determinable = False
    for module, cil_path in HOST_SELINUX_MODULES:
        state = _selinux_module_enforced(cil_path)
        how = "rules are not in force"
        if state is None:
            state = _selinux_module_current(module, cil_path)
            how = "stored module differs from the shipped .cil"
        if state is None:
            continue
        determinable = True
        if not state:
            stale.append((module, cil_path, how))
    if determinable and stale:
        detail = "; ".join(f"{m} ({h})" for m, _, h in stale)
        _check("selinux_module_current", False,
               f"host SELinux policy is behind the version this build ships: "
               f"{detail}. A `bootc upgrade` does not replace a "
               f"locally-modified policy store, and nothing recompiles policy "
               f"at boot, so the image's rules can be present on disk and still "
               f"not enforced",
               fix="; ".join(f"sudo semodule -i {c}" for _, c, _ in stale))
    elif determinable:
        _check("selinux_module_current", True,
               "Host SELinux modules match the shipped policy")


def _gpu_selinux_checks(config, _check):
    """NVIDIA device nodes reachable under SELinux.

    /dev/nvidia*, nvidiactl, nvidia-uvm* and nvidia-caps/* are all
    xserver_misc_device_t, and unlike DRI (dri_device_t, covered by the
    default-on container_use_dri_devices) and ROCm (hsa_device_t,
    unconditional) nothing grants it by default. The base image deliberately
    grants no device access host-wide, so an NVIDIA workload reaches those
    nodes one of three ways: container_use_xserver_devices, which the
    hypervisor-nvidia-* variants set and which covers container_t; its own
    policy.cil, which is how a workload with a udica-derived type must do it
    (the boolean is written against container_t, not container_domain); or
    the legacy blanket container_use_devices, which works but hands every
    container every device_node type and should be migrated off.

    Only the no-path-at-all case fails. A host still carrying the blanket
    boolean is working, not broken, so it passes as a warning with the
    migration as its fix — image-side SELinux changes don't reach existing
    hosts on `bootc upgrade` (the policy store is in /etc and semodule -i has
    made it locally modified), so that state is expected on any machine that
    predates the scoped policy and shouldn't read as a fault.
    """
    vendors = _gpu_vendors(config)
    wants_nvidia = "nvidia" in vendors or (
        "auto" in vendors and Path("/dev/nvidia0").exists()
    )
    if not wants_nvidia:
        return
    passed, message, fix, warning = gpu_selinux_check(
        _getsebool("container_use_xserver_devices"),
        _getsebool("container_use_devices"),
        selinux_module_name(config.name) if config.selinux_policy else None,
    )
    _check("gpu_selinux", passed, message, fix=fix, warning=warning)


def _runtime_dir_check(config, linger_enabled, _check):
    runtime_dir = Path(f"/run/user/{config.uid}")
    if runtime_dir.exists():
        _check("runtime_dir", True, f"Runtime directory exists: {runtime_dir}")
    elif linger_enabled:
        # Linger is on but the dir is gone — the classic `terminate-user`
        # aftermath. Restarting the user manager recreates it.
        _check("runtime_dir", False, f"Runtime directory missing: {runtime_dir}",
               fix=f"sudo systemctl restart user@{config.uid}.service "
                   f"(linger is on; do NOT 'loginctl terminate-user')")
    else:
        _check("runtime_dir", False, f"Runtime directory missing: {runtime_dir}",
               fix=f"sudo loginctl enable-linger {config.uid} (creates the runtime directory)")


def _home_dir_check(config, _check):
    home_dir = config.home_dir
    if home_dir.exists():
        _check("home_dir", True, f"Home directory exists: {home_dir}")
    else:
        _check("home_dir", False, f"Home directory missing: {home_dir}",
               fix=f"sudo /usr/libexec/workloadctl/workload-ensure-user {config.name}")


def _tree_label_check(config, _check):
    """The workload tree carries the label its substrate needs, and the rule
    that keeps it across relabels is registered.

    The expected type and the rule that governs it both differ between
    containers (container_file_t, blanket rule) and VMs (svirt_image_t,
    per-workload rule) — see selinux_label_check.
    """
    root_dir = workload_root_dir(config.name)
    if not root_dir.exists():
        return
    pattern = (fcontext_pattern(config.name) if config.is_vm else None)
    passed, message, fix = selinux_label_check(
        _fcontext_rule_present(pattern), _selinux_type(root_dir),
        config.name, is_vm=config.is_vm)
    _check("selinux_labels", passed, message, fix=fix)


def _vm_socket_dir_check(config, _check):
    """The VM runtime socket dir.

    Host-global, and checked separately from the tree label because the two
    rules are registered by different things at different times — the tree
    rule per workload at enable, this one once by the RPM's %post — so one
    being right says nothing about the other. A host rebuild that drops this
    one takes out every VM workload with a timeout that names nothing
    SELinux; see vm_socket_dir_selinux_check.
    """
    # Both halves, parent first. The parent is what the rule names and what
    # a fresh boot inherits from, but RuntimeDirectoryPreserve=yes means a
    # workload's own subdirectory can stay mislabelled under a parent that
    # was since put right — the exact shape of a host where the rule was
    # added by hand and only the running service restarted. Report the
    # first one that is wrong, so the fix names a directory that is
    # actually wrong rather than the one further up.
    rule_present = _fcontext_rule_present(VM_SOCKET_FCONTEXT_PATTERN)
    inspected = str(SOCKET_DIR)
    label = _selinux_type(SOCKET_DIR) if SOCKET_DIR.exists() else None
    if label in (VM_SOCKET_SELINUX_TYPE, VM_SOCKET_SELINUX_TYPE_REAL):
        sock_dir = SOCKET_DIR / config.name
        if sock_dir.exists():
            inspected, label = str(sock_dir), _selinux_type(sock_dir)
    passed, message, fix = vm_socket_dir_selinux_check(
        rule_present, label, inspected)
    _check("vm_socket_dir_selinux", passed, message, fix=fix)


def _vm_provisioning_checks(config, _check):
    """The guest's cloud-init actually finished.

    Nothing else in this battery can see inside the guest, so a VM whose
    first boot was interrupted passes everything else while being
    permanently half-provisioned.
    """
    state_dir = config.home_dir
    try:
        instance_id = (state_dir / ".cloud-init-instance-id").read_text().strip()
    except OSError:
        instance_id = None
    marker = read_provision_marker(state_dir)
    # Ask the guest directly when we have no outcome for the instance in
    # play and the VM is up: the marker is normally written by the running
    # service's watch, but a VM that has been up since before this check
    # existed has none, and a diagnose that answers "unknown" for a guest
    # sitting right there is the sort of gap that hides the bug it was
    # written for. Cheap and bounded — one local socket round trip, and it
    # records what it learns so later runs need not ask.
    have_outcome = ((marker or {}).get("instance_id") == instance_id
                    and (marker or {}).get("status") in (PROVISION_DONE,
                                                         PROVISION_FAILED))
    if not have_outcome and instance_id and service_active(config.service_name)[0]:
        try:
            record_guest_provision_result(state_dir, instance_id,
                                          config.name)
            marker = read_provision_marker(state_dir)
        except OSError:
            pass  # unreadable/unwritable state dir: report what we have
    passed, message, fix = vm_provisioning_check(marker, instance_id,
                                                 config.name)
    _check("vm_provisioning", passed, message, fix=fix)


def _vm_clock_check(config, _check):
    """The guest's clock, and whether the keeper can reach it.

    Only while the VM is up: a stopped guest has no agent to ask and no
    clock to be wrong, so the line is absent rather than a verdict about
    nothing. One local socket round trip, bounded by the agent timeout, the
    same cost _vm_provisioning_checks already pays. Read-only -- the keeper
    repairs, this reports, and a diagnose that set clocks would be a second
    writer of the thing it is meant to be checking.
    """
    if not service_active(config.service_name)[0]:
        return
    passed, message, fix = vm_guest_clock_check(
        guest_clock_offset(config.name), config.name)
    _check("vm_guest_clock", passed, message, fix=fix)


def _image_checks(config, manager, _check, podman_read):
    """Image(s) exist locally."""
    if config.is_multi:
        for cname, img in config.container_images():
            ok, iid = podman_read(manager.podman(config).image_id, img)
            if not ok:
                continue
            if iid:
                _check(f"image_available[{cname}]", True,
                       f"Image available for {cname}: {img} ({iid[:12]})")
            else:
                _check(f"image_available[{cname}]", False,
                       f"Image not available for {cname}: {img}",
                       fix="Image will be pulled on first start")
        return
    ok, image_id = podman_read(manager.get_image_id, config)
    if not ok:
        return  # announced by podman_read; nothing here to assert
    if image_id:
        _check("image_available", True, f"Image available: {config.image} ({image_id[:12]})")
        return
    pull_policy = config.config.get("container", {}).get("pull", "missing")
    if pull_policy == "never":
        try:
            build_script = config.resolve_control_file("build.sh")
            fix = (f"Build it: {build_script}" if build_script.exists()
                   else f"Build or provide: {config.image}")
        except ValueError as e:
            # Malformed [workload] bundle: report it as the fix-text
            # rather than letting it crash the whole diagnose run.
            fix = f"Fix [workload] bundle: {e}"
    else:
        fix = "Image will be pulled on first start"
    _check("image_available", False, f"Image not available: {config.image}", fix=fix)


def _image_age_checks(config, manager, _check, podman_read):
    """Each present image's age: a warning past IMAGE_STALE_DAYS."""
    podman = manager.podman(config)
    for cname, image, pull in config.container_specs():
        ok, info = podman_read(podman.image_info, image)
        if not ok or not info:
            continue
        check_name = (f"image_current[{cname}]" if config.is_multi
                      else "image_current")
        result = image_age_check(config.name, check_name, image, pull, info)
        if result:
            check, passed, message, fix, warning = result
            _check(check, passed, message, fix=fix, warning=warning)


def _image_shift_checks(config, manager, _check, podman_read):
    """Each present image's stored group ids against its own /etc/group:
    shifted when the subgid layout changed since the layers were stored."""
    podman = manager.podman(config)
    ok, gid_map = podman_read(podman.gid_map)
    if not ok or not isinstance(gid_map, list):
        return
    state_dir = str(workload_state_dir(config.name))
    cache = {}
    for cname, image, _pull in config.container_specs():
        ok, info = podman_read(podman.image_info, image)
        if not ok or not isinstance(info, dict):
            continue
        facts = image_shift_facts(info, state_dir, gid_map, cache)
        if facts is None:
            continue
        check_name = (f"image_shift[{cname}]" if config.is_multi
                      else "image_shift")
        result = image_shift_check(check_name, image, *facts)
        if result:
            _check(*result)


def _share_checks(config, _check, shares=None, getxattr=os.getxattr):
    """Each share the workload is in: declared, there, and at its category
    (shares.py). A label that cannot be read (no SELinux) is not judged."""
    joined = memberships(config.config)
    if not joined:
        return
    if shares is None:
        shares, _ = load_shares()
    for m in joined:
        name = f"share[{m.name}]"
        share = shares.get(m.name)
        if share is None:
            _check(name, False, f"Share {m.name} is not declared in "
                   f"{shares_file()}", fix=f"Declare [shares.{m.name}] "
                   f"with its path")
            continue
        if not Path(share.path).is_dir():
            _check(name, False, f"Share {m.name}'s path {share.path} is not "
                   f"a directory")
            continue
        try:
            label = getxattr(share.path, "security.selinux").decode()
        except OSError:
            continue
        level = f"s0:c{share.category}"
        if label.rstrip("\0").endswith(f":{level}"):
            _check(name, True, f"Share {m.name} ({m.access}) at {share.path}, "
                   f"{level}")
        else:
            _check(name, False, f"Share {m.name} at {share.path} is labelled "
                   f"{label.rstrip(chr(0))}, not {level}: a workload outside "
                   f"it may reach its files where their mode allows",
                   fix=f"sudo workloadctl recreate {config.name}")


def _service_file_checks(config, _check) -> bool:
    """Service file(s) exist; returns whether the main unit does."""
    service_file = Path(f"/run/systemd/system/{config.service_name}")
    if service_file.exists():
        _check("service_file", True, f"Service file exists: {service_file}")
    else:
        _check("service_file", False, f"Service file missing: {service_file}",
               fix="sudo systemctl daemon-reload")

    if config.is_multi:
        for unit in config.sub_service_names():
            sub_file = Path(f"/run/systemd/system/{unit}")
            if sub_file.exists():
                _check(f"service_file[{unit}]", True, f"Sub-service file exists: {unit}")
            else:
                _check(f"service_file[{unit}]", False, f"Sub-service file missing: {unit}",
                       fix="sudo systemctl daemon-reload")
    return service_file.exists()


def _units_current_checks(config, _check):
    """The generated units are from this config and from this build."""
    # Config not edited since the units were last generated. Editing the
    # workload.toml + `daemon-reload` does NOT regenerate per-workload units,
    # a common foot-gun. `recreate` regenerates them and restarts on them;
    # `enable` on a running workload would only rewrite the files.
    if units_outdated(config.name):
        _check("config_current", False,
               "Config edited since last enable — generated units are stale",
               fix=f"sudo workloadctl recreate {config.name}  "
                   f"(daemon-reload does not regenerate units; see `drift` for the diff)")
    else:
        _check("config_current", True, "Generated units match current config (by mtime)")

    # Units generated by the workloadctl that is running. Units live in /run
    # and are only rewritten at boot or by a command, so `dnf upgrade
    # workloadctl` on a package host leaves running workloads on the previous
    # generator's output. The mtime check above cannot see it — neither
    # file's mtime moved.
    # Another build's stamp alone is not stale units: a rebuild, or a build
    # that changed nothing the generator writes, would write them the same.
    other_build = units_from_other_build(config.name)
    if other_build and units_differ_from_this_build(config.name) is False:
        _check("units_current", True,
               f"Units were generated by {other_build}; the running "
               f"{WORKLOADCTL_VERSION} generates the same units")
    elif other_build:
        _check("units_current", False,
               f"Units were generated by {other_build}, not the running "
               f"{WORKLOADCTL_VERSION}, which generates different ones",
               fix=f"sudo workloadctl recreate {config.name}  "
                   f"(a reboot also regenerates them; `drift` shows the "
                   f"difference, the stamp aside)")
    else:
        _check("units_current", True,
               f"Units generated by the running build ({WORKLOADCTL_VERSION})")


def _bundle_shadowing_check(config, _check):
    """Local bundle files that shadow a shipped file of the same path, and so
    stop following package updates. A warning: shadowing is a choice, not a
    fault, but the operator should see it. A malformed bundle name is
    `validate`'s to report."""
    try:
        local, shipped = config.local_bundle_dir, config.bundle_dir
    except ValueError:
        return
    shadowing = []
    for root, _, files in os.walk(local):
        for fname in files:
            rel = (Path(root) / fname).relative_to(local)
            if (shipped / rel).is_file():
                shadowing.append(rel.as_posix())
    if shadowing:
        _check("bundle_shadowing", True,
               f"Local bundle files shadow the shipped bundle and do not "
               f"follow package updates: {', '.join(sorted(shadowing))} "
               f"(in {local})",
               fix=f"diff -ru {shipped} {local}  (deleting a local file makes "
                   f"it follow the package again)",
               warning=True)


def _bundle_origin_check(config, _check):
    """A bundle added with `workloadctl bundle` whose name a shipped bundle
    now has: the added copy overlays the shipped one file by file, and the
    files it lacks come from outside what its source vouched for."""
    try:
        local, shipped = config.local_bundle_dir, config.bundle_dir
    except ValueError:
        return
    origin = bundle_store.origin(local.name)
    if origin and shipped.is_dir():
        _check("bundle_origin", True,
               f"Bundle '{local.name}' came from {origin}, and a shipped bundle "
               f"now has its name, so the shipped files it lacks fill in under it",
               fix=f"sudo workloadctl bundle rm {local.name}  (after moving its "
                   f"instances), then add it again with --name",
               warning=True)


def _egress_plane_checks(config, _check):
    """The network plane, in the order the guest meets it: network, egress,
    confinement, inspector, resolver, allow-list drift, capture.

    Reading the resolver's verdict before the inspector's sends someone after
    a DNS answer when what failed was the redirect that answer points into,
    so the order here is load-bearing and the VM-only lines are interleaved
    with the shared ones rather than grouped.
    """
    # The VM's network posture. There is no shared bridge unit to check any
    # more (ADR 006), but there is something the TOML does not show: under
    # passt the management address and nflog group are *derived from the
    # uid*, so an operator reading the config cannot work out where to ssh
    # or which nflog group to capture. Report the derived values.
    #
    # Both outcomes are passes. A VM on an operator-provided bridge takes a
    # real LAN identity and is unfiltered — that is a supported configuration,
    # not a lapse, and saying so plainly is what honesty requires here.
    # Scolding an operator for a deliberate choice would be the wrong reading.
    if config.is_vm:
        _check(*vm_network_check(config))
        egress_result = vm_egress_check(config)
        if egress_result:
            _check(*egress_result)
        confinement_result = vm_confinement_check(config)
        if confinement_result:
            _check(*confinement_result)

    # NOT gated on is_vm, and this hoist is the whole of the routing -- the
    # substrate-aware wording inside inspect_check() is inert without it.
    # The check's own `if not _uses_inspect(config)` early return is the
    # only gate it needs: a container gets the same
    # workload-<name>-inspect.socket from the same generate_inspect_socket()
    # and the same two uid-keyed nft maps.
    inspect_result = inspect_check(config)
    if inspect_result:
        _check(*inspect_result)

    # After the inspector's line, because that is the order the workload
    # meets them in: it resolves a name, then dials what it was told. Each
    # returns None for the other substrate.
    for resolve_result in (vm_resolve_check(config),
                           container_resolve_check(config)):
        if resolve_result:
            _check(*resolve_result)

    # A filtered container with no responder of its own -- bridge mode --
    # still resolves through the host's nameservers, in the same slot and
    # for the same ordering reason. It returns None for a VM and for a
    # container that has a responder.
    resolver_result = container_resolver_check(config)
    if resolver_result:
        _check(*resolver_result)

    # Not gated on is_vm either, and for the same reason the inspector's line
    # is not: the pinning it reports is a property of the nft element, which
    # both substrates arm identically. Placed after the resolver's line
    # because on a VM the two are read together -- the resolver keeps an
    # INSPECTED name current, and this is the path that has no such thing.
    drift_result = allow_drift_check(config)
    if drift_result:
        _check(*drift_result)

    # Both substrates: every inspector's cgroup exemption is qualified by
    # the guard, and `internal` is armed alike.
    internal_result = internal_destinations_check(config)
    if internal_result:
        _check(*internal_result)

    # Both substrates: the counted elements and the drop log are keyed on
    # the uid, whatever produced the socket.
    drops_result = egress_drops_check(config)
    if drops_result:
        _check(*drops_result)

    # Not gated on is_vm: the host-side vantage works on every substrate,
    # because `meta skuid` does not care what produced the socket.
    capture_result = capture_check(config)
    if capture_result:
        _check(*capture_result)


def _ca_trust_check(_check):
    """Host trust anchors, for workloads that pull an image.

    Host-wide state rather than this workload's, reported here for the same
    reason gpu_selinux is: it is invisible from the workload's own files, and
    the failure it produces (a pull that cannot verify the registry) is read
    as the workload's problem. Omitted rather than passed when the store
    can't be read — claiming trust is intact on a store we could not open
    asserts a guess.
    """
    facts = _ca_trust_facts()
    if facts is not None:
        _check("ca_trust_anchors", *ca_trust_anchor_check(*facts))


def _service_state_checks(config, _check):
    """Service enabled, service active. Returns the service's is-active
    word, which the stopped fold reads."""
    result = subprocess.run(
        ["systemctl", "is-enabled", config.service_name],
        capture_output=True, text=True
    )
    if result.returncode == 0:
        _check("service_enabled", True, "Service enabled")
    else:
        _check("service_enabled", False, "Service not enabled",
               fix="Service should be auto-enabled via generator")

    svc_active, service_state = service_active(config.service_name)
    if svc_active:
        _check("service_active", True, f"Service active: {service_state}")
    else:
        # No disabled-workload branch here: when this fails on a disabled
        # workload the check is folded into `workload_disabled`, so a fix
        # reading "Workload is disabled in config" could never be printed.
        _check("service_active", False, f"Service not active: {service_state}",
               fix=f"Check logs: sudo journalctl -u {config.service_name} -n 50")
    return service_state


def _container_running_checks(config, manager, _check, podman_read):
    """Container(s) running."""
    if config.is_multi:
        for cname in config.container_names():
            pn = config.podman_container_name(cname)
            ok, cs = podman_read(
                manager.podman(config).container_status, pn)
            if not ok:
                continue
            if cs:
                _check(f"container_running[{cname}]", True,
                       f"Container running: {pn} ({cs})")
            else:
                _check(f"container_running[{cname}]", False,
                       f"Container not running: {pn}",
                       fix=f"Check logs: sudo journalctl -u workload-{config.name}-{cname}.service -n 50")
        return
    ok, container_status = podman_read(
        manager.podman(config).container_status, config.container_name)
    if not ok:
        return  # announced by podman_read; nothing here to assert
    if container_status:
        _check("container_running", True, f"Container running: {container_status}")
    else:
        _check("container_running", False, "Container not running",
               fix=f"Check logs: sudo journalctl -u {config.service_name} -n 50")


def _rro_targets(config):
    """(check suffix, podman container name, rro destinations) per container
    that declares an `rro` volume."""
    targets = []
    for c in normalize_containers(config.config):
        destinations = []
        for volume in c.get("storage", {}).get("volumes", []):
            expanded = expand_volume_path(volume, str(config.home_dir))
            _, destination = rro_volume_flag(expanded.split(":", 2))
            if destination is not None:
                destinations.append(destination)
        if not destinations:
            continue
        if config.is_multi:
            targets.append((f"[{c['name']}]",
                            config.podman_container_name(c["name"]),
                            destinations))
        else:
            targets.append(("", config.container_name, destinations))
    return targets


def _recursive_readonly_checks(config, manager, _check, podman_read):
    """An `rro` volume is read-only all the way down in the running container.

    The generator's flags and the hook are what make it so, and podman says
    nothing when the hook does not run; the container's own mountinfo is the
    one reading that shows the result. See recursive_readonly.
    """
    for suffix, pn, destinations in _rro_targets(config):
        ok, info = podman_read(manager.podman(config).container_inspect, pn)
        pid = ((info or {}).get("State") or {}).get("Pid") if ok else None
        if not pid:
            continue  # not running: container_running says so
        try:
            mountinfo = Path(f"/proc/{pid}/mountinfo").read_text()
        except OSError as e:
            _check(f"recursive_readonly{suffix}", False,
                   f"Cannot read {pn}'s mountinfo: {e}")
            continue
        writable = [point for destination in destinations
                    for point in rro_writable_mounts(mountinfo, destination)]
        if writable:
            _check(f"recursive_readonly{suffix}", False,
                   f"{pn}: read-write under an rro volume: "
                   f"{', '.join(writable[:5])}"
                   + (f" (+{len(writable) - 5} more)"
                      if len(writable) > 5 else ""),
                   fix=f"Check {RRO_HOOKS_DIR}/workloadctl-rro.json is "
                   f"installed and the units are current, then: sudo "
                   f"workloadctl restart {config.name}")
        else:
            _check(f"recursive_readonly{suffix}", True,
                   f"{pn}: read-only under {', '.join(destinations)}")


def _volume_paths_check(config, _check):
    volumes = config.get_volumes()
    if not volumes:
        return
    missing_volumes = []
    for vol_spec in volumes:
        expanded_spec = expand_volume_path(vol_spec, str(config.home_dir))
        host_path = expanded_spec.split(':')[0]
        if not Path(host_path).exists():
            missing_volumes.append(host_path)

    if not missing_volumes:
        _check("volume_paths", True, f"All volume paths exist ({len(volumes)} volumes)")
    else:
        _check("volume_paths", False,
               f"Missing volume paths: {', '.join(missing_volumes)}",
               fix="sudo mkdir -p " + " ".join(missing_volumes))


def _uid_mapping_check(config, _check):
    """UID mapping, for userns=host."""
    try:
        entry = read_subid_entry(config.username, subuid_file())
        if entry is not None:
            subuid_start, subuid_count = entry
            subuid_end = subuid_start + subuid_count - 1
            _check("uid_mapping", True,
                   f"UID mapping configured: container UIDs 1-{subuid_count} → host UIDs {subuid_start}-{subuid_end}")
        elif subuid_file() in subid_files_with_entries(config.username):
            # A line for this user exists but doesn't parse as
            # user:start:count. Distinct from absence: the fix is to repair
            # the entry, not to re-run enable.
            _check("uid_mapping", False,
                   f"Error reading subuid: malformed {subuid_file()} entry for {config.username}",
                   fix=f"Repair the {config.username} line in {subuid_file()}")
        else:
            _check("uid_mapping", False, "Cannot calculate UID mapping (subuid not found)",
                   fix=f"Check {subuid_file()} configuration")
    except Exception as e:
        _check("uid_mapping", False, f"Error reading subuid: {e}")


def _host_userns_check(_check):
    """Trust posture: host userns dissolves the per-workload isolation
    boundary. Only reachable if opted in — an un-acknowledged host-userns
    workload fails validation and never generates/enables — so surface the
    elevated trust rather than let it be invisible. Passes: it's an
    acknowledged, intended state, not a fault.
    """
    _check("host_userns", True,
           'Elevated trust: security.userns="host" in effect '
           f'(acknowledged via {HOST_USERNS_OPT_IN}=true) — the '
           'per-workload isolation boundary is dissolved.')


def collect_diagnose_checks(config, manager: WorkloadManager):
    """Run the diagnose check battery and return (checks, passed).

    checks is the ordered list of {check, passed, message[, fix][, warning]}
    dicts; passed is True iff every check passed. A warning is a check that
    passed and that the operator should see: it carries `"warning": True`, only
    ever on a pass, and changes nothing about `passed`. Pure collection — no root
    check, no printing, no exit — shared by cmd_diagnose and doctor.

    This function is the order and the gating; each check's reading lives in
    the function it calls. The order is what an operator reads, so a line is
    placed where its verdict is useful, not where its subject is grouped.
    """
    checks = []

    def _check(name, passed, message, fix=None, warning=False):
        entry = {"check": name, "passed": passed, "message": message}
        if fix:
            entry["fix"] = fix
        if warning:
            entry["warning"] = True
        checks.append(entry)

    # The rootless-podman session checks (subuid/subgid ranges, linger, the
    # user@<uid> manager and its /run/user/<uid>) describe how a *container*
    # workload runs. A VM has none of it: QEMU uses no user namespaces, and the
    # VM service is a system unit with User=<workload user> and its own
    # RuntimeDirectory=workload-vm/<name>, so it never needs a user manager to be
    # up. workload-ensure-user says as much and deliberately skips both steps for
    # kind == "vm" — which made these checks unfixable as well as wrong: they
    # failed, and the fix they printed (`workload-ensure-user <name>`) was the
    # very code path that had decided not to do the thing.
    session_scoped = not config.is_vm
    podman_read = _PodmanReads(config, _check)

    user_exists = _user_exists_check(config, manager, _check)
    linger_enabled = False
    if user_exists and session_scoped:
        _subid_checks(config, _check)
        linger_enabled = _linger_check(config, _check)
    if user_exists and linger_enabled:
        _user_session_check(config, _check)

    if config.selinux_policy:
        _workload_selinux_module_checks(config, _check)
    _host_selinux_modules_check(_check)
    _gpu_selinux_checks(config, _check)

    if user_exists and session_scoped:
        _runtime_dir_check(config, linger_enabled, _check)
    if user_exists:
        _home_dir_check(config, _check)
    _tree_label_check(config, _check)
    if config.is_vm:
        _vm_socket_dir_check(config, _check)
        _vm_provisioning_checks(config, _check)
        _vm_clock_check(config, _check)

    # A VM has no container image to inventory — the disk is provisioned by
    # the substrate, not pulled, and `config.image` is the sentinel "(vm)".
    if user_exists and not config.is_vm:
        _image_checks(config, manager, _check, podman_read)
        _image_age_checks(config, manager, _check, podman_read)
        _image_shift_checks(config, manager, _check, podman_read)

    if _service_file_checks(config, _check):
        _units_current_checks(config, _check)
    # Host-global artifacts the workload's setup.sh installed. Not in
    # workload_run_files(), so nothing above this line can see them.
    collect_host_artifact_checks(config, _check)
    _bundle_shadowing_check(config, _check)
    _bundle_origin_check(config, _check)

    _egress_plane_checks(config, _check)

    # VMs pull nothing through podman, so the host trust store is not theirs.
    if not config.is_vm:
        _ca_trust_check(_check)

    service_state = _service_state_checks(config, _check)

    # A VM's liveness is the QEMU service's own state, already reported, and
    # `podman container inspect workload-<name>` under the VM's user would
    # simply never find anything.
    if user_exists and not config.is_vm:
        _container_running_checks(config, manager, _check, podman_read)
        _recursive_readonly_checks(config, manager, _check, podman_read)

    _volume_paths_check(config, _check)
    if not config.is_vm:
        _share_checks(config, _check)
    _check_mcs_labels(config, _check)

    userns_mode = config.config.get("security", {}).get("userns", "keep-id")
    if (userns_mode == "host" or uses_cdi(config.config)) and user_exists:
        _uid_mapping_check(config, _check)
    if uses_host_userns(config.config):
        _host_userns_check(_check)

    if not config.enabled:
        checks = collapse_disabled_consequences(checks, config.name)
    elif service_state == "inactive":
        checks = collapse_stopped_consequences(checks, config.name)

    return checks, all(c["passed"] for c in checks)
