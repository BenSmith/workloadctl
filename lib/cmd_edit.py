"""
cmd_edit — edit a workload's TOML or one of its control files in $EDITOR.

Edits land in the /etc override tree, never in the shipped bundle, and are
validated before they are kept: a config that no longer validates is restored
from the pre-edit copy. Control-file names are checked against traversal and
symlink escape before anything is opened.
"""
import atexit
import copy
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import tomllib

from cli_log import emit_result
from container_network_config import container_uses_inspect
from egress_policy import vm_uses_inspect
import inspect_arm
from edit_as_user import EditRefused, edit_copy, editor_argv
from workload_lib import bundle_file, replace_file_atomically, workload_config_path
from run_files import mark_units_current, units_outdated, workload_service_units
from workloadctl_core import WorkloadConfig, WorkloadManager, require_root
from provisioning import regenerate_units
from service_runtime import restart_workload_service
from cmd_validate import validate_single


def _ask_yes_no(prompt: str) -> bool:
    """Prompt for y/N. Treat EOF (non-interactive stdin) as 'no' rather than
    crashing with `EOFError: EOF when reading a line`."""
    try:
        return input(prompt).strip().lower() in ("y", "yes")
    except EOFError:
        print()
        return False


def _exit_on_signal(signum, _frame):
    """Exit as the signal would have, 128 + its number, but through atexit."""
    sys.exit(128 + signum)


def _validate_control_file_name(rel: str) -> None:
    """Reject anything that isn't a safe relative path under the override dir.

    Blocks absolute paths and `..` traversal so `edit <name> <file>` can never
    write outside `/etc/workloads.d/<name>/`. Nested names (e.g. `rootfs/x`) are
    allowed — the build context may have subdirectories.
    """
    if not rel or not rel.strip():
        raise ValueError("empty control-file name")
    p = Path(rel)
    if p.is_absolute() or ".." in p.parts:
        raise ValueError("must be a relative path with no '..' components")


def _assert_no_symlink_escape(base: Path, target: Path) -> None:
    """Reject if any component from `base` down to `target` is a symlink.

    `..`/absolute are already blocked, but a relpath like `sub/file` could still
    escape `/etc/workloads.d/<name>/` if a component (`sub`, or the file itself)
    was pre-planted as a symlink. Walk the chain and refuse any symlinked
    component so a write can never follow a link out of the override tree.
    """
    if base.is_symlink():
        raise ValueError(f"override dir is a symlink: {base}")
    cur = base
    for part in target.relative_to(base).parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"refusing to write through symlink: {cur}")


def _cleanup_override_dir(config: WorkloadConfig, override: Path) -> None:
    """Remove now-empty override dirs from `override` up to override_dir.

    Keeps the override tree free of empty `<name>/` (and any seeded subdirs)
    after a lazy-cleanup removal, so the dir's existence stays meaningful.
    """
    base = config.override_dir
    d = override.parent
    while True:
        try:
            d.rmdir()
        except OSError:
            break
        if d == base:
            break
        d = d.parent


def _print_control_file_next_steps(config: WorkloadConfig, rel: str) -> None:
    """Print how to apply a just-edited control file (it isn't auto-applied)."""
    base = Path(rel).name
    setup = config.config.get("host", {}).get("setup", "")
    # Files that drive an image build: the conventional names plus whatever this
    # workload actually declares ([build]/[containers.build] containerfiles,
    # [build].script), so a `Containerfile.gpu` edit still gets the rebuild
    # hint, not the generic one. Best-effort: a config broken enough to make
    # build_jobs() refuse must not take `edit` down with it.
    build_files = {"build.sh", "Containerfile",
                   Path(config.build_containerfile).name}
    try:
        build_files.update(Path(j.containerfile).name for j in config.build_jobs())
    except (KeyError, ValueError):
        pass
    if config.build_script:
        build_files.add(Path(config.build_script).name)
    print()
    print("  Next steps:")
    if base == "policy.cil":
        print(f"    Reload SELinux policy:  sudo workloadctl enable {config.name}")
    elif base in build_files:
        print(f"    Rebuild image:          sudo workloadctl build {config.name}")
        print(f"    Apply to running:       sudo workloadctl recreate {config.name}")
    elif rel == setup:
        print(f"    Re-runs on next enable: sudo workloadctl enable {config.name}")
    else:
        print(f"    Apply changes:          sudo workloadctl recreate {config.name}")
    print(f"    Revert to the bundle:   sudo rm {config.override_dir / rel}")


# What the inspector's policy document is rendered from, and nothing else
# reads: a change to these alone is applied by restarting the inspector.
RULE_KEYS = ("rule", "default", "default_reason")


def _network_tables(config: dict) -> list:
    return [t for t in (config.get("network"),
                        (config.get("vm") or {}).get("network"))
            if isinstance(t, dict)]


def rules_only_change(before: dict, after: dict) -> bool:
    """Whether the TOML changed in its egress rules alone, of a workload
    filtered before and after: a filter turned on or off is a recreate's,
    as is anything else changed beside the rules."""
    def filtered(config):
        return container_uses_inspect(config) or vm_uses_inspect(config)

    def without_rules(config):
        config = copy.deepcopy(config)
        for table in _network_tables(config):
            for key in RULE_KEYS:
                table.pop(key, None)
        return config

    return (before != after and filtered(before) and filtered(after)
            and without_rules(before) == without_rules(after))


def _apply_rules(name: str, config: dict) -> bool:
    """Write the new policy document and restart the listener alone, which
    reads it once at start. Not the socket: the workload Requires= it, so
    restarting the socket restarts the workload. The socket keeps its
    ports and hands them to the new listener. False where the inspector
    is not running: the document is written when the workload next
    starts."""
    socket = f"workload-{name}-inspect.socket"
    active = subprocess.run(["systemctl", "is-active", "--quiet", socket])
    if active.returncode != 0:
        return False
    sub = inspect_arm.VM if vm_uses_inspect(config) else inspect_arm.CONTAINER
    inspect_arm.write_policy(sub, name, sub.network(config))
    subprocess.run(["systemctl", "try-restart",
                    f"workload-{name}-inspect.service"], check=True)
    return True




def _edit_control_file(args, manager: WorkloadManager):
    """Edit a bundle control file, seeding an /etc override copy-on-write.

    The lazy-override ergonomic (systemd `systemctl edit`): on first edit, seed
    `/etc/workloads.d/<name>/<file>` from the bundle's copy, local layer or
    shipped (or an empty file if the bundle has none), then open `$EDITOR`. If
    the result is byte-identical to that default — or an untouched empty new file — the
    override is dropped so it never freezes upgrade-tracking.
    """
    name = args.workload
    rel = args.file

    config_path = workload_config_path(name)
    if not config_path.exists():
        print(f"Error: Workload config not found: {config_path}", file=sys.stderr)
        sys.exit(1)

    try:
        _validate_control_file_name(rel)
    except ValueError as e:
        print(f"Error: invalid control-file name {rel!r}: {e}", file=sys.stderr)
        sys.exit(1)

    config = WorkloadConfig(name)
    override = config.override_dir / rel
    default, _ = bundle_file(config.local_bundle_dir, config.bundle_dir, rel)

    # Containment: even with `..` blocked, a pre-planted symlink component could
    # redirect the write outside the override tree. Check before creating dirs.
    try:
        _assert_no_symlink_escape(config.override_dir, override)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    seeded = False
    if not override.exists():
        override.parent.mkdir(parents=True, exist_ok=True)
        if default.exists():
            shutil.copy2(default, override)
            print(f"  Seeded override from bundle default: {default}")
        else:
            override.touch()
            if rel.endswith(".sh"):
                override.chmod(0o755)
            print(f"  No bundle default — created a new control file: {override}")
        seeded = True

    before = override.read_bytes()
    try:
        code, edited = edit_copy(before, editor_argv(getattr(args, "editor", None)), prefix=f"{name}-",
                                 suffix=f"-{Path(rel).name}")
        if code != 0:
            print(f"Editor exited with error code {code}", file=sys.stderr)
    except EditRefused as e:
        print(f"Error: {e}; nothing was written", file=sys.stderr)
        edited = None
    if edited is None:
        # Don't leave a half-seeded override behind on editor failure.
        if seeded:
            override.unlink(missing_ok=True)
            _cleanup_override_dir(config, override)
        sys.exit(1)
    if edited != before:
        # Mode and owner carried over, so a seeded script stays executable.
        replace_file_atomically(override, edited)

    # Lazy-override cleanup. An override byte-identical to the bundle default is
    # redundant and would freeze upgrade-tracking, so drop it; likewise an
    # untouched empty new file. Mirrors `systemctl edit` discarding a no-op.
    if default.exists() and override.read_bytes() == default.read_bytes():
        override.unlink()
        _cleanup_override_dir(config, override)
        print(f"  No change from the bundle default — no override kept "
              f"(still tracks {default}).")
        return
    if not default.exists() and override.stat().st_size == 0:
        override.unlink()
        _cleanup_override_dir(config, override)
        print("  Empty file — nothing created.")
        return

    # A freshly authored control file with a shebang should be executable even
    # when it isn't named *.sh (a hook with no extension). copy2 already
    # preserves a bundle default's mode, so only touch newly seeded files.
    if seeded and not default.exists():
        try:
            with open(override, "rb") as fh:
                if fh.read(2) == b"#!":
                    override.chmod(override.stat().st_mode | 0o111)
        except OSError:
            pass

    print(f"✓ Override saved: {override}")
    # Both no-op paths above return without an override, so a line here means one
    # was really kept. `applied` is false by construction: this verb only writes
    # the file — _print_control_file_next_steps tells the operator which verb
    # actually pushes it into the running workload.
    emit_result([{"workload": name, "result": "edited",
                  "file": rel, "applied": False}])
    _print_control_file_next_steps(config, rel)


def _restore(config_path, original, stat):
    """The config as it was before the edit, its mtime too: the units are
    judged current against it, so a restored config must not read as
    edited since they were made."""
    # Atomic: an interrupted restore must not leave a half-written config,
    # which would destroy the very file this is rescuing.
    replace_file_atomically(config_path, original)
    os.utime(config_path, ns=(stat.st_atime_ns, stat.st_mtime_ns))


def cmd_edit(args, manager: WorkloadManager):
    """Edit config and apply changes"""
    require_root()

    if getattr(args, "file", None):
        _edit_control_file(args, manager)
        return

    config_path = workload_config_path(args.workload)
    if not config_path.exists():
        print(f"Error: Workload config not found: {config_path}", file=sys.stderr)
        sys.exit(1)

    # mkstemp rather than a predictable name, to avoid a TOCTOU race. dir= puts
    # the backup in the config's own directory: restoring it is a rename, and
    # rename is atomic only within a filesystem, so a backup in /tmp could only
    # ever be copied back byte by byte. The name is dotted so it stays out of
    # the way of anything walking the workload directory.
    original = config_path.read_text()
    original_stat = config_path.stat()
    backup_fd, backup_str = tempfile.mkstemp(
        dir=config_path.parent, prefix=f".workload-{args.workload}-", suffix=".toml")
    os.close(backup_fd)
    backup_path = Path(backup_str)
    shutil.copy2(config_path, backup_path)
    # The explicit unlinks below cover the expected exits; this covers the rest.
    # Now that the backup sits next to the config instead of in /tmp, anything
    # that leaks it — an editor killed by a signal, a failed apply step — leaves
    # a stray file in /etc that nothing else will ever clean up.
    atexit.register(lambda: backup_path.unlink(missing_ok=True))
    # atexit runs on an exit and an exception, not on a signal's default
    # action: a terminal closed under the editor (SIGHUP) or a stop (SIGTERM)
    # would end the process with the backup still in /etc, where `info
    # --files` lists it as a control file. Exiting on them runs atexit.
    for signum in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(signum, _exit_on_signal)

    # The editor gets a copy, as the user who ran sudo (edit_as_user); the
    # config is written only once it exits.
    try:
        code, edited = edit_copy(original.encode(), editor_argv(getattr(args, "editor", None)),
                                 prefix=f"{args.workload}-", suffix=".toml")
    except EditRefused as e:
        print(f"Error: {e}; the config was not changed", file=sys.stderr)
        backup_path.unlink()
        sys.exit(1)
    if code != 0 or edited is None:
        print(f"Editor exited with error code {code}", file=sys.stderr)
        backup_path.unlink()
        sys.exit(1)

    if edited == original.encode():
        print("No changes made")
        backup_path.unlink()
        return
    # Asked before the write: whether the units match the TOML as it was,
    # which a rules-only edit leaves them doing.
    units_were_current = not units_outdated(args.workload)
    replace_file_atomically(config_path, edited)

    print()
    print("Config changed. Validating...")
    print()

    try:
        config = WorkloadConfig(args.workload)
        validation = validate_single(config, manager, json_mode=False)
        if validation["failed"]:
            print()
            if _ask_yes_no("Validation failed. Restore backup? [y/N] "):
                _restore(config_path, original, original_stat)
                print("Backup restored")
            else:
                print("Config saved with errors - fix before enabling")
            backup_path.unlink()
            sys.exit(1)
    except Exception as e:
        print(f"Error loading config: {e}", file=sys.stderr)
        if _ask_yes_no("Restore backup? [y/N] "):
            _restore(config_path, original, original_stat)
            print("Backup restored")
        backup_path.unlink()
        sys.exit(1)

    print()
    print("Validation passed. Changes:")
    # Flushed first: diff writes to the same fd unbuffered, and on a pipe
    # (ssh, a script) the heading would otherwise come out after the diff,
    # leaving "Changes:" looking empty.
    print(flush=True)
    subprocess.run(["diff", "-u", str(backup_path), str(config_path)])
    print()

    applied = False
    try:
        rules_only = rules_only_change(tomllib.loads(original), config.config)
    except tomllib.TOMLDecodeError:
        rules_only = False
    if config.enabled and rules_only:
        # Only the egress rules changed: applied at once, by the inspector
        # alone, without a question or a restart of the workload.
        applied = _apply_rules(config.name, config.config)
        if units_were_current:
            mark_units_current(config.name)
        if applied:
            print("✓ Rules applied: the inspector restarted with them")
        else:
            print("✓ Rules saved: the inspector reads them when the "
                  "workload next starts")
    elif config.enabled:
        if getattr(args, "yes", False):
            print("Apply changes and restart workload? [y/N] y")
            apply = True
        else:
            apply = _ask_yes_no("Apply changes and restart workload? [y/N] ")
        if apply:
            applied = True
            # daemon-reload alone won't regenerate per-workload unit files —
            # only the systemd shell-generator re-runs, and it just emits a
            # oneshot that doesn't fire until next boot. Run workload-generate
            # explicitly so [container.environment] and other inlined values
            # actually take effect. The explicit restart below is the apply
            # step -- see regenerate_units for why it must not start anything.
            regenerate_units(config.name)
            if config.is_vm:
                # VM cloud-init/nvram are built by the setup oneshot
                # (RemainAfterExit=yes); restart it so edits to [vm.cloud_init]
                # / template_vars are re-rendered into a fresh seed before the
                # main service reboots QEMU onto it.
                subprocess.run(
                    ["systemctl", "restart",
                     workload_service_units(config, roles={"setup"})[0]],
                    check=True,
                )
                subprocess.run(["systemctl", "restart", config.service_name], check=True)
            elif manager.user_exists(config):
                # Container: self-healing restart (re-pin runtime dir + clear
                # start-limit thrash) rather than a bare systemctl restart.
                restart_workload_service(config.uid, config.service_name)
            else:
                subprocess.run(["systemctl", "restart", config.service_name], check=True)
            print("✓ Changes applied and service restarted")
        else:
            print(f"Changes saved but not applied. Run 'sudo workloadctl recreate {args.workload}' to apply.")
    else:
        print("✓ Changes saved (workload is disabled)")

    # Only reached once the edit is validated and kept — an editor that exited
    # nonzero, an unchanged file, and a rolled-back validation failure all
    # return above, so a line here means the config on disk really did change.
    # `applied` is the load-bearing part: a saved-but-not-applied edit is why a
    # workload's running units can disagree with its TOML, and that is exactly
    # what someone reads this log to explain.
    emit_result([{"workload": args.workload, "result": "edited",
                  "applied": applied}])

    backup_path.unlink()


