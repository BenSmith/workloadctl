"""cleanup finds and removes what workloads with no TOML left in /run: the
runtime dir, the egress policy, and the .env/.passt/.secrets files. Before
this, a probe deleted by hand left its policy for `drift` to report as a
whole document against /dev/null, and `cleanup` said "Nothing to clean up"."""

import io
import json
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import cmd_cleanup
import workload_lib
from workloadctl_core import WorkloadManager


def _args(**kw):
    return types.SimpleNamespace(**{"json": True, "apply": False, **kw})


class _Host:
    """A config dir with `configured`, and a /run with the given state."""

    def __init__(self, configured=("kept",)):
        self.configured = configured

    def __enter__(self):
        self._td = tempfile.TemporaryDirectory()
        root = Path(self._td.name)
        self.etc = root / "etc"
        for name in self.configured:
            (self.etc / name).mkdir(parents=True)
            (self.etc / name / "workload.toml").write_text(
                f'[workload]\nname = "{name}"\n\n[container]\nimage = "x/y:z"\n')
        self.vm = root / "run" / "workload-vm"
        self.policy = self.vm / "_policy"
        self.env = root / "run" / "workload-env"
        self.units = root / "run" / "systemd" / "system"
        for d in (self.policy, self.env, self.units, self.vm / "_seed"):
            d.mkdir(parents=True)
        self._patches = [
            patch.object(workload_lib, "WORKLOAD_CONFIG_DIR", self.etc),
            patch.object(cmd_cleanup, "require_root", lambda: None),
            patch.object(cmd_cleanup, "WORKLOADS_BASE", root / "var-none"),
            patch.object(cmd_cleanup, "RUNTIME_ROOT", self.vm),
            patch.object(cmd_cleanup, "POLICY_ROOT", self.policy),
            patch.object(cmd_cleanup, "UNIT_DIR", self.units),
            patch.object(cmd_cleanup, "workload_env_dir", lambda: self.env),
            patch.object(cmd_cleanup.shutil, "which", return_value=None),
            patch("pwd.getpwall", return_value=[]),
        ]
        for p in self._patches:
            p.start()
        return self

    def __exit__(self, *_):
        for p in self._patches:
            p.stop()
        self._td.cleanup()

    def leave(self, name, *, policy=True, rundir=True, env=(".env",)):
        if rundir:
            (self.vm / name).mkdir()
        if policy:
            (self.policy / name).mkdir()
            (self.policy / name / "inspect.json").write_text("{}")
        for suffix in env:
            (self.env / f"workload-{name}{suffix}").write_text("")

    def run(self, **kw):
        buf = io.StringIO()
        with redirect_stdout(buf):
            cmd_cleanup.cmd_cleanup(_args(**kw), WorkloadManager())
        return buf.getvalue()


class TestCleanupRuntime(unittest.TestCase):
    def test_what_a_gone_workload_left_in_run_is_an_orphan(self):
        with _Host() as host:
            host.leave("gone", env=(".env", ".passt", ".secrets", "-web.secrets"))
            data = json.loads(host.run())
            self.assertEqual(sorted(data["orphan_runtime"]), sorted(map(str, [
                host.vm / "gone", host.policy / "gone",
                host.env / "workload-gone.env", host.env / "workload-gone.passt",
                host.env / "workload-gone.secrets", host.env / "workload-gone-web.secrets",
            ])))
            self.assertEqual(data["removed_runtime"], [])
            self.assertTrue((host.policy / "gone").exists())

    def test_a_configured_workload_s_and_shared_dirs_are_kept(self):
        with _Host(configured=("kept", "web")) as host:
            host.leave("kept", env=(".env", ".passt", ".secrets", "-db.secrets"))
            # web-db is no workload, but web's container db could be.
            (host.env / "workload-web-db.secrets").write_text("")
            data = json.loads(host.run())
            self.assertEqual(data["orphan_runtime"], [])
            self.assertNotIn(str(host.vm / "_policy"), data["orphan_runtime"])

    def test_a_toml_that_does_not_parse_still_claims_its_state(self):
        with _Host(configured=()) as host:
            (host.etc / "typo").mkdir(parents=True)
            (host.etc / "typo" / "workload.toml").write_text("[workload\n")
            host.leave("typo")
            data = json.loads(host.run())
            self.assertEqual(data["orphan_runtime"], [])

    def test_a_workload_whose_unit_is_still_there_is_not_an_orphan_yet(self):
        with _Host() as host:
            host.leave("going")
            (host.units / "workload-going.service").write_text("")
            data = json.loads(host.run())
            self.assertEqual(data["orphan_runtime"], [])

    def test_apply_removes_them(self):
        with _Host() as host:
            host.leave("gone", env=(".env", ".passt"))
            data = json.loads(host.run(apply=True))
            self.assertEqual(len(data["removed_runtime"]), 4)
            self.assertFalse((host.vm / "gone").exists())
            self.assertFalse((host.policy / "gone").exists())
            self.assertEqual(sorted(p.name for p in host.env.iterdir()), [])
            self.assertTrue((host.vm / "_seed").exists())

    def test_text_names_them_and_nothing_found_says_so(self):
        with _Host() as host:
            self.assertIn("Nothing to clean up", host.run(json=False))
            host.leave("gone", rundir=False, env=())
            out = host.run(json=False)
            self.assertIn("Orphaned runtime state in /run (1):", out)
            self.assertIn(str(host.policy / "gone"), out)
            self.assertIn("Run with --apply", out)


if __name__ == "__main__":
    unittest.main()


class TestTheSuiteNeverSweepsTheHost(unittest.TestCase):
    """A test that runs cleanup without moving its roots finds nothing:
    the host's own /run is never read, so never removed from, whoever
    runs the suite."""

    def test_every_root_cleanup_reads_points_nowhere(self):
        roots = [cmd_cleanup.RUNTIME_ROOT, cmd_cleanup.POLICY_ROOT,
                 cmd_cleanup.UNIT_DIR, cmd_cleanup.workload_env_dir()]
        for root in roots:
            with self.subTest(root=root):
                self.assertFalse(str(root).startswith("/run"), root)
                self.assertFalse(root.exists(), root)
        self.assertEqual(cmd_cleanup._orphan_runtime(set()), [])
