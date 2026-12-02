#!/usr/bin/env python3
"""An enabled workload that is stopped reports being stopped, not broken.

Workloads that cannot run at the same time (two that each want the GPU) are
stopped in turn with `workloadctl stop`, and stay enabled. Diagnose read such a
workload's service `inactive` and its container absent as two failures, each
with a fix pointing at the journal, and doctor counted them: UNHEALTHY
(2 problems) for a workload stopped on purpose (seen on tp, 2026-12-01).

The fold replaces them with one passing `workload_stopped` check, as a disabled
workload's absences fold into `workload_disabled`.

Pinned here:
- Only the service and container checks fold, and only their failures.
- A service that `failed`, or one still `activating`, is not stopped: nothing
  folds.
- A disabled workload takes the disabled fold, not this one.
"""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import diagnose_battery
import workload_lib
from diagnose_battery import collapse_stopped_consequences
from workloadctl_core import WorkloadConfig

SINGLE_TOML = """\
[workload]
name = "app"

[container]
image = "localhost/app:latest"
"""


def _entry(name, passed):
    return {"check": name, "passed": passed, "message": f"{name} message",
            **({} if passed else {"fix": "Check logs: sudo journalctl ..."})}


class CollapseUnitTests(unittest.TestCase):
    def test_the_service_and_its_container_fold_into_one_passing_check(self):
        checks = [
            _entry("user_exists", True),
            _entry("service_active", False),
            _entry("container_running", False),
            _entry("volume_paths", True),
        ]
        out = collapse_stopped_consequences(checks, "app")
        self.assertEqual([c["check"] for c in out],
                         ["user_exists", "workload_stopped", "volume_paths"])
        self.assertTrue(out[1]["passed"])
        self.assertNotIn("fix", out[1])
        self.assertIn("service_active", out[1]["message"])
        self.assertIn("container_running", out[1]["message"])
        self.assertIn("workloadctl start app", out[1]["message"])

    def test_each_container_of_a_multi_container_workload_folds(self):
        checks = [
            _entry("service_active", False),
            _entry("container_running[web]", False),
            _entry("container_running[db]", False),
        ]
        out = collapse_stopped_consequences(checks, "app")
        self.assertEqual([c["check"] for c in out], ["workload_stopped"])

    def test_other_failures_stay(self):
        """On-disk state is what the next start builds on."""
        checks = [
            _entry("service_active", False),
            _entry("subid_overlap", False),
            _entry("volume_paths", False),
        ]
        out = collapse_stopped_consequences(checks, "app")
        self.assertEqual([c["check"] for c in out],
                         ["workload_stopped", "subid_overlap", "volume_paths"])

    def test_a_container_running_under_a_stopped_service_stays(self):
        """A pass is residue, not an absence, and stays visible."""
        checks = [_entry("service_active", False),
                  _entry("container_running", True)]
        out = collapse_stopped_consequences(checks, "app")
        self.assertEqual([c["check"] for c in out],
                         ["workload_stopped", "container_running"])

    def test_nothing_to_fold_returns_the_list_as_is(self):
        checks = [_entry("user_exists", True)]
        self.assertEqual(collapse_stopped_consequences(checks, "app"), checks)


class BatteryIntegrationTests(unittest.TestCase):
    """Through collect_diagnose_checks, where the fold is gated on the
    service's state."""

    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            mock.patch.object(workload_lib, "WORKLOAD_CONFIG_DIR", self.tmp))
        (self.tmp / "app").mkdir()
        (self.tmp / "app" / "workload.toml").write_text(SINGLE_TOML)
        self.manager = mock.Mock()
        self.manager.user_exists.return_value = True
        self.manager.get_image_id.return_value = "sha256:0123456789ab"
        self.manager.podman.return_value.container_status.return_value = ""
        self.enterContext(mock.patch.object(
            WorkloadConfig, "uid", new_callable=mock.PropertyMock,
            return_value=10099))
        self.enterContext(mock.patch.object(
            diagnose_battery.subprocess, "run",
            return_value=mock.Mock(returncode=0, stdout="", stderr="")))

    def _collect(self, state, enabled=True):
        if enabled:
            (self.tmp / "app" / workload_lib.ENABLED_MARKER_NAME).touch()
        self.enterContext(mock.patch.object(
            diagnose_battery, "service_active", return_value=(False, state)))
        checks, passed = diagnose_battery.collect_diagnose_checks(
            WorkloadConfig("app"), self.manager)
        return [c["check"] for c in checks], passed

    def test_a_stopped_enabled_workload_reads_stopped(self):
        names, _ = self._collect("inactive")
        self.assertEqual(names.count("workload_stopped"), 1)
        self.assertNotIn("service_active", names)
        self.assertNotIn("container_running", names)

    def test_a_failed_service_is_not_folded(self):
        names, passed = self._collect("failed")
        self.assertFalse(passed)
        self.assertNotIn("workload_stopped", names)
        self.assertIn("service_active", names)
        self.assertIn("container_running", names)

    def test_a_starting_service_is_not_folded(self):
        names, _ = self._collect("activating")
        self.assertNotIn("workload_stopped", names)
        self.assertIn("service_active", names)

    def test_a_disabled_workload_takes_the_disabled_fold(self):
        names, _ = self._collect("inactive", enabled=False)
        self.assertNotIn("workload_stopped", names)
        self.assertIn("workload_disabled", names)


if __name__ == "__main__":
    unittest.main()
