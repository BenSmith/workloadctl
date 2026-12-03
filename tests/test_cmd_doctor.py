#!/usr/bin/env python3
"""Unit tests for cmd_doctor (aggregate diagnosis report).

Doctor is orchestration over collectors that are each tested in their own
suites (collect_diagnose_checks via test_cmd_admin, collect_drift via
test_cmd_drift, substrate liveness via test_substrate). Pinned here:

- CLI wiring: `workloadctl doctor <name>` dispatches to cmd_doctor.
- The healthy path collapses to a green summary and exits 0.
- A failing unit (the broken-ExecStartPre shape: Result=exit-code on the
  main service) surfaces the unit, its journal tail, and exits 1 — the
  won't-come-up case doctor exists for.
- A warning (a check that passed and that the operator should see) is listed
  under "Setup checks" with its fix, counted in the summary and in the
  "Overall:" line and in the JSON, and changes neither `healthy`, `problems`
  nor the exit status.
"""

import argparse
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import cmd_doctor

import cli_main
import cli_parser


class WiringTest(unittest.TestCase):
    def test_doctor_dispatches_to_cmd_doctor(self):
        fake = mock.Mock(name="cmd_doctor")
        with mock.patch.object(cli_parser, "cmd_doctor", fake), \
                mock.patch.object(cli_main, "WorkloadManager"):
            cli_main.main(["workloadctl", "doctor", "app"])
        args = fake.call_args.args[0]
        self.assertEqual(args.workload, "app")
        self.assertFalse(args.json)


WARN = {"check": "bundle_shadowing", "passed": True,
        "message": "Local bundle files shadow the shipped bundle: build.sh",
        "fix": "diff -ru /usr/shipped /etc/local", "warning": True}
WARN2 = {"check": "gpu_selinux", "passed": True,
         "message": "NVIDIA device access allowed via the legacy blanket "
                    "container_use_devices",
         "fix": "sudo setsebool -P container_use_xserver_devices on", "warning": True}
FAIL = {"check": "home_dir", "passed": False,
        "message": "Home directory missing", "fix": "sudo mkdir /home/x"}


def _fake_config(enabled=True):
    return SimpleNamespace(
        name="app", kind="container", mode="single", lifecycle="cattle",
        enabled=enabled,
        # The parsed TOML, as WorkloadConfig carries it. Present even though
        # this fixture is a container: doctor asks `uses_inspect` about
        # every workload, and a stub without it would make the egress section
        # unreachable in exactly the tests written to cover the report.
        config={},
    )


# The main unit differing from what this build generates, the stamp aside.
UNIT_DIFF = [("workload-app.service", "[Service]\nA=1\n", "[Service]\nA=2\n")]


class DoctorReportTest(unittest.TestCase):
    """cmd_doctor with the collectors stubbed at their seams."""

    HEALTHY_CHECKS = ([{"check": "user_exists", "passed": True,
                        "message": "User exists"}], True)
    HEALTHY_LIVENESS = {"service_active": True, "service_state": "active",
                        "container_running": True, "container_status": "Up",
                        "healthy": True}

    def setUp(self):
        self.enterContext(mock.patch.object(cmd_doctor, "require_root", lambda: None))
        self.enterContext(mock.patch.object(
            cmd_doctor, "WorkloadConfig", lambda name: _fake_config()))
        self.enterContext(mock.patch.object(
            cmd_doctor, "units_outdated", lambda name: False))
        # Pinned, not left to the real reader: it stats /run/systemd/system, so
        # a dev box that happens to have a workload-app.service there would flip
        # every case in this class.
        self.enterContext(mock.patch.object(
            cmd_doctor, "units_from_other_build", lambda name: None))
        self.enterContext(mock.patch.object(
            cmd_doctor, "workload_config_path",
            lambda name: f"/etc/workloads.d/{name}/workload.toml"))
        self.enterContext(mock.patch.object(
            cmd_doctor, "_generator_lines", lambda name: []))
        self.enterContext(mock.patch.object(
            cmd_doctor, "collect_diagnose_checks",
            lambda config, manager: self.HEALTHY_CHECKS))
        self.enterContext(mock.patch.object(
            cmd_doctor, "collect_drift", lambda name: []))
        # Pinned for the same reason units_from_other_build is: it reads
        # /run/workload-vm, so a host with an inspected VM running would flip
        # every case in this class.
        self.enterContext(mock.patch.object(
            cmd_doctor, "collect_policy_drift", lambda name: []))
        substrate = mock.Mock()
        substrate.liveness.return_value = dict(self.HEALTHY_LIVENESS)
        self.enterContext(mock.patch.object(
            cmd_doctor, "get_substrate", lambda config, manager: substrate))
        self.substrate = substrate

    def _run(self, json_mode=False):
        out = io.StringIO()
        ns = argparse.Namespace(workload="app", json=json_mode)
        code = None
        try:
            with redirect_stdout(out):
                cmd_doctor.cmd_doctor(ns, mock.Mock())
        except SystemExit as e:
            code = e.code
        return code, out.getvalue()

    def test_a_stale_inspector_policy_is_a_problem(self):
        """The unit tree is in sync, the units are active, nothing
        else in doctor can see this — the inspector's policy document has a
        different producer and a different root, so the unit-tree scan does not
        reach it. Without this the operator's only symptom is a guest being
        allowed or refused by the policy of a previous start.
        """
        with mock.patch.object(cmd_doctor, "_unit_rows", lambda config: []), \
             mock.patch.object(
                 cmd_doctor, "collect_policy_drift",
                 lambda name: [("app/inspect.json", "{}\n", "{}\n")]):
            code, out = self._run()
        self.assertEqual(code, 1)
        self.assertIn("app/inspect.json", out)

    def test_units_from_an_older_build_is_a_problem(self):
        """An RPM upgrade with no re-enable: healthy on every other axis.

        Nothing else in doctor can see this — the mtime check is quiet (neither
        file moved), drift is quiet (the stamp is normalized out of the
        comparison), and the units are active. Without this line the operator's
        only symptom is a workload running last release's unit shape.
        """
        with mock.patch.object(cmd_doctor, "_unit_rows", lambda config: [
            {"unit": "workload-app.service", "role": "main", "present": True,
             "active_state": "active", "sub_state": "running", "result": "",
             "n_restarts": 0, "problem": False},
        ]), mock.patch.object(
            cmd_doctor, "units_from_other_build",
            lambda name: "0.1.0-1.20250101000000",
        ), mock.patch.object(cmd_doctor, "collect_drift", lambda name: UNIT_DIFF):
            code, out = self._run()
        self.assertEqual(code, 1)
        self.assertIn("generated by 0.1.0-1.20250101000000", out)
        self.assertIn("workloadctl recreate app", out)

    def test_units_another_build_wrote_the_same_are_not_stale(self):
        """A rebuild, or a build that changed nothing the generator writes:
        recreating would change only the stamp, so it is not a problem."""
        with mock.patch.object(cmd_doctor, "_unit_rows", lambda config: []), \
             mock.patch.object(cmd_doctor, "units_from_other_build",
                               lambda name: "0.1.0-1.20250101000000"):
            code, out = self._run()
            _, json_out = self._run(json_mode=True)
        self.assertEqual(code, 0, out)
        self.assertIn("which generates the same units", out)
        self.assertNotIn("stale", out)
        build = json.loads(json_out)["units_build"]
        self.assertEqual((build["stale"], build["same_units"]), (False, True))

    OTHER_BUILD = "0.1.0-1.20250101000000"
    UNITS_NOT_CURRENT = {"check": "units_current", "passed": False,
                         "message": f"Units were generated by {OTHER_BUILD}"}
    CONFIG_NOT_CURRENT = {"check": "config_current", "passed": False,
                          "message": "Config edited since last enable"}

    def _problems(self, checks, *, other_build=None, stale=False, drift=()):
        with mock.patch.object(cmd_doctor, "units_from_other_build",
                               lambda name: other_build), \
             mock.patch.object(cmd_doctor, "units_outdated", lambda name: stale), \
             mock.patch.object(cmd_doctor, "collect_drift", lambda name: list(drift)):
            code, out = self._run_with_checks(checks, json_mode=True)
        self.assertEqual(code, 1)
        return json.loads(out)["problems"]

    def test_units_of_another_build_are_one_problem_where_diagnose_says_so_too(self):
        """diagnose's units_current asks what doctor's other_build does: on
        tp, alloy's one stale stamp read "UNHEALTHY (2 problems)"."""
        # The units differ, so drift counts as well: what differs, beside why.
        self.assertEqual(self._problems([self.UNITS_NOT_CURRENT],
                                        other_build=self.OTHER_BUILD,
                                        drift=UNIT_DIFF), 2)

    def test_an_edited_config_is_one_problem_where_diagnose_says_so_too(self):
        self.assertEqual(self._problems([self.CONFIG_NOT_CURRENT], stale=True), 1)

    def test_doctor_still_counts_them_where_diagnose_did_not_ask(self):
        # diagnose asks neither without the service file.
        self.assertEqual(self._problems([], stale=True), 1)
        self.assertEqual(self._problems([], other_build=self.OTHER_BUILD,
                                        drift=UNIT_DIFF), 2)

    def test_units_build_reported_in_json(self):
        with mock.patch.object(cmd_doctor, "_unit_rows", lambda config: []), \
                mock.patch.object(
                    cmd_doctor, "units_from_other_build",
                    lambda name: "0.1.0-1.20250101000000"), \
                mock.patch.object(cmd_doctor, "collect_drift", lambda name: UNIT_DIFF):
            code, out = self._run(json_mode=True)
        payload = json.loads(out)
        self.assertTrue(payload["units_build"]["stale"])
        self.assertFalse(payload["units_build"]["same_units"])
        self.assertEqual(payload["units_build"]["generated_by"],
                         "0.1.0-1.20250101000000")
        self.assertEqual(payload["units_build"]["running"],
                         cmd_doctor.WORKLOADCTL_VERSION)

    def test_healthy_green_summary_exit_0(self):
        with mock.patch.object(cmd_doctor, "_unit_rows", lambda config: [
            {"unit": "workload-app.service", "role": "main", "present": True,
             "active_state": "active", "sub_state": "running", "result": "",
             "n_restarts": 0, "problem": False},
        ]):
            code, out = self._run()
        self.assertEqual(code, 0)
        self.assertIn("Overall: HEALTHY", out)
        self.assertIn("✓ workload-app.service", out)
        self.assertIn("✓ 1 checks passed", out)
        self.assertNotIn("journal", out.lower())

    def _run_with_checks(self, checks, json_mode=False):
        passed = all(c["passed"] for c in checks)
        with mock.patch.object(cmd_doctor, "_unit_rows", lambda config: []), \
                mock.patch.object(cmd_doctor, "collect_diagnose_checks",
                                  lambda config, manager: (checks, passed)):
            return self._run(json_mode=json_mode)

    def test_a_warning_is_listed_with_its_fix_and_the_workload_stays_healthy(self):
        passing = self.HEALTHY_CHECKS[0][0]
        code, out = self._run_with_checks([passing, WARN])
        self.assertEqual(code, 0)
        self.assertIn(
            "Setup checks\n"
            "  ✓ 2 checks passed (1 warning)\n"
            "  ! Local bundle files shadow the shipped bundle: build.sh\n"
            "    Fix: diff -ru /usr/shipped /etc/local\n"
            "Drift\n", out)
        self.assertTrue(out.endswith("Overall: HEALTHY (1 warning)\n"), out)
        self.assertNotIn("✗", out)

    def test_warnings_are_counted_in_the_plural(self):
        _, out = self._run_with_checks([WARN, WARN2])
        self.assertIn("  ✓ 2 checks passed (2 warnings)\n", out)
        self.assertIn("  ! NVIDIA device access allowed", out)
        self.assertTrue(out.endswith("Overall: HEALTHY (2 warnings)\n"), out)

    def test_no_warning_changes_nothing_in_the_report(self):
        code, out = self._run_with_checks(list(self.HEALTHY_CHECKS[0]))
        self.assertEqual(code, 0)
        self.assertIn("Setup checks\n  ✓ 1 checks passed\nDrift\n", out)
        self.assertTrue(out.endswith("Overall: HEALTHY\n"), out)
        self.assertNotIn("!", out)

    def test_a_failure_beside_a_warning_lists_both_and_counts_only_the_failure(self):
        code, out = self._run_with_checks([WARN, FAIL])
        self.assertEqual(code, 1)
        self.assertIn(
            "Setup checks\n"
            "  ✗ Home directory missing\n"
            "    Fix: sudo mkdir /home/x\n"
            "  ! Local bundle files shadow the shipped bundle: build.sh\n"
            "    Fix: diff -ru /usr/shipped /etc/local\n"
            "  (1/2 passed)\n", out)
        self.assertTrue(out.endswith("Overall: UNHEALTHY (1 problem)\n"), out)

    def test_json_overall_carries_the_warning_count(self):
        passing = self.HEALTHY_CHECKS[0][0]
        code, out = self._run_with_checks([passing, WARN], json_mode=True)
        data = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual({k: data[k] for k in ("failed", "problems", "warnings")},
                         {"failed": False, "problems": 0, "warnings": 1})
        self.assertEqual(data["checks"], [passing, WARN])

    def test_json_overall_counts_zero_when_nothing_warns(self):
        code, out = self._run_with_checks([FAIL], json_mode=True)
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual({k: data[k] for k in ("failed", "problems", "warnings")},
                         {"failed": True, "problems": 1, "warnings": 0})

    def test_failed_unit_surfaces_tail_and_exits_1(self):
        # The broken-ExecStartPre shape: workload-ensure-user failed, so the
        # main unit shows failed/Result=exit-code and its journal carries the
        # provisioning ERROR line.
        with mock.patch.object(cmd_doctor, "_unit_rows", lambda config: [
            {"unit": "workload-app.service", "role": "main", "present": True,
             "active_state": "failed", "sub_state": "failed",
             "result": "exit-code", "n_restarts": 0, "problem": True,
             "journal_tail": ["ERROR: Failed to enable linger for _wl-app"]},
        ]):
            code, out = self._run()
        self.assertEqual(code, 1)
        self.assertIn("✗ workload-app.service", out)
        self.assertIn("Result=exit-code", out)
        self.assertIn("ERROR: Failed to enable linger", out)
        self.assertIn("Overall: UNHEALTHY", out)

    STOPPED_LIVENESS = {"service_active": False, "service_state": "inactive",
                        "container_running": False, "container_status": None,
                        "healthy": False}

    def _run_with_liveness(self, liveness, *, enabled=True, json_mode=False):
        self.substrate.liveness.return_value = dict(liveness)
        with mock.patch.object(cmd_doctor, "WorkloadConfig",
                               lambda name: _fake_config(enabled=enabled)), \
             mock.patch.object(cmd_doctor, "_unit_rows", lambda config: []):
            return self._run(json_mode=json_mode)

    def test_a_disabled_stopped_workload_is_healthy(self):
        """Workloads that cannot run at the same time are stopped in turn, and
        a disabled one is stopped by definition: counting it would mark every
        such workload, and a report that always says UNHEALTHY stops being
        read."""
        code, out = self._run_with_liveness(self.STOPPED_LIVENESS, enabled=False)
        self.assertEqual(code, 0, out)
        self.assertIn("· stopped (inactive, not enabled)", out)
        self.assertIn("Overall: HEALTHY", out)

    def test_an_enabled_stopped_workload_is_healthy(self):
        """`stop` on an enabled workload is as deliberate as `disable`."""
        code, out = self._run_with_liveness(self.STOPPED_LIVENESS)
        self.assertEqual(code, 0, out)
        self.assertIn("· stopped (inactive)", out)

    def test_a_failed_service_is_still_a_problem(self):
        code, out = self._run_with_liveness(
            dict(self.STOPPED_LIVENESS, service_state="failed"))
        self.assertEqual(code, 1)
        self.assertIn("✗ UNHEALTHY: failed", out)

    def test_an_active_service_without_its_container_is_still_a_problem(self):
        code, out = self._run_with_liveness(
            dict(self.HEALTHY_LIVENESS, container_running=False, healthy=False))
        self.assertEqual(code, 1)
        self.assertIn("container not running", out)

    def test_json_says_stopped_and_counts_no_problem(self):
        import json as _json
        code, out = self._run_with_liveness(
            self.STOPPED_LIVENESS, enabled=False, json_mode=True)
        data = _json.loads(out)
        self.assertEqual(code, 0)
        self.assertTrue(data["health"]["stopped"])
        self.assertFalse(data["health"]["healthy"])
        self.assertEqual(data["problems"], 0)

    def test_json_shape(self):
        with mock.patch.object(cmd_doctor, "_unit_rows", lambda config: []):
            code, out = self._run(json_mode=True)
        self.assertEqual(code, 0)
        import json as _json
        data = _json.loads(out)
        self.assertEqual(data["workload"], "app")
        for key in ("generator", "units", "checks", "drift", "health", "failed",
                    "problems", "warnings"):
            self.assertIn(key, data)
        self.assertFalse(data["failed"])

    def test_egress_block_gated_on_substrate_uses_inspect(self):
        """The default `mock.Mock()` substrate used by every other
        test in this class is truthy on `.uses_inspect()`, so those tests
        would pass identically whether or not the report is actually routed
        through the predicate. Pin both directions explicitly."""
        with mock.patch.object(cmd_doctor, "_unit_rows", lambda config: []):
            self.substrate.uses_inspect.return_value = False
            _, out_off = self._run(json_mode=True)
            self.substrate.uses_inspect.return_value = True
            _, out_on = self._run(json_mode=True)
        import json as _json
        self.assertIsNone(_json.loads(out_off)["egress"])
        self.assertIsNotNone(_json.loads(out_on)["egress"])

    def _run_with_status(self, status, json_mode=False):
        self.substrate.uses_inspect.return_value = True
        with mock.patch.object(cmd_doctor, "_unit_rows", lambda config: []), \
             mock.patch.object(cmd_doctor, "read_inspect_status",
                               lambda name: status), \
             mock.patch.object(cmd_doctor, "read_resolve_status",
                               lambda name: None), \
             mock.patch.object(cmd_doctor.time, "time", lambda: 1000.0):
            return self._run(json_mode=json_mode)

    def test_the_counters_say_when_they_were_written(self):
        _, out = self._run_with_status({"written_at": 955.5}, json_mode=True)
        import json as _json
        self.assertEqual(_json.loads(out)["egress"]["written_at"], 955.5)
        _, text = self._run_with_status({"written_at": 955.5})
        self.assertIn("counters as of 44 s ago", text)

    def test_a_status_without_a_time_says_none(self):
        _, out = self._run_with_status({}, json_mode=True)
        import json as _json
        self.assertIsNone(_json.loads(out)["egress"]["written_at"])
        _, text = self._run_with_status({"written_at": "soon"})
        self.assertNotIn("counters as of", text)


class UnitRowsTest(unittest.TestCase):
    """_unit_rows against fake run-files and a mocked systemctl."""

    def _run_file(self, path, role, emitted=True):
        return SimpleNamespace(path=path, kind="unit", role=role, emitted=emitted)

    def test_absent_unit_not_problem_when_disabled(self):
        missing = Path("/nonexistent/workload-app.service")
        with mock.patch.object(
                cmd_doctor, "workload_run_files",
                lambda config: [self._run_file(missing, "main")]):
            rows = cmd_doctor._unit_rows(_fake_config(enabled=False))
        self.assertEqual(rows[0]["active_state"], "absent")
        self.assertFalse(rows[0]["problem"])

    def test_restart_looping_unit_is_problem(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        unit = Path(tmp) / "workload-app.service"
        unit.write_text("[Service]\n")
        show = mock.Mock(returncode=0, stdout=(
            "ActiveState=active\nSubState=running\nResult=success\n"
            "ExecMainStatus=0\nNRestarts=4\n"))
        tail = mock.Mock(returncode=0, stdout="pasta: pivot_root ENOENT\n")
        with mock.patch.object(cmd_doctor, "workload_run_files",
                               lambda config: [self._run_file(unit, "main")]), \
                mock.patch.object(cmd_doctor.subprocess, "run",
                                  side_effect=[show, tail]):
            rows = cmd_doctor._unit_rows(_fake_config())
        self.assertTrue(rows[0]["problem"])
        self.assertEqual(rows[0]["n_restarts"], 4)
        self.assertEqual(rows[0]["journal_tail"], ["pasta: pivot_root ENOENT"])


class UnloadableConfigTest(unittest.TestCase):
    """A config that will not load is a negative result, not a crash.

    doctor is what an operator runs when something is *already* wrong, so the
    unloadable-config case is squarely inside its job. Before this was fixed,
    `WorkloadConfig` raising (name/directory mismatch, malformed TOML, missing
    file) escaped to the CLI's top-level handler, which printed a traceback and
    "This looks like a workloadctl bug" — found by the runtime doctor/broken
    cell against a real host. validate/diagnose already routed the same failure
    through `load_config_or_exit`; doctor now does too.
    """

    def setUp(self):
        self.enterContext(mock.patch.object(cmd_doctor, "require_root", lambda: None))

    def _run_with_load_error(self, exc, json_mode=False):
        out, err = io.StringIO(), io.StringIO()
        ns = argparse.Namespace(workload="app", json=json_mode)

        def boom(name):
            raise exc

        code = None
        with mock.patch.object(cmd_doctor, "WorkloadConfig", boom):
            try:
                with redirect_stdout(out), redirect_stderr(err):
                    cmd_doctor.cmd_doctor(ns, mock.Mock())
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue()

    def test_unloadable_config_exits_1_with_a_reason(self):
        code, out, err = self._run_with_load_error(
            ValueError("Workload name 'app-wrong' must match directory 'app'"))
        self.assertEqual(code, 1)
        self.assertIn("cannot load workload 'app'", err)
        self.assertIn("must match directory", err)
        self.assertNotIn("Traceback", err)

    def test_unloadable_config_json_mode_prints_nothing_on_stdout(self):
        """doctor could not run, so stdout is empty and stderr says why, as
        moathut's commands do."""
        code, out, err = self._run_with_load_error(
            ValueError("bad toml"), json_mode=True)
        self.assertEqual((code, out), (1, ""))
        self.assertIn("bad toml", err)

    def test_masked_still_wins_over_the_generic_path(self):
        """WorkloadMasked must keep its own exit-0 branch.

        It is a subclass-of-Exception too, so the ordering of the two handlers
        is load-bearing: fold it into the generic one and a deliberately masked
        workload starts reporting as a fault.
        """
        code, out, err = self._run_with_load_error(
            cmd_doctor.WorkloadMasked("app is masked"))
        self.assertEqual(code, 0)
        self.assertIn("Workload masked", out)


if __name__ == "__main__":
    unittest.main()
