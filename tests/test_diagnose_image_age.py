#!/usr/bin/env python3
"""diagnose says when a workload's image is older than it should be.

Nothing refreshes an image unattended, so the check is the one
place an operator learns a pull or a rebuild is due.
"""
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import diagnose_battery
import diagnose_egress
import diagnose_inspect
import workload_lib
from diagnose_image_age import IMAGE_STALE_DAYS, image_age_check, image_created
from workloadctl_core import WorkloadConfig

NOW = datetime(2026, 10, 13, 12, 0, tzinfo=timezone.utc)


def created(days):
    return (NOW.timestamp() - days * 86400)


def stamp(days):
    when = datetime.fromtimestamp(created(days), timezone.utc)
    return when.strftime("%Y-%m-%dT%H:%M:%S.123456789Z")


class Reading(unittest.TestCase):

    def test_podmans_nanoseconds_are_read(self):
        got = image_created({"Created": "2026-07-18T09:30:01.123456789Z"})
        self.assertEqual(got, datetime(2026, 7, 18, 9, 30, 1, 123456,
                                       tzinfo=timezone.utc))

    def test_an_offset_is_kept(self):
        got = image_created({"Created": "2026-07-18T09:30:01.5+02:00"})
        self.assertEqual(got.utcoffset().total_seconds(), 7200)

    def test_no_time_judges_nothing(self):
        for info in ({}, {"Created": ""}, {"Created": "yesterday"}, None,
                     mock.Mock()):
            self.assertIsNone(image_created(info))
            self.assertIsNone(
                image_age_check("app", "image_current", "img", "missing",
                                info, now=NOW))


class Judging(unittest.TestCase):

    def judge(self, image, pull, days):
        return image_age_check("app", "image_current", image, pull,
                               {"Created": stamp(days)}, now=NOW)

    def test_a_fresh_image_passes_without_a_warning(self):
        _, passed, _, fix, warning = self.judge("img", "missing",
                                                IMAGE_STALE_DAYS - 1)
        self.assertTrue(passed)
        self.assertFalse(warning)
        self.assertIsNone(fix)

    def test_an_old_image_is_a_warning_not_a_failure(self):
        _, passed, message, _, warning = self.judge("img", "missing",
                                                    IMAGE_STALE_DAYS + 2)
        self.assertTrue(passed)
        self.assertTrue(warning)
        self.assertIn(f"{IMAGE_STALE_DAYS + 1} days", message)

    def test_an_old_tagged_image_says_update_or_change_the_tag(self):
        _, _, _, fix, _ = self.judge(
            "docker.io/vendor/exporter:1.15.1", "missing", 90)
        self.assertIn("workloadctl update app", fix)
        self.assertIn("'1.15.1'", fix)
        self.assertIn("change the tag", fix)

    def test_an_untagged_image_is_latest(self):
        _, _, _, fix, _ = self.judge("registry:5000/vendor/app", "missing", 90)
        self.assertIn("'latest'", fix)

    def test_an_old_digest_says_change_the_image(self):
        _, _, _, fix, _ = self.judge("docker.io/vendor/app@sha256:" + "0" * 64,
                                     "always", 90)
        self.assertIn("pinned by digest", fix)
        self.assertIn("workloadctl edit app", fix)

    def test_an_old_built_image_says_build(self):
        _, passed, _, fix, warning = self.judge("img", "never", 400)
        self.assertTrue(passed and warning)
        self.assertIn("workloadctl build app", fix)


SINGLE_TOML = """\
[workload]
name = "app"

[container]
image = "localhost/app:latest"
"""


class Wiring(unittest.TestCase):
    """The battery runs it for a container workload with its image."""

    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            mock.patch.object(workload_lib, "WORKLOAD_CONFIG_DIR", self.tmp))
        (self.tmp / "app").mkdir()
        (self.tmp / "app" / "workload.toml").write_text(SINGLE_TOML)
        self.manager = mock.Mock()
        self.manager.user_exists.return_value = True
        self.manager.get_image_id.return_value = "sha256:0123456789ab"
        self.manager.podman.return_value.image_info.return_value = {
            "Created": "2020-01-01T00:00:00Z"}
        self.manager.podman.return_value.container_status.return_value = "Up"
        self.enterContext(mock.patch.object(
            WorkloadConfig, "uid", new_callable=mock.PropertyMock,
            return_value=10099))
        self.enterContext(mock.patch.object(
            diagnose_battery.subprocess, "run",
            return_value=mock.Mock(returncode=1, stdout="", stderr="")))
        for module in (diagnose_battery, diagnose_inspect, diagnose_egress):
            self.enterContext(mock.patch.object(
                module, "service_active", return_value=(False, "inactive")))

    def test_an_old_image_warns_and_fails_nothing(self):
        checks, _ = diagnose_battery.collect_diagnose_checks(
            WorkloadConfig("app"), self.manager)
        by_name = {c["check"]: c for c in checks}
        self.assertIn("image_current", by_name)
        current = by_name["image_current"]
        self.assertTrue(current["passed"])
        self.assertIs(current["warning"], True)
        self.assertIn("workloadctl update app", current["fix"])


if __name__ == "__main__":
    unittest.main()
