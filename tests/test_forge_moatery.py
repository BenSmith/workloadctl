"""The Forgejo workflows test against main's moatery, signature checked.

The homelab's images ship main's moatery beside main's workloadctl, from
the forge's RPM registry, so the Forgejo unit suite and dev runtime rung
fetch it from there with forge-moatery-rpm. The registry signs its
metadata, not its packages, so dnf checks the metadata against the
registry's key and each package against the metadata's checksum. These run
the script against stand-ins for dnf and rpm, and read the steps that call
it.
"""
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests import REPO_ROOT

SCRIPT = REPO_ROOT / ".forgejo" / "scripts" / "forge-moatery-rpm"
REPO = "REPO: ${{ github.server_url }}/api/packages/${{ github.repository_owner }}/rpm"

DNF = """#!/bin/bash
echo "$@" > "$STUB_ARGS"
[ -z "$STUB_REFUSE" ] || exit 1
for a; do case "$a" in --destdir=*) d=${a#--destdir=} ;; esac; done
mkdir -p "$d"
[ -n "$STUB_EMPTY" ] || echo built > "$d/moatery-1.0-1.noarch.rpm"
"""


class ForgeMoatery(unittest.TestCase):

    def setUp(self):
        self.work = Path(tempfile.mkdtemp())
        self.addCleanup(subprocess.run, ["rm", "-rf", str(self.work)])
        bin_dir = self.work / "bin"
        bin_dir.mkdir()
        for name, text in (("dnf", DNF), ("rpm", "#!/bin/bash\n")):
            (bin_dir / name).write_text(text)
            (bin_dir / name).chmod(0o755)
        self.path = f"{bin_dir}:{os.environ['PATH']}"

    def fetch(self, *branch, **extra):
        dest = self.work / "moatery.rpm"
        done = subprocess.run(
            [str(SCRIPT), "https://forge.example/rpm", str(dest), *branch],
            env={**os.environ, "PATH": self.path,
                 "STUB_ARGS": str(self.work / "dnf-args"), **extra},
            capture_output=True, text=True)
        return done, dest

    def test_a_signed_rpm_is_installed_at_dest(self):
        done, dest = self.fetch()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(dest.read_text(), "built\n")

    def test_the_group_is_this_hosts_fedoras(self):
        """moatery installs into its Fedora's Python: a Fedora 45 host
        (Python 3.15) cannot install the Fedora 44 build. No branch, or
        an empty one as a push passes, is main's."""
        release = Path("/etc/os-release").read_text()
        version = re.search(r'^VERSION_ID="?([^"\n]*)"?$', release, re.M)[1]
        for branch in ((), ("",), ("main",)):
            with self.subTest(branch=branch):
                done, _ = self.fetch(*branch)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertIn(
                    f"--repofrompath=forge,https://forge.example/rpm/fedora-{version} ",
                    (self.work / "dnf-args").read_text())

    def test_a_branch_is_read_from_its_group_for_this_fedora(self):
        """The branch build moatery's dispatch published: a workloadctl
        branch that needs it fails every import against main's."""
        release = Path("/etc/os-release").read_text()
        version = re.search(r'^VERSION_ID="?([^"\n]*)"?$', release, re.M)[1]
        done, _ = self.fetch("Filters/design")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(
            "--repofrompath=forge,https://forge.example/rpm/"
            f"branch-filters-design-fedora-{version} ",
            (self.work / "dnf-args").read_text())

    def test_main_publishes_to_every_copr_targets_group(self):
        packit = (REPO_ROOT / ".packit.yaml").read_text()
        targets = sorted(set(re.findall(r"- fedora-(\d+)-x86_64", packit)))
        text = (REPO_ROOT / ".forgejo" / "workflows" / "test.yml").read_text()
        versions = re.search(r"FEDORA_VERSIONS: (.*)", text)[1].split()
        self.assertTrue(targets)
        self.assertEqual(sorted(versions), targets)

    def test_a_push_on_main_or_any_dispatch_publishes(self):
        """A dispatch that passed once published nothing, and left the
        groups without workloadctl, when the step ran only on a push. The
        step has no condition of its own: pushes run the workflow on main
        alone, and branch-names sends a dispatch off main to that
        branch's groups."""
        text = (REPO_ROOT / ".forgejo" / "workflows" / "test.yml").read_text()
        step = text[text.index("- name: Publish RPMs"):]
        self.assertNotRegex(step.split("\n      - name:")[0], r"\n\s+if:")
        on = re.search(r"\non:\n((?:  .*\n)+)", text)[1]
        self.assertRegex(on, r"\A  workflow_dispatch:\n(?:    .*\n)*"
                             r"  push:\n    branches: \[main\]\n\Z")

    def test_metadata_the_registry_key_did_not_sign_is_refused(self):
        """The packages are unsigned: gpgcheck would refuse every one, and
        without repo_gpgcheck nothing is checked at all."""
        text = SCRIPT.read_text()
        for opt in ("--setopt=forge.repo_gpgcheck=1",
                    "--setopt=forge.gpgcheck=0",
                    '--setopt=forge.gpgkey="file://$key"'):
            self.assertIn(opt, text)
        self.assertIn('/../rpm-registry.gpg")', text)
        self.assertTrue((REPO_ROOT / ".forgejo" / "rpm-registry.gpg").read_text()
                        .startswith("-----BEGIN PGP PUBLIC KEY BLOCK-----"))
        done, dest = self.fetch(STUB_REFUSE="1")
        self.assertNotEqual(done.returncode, 0)
        self.assertFalse(dest.exists())

    def test_a_registry_without_moatery_is_refused(self):
        done, dest = self.fetch(STUB_EMPTY="1")
        self.assertNotEqual(done.returncode, 0)
        self.assertFalse(dest.exists())
        self.assertIn("--setopt=forge.skip_if_unavailable=0", SCRIPT.read_text())

    def test_the_forgejo_unit_suite_and_dev_rung_fetch_it(self):
        for workflow, call in (
                ("test.yml",
                 'forge-moatery-rpm "$REPO" "$rpm" "$MOATERY_BRANCH"'),
                ("runtime-dev.yml",
                 'forge-moatery-rpm "$REPO" "$WLRT_MOATERY_RPM"')):
            with self.subTest(workflow=workflow):
                text = (REPO_ROOT / ".forgejo" / "workflows" / workflow).read_text()
                self.assertIn(call, text)
                self.assertIn(REPO, text)
                self.assertNotIn("just moatery-rpm", text)

    def test_the_unit_suite_runs_on_the_moatery_it_fetched(self):
        """The runner keeps the moatery the last run installed: a branch's
        left there must not stand in for main's, or the other way."""
        text = (REPO_ROOT / ".forgejo" / "workflows" / "test.yml").read_text()
        step = text[text.index("- name: Install moatery"):]
        step = step.split("\n      - name: ")[0]
        self.assertIn("MOATERY_BRANCH: ${{ inputs.moatery_branch }}", step)
        self.assertIn('want=$(rpm -qp "$rpm")', step)
        self.assertIn('if [ "$(rpm -q moatery)" != "$want" ]; then', step)
        self.assertLess(step.index("want=$("), step.index('sudo rm -f "$rpm"'))


if __name__ == "__main__":
    unittest.main()
