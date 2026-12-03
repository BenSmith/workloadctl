"""
test_json_one_object.py — every --json prints one JSON object on stdout,
and nothing else there.

The promise in docs/INTERFACE.md: a command that ran prints exactly one
object, and says what it found in `failed`, exiting 1 where that is
true; a command that could not run prints nothing on stdout and says why
on stderr. A line of progress printed ahead of the object (recreate's
validate report did, once) breaks every reader that parses stdout, so
each verb is run here against a live workload and its whole stdout
parsed.

The first is marked `runtime`, so only runs under `--target=vm:<mode>`
(`just test-runtime`); the second runs against any target.
"""

import json

import pytest

from fixtures import _enable_workload, _install_toml, _purge_workload

WORKLOAD = "rt-basic"

# Reports: the read verbs' --json.
REPORTS = [
    "list --json", f"status --json {WORKLOAD}", "status --json",
    f"health --json {WORKLOAD}", f"info --json {WORKLOAD}",
    f"info --files --json {WORKLOAD}", f"validate --json {WORKLOAD}",
    "validate --all --json", f"drift --json {WORKLOAD}",
    f"diagnose --json {WORKLOAD}", f"doctor --json {WORKLOAD}",
    "images --json",
]
# Actions: the mutating verbs' --json, in an order that leaves it running.
ACTIONS = [f"{verb} --json {WORKLOAD}"
           for verb in ("restart", "stop", "start", "recreate")]
# Reports that say what they found in `failed`.
VERDICTS = ("health", "validate", "drift", "diagnose", "doctor")


def _one_object(target, command):
    r = target.wl(command, sudo=True, check=False)
    try:
        data = json.loads(r.stdout)
    except json.JSONDecodeError:
        pytest.fail(f"`{command}` (rc={r.rc}) printed more or other than "
                    f"one JSON value on stdout:\n{r.stdout}\n{r.stderr}")
    assert isinstance(data, dict), f"`{command}` printed {type(data).__name__}"
    return r.rc, data


@pytest.mark.runtime
def test_every_json_is_one_object(target):
    _install_toml(target, f"{WORKLOAD}.toml")
    try:
        _enable_workload(target, WORKLOAD, timeout=180)
        for command in REPORTS + ACTIONS:
            rc, data = _one_object(target, command)
            verb = command.split()[0]
            if verb in VERDICTS:
                assert isinstance(data.get("failed"), bool), (command, data)
                assert rc == (1 if data["failed"] else 0), (command, rc, data)
    finally:
        _purge_workload(target, WORKLOAD)


def test_a_command_that_cannot_run_prints_nothing_on_stdout(target):
    for verb in ("status", "health", "info", "drift", "diagnose", "doctor"):
        r = target.wl(f"{verb} --json clitest-no-such-workload", sudo=True,
                      check=False)
        assert r.rc == 1, (verb, r.rc)
        assert r.stdout.strip() == "", (verb, r.stdout)
        assert r.stderr.strip(), verb
