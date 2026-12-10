#!/usr/bin/python3
"""
reporting_rig.py — do the three egress reporting surfaces tell the truth
about a real, running, filtered guest?

WHAT NEEDS A HOST HERE, and it is not the arithmetic. Every figure and every
sentence these three surfaces produce is unit-tested against a document written
by hand. What no unit test can reach is the seam: whether the document those
readers open is the one a LIVE LISTENER wrote, at the path it really writes it
to, with the permissions it really writes it with, and whether the numbers in it
move when a guest actually dials something. Unit gates do not see the seam.

Concretely, the three things only a host answers:

  * `explain` reports origin "disk". Off a host every test takes the "config"
    fall-back, because there is no /run/workload-vm/<name>/inspect.json to
    prefer — so the whole preferred branch, and the 0640 root-owned read that
    goes with it, never executes against a file the listener wrote.
  * `doctor` and `workload-exporter` agree. There is one producer, and
    the unit test proves the two renderers agree about a HAND-WRITTEN document.
    Agreeing about a live one is a different claim: it needs both to have read
    the same file, at the same moment, through their own code paths.
  * the counters MOVE. A reader that always returns zeros passes every
    assertion written against a document full of zeros. This rig makes a guest
    dial an allowed host and a denied one and then insists the figures changed
    — a counter with no writer reads zero, which is why the allowed/denied
    split is driven rather than assumed.

WHY ITS OWN GUEST rather than reusing inspect_rig's. The policy this rig needs
is not the policy that rig needs: `explain` is only interesting where more than
one rule names a host, because which rule decides a request is the one thing
the report exists to make visible. inspect_rig's arms differ by one table on
purpose and adding a rule to either would spoil that.

Not in `just test` and not in the runtime harness: it needs root, /dev/kvm, and the
INSTALLED RPM — `workloadctl` and `workload-exporter` are invoked by name, off
PATH and out of /usr/libexec, exactly as an operator gets them. A rig that
imported lib/ would prove the checkout works and say nothing about the package.
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

BASE_IMAGE = Path("/var/lib/broker-rig/base.qcow2")
DNS_ALLOW = "1.1.1.1:53"

NAME = "wlrep-probe"
# A second, unfiltered VM. Its whole job is the negative: an unfiltered
# workload must get NO inspector series and NO Egress section, and "no series"
# is only a finding if some other workload in the same run got some.
PLAIN = "wlrep-plain"

# Four hosts, and each is decided a different way:
#   ALLOWED   one rule allows every request to it, so that rule decides it.
#   GOVERNED  two rules, one per method and path, so it is decided request by
#             request; the report must print BOTH.
#   SPLICED   one splice rule, so its bytes are relayed undecrypted; it needs a
#             live upstream of its own for `spliced` to count it.
#   UNLISTED  no rule names it, so `default` (a block) decides it.
ALLOWED = "example.com"
GOVERNED = "api.example.com"
SPLICED = "example.org"
UNLISTED = "unlisted.invalid"

# A routable-looking literal the unlisted probe is pointed at with --resolve.
# Never dialled for real: every egress port is redirected to the inspector
# before the packet leaves the host, so what is on the far side is irrelevant
# and using a literal keeps DNS out of the probe entirely.
PROBE_ADDR = "93.184.216.34"

# The listener's STATUS_INTERVAL. The status file is written once before the
# accept loop and then on this cadence, so a check that dials and reads a few
# seconds later reads the PRE-LOOP write: zeros, freshly stamped, and
# indistinguishable from a producer whose counting is broken. inspect_rig
# learned this the hard way and the note is repeated rather than cited because
# a rig that has to be read alongside another rig to be safe is not safe.
STATUS_INTERVAL = 30.0
# The per-request record of NAME. Made immutable for one request so a write
# fails: `record_failures` is 0 when healthy and when unread alike.
RECORD = Path("/var/log/workloadctl/egress") / NAME / "requests.log"
STATUS_SETTLE = STATUS_INTERVAL + 6

EXPORTER = "/usr/libexec/workloadctl/workload-exporter"
# Where the SHIPPED producer drops its file, and the unit that runs it. Checked
# in addition to invoking the binary by hand, because they are not the same
# test: the unit is a root oneshot with no User= and no SELinuxContext=, so it
# runs in a service domain, while a rig running the binary from a root shell
# runs it unconfined. A read the service domain is denied succeeds by hand and
# fails in production, and [[unused-permission-vs-unexercised-path]] is that
# gap -- a path nothing exercises and a permission nothing needs look identical
# in the audit log.
EXPORTER_UNIT = "workload-exporter.service"
EXPORTER_DROP = Path("/run/workload-exporter/workloads.prom")


@dataclass(frozen=True)
class Arm:
    name: str
    filtered: bool


# The ARMS/`toml_for(arm)` shape every other rig here uses, and adopted for a
# reason beyond consistency: tests/test_manual_rig_configs.py discovers rigs by
# their `toml_for` and validates what they generate, and it calls it with an arm.
# Written with a two-argument toml_for this file was DISCOVERED and then errored
# in the gate -- which is the good failure. A rig that quietly did not fit the
# selector would have been skipped silently, which is
# [[gates-have-gaps-in-their-own-shape]] and how the gate written for one rig
# ended up not covering it.
ARMS = (Arm(NAME, True), Arm(PLAIN, False))

results = []

QUIET = False
_section = None
_section_shown = False


def say(msg):
    global _section, _section_shown
    if msg.startswith("=="):
        _section, _section_shown = msg, False
    if not QUIET:
        print(msg, flush=True)


def _show_section():
    global _section_shown
    if QUIET and _section and not _section_shown:
        print(_section, flush=True)
        _section_shown = True


def record(label, ok, detail):
    results.append((label, ok, detail))
    if not ok:
        _show_section()
    if ok and QUIET:
        return
    print(f"  {'PASS' if ok else 'FAIL'}  {label}: {detail}", flush=True)


def run(argv, check=True, timeout=120):
    p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"{argv!r} rc={p.returncode}\n{p.stdout}\n{p.stderr}")
    return p


def cli(*args, check=False, timeout=180):
    return run(["workloadctl", *args], check=check, timeout=timeout)


def guest(script, name=NAME, timeout=90):
    return subprocess.run(
        ["workloadctl", "exec", name, "--", "bash", "-lc", script],
        capture_output=True, text=True, timeout=timeout)


def preflight():
    if Path("/proc/self/uid_map").read_text().split()[1] != "0":
        sys.exit("run as root")
    for p in (BASE_IMAGE, Path(EXPORTER)):
        if not p.exists():
            sys.exit(f"missing {p}")
    if not Path("/dev/kvm").exists():
        sys.exit("no /dev/kvm")


def toml_for(arm):
    name, filtered = arm.name, arm.filtered
    lines = [
        f"# {name} — generated by reporting_rig.py. Throwaway; safe to purge.",
        "[workload]",
        f'name = "{name}"',
        "enabled = false",
        "",
        "[vm]",
        f'local_image = "{BASE_IMAGE}"',
        "vcpus = 1",
        'memory = "768M"',
        'user = "workload"',
        "rollback_keep = 1",
        "",
        "[vm.network]",
    ]
    if not filtered:
        lines.append('egress = "open"')
        return "\n".join(lines) + "\n"
    # EVERY [vm.network] SCALAR FIRST. A scalar written below a
    # [[vm.network.rule]] table belongs to that table, not to the section.
    lines += [
        'egress = "filtered"',
        "",
        "[[vm.network.allow]]",
        f'address = "{DNS_ALLOW}"',
        'reason  = "the guest needs a resolver to reach at all"',
        "",
        "[[vm.network.rule]]",
        'method = "*"',
        f'host = "{ALLOWED}"',
        'path = "*"',
        'action = "allow"',
        "",
        # Two rules over one host, which is the whole point: `explain` has to
        # print both against the one name. One rule would be
        # indistinguishable from a report that simply echoed the file.
        "[[vm.network.rule]]",
        'method = "GET"',
        f'host = "{GOVERNED}"',
        'path = "/v1/*"',
        'action = "allow"',
        "",
        "[[vm.network.rule]]",
        'method = "POST"',
        f'host = "{GOVERNED}"',
        'path = "/v2/*"',
        'action = "allow"',
        "",
        "[[vm.network.rule]]",
        'method = "*"',
        f'host = "{SPLICED}"',
        'path = "*"',
        'action = "splice"',
        'reason = "the rig counts a spliced connection"',
    ]
    return "\n".join(lines) + "\n"


def deploy():
    say("== deploying ==")
    for arm in ARMS:
        d = Path("/etc/workloads.d") / arm.name
        d.mkdir(parents=True, exist_ok=True)
        (d / "workload.toml").write_text(toml_for(arm))
    for arm in ARMS:
        say(f"  enabling {arm.name} ...")
        p = cli("enable", arm.name, timeout=900)
        if p.returncode != 0:
            sys.exit(f"enable {arm.name} failed:\n{p.stdout}\n{p.stderr}")
    # `enable` returns when the units are STARTED, which is minutes before the
    # guest answers anything: first boot runs cloud-init. Driving traffic into
    # a guest that is still booting is silent -- every request fails, the
    # socket-activated listener never runs, no status document is ever written,
    # and the whole doctor/exporter half of this rig fails eight assertions
    # later with "status_present=False".
    say("  waiting for the guest to answer ssh (first boot: cloud-init) ...")
    deadline = time.time() + 600
    while time.time() < deadline:
        r = guest("echo UP", timeout=60)
        if r.returncode == 0 and "UP" in r.stdout:
            say(f"  {NAME} up")
            return
        time.sleep(10)
    subprocess.run(["journalctl", "-u", f"workload-{NAME}.service",
                    "-n", "40", "--no-pager"])
    sys.exit(f"{NAME} never became reachable")


def drive_traffic():
    """Make the counters move, in both directions, and SAY whether they did.

    Both arms are driven rather than one: a reader stuck at zero passes every
    assertion made against zeros, and a reader that counts only allows looks
    identical to a working one until something is denied. The dispositions and
    the drop reasons are separate maps in the document and separate rows in the
    table, so a rig that only ever allowed would leave half of both untested.

    EVERY REQUEST IS RECORDED, pass or fail. The first version of this function
    ignored curl's result entirely, so a guest that had not finished booting
    produced no traffic, no socket activation and no status document -- and the
    rig reported that as eight failures about `doctor` and the exporter, none of
    which named the actual cause. A step whose failure is invisible until
    something downstream misreports it is the rig bug that looks exactly like a
    product bug, which this tree has now hit four times.
    """
    say("== driving traffic ==")
    codes = {}
    for label, script in (
        # One rule allows it: relayed to a real origin, and it moves
        # `terminated`. The only probe with a live upstream.
        ("allowed", f"https://{ALLOWED}/"),
        # Decided by its two rules. NOTHING SERVES THIS NAME -- it is allowed
        # on paper and has no upstream at all -- so
        # both governed probes end 502 at the dial, not as policy decisions.
        # That is not a defect in the probe: reaching the upstream at all is
        # what proves the host was ADMITTED, and the contrast with the unlisted
        # probe's 403 below is the assertion. Whether a permitted request is
        # permitted and a forbidden one forbidden is moatery's rigs' question,
        # on a stub origin built to answer it; this rig owns the reporting.
        ("governed-permitted", f"https://{GOVERNED}/v1/ping"),
        ("governed-denied", f"https://{GOVERNED}/v9/ping"),
        # Named by no rule. --resolve rather than DNS: the synthesising
        # resolver answers only for names the rules carry, so an unlisted name
        # never resolves and never becomes a connection -- the drop would be
        # the RESOLVER's, not the inspector's, and the inspector's
        # blocked counter would stay at zero. Every egress port is
        # redirected, so any address reaches the listener and the SNI decides.
        ("unlisted", f"--resolve {UNLISTED}:443:{PROBE_ADDR} https://{UNLISTED}/"),
        # Relayed undecrypted to a real origin, so the guest sees its 200.
        ("spliced", f"https://{SPLICED}/"),
        # A session minted for ALLOWED, asked for a name no rule writes: the
        # binding refuses it 421, which is the drop `diagnose` explains by
        # reading `lists.default`.
        ("misdirected", f"--http1.1 -H 'Host: {UNLISTED}' https://{ALLOWED}/"),
    ):
        p = guest(f"curl -sS -o /dev/null -m 25 -w '%{{http_code}}' {script} "
                  f"2>&1 | tail -1")
        code = p.stdout.strip()[-3:] if p.stdout.strip() else ""
        codes[label] = code
        say(f"  {label}: rc={p.returncode} {p.stdout.strip()[:60]}")
    # Not "every request succeeded" -- three of the four are refused one way or
    # another. What has to be true is that the guest ran curl at all, which is
    # what separates "nothing was blocked" from "nothing was attempted".
    record("the guest was reachable and ran every probe",
           all(codes.values()),
           ", ".join(f"{k}={v or 'no output'}" for k, v in codes.items()))
    record("an allowlisted host with a live upstream is relayed",
           codes.get("allowed") == "200",
           f"{ALLOWED} -> {codes.get('allowed')}")
    # ADMISSION, read off the difference between the two refusals. A governed
    # host is dialled and fails at the upstream (502); a host no rule names
    # never gets that far and is blocked by `default` (403). One code each way is
    # the whole of what separates "admitted, then broke" from "never admitted",
    # and it is the distinction an operator brings `explain` to answer.
    record("a GOVERNED host is admitted — it reaches the dial and fails there, "
           "while an UNLISTED one is refused before it",
           codes.get("governed-permitted") == "502"
           and codes.get("unlisted") == "403",
           f"governed={codes.get('governed-permitted')} "
           f"unlisted={codes.get('unlisted')}")
    record("a spliced host with a live upstream is relayed",
           codes.get("spliced") == "200",
           f"{SPLICED} -> {codes.get('spliced')}")
    record("a request naming another host inside a session is refused 421",
           codes.get("misdirected") == "421",
           f"Host {UNLISTED} on {ALLOWED}'s session -> "
           f"{codes.get('misdirected')}")
    refuse_one_record()
    say(f"  waiting {STATUS_SETTLE:.0f}s for the status write ...")
    time.sleep(STATUS_SETTLE)


def refuse_one_record():
    """One request whose record the log refuses, so `record_failures` moves.

    The listener holds the file open, so HUP makes it reopen, which is where
    the immutable flag bites; the next write after the flag is cleared opens
    it again.
    """
    p = run(["chattr", "+i", str(RECORD)], check=False)
    record("the record file was made immutable",
           p.returncode == 0, f"rc={p.returncode} {p.stderr.strip()[:120]}")
    try:
        run(["systemctl", "kill", "--kill-whom=main", "-s", "HUP",
             f"workload-{NAME}-inspect.service"], check=False)
        p = guest(f"curl -sS -o /dev/null -m 25 -w '%{{http_code}}' "
                  f"https://{ALLOWED}/ 2>&1 | tail -1")
        say(f"  allowed, record refused: rc={p.returncode} "
            f"{p.stdout.strip()[:60]}")
    finally:
        run(["chattr", "-i", str(RECORD)], check=False)


# --- explain -------------------------------------------------------------

def explain_checks():
    say("== explain, against the document the listener wrote ==")

    p = cli("explain", NAME, ALLOWED)
    out = p.stdout
    record("explain reads the document on DISK, not a re-render of the TOML",
           "/run/workload-vm/" in out and "has not started this boot" not in out,
           # The branch no off-host test can take: every unit test falls back to
           # "config" because there is no /run file to prefer.
           next((line.strip() for line in out.splitlines()
                 if "document" in line), out[:120]))

    # The host form is moatery's report, whose wording moatery does not
    # promise; its --json object is promised, so the rows read that.
    def explain(*args):
        p = cli("explain", NAME, *args, "--json")
        try:
            return json.loads(p.stdout).get("explain") or {}
        except ValueError:
            return {"unreadable": f"rc={p.returncode} {p.stderr.strip()[:100]}"}

    def rule_names(e):
        return [r.get("name") for r in e.get("rules") or []]

    e = explain(ALLOWED)
    tls = e.get("tls") or {}
    record("a host one rule decides names that rule as deciding it",
           tls.get("by") == f"* {ALLOWED} *" and (e.get("rules") or [{}])[0]
           .get("action") == "allow", f"tls={tls} rules={rule_names(e)}"[:200])

    e = explain(GOVERNED)
    record("a host two rules divide is decided request by request",
           "tls" in e and (e.get("tls") or {}).get("by") is None,
           f"tls={e.get('tls')}")
    wrote = {(r.get("method"), r.get("path")) for r in e.get("rules") or []
             if r.get("host") == GOVERNED}
    record("BOTH rules are reported, as the TOML wrote them",
           wrote == {("GET", "/v1/*"), ("POST", "/v2/*")}, str(sorted(wrote)))

    e = explain(UNLISTED)
    record("a host no rule names is decided by default, a block",
           rule_names(e) == ["default"]
           and (e.get("tls") or {}).get("by") == "default"
           and e.get("listed") is False,
           f"rules={rule_names(e)} tls={e.get('tls')} listed={e.get('listed')}")

    # The two requests drive_traffic sent to GOVERNED: one a rule allows,
    # which reached the dial, and one only default decides, refused 403.
    for path, want in (("/v1/ping", ("allow", f"GET {GOVERNED} /v1/*")),
                       ("/v9/ping", ("block", "default"))):
        d = (explain(GOVERNED, path).get("request") or {}).get("decision") or {}
        record(f"a request for {path} is decided as the inspector decided "
               "the guest's", (d.get("action"), d.get("rule")) == want,
               f"decision={d}"[:200])

    # An override the GET rule does not cover: the inspector blocks a
    # request whose readings are decided differently.
    r = explain(GOVERNED, "/v1/ping", "--override", "DELETE").get("request") or {}
    read = {x.get("method") for x in r.get("readings") or []}
    record("--override reaches the inspector's parser as a header",
           r.get("overrides") == ["DELETE"] and {"GET", "DELETE"} <= read
           and (r.get("decision") or {}).get("action") == "block",
           f"overrides={r.get('overrides')} readings={sorted(read)} "
           f"decision={(r.get('decision') or {}).get('action')}")

    p = cli("explain", NAME)
    out = p.stdout
    record("the enumeration walks the document's literal names",
           ALLOWED in out and GOVERNED in out,
           out.splitlines()[0][:120] if out else "(no output)")

    p = cli("explain", NAME, "--json")
    try:
        doc = json.loads(p.stdout)
    except ValueError:
        doc = {}
    record("--json reports origin disk and the real path",
           doc.get("origin") == "disk"
           and str(doc.get("path", "")).startswith("/run/workload-vm/"),
           f"origin={doc.get('origin')} path={doc.get('path')}")
    record("--json reports the default as written: absent, a block",
           (doc.get("default") or {}).get("action") == "block",
           f"default={doc.get('default')}")

    p = cli("explain", PLAIN)
    record("an unfiltered workload is refused with a nonzero code",
           p.returncode == 1,
           f"rc={p.returncode} {(p.stdout + p.stderr).strip()[:100]}")


# --- doctor --------------------------------------------------------------

def sentence(text, phrase):
    """The `; `-joined piece of `diagnose` output that carries `phrase`."""
    for line in text.splitlines():
        for piece in line.split("; "):
            if phrase in piece:
                return piece.strip()
    return ""


def doctor_figures():
    """doctor's egress figures for NAME, as JSON. Also the doctor assertions."""
    say("== doctor's egress section ==")
    p = cli("doctor", NAME, "--json", timeout=300)
    try:
        doc = json.loads(p.stdout)
    except ValueError:
        record("doctor --json parses", False, (p.stdout + p.stderr)[:200])
        return {}
    egress = doc.get("egress") or {}
    figs = egress.get("figures") or {}
    record("doctor reports the inspector's status document as present",
           egress.get("status_present") is True,
           f"status_present={egress.get('status_present')}")
    record("the counters MOVED — a reader stuck at zero passes every "
           "zero-shaped assertion",
           figs.get("connections_total", 0) > 0,
           f"connections_total={figs.get('connections_total')} "
           f"terminated={figs.get('terminated')} "
           f"blocked={figs.get('blocked')}")
    record("something was dropped, so the denial half of the document is real",
           figs.get("drops_total", 0) > 0,
           f"drops_total={figs.get('drops_total')} "
           f"reasons={ {k: v for k, v in (egress.get('drop_reasons') or {}).items() if v} }")
    # One row per disposition the probes drove. A reader of either key stuck
    # at zero passes the comparison with the exporter, which reads the same.
    for key, why in (("allowed", f"{ALLOWED} answered 200"),
                     ("spliced", f"{SPLICED} was spliced")):
        record(f"`{key}` counted the request that was {key}",
               isinstance(figs.get(key), int) and figs[key] > 0,
               f"{key}={figs.get(key)} ({why})")
    record("`record_failures` counted the record the log refused",
           isinstance(figs.get("record_failures"), int)
           and figs["record_failures"] > 0,
           f"record_failures={figs.get('record_failures')}")
    record("the minter reported, because this workload terminates",
           "mints" in figs,
           f"mints={figs.get('mints')} hits={figs.get('hits')}")
    record("doctor names the policy the listener actually loaded",
           bool(egress.get("policy_digest")),
           f"digest={str(egress.get('policy_digest'))[:16]}")

    p = cli("doctor", NAME, timeout=300)
    text = p.stdout
    record("the human report prints the section and disclaims a verdict",
           "Egress (inspected)" in text and "evidence, not a verdict" in text,
           next((ln.strip() for ln in text.splitlines()
                 if "evidence, not" in ln), text[:120]))
    # THE POINT OF THE DISCLAIMER, tested rather than trusted: the run above
    # dropped at least one connection, and doctor's verdict must not have moved
    # because of it. A doctor that went UNHEALTHY over a drop count would teach
    # an operator that the filter working is a fault.
    unhealthy_for_drops = ("Overall: UNHEALTHY" in text
                           and not [c for c in doc.get("checks", [])
                                    if not c.get("passed")])
    record("a dropped connection did not make the workload UNHEALTHY",
           not unhealthy_for_drops,
           next((ln for ln in text.splitlines() if ln.startswith("Overall:")),
                "(no verdict line)"))

    # The drop reaches diagnose's explanation. Which wording `lists.default`
    # picks is broker_rig's row: under this block default a missing key reads
    # the same.
    p = cli("diagnose", NAME, timeout=300)
    note = sentence(p.stdout, "refused (421)")
    record("diagnose explains the 421 as a name the guest was not given",
           "host NO rule names" in note,
           note[:200] or "no 421 sentence")

    p = cli("doctor", PLAIN, "--json", timeout=300)
    try:
        plain = json.loads(p.stdout)
    except ValueError:
        plain = {}
    record("an unfiltered workload gets no egress section at all",
           plain.get("egress", "missing") is None,
           f"egress={plain.get('egress', 'missing')!r}")
    return figs


# --- the exporter --------------------------------------------------------

SAMPLE = re.compile(r"^([a-z_0-9]+)\{([^}]*)\}\s+(\S+)$")


def parse_exposition(text):
    """{(metric, labels): value} plus the family order, as Prometheus reads it."""
    samples, order = {}, []
    for line in text.splitlines():
        m = SAMPLE.match(line.strip())
        if not m:
            continue
        metric, labels, value = m.groups()
        samples[(metric, labels)] = value
        order.append(metric)
    return samples, order


def exporter_checks(doctor_figs):
    say("== the exporter, and one producer across both renderers ==")
    with tempfile.NamedTemporaryFile(suffix=".prom") as tmp:
        p = run([EXPORTER, tmp.name], check=False, timeout=300)
        text = Path(tmp.name).read_text()
    record("the exporter ran against the installed tree",
           p.returncode == 0 and bool(text),
           f"rc={p.returncode} bytes={len(text)} {p.stderr[:120]}")

    samples, order = parse_exposition(text)
    mine = {(m, lbl): v for (m, lbl), v in samples.items()
            if m.startswith("workload_vm_inspect_") and f'workload="{NAME}"' in lbl}
    record("the inspected workload has inspector series",
           bool(mine),
           f"{len(mine)} series for {NAME}")
    record("status_present is 1 for a listener that has written its document",
           samples.get(("workload_vm_inspect_status_present",
                        f'workload="{NAME}"')) == "1",
           f"status_present="
           f"{samples.get(('workload_vm_inspect_status_present', f'workload=\"{NAME}\"'))}")
    plain_series = [m for (m, lbl) in samples
                    if m.startswith("workload_vm_inspect_")
                    and f'workload="{PLAIN}"' in lbl]
    record("an UNFILTERED workload gets no inspector series — a series would "
           "assert a filter exists and is idle",
           not plain_series,
           f"{len(plain_series)} series for {PLAIN}")

    reasons = [lbl for (m, lbl) in samples
               if m == "workload_vm_inspect_drop_events_total"
               and f'workload="{NAME}"' in lbl]
    failures = samples.get(("workload_vm_inspect_record_failures_total",
                            f'workload="{NAME}"'))
    record("the refused record is on the wire",
           failures is not None and int(failures) > 0,
           f"record_failures_total={failures}")
    record("the drop breakdown reaches the wire with its reason label",
           bool(reasons),
           f"{len(reasons)} reason series, e.g. {reasons[0] if reasons else '-'}")

    # Exposition validity. node_exporter's textfile collector drops the WHOLE
    # file on a malformed one, so a single interleaved family costs every metric
    # on the host, not one series.
    runs = [m for i, m in enumerate(order) if i == 0 or order[i - 1] != m]
    record("every family's samples are contiguous, so the file parses at all",
           len(runs) == len(set(order)),
           f"{len(runs)} runs over {len(set(order))} families")
    headered = True
    for metric in {m for (m, _l) in mine}:
        if f"# TYPE {metric} " not in text or f"# HELP {metric} " not in text:
            headered = False
            break
    record("every inspector family carries HELP and TYPE", headered,
           "all headered" if headered else f"{metric} has none")

    # THE SHIPPED PATH, which the invocation above is not. Starting the unit
    # runs the same code in the domain systemd gives it, writing the real drop
    # file that node_exporter globs -- the only form of this test that says
    # anything about production.
    run(["systemctl", "start", EXPORTER_UNIT], check=False, timeout=300)
    try:
        dropped = EXPORTER_DROP.read_text()
    except OSError as exc:
        dropped = ""
        say(f"  could not read {EXPORTER_DROP}: {exc}")
    drop_samples, _order = parse_exposition(dropped)
    unit_series = [m for (m, lbl) in drop_samples
                   if m.startswith("workload_vm_inspect_")
                   and f'workload="{NAME}"' in lbl]
    record("the exporter UNIT — not just the binary — writes the inspector "
           "series to the real drop file",
           bool(unit_series),
           f"{len(unit_series)} series in {EXPORTER_DROP}, "
           f"{len(dropped)} bytes total")

    # THE CROWN JEWEL, and the only check here that needs both surfaces at once:
    # there is one producer, and the unit suite proves the two renderers
    # agree about a document written by hand. Agreeing about a LIVE one is a
    # different claim — it needs both to have opened the same file, through
    # their own code paths, and come back with the same numbers.
    disagreements = []
    for key, metric in (("allowed", "workload_vm_inspect_allowed_total"),
                        ("terminated", "workload_vm_inspect_terminated_total"),
                        ("blocked", "workload_vm_inspect_blocked_total"),
                        ("spliced", "workload_vm_inspect_spliced_total"),
                        ("mints", "workload_vm_inspect_mints_total"),
                        ("record_failures",
                         "workload_vm_inspect_record_failures_total")):
        if key not in doctor_figs:
            continue
        published = samples.get((metric, f'workload="{NAME}"'))
        if published is None or int(published) != doctor_figs[key]:
            disagreements.append(f"{key}: doctor={doctor_figs[key]} "
                                 f"exporter={published}")
    record("doctor and the exporter report the SAME figures for the same "
           "live workload",
           not disagreements,
           "; ".join(disagreements) if disagreements
           else "every compared figure agrees")
    # Not a flake guard, a statement about what was compared: the two surfaces
    # read the file at different instants, so a figure that moved between them
    # would show here as a disagreement. Both reads happen after the guest has
    # stopped dialling, which is what makes the comparison legitimate.
    record("the comparison had figures to compare",
           len([k for k in ("terminated", "blocked", "mints")
                if k in doctor_figs]) >= 2,
           f"compared {sorted(set(doctor_figs) & {'allowed', 'terminated', 'blocked', 'spliced', 'mints', 'record_failures'})}")


AUDIT_LOG = Path("/var/log/audit/audit.log")
# The inspector and the responder. A denial on either is silent here: the
# guest sees a refused dial or no answer, which this rig's probes also read
# as a working block.
DOMAINS = ("wlinspect_t", "wlresolve_t")


def selinux(since):
    """No denial for the inspector or responder since the run started.

    Read from the log itself: ausearch has reported zero events on a host
    whose log held hundreds."""
    mode = run(["getenforce"], check=False).stdout.strip()
    record("the host is enforcing", mode == "Enforcing",
           f"getenforce says {mode!r}")
    if not AUDIT_LOG.exists():
        record("audit log is readable", False, f"no {AUDIT_LOG}")
        return
    denials = []
    for line in AUDIT_LOG.read_text(errors="replace").splitlines():
        if "avc:" not in line or "denied" not in line:
            continue
        m = re.search(r"\bmsg=audit\((\d+)", line)
        if m and float(m.group(1)) < since:
            continue
        if any(d in line for d in DOMAINS):
            denials.append(line[-300:])
    record(f"no {' or '.join(DOMAINS)} denial during this run", not denials,
           "\n      ".join(denials) if denials else "0 AVCs since the start")


def teardown():
    say("== teardown ==")
    for arm in ARMS:
        subprocess.run(["workloadctl", "disable", arm.name, "--purge"],
                       capture_output=True, text=True, timeout=300)
        shutil.rmtree(Path("/etc/workloads.d") / arm.name, ignore_errors=True)
        say(f"  purged {arm.name}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true",
                    help="leave the guests running for inspection")
    ap.add_argument("--no-deploy", action="store_true",
                    help="reuse guests left by an earlier --keep run")
    ap.add_argument("--quiet", action="store_true",
                    help="print only failures and the tally")
    args = ap.parse_args()
    global QUIET
    QUIET = args.quiet

    preflight()
    since = time.time()
    try:
        if not args.no_deploy:
            deploy()
        drive_traffic()
        explain_checks()
        figs = doctor_figures()
        exporter_checks(figs)
        selinux(since)
    except BaseException:
        _show_section()
        raise
    finally:
        if not args.keep:
            teardown()

    bad = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(bad)}/{len(results)} passed", flush=True)
    if not QUIET:
        for label, _, detail in bad:
            print(f"  FAIL  {label}: {detail}", flush=True)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
