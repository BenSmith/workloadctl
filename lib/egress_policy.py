#!/usr/bin/env python3
"""What a filtered workload is allowed to reach, as workloadctl renders it.

One subsystem, one file, on the WRITING side of the inspector's document:
the predicates that decide whether a workload is inspected at all, the JSON
document the listener reads, and where the listener's documents live. The
vocabulary that document is written in -- the hostname rule, the TLS modes,
the rule and how rules match, the digest -- is moatery's inspect_document,
and the `Policy` the listener reads it back into is inspect_policy. The
document is the interface: the listener knows nothing of the TOML that
produced it.

Every path here is spelled at least twice -- once by the code that renders
or arms, once by the code that reads back -- which is the reason a constant
here is a constant rather than a literal: a drift between the two turns a
real refusal into a figure that reads zero, which is indistinguishable from
a refusal that never fired. What the listener refuses WITH, and the record
it writes, are egress_record's.

Both substrates. The `vm_`/`VM_` prefixes record which one came first, not who
is served -- containers adopted the same listener and the same document.

Below workload_lib and below the substrate facade: this module imports
config_parser, container_network_config, credential_entries,
inspect_document and vm_defs and nothing above them. The
policy document's digest is a pure function of the rendered text, and the
render is a pure function of the TOML, which is what lets
`collect_policy_drift()` compare bytes.

Installed to /usr/libexec/workloadctl/egress_policy.py.
"""

import json
import os
from pathlib import Path

from config_parser import SOCKET_DIR, infer_workload_mode, parse_rules
from container_network_config import (
    HOST_GUEST_ADDR, HOST_NAMES, container_host_ports,
    container_effective_tls_mode,
    container_internal_entries,
    container_uses_inspect,
)
from credential_entries import broker_credential
from moatery.inspect_document import TLS_DEFAULT, normalize_hostname
from vm_defs import EGRESS_DEFAULT
from workload_addr import RESOLVE_STATIC_FILE


def vm_uses_inspect(config: dict) -> bool:
    """Whether this workload's egress is redirected into an inspector.

    The single source of the predicate that decides whether the inspect
    socket/service units exist at all: not bridged (a bridged guest has no
    host socket in its data path, so there is no uid to key the redirect on)
    and `egress` filtered (an unfiltered VM would be the one the redirect
    breaks — its dial to a port-443 service it is allowed to reach would be
    translated into a listener that would refuse it, having no policy naming
    it). inspect_arm's VM substrate names this as its `applies` rather than
    re-stating it, so the generator and the helper cannot drift apart.

    A workload with no [vm] section is not a VM and is never inspected. That is
    tested here rather than left to the callers: every caller happens to be
    behind a VM-only branch today, so a container config reaching this returned
    True and nothing noticed. A predicate documented as the single source of a
    decision has to be right standing alone, or the next caller inherits a bug
    that reads as correct at its own call site.
    """
    if "vm" not in config:
        return False
    vm_cfg = config.get("vm", {}) or {}
    net = vm_cfg.get("network", {}) or {}
    if not isinstance(net, dict) or net.get("bridge"):
        return False
    return net.get("egress", EGRESS_DEFAULT) == "filtered"


# --- The responder knob, and the methods a rule may name ---
def vm_uses_resolve(config: dict) -> bool:
    """Whether this workload gets a synthesising responder.

    Everything vm_uses_inspect requires (a VM, not bridged, filtered) plus
    `resolver` not being "none". One knob, one meaning, in both places: a
    responder under `egress = "open"` would answer every name with an inspector
    address that nothing redirects to, and one under `resolver = "none"` would
    be a nameserver for a guest that asked for no nameserver -- and passt is
    told about it in the same breath, so a disagreement here is a guest pointed
    at a port with nothing behind it.
    """
    if not vm_uses_inspect(config):
        return False
    net = (config.get("vm", {}) or {}).get("network", {}) or {}
    return net.get("resolver", "host") != "none"


def container_uses_resolve(config: dict) -> bool:
    """Whether this container workload gets a synthesising responder.

    Everything container_uses_inspect requires, on a network pasta carries:
    single or pod topology with `[network].mode` pasta, the default. pasta is
    what the responder is reached through -- podman starts it with
    `--dns-forward`, and container_pasta_network adds `--dns-host` pointing
    that address at the responder -- so a network pasta is not on has no way
    to it. A bridge-mode workload resolves through aardvark-dns, which
    forwards to the host's nameservers and takes no such option.

    There is no `resolver` knob on this side. A container that needs a name
    answered with its real address says so in `[[network.allow]]`, which the
    static map serves.
    """
    if not container_uses_inspect(config):
        return False
    try:
        if infer_workload_mode(config) == "bridge":
            return False
    except ValueError:
        return False
    return container_network_mode(config) == "pasta"


def container_network_mode(config: dict) -> str:
    """`[network].mode` without pasta's options: "pasta" for "pasta:..."."""
    net = config.get("network", {})
    mode = net.get("mode", "pasta") if isinstance(net, dict) else "pasta"
    return str(mode).split(":", 1)[0]


# The HTTP methods a rule may name besides `*`. Registered tokens only (IANA
# HTTP Method Registry): moatery takes any token, and a misspelt method on a
# block rule matches nothing, so the request it meant to refuse is decided by
# a less specific rule instead -- often an allow nobody sees.
#
# CONNECT and PRI are registered and are deliberately NOT here. The inspector is
# transparent -- it is reached by a redirect, never by a proxy request -- so a
# guest has no CONNECT to send it and a rule naming one describes a request
# that cannot arrive. PRI is the HTTP/2 connection preface's method, which is
# refused on every terminated host: the inspector relays no HTTP/2, and a rule
# naming it would read as a way to allow h2.
POLICY_METHODS = frozenset((
    "ACL", "BASELINE-CONTROL", "BIND", "CHECKIN", "CHECKOUT", "COPY", "DELETE",
    "GET", "HEAD", "LABEL", "LINK", "LOCK", "MERGE", "MKACTIVITY",
    "MKCALENDAR", "MKCOL", "MKREDIRECTREF", "MKWORKSPACE", "MOVE", "OPTIONS",
    "ORDERPATCH", "PATCH", "POST", "PROPFIND", "PROPPATCH", "PUT", "REBIND",
    "REPORT", "SEARCH", "TRACE", "UNBIND", "UNCHECKOUT", "UNLINK", "UNLOCK",
    "UPDATE", "UPDATEREDIRECTREF", "VERSION-CONTROL",
))


POLICY_METHODS_REFUSED = {
    "CONNECT": "the inspector is transparent and is never sent a CONNECT; a "
               "guest reaches it by a redirect it cannot see",
    "PRI": "PRI is the HTTP/2 connection preface's method, and the "
           "inspector relays no HTTP/2; a host that must keep h2 is "
           "spliced, by a rule whose action is \"splice\"",
}


# --- The inspector's policy document ---
#
# The listener is socket-activated and long-lived, so it reads its lists once,
# at start, out of the workload's runtime directory — written at start rather
# than at generate time for the reason the retired proxy's config was: /run
# does not exist when the boot generator runs, and writing at start is what
# makes an edited list take effect on a plain `systemctl restart` with no
# regeneration. That is the recovery property, and the inspect service's
# PartOf= on the VM is what enforces it; a listener that held its lists in a
# file written at generate time would keep enforcing the previous boot's policy.
#
# JSON, the format moatery's loader reads.
INSPECT_POLICY_FILE = "inspect.json"


# The inspector's and the responder's INPUTS live apart from the runtime
# dir, which belongs to the workload's uid -- it holds QEMU's sockets and the
# services' status files, and the uid can create and rename anything in it.
# A guest that escaped into QEMU could otherwise replace the policy its own
# egress is held to. Root owns this tree; `_policy` cannot be a workload name
# (NAME_PATTERN), and it inherits the runtime tree's label, which the
# inspector and responder already read.
POLICY_DIRNAME = "_policy"
POLICY_DIR = f"{SOCKET_DIR}/{POLICY_DIRNAME}"


def policy_dir(name: str) -> str:
    return f"{POLICY_DIR}/{name}"


def ensure_policy_parent(path: str, gid: int) -> None:
    """Create the directory a policy file is about to be written into, if
    it is missing: root's, 0750, the workload's group.

    workload-ensure-user makes it with the runtime dir, but that runs in the
    setup service, at enable or boot; a workload restarted on a host whose
    workloadctl was upgraded without either reaches its writers first.
    Created under /run/workload-vm, it inherits the label the services read.
    """
    parent = os.path.dirname(path)
    if os.path.isdir(parent):
        return
    os.makedirs(os.path.dirname(parent), mode=0o755, exist_ok=True)
    try:
        os.mkdir(parent, 0o750)
    except FileExistsError:
        return
    os.chown(parent, 0, gid)
    os.chmod(parent, 0o750)


def inspect_policy_path(name: str) -> str:
    """Where one workload's inspector reads its lists from."""
    return f"{policy_dir(name)}/{INSPECT_POLICY_FILE}"


def resolve_static_path(name: str) -> str:
    """Where one workload's responder reads its static map from."""
    return f"{policy_dir(name)}/{RESOLVE_STATIC_FILE}"


def container_own_names(name: str, config: dict,
                        host: str | None) -> dict[str, list[str]]:
    """The names podman's hosts file would answer, for the static map.

    A container with a responder runs under `--no-hosts`, so its hostname
    and podman's container names reach the responder, which gives them the
    answers podman would: the hostname gets `host`, the address pasta
    copies from the host (loopback when there is none), and in a pod each member's name
    loopback, the netns being the pod's.
    """
    own = [host] if host else ["127.0.0.1"]
    if infer_workload_mode(config) == "pod":
        names = {f"workload-{name}": own}
        for c in config.get("containers", []):
            names[f"workload-{name}-{c['name']}"] = ["127.0.0.1"]
    else:
        names = {name: own, f"workload-{name}": own}
    # Declared, the host is reachable by podman's names; undeclared, they
    # are unlisted and get the inspector's address.
    if container_host_ports(config.get("network", {})):
        names.update({n: [HOST_GUEST_ADDR] for n in HOST_NAMES})
    return {normalize_hostname(k): list(v) for k, v in names.items()}


def resolve_static(resolved, own=None) -> dict[str, list[str]]:
    """The responder's static map for one workload: name to addresses.

    The `allow`-by-name entries, which moat-resolve answers from this map
    instead of with the inspector's address. Without it a synthesised answer
    sends every named non-80/443 destination -- an SSH forge, a registry, an
    internal API -- to a port the inspector does not serve, which presents as
    a healthy-looking hang rather than as a refusal. The map wins over
    synthesis, which costs nothing on 80 and 443 because the redirect is
    keyed on uid and port alone; a name both a rule and an `allow` write is
    therefore legal.

    `resolved` is the arming path's own resolution, (entry, [addr...]) with
    either substrate's `allow` entry, so the map holds the addresses that were
    ARMED -- see vm_filter_elements for why a second resolution is a
    different question.

    `own` is container_own_names' map, which an `allow` entry for the same
    name adds to.
    """
    static: dict[str, list[str]] = {k: list(v) for k, v in (own or {}).items()}
    for entry, addresses in resolved:
        if entry.host is None:
            continue
        # Normalised on the way in, so two spellings of one name cannot
        # become two entries.
        key = normalize_hostname(entry.host)
        for addr in addresses:
            text = str(addr)
            if text not in static.setdefault(key, []):
                static[key].append(text)
    return static


INSPECT_STATUS_FILE = "inspect-status.json"


def inspect_status_path(name: str) -> str:
    """Where one workload's inspector writes its counters.

    Two status files rather than one, and moatery's egress_status carries the
    argument: the responder is a separate socket-activated process, and two
    processes atomically replacing one path leaves only the last writer's
    figures, silently.
    """
    return f"{SOCKET_DIR}/{name}/{INSPECT_STATUS_FILE}"


# WHERE THE PER-REQUEST RECORD GOES, and why it is not in the journal and not
# under the workload tree.
#
# NOT THE JOURNAL. The inspector's unit sets StandardOutput=journal, so a record
# written with its ordinary logging lands in a sink readable by root,
# `systemd-journal` and `adm` -- every sudo-capable login on the host -- rotated
# by nothing this project owns and forwarded off-box by whatever the host's
# journald is configured to do. A URL path is evidence of what a sandboxed agent
# was doing, and a query string can carry a credential outright. The decision
# lines STAY in the journal, which is the right sink for a message whose job is
# to tell an operator what to fix; the record is a different document with a
# different reader. A LogNamespace= was the leading alternative and gives
# rotation and isolation for free -- but a namespace journal is still readable
# by `systemd-journal` and `adm`, which is the wrong ACL on a host where sudo
# does not stay passwordless.
#
# NOT THE WORKLOAD TREE either. A VM's is svirt_image_t throughout, the
# guest's disks' type -- an audit record does not belong in the same tree
# as the guest's disks. data/ is worse: `./`
# volume anchors resolve into it, so a guest with a virtiofs volume at the data
# root would read its own audit log.
#
# So /var/log, where logrotate is expected to look and where the record survives
# a rollback of the state tree. The MODES are the access decision:
#
#   /var/log/workloadctl/               root:root  0755
#   /var/log/workloadctl/egress/        root:root  0711
#   /var/log/workloadctl/egress/<name>/ _wl-<name> 0700
#   .../requests.log                    _wl-<name> 0600
#
# Root and the workload uid, nobody else -- strictly tighter than any journal
# option. The per-workload directory is owned by the workload rather than by
# root because the listener recreates the file itself after a rotation (see the
# logrotate snippet's `nocreate`), and a process running as _wl-<name> cannot
# create a name in a directory root owns at 0700.
#
# egress/ is 0711 and NOT 0700, which is the same distinction: the listener has
# to traverse it as _wl-<name> to reach its own leaf at all. It was 0700 until
# a KVM host measured what that costs -- EACCES on every record write, silent,
# because the write may never raise. The search bit grants no read, so the ACL
# argument one level up is intact: the directory still cannot be listed.
INSPECT_RECORD_ROOT = Path("/var/log/workloadctl/egress")
INSPECT_RECORD_FILE = "requests.log"


# The per-workload directory is a systemd LogsDirectory=, whose names are
# relative to /var/log. Stated once so the generator and the readers cannot
# drift: a LogsDirectory= that named a different path than the listener writes
# to would give the unit a writable directory nobody uses and a write that
# fails EROFS under ProtectSystem=strict -- which the leaf caches already
# taught us is swallowed by the per-connection OSError handler and reads as a
# network fault.
LOG_BASE = Path("/var/log")


def inspect_record_dir(name: str) -> Path:
    """Where one workload's per-request record lives."""
    return INSPECT_RECORD_ROOT / name


def inspect_record_path(name: str) -> Path:
    """The record file itself."""
    return inspect_record_dir(name) / INSPECT_RECORD_FILE


def inspect_logs_directory(name: str) -> str:
    """The LogsDirectory= value for one workload's inspect service."""
    return str(inspect_record_dir(name).relative_to(LOG_BASE))


# Absent `default` is a block: the stance "filtered" already means. moatery
# requires the key, so the document always states it.
DEFAULT_RULE = {"action": "block"}


def render_rules(name: str | None, net: dict) -> list[dict]:
    """The `rules` of one workload's document, in file order.

    Each rule's keys as written, but `reason`, which is for a person
    reviewing the config: the listener decides nothing by it, and a
    guest-facing process should hold no prose it might echo. The values are
    not tidied, because validation hands this document to moatery's loader
    and reports its refusal; a rule tidied here would be checked as
    something the file does not say.

    `status` and `credential` appear only where written. The document is
    byte-compared by `collect_policy_drift()` and digested for `diagnose`, so
    a null on every rule would change every filtered workload's digest for
    nothing; the loader reads an absent key and a null alike.

    A credential is rendered as the broker's id for it (broker_credential),
    the string after `=` in that host's `--host`: the inspector names it in
    `Moat-Credential`, and the broker refuses any id but its own. With no
    `name` it is left as written, for validation, so a refusal names the
    credential the operator wrote.
    """
    rules = []
    for rule in parse_rules(net):
        doc = {k: v for k, v in rule._asdict().items()
               if k != "reason" and v is not None}
        if (name is not None and isinstance(rule.credential, str)
                and rule.credential.strip()):
            try:
                doc["credential"] = broker_credential(
                    name, rule.credential.strip())[1]
            except ValueError as e:
                raise RuntimeError(
                    f"credential {rule.credential!r}: {e}") from e
        rules.append(doc)
    return rules


def render_default(net: dict):
    """The document's `default`: the table written, or DEFAULT_RULE."""
    return net["default"] if "default" in net else dict(DEFAULT_RULE)


def vm_inspect_policy(name: str, net: dict) -> dict:
    """The inspector's policy document for one VM workload.

    `tls` is `[vm.network].tls`, or moatery's default. `default` and `rules`
    are render_default and render_rules.

    `internal_expected` is the `[[vm.network.internal]]` hosts, and it
    AUTHORISES NOTHING. An `internal` entry names a host a rule may allow
    (validation refuses one that is not), and excepts the inspector's
    upstream leg from the internal drop rather than admitting a name. It is
    here so that a FAILED upstream dial to a private address can be
    attributed: a name it holds is reported upstream unreachable, one it
    does not is reported an internal destination. The kernel's
    wl_internal_ok4/6 elements are the one enforcement point; a second one in
    userspace could disagree with them while both looked right.

    NO ADDRESS is carried. The generator derives the broker's endpoint from
    the workload's uid and writes it into the listener's unit as a flag
    (gen_egress.inspect_listener_command), so the document stays a pure
    function of the TOML. `placeholder` and `env` are seed-time and
    broker-command facts, and no `reason` of any kind is carried, `tls_reason`
    included.
    """
    return {
        "tls": net.get("tls", TLS_DEFAULT),
        "default": render_default(net),
        "rules": render_rules(name, net),
        "internal_expected": internal_hosts(net),
    }


def vm_inspect_policy_text(name: str, net: dict) -> str:
    """The policy document as the exact bytes that land on disk.

    THE ONE RENDERER. inspect_arm.write_policy writes what this returns, and
    `collect_policy_drift()` compares against it, so the two cannot disagree
    about a separator, a key order or a trailing newline: drift is a byte
    comparison, so an indent that differed by one would report every
    inspected workload as drifted forever.

    sort_keys because the document has to be a pure function of the TOML and
    dict order is not; the trailing newline because a text file ends in one.
    """
    return _document_text(vm_inspect_policy(name, net))


def container_inspect_policy(name: str, net: dict) -> dict:
    """The inspector's policy document for one container workload.

    The same keys as vm_inspect_policy, read by the same listener. `tls` is
    the EFFECTIVE mode (container_effective_tls_mode), not the literal key:
    a container's default is computed from its rules.
    """
    return {
        "tls": container_effective_tls_mode(net),
        "default": render_default(net),
        "rules": render_rules(name, net),
        "internal_expected": [e.host for e in container_internal_entries(net)],
    }


def container_inspect_policy_text(name: str, net: dict) -> str:
    """The policy document as the exact bytes that land on disk, formatted
    as vm_inspect_policy_text's."""
    return _document_text(container_inspect_policy(name, net))


def _document_text(doc: dict) -> str:
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


def internal_hosts(net: dict) -> list[str]:
    """The host names in [[vm.network.internal]], in file order.

    Shape-tolerant, while vm_internal_resolve two functions down is fatal on
    the same key at the same moment. The two are not in tension, and the
    difference is which question is still open at start.

    SHAPE IS ALREADY SETTLED. validate_vm_network refuses a malformed entry --
    not a table, no `host`, no `reason`, an unknown key, a host no rule
    allows --
    and the boot generator SKIPS a workload whose config does not validate, so
    it emits no units at all. A malformed entry therefore cannot reach this
    function on the boot path: there is no VM for it to break. Raising here
    would restate a verdict already delivered, in a context that can only
    convert it into a start failure with a worse message.

    RESOLUTION IS NOT SETTLED, AND CANNOT BE. Whether a name answers is a fact
    about the host and the moment, not about the config -- `validate` warns on
    it precisely because it cannot decide it. So the check has to happen at
    start, and its failure is deliberately fatal: an exemption that silently
    did not arm leaves the guest refused by the very drop the entry existed to
    except. See inspect_arm.internal_failure for what that failure
    then has to say for itself.

    So: tolerate what validation owns, fail loudly on what only start can know.
    """
    entries = net.get("internal", [])
    if not isinstance(entries, list):
        return []
    return [e["host"].strip() for e in entries
            if isinstance(e, dict) and isinstance(e.get("host"), str)
            and e["host"].strip()]
