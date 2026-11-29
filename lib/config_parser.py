"""
Where a workload's config lives, and how it parses into validated records.

The bottom of the layering, next to credential_entries and egress_plane.
Both substrates read the same TOML grammar, so the parse loops live below
the shared plane rather than in either substrate's module -- a second copy is
how two spellings of the same rule come to disagree. The hostname
normalisation is one layer lower still, in inspect_document, because the
listener normalises too and must not import this grammar to do it. The credential block has its own module, credential_entries,
for the same reason. Each substrate's own record types and readers sit above,
in vm_network_config and container_network_config.

Installed to /usr/libexec/workloadctl/config_parser.py.
"""

import re
from pathlib import Path
from typing import NamedTuple

from moatery.egress_plane import CLEARTEXT, TLS


# Persistent workload data directory
WORKLOADS_BASE = Path("/var/lib/workloads")

# Per-instance runtime directory, /run/workload-vm/<name>/, for BOTH
# substrates: a VM keeps its QMP and guest-agent sockets there, and any
# workload with an egress inspector -- container or VM -- keeps the
# inspector's policy and status documents there. The path keeps the name it
# shipped with; it is an SELinux fcontext pattern and live state on deployed
# hosts, not just a string.
SOCKET_DIR = Path("/run/workload-vm")


VALID_WORKLOAD_MODES = ("single", "pod", "bridge")


def parse_volume_spec(vol_spec: str) -> tuple[str, str, str]:
    """Parse a "host:guest[:opts]" volume spec, returning (host, guest, opts).

    A bare token (no ':') is treated as host == guest. opts defaults to "rw".
    Only the first two ':' delimit fields, so opts may itself contain a colon
    (e.g. mount options). This is the single source of truth for the grammar;
    expand_volume_path builds on it.
    """
    parts = vol_spec.split(":", 2)
    host = parts[0]
    guest = parts[1] if len(parts) > 1 else parts[0]
    opts = parts[2] if len(parts) > 2 else "rw"
    return host, guest, opts


def workload_root_dir(name: str) -> Path:
    """Per-workload durable-state root: /var/lib/workloads/<name>.

    Spans both the reconstructible state/ subtree and the precious data/ subtree;
    use this for writable-path grants and containment checks.
    """
    return WORKLOADS_BASE / name


def runtime_dir(name: str) -> str:
    """Where one instance's config, allowlist, log and pid file live."""
    return f"{SOCKET_DIR}/{name}"


# --- Validation ---

def infer_workload_mode(config: dict) -> str:
    """Return 'single', 'pod', or 'bridge'. Validates the value if explicit."""
    mode = config.get("workload", {}).get("mode")
    if mode is not None:
        if mode not in VALID_WORKLOAD_MODES:
            raise ValueError(
                f"Invalid workload.mode {mode!r}; must be one of {VALID_WORKLOAD_MODES}"
            )
        return mode
    return "pod" if "containers" in config else "single"


# --- Shared rule parsing ---
#
# One parse for `[[network.rule]]` and `[[vm.network.rule]]`: the two tables
# take the same keys and render into the same document, and a second copy is
# how the two come to disagree about what a malformed rule means.

class RuleEntry(NamedTuple):
    """One rule table, its values as written; None where a key is absent.

    Not coerced or stripped: the renderer hands these values to moatery's
    loader, and validation reports the loader's refusal of them, so a value
    tidied here would be checked as something the file does not say.
    `reason` is workloadctl's and is never rendered.
    """

    method: object
    host: object
    path: object
    action: object
    status: object = None
    credential: object = None
    reason: object = None


def parse_rules(net: dict) -> list[RuleEntry]:
    """The `rule` tables of one network table, in file order.

    Shape-tolerant: an entry that is not a table is skipped. Validation
    refuses it, and the boot generator skips a workload that does not
    validate.
    """
    raw = net.get("rule", [])
    if not isinstance(raw, list):
        return []
    return [RuleEntry(**{k: item.get(k) for k in RuleEntry._fields})
            for item in raw if isinstance(item, dict)]


def rule_credential(value: object) -> str | None:
    """A rule's `credential` as written, stripped, or None where it names
    none: the one reading of the key for the broker, the document and
    validation alike."""
    return value.strip() if isinstance(value, str) and value.strip() else None


def rule_is_whole_host_block(rule: RuleEntry) -> bool:
    """A block of every method and path with no status written: one that
    refuses a connection before any request is read."""
    return (rule.action == "block" and rule.method == "*"
            and rule.path == "*" and rule.status is None)


# --- Shared hostname matching ---
#
# The one normalisation every hostname decision in this design is made under.
# Both substrates use it: a validator that normalised with `.rstrip(".")`
# would strip a doubled trailing dot the enforcer keeps, and then disagree
# with the listener about what a name is. It lives at the bottom of the
# layering because everything above matches against it and nothing here
# needs anything above.


HOST_PATTERN_RE = re.compile(r"^[A-Za-z0-9*?.\[\]!_-]+$")


def validate_host_pattern(pattern, *, allow_key: str,
                          star_remedy: str) -> list[str]:
    """Validate one hostname pattern. Returns error strings, unprefixed --
    every caller prefixes them with the table and key it read them from.

    The two keyword arguments are the whole of what the two substrates disagree
    about: which array carries a destination that names a port, and what an
    operator who wrote `*` should do instead. Everything else -- a scheme, a
    path, a port, the character class -- is a property of an fnmatch hostname
    pattern and not of the substrate matching it, which is why this was worth
    stating once. It was stated twice for as long as this module could not
    import vm.py, and both copies were called only from functions that already
    import vm.py lazily, so the constraint never actually bound.
    """
    if not isinstance(pattern, str):
        return [f"entries must be strings, got {pattern!r}"]
    text = pattern.strip()
    if not text:
        return ["entries must not be empty"]
    if "://" in text:
        return [f"{pattern!r} looks like a URL -- patterns match the hostname "
                f"only, so drop the scheme"]
    if "/" in text:
        return [f"{pattern!r} contains a path -- patterns match the hostname "
                f"only, so a path never matches"]
    if ":" in text:
        return [f"{pattern!r} contains a port -- hostname policy applies to "
                f"the redirected ports ({CLEARTEXT.guest_port} and "
                f"{TLS.guest_port}) only; use {allow_key} for other ports"]
    if text == "*":
        return [f"'*' matches every host, {star_remedy}"]
    if not HOST_PATTERN_RE.match(text):
        return [f"{pattern!r} is not a hostname or fnmatch pattern"]
    return []
