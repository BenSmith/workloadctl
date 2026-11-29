"""
Reading the container [network] section: its scalars and its entries.

The container half of what lib/vm_network_config.py is for a VM. Read the same
way -- straight off the parsed table, no dedicated parse layer. Whether what
was read is sayable is container_validate's question; the nft elements and
the inspector's policy document are rendered from it by nft_elements and
egress_policy, next to the VM's.
"""
import ipaddress
import socket
from typing import NamedTuple

from config_parser import (
    infer_workload_mode,
    parse_rules,
    rule_is_whole_host_block,
    validate_host_pattern,
)
from credential_entries import parse_credential_entries
from moatery.inspect_document import normalize_hostname

# --- Container [network] entries ---
#
# [[network.credential]] / [[network.allow]], parsed shape-tolerantly, with the
# real rules in container_validate. Its own NamedTuples rather than the VM's:
# those describe `[vm.network]`, and a container has no `[vm]` section. The
# rules are config_parser.parse_rules, shared by both substrates.

class ContainerCredential(NamedTuple):
    """One [[network.credential]] block, normalised. Same shape as
    broker_config.VmCredential and for the same reasons -- see that class's
    docstring for why `auth_header`/`auth_format` are optional and live here
    rather than on the rule."""

    name: str
    placeholder: str
    env: str
    auth_header: str | None = None
    auth_format: str | None = None


def container_credential_entries(net: dict) -> list[ContainerCredential]:
    """The [[network.credential]] blocks for one container's [network]
    table, normalised, in file order. Shape-tolerant; container_validate
    owns rejecting malformed entries."""
    return parse_credential_entries(net, ContainerCredential)


class ContainerAllowEntry(NamedTuple):
    """One [[network.allow]] entry, normalised. `host` and `address` are
    both surfaced raw (unlike VmAllowEntry, which resolves an address into
    an ipaddress object at parse time) -- that split is a validation
    decision (which regex matched, is it resolvable) this function does not
    make."""

    host: str | None
    address: str | None
    port: int | None
    reason: str | None


def container_allow_entries(net: dict) -> list[ContainerAllowEntry]:
    """The [[network.allow]] entries for one container's [network] table,
    normalised, in file order. Shape-tolerant."""
    entries: list[ContainerAllowEntry] = []
    raw = net.get("allow", [])
    if not isinstance(raw, list):
        return entries
    for item in raw:
        if not isinstance(item, dict):
            continue
        host = item.get("host")
        host = host.strip() if isinstance(host, str) and host.strip() else None
        address = item.get("address")
        address = address.strip() if isinstance(address, str) and address.strip() else None
        if host is None and address is None:
            continue
        port = item.get("port")
        port = port if isinstance(port, int) and not isinstance(port, bool) else None
        reason = item.get("reason")
        reason = reason.strip() if isinstance(reason, str) and reason.strip() else None
        entries.append(ContainerAllowEntry(host=host, address=address, port=port, reason=reason))
    return entries


# pasta's --map-guest-addr under rootless podman (its libnetwork's
# pasta_linux.go): a dial to it leaves the host as the workload's uid, to the
# host's own address.
HOST_GUEST_ADDR = "169.254.1.2"
HOST_NAMES = ("host.containers.internal", "host.docker.internal")


def container_host_ports(net: dict) -> list[int]:
    """`[network].host_ports`, the host ports a filtered container may dial
    through HOST_GUEST_ADDR. Shape-tolerant; validation refuses the rest."""
    raw = net.get("host_ports", []) if isinstance(net, dict) else []
    if not isinstance(raw, list):
        return []
    return [p for p in raw if isinstance(p, int) and not isinstance(p, bool)
            and 0 < p < 65536]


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


def container_host_port_entries(net: dict,
                                host: str | None) -> list[ContainerAllowEntry]:
    """An allow entry per `host_ports` port, to the host's own address: the
    destination the filter sees once pasta has re-originated the dial."""
    if host is None:
        return []
    return [ContainerAllowEntry(host=None, address=host, port=p,
                                reason="host_ports")
            for p in container_host_ports(net)]


def container_runs_on_host_network(config: dict) -> bool:
    """Whether this workload's containers really share the host netns.

    `[network].mode` is workload-level but it is NOT honoured in every
    topology. `single` passes it to `podman run --network=` and `pod` passes it
    to `podman pod create --network=`, so `mode = "host"` means host networking
    in both. `bridge` mode ignores it outright -- every member joins
    `workload-<name>-net` instead (see _network_args in container_run_args, which
    warns that workload-level [network].ports is ignored there for the same
    reason).

    So a bridge-mode workload carrying a leftover `mode = "host"` is not on the
    host network, its traffic IS re-originated by a pasta-equivalent host
    process owned by the workload uid, and uid attribution holds exactly as
    container_uses_inspect() describes for pasta. Refusing it would be refusing
    a workload for a key the generator never reads.
    """
    net = config.get("network", {})
    if not isinstance(net, dict) or net.get("mode") != "host":
        return False
    try:
        return infer_workload_mode(config) != "bridge"
    except ValueError:
        # An invalid workload.mode is somebody else's error to report; assume
        # the key is honoured rather than quietly waving the workload through.
        return True


def container_uses_inspect(config: dict) -> bool:
    """Whether this workload's egress is redirected into an inspector.

    Mirrors ``vm_uses_inspect()`` (lib/egress_policy.py) for the container
    substrate: the single source of the predicate
    egress-parity build spec). ``ContainerSubstrate.uses_inspect()`` delegates here rather than
    restating the logic, and ``get_enabled_workloads()``
    (lib/exporter_collect.py) calls it directly on the raw parsed TOML --
    it reads config off disk and cannot build a WorkloadConfig/Substrate.
    """
    net = config.get("network", {})
    if not isinstance(net, dict):
        return False
    if container_runs_on_host_network(config):
        # Host mode is never inspected, and validate_container_network()
        # (lib/container_validate.py) rejects the combination outright --
        # this is the belt to that
        # braces, for a config already on disk when the rule landed.
        #
        # It is measured on hardware rather than assuming. Two findings,
        # only one of them the expected one:
        #   - the host's OWN traffic is not captured. Root and uid 1000 both
        #     matched no workload selector even with the netns shared, so
        #     host mode does not drag host sockets into a workload's policy.
        #   - but a container's processes do not share ONE uid. Under the
        #     default `userns = "keep-id"` exactly one in-container uid maps
        #     to the workload uid; in-container root and any other user map
        #     into the workload's 65536-wide subuid window. Measured: an
        #     image default matched `meta skuid <uid>`, while `user = "0"`
        #     and `user = "1000"` both left as subuids.
        # Every selector in workload-filter.nft is keyed on the single uid,
        # so filtering here would silently cover only bundles that happen to
        # run as the keep-id uid -- an image detail, not a policy decision.
        # Pasta and bridge mode are unaffected: their traffic is re-originated
        # by a host process owned by the workload uid, and all three arms
        # measured `exact-uid` there. Bridge mode is unaffected even when the
        # key IS written, because bridge mode never reads it -- which is what
        # container_runs_on_host_network() is for.
        return False
    return container_network_is_triggered(net)


def container_network_is_triggered(net: dict) -> bool:
    """Any rule, any allow, or a written `default`: each gives a container
    an inspector on its own (an allow-only workload gets one that blocks 80
    and 443)."""
    return bool(parse_rules(net) or container_allow_entries(net)
                or "default" in net)


def _validate_container_host_pattern(pattern) -> list[str]:
    """Validate one hostname pattern (a rule's or an `internal` entry's
    `host`).

    The container half of validate_host_pattern: it exists to state the two
    sentences the container schema owns. There is no `egress` key here, so
    an operator who wrote `*` is told to drop the table rather than to set a
    key that does not exist -- which is the one place the VM's wording would be
    actively wrong here.
    """
    return validate_host_pattern(
        pattern,
        allow_key="[[network.allow]]",
        star_remedy=("which filters nothing but looks configured -- drop the "
                     "[network] table entirely to run unfiltered"))


def container_allow_resolve(entry: ContainerAllowEntry) -> list:
    """Resolve one [[network.allow]] entry to concrete addresses.

    Mirrors vm_allow_resolve (lib/vm_network_config.py), adapted to
    ContainerAllowEntry's separate `address`/`host` fields. An address entry is
    returned as-is; a
    host entry is resolved here, once, at arm time. Not tolerant: an
    unresolvable name must arm nothing, and arming nothing silently is worse
    than failing loudly -- the workload then meets the default deny on that
    destination and hangs, with nothing inside it naming the entry.

    "No default-deny for containers" is about the UNTRIGGERED case, and
    reading it as "a container is never default-denied" is a mistake. A
    workload with any trigger is placed in
    `wl_filtered` by container_filter_elements() (lib/nft_elements.py), and
    nftables/workload-filter.nft's last output rule drops everything from a
    `wl_filtered` uid that no earlier rule accepted. What that rules out is an
    `egress` key that could default-deny a workload WITHOUT giving it an
    inspector; it does not exempt a triggered one from the drop.
    """
    if entry.address is not None:
        return [ipaddress.ip_address(entry.address)]
    try:
        infos = socket.getaddrinfo(entry.host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(
            f"[[network.allow]] names {entry.host!r}, which does not resolve "
            f"on this host ({exc}). It is resolved once at arm time, so an "
            f"unresolvable name arms nothing and the workload cannot reach "
            f"it") from None
    seen = []
    for info in infos:
        addr = ipaddress.ip_address(info[4][0])
        if addr not in seen:
            seen.append(addr)
    return seen


# --- Container [network] scalars ---
#
# Read straight off the table, as the VM's are. `tls` is returned raw (None
# when absent), not defaulted here: unlike the VM's fixed default, the
# container's effective tls is computed from the rules, by
# container_effective_tls_mode() below.

def container_tls_mode(net: dict) -> str | None:
    """The literal [network].tls value, or None if absent. Not defaulted --
    see module note above."""
    value = net.get("tls")
    return value if isinstance(value, str) and value.strip() else None


def container_tls_reason(net: dict) -> str | None:
    value = net.get("tls_reason")
    return value.strip() if isinstance(value, str) and value.strip() else None


def container_ca_delivery(net: dict) -> str | None:
    value = net.get("ca_delivery")
    return value.strip() if isinstance(value, str) and value.strip() else None


def container_ca_mount_path(net: dict) -> str | None:
    value = net.get("ca_mount_path")
    return value.strip() if isinstance(value, str) and value.strip() else None


# --- Container [[network.internal]] ---
#
# Shape-tolerant; validation is validate_container_network()'s job. `reason`
# is kept rather than discarded, for reporting code that reads these tuples.

class ContainerHostReasonEntry(NamedTuple):
    """One [[network.internal]] entry, normalised."""

    host: str
    reason: str | None


def container_internal_entries(net: dict) -> list[ContainerHostReasonEntry]:
    return _container_host_reason_entries(net, "internal")


def _container_host_reason_entries(net: dict, key: str) -> list[ContainerHostReasonEntry]:
    raw = net.get(key, [])
    if not isinstance(raw, list):
        return []
    entries = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        host = item.get("host")
        if not isinstance(host, str) or not host.strip():
            continue
        reason = item.get("reason")
        reason = reason.strip() if isinstance(reason, str) and reason.strip() else None
        entries.append(ContainerHostReasonEntry(host=host.strip(), reason=reason))
    return entries


# --- The effective tls mode ---
#
# The parse functions above are deliberately shape-tolerant; every semantic
# rule lives in container_validate (lib/container_validate.py) or nowhere.

def container_effective_tls_mode(net: dict) -> str:
    """The tls mode in force: the `tls` written, if any; otherwise "splice"
    when nothing needs decrypting, and "inspect" when something does.

    Nothing needs decrypting when every rule is a splice or a whole-host
    block (rule_is_whole_host_block) and `default` is a block with no
    status: each is decided at the connection, before any request. Those
    are what moatery's loader accepts under tls "splice". The status is
    read from the file, since the loader gives every block one.

    Reporting code (diagnose/rules/egress) must call this, not read `tls`
    directly, because the key may be absent while an inspector runs in
    either mode.
    """
    explicit = container_tls_mode(net)
    if explicit is not None:
        return explicit
    default = net.get("default", {"action": "block"})
    default_is_bare_block = (isinstance(default, dict)
                             and default.get("action") == "block"
                             and "status" not in default)
    if default_is_bare_block and all(
            r.action == "splice" or rule_is_whole_host_block(r)
            for r in parse_rules(net)):
        return "splice"
    return "inspect"
