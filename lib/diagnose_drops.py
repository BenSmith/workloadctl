"""What the filter refused a workload, and what would admit it.

The default deny and the QUIC drop count on the workload's own elements in
wl_dropped and wl_quic, and the default deny logs each attempt of a refused
connection with its uid (nftables/workload-filter.nft). This reads both. A shared
backstop rule after each catches a filtered uid with no element: anything on
it is a wiring fault in some workload's arming.

A refused destination is whatever the workload dialled, so what would admit
it is named beside it and not offered as the fix: a compromised workload
would otherwise choose the line the operator is told to paste.
"""
import ipaddress
import subprocess

from container_network_config import HOST_NAMES, container_uses_inspect
from host_address import host_address
from diagnose_probe import PROBE
from drop_log import PREFIX, describe, destinations
from inspect_figures import read_resolve_status
from netfilter_state import nft_drop_counter, nft_element_counter
from nft import nft_json
from nft_constants import (NFT_BACKSTOP, NFT_QUIC_BACKSTOP, NFT_SET_DROPPED,
                           NFT_SET_QUIC, NFT_TABLE)
from vm_defs import EGRESS_DEFAULT
from workload_addr import allow_reserved_reason

TOP = 5


def _filtered(config) -> bool:
    if config.is_vm:
        return (config.vm_bridge is None
                and (config.vm_network or {}).get("egress", EGRESS_DEFAULT)
                == "filtered")
    return container_uses_inspect(config.config)


def _since(service: str) -> float | None:
    """When the workload's unit last started: its elements were armed then."""
    try:
        out = subprocess.run(
            ["systemctl", "show", "-p", "ActiveEnterTimestamp",
             "--timestamp=unix", "--value", service],
            capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    try:
        return float(out.lstrip("@"))
    except ValueError:
        return None


def _journal(since: float | None) -> list[str]:
    argv = ["journalctl", "-k", "-o", "short-unix", "--no-pager", "-q",
            "--grep", PREFIX.strip(), "-n", "5000"]
    if since is not None:
        argv += ["--since", f"@{int(since)}"]
    try:
        return subprocess.run(argv, capture_output=True, text=True,
                              timeout=20).stdout.splitlines()
    except (OSError, subprocess.SubprocessError):
        return []


def admits(config, dest, host) -> str:
    """What would admit `dest`, in this workload's own terms."""
    if not config.is_vm and host is not None and dest.address == host \
            and dest.port is not None:
        return (f"the host itself, admitted only by [network] host_ports = "
                f"[{dest.port}] and a dial to host.containers.internal")
    try:
        reserved = allow_reserved_reason(ipaddress.ip_address(dest.address))
    except ValueError:
        reserved = None
    if reserved is not None:
        return f"no allow entry can admit it: {reserved}"
    table = "[[vm.network.allow]]" if config.is_vm else "[[network.allow]]"
    port = dest.port if dest.port is not None else "PORT"
    return (f'admitted only by {table} address = "{dest.address}", '
            f'port = {port}, reason = "..."')


def egress_drops_check(config, *, dropped=PROBE, quic=PROBE, backstop=PROBE,
                       log_lines=PROBE, unlisted=PROBE, host=PROBE):
    """(name, passed, message, fix, warning), or None if not filtered."""
    if not _filtered(config):
        return None
    try:
        uid = config.uid
    except Exception:
        return None
    table = NFT_TABLE.split()
    if dropped is PROBE:
        dropped = nft_element_counter(
            nft_json("list", "set", *table, NFT_SET_DROPPED), uid)
    if quic is PROBE:
        quic = nft_element_counter(
            nft_json("list", "set", *table, NFT_SET_QUIC), uid)
    if backstop is PROBE:
        chain = nft_json("list", "chain", *table, "output")
        backstop = sum((nft_drop_counter(chain, c) or (0, 0))[0]
                       for c in (NFT_BACKSTOP, NFT_QUIC_BACKSTOP))
    if log_lines is PROBE:
        log_lines = _journal(_since(config.service_name))
    if unlisted is PROBE:
        unlisted = (read_resolve_status(config.name) or {}).get(
            "unlisted_names", {}) if not config.is_vm else {}
    if host is PROBE:
        host = host_address()

    if dropped is None or quic is None:
        missing = [s for s, c in ((NFT_SET_DROPPED, dropped),
                                  (NFT_SET_QUIC, quic)) if c is None]
        return ("egress_drops", False,
                f"uid {uid} has no element in {', '.join(missing)}: its "
                f"drops land on the shared backstop, not on its own count",
                f"systemctl restart {config.service_name}", False)

    refused = destinations(log_lines, uid)
    # The QUIC drop is ahead of the default deny, so the two count apart.
    msg = (f"the filter dropped {dropped[0] + quic[0]} packet(s) from uid "
           f"{uid} since it was armed: {dropped[0]} by the default deny, "
           f"{quic[0]} QUIC")
    if refused:
        msg += "; refused: " + "; ".join(
            f"{describe(d)}, {admits(config, d, host)}"
            for d in refused[:TOP])
    looked_up = not config.is_vm and any(n in unlisted for n in HOST_NAMES)
    if looked_up:
        msg += ("; host.containers.internal was looked up, which a filtered "
                "container reaches only with [network] host_ports")
    if backstop:
        msg += (f"; the shared backstop holds {backstop} packet(s) from a "
                f"filtered uid with no counted element, a wiring fault in "
                f"some workload's arming")
    return ("egress_drops", True, msg, None,
            bool(refused or backstop or looked_up))
