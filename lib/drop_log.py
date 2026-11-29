"""The filter's drop log: what a filtered workload was refused, by destination.

The default deny logs each attempt of a refused connection (every
retransmitted SYN is new to conntrack) to the kernel log with the prefix `wl-drop ` and its uid (nftables/workload-filter.nft).
This reads those lines back into destinations. Pure; the journal is the
caller's.
"""
import re
from datetime import datetime
from typing import NamedTuple

PREFIX = "wl-drop "

_FIELD = re.compile(r"\b(SRC|DST|PROTO|DPT|UID)=(\S+)")


class Destination(NamedTuple):
    proto: str
    address: str
    port: int | None
    count: int
    last_seen: float


def parse_line(line: str):
    """(timestamp, uid, proto, address, port) from one `journalctl -k -o
    short-unix` line, or None for any other line."""
    if PREFIX not in line:
        return None
    head = line.split(None, 1)
    try:
        when = float(head[0])
    except (IndexError, ValueError):
        return None
    fields = dict(_FIELD.findall(line.split(PREFIX, 1)[1]))
    if "DST" not in fields or "UID" not in fields:
        return None
    try:
        uid = int(fields["UID"])
        port = int(fields["DPT"]) if "DPT" in fields else None
    except ValueError:
        return None
    return when, uid, fields.get("PROTO", "?").lower(), fields["DST"], port


def destinations(lines, uid: int) -> list[Destination]:
    """`uid`'s refused destinations, most attempts first."""
    seen: dict[tuple, list] = {}
    for line in lines:
        parsed = parse_line(line)
        if parsed is None or parsed[1] != uid:
            continue
        when, _uid, proto, address, port = parsed
        entry = seen.setdefault((proto, address, port), [0, 0.0])
        entry[0] += 1
        entry[1] = max(entry[1], when)
    out = [Destination(p, a, port, n, last)
           for (p, a, port), (n, last) in seen.items()]
    return sorted(out, key=lambda d: (-d.count, -d.last_seen))


def describe(d: Destination) -> str:
    where = (f"[{d.address}]" if ":" in d.address else d.address)
    port = f":{d.port}" if d.port is not None else ""
    last = datetime.fromtimestamp(d.last_seen).strftime("%Y-%m-%d %H:%M:%S")
    return f"{d.proto} {where}{port} x{d.count} (last {last})"
