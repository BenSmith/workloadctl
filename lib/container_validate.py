"""
The rules a container `[network]` section must satisfy.

validate_container_network is called from validation.validate_config once the
workload is known to be a container. The scalars and entries it checks are
read by container_network_config; the shared rules are the ones
vm_egress_validate applies to a VM's `[vm.network]`, and every divergence is
one the two schemas actually have -- no `egress` key here (presence of a
trigger is the whole statement), no bridge escape hatch, and `mode = "host"`
special-cased because a host-mode container's processes span the workload's
whole subuid window rather than its single uid, which is what every selector
in workload-filter.nft is keyed on. See container_uses_inspect().

Installed to /usr/libexec/workloadctl/container_validate.py.
"""
from container_network_config import (
    ContainerCredential,
    _validate_container_host_pattern,
    container_ca_delivery,
    container_ca_mount_path,
    container_effective_tls_mode,
    container_network_is_triggered,
    container_runs_on_host_network,
    container_tls_mode,
    container_tls_reason,
)
from credential_entries import validate_credential_entries
from egress_policy import container_uses_resolve
from guest_ca import RESERVED_GUEST_ENV
from moatery.inspect_document import TLS_DEFAULT, TLS_MODES
from rules_validate import internal_is_reachable, validate_rules

CONTAINER_NETWORK_KEYS = (
    "mode", "ports", "allow", "internal", "rule", "default", "credential",
    "tls", "tls_reason", "ca_delivery", "ca_mount_path", "host_ports")


def _unknown_entry_keys(table: str, item: dict, keys: tuple) -> list[str]:
    """An entry's keys it does not take. A [network] scalar written below a
    [[network.<table>]] header lands in that entry, not in [network]."""
    unknown = sorted(set(item) - set(keys))
    if not unknown:
        return []
    misplaced = [k for k in unknown if k in CONTAINER_NETWORK_KEYS]
    hint = (f"; {', '.join(map(repr, misplaced))} belong in [network], "
            f"above the first [[network.*]] table" if misplaced else "")
    return [f"[[network.{table}]] has {', '.join(map(repr, unknown))}, which "
            f"it does not take; its keys are {', '.join(keys)}{hint}"]


# The alphabet a podman publish spec may contain:
# `[[ip:]hostPort:]containerPort[/proto]` -- numeric ports and ranges, IPv4
# dots, IPv6 in brackets, the colons and a slash for the protocol. Nothing
# else: podman accepts no character outside this set (the publish host is an
# IP, not a name), so there is nothing it accepts that this rejects.
#
# WHY CHECK AT ALL. A publish spec is spliced raw into the generated unit's
# ExecStart -- the builders do not dq() it, because a valid spec needs no
# quoting and configs are trusted. But that rawness is exactly why an
# *invalid* one matters: a space would split the ExecStart token in two, a
# double quote would end the systemd argument early, and `%`/`$` would be
# expanded by systemd at unit load. The control-char walker already blocks
# the only injection vector (a newline); this closes the "silently corrupts
# the unit" class for the one raw-interpolated field that had no check of
# its own.
PUBLISH_SPEC_ALPHABET = frozenset(
    "0123456789"
    "abcdefghijklmnopqrstuvwxyz"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    ":.[]-/"
)


def validate_publish_ports(ports, where: str) -> list[str]:
    """Validate one list of podman publish specs. Returns error strings.

    `where` names the config path for the message (e.g. "[network].ports" or
    "containers[proxy].network.ports"). Both call sites -- the workload-level
    [network] table and a bridge-mode container's own [containers.network] --
    feed their ports through here, because both are spliced raw into the
    generated unit by the same `--publish {port}` builder. Absent (None) is
    clean; a non-list or a spec carrying a character outside podman's alphabet
    is an error.
    """
    errors = []
    if ports is None:
        return []
    if not isinstance(ports, list):
        return [f"{where} must be an array of publish specs, "
                f"got {type(ports).__name__}"]
    for i, spec in enumerate(ports):
        if not isinstance(spec, str) or not spec.strip():
            errors.append(f"{where}[{i}] must be a non-empty string")
            continue
        bad = {c for c in spec if c not in PUBLISH_SPEC_ALPHABET}
        if bad:
            shown = ", ".join(repr(c) for c in sorted(bad))
            errors.append(
                f"{where}[{i}] {spec!r} contains {shown}, which cannot "
                f"appear in a podman publish spec "
                f"(`[[ip:]hostPort:]containerPort[/proto]`); a value with "
                f"these would corrupt the generated unit's ExecStart")
    return errors


def _validate_host_ports(net: dict, config: dict | None) -> list[str]:
    if "host_ports" not in net:
        return []
    raw = net["host_ports"]
    ok = (isinstance(raw, list) and all(
        isinstance(p, int) and not isinstance(p, bool) and 0 < p < 65536
        for p in raw))
    if not ok:
        return [f"[network].host_ports must be a list of port numbers "
                f"(1-65535), got {raw!r}"]
    errors = []
    if len(set(raw)) != len(raw):
        errors.append(f"[network].host_ports lists a port twice: {raw!r}")
    if not container_uses_resolve(config if config is not None
                                  else {"network": net}):
        errors.append(
            "[network].host_ports is for a filtered container on pasta, in "
            "single or pod mode: there the responder answers "
            "host.containers.internal and the filter admits these ports to "
            "the host. Without a filter the container reaches the host "
            "already; remove host_ports, or add the rules that filter it.")
    return errors


def validate_container_network(net: dict, config: dict | None = None) -> list[str]:
    """Validate [network] on a container workload. Returns a list of error
    strings. Covers the egress keys, the refusal of a [[network.http2]]
    array, and the mode="host" refusal measured on hardware -- see the
    module note above.

    `config` is the whole parsed TOML, and it is optional only so that the
    hundreds of tests exercising one [network] table need not build one. It is
    what decides whether `mode = "host"` is honoured at all: in bridge mode it
    is not, and refusing there would refuse a workload for a key the generator
    never reads. Passed by the one production caller
    (validation.validate_workload_config); absent means "assume it is
    honoured", which is the conservative reading."""
    errors: list[str] = []
    if not isinstance(net, dict):
        return ["[network] must be a table"]

    unknown = sorted(set(net) - set(CONTAINER_NETWORK_KEYS) - {"http2"})
    if unknown:
        errors.append(
            f"[network] has {', '.join(map(repr, unknown))}, which it does "
            f"not take; its keys are {', '.join(CONTAINER_NETWORK_KEYS)}")

    # --- [network].ports -- the one raw-interpolated field with no check ---
    # (The egress rules below are validated to the letter; publish specs are
    # spliced into --publish without dq(), so they get their own alphabet
    # check. Runs before the host-mode branch: a malformed port is a typo in
    # any mode, even one that ignores ports.)
    errors.extend(validate_publish_ports(net.get("ports"), "[network].ports"))
    errors.extend(_validate_host_ports(net, config))

    # Refused by name, as [[vm.network.http2]] is: the table is not
    # read, and one accepted without a word reads as h2 kept for the host.
    if "http2" in net:
        errors.append(
            "[[network.http2]] is not accepted: the egress inspector relays "
            "no HTTP/2, so a terminated host is offered http/1.1 alone. A "
            "host that must keep h2 is spliced: write a [[network.rule]] "
            "with action = 'splice' and the entry's reason, and it is not "
            "decrypted. Drop the entry if the host takes HTTP/1.1.")

    # --- mode = "host" ---
    # First, and on its own: every other rule below describes how to spell an
    # egress policy, and under host mode none of them can be honoured. Naming
    # the keys the workload actually set keeps the message actionable when a
    # bundle sets several.
    on_host_network = (container_runs_on_host_network(config)
                       if config is not None else net.get("mode") == "host")
    if on_host_network:
        named = [key for key in ("rule", "default", "allow", "internal",
                                 "tls", "ca_delivery", "credential")
                 if net.get(key)]
        if named:
            keys = ", ".join(f"[network].{k}" for k in named)
            errors.append(
                f'[network]: mode = "host" cannot be combined with egress '
                f'inspection ({keys}). A host-mode container shares the host '
                f'network namespace, so its processes appear on the wire as '
                f'host sockets spanning this workload\'s whole subuid range '
                f'-- not as the single uid every egress rule selects on, so '
                f'the policy would apply only to whichever containers happen '
                f'to run as the keep-id uid. Remove mode = "host" to get '
                f'egress inspection, or remove {keys} to keep host '
                f'networking.')
            # Nothing below can be satisfied under host mode; reporting the
            # shape of a policy that will never be armed is noise.
            return errors

    # --- [[network.allow]] -- shape + reason ---
    raw_allow = net.get("allow", [])
    if not isinstance(raw_allow, list):
        errors.append(
            f"[network].allow must be an array of [[network.allow]] tables, "
            f"got {type(raw_allow).__name__}")
        raw_allow = []
    for item in raw_allow:
        if not isinstance(item, dict):
            errors.append(f"[network].allow entries are tables with `host` "
                          f"or `address`, `port` and `reason`, got {item!r}")
            continue
        errors.extend(_unknown_entry_keys(
            "allow", item, ("host", "address", "port", "reason")))
        host = item.get("host")
        host = host.strip() if isinstance(host, str) and host.strip() else None
        address = item.get("address")
        address = address.strip() if isinstance(address, str) and address.strip() else None
        label = host or address or repr(item)
        if host is None and address is None:
            errors.append(
                f"[network].allow: entry {item!r} has neither `host` nor "
                f"`address`")
            continue
        if host is not None and address is not None:
            errors.append(
                f"[network].allow: {label!r} has both `host` and `address` "
                f"-- an entry names one destination one way")
            continue
        port = item.get("port")
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            errors.append(
                f"[network].allow: {label!r} `port` must be an integer "
                f"1-65535, got {port!r}")
        elif port in (80, 443):
            # 80 and 443 are redirected into the inspector before this
            # allowlist is ever consulted -- an element here for either would
            # be armed and never matched, reporting a destination as exempt
            # from inspection that is inspected regardless.
            errors.append(
                f"[network].allow: {label!r} names port {port}, which is "
                f"always redirected to this workload's inspector -- "
                f"[[network.allow]] is for non-80/443 destinations only "
                f"(use [[network.rule]] for HTTP/HTTPS)")
        if not isinstance(item.get("reason"), str) or not item["reason"].strip():
            errors.append(
                f"[network].allow: {label!r} has no `reason`; it is a "
                f"bypass of the internal-destination drop and carries one "
                f"like [[network.internal]] does")

    # --- [[network.internal]] -- shape + reason ---
    internal_hosts: list[str] = []
    raw_internal = net.get("internal", [])
    if not isinstance(raw_internal, list):
        errors.append(f"[network].internal must be an array of "
                      f"[[network.internal]] tables, got "
                      f"{type(raw_internal).__name__}")
        raw_internal = []
    for item in raw_internal:
        if not isinstance(item, dict):
            errors.append(f"[network].internal entries are tables with "
                          f"`host` and `reason`, got {item!r}")
            continue
        errors.extend(_unknown_entry_keys("internal", item, ("host", "reason")))
        if "host" not in item:
            errors.append(f"[network].internal: entry {item!r} has no `host`")
            continue
        problems = _validate_container_host_pattern(item.get("host"))
        if problems:
            errors.extend(f"[network].internal: {p}" for p in problems)
            continue
        host = item["host"].strip()
        internal_hosts.append(host)
        if not isinstance(item.get("reason"), str) or not item["reason"].strip():
            errors.append(
                f"[network].internal: {host!r} has no `reason`; it is a "
                f"bypass of the internal-destination drop and carries one "
                f"like [[network.allow]] does")

    # --- [[network.credential]] -- shape ---
    credentials, credential_errors = validate_credential_entries(
        net, table="network", noun="container",
        credential_cls=ContainerCredential, reserved_env=RESERVED_GUEST_ENV)
    errors.extend(credential_errors)

    # --- [[network.rule]] and `default` ---
    explicit_tls = container_tls_mode(net)
    effective_tls = container_effective_tls_mode(net)
    policy, rule_errors = validate_rules(
        net, scalar="[network]",
        tls=effective_tls if effective_tls in TLS_MODES else TLS_DEFAULT,
        credentials=credentials, credential_table="[[network.credential]]")
    errors.extend(rule_errors)

    if policy is not None:
        for host in internal_hosts:
            if not internal_is_reachable(policy, host):
                errors.append(
                    f"[network].internal: {host!r} is allowed by no rule and "
                    f"not by `default`, so the entry excepts a destination "
                    f"the workload is refused before the exception is "
                    f"reached. Add a rule allowing it, or drop this entry")

    # --- The `tls` scalar itself, and its `tls_reason` interlock ---
    #
    # container_effective_tls_mode() returns a written `tls` verbatim, so
    # `tls = "inspct"` would be an effective mode neither branch asks
    # anything of.
    if explicit_tls is not None and explicit_tls not in TLS_MODES:
        errors.append(
            f"[network].tls must be 'inspect' or 'splice', got "
            f"{explicit_tls!r}. It is normally omitted -- the mode is computed "
            f"from the rules and `default`")

    tls_reason = container_tls_reason(net)
    if explicit_tls == "splice" and tls_reason is None:
        # Same rule as the VM's, for the same reason: this is the widest bypass
        # in the schema (every host, not a named one), and every narrower one
        # -- allow, internal, a splice rule -- carries a written reason.
        errors.append(
            "[network].tls = 'splice' requires tls_reason. Writing it "
            "explicitly gives up per-request policy on EVERY host, which is "
            "wider than any splice rule; the person deciding "
            "months from now whether the bypass is still needed is not the one "
            "opening it. (Reaching splice because every rule is a splice or "
            "a whole-host block needs no reason -- nothing narrower was "
            "given up.)")
    if tls_reason is not None and explicit_tls != "splice":
        errors.append(
            "[network].tls_reason is set but tls = 'splice' is not written "
            "explicitly -- a reason recording a bypass that was never chosen "
            "sends a reviewer looking for an exposure that is not there")

    # The interlock between the computed tls mode and ca_delivery.
    ca_delivery = container_ca_delivery(net)
    ca_mount_path = container_ca_mount_path(net)
    is_triggered = container_network_is_triggered(net)
    if is_triggered and effective_tls == "inspect":
        if ca_delivery is None:
            errors.append(
                "[network]: this workload's effective tls mode is 'inspect' "
                "(a rule or `default` needs a request read, or tls = "
                "'inspect' was written), which needs a trust-delivery route -- "
                "ca_delivery is required. Set it to 'env', 'mount', or "
                "'image'")
        elif ca_delivery not in ("env", "mount", "image"):
            errors.append(
                f"[network].ca_delivery must be one of 'env', 'mount', "
                f"'image', got {ca_delivery!r}")
        elif ca_delivery == "mount" and not ca_mount_path:
            errors.append(
                "[network].ca_delivery = 'mount' requires ca_mount_path -- "
                "the in-container path the CA bundle is mounted at")
        # ca_delivery = "image" asserts the image was built trusting this
        # workload's CA, which can only be true of a bundle with its own
        # Containerfile -- but this function sees only [network], not
        # the bundle directory, so that check belongs to whichever caller
        # loads the whole workload (a TODO for that caller, not a gap in
        # this function's contract).
    if ca_mount_path and ca_delivery != "mount":
        errors.append(
            "[network].ca_mount_path is set but ca_delivery is not "
            "'mount' -- the path is only meaningful when workloadctl is "
            "the one bind-mounting the bundle")

    return errors


