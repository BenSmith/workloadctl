# 6. Networking and egress

This chapter is about what a workload may reach. It covers how the host
filters a VM's or a container's outbound traffic, how you write that policy,
how a provider's API key is kept out of the workload altogether, and how you
read what the filter did. Container network modes and published ports are in
[chapter 4](04-containers.md), and a VM's passt networking and published
ports are in [chapter 5](05-vms.md). [The egress plane](../dev/egress.md)
describes the same machinery for maintainers.

## How the host sees a workload's traffic

Everything here rests on one fact: a workload's traffic leaves the host from
sockets owned by the workload's own user. A VM's network stack ends inside
passt, which runs as `_wl-<name>` and opens an ordinary host socket for every
connection the guest makes. A container's traffic goes through pasta, the
same program in its container mode, or through podman's rootless network
stack in a bridge-mode workload, which also runs as the workload user. The
host can therefore tell one workload's traffic from another's by its owner,
and nothing inside the workload can change that owner.

The filter keys on that owner, so it needs nothing from the workload: no
proxy setting, no cooperation, nothing the workload could decline to do. A
process that ignores its environment entirely is filtered exactly like one
that doesn't.

Two shapes break the property, and workloadctl refuses to filter them rather
than filter them partly. A VM on a LAN bridge sends from its own address,
with no host socket in the way. A container with `[network] mode = "host"`
shares the host's network, and its processes appear under different host
uids depending on which user they run as inside the container, so a filter
keyed on the workload's uid would cover some of them and miss the rest.
`validate` rejects every filtering key in either shape.

## Choosing a stance for a VM

A VM is in one of three stances, chosen in `[vm.network]`.

**Filtered** is the default. Everything the VM sends is dropped except what
its configuration names. Web traffic on ports 80 and 443 goes to the
workload's own egress inspector, which allows it by host name, and anything
else needs an address-level `allow` entry:

```toml
[vm.network]
egress = "filtered"
rule = [
  { method = "*", host = "fedoraproject.org",   path = "*", action = "allow" },
  { method = "*", host = "*.fedoraproject.org", path = "*", action = "allow" },
]
```

A filtered VM has to name somewhere it may go: at least one rule that allows or
splices, an `allow` entry, or `default = { action = "allow" }`. A filtered
VM that names nothing, including
a VM with no `[vm.network]` section at all, fails validation instead of
booting into a network where nothing answers. So every VM's TOML states its
stance, one way or the other.

**Open** turns the policy off:

```toml
[vm.network]
egress = "open"
```

An open VM's traffic is neither filtered nor inspected, and its DNS queries
go to the host's resolver. It is still not on your network: passt keeps it
off the host's loopback and gives it no address of its own (see
[chapter 5](05-vms.md)). `rule`, `default`, `internal`, `tls` and
`tls_reason` are refused under `open`, because nothing would read them.

**Bridged** attaches the VM to a host bridge you provide, giving it a real
address on that LAN:

```toml
[vm.network]
bridge = "br0"
```

You create the bridge yourself, with NetworkManager or systemd-networkd, and
allow it in `/etc/qemu/bridge.conf`; workloadctl does neither. A bridged VM
is outside the host's policing altogether, because its traffic never becomes
a host socket. `egress` and every filtering key are refused beside `bridge`,
as are `ports` and `outbound_if`, and `workloadctl diagnose` reports the
stance as information, not as a fault. Use it for a VM that must be reachable
at its own address, such as one serving TLS under its own name.

One more key shapes a passt VM's outbound traffic without any filter.
`outbound_if` binds passt's host-side sockets to one interface, in both
address families, so a VM pinned to the WAN-facing interface cannot
originate traffic on a management network at all:

```toml
[vm.network]
egress      = "open"
outbound_if = "eno1"
```

## Filtering a container

A container has no `egress` key, and writing one does nothing. A container
is filtered when its `[network]` section names what it may reach, with any
one of three triggers:

- a `[[network.rule]]` table, which decides requests over HTTP and HTTPS by
  host, method and path;
- a `[[network.allow]]` entry, a destination on some other port;
- a `default`, which decides the HTTP and HTTPS requests no rule matches.

A container with none of them is not filtered, and its units are exactly
what they would be if this chapter did not exist.

Once any trigger is present, the container is under the same default deny as
a filtered VM, and this is the part that surprises people. Filtering does not
police ports 80 and 443 and leave the rest alone. What gets through is
connections to 80 and 443, which go to the workload's inspector and are
decided by its rules; each `allow` destination; the workload's own
DNS and management traffic on the host's loopback; and replies on
connections already accepted.

Everything else the workload sends is dropped: a database on 5432, an SMTP
relay, an NTP server, git over SSH. Each needs an `allow` entry of its own.
Inside the workload the symptom is a timeout, with nothing naming it as a
policy decision. On the host, `diagnose` names it: each drop is counted
against the workload, and each attempt of a refused connection, every
retransmission included, is logged with the destination (see "Is it in force"). Still, work out what the
workload needs before you filter it, not from the failures afterwards.

`mode = "host"` cannot be combined with a trigger in a `single` or `pod`
workload, and the workload will not enable until one of the two goes. A
`bridge`-mode workload never reads `[network].mode`, so a `mode = "host"`
left there does not block filtering.

### The image pull

A filtered container never pulls its own image: a pull by the workload's
user would go to port 443, land on its inspector and be refused. Instead,
each container's unit starts with `workload-image-fetch`, which downloads
the image as a throwaway system identity of its own, outside the
workload's filter, and loads it into the workload's store. `podman run`
then runs with `--pull=never`. `update` fetches the same way. The
workload's own code never gets a route to a registry, and it needs no rule.

`pull` keeps its meaning. `"missing"` fetches only when the store lacks the
image. `"newer"` and `"always"` ask the registry at every start, and
download only when the tag's digest differs from the one last loaded or
the store no longer holds that image. When the registry can't be reached,
`"newer"` starts with the local image and says so in the journal, while
`"always"`, and any start with no local image, fails. An image you build is
transferred from root's store as it is for any workload.

The fetch reads the host's own registry configuration in
`/etc/containers`, mirrors included, but no credentials, so the image must
be pullable anonymously. Its name must name its registry
(`docker.io/library/nginx:latest`, not `nginx`) and a tag, not a digest;
`validate` refuses the others. A start that has to download allows 35
minutes rather than 5 unless `timeout_start_sec` says otherwise, and it
refuses to begin when the cache in `/var/cache` or the workload's volume
lacks room for the image. Why a fetch failed is in the unit's journal:
`journalctl -u workload-<name>.service`.

## The same keys on both substrates

The policy keys mean the same thing on both substrates and are read by the
same inspector. The differences are in where they live and in a few
defaults:

| | VM | Container |
|---|---|---|
| Section | `[vm.network]` | `[network]` |
| Filtering on | `egress = "filtered"`, the default | any `rule`, `allow` or `default` |
| HTTP and HTTPS | `[[vm.network.rule]]` and `default` | `[[network.rule]]` and `default` |
| Other ports | `[[vm.network.allow]]`, with `address = "<addr>:<port>"` or `"<name>:<port>"` | `[[network.allow]]`, with `address` or `host`, and `port` |
| Internal names | `[[vm.network.internal]]` | `[[network.internal]]` |
| Credentials | `[[vm.network.credential]]` | `[[network.credential]]` |
| `tls` when unset | `"inspect"` | `"splice"` when no request needs reading, `"inspect"` otherwise |
| Trusting the CA | the cloud-init seed | `ca_delivery` |
| Resolver | `resolver = "host"` or `"none"` | no key |

The rest of this chapter uses the short names (`rule`, `allow`, `default`
and so on) and gives examples in both spellings.

Write every key in the section that is not a `[[...]]` table (`egress`,
`default`, `tls`, `ca_delivery` and the rest) above the first `[[...]]`
table. The first array-of-tables
header ends the section, so a scalar written below it belongs to that table
entry instead. TOML accepts the file without complaint, and you cannot fix it
by opening the section again further down, because TOML forbids declaring a
table twice.

## Allowing hosts by name

When a filtered workload dials port 80 or 443, the host redirects the
connection to that workload's own egress inspector, whatever address was
dialled. The inspector reads the name the workload asked for (the `Host`
header of an HTTP request, or the server name in a TLS ClientHello), checks
it against the policy, and then makes the connection on the workload's
behalf or refuses it.

The workload is told nothing. There is no proxy address, no environment
variable and nothing to configure in the image, so there is nothing it can
unset to get out. Don't set `http_proxy` or `https_proxy` in a guest or an
image either: no proxy listens anywhere, so a client that honours them fails
while the ones that ignore them work.

The inspector decides by rules. Each one names a method, a host and a path,
and says what happens to a request that matches all three:

```toml
[[vm.network.rule]]
method = "*"
host   = "pypi.org"
path   = "*"
action = "allow"

[[vm.network.rule]]
method = "*"
host   = "files.pythonhosted.org"
path   = "*"
action = "allow"
```

All four keys are required, and `*` means any. `action` is one of three:

- `allow`: the request goes to the origin, and the origin answers it.
- `block`: the inspector answers it with `status`, 403 unless you give
  another, and nothing is sent. A `status = 202` stops telemetry quietly:
  the client is told its data arrived, so it does not retry.
- `splice`: the connection is passed through undecrypted (see
  [Terminating or splicing TLS](#terminating-or-splicing-tls)).

A workload with many hosts can write the same key inline, one rule to a
line, above the section's first `[[...]]` table. A file uses one form or the
other, since TOML does not allow both:

```toml
[vm.network]
rule = [
  { method = "*", host = "pypi.org",               path = "*", action = "allow" },
  { method = "*", host = "files.pythonhosted.org", path = "*", action = "allow" },
]
```

A request no rule matches is decided by `default`, which is
`{ action = "block" }` unless you write otherwise. A `block` default may
give a `status`. `default = { action = "allow" }` allows every request on
80 and 443 that no rule blocks, which makes the rules a list of
exceptions; every other port stays under the default deny. It is the widest
opening a filtered workload can write, so it carries a reason, as splicing
the whole workload does:

```toml
[vm.network]
default        = { action = "allow" }
default_reason = "a research guest that follows links it is given"
```

`validate` refuses an allow `default` without `default_reason`, a
`default_reason` beside any other `default`, and a rule allowing every
method, host and path, which says the same thing where it is harder to see.

A host is a name, `*.` and a name, or `*` alone. `*.example.com` matches
every name under `example.com` at any depth, but not `example.com` itself,
so write a rule for the apex as well when you want both. An apex the
pattern missed is decided by `default`, so under a block default it gets
the same 403 as a host no rule names; under an allow default, `validate`
refuses a block of `*.d` with no rule for `d`. Any other wildcard is an error, and
so is a scheme, a port or a path in a host. Names are matched without
regard to case.

Be careful with a pattern under a domain where anyone can register a name,
such as `*.github.io` or `*.pages.dev`. The workload picks the label, the
pattern authorises it, and the name is looked up through a nameserver
someone else runs. `validate` warns about such a pattern. Name the sites
you need instead.

A connection carrying no readable name is dropped: an HTTP request with no
`Host` header, a TLS connection with no server name, or bytes on 443 that
are not TLS. That is what happens to a TLS connection made to an IP address
directly. The redirect keys on the port, so the connection still reaches the
inspector, and with no name there is nothing to match.

Only TCP ports 80 and 443 are redirected. HTTP/3 runs over UDP 443, which is
not, so it meets the default deny. Clients fall back to TCP, sometimes after
a delay.

## Destinations on other ports

An `allow` entry admits one destination on a port other than 80 or 443: SSH,
a database, an NTP server. Every entry carries a `reason`, because it is a
hole opened on purpose and whoever later decides whether it is still needed
is rarely the person who opened it.

A VM entry names the address and port together, as an address or as a
host name:

```toml
[[vm.network.allow]]
address = "192.0.2.10:22"
reason  = "backup target over SSH"

[[vm.network.allow]]
address = "git.example.internal:2222"
reason  = "git over SSH to the site's forge"
```

Write an IPv6 address in brackets, as `"[2001:db8::10]:22"`. A container
entry gives either `address` or `host`, never both, and the port separately:

```toml
[[network.allow]]
host   = "db.example.net"
port   = 5432
reason = "the reporting database"

[[network.allow]]
address = "192.0.2.10"
port    = 22
reason  = "backup target over SSH"
```

Each entry is one address and one port. A port range or a subnet is written
as one entry per port or address.

Ports 80 and 443 are refused in `allow`. Those connections are redirected to
the inspector before `allow` is consulted, so the entry could never match
while the file read as though the destination skipped inspection. Write a
rule for such a host. An entry may not point into the inspector's own address
ranges (198.18.0.0/16 and 2001:2::/48) either.

A name in `allow` is resolved on the host when the workload starts, and every
address it answers with is armed, in both families. A name that does not
resolve fails the start. The addresses stay fixed until the next start, so a
destination whose address changes falls through to the default deny until
you restart the workload; `diagnose` compares what each name resolves to now
with what is armed and names both addresses. On a filtered VM, or a filtered
container on pasta, the workload's own DNS lookups for that name are answered
with the same armed addresses (see the next section).

An `allow` entry opens the workload's own direct path to that destination,
uninspected. It is not an exemption for the inspector alone.

## DNS under filtering

A filtered VM's DNS never leaves the host. passt intercepts the guest's
queries and hands them to the workload's own synthesising responder, which
answers every A query, for any name, with the address of the workload's
inspector. Every other query type, AAAA included, gets an empty answer.
There is no upstream: the responder forwards nothing and asks no one, so the
host's own resolver never sees the guest's queries, and DNS is not a channel
out of the workload.

This works because the answer never has to be true. Any connection to 80 or
443 is redirected to the inspector by port, and the inspector resolves the
name it authorised for itself, on the host. The address the workload was
given is never dialled.

Two consequences follow. An unlisted name still resolves: the workload always
gets an address, always connects, and learns the answer from the inspector's
refusal. (The responder notes each lookup for a name no rule names, which
shows up in the counters as an unlisted query. Under an allow `default`
that is every name the workload reaches on `default` alone, so the count
says little there.) And a name used on any other port
needs an `allow` entry written by name. The responder answers those names
from the addresses the entry was armed with; without the entry, the
synthesised answer sends the connection to an inspector that does not serve
that port.

A filtered container in a `single` or `pod` workload on pasta, the default
network, gets the same responder through pasta. A bridge-mode workload, or
one on a custom podman network, does not: podman's DNS server answers it and
forwards to the host's nameservers, as the workload user. A nameserver on
the host's loopback, such as `127.0.0.53`, is reachable. One elsewhere on the
LAN meets the default deny, and the container loses DNS entirely until you
allow it:

```toml
[[network.allow]]
address = "192.0.2.53"
port    = 53
reason  = "the LAN resolver; bridge-mode DNS goes to it directly"
```

Such a container has no hosts file of podman's: it is created with
`--no-hosts`, and keeps only the image's own, which normally lists
`localhost` alone. Otherwise podman would copy the host's `/etc/hosts` into
it and add `host.containers.internal`, `host.docker.internal` and the
container's own names, and those lookups would be answered there without the
responder seeing them. The responder answers the container's own names as
podman would have: the hostname with the address pasta gives the container,
the host's own, and in a pod each member's name with `127.0.0.1`. Every other
name is answered as above, `host.containers.internal` included, so a
filtered container does not reach the host by that name unless you say so.

To let it, list the host ports it may dial:

```toml
[network]
host_ports = [9835, 4317]
```

The responder then answers `host.containers.internal` and
`host.docker.internal` with pasta's address for the host, and the filter
admits the workload to the host's own address on those ports and no others.
Other workloads' pasta-published ports answer on that address too, so a port
listed here reaches whichever workload publishes it, not only a host service.
The address is read when the filter is armed, at every start; a host whose
address changes needs the workload restarted. `validate` refuses
`host_ports` on a container that is not filtered, or not on pasta in
`single` or `pod` mode: an unfiltered container reaches the host already. It
refuses 80 and 443 too, which reach the inspector before the filter admits
anything.

In bridge mode the content of DNS queries is not controlled, so DNS stays a
channel in both directions wherever the container can reach a resolver. If
that matters, use a pod workload, whose containers still talk over
localhost. In either mode, a nameserver a tool inside the container picks for
itself, such as `8.8.8.8`, meets the default deny. `validate` warns about an
`allow` entry on port 53 for a workload that has a responder, because it
hands the workload a resolver of its own, past the responder.

A guest cannot look up a `.local` name. Its resolver sends `.local` to mDNS
and a single-label name to LLMNR, and neither crosses passt, so the lookup
fails inside the guest with "No appropriate name servers or networks for name
found" before the responder is asked. Give such a service a second name in a
private-use domain, such as `.internal` or `home.arpa`, with a record in the
LAN's ordinary DNS, and use that name in the policy.

`[vm.network].resolver = "none"` gives a VM no resolver at all, and it is
almost never what you want. A guest that cannot resolve can dial only
addresses, and an address reaches the inspector with no name to match, so
every name-based destination fails while the workload starts cleanly.
`validate` rejects it beside a `rule`, an allow `default`, an `internal`
entry or an `allow` entry written by name, and warns even in the one case that works, a
workload whose destinations are all `allow` entries by address. It is not
what keeps DNS from carrying data out; the responder already does that.

## Terminating or splicing TLS

The inspector handles a permitted HTTPS connection in one of two ways, set by
`tls`.

Under **inspect**, the inspector terminates the connection. It completes the
workload's TLS handshake itself, with a certificate for the requested name
signed by a CA that belongs to this workload alone, and opens its own
connection to the origin, verified against the host's trust store. It then
decides every request inside the session by the rules, on its `Host` header,
method and path, the same way it decides plain HTTP. A request
naming a different host from the one the session was opened for is answered
421, and a well-behaved client retries it on a connection of its own.

A refused name gets a real 403 through a completed handshake, so the client
prints an error rather than reporting a dropped connection. The certificates
for refused names are rationed, and a workload that keeps hammering refused
names gets closed connections once the ration runs out.

Under **splice**, the inspector reads the server name from the ClientHello,
checks it, and relays the workload's own bytes to the origin unchanged.
Nothing is decrypted and no CA is involved. The name is checked once, at the
start of a connection whose contents nobody sees, and a refusal is a closed
connection the client cannot tell from the host being down.

A VM's `tls` is `"inspect"` unless you set it. A container's follows from
its rules. It is `"splice"` when no request needs reading: every rule is a
`splice`, or a `block` of every method and path with no `status`, and
`default` is a block with no `status`. Each of those is decided from the
name alone, before any request. Anything else, an `allow` included, needs
the request decrypted, and the container is `"inspect"`. You may set it
either way. Since a container's mode can be computed, its file may not say
which one is running; `doctor` and `egress` report the mode in force.

Writing `tls = "splice"` explicitly needs `tls_reason` beside it, because it
gives up per-request checking for every host the workload reaches. Under it
every rule is a `splice` or a whole-host `block`; an `allow` is refused,
with the suggestion to write `splice`, so that each rule says what the
record will show:

```toml
[vm.network]
egress     = "filtered"
tls        = "splice"
tls_reason = "appliance image; its trust store cannot be changed"

[[vm.network.rule]]
method = "*"
host   = "updates.example.com"
path   = "*"
action = "splice"
reason = "the appliance's update server"
```

A container whose rules put it on splice needs no `tls_reason`, since
nothing narrower was given up. `tls_reason` without an explicit
`tls = "splice"` is an error on both substrates.

Usually one host is the problem, and a `splice` rule exempts just that host
while the rest stay terminated:

```toml
[[vm.network.rule]]
method = "*"
host   = "sum.golang.org"
path   = "*"
action = "splice"
reason = "client verifies a signed log, not the chain; cannot take our CA"
```

A splice's method and path are `*`, and its host is never `*` alone, which
is what `tls = "splice"` says. It needs a `reason`, like an `allow` entry;
the reason stays in the file and is not sent to the inspector. Since only
the name is seen, no other rule may have a host at or under a spliced one,
except a `block` of every method and path, which refuses that one name:
beside a splice of `*.example.com`, a block of `ads.example.com` is
accepted and an allow of `api.example.com` is refused.

A spliced name is checked once, in the TLS hello, and the `Host` inside is
never read. Never splice a name on a shared front, such as a CDN that routes
by `Host`, or a pattern over a provider's shared domain: either lets the
workload reach every other site behind it. A hello offering encrypted client
hello (ECH) is refused on a spliced connection, so a Chromium-based client,
which offers it by default, fails against a spliced host until ECH is
turned off or the host is terminated.

### Trusting the workload's CA

Termination only works if the workload trusts its CA. Each workload's CA is
generated once, kept for its lifetime, and trusted by that workload alone, so
it can only ever impersonate sites to the one workload that already runs
behind it.

A filtered VM gets the CA through its cloud-init seed, whatever `tls` says.
The built-in seed installs it in the guest's trust store, builds a bundle of
the guest's own roots plus the CA at
`/usr/local/share/workloadctl/egress-ca-bundle.pem`, and points five
variables at that bundle: `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`,
`REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO` and `PIP_CERT`. Many language
runtimes ignore the system store and read only these. Because the CA is in
the seed even under splice, switching `tls` between the two modes needs only
a restart.

cloud-init applies a seed once per instance, so a VM provisioned while it
was open does not trust the CA after you switch it to filtered. `recreate`
rebuilds the seed. Until then every HTTPS request inside the guest fails
certificate verification.

A VM with its own seed (`[vm.cloud_init].user_data_file`) has to install the
CA itself, or provisioning refuses the seed. The seed can read the CA from the
template variables `WORKLOADCTL_VM_EGRESS_CA` and
`WORKLOADCTL_VM_EGRESS_CA_B64`, and the `vm-base` bundle's sample seed carries
the whole block to copy. If the image already trusts the CA by other means,
`seed_provides = ["ca"]` in `[vm.cloud_init]` says so.

If you set one of the five variables yourself, point it at a bundle that
includes the system roots, not at the CA alone. `SSL_CERT_FILE` and
`REQUESTS_CA_BUNDLE` replace a runtime's store instead of adding to it, so a
file holding only the CA breaks every spliced host and every other TLS
connection that client makes.

A container is an image someone else built, so you say how the CA gets in
with `ca_delivery`, which is required whenever the container's mode is
inspect:

- `"env"`: workloadctl mounts a bundle of the host's roots plus the CA at
  `/usr/local/share/workloadctl/egress-ca-bundle.pem` and sets the same five
  variables. This suits anything built on OpenSSL, Python, Go, curl or a
  Fedora-like base.
- `"mount"`: workloadctl mounts the CA certificate read-only at
  `ca_mount_path`, and the image's own entrypoint installs it.
- `"image"`: the image was built trusting this workload's CA, which only
  makes sense for a bundle with its own `Containerfile`.

```toml
[network]
ca_delivery   = "mount"
ca_mount_path = "/etc/pki/workload-ca/ca.crt"

[[network.rule]]
method = "*"
host   = "*.example.org"
path   = "*"
action = "allow"
```

`ca_delivery` states a route; nothing checks the image. A wrong value
validates, starts and reports healthy, then fails on the first HTTPS request
with a certificate error inside the container. A statically linked binary
with its own root store ignores all five variables, and needs `"mount"` with
an entrypoint, or a `splice` rule for each host it reaches.

### What termination cannot carry

Some hosts cannot be terminated, and each shows a distinct symptom:

- A host that requires a client certificate answers 502, because the
  inspector has none to present.
- A host that merely offers client authentication completes the handshake
  with none and treats the workload as anonymous. The host starts answering
  its own 401 or 403 only under termination, and nothing on the host counts
  it, because nothing failed. Splice it.
- A host whose certificate the host cannot verify answers 502. An internal
  service signed by a private root needs that root in the host's trust store
  (`/etc/pki/ca-trust/source/anchors`, then `update-ca-trust`); installing it
  in the guest changes nothing.
- A host spoken to in anything but HTTP/1.1 over 443, such as a database
  protocol, a tunnel or HTTP/2, has its connection closed, and the journal
  says `not HTTP`. The inspector offers `http/1.1` alone and does not relay
  HTTP/2, so a client that insists on h2, as gRPC clients do, fails too.
  There is no setting for HTTP/2: splice the host.

`diagnose` lists the hosts whose connections were closed for not speaking
HTTP, which is the list of hosts that need a `splice` rule. Whether a host
speaks HTTP over 443 can only be learned from a connection.

### What the origin receives

Under inspect, the origin does not receive the workload's bytes. The inspector
parses each request, decides on it, and sends a request it composed itself.
Header names arrive in lowercase, which HTTP allows but which can break an
origin that matches names case-sensitively. `Content-Length` and
`Transfer-Encoding` are recomputed, and a request framed both ways at once is
refused. `Host` is the name that was authorised. Hop-by-hop headers are
dropped. A protocol upgrade is passed on, and once the origin answers 101 the
connection becomes an opaque tunnel, which the journal says in so many words.
An offer to upgrade to `h2c` is withheld, and the request completes as plain
HTTP/1.1. Responses come back as the origin sent them.

## Names that resolve into your network

The inspector will not open a connection into private address space, even
for an allowed name. That stops an allowed public name from being pointed at
your LAN: a wildcard over a domain where others can create records, a third
party whose DNS is compromised, or an internal name allowed without thinking
about where it points. On a cloud instance, `169.254.169.254` is the one to
think about first. The refused ranges are 0.0.0.0/8, 10.0.0.0/8,
100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.2.0/24,
192.168.0.0/16 and the broadcast address, and in IPv6 `::`, `::1`, fc00::/7,
fe80::/10 and the IPv4-mapped, NAT64 and 6to4 prefixes. Port 53 is exempt, so
the inspector can use the host's resolver wherever it lives.

A name that is supposed to resolve into private space, such as the site's own
forge, goes in `internal` with the reason it may:

```toml
[[vm.network.rule]]
method = "*"
host   = "git.example.internal"
path   = "*"
action = "allow"

[[vm.network.internal]]
host   = "git.example.internal"
reason = "the site's forge; on the LAN by design"
```

Without the entry, the workload gets a 502 for that host, and the record
gives the reason as `internal destination`. With it, the host stays
inspected and its rules still apply; only the address check is waived.
The entry must name a host some rule, or an allow `default`, could allow,
or it is an error. It applies under splice too, since a spliced connection
still has the inspector's own connection to the origin.

An `internal` entry names one host, not a pattern: it is resolved when the
workload starts, and must resolve to an address in one of the ranges above.
The filter excepts the addresses it resolved to then, and the inspector
dials the addresses it resolves to when it loads its policy; `diagnose`
warns when the two differ. If it does not resolve, or resolves to
a public address, the workload does not start, and the journal says which
entry stopped it. `validate` resolves the same names and warns at edit time,
though DNS when you validate is not DNS when the workload boots.

`internal` is for names reached over HTTP and HTTPS. A private destination on
another port, such as git over SSH to the same forge, is an `allow` entry;
`allow` entries are evaluated before the private-range check.

## Methods and paths

A rule's method and path narrow it to some of the requests to its host:

```toml
[[vm.network.rule]]
method = "GET"
host   = "registry.example.com"
path   = "/v2/*"
action = "allow"

[[vm.network.rule]]
method = "GET"
host   = "registry.example.com"
path   = "/token"
action = "allow"
```

A rule takes one method, so `HEAD` beside `GET` is a rule of its own.
`method` is an HTTP method name, compared in upper case, or `*`. A method
that is not a registered HTTP method is an error rather than a rule that
never matches, and `CONNECT` and `PRI` are refused by name.

`path` is one of three:

- an exact path, `/token`;
- a prefix ending `/*`, which matches the prefix and everything under it:
  `/v2/*` matches `/v2` and `/v2/library/tags`, not `/v2x`;
- `*` alone, any path. `/*` is refused, since `*` says it.

A `*` anywhere else is an error: `/repos/*/pulls` is written as a rule for
`/repos/*` with blocks under it. The query is never matched, so
`/v1/messages` also matches `/v1/messages?stream=true`, and a path carrying
`?` or `#` is an error. Paths are case-sensitive: `/V1/messages` does not
match `/v1/*`. A request's path is compared after dot segments and doubled
slashes are resolved, so a rule must already be written that way: `/a/./b`
and `/a//b` are refused, each with the form to write.

Anything but a `splice` or a block of every method and path needs the
request decrypted. Such a rule is refused under an explicit
`tls = "splice"`, and on a container it moves the workload to inspect and
makes `ca_delivery` required; `validate` will not accept the file until you
set it.

### How rules rank

The most specific rule that matches a request decides it, and the order of
the file never matters. Rules are compared by host first, then path, then
method:

1. host: a name beats a `*.` pattern, a longer pattern beats a shorter, and
   `*` is last;
2. path: an exact path beats a prefix, a longer prefix beats a shorter, and
   `*` is last;
3. method: a named method beats `*`.

Two rules that match one request never rank level, and two rules with the
same method, host and path are an error. A request no rule matches takes
`default`.

So a narrower rule carves an exception out of a wider one:

```toml
[[vm.network.rule]]
method = "*"
host   = "api.example.com"
path   = "*"
action = "allow"

[[vm.network.rule]]
method = "*"
host   = "api.example.com"
path   = "/admin/*"
action = "block"
```

Host comes first, and this is the ranking to get right. Beside a rule
allowing every request to `api.example.com`, a block of `/admin/*` on
`*.example.com` never reaches `api.example.com`, because the name beats the
pattern. Write the block on the name. A request that none of a name's own
rules match falls to the patterns, then to `*`, then to `default`.

`workloadctl explain <name> <host> <path>` shows which rule decides a request
([Reading a filter](#reading-a-filter)). The grammar in
full, with every refusal, is
[moatery's policy document](https://github.com/BenSmith/moatery/blob/main/docs/POLICY.md).

## Keeping API keys out of the workload

Software in a workload sometimes needs to call an API that wants a key, and a
workload that holds a key can leak it. The credential broker keeps the key on
the host. The workload calls the provider by its real name, exactly as it
would with a key; its inspector sees that the request is for a host a rule names with a
`credential`, and sends it to the workload's broker instead of to the
provider. The broker attaches the real key and makes the call.

The workload has no address, no variable and no name for the broker. It
cannot choose to use the broker or choose not to, and cannot be pointed at
another workload's. Each workload that declares a credential gets a broker of
its own, holding only that workload's keys, under a system user of its own
that is not the workload's.

### Sealing and declaring a credential

Seal the key under the workload's own scope, using the workload's name and a
credential name of your choice:

```bash
sudo workloadctl secret create broker/agent-vm/anthropic
```

`secret create` prompts for the value, or reads it from a pipe or from a file
named with `--file`; [chapter 7](07-secrets.md) has the details. Then declare
the credential and name it from the rule it applies to:

```toml
[[vm.network.rule]]
method     = "POST"
host       = "api.anthropic.com"
path       = "/v1/messages"
action     = "allow"
credential = "anthropic"

[[vm.network.credential]]
name        = "anthropic"
placeholder = "sk-ant-placeholder-not-a-real-key"
env         = "ANTHROPIC_API_KEY"
```

The last part of the sealed path and `name` must agree; workloadctl derives
everything else from them. `name` takes letters, digits, `_` and `-`. The
material is sealed under a name tied to this workload, so a broker handed
another workload's file fails to start instead of loading that workload's key.

As root, `validate` checks that each declared credential has been sealed and
fails if one is missing. Apply the change with `sudo workloadctl recreate`,
which generates the broker's unit.

A container declares the same thing under `[network]`. This one also sets the
provider's header convention, described below:

```toml
[workload]
name = "agent-sandbox"

[container]
image = "localhost/agent-sandbox:latest"

[network]
ca_delivery = "env"

[[network.rule]]
method     = "POST"
host       = "api.example.com"
path       = "/v1/chat/completions"
action     = "allow"
credential = "example"

[[network.credential]]
name        = "example"
placeholder = "placeholder-not-a-real-key"
env         = "EXAMPLE_API_KEY"
auth_header = "Authorization"
auth_format = "Bearer {secret}"
```

### What the workload holds

The workload holds `placeholder`, in the variable `env` names. That is not
decoration: many SDKs refuse to send a request without a key, and fail inside
the workload, before any packet, in a way that looks nothing like a policy
problem. The broker discards whatever authorisation the request carries and
sets the real key, so the placeholder never reaches the provider. It must not
be the real key: the broker refuses to start if the two are equal, because
that means a key was pasted into a world-readable `workload.toml`.

A container gets the variable in its environment. A VM gets it from its
built-in seed, once per instance, so editing `placeholder` later does not
reach a running guest (its requests keep working, since the broker replaces
whatever arrives). A VM with its own seed must export the variable itself.

`env` is yours to pick, separately from `name`, so that a provider renaming
its variable never forces a re-seal. It must be a shell variable name, may
not be one of the five CA variables, and may not be shared by two
credentials.

### The provider's header convention

`auth_header` and `auth_format` say how the provider expects the key. They
default to `x-api-key` and `{secret}`, which is Anthropic's convention. A
provider that wants a bearer token needs `auth_header = "Authorization"` and
`auth_format = "Bearer {secret}"`, and Gemini wants
`auth_header = "x-goog-api-key"` with the default format. Get this wrong and
the provider answers 401 to a request every layer here allowed.

`auth_format` must contain `{secret}` exactly once and nothing else in
braces. A header that frames the message or is stripped on the way out
(`Content-Length`, `Host`, `Connection` and the other hop-by-hop headers)
cannot carry the key and is refused.

### Which requests carry the key

A host is brokered when any rule names it with a `credential`, and every
allowed request to a brokered host goes through the broker. The broker
attaches the key only to a request whose deciding rule names the
credential. Every other allowed request to that host, by a rule without
one, a pattern or an allow `default`, goes through the broker with no key:
the broker strips the workload's own authorisation headers, the placeholder
among them, so the provider sees no credential at all. A request to any
other host never reaches the broker.

Key a brokered host's rules by path. A keyed rule of every path lets the
workload call any endpoint on the host with the real key attached,
including one that echoes a request's headers back in its response, which
hands the workload the key. Open the rest of the host, where it is needed,
with rules that name no credential.

### Rules the declaration must follow

A credential widens nothing. It goes on an `allow` rule, which decides the
same requests with or without one, so naming a credential changes only who
attaches the authorisation. A brokered host needs no `allow` entry: the
inspector never connects to the provider for it, so the provider's
reachability from the workload does not matter.

`validate` refuses a declaration that could not work:

- A credential needs the request decrypted, so it is refused on a `block`,
  a `splice` or `default`; at or under a spliced host; under
  `tls = "splice"`; and on an open or bridged VM.
- A credential is attached per exact host. A rule whose host is a `*.`
  pattern or `*` cannot carry one: a key goes only to a name you wrote.
- The broker holds one key per host, so two rules for one host may not name
  different credentials.
- A `credential` naming no block is an error, and so is a block no rule
  names. Either way, material would be sealed and loaded for a host it is
  never attached to, while the file read as though a credential were in use.

### What the broker refuses

A client inside the workload may see these from the broker:

| Status | Why |
|---|---|
| 403 | The connection did not come from this workload's user, or the request's `Host` matches no brokered host. |
| 400 | A request naming a full URL as its target, which is a proxy's job and not this one's, or a malformed or doubled `Content-Length`. |
| 411 | A chunked request body. Send `Content-Length`. |
| 413 | A request body over 64 MiB. |
| 503 | The broker is already holding 256 MiB of request bodies. Retry. |
| 502 | The provider could not be reached. If it fails after its response has started, the connection is cut instead, leaving a short body the client reports as an error. |

Every refusal closes the connection. A connection that makes no progress for
60 seconds is dropped, and past 128 concurrent connections the broker closes
new ones without a reply rather than queue them.

### Running it

The broker reads its keys when it starts and does not reread them. After
re-sealing a key, restart the workload, which restarts its broker with it.
`secret rotate` does not do this for a broker key:

```bash
sudo workloadctl secret rotate broker/agent-vm/anthropic
sudo workloadctl restart agent-vm
```

The broker can connect only to the addresses the provider's name resolved to
when its unit was generated. If a provider's addresses change, `recreate` the
workload.

`backup` does not carry broker keys, by design. They are sealed to the host's
TPM or host key, so the ciphertext would not decrypt elsewhere anyway; seal
them again on the restored host with `secret create`.

`doctor` and `diagnose` count brokered requests the provider refused with 401
or 403. Every layer here succeeded on those, so the cause is the key or the
header convention, not the policy. They also count requests that failed
because the broker did not answer, which points at the broker's unit, not at
the provider.

### What it does not protect

The broker keeps the key out of the workload. It does not stop an agent that
talks to a model provider from writing anything it can read into a prompt;
that channel exists by design. Once a workload's network is filtered, its
mounts are the real boundary around its secrets: whatever you mount into it,
it can send to every host it is allowed to reach.

The broker's own connection to the provider runs under the broker's user, not
the workload's, so a capture of the workload does not show it.

## Applying a change

Apply an edit to any key in this chapter with
`sudo workloadctl recreate <name>`, which regenerates the units. A `restart`
does not, and some changes add or remove units: the inspector, the DNS
responder and a broker each exist only when the configuration calls for
them. `workloadctl drift <name>` shows when the running units are behind the
TOML.

A restart does resolve the names in `allow` and `internal` again, so it is
enough after a destination's address has moved.

## Reading a filter

Four commands answer the questions you have about a filter. Run them as
root: the policy, the record and the counters are readable only by root and
the workload user.

### What may it do: `explain`

```bash
sudo workloadctl explain myvm                     # every rule, most specific first
sudo workloadctl explain myvm api.example.com     # the rules for one name
sudo workloadctl explain myvm api.example.com /v1/messages --method POST
sudo workloadctl explain myvm api.example.com /v1/messages --override DELETE
sudo workloadctl explain --config myvm api.example.com /v1/messages --method POST
```

`explain` reads the document through moatery's own loader and asks it the
inspector's questions, so it cannot disagree with the filter. With no name
it lists every rule, most specific first, then `default`. Asked about a
name, even one the file never mentions, it lists the rules whose host
matches, how a connection to it is decided (terminated, spliced, or closed
after its ClientHello), its credential and whether it is an `internal`
name. Given a path, a method or an override as well, it reports the
decision on that request and the rule that made it, for each way the
inspector reads it (`--method` defaults to `GET`, the path to `/`), which
is the form for "why was this refused". `--override` asks about a request
whose method-override header names another method.

It says which document it read: the one the inspector was given at its last
start, under `/run/workload-vm/_policy/<name>/`, or a rendering of the TOML for
a workload that has not started this boot. `--config` asks of the TOML as
it stands instead, so after an edit you can check that it allows a request
before it is applied. None of these is proof of what
the running inspector holds; `diagnose` checks whether it holds the
policy on disk. `--json` prints the report
as JSON.

### Writing a rule: `suggest` and `review`

```bash
sudo workloadctl suggest myvm api.example.com --method POST --path '/v1/*'
sudo workloadctl suggest myvm ads.example.com --block --status 404
sudo workloadctl review myvm --since 7d           # draft rules from the record
sudo workloadctl review myvm '*.github.com'       # only those hosts' requests
```

Both print the `[[vm.network.rule]]` (or `[[network.rule]]`) tables to add,
and write nothing: you paste them in with `workloadctl edit`, which applies
a change to the rules alone at once by restarting only the inspector's listener. `suggest`
is the rule you already know you want, with moathut's `rule allow` and
`rule block` flags. `review` starts from what the workload did: the record's requests,
grouped by method, host and path, open in your editor with what the rules
decide of each. Change a line's action, or widen its host or path, save,
and it prints which recorded requests the new rules would decide
differently, then the tables. Either way the rules are moatery's, as
moathut writes them for a hut, so what they print loads, and a table that
replaces a rule names the one to delete.

### What did it do: `egress`

```bash
sudo workloadctl egress myvm -n 20             # the last 20 requests
sudo workloadctl egress myvm --decision blocked  # only what was refused
sudo workloadctl egress myvm --rule default      # what no rule decided
sudo workloadctl egress myvm -g --host '*.github.com'
```

`egress` reads the inspector's per-request record: host, method, path,
status, the rule that decided it, the address actually dialled, timing and a
connection id, for allowed requests as well as refused ones, because what a workload sent cannot be read
from its refusals alone. Filters select by `--decision`
(`allowed`, `blocked` or `spliced`), `--mode` (`forward`, `terminate` or
`splice`), `--plane` (`cleartext` or `tls`), `--rule` (the rule that decided
a request, written as the record names it, `GET api.example.com /v1/*`, or
`default`), `--reason`, `--host`, `--method`, `--status`, `--id` and a
`--since` and `--until` window; `-g` groups records by connection.

The record lives in `/var/log/workloadctl/egress/<name>/`, readable by root
and the workload user only. It is not in the journal, the workload cannot read
it, and bodies are never recorded. The journal keeps a line per decision, with
the host and the remedy, for watching live.

The record belongs to the workload, not to a container. Every container in a
pod or bridge workload runs as the same user, so the inspector cannot tell
them apart, and a line says this workload asked for that. When the
distinction has to be real, move the container into a workload of its own,
with its own user, policy, record and broker.

### Is it in force: `diagnose`

```bash
sudo workloadctl diagnose myvm
```

The failure `diagnose` exists for is a workload whose configuration says
filtered while the host is not filtering it. Every other signal looks right
when that happens: the unit is active, the workload has network, `status` is
green. So `diagnose` checks that the workload's uid is under the default
deny, that the redirect to its inspector is armed in both families, and that
the inspector's socket is listening. It also checks that the inspector is
enforcing the policy now on disk, and that the CA it presents is the one on
disk.

It reports what the file cannot tell you: hosts whose connections were closed
for not speaking HTTP (the hosts that need a `splice` rule), with those a
rule names counted apart, since that rule has to go; requests answered 421,
split into names a rule names (a client reusing a connection, which it
retries) and names no rule names (a workload trying to reach somewhere it
was not given); dials to the workload's own inspector on
a port it does not serve; `allow` names that now resolve elsewhere than what
is armed; and a running packet capture. For a VM it prints the management
address and capture group derived from the uid.

Its `egress_drops` line counts what the filter dropped for this workload
since it last started, QUIC apart, and lists the destinations it was refused
most, from the kernel log, each with what would admit it: an `allow`
entry, or `host_ports` for the host itself, or why no entry can. These are
named, not offered as the fix, since a destination is whatever the workload
dialled. The log is rate-limited per workload and across the host, so a
burst may be counted and not listed:

```bash
journalctl -k --grep 'wl-drop '
```

Each line carries `UID=`, the workload's uid. A filtered uid with no count of
its own still has its traffic dropped, on a shared rule; `diagnose` fails the
workload whose count is missing, and reports anything on the shared rule as a
fault in some workload's arming.

### The counters: `doctor` and Prometheus

`sudo workloadctl doctor <name>` adds an **Egress (inspected)** section for a
filtered workload: connections by disposition, refusals by reason, the
certificate figures, the brokered requests, the DNS responder's answers
where there is one, and the filter's own drop count. They are evidence, never a verdict. A workload being
refused is the filter working, so none of them count as a problem; the
inspector's real faults arrive through the checks.

`workload-exporter` publishes the same figures for Prometheus, labelled
`workload="<name>"`, for filtered VMs and containers alike. The series names
begin `workload_vm_inspect_` and `workload_vm_resolve_`; for instance
`workload_vm_inspect_blocked_total`,
`workload_vm_inspect_drop_events_total{reason="..."}`,
`workload_vm_inspect_record_failures_total` (non-zero means the `egress`
record is incomplete) and `workload_vm_resolve_unlisted_total`. The full list,
with help text, is the `FIGURES` table in `lib/inspect_figures.py`. The
filter's drop counts are not among them: they live in the host's nftables,
which the exporter's private network namespace cannot read.

## Capturing packets

`workloadctl pcap` captures a workload's traffic. Its surface is tcpdump's,
and the one new idea is that a vantage point is an interface:

```bash
sudo workloadctl pcap -D myvm                          # what this workload offers
sudo workloadctl pcap myvm                             # decode to the terminal
sudo workloadctl pcap -w /var/tmp/cap.pcap myvm
sudo workloadctl pcap -i host -i guest --detach -w /var/tmp/cap myvm
sudo workloadctl pcap --list                           # running captures
sudo workloadctl pcap --stop myvm
```

There are two vantages, and they see different traffic. **host**, the
default, sees the host sockets opened on the workload's behalf, which are the
only place a per-workload capture can come from: once a packet is on the wire
it no longer says which user sent it. **guest** sees the workload's own
packets before passt or pasta translated them, including the DHCP, neighbour
discovery and DNS that passt and pasta answer themselves and that never
become host sockets. For a filtered workload the host vantage shows 80 and
443 already redirected: the destination is the inspector's address, the host
the workload asked for appears only in the TLS server name or the HTTP
request line, and each packet appears twice.

`-D` lists the vantages a workload has and why any are missing: a bridged VM
has no host vantage, and a host-network container has no guest vantage. In a
bridge-mode workload, name the container for a guest capture as
`<workload>/<container>`.

A filter expression works only on a container's guest vantage, which is an
ordinary packet capture. Its words go to tcpdump after `--`, so each is part
of the expression and none is read as a tcpdump option. The host vantage reads an nflog device, for which no
filter can be compiled, and a VM's guest vantage is a QEMU dump that takes
only a file and a length; it cannot honour `-Q` or rotate either. A request
that applies a filter, a direction or rotation to a vantage that cannot honour
it is refused, and so is one that would narrow two vantages differently.
Capture unfiltered and narrow when you read the file.

Nothing is written without `-w`; with more than one vantage, `-w` names a
directory. A capture stops after 5 minutes or 100 MB, whichever comes first,
and both vantages stop together so their files cover the same window;
`--duration` and `--max-size` change the bounds. Each packet is cut to 1500
bytes by default, which keeps the TLS server name and the HTTP request line;
`-s 0` keeps whole packets, which a VM's large segments make expensive. The
host vantage can lose packets under load without saying so, so `pcap`
compares the kernel's count with the file when it stops. Timestamps from a
VM's guest vantage are corrected, so the two files line up.

`pcap` adds a logging rule to the host's egress table, which is why it needs
root. `--dry-run` prints the plan, including that rule, before anything is
installed. The capture runs as a transient unit,
`workload-pcap-<name>.service`, which removes the rule when it stops, so an
interrupted session or a reboot leaves nothing behind. The host vantage needs
`tcpdump` installed.

## When a request is refused

The symptom usually says which layer refused. The inspector answers with a
bare status and puts the reason in the journal and the record, so
`sudo workloadctl egress <name> --decision blocked` is the first place to look.

| Symptom | Likely cause | What to do |
|---|---|---|
| 403 for a host you meant to allow | no rule matches and `default` blocks (often an apex under a pattern), or a more specific rule blocks the method or path | `explain <name> <host>` |
| A closed connection right after the TLS hello | under splice, an unlisted name; or the certificate ration ran out | `egress --decision blocked` |
| Certificate errors inside the workload | the workload does not trust its CA: a VM provisioned before it was filtered, a custom seed, a wrong `ca_delivery`, a client with its own root store | `recreate` a VM; fix `ca_delivery`; or splice the host |
| 502 from an allowed host | the origin is down, its certificate fails the host's trust store, it requires a client certificate, or it resolves into private space | the record names which; for private space, an `internal` entry |
| A connection closed after the handshake on an inspected host | the client is not speaking HTTP/1.1 | a `splice` rule; `diagnose` lists the hosts |
| The host answers its own 401 or 403 only when inspected | it offers optional client authentication | a `splice` rule |
| 401 from the provider on a brokered host | the sealed key is wrong or stale, or `auth_header`/`auth_format` is wrong | re-seal the key and restart the workload; check the convention |
| 502 on a brokered host | the broker is not running | `systemctl status workload-<name>-broker.service` |
| A timeout to a port other than 80 or 443 | no `allow` entry, or the entry's name now resolves elsewhere | add the entry; `diagnose`, then restart |
| A filtered container won't start, and the journal says the fetch outside the filter failed | the registry is unreachable, needs credentials, or lacks the tag; or a filesystem lacks room | see [The image pull](#the-image-pull) |
| A bridge-mode container resolves nothing | its LAN resolver meets the default deny | an `allow` entry for the resolver on port 53 |
| "No appropriate name servers" for a `.local` name | the guest sends `.local` to mDNS | a unicast name in the LAN's DNS |
| Some sites are slow | HTTP/3 is dropped and the client falls back to TCP | nothing; it is counted separately |
| The workload will not start, and the journal names an `internal` entry | that name does not resolve, or resolves to a public address | fix the name or drop the entry |

## Break-glass

If the filter itself is the problem, you can remove it from the host. There
are two tables:

```bash
sudo nft delete table inet workload_filter   # the default deny and its guards
sudo nft delete table inet workload_redirect # the redirect to the inspectors
```

Deleting `workload_filter` stops all dropping: the default deny goes, but 80
and 443 are still redirected and still checked by name. Deleting
`workload_redirect` stops the redirect, and with the filter still in place a
filtered workload's 80 and 443 then meet the default deny instead of getting
out. To let everything out, delete both.

Either affects every filtered workload on the host, and the elements each
workload armed go with the table. The next start of a filtered workload
recreates both tables, but only with that workload's own elements. Every
other workload runs without its elements until it is restarted: unfiltered
if the filter table was deleted, cut off from 80 and 443 if the redirect table
was. `diagnose` reports each one as not in force. Workloads that are not
filtered are unaffected either way.
