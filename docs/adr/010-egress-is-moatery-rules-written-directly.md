# ADR 010: Egress is written as moatery's ranked rules, and moatery's loader decides what they mean

**Status:** Accepted. Supersedes the `hosts`, `[[policy]]` and
`[[splice]]` keys of [ADR 008](008-transparent-egress-inspection.md) and
[ADR 009](009-container-egress-parity-and-the-single-uid.md), and how
[ADR 007](007-per-workload-credential-broker.md) chooses a credential.
The mechanism those records describe is unchanged.

## Context

moatery's inspector decides each request by ranked rules: every rule
names a method, a host and a path, and the most specific rule that
matches decides
([moatery's policy document](https://github.com/BenSmith/moatery/blob/main/docs/POLICY.md)).
It reads no host list, no splice list and no per-host policy entries.
workloadctl's configs were written in those three, and none was in use
on any host.

## Decision

- **The TOML holds the rules themselves.** `[[network.rule]]` and
  `[[vm.network.rule]]` take `method`, `host`, `path`, `action` and,
  optionally, `status` and `credential`, as moatery reads them, plus
  `reason`, which is workloadctl's: required on a splice, never
  rendered. `hosts`, `policy` and `splice` are gone. A section refuses
  any key it does not take, so one left in a config is an error.
- **`default` is a block unless the config says otherwise.** An absent
  `default` renders `{action = "block"}`. `default = {action = "allow"}`
  allows anything on 80 and 443 that no rule blocks, and carries a
  `default_reason`, as a whole-workload splice carries `tls_reason`; a rule
  allowing every method, host and path is refused in its favour. A key is
  still sent only on a request whose deciding rule names the credential.
- **moatery's loader is the validator.** `validate` renders the
  document with the substrate's own renderer and calls
  `policy_from_document`; its refusal is the error,
  prefixed with the table it came from (`lib/rules_validate.py`,
  `validate_rules`). workloadctl checks only what is its own: the
  table's keys, `reason`, methods the inspector never sees, the
  credential cross-references, and whether each `internal` host is
  reachable.
- **The document names the broker's credential id.** A rule's
  `credential` renders as the seal name the broker's `--host` carries
  (`lib/credential_entries.py`, `broker_credential`), so the credential the
  inspector asks for is the one the broker holds.
- **A container's tls follows from its rules.** With no `tls` written,
  a container is spliced when every rule is a splice or a whole-host
  block and `default` is a bare block, and inspected otherwise
  (`lib/container_network_config.py`, `container_effective_tls_mode`).
  A VM is inspected unless it says otherwise.

## Rationale

**Translating the old keys loses meaning.** fnmatch host patterns
(`api-*.example.com`) and mid-path globs (`/repos/*/pulls`) have no rule
form, and entries that added together for one host do not map onto
"the most specific rule decides". A translator would need a second
grammar to document, for a schema nobody used.

**A copy of the loader can disagree with the listener while both look
right.** Validating with moatery's own reading means a config that
passes `validate` is one the inspector loads, and one it would refuse
is refused with the inspector's sentence.

**The broker's id over the TOML name.** The broker refuses a request
naming any credential but its profile's. Making the seal name the bare
name would re-seal every broker secret and drop the binding that stops
a unit loading another workload's file; changing moatery to keep two
ids would be a moatery change made for a workloadctl naming choice.

## Consequences

- The status file's `per_credential` and the record's `credential` show
  `broker-<workload>-<name>`, not the TOML name.
- `workloadctl egress --rule` selects records by the rule that decided
  them, by the name the record writes (`GET api.example.com /v1/*`, or
  `default`).
- Under an allow `default`, every name no rule writes counts as
  unlisted to the responder, so its unlisted count stops being a signal
  for that workload.
- The metrics follow the record's decisions:
  `workload_vm_inspect_allowed_total` and
  `workload_vm_inspect_blocked_total`.
- A rule's host is a name, `*.name` or `*`, and its path is exact,
  `P/*` or `*`. A config that wanted a pattern between those writes the
  rules it covers.
