# workloadctl's interface

What a program reading workloadctl's `--json` may rely on. moatery's
[INTERFACE](https://github.com/BenSmith/moatery/blob/main/docs/INTERFACE.md)
says the same of moathut, and the two follow the same rules. Anything not
written here may change in any release.

## The rules

- **One object.** A command given `--json` that ran prints exactly one
  JSON object on stdout and nothing else there. Progress and warnings go
  to stderr. `tests/cli_surface/test_json_one_object.py` holds every
  report and action to this.
- **`failed`.** A report that can find a problem says whether it did in a
  top-level `failed`, true or false, and exits 1 exactly when it is true.
  Which reports have it is in the table below. A mutating verb's result
  object has it too.
- **A command that could not run** (no such workload, a TOML that will not
  load, not root where root is needed, a bad argument) prints nothing on
  stdout, says why on stderr, and exits non-zero. An empty stdout is how a
  reader tells it apart from a report. `validate` is the one exception:
  a TOML that will not load is what it is asked about, so it reports it
  as a failed result (below).
- **`null`.** A key in the tables below is always present; where its value
  is not known it is `null`, not left out. A VM's `containers` in `list`
  is `null`, and `info`'s `vm.system_disk`, `vm.guest_ips` and
  `vm.qmp_status` are `null` where they cannot be read, which without root
  is always.
- **Unreadable workloads** are listed, not dropped: `list`, `images` and
  `validate --all` say which workloads they could not read and why.

## Reports

Each report's top-level keys. What the rows inside hold is in
[cli.md](cli.md), under each command.

| command | top-level keys | `failed` |
|---|---|---|
| `list --json` | `workloads`, `unreadable` | |
| `status --json W` | `workload`, `result`, `state`, `enabled`, `service`, `container`, `active_since`, `main_pid`, `memory_current`, `tasks_current`, `config_stale`, `host_userns`, `filtered`, `state_deployment`, `units_generated_by` | |
| `status --json` | as `list --json` | |
| `info --json W` | `workload`, `container` or `vm`, `containers`, `user`, `network`, `storage`, `service` | |
| `info --files --json W` | `workload`, `bundle`, `override_dir`, `local_bundle_dir`, `bundle_dir`, `control_files` | |
| `health --json W` | `workload`, `failed`, `checks`; and `containers` for a pod or bridge | yes |
| `validate --json W` | `workload`, `failed`, `errors`, `warnings`, `checks` | yes |
| `validate --all --json` | `validation_results` (each as `validate --json W`), `failed` | yes |
| `drift --json` | `failed`, `units`, `documents`, `policies_compared`, `refused` | yes |
| `diagnose --json W` | `workload`, `failed`, `checks_passed`, `checks_total`, `checks_warned`, `checks` | yes |
| `doctor --json W` | `workload`, `failed`, `problems`, `warnings`, and the sections `generator`, `units`, `units_build`, `checks`, `drift`, `health`, `egress` | yes |
| `images --json` | `images`, `total`, `unreadable` (each `workload`, `error`) | |
| `explain --json W` | `workload`, `origin`, `path`, `asked_config`, `tls`, `default`, and `rules` or `explain` | |
| `egress --json W` | `workload`, `records`, `generations`, `limit`, `malformed`, `truncated` | |
| `suggest --json W HOST` | `workload`, `section`, `add`, `replaces`, `internal`, `toml`; with nothing to add, `add`, `replaces` and `internal` empty and `toml` `""` | |
| `backup --json` | `backups`, `failed`, `failures` (each `workload`, `error`) | yes |

`info --files`'s `source` is `override`, `local`, `shipped`, `absolute`
or `invalid`. A file named but not there has `exists` false.

A check's own `passed` (validate, diagnose) and `healthy` (health) say
whether that one check found something; `failed` is the report's.

## A mutating verb's result

`enable`, `disable`, `start`, `stop`, `restart`, `reboot`, `recreate`,
`build`, `update` and `rollback`, given `--json`, print one object:
`command`, `failed` and `workloads`, one row per workload with
`workload` and `result`, and the keys [cli.md](cli.md#the-result-object) lists.
A verb that could not run prints nothing on stdout, as above.
