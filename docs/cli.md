# workloadctl command reference

Every command and flag, with its defaults, exit status and `--json` output.
The [manual](manual/README.md) explains when and why to use each one, and
each section below links to the chapter that does.

Commands that change a workload, or reach inside one, need `sudo`. The
read-only reports run as any user, though some see more as root: the egress
policy and record, for instance, are readable only by root and the workload
user.

## Commands

| Command | Description |
|---|---|
| [`backup`](#backup) | Archive a workload's `data/`, TOML and referenced secrets to a `.tar.zst` |
| [`build`](#build) | Build a container workload's image from its bundle build context |
| [`bundle`](#bundle) | Add, update or remove a bundle in `/etc/workloadctl/bundles/` from a signed OCI artifact or a directory |
| [`catalog`](#catalog) | List the shipped and local bundles |
| [`cleanup`](#cleanup) | Find, and with `--apply` remove, users, directories, SELinux modules and `/run` state no TOML declares |
| [`cp`](#cp) | Copy files into or out of a running container |
| [`create`](#create) | Write a container workload's TOML from flags |
| [`diagnose`](#diagnose) | Run the host-setup checks for one workload, with a fix for each failure |
| [`disable`](#disable) | Stop a workload and stop it starting at boot; `--purge` removes its user and data |
| [`doctor`](#doctor) | One report: generator log, unit states, setup checks, drift, health, egress counters |
| [`drift`](#drift) | Diff the running units and loaded egress policies against what the TOML gives now |
| [`duplicate`](#duplicate-alias-clone) / `clone` | Copy a workload's TOML under a new name |
| [`edit`](#edit) | Edit the TOML, or override one of the bundle's control files |
| [`egress`](#egress) | Read a filtered workload's per-request egress record |
| [`enable`](#enable) | Provision a workload and start it, now and at every boot |
| [`exec`](#exec) | Run a command inside a container, or in a VM over SSH |
| [`explain`](#explain) | Report what a filtered workload's egress rules decide |
| [`health`](#health) | Liveness verdict for a workload; exits 0 or 1 |
| [`images`](#images) | List workload images, or prune unreferenced ones |
| [`incant`](#incant) | Run a raw podman command as the workload user, or a QMP command on a VM |
| [`info`](#info) | Show a workload's configuration, user, network, storage and service; `--files` for its control files |
| [`init`](#init) | Stamp a bundle, or a blank stub, into `/etc/workloads.d/` |
| [`install`](#install) | Copy a local workload directory into `/etc/workloads.d/` |
| [`list`](#list) | List every workload with its enabled and running state |
| [`logs`](#logs) | Show a workload's journal |
| [`pcap`](#pcap) | Capture a workload's packets from the host or guest vantage |
| [`reboot`](#reboot) | Soft-reboot the systemd inside a container or VM |
| [`recreate`](#recreate) | Regenerate a workload's units and restart it on them, applying TOML edits |
| [`restart`](#restart) | Restart a workload on its existing units, without applying TOML edits |
| [`restore`](#restore) | Restore a workload from a `backup` archive |
| [`review`](#review) | Draft egress rules from a workload's record, in an editor, and print their TOML |
| [`rollback`](#rollback) | Go back to the previous container image or VM disk generation |
| [`secret`](#secrets) | Manage sealed credentials: `create`, `list`, `show`, `rotate`, `delete`, `export`, `import` |
| [`shell`](#shell) | Open a shell in a container, or in a VM over SSH or its serial console |
| [`start`](#start) | Start a workload without changing whether it starts at boot |
| [`stats`](#stats) | Show CPU, memory and I/O usage |
| [`status`](#status) | Show a workload's systemd status, or every workload's |
| [`stop`](#stop) | Stop a workload without changing whether it starts at boot |
| [`suggest`](#suggest) | Print the TOML rule that allows or blocks a host |
| [`update`](#update) | Pull new images, or rebuild a VM's system disk, and restart; containers roll back on failure |
| [`validate`](#validate) | Check a TOML against the schema and the host |

---

## Global options

```
workloadctl [-h] [--version] <command> [options]
```

`--version` prints the version and exits. `workloadctl <command> -h` prints
one command's options.

Exit status is 0 on success and 1 on failure. A command line the parser
rejects, such as an unknown flag or a missing argument, prints the usage and
exits 2. Exit statuses particular to one command are given under it.

## Naming a container

A multi-container workload ([Several containers in one
workload](manual/04-containers.md#several-containers-in-one-workload)) has
one name per container. These commands act on one container when you name
it as `<workload>/<container>`:

```bash
workloadctl logs blog            # every container, merged in time order
workloadctl logs blog/db         # one container
sudo workloadctl exec blog/db psql -U app
sudo workloadctl shell blog/web
sudo workloadctl cp blog/web:/etc/nginx/nginx.conf ./nginx.conf
sudo workloadctl health blog     # one row per container
```

`exec`, `shell` and `cp` need the container named when a workload has more
than one; a bare workload name is refused with the list of containers.
`logs` and `health` cover every container unless you name one. `pcap` needs
one only for a guest capture in `bridge` mode. Every other command acts on
the whole workload.

## Quiet and JSON output

`build`, `disable`, `enable`, `reboot`, `recreate`, `restart`, `rollback`,
`start`, `stop` and `update` print progress as they go, and take two flags
that change that:

| Flag | Effect |
|---|---|
| `-q`, `--quiet` | Drop the progress lines. Warnings and errors still print, on stderr. |
| `--json` | Print one JSON result object on stdout instead of the progress lines. |

Progress goes to stdout and warnings and errors to stderr, so
`workloadctl update --all >run.log 2>errors.log` keeps them apart. What a
command was asked to produce, such as a `--dry-run` plan or `rollback
--list`'s targets, is not progress: `--quiet` still prints it, and `--json`
puts it in the result object.

The report commands (`list`, `status`, `drift` and the rest) have a `--json`
of their own, which prints that report as JSON; its shape is given under
each command.

### The result object

Every one of those ten commands reports in the same shape:

```console
$ sudo workloadctl update --all --json
{
  "command": "update",
  "failed": false,
  "workloads": [
    {
      "workload": "web",
      "kind": "container",
      "result": "updated",
      "images": {
        "web": {
          "image": "docker.io/library/nginx:alpine",
          "old": "sha256:1f2e3d4c5b6a",
          "new": "sha256:9a8b7c6d5e4f"
        }
      },
      "verify": "healthy"
    },
    {
      "workload": "cache",
      "kind": "container",
      "result": "rolled-back",
      "verify": "crashed"
    },
    {
      "workload": "builder",
      "kind": "container",
      "result": "skipped",
      "reason": "builder uses pull=never (local image) — build it manually"
    }
  ],
  "summary": {
    "updated": 1, "rolled-back": 1, "skipped": 1, "failed": 0, "unchanged": 0
  }
}
```

- `failed` is the overall verdict and matches the exit status. A rollback
  is a handled outcome, not a failure: an update that rolled back leaves
  `failed: false` and exits 0. A failed pull, or a VM rebuild that did not
  come back, gives `failed: true` and exit 1.
- `result` is one of `enabled`, `already-running`, `disabled`, `purged`,
  `started`, `stopped`, `restarted`, `rebooted`, `recreated`, `built`,
  `updated`, `unchanged`, `skipped`, `failed`, `rolled-back`, `listed` or
  `dry-run`.
- Other keys on a row, where the command has them: `service`, the unit
  acted on; `reason`, why a row is `skipped` or `failed`; `errors`, the
  teardown steps `disable` could not complete; `verify`, the health verdict
  after an update's restart; `images`, each container's old and new image
  ID; `plan`, the steps of a `--dry-run`; `purge`, on a `disable --dry-run`;
  `targets`, on `rollback --list`.
- `summary` counts the rows by result, on `update --all` only.
- A command that fails before it can report, because it is not run as root,
  the workload does not exist or something unexpected went wrong, prints
  nothing on stdout and says why on stderr, as every command does
  ([INTERFACE](INTERFACE.md)).

## The operations log

Every command that changes a workload appends one JSON line to
`/var/lib/workloads/<name>/operations.log`, with or without `--json`: the
command's result row for that workload, plus the time in UTC, the command,
whether it succeeded, and who ran it. The ten commands above write there,
and so do `create`, `init`, `duplicate`, `install`, `edit`, `backup`,
`restore` and a `cp` into a workload. A command that changed nothing writes
nothing. [The operations log](manual/09-operating.md#the-operations-log)
describes the fields and what the log is and is not.

---

## Creating workloads

### `catalog`

List the bundles under `/usr/share/workloadctl/workloads/` (shipped) and
`/etc/workloadctl/bundles/` (local), each with its substrate, its source and
the instances made from it.

```
workloadctl catalog [--json]
```

`--json` prints a list of `{"bundle", "kind", "source", "origin",
"instances"}`, where `kind` is `container` or `vm`, `source` is `shipped`,
`local`, or `shipped+local` for a shipped bundle with a local layer over it,
`origin` is `oci <ref>@<digest>` or `dir <path>` for a bundle added with
[`bundle add`](#bundle) and null otherwise, and `instances` names the
workloads whose `bundle` is this one. The text listing shows the origin after
the source.

A directory under `/etc/workloadctl/bundles/` with no `workload.toml`, and no
shipped bundle of its name to lay over, is read by nothing. `catalog` names
each one on stderr.

[↑ top](#workloadctl-command-reference)

### `bundle`

Add a bundle to `/etc/workloadctl/bundles/` from a signed OCI artifact or a
directory, replace it, or remove it. Each requires root.

```
workloadctl bundle add <registry>/<repo>:<tag> | <dir> [--name N] [--allow-host-setup]
workloadctl bundle update <bundle> [<ref> | <dir>] [--force] [--allow-host-setup]
workloadctl bundle rm <bundle>
```

A source that exists as a path is a directory; anything else must be a
fully qualified reference with a tag or digest. An OCI bundle must pass
`/etc/workloadctl/bundle-policy.json`, and until that file exists every OCI
add and update is refused. The bundle's files that run as host root (its
`[host] setup`, `[build] script` and `policy.cil`) are listed, and from an
OCI source `add` needs `--allow-host-setup` when there are any, and
`update` when one is new or changed.

`add` refuses a name a shipped bundle has, or one already in the local root.
`update` works only on a bundle `add` installed: it refuses when the local
copy was edited, unless `--force`, then copies from the given source, or
else the recorded one, which a given source replaces. `rm` refuses while an
instance uses the bundle. See [Bundles from a registry or a
directory](manual/04-containers.md#bundles-from-a-registry-or-a-directory).

[↑ top](#workloadctl-command-reference)

### `init`

Stamp a new workload into `/etc/workloads.d/<name>/workload.toml`.

```
sudo workloadctl init <bundle> [--as <name>]
sudo workloadctl init --scratch <name>
sudo workloadctl init --scratch-vm <name>
```

| Argument | Description |
|---|---|
| `<bundle>` | The bundle to copy (see `catalog`) |
| `--as NAME` | The instance's name (default: the bundle's name) |
| `--scratch NAME` | Write a container stub with no bundle behind it |
| `--scratch-vm NAME` | Write a VM stub with no bundle behind it |

Give exactly one of `<bundle>`, `--scratch` and `--scratch-vm`.

From a bundle, `init` copies only the TOML. The bundle's control files (its
`Containerfile`, `setup.sh`, `policy.cil` and the rest) stay under
`/usr/share/workloadctl/workloads/<bundle>/` and are read from there, so the
instance follows package upgrades; `edit <name> <file>` overrides one of
them. When the instance's name differs from the bundle's, `init` sets
`[workload] bundle` so the control files still resolve.

`--scratch` writes a `[container]` stub with `image = "CHANGE_ME"` for you
to fill in. `--scratch-vm` writes a VM stub that boots Fedora 44 Cloud Base
with `egress = "open"`, and a starter `cloud-init/user-data` beside it.
Neither has a bundle, so every control file comes from
`/etc/workloads.d/<name>/`.

Every form validates the new TOML, prints the result and the next steps,
and leaves the workload disabled. See [A shipped
bundle](manual/03-first-workloads.md#a-shipped-bundle).

[↑ top](#workloadctl-command-reference)

### `duplicate` (alias `clone`)

Copy a workload's TOML under a new name.

```
sudo workloadctl duplicate <source> <new>
```

The copy's `[workload] bundle` is the source's own bundle, so a copy of a
copy still reads the original bundle's control files. The copy is
validated and left disabled. `duplicate` warns, without refusing, about
settings two workloads cannot both hold or may not mean to share: published
host ports, absolute volume paths, an image another workload also runs, and
secrets the copy now reads too. Edit the copy before enabling it.

[↑ top](#workloadctl-command-reference)

### `install`

Copy a local workload directory into `/etc/workloads.d/<name>/`.

```
sudo workloadctl install <src>
```

| Argument | Description |
|---|---|
| `<src>` | A directory holding a `workload.toml` |

The name comes from `[workload] name` in the TOML, not from the directory.
The whole directory is copied with its file modes, except `.git`,
`__pycache__` and an `.enabled` marker, so the installed workload starts
disabled. `install` refuses a name that already exists and leaves the
source alone.

[↑ top](#workloadctl-command-reference)

### `create`

Write a container workload's TOML from flags.

```
sudo workloadctl create <name> --image IMAGE [options]
```

| Argument | Description |
|---|---|
| `<name>` | Workload name: starts with a letter; lowercase letters, digits and hyphens; at most 27 characters |
| `--image IMAGE` | Container image (required) |
| `--gpu SPEC` | `amd`, `nvidia`, `intel`, `auto`, `none`, or `nvidia:<index or UUID>` to pin one NVIDIA GPU |
| `--groups GROUP` | A supplementary group, such as `video`. Repeat per group |
| `--ports PORT` | A port mapping, such as `8080:80`. Repeat per port. Ignored with `--network host` or `none` |
| `--network MODE` | `pasta` (default), `host`, `none`, or the name of a podman network |
| `--volumes VOL` | A volume, such as `/srv/media:/media:ro`. Repeat per volume |
| `--device DEVICE` | A device to pass through, such as `/dev/ttyUSB0`. Repeat per device |
| `--input` | Pass through `/dev/input` and `/dev/uinput` |
| `--audio` | Pass through `/dev/snd` and mount the PulseAudio or PipeWire socket |
| `--systemd {always,true,false}` | Run the container with systemd as its init |
| `--shm-size SIZE` | Size of `/dev/shm`, such as `256m` (default: `64m`) |
| `--cpu-quota PERCENT` | CPU quota, such as `50%`, or `200%` for two cores |
| `--cpu-weight WEIGHT` | CPU weight, 1 to 10000 (default: 100) |
| `--memory-max SIZE` | Hard memory limit, such as `512M` |
| `--memory-high SIZE` | Memory level at which the workload is throttled |
| `--memory-swap-max SIZE` | Swap limit; `0` disables swap |
| `--io-weight WEIGHT` | I/O weight, 1 to 10000 (default: 100) |
| `--tasks-max NUM` | Maximum number of tasks |
| `--enable` | Enable and start the workload once the TOML is written |

```bash
sudo workloadctl create webserver \
  --image docker.io/nginxinc/nginx-unprivileged:alpine \
  --ports 8080:8080 \
  --memory-max 256M \
  --enable
```

`create` validates what it wrote. If validation fails it exits 1 without
enabling anything; fix the TOML with `edit`. Each flag sets the TOML key of
the same meaning, described in [Container
workloads](manual/04-containers.md#from-the-command-line) and the [schema
reference](schema-reference.toml).

[↑ top](#workloadctl-command-reference)

### `edit`

Edit a workload's TOML, or override one of its bundle's control files.

```
sudo workloadctl edit [-y] [--editor CMD] <workload>
sudo workloadctl edit [--editor CMD] <workload> <file>
```

| Option | Description |
|---|---|
| `<file>` | A control file to override, such as `Containerfile` or `rootfs/etc/app.conf` |
| `-y`, `--yes` | Apply the edited TOML without asking |
| `--editor CMD` | The editor to run, split as a shell would; see below |

**The TOML.** `edit` opens the TOML in the editor. If you
change nothing, it stops there. Otherwise it validates the file. On a
failure it asks whether to put the previous file back, keeping your edit
unless you answer `y`, and exits 1. On success it shows the change as a
diff and, for an enabled workload, asks whether to apply it; `-y` answers
yes. Applying regenerates the units and restarts the workload (for a VM,
its setup unit too, which renders a new seed). It does not run a
container's setup step; for a pet container, or a change that adds an
egress filter, a credential or a share, answer `n` and run `recreate`
([Applying a change](manual/09-operating.md#applying-a-change)).
A change to the egress rules alone (`rule`, `default` and
`default_reason` under `[network]` or `[vm.network]`, of a workload
already filtered) is applied at once without asking: `edit` writes the new
policy and restarts the inspector's listener alone, which reads it; the
workload and the inspect socket keep running.

**A control file.** `edit <workload> <file>` copies the shipped file from
the bundle to `/etc/workloads.d/<name>/<file>` (an empty file if the bundle
has none) and opens it. The override is kept only if you change it: one
left identical to the shipped file, or a new file left empty, is
discarded, so the file goes on following the package. A kept override
wins for `build`, `enable` and `recreate`. Paths may be nested; absolute
paths, `..` and symbolic links out of the directory are refused.
`info --files` lists what can be overridden, and deleting the override
returns to the shipped file. See [Changing a bundle's
files](manual/04-containers.md#changing-a-bundles-files).

**As whom the editor runs.** As sudoedit does: the editor gets a copy in
`/var/tmp` owned by the user who ran sudo, and runs as that user, so its
plugins and configuration never run as root. When it exits, root reads the
copy back, only if it is still that user's own regular file, and writes it
in place. Run as root without sudo, the editor runs as root. Where
sudo names a user who is no user here, nothing is opened, rather than
run that user's editor as root.

**Which editor.** `--editor`, else the first of `$SUDO_EDITOR`, `$VISUAL`
and `$EDITOR` that is set, as sudoedit reads them, else `nano`. sudo
resets the environment before `workloadctl` starts, so the variables
reach it only where sudoers keeps them (`env_keep`) or lets you set them
(`SETENV`, which a rule for `workloadctl` alone does not give);
`--editor "$VISUAL"` needs neither. It is safe to pass any editor, since
it runs as you.

[↑ top](#workloadctl-command-reference)

---

## Running workloads

### `enable`

Provision a workload and start it, now and at every boot.

```
sudo workloadctl enable [-q] [--json] [--wait [SECONDS]] <workload>
```

`enable` creates the workload's `.enabled` marker, runs the pre-flight
checks, runs its `[host] setup` script and loads its SELinux module if it
has them, generates its units, creates its user and directories, copies an image
built on the host into the workload's store, and starts it. If a step fails
before the start, it removes the marker again, so the workload is left
disabled.

The unit is active as soon as podman starts, before an image pull finishes.
`--wait` holds `enable` until `health` passes, for 300 seconds or SECONDS;
past that it fails (result `failed`, its `reason` naming the failing
checks) and leaves the workload enabled.

`enable` is safe to run again. On a workload that is already running it
brings the units up to date without restarting it (result
`already-running`); `recreate` applies them. See [Enabling and
disabling](manual/09-operating.md#enabling-and-disabling).

[↑ top](#workloadctl-command-reference)

### `disable`

Stop a workload and stop it starting at boot.

```
sudo workloadctl disable [--purge] [--dry-run] [-q] [--json] <workload>
```

| Option | Description |
|---|---|
| `--purge` | Also delete the workload's user, ID ranges and everything under `/var/lib/workloads/<name>/` |
| `--dry-run` | Print what would be removed, and change nothing |

`disable` stops the workload's units, removes its generated unit files,
runs its `[host] setup` script with the argument `disable`, removes its
SELinux module, a VM's file-context rule and its share membership, removes
the `.enabled` marker and stops the workload user's systemd manager. The user,
its data and the TOML stay, for a later `enable`.

`--purge` also kills the workload user's processes and deletes its runtime
and decrypted-secret files, the user and its subordinate ID ranges,
`/var/lib/workloads/<name>/` (data, state and the operations log), its
egress CA and egress record, and for a VM its runtime directory and its
entries in the host's firewall sets. The TOML in `/etc/workloads.d/<name>/`
is never touched.

`--dry-run` lists exactly what is present to remove, with the size of the
data directory; what it does not list, `disable` does not touch. Teardown
carries on past a failed step; the failures are listed at the end, the
result row carries them as `errors`, and the exit status is 1.

[↑ top](#workloadctl-command-reference)

### `start`

Start a workload without changing whether it starts at boot.

```
sudo workloadctl start [-q] [--json] <workload>
```

[↑ top](#workloadctl-command-reference)

### `stop`

Stop a workload without changing whether it starts at boot.

```
sudo workloadctl stop [-q] [--json] <workload>
```

An enabled workload that is stopped starts again at the next boot.

[↑ top](#workloadctl-command-reference)

### `restart`

Restart a workload on the units it has.

```
sudo workloadctl restart [-q] [--json] <workload>
```

`restart` restarts the workload's main unit and nothing else. It does not
regenerate the units, so it does not apply TOML edits; use
[`recreate`](#recreate). What survives depends on the workload: a `cattle`
container is created afresh from its image and loses its writable layer,
as at every stop; a `pet` container keeps its writable layer; a VM is
power-cycled onto the same disks and the same cloud-init seed. See
[Starting, stopping and
restarting](manual/09-operating.md#starting-stopping-and-restarting).

[↑ top](#workloadctl-command-reference)

### `recreate`

Regenerate a workload's units and restart it on them.

```
sudo workloadctl recreate [-q] [--json] <workload>
```

`recreate` is how an edited TOML reaches a running workload. It regenerates
the units, clears any failed state, updates the workload's SELinux file
contexts and share membership, reruns its setup step, copies an image
built on the host into its store, and restarts it:

- a `cattle` container is created afresh from its image;
- a `pet` container's writable layer is first committed to
  `localhost/workload-snapshot/<name>:<timestamp>` (the newest
  `snapshot_keep`, default 3, are kept), then the container is replaced;
- a VM's setup unit renders a new cloud-init seed from the TOML and the VM
  is power-cycled onto it; its disks are kept.

`recreate` validates the TOML first. If validation fails, it exits 1 and
changes nothing, and the running workload stays on its old units. Under
`--json` or `--quiet` the report is not printed, but each failing check is,
on stderr. `systemctl daemon-reload` is not a substitute, because it does
not regenerate a workload's units. See [Applying a
change](manual/09-operating.md#applying-a-change).

[↑ top](#workloadctl-command-reference)

### `reboot`

Soft-reboot the systemd inside a workload.

```
sudo workloadctl reboot [-q] [--json] <workload>
```

`reboot` runs `systemctl soft-reboot` inside the workload: every service
inside restarts, and the container or the VM's disk is kept. For a
container that works only when it runs systemd as its init (`[container]
systemd`). For a VM it goes over SSH and needs passwordless `sudo` in the
guest. Either way the workload needs systemd 254 or later inside.

[↑ top](#workloadctl-command-reference)

---

## Images and updates

### `build`

Build a container workload's image from its bundle build context.

```
sudo workloadctl build [-q] [--json] <workload>
```

`build` runs as root and builds into root's image store, from the merged
build context: the bundle's directory with any overrides from
`/etc/workloads.d/<name>/` laid over it, so an edited `Containerfile` or
`COPY`ed file takes effect. With `[build] script` set, it runs that script
against the same context instead. The image is tagged with the name the
TOML gives it; `enable`, `recreate` and `update` copy it into the
workload's own store.

A workload that only pulls published images has nothing to build, and
`build` says so. In a multi-container workload, each container built on
the host needs a `[containers.build]` block of its own. `build` refuses a
VM. After a build, `recreate` an enabled workload to run the new image.
See [Building your own
image](manual/04-containers.md#building-your-own-image).

[↑ top](#workloadctl-command-reference)

### `update`

Pull new images, or rebuild a VM's system disk, and restart.

```
sudo workloadctl update [--force] [--dry-run] [-q] [--json] <workload>
sudo workloadctl update --all [--force] [--dry-run] [-q] [--json]
```

| Option | Description |
|---|---|
| `--all` | Update every enabled workload, containers and VMs |
| `--force` | Restart a container workload even when no image changed |
| `--dry-run` | Print what would be pulled and restarted, and change nothing |

**Containers.** `update` pulls each container's image. If none changed,
it stops there (result `unchanged`). Otherwise it tags each previous image
as `localhost/workload-rollback/<name>:latest` (with `-<container>` after
the name in a multi-container workload), snapshots a `pet` container's
writable layer, and restarts the workload. It then waits for the longest
`start_period` plus `interval` among the health checks, at least 5
seconds, and checks every container's health, or that its service is
still running when it has no health check. A workload that fails is
rolled back to its previous images, when it had them, and restarted (result
`rolled-back`).
With `--all`, every workload is pulled and restarted first, then all are
checked after one shared wait. A workload whose images are all
`pull = "never"` is skipped by `--all`, and refused when named alone.

**VMs.** A `cattle` VM's system disk is rebuilt from its image source, the
old one kept as `system.qcow2.gen-N`, and the VM is restarted on the new
one. A `pet` VM is only restarted. Nothing checks the guest afterwards and
nothing rolls back on its own; check it, and use `rollback` if the new
disk is bad. `--force` makes no difference to a VM. A downloaded
`cloud_image_url` is cached under `/var/lib/workloads/<name>/.image-cache/`
against its checksum, so to move to a newer image, change both
`cloud_image_url` and `cloud_image_checksum`.

`--dry-run` names, per workload, the images it would pull with the image
each would roll back to, those it would skip, and what it would restart.
It does not contact the registry, so it cannot say whether a pull would
find anything new. With `--json`, each row is `dry-run` with a `plan`.

See [Updating container
images](manual/09-operating.md#updating-container-images) and, for VMs,
[Update and rollback](manual/05-vms.md#update-and-rollback).

[↑ top](#workloadctl-command-reference)

### `rollback`

Go back to the previous container image or VM disk generation.

```
sudo workloadctl rollback [--list] [-q] [--json] <workload>
```

| Option | Description |
|---|---|
| `--list` | List the rollback targets instead of rolling back |

**Containers.** `rollback` gives each container's saved rollback image the
name the TOML uses and restarts the workload. It does not check health
afterwards, and it exits 1 if `update` never saved a rollback image. Only
one earlier image is kept per container. A `pet` container restarts from
the container it already has, so run `recreate` afterwards to rebuild it
from the old image.

**VMs.** `rollback` stops the VM, swaps the newest `system.qcow2.gen-N`
in as `system.qcow2`, and starts it again. The disk it replaces becomes a
new generation, so a second `rollback` returns to it. `[vm] rollback_keep`
(default 2) older generations are kept beside the newest. A `pet` VM has
no generations.

With `--list --json`, the row is `listed` and carries `targets`. See
[Rolling back](manual/09-operating.md#rolling-back).

[↑ top](#workloadctl-command-reference)

---

## Inspecting workloads

### `list`

List every workload in `/etc/workloads.d/`, enabled or not.

```
workloadctl list [--json]
```

Each row has the workload's name, whether it is enabled, its state, image
ID, published ports and image. A VM whose setup or build unit failed shows
as `failed`, with a warning naming the unit. `--json` prints
`{"workloads": [...]}`, each entry with `name`, `kind`, `enabled`, `state`,
`mode`, `containers` (`null` for a VM), `filtered`, `image`, `image_id`,
`ports`, `username` and `uid`. `filtered` is true when the workload's egress goes through an
inspector, as the TOML says; it needs no root.

[↑ top](#workloadctl-command-reference)

### `status`

Show a workload's systemd status.

```
workloadctl status [--json] [<workload>]
```

With a workload, `status` runs `systemctl status` on its main unit, on a
VM's setup and build units as well, and on every unit of a multi-container
workload. It first warns when the TOML is newer than the units, when the units came from
another workloadctl build, and when the workload runs in the host's user
namespace. For a single-container workload it then names the container's
own state, running with its health or not there yet, which the unit's
state can't say: the unit is active while podman is still pulling the
image. Without a workload it is `list`.

`--json` prints `workload`, `service`, `state`, `enabled`, `active_since`,
`main_pid`, `memory_current`, `tasks_current`, `result`, `config_stale`,
`units_generated_by`, `host_userns`, `filtered` and `state_deployment`; for a
single-container workload whose user exists `container`, with `running`,
`status` and `health`; and for a multi-container workload `mode` and
`containers`.

[↑ top](#workloadctl-command-reference)

### `info`

Show a workload's configuration and what it has on the host.

```
workloadctl info [--json] <workload>
workloadctl info --files [--json] <workload>
```

| Option | Description |
|---|---|
| `--files` | List the bundle's control files and which copy of each wins |
| `--json` | Print the same as a JSON object |

For a container workload, `info` shows its containers and images, its
user (UID, home, groups, subordinate ID ranges), its network mode, ports
and the addresses they answer on, the size of its home, and its service
state. For a VM it shows memory, vCPUs, image source, disks, rollback
generations, the guest's addresses as `qemu-guest-agent` reports them, and
QEMU's run state.

`--files` merges the control files shipped in the bundle with the
overrides in `/etc/workloads.d/<name>/` and tags each with where it comes
from: `override` (your copy), `local` (the local bundle's), `shipped`
(the bundle's), `absolute` (a `[host] setup` given as an absolute path)
or `invalid`. A file named but absent shows as `missing`; under `--json`
it keeps its `source` and has `exists` false. Nested paths are included. Edit any of them with `edit
<workload> <file>`.

[↑ top](#workloadctl-command-reference)

### `logs`

Show a workload's journal.

```
workloadctl logs [-f] [-n N] [--since TIME] <workload>[/<container>] [journalctl args...]
```

| Option | Description |
|---|---|
| `-f`, `--follow` | Follow new entries |
| `-n N`, `--lines N` | Show the last N lines |
| `--since TIME` | Start at TIME, in `journalctl`'s format, such as `"1 hour ago"` |

Without `-f`, `-n`, `--since` or any `journalctl` argument, `logs` shows
the last 50 lines. After the workload, `logs` passes on the `journalctl`
options that choose which of the workload's entries to show and how, so
`workloadctl logs web -b -p err` works, and `-f`, `-n` and `--since` mean
the same there:

- **Which entries:** `-n`/`--lines`, `-S`/`--since`, `-U`/`--until`,
  `-p`/`--priority`, `-g`/`--grep`, `--case-sensitive`, `-b`/`--boot`,
  `-c`/`--cursor`, `--after-cursor`.
- **How they show:** `-f`/`--follow`, `-r`/`--reverse`, `-o`/`--output`,
  `--output-fields`, `-a`/`--all`, `-x`/`--catalog`, `-q`/`--quiet`,
  `-l`/`--full`, `--no-full`, `--no-tail`, `--utc`, `--no-hostname`,
  `--show-cursor`, `--no-pager`.

`journalctl` runs as root, so `logs` refuses anything else with exit 2:
options that change the journal (`--vacuum-time`, `--rotate`), that write a
file (`--cursor-file`) or that read other entries (`-k`, `-u`, `-D`), and
every match (`FIELD=VALUE`, `+`), which could widen the selection to the
whole journal. Long options must be spelled in full. `journalctl` runs with
`--no-pager`, so its pager never runs as root; pipe the output to one, as
in `workloadctl logs web | less`, and it runs as you. For a container workload `logs` selects
the unit's own lines, the containers' output and the entries a systemd
inside the container forwards; `podman logs` does not work. For a VM it
shows the VM unit's journal, which holds QEMU's messages, not the guest's.
See [Logs](manual/09-operating.md#logs).

[↑ top](#workloadctl-command-reference)

### `stats`

Show CPU, memory and I/O usage.

```
sudo workloadctl stats [--json] [-f] [<workload>]
```

| Option | Description |
|---|---|
| `-f`, `--follow` | Keep updating. Not with `--json`, and not for a VM |
| `--json` | Print `{"stats": [...]}` with raw numbers |

Without a workload, `stats` covers every enabled workload that is running,
and `-f` follows only the first. A container's figures are podman's. A
VM's come from QEMU's read-only monitor: CPU from the vCPU threads' time
over half a second, memory from the balloon against `[vm] memory`. A VM
has no network or block I/O figures, and `--json` gives them as `null`,
not 0. See [Resource usage](manual/09-operating.md#resource-usage).

[↑ top](#workloadctl-command-reference)

### `health`

Give a workload's liveness verdict, exiting 0 when healthy and 1 when not.

```
workloadctl health [--json] <workload>[/<container>]
```

For a single-container workload, `health` checks that the service is
active, the user exists, the container is running and passes its health
check, and each published port accepts a connection. For a multi-container
workload it checks each container's service and that it is running, and
`/<container>` narrows it to one. For a VM it checks that the service is
active and the user exists. `--json` prints `workload`, `failed` and
`checks`, and for a multi-container workload `containers` as well, each
with `container`, `healthy`, `service_state` and `running`. See [Checking
health](manual/04-containers.md#checking-health).

[↑ top](#workloadctl-command-reference)

### `images`

List the images workloads run, or prune unreferenced ones.

```
sudo workloadctl images [--json] [list]
sudo workloadctl images prune
```

`list`, the default, shows each container workload's image per container,
with its size and when it was pulled; VMs have no images. `--json`, for
`list` only, prints `{"images": [...], "total": N}`, each entry with
`workload`, `container`, `image`, `size_bytes` and `created`, and
`unreadable`, each `workload` and `error`. A workload whose image store
podman cannot open is listed there (named on stderr without `--json`); a
disabled workload's is one, since its user has no runtime directory.

`prune` removes every image no tag refers to from every workload user's
store. Rollback images and pet snapshots are tagged, so it keeps them.

[↑ top](#workloadctl-command-reference)

---

## Getting inside a workload

### `shell`

Open an interactive shell inside a workload.

```
sudo workloadctl shell [--console] <workload>[/<container>]
```

| Option | Description |
|---|---|
| `--console` | VM only: skip SSH and attach to the serial console |

**Containers.** `shell` runs `/bin/bash` in the container, or `/bin/sh` if
the image has no bash. If `[container.environment]` sets `CONTAINER_USER`
or `CONTAINER_UID`, the shell runs as that user; otherwise it runs as the
container's own user.

**VMs.** `shell` logs in over SSH, as [`exec`](#exec) does, so the guest's
terminal follows your window size and signals. If SSH cannot connect, it
falls back to the serial console. `--console` goes straight there, which
works at any point in boot and with the guest's network down. Press
`Ctrl+]` to detach.

[↑ top](#workloadctl-command-reference)

### `exec`

Run a command inside a workload and return its exit status.

```
sudo workloadctl exec <workload>[/<container>] [--] <command> [args...]
```

The `--` is optional. The arguments reach the process exactly as you wrote
them, with no second round of word splitting, so shell syntax needs an
explicit shell:

```bash
sudo workloadctl exec webserver nginx -t
sudo workloadctl exec myapp/db psql -U app
sudo workloadctl exec devbox -- sh -c 'dnf list --installed | wc -l'
```

**Containers.** The command runs in the container through the workload
user's podman.

**VMs.** The command runs over SSH as `[vm] user` (default `workload`),
with the workload's own key from `/var/lib/workloads/<name>/state/.ssh/`.
A VM on passt, the default, has no address of its own, so SSH goes to the
workload's management address: `127.128.0.0` plus the workload user's
offset from UID 10000, port 2222, reachable only from the host itself. A
VM on an
operator-provided `[vm.network] bridge` is reached at its LAN address on
port 22, which the host learns from three sources, most trusted first:

1. **qemu-guest-agent**, over the virtio-serial channel every VM has. Only
   the interface with the MAC address workloadctl gave the VM counts; the
   guest's container bridges and VPN tunnels are not addresses the host can
   reach. Install and enable `qemu-guest-agent` in the guest to use it.
2. **The host's neighbour table**, matched on that MAC address. It lists
   only a guest the host has talked to recently, so an idle VM can drop out
   of it.
3. **mDNS**, as `<name>.local`, when the host runs avahi and nss-mdns.

If none answers, `shell <name> --console` still reaches the guest. See
[Getting into the guest](manual/05-vms.md#getting-into-the-guest).

[↑ top](#workloadctl-command-reference)

### `cp`

Copy files into or out of a running container.

```
sudo workloadctl cp <workload>[/<container>]:<path> <host-path>
sudo workloadctl cp <host-path> <workload>[/<container>]:<path>
```

Exactly one side names the workload. The host side of the copy runs as
root, so a root-only source can be copied in, and a copy out lands where
you asked, owned by root. As with `docker cp`, copying out to an existing
directory puts the result inside it under its own name; otherwise the
destination path names it, replacing what is there. `cp` works on
containers only; for a VM, use `exec` or a shared directory.

```bash
sudo workloadctl cp webserver:/etc/nginx/nginx.conf ./nginx.conf
sudo workloadctl cp ./nginx.conf webserver:/etc/nginx/nginx.conf
```

[↑ top](#workloadctl-command-reference)

### `incant`

Run a raw command against a workload's runtime: its podman, or its QEMU
monitor.

```
sudo workloadctl incant <workload> [--] <command> [args...]
```

`incant` works around the TOML rather than through it: what it changes is
not recorded in the TOML or the operations log, and the next `recreate` or
reboot restores what the units describe. Prefer the purpose-built commands
where one fits, and use `exec` and `shell` for anything inside the
workload.

**Containers.** `incant` runs `podman <command>` as `_wl-<name>`, with the
runtime directory, home and session bus set.

**VMs.** The first word is a QMP command and each `key=value` after it
becomes an argument, passed as a string. `incant` prints QEMU's JSON reply
and exits 1 if it is an error.

```bash
sudo workloadctl incant webproxy -- network create mynet
sudo workloadctl incant webproxy -- volume ls
sudo workloadctl incant devbox -- query-status
sudo workloadctl incant devbox -- system_powerdown
```

**By hand.** The container form is `sudo -n -u _wl-<name>` with three
variables set: `XDG_RUNTIME_DIR=/run/user/<uid>`,
`HOME=/var/lib/workloads/<name>/state`, where the workload's image store
lives (pointed anywhere else, podman reads an empty store and reports
nothing), and `DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/<uid>/bus`,
without which `podman exec` later fails on `cgroup.procs: Permission
denied`. The VM form must answer QMP's greeting before any command, on a
socket in a `0750` directory owned by the workload user:

```bash
sudo sh -c 'printf "%s\n%s\n" \
    "{\"execute\":\"qmp_capabilities\"}" \
    "{\"execute\":\"query-status\"}" \
  | socat -t2 - UNIX-CONNECT:/run/workload-vm/devbox/qmp.sock'
```

See [Working in a workload's
podman](manual/09-operating.md#working-in-a-workloads-podman).

[↑ top](#workloadctl-command-reference)

---

## Checking and repairing

### `validate`

Check a workload's TOML against the schema and against the host.

```
workloadctl validate [--json] <workload>
workloadctl validate --all [--json]
```

| Option | Description |
|---|---|
| `--all` | Validate every workload in `/etc/workloads.d/` |
| `--json` | Print the results as JSON |

`validate` exits 1 if any workload fails. Some checks, such as whether the
secrets a TOML references exist, see more as root. `--json` prints
`workload`, `failed`, `errors` and `warnings` (counts) and `checks` (each
`check`, `passed`, `severity`, `message`); with `--all`,
`{"validation_results": [...], "failed": ...}`. A TOML that will not load
is a result too, failed with one `config_load` check, in either form; a
workload that does not exist is not, and prints nothing on stdout.

[↑ top](#workloadctl-command-reference)

### `drift`

Diff what is running against what the TOML gives now.

```
workloadctl drift [--json] [<workload>]
```

| Argument | Description |
|---|---|
| `<workload>` | Compare only this workload (default: every workload) |
| `--json` | Print the differences as JSON |

`drift` generates every workload's units into a scratch directory and
compares them with those in `/run/systemd/system/`. It also compares each
filtered workload's egress policy, as its inspector loaded it at start,
with the policy its TOML renders now, and for each that differs prints the
`systemctl restart workload-<name>-inspect.socket` that reloads it. It
prints a unified diff per difference and exits 1, or prints `No drift
detected` and exits 0. It changes nothing. Run it as root: the loaded
policies are readable only by root and the workload user. A non-root run
skips them and says so, on stderr and in place of `No drift detected`.
For an enabled workload whose TOML the generator refuses, every running
unit is compared against nothing, so each reads as removed; drift says
that the generator refused it, with the generator's reason, on stderr.

`--json` prints `{"failed": ..., "units": [...], "documents": [...],
"policies_compared": ..., "refused": [...]}`, where each unit is `{"unit",
"drifted", "diff"}`, each policy is `{"document", "drifted", "diff"}`, and
each refusal is `{"workload", "errors"}`. `policies_compared` is false
when some policy could not be read. See [Drift](manual/09-operating.md#drift).

[↑ top](#workloadctl-command-reference)

### `diagnose`

Check a workload's setup on this host, with a fix for each failure.

```
sudo workloadctl diagnose [--json] <workload>
```

`diagnose` checks the workload's user, home and subordinate ID ranges, its
user manager and runtime directory, SELinux modules and labels, images,
units, volumes, shares and, for a filtered workload, that the filter is in
force. It prints `✓`, `!` or `✗` per check, with a `Fix:` line under each
warning and failure, then a numbered list of the failures and one of the
warnings, and exits 1 if any check failed, with or without `--json`. A
warning is a check that passed and that you should still see, such as a
local bundle file that shadows a shipped one. It counts as passed and never
changes the exit status; the summary line reads `Checks: 12/12 passed, 1
warning`. A VM gets a narrower set: it has no subordinate IDs or user
manager, and has checks of its own for its runtime directory, cloud-init and
clock.

`--json` prints `{"workload", "failed", "checks_passed", "checks_total",
"checks_warned", "checks"}`, each check with `check`, `passed`, `message`
and, when it failed or warns, `fix`; a warning also has `"warning": true`,
and no other check has that key. [diagnose: what is wrong with this host's
setup](manual/10-troubleshooting.md#diagnose-what-is-wrong-with-this-hosts-setup)
lists every check and links to its remedy; [Is it in force:
diagnose](manual/06-networking.md#is-it-in-force-diagnose) covers the
egress checks.

[↑ top](#workloadctl-command-reference)

### `doctor`

Gather everything about one workload into one report.

```
sudo workloadctl doctor [--json] <workload>
```

`doctor` reports the generator's lines about the workload from this boot,
every unit's state with the last 15 journal lines of any that failed, is
stuck starting or has restarted, the `diagnose` failures and warnings,
drift, health and, for a filtered workload, the inspector's counters. The
counters are evidence and never count as a problem, and neither does a
stopped workload (`inactive`; `"stopped": true` under `health` in
`--json`), nor units another build stamped that this build would write
the same (`units_build.stale` false, `same_units` true). Nor does a warning: it is shown with its fix and counted (`Overall: HEALTHY (1
warning)`), but it does not change the exit status. It changes nothing. It
exits 0 when it finds no problem and 1 when it finds one, including a TOML
that cannot be loaded, which it explains in one line. A masked workload is
reported as such, with exit 0. `--json` prints the whole report as one
object, with `failed`, and the numbers of problems and warnings in
`problems` and `warnings`. Its
`egress.written_at` is when the inspector last wrote the counters, as a
Unix time, or null; the inspector rewrites them every 30 seconds, so they
are as of then. See
[doctor: everything at
once](manual/10-troubleshooting.md#doctor-everything-at-once).

[↑ top](#workloadctl-command-reference)

### `cleanup`

Find state that no TOML in `/etc/workloads.d/` declares, and remove it.

```
sudo workloadctl cleanup [--apply] [--json]
```

| Option | Description |
|---|---|
| `--apply` | Remove what was found (default: only list it) |
| `--json` | Print the findings and removals as JSON |

An orphan is a `_wl-*` user, a directory under `/var/lib/workloads/`, a
loaded `wl_*` SELinux module, or runtime state in `/run` (a workload's
directory under `/run/workload-vm/`, its egress policy under
`/run/workload-vm/_policy/`, and its `.env`, `.passt` and `.secrets` files
under `/run/workload-env/`) that no TOML declares. Runtime state whose
workload's main unit is still in `/run/systemd/system` is not an orphan yet. A workload that is only
disabled still has its TOML and is never touched. The backups directory
is never an orphan, and nor is a directory whose name no workload can
have, such as the `lost+found` of a filesystem mounted there. `--apply` removes each orphaned user with its
ID ranges, the user's whole directory under `/var/lib/workloads/` and its
egress CA, each orphaned module, and each orphaned file or directory in
`/run`. `cleanup` is for state that outlived
its TOML; to remove a workload you still have a TOML for, use `disable
--purge`, which also removes the egress record, the runtime files and a
VM's firewall set entries.

On a bootc host, state stamped with another deployment that still exists is
listed under "State from another deployment — not swept" and never
removed: after a `bootc rollback` it belongs to the deployment you left.
Boot that deployment and run `disable --purge` there to remove it. See
[State from another bootc
deployment](manual/09-operating.md#state-from-another-bootc-deployment) and
[ADR 005](adr/005-var-state-deployment-provenance.md).

`--json` prints `dry_run`, `orphan_users`, `orphan_dirs`,
`orphan_modules`, `orphan_runtime` (paths), `skipped_other_deployment`
(each `name`, `path`, `deployment`), `removed_users`, `removed_dirs`,
`removed_modules` and `removed_runtime`.

[↑ top](#workloadctl-command-reference)

---

## Network traffic

`explain` says what a filtered workload may reach and `egress` what it
reached. Both work for a filtered VM and a filtered container alike, and
both need root or the workload's user. [Reading a
filter](manual/06-networking.md#reading-a-filter) explains them.
`suggest` and `review` print the rules to add. The commands are moathut's,
as moatery's [INTERFACE](https://github.com/BenSmith/moatery/blob/main/docs/INTERFACE.md)
lists them, but `suggest` and `review` write nothing: the TOML is yours.

### `explain`

Report what a filtered workload's egress rules decide.

```
sudo workloadctl explain [--json] [--config] <workload> [HOST [PATH] [--method METHOD] [--override METHOD]...]
```

| Argument | Description |
|---|---|
| `HOST` | A host name to ask about. Omit it to list every rule |
| `PATH` | A request path on `HOST`, for the decision on one request (default: `/` with `--method` or `--override`) |
| `--method METHOD` | The request's method (default: `GET`) |
| `--override METHOD` | A method the request's method-override header names; repeatable |
| `--config` | Ask of the TOML as it stands, not the policy the inspector was given at its last start |
| `--json` | Print the report as JSON |

`explain` reads the policy through moatery's own loader, so its answer is what
the filter does. With no host it lists every rule, most specific first, then
`default`. Asked about a host, even one the policy never mentions, it prints
moatery's report on the name: the rules whose host matches it, how its TLS
is decided, its credential and whether it is an `internal` name. With a
path, a method or an override it also reports the decision on that request,
reading by reading, as the inspector parses it.

It reads the policy the inspector was given at its last start,
`/run/workload-vm/_policy/<name>/inspect.json`, or for a workload not
started this boot renders one from the TOML, and says which. `--config`
renders from the TOML even when there is a policy on disk: after an edit
not yet applied, it answers whether the edit would allow a request.
Whether the running inspector holds the policy on disk is `diagnose`'s
question. A TOML that no longer inspects egress, edited and not yet
applied, still has the policy on disk read, with a warning on stderr.
`--json` prints `workload`, `origin` (`disk` or `config`), `path`,
`asked_config` (whether `--config` asked for the TOML, rather than there
being no policy on disk), `tls` and `default`; with no host, `rules`; with a host, `explain`, the object
[moatery's `inspect_explain.document`](https://github.com/BenSmith/moatery/blob/main/docs/INTERFACE.md)
returns. `explain` exits 1 for a workload with no inspected egress, a policy it
cannot read, or a host or request that cannot be one request head.

[↑ top](#workloadctl-command-reference)

### `suggest`

Print the TOML rule that allows, blocks or splices a host, as moathut's
`allow`, `block` and `splice` write it into a hut's policy.

```
sudo workloadctl suggest [--json] <workload> HOST [--method METHOD]... [--path PATH]... [--block [--status N] | --splice] [--credential NAME] [--internal] [--reason TEXT]
```

| Argument | Description |
|---|---|
| `HOST` | A name; with `--block` or `--splice`, a `*.SUFFIX` pattern too |
| `--method METHOD` | A method; repeatable. Every method if none |
| `--path PATH` | A path, or a prefix ending `/*`, which matches it and everything under it; repeatable. Every path if none |
| `--block` | Block it, rather than allow it |
| `--status N` | With `--block`, what a blocked request is answered (default: `403`) |
| `--splice` | Splice it, rather than allow it: every method and path, its connections relayed undecrypted. Takes no `--method`, `--path` or `--credential`, and needs `--reason` |
| `--credential NAME` | Key the allow with this `[[network.credential]]` |
| `--internal` | `HOST` resolves into your network: an `internal` entry too |
| `--reason TEXT` | The rule's `reason`, on each table added |
| `--json` | Print `workload`, `section`, `add`, `replaces`, `internal` and `toml` as JSON; with nothing to add, the lists empty and `toml` `""` |

It writes nothing. It prints the `[[network.rule]]` (or
`[[vm.network.rule]]`) tables to add with `workloadctl edit`, which applies
a change to the rules alone at once. The rules are moatery's
(`rule_writes`), over the policy the TOML renders as it stands: a path whose
`%2F` reads differently gets the second rule it needs, a keyed allow asked
for again keeps its credential, and what it prints loads. A table that
replaces a rule names the rule to delete and keeps its `reason`, unless
`--reason` gives another. An `internal` entry is printed with an empty
`reason` to fill in: `--reason` is the rule's. A splice is refused while
any rule but a block of a whole name sits at or inside its host: each is
named, to delete with `edit` first. It exits 1 for a workload with no
inspected egress, rules that do not load, a rule moatery refuses, or a
blank `--reason`.

[↑ top](#workloadctl-command-reference)

### `review`

Draft egress rules from a workload's record, in an editor, as moathut's
`review` drafts a hut's, and print their TOML.

```
sudo workloadctl review <workload> [HOST] [--since WHEN] [--editor CMD]
```

| Argument | Description |
|---|---|
| `HOST` | Only the requests to this host, or to a `*.SUFFIX` pattern |
| `--since WHEN` | Only the requests since `WHEN`: a time, or a window such as `90m`, `12h`, `7d` or `2w` |
| `--editor CMD` | The editor, as for [`edit`](#edit) |

The record's requests, grouped by method, host and path, open in the editor
(run as the user who ran `sudo`, as `edit` runs it), one line each with what
the rules decide and the rule that decided it. Change a line's action, or
widen its host to `*.SUFFIX` or its path to `PREFIX/*`, and save. `review`
then prints how the edited rules would decide the recorded requests
differently, and the tables to add with `edit`, as `suggest` prints them; a
new splice comes with an empty `reason` to fill in, which validate requires.
A line it refuses is named, and you are asked whether to edit the draft
again. It writes nothing.

[↑ top](#workloadctl-command-reference)

### `egress`

Read a filtered workload's per-request egress record.

```
sudo workloadctl egress [-n N] [-g] [--json] [--id ID]
                        [--decision {allowed,blocked,spliced}]
                        [--mode {forward,terminate,splice}] [--plane {cleartext,tls}]
                        [--reason REASON] [--rule RULE] [--host PATTERN] [--method METHOD]
                        [--status STATUS] [--since TIME] [--until TIME] <workload>
```

| Option | Description |
|---|---|
| `-n N`, `--lines N` | Show the last N matching records; `0` for all (default: 50) |
| `-g`, `--group` | Group records by connection, showing each request's query, drop reason and upstream |
| `--json` | Print the records as JSON |
| `--id ID` | A connection id, as it appears in the journal |
| `--decision` | `allowed`, `blocked` or `spliced` |
| `--mode` | `forward`, `terminate` or `splice` |
| `--plane` | `cleartext` or `tls` |
| `--reason REASON` | A drop reason, or an unambiguous part of one |
| `--rule RULE` | The rule that decided a request, as the record names it: `GET api.example.com /v1/*`, or `default` |
| `--host PATTERN` | A host, as an fnmatch pattern |
| `--method METHOD` | An HTTP method |
| `--status STATUS` | A response status, such as `403`, or a class, such as `4xx` |
| `--since TIME`, `--until TIME` | A time window: `2h`, `30m ago`, or an ISO date and time such as `2026-10-28T09:00`, local unless it carries an offset |

Every filter except the time window can be repeated. The record has one
line per request, allowed or refused: time, connection id, decision, mode,
host, method and path, the deciding rule, status and duration. It lives in
`/var/log/workloadctl/egress/<name>/`, is not in the journal and cannot be
read by the workload. Bodies are never recorded.

The record belongs to the workload, not to one container. Every container
in a `pod` or `bridge` workload runs as the same user, so a line says the
workload sent the request. When that distinction has to be structural, give
the container a workload of its own.

`--json` prints `{"workload", "generations", "limit", "truncated",
"records", "malformed"}`; `truncated` says that `-n` left records out.
`egress` exits 1 for a workload with no inspected egress or a record it
cannot read, and 2 for a filter value that cannot match anything.

[↑ top](#workloadctl-command-reference)

### `pcap`

Capture a workload's packets with tcpdump.

```
sudo workloadctl pcap [-i VANTAGE] [-Q {in,out,inout}] [-s SPEC] [-w PATH]
                      [--detach] [-c N] [-C N] [-W N] [-G N] [--duration D]
                      [--max-size S] [-n] [-q] [--json] [--dry-run]
                      <workload>[/<container>] [FILTER ...]
sudo workloadctl pcap -D <workload>
sudo workloadctl pcap --list
sudo workloadctl pcap --stop <workload>
```

| Option | Description |
|---|---|
| `-i`, `--interface VANTAGE` | `host` or `guest`. Repeat for both (default: `host`) |
| `-D`, `--list-interfaces` | List the workload's vantages, and why any is missing |
| `-Q`, `--direction` | `in`, `out` or `inout` (default: `inout`) |
| `-s`, `--snapshot-length SPEC` | Bytes kept per packet, or per vantage as `guest:1500,host:0`; `0` keeps whole packets (default: 1500) |
| `-w`, `--write PATH` | Write the capture to a file instead of decoding it; `-` is stdout; with two vantages, a directory |
| `--detach` | Start the capture and return; needs `-w` to a path |
| `-c`, `--packet-count N` | Stop after N packets |
| `-C`, `--rotate-size N` | Start a new file every N million bytes |
| `-W`, `--file-count N` | Keep at most N rotated files, reused as a ring |
| `-G`, `--rotate-seconds N` | Start a new file every N seconds |
| `--duration D` | Stop after D, such as `30s` or `1h`; `0` for no limit (default: `5m`) |
| `--max-size S` | Stop at S, such as `2G` (default: `100M`) |
| `-n` | Do not resolve addresses to names |
| `-q`, `--quiet` | Drop the progress lines; warnings and errors still print |
| `--json` | Print a JSON result object; needs `-w` to a path |
| `--dry-run` | Print the plan, including the firewall rule it would add, and change nothing |
| `--list` | List the captures running on this host |
| `--stop` | Stop the capture running on the workload |

`FILTER` is a tcpdump expression; everything after the workload is passed
on as it is. Only a container's guest vantage can apply one, and a VM's
guest vantage cannot honour `-Q` or rotation either; a request a vantage
cannot honour is refused rather than half applied.

The host vantage sees the host sockets opened on the workload's behalf,
which for a filtered workload shows ports 80 and 443 already redirected to
its inspector. The guest vantage sees the workload's own packets before
passt or pasta translated them. The capture runs as the transient unit
`workload-pcap-<name>.service`, which removes its firewall rule when it
stops; without `--detach`, `pcap` shows its output as it comes and returns
when it stops, at a bound or when you press Ctrl-C. The
host vantage needs `tcpdump`. Starting and stopping a capture needs root;
`-D`, `--list` and `--dry-run` do not. See [Capturing
packets](manual/06-networking.md#capturing-packets).

[↑ top](#workloadctl-command-reference)

---

## Backup and restore

### `backup`

Archive a workload's `data/`, its TOML and the secrets it references.

```
sudo workloadctl backup [--json] [--consistency {cold,crash}] [-o PATH] <workload>
sudo workloadctl backup --all [--json] [--consistency {cold,crash}] [-o DIR]
sudo workloadctl backup --list [--json] [<workload>]
```

| Option | Description |
|---|---|
| `--all` | Back up every workload in `/etc/workloads.d/`, enabled or not |
| `-o`, `--output PATH` | A file to write, or a directory to write into; with `--all`, a directory (default: `/var/lib/workloads/backups/`) |
| `--consistency {cold,crash}` | `cold` (default) stops the workload for the copy and starts it again; `crash` copies it running, pausing a VM's vCPUs through QMP for the copy |
| `--json` | Print the archives and their sizes as JSON instead of progress |
| `--list` | List the archives in `/var/lib/workloads/backups/`, of the workload if one is named, newest first; back up nothing |

An archive is named `<name>-<YYYYmmdd-HHMMSS>.tar.zst` unless `--output`
names a file. It holds the TOML, the sealed secrets its TOML references,
and `data/`, which holds the `./` volumes and a VM's data disk. It never
holds `state/`: images, the podman store, a VM's system disk and its image
cache are rebuilt by `enable` and `update`, so a `pet` VM's changes to its
system disk are not in any backup. Credentials sealed for a workload's
broker are left out, and so is anything mounted under `data/`, with a
warning naming each mount.

`--json` prints `{"backups": [...], "failed": ..., "failures": [...]}`,
each backup with `workload`, `archive` and `size_bytes`, each failure with
`workload` and `error`.
One workload's failure does not stop `--all`; the exit status is 1 if any
failed. `--list` lists only the names backup gives, so an archive written
elsewhere with `--output` is not among them. With `--json` it prints
`{"backups": [...]}`, each with `archive`, `workload`, `created` (a Unix
time, from the name) and `size_bytes`. See [Backup and
restore](manual/09-operating.md#backup-and-restore).

[↑ top](#workloadctl-command-reference)

### `restore`

Restore a workload from a `backup` archive.

```
sudo workloadctl restore [--force] [--enable] <archive>
```

| Option | Description |
|---|---|
| `--force` | Replace an existing TOML, secrets and `data/` |
| `--enable` | Run `enable` once the restore is done |

`restore` takes the workload's name from the TOML in the archive. It
refuses a workload that already exists unless you pass `--force`, stops the
workload, and writes the TOML, the secrets (skipping any that exist, unless
`--force`) and `data/`. An existing `data/` is merged into, or with
`--force` replaced. It refuses to write through anything mounted under
`data/`, through a symbolic link in the existing `data/`, or from an
archive whose links point outside it.

Sealed secrets open only on the host that sealed them, so on another host
restore without `--enable`, import each secret over the restored copy, then
validate and enable ([Restoring on another
host](manual/09-operating.md#restoring-on-another-host)). Re-seal a broker's
credentials with `secret create broker/<workload>/<name>`.

[↑ top](#workloadctl-command-reference)

---

## Secrets

`secret` manages credentials sealed with `systemd-creds` in
`/etc/credstore.encrypted/`. A name is letters, digits, `_` and `-`, or a
scoped name, `broker/<workload>/<name>`, for a credential a workload's
broker holds. A scoped credential is stored at
`/etc/credstore.encrypted/broker/<workload>/<name>` and sealed under the
name `broker-<workload>-<name>`, so a unit pointed at another workload's
file cannot decrypt it. Every subcommand takes either form. See
[Secrets](manual/07-secrets.md) and, for the broker, [Keeping API keys out
of the workload](manual/06-networking.md#keeping-api-keys-out-of-the-workload).

```
workloadctl secret {create,list,show,rotate,delete,export,import} ...
```

### `secret create`

Seal a new credential.

```
sudo workloadctl secret create [--key-type {tpm2,host,host+tpm2}] [--file FILE] [--force] <name>
```

| Option | Description |
|---|---|
| `--key-type` | What the seal is bound to (default: `tpm2`) |
| `--file FILE` | Seal this file's contents as they are |
| `--force` | Replace an existing credential |

Without `--file`, a value piped in is sealed byte for byte, with a warning
if it ends in a newline; at a terminal, `create` prompts twice with echo
off.

```bash
printf '%s' "$API_KEY" | sudo workloadctl secret create myapp-api-key
sudo workloadctl secret create myapp-tls-key --file ./key.pem
```

[↑ top](#workloadctl-command-reference)

### `secret list`

List the credentials, scoped ones included.

```
sudo workloadctl secret list [--json]
```

`--json` prints `{"credentials": [...]}`, each with `name`, `size` and
`modified` (Unix time).

[↑ top](#workloadctl-command-reference)

### `secret show`

Decrypt a credential and print it.

```
sudo workloadctl secret show <name>
```

[↑ top](#workloadctl-command-reference)

### `secret rotate`

Replace a credential's value and restart the workloads that use it.

```
sudo workloadctl secret rotate [--key-type {tpm2,host,host+tpm2}] <name>
```

`rotate` reads the new value as `create` does, seals it with `--key-type`
(default `tpm2`, whatever the old seal was), and restarts every workload
whose TOML references the name in `[secrets]` or a `${SECRET:...}` value.
See [Rotating a secret](manual/07-secrets.md#rotating-a-secret) for what it
does not find.

[↑ top](#workloadctl-command-reference)

### `secret delete`

Delete a credential.

```
sudo workloadctl secret delete [--force] <name>
```

| Option | Description |
|---|---|
| `--force` | Do not ask for confirmation |

[↑ top](#workloadctl-command-reference)

### `secret export`

Decrypt a credential and write it to a file protected by a passphrase, to
move it to another host.

```
sudo workloadctl secret export [-o FILE] [--passphrase-file PATH | --passphrase-stdin] <name>
```

| Option | Description |
|---|---|
| `-o`, `--output FILE` | Where to write (default: `<name>.secret` in the current directory) |
| `--passphrase-file PATH` | Read the passphrase from PATH; `-` is stdin |
| `--passphrase-stdin` | Read the passphrase from stdin |

Without either passphrase option, `export` prompts twice. A passphrase is
one line; one trailing newline is dropped. The file uses format v2:
AES-256-CBC keyed by PBKDF2 (600,000 iterations), with an HMAC-SHA256 tag,
so `import` detects a tampered, truncated or wrongly unlocked file
([ADR 004](adr/004-secret-export-versioned-crypto.md)). Give `--output` for
a scoped name. See [Moving a secret to another
host](manual/07-secrets.md#moving-a-secret-to-another-host).

[↑ top](#workloadctl-command-reference)

### `secret import`

Unlock an exported file and seal its value on this host.

```
sudo workloadctl secret import [--force] [--key-type {tpm2,host,host+tpm2}]
                               [--passphrase-file PATH | --passphrase-stdin] <name> <file>
```

| Option | Description |
|---|---|
| `--force` | Replace an existing credential |
| `--key-type` | What the new seal is bound to (default: `tpm2`) |
| `--passphrase-file PATH` | Read the passphrase from PATH; `-` is stdin |
| `--passphrase-stdin` | Read the passphrase from stdin |

Without either passphrase option, `import` prompts once. It reads only the
v2 format `export` writes, and refuses a file without its header.

[↑ top](#workloadctl-command-reference)
