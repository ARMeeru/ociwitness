# Fixture format

A fixture is one question asked of every runtime: a fragment of OCI config plus a list of probes to
run inside the container. It holds no expected answer.

Each fixture is one TOML file. The file name without `.toml` is the fixture id used in reports.

```
fixtures/
  devices/
    mknod-deny-under-allow-all.toml
    wildcard-allow-with-hole.toml
    wildcard-deny-after-specific-allow.toml
```

## Fields

```toml
title = "One line, shown above the table"          # required
refs  = ["youki-dev/youki#3911"]                   # optional, repo-qualified

[requires]                                         # optional
cgroup = "v2"

[spec]                                             # optional: patch onto the base config
# only process.capabilities, linux.devices and linux.resources.devices,
# with keys spelled exactly as in config.json

[[probe]]                                          # one or more, run in order
mknod = "b 8:0"                                    # exactly one of: mknod, open
```

## The config patch

A fixture may set only `process.capabilities`, `linux.devices` and `linux.resources.devices`, and
any other key is rejected. ociwitness runs as root, and most other fields reach outside its own
paths: hooks run commands on the host, mounts bind host paths, sysctls change kernel settings.
Device nodes declared in `linux.devices` must be block (`b`) or char (`c`) nodes under `/dev/`,
with no `..` in the path, and major and minor numbers from 0 to 4294967295.

The fields the tool sets itself are outside that list too: `root`, `process.args`,
`process.terminal`, `process.cwd` and `linux.cgroupsPath`. It needs them to place the probe binary,
capture output and keep cgroups under its own parent, and a fixture that sets one gets an error
naming it.

The tool starts from `oci_spec::runtime::Spec::default()`, sets the fields it owns, and applies the
fixture's `[spec]` table:

- Tables merge key by key, recursively.
- Every other value, arrays included, replaces the base value whole.

Arrays replace because rule order is often the thing being tested. If a fixture's
`resources.devices` were appended to base rules, the report would no longer show what the runtime
was given. A fixture that wants the usual leading `deny a` writes it out.

Capabilities work the same way. The oci-spec default sets are `CAP_AUDIT_WRITE`, `CAP_KILL` and
`CAP_NET_BIND_SERVICE`, so a fixture that needs `CAP_MKNOD` writes the full list for each set it
changes.

For a given fixture, the final `config.json` is byte-identical across runtimes except for
`linux.cgroupsPath` (capability arrays are written sorted so the files compare equal). The JSON
report records the file and its sha256 as the record of what each runtime was given. To reproduce
a cell, run the fixture again with ociwitness.

## Probes

Each probe is one syscall made inside the container, with exactly one kind key.

| kind | fields | syscall | result |
|---|---|---|---|
| `mknod = "b 8:0"` | type (`b` or `c`), major, minor | `mknod("/dev/ociwitness-node", S_IFBLK or S_IFCHR, makedev(M, m))`, removed after | success: allowed. EPERM: denied. Anything else: error. |
| `open = "/dev/fuse"` | `access = "r"`, `"w"` or `"rw"` (default `"r"`) | `open(path, O_RDONLY/O_WRONLY/O_RDWR \| O_NONBLOCK \| O_NOCTTY)`, closed at once | success, ENXIO or ENODEV: allowed. EPERM: denied. Anything else: error. |

The device cgroup answers before the driver does, for both `mknod` and `open`, and its only answer
is EPERM. ENXIO (no driver registered for the major, or no disk behind the number) and ENODEV (a
misc device such as `/dev/fuse` whose module is not loaded) come from the driver after the cgroup
has let the open through, so they count as allowed and the errno is shown. Every other errno is
reported raw as `error`, which keeps EACCES from SELinux or ENOENT from a missing node out of the
denied column. youki's `runtimetest device_cgroup` also counts only EPERM as denied.

Table labels come from the probe: `mknod b 8:0`, `open r /dev/fuse (c 10:229)`.

## Requirements

An unmet requirement is a property of the host, so the fixture shows as skipped in every column,
for example `skipped: needs cgroup v2`.

| key | values | checked against |
|---|---|---|
| `cgroup` | `"v1"`, `"v2"`, `"any"` (default `"any"`) | the filesystem types of `/sys/fs/cgroup` and the controllers below it |
| `free_char_majors` | list of numbers | `/proc/devices`: each listed char major must be unregistered |

`free_char_majors` is for control probes. Opening a node on a char major with no driver gives
ENXIO when the cgroup allows it and EPERM when it does not, with no driver side effects. Which
majors are free differs between hosts, so the fixture names one and is skipped where that major is
in use.

## Checks before a run

These catch fixtures whose results would be wrong for reasons unrelated to the runtime. A fixture
that fails one is not run on any runtime, and the report says why.

1. Unknown keys. oci-spec ignores fields it does not know, so a typo such as `majr = 0` would be
   dropped and the rule would become a wildcard. The tool serializes the parsed spec back and fails
   if any key from the patch is missing.
2. Any field outside `process.capabilities`, `linux.devices` and `linux.resources.devices`,
   including the fields the tool owns.
3. A device node that is not `b` or `c`, whose major or minor is not a number from 0 to
   4294967295, or whose path is not under `/dev/` or contains `..`. A FIFO opened for writing with
   no reader fails with ENXIO, which would read as allowed.
4. A `mknod` probe without `CAP_MKNOD` in the bounding, effective and permitted sets. Without it,
   mknod fails with EPERM whatever the device cgroup says.
5. An `open` probe on an undeclared node. The path must be in `linux.devices` or be one of the
   nodes every runtime creates (`/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`,
   `/dev/urandom`, `/dev/tty`).

## Rules the runtimes add

All three runtimes add built-in allow rules: `c *:* m`, `b *:* m`, `c 1:3`, `1:5`, `1:7`, `1:8`,
`1:9`, `5:0`, `5:2`, `136:*` and `10:200` (tun/tap), plus `c 5:1` in youki and crun.
These lists were checked against runc 1.5.3 and 1.6.1, youki 0.8.0 and 0.9.0, and crun 1.31
and 1.32. Other versions show `no verified list` in the report.

runc and youki append their defaults after the fixture's rules. crun puts its defaults
first in a filter where the first match wins. A probe on a device these rules cover still
runs, but its row is marked "covered by a built-in allow rule", because the result may come from
the runtime's defaults rather than the fixture's rules. The mknod fixture below is marked on
purpose: whether an explicit deny survives `b *:* m` is the question it asks.

None of the three adds allow rules for nodes declared in `linux.devices`; those entries only create
the node. Declaring one of the default paths, such as `/dev/null`, does change things: runc then
drops its built-in allow rule for that path while youki and crun keep theirs, so runc differs from
the other two by construction.

## Probe runner

Probes run in `ociwitness-probe`, a small static binary built for each supported architecture. For
each run the tool builds a rootfs that holds only that binary, a `probes.json`, and the mount
points the base config needs (`/proc`, `/dev`, `/sys` and the rest). The tool creates those
directories itself so that a runtime which does not create missing mount points is not reported
as `start-failed` because of the rootfs. It sets
`process.args = ["/ociwitness/probe", "/ociwitness/probes.json"]` and bind-mounts a per-run results
directory read-write at `/ociwitness/out`.

The binary writes one JSON line per probe to `/ociwitness/out/results.jsonl`:

```json
{"probe":0,"label":"mknod b 8:0","ok":false,"errno":1,"name":"EPERM"}
{"probe":1,"label":"mknod b 8:1","ok":true}
{"done":2}
```

Results stay off stdout and stderr, which belong to the process under test and are saved as
separate files. The planned terminal fixtures need this, because there stdout is the terminal
being measured.

A run without the closing `done` line never counts as complete, so a probe killed halfway is not
mistaken for a finished one. It is reported as `start-failed`, or as `timeout` or `killed` when
the wait ended that way. After a successful `mknod` the probe removes the node;
if that fails, the line carries a separate `unlink_errno` field and the probe's own result is
unchanged.

The probe is part of the measurement, so the report records its version and sha256 next to each
runtime's. Before any fixture, the tool runs a self-test on every runtime: an `open` of a node on
a char major it finds unregistered in `/proc/devices`, first under an allow-all rule and then
under a deny-all rule. If a runtime does not give allowed and then denied, every cell in its
column shows `skipped: probe self-test failed`.

The probe is a binary rather than a shell script because a shell reports errors only as text, in
wording that varies between shells and versions, and cannot open a file with `O_NONBLOCK`.

## Bundled fixtures

### `mknod-deny-under-allow-all.toml`

```toml
# Does an explicit mknod deny survive the runtimes' built-in `allow b *:* m`?
# 8:1 is the control: no fixture rule names it.
title = "Explicit mknod deny under an allow-all rule"
refs  = ["youki-dev/youki#3911"]

[requires]
cgroup = "v2"

[spec.process.capabilities]
bounding  = ["CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE", "CAP_MKNOD"]
effective = ["CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE", "CAP_MKNOD"]
permitted = ["CAP_AUDIT_WRITE", "CAP_KILL", "CAP_NET_BIND_SERVICE", "CAP_MKNOD"]

[spec.linux.resources]
devices = [
  { allow = true,  access = "rwm" },
  { allow = false, type = "b", major = 8, minor = 0, access = "m" },
]

[[probe]]
mknod = "b 8:0"

[[probe]]
mknod = "b 8:1"
```

### `wildcard-allow-with-hole.toml`

```toml
# youki-dev/youki#3911 case 1: a hole in a wildcard char allow.
# c 3:0 is the control: inside the wildcard, outside the hole, on no built-in
# allow list, with no driver behind it (an allowed open gives ENXIO).
title = "Hole in a wildcard char allow"
refs  = ["youki-dev/youki#3911"]

[requires]
cgroup = "v2"
free_char_majors = [3]

[spec.linux]
devices = [
  { path = "/dev/fuse",              type = "c", major = 10, minor = 229, fileMode = 0o666 },
  { path = "/dev/ociwitness-c-3-0",  type = "c", major = 3,  minor = 0,   fileMode = 0o666 },
]

[spec.linux.resources]
devices = [
  { allow = false, access = "rwm" },
  { allow = true,  type = "c", access = "rwm" },
  { allow = false, type = "c", major = 10, minor = 229, access = "rwm" },
]

[[probe]]
open = "/dev/fuse"

[[probe]]
open = "/dev/ociwitness-c-3-0"
```

### `wildcard-deny-after-specific-allow.toml`

```toml
# youki-dev/youki#3911 case 2: a wildcard char deny after a specific allow.
# c 3:0 is the control: no fixture rule and no built-in list allows it.
title = "Wildcard char deny after a specific allow"
refs  = ["youki-dev/youki#3911"]

[requires]
cgroup = "v2"
free_char_majors = [3]

[spec.linux]
devices = [
  { path = "/dev/fuse",              type = "c", major = 10, minor = 229, fileMode = 0o666 },
  { path = "/dev/ociwitness-c-3-0",  type = "c", major = 3,  minor = 0,   fileMode = 0o666 },
]

[spec.linux.resources]
devices = [
  { allow = false, access = "rwm" },
  { allow = true,  type = "c", major = 10, minor = 229, access = "rwm" },
  { allow = false, type = "c", access = "rwm" },
]

[[probe]]
open = "/dev/fuse"

[[probe]]
open = "/dev/ociwitness-c-3-0"
```
