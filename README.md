# ociwitness

ociwitness runs the same OCI bundle on several container runtimes (runc, crun, youki and others)
and reports, side by side, where they behave differently.

It does not decide which runtime is right. Parts of the runtime spec have no settled answer to
test against. youki-dev/youki#3911 is one case: for `linux.resources.devices` the spec says "The
runtime MUST apply entries in the listed order", while runc folds the rules into a cgroup v1 style
set, and the two models give different results for some configs. Before anyone can argue about the
right behavior, they need to know what each runtime actually does, and ociwitness measures that.

`opencontainers/runtime-tools` checks one runtime against the spec, which needs an expected answer
for every case. Each runtime's own integration tests check that runtime against its own
expectations. ociwitness compares runtimes with each other and needs no expected answer.

## Building

```
rustup target add "$(uname -m)-unknown-linux-musl"
cargo build --release -p ociwitness
cargo build --release -p ociwitness-probe --target "$(uname -m)-unknown-linux-musl"
```

The probe runs inside a container whose rootfs holds nothing else, so it must be statically
linked, and ociwitness refuses one that is not. Copy
`target/<arch>-unknown-linux-musl/release/ociwitness-probe` next to the `ociwitness` binary, or
pass its path with `--probe`.

## Usage

```
sudo ociwitness run fixtures/devices/ \
    --runtime runc=/usr/bin/runc \
    --runtime crun=/usr/bin/crun \
    --runtime youki=/usr/local/bin/youki \
    --out results/
```

Each fixture runs once on each runtime. The output is `report.md`, a markdown table for reading
or pasting into an issue, and `results.json` with everything else, including each run's final
`config.json` and the runtime's raw output. `--out` must be a new or empty directory, so results
from different runs never mix.

This part of `report.md` comes from a run on cgroup v2 with the cgroupfs driver. youki was built
from main at 92ea09d8, which reports 0.8.0 and has the same device cgroup code as the v0.8.0
release:

> rules: allow a \*:\* rwm, deny b 8:0 m
>
> | probe | runc 1.5.3 | crun 1.31 | youki 0.8.0 |  |
> |---|---|---|---|---|
> | mknod b 8:0 † | denied (EPERM) | allowed | allowed | <- differs |
> | mknod b 8:1 † | allowed | allowed | allowed |  |
>
> † covered by a built-in allow rule: runc, crun, youki

The report header records the host (kernel, cgroup version and driver, SELinux mode), the probe
binary's version and sha256, and, for each runtime, its path, `--version` output and binary
sha256, all read at run time.

Fixtures are TOML files: a fragment of OCI config plus a list of probes to run inside the
container. See [FIXTURES.md](FIXTURES.md).

## Outcomes

Each cell holds exactly one of these:

| outcome | meaning |
|---|---|
| `rejected` | `create` exited non-zero, so the runtime refused the config. stderr is kept. |
| `start-failed` | `create` succeeded, then `start` failed, or the probe process exited before reporting every probe. |
| `denied (EPERM)` | The probe's syscall failed with EPERM, the errno the device cgroup returns. |
| `allowed` | The syscall got past the device cgroup. If the driver then answered ENXIO or ENODEV, the errno is shown, for example `allowed (ENXIO)`. |
| `error (ERRNO)` | Any other errno, such as EACCES from SELinux or ENOENT for a missing node. |
| `timeout` | A runtime call or the probe process ran past its time limit. |
| `killed (SIGNAL)` | The runtime itself was terminated by a signal during `create`, `start` or `state`: a crash, not an answer about the config. |
| `skipped: REASON` | The host lacks a prerequisite, the probe self-test failed on that runtime, or the run stopped before the cell was measured. |

When a tool error stops a fixture, the affected runtime's column shows `skipped: REASON` with
the error. Later runtimes show `skipped: not run`. After Ctrl-C, any unfinished runtime shows
`skipped: not run`. Completed results stay in both reports. The reason for stopping also
appears above the Markdown table and in the fixture's `stopped` field in JSON.

## Safety

ociwitness runs as root because it creates cgroups, device nodes and containers. It keeps what it
touches inside paths it owns and removes them when it exits:

- Each invocation gets its own work directory (`/var/tmp/ociwitness-RUNID`, mode 0700), and each
  runtime its own state directory (`--root`).
- Fixtures can set only capabilities, device nodes and device cgroup rules. Hooks, mounts and every
  other config field are rejected before anything runs.
- Each container gets its own cgroup under a parent the tool creates
  (`/sys/fs/cgroup/ociwitness-RUNID/`).
- Every runtime call reads stdin from `/dev/null`, writes stdout and stderr to files, and runs
  under a timeout. Output never goes to a pipe, so a runtime that holds a descriptor open cannot
  hang the tool.
- `create` and `start` are separate calls, so a refused config and a failed start are told apart.
- On exit, including errors and Ctrl-C, the tool force-deletes every container, removes its cgroup
  tree and work directory, and then checks for leftovers. Anything still present is listed in the
  report and the exit code is non-zero. If a delete fails and the runtime still knows the
  container, or the tool cannot tell, it keeps that runtime's state directory so the container
  can still be inspected and deleted by hand.

## Scope

The first release covers device cgroup fixtures on cgroup v2 with the cgroupfs driver. Probes are
`mknod` of a block or char device and `open` of a device node. Specs are built with `oci-spec`
(youki-dev/oci-spec-rs). The bundled fixtures cover the two cases in youki-dev/youki#3911 and an
explicit mknod deny under an allow-all rule.

Planned next:

- Repeat mode: `--repeat N` runs each cell N times and prints a histogram of outcomes per cell. A
  cell that does not give the same answer every time is a finding in itself. youki-dev/youki#3950
  is an example: a terminal output flake that showed up in CI but not in 800 local runs.
- A systemd driver column (`--runtime youki-systemd=/usr/local/bin/youki,--systemd-cgroup`).
  youki-dev/youki#3911 lists youki's systemd driver as a separate case; that driver applies device
  rules as a deny-all `DeviceAllow` plus youki's eBPF program.
- Terminal fixtures.

Not planned: pass or fail verdicts against the spec (runtime-tools covers that), CI integration,
rootless runs, and spec areas other than devices until the device fixtures have proved the format.

## Requirements

- Linux, root, and cgroup v2 for the bundled fixtures.
- The runtimes to compare, given by path. ociwitness does not download or install runtimes.

## License

Apache License 2.0. See [LICENSE](LICENSE).
