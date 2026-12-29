# ociwitness

ociwitness compares how OCI runtimes handle Linux device cgroup rules. It runs the same
`mknod` and `open` probes on each runtime and records the results side by side. It leaves
the question of spec compliance to the reader.

## Does an explicit mknod deny survive the runtime's defaults?

[This fixture](fixtures/devices/mknod-deny-under-allow-all.toml) gives the process
`CAP_MKNOD`, allows all devices, then denies `mknod` for block device `8:0`. It tries
`8:1` as a control. Both calls run in the same container on each runtime.

| Probe | runc 1.6.1 | crun 1.32 | youki 0.9.0 |
|---|---|---|---|
| `mknod b 8:0` | denied (EPERM) | allowed | allowed |
| `mknod b 8:1` | allowed | allowed | allowed |

Only runc denied the first call. The second succeeded on all three, so the process could
create a block device in each container. The dagger in the [full report](examples/report.md)
marks both rows because all three runtimes add a built-in `b *:* m` allow rule.

The report also covers two cases from [youki #3911](https://github.com/youki-dev/youki/issues/3911).
When a rule denied `/dev/fuse` inside a wildcard allow, runc rejected the config at `create`.
crun and youki started the container and denied the open. With a specific allow followed by
a wildcard deny, runc allowed the open and the other two denied it.

## Reproduce the report

The sample comes from ociwitness 0.1.0 on an aarch64 VM running Linux 6.12.109 with
cgroup v2, the cgroupfs driver and SELinux disabled. The report records the runtime
paths, versions and SHA-256 hashes, the probe version and hash, and each runtime's
self-test result.

Use a disposable Linux VM with a writable cgroup v2 hierarchy and the cgroupfs driver.
Install the runtimes you want to compare. The sample used Fedora's runc and crun packages
and the youki 0.9.0 musl binary. The two wildcard fixtures skip if character major 3 is in
use. The sample host had FUSE registered at `10:229`.

Build from the repository root as your regular user with Rust and rustup. The probe runs
inside a minimal rootfs without a dynamic loader, so it must be statically linked.
The repository configures the musl linker for aarch64 and x86_64.

```sh
rustup target add "$(uname -m)-unknown-linux-musl"
cargo build --locked --release -p ociwitness
cargo build --locked --release -p ociwitness-probe --target "$(uname -m)-unknown-linux-musl"
```

Run the following from the same directory as root. Adjust the runtime paths to match
your installation. Use a new or empty output directory for each run. If you install the
static probe next to the `ociwitness` binary, you can omit `--probe`.

```sh
./target/release/ociwitness run fixtures/devices/ \
    --probe "target/$(uname -m)-unknown-linux-musl/release/ociwitness-probe" \
    --runtime runc=/usr/bin/runc \
    --runtime crun=/usr/bin/crun \
    --runtime youki=/usr/bin/youki \
    --out results/
```

Check that each self-test says `pass` in `results/report.md`. To check the first two
runc cells directly, read the probe output.

```sh
cat results/runs/mknod-deny-under-allow-all/runc/results.jsonl
```

```jsonl
{"errno":1,"label":"mknod b 8:0","name":"EPERM","ok":false,"probe":0}
{"label":"mknod b 8:1","ok":true,"probe":1}
{"done":2}
```

`results/results.json` includes the config, runtime calls and raw probe results for each
measurement. For a rejected config, check the runtime's `create.stderr` under
`results/runs/<fixture>/<runtime>/`. See [FIXTURES.md](FIXTURES.md) to write a fixture
and [TESTING.md](TESTING.md) to run the full verification suite.

## Outcomes

Differences and skips can both give an exit code of zero. Check the cells before drawing
conclusions. An invalid fixture, an operational error, an interruption or leftover resources
make the command exit non-zero.

| outcome | meaning |
|---|---|
| `rejected` | `create` exited non-zero. Check stderr for the cause. |
| `start-failed` | `create` succeeded, then `start` failed, or the probe process exited before reporting every probe. |
| `denied (EPERM)` | The syscall returned EPERM. Other restrictions can also cause EPERM, so check the control probe. |
| `allowed` | The syscall succeeded, or an open reached the driver layer and returned ENXIO or ENODEV. `allowed (ENXIO)` means the open still failed. |
| `error (ERRNO)` | Any other errno, such as EACCES from SELinux or ENOENT for a missing node. |
| `timeout` | A runtime call or the probe process ran past its time limit. |
| `killed (SIGNAL)` | A signal terminated the runtime during `create`, `start` or `state`. |
| `skipped: REASON` | The host lacks a prerequisite, the probe self-test failed on that runtime, or the run stopped before the cell was measured. |

When a tool error stops a fixture, the affected runtime's column shows `skipped: REASON` with
the error. Later runtimes show `skipped: not run`. After Ctrl-C, any unfinished runtime shows
`skipped: not run`. Completed results stay in both reports. The reason for stopping also
appears above the Markdown table and in the fixture's `stopped` field in JSON.

## Safety

ociwitness runs as root because it creates cgroups, device nodes and containers. Use
trusted binaries and review fixtures before running them. An `open` probe can reach a real
device driver.

- Each invocation gets its own work directory (`/var/tmp/ociwitness-RUNID`, mode 0700), and each
  runtime its own state directory (`--root`).
- Fixtures can set only capabilities, device nodes and device cgroup rules. The tool rejects
  a fixture that sets hooks, mounts or other config fields before running it.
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

## Scope and maintenance

The supported setup is Linux as root with cgroup v2 and the cgroupfs driver. Rootless
runs, cgroup v1 and the systemd cgroup driver are outside this scope. Each fixture runs
once per runtime. A single run cannot tell you how often an intermittent failure occurs.

Maintenance focuses on reproducible device cgroup differences and fixes to the
measurements. For a result that differs from the sample, include the fixture, the report
and the relevant probe output or runtime stderr. Review paths and logs before sharing them.

## License

Apache License 2.0. See [LICENSE](LICENSE).
