# Testing

## Without root

```
cargo test --workspace
cargo clippy --workspace --all-targets
cargo fmt --all --check
```

The tests need no root and no real runtime. `crates/ociwitness/testdata/fake-runtime` is a bash
script that speaks the runtime CLI ociwitness uses (`create`, `start`, `state`, `delete`,
`--version`). Marker files in its `--root` directory make a call succeed, fail, hang or be killed
by a signal, so every outcome a cell can have, and every cleanup path, runs in the suite. The
script is checked in rather than written by the tests: writing a script and running it while
other test threads fork fails with ETXTBSY.

A test should fail when the behavior it covers breaks. When you change outcome classification,
the pre-run checks, cleanup or the report, break the changed line on purpose (invert a condition,
drop a check) and make sure a test goes red.

## With root, against real runtimes

```
cargo build --release -p ociwitness
cargo build --release -p ociwitness-probe --target "$(uname -m)-unknown-linux-musl"
sudo YOUKI=/path/to/youki bash scripts/root-verify.sh
```

runc and crun are found on root's `PATH`; set `RUNC`, `CRUN` or `YOUKI` for any that is not.
The script runs the bundled fixtures, one fixture with a known difference between runtimes, and a
set of invalid fixtures, then checks that:

- the exit codes are 0, 0 and 1 (any invalid fixture makes a run exit 1);
- no cgroup or work directory was left behind;
- `config.json` is identical across runtimes apart from `linux.cgroupsPath`;
- every bundled and extra cell was measured on runc, crun and youki, with the self-test passing
  on each;
- each invalid fixture was refused for its own reason and nothing in it was measured.

Its output, including `root-verify.log` ending in the exit code, goes to
`verification/root-out`, which git ignores.
