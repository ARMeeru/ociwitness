//! Test-only fake runtime (testdata/fake-runtime): a bash script that emulates the OCI runtime CLI
//! (create/start/state/delete/--version) so run_cell, self_test and cleanup can
//! be driven without root or a real runtime. Behavior is controlled by files in
//! the `--root` state dir, so parallel tests do not race on environment vars.
#![cfg(test)]

use std::path::{Path, PathBuf};

/// Path of the fake runtime script. It is a checked-in executable rather than
/// a file each test writes: writing a script and then executing it while other
/// test threads fork fails with ETXTBSY ("Text file busy"), because a forked
/// child briefly holds the write descriptor.
pub fn fake_runtime() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fake-runtime")
}

/// Set the results the fake runtime will write on `start`.
pub fn set_results(state_dir: &Path, jsonl: &str) {
    std::fs::create_dir_all(state_dir).unwrap();
    std::fs::write(state_dir.join("results-template.jsonl"), jsonl).unwrap();
}

pub fn touch(state_dir: &Path, marker: &str) {
    std::fs::create_dir_all(state_dir).unwrap();
    std::fs::write(state_dir.join(marker), "").unwrap();
}

pub fn write_file(state_dir: &Path, name: &str, content: &str) {
    std::fs::create_dir_all(state_dir).unwrap();
    std::fs::write(state_dir.join(name), content).unwrap();
}
