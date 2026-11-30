//! Exit cleanup: force-delete every container, remove the cgroup tree and the
//! work directory, then check for leftovers. Anything still present is listed
//! in the report and makes the exit code non-zero.

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use crate::cell::signal_name;
use crate::runtime::{invoke, CallEnd};

pub struct CleanupState {
    pub workdir: PathBuf,
    pub cgroup_parent: PathBuf,
    /// (runtime path, state dir, container id) for every container created.
    pub containers: Vec<(PathBuf, PathBuf, String)>,
}

/// Remove a cgroup directory tree bottom-up with rmdir. Returns paths that
/// could not be removed.
fn remove_cgroup_tree(path: &Path, leftovers: &mut Vec<String>) {
    if !path.exists() {
        return;
    }
    if let Ok(entries) = std::fs::read_dir(path) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                remove_cgroup_tree(&p, leftovers);
            }
        }
    }
    // A cgroup with no child cgroups and no processes rmdir's cleanly; retry
    // briefly in case a process is still exiting after delete --force.
    for _ in 0..5 {
        match std::fs::remove_dir(path) {
            Ok(()) => return,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
    leftovers.push(format!("cgroup still present: {}", path.display()));
}

/// Run cleanup. Never bails on interrupt: cleanup must finish. Returns the
/// list of leftovers (empty when everything was removed).
///
/// Each delete --force is checked, and `state` is queried for every container
/// BEFORE the state dirs are removed. The work dir (with the state dirs) is
/// kept when any container still exists or its fate is unknown.
pub fn perform(state: &CleanupState, timeout: Duration) -> Vec<String> {
    let mut leftovers = Vec::new();
    let no_interrupt = AtomicBool::new(false);
    let mut survivors = Vec::new();

    for (rt_path, state_dir, id) in &state.containers {
        let prefix = state.workdir.join(format!("cleanup-{id}"));
        let del = invoke(
            rt_path,
            Some(state_dir),
            &["delete", "--force", id],
            &prefix,
            timeout,
            &no_interrupt,
        );
        let delete_ok = matches!(&del, Ok(r) if r.end() == CallEnd::Success);
        if !delete_ok {
            leftovers.push(format!("delete --force failed for container {id}"));
        }

        // Query state while the state dir still exists. A successful state call
        // means the container still exists; a non-stopped status means it lives.
        let sprefix = state.workdir.join(format!("cleanup-state-{id}"));
        let st = invoke(
            rt_path,
            Some(state_dir),
            &["state", id],
            &sprefix,
            timeout,
            &no_interrupt,
        );
        // Only a non-zero `state` exit after a successful delete means the
        // container is gone. Anything else keeps its state dir: a success means
        // it still exists, and a hang, a crash or a failed delete prove nothing.
        let unknown = |why: String| format!("container state unknown ({why}): {id}");
        let verdict = match &st {
            Err(e) => Some(unknown(format!("state could not run: {e}"))),
            Ok(r) => match r.end() {
                CallEnd::Success => {
                    let status = std::fs::read_to_string(&r.stdout)
                        .ok()
                        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                        .and_then(|v| v["status"].as_str().map(|s| s.to_string()))
                        .unwrap_or_else(|| "status unknown".into());
                    Some(format!("container still exists ({status}): {id}"))
                }
                CallEnd::Exit(_) if delete_ok => None,
                CallEnd::Exit(n) => Some(unknown(format!("delete failed, state exited {n}"))),
                CallEnd::Signal(s) => Some(unknown(format!("state killed by {}", signal_name(s)))),
                CallEnd::Timeout => Some(unknown("state timed out".into())),
            },
        };
        if let Some(msg) = verdict {
            survivors.push(id.clone());
            leftovers.push(msg);
        }
    }

    remove_cgroup_tree(&state.cgroup_parent, &mut leftovers);

    if survivors.is_empty() {
        // Safe to remove the whole work dir (including state dirs).
        if state.workdir.exists() {
            let _ = std::fs::remove_dir_all(&state.workdir);
        }
        if state.workdir.exists() {
            leftovers.push(format!(
                "work directory still present: {}",
                state.workdir.display()
            ));
        }
    } else {
        // Keep the work dir so surviving containers' state dirs remain usable.
        leftovers.push(format!(
            "work directory kept for surviving containers: {}",
            state.workdir.display()
        ));
    }

    if state.cgroup_parent.exists() {
        leftovers.push(format!(
            "cgroup parent still present: {}",
            state.cgroup_parent.display()
        ));
    }
    leftovers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remove_tree_bottom_up() {
        let base = std::env::temp_dir().join(format!("ow-cg-{}", std::process::id()));
        let parent = base.join("parent");
        let child = parent.join("child");
        std::fs::create_dir_all(&child).unwrap();
        let mut leftovers = Vec::new();
        remove_cgroup_tree(&parent, &mut leftovers);
        assert!(leftovers.is_empty(), "{leftovers:?}");
        assert!(!parent.exists());
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn remove_missing_tree_is_clean() {
        let mut leftovers = Vec::new();
        remove_cgroup_tree(Path::new("/nonexistent-ow-path"), &mut leftovers);
        assert!(leftovers.is_empty());
    }

    #[test]
    fn unremovable_cgroup_dir_is_reported() {
        // A directory holding a regular file cannot be rmdir'ed (ENOTEMPTY),
        // as a cgroup with a live process cannot; it must show as a leftover.
        let base = tmp_base("cgleft");
        let cg = base.join("cg");
        std::fs::create_dir_all(cg.join("child")).unwrap();
        std::fs::write(cg.join("busy"), "").unwrap();
        let mut leftovers = Vec::new();
        remove_cgroup_tree(&cg, &mut leftovers);
        assert_eq!(
            leftovers,
            vec![format!("cgroup still present: {}", cg.display())]
        );
        // The empty child was removed bottom-up.
        assert!(!cg.join("child").exists());
        std::fs::remove_dir_all(&base).ok();
    }

    fn tmp_base(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!("ow-cleanup-{tag}-{nanos}"));
        std::fs::create_dir_all(&base).unwrap();
        base
    }

    #[test]
    fn perform_clean_when_delete_succeeds_and_stopped() {
        let base = tmp_base("clean");
        let workdir = base.join("work");
        let state_dir = workdir.join("state").join("fake");
        std::fs::create_dir_all(&state_dir).unwrap();
        let rt = crate::testutil::fake_runtime();
        let cgroup_parent = base.join("cgparent");
        std::fs::create_dir_all(&cgroup_parent).unwrap();
        let state = CleanupState {
            workdir: workdir.clone(),
            cgroup_parent: cgroup_parent.clone(),
            containers: vec![(rt.clone(), state_dir.clone(), "c1".into())],
        };
        let leftovers = perform(&state, Duration::from_secs(5));
        assert!(leftovers.is_empty(), "{leftovers:?}");
        assert!(!workdir.exists());
        assert!(!cgroup_parent.exists());
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn perform_reports_surviving_container_and_keeps_state() {
        let base = tmp_base("survive");
        let workdir = base.join("work");
        let state_dir = workdir.join("state").join("fake");
        std::fs::create_dir_all(&state_dir).unwrap();
        let rt = crate::testutil::fake_runtime();
        // delete fails and state reports running.
        crate::testutil::touch(&state_dir, "delete-fail");
        crate::testutil::write_file(&state_dir, "state-status", "{\"status\":\"running\"}");
        let cgroup_parent = base.join("cgparent");
        std::fs::create_dir_all(&cgroup_parent).unwrap();
        let state = CleanupState {
            workdir: workdir.clone(),
            cgroup_parent: cgroup_parent.clone(),
            containers: vec![(rt.clone(), state_dir.clone(), "c1".into())],
        };
        let leftovers = perform(&state, Duration::from_secs(5));
        assert!(
            leftovers
                .iter()
                .any(|l| l.contains("delete --force failed")),
            "{leftovers:?}"
        );
        assert!(
            leftovers
                .iter()
                .any(|l| l.contains("container still exists (running): c1")),
            "{leftovers:?}"
        );
        // Work dir kept so the state dir survives.
        assert!(workdir.exists());
        assert!(state_dir.exists());
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn perform_keeps_state_when_delete_fails_and_container_is_stopped() {
        // The runtime says the container still exists (stopped): its state is
        // what a retried delete needs, so it must be kept.
        let base = tmp_base("stopped");
        let workdir = base.join("work");
        let state_dir = workdir.join("state").join("fake");
        crate::testutil::touch(&state_dir, "delete-fail");
        crate::testutil::write_file(&state_dir, "state-status", "{\"status\":\"stopped\"}");
        let state = CleanupState {
            workdir: workdir.clone(),
            cgroup_parent: base.join("cgparent"),
            containers: vec![(
                crate::testutil::fake_runtime(),
                state_dir.clone(),
                "c1".into(),
            )],
        };
        let leftovers = perform(&state, Duration::from_secs(5));
        assert!(
            leftovers
                .iter()
                .any(|l| l.contains("c1") && l.contains("still exists")),
            "{leftovers:?}"
        );
        assert!(state_dir.exists(), "state dir must be kept");
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn perform_keeps_state_when_state_hangs_or_is_killed_after_delete() {
        // Only a non-zero exit from `state` after a successful delete means
        // "gone". A hang or a crash proves nothing.
        for marker in ["state-hang", "state-kill"] {
            let base = tmp_base(marker);
            let workdir = base.join("work");
            let state_dir = workdir.join("state").join("fake");
            crate::testutil::touch(&state_dir, marker);
            let state = CleanupState {
                workdir: workdir.clone(),
                cgroup_parent: base.join("cgparent"),
                containers: vec![(
                    crate::testutil::fake_runtime(),
                    state_dir.clone(),
                    "c1".into(),
                )],
            };
            let leftovers = perform(&state, Duration::from_millis(400));
            assert!(
                leftovers
                    .iter()
                    .any(|l| l.contains("c1") && l.contains("state unknown")),
                "{marker}: {leftovers:?}"
            );
            assert!(state_dir.exists(), "{marker}: state dir must be kept");
            std::fs::remove_dir_all(&base).ok();
        }
    }

    #[test]
    fn perform_keeps_state_when_delete_and_state_both_fail() {
        // No evidence the container is gone: keep its state dir so it can still
        // be inspected and deleted by hand.
        let base = tmp_base("unknown");
        let workdir = base.join("work");
        let state_dir = workdir.join("state").join("fake");
        crate::testutil::touch(&state_dir, "delete-fail");
        crate::testutil::touch(&state_dir, "state-fail");
        let state = CleanupState {
            workdir: workdir.clone(),
            cgroup_parent: base.join("cgparent"),
            containers: vec![(
                crate::testutil::fake_runtime(),
                state_dir.clone(),
                "c1".into(),
            )],
        };
        let leftovers = perform(&state, Duration::from_secs(5));
        assert!(
            leftovers
                .iter()
                .any(|l| l.contains("c1") && l.contains("state unknown")),
            "{leftovers:?}"
        );
        assert!(state_dir.exists(), "state dir must be kept");
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn perform_removes_state_when_delete_succeeds_and_state_fails() {
        // A successful delete followed by a failing state is the normal "gone".
        let base = tmp_base("gone");
        let workdir = base.join("work");
        let state_dir = workdir.join("state").join("fake");
        crate::testutil::touch(&state_dir, "state-fail");
        let state = CleanupState {
            workdir: workdir.clone(),
            cgroup_parent: base.join("cgparent"),
            containers: vec![(
                crate::testutil::fake_runtime(),
                state_dir.clone(),
                "c1".into(),
            )],
        };
        let leftovers = perform(&state, Duration::from_secs(5));
        assert!(leftovers.is_empty(), "{leftovers:?}");
        assert!(!workdir.exists());
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn perform_workdir_leftover_listed_once() {
        use std::os::unix::fs::PermissionsExt;
        // root ignores directory permissions, so the work dir cannot be made
        // unremovable that way; this test needs an unprivileged user.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping perform_workdir_leftover_listed_once: running as root");
            return;
        }
        let base = tmp_base("once");
        let workdir = base.join("work");
        let locked = workdir.join("locked");
        std::fs::create_dir_all(&locked).unwrap();
        std::fs::write(locked.join("f"), "").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).unwrap();
        let state = CleanupState {
            workdir: workdir.clone(),
            cgroup_parent: base.join("cgparent"),
            containers: vec![],
        };
        let leftovers = perform(&state, Duration::from_secs(5));
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        let count = leftovers
            .iter()
            .filter(|l| l.contains("work directory"))
            .count();
        assert_eq!(count, 1, "{leftovers:?}");
        std::fs::remove_dir_all(&base).ok();
    }
}
