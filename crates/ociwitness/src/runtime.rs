//! Runtime invocation. Every call reads stdin from /dev/null, writes stdout
//! and stderr to files (never a pipe, so a runtime holding a descriptor open
//! cannot hang the tool), and runs under a timeout.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};

/// The run was interrupted (SIGINT/SIGTERM). A typed error so callers can tell
/// an interrupt from an operational failure without matching message text.
#[derive(Debug)]
pub struct Interrupted;

impl std::fmt::Display for Interrupted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("interrupted")
    }
}

impl std::error::Error for Interrupted {}

#[derive(Debug, Clone)]
pub struct Runtime {
    pub name: String,
    pub path: PathBuf,
    pub version: String,
    pub sha256: String,
    pub state_dir: PathBuf,
}

#[derive(Debug, Clone)]
pub struct CallRecord {
    pub kind: String,
    pub exit: Option<i32>,
    /// The signal that terminated the call, when it did not exit.
    pub signal: Option<i32>,
    pub timed_out: bool,
    /// Artifact-relative paths of the captured output.
    pub stdout: String,
    pub stderr: String,
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut f, &mut hasher).context("hash file")?;
    Ok(format!("{:x}", hasher.finalize()))
}

/// How a runtime call ended. Every caller maps all four explicitly, so no
/// ending can fall into another's outcome (a crash read as a rejection, a
/// timeout read as "container gone").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallEnd {
    Success,
    Exit(i32),
    /// Terminated by this signal (0 if the OS reported neither code nor signal).
    Signal(i32),
    /// Still running at the deadline; the tool killed it.
    Timeout,
}

impl CallRecord {
    pub fn end(&self) -> CallEnd {
        if self.timed_out {
            return CallEnd::Timeout;
        }
        match (self.exit, self.signal) {
            (Some(0), _) => CallEnd::Success,
            (Some(n), _) => CallEnd::Exit(n),
            (None, s) => CallEnd::Signal(s.unwrap_or(0)),
        }
    }
}

/// Run one runtime call. `state_dir` adds `--root`; None for `--version`.
/// Output goes to `<prefix>.stdout` / `<prefix>.stderr`.
pub fn invoke(
    path: &Path,
    state_dir: Option<&Path>,
    args: &[&str],
    prefix: &Path,
    timeout: Duration,
    interrupt: &AtomicBool,
) -> Result<CallRecord> {
    let stdout_path = prefix.with_extension("stdout");
    let stderr_path = prefix.with_extension("stderr");
    let mut cmd = Command::new(path);
    if let Some(sd) = state_dir {
        cmd.arg("--root").arg(sd);
    }
    cmd.args(args);
    cmd.stdin(File::open("/dev/null").context("open /dev/null")?);
    cmd.stdout(Stdio::from(
        File::create(&stdout_path).context("create stdout file")?,
    ));
    cmd.stderr(Stdio::from(
        File::create(&stderr_path).context("create stderr file")?,
    ));

    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawn {}", path.display()))?;
    let deadline = Instant::now() + timeout;
    let status = loop {
        if interrupt.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Interrupted.into());
        }
        match child.try_wait().context("wait on runtime")? {
            Some(s) => break Some(s),
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    };
    let kind = args.first().copied().unwrap_or("call").to_string();
    Ok(CallRecord {
        kind,
        exit: status.and_then(|s| s.code()),
        signal: status.and_then(|s| std::os::unix::process::ExitStatusExt::signal(&s)),
        timed_out: status.is_none(),
        stdout: stdout_path.to_string_lossy().into_owned(),
        stderr: stderr_path.to_string_lossy().into_owned(),
    })
}

/// Capture `--version` output to a file and read it back.
pub fn read_version(
    path: &Path,
    prefix: &Path,
    timeout: Duration,
    interrupt: &AtomicBool,
) -> Result<String> {
    let rec = invoke(path, None, &["--version"], prefix, timeout, interrupt)?;
    match rec.end() {
        CallEnd::Success => {}
        CallEnd::Exit(n) => bail!("{} --version exited with status {n}", path.display()),
        CallEnd::Signal(s) => bail!("{} --version was killed by signal {s}", path.display()),
        CallEnd::Timeout => bail!("{} --version timed out", path.display()),
    }
    let text = std::fs::read_to_string(&rec.stdout).context("read version output")?;
    Ok(text.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ow-end-{tag}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn sh(script: &str, timeout: Duration) -> CallRecord {
        let d = tmp("sh");
        let rec = invoke(
            Path::new("/bin/sh"),
            None,
            &["-c", script],
            &d.join("call"),
            timeout,
            &AtomicBool::new(false),
        )
        .unwrap();
        std::fs::remove_dir_all(&d).ok();
        rec
    }

    #[test]
    fn every_way_a_call_can_end() {
        let t = Duration::from_secs(5);
        assert_eq!(sh("exit 0", t).end(), CallEnd::Success);
        assert_eq!(sh("exit 3", t).end(), CallEnd::Exit(3));
        // Killed by a signal: no exit code, and not a timeout either.
        let killed = sh("kill -KILL $$", t);
        assert_eq!(killed.end(), CallEnd::Signal(libc::SIGKILL));
        assert_eq!(killed.signal, Some(libc::SIGKILL));
        assert!(!killed.timed_out);
        // Ran past the deadline: a timeout, even though the tool killed it.
        assert_eq!(
            sh("sleep 5", Duration::from_millis(200)).end(),
            CallEnd::Timeout
        );
    }

    #[test]
    fn version_call_must_succeed() {
        // Checked-in scripts: writing a script and running it while other test
        // threads fork fails with ETXTBSY.
        let d = tmp("ver");
        let t = Duration::from_secs(5);
        for name in ["version-exits", "version-killed"] {
            let p = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("testdata")
                .join(name);
            let err = read_version(&p, &d.join(name), t, &AtomicBool::new(false))
                .unwrap_err()
                .to_string();
            assert!(err.contains("--version"), "{name}: {err}");
        }
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn sha256_known_vector() {
        // sha256("abc")
        let dir = std::env::temp_dir().join(format!("ow-sha-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("abc");
        std::fs::write(&p, b"abc").unwrap();
        assert_eq!(
            sha256_file(&p).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn invoke_captures_output_and_exit() {
        let dir = std::env::temp_dir().join(format!("ow-inv-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let flag = AtomicBool::new(false);
        let rec = invoke(
            Path::new("/bin/sh"),
            None,
            &["-c", "echo out; echo err >&2; exit 3"],
            &dir.join("call"),
            Duration::from_secs(5),
            &flag,
        )
        .unwrap();
        assert_eq!(rec.exit, Some(3));
        assert!(!rec.timed_out);
        assert_eq!(std::fs::read_to_string(&rec.stdout).unwrap(), "out\n");
        assert_eq!(std::fs::read_to_string(&rec.stderr).unwrap(), "err\n");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn invoke_times_out() {
        let dir = std::env::temp_dir().join(format!("ow-to-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let flag = AtomicBool::new(false);
        let rec = invoke(
            Path::new("/bin/sh"),
            None,
            &["-c", "sleep 5"],
            &dir.join("call"),
            Duration::from_millis(150),
            &flag,
        )
        .unwrap();
        assert!(rec.timed_out);
        assert_eq!(rec.exit, None);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn invoke_interrupt_kills() {
        let dir = std::env::temp_dir().join(format!("ow-int-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let flag = AtomicBool::new(true);
        let err = invoke(
            Path::new("/bin/sh"),
            None,
            &["-c", "sleep 5"],
            &dir.join("call"),
            Duration::from_secs(5),
            &flag,
        )
        .unwrap_err();
        assert!(err.is::<Interrupted>(), "{err}");
        std::fs::remove_dir_all(&dir).ok();
    }
}
