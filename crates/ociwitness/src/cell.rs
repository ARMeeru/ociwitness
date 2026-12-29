//! Running one fixture on one runtime: build the bundle, create/start the
//! container, wait for the probe's results, classify each probe, delete.
//! `create` and `start` are separate calls so a refused config and a failed
//! start are told apart.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde_json::{json, Value};

use crate::fixture::{Fixture, ProbeKind};
use crate::runtime::{invoke, CallEnd, CallRecord, Runtime};
use crate::spec::{add_out_mount, OUT_MOUNT_DEST};

/// One cell's outcome. Exactly one of these (README "Outcomes").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Rejected,
    StartFailed,
    Denied,
    Allowed {
        errno: Option<(i32, String)>,
    },
    Error {
        errno: i32,
        name: String,
    },
    Timeout,
    /// The runtime itself was terminated by a signal (a crash, not an answer
    /// about the config).
    Killed {
        signal: i32,
    },
    Skipped {
        reason: String,
    },
}

/// Name for a signal number, falling back to `signal N`.
pub fn signal_name(signal: i32) -> String {
    let name = match signal {
        libc::SIGHUP => "SIGHUP",
        libc::SIGINT => "SIGINT",
        libc::SIGQUIT => "SIGQUIT",
        libc::SIGILL => "SIGILL",
        libc::SIGTRAP => "SIGTRAP",
        libc::SIGABRT => "SIGABRT",
        libc::SIGBUS => "SIGBUS",
        libc::SIGFPE => "SIGFPE",
        libc::SIGKILL => "SIGKILL",
        libc::SIGSEGV => "SIGSEGV",
        libc::SIGPIPE => "SIGPIPE",
        libc::SIGTERM => "SIGTERM",
        libc::SIGSYS => "SIGSYS",
        _ => return format!("signal {signal}"),
    };
    name.to_string()
}

impl Outcome {
    pub fn display(&self) -> String {
        match self {
            Outcome::Rejected => "rejected".into(),
            Outcome::StartFailed => "start-failed".into(),
            Outcome::Denied => "denied (EPERM)".into(),
            Outcome::Allowed { errno: None } => "allowed".into(),
            Outcome::Allowed {
                errno: Some((_, name)),
            } => format!("allowed ({name})"),
            Outcome::Error { name, .. } => format!("error ({name})"),
            Outcome::Timeout => "timeout".into(),
            Outcome::Killed { signal } => format!("killed ({})", signal_name(*signal)),
            Outcome::Skipped { reason } => format!("skipped: {reason}"),
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Outcome::Rejected => "rejected",
            Outcome::StartFailed => "start-failed",
            Outcome::Denied => "denied",
            Outcome::Allowed { .. } => "allowed",
            Outcome::Error { .. } => "error",
            Outcome::Timeout => "timeout",
            Outcome::Killed { .. } => "killed",
            Outcome::Skipped { .. } => "skipped",
        }
    }

    pub fn to_json(&self) -> Value {
        let mut m = serde_json::Map::new();
        m.insert("outcome".into(), json!(self.display()));
        m.insert("kind".into(), json!(self.kind()));
        match self {
            Outcome::Allowed {
                errno: Some((n, name)),
            } => {
                m.insert("errno".into(), json!(n));
                m.insert("errno_name".into(), json!(name));
            }
            Outcome::Error { errno, name } => {
                m.insert("errno".into(), json!(errno));
                m.insert("errno_name".into(), json!(name));
            }
            Outcome::Killed { signal } => {
                m.insert("signal".into(), json!(signal));
                m.insert("signal_name".into(), json!(signal_name(*signal)));
            }
            Outcome::Skipped { reason } => {
                m.insert("reason".into(), json!(reason));
            }
            _ => {}
        }
        Value::Object(m)
    }

    /// A measured cell (anything but skipped) counts for the differs marker.
    pub fn is_measured(&self) -> bool {
        !matches!(self, Outcome::Skipped { .. })
    }

    /// Canonical key for the differs marker: outcome kind plus errno number, so
    /// two different errnos never compare equal even if they render the same
    /// (e.g. two unmapped errnos both shown as `errno N`).
    pub fn diff_key(&self) -> (&'static str, Option<i32>) {
        match self {
            Outcome::Rejected => ("rejected", None),
            Outcome::StartFailed => ("start-failed", None),
            Outcome::Denied => ("denied", Some(libc::EPERM)),
            Outcome::Allowed { errno } => ("allowed", errno.as_ref().map(|(n, _)| *n)),
            Outcome::Error { errno, .. } => ("error", Some(*errno)),
            Outcome::Timeout => ("timeout", None),
            Outcome::Killed { signal } => ("killed", Some(*signal)),
            Outcome::Skipped { .. } => ("skipped", None),
        }
    }
}

/// One line the probe binary wrote.
#[derive(Debug, Clone, Default)]
pub struct ProbeLine {
    pub probe: usize,
    pub ok: bool,
    pub errno: Option<i32>,
    pub name: Option<String>,
    pub unlink_errno: Option<i32>,
    pub unlink_name: Option<String>,
}

/// Parse results.jsonl into probe lines and the closing `done` count.
pub fn parse_results(text: &str) -> (Vec<ProbeLine>, Option<usize>) {
    let mut lines = Vec::new();
    let mut done = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let v: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if let Some(d) = v.get("done").and_then(|d| d.as_u64()) {
            done = Some(d as usize);
            continue;
        }
        lines.push(ProbeLine {
            probe: v["probe"].as_u64().unwrap_or(0) as usize,
            ok: v["ok"].as_bool().unwrap_or(false),
            errno: v["errno"].as_i64().map(|n| n as i32),
            name: v["name"].as_str().map(|s| s.to_string()),
            unlink_errno: v["unlink_errno"].as_i64().map(|n| n as i32),
            unlink_name: v["unlink_name"].as_str().map(|s| s.to_string()),
        });
    }
    (lines, done)
}

/// Classify one probe result. The probe reports the raw syscall outcome; the
/// meaning lives here. The device cgroup's only answer is EPERM (denied). For
/// open, ENXIO/ENODEV come from the driver after the cgroup let the open
/// through, so they count as allowed with the errno shown. Anything else is
/// error. A successful syscall is allowed.
pub fn classify(kind: &ProbeKind, line: &ProbeLine) -> Outcome {
    if line.ok {
        return Outcome::Allowed { errno: None };
    }
    let errno = line.errno;
    let name = line
        .name
        .clone()
        .unwrap_or_else(|| format!("errno {}", errno.unwrap_or(0)));
    match errno {
        Some(libc::EPERM) => Outcome::Denied,
        Some(n)
            if matches!(kind, ProbeKind::Open { .. })
                && (n == libc::ENXIO || n == libc::ENODEV) =>
        {
            Outcome::Allowed {
                errno: Some((n, name)),
            }
        }
        Some(n) => Outcome::Error { errno: n, name },
        None => Outcome::Error {
            errno: 0,
            name: "unknown".into(),
        },
    }
}

/// Everything recorded for one fixture-on-one-runtime run.
#[derive(Debug, Clone)]
pub struct RunRecord {
    pub runtime: String,
    pub container_id: String,
    pub cgroups_path: String,
    pub config_sha256: String,
    pub artifact_dir: String,
    pub calls: Vec<CallRecord>,
    pub outcomes: Vec<Outcome>,
    pub probe_lines: Vec<ProbeLine>,
    pub covered: Vec<bool>,
    /// Column-level skip (probe self-test failed); outcomes empty when set.
    pub skip: Option<String>,
}

/// The per-fixture bundle, shared across runtimes (runs are sequential), so
/// config.json is byte-identical across runtimes except linux.cgroupsPath.
pub struct Bundle {
    pub dir: PathBuf,
    /// Bind-mount source for /ociwitness/out, cleared before each run.
    pub out_source: PathBuf,
    /// Config template with the out mount already appended.
    pub config: Value,
}

/// Write probes.json content for the probe binary.
pub fn probes_json(fixture: &Fixture, labels: &[String]) -> Value {
    let arr: Vec<Value> = fixture
        .probes
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let mut m = serde_json::Map::new();
            m.insert("probe".into(), json!(i));
            m.insert("label".into(), json!(labels[i]));
            match &p.kind {
                ProbeKind::Mknod {
                    devtype,
                    major,
                    minor,
                } => {
                    m.insert("kind".into(), json!("mknod"));
                    m.insert("devtype".into(), json!(devtype.to_string()));
                    m.insert("major".into(), json!(major));
                    m.insert("minor".into(), json!(minor));
                }
                ProbeKind::Open { path, access } => {
                    m.insert("kind".into(), json!("open"));
                    m.insert("path".into(), json!(path));
                    m.insert("access".into(), json!(access));
                }
            }
            Value::Object(m)
        })
        .collect();
    Value::Array(arr)
}

/// Build the rootfs: only the probe binary, probes.json, and the mount points
/// the config needs. The tool creates mount-point directories itself so a
/// runtime that does not create missing ones is not blamed as start-failed.
pub fn prepare_bundle(
    workdir: &Path,
    fixture: &Fixture,
    mut config: Value,
    labels: &[String],
    probe_bin: &Path,
) -> Result<Bundle> {
    let dir = workdir.join("bundles").join(&fixture.id);
    let rootfs = dir.join("rootfs");
    let out_source = workdir.join("out").join(&fixture.id);
    std::fs::create_dir_all(&rootfs).context("create rootfs")?;
    std::fs::create_dir_all(&out_source).context("create out source")?;

    add_out_mount(&mut config, &out_source.to_string_lossy());

    // Mount-point directories from the final config (includes the out mount).
    if let Some(Value::Array(mounts)) = config.get("mounts") {
        for m in mounts {
            if let Some(dest) = m["destination"].as_str() {
                let rel = dest.trim_start_matches('/');
                if !rel.is_empty() {
                    std::fs::create_dir_all(rootfs.join(rel))
                        .with_context(|| format!("create mount point {dest}"))?;
                }
            }
        }
    }
    // Probe binary and its input.
    let probe_dir = rootfs.join("ociwitness");
    std::fs::create_dir_all(&probe_dir).context("create /ociwitness")?;
    std::fs::create_dir_all(rootfs.join(OUT_MOUNT_DEST.trim_start_matches('/')))
        .context("create out mount point")?;
    let dest_probe = probe_dir.join("probe");
    std::fs::copy(probe_bin, &dest_probe).context("copy probe binary")?;
    set_executable(&dest_probe)?;
    std::fs::write(
        probe_dir.join("probes.json"),
        serde_json::to_vec_pretty(&probes_json(fixture, labels))?,
    )
    .context("write probes.json")?;

    Ok(Bundle {
        dir,
        out_source,
        config,
    })
}

fn set_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path)?.permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(path, perms)?;
    Ok(())
}

/// Per-cell placement and marking, grouped to keep run_cell's signature small.
pub struct CellTarget<'a> {
    pub container_id: &'a str,
    pub cgroups_path: &'a str,
    pub artifact_dir: &'a Path,
    pub covered: Vec<bool>,
}

/// Run one fixture on one runtime. Always attempts delete --force.
pub fn run_cell(
    rt: &Runtime,
    bundle: &Bundle,
    fixture: &Fixture,
    target: CellTarget<'_>,
    timeout: Duration,
    interrupt: &AtomicBool,
) -> Result<RunRecord> {
    let CellTarget {
        container_id,
        cgroups_path,
        artifact_dir,
        covered,
    } = target;
    std::fs::create_dir_all(artifact_dir).context("create artifact dir")?;
    let mut calls = Vec::new();

    // Per-cell config: only cgroupsPath differs from the shared template.
    let mut config = bundle.config.clone();
    config["linux"]["cgroupsPath"] = json!(cgroups_path);
    let config_bytes = serde_json::to_vec_pretty(&config)?;
    let config_sha256 = {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(&config_bytes))
    };
    std::fs::write(bundle.dir.join("config.json"), &config_bytes).context("write config.json")?;
    std::fs::write(artifact_dir.join("config.json"), &config_bytes).context("copy config.json")?;

    // Clear the shared out source so a previous run's results cannot leak in.
    if bundle.out_source.exists() {
        std::fs::remove_dir_all(&bundle.out_source).context("clear out source")?;
    }
    std::fs::create_dir_all(&bundle.out_source).context("recreate out source")?;

    let mut outcomes = vec![Outcome::StartFailed; fixture.probes.len()];
    let mut probe_lines = Vec::new();

    let call = |stem: &str, args: &[&str], calls: &mut Vec<CallRecord>| -> Result<CallRecord> {
        let prefix = artifact_dir.join(stem);
        let rec = invoke(
            &rt.path,
            Some(&rt.state_dir),
            args,
            &prefix,
            timeout,
            interrupt,
        )?;
        // Record artifact-relative output paths.
        let rec = CallRecord {
            stdout: format!("{stem}.stdout"),
            stderr: format!("{stem}.stderr"),
            ..rec
        };
        calls.push(rec.clone());
        Ok(rec)
    };

    let id = container_id;
    let bundle_arg = bundle.dir.to_string_lossy().into_owned();

    // create
    let create = call(
        "create",
        &["create", "--bundle", &bundle_arg, id],
        &mut calls,
    )?;
    let n = fixture.probes.len();
    // Every way a call can end is mapped. Only a non-zero exit from `create`
    // is the runtime refusing the config.
    match create.end() {
        CallEnd::Timeout => outcomes = vec![Outcome::Timeout; n],
        CallEnd::Signal(signal) => outcomes = vec![Outcome::Killed { signal }; n],
        CallEnd::Exit(_) => outcomes = vec![Outcome::Rejected; n],
        CallEnd::Success => {
            // start
            let start = call("start", &["start", id], &mut calls)?;
            match start.end() {
                CallEnd::Timeout => outcomes = vec![Outcome::Timeout; n],
                CallEnd::Signal(signal) => outcomes = vec![Outcome::Killed { signal }; n],
                CallEnd::Exit(_) => outcomes = vec![Outcome::StartFailed; n],
                CallEnd::Success => {
                    // Wait for the closing done line, polling `state` so an early probe
                    // death is reported at once instead of after the full timeout.
                    // Without a done line the cell is `no_done`: timeout unless a
                    // `state` call ended the wait first.
                    let results_path = bundle.out_source.join("results.jsonl");
                    let deadline = Instant::now() + timeout;
                    let mut completed = None;
                    let mut no_done = Outcome::Timeout;
                    let mut poll = 0;
                    let mut next_state = Instant::now() + Duration::from_millis(150);
                    let read_done = || {
                        let text = std::fs::read_to_string(&results_path).ok()?;
                        let (lines, done) = parse_results(&text);
                        done.map(|d| (lines, d))
                    };
                    while Instant::now() < deadline {
                        if interrupt.load(Ordering::SeqCst) {
                            return Err(crate::runtime::Interrupted.into());
                        }
                        if let Some(c) = read_done() {
                            completed = Some(c);
                            break;
                        }
                        if Instant::now() >= next_state {
                            next_state = Instant::now() + Duration::from_millis(150);
                            poll += 1;
                            let st = call(&format!("state-{poll}"), &["state", id], &mut calls)?;
                            let status = std::fs::read_to_string(artifact_dir.join(&st.stdout))
                                .ok()
                                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                                .and_then(|v| v["status"].as_str().map(|s| s.to_string()));
                            // Each ending re-reads the results first: the probe may have
                            // written its done line and exited after the read above.
                            let ended = match st.end() {
                                CallEnd::Success if status.as_deref() != Some("stopped") => None,
                                // Stopped without a done line, or the runtime no longer
                                // knows the container: the probe died early.
                                CallEnd::Success | CallEnd::Exit(_) => Some(Outcome::StartFailed),
                                CallEnd::Signal(signal) => Some(Outcome::Killed { signal }),
                                CallEnd::Timeout => Some(Outcome::Timeout),
                            };
                            if let Some(outcome) = ended {
                                completed = read_done();
                                no_done = outcome;
                                break;
                            }
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    match completed {
                        Some((lines, done))
                            if done == fixture.probes.len() && lines.len() == done =>
                        {
                            probe_lines = lines.clone();
                            outcomes = fixture
                                .probes
                                .iter()
                                .enumerate()
                                .map(|(i, p)| {
                                    lines
                                        .iter()
                                        .find(|l| l.probe == i)
                                        .map(|l| classify(&p.kind, l))
                                        .unwrap_or(Outcome::StartFailed)
                                })
                                .collect();
                        }
                        Some(_) => {
                            outcomes = vec![Outcome::StartFailed; fixture.probes.len()];
                        }
                        None => outcomes = vec![no_done; n],
                    }
                    // Copy results.jsonl if present.
                    if results_path.exists() {
                        std::fs::copy(&results_path, artifact_dir.join("results.jsonl")).ok();
                    }
                }
            }
        }
    }

    // delete --force, always.
    let _ = call("delete", &["delete", "--force", id], &mut calls);

    Ok(RunRecord {
        runtime: rt.name.clone(),
        container_id: container_id.to_string(),
        cgroups_path: cgroups_path.to_string(),
        config_sha256,
        artifact_dir: artifact_dir.to_string_lossy().into_owned(),
        calls,
        outcomes,
        probe_lines,
        covered,
        skip: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(ok: bool, errno: Option<i32>, name: Option<&str>) -> ProbeLine {
        ProbeLine {
            probe: 0,
            ok,
            errno,
            name: name.map(|s| s.into()),
            ..Default::default()
        }
    }

    #[test]
    fn parse_results_with_done() {
        let text = "{\"probe\":0,\"label\":\"mknod b 8:0\",\"ok\":false,\"errno\":1,\"name\":\"EPERM\"}\n{\"probe\":1,\"label\":\"mknod b 8:1\",\"ok\":true}\n{\"done\":2}\n";
        let (lines, done) = parse_results(text);
        assert_eq!(done, Some(2));
        assert_eq!(lines.len(), 2);
        assert!(!lines[0].ok);
        assert_eq!(lines[0].errno, Some(1));
        assert!(lines[1].ok);
    }

    #[test]
    fn parse_results_without_done() {
        let text = "{\"probe\":0,\"ok\":true}\n";
        let (lines, done) = parse_results(text);
        assert_eq!(done, None);
        assert_eq!(lines.len(), 1);
    }

    #[test]
    fn parse_results_unlink_errno() {
        let text = "{\"probe\":0,\"ok\":true,\"unlink_errno\":13,\"unlink_name\":\"EACCES\"}\n{\"done\":1}\n";
        let (lines, _) = parse_results(text);
        assert!(lines[0].ok);
        assert_eq!(lines[0].unlink_errno, Some(13));
    }

    #[test]
    fn parse_results_ignores_garbage() {
        let text = "not json\n{\"probe\":0,\"ok\":true}\n{\"done\":1}\n";
        let (lines, done) = parse_results(text);
        assert_eq!(done, Some(1));
        assert_eq!(lines.len(), 1);
    }

    #[test]
    fn classify_mknod() {
        let k = ProbeKind::Mknod {
            devtype: 'b',
            major: 8,
            minor: 0,
        };
        assert_eq!(
            classify(&k, &line(true, None, None)),
            Outcome::Allowed { errno: None }
        );
        assert_eq!(
            classify(&k, &line(false, Some(1), Some("EPERM"))),
            Outcome::Denied
        );
        assert_eq!(
            classify(&k, &line(false, Some(13), Some("EACCES"))),
            Outcome::Error {
                errno: 13,
                name: "EACCES".into()
            }
        );
    }

    #[test]
    fn classify_open_enxio_enodev_allowed() {
        let k = ProbeKind::Open {
            path: "/dev/fuse".into(),
            access: "r".into(),
        };
        assert_eq!(
            classify(&k, &line(true, None, None)),
            Outcome::Allowed { errno: None }
        );
        assert_eq!(
            classify(&k, &line(false, Some(6), Some("ENXIO"))),
            Outcome::Allowed {
                errno: Some((6, "ENXIO".into()))
            }
        );
        assert_eq!(
            classify(&k, &line(false, Some(19), Some("ENODEV"))),
            Outcome::Allowed {
                errno: Some((19, "ENODEV".into()))
            }
        );
        assert_eq!(
            classify(&k, &line(false, Some(1), Some("EPERM"))),
            Outcome::Denied
        );
        assert_eq!(
            classify(&k, &line(false, Some(2), Some("ENOENT"))),
            Outcome::Error {
                errno: 2,
                name: "ENOENT".into()
            }
        );
    }

    #[test]
    fn classify_other_errnos_are_error_not_denied() {
        let open = ProbeKind::Open {
            path: "/dev/x".into(),
            access: "r".into(),
        };
        let mknod = ProbeKind::Mknod {
            devtype: 'c',
            major: 1,
            minor: 3,
        };
        // EIO and EACCES are error, never denied (only EPERM is denied).
        for k in [&open, &mknod] {
            assert_eq!(
                classify(k, &line(false, Some(5), Some("EIO"))),
                Outcome::Error {
                    errno: 5,
                    name: "EIO".into()
                }
            );
            assert_eq!(
                classify(k, &line(false, Some(13), Some("EACCES"))),
                Outcome::Error {
                    errno: 13,
                    name: "EACCES".into()
                }
            );
        }
        // ENXIO/ENODEV are allowed only for open, not mknod.
        assert_eq!(
            classify(&mknod, &line(false, Some(6), Some("ENXIO"))),
            Outcome::Error {
                errno: 6,
                name: "ENXIO".into()
            }
        );
        assert_eq!(
            classify(&mknod, &line(false, Some(19), Some("ENODEV"))),
            Outcome::Error {
                errno: 19,
                name: "ENODEV".into()
            }
        );
    }

    #[test]
    fn outcome_display() {
        assert_eq!(Outcome::Denied.display(), "denied (EPERM)");
        assert_eq!(Outcome::Allowed { errno: None }.display(), "allowed");
        assert_eq!(
            Outcome::Allowed {
                errno: Some((6, "ENXIO".into()))
            }
            .display(),
            "allowed (ENXIO)"
        );
        assert_eq!(
            Outcome::Error {
                errno: 13,
                name: "EACCES".into()
            }
            .display(),
            "error (EACCES)"
        );
        assert_eq!(
            Outcome::Skipped {
                reason: "needs cgroup v2".into()
            }
            .display(),
            "skipped: needs cgroup v2"
        );
        assert!(Outcome::Denied.is_measured());
        assert!(!Outcome::Skipped { reason: "x".into() }.is_measured());
    }

    #[test]
    fn probes_json_shape() {
        let f = crate::fixture::parse_fixture(
            "x",
            "title = \"t\"\n[[probe]]\nmknod = \"b 8:0\"\n[[probe]]\nopen = \"/dev/null\"\naccess = \"w\"\n",
        )
        .unwrap();
        let labels = vec![
            "mknod b 8:0".to_string(),
            "open w /dev/null (c 1:3)".to_string(),
        ];
        let j = probes_json(&f, &labels);
        assert_eq!(j[0]["kind"], json!("mknod"));
        assert_eq!(j[0]["devtype"], json!("b"));
        assert_eq!(j[0]["major"], json!(8));
        assert_eq!(j[1]["kind"], json!("open"));
        assert_eq!(j[1]["access"], json!("w"));
        assert_eq!(j[1]["label"], json!("open w /dev/null (c 1:3)"));
    }

    // --- run_cell integration tests with a fake runtime (no root) ---

    struct CellSetup {
        base: PathBuf,
        rt: Runtime,
        bundle: Bundle,
        fixture: Fixture,
        artifact_dir: PathBuf,
        state_dir: PathBuf,
    }

    fn setup_cell(tag: &str, results: Option<&str>) -> CellSetup {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!("ow-cell-{tag}-{nanos}"));
        let workdir = base.join("work");
        std::fs::create_dir_all(&workdir).unwrap();
        let fixture = crate::fixture::parse_fixture(
            "x",
            "title = \"t\"\n[[probe]]\nmknod = \"b 8:0\"\n[[probe]]\nmknod = \"b 8:1\"\n",
        )
        .unwrap();
        let labels: Vec<String> = fixture.probes.iter().map(|p| p.label(&[])).collect();
        let rootfs = workdir.join("bundles").join("x").join("rootfs");
        let template = crate::spec::build_template(&fixture, &rootfs.to_string_lossy()).unwrap();
        let bundle = prepare_bundle(
            &workdir,
            &fixture,
            template,
            &labels,
            Path::new("/bin/true"),
        )
        .unwrap();
        let rt_path = crate::testutil::fake_runtime();
        let state_dir = workdir.join("state").join("fake");
        std::fs::create_dir_all(&state_dir).unwrap();
        if let Some(r) = results {
            crate::testutil::set_results(&state_dir, r);
        }
        let rt = Runtime {
            name: "fake".into(),
            path: rt_path,
            version: "fake runtime 1.0".into(),
            sha256: "x".into(),
            state_dir: state_dir.clone(),
        };
        let artifact_dir = base.join("out").join("runs").join("x").join("fake");
        CellSetup {
            base,
            rt,
            bundle,
            fixture,
            artifact_dir,
            state_dir,
        }
    }

    fn run(cf: &CellSetup, timeout: Duration) -> RunRecord {
        let target = CellTarget {
            container_id: "c1",
            cgroups_path: "/ow/c1",
            artifact_dir: &cf.artifact_dir,
            covered: vec![false, false],
        };
        run_cell(
            &cf.rt,
            &cf.bundle,
            &cf.fixture,
            target,
            timeout,
            &AtomicBool::new(false),
        )
        .unwrap()
    }

    #[test]
    fn run_cell_classifies_probe_results() {
        let cf = setup_cell("ok", Some("{\"probe\":0,\"ok\":false,\"errno\":1,\"name\":\"EPERM\"}\n{\"probe\":1,\"ok\":true}\n{\"done\":2}\n"));
        let rec = run(&cf, Duration::from_secs(5));
        assert_eq!(
            rec.outcomes,
            vec![Outcome::Denied, Outcome::Allowed { errno: None }]
        );
        assert_eq!(rec.probe_lines.len(), 2);
        std::fs::remove_dir_all(&cf.base).ok();
    }

    #[test]
    fn run_cell_create_rejected() {
        let cf = setup_cell("rej", None);
        crate::testutil::touch(&cf.state_dir, "create-fail");
        let rec = run(&cf, Duration::from_secs(5));
        assert_eq!(rec.outcomes, vec![Outcome::Rejected, Outcome::Rejected]);
        std::fs::remove_dir_all(&cf.base).ok();
    }

    #[test]
    fn run_cell_start_failed() {
        let cf = setup_cell("sf", None);
        crate::testutil::touch(&cf.state_dir, "start-fail");
        let rec = run(&cf, Duration::from_secs(5));
        assert_eq!(
            rec.outcomes,
            vec![Outcome::StartFailed, Outcome::StartFailed]
        );
        std::fs::remove_dir_all(&cf.base).ok();
    }

    #[test]
    fn run_cell_early_death_is_start_failed_not_timeout() {
        // No results written; state reports stopped -> start-failed promptly.
        let cf = setup_cell("dead", None);
        let start = Instant::now();
        let rec = run(&cf, Duration::from_secs(5));
        assert_eq!(
            rec.outcomes,
            vec![Outcome::StartFailed, Outcome::StartFailed]
        );
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "should not wait the full timeout"
        );
        std::fs::remove_dir_all(&cf.base).ok();
    }

    #[test]
    fn state_polls_keep_their_own_output() {
        let cf = setup_cell("polls", None);
        crate::testutil::touch(&cf.state_dir, "state-running-then-stopped");
        let rec = run(&cf, Duration::from_secs(5));
        let output = |name: &str| std::fs::read_to_string(cf.artifact_dir.join(name)).unwrap();
        let polls: Vec<_> = rec
            .calls
            .iter()
            .filter(|call| call.kind == "state")
            .map(|call| (output(&call.stdout), output(&call.stderr)))
            .collect();
        std::fs::remove_dir_all(&cf.base).unwrap();

        assert_eq!(polls.len(), 2);
        assert_eq!(polls[0].0, "{\"status\":\"running\"}\n");
        assert_eq!(polls[0].1, "first poll\n");
        assert_eq!(polls[1].0, "{\"status\":\"stopped\"}\n");
        assert_eq!(polls[1].1, "second poll\n");
        assert_eq!(rec.outcomes, [Outcome::StartFailed, Outcome::StartFailed]);
    }

    #[test]
    fn run_cell_hang_is_timeout() {
        // No results; state reports running -> timeout.
        let cf = setup_cell("hang", None);
        crate::testutil::write_file(&cf.state_dir, "state-status", "{\"status\":\"running\"}");
        let rec = run(&cf, Duration::from_millis(400));
        assert_eq!(rec.outcomes, vec![Outcome::Timeout, Outcome::Timeout]);
        std::fs::remove_dir_all(&cf.base).ok();
    }

    fn killed() -> Outcome {
        Outcome::Killed {
            signal: libc::SIGKILL,
        }
    }

    #[test]
    fn run_cell_runtime_killed_during_create_is_killed_not_rejected() {
        let cf = setup_cell("createkill", None);
        crate::testutil::touch(&cf.state_dir, "create-kill");
        let rec = run(&cf, Duration::from_secs(5));
        assert_eq!(rec.outcomes, vec![killed(), killed()]);
        std::fs::remove_dir_all(&cf.base).ok();
    }

    #[test]
    fn run_cell_runtime_killed_during_start_is_killed_not_start_failed() {
        let cf = setup_cell("startkill", None);
        crate::testutil::touch(&cf.state_dir, "start-kill");
        let rec = run(&cf, Duration::from_secs(5));
        assert_eq!(rec.outcomes, vec![killed(), killed()]);
        std::fs::remove_dir_all(&cf.base).ok();
    }

    #[test]
    fn run_cell_runtime_killed_during_state_is_killed() {
        // No results yet and the runtime dies on `state`.
        let cf = setup_cell("statekill", None);
        crate::testutil::touch(&cf.state_dir, "state-kill");
        let rec = run(&cf, Duration::from_secs(5));
        assert_eq!(rec.outcomes, vec![killed(), killed()]);
        std::fs::remove_dir_all(&cf.base).ok();
    }

    #[test]
    fn killed_outcome_shape() {
        assert_eq!(killed().display(), "killed (SIGKILL)");
        assert_eq!(killed().kind(), "killed");
        assert_eq!(
            Outcome::Killed { signal: 64 }.display(),
            "killed (signal 64)"
        );
        // Different signals are different answers.
        assert_ne!(
            killed().diff_key(),
            Outcome::Killed {
                signal: libc::SIGSEGV
            }
            .diff_key()
        );
        assert_eq!(killed().to_json()["signal"], json!(libc::SIGKILL));
    }

    #[test]
    fn run_cell_state_call_timing_out_is_timeout() {
        // The runtime hangs on `state`: that is a timeout, not a start failure.
        let cf = setup_cell("statehang", None);
        crate::testutil::touch(&cf.state_dir, "state-hang");
        let rec = run(&cf, Duration::from_millis(400));
        assert_eq!(rec.outcomes, vec![Outcome::Timeout, Outcome::Timeout]);
        std::fs::remove_dir_all(&cf.base).ok();
    }

    #[test]
    fn run_cell_state_failure_is_start_failed_not_timeout() {
        // No results and `state` itself fails: start-failed, without waiting.
        let cf = setup_cell("statefail", None);
        crate::testutil::touch(&cf.state_dir, "state-fail");
        let rec = run(&cf, Duration::from_secs(5));
        assert_eq!(
            rec.outcomes,
            vec![Outcome::StartFailed, Outcome::StartFailed]
        );
        std::fs::remove_dir_all(&cf.base).ok();
    }

    #[test]
    fn run_cell_probe_finishing_just_before_state_is_measured() {
        // The probe writes its done line and exits between the results read and
        // the state call, so state says stopped. The results must still count.
        let cf = setup_cell("race", None);
        crate::testutil::write_file(
            &cf.state_dir,
            "results-on-state.jsonl",
            "{\"probe\":0,\"ok\":false,\"errno\":1,\"name\":\"EPERM\"}\n{\"probe\":1,\"ok\":true}\n{\"done\":2}\n",
        );
        let rec = run(&cf, Duration::from_secs(5));
        assert_eq!(
            rec.outcomes,
            vec![Outcome::Denied, Outcome::Allowed { errno: None }]
        );
        std::fs::remove_dir_all(&cf.base).ok();
    }

    #[test]
    fn run_cell_done_count_mismatch_is_start_failed() {
        let cf = setup_cell("partial", Some("{\"probe\":0,\"ok\":true}\n{\"done\":1}\n"));
        let rec = run(&cf, Duration::from_secs(5));
        assert_eq!(
            rec.outcomes,
            vec![Outcome::StartFailed, Outcome::StartFailed]
        );
        std::fs::remove_dir_all(&cf.base).ok();
    }
}
