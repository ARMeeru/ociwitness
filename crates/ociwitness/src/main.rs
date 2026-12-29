//! ociwitness: run the same OCI bundle on several container runtimes and report
//! where they behave differently. It does not decide which runtime is right.

mod cell;
mod cleanup;
mod coverage;
mod fixture;
mod host;
mod report;
mod runtime;
mod spec;
#[cfg(test)]
mod testutil;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use serde_json::json;

use cell::{Outcome, RunRecord};
use cleanup::CleanupState;
use fixture::{CgroupReq, Fixture};
use report::{FixtureReport, FixtureStop, ProbeInfo, ReportData, RuntimeReport, SelfTestInfo};
use runtime::Runtime;

#[derive(Parser)]
#[command(name = "ociwitness", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run fixtures on each runtime and write a report.
    Run(RunArgs),
}

#[derive(clap::Args)]
struct RunArgs {
    /// Directory of fixture .toml files.
    fixtures_dir: PathBuf,
    /// Runtime as name=path (repeatable), e.g. --runtime runc=/usr/bin/runc.
    #[arg(long = "runtime", required = true)]
    runtimes: Vec<String>,
    /// Output directory for report.md, results.json and per-run artifacts.
    #[arg(long)]
    out: PathBuf,
    /// Probe binary path (default: ociwitness-probe next to this executable).
    #[arg(long)]
    probe: Option<PathBuf>,
    /// Per-call and probe-wait timeout in seconds.
    #[arg(long, default_value_t = 30)]
    timeout: u64,
}

/// Parse `name=path` into (name, path).
fn parse_runtime_arg(s: &str) -> Result<(String, PathBuf)> {
    let (name, path) = s
        .split_once('=')
        .with_context(|| format!("--runtime expects name=path, got `{s}`"))?;
    if name.is_empty() || path.is_empty() {
        bail!("--runtime expects name=path, got `{s}`");
    }
    Ok((name.to_string(), PathBuf::from(path)))
}

/// Names (fixture ids and runtime names) must be safe path/ID components: no
/// separators, no `..`, no spaces. runc also rejects container IDs outside
/// [\w+.-], so an unsafe name would fabricate a `rejected` measurement.
fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '+' | '-'))
        && !s.contains("..")
}

fn now_nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}

fn unix_now() -> String {
    format!("{}", now_nanos() / 1_000_000_000)
}

fn run_id() -> String {
    format!("{}-{}", now_nanos(), std::process::id())
}

/// The ELF interpreter (dynamic loader) a binary asks for, or None for a static
/// binary. Errors when the file is not a complete ELF image.
fn elf_interpreter(b: &[u8]) -> Result<Option<String>> {
    let bad = || anyhow::anyhow!("not a complete ELF executable");
    if b.len() < 0x34 || &b[..4] != b"\x7fELF" {
        return Err(bad());
    }
    let le = match b[5] {
        1 => true,
        2 => false,
        _ => return Err(bad()),
    };
    let get = |off: usize, n: usize| -> Result<u64> {
        let s = b.get(off..off + n).ok_or_else(bad)?;
        let mut v = 0u64;
        for i in 0..n {
            let byte = if le { s[n - 1 - i] } else { s[i] };
            v = (v << 8) | u64::from(byte);
        }
        Ok(v)
    };
    // (phoff, phentsize, phnum) and, per header, (p_offset, p_filesz) offsets.
    let (phoff, phentsize, phnum, off_at, size_at, word) = match b[4] {
        1 => (get(0x1c, 4)?, get(0x2a, 2)?, get(0x2c, 2)?, 4, 0x10, 4),
        2 => (get(0x20, 8)?, get(0x36, 2)?, get(0x38, 2)?, 8, 0x20, 8),
        _ => return Err(bad()),
    };
    for i in 0..phnum {
        let h = (phoff + i * phentsize) as usize;
        if get(h, 4)? == 3 {
            // PT_INTERP
            let off = get(h + off_at, word)? as usize;
            let len = get(h + size_at, word)? as usize;
            let s = b.get(off..off + len).ok_or_else(bad)?;
            let s = s.split(|c| *c == 0).next().unwrap_or(&[]);
            return Ok(Some(String::from_utf8_lossy(s).into_owned()));
        }
    }
    Ok(None)
}

/// The probe runs in a rootfs that holds nothing else, so it must be static. A
/// normal `cargo build` produces a dynamic one, whose every self-test would fail.
fn check_probe_static(probe: &Path) -> Result<()> {
    let bytes = std::fs::read(probe).with_context(|| format!("read {}", probe.display()))?;
    match elf_interpreter(&bytes).with_context(|| format!("probe {}", probe.display()))? {
        None => Ok(()),
        Some(loader) => bail!(
            "probe {} is dynamically linked (needs {loader}), but the container holds only the probe. \
             Build it static with `cargo build --release -p ociwitness-probe --target \"$(uname -m)-unknown-linux-musl\"` \
             and pass --probe target/<arch>-unknown-linux-musl/release/ociwitness-probe",
            probe.display()
        ),
    }
}

/// Locate the probe binary: explicit --probe, else next to this executable.
/// Either way it must be static.
fn find_probe(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        // Resolve once: a bare name run later would be searched for in PATH.
        let p = std::fs::canonicalize(p)
            .with_context(|| format!("probe binary not found: {}", p.display()))?;
        check_probe_static(&p)?;
        return Ok(p);
    }
    let exe = std::env::current_exe().context("current_exe")?;
    let sibling = exe.with_file_name("ociwitness-probe");
    if sibling.exists() {
        check_probe_static(&sibling)?;
        return Ok(sibling);
    }
    bail!(
        "probe binary not found next to {} (use --probe)",
        exe.display()
    );
}

/// Requirement check against the host. Returns a skip reason when unmet.
fn requirement_skip(
    req: &fixture::Requires,
    cgroup: host::CgroupVersion,
    majors: &BTreeSet<u32>,
) -> Option<String> {
    let mut reasons = Vec::new();
    match req.cgroup.unwrap_or(CgroupReq::Any) {
        CgroupReq::V2 if cgroup != host::CgroupVersion::V2 => {
            reasons.push("needs cgroup v2".to_string())
        }
        CgroupReq::V1 if cgroup != host::CgroupVersion::V1 => {
            reasons.push("needs cgroup v1".to_string())
        }
        _ => {}
    }
    for m in &req.free_char_majors {
        if majors.contains(m) {
            reasons.push(format!("char major {m} in use"));
        }
    }
    if reasons.is_empty() {
        None
    } else {
        Some(reasons.join("; "))
    }
}

/// Build the synthetic self-test fixture for a free char major.
fn self_test_fixture(id: &str, major: u32, allow: bool) -> Result<Fixture> {
    let verb = if allow { "true" } else { "false" };
    let text = format!(
        "title = \"probe self-test ({id})\"\n\
         [spec.linux]\n\
         devices = [{{ path = \"/dev/ociwitness-selftest\", type = \"c\", major = {major}, minor = 0, fileMode = 0o666 }}]\n\
         [spec.linux.resources]\n\
         devices = [{{ allow = {verb}, access = \"rwm\" }}]\n\
         [[probe]]\n\
         open = \"/dev/ociwitness-selftest\"\n"
    );
    fixture::parse_fixture(id, &text)
}

/// Rules and labels rendered from the parsed patch, for skipped/invalid
/// fixtures (so they do not show `rules: (none)` or lose device numbers).
fn fixture_meta(f: &Fixture) -> (Vec<String>, Vec<String>) {
    let patch_json =
        spec::toml_to_json(&toml::Value::Table(f.patch.clone())).unwrap_or_else(|_| json!({}));
    let rules = spec::render_rules(&patch_json);
    let declared = spec::declared_devices(&patch_json);
    let labels = f.probes.iter().map(|p| p.label(&declared)).collect();
    (rules, labels)
}

struct Ctx {
    workdir: PathBuf,
    run_id: String,
    out_dir: PathBuf,
    probe_bin: PathBuf,
    timeout: Duration,
    interrupt: Arc<AtomicBool>,
    cleanup: CleanupState,
}

impl Ctx {
    /// Container ID and cgroup leaf built from indices, so fixture/runtime names
    /// cannot collide or inject path components.
    fn container_id(&self, fi: usize, ri: usize) -> String {
        format!("ow-f{fi}-r{ri}")
    }
    fn cgroups_path(&self, container_id: &str) -> String {
        format!("/ociwitness-{}/{}", self.run_id, container_id)
    }
    fn artifact_dir(&self, fixture_id: &str, rt_name: &str) -> PathBuf {
        self.out_dir.join("runs").join(fixture_id).join(rt_name)
    }
}

/// Prepare a fixture's bundle and labels, or return the error.
fn prepare_fixture(ctx: &Ctx, f: &Fixture) -> Result<(cell::Bundle, Vec<String>, Vec<String>)> {
    let rootfs = ctx.workdir.join("bundles").join(&f.id).join("rootfs");
    let template = spec::build_template(f, &rootfs.to_string_lossy())?;
    spec::validate(f, &template)?;
    let declared = spec::declared_devices(&template);
    let labels: Vec<String> = f.probes.iter().map(|p| p.label(&declared)).collect();
    let rules = spec::render_rules(&template);
    let bundle = cell::prepare_bundle(&ctx.workdir, f, template, &labels, &ctx.probe_bin)?;
    Ok((bundle, labels, rules))
}

/// Run one prepared fixture on one runtime, recording the container for cleanup.
fn run_one(
    ctx: &mut Ctx,
    rt: &Runtime,
    f: &Fixture,
    bundle: &cell::Bundle,
    fi: usize,
    ri: usize,
    covered: Vec<bool>,
) -> Result<RunRecord> {
    let id = ctx.container_id(fi, ri);
    let cgroups = ctx.cgroups_path(&id);
    ctx.cleanup
        .containers
        .push((rt.path.clone(), rt.state_dir.clone(), id.clone()));
    let artifact_dir = ctx.artifact_dir(&f.id, &rt.name);
    let target = cell::CellTarget {
        container_id: &id,
        cgroups_path: &cgroups,
        artifact_dir: &artifact_dir,
        covered,
    };
    cell::run_cell(rt, bundle, f, target, ctx.timeout, &ctx.interrupt)
}

/// The probe self-test on one runtime: open a node on a free char major, first
/// under allow-all then deny-all. Must give allowed then denied.
fn self_test(ctx: &mut Ctx, rt: &Runtime, ri: usize, major: u32) -> Result<SelfTestInfo> {
    let mut results = Vec::new();
    for (si, (id, allow)) in [("self-test-allow", true), ("self-test-deny", false)]
        .iter()
        .enumerate()
    {
        let f = self_test_fixture(id, major, *allow)?;
        let (bundle, _labels, _rules) = prepare_fixture(ctx, &f)?;
        // Self-test containers use a distinct ID namespace (st) from fixtures.
        let cid = format!("ow-st{si}-r{ri}");
        let cgroups = ctx.cgroups_path(&cid);
        ctx.cleanup
            .containers
            .push((rt.path.clone(), rt.state_dir.clone(), cid.clone()));
        let artifact_dir = ctx.artifact_dir(id, &rt.name);
        let target = cell::CellTarget {
            container_id: &cid,
            cgroups_path: &cgroups,
            artifact_dir: &artifact_dir,
            covered: vec![false],
        };
        let rec = cell::run_cell(rt, &bundle, &f, target, ctx.timeout, &ctx.interrupt)?;
        results.push(
            rec.outcomes
                .into_iter()
                .next()
                .unwrap_or(Outcome::StartFailed),
        );
    }
    let allow = results.remove(0);
    let deny = results.remove(0);
    let passed = self_test_passed(&allow, &deny);
    Ok(SelfTestInfo {
        passed,
        free_major: major,
        allow,
        deny,
    })
}

/// Push a finished run. On an error during the run, hand the error back so the
/// caller keeps the runs that already finished this fixture, records why it
/// stopped, and only then returns the error.
fn keep_run<T>(runs: &mut Vec<T>, result: Result<T>) -> Option<anyhow::Error> {
    match result {
        Ok(run) => {
            runs.push(run);
            None
        }
        Err(e) => Some(e),
    }
}

/// The self-test passes only when the allow-all leg is allowed AND the
/// deny-all leg is denied (EPERM).
fn self_test_passed(allow: &Outcome, deny: &Outcome) -> bool {
    matches!(allow, Outcome::Allowed { .. }) && matches!(deny, Outcome::Denied)
}

fn skipped_fixture(f: &Fixture, reason: String) -> FixtureReport {
    let (rules, labels) = fixture_meta(f);
    FixtureReport {
        id: f.id.clone(),
        title: f.title.clone(),
        refs: f.refs.clone(),
        rules,
        labels,
        skip: Some(reason),
        invalid: None,
        stopped: None,
        runs: vec![],
    }
}

fn invalid_fixture(f: &Fixture, reason: String) -> FixtureReport {
    let (rules, labels) = fixture_meta(f);
    FixtureReport {
        id: f.id.clone(),
        title: f.title.clone(),
        refs: f.refs.clone(),
        rules,
        labels,
        skip: None,
        invalid: Some(reason),
        stopped: None,
        runs: vec![],
    }
}

/// Fill the report by running everything. Errors here are operational; the
/// caller still cleans up and writes a partial report.
fn execute(
    ctx: &mut Ctx,
    args: &RunArgs,
    runtimes: &[Runtime],
    data: &mut ReportData,
) -> Result<()> {
    let majors = host::char_majors()?;
    let free_major = host::first_free_char_major(&majors);
    let is_v2 = data.host.cgroup_version == host::CgroupVersion::V2;

    // Record runtimes up front so an interrupt during self-test still shows them.
    for rt in runtimes {
        let (kind, ver) = coverage::parse_kind_version(&rt.version).unwrap_or_default();
        data.runtimes.push(RuntimeReport {
            name: rt.name.clone(),
            path: rt.path.to_string_lossy().into_owned(),
            version: rt.version.clone(),
            sha256: rt.sha256.clone(),
            coverage_list: coverage::coverage_status(&kind, &ver),
            self_test: None,
        });
    }

    // The cgroup parent is only meaningful on v2; create it lazily here, not in
    // setup, so a non-v2 host skips gracefully instead of aborting.
    if is_v2 {
        std::fs::create_dir_all(&ctx.cleanup.cgroup_parent).context("create cgroup parent")?;
    }

    // Self-test per runtime (only on v2 with a free major).
    let mut self_tests: Vec<Option<SelfTestInfo>> = Vec::new();
    for (ri, rt) in runtimes.iter().enumerate() {
        if ctx.interrupt.load(Ordering::SeqCst) {
            return Err(runtime::Interrupted.into());
        }
        let st = if is_v2 {
            match free_major {
                Some(m) => Some(self_test(ctx, rt, ri, m)?),
                None => None,
            }
        } else {
            None
        };
        data.runtimes[ri].self_test = st.clone();
        self_tests.push(st);
    }

    // Load fixtures, sorted by file name.
    let mut paths: Vec<PathBuf> = std::fs::read_dir(&args.fixtures_dir)
        .with_context(|| format!("read fixtures dir {}", args.fixtures_dir.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().map(|e| e == "toml").unwrap_or(false))
        .collect();
    paths.sort();
    if paths.is_empty() {
        bail!("no .toml fixtures in {}", args.fixtures_dir.display());
    }

    for (fi, path) in paths.iter().enumerate() {
        if ctx.interrupt.load(Ordering::SeqCst) {
            return Err(runtime::Interrupted.into());
        }
        let id = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        // Validate the fixture id up front: a tool error, never a cell outcome.
        if !valid_name(&id) || id.starts_with("self-test-") {
            data.fixtures.push(FixtureReport {
                id: id.clone(),
                title: String::new(),
                refs: vec![],
                rules: vec![],
                labels: vec![],
                skip: None,
                invalid: Some(format!(
                    "fixture id `{id}` is invalid (must match [A-Za-z0-9_.+-]+ and not start with self-test-)"
                )),
                stopped: None,
                runs: vec![],
            });
            continue;
        }
        let text =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;

        let f = match fixture::parse_fixture(&id, &text) {
            Ok(f) => f,
            Err(e) => {
                data.fixtures.push(FixtureReport {
                    id,
                    title: String::new(),
                    refs: vec![],
                    rules: vec![],
                    labels: vec![],
                    skip: None,
                    invalid: Some(format!("{e:#}")),
                    stopped: None,
                    runs: vec![],
                });
                continue;
            }
        };

        if let Some(reason) = requirement_skip(&f.requires, data.host.cgroup_version, &majors) {
            data.fixtures.push(skipped_fixture(&f, reason));
            continue;
        }
        if !is_v2 {
            data.fixtures.push(skipped_fixture(
                &f,
                "this release measures cgroup v2 only".into(),
            ));
            continue;
        }
        if free_major.is_none() {
            data.fixtures.push(skipped_fixture(
                &f,
                "no free char major for probe self-test".into(),
            ));
            continue;
        }

        let (bundle, labels, rules) = match prepare_fixture(ctx, &f) {
            Ok(b) => b,
            Err(e) => {
                data.fixtures.push(invalid_fixture(&f, format!("{e:#}")));
                continue;
            }
        };
        let declared = spec::declared_devices(&bundle.config);

        let mut runs = Vec::new();
        // Set when the loop ends early; recorded on the fixture, then returned.
        let mut stopped = None;
        for (ri, rt) in runtimes.iter().enumerate() {
            if ctx.interrupt.load(Ordering::SeqCst) {
                // Keep the runs already finished for this fixture.
                stopped = Some((None, runtime::Interrupted.into()));
                break;
            }
            let st_passed = self_tests
                .get(ri)
                .and_then(|s| s.as_ref())
                .map(|s| s.passed)
                .unwrap_or(false);
            if !st_passed {
                runs.push(RunRecord {
                    runtime: rt.name.clone(),
                    container_id: String::new(),
                    cgroups_path: String::new(),
                    config_sha256: String::new(),
                    artifact_dir: String::new(),
                    calls: vec![],
                    outcomes: vec![],
                    probe_lines: vec![],
                    covered: vec![false; f.probes.len()],
                    skip: Some("probe self-test failed".into()),
                });
                continue;
            }
            let (kind, ver) = coverage::parse_kind_version(&rt.version).unwrap_or_default();
            let covered: Vec<bool> = f
                .probes
                .iter()
                .map(|p| coverage::is_covered(&kind, &ver, p, &declared))
                .collect();
            if let Some(e) = keep_run(&mut runs, run_one(ctx, rt, &f, &bundle, fi, ri, covered)) {
                let failed_runtime = (!e.is::<runtime::Interrupted>()).then_some(rt.name.as_str());
                stopped = Some((failed_runtime, e.context(format!("runtime {}", rt.name))));
                break;
            }
        }
        data.fixtures.push(FixtureReport {
            id: f.id,
            title: f.title,
            refs: f.refs,
            rules,
            labels,
            skip: None,
            invalid: None,
            stopped: stopped.as_ref().map(|(failed_runtime, e)| FixtureStop {
                reason: format!("{e:#}"),
                failed_runtime: failed_runtime.map(str::to_owned),
            }),
            runs,
        });
        if let Some((_, e)) = stopped {
            return Err(e);
        }
    }
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// Marker a run creates in its --out before writing anything else.
const CLAIM_FILE: &str = ".ociwitness-run";

/// The output directory must be missing or empty: a reused one would mix one
/// run's artifacts (results.jsonl, stderr) with another run's report. The
/// directory is then claimed atomically, so two runs that both found it empty
/// cannot both write to it.
fn claim_out_dir(out: &Path, run_id: &str) -> Result<()> {
    std::fs::create_dir_all(out).with_context(|| format!("output directory {}", out.display()))?;
    let mut entries =
        std::fs::read_dir(out).with_context(|| format!("output directory {}", out.display()))?;
    if entries.next().is_some() {
        bail!(
            "output directory {} is not empty; use a new one so results from different runs cannot mix",
            out.display()
        );
    }
    take_claim(out, run_id)
}

/// Create the claim file with O_EXCL: of two runs, exactly one succeeds.
fn take_claim(out: &Path, run_id: &str) -> Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(out.join(CLAIM_FILE))
        .with_context(|| format!("another run has claimed {}", out.display()))?;
    writeln!(f, "{run_id}").context("write claim file")?;
    Ok(())
}

/// Exit code: non-zero on operational error, interrupt, leftovers, or any
/// invalid fixture. Differences between runtimes are findings, not failures.
fn exit_code(op_error: bool, interrupted: bool, leftovers: bool, any_invalid: bool) -> i32 {
    if op_error || interrupted || leftovers || any_invalid {
        1
    } else {
        0
    }
}

fn run(args: RunArgs) -> i32 {
    // Before anything is written: a refused --out keeps its old contents intact.
    let rid = run_id();
    if let Err(e) = claim_out_dir(&args.out, &rid) {
        eprintln!("ociwitness: {e:#}");
        return 2;
    }
    let timeout = Duration::from_secs(args.timeout.max(1));
    let workdir = PathBuf::from(format!("/var/tmp/ociwitness-{rid}"));
    let cgroup_parent = PathBuf::from(format!("/sys/fs/cgroup/ociwitness-{rid}"));

    let interrupt = Arc::new(AtomicBool::new(false));
    for sig in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        if let Err(e) = signal_hook::flag::register(sig, interrupt.clone()) {
            eprintln!("warning: cannot register signal {sig}: {e}");
        }
    }

    let mut data = ReportData {
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        run_id: rid.clone(),
        started_at: unix_now(),
        finished_at: String::new(),
        interrupted: false,
        host: host::HostInfo {
            kernel: String::new(),
            cgroup_version: host::CgroupVersion::Unknown,
            cgroup_driver: "cgroupfs".into(),
            selinux: String::new(),
        },
        probe: ProbeInfo {
            path: String::new(),
            version: String::new(),
            sha256: String::new(),
        },
        runtimes: vec![],
        fixtures: vec![],
        leftovers: vec![],
    };
    let mut cleanup = CleanupState {
        workdir: workdir.clone(),
        cgroup_parent: cgroup_parent.clone(),
        containers: vec![],
    };
    let mut op_error = false;

    let setup = |data: &mut ReportData| -> Result<(Ctx, Vec<Runtime>)> {
        if unsafe { libc::geteuid() } != 0 {
            bail!("ociwitness must run as root (it creates cgroups, device nodes and containers)");
        }
        data.host = host::gather()?;
        let probe_bin = find_probe(args.probe.as_deref())?;
        std::fs::create_dir_all(&args.out).context("create out dir")?;
        let probe_version = runtime::read_version(
            &probe_bin,
            &args.out.join("probe-version"),
            timeout,
            &interrupt,
        )?;
        data.probe = ProbeInfo {
            path: probe_bin.to_string_lossy().into_owned(),
            version: probe_version,
            sha256: runtime::sha256_file(&probe_bin)?,
        };

        std::fs::create_dir_all(&workdir).context("create work dir")?;
        set_mode(&workdir, 0o700)?;

        // Validate runtime names and reject duplicates up front.
        let mut seen_names: BTreeSet<String> = BTreeSet::new();
        let mut runtimes = Vec::new();
        for (i, s) in args.runtimes.iter().enumerate() {
            let (name, path) = parse_runtime_arg(s)?;
            if !valid_name(&name) {
                bail!("runtime name `{name}` is invalid (must match [A-Za-z0-9_.+-]+)");
            }
            if !seen_names.insert(name.clone()) {
                bail!("duplicate runtime name `{name}`");
            }
            let path = std::fs::canonicalize(&path)
                .with_context(|| format!("runtime {name}: {}", path.display()))?;
            let state_dir = workdir.join("state").join(&name);
            std::fs::create_dir_all(&state_dir).context("create state dir")?;
            let version = runtime::read_version(
                &path,
                &args.out.join(format!("runtime-{i}-version")),
                timeout,
                &interrupt,
            )?;
            let sha256 = runtime::sha256_file(&path)?;
            runtimes.push(Runtime {
                name,
                path,
                version,
                sha256,
                state_dir,
            });
        }
        let ctx = Ctx {
            workdir: workdir.clone(),
            run_id: rid.clone(),
            out_dir: args.out.clone(),
            probe_bin,
            timeout,
            interrupt: interrupt.clone(),
            cleanup: CleanupState {
                workdir: workdir.clone(),
                cgroup_parent: cgroup_parent.clone(),
                containers: vec![],
            },
        };
        Ok((ctx, runtimes))
    };

    match setup(&mut data) {
        Ok((mut ctx, runtimes)) => {
            // catch_unwind so a panic still runs cleanup and writes a report.
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                execute(&mut ctx, &args, &runtimes, &mut data)
            }));
            match result {
                Ok(Ok(())) => {}
                // An interrupt is reported as `interrupted`, not as an error.
                Ok(Err(e)) if e.is::<runtime::Interrupted>() => {}
                Ok(Err(e)) => {
                    eprintln!("ociwitness: {e:#}");
                    op_error = true;
                }
                Err(_) => {
                    eprintln!("ociwitness: internal panic; cleaning up");
                    op_error = true;
                }
            }
            if interrupt.load(Ordering::SeqCst) {
                data.interrupted = true;
            }
            cleanup = ctx.cleanup;
        }
        Err(e) => {
            eprintln!("ociwitness: {e:#}");
            op_error = true;
        }
    }

    data.leftovers = cleanup::perform(&cleanup, timeout);
    data.finished_at = unix_now();

    let write_result = (|| -> Result<()> {
        std::fs::create_dir_all(&args.out)?;
        std::fs::write(args.out.join("report.md"), report::render_markdown(&data))?;
        std::fs::write(
            args.out.join("results.json"),
            serde_json::to_vec_pretty(&report::render_json(&data))?,
        )?;
        Ok(())
    })();
    if let Err(e) = write_result {
        eprintln!("ociwitness: cannot write report: {e:#}");
        op_error = true;
    }

    if !data.leftovers.is_empty() {
        eprintln!("ociwitness: leftovers detected (see report):");
        for l in &data.leftovers {
            eprintln!("  {l}");
        }
    }
    println!("report: {}", args.out.join("report.md").display());

    exit_code(
        op_error,
        data.interrupted,
        !data.leftovers.is_empty(),
        data.any_invalid(),
    )
}

fn main() {
    let cli = Cli::parse();
    let code = match cli.command {
        Commands::Run(args) => run(args),
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_runtime_arg_ok() {
        let (n, p) = parse_runtime_arg("runc=/usr/bin/runc").unwrap();
        assert_eq!(n, "runc");
        assert_eq!(p, PathBuf::from("/usr/bin/runc"));
    }

    #[test]
    fn parse_runtime_arg_bad() {
        assert!(parse_runtime_arg("runc").is_err());
        assert!(parse_runtime_arg("=/usr/bin/runc").is_err());
        assert!(parse_runtime_arg("runc=").is_err());
    }

    /// A minimal little-endian ELF64 image whose program headers are `types`.
    /// A PT_INTERP header points at `interp` (NUL-terminated) after the headers.
    fn elf64(types: &[u32], interp: &str) -> Vec<u8> {
        let phoff = 64usize;
        let phentsize = 56usize;
        let data_off = phoff + phentsize * types.len();
        let mut b = vec![0u8; data_off];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2; // ELFCLASS64
        b[5] = 1; // little endian
        b[0x20..0x28].copy_from_slice(&(phoff as u64).to_le_bytes());
        b[0x36..0x38].copy_from_slice(&(phentsize as u16).to_le_bytes());
        b[0x38..0x3a].copy_from_slice(&(types.len() as u16).to_le_bytes());
        let mut s = interp.as_bytes().to_vec();
        s.push(0);
        for (i, t) in types.iter().enumerate() {
            let h = phoff + i * phentsize;
            b[h..h + 4].copy_from_slice(&t.to_le_bytes());
            b[h + 8..h + 16].copy_from_slice(&(data_off as u64).to_le_bytes());
            b[h + 0x20..h + 0x28].copy_from_slice(&(s.len() as u64).to_le_bytes());
        }
        b.extend_from_slice(&s);
        b
    }

    #[test]
    fn elf_interpreter_detects_dynamic_and_static() {
        // PT_LOAD only: static.
        assert_eq!(elf_interpreter(&elf64(&[1], "")).unwrap(), None);
        // PT_LOAD + PT_INTERP: dynamic, and the loader path is reported.
        assert_eq!(
            elf_interpreter(&elf64(&[1, 3], "/lib/ld-linux-aarch64.so.1")).unwrap(),
            Some("/lib/ld-linux-aarch64.so.1".to_string())
        );
        // Not ELF, or truncated: an error, never "static".
        assert!(elf_interpreter(b"#!/bin/sh\necho hi\n").is_err());
        let mut no_magic = elf64(&[1], "");
        no_magic[1] = b'X';
        assert!(elf_interpreter(&no_magic).is_err());
        assert!(elf_interpreter(&elf64(&[1, 3], "/lib/ld.so")[..80]).is_err());
    }

    #[test]
    fn find_probe_refuses_a_dynamic_probe() {
        let dir = std::env::temp_dir().join(format!("ow-probe-{}", now_nanos()));
        std::fs::create_dir_all(&dir).unwrap();
        let dynamic = dir.join("dynamic");
        std::fs::write(&dynamic, elf64(&[1, 3], "/lib/ld-linux-aarch64.so.1")).unwrap();
        let err = find_probe(Some(&dynamic)).unwrap_err().to_string();
        assert!(err.contains("dynamically linked"), "{err}");
        let fixed = dir.join("static");
        std::fs::write(&fixed, elf64(&[1], "")).unwrap();
        assert_eq!(find_probe(Some(&fixed)).unwrap(), fixed);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn explicit_relative_probe_path_is_made_absolute() {
        // A bare or relative --probe must be resolved once: running a bare name
        // would search PATH instead of the directory that was checked.
        let dir = std::env::temp_dir().join(format!("ow-relprobe-{}", now_nanos()));
        std::fs::create_dir_all(&dir).unwrap();
        let probe = dir.join("probe");
        std::fs::write(&probe, elf64(&[1], "")).unwrap();
        let cwd = std::env::current_dir().unwrap();
        let ups = "../".repeat(cwd.components().count() - 1);
        let rel = PathBuf::from(format!(
            "{ups}{}",
            probe.to_string_lossy().trim_start_matches('/')
        ));
        assert!(rel.is_relative());
        let found = find_probe(Some(&rel)).unwrap();
        assert!(found.is_absolute(), "{}", found.display());
        assert_eq!(found, std::fs::canonicalize(&probe).unwrap());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn interrupt_during_a_run_keeps_finished_runs() {
        let mut runs = vec!["runc"];
        assert!(keep_run(&mut runs, Ok("crun")).is_none());
        // Interrupted mid-call: earlier runs stay, the caller is told to stop.
        let interrupted: Result<&str> = Err(runtime::Interrupted.into());
        let e = keep_run(&mut runs, interrupted).unwrap();
        assert!(e.is::<runtime::Interrupted>(), "{e:#}");
        assert_eq!(runs, vec!["runc", "crun"]);
        // Wrapped in context, still an interrupt.
        let wrapped: Result<&str> =
            Err(anyhow::Error::from(runtime::Interrupted).context("runtime youki: start"));
        let e = keep_run(&mut runs, wrapped).unwrap();
        assert!(e.is::<runtime::Interrupted>(), "{e:#}");
        // Any other error is handed back the same way, not pushed, so the
        // caller can record the finished runs before it returns the error.
        let e = keep_run(&mut runs, Err(anyhow::anyhow!("spawn failed"))).unwrap();
        assert_eq!(e.to_string(), "spawn failed");
        assert_eq!(runs, vec!["runc", "crun"]);
    }

    #[test]
    fn out_dir_must_be_missing_or_empty() {
        let base = std::env::temp_dir().join(format!("ow-outdir-{}", now_nanos()));
        std::fs::create_dir_all(&base).unwrap();
        // Missing: created and claimed.
        claim_out_dir(&base.join("new"), "r1").unwrap();
        assert!(base.join("new").join(CLAIM_FILE).exists());
        // Empty: claimed.
        std::fs::create_dir_all(base.join("empty")).unwrap();
        claim_out_dir(&base.join("empty"), "r1").unwrap();
        // Claimed by an earlier run, or holding results: refused.
        let err = claim_out_dir(&base.join("empty"), "r2")
            .unwrap_err()
            .to_string();
        assert!(err.contains("not empty"), "{err}");
        std::fs::create_dir_all(base.join("used/runs")).unwrap();
        assert!(claim_out_dir(&base.join("used"), "r1").is_err());
        // A file, not a directory: refused.
        std::fs::write(base.join("file"), "x").unwrap();
        assert!(claim_out_dir(&base.join("file"), "r1").is_err());
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn only_one_run_can_take_the_claim() {
        // Two runs that both saw an empty directory: the O_EXCL claim lets
        // exactly one of them proceed.
        let dir = std::env::temp_dir().join(format!("ow-claim-{}", now_nanos()));
        std::fs::create_dir_all(&dir).unwrap();
        take_claim(&dir, "r1").unwrap();
        let err = take_claim(&dir, "r2").unwrap_err().to_string();
        assert!(err.contains("another run"), "{err}");
        assert_eq!(
            std::fs::read_to_string(dir.join(CLAIM_FILE)).unwrap(),
            "r1\n"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn valid_name_rules() {
        assert!(valid_name("runc"));
        assert!(valid_name("mknod-deny-under-allow-all"));
        assert!(valid_name("youki-systemd"));
        assert!(valid_name("a.b_c+d"));
        assert!(!valid_name(""));
        assert!(!valid_name("my fixture")); // space
        assert!(!valid_name("a/b")); // separator
        assert!(!valid_name("a..b")); // parent ref
        assert!(!valid_name("../evil"));
    }

    #[test]
    fn self_test_needs_allowed_then_denied() {
        let enxio = Outcome::Allowed {
            errno: Some((libc::ENXIO, "ENXIO".into())),
        };
        let eacces = Outcome::Error {
            errno: libc::EACCES,
            name: "EACCES".into(),
        };
        assert!(self_test_passed(&enxio, &Outcome::Denied));
        assert!(self_test_passed(
            &Outcome::Allowed { errno: None },
            &Outcome::Denied
        ));
        // Either leg wrong fails the self-test.
        assert!(!self_test_passed(&enxio, &enxio));
        assert!(!self_test_passed(&Outcome::Denied, &Outcome::Denied));
        assert!(!self_test_passed(&enxio, &eacces));
        assert!(!self_test_passed(&Outcome::StartFailed, &Outcome::Denied));
        assert!(!self_test_passed(&enxio, &Outcome::Timeout));
    }

    #[test]
    fn exit_code_logic() {
        assert_eq!(exit_code(false, false, false, false), 0);
        assert_eq!(exit_code(true, false, false, false), 1);
        assert_eq!(exit_code(false, true, false, false), 1);
        assert_eq!(exit_code(false, false, true, false), 1);
        assert_eq!(exit_code(false, false, false, true), 1); // invalid fixture
    }

    #[test]
    fn requirement_skip_logic() {
        let majors = BTreeSet::from([1, 3, 5]);
        let req = fixture::Requires {
            cgroup: Some(CgroupReq::V2),
            free_char_majors: vec![3],
        };
        assert_eq!(
            requirement_skip(&req, host::CgroupVersion::V1, &majors),
            Some("needs cgroup v2; char major 3 in use".into())
        );
        assert_eq!(
            requirement_skip(&req, host::CgroupVersion::V2, &BTreeSet::from([1, 5])),
            None
        );
        let any = fixture::Requires {
            cgroup: None,
            free_char_majors: vec![],
        };
        assert_eq!(
            requirement_skip(&any, host::CgroupVersion::Unknown, &majors),
            None
        );
    }

    #[test]
    fn self_test_fixture_builds_and_validates() {
        let f = self_test_fixture("self-test-allow", 3, true).unwrap();
        let template = spec::build_template(&f, "/tmp/ow-selftest-rootfs").unwrap();
        spec::validate(&f, &template).unwrap();
        assert_eq!(spec::render_rules(&template), vec!["allow a *:* rwm"]);
        let f = self_test_fixture("self-test-deny", 3, false).unwrap();
        let template = spec::build_template(&f, "/tmp/ow-selftest-rootfs").unwrap();
        assert_eq!(spec::render_rules(&template), vec!["deny a *:* rwm"]);
    }

    #[test]
    fn skipped_fixture_keeps_rules_and_labels() {
        let f = fixture::parse_fixture(
            "x",
            "title = \"t\"\n[requires]\ncgroup = \"v1\"\n[[probe]]\nopen = \"/dev/fuse\"\n[spec.linux]\ndevices = [{ path = \"/dev/fuse\", type = \"c\", major = 10, minor = 229 }]\n[spec.linux.resources]\ndevices = [{ allow = false, access = \"rwm\" }]\n",
        )
        .unwrap();
        let fr = skipped_fixture(&f, "needs cgroup v1".into());
        assert_eq!(fr.rules, vec!["deny a *:* rwm"]);
        assert_eq!(fr.labels, vec!["open r /dev/fuse (c 10:229)"]);
    }

    /// Build + validate a fixture file, returning the error text (or Ok).
    fn build_and_validate(text: &str) -> Result<()> {
        let f = fixture::parse_fixture("x", text)?;
        let template = spec::build_template(&f, "/rootfs")?;
        spec::validate(&f, &template)
    }

    #[test]
    fn invalid_fixture_unknown_key() {
        let t = include_str!("../../../verification/fixtures-invalid/unknown-key.toml");
        let err = build_and_validate(t).unwrap_err();
        assert!(err.to_string().contains("majr"), "{err:#}");
    }

    #[test]
    fn invalid_fixture_owned_field() {
        let t = include_str!("../../../verification/fixtures-invalid/owned-field.toml");
        let err = build_and_validate(t).unwrap_err();
        assert!(err.to_string().contains("tool-owned"), "{err:#}");
    }

    #[test]
    fn invalid_fixture_mknod_no_cap() {
        let t = include_str!("../../../verification/fixtures-invalid/mknod-no-cap.toml");
        let err = build_and_validate(t).unwrap_err();
        assert!(err.to_string().contains("CAP_MKNOD"), "{err:#}");
    }

    #[test]
    fn invalid_fixture_open_undeclared() {
        let t = include_str!("../../../verification/fixtures-invalid/open-undeclared.toml");
        let err = build_and_validate(t).unwrap_err();
        assert!(err.to_string().contains("undeclared"), "{err:#}");
    }

    #[test]
    fn invalid_fixture_userns() {
        let t = include_str!("../../../verification/fixtures-invalid/userns.toml");
        let err = build_and_validate(t).unwrap_err();
        assert!(err.to_string().contains("`linux.namespaces`"), "{err:#}");
    }

    #[test]
    fn bundled_fixtures_pass_every_check() {
        for t in [
            include_str!("../../../fixtures/devices/mknod-deny-under-allow-all.toml"),
            include_str!("../../../fixtures/devices/wildcard-allow-with-hole.toml"),
            include_str!("../../../fixtures/devices/wildcard-deny-after-specific-allow.toml"),
        ] {
            build_and_validate(t).unwrap();
        }
    }

    #[test]
    fn invalid_fixture_hooks() {
        let t = include_str!("../../../verification/fixtures-invalid/hooks.toml");
        let err = build_and_validate(t).unwrap_err();
        assert!(err.to_string().contains("`hooks`"), "{err:#}");
    }

    #[test]
    fn invalid_fixture_parse_error() {
        let t = include_str!("../../../verification/fixtures-invalid/parse-error.toml");
        let err = fixture::parse_fixture("x", t).unwrap_err();
        assert!(err.to_string().contains("exactly one"), "{err:#}");
    }

    #[test]
    fn invalid_fixture_requires_v1_skips_on_v2() {
        let t = include_str!("../../../verification/fixtures-invalid/requires-v1.toml");
        let f = fixture::parse_fixture("x", t).unwrap();
        let reason = requirement_skip(&f.requires, host::CgroupVersion::V2, &BTreeSet::new());
        assert_eq!(reason, Some("needs cgroup v1".into()));
    }

    #[test]
    fn extra_console_fixture_validates_and_coverage_differs() {
        let t = include_str!("../../../verification/fixtures-extra/console-builtin-allow.toml");
        let f = fixture::parse_fixture("console", t).unwrap();
        let template = spec::build_template(&f, "/rootfs").unwrap();
        spec::validate(&f, &template).unwrap();
        let declared = spec::declared_devices(&template);
        assert!(!coverage::is_covered(
            "runc",
            "1.5.3",
            &f.probes[0],
            &declared
        ));
        assert!(coverage::is_covered(
            "youki",
            "0.8.0",
            &f.probes[0],
            &declared
        ));
        assert!(coverage::is_covered(
            "crun",
            "1.31",
            &f.probes[0],
            &declared
        ));
    }

    const ALLOWED: &str = "{\"probe\":0,\"ok\":true}\n{\"done\":1}\n";
    const DENIED: &str =
        "{\"probe\":0,\"ok\":false,\"errno\":1,\"name\":\"EPERM\"}\n{\"done\":1}\n";

    /// What `execute` needs to run one fixture, `open-null`, on four fake
    /// runtimes without root: the work dir, the cgroup parent and --out are
    /// under `base`, and the host is reported as cgroup v2. All runtimes pass
    /// the self-test.
    fn fake_run(base: &Path) -> (Ctx, RunArgs, Vec<Runtime>, ReportData) {
        let workdir = base.join("work");
        let fixtures_dir = base.join("fixtures");
        std::fs::create_dir_all(&fixtures_dir).unwrap();
        std::fs::write(
            fixtures_dir.join("open-null.toml"),
            "title = \"t\"\n[[probe]]\nopen = \"/dev/null\"\n",
        )
        .unwrap();
        let runtimes = ["first", "second", "third", "fourth"]
            .iter()
            .map(|name| {
                let state_dir = workdir.join("state").join(name);
                // The fake answers per fixture, named by the bundle directory.
                for (leg, result) in [("allow", ALLOWED), ("deny", DENIED)] {
                    crate::testutil::write_file(
                        &state_dir,
                        &format!("results-template-self-test-{leg}.jsonl"),
                        result,
                    );
                }
                Runtime {
                    name: (*name).into(),
                    path: crate::testutil::fake_runtime(),
                    version: "fake runtime 1.0".into(),
                    sha256: String::new(),
                    state_dir,
                }
            })
            .collect();
        let ctx = Ctx {
            workdir: workdir.clone(),
            run_id: "test".into(),
            out_dir: base.join("out"),
            probe_bin: PathBuf::from("/bin/true"),
            timeout: Duration::from_secs(5),
            interrupt: Arc::new(AtomicBool::new(false)),
            cleanup: CleanupState {
                workdir,
                cgroup_parent: base.join("cgroup-parent"),
                containers: vec![],
            },
        };
        let args = RunArgs {
            fixtures_dir,
            runtimes: vec![],
            out: ctx.out_dir.clone(),
            probe: None,
            timeout: 5,
        };
        let data = ReportData {
            tool_version: String::new(),
            run_id: "test".into(),
            started_at: String::new(),
            finished_at: String::new(),
            interrupted: false,
            host: host::HostInfo {
                kernel: String::new(),
                cgroup_version: host::CgroupVersion::V2,
                cgroup_driver: "cgroupfs".into(),
                selinux: String::new(),
            },
            probe: ProbeInfo {
                path: String::new(),
                version: String::new(),
                sha256: String::new(),
            },
            runtimes: vec![],
            fixtures: vec![],
            leftovers: vec![],
        };
        (ctx, args, runtimes, data)
    }

    /// Put a file where a cell's artifact directory goes, so `run_cell` fails
    /// before it calls the runtime.
    fn block_artifact_dir(ctx: &Ctx, fixture_id: &str, runtime: &str) {
        let blocked = ctx.artifact_dir(fixture_id, runtime);
        std::fs::create_dir_all(blocked.parent().unwrap()).unwrap();
        std::fs::write(&blocked, "").unwrap();
    }

    #[test]
    fn error_in_a_later_runtime_keeps_finished_runs_in_the_report() {
        let base = std::env::temp_dir().join(format!("ow-execute-{}", now_nanos()));
        std::fs::create_dir_all(&base).unwrap();
        let (mut ctx, args, runtimes, mut data) = fake_run(&base);
        for (rt, result) in runtimes.iter().zip([DENIED, ALLOWED]) {
            crate::testutil::write_file(&rt.state_dir, "results-template-open-null.jsonl", result);
        }
        block_artifact_dir(&ctx, "open-null", "third");

        let result = execute(&mut ctx, &args, &runtimes, &mut data);

        // Still an operational error, not an interrupt: the run exits 1.
        let err = result.unwrap_err();
        assert!(!err.is::<runtime::Interrupted>(), "{err:#}");
        let reason = format!("{err:#}");
        assert!(
            reason.starts_with("runtime third: create artifact dir"),
            "{reason}"
        );
        let md = report::render_markdown(&data);
        let j = report::render_json(&data);
        let fourth_ran = ctx.artifact_dir("open-null", "fourth").exists();
        std::fs::remove_dir_all(&base).ok();
        assert!(!fourth_ran);

        assert!(
            md.contains("## fixture: open-null"),
            "fixture dropped from the report:\n{md}"
        );
        let stopped = md
            .find(&format!("stopped: {reason}\n"))
            .expect("no stopped line with the runtime error");
        assert!(md.find("| probe |").unwrap() > stopped, "{md}");
        assert!(
            md.contains("| denied (EPERM) | allowed |"),
            "completed runs missing from the table:\n{md}"
        );
        assert!(
            md.contains(&format!(
                "| denied (EPERM) | allowed | skipped: {reason} | skipped: not run |"
            )),
            "{md}"
        );

        let fixture = &j["fixtures"][0];
        assert_eq!(fixture["id"], "open-null");
        assert_eq!(fixture["stopped"], reason);
        let cells = fixture["probes"][0]["cells"].as_array().unwrap();
        assert_eq!(cells.len(), 4);
        assert_eq!(cells[0]["outcome"]["outcome"], json!("denied (EPERM)"));
        assert_eq!(cells[1]["outcome"]["outcome"], json!("allowed"));
        assert_eq!(
            cells[2]["outcome"],
            json!({"kind": "skipped", "outcome": format!("skipped: {reason}"), "reason": reason})
        );
        assert_eq!(
            cells[3]["outcome"],
            json!({"kind": "skipped", "outcome": "skipped: not run", "reason": "not run"})
        );
        for (cell, rt) in cells.iter().zip(&runtimes) {
            assert_eq!(cell["runtime"], rt.name);
        }
        for (cell, rt) in cells[..2].iter().zip(&runtimes) {
            assert_eq!(cell["run_runtime"], rt.name);
            assert_eq!(
                cell["artifact_dir"],
                ctx.artifact_dir("open-null", &rt.name).to_str().unwrap()
            );
        }
        for cell in &cells[2..] {
            assert!(cell["run_runtime"].is_null());
            assert!(cell["artifact_dir"].is_null());
        }
    }
}
