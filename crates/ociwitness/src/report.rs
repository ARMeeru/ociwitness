//! The report: a markdown table for reading or pasting into an issue, and a
//! JSON file with everything else (each run's config.json sha256, raw runtime
//! output paths, probe lines, coverage flags, host and binary facts).

use serde_json::{json, Value};

use crate::cell::{Outcome, RunRecord};
use crate::host::HostInfo;

/// Read a persisted JSON artifact (best-effort; null when absent).
/// An empty `dir` (a run that never happened) reads nothing: joined with a
/// name it would resolve against the working directory.
fn read_json_artifact(dir: &str, name: &str) -> Option<Value> {
    if dir.is_empty() {
        return None;
    }
    let text = std::fs::read_to_string(std::path::Path::new(dir).join(name)).ok()?;
    serde_json::from_str(&text).ok()
}

/// Read a persisted text artifact (best-effort; empty when absent).
fn read_text_artifact(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        return String::new();
    }
    std::fs::read_to_string(std::path::Path::new(dir).join(name)).unwrap_or_default()
}

pub struct ProbeInfo {
    pub path: String,
    pub version: String,
    pub sha256: String,
}

#[derive(Clone)]
pub struct SelfTestInfo {
    pub passed: bool,
    pub free_major: u32,
    pub allow: Outcome,
    pub deny: Outcome,
}

pub struct RuntimeReport {
    pub name: String,
    pub path: String,
    pub version: String,
    pub sha256: String,
    /// Built-in coverage list status, e.g. "runc 1.5.3 (verified)" or
    /// "no verified list".
    pub coverage_list: String,
    pub self_test: Option<SelfTestInfo>,
}

/// Why the fixture stopped early. An operational error belongs to one runtime.
pub struct FixtureStop {
    pub reason: String,
    pub failed_runtime: Option<String>,
}

pub struct FixtureReport {
    pub id: String,
    pub title: String,
    pub refs: Vec<String>,
    pub rules: Vec<String>,
    pub labels: Vec<String>,
    /// Fixture-level skip: unmet host requirement. Rendered as skipped cells.
    pub skip: Option<String>,
    /// Fixture failed a pre-run check or did not parse. Not run on any runtime;
    /// rendered apart from the outcome table, and makes the exit code non-zero.
    pub invalid: Option<String>,
    pub stopped: Option<FixtureStop>,
    /// The runs that finished, one per runtime; empty when skipped or invalid.
    pub runs: Vec<RunRecord>,
}

impl FixtureReport {
    fn run_for_runtime(&self, runtime: &str) -> Option<&RunRecord> {
        self.runs.iter().find(|run| run.runtime == runtime)
    }
}

impl ReportData {
    /// True when any fixture failed a pre-run check or did not parse.
    pub fn any_invalid(&self) -> bool {
        self.fixtures.iter().any(|f| f.invalid.is_some())
    }
}

pub struct ReportData {
    pub tool_version: String,
    pub run_id: String,
    pub started_at: String,
    pub finished_at: String,
    pub interrupted: bool,
    pub host: HostInfo,
    pub probe: ProbeInfo,
    pub runtimes: Vec<RuntimeReport>,
    pub fixtures: Vec<FixtureReport>,
    pub leftovers: Vec<String>,
}

/// The cell shown for probe `i` on this runtime.
fn cell_outcome(f: &FixtureReport, runtime: &str, run: Option<&RunRecord>, i: usize) -> Outcome {
    if let Some(reason) = &f.skip {
        return Outcome::Skipped {
            reason: reason.clone(),
        };
    }
    match run {
        Some(run) => {
            if let Some(reason) = &run.skip {
                Outcome::Skipped {
                    reason: reason.clone(),
                }
            } else {
                run.outcomes.get(i).cloned().unwrap_or(Outcome::StartFailed)
            }
        }
        None => Outcome::Skipped {
            reason: f
                .stopped
                .as_ref()
                .filter(|stop| stop.failed_runtime.as_deref() == Some(runtime))
                .map_or("not run", |stop| stop.reason.as_str())
                .to_owned(),
        },
    }
}

/// A row differs when its measured cells do not all give the same answer.
/// Compares outcome kind plus errno number, not display text, so two different
/// errnos that render alike still count as a difference.
fn row_differs(f: &FixtureReport, i: usize, runtimes: &[RuntimeReport]) -> bool {
    let mut seen: Vec<(&'static str, Option<i32>)> = Vec::new();
    for rt in runtimes {
        let o = cell_outcome(f, &rt.name, f.run_for_runtime(&rt.name), i);
        if o.is_measured() {
            let k = o.diff_key();
            if !seen.contains(&k) {
                seen.push(k);
            }
        }
    }
    seen.len() > 1
}

pub fn render_markdown(data: &ReportData) -> String {
    let mut s = String::new();
    s.push_str("# ociwitness report\n\n");
    s.push_str(&format!("- run: {}\n", data.run_id));
    s.push_str(&format!("- started: {}\n", data.started_at));
    s.push_str(&format!("- finished: {}\n", data.finished_at));
    s.push_str(&format!(
        "- host: kernel {}, cgroup {} ({} driver), SELinux {}\n",
        data.host.kernel,
        data.host.cgroup_version.label(),
        data.host.cgroup_driver,
        data.host.selinux
    ));
    s.push_str(&format!(
        "- probe: {} sha256:{}\n",
        data.probe.version, data.probe.sha256
    ));
    if data.interrupted {
        s.push_str("- **interrupted**: results are partial\n");
    }
    s.push('\n');

    s.push_str("## Runtimes\n\n");
    s.push_str("| name | path | version | sha256 | built-in list | self-test |\n");
    s.push_str("|---|---|---|---|---|---|\n");
    for rt in &data.runtimes {
        let st = match &rt.self_test {
            Some(t) if t.passed => "pass".to_string(),
            Some(t) => format!(
                "FAIL (allow: {}, deny: {})",
                t.allow.display(),
                t.deny.display()
            ),
            None => "not run".to_string(),
        };
        s.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            rt.name,
            rt.path,
            rt.version.replace('\n', " "),
            rt.sha256,
            rt.coverage_list,
            st
        ));
    }
    s.push('\n');

    let n = data.runtimes.len();
    for f in &data.fixtures {
        s.push_str(&format!("## fixture: {}\n\n", f.id));
        s.push_str(&format!("{}\n\n", f.title));
        if !f.refs.is_empty() {
            s.push_str(&format!("refs: {}\n\n", f.refs.join(", ")));
        }
        let rules = if f.rules.is_empty() {
            "(none)".to_string()
        } else {
            f.rules.join(", ")
        };
        s.push_str(&format!("rules:   {rules}\n\n"));
        // An invalid fixture is not run on any runtime; show why, no table.
        if let Some(reason) = &f.invalid {
            s.push_str(&format!("invalid: {reason}\n\n"));
            continue;
        }
        if let Some(reason) = &f.skip {
            s.push_str(&format!("skipped: {reason}\n\n"));
        }
        if let Some(stop) = &f.stopped {
            s.push_str(&format!("stopped: {}\n\n", stop.reason));
        }

        // Header.
        s.push_str("| probe |");
        for rt in &data.runtimes {
            // `runc 1.5.3`, not `runc runc version 1.5.3`; the full --version
            // output is in the Runtimes table above.
            let version = crate::coverage::parse_kind_version(&rt.version)
                .map(|(_, v)| v)
                .unwrap_or_else(|| rt.version.lines().next().unwrap_or("").to_string());
            s.push_str(&format!(" {} {} |", rt.name, version));
        }
        s.push_str("  |\n|---|");
        for _ in 0..n {
            s.push_str("---|");
        }
        s.push_str("---|\n");

        // Rows.
        let mut any_covered = false;
        for (i, label) in f.labels.iter().enumerate() {
            let covered = data.runtimes.iter().any(|rt| {
                f.run_for_runtime(&rt.name)
                    .and_then(|run| run.covered.get(i))
                    .copied()
                    .unwrap_or(false)
            });
            let mark = if covered {
                any_covered = true;
                " †"
            } else {
                ""
            };
            s.push_str(&format!("| {label}{mark} |"));
            for rt in &data.runtimes {
                let run = f.run_for_runtime(&rt.name);
                let cell = cell_outcome(f, &rt.name, run, i)
                    .display()
                    .replace('|', "\\|")
                    .replace(['\r', '\n'], " ");
                s.push_str(&format!(" {cell} |"));
            }
            let differs = if row_differs(f, i, &data.runtimes) {
                " <- differs"
            } else {
                ""
            };
            s.push_str(&format!(" {differs} |\n"));
        }
        s.push('\n');
        if any_covered {
            let mut names: Vec<&str> = Vec::new();
            for rt in &data.runtimes {
                if f.runs
                    .iter()
                    .any(|run| run.runtime == rt.name && run.covered.iter().any(|c| *c))
                {
                    names.push(rt.name.as_str());
                }
            }
            s.push_str(&format!(
                "† covered by a built-in allow rule: {}\n\n",
                names.join(", ")
            ));
        }
    }

    if !data.leftovers.is_empty() {
        s.push_str("## Leftovers\n\n");
        for l in &data.leftovers {
            s.push_str(&format!("- {l}\n"));
        }
        s.push('\n');
    }
    s
}

pub fn render_json(data: &ReportData) -> Value {
    let runtimes: Vec<Value> = data
        .runtimes
        .iter()
        .map(|rt| {
            json!({
                "name": rt.name,
                "path": rt.path,
                "version": rt.version,
                "sha256": rt.sha256,
                "coverage_list": rt.coverage_list,
                "self_test": rt.self_test.as_ref().map(|t| json!({
                    "passed": t.passed,
                    "free_char_major": t.free_major,
                    "allow": t.allow.to_json(),
                    "deny": t.deny.to_json(),
                })),
            })
        })
        .collect();

    let fixtures: Vec<Value> = data
        .fixtures
        .iter()
        .map(|f| {
            let probes: Vec<Value> = f
                .labels
                .iter()
                .enumerate()
                .map(|(i, label)| {
                    // An invalid fixture ran nowhere: no cells at all.
                    let runtimes = if f.invalid.is_some() {
                        &data.runtimes[..0]
                    } else {
                        &data.runtimes[..]
                    };
                    let cells: Vec<Value> = runtimes
                        .iter()
                        .map(|rt| {
                            let run = f.run_for_runtime(&rt.name);
                            let outcome = cell_outcome(f, &rt.name, run, i);
                            // A skipped run never happened: nothing to read.
                            let ran = run.filter(|run| run.skip.is_none());
                            json!({
                                "runtime": rt.name,
                                "run_runtime": run.map(|run| run.runtime.clone()),
                                "outcome": outcome.to_json(),
                                "covered_by_builtin": run.and_then(|run| run.covered.get(i).copied()).unwrap_or(false),
                                "config_sha256": run.map(|run| run.config_sha256.clone()),
                                "config": ran.and_then(|run| read_json_artifact(&run.artifact_dir, "config.json")),
                                "container_id": run.map(|run| run.container_id.clone()),
                                "cgroups_path": run.map(|run| run.cgroups_path.clone()),
                                "artifact_dir": run.map(|run| run.artifact_dir.clone()),
                                "calls": run.map(|run| run.calls.iter().map(|c| json!({
                                    "kind": c.kind, "exit": c.exit, "signal": c.signal, "timed_out": c.timed_out,
                                    "stdout": c.stdout, "stderr": c.stderr,
                                    "stdout_text": read_text_artifact(&run.artifact_dir, &c.stdout),
                                    "stderr_text": read_text_artifact(&run.artifact_dir, &c.stderr),
                                })).collect::<Vec<_>>()).unwrap_or_default(),
                                "probe_line": run.and_then(|run| run.probe_lines.get(i)).map(|l| json!({
                                    "ok": l.ok, "errno": l.errno, "name": l.name,
                                    "unlink_errno": l.unlink_errno, "unlink_name": l.unlink_name,
                                })),
                            })
                        })
                        .collect();
                    json!({ "label": label, "cells": cells })
                })
                .collect();
            json!({
                "id": f.id,
                "title": f.title,
                "refs": f.refs,
                "rules": f.rules,
                "skip": f.skip,
                "invalid": f.invalid,
                "stopped": f.stopped.as_ref().map(|stop| &stop.reason),
                "probes": probes,
            })
        })
        .collect();

    json!({
        "tool": { "name": "ociwitness", "version": data.tool_version },
        "run_id": data.run_id,
        "started_at": data.started_at,
        "finished_at": data.finished_at,
        "interrupted": data.interrupted,
        "host": {
            "kernel": data.host.kernel,
            "cgroup_version": data.host.cgroup_version.label(),
            "cgroup_driver": data.host.cgroup_driver,
            "selinux": data.host.selinux,
        },
        "probe": {
            "path": data.probe.path,
            "version": data.probe.version,
            "sha256": data.probe.sha256,
        },
        "runtimes": runtimes,
        "fixtures": fixtures,
        "leftovers": data.leftovers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cell::Outcome;

    fn host() -> HostInfo {
        HostInfo {
            kernel: "test".into(),
            cgroup_version: crate::host::CgroupVersion::V2,
            cgroup_driver: "cgroupfs".into(),
            selinux: "enforcing".into(),
        }
    }

    fn run(runtime: &str, outcomes: Vec<Outcome>, covered: Vec<bool>) -> RunRecord {
        RunRecord {
            runtime: runtime.into(),
            container_id: format!("ow-{runtime}"),
            cgroups_path: format!("/ow/{runtime}"),
            config_sha256: "abc".into(),
            artifact_dir: format!("runs/x/{runtime}"),
            calls: vec![],
            outcomes,
            probe_lines: vec![],
            covered,
            skip: None,
        }
    }

    fn data(fixtures: Vec<FixtureReport>) -> ReportData {
        ReportData {
            tool_version: "0.1.0".into(),
            run_id: "test".into(),
            started_at: "t0".into(),
            finished_at: "t1".into(),
            interrupted: false,
            host: host(),
            probe: ProbeInfo {
                path: "/probe".into(),
                version: "ociwitness-probe 0.1.0".into(),
                sha256: "p".into(),
            },
            runtimes: vec![
                RuntimeReport {
                    name: "runc".into(),
                    path: "/usr/bin/runc".into(),
                    version: "runc version 1.5.3".into(),
                    sha256: "r".into(),
                    coverage_list: "runc 1.5.3 (verified)".into(),
                    self_test: None,
                },
                RuntimeReport {
                    name: "youki".into(),
                    path: "/youki".into(),
                    version: "youki version 0.8.0".into(),
                    sha256: "y".into(),
                    coverage_list: "youki 0.8.0 (verified)".into(),
                    self_test: None,
                },
            ],
            fixtures,
            leftovers: vec![],
        }
    }

    fn fixture(runs: Vec<RunRecord>) -> FixtureReport {
        FixtureReport {
            id: "x".into(),
            title: "Test".into(),
            refs: vec!["youki-dev/youki#3911".into()],
            rules: vec!["allow a *:* rwm".into(), "deny b 8:0 m".into()],
            labels: vec!["mknod b 8:0".into(), "mknod b 8:1".into()],
            skip: None,
            invalid: None,
            stopped: None,
            runs,
        }
    }

    #[test]
    fn skipped_cell_embeds_no_config() {
        // Even with a config.json where the artifact dir points, a run that
        // never happened must not carry one.
        let dir = std::env::temp_dir().join(format!(
            "ow-skipcfg-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.json"), "{\"marker\": true}").unwrap();
        let mut skipped = run("runc", vec![], vec![false, false]);
        skipped.skip = Some("probe self-test failed".into());
        skipped.artifact_dir = dir.to_string_lossy().into_owned();
        let j = render_json(&data(vec![fixture(vec![skipped])]));
        let cell = &j["fixtures"][0]["probes"][0]["cells"][0];
        assert_eq!(cell["config"], Value::Null, "{cell}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn empty_artifact_dir_reads_nothing() {
        // An empty dir must not resolve against the working directory (cargo
        // runs tests from the crate root, which has a Cargo.toml).
        assert_eq!(read_text_artifact("", "Cargo.toml"), "");
        // A JSON file reachable from the working directory by that name.
        let dir = std::env::temp_dir().join(format!(
            "ow-emptydir-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.json"), "{\"marker\": true}").unwrap();
        let cwd = std::env::current_dir().unwrap();
        let rel = format!(
            "{}{}/config.json",
            "../".repeat(cwd.components().count() - 1),
            dir.to_string_lossy().trim_start_matches('/')
        );
        assert!(std::path::Path::new(&rel).exists(), "{rel}");
        assert_eq!(read_json_artifact("", &rel), None);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn table_header_shows_name_and_version_once() {
        let md = render_markdown(&data(vec![fixture(vec![])]));
        assert!(md.contains("| probe | runc 1.5.3 | youki 0.8.0 |"), "{md}");
    }

    #[test]
    fn table_header_falls_back_to_version_line() {
        let mut d = data(vec![fixture(vec![])]);
        d.runtimes[0].version = "mystery-rt build 7".into();
        let md = render_markdown(&d);
        assert!(md.contains("| probe | runc mystery-rt build 7 |"), "{md}");
    }

    #[test]
    fn invalid_fixture_rendered_apart_from_table() {
        let mut f = fixture(vec![]);
        f.invalid = Some("key `majr` was dropped by oci-spec".into());
        let d = data(vec![f]);
        assert!(d.any_invalid());
        let md = render_markdown(&d);
        assert!(md.contains("invalid: key `majr` was dropped by oci-spec"));
        // No outcome table cells for an invalid fixture.
        assert!(!md.contains("skipped: key `majr`"));
        assert!(!md.contains("| mknod b 8:0 |"));
        let j = render_json(&d);
        assert_eq!(
            j["fixtures"][0]["invalid"],
            json!("key `majr` was dropped by oci-spec")
        );
        // Nothing ran, so the JSON carries no cells (not `skipped` cells).
        let probes = j["fixtures"][0]["probes"].as_array().unwrap();
        assert!(!probes.is_empty());
        for p in probes {
            assert_eq!(p["cells"], json!([]), "{p}");
        }
    }

    #[test]
    fn differs_on_two_unmapped_errnos() {
        let runtimes = data(vec![]).runtimes;
        // Both render as "error (errno N)" but with different N: must differ.
        let f = fixture(vec![
            run(
                "runc",
                vec![Outcome::Error {
                    errno: 999,
                    name: "errno 999".into(),
                }],
                vec![false],
            ),
            run(
                "youki",
                vec![Outcome::Error {
                    errno: 998,
                    name: "errno 998".into(),
                }],
                vec![false],
            ),
        ]);
        assert!(row_differs(&f, 0, &runtimes));
        // Same errno, different name text: must NOT differ.
        let f = fixture(vec![
            run(
                "runc",
                vec![Outcome::Error {
                    errno: 5,
                    name: "EIO".into(),
                }],
                vec![false],
            ),
            run(
                "youki",
                vec![Outcome::Error {
                    errno: 5,
                    name: "io error".into(),
                }],
                vec![false],
            ),
        ]);
        assert!(!row_differs(&f, 0, &runtimes));
    }

    #[test]
    fn differs_marker_on_divergent_row() {
        let f = fixture(vec![
            run(
                "runc",
                vec![Outcome::Denied, Outcome::Allowed { errno: None }],
                vec![true, true],
            ),
            run(
                "youki",
                vec![
                    Outcome::Allowed { errno: None },
                    Outcome::Allowed { errno: None },
                ],
                vec![true, true],
            ),
        ]);
        let d = data(vec![f]);
        assert!(row_differs(&d.fixtures[0], 0, &d.runtimes));
        assert!(!row_differs(&d.fixtures[0], 1, &d.runtimes));
        let md = render_markdown(&d);
        assert!(
            md.contains("| mknod b 8:0 † | denied (EPERM) | allowed |  <- differs |"),
            "{md}"
        );
        assert!(
            md.contains("| mknod b 8:1 † | allowed | allowed |  |"),
            "{md}"
        );
        assert!(md.contains("† covered by a built-in allow rule: runc, youki"));
    }

    #[test]
    fn no_differs_when_all_agree() {
        let f = fixture(vec![
            run("runc", vec![Outcome::Allowed { errno: None }], vec![false]),
            run("youki", vec![Outcome::Allowed { errno: None }], vec![false]),
        ]);
        let md = render_markdown(&data(vec![f]));
        assert!(!md.contains("<- differs"));
        assert!(!md.contains('†'));
    }

    #[test]
    fn skipped_cells_do_not_count_as_differs() {
        let f = fixture(vec![
            run("runc", vec![Outcome::Denied], vec![false]),
            RunRecord {
                skip: Some("probe self-test failed".into()),
                outcomes: vec![],
                covered: vec![],
                ..run("youki", vec![], vec![])
            },
        ]);
        let d = data(vec![f]);
        assert!(!row_differs(&d.fixtures[0], 0, &d.runtimes));
        let md = render_markdown(&d);
        assert!(md.contains("skipped: probe self-test failed"));
    }

    #[test]
    fn fixture_skip_shows_in_every_column() {
        let mut f = fixture(vec![]);
        f.skip = Some("needs cgroup v2".into());
        let md = render_markdown(&data(vec![f]));
        assert!(md.contains("skipped: needs cgroup v2"));
        assert_eq!(md.matches("skipped: needs cgroup v2").count(), 5); // reason line + 2 probes x 2 runtimes
    }

    #[test]
    fn rules_line_rendered() {
        let f = fixture(vec![
            run(
                "runc",
                vec![
                    Outcome::Allowed { errno: None },
                    Outcome::Allowed { errno: None },
                ],
                vec![false, false],
            ),
            run(
                "youki",
                vec![
                    Outcome::Allowed { errno: None },
                    Outcome::Allowed { errno: None },
                ],
                vec![false, false],
            ),
        ]);
        let md = render_markdown(&data(vec![f]));
        assert!(md.contains("rules:   allow a *:* rwm, deny b 8:0 m"));
    }

    #[test]
    fn reports_match_reordered_runs_to_runtime_columns() {
        let d = data(vec![fixture(vec![
            run(
                "youki",
                vec![
                    Outcome::Allowed { errno: None },
                    Outcome::Allowed { errno: None },
                ],
                vec![false, false],
            ),
            run(
                "runc",
                vec![Outcome::Denied, Outcome::Allowed { errno: None }],
                vec![false, false],
            ),
        ])]);
        let j = render_json(&d);
        let cells = &j["fixtures"][0]["probes"][0]["cells"];
        assert_eq!(cells[0]["runtime"], "runc");
        assert_eq!(cells[0]["outcome"]["outcome"], "denied (EPERM)");
        assert_eq!(cells[0]["run_runtime"], "runc");
        assert_eq!(cells[0]["artifact_dir"], "runs/x/runc");
        assert_eq!(cells[1]["runtime"], "youki");
        assert_eq!(cells[1]["outcome"]["outcome"], "allowed");
        assert_eq!(cells[1]["run_runtime"], "youki");
        assert_eq!(cells[1]["artifact_dir"], "runs/x/youki");

        let md = render_markdown(&d);
        assert!(md.contains("| mknod b 8:0 | denied (EPERM) | allowed |  <- differs |"));
    }

    #[test]
    fn json_has_config_sha_and_coverage() {
        let f = fixture(vec![
            run("runc", vec![Outcome::Denied], vec![true]),
            run("youki", vec![Outcome::Allowed { errno: None }], vec![true]),
        ]);
        let j = render_json(&data(vec![f]));
        let cell = &j["fixtures"][0]["probes"][0]["cells"][0];
        assert_eq!(cell["runtime"], json!("runc"));
        assert_eq!(cell["outcome"]["outcome"], json!("denied (EPERM)"));
        assert_eq!(cell["covered_by_builtin"], json!(true));
        assert_eq!(cell["config_sha256"], json!("abc"));
        assert_eq!(j["host"]["cgroup_version"], json!("v2"));
    }

    #[test]
    fn leftovers_rendered() {
        let mut d = data(vec![]);
        d.leftovers = vec!["cgroup parent still present: /sys/fs/cgroup/ow-test".into()];
        let md = render_markdown(&d);
        assert!(md.contains("## Leftovers"));
        assert!(md.contains("cgroup parent still present"));
    }
}
