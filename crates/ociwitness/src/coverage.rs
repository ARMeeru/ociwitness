//! "Covered by a built-in rule" marking. Each runtime appends its own default
//! allow rules; a probe on a device those rules cover may get its answer from
//! the runtime's defaults rather than the fixture's rules, so its row is marked.
//!
//! Lists verified from source:
//! - runc 1.5.3 and 1.6.1 use AllowedDevices in `libcontainer/specconv/spec_linux.go`.
//!   Entries with a path are dropped when linux.devices declares that path.
//! - youki 0.8.0 and 0.9.0 keep default_devices (as rwm rules) and
//!   default_allow_devices from `crates/libcgroups/src/common.rs`.
//! - crun 1.31 and 1.32 keep default_devices from `src/libcrun/cgroup-resources.c`.
//!
//! Limit: lists are keyed by the kind and version parsed from `--version` and
//! pinned to those versions; any other runtime or version gets no marking and
//! the report says "no verified list". Add a list when another version is
//! verified from source.

use serde::Serialize;

use crate::fixture::Probe;

#[derive(Debug, Clone, Copy, Serialize)]
pub struct BuiltinRule {
    /// None or 'a' matches any type.
    pub typ: Option<char>,
    pub major: Option<u32>,
    pub minor: Option<u32>,
    pub access: &'static str,
    /// runc drops the rule when linux.devices declares this path.
    pub path: Option<&'static str>,
}

const fn r(
    typ: Option<char>,
    major: Option<u32>,
    minor: Option<u32>,
    access: &'static str,
    path: Option<&'static str>,
) -> BuiltinRule {
    BuiltinRule {
        typ,
        major,
        minor,
        access,
        path,
    }
}

static RUNC: &[BuiltinRule] = &[
    r(Some('c'), None, None, "m", None),
    r(Some('b'), None, None, "m", None),
    r(Some('c'), Some(1), Some(3), "rwm", Some("/dev/null")),
    r(Some('c'), Some(1), Some(8), "rwm", Some("/dev/random")),
    r(Some('c'), Some(1), Some(7), "rwm", Some("/dev/full")),
    r(Some('c'), Some(5), Some(0), "rwm", Some("/dev/tty")),
    r(Some('c'), Some(1), Some(5), "rwm", Some("/dev/zero")),
    r(Some('c'), Some(1), Some(9), "rwm", Some("/dev/urandom")),
    r(Some('c'), Some(136), None, "rwm", None),
    r(Some('c'), Some(5), Some(2), "rwm", None),
    r(Some('c'), Some(10), Some(200), "rwm", None),
];

static YOUKI: &[BuiltinRule] = &[
    r(Some('c'), None, None, "m", None),
    r(Some('b'), None, None, "m", None),
    r(Some('c'), Some(1), Some(3), "rwm", None),
    r(Some('c'), Some(1), Some(5), "rwm", None),
    r(Some('c'), Some(1), Some(7), "rwm", None),
    r(Some('c'), Some(5), Some(0), "rwm", None),
    r(Some('c'), Some(1), Some(9), "rwm", None),
    r(Some('c'), Some(1), Some(8), "rwm", None),
    r(Some('c'), Some(5), Some(1), "rwm", None),
    r(Some('c'), Some(136), None, "rwm", None),
    r(Some('c'), Some(5), Some(2), "rwm", None),
    r(Some('c'), Some(10), Some(200), "rwm", None),
];

static CRUN: &[BuiltinRule] = &[
    r(Some('c'), None, None, "m", None),
    r(Some('b'), None, None, "m", None),
    r(Some('c'), Some(1), Some(3), "rwm", None),
    r(Some('c'), Some(1), Some(8), "rwm", None),
    r(Some('c'), Some(1), Some(7), "rwm", None),
    r(Some('c'), Some(5), Some(0), "rwm", None),
    r(Some('c'), Some(1), Some(5), "rwm", None),
    r(Some('c'), Some(1), Some(9), "rwm", None),
    r(Some('c'), Some(5), Some(1), "rwm", None),
    r(Some('c'), Some(136), None, "rwm", None),
    r(Some('c'), Some(5), Some(2), "rwm", None),
    r(Some('c'), Some(10), Some(200), "rwm", None),
];

/// Parse the runtime kind and version from `--version` output's first line.
/// runc: "runc version 1.5.3 ...", youki: "youki version: 0.8.0 ...",
/// crun: "crun version 1.31 ...". Returns (kind, version) or None.
pub fn parse_kind_version(version_output: &str) -> Option<(String, String)> {
    let first = version_output.lines().next()?;
    let lower = first.to_lowercase();
    let kind = if lower.starts_with("runc") {
        "runc"
    } else if lower.starts_with("youki") {
        "youki"
    } else if lower.starts_with("crun") {
        "crun"
    } else {
        return None;
    };
    let mut tokens = first.split_whitespace();
    while let Some(t) = tokens.next() {
        if t.to_lowercase().starts_with("version") {
            if let Some(v) = tokens.next() {
                let v = v.trim_end_matches(|c: char| !c.is_ascii_digit() && c != '.');
                if !v.is_empty() {
                    return Some((kind.to_string(), v.to_string()));
                }
            }
        }
    }
    None
}

/// Only exact versions checked against the runtime source get a list.
pub fn builtin_rules(kind: &str, version: &str) -> Option<&'static [BuiltinRule]> {
    match (kind, version) {
        ("runc", "1.5.3" | "1.6.1") => Some(RUNC),
        ("youki", "0.8.0" | "0.9.0") => Some(YOUKI),
        ("crun", "1.31" | "1.32") => Some(CRUN),
        _ => None,
    }
}

/// Human-readable coverage-list status for the report.
pub fn coverage_status(kind: &str, version: &str) -> String {
    if builtin_rules(kind, version).is_some() {
        format!("{kind} {version} (verified)")
    } else {
        "no verified list".to_string()
    }
}

fn rule_matches(rule: &BuiltinRule, typ: char, major: u32, minor: u32, needed: &str) -> bool {
    if let Some(t) = rule.typ {
        if t != 'a' && t != typ {
            return false;
        }
    }
    if let Some(m) = rule.major {
        if m != major {
            return false;
        }
    }
    if let Some(m) = rule.minor {
        if m != minor {
            return false;
        }
    }
    needed.chars().all(|c| rule.access.contains(c))
}

/// Is this probe covered by a built-in allow rule of the named runtime kind and
/// version, given the device paths the fixture declares in linux.devices?
pub fn is_covered(
    kind: &str,
    version: &str,
    probe: &Probe,
    declared: &[(String, char, u32, u32)],
) -> bool {
    let rules = match builtin_rules(kind, version) {
        Some(r) => r,
        None => return false,
    };
    let (typ, major, minor) = match probe.device(declared) {
        Some(d) => d,
        None => return false,
    };
    let needed = probe.needed_access();
    let declared_paths: Vec<&str> = declared.iter().map(|(p, _, _, _)| p.as_str()).collect();
    rules.iter().any(|rule| {
        // runc drops a built-in allow when the fixture declares that path.
        if let Some(p) = rule.path {
            if declared_paths.contains(&p) {
                return false;
            }
        }
        rule_matches(rule, typ, major, minor, needed)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::{Probe, ProbeKind};

    fn mknod(typ: char, major: u32, minor: u32) -> Probe {
        Probe {
            kind: ProbeKind::Mknod {
                devtype: typ,
                major,
                minor,
            },
        }
    }
    fn open(path: &str, access: &str) -> Probe {
        Probe {
            kind: ProbeKind::Open {
                path: path.into(),
                access: access.into(),
            },
        }
    }
    fn declared(path: &str, typ: char, major: u32, minor: u32) -> Vec<(String, char, u32, u32)> {
        vec![(path.to_string(), typ, major, minor)]
    }

    /// Both releases of each runtime have the same built-in rules.
    fn cov(rt: &str, p: &Probe, d: &[(String, char, u32, u32)]) -> bool {
        let (old, new) = match rt {
            "runc" => ("1.5.3", "1.6.1"),
            "youki" => ("0.8.0", "0.9.0"),
            "crun" => ("1.31", "1.32"),
            _ => return is_covered(rt, "0.0.0", p, d),
        };
        let covered = is_covered(rt, new, p, d);
        assert_eq!(covered, is_covered(rt, old, p, d), "{rt} {new} vs {old}");
        covered
    }

    #[test]
    fn mknod_covered_by_wildcard_m_everywhere() {
        for rt in ["runc", "youki", "crun"] {
            assert!(cov(rt, &mknod('b', 8, 0), &[]), "{rt} b 8:0");
            assert!(cov(rt, &mknod('c', 3, 0), &[]), "{rt} c 3:0");
        }
    }

    #[test]
    fn open_control_not_covered() {
        for rt in ["runc", "youki", "crun"] {
            assert!(
                !cov(
                    rt,
                    &open("/dev/ociwitness-c-3-0", "r"),
                    &declared("/dev/ociwitness-c-3-0", 'c', 3, 0)
                ),
                "{rt} c 3:0"
            );
            assert!(
                !cov(
                    rt,
                    &open("/dev/fuse", "r"),
                    &declared("/dev/fuse", 'c', 10, 229)
                ),
                "{rt} fuse"
            );
        }
    }

    #[test]
    fn default_nodes_covered() {
        for rt in ["runc", "youki", "crun"] {
            assert!(cov(rt, &open("/dev/null", "r"), &[]), "{rt} null");
            assert!(cov(rt, &open("/dev/zero", "w"), &[]), "{rt} zero");
        }
    }

    #[test]
    fn runc_drops_declared_default_path() {
        let d = declared("/dev/null", 'c', 1, 3);
        let p = open("/dev/null", "r");
        assert!(!cov("runc", &p, &d));
        assert!(cov("youki", &p, &d));
        assert!(cov("crun", &p, &d));
        assert!(cov("runc", &p, &[]));
    }

    #[test]
    fn console_5_1_youki_crun_not_runc() {
        let d = declared("/dev/console", 'c', 5, 1);
        let p = open("/dev/console", "r");
        assert!(!cov("runc", &p, &d));
        assert!(cov("youki", &p, &d));
        assert!(cov("crun", &p, &d));
    }

    #[test]
    fn access_must_be_granted() {
        let d = declared("/dev/ociwitness-c-3-0", 'c', 3, 0);
        assert!(!cov("runc", &open("/dev/ociwitness-c-3-0", "r"), &d));
        assert!(cov("runc", &mknod('c', 3, 0), &[]));
    }

    #[test]
    fn pts_and_tun_covered() {
        for rt in ["runc", "youki", "crun"] {
            assert!(
                cov(
                    rt,
                    &open("/dev/pts/0", "rw"),
                    &declared("/dev/pts/0", 'c', 136, 0)
                ),
                "{rt} pts"
            );
            assert!(
                cov(
                    rt,
                    &open("/dev/net/tun", "rw"),
                    &declared("/dev/net/tun", 'c', 10, 200)
                ),
                "{rt} tun"
            );
        }
    }

    #[test]
    fn unknown_runtime_not_marked() {
        assert!(!cov("someother", &mknod('b', 8, 0), &[]));
        assert!(builtin_rules("someother", "0.0.0").is_none());
    }

    #[test]
    fn type_mismatch_not_covered() {
        for rt in ["runc", "youki", "crun"] {
            assert!(cov(rt, &mknod('b', 1, 3), &[]));
        }
        let d = declared("/dev/blk13", 'b', 1, 3);
        for rt in ["runc", "youki", "crun"] {
            assert!(!cov(rt, &open("/dev/blk13", "r"), &d), "{rt}");
        }
    }

    #[test]
    fn parse_kind_version_from_real_output() {
        assert_eq!(
            parse_kind_version("runc version 1.5.3\ncommit: 1.fc45"),
            Some(("runc".into(), "1.5.3".into()))
        );
        assert_eq!(
            parse_kind_version("youki version: 0.8.0\ncommit: 0.8.0-92ea"),
            Some(("youki".into(), "0.8.0".into()))
        );
        assert_eq!(
            parse_kind_version("crun version 1.31\ncommit: a849"),
            Some(("crun".into(), "1.31".into()))
        );
        assert_eq!(parse_kind_version("something else 1.0"), None);
    }

    #[test]
    fn unverified_version_gets_no_list() {
        // A runc 1.4.0 must not borrow the 1.5.3 list.
        assert!(builtin_rules("runc", "1.4.0").is_none());
        assert!(!is_covered("runc", "1.4.0", &mknod('b', 8, 0), &[]));
        assert_eq!(coverage_status("runc", "1.4.0"), "no verified list");
        assert_eq!(coverage_status("runc", "1.5.3"), "runc 1.5.3 (verified)");
        // A binary named runc but reporting a different version is not marked.
        assert!(builtin_rules("runc", "1.5.3").is_some());
    }
}
