//! Fixture parsing: one TOML file = one question asked of every runtime.
//! See FIXTURES.md. A fixture holds no expected answer.

use anyhow::{bail, Context, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CgroupReq {
    V1,
    V2,
    Any,
}

#[derive(Debug, Clone, Default)]
pub struct Requires {
    pub cgroup: Option<CgroupReq>,
    pub free_char_majors: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeKind {
    /// mknod("/dev/ociwitness-node", S_IFBLK or S_IFCHR, makedev(M, m))
    Mknod {
        devtype: char,
        major: u32,
        minor: u32,
    },
    /// open(path, O_RDONLY/O_WRONLY/O_RDWR | O_NONBLOCK | O_NOCTTY)
    Open { path: String, access: String },
}

#[derive(Debug, Clone)]
pub struct Probe {
    pub kind: ProbeKind,
}

/// Nodes every runtime creates, with their numbers, for open-probe labels
/// and the undeclared-node check.
pub const DEFAULT_NODES: &[(&str, char, u32, u32)] = &[
    ("/dev/null", 'c', 1, 3),
    ("/dev/zero", 'c', 1, 5),
    ("/dev/full", 'c', 1, 7),
    ("/dev/random", 'c', 1, 8),
    ("/dev/urandom", 'c', 1, 9),
    ("/dev/tty", 'c', 5, 0),
];

impl Probe {
    /// Table label, e.g. `mknod b 8:0` or `open r /dev/fuse (c 10:229)`.
    /// `declared` maps device paths from linux.devices to (type, major, minor).
    pub fn label(&self, declared: &[(String, char, u32, u32)]) -> String {
        match &self.kind {
            ProbeKind::Mknod {
                devtype,
                major,
                minor,
            } => {
                format!("mknod {devtype} {major}:{minor}")
            }
            ProbeKind::Open { path, access } => match self.device(declared) {
                Some((t, ma, mi)) => format!("open {access} {path} ({t} {ma}:{mi})"),
                None => format!("open {access} {path}"),
            },
        }
    }

    /// The access a device cgroup rule must grant for this probe.
    pub fn needed_access(&self) -> &'static str {
        match &self.kind {
            ProbeKind::Mknod { .. } => "m",
            ProbeKind::Open { access, .. } => match access.as_str() {
                "w" => "w",
                "rw" => "rw",
                _ => "r",
            },
        }
    }

    /// (type, major, minor) the probe acts on, when it names one concrete device.
    pub fn device(&self, declared: &[(String, char, u32, u32)]) -> Option<(char, u32, u32)> {
        match &self.kind {
            ProbeKind::Mknod {
                devtype,
                major,
                minor,
            } => Some((*devtype, *major, *minor)),
            ProbeKind::Open { path, .. } => declared
                .iter()
                .find(|(p, _, _, _)| p == path)
                .map(|(_, t, ma, mi)| (*t, *ma, *mi))
                .or_else(|| {
                    DEFAULT_NODES
                        .iter()
                        .find(|(p, _, _, _)| p == path)
                        .map(|(_, t, ma, mi)| (*t, *ma, *mi))
                }),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Fixture {
    /// File name without .toml.
    pub id: String,
    pub title: String,
    pub refs: Vec<String>,
    pub requires: Requires,
    /// The [spec] patch table, keys spelled exactly as in config.json.
    pub patch: toml::Table,
    pub probes: Vec<Probe>,
}

/// Parse and structurally validate one fixture. Spec-level checks (owned
/// fields, the field allowlist, unknown keys, device node paths, capabilities,
/// undeclared nodes) happen later against the merged config.
pub fn parse_fixture(id: &str, text: &str) -> Result<Fixture> {
    let table: toml::Table =
        toml::from_str(text).with_context(|| format!("fixture {id}: invalid TOML"))?;

    for key in table.keys() {
        if !matches!(
            key.as_str(),
            "title" | "refs" | "requires" | "spec" | "probe"
        ) {
            bail!("fixture {id}: unknown key `{key}`");
        }
    }

    let title = table
        .get("title")
        .and_then(|v| v.as_str())
        .with_context(|| format!("fixture {id}: `title` is required and must be a string"))?
        .to_string();

    let mut refs = Vec::new();
    if let Some(v) = table.get("refs") {
        let arr = v
            .as_array()
            .with_context(|| format!("fixture {id}: `refs` must be an array"))?;
        for r in arr {
            refs.push(
                r.as_str()
                    .with_context(|| format!("fixture {id}: `refs` entries must be strings"))?
                    .to_string(),
            );
        }
    }

    let mut requires = Requires::default();
    if let Some(v) = table.get("requires") {
        let t = v
            .as_table()
            .with_context(|| format!("fixture {id}: `requires` must be a table"))?;
        for key in t.keys() {
            if !matches!(key.as_str(), "cgroup" | "free_char_majors") {
                bail!("fixture {id}: unknown requires key `{key}`");
            }
        }
        if let Some(c) = t.get("cgroup") {
            requires.cgroup = Some(match c.as_str() {
                Some("v1") => CgroupReq::V1,
                Some("v2") => CgroupReq::V2,
                Some("any") => CgroupReq::Any,
                _ => bail!("fixture {id}: requires.cgroup must be \"v1\", \"v2\" or \"any\""),
            });
        }
        if let Some(m) = t.get("free_char_majors") {
            let arr = m.as_array().with_context(|| {
                format!("fixture {id}: requires.free_char_majors must be an array")
            })?;
            for n in arr {
                let n = n.as_integer().with_context(|| {
                    format!("fixture {id}: requires.free_char_majors entries must be integers")
                })?;
                if !(0..=511).contains(&n) {
                    bail!("fixture {id}: char major {n} out of range 0..=511");
                }
                requires.free_char_majors.push(n as u32);
            }
        }
    }

    let patch = match table.get("spec") {
        Some(v) => v
            .as_table()
            .with_context(|| format!("fixture {id}: `spec` must be a table"))?
            .clone(),
        None => toml::Table::new(),
    };

    let probe_arr = table
        .get("probe")
        .and_then(|v| v.as_array())
        .with_context(|| format!("fixture {id}: at least one [[probe]] is required"))?;
    if probe_arr.is_empty() {
        bail!("fixture {id}: at least one [[probe]] is required");
    }
    let mut probes = Vec::new();
    for (i, p) in probe_arr.iter().enumerate() {
        let t = p
            .as_table()
            .with_context(|| format!("fixture {id}: probe {} must be a table", i + 1))?;
        probes.push(parse_probe(id, i, t)?);
    }

    Ok(Fixture {
        id: id.to_string(),
        title,
        refs,
        requires,
        patch,
        probes,
    })
}

fn parse_probe(fixture_id: &str, idx: usize, t: &toml::Table) -> Result<Probe> {
    let ctx = |msg: &str| format!("fixture {fixture_id}: probe {}: {msg}", idx + 1);
    for key in t.keys() {
        if !matches!(key.as_str(), "mknod" | "open" | "access") {
            bail!("{}", ctx(&format!("unknown key `{key}`")));
        }
    }
    let has_mknod = t.contains_key("mknod");
    let has_open = t.contains_key("open");
    if has_mknod == has_open {
        bail!("{}", ctx("exactly one of `mknod` or `open` is required"));
    }
    if has_mknod {
        if t.contains_key("access") {
            bail!("{}", ctx("`access` only applies to `open` probes"));
        }
        let s = t["mknod"]
            .as_str()
            .with_context(|| ctx("`mknod` must be a string"))?;
        let parts: Vec<&str> = s.split_whitespace().collect();
        if parts.len() != 2 {
            bail!(
                "{}",
                ctx(&format!("`mknod` must look like \"b 8:0\", got `{s}`"))
            );
        }
        let devtype = match parts[0] {
            "b" => 'b',
            "c" => 'c',
            _ => bail!(
                "{}",
                ctx(&format!(
                    "mknod type must be `b` or `c`, got `{}`",
                    parts[0]
                ))
            ),
        };
        let nums: Vec<&str> = parts[1].split(':').collect();
        if nums.len() != 2 {
            bail!(
                "{}",
                ctx(&format!(
                    "mknod numbers must look like `8:0`, got `{}`",
                    parts[1]
                ))
            );
        }
        let major: u32 = nums[0]
            .parse()
            .with_context(|| ctx("major must be a number"))?;
        let minor: u32 = nums[1]
            .parse()
            .with_context(|| ctx("minor must be a number"))?;
        Ok(Probe {
            kind: ProbeKind::Mknod {
                devtype,
                major,
                minor,
            },
        })
    } else {
        let path = t["open"]
            .as_str()
            .with_context(|| ctx("`open` must be a string"))?;
        if !path.starts_with('/') {
            bail!("{}", ctx("open path must be absolute"));
        }
        let access = match t.get("access") {
            Some(v) => match v.as_str() {
                Some(a @ ("r" | "w" | "rw")) => a.to_string(),
                _ => bail!("{}", ctx("`access` must be \"r\", \"w\" or \"rw\"")),
            },
            None => "r".to_string(),
        };
        Ok(Probe {
            kind: ProbeKind::Open {
                path: path.to_string(),
                access,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MKNOD_FIXTURE: &str =
        include_str!("../../../fixtures/devices/mknod-deny-under-allow-all.toml");
    const HOLE_FIXTURE: &str =
        include_str!("../../../fixtures/devices/wildcard-allow-with-hole.toml");
    const DENY_FIXTURE: &str =
        include_str!("../../../fixtures/devices/wildcard-deny-after-specific-allow.toml");

    #[test]
    fn bundled_fixtures_parse() {
        for (id, text) in [
            ("mknod-deny-under-allow-all", MKNOD_FIXTURE),
            ("wildcard-allow-with-hole", HOLE_FIXTURE),
            ("wildcard-deny-after-specific-allow", DENY_FIXTURE),
        ] {
            let f = parse_fixture(id, text).unwrap();
            assert_eq!(f.id, id);
            assert!(!f.title.is_empty());
            assert_eq!(f.refs, vec!["youki-dev/youki#3911"]);
            assert_eq!(f.probes.len(), 2);
        }
    }

    #[test]
    fn mknod_probe_fields() {
        let f = parse_fixture("x", MKNOD_FIXTURE).unwrap();
        assert_eq!(
            f.probes[0].kind,
            ProbeKind::Mknod {
                devtype: 'b',
                major: 8,
                minor: 0
            }
        );
        assert_eq!(
            f.probes[1].kind,
            ProbeKind::Mknod {
                devtype: 'b',
                major: 8,
                minor: 1
            }
        );
        assert_eq!(f.requires.cgroup, Some(CgroupReq::V2));
        assert!(f.requires.free_char_majors.is_empty());
    }

    #[test]
    fn open_probe_fields_and_requires() {
        let f = parse_fixture("x", HOLE_FIXTURE).unwrap();
        assert_eq!(
            f.probes[0].kind,
            ProbeKind::Open {
                path: "/dev/fuse".into(),
                access: "r".into()
            }
        );
        assert_eq!(f.requires.free_char_majors, vec![3]);
    }

    #[test]
    fn labels() {
        let f = parse_fixture("x", HOLE_FIXTURE).unwrap();
        let declared = vec![
            ("/dev/fuse".to_string(), 'c', 10, 229),
            ("/dev/ociwitness-c-3-0".to_string(), 'c', 3, 0),
        ];
        assert_eq!(f.probes[0].label(&declared), "open r /dev/fuse (c 10:229)");
        assert_eq!(
            f.probes[1].label(&declared),
            "open r /dev/ociwitness-c-3-0 (c 3:0)"
        );
        let f = parse_fixture("x", MKNOD_FIXTURE).unwrap();
        assert_eq!(f.probes[0].label(&[]), "mknod b 8:0");
        // A default node resolves without a declaration.
        let p = Probe {
            kind: ProbeKind::Open {
                path: "/dev/null".into(),
                access: "w".into(),
            },
        };
        assert_eq!(p.label(&[]), "open w /dev/null (c 1:3)");
    }

    #[test]
    fn probe_needs_exactly_one_kind() {
        let err = parse_fixture(
            "x",
            "title = \"t\"\n[[probe]]\nmknod = \"b 8:0\"\nopen = \"/dev/null\"\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("exactly one"), "{err}");
        let err = parse_fixture("x", "title = \"t\"\n[[probe]]\n").unwrap_err();
        assert!(err.to_string().contains("exactly one"), "{err}");
    }

    #[test]
    fn probe_unknown_key_rejected() {
        let err = parse_fixture(
            "x",
            "title = \"t\"\n[[probe]]\nmknod = \"b 8:0\"\nmajor = 8\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("unknown key `major`"), "{err}");
    }

    #[test]
    fn bad_mknod_strings_rejected() {
        for bad in ["a 8:0", "b 8", "b 8:0:1", "b x:0", "b 8:-1", "b  8:0 extra"] {
            let text = format!("title = \"t\"\n[[probe]]\nmknod = \"{bad}\"\n");
            assert!(parse_fixture("x", &text).is_err(), "accepted `{bad}`");
        }
    }

    #[test]
    fn bad_open_access_rejected() {
        let text = "title = \"t\"\n[[probe]]\nopen = \"/dev/null\"\naccess = \"x\"\n";
        assert!(parse_fixture("x", text).is_err());
        let text = "title = \"t\"\n[[probe]]\nopen = \"dev/null\"\n";
        assert!(parse_fixture("x", text).is_err());
    }

    #[test]
    fn top_level_unknown_key_rejected() {
        let err = parse_fixture(
            "x",
            "title = \"t\"\n titel = \"oops\"\n[[probe]]\nmknod = \"b 8:0\"\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("unknown key"), "{err}");
    }

    #[test]
    fn title_and_probe_required() {
        assert!(parse_fixture("x", "[[probe]]\nmknod = \"b 8:0\"\n").is_err());
        assert!(parse_fixture("x", "title = \"t\"\n").is_err());
    }

    #[test]
    fn bad_requires_rejected() {
        let text = "title = \"t\"\n[requires]\ncgroup = \"v3\"\n[[probe]]\nmknod = \"b 8:0\"\n";
        assert!(parse_fixture("x", text).is_err());
        let text =
            "title = \"t\"\n[requires]\nfree_char_majors = [\"3\"]\n[[probe]]\nmknod = \"b 8:0\"\n";
        assert!(parse_fixture("x", text).is_err());
        let text = "title = \"t\"\n[requires]\ncgroups = \"v2\"\n[[probe]]\nmknod = \"b 8:0\"\n";
        assert!(parse_fixture("x", text).is_err());
    }

    #[test]
    fn needed_access_and_device() {
        let mknod = Probe {
            kind: ProbeKind::Mknod {
                devtype: 'b',
                major: 8,
                minor: 0,
            },
        };
        assert_eq!(mknod.needed_access(), "m");
        assert_eq!(mknod.device(&[]), Some(('b', 8, 0)));
        let open = Probe {
            kind: ProbeKind::Open {
                path: "/dev/fuse".into(),
                access: "rw".into(),
            },
        };
        assert_eq!(open.needed_access(), "rw");
        let declared = vec![("/dev/fuse".to_string(), 'c', 10, 229)];
        assert_eq!(open.device(&declared), Some(('c', 10, 229)));
    }
}
