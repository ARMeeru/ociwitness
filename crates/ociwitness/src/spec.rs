//! Building the final config.json: base oci-spec default + the fixture's
//! [spec] patch, with the tool-owned fields set and the pre-run checks.
//!
//! Merge rules (FIXTURES.md): tables merge key by key recursively; every other
//! value, arrays included, replaces the base value whole. Capability arrays are
//! written sorted so config.json compares equal across runtimes.

use anyhow::{bail, Context, Result};
use oci_spec::runtime::Spec;
use serde_json::{json, Value};

use crate::fixture::{Fixture, ProbeKind, DEFAULT_NODES};

/// Fields the tool owns; a fixture that sets any of them is rejected.
const OWNED: &[&[&str]] = &[
    &["root"],
    &["process", "args"],
    &["process", "terminal"],
    &["process", "cwd"],
    &["linux", "cgroupsPath"],
];

pub const PROBE_ARGS: &[&str] = &["/ociwitness/probe", "/ociwitness/probes.json"];
pub const OUT_MOUNT_DEST: &str = "/ociwitness/out";

/// Convert a TOML value to JSON. TOML has no null; datetimes have no meaning
/// in an OCI config and are rejected.
pub fn toml_to_json(v: &toml::Value) -> Result<Value> {
    Ok(match v {
        toml::Value::String(s) => json!(s),
        toml::Value::Integer(i) => json!(i),
        toml::Value::Float(f) => json!(f),
        toml::Value::Boolean(b) => json!(b),
        toml::Value::Datetime(d) => bail!("datetime value `{d}` has no meaning in an OCI config"),
        toml::Value::Array(a) => Value::Array(a.iter().map(toml_to_json).collect::<Result<_>>()?),
        toml::Value::Table(t) => {
            let mut m = serde_json::Map::new();
            for (k, v) in t {
                m.insert(k.clone(), toml_to_json(v)?);
            }
            Value::Object(m)
        }
    })
}

/// The only parts of the config a fixture may set: capabilities, device nodes
/// and device cgroup rules. Everything else is refused, because the tool runs
/// as root and other fields reach outside its own paths (hooks run commands on
/// the host, mounts bind host paths, sysctls change kernel settings).
const ALLOWED: &[&[&str]] = &[
    &["process", "capabilities"],
    &["linux", "devices"],
    &["linux", "resources", "devices"],
];

/// Reject any patch key outside ALLOWED, and a non-table on the way to one
/// (which would also break the owned-field writes in build_template).
pub fn check_allowed_fields(patch: &Value) -> Result<()> {
    fn walk(v: &Value, path: &mut Vec<String>) -> Result<()> {
        let starts = |a: &[&str]| a.iter().zip(path.iter()).all(|(x, y)| x == y);
        if ALLOWED.iter().any(|a| a.len() == path.len() && starts(a)) {
            return Ok(());
        }
        if !ALLOWED.iter().any(|a| a.len() > path.len() && starts(a)) {
            bail!(
                "fixture sets `{}`, but [spec] may only set process.capabilities, \
                 linux.devices and linux.resources.devices",
                path.join(".")
            );
        }
        let Value::Object(m) = v else {
            bail!("fixture [spec].{} must be a table, got {v}", path.join("."));
        };
        for (k, v) in m {
            path.push(k.clone());
            walk(v, path)?;
            path.pop();
        }
        Ok(())
    }
    walk(patch, &mut Vec::new())
}

/// Reject a patch that touches a tool-owned field.
pub fn check_owned_fields(patch: &Value) -> Result<()> {
    fn walk(v: &Value, path: &[String]) -> Result<()> {
        for owned in OWNED {
            let owned: Vec<String> = owned.iter().map(|s| s.to_string()).collect();
            if path.len() >= owned.len() && path[..owned.len()] == owned[..] {
                bail!("fixture sets tool-owned field `{}`", owned.join("."));
            }
        }
        if let Value::Object(m) = v {
            for (k, v) in m {
                let mut p = path.to_vec();
                p.push(k.clone());
                walk(v, &p)?;
            }
        }
        Ok(())
    }
    walk(patch, &[])
}

/// Tables merge key by key recursively; everything else replaces whole.
pub fn merge(base: &mut Value, patch: &Value) {
    match (base, patch) {
        (Value::Object(b), Value::Object(p)) => {
            for (k, v) in p {
                merge(b.entry(k.clone()).or_insert(Value::Null), v);
            }
        }
        (b, p) => *b = p.clone(),
    }
}

/// Verify every key from the patch survived the oci-spec round trip. oci-spec
/// ignores fields it does not know, so a typo such as `majr = 0` would be
/// dropped silently; this catches it.
pub fn check_patch_keys(patch: &Value, roundtrip: &Value, path: &str) -> Result<()> {
    match (patch, roundtrip) {
        (Value::Object(p), Value::Object(r)) => {
            for (k, v) in p {
                let sub = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                let rv = r.get(k).with_context(|| {
                    format!("key `{sub}` was dropped by oci-spec (unknown or misspelled key)")
                })?;
                check_patch_keys(v, rv, &sub)?;
            }
            Ok(())
        }
        (Value::Array(p), Value::Array(r)) => {
            // Capability sets are a HashSet in oci-spec: compare as sorted sets.
            if path.starts_with("process.capabilities") {
                let mut ps: Vec<&Value> = p.iter().collect();
                let mut rs: Vec<&Value> = r.iter().collect();
                let key = |v: &Value| v.as_str().unwrap_or("").to_string();
                ps.sort_by_key(|v| key(v));
                rs.sort_by_key(|v| key(v));
                if ps.len() != rs.len() {
                    bail!("capability set `{path}` changed size through oci-spec");
                }
                for (a, b) in ps.iter().zip(rs.iter()) {
                    if a != b {
                        bail!("capability set `{path}` changed through oci-spec");
                    }
                }
                return Ok(());
            }
            if p.len() != r.len() {
                bail!("array `{path}` changed size through oci-spec");
            }
            for (i, (a, b)) in p.iter().zip(r.iter()).enumerate() {
                check_patch_keys(a, b, &format!("{path}[{i}]"))?;
            }
            Ok(())
        }
        (p, r) => {
            if p != r {
                bail!("value at `{path}` changed through oci-spec: {p} -> {r}");
            }
            Ok(())
        }
    }
}

/// Sort every capability array in the config JSON so bytes are deterministic.
pub fn sort_capabilities(config: &mut Value) {
    if let Some(caps) = config
        .get_mut("process")
        .and_then(|p| p.get_mut("capabilities"))
        .and_then(|c| c.as_object_mut())
    {
        for set in [
            "bounding",
            "effective",
            "permitted",
            "inheritable",
            "ambient",
        ] {
            if let Some(Value::Array(a)) = caps.get_mut(set) {
                a.sort_by(|x, y| x.as_str().unwrap_or("").cmp(y.as_str().unwrap_or("")));
            }
        }
    }
}

/// Build the per-fixture config template: base default + patch + owned fields,
/// validated through oci-spec, capability arrays sorted. `linux.cgroupsPath`
/// is left as a placeholder and set per cell; `root.path` is the shared bundle
/// rootfs, identical across runtimes.
pub fn build_template(fixture: &Fixture, rootfs_path: &str) -> Result<Value> {
    let patch = toml_to_json(&toml::Value::Table(fixture.patch.clone()))?;
    check_owned_fields(&patch)?;
    check_allowed_fields(&patch)?;

    let mut base = serde_json::to_value(Spec::default()).context("serialize base spec")?;
    merge(&mut base, &patch);

    // Tool-owned fields.
    base["root"] = json!({ "path": rootfs_path, "readonly": true });
    base["process"]["args"] = json!(PROBE_ARGS);
    base["process"]["terminal"] = json!(false);
    base["process"]["cwd"] = json!("/");
    base["linux"]["cgroupsPath"] = json!("/PLACEHOLDER");

    let spec: Spec = serde_json::from_value(base.clone()).with_context(|| {
        format!(
            "fixture {}: merged config is not a valid OCI spec",
            fixture.id
        )
    })?;
    let mut roundtrip = serde_json::to_value(&spec).context("round-trip spec")?;
    check_patch_keys(&patch, &roundtrip, "")?;
    sort_capabilities(&mut roundtrip);
    Ok(roundtrip)
}

/// Append the per-run results bind mount after the fixture patch, so a fixture
/// that replaces `mounts` cannot remove it.
pub fn add_out_mount(config: &mut Value, source: &str) {
    let mount = json!({
        "destination": OUT_MOUNT_DEST,
        "type": "bind",
        "source": source,
        "options": ["rbind", "rw"],
    });
    match config.get_mut("mounts") {
        Some(Value::Array(a)) => a.push(mount),
        _ => config["mounts"] = json!([mount]),
    }
}

/// Devices declared in linux.devices, as (path, type, major, minor).
pub fn declared_devices(config: &Value) -> Vec<(String, char, u32, u32)> {
    let mut out = Vec::new();
    if let Some(Value::Array(devs)) = config.get("linux").and_then(|l| l.get("devices")) {
        for d in devs {
            let path = d["path"].as_str().unwrap_or("").to_string();
            let t = match d["type"].as_str() {
                Some("b") => 'b',
                _ => 'c',
            };
            // A number that is not a valid u32 is left out rather than
            // converted, so no label shows a device the fixture did not name.
            let num = |k: &str| d[k].as_u64().and_then(|v| u32::try_from(v).ok());
            if let (Some(ma), Some(mi)) = (num("major"), num("minor")) {
                out.push((path, t, ma, mi));
            }
        }
    }
    out
}

/// Render linux.resources.devices as compact rule strings for the report,
/// e.g. `allow a *:* rwm`, `deny b 8:0 m`.
pub fn render_rules(config: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(Value::Array(rules)) = config
        .get("linux")
        .and_then(|l| l.get("resources"))
        .and_then(|r| r.get("devices"))
    {
        for r in rules {
            let verb = if r["allow"].as_bool().unwrap_or(false) {
                "allow"
            } else {
                "deny"
            };
            let typ = r["type"].as_str().unwrap_or("a");
            let major = r["major"]
                .as_i64()
                .map(|v| v.to_string())
                .unwrap_or_else(|| "*".into());
            let minor = r["minor"]
                .as_i64()
                .map(|v| v.to_string())
                .unwrap_or_else(|| "*".into());
            let access = r["access"].as_str().unwrap_or("rwm");
            out.push(format!("{verb} {typ} {major}:{minor} {access}"));
        }
    }
    out
}

/// Pre-run checks against the merged config: device node paths, CAP_MKNOD,
/// undeclared nodes. Unknown keys, owned fields and the allowlist are checked
/// in build_template.
pub fn validate(fixture: &Fixture, config: &Value) -> Result<()> {
    let declared = declared_devices(config);

    // Only block and char nodes: a FIFO's ENXIO (no reader) would read as
    // "allowed by the device cgroup", and `u` is the same node as `c`.
    if let Some(Value::Array(devs)) = config.get("linux").and_then(|l| l.get("devices")) {
        for d in devs {
            for k in ["major", "minor"] {
                if d[k].as_u64().and_then(|v| u32::try_from(v).ok()).is_none() {
                    bail!(
                        "fixture {}: device number {k} = {} of `{}` must be 0 to {}",
                        fixture.id,
                        d[k],
                        d["path"].as_str().unwrap_or(""),
                        u32::MAX
                    );
                }
            }
            let typ = d["type"].as_str().unwrap_or("");
            if typ != "b" && typ != "c" {
                bail!(
                    "fixture {}: device node type `{typ}` is not supported (use b or c)",
                    fixture.id
                );
            }
        }
    }

    // Device nodes are created by the runtime as root: keep them under /dev,
    // with no `..` that could resolve outside the container's /dev.
    for (path, _, _, _) in &declared {
        let rest = path.strip_prefix("/dev/").unwrap_or("");
        if rest.is_empty() || rest.split('/').any(|c| c == ".." || c.is_empty()) {
            bail!(
                "fixture {}: device node path `{path}` must be under /dev/ with no `..`",
                fixture.id
            );
        }
    }

    let caps = config.get("process").and_then(|p| p.get("capabilities"));
    let has_mknod_cap = |set: &str| -> bool {
        caps.and_then(|c| c.get(set))
            .and_then(|s| s.as_array())
            .map(|a| a.iter().any(|v| v.as_str() == Some("CAP_MKNOD")))
            .unwrap_or(false)
    };

    for (i, probe) in fixture.probes.iter().enumerate() {
        match &probe.kind {
            ProbeKind::Mknod { .. } => {
                // 3. CAP_MKNOD must be in bounding, effective and permitted.
                for set in ["bounding", "effective", "permitted"] {
                    if !has_mknod_cap(set) {
                        bail!(
                            "fixture {}: probe {} is mknod but CAP_MKNOD is missing from the {set} set",
                            fixture.id, i + 1
                        );
                    }
                }
            }
            ProbeKind::Open { path, .. } => {
                // 4. The node must be declared or one every runtime creates.
                let known = declared.iter().any(|(p, _, _, _)| p == path)
                    || DEFAULT_NODES.iter().any(|(p, _, _, _)| p == path);
                if !known {
                    bail!(
                        "fixture {}: probe {} opens undeclared node `{path}` (not in linux.devices and not a default node)",
                        fixture.id, i + 1
                    );
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::parse_fixture;

    fn template(patch: &str) -> Value {
        let text = format!("title = \"t\"\n[[probe]]\nmknod = \"b 8:0\"\n{patch}");
        let f = parse_fixture("x", &text).unwrap();
        build_template(&f, "/rootfs").unwrap()
    }

    #[test]
    fn tables_merge_recursively() {
        let mut base = json!({"a": {"x": 1, "y": 2}, "b": 3});
        merge(&mut base, &json!({"a": {"y": 9, "z": 4}}));
        assert_eq!(base, json!({"a": {"x": 1, "y": 9, "z": 4}, "b": 3}));
    }

    #[test]
    fn arrays_replace_whole() {
        let mut base = json!({"rules": [1, 2, 3]});
        merge(&mut base, &json!({"rules": [9]}));
        assert_eq!(base, json!({"rules": [9]}));
    }

    #[test]
    fn scalars_replace() {
        let mut base = json!({"a": 1, "s": "old"});
        merge(&mut base, &json!({"a": 2, "s": "new"}));
        assert_eq!(base, json!({"a": 2, "s": "new"}));
    }

    #[test]
    fn owned_fields_rejected() {
        for patch in [
            "[spec.root]\npath = \"/x\"\n",
            "[spec.process]\nargs = [\"sh\"]\n",
            "[spec.process]\nterminal = true\n",
            "[spec.process]\ncwd = \"/tmp\"\n",
            "[spec.linux]\ncgroupsPath = \"/x\"\n",
        ] {
            let text = format!("title = \"t\"\n[[probe]]\nmknod = \"b 8:0\"\n{patch}");
            let f = parse_fixture("x", &text).unwrap();
            let err = build_template(&f, "/rootfs").unwrap_err();
            assert!(err.to_string().contains("tool-owned"), "{patch} -> {err}");
        }
    }

    #[test]
    fn nested_owned_field_rejected() {
        // process table that also carries args.
        let text = "title = \"t\"\n[[probe]]\nmknod = \"b 8:0\"\n[spec.process]\nargs = [\"sh\"]\nno_new_privileges = true\n";
        let f = parse_fixture("x", text).unwrap();
        assert!(build_template(&f, "/rootfs").is_err());
    }

    #[test]
    fn unknown_key_typo_rejected() {
        // `majr` instead of `major` would silently become a wildcard rule.
        let text = "title = \"t\"\n[[probe]]\nmknod = \"b 8:0\"\n[spec.linux.resources]\ndevices = [{ allow = false, type = \"b\", majr = 8, minor = 0, access = \"m\" }]\n";
        let f = parse_fixture("x", text).unwrap();
        let err = build_template(&f, "/rootfs").unwrap_err();
        assert!(err.to_string().contains("majr"), "{err}");
    }

    #[test]
    fn unknown_top_spec_key_rejected() {
        let text = "title = \"t\"\n[[probe]]\nmknod = \"b 8:0\"\n[spec]\nproces = {}\n";
        let f = parse_fixture("x", text).unwrap();
        let err = build_template(&f, "/rootfs").unwrap_err();
        assert!(err.to_string().contains("proces"), "{err}");
    }

    #[test]
    fn valid_patch_survives_roundtrip() {
        let c = template("[spec.linux.resources]\ndevices = [{ allow = true, access = \"rwm\" }, { allow = false, type = \"b\", major = 8, minor = 0, access = \"m\" }]\n");
        let rules = render_rules(&c);
        assert_eq!(rules, vec!["allow a *:* rwm", "deny b 8:0 m"]);
    }

    #[test]
    fn capability_arrays_sorted_and_deterministic() {
        let patch = "[spec.process.capabilities]\nbounding = [\"CAP_MKNOD\", \"CAP_KILL\", \"CAP_AUDIT_WRITE\"]\neffective = [\"CAP_MKNOD\", \"CAP_KILL\"]\npermitted = [\"CAP_MKNOD\", \"CAP_KILL\"]\n";
        let a = template(patch);
        let b = template(patch);
        assert_eq!(a, b);
        let bounding = a["process"]["capabilities"]["bounding"].as_array().unwrap();
        let names: Vec<&str> = bounding.iter().map(|v| v.as_str().unwrap()).collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
    }

    #[test]
    fn config_identical_except_cgroups_path() {
        let patch = "[spec.linux.resources]\ndevices = [{ allow = true, access = \"rwm\" }]\n";
        let mut a = template(patch);
        let mut b = template(patch);
        a["linux"]["cgroupsPath"] = json!("/ow/x-runc");
        b["linux"]["cgroupsPath"] = json!("/ow/x-youki");
        a["linux"].as_object_mut().unwrap().remove("cgroupsPath");
        b["linux"].as_object_mut().unwrap().remove("cgroupsPath");
        assert_eq!(
            serde_json::to_string_pretty(&a).unwrap(),
            serde_json::to_string_pretty(&b).unwrap()
        );
    }

    #[test]
    fn out_mount_appended_to_base_mounts() {
        let mut c = template("");
        let base = c["mounts"].as_array().map(|m| m.len()).unwrap_or(0);
        add_out_mount(&mut c, "/work/out");
        let mounts = c["mounts"].as_array().unwrap();
        let last = mounts.last().unwrap();
        assert_eq!(last["destination"], json!(OUT_MOUNT_DEST));
        assert_eq!(last["source"], json!("/work/out"));
        assert_eq!(mounts.len(), base + 1);
    }

    #[test]
    fn fields_outside_allowlist_rejected() {
        for (patch, field) in [
            (
                "[[spec.hooks.createRuntime]]\npath = \"/bin/true\"\n",
                "hooks",
            ),
            ("[[spec.hooks.prestart]]\npath = \"/bin/true\"\n", "hooks"),
            (
                "[[spec.mounts]]\ndestination = \"/data\"\ntype = \"tmpfs\"\nsource = \"tmpfs\"\n",
                "mounts",
            ),
            (
                "[[spec.linux.namespaces]]\ntype = \"user\"\n",
                "linux.namespaces",
            ),
            (
                "[spec.linux.sysctl]\n\"net.ipv4.ip_forward\" = \"1\"\n",
                "linux.sysctl",
            ),
            ("[spec.process.user]\nuid = 0\ngid = 0\n", "process.user"),
            ("[spec.annotations]\na = \"b\"\n", "annotations"),
            (
                "[spec.linux.resources.memory]\nlimit = 1\n",
                "linux.resources.memory",
            ),
            ("[spec]\nhostname = \"x\"\n", "hostname"),
        ] {
            let text = format!("title = \"t\"\n[[probe]]\nopen = \"/dev/null\"\n{patch}");
            let f = parse_fixture("x", &text).unwrap();
            let err = build_template(&f, "/rootfs").unwrap_err().to_string();
            assert!(
                err.contains(&format!("`{field}`")) && err.contains("may only set"),
                "{field}: {err}"
            );
        }
    }

    #[test]
    fn allowlisted_fields_accepted() {
        let text = "title = \"t\"\n[[probe]]\nopen = \"/dev/ow-x\"\n[spec.process.capabilities]\nbounding = [\"CAP_MKNOD\"]\n[spec.linux]\ndevices = [{ path = \"/dev/ow-x\", type = \"c\", major = 3, minor = 0 }]\n[spec.linux.resources]\ndevices = [{ allow = false, access = \"rwm\" }]\n";
        let f = parse_fixture("x", text).unwrap();
        let c = build_template(&f, "/rootfs").unwrap();
        validate(&f, &c).unwrap();
    }

    #[test]
    fn invalid_device_numbers_rejected_and_never_relabelled() {
        for (ma, mi) in [("-1", "3"), ("3", "-1"), ("4294967296", "0")] {
            let text = format!(
                "title = \"t\"\n[[probe]]\nopen = \"/dev/ow-x\"\n[spec.linux]\ndevices = [{{ path = \"/dev/ow-x\", type = \"c\", major = {ma}, minor = {mi} }}]\n"
            );
            let f = parse_fixture("x", &text).unwrap();
            // The raw patch (what skipped and invalid fixtures are labelled
            // from) must not yield a converted number such as c 0:3.
            let patch = toml_to_json(&toml::Value::Table(f.patch.clone())).unwrap();
            assert!(declared_devices(&patch).is_empty(), "{ma}:{mi}");
            match build_template(&f, "/rootfs") {
                Err(e) => assert!(!e.to_string().is_empty()),
                Ok(c) => {
                    let err = validate(&f, &c).unwrap_err().to_string();
                    assert!(err.contains("device number"), "{ma}:{mi}: {err}");
                }
            }
        }
    }

    #[test]
    fn non_block_non_char_node_rejected() {
        // A FIFO opened O_WRONLY|O_NONBLOCK with no reader gives ENXIO, which
        // would read as "allowed by the device cgroup". Only b and c are real.
        for typ in ["p", "u"] {
            let text = format!(
                "title = \"t\"\n[[probe]]\nopen = \"/dev/ow-x\"\naccess = \"w\"\n[spec.linux]\ndevices = [{{ path = \"/dev/ow-x\", type = \"{typ}\", major = 0, minor = 0 }}]\n"
            );
            let f = parse_fixture("x", &text).unwrap();
            let c = build_template(&f, "/rootfs").unwrap();
            let err = validate(&f, &c).unwrap_err().to_string();
            assert!(err.contains("node type"), "{typ}: {err}");
        }
    }

    #[test]
    fn device_node_path_outside_dev_rejected() {
        for path in ["/etc/x", "/dev/../etc/x", "/dev", "dev/x", "/dev/a/../../x"] {
            let text = format!(
                "title = \"t\"\n[[probe]]\nopen = \"/dev/null\"\n[spec.linux]\ndevices = [{{ path = \"{path}\", type = \"c\", major = 3, minor = 0 }}]\n"
            );
            let f = parse_fixture("x", &text).unwrap();
            let c = build_template(&f, "/rootfs").unwrap();
            let err = validate(&f, &c).unwrap_err().to_string();
            assert!(err.contains("device node path"), "{path}: {err}");
        }
    }

    #[test]
    fn mknod_without_cap_rejected() {
        let f = parse_fixture("x", "title = \"t\"\n[[probe]]\nmknod = \"b 8:0\"\n").unwrap();
        let c = build_template(&f, "/rootfs").unwrap();
        let err = validate(&f, &c).unwrap_err();
        assert!(err.to_string().contains("CAP_MKNOD"), "{err}");
    }

    #[test]
    fn mknod_with_cap_accepted() {
        let text = "title = \"t\"\n[[probe]]\nmknod = \"b 8:0\"\n[spec.process.capabilities]\nbounding = [\"CAP_MKNOD\"]\neffective = [\"CAP_MKNOD\"]\npermitted = [\"CAP_MKNOD\"]\n";
        let f = parse_fixture("x", text).unwrap();
        let c = build_template(&f, "/rootfs").unwrap();
        validate(&f, &c).unwrap();
    }

    #[test]
    fn check_patch_keys_detects_changed_values() {
        // A scalar that changed through the round trip.
        let err = check_patch_keys(&json!({"a": 1}), &json!({"a": 2}), "").unwrap_err();
        assert!(err.to_string().contains("value at `a` changed"), "{err}");
        // An array that changed length.
        let err = check_patch_keys(&json!({"x": [1, 2]}), &json!({"x": [1]}), "").unwrap_err();
        assert!(err.to_string().contains("array `x` changed size"), "{err}");
        // Capability sets compare as sets: reordering is fine...
        let p = json!({"process": {"capabilities": {"bounding": ["CAP_A", "CAP_B"]}}});
        let r = json!({"process": {"capabilities": {"bounding": ["CAP_B", "CAP_A"]}}});
        check_patch_keys(&p, &r, "").unwrap();
        // ...a different member is not...
        let r = json!({"process": {"capabilities": {"bounding": ["CAP_A", "CAP_C"]}}});
        let err = check_patch_keys(&p, &r, "").unwrap_err();
        assert!(
            err.to_string().contains("changed through oci-spec"),
            "{err}"
        );
        // ...and neither is a lost member.
        let r = json!({"process": {"capabilities": {"bounding": ["CAP_A"]}}});
        let err = check_patch_keys(&p, &r, "").unwrap_err();
        assert!(err.to_string().contains("changed size"), "{err}");
    }

    #[test]
    fn duplicate_capability_rejected() {
        // oci-spec stores capability sets in a HashSet, so a duplicate entry is
        // collapsed silently; the fixture must be told rather than measured.
        let text = "title = \"t\"\n[[probe]]\nmknod = \"b 8:0\"\n[spec.process.capabilities]\nbounding = [\"CAP_MKNOD\", \"CAP_MKNOD\"]\neffective = [\"CAP_MKNOD\"]\npermitted = [\"CAP_MKNOD\"]\n";
        let f = parse_fixture("x", text).unwrap();
        let err = build_template(&f, "/rootfs").unwrap_err();
        assert!(err.to_string().contains("capability set"), "{err}");
    }

    #[test]
    fn mknod_cap_missing_from_each_set_rejected() {
        for missing in ["bounding", "effective", "permitted"] {
            let sets: String = ["bounding", "effective", "permitted"]
                .iter()
                .map(|s| {
                    let cap = if *s == missing {
                        "CAP_KILL"
                    } else {
                        "CAP_MKNOD"
                    };
                    format!("{s} = [\"{cap}\"]\n")
                })
                .collect();
            let text = format!(
                "title = \"t\"\n[[probe]]\nmknod = \"b 8:0\"\n[spec.process.capabilities]\n{sets}"
            );
            let f = parse_fixture("x", &text).unwrap();
            let c = build_template(&f, "/rootfs").unwrap();
            let err = validate(&f, &c).unwrap_err();
            assert!(err.to_string().contains(missing), "{missing}: {err}");
        }
    }

    #[test]
    fn mknod_cap_missing_from_one_set_rejected() {
        let text = "title = \"t\"\n[[probe]]\nmknod = \"b 8:0\"\n[spec.process.capabilities]\nbounding = [\"CAP_MKNOD\"]\neffective = [\"CAP_MKNOD\"]\npermitted = [\"CAP_KILL\"]\n";
        let f = parse_fixture("x", text).unwrap();
        let c = build_template(&f, "/rootfs").unwrap();
        let err = validate(&f, &c).unwrap_err();
        assert!(err.to_string().contains("permitted"), "{err}");
    }

    #[test]
    fn open_undeclared_node_rejected() {
        let f = parse_fixture("x", "title = \"t\"\n[[probe]]\nopen = \"/dev/fuse\"\n").unwrap();
        let c = build_template(&f, "/rootfs").unwrap();
        let err = validate(&f, &c).unwrap_err();
        assert!(err.to_string().contains("undeclared"), "{err}");
    }

    #[test]
    fn open_declared_or_default_node_accepted() {
        let text = "title = \"t\"\n[[probe]]\nopen = \"/dev/fuse\"\n[spec.linux]\ndevices = [{ path = \"/dev/fuse\", type = \"c\", major = 10, minor = 229, fileMode = 0o666 }]\n";
        let f = parse_fixture("x", text).unwrap();
        let c = build_template(&f, "/rootfs").unwrap();
        validate(&f, &c).unwrap();
        let f = parse_fixture("x", "title = \"t\"\n[[probe]]\nopen = \"/dev/null\"\n").unwrap();
        let c = build_template(&f, "/rootfs").unwrap();
        validate(&f, &c).unwrap();
    }

    #[test]
    fn filemode_octal_preserved() {
        let text = "title = \"t\"\n[[probe]]\nopen = \"/dev/fuse\"\n[spec.linux]\ndevices = [{ path = \"/dev/fuse\", type = \"c\", major = 10, minor = 229, fileMode = 0o666 }]\n";
        let f = parse_fixture("x", text).unwrap();
        let c = build_template(&f, "/rootfs").unwrap();
        assert_eq!(c["linux"]["devices"][0]["fileMode"], json!(0o666));
    }

    #[test]
    fn datetime_rejected() {
        let v = toml::Value::Datetime("1979-05-27T07:32:00Z".parse().unwrap());
        assert!(toml_to_json(&v).is_err());
    }

    #[test]
    fn non_table_process_or_linux_rejected_not_panic() {
        for patch in ["[spec]\nprocess = \"x\"\n", "[spec]\nlinux = 1\n"] {
            let text = format!("title = \"t\"\n[[probe]]\nopen = \"/dev/null\"\n{patch}");
            let f = parse_fixture("x", &text).unwrap();
            let err = build_template(&f, "/rootfs").unwrap_err();
            assert!(err.to_string().contains("must be"), "{patch} -> {err}");
        }
    }
}
