//! Host facts read at run time: kernel, cgroup version and driver, SELinux
//! mode, and the char majors registered in /proc/devices.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context, Result};
use serde::Serialize;

pub const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;
pub const CGROUP_SUPER_MAGIC: i64 = 0x0027_e0eb;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CgroupVersion {
    V1,
    V2,
    Unknown,
}

impl CgroupVersion {
    pub fn label(self) -> &'static str {
        match self {
            CgroupVersion::V1 => "v1",
            CgroupVersion::V2 => "v2",
            CgroupVersion::Unknown => "unknown",
        }
    }
}

/// Classify the cgroup version from the root filesystem type and, when the
/// root is a tmpfs (v1/hybrid), the filesystem types of the controller mounts
/// below it. On v1/hybrid `/sys/fs/cgroup` is tmpfs and the controllers
/// (e.g. `/sys/fs/cgroup/devices`) are cgroupfs; the root alone reads Unknown.
pub fn classify_cgroup(root_ftype: i64, controller_ftypes: &[i64]) -> CgroupVersion {
    if root_ftype == CGROUP2_SUPER_MAGIC {
        return CgroupVersion::V2;
    }
    if root_ftype == CGROUP_SUPER_MAGIC {
        return CgroupVersion::V1;
    }
    if controller_ftypes.contains(&CGROUP_SUPER_MAGIC) {
        return CgroupVersion::V1;
    }
    CgroupVersion::Unknown
}

/// Filesystem types of the immediate subdirectories of /sys/fs/cgroup.
fn controller_ftypes() -> Vec<i64> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/fs/cgroup") {
        for e in entries.flatten() {
            if e.path().is_dir() {
                if let Ok(t) = statfs_ftype(&e.path()) {
                    out.push(t);
                }
            }
        }
    }
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct HostInfo {
    pub kernel: String,
    pub cgroup_version: CgroupVersion,
    pub cgroup_driver: String,
    pub selinux: String,
}

pub fn statfs_ftype(path: &Path) -> Result<i64> {
    let cpath =
        std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).context("path contains NUL")?;
    let mut buf: libc::statfs = unsafe { std::mem::zeroed() };
    let ret = unsafe { libc::statfs(cpath.as_ptr(), &mut buf) };
    if ret != 0 {
        let err = std::io::Error::last_os_error();
        anyhow::bail!("statfs({}): {err}", path.display());
    }
    Ok(buf.f_type as i64)
}

/// Parse the char majors out of /proc/devices text.
pub fn parse_char_majors(proc_devices: &str) -> BTreeSet<u32> {
    let mut majors = BTreeSet::new();
    let mut in_char = false;
    for line in proc_devices.lines() {
        if line.starts_with("Character devices:") {
            in_char = true;
            continue;
        }
        if line.starts_with("Block devices:") {
            in_char = false;
            continue;
        }
        if in_char {
            if let Some(num) = line.split_whitespace().next() {
                if let Ok(n) = num.parse::<u32>() {
                    majors.insert(n);
                }
            }
        }
    }
    majors
}

/// First char major in 1..=511 not registered, for the probe self-test.
pub fn first_free_char_major(used: &BTreeSet<u32>) -> Option<u32> {
    (1..=511).find(|m| !used.contains(m))
}

fn read_trimmed(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
}

pub fn gather() -> Result<HostInfo> {
    let kernel = read_trimmed(Path::new("/proc/sys/kernel/osrelease"))
        .context("read /proc/sys/kernel/osrelease")?;
    let ftype = statfs_ftype(Path::new("/sys/fs/cgroup"))?;
    let cgroup_version = if ftype == CGROUP2_SUPER_MAGIC {
        CgroupVersion::V2
    } else {
        classify_cgroup(ftype, &controller_ftypes())
    };
    let selinux = match read_trimmed(Path::new("/sys/fs/selinux/enforce")) {
        Some(s) if s == "1" => "enforcing".to_string(),
        Some(_) => "permissive".to_string(),
        None => "disabled".to_string(),
    };
    Ok(HostInfo {
        kernel,
        cgroup_version,
        // This release drives cgroups directly; the systemd driver is planned.
        cgroup_driver: "cgroupfs".to_string(),
        selinux,
    })
}

pub fn char_majors() -> Result<BTreeSet<u32>> {
    let text = std::fs::read_to_string("/proc/devices").context("read /proc/devices")?;
    Ok(parse_char_majors(&text))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "Character devices:\n  1 mem\n  4 /dev/vc/0\n  4 tty\n  5 /dev/tty\n 10 misc\n136 pts\n\nBlock devices:\n  7 loop\n  8 sd\n";

    #[test]
    fn parse_char_majors_only_char_section() {
        let m = parse_char_majors(SAMPLE);
        assert_eq!(m, BTreeSet::from([1, 4, 5, 10, 136]));
        assert!(!m.contains(&7)); // block major, not char
        assert!(!m.contains(&8));
    }

    #[test]
    fn parse_empty() {
        assert!(parse_char_majors("").is_empty());
        assert!(parse_char_majors("Block devices:\n  8 sd\n").is_empty());
    }

    #[test]
    fn free_major_selection() {
        let used = BTreeSet::from([1, 2, 4, 5]);
        assert_eq!(first_free_char_major(&used), Some(3));
        let all: BTreeSet<u32> = (1..=511).collect();
        assert_eq!(first_free_char_major(&all), None);
        assert_eq!(first_free_char_major(&BTreeSet::new()), Some(1));
    }

    #[test]
    fn cgroup_classification() {
        const TMPFS: i64 = 0x0102_1994;
        // Unified v2 root.
        assert_eq!(classify_cgroup(CGROUP2_SUPER_MAGIC, &[]), CgroupVersion::V2);
        // Pure cgroupfs root (rare).
        assert_eq!(classify_cgroup(CGROUP_SUPER_MAGIC, &[]), CgroupVersion::V1);
        // v1/hybrid: tmpfs root with a cgroupfs controller below.
        assert_eq!(
            classify_cgroup(TMPFS, &[CGROUP_SUPER_MAGIC]),
            CgroupVersion::V1
        );
        assert_eq!(
            classify_cgroup(TMPFS, &[TMPFS, CGROUP_SUPER_MAGIC]),
            CgroupVersion::V1
        );
        // tmpfs root with no cgroupfs controller: unknown.
        assert_eq!(classify_cgroup(TMPFS, &[]), CgroupVersion::Unknown);
        assert_eq!(classify_cgroup(TMPFS, &[TMPFS]), CgroupVersion::Unknown);
        assert_eq!(classify_cgroup(0, &[]), CgroupVersion::Unknown);
    }
}
