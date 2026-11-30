//! ociwitness-probe: runs one syscall per probe inside the container and writes
//! one JSON line per probe to /ociwitness/out/results.jsonl, then a closing
//! `{"done":N}` line. Results never touch stdout or stderr: those belong to the
//! process under test.
//!
//! The probe reports the RAW syscall result only: `ok` is true iff the syscall
//! succeeded, and a failure carries the errno. Deciding what an errno means
//! (EPERM denied, ENXIO/ENODEV allowed for open, anything else error) lives in
//! one place in the tool, not here.

use std::fs::File;
use std::io::Write;

use serde_json::{json, Value};

const OUT_PATH: &str = "/ociwitness/out/results.jsonl";
const MKNOD_PATH: &str = "/dev/ociwitness-node";

/// Name for an errno, falling back to `errno N` so two different errnos never
/// render the same (which would hide a difference in the report).
fn errno_name(errno: i32) -> String {
    let name = match errno {
        libc::EPERM => "EPERM",
        libc::ENOENT => "ENOENT",
        libc::EIO => "EIO",
        libc::EBADF => "EBADF",
        libc::EAGAIN => "EAGAIN",
        libc::ENOMEM => "ENOMEM",
        libc::EACCES => "EACCES",
        libc::EFAULT => "EFAULT",
        libc::EBUSY => "EBUSY",
        libc::EEXIST => "EEXIST",
        libc::ENODEV => "ENODEV",
        libc::ENOTDIR => "ENOTDIR",
        libc::EISDIR => "EISDIR",
        libc::EINVAL => "EINVAL",
        libc::ENFILE => "ENFILE",
        libc::EMFILE => "EMFILE",
        libc::ENOSPC => "ENOSPC",
        libc::EROFS => "EROFS",
        libc::ENXIO => "ENXIO",
        libc::ENOTSUP => "ENOTSUP",
        libc::ENOMEDIUM => "ENOMEDIUM",
        libc::ENOSYS => "ENOSYS",
        _ => return format!("errno {errno}"),
    };
    name.to_string()
}

/// One mknod probe. `ok` is true iff mknod succeeded. After a successful mknod
/// the node is removed; a failed removal adds `unlink_errno` without changing
/// the probe's own result. `path` is parameterised for tests.
fn run_mknod(probe: &Value, path: &str) -> Value {
    let devtype = probe["devtype"].as_str().unwrap_or("c");
    let major = probe["major"].as_u64().unwrap_or(0) as u32;
    let minor = probe["minor"].as_u64().unwrap_or(0) as u32;
    let mode = if devtype == "b" {
        libc::S_IFBLK | 0o600
    } else {
        libc::S_IFCHR | 0o600
    };
    let cpath = std::ffi::CString::new(path).unwrap();
    let dev = libc::makedev(major, minor);
    let ret = unsafe { libc::mknod(cpath.as_ptr(), mode, dev) };
    let mut line = result_base(probe);
    if ret == 0 {
        line["ok"] = json!(true);
        let ret = unsafe { libc::unlink(cpath.as_ptr()) };
        if ret != 0 {
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            line["unlink_errno"] = json!(errno);
            line["unlink_name"] = json!(errno_name(errno));
        }
    } else {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        line["ok"] = json!(false);
        line["errno"] = json!(errno);
        line["name"] = json!(errno_name(errno));
    }
    line
}

/// One open probe. `ok` is true iff open succeeded; any failure (including
/// ENXIO/ENODEV) carries the raw errno for the tool to classify.
fn run_open(probe: &Value) -> Value {
    let path = probe["path"].as_str().unwrap_or("");
    let access = probe["access"].as_str().unwrap_or("r");
    let flags = match access {
        "w" => libc::O_WRONLY,
        "rw" => libc::O_RDWR,
        _ => libc::O_RDONLY,
    } | libc::O_NONBLOCK
        | libc::O_NOCTTY;
    let cpath = std::ffi::CString::new(path.as_bytes()).unwrap();
    let ret = unsafe { libc::open(cpath.as_ptr(), flags) };
    let mut line = result_base(probe);
    if ret >= 0 {
        unsafe { libc::close(ret) };
        line["ok"] = json!(true);
    } else {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        line["ok"] = json!(false);
        line["errno"] = json!(errno);
        line["name"] = json!(errno_name(errno));
    }
    line
}

fn result_base(probe: &Value) -> Value {
    json!({
        "probe": probe["probe"],
        "label": probe["label"],
    })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 2 && args[1] == "--version" {
        println!("ociwitness-probe {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args.len() != 2 {
        eprintln!("usage: ociwitness-probe <probes.json>");
        std::process::exit(2);
    }
    let probes: Value = match std::fs::read_to_string(&args[1])
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
    {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ociwitness-probe: cannot read probes.json: {e}");
            std::process::exit(1);
        }
    };
    let probes = probes.as_array().expect("probes.json must be an array");

    let mut out = match File::create(OUT_PATH) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("ociwitness-probe: cannot open {OUT_PATH}: {e}");
            std::process::exit(1);
        }
    };
    for probe in probes {
        let line = match probe["kind"].as_str() {
            Some("mknod") => run_mknod(probe, MKNOD_PATH),
            Some("open") => run_open(probe),
            _ => {
                let mut line = result_base(probe);
                line["ok"] = json!(false);
                line["errno"] = json!(libc::EINVAL);
                line["name"] = json!(errno_name(libc::EINVAL));
                line
            }
        };
        let mut text = serde_json::to_string(&line).unwrap();
        text.push('\n');
        if out.write_all(text.as_bytes()).is_err() {
            std::process::exit(1);
        }
    }
    let done = format!("{{\"done\":{}}}\n", probes.len());
    if out.write_all(done.as_bytes()).is_err() {
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errno_name_known_and_fallback() {
        assert_eq!(errno_name(libc::EPERM), "EPERM");
        assert_eq!(errno_name(libc::ENXIO), "ENXIO");
        assert_eq!(errno_name(libc::ENODEV), "ENODEV");
        // Two different unmapped errnos must render differently.
        assert_eq!(errno_name(999), "errno 999");
        assert_eq!(errno_name(998), "errno 998");
        assert_ne!(errno_name(999), errno_name(998));
    }

    #[test]
    fn open_success_is_ok_without_errno() {
        let probe = json!({"probe":0,"label":"open r /dev/null","kind":"open","path":"/dev/null","access":"r"});
        let line = run_open(&probe);
        assert_eq!(line["ok"], json!(true));
        assert!(line.get("errno").is_none());
    }

    #[test]
    fn open_missing_node_reports_raw_enoent() {
        let probe =
            json!({"probe":0,"label":"x","kind":"open","path":"/nonexistent-ow-node","access":"r"});
        let line = run_open(&probe);
        assert_eq!(line["ok"], json!(false));
        assert_eq!(line["errno"], json!(libc::ENOENT));
        assert_eq!(line["name"], json!("ENOENT"));
    }

    #[test]
    fn mknod_success_then_unlink_in_temp_dir() {
        // Running as root in CI this succeeds; unprivileged it fails with EPERM
        // or EACCES. Either way the line is well-formed and ok matches ret.
        let dir = std::env::temp_dir().join(format!("ow-probe-mknod-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("node");
        let probe = json!({"probe":0,"label":"mknod c 1:3","kind":"mknod","devtype":"c","major":1,"minor":3});
        let line = run_mknod(&probe, path.to_str().unwrap());
        if line["ok"] == json!(true) {
            assert!(!path.exists(), "node should be unlinked after success");
        } else {
            assert!(line["errno"].as_i64().is_some());
            assert!(line["name"].as_str().is_some());
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn result_base_carries_probe_and_label() {
        let probe = json!({"probe":3,"label":"mknod b 8:0"});
        let base = result_base(&probe);
        assert_eq!(base["probe"], json!(3));
        assert_eq!(base["label"], json!("mknod b 8:0"));
    }
}
