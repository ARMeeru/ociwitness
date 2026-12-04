#!/usr/bin/env bash
# End-to-end check of ociwitness against real runc, crun and youki, as root.
#
# Runs three fixture sets:
#   bundled  the three fixtures in fixtures/devices (exit 0)
#   extra    console-builtin-allow, a known difference with coverage marks (exit 0)
#   invalid  seven invalid fixtures plus one host skip, requires-v1 (exit 1,
#            because any invalid fixture makes a run exit non-zero)
# then checks that nothing was left behind, that config.json is identical across
# runtimes apart from linux.cgroupsPath, that every bundled and extra cell was
# measured on all three runtimes, and that each invalid fixture was refused for
# the right reason.
#
# Build first, as your user:
#   cargo build --release -p ociwitness
#   cargo build --release -p ociwitness-probe --target "$(uname -m)-unknown-linux-musl"
#
# Then run, naming any runtime that is not on root's PATH:
#   sudo YOUKI=/path/to/youki bash scripts/root-verify.sh
#
# Output, including root-verify.log, goes to verification/root-out.

set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$HERE"

OCIWITNESS="$HERE/target/release/ociwitness"
PROBE="$HERE/target/$(uname -m)-unknown-linux-musl/release/ociwitness-probe"
RUNC="${RUNC:-$(command -v runc)}"
CRUN="${CRUN:-$(command -v crun)}"
YOUKI="${YOUKI:-$(command -v youki)}"
OUT="$HERE/verification/root-out"

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: run as root: sudo bash scripts/root-verify.sh" >&2
  exit 2
fi
for pair in "ociwitness=$OCIWITNESS" "probe=$PROBE" "RUNC=$RUNC" "CRUN=$CRUN" "YOUKI=$YOUKI"; do
  name="${pair%%=*}" bin="${pair#*=}"
  if [ -z "$bin" ] || [ ! -x "$bin" ]; then
    echo "ERROR: $name not found or not executable: '${bin}' (set $name=/path)" >&2; exit 2
  fi
done

RTS=(--runtime "runc=$RUNC" --runtime "crun=$CRUN" --runtime "youki=$YOUKI")
mkdir -p "$OUT"
# Keep the whole output, and the exit code at the end, next to the reports.
LOG="$OUT/root-verify.log"
exec > >(tee "$LOG") 2>&1
echo "root-verify $(date -u +%Y-%m-%dT%H:%M:%SZ)"
fail=0

run_set() {
  local name="$1" fixtures="$2" want_rc="$3"
  echo "=============================================================="
  echo "RUN $name  ($fixtures)"
  echo "=============================================================="
  # ociwitness refuses a non-empty --out; clear this set's previous results.
  rm -rf -- "${OUT:?}/${name:?}"
  "$OCIWITNESS" run "$fixtures" "${RTS[@]}" --probe "$PROBE" --out "$OUT/$name"
  local rc=$?
  echo "[$name] exit code: $rc (expected $want_rc)"
  if [ "$rc" -ne "$want_rc" ]; then
    echo "[$name] FAIL: unexpected exit code"
    fail=1
  fi
  echo
}

run_set bundled "$HERE/fixtures/devices" 0
run_set extra   "$HERE/verification/fixtures-extra" 0
run_set invalid "$HERE/verification/fixtures-invalid" 1

echo "=============================================================="
echo "CHECKS"
echo "=============================================================="

# 1. No leftovers anywhere.
left_cgroup=$(find /sys/fs/cgroup -maxdepth 1 -name 'ociwitness-*' 2>/dev/null)
left_work=$(find /var/tmp -maxdepth 1 -name 'ociwitness-*' 2>/dev/null)
if [ -n "$left_cgroup$left_work" ]; then
  echo "FAIL: leftovers present:"; echo "$left_cgroup"; echo "$left_work"; fail=1
else
  echo "PASS: no ociwitness cgroup or work-dir leftovers"
fi

# 2. config.json byte-identical across runtimes except cgroupsPath, for every
#    fixture that ran in every set.
checked=0
for fdir in "$OUT"/*/runs/*/; do
  cfgs=$(find "$fdir" -mindepth 2 -maxdepth 2 -name config.json | sort)
  [ -n "$cfgs" ] || continue
  case "$fdir" in */runs/self-test-*) continue;; esac
  checked=$((checked + 1))
  if [ "$(echo "$cfgs" | wc -l)" -ne 3 ]; then
    echo "FAIL: expected 3 config.json (one per runtime) in $fdir"; fail=1
  fi
  hashes=$(for c in $cfgs; do sed '/cgroupsPath/d' "$c" | sha256sum | cut -d' ' -f1; done | sort -u)
  if [ "$(echo "$hashes" | wc -l)" -eq 1 ]; then
    echo "PASS: config.json identical across runtimes (except cgroupsPath): $fdir"
  else
    echo "FAIL: config.json differs beyond cgroupsPath: $fdir"; echo "$hashes"; fail=1
  fi
done
if [ "$checked" -eq 0 ]; then echo "FAIL: no config.json artifacts found"; fail=1; fi

# 3. The extra fixture must show a live difference and coverage marking.
if grep -q '<- differs' "$OUT/extra/report.md" 2>/dev/null; then
  echo "PASS: extra fixture shows a live difference"
else
  echo "WARN: extra fixture shows no difference (inspect $OUT/extra/report.md)"
fi
if grep -q 'covered by a built-in allow rule' "$OUT/extra/report.md" 2>/dev/null; then
  echo "PASS: extra fixture marks built-in coverage"
else
  echo "WARN: no built-in coverage mark in extra report"
fi

# 4. Invalid fixtures are marked invalid (requires-v1 is a host skip), each
#    with its reason, and none has a measured cell.
python3 -I - "$OUT/invalid/results.json" <<'PYCHECK' || fail=1
import json, sys
want = {
    "unknown-key": ("invalid", "majr"),
    "owned-field": ("invalid", "tool-owned"),
    "mknod-no-cap": ("invalid", "CAP_MKNOD"),
    "open-undeclared": ("invalid", "undeclared"),
    "userns": ("invalid", "`linux.namespaces`"),
    "hooks": ("invalid", "`hooks`"),
    "parse-error": ("invalid", "exactly one"),
    "requires-v1": ("skip", "needs cgroup v1"),
}
data = json.load(open(sys.argv[1]))
got = {f["id"]: f for f in data["fixtures"]}
bad = 0
for fid, (field, text) in want.items():
    f = got.get(fid)
    if f is None:
        print(f"FAIL: {fid}: missing from invalid/results.json"); bad = 1; continue
    reason = f.get(field) or ""
    if text not in reason:
        print(f"FAIL: {fid}: expected {field} containing '{text}', got invalid={f.get('invalid')!r} skip={f.get('skip')!r}")
        bad = 1; continue
    measured = [c for p in f["probes"] for c in p["cells"] if c["outcome"]["kind"] != "skipped"]
    if measured:
        print(f"FAIL: {fid}: has measured cells: {measured}"); bad = 1; continue
    print(f"PASS: {fid}: {field} ({text}), nothing measured")
sys.exit(bad)
PYCHECK

# 5. A real comparison happened: the three runtime columns, every fixture of
#    bundled and extra measured on every runtime (no skipped cells, so a failed
#    self-test cannot pass), and the expected number of measured cells.
python3 -I - "$OUT/bundled/results.json" "$OUT/extra/results.json" <<'PYCHECK' || fail=1
import json, sys
want_runtimes = ["runc", "crun", "youki"]
want_fixtures = {
    "bundled": {"mknod-deny-under-allow-all", "wildcard-allow-with-hole",
                "wildcard-deny-after-specific-allow"},
    "extra": {"console-builtin-allow"},
}
bad = 0
total = 0
for path, name in zip(sys.argv[1:], ["bundled", "extra"]):
    d = json.load(open(path))
    names = [r["name"] for r in d["runtimes"]]
    if names != want_runtimes:
        print(f"FAIL: {name}: runtimes {names}, expected {want_runtimes}"); bad = 1
    for r in d["runtimes"]:
        if not (r.get("self_test") or {}).get("passed"):
            print(f"FAIL: {name}: self-test did not pass on {r['name']}"); bad = 1
    ids = {f["id"] for f in d["fixtures"]}
    if ids != want_fixtures[name]:
        print(f"FAIL: {name}: fixtures {sorted(ids)}, expected {sorted(want_fixtures[name])}"); bad = 1
    for f in d["fixtures"]:
        if f.get("invalid") or f.get("skip") or not f["probes"]:
            print(f"FAIL: {name}/{f['id']}: not measured (invalid={f.get('invalid')!r} skip={f.get('skip')!r})"); bad = 1
            continue
        for p in f["probes"]:
            cell_runtimes = [c.get("run_runtime") for c in p["cells"]]
            if cell_runtimes != want_runtimes:
                print(
                    f"FAIL: {name}/{f['id']}/{p['label']}: "
                    f"cell runtimes {cell_runtimes}, expected {want_runtimes}"
                )
                bad = 1
            kinds = [c["outcome"]["kind"] for c in p["cells"]]
            if "skipped" in kinds:
                print(f"FAIL: {name}/{f['id']}/{p['label']}: cells {kinds}"); bad = 1
            total += sum(k != "skipped" for k in kinds)
if total != 21:
    print(f"FAIL: {total} measured cells, expected 21"); bad = 1
if not bad:
    print(f"PASS: 3 runtimes, all fixtures measured, {total} measured cells")
sys.exit(bad)
PYCHECK

echo
echo "=============================================================="
echo "REPORTS"
echo "=============================================================="
for name in bundled extra invalid; do
  echo "----- $name/report.md -----"
  cat "$OUT/$name/report.md" 2>/dev/null
  echo
done

echo "=============================================================="
if [ "$fail" -eq 0 ]; then
  echo "RESULT: all checks passed"
else
  echo "RESULT: some checks FAILED (see above)"
fi
echo "exit code: $fail"
exit "$fail"