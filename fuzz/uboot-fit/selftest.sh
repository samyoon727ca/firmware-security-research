#!/usr/bin/env bash
# Offline self-test for fuzz/uboot-fit/ (no network, no U-Boot build).
# Checks:
#   1. fit_fuzz.c holds only the upstreamable fuzz_fit_check_format FUZZ_TEST,
#      while fit_fuzz_ci.c includes fit_fuzz.c and holds the local check harnesses.
#   2. Under bash < 4, build.sh / ci-replay.sh / check_cve_2026_46728.sh fail
#      cleanly with a bash-version message (and still serve --help).
#   3. Under bash 4+ (CI / WSL), ci-replay.sh --no-build rejects stale
#      fit_fuzz.c, fit_fuzz_ci.c, config, legacy toolchain.txt, and stale
#      stub-sandbox builds, and accepts fresh provenance.
#   4. Under bash 4+, ci-replay.sh passes -detect_leaks=0 only when
#      ASAN_OPTIONS is unset/empty, preserves caller-set ASAN_OPTIONS without
#      forcing -detect_leaks=0, and still rejects mutations in both modes.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
in_ci() { [[ -n ${CI:-} || -n ${GITHUB_ACTIONS:-} ]]; }
die() { echo "selftest.sh: FAIL: $*" >&2; exit 1; }

# --- 1. fit_fuzz.c holds only the upstreamable FUZZ_TEST ----------------------
fuzz_tests=$(grep -E '^FUZZ_TEST\(' "$HERE/fit_fuzz.c" || true)
[[ $fuzz_tests == "FUZZ_TEST(fuzz_fit_check_format, 0);" ]] \
  || die "fit_fuzz.c should register only fuzz_fit_check_format, found: $fuzz_tests"
grep -qxF '#include "fit_fuzz.c"' "$HERE/fit_fuzz_ci.c" \
  || die "fit_fuzz_ci.c does not #include \"fit_fuzz.c\""
for t in fuzz_fit_check_format_accept fuzz_fit_config_verify_check \
         fuzz_fit_oracle_hook_check fuzz_fit_oracle_hook_fdt_check \
         fuzz_fit_oracle_hook_ramdisk_check fuzz_fit_confirm; do
  grep -qxF "FUZZ_TEST($t, 0);" "$HERE/fit_fuzz_ci.c" \
    || die "fit_fuzz_ci.c lacks FUZZ_TEST($t, 0);"
done

# --- 2. Bash version guard (on bash < 4) / --help on any bash -----------------
for s in "$HERE/build.sh" "$HERE/ci-replay.sh" "$HERE/regress/check_cve_2026_46728.sh"; do
  bash "$s" --help >/dev/null || die "$(basename "$s") --help failed"
done

if (( ${BASH_VERSINFO[0]:-0} < 4 )); then
  if in_ci; then
    die "bash 4+ required under CI (found ${BASH_VERSION:-unknown})"
  fi
  for s in "$HERE/build.sh" "$HERE/ci-replay.sh" "$HERE/regress/check_cve_2026_46728.sh"; do
    out=$(bash "$s" 2>&1 || true)
    grep -q 'needs bash 4+' <<< "$out" \
      || die "$(basename "$s") did not report 'needs bash 4+' under bash $BASH_VERSION: $out"
  done
  echo "[SKIP] ci-replay.sh --no-build provenance check (host bash is $BASH_VERSION; CI runs it on bash 4+)"
  exit 0
fi

# --- 3. ci-replay.sh --no-build provenance check (bash 4+) --------------------
command -v sha256sum >/dev/null || die "missing tool: sha256sum"
command -v python3 >/dev/null || die "missing tool: python3"
sha256_of() { sha256sum "$1" | awk '{print $1}'; }
pin_of() { awk -v k="$2:" '$1 == k {print $2}' "$1"; }

T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/sandbox" "$T/stub-sandbox"
echo "selftest" > "$T/.uboot-fit-build"
# Empty executable placeholders: once check_toolchain passes, ci-replay.sh moves
# on to stub_marks (nm), which fails without printing a stale/provenance error.
printf '#!/bin/sh\nexit 0\n' > "$T/sandbox/u-boot"
printf '#!/bin/sh\nexit 0\n' > "$T/stub-sandbox/u-boot"
chmod +x "$T/sandbox/u-boot" "$T/stub-sandbox/u-boot"

PIN=$HERE/pin.txt
VER=$(pin_of "$PIN" version)
SHA=$(pin_of "$PIN" sha256)
H_FUZZ=$(sha256_of "$HERE/fit_fuzz.c")
H_CI=$(sha256_of "$HERE/fit_fuzz_ci.c")
H_CFG=$(sha256_of "$HERE/fuzz.config")
BAD_SHA=0000000000000000000000000000000000000000000000000000000000000000

write_tc() { # path, ver, sha, h_fuzz, h_ci, h_cfg
  {
    echo "u-boot $2 sha256 $3"
    echo "source_date_epoch 0"
    echo "clang version test"
    [[ -z ${4:-} ]] || echo "fit_fuzz.c $4"
    [[ -z ${5:-} ]] || echo "fit_fuzz_ci.c $5"
    [[ -z ${6:-} ]] || echo "config $6"
  } > "$1"
}

run_replay() { # [extra args...]
  local out rc=0
  out=$(bash "$HERE/ci-replay.sh" --no-build --out "$T" "$@" 2>&1) || rc=$?
  printf '%s' "$out"
  return "$rc"
}

expect_fail_matching() { # label, expected-substring, [extra args...]
  local label=$1 needle=$2 out rc=0
  shift 2
  out=$(run_replay "$@") || rc=$?
  (( rc != 0 )) || die "$label: expected non-zero exit"
  grep -qF "$needle" <<< "$out" \
    || die "$label: expected '$needle' in output, got: $out"
}

# 3a. Fresh provenance passes check_toolchain (proceeds past it to stub_marks/nm).
write_tc "$T/sandbox/toolchain.txt" "$VER" "$SHA" "$H_FUZZ" "$H_CI" "$H_CFG"
write_tc "$T/stub-sandbox/toolchain.txt" "$VER" "$SHA" "$H_FUZZ" "$H_CI" "$H_CFG"
out=$(run_replay || true)
! grep -qE 'is stale:|was built from' <<< "$out" \
  || die "fresh provenance rejected unexpectedly: $out"

# 3b. Stale fit_fuzz.c rejected.
write_tc "$T/sandbox/toolchain.txt" "$VER" "$SHA" "$BAD_SHA" "$H_CI" "$H_CFG"
expect_fail_matching "stale fit_fuzz.c" "is stale: fit_fuzz.c SHA-256"

# 3c. Stale fit_fuzz_ci.c rejected.
write_tc "$T/sandbox/toolchain.txt" "$VER" "$SHA" "$H_FUZZ" "$BAD_SHA" "$H_CFG"
expect_fail_matching "stale fit_fuzz_ci.c" "is stale: fit_fuzz_ci.c SHA-256"

# 3d. Stale fuzz.config rejected.
write_tc "$T/sandbox/toolchain.txt" "$VER" "$SHA" "$H_FUZZ" "$H_CI" "$BAD_SHA"
expect_fail_matching "stale fuzz.config" "is stale: fuzz.config SHA-256"

# 3e. Legacy toolchain.txt (no harness/config hashes) rejected.
write_tc "$T/sandbox/toolchain.txt" "$VER" "$SHA" "" "" ""
expect_fail_matching "legacy toolchain.txt" "is stale: fit_fuzz.c SHA-256 is 'missing'"

# 3f. Fresh sandbox + stale stub-sandbox rejected.
write_tc "$T/sandbox/toolchain.txt" "$VER" "$SHA" "$H_FUZZ" "$H_CI" "$H_CFG"
write_tc "$T/stub-sandbox/toolchain.txt" "$VER" "$SHA" "$H_FUZZ" "$H_CI" "$BAD_SHA"
expect_fail_matching "stale stub-sandbox config" "stub-sandbox/u-boot is stale: fuzz.config SHA-256"

# 3g. Wrong U-Boot version/sha256 rejected.
write_tc "$T/sandbox/toolchain.txt" "2025.01" "$SHA" "$H_FUZZ" "$H_CI" "$H_CFG"
expect_fail_matching "wrong U-Boot version" "was built from"

# 3h. Alternate pin with its own config (pins/v2021.01.txt -> v2021.01.config).
V21_PIN=$HERE/pins/v2021.01.txt
V21_VER=$(pin_of "$V21_PIN" version)
V21_SHA=$(pin_of "$V21_PIN" sha256)
V21_CFG=$(sha256_of "$HERE/pins/v2021.01.config")
write_tc "$T/sandbox/toolchain.txt" "$V21_VER" "$V21_SHA" "$H_FUZZ" "$H_CI" "$BAD_SHA"
write_tc "$T/stub-sandbox/toolchain.txt" "$V21_VER" "$V21_SHA" "$H_FUZZ" "$H_CI" "$V21_CFG"
expect_fail_matching "v2021.01 stale config" "is stale: v2021.01.config SHA-256" --version-file "$V21_PIN"
write_tc "$T/sandbox/toolchain.txt" "$V21_VER" "$V21_SHA" "$H_FUZZ" "$H_CI" "$V21_CFG"
out=$(run_replay --version-file "$V21_PIN" || true)
! grep -qE 'is stale:|was built from' <<< "$out" \
  || die "v2021.01 fresh provenance rejected unexpectedly: $out"

# --- 4. ci-replay.sh -detect_leaks=0 / ASAN_OPTIONS handling (bash 4+) --------
write_tc "$T/sandbox/toolchain.txt" "$VER" "$SHA" "$H_FUZZ" "$H_CI" "$H_CFG"
write_tc "$T/stub-sandbox/toolchain.txt" "$VER" "$SHA" "$H_FUZZ" "$H_CI" "$H_CFG"
mkdir -p "$T/bin" "$T/sandbox/tools" "$T/sandbox/scripts/dtc"

cat > "$T/bin/nm" <<'EOF'
#!/usr/bin/env bash
case $1 in
  *stub-sandbox*) echo "0000000000000000 T fuzz_crypto_stub_verify" ;;
esac
EOF
chmod +x "$T/bin/nm"

cat > "$T/stub-sandbox/u-boot" <<'EOF'
#!/usr/bin/env bash
# UBOOT_FIT_CRYPTO_STUB
exit 0
EOF
chmod +x "$T/stub-sandbox/u-boot"

cat > "$T/sandbox/tools/dumpimage" <<EOF
#!/usr/bin/env bash
set -euo pipefail
idx=0 out= fit=
while (( \$# )); do
  case \$1 in
    -T) shift 2 ;;
    -p) idx=\$2; shift 2 ;;
    -o) out=\$2; shift 2 ;;
    *)  fit=\$1; shift ;;
  esac
done
python3 -BI - "$HERE/regress" "\$fit" "\$idx" "\$out" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from graft_node import PROP, tokens
blob = open(sys.argv[2], "rb").read()
idx, out = int(sys.argv[3]), sys.argv[4]
imgs = []
for tok, _, _, p, name, val in tokens(blob):
    if tok == PROP and p.startswith("/images/") and p.count("/") == 2 and name == "data":
        imgs.append((p.split("/")[2], val))
node, data = imgs[idx]
open(out, "wb").write(data)
print(f" Image {idx} ({node})")
PY
EOF
chmod +x "$T/sandbox/tools/dumpimage"

cat > "$T/sandbox/tools/mkimage" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ ${1:-} == -l ]]; then
  exit 0
fi
# -f <its> <out.itb>
printf 'mock-itb' > "$3"
EOF
chmod +x "$T/sandbox/tools/mkimage"

cat > "$T/sandbox/u-boot" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf 'TEST=%s ASAN_OPTIONS=%s ARGS=%s\n' "\${UBOOT_SB_FUZZ_TEST:-}" "\${ASAN_OPTIONS:-}" "\$*" >> "$T/calls.log"
for f in "$HERE"/replay/p2-signed.{kernel,fdt,ramdisk}.sha256 "$HERE/replay/control-dev.dtb"; do
  [[ -f \$f ]] || continue
  base=\$(basename "\$f")
  if [[ ! -f \$base ]]; then
    echo "fit_fuzz: no valid \$base in the working directory; copy fuzz/uboot-fit/replay/\$base there"
    exit 1
  fi
done
if [[ \${UBOOT_SB_FUZZ_TEST:-} == fuzz_fit_check_format ]]; then
  dir=\${!#}
  n=\$(ls -1 "\$dir" | wc -l | tr -d ' ')
  echo "INFO: seed corpus: files: \$n min: 1b max: 1b total: 2b rss: 1Mb"
  has_noleak=0
  for a in "\$@"; do [[ \$a == -detect_leaks=0 ]] && has_noleak=1; done
  if [[ \${MOCK_MUTATE:-0} == 1 ]]; then
    echo "#\$((n + 2))	INITED cov: 1 ft: 1 corp: \$n/2b exec/s: 0 rss: 1Mb"
    echo "Done \$((n + 3)) runs in 0 second(s)"
  elif (( has_noleak )); then
    echo "#\$((n + 1))	INITED cov: 1 ft: 1 corp: \$n/2b exec/s: 0 rss: 1Mb"
    echo "Done \$((n + 1)) runs in 0 second(s)"
  else
    echo "#\$((n + 2))	INITED cov: 1 ft: 1 corp: \$n/2b exec/s: 0 rss: 1Mb"
    echo "Done \$((n + 2)) runs in 0 second(s)"
  fi
  exit 0
fi
echo "mock: stop at \${UBOOT_SB_FUZZ_TEST:-}"
exit 42
EOF
chmod +x "$T/sandbox/u-boot"

run_mock_replay() { # extra env vars handled by caller
  local out rc=0
  : > "$T/calls.log"
  out=$(PATH="$T/bin:$PATH" bash "$HERE/ci-replay.sh" --no-build --out "$T" 2>&1) || rc=$?
  printf '%s' "$out"
  return "$rc"
}

# 4a. Unset ASAN_OPTIONS: defaults to detect_leaks=0 and passes -detect_leaks=0.
out=$(unset ASAN_OPTIONS; run_mock_replay || true)
grep -qF "fuzz_fit_check_format_accept: replay failed (exit 42)" <<< "$out" \
  || die "4a (unset ASAN_OPTIONS): did not reach fuzz_fit_check_format_accept: $out"
grep -qF -- "-artifact_prefix=$T/results/missing-" "$T/calls.log" \
  && grep -qF -- "-artifact_prefix=$T/results/ " "$T/calls.log" \
  || die "4a: expected both missing() and run() invocations in calls.log"
while IFS= read -r line; do
  grep -qF "ASAN_OPTIONS=abort_on_error=1:detect_leaks=0 " <<< "$line" \
    || die "4a: expected default ASAN_OPTIONS, got: $line"
  grep -qF -- " -detect_leaks=0 " <<< "$line" \
    || die "4a: expected -detect_leaks=0 when ASAN_OPTIONS unset, got: $line"
done < "$T/calls.log"

# 4a'. Empty ASAN_OPTIONS behaves like unset (falls back to detect_leaks=0).
out=$(ASAN_OPTIONS="" run_mock_replay || true)
grep -qF "fuzz_fit_check_format_accept: replay failed (exit 42)" <<< "$out" \
  || die "4a' (empty ASAN_OPTIONS): did not reach fuzz_fit_check_format_accept: $out"
while IFS= read -r line; do
  grep -qF "ASAN_OPTIONS=abort_on_error=1:detect_leaks=0 " <<< "$line" \
    || die "4a': expected default ASAN_OPTIONS, got: $line"
  grep -qF -- " -detect_leaks=0 " <<< "$line" \
    || die "4a': expected -detect_leaks=0 when ASAN_OPTIONS empty, got: $line"
done < "$T/calls.log"

# 4b. Caller-set ASAN_OPTIONS: preserves ASAN_OPTIONS, omits -detect_leaks=0,
#     and accepts a leak-check re-run during corpus init (INITED == Done).
out=$(ASAN_OPTIONS=abort_on_error=1:detect_leaks=1 run_mock_replay || true)
grep -qF "fuzz_fit_check_format_accept: replay failed (exit 42)" <<< "$out" \
  || die "4b (caller ASAN_OPTIONS): did not reach fuzz_fit_check_format_accept: $out"
grep -qF -- "-artifact_prefix=$T/results/missing-" "$T/calls.log" \
  && grep -qF -- "-artifact_prefix=$T/results/ " "$T/calls.log" \
  || die "4b: expected both missing() and run() invocations in calls.log"
while IFS= read -r line; do
  grep -qF "ASAN_OPTIONS=abort_on_error=1:detect_leaks=1 " <<< "$line" \
    || die "4b: caller ASAN_OPTIONS was not preserved: $line"
  ! grep -qF -- "-detect_leaks=0" <<< "$line" \
    || die "4b: -detect_leaks=0 was forced even though caller set ASAN_OPTIONS: $line"
done < "$T/calls.log"

# 4c. Caller-set ASAN_OPTIONS still rejects an actual mutation (Done > INITED).
out=$(ASAN_OPTIONS=abort_on_error=1:detect_leaks=1 MOCK_MUTATE=1 run_mock_replay || true)
grep -qF "fuzz_fit_check_format: libFuzzer ran " <<< "$out" \
  && grep -qF ": it mutated" <<< "$out" \
  || die "4c (caller ASAN_OPTIONS + mutation): expected mutation error, got: $out"

# 4d. Unset ASAN_OPTIONS still rejects a mutation (Done > n + 1).
out=$(unset ASAN_OPTIONS; MOCK_MUTATE=1 run_mock_replay || true)
grep -qF "fuzz_fit_check_format: libFuzzer ran " <<< "$out" \
  && grep -qF ": it mutated" <<< "$out" \
  || die "4d (unset ASAN_OPTIONS + mutation): expected mutation error, got: $out"

echo "selftest.sh: all checks passed"
