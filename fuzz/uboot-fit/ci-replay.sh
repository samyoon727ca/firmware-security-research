#!/usr/bin/env bash
# CI gate for the U-Boot FIT fuzz target: build both variants, then replay the committed
# seeds through it once each. REPLAY ONLY — libFuzzer runs with -runs=0, so it
# executes the inputs it is given and never mutates them. Any sanitizer report
# or crash on a seed fails the job.
#
# Usage: ci-replay.sh [--version-file pin.txt] [--out build/] [--no-build]
#
#   --version-file, --out  passed to build.sh (same defaults)
#   --no-build             reuse existing <out>/sandbox and <out>/stub-sandbox
#
# Either way the binary must come from the --version-file pin and the current
# harness and config: the pin version/SHA-256 and the SHA-256 of fit_fuzz.c,
# fit_fuzz_ci.c and the config fragment are checked against toolchain.txt before
# any replay.
#
# Seeds come from replay/: each *.its is compiled to a FIT with the tree's own
# mkimage (and must list cleanly with mkimage -l, so the seed is known to be a
# valid FIT); each *.fit is a signed seed from make_seed.sh, replayed as is.
# control-dev.dtb is the control devicetree holding the dev key, and
# p2-signed.kernel.sha256 the digest of the kernel it signed: both are copied
# into the run directory, where the target reads them, and are not seeds; nor
# is any other *.sha256 or *.md. The digest must match the kernel that the
# tree's dumpimage extracts from p2-signed.fit. Before they are copied into the
# real build's run directory, the target is started there without them and must
# abort naming each one. Every seed must be a FIT that fit_check_format()
# accepts: after the fuzz target itself, the seeds are replayed through
# fuzz_fit_check_format_accept, which aborts on a rejected input, so a seed
# that only reaches the first error branch fails. The signed seeds then go
# through fuzz_fit_config_verify_check, which aborts unless each
# one verifies against control-dev.dtb and the same FIT with a kernel byte
# flipped does not, and unless the verified-equals-booted oracle loads the
# signed kernel through bootm's lookup and stays quiet. Last,
# fuzz_fit_oracle_hook_check runs the oracle with its expected digest swapped
# (a test-only hook): it must fire, i.e. abort with the UBOOT_FIT_ORACLE marker.
# <out>/stub-sandbox (same pin; both stub.sh marks, the real build neither, in binary or log) then
# replays the seeds through the target, the accept check, the signed seed check (a flipped signature
# byte must pass) and the oracle hook; confirm.sh must call the signed seed verified, minimal.itb rejected.
# Then regress/cve-2021-27138.fit (a public n-day) must not fire on the pin (confirm.sh: rejected by fit_check_format()),
# and must fire on v2021.01 (pins/v2021.01.txt, built into <out>/v2021.01).
#
# The full libFuzzer/ASan log goes to <out>/results/ and is printed only
# outside CI ($CI / $GITHUB_ACTIONS unset). Under CI the job prints the seed and
# run counts on success and only the fuzz-test name and exit code on failure:
# no stack trace, input bytes or crash-file name reaches a public CI log.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
PIN=$HERE/pin.txt
OUT=$HERE/build
BUILD=1
. "$HERE/stub.sh"

die() { echo "ci-replay.sh: $*" >&2; exit 1; }
in_ci() { [[ -n ${CI:-} || -n ${GITHUB_ACTIONS:-} ]]; }

while (( $# )); do
  case $1 in
    --version-file) [[ $# -ge 2 ]] || die "$1 needs a file"; PIN=$2; shift 2 ;;
    --out)          [[ $# -ge 2 ]] || die "$1 needs a directory"; OUT=$2; shift 2 ;;
    --no-build)     BUILD=0; shift ;;
    -h|--help)      sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *)              die "unknown argument: $1 (see --help)" ;;
  esac
done
(( ${BASH_VERSINFO[0]:-0} >= 4 )) || die "needs bash 4+ (found ${BASH_VERSION:-unknown})"
command -v sha256sum >/dev/null || die "missing tool: sha256sum"
[[ -f $PIN ]] || die "no pin file: $PIN"
if (( BUILD )); then
  # build.sh refuses an --out it did not create, and marks the one it uses.
  bash "$HERE/build.sh" --version-file "$PIN" --out "$OUT"
  bash "$HERE/build.sh" --version-file "$PIN" --out "$OUT" --crypto-stub
fi
# <out>/replay is deleted and recreated below: only touch a build.sh output.
[[ -f $OUT/.uboot-fit-build ]] || die "$OUT is not a build.sh output (no .uboot-fit-build marker)"
OUT=$(cd "$OUT" && pwd)
B=$OUT/sandbox
# The binary must come from the pin and current harness/config: with --no-build,
# <out> may hold a build of another release or a stale harness. build.sh writes
# toolchain.txt last.
sha256_of() { sha256sum "$1" | awk '{print $1}'; }
pin_of() { awk -v k="$2:" '$1 == k {print $2}' "$1"; }
tc_val() { awk -v k="$2" '$1 == k && NF == 2 {print $2; exit}' "$1"; }
check_toolchain() { # build-dir, pin-file, hint
  local dir=$1 pf=$2 hint=$3 tc=$1/toolchain.txt want have cfg pin_dir key path label want_sha have_sha
  [[ -x $dir/u-boot ]] || die "no fuzz binary at $dir/u-boot ($hint)"
  [[ -f $tc ]] || die "no $tc: the build is incomplete ($hint)"
  want="u-boot $(pin_of "$pf" version) sha256 $(pin_of "$pf" sha256)"
  have=$(head -n 1 "$tc")
  [[ $have == "$want" ]] \
    || die "$dir/u-boot was built from '$have', not '$want' ($pf); $hint"
  pin_dir=$(cd "$(dirname "$pf")" && pwd)
  cfg=$(pin_of "$pf" config)
  if [[ -n $cfg ]]; then
    [[ $cfg =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && -f $pin_dir/$cfg ]] || die "bad config in $pf: '$cfg'"
    cfg=$pin_dir/$cfg
  else
    cfg=$HERE/fuzz.config
  fi
  for key in fit_fuzz.c fit_fuzz_ci.c config; do
    case $key in
      fit_fuzz.c)    path=$HERE/fit_fuzz.c;    label=fit_fuzz.c ;;
      fit_fuzz_ci.c) path=$HERE/fit_fuzz_ci.c; label=fit_fuzz_ci.c ;;
      config)        path=$cfg;                label=$(basename "$cfg") ;;
    esac
    want_sha=$(sha256_of "$path")
    [[ $want_sha =~ ^[0-9a-f]{64}$ ]] || die "could not compute SHA-256 of $path"
    have_sha=$(tc_val "$tc" "$key")
    [[ -n $have_sha && $have_sha == "$want_sha" ]] \
      || die "$dir/u-boot is stale: $label SHA-256 is '${have_sha:-missing}', want '$want_sha'; $hint"
  done
}
check_toolchain "$B" "$PIN" "rebuild it (drop --no-build)"
check_toolchain "$OUT/stub-sandbox" "$PIN" "run build.sh --crypto-stub (or drop --no-build)"
(( $(stub_marks "$B/u-boot") == 0 )) || die "the real-crypto build $B/u-boot carries a crypto-stub mark"
(( $(stub_marks "$OUT/stub-sandbox/u-boot") == 2 )) || die "the stub build lacks a crypto-stub mark, so the check above proves nothing"
echo "real-crypto build: no crypto-stub symbol or banner; stub build: both"

# --- Seeds ----------------------------------------------------------------------
R=$OUT/replay
S=$OUT/signed
K=$OUT/signed-kernel
rm -rf "$R" "$S" "$K" && mkdir -p "$R" "$S" "$K"
[[ -f $HERE/replay/control-dev.dtb ]] || die "no replay/control-dev.dtb (run make_seed.sh)"
[[ -f $HERE/replay/p2-signed.kernel.sha256 ]] || die "no replay/p2-signed.kernel.sha256 (run make_seed.sh)"
[[ -f $HERE/replay/p2-signed.fit ]] || die "no replay/p2-signed.fit (run make_seed.sh)"
cp "$HERE"/replay/{control-dev.dtb,p2-signed.kernel.sha256} "$OUT/stub-sandbox/"
# The oracle's expected digest must be the kernel payload inside the signed
# seed: a regenerated seed without its digest (or the reverse) would otherwise
# read as an oracle hit. Image 0 is the kernel in seeds/cc.its; dumpimage says
# which image it extracted, and writes its data as stored (still gzip).
"$B/tools/dumpimage" -T flat_dt -p 0 -o "$K/kernel" "$HERE/replay/p2-signed.fit" > "$K/dumpimage.txt" \
  || die "dumpimage could not extract image 0 from replay/p2-signed.fit"
grep -qE '^ *Image 0 \(kernel\)$' "$K/dumpimage.txt" \
  || die "image 0 of replay/p2-signed.fit is not the kernel"
[[ $(sha256_of "$K/kernel") == "$(< "$HERE/replay/p2-signed.kernel.sha256")" ]] \
  || die "replay/p2-signed.kernel.sha256 does not match the kernel in replay/p2-signed.fit (run make_seed.sh and commit all four replay/ files)"
echo "replay/p2-signed.kernel.sha256 matches the kernel payload in replay/p2-signed.fit"
epoch=$(sed -n 's/^source_date_epoch //p' "$B/toolchain.txt")
shopt -s nullglob
for f in "$HERE"/replay/*; do
  name=$(basename "$f")
  case $name in
    *.md|*.sha256|control-dev.dtb) ;;
    *.fit) cp "$f" "$R/$name"; cp "$f" "$S/$name" ;;
    *.its)
      # mkimage runs "dtc" from PATH: use the tree's own. SOURCE_DATE_EPOCH
      # fixes the timestamp, so the seed is the same bytes on every run.
      PATH=$B/scripts/dtc:$PATH SOURCE_DATE_EPOCH=${epoch:-0} \
        "$B/tools/mkimage" -f "$f" "$R/${name%.its}.itb" >/dev/null
      "$B/tools/mkimage" -l "$R/${name%.its}.itb" >/dev/null \
        || die "mkimage does not accept the FIT built from $name"
      ;;
    *) cp "$f" "$R/$name" ;;
  esac
done
seeds=("$R"/*)
(( ${#seeds[@]} )) || die "no seeds in $HERE/replay"
signed=("$S"/*)
(( ${#signed[@]} )) || die "no signed *.fit seeds in $HERE/replay (run make_seed.sh)"

# --- Replay -----------------------------------------------------------------------
# The sandbox thread starts as "./u-boot -T" and finds test.dtb (which holds
# the fuzzing-engine device) relative to the working directory, hence the cd.
# Logs and artefacts from a failing seed go to <out>/results/, which stays local.
mkdir -p "$OUT/results"
L=  # log and artefact name prefix: "stub-" while $B is the stub build
run() { # fuzz test, seed dir, artefact name prefix: run every seed through it once, with -runs=0
  local log=$OUT/results/$L$1.log rc
  # -detect_leaks=0: LeakSanitizer is off here (ASAN_OPTIONS), so libFuzzer's
  # own leak check cannot report anything. It would only run an input a second
  # time when that input allocated more than it freed, as the first one through
  # the oracle does (sandbox address-map tags, made once per pointer), and the
  # run count below would read that second run as a mutation.
  set +e
  ( cd "$B" && UBOOT_SB_FUZZ_TEST=$1 \
      ASAN_OPTIONS=${ASAN_OPTIONS:-abort_on_error=1:detect_leaks=0} \
      ./u-boot -runs=0 -detect_leaks=0 -artifact_prefix="$OUT/results/$L$3" "$2" ) > "$log" 2>&1
  rc=$?
  set -e
  # The stub announces itself at startup; the real-crypto build never may.
  if grep -qF "$STUB_BANNER" "$log"; then [[ -n $L ]]; else [[ -z $L ]]; fi \
    || die "$L$1: the crypto-stub banner is missing from a stub run, or in a real-crypto run"
  # The log can hold a sanitizer stack trace and the Base64 of a crashing
  # input, so under CI it stays in results/ and only counts are printed.
  if ! in_ci; then cat "$log"; fi
  return "$rc"
}
replay() { # fuzz test, seed dir, seed count: run every seed through it once; none may fail
  local name=$L$1 dir=$2 n=$3 log=$OUT/results/$L$1.log rc=0 runs
  run "$1" "$dir" "" || rc=$?
  if (( rc != 0 )); then
    if in_ci; then
      die "$name: replay failed (exit $rc); full log kept locally in results/ (not printed under CI)"
    fi
    die "$name: replay failed (exit $rc); see $log"
  fi
  if in_ci; then grep -E '^INFO: seed corpus: files:|^Done [0-9]+ runs' "$log" || true; fi
  # libFuzzer must have read every seed, or the run proved nothing.
  grep -qE "INFO: seed corpus: files: $n " "$log" \
    || die "$name: libFuzzer did not load all $n seed(s)"
  # With -runs=0 libFuzzer executes an empty input plus each seed, then stops;
  # any more executions would mean it mutated, which this job must never do.
  runs=$(sed -n 's/^Done \([0-9][0-9]*\) runs .*/\1/p' "$log")
  [[ -n $runs ]] || die "$name: libFuzzer did not report its run count"
  (( runs <= n + 1 )) || die "$name: libFuzzer ran $runs inputs for $n seed(s): it mutated"
}
# Started from a directory without its run files (as a campaign started from
# anywhere but the run directory is), the target must abort and name the file it
# wants and where it comes from: the digest at the empty input, the control DTB
# at the first format-valid seed. Each file is copied in once its check is done.
missing() { # file the target must name
  local log=$OUT/results/missing-$1.log rc=0
  ( cd "$B" && UBOOT_SB_FUZZ_TEST=fuzz_fit_check_format \
      ASAN_OPTIONS=${ASAN_OPTIONS:-abort_on_error=1:detect_leaks=0} \
      ./u-boot -runs=0 -detect_leaks=0 -artifact_prefix="$OUT/results/missing-" "$R" ) > "$log" 2>&1 || rc=$?
  (( rc != 0 )) && grep -qF "fit_fuzz: no valid $1 in the working directory; copy fuzz/uboot-fit/replay/$1 there" "$log" \
    || die "fuzz_fit_check_format without $1: exit $rc, but no abort naming it; full log kept locally in results/"
  cp "$HERE/replay/$1" "$B/$1"
}
rm -f "$B/p2-signed.kernel.sha256" "$B/control-dev.dtb"
missing p2-signed.kernel.sha256
missing control-dev.dtb
echo "fuzz_fit_check_format without its run files: aborts naming each one and its replay/ source"
replay fuzz_fit_check_format "$R" ${#seeds[@]}          # the fuzz target: no crash on any seed
replay fuzz_fit_check_format_accept "$R" ${#seeds[@]}   # the seeds pass fit_check_format() in this build
echo "replayed ${#seeds[@]} seed(s) through fuzz_fit_check_format: no crash, all accepted"
# The signed seeds verify against control-dev.dtb; a flipped kernel byte is rejected.
replay fuzz_fit_config_verify_check "$S" ${#signed[@]}
log=$OUT/results/fuzz_fit_config_verify_check.log
ok=$(grep -c '^fit_fuzz: [0-9]*-byte signed seed verifies; kernel tampering rejected' "$log" || true)
(( ok >= ${#signed[@]} )) || die "fuzz_fit_config_verify_check: only $ok of ${#signed[@]} signed seed(s) reported a pass"
ok=$(grep -c '^fit_fuzz: oracle: bootm loads the signed kernel; quiet on the seed' "$log" || true)
(( ok >= ${#signed[@]} )) || die "fuzz_fit_config_verify_check: the oracle passed on only $ok of ${#signed[@]} signed seed(s)"
(( $(grep -c '^fit_fuzz: signature byte flipped: rejected' "$log" || true) >= ${#signed[@]} )) \
  || die "fuzz_fit_config_verify_check: real crypto accepted a flipped signature byte"
echo "${#signed[@]} signed seed(s) verify against control-dev.dtb; tampered copies rejected; oracle quiet"

# The oracle test hook must fire: the run aborts at the oracle, with the marker,
# on the first signed seed. Its artefact (a committed seed, not a finding) is
# saved as results/oracle-hook-crash-*, apart from anything a campaign finds.
name=fuzz_fit_oracle_hook_check
log=$OUT/results/$name.log
rc=0
run "$name" "$S" oracle-hook- || rc=$?
(( rc != 0 )) || die "$name: the oracle did not fire on the swapped digest"
grep -q '^fit_fuzz: oracle test hook: expected digest swapped' "$log" \
  && grep -q '^UBOOT_FIT_ORACLE: verified!=booted' "$log" \
  && ! grep -q '^fit_fuzz: signed seed check failed' "$log" \
  || die "$name: exit $rc, but not at the oracle; full log kept locally in results/ (not printed under CI)"
echo "oracle test hook: the oracle fires when the expected digest is swapped (exit $rc, as intended)"

# The crypto-stub build (the one campaigns run): no crash on any seed, all accepted; the signed seed check passes
# (stub digest: p2-signed.regions.sha256) and accepts a flipped signature byte; the oracle hook fires.
B=$OUT/stub-sandbox L=stub-
replay fuzz_fit_check_format "$R" ${#seeds[@]}
replay fuzz_fit_check_format_accept "$R" ${#seeds[@]}
replay fuzz_fit_config_verify_check "$S" ${#signed[@]}
(( $(grep -c '^fit_fuzz: signature byte flipped: accepted' "$OUT/results/stub-fuzz_fit_config_verify_check.log" || true) >= ${#signed[@]} )) \
  || die "stub build: a flipped signature byte was rejected, so the RSA stub is not in effect"
log=$OUT/results/$L$name.log rc=0
run "$name" "$S" oracle-hook- || rc=$?
(( rc != 0 )) && grep -q '^fit_fuzz: oracle test hook: expected digest swapped' "$log" \
  && grep -q '^UBOOT_FIT_ORACLE: verified!=booted' "$log" && ! grep -q '^fit_fuzz: signed seed check failed' "$log" \
  || die "$L$name: exit $rc, but the oracle did not fire; full log kept locally in results/ (not printed under CI)"
echo "stub build: ${#seeds[@]} seed(s) replayed, no crash, all accepted; signed seed verifies, tampered copies rejected, flipped signature byte accepted; oracle test hook fires"

# confirm.sh on the real-crypto build: the signed seed verifies, minimal.itb
# (no signature for the required key) is rejected.
out=$(bash "$HERE/confirm.sh" --version-file "$PIN" --out "$OUT" "${signed[0]}" "$R/minimal.itb")
echo "$out"  # this run's verdicts: <out>/results/confirm.txt also holds earlier runs'
mapfile -t verdicts < <(grep -E '^(crash|timeout|verified|rejected) ' <<< "$out")
[[ ${#verdicts[@]} == 2 && ${verdicts[0]} == "verified "* && ${verdicts[1]} == "rejected "* ]] \
  || die "confirm.sh did not report the signed seed verified and minimal.itb rejected"

# --- CVE-2021-27138 regression ---------------------------------------------------
B=$OUT/sandbox L=  # the real-crypto build again
# The oracle's positive control (README). On the pin, fit_check_format() rejects
# the '@' node (confirm.sh must say so) and the target stays quiet: an abort fails the replay.
REG=$HERE/regress/cve-2021-27138.fit
G=$OUT/regress
rm -rf "$G" && mkdir -p "$G" && cp "$REG" "$G/"
replay fuzz_fit_check_format "$G" 1
grep -qE '^rejected .*\(by fit_check_format\(\) ' <(bash "$HERE/confirm.sh" --version-file "$PIN" --out "$OUT" "$REG") \
  || die "confirm.sh did not report the CVE-2021-27138 input rejected by fit_check_format()"
echo "CVE-2021-27138 input: rejected by fit_check_format(); the oracle stays quiet on U-Boot $(pin_of "$PIN" version)"

# On v2021.01 it must fire. That tree has no libFuzzer: the glue's "fuzz"
# command runs the same target once on the file, from the run directory.
OB=$OUT/v2021.01/sandbox
PIN=$HERE/pins/v2021.01.txt
if (( BUILD )); then bash "$HERE/build.sh" --version-file "$PIN" --out "$OUT/v2021.01"; fi
check_toolchain "$OB" "$PIN" "rebuild it (drop --no-build)"
cp "$HERE/replay/control-dev.dtb" "$HERE/replay/p2-signed.kernel.sha256" "$REG" "$OB/"
log=$OUT/results/cve-2021-27138-v2021.01.log
rc=0
( cd "$OB" && ./u-boot -D -c "fuzz fuzz_fit_check_format cve-2021-27138.fit" ) > "$log" 2>&1 || rc=$?
if ! in_ci; then cat "$log"; fi
# fit_image_load() names the node it loads; the signature covers "kernel".
(( rc != 0 )) && grep -q '^UBOOT_FIT_ORACLE: verified!=booted' "$log" \
  && grep -q "Trying 'kernel@1' kernel subimage" "$log" \
  || die "v2021.01: the oracle did not fire on kernel@1 (exit $rc); full log kept locally in results/"
echo "CVE-2021-27138 input: the oracle fires on U-Boot 2021.01, bootm loaded kernel@1 (exit $rc, as intended)"
