# `uboot-fit` — U-Boot FIT parser fuzz target (P7.4)

In-process libFuzzer + ASan target for **U-Boot's FIT parser** as the boot loader runs it: the
U-Boot **sandbox** built from the pinned **v2026.07** release tarball (the same pin as P2's
verified-boot chain), feeding attacker-controlled bytes into `fit_check_format()` one input per
call. That function is the first code to touch a loaded FIT, **before** any signature is verified
(P2 **SR-005.1**), so every byte it parses is untrusted. When the format check passes, the target
runs `fit_config_verify()` on the default configuration against a control devicetree holding a
`required = "conf"` key (config lookup, `hashed-nodes`, region building, and RSA verification).
When verification passes, a **verified-equals-booted oracle** checks that the kernel, fdt, and
ramdisk `bootm` would load are the ones the key signed (see
[The verified-equals-booted oracle](#the-verified-equals-booted-oracle)).

**Status:** harness in place (real-crypto and `--crypto-stub` builds, dev-signed seed, CI replay,
`confirm.sh`, `bench.sh`, and two n-day regressions). CI replays fixed inputs. Campaigns are
local-only.

- **Upstream submission checklist:** [`UPSTREAM.md`](UPSTREAM.md)
- **CVE-2026-46728 regression & P2 status:** [`regressions/CVE-2026-46728.md`](regressions/CVE-2026-46728.md) · [`regressions/CVE-2026-46728-p2-status.md`](regressions/CVE-2026-46728-p2-status.md)
- **Disclosure policy:** [`../../docs/disclosure-policy.md`](../../docs/disclosure-policy.md)

> **⚠️ Scope & safety — DEFENSIVE, in-process, no hardware.** This parses bytes in a host process;
> no target hardware and no network attack surface. Research / defensive use under coordinated
> disclosure — see [`../../docs/disclosure-policy.md`](../../docs/disclosure-policy.md) and
> [Results stay local](#results-stay-local) before running any local campaign.

## Results stay local

- **Git-ignored paths:** corpora (`corpus/`), crash/leak/oom/timeout artefacts (`crash-*`,
  `leak-*`, `oom-*`, `timeout-*`), `results/`, `keys/`, `*.log`, and the unpacked build tree
  (`build/`) are git-ignored ([`.gitignore`](.gitignore)). No U-Boot sources or binaries are
  committed; they are fetched and rebuilt from `pin.txt`.
- **Zero public leakage for v2026.07 hits:** any crash, sanitizer report, or
  `UBOOT_FIT_ORACLE: verified!=booted` hit on **U-Boot v2026.07** is unreported by definition and
  goes **nowhere public** — no GitHub issue, no CI log, no commit message, no branch name, and no
  PR text. During the embargo, keep crashing input bytes, stack traces, minimized reproducers,
  affected versions, and input/binary hashes strictly private under the git-ignored
  `drafts/private/` directory (as needed for the private vendor report under
  [`../../docs/disclosure-policy.md`](../../docs/disclosure-policy.md) §3); never commit or paste
  them into tracked files or public channels. Publish sanitized provenance, versions, hashes, and
  writeups in tracked repository files only after coordinated disclosure clears them.
- **Coordinated disclosure and embargo guard:** follow
  [`../../docs/disclosure-policy.md`](../../docs/disclosure-policy.md). Stage pre-disclosure notes,
  minimized reproducers, and drafts only under the git-ignored `drafts/private/` directory,
  protected by [`../../tools/embargo-guard.sh`](../../tools/embargo-guard.sh); set its hooks up
  first ([Embargo-guard hook setup](#embargo-guard-hook-setup)) and never bypass them with
  `--no-verify`.
- **CI boundary:** [`.github/workflows/uboot-fit.yml`](../../.github/workflows/uboot-fit.yml)
  replays committed seeds and fixed regression fixtures — including the deterministic
  CVE-2026-46728 input generated from `replay/p2-signed.fit` at
  `regress/check_cve_2026_46728.sh:59` and passed to `confirm.sh` — with no live mutation
  (`-runs=0`), and never runs a fuzzing campaign (`bench.sh` refuses to run when `$CI` or
  `$GITHUB_ACTIONS` is set). Under CI, neither `ci-replay.sh` nor
  `regress/check_cve_2026_46728.sh` prints raw libFuzzer/ASan logs, and the workflow never
  uploads `results/`. What CI does print, and the one current exception, are under
  [What CI prints](#what-ci-prints).

### Embargo-guard hook setup

- From the repository root, resolve the three hook paths Git actually uses:

  ```sh
  git rev-parse --git-path hooks/pre-commit
  git rev-parse --git-path hooks/commit-msg
  git rev-parse --git-path hooks/pre-push
  ```

  Save any existing combined hooks before running `tools/install-hooks.sh` once per clone:
  the installer rewrites wrappers in the common hooks directory that mention `embargo-guard`.
  The installer and
  `sh tools/embargo-guard.sh status` both inspect the common Git directory's `hooks/`.
  If `core.hooksPath` selects another directory, install or integrate the guard at each
  resolved path there. Preserve existing checks, including any hook the installer marks
  `SKIPPED`. Before relying on the guard, inspect all three resolved hooks: each must be
  executable, invoke the installed guard with its hook name and Git's original arguments
  (`"$@"` in a shell hook), and fail if the guard fails. Recheck after reinstalling hooks.
- If an existing pre-push check reads stdin, save Git's complete ref-update stream to a
  private temporary file (`mktemp`) before either check reads it. Run the guard and the
  existing check with separate input redirections from that file so each starts at the first
  ref. Fail the hook if saving the input or either check fails, and remove the file on exit.
- Add embargo regexes to the local, untracked `drafts/private/.embargo-patterns` and use
  `sh tools/embargo-guard.sh status` to confirm the active pattern count. Keep the file private.
- Audit the checkout with `sh tools/embargo-guard.sh scan-tree` and never bypass hooks with
  `--no-verify`.

### What CI prints

- During replay, CI keeps the raw log in `results/`. A crypto-stub banner mismatch prints
  the failed banner check. Once the banner check passes, a nonzero sandbox exit prints the
  test name and exit code. On a zero exit, CI prints any seed-corpus and run-count lines it
  found, then reports the specific count check if one fails (for example, “libFuzzer did not
  report its run count”). See `ci-replay.sh:196-229`. For the remaining
  checks — stub-mark and seed-digest verification (`ci-replay.sh:117`, `:145`), missing-file
  checks (`ci-replay.sh:249`), the oracle test hooks (`ci-replay.sh:280`, `:293`), and the public
  CVE-2021-27138 regression (`ci-replay.sh:313`, `:330`, which names the expected outcome, loaded
  node `kernel@1`, and exit code on v2021.01) — `ci-replay.sh` keeps all raw logs in `results/`
  and prints status messages specific to each check.
  `regress/check_cve_2026_46728.sh` suppresses `confirm.sh` stdout under CI and prints only fixed
  per-build outcome status messages while keeping raw logs in `results/`.
- **Current `ci-replay.sh` exception:** `ci-replay.sh` currently echoes `confirm.sh`'s summary
  stdout for the two committed seeds (`p2-signed.fit` and `minimal.itb`) before checking the
  verdicts. If a committed seed unexpectedly crashed or tripped the oracle during confirmation,
  that output would expose the verdict line (verdict, exit code and `oracle: verified!=booted`
  marker if hit, input SHA-256, input path, and log path) in the CI log, while the raw
  per-input sanitizer log itself stays in `results/`. Suppressing unexpected `confirm.sh`
  verdicts in CI is tracked separately (script changes are outside this documentation slice).

## Files

| File | Role |
|------|------|
| `pin.txt` | U-Boot release pin: version (`2026.07`), tarball URL + mirrors, SHA-256, `SOURCE_DATE_EPOCH` |
| `build.sh` | download → SHA-256 check (fails closed) → unpack into `build/` → copy target into `test/fuzz/` → build; `--crypto-stub` builds the stubbed-RSA variant apart |
| `crypto-stub.patch`, `stub.sh` | opt-in RSA stub (`lib/rsa/rsa-verify.c`, under `FUZZ_CRYPTO_STUB`), plus the symbol and banner that distinguish a stub binary from a real one |
| `fuzz.config` | Kconfig fragment over `sandbox_defconfig`: `CONFIG_FUZZ` (libFuzzer + ASan), `FIT`, `FIT_SIGNATURE`, `FIT_FULL_CHECK`, no legacy images (as P2's `p2.config`) |
| `fit_fuzz.c` | upstreamable target, `FUZZ_TEST(fuzz_fit_check_format)`; copied into `test/fuzz/` at build time |
| `fit_fuzz_ci.c` | local CI/confirm harnesses kept out of `fit_fuzz.c` (`fuzz_fit_check_format_accept`, `fuzz_fit_config_verify_check`, `fuzz_fit_oracle_hook{,_fdt,_ramdisk}_check`, `fuzz_fit_confirm`); `#include "fit_fuzz.c"` |
| `selftest.sh` | offline self-test (called by [`../../tools/run-checks.sh`](../../tools/run-checks.sh)): checks `fit_fuzz.c` upstreamability, bash-version guard, `ci-replay.sh --no-build` provenance checks, and `-detect_leaks=0` / `ASAN_OPTIONS` handling |
| `seeds/cc.its` | P2's FIT source (`cc/fit/cc.its` in `uas-sec-p2-verified-boot`, provenance in file): kernel + fdt + ramdisk, SHA-256 hashes, one config signed with `sign-images` |
| `make_seed.sh` | signs `seeds/cc.its` over dummy payloads with a dev-only RSA-3072 key and the tree's `mkimage`; writes the six `replay/` files below |
| `replay/` | committed seeds accepted by `fit_check_format()`: `minimal.its` (compiled with `mkimage`), `p2-signed.fit`, `control-dev.dtb` (`required = "conf"`), `p2-signed.{kernel,fdt,ramdisk}.sha256` (oracle expected digests), `p2-signed.regions.sha256` (stub digest) |
| `ci-replay.sh` | builds both variants, replays `replay/` with `-runs=0` through each, checks `confirm.sh`, and runs the CVE-2021-27138 regression on the pin and on v2021.01 |
| `confirm.sh` | replays inputs on the **real-crypto** build only: `crash` / `timeout` / `verified` / `rejected` each (or `noverdict` + exit 1), appended to `<out>/results/confirm.txt` |
| `bench.sh` | **local only** (refuses under CI): fuzzes each variant for N seconds into `<out>/corpus/` and `<out>/results/`, prints exec/s |
| `pins/v2021.01.*` | U-Boot v2021.01 pin (SHA-256-checked tarball), config fragment, and glue patch (`FUZZ_TEST` shim, `fuzz <test> <file>` replay command, rsa3072 table entry) |
| `pins/cve-2026-46728-{pre,fix}.txt` | SHA-256-pinned snapshots for the CVE-2026-46728 fix commit (`2092322b31cc`) and its parent (`532a4804e965`) |
| `regress/` | CVE-2021-27138 donor (`cve-2021-27138.its`), `graft_node.py`, `make_cve_2021_27138.sh`, committed `cve-2021-27138.fit`; CVE-2026-46728 `clone_images.py` and `check_cve_2026_46728.sh` |
| `regressions/` | CVE-2026-46728 technical analysis (`CVE-2026-46728.md`) and P2 impact check (`CVE-2026-46728-p2-status.md`) |
| `UPSTREAM.md` | submission checklist for proposing `fit_fuzz.c` to U-Boot `test/fuzz/` |

## Build

Linux (WSL Ubuntu or CI) with bash 4+, GNU coreutils (`sha256sum`), clang with libFuzzer, and
U-Boot's host build dependencies:

```bash
sudo apt install -y clang llvm libclang-rt-dev make bison flex bc libssl-dev libgnutls28-dev \
    uuid-dev python3-dev python3-setuptools swig pkg-config

# Real-crypto build (default; pin.txt -> fuzz/uboot-fit/build/sandbox/u-boot)
fuzz/uboot-fit/build.sh
fuzz/uboot-fit/build.sh --version-file fuzz/uboot-fit/pins/v2021.01.txt --out fuzz/uboot-fit/build/v2021.01

# Crypto-stub build (FUZZING ONLY -> fuzz/uboot-fit/build/stub-sandbox/u-boot, source in stub-src/)
fuzz/uboot-fit/build.sh --crypto-stub
fuzz/uboot-fit/build.sh --version-file fuzz/uboot-fit/pin.txt --out fuzz/uboot-fit/build --crypto-stub
```

The build uses U-Boot's own fuzz mechanism (`CONFIG_FUZZ` adds `-fsanitize=fuzzer,address`; the
target registers with `FUZZ_TEST`), so `fit_fuzz.c` integrates directly into U-Boot's `test/fuzz/`
infrastructure (see [`UPSTREAM.md`](UPSTREAM.md) for the upstream cleanup: removing P2-specific
names and comments, and deciding whether to split out the self-contained `fit_check_format()` check
from the full verification + oracle check that requires a control DTB and expected kernel digest).
`build.sh` verifies that every line of the config fragment (`fuzz.config` or the pin's `config:`)
survived `olddefconfig`, and that the linked `u-boot` defines the FIT target symbols (checked in
every build). Only in `CONFIG_FUZZ` builds does it also check that `u-boot` defines the libFuzzer
and ASan symbols (`LLVMFuzzerTestOneInput`, `__asan_init`) and that `arch/sandbox/dts/test.dtb`
exists — not for the v2021.01 pin, whose `pins/v2021.01.config` does not set `CONFIG_FUZZ`
(`build.sh:166-174`). It also checks that stub marks (`stub.sh`) are present only in
`--crypto-stub` builds.

## Self-test and replay (what CI runs)

Run the offline self-test first (no network and no U-Boot build required; also called by
`tools/run-checks.sh`):

```bash
bash fuzz/uboot-fit/selftest.sh
```

Build both variants and replay the committed seeds and the committed CVE-2021-27138 regression
fixture (`-runs=0`, no live mutation); the second CI job (`cve-2026-46728`) runs
`regress/check_cve_2026_46728.sh` (see [Regressions](#regressions)), which deterministically
generates the CVE-2026-46728 input from `replay/p2-signed.fit`
(`regress/check_cve_2026_46728.sh:59`) and replays it via `confirm.sh` (`-runs=0`):

```bash
fuzz/uboot-fit/ci-replay.sh                                                         # build + replay
fuzz/uboot-fit/ci-replay.sh --no-build                                              # reuse existing build/
fuzz/uboot-fit/ci-replay.sh --version-file fuzz/uboot-fit/pin.txt --out fuzz/uboot-fit/build
```

Before replaying, `ci-replay.sh` checks `toolchain.txt` against five inputs — the pin version,
the tarball SHA-256, and the SHA-256 of `fit_fuzz.c`, `fit_fuzz_ci.c`, and the config fragment
(`fuzz.config` or the pin's `config:`) — so `--no-build` refuses a build that is stale with
respect to those inputs. That preflight does **not** hash `crypto-stub.patch`, the compiled-in stub
digest (`replay/p2-signed.regions.sha256`), or a pin's glue patch (such as `pins/v2021.01.patch`),
so drop `--no-build` and rebuild whenever any of those change. It also verifies with `dumpimage`
that `replay/p2-signed.{kernel,fdt,ramdisk}.sha256` match the payloads inside
`replay/p2-signed.fit`, and confirms that running `fuzz_fit_check_format` over the compiled seeds
without `p2-signed.{kernel,fdt,ramdisk}.sha256` (checked at libFuzzer's initial empty input) or
`control-dev.dtb` (checked at the first format-valid seed) aborts naming each missing file and its
`replay/` source. When `ASAN_OPTIONS` is unset or empty, `ci-replay.sh` defaults it to
`abort_on_error=1:detect_leaks=0` and passes `-detect_leaks=0` to libFuzzer; if the caller sets
`ASAN_OPTIONS` (for example with `detect_leaks=1`), `ci-replay.sh` preserves it and omits
`-detect_leaks=0` so libFuzzer's own leak check stays active. It then runs four passes on the
real-crypto build, all with `-runs=0`:

1. `fuzz_fit_check_format` — replays all seeds with no crash or sanitizer report.
2. `fuzz_fit_check_format_accept` — aborts unless `fit_check_format()` returns `0`, proving the
   seeds get past the format check into deeper parser code.
3. `fuzz_fit_config_verify_check` — replays `replay/*.fit` and aborts unless each passes
   `fit_check_format()`, `fit_config_verify()` against `control-dev.dtb`, and
   `fit_image_verify()` on its kernel, fdt, and ramdisk, unless tampered copies fail for each
   image (one payload byte flipped — caught by `fit_image_verify()`, while `fit_config_verify()`
   covers the hash value rather than `data` — and one hash byte flipped — caught by
   `fit_config_verify()`), and unless the oracle loads all three signed images and stays quiet
   (while refusing each flipped payload byte). It then flips a signature byte, prints the
   `fit_config_verify()` verdict (`rejected` or `accepted`), and returns `0`
   (`fit_fuzz_ci.c:159-165`); `ci-replay.sh` checks that printed verdict and fails the run unless
   real crypto prints `rejected` (`ci-replay.sh:260-261`) and unless the `--crypto-stub` build
   prints `accepted` (`ci-replay.sh:288-289`).
4. `fuzz_fit_oracle_hook_check`, `fuzz_fit_oracle_hook_fdt_check`, and
   `fuzz_fit_oracle_hook_ramdisk_check` — each must **fail** by aborting at the oracle with the
   corresponding image mismatch line and `UBOOT_FIT_ORACLE: verified!=booted` marker (artefacts
   saved to `results/oracle-hook-<img->crash-*`).

It then replays the seeds through the `--crypto-stub` build (asserting both stub marks, that
`fuzz_fit_config_verify_check` prints `accepted` for the flipped signature byte, and that all
three oracle hooks fire), verifies `confirm.sh` marks `p2-signed.fit` `verified` and `minimal.itb`
`rejected`, and runs the CVE-2021-27138 regression.

To replay a single input or directory by hand: the sandbox finds `test.dtb`, and the target reads
`control-dev.dtb` and `p2-signed.{kernel,fdt,ramdisk}.sha256`, relative to the working directory,
so run from the build directory and pass absolute paths (`ci-replay.sh` copies all four files
there, and `build/replay/` holds the compiled seeds once it has run):

```bash
(
  cd fuzz/uboot-fit/build/sandbox || exit 1
  UBOOT_SB_FUZZ_TEST=fuzz_fit_check_format ./u-boot -runs=0 "$PWD/../replay"
)
```

The target reads `p2-signed.{kernel,fdt,ramdisk}.sha256` on the first call (libFuzzer's initial
empty input) and `control-dev.dtb` on the first input that passes the size check and
`fit_check_format()`:

- **Missing or invalid file (`fit_fuzz_no_file()`, `fit_fuzz.c:147-152`):** if any of
  `p2-signed.{kernel,fdt,ramdisk}.sha256` is absent, unreadable, or not a valid 64-character hex
  digest (`fit_fuzz.c:199-203`), or if `control-dev.dtb` is absent, unreadable, or fails
  `fdt_check_full()` (`fit_fuzz.c:162-164`), the target aborts with a diagnostic naming the file
  and its `fuzz/uboot-fit/replay/` source.
- **Missing signature key (`fit_fuzz.c:165-170`):** if `control-dev.dtb` is a structurally valid
  FDT with no `/signature` node or child key subnode, it takes a separate abort path that prints
  `fit_fuzz: control-dev.dtb has no /signature key` (naming the DTB and missing key, without naming
  the `replay/` source).

Both checks are mandatory: the sandbox's own control DTB has no `/signature` key (against which
`fit_config_verify()` accepts any FIT), and without the digests the oracle has nothing to compare.

## Seeds

Regenerate the committed dev-signed seed from `seeds/cc.its` using the pinned tree's own `mkimage`,
`dtc`, and `fit_check_sign`:

```bash
fuzz/uboot-fit/build.sh                                      # build the pinned tree first
fuzz/uboot-fit/make_seed.sh                                  # defaults: fuzz/uboot-fit/pin.txt and build/
fuzz/uboot-fit/regress/make_cve_2021_27138.sh                # re-graft from the new p2-signed.fit
fuzz/uboot-fit/ci-replay.sh                                  # rebuilds stub + verifies fixed-corpus replay and v2021.01
```

`make_seed.sh` accepts `--version-file <pin>` and `--out <dir>` and refuses a build that does not
match the pin. In a temporary working directory holding a copy of `seeds/cc.its`, fixed dummy
payloads (a few KiB each), and an empty `control.dtb`, it signs `cc.its` into `p2-signed.fit` with
the pinned tree's `mkimage` and the dev key in `keys/` (writing the `required = "conf"` public key
into `control.dtb`) under the pin's `SOURCE_DATE_EPOCH`, verifies the result with `fit_check_sign`,
stages all six output files (`p2-signed.fit`, `control-dev.dtb`,
`p2-signed.{kernel,fdt,ramdisk}.sha256`, `p2-signed.regions.sha256`) in a temporary directory
inside `replay/`, renames them individually into `replay/`, and re-verifies `replay/p2-signed.fit`
against `replay/control-dev.dtb` with `fit_check_sign`.

**Recovery after an interruption:** staging ensures that an error during signing or copying leaves
`replay/` untouched, but the final six `mv -f` renames happen one file at a time rather than as a
single multi-file atomic swap. Interrupting `make_seed.sh` mid-rename (for example during dev-key
rotation) can leave a mixed set in `replay/` (such as a new `p2-signed.fit` beside the old
`control-dev.dtb` or stale `.sha256` digests). If a run is interrupted or fails, remove any
leftover `replay/.make_seed.*` staging directory if present, re-run `fuzz/uboot-fit/make_seed.sh`
and `fuzz/uboot-fit/regress/make_cve_2021_27138.sh`, and run a full `fuzz/uboot-fit/ci-replay.sh`
(without `--no-build`, so `--crypto-stub` is rebuilt with the updated `p2-signed.regions.sha256`)
to verify the complete seven-file fixture set before committing.

**Dependent regression fixture and dev-key rotation:** `regress/cve-2021-27138.fit` is grafted from
`replay/p2-signed.fit` and carries its RSA signature. In a fresh clone (where git-ignored `keys/`
does not exist yet) or after deleting `keys/` to rotate the dev key, `make_seed.sh` creates a new
key and updates `replay/control-dev.dtb`; committing only the six `replay/` files leaves
`regress/cve-2021-27138.fit` signed by the old key, breaking the v2021.01 positive control in CI.
Always re-run `fuzz/uboot-fit/regress/make_cve_2021_27138.sh`, commit all seven files together
(`replay/p2-signed.fit`, `replay/control-dev.dtb`, `replay/p2-signed.{kernel,fdt,ramdisk}.sha256`,
`replay/p2-signed.regions.sha256`, and `regress/cve-2021-27138.fit`), and require
`fuzz/uboot-fit/ci-replay.sh` (which also rebuilds `--crypto-stub` with the updated
`p2-signed.regions.sha256`) to pass before committing.

**The key is dev-only.** `make_seed.sh` creates an RSA-3072 key at `keys/cc-os-dev.key` (+ `.crt`)
on first use and reuses it thereafter; delete `keys/` to rotate it. `keys/` is git-ignored and the
private key is never committed — CI uses only the public half in `replay/control-dev.dtb`. It signs
nothing except these fuzz seeds and has no relation to any P2 or release key.

## Crypto-stub build (fuzzing only)

Real RSA verification on every input slows fuzzing, so `--crypto-stub` builds an **opt-in**
variant in its own source and build directories (`build/stub-src/`, `build/stub-sandbox/`) for
structure exploration. **A hit counts only once `confirm.sh` reproduces it on real crypto.**

`crypto-stub.patch` (applied only in `stub-src/` and compiled only under `-DFUZZ_CRYPTO_STUB`)
changes `rsa_verify_key()` to skip the RSA math and accept only if the SHA-256 of the signed
regions equals `replay/p2-signed.regions.sha256` (compiled in at build time). It differs from real
RSA only in ignoring the signature bytes: the fuzzer still has to preserve the hashed nodes and
values. Every stub binary prints `*** UBOOT_FIT_CRYPTO_STUB … ***` at startup and defines
`fuzz_crypto_stub_verify` (`stub.sh`). `build.sh` and `ci-replay.sh` fail unless the stub build has
both marks and the real build neither.

### Bench (local only)

`bench.sh` refuses to run under `$CI` or `$GITHUB_ACTIONS`. After `ci-replay.sh` has built both
variants and compiled the seeds into `<out>/replay/`, run:

```bash
fuzz/uboot-fit/bench.sh                                      # defaults: fuzz/uboot-fit/build/, 60s
fuzz/uboot-fit/bench.sh --out fuzz/uboot-fit/build --seconds 60
```

Measured exec/s — a performance number, not a finding (2026-11-25, `bench.sh` defaults, Apple M2 Pro
host: Colima VM aarch64, Linux 6.8, 4 vCPUs, Ubuntu 24.04 container, clang 18.1.3):

| Variant | exec/s |
|---------|-------:|
| real crypto (`sandbox/`) | 8303 |
| crypto stub (`stub-sandbox/`) | 10201 |

**Stop rule:** if even the stubbed build runs under ~100 exec/s, stop and report rather than start a
campaign (`bench.sh` prints a `STOP RULE` line when that happens).

### Confirm (real crypto only)

Run `confirm.sh` on every candidate from a stub or real campaign. It refuses any binary carrying a
crypto-stub mark, runs each input once through `fuzz_fit_confirm` (`-runs=0 -timeout=25`), reports
`crash` / `timeout` / `verified` / `rejected` (or `noverdict` with exit 1), appends verdicts to
`<out>/results/confirm.txt`, and writes per-input logs to `<out>/results/confirm-<sha256>.log`:

```bash
fuzz/uboot-fit/confirm.sh fuzz/uboot-fit/replay/p2-signed.fit
fuzz/uboot-fit/confirm.sh --version-file fuzz/uboot-fit/pin.txt --out fuzz/uboot-fit/build -- fuzz/uboot-fit/replay/p2-signed.fit
```

Passing the committed signed seed above produces a `verified` verdict; pass one or more local
candidate files (after `--` if any path starts with `-`) when confirming campaign hits.

### Local fuzzing campaign (never in CI)

After `ci-replay.sh` has populated `build/replay/` and copied `control-dev.dtb` and
`p2-signed.{kernel,fdt,ramdisk}.sha256` into `build/stub-sandbox/` (or `build/sandbox/`), a local
campaign writes only into git-ignored `build/corpus/` and `build/results/`:

```bash
mkdir -p fuzz/uboot-fit/build/corpus/local fuzz/uboot-fit/build/results
(
  cd fuzz/uboot-fit/build/stub-sandbox || exit 1
  UBOOT_SB_FUZZ_TEST=fuzz_fit_check_format \
    ASAN_OPTIONS=abort_on_error=1:detect_leaks=0 \
    ./u-boot -fork=1 -ignore_crashes=1 -detect_leaks=0 \
      -artifact_prefix="$PWD/../results/local-" \
      "$PWD/../corpus/local" "$PWD/../replay"
)
```

Confirm any saved crash/oracle artefact with `fuzz/uboot-fit/confirm.sh` on the real-crypto build,
and follow [Results stay local](#results-stay-local) for every candidate on v2026.07.

## The verified-equals-booted oracle

A sanitizer sees memory errors, not a verification bypass: the class of CVE-2021-27097,
CVE-2021-27138, and CVE-2026-46728, where a FIT passes `fit_config_verify()` yet `bootm` loads
bytes that were never signed. The oracle in `fit_fuzz.c` asserts the property directly. Whenever an
input passes both `fit_check_format()` and `fit_config_verify()` on the default configuration, it:

1. looks the kernel, fdt, and ramdisk up **the way `bootm` does**: the same `fit_image_load()`
   calls as `boot_get_kernel()` (`boot/bootm.c`), `boot_get_fdt()` / `boot_get_fdt_fit()`
   (`boot/image-fdt.c`, `boot/image-fit.c`), and `boot_get_ramdisk()` (`boot/image-board.c`),
   starting from the default configuration and propagating the chosen configuration name to the fdt
   and ramdisk lookups, with `IH_ARCH_DEFAULT`, `IH_TYPE_{KERNEL,FLATDT,RAMDISK}`,
   `BOOTSTAGE_ID_FIT_{KERNEL,FDT,RD}_START`, `images.verify` on, and `control-dev.dtb` as the key
   blob so `bootm`'s own config and image hash checks run too. All three calls pass
   `FIT_LOAD_IGNORED` so the sandbox fuzzer never copies to an attacker-chosen `load` address or
   leaks U-Boot's unfreed `aligned_alloc()` buffer on non-8-byte-aligned FDT map tags;
2. hashes each returned `data`/`len` payload with SHA-256;
3. compares each digest with `p2-signed.{kernel,fdt,ramdisk}.sha256`, the only payloads the dev
   key signed. On any mismatch it prints `fit_fuzz: oracle: <img-name> digest mismatch` followed by
   `UBOOT_FIT_ORACLE: verified!=booted` on its own line and calls `os_abort()`, so libFuzzer saves
   the input as a crash.

**Verified but not booted is not a bypass.** If `fit_image_load()` fails after
`fit_config_verify()` passed (for example, an image's data no longer matches its hash or its type
is wrong), `bootm` boots nothing. The target counts it, prints
`fit_fuzz: oracle: verified, but bootm would not load the <kernel|fdt|ramdisk> (<err>); not a bypass, <n> so far`
and returns normally.

**Test hooks.** `fuzz_fit_oracle_hook_check`, `fuzz_fit_oracle_hook_fdt_check`, and
`fuzz_fit_oracle_hook_ramdisk_check` (in `fit_fuzz_ci.c`) run the same path on the signed seed
with one bit of each expected digest flipped in turn, proving the oracle aborts on 2026.07 for
kernel, fdt, and ramdisk mismatches without a bypass input. The swapped digests exist only in
those functions, which run only when explicitly named via `UBOOT_SB_FUZZ_TEST`. `ci-replay.sh`
saves their artefacts as `results/oracle-hook-<img->crash-*`.

**Reading a hit.** Only a crash whose log contains `UBOOT_FIT_ORACLE: verified!=booted` is an
oracle hit; any other abort is an ordinary crash candidate. Re-run the saved input on the
real-crypto build with `confirm.sh` (or by hand with `fuzz_fit_check_format`): `fit_image_load()`'s
trace above the marker names the configuration and kernel node `bootm` loaded, and
`fit_config_verify()` names the key. Rule out the harness first (if the committed seed fires too,
the digest file is stale, not the parser), then minimize, root-cause in source, and run the dedup
gate before any claim. Keep any 2026.07 hit strictly local per
[Results stay local](#results-stay-local).

## Regressions

### CVE-2021-27138 (v2021.01)

The oracle's first positive control is a real, public bypass. Before v2021.04, libfdt's name lookup
let a configuration's `kernel = "kernel"` match a node named `kernel@1`, while the config signature
hashed `hashed-nodes` by exact path. `regress/make_cve_2021_27138.sh` grafts an unsigned `kernel@1`
(from `regress/cve-2021-27138.its`) in front of the signed `kernel` in a copy of `p2-signed.fit`,
changing no signed byte and needing no key:

```bash
fuzz/uboot-fit/regress/make_cve_2021_27138.sh   # defaults: fuzz/uboot-fit/pin.txt and build/
```

`ci-replay.sh` builds U-Boot v2021.01 (`pins/v2021.01.txt`, using `pins/v2021.01.patch` because
v2021.01 predates `test/fuzz/`) and asserts that `regress/cve-2021-27138.fit` triggers
`UBOOT_FIT_ORACLE: verified!=booted` with `bootm` loading `kernel@1`, while on the v2026.07 pin
`confirm.sh` reports the same input rejected by `fit_check_format()` (the `@` unit address). The
input is a public n-day, so it is committed; `kernel@1` sets `arch = "sandbox"` so the sandbox
loads it.

### CVE-2026-46728 (pre-2026.04)

A second public bypass on trees that already have `test/fuzz/` (analysis:
[`regressions/CVE-2026-46728.md`](regressions/CVE-2026-46728.md)). Before commit `2092322b31cc`
(first in v2026.04), `fit_config_check_sig()` hashed the nodes named by the signature's own
unsigned `hashed-nodes` property. `regress/clone_images.py` builds upstream's "clone" input from
`p2-signed.fit` with no key, and `regress/check_cve_2026_46728.sh` (run by the `cve-2026-46728` CI
job) builds the real-crypto target at `fix^` (`pins/cve-2026-46728-pre.txt`), at `fix`
(`pins/cve-2026-46728-fix.txt`), and at `pin.txt`, asserting via `confirm.sh` that the oracle fires
at `fix^` and `fit_config_verify()` rejects the input at `fix` and on v2026.07:

```bash
fuzz/uboot-fit/regress/check_cve_2026_46728.sh                                 # builds pin, fix^, fix
fuzz/uboot-fit/regress/check_cve_2026_46728.sh --out fuzz/uboot-fit/build --no-build
```

The generated input lives in `build/regress-cve-2026-46728/` and is not committed. P2's boot loader
uses the same unpatched v2026.07 pin and is not affected:
[`regressions/CVE-2026-46728-p2-status.md`](regressions/CVE-2026-46728-p2-status.md).

## Upstream

`fit_fuzz.c` is kept separate from the local CI/confirm harnesses (`fit_fuzz_ci.c`) and the opt-in
crypto stub (`crypto-stub.patch`) so it can be proposed to U-Boot `test/fuzz/`. See
[`UPSTREAM.md`](UPSTREAM.md) for the submission checklist (dropping P2-specific seeds, omitting the
crypto stub, `checkpatch.pl`, `Signed-off-by`, `make sandbox` with `CONFIG_FUZZ`, patman / mailing
list workflow, and framing the oracle).

## Notes

- **ASan on sandbox inputs:** U-Boot sandbox's `malloc()` uses U-Boot's own heap, which ASan cannot
  see into, so `fit_fuzz.c` copies each input into an aligned static buffer (`FIT_FUZZ_MAX_LEN`,
  64 KiB) and poisons the trailing bytes. A read past the end of the input is reported even when it
  stays inside the buffer.
- **Short inputs:** inputs smaller than one `struct fdt_header` (40 bytes) are skipped because
  `fdt_check_header()` reads a full header before checking the size.
- **`--out` safety:** `build.sh` deletes and recreates `<out>/src` and `<out>/sandbox` (`stub-*`
  with `--crypto-stub`), and `ci-replay.sh` recreates `<out>/replay`, `<out>/signed`,
  `<out>/signed-images`, and `<out>/regress`; both refuse an `--out` directory that is not new,
  empty, or marked with `.uboot-fit-build`.
- **Older releases:** trees before roughly 2022 lack `test/fuzz/` and have a single-argument
  `fit_check_format()`; their pin specifies a glue `patch:` and `config:` (`pins/v2021.01.txt`).
- **Pin provenance:** `pin.txt` matches `cc/uboot/pin.txt` in `uas-sec-p2-verified-boot` (version,
  URL, SHA-256, mirrors, commit, and `SOURCE_DATE_EPOCH`).
- **Candidates vs. findings:** every crash or oracle hit is a candidate until minimized, confirmed
  on real crypto with `confirm.sh`, root-caused in source, and cleared through the dedup gate.
