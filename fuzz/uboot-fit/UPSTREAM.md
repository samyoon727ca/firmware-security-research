# Upstream Submission Checklist — U-Boot `test/fuzz/`

Checklist for proposing the FIT parser fuzz target ([`fit_fuzz.c`](fit_fuzz.c)) to upstream U-Boot
under `test/fuzz/`. Read [`README.md`](README.md) first for how the local harness is structured, and
keep [Results stay local](README.md#results-stay-local) in force throughout: never mention or attach
any unpatched crash or oracle hit on a current release in a commit message, cover letter, or mailing
list thread.

## 1. Scope of the upstream patch

Include **only** what belongs in U-Boot's tree:

- `test/fuzz/fit_fuzz.c` — adapted from [`fit_fuzz.c`](fit_fuzz.c) (`// SPDX-License-Identifier: GPL-2.0+`,
  registering `FUZZ_TEST(fuzz_fit_check_format, 0);`).
- `test/fuzz/Makefile` — add `obj-$(CONFIG_FIT) += fit_fuzz.o` (or `obj-$(CONFIG_FIT_SIGNATURE) += fit_fuzz.o`
  if the verified-config + oracle step stays unconditional).

Keep **out** of the upstream patch:

- **The crypto stub (`crypto-stub.patch`, `stub.sh`, `-DFUZZ_CRYPTO_STUB`):** never include
  [`crypto-stub.patch`](crypto-stub.patch) or any RSA bypass in `lib/rsa/rsa-verify.c`. Stubbing
  signature verification is strictly a local throughput optimization; shipping a compile-time RSA
  bypass in U-Boot's verifier is a footgun and does not belong upstream. Upstream `test/fuzz/` runs
  against real RSA verification.
- **P2-specific seeds and naming:** drop `seeds/cc.its`, `replay/p2-signed.fit`,
  `replay/control-dev.dtb`, `replay/p2-signed.{kernel,fdt,ramdisk}.sha256`,
  `replay/p2-signed.regions.sha256`, and all P2 / `fuzz/uboot-fit/` / SR-005.1 references in
  comments, error messages, and `#define`s (for example
  `FIT_FUZZ_KERNEL_SHA256 "p2-signed.kernel.sha256"` and the `fuzz/uboot-fit/replay/` hint
  in `fit_fuzz.c`). Replace them with generic names and, if upstream wants a seed/key fixture, build
  it with U-Boot's own `mkimage` / `test/py` verified-boot conventions rather than committing
  external project fixtures.
- **Local CI/confirm harnesses and scripts:** keep [`fit_fuzz_ci.c`](fit_fuzz_ci.c), `build.sh`,
  `ci-replay.sh`, `bench.sh`, `confirm.sh`, `make_seed.sh`, `selftest.sh`, `pin.txt`, `pins/`,
  `regress/`, and `regressions/` out of the upstream patch. (`build.sh` compiles `fit_fuzz_ci.o`
  which `#include`s `fit_fuzz.c`; upstream compiles `fit_fuzz.o` directly.)

## 2. What to say about the oracle

Explain the verified-equals-booted oracle plainly in the commit message and cover letter so
reviewers see why it is there and how it avoids false positives:

- **Why it exists:** ASan catches memory corruption in `fit_check_format()` and `fdt_*`, not
  signature-verification bypasses where `fit_config_verify()` succeeds on the default configuration
  yet `bootm`'s `fit_image_load()` loads unsigned kernel, fdt, or ramdisk bytes. Cite only
  already-public CVEs as motivation — **CVE-2021-27097**, **CVE-2021-27138**, and
  **CVE-2026-46728** — never any unreported local crash.
- **How it works:** only after `fit_check_format()` and `fit_config_verify()` both pass on the
  default configuration against a control DTB holding a `required = "conf"` test key, the target
  calls `fit_image_load()` for the kernel, fdt, and ramdisk (`IH_ARCH_DEFAULT`,
  `IH_TYPE_{KERNEL,FLATDT,RAMDISK}`, `FIT_LOAD_IGNORED`, `hdrs.verify = 1`, propagating the chosen
  configuration name from the kernel lookup to fdt and ramdisk), hashes each returned payload with
  SHA-256, and aborts (`os_abort()`) with `UBOOT_FIT_ORACLE: verified!=booted` if any digest does
  not match the payload signed by that test key.
- **Why verified-but-not-booted is not a bypass:** if `fit_image_load()` returns `< 0` (for
  instance, a tampered payload rejected by `fit_image_verify()` or wrong image type), `bootm` boots
  nothing, so the target counts it and returns `0` without aborting.
- **Series split / fixture question for reviewers:** ask in the cover letter whether maintainers
  prefer (a) a two-patch series — Patch 1 adding `fit_check_format()` alone (self-contained, no
  external DTB or digest file needed) and Patch 2 adding `fit_config_verify()` plus the oracle —
  and (b) whether the test control DTB and expected kernel digest should be read from the working
  directory or generated via U-Boot's `test/py` vboot infrastructure so OSS-Fuzz and CI runners can
  supply them uniformly.
- **ASan detail worth noting:** mention why `fit_fuzz.c` copies inputs into an aligned static
  buffer and calls `__asan_poison_memory_region()` on the tail (sandbox `malloc()` uses U-Boot's
  own heap, which ASan cannot instrument) and skips inputs shorter than `sizeof(struct fdt_header)`.

## 3. Build, style, and DCO checks in a U-Boot git tree

Run these inside a clean upstream U-Boot git checkout — rebase new features onto `next` when that
branch is open and onto `main` otherwise (see the
[U-Boot patch submission rules](https://docs.u-boot.org/en/latest/develop/sending_patches.html#general-patch-submission-rules))
— with your patch applied:

1. **Build `sandbox` with `CONFIG_FUZZ` (clang):**

   Write the Kconfig fragment to a regular file (not a process-substitution pipe, because U-Boot's
   `scripts/kconfig/merge_config.sh` reads the fragment file twice), merge it, run `olddefconfig`,
   and verify `CONFIG_FUZZ=y` survived before building:

   ```bash
   make O=build-fuzz CC=clang sandbox_defconfig
   cat <<'EOF' > build-fuzz/fuzz.config
   CONFIG_FUZZ=y
   CONFIG_ASAN=y
   CONFIG_DM_FUZZING_ENGINE=y
   CONFIG_FUZZING_ENGINE_SANDBOX=y
   CONFIG_FIT=y
   CONFIG_FIT_SIGNATURE=y
   CONFIG_FIT_FULL_CHECK=y
   # CONFIG_SANDBOX_SDL is not set
   # CONFIG_VIDEO_SANDBOX_SDL is not set
   # CONFIG_EFI_CAPSULE_AUTHENTICATE is not set
   EOF
   ./scripts/kconfig/merge_config.sh -m -O build-fuzz build-fuzz/.config build-fuzz/fuzz.config
   make O=build-fuzz CC=clang olddefconfig
   grep -qx 'CONFIG_FUZZ=y' build-fuzz/.config
   grep -qx 'CONFIG_ASAN=y' build-fuzz/.config
   grep -qx 'CONFIG_FIT_SIGNATURE=y' build-fuzz/.config
   grep -qx 'CONFIG_FIT_FULL_CHECK=y' build-fuzz/.config
   make O=build-fuzz CC=clang -j"$(nproc)"
   ```

   Verify `fuzz_fit_check_format`, `LLVMFuzzerTestOneInput`, and `__asan_init` are present with
   `nm build-fuzz/u-boot`, then smoke-replay from `build-fuzz/` (where the sandbox finds
   `arch/sandbox/dts/test.dtb`):

   - **Self-contained format-only check** (Patch 1 if split, exercising only `fit_check_format()`):
     needs no external control DTB or digest file — a directory of generic FIT seeds suffices:

     ```bash
     (
       cd build-fuzz || exit 1
       UBOOT_SB_FUZZ_TEST=fuzz_fit_check_format ./u-boot -runs=0 /path/to/generic-seeds
     )
     ```

   - **Full verification + oracle check** (with `fit_config_verify()` and `fit_fuzz_oracle()`):
     the runtime fixtures are loaded at different points in `fuzz_fit_check_format()`
     (`fit_fuzz.c:300-311`), unless wired into U-Boot's `test/py` vboot fixture generator:
     1. **Expected image SHA-256 digests** (64-hex-character files for the test kernel, fdt, and
        ramdisk payloads signed by the test key): read immediately on the first call
        (`fit_fuzz_signed_digests()`, triggered by libFuzzer's initial empty input), so any missing
        or malformed digest file aborts on startup.
     2. **Test control DTB** (containing a `/signature` public key with `required = "conf"`): read
        lazily inside `fit_fuzz_config_verify()` (`fit_fuzz_control_fdt()`), **only after** an
        input passes both the size bounds (`fit_fuzz_load()`) and `fit_check_format()`. A corpus
        containing only malformed or out-of-range inputs therefore never loads the control DTB and
        can finish with exit 0 even when the DTB is missing.

     Because a quiet `-runs=0` exit 0 alone does not prove any seed reached verification or the
     oracle, stage both matching fixture files in `build-fuzz/` under the generic names chosen by
     your upstream patch, include at least one **known-good generic signed FIT** in
     `/path/to/generic-seeds` (pre-checked with
     `build-fuzz/tools/fit_check_sign -f /path/to/generic-seeds/<signed>.fit -k build-fuzz/<control.dtb>`),
     run the smoke replay from `build-fuzz/`, and inspect the output for positive evidence:

     ```bash
     (
       cd build-fuzz || exit 1
       UBOOT_SB_FUZZ_TEST=fuzz_fit_check_format \
         ASAN_OPTIONS=abort_on_error=1:detect_leaks=0 \
         ./u-boot -runs=0 -detect_leaks=0 /path/to/generic-seeds
     )
     ```

     Require the replay output to show all of:
     - libFuzzer loaded every seed (`INFO: seed corpus: files: <N>`) and completed
       (`Done <runs> runs`);
     - `fit_config_verify()` verified the signed seed against the staged key
       (`<algo>:<key>+ OK`, not `error!` or `unavailable`);
     - `fit_fuzz_oracle()`'s `fit_image_load()` loaded the expected kernel subimage
       (`Trying '<kernel>' kernel subimage` and hash `OK`), with no
       `fit_fuzz: oracle: verified, but bootm would not load the kernel` line and no
       `UBOOT_FIT_ORACLE: verified!=booted` abort.

     To confirm the oracle check is live on that same signed seed, temporarily change one hex digit
     (to another `0-9a-f` character) in the staged digest file and verify the same `-runs=0`
     command (with `-artifact_prefix="$(mktemp -d)/"` so any test crash artefact stays out of the
     tree) aborts with `UBOOT_FIT_ORACLE: verified!=booted`, then restore the real digest and
     confirm exit 0 again.

2. **Build default `sandbox` (without `CONFIG_FUZZ`):** confirm `make O=build-sandbox sandbox_defconfig && make O=build-sandbox -j"$(nproc)"`
   still builds cleanly with no warnings, and test with `# CONFIG_FIT_SIGNATURE is not set` if
   `fit_fuzz.c` is compiled under `CONFIG_FIT` rather than `CONFIG_FIT_SIGNATURE`.

3. **Add `Signed-off-by` (Developer Certificate of Origin):** commit with `git commit -s` so every
   patch carries a `Signed-off-by: Name <email>` trailer as required by
   `doc/develop/sending_patches.rst`. Use U-Boot's subject prefix convention, e.g.
   `test: fuzz: add FIT format and verification oracle target`.

4. **Generate patches and run `scripts/checkpatch.pl`:** create a fresh temporary directory with
   `mktemp -d` for each generated series — never delete an existing `patches/` directory and never
   overwrite a previously populated directory where stale `.patch` files can remain alongside a
   regenerated series:

   ```bash
   PATCH_DIR=$(mktemp -d)
   git format-patch -o "$PATCH_DIR" -1    # or HEAD~2..HEAD for a two-patch series
   ls -1 "$PATCH_DIR"/*.patch
   ./scripts/checkpatch.pl --strict --u-boot "$PATCH_DIR"/*.patch
   ```

   Fix all errors and warnings (SPDX header, tab indentation, line length, comment formatting, no
   trailing whitespace). Whenever you amend a commit or change the series length, create a new
   `PATCH_DIR=$(mktemp -d)` instead of reusing the previous directory.

## 4. Mailing list and `patman` workflow

U-Boot reviews patches on the mailing list **`u-boot@lists.u-boot-project.org`** (plain-text inline
patches sent via `patman` or `git send-email`; no HTML mail and no GitHub pull requests; see
`doc/develop/sending_patches.rst`). The current
[U-Boot patch submission rules](https://docs.u-boot.org/en/latest/develop/sending_patches.html#general-patch-submission-rules)
name this address; older trees and guides give `u-boot@lists.denx.de`, so take the address from
that page (and the `get_maintainer.pl` output below) before sending.

1. **Identify custodians and CCs** using the fresh `"$PATCH_DIR"` generated in Section 3:

   ```bash
   ./scripts/get_maintainer.pl "$PATCH_DIR"/*.patch
   ```

   Expect the general list (`u-boot@lists.u-boot-project.org`) plus the FIT / `test/fuzz`
   maintainers.

2. **Install standalone `patman` (prerequisite):** current upstream U-Boot documents `patman` as
   the external **`patch-manager`** Python package rather than an in-tree script. Install it into a
   virtual environment so `patman` is on `PATH`, check the installed version with
   `python -m pip show patch-manager`, and verify the executable and its send options with
   `patman send --help`:

   ```bash
   python3 -m venv .venv-patman && . .venv-patman/bin/activate
   python -m pip install patch-manager
   python -m pip show patch-manager
   patman send --help
   ```

3. **Prepare commits with `patman` tags** (see `doc/develop/sending_patches.rst` and the
   `patch-manager` docs):
   - `Series-to: u-boot@lists.u-boot-project.org` (or `Series-to: u-boot` if you configure that
     alias to `u-boot@lists.u-boot-project.org` in `~/.patman` / git config)
   - `Series-cc: <maintainers from get_maintainer.pl>`
   - `Cover-letter:` (for a multi-patch series, summarizing the target and the oracle design)
   - `Series-version:` and `Series-changes:` when sending v2+ after review.

4. **Dry-run first with standalone `patman`** (runs `checkpatch.pl`, resolves recipients via
   `get_maintainer.pl`, and prints the generated patches and recipient list without mailing
   anything):

   ```bash
   SERIES_COUNT=1    # set to 2 for a two-patch series (or N for an N-patch series)
   patman send -n -c "$SERIES_COUNT"
   ```

5. **Send when ready** (requires `[sendemail]` configured in `~/.gitconfig`): repeat the exact
   reviewed dry-run command with only `-n` removed — keep the same `SERIES_COUNT` and never
   reset `-c` to `1`:

   ```bash
   patman send -c "$SERIES_COUNT"
   ```

   Without `patman`, create a fresh temporary directory with `mktemp -d` for each series you plan to
   send (never reuse an older patch directory), build the list of all numbered commit patches once
   (excluding only the cover letter), pass that complete list to both `checkpatch.pl` and
   `get_maintainer.pl`, review the exact file list (including the reviewed cover letter when
   generated), and dry-run `git send-email` on those exact files:

   ```bash
   SEND_DIR=$(mktemp -d)
   # Single patch:
   git format-patch -o "$SEND_DIR" -1
   # Or multi-patch series with cover letter (edit "$SEND_DIR/0000-cover-letter.patch" before sending):
   # git format-patch --cover-letter -o "$SEND_DIR" HEAD~2..HEAD
   COMMIT_PATCHES=()
   SEND_PATCHES=()
   for p in "$SEND_DIR"/*.patch; do
     SEND_PATCHES+=("$p")
     [[ ${p##*/} =~ ^(v[0-9]+-)?0000-cover-letter\.patch$ ]] || COMMIT_PATCHES+=("$p")
   done
   ./scripts/checkpatch.pl --strict --u-boot "${COMMIT_PATCHES[@]}"
   ./scripts/get_maintainer.pl "${COMMIT_PATCHES[@]}"
   printf '%s\n' "${SEND_PATCHES[@]}"
   git send-email --dry-run --to=u-boot@lists.u-boot-project.org --cc=... "${SEND_PATCHES[@]}"
   ```

   Confirm the dry-run recipient list and exact patch files (including the reviewed cover letter, if
   generated), then repeat that `git send-email` command without `--dry-run` using the same
   `"${SEND_PATCHES[@]}"` list. If you edit any commit or change the series length, create a fresh
   `SEND_DIR=$(mktemp -d)` and rebuild `COMMIT_PATCHES` and `SEND_PATCHES` rather than reusing the
   previous directory.

6. **Track review:** watch the series on Patchwork (`https://patchwork.ozlabs.org/project/uboot/`),
   address review feedback in v2+ with `Series-changes:`, and preserve received `Reviewed-by:` /
   `Tested-by:` tags.

## 5. Final pre-send checklist

- [ ] P2-specific seeds (`seeds/cc.its`, `replay/p2-signed.*`, `control-dev.dtb`) and P2/SR-005.1 comments and local path hints removed from the upstream patch.
- [ ] Crypto stub (`crypto-stub.patch`, `stub.sh`, `FUZZ_CRYPTO_STUB`) and local CI harnesses (`fit_fuzz_ci.c`) kept completely out of the upstream patch.
- [ ] Commit message / cover letter explains the verified-equals-booted oracle, cites only public CVEs (CVE-2021-27097, CVE-2021-27138, CVE-2026-46728), and clarifies that verified-but-not-booted is not a bypass.
- [ ] `make sandbox` with `CONFIG_FUZZ=y` (clang, merged from a regular config fragment file with `CONFIG_FUZZ=y` verified after `olddefconfig`) builds cleanly and replays generic seeds; for the full verification + oracle target, replay output confirms a known-good generic signed seed verified against the staged control DTB key and loaded its expected kernel (and a flipped digest triggers `UBOOT_FIT_ORACLE: verified!=booted`); default `sandbox_defconfig` also builds cleanly.
- [ ] Every commit carries a valid `Signed-off-by:` trailer (`git commit -s`).
- [ ] `scripts/checkpatch.pl --strict --u-boot` on all numbered commit patches in a fresh `mktemp -d` directory reports 0 errors and 0 warnings.
- [ ] `get_maintainer.pl` on all numbered commit patches and standalone `patman send -n` dry-run (or `git send-email --dry-run` on the exact generated files — including the reviewed cover letter if present — in a fresh `mktemp -d` directory) reviewed; mailing list target is `u-boot@lists.u-boot-project.org`.
- [ ] No unpatched v2026.07 crash, stack trace, or embargoed detail appears anywhere in the patches or cover letter (see [`../../docs/disclosure-policy.md`](../../docs/disclosure-policy.md)).
