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
  `replay/control-dev.dtb`, `replay/p2-signed.kernel.sha256`, `replay/p2-signed.regions.sha256`, and
  all P2 / `fuzz/uboot-fit/` / SR-005.1 references in comments, error messages, and `#define`s (for
  example `FIT_FUZZ_KERNEL_SHA256 "p2-signed.kernel.sha256"` and the `fuzz/uboot-fit/replay/` hint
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
  yet `bootm`'s `fit_image_load()` loads unsigned kernel bytes. Cite only already-public CVEs as
  motivation — **CVE-2021-27097**, **CVE-2021-27138**, and **CVE-2026-46728** — never any
  unreported local crash.
- **How it works:** only after `fit_check_format()` and `fit_config_verify()` both pass on the
  default configuration against a control DTB holding a `required = "conf"` test key, the target
  calls `fit_image_load()` with the same arguments `boot_get_kernel()` uses (`IH_ARCH_DEFAULT`,
  `IH_TYPE_KERNEL`, `FIT_LOAD_IGNORED`, `hdrs.verify = 1`), hashes the returned `os_data`/`os_len`
  with SHA-256, and aborts (`os_abort()`) with `UBOOT_FIT_ORACLE: verified!=booted` if the digest
  does not match the single test kernel signed by that test key.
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

Run these inside a clean upstream U-Boot git checkout (rebased onto `master` or `next` per U-Boot
custodian guidance) with your patch applied:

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
     cd build-fuzz
     UBOOT_SB_FUZZ_TEST=fuzz_fit_check_format ./u-boot -runs=0 /path/to/generic-seeds
     ```

   - **Full verification + oracle check** (with `fit_config_verify()` and `fit_fuzz_oracle()`):
     aborts on startup unless the working directory (`build-fuzz/`) also holds the two matching
     runtime fixture files under the generic names chosen by your upstream patch (unless wired into
     U-Boot's `test/py` vboot fixture generator):
     1. a test control DTB containing a `/signature` public key with `required = "conf"`;
     2. the 64-hex-character SHA-256 digest file of the single test kernel payload signed by that
        key.

     Stage both matching fixture files in `build-fuzz/` (alongside generic signed/unsigned FIT seeds
     in `/path/to/generic-seeds`) before running the same `-runs=0` smoke command above.

2. **Build default `sandbox` (without `CONFIG_FUZZ`):** confirm `make O=build-sandbox sandbox_defconfig && make O=build-sandbox -j"$(nproc)"`
   still builds cleanly with no warnings, and test with `# CONFIG_FIT_SIGNATURE is not set` if
   `fit_fuzz.c` is compiled under `CONFIG_FIT` rather than `CONFIG_FIT_SIGNATURE`.

3. **Add `Signed-off-by` (Developer Certificate of Origin):** commit with `git commit -s` so every
   patch carries a `Signed-off-by: Name <email>` trailer as required by
   `doc/develop/sending_patches.rst`. Use U-Boot's subject prefix convention, e.g.
   `test: fuzz: add FIT format and verification oracle target`.

4. **Generate patches and run `scripts/checkpatch.pl`:** write the patch files into a clean
   `patches/` directory so the same directory feeds both `checkpatch.pl` here and
   `get_maintainer.pl` (and optionally `git send-email`) below:

   ```bash
   rm -rf patches
   git format-patch -o patches/ -1    # or HEAD~2..HEAD for a two-patch series
   ./scripts/checkpatch.pl --strict --u-boot patches/*.patch
   ```

   Fix all errors and warnings (SPDX header, tab indentation, line length, comment formatting, no
   trailing whitespace).

## 4. Mailing list and `patman` workflow

U-Boot reviews patches on the mailing list **`u-boot@lists.u-boot-project.org`** (plain-text inline
patches sent via `patman` or `git send-email`; no HTML mail and no GitHub pull requests; see
`doc/develop/sending_patches.rst`).

1. **Identify custodians and CCs** using the `patches/` directory generated in Section 3:

   ```bash
   ./scripts/get_maintainer.pl patches/*.patch
   ```

   Expect the general list (`u-boot@lists.u-boot-project.org`) plus the FIT / `test/fuzz`
   maintainers.

2. **Install standalone `patman` (prerequisite):** current upstream U-Boot documents `patman` as
   the external **`patch-manager`** Python package rather than an in-tree script. Install it into a
   virtual environment so `patman` is on `PATH`, and check `patman send --help` for the installed
   version's flags:

   ```bash
   python3 -m venv .venv-patman && . .venv-patman/bin/activate
   pip install patch-manager
   patman --version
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
   patman send -n -c 1    # -c N for an N-patch series
   ```

5. **Send when ready** (requires `[sendemail]` configured in `~/.gitconfig`):

   ```bash
   patman send -c 1
   ```

   (Without `patman`: reuse `patches/` — regenerating with `git format-patch --cover-letter -o patches/ HEAD~2..HEAD`
   for a multi-patch series and re-running `./scripts/checkpatch.pl --strict --u-boot patches/*.patch` —
   then send via `git send-email --to=u-boot@lists.u-boot-project.org --cc=... patches/`.)

6. **Track review:** watch the series on Patchwork (`https://patchwork.ozlabs.org/project/uboot/`),
   address review feedback in v2+ with `Series-changes:`, and preserve received `Reviewed-by:` /
   `Tested-by:` tags.

## 5. Final pre-send checklist

- [ ] P2-specific seeds (`seeds/cc.its`, `replay/p2-signed.*`, `control-dev.dtb`) and P2/SR-005.1 comments and local path hints removed from the upstream patch.
- [ ] Crypto stub (`crypto-stub.patch`, `stub.sh`, `FUZZ_CRYPTO_STUB`) and local CI harnesses (`fit_fuzz_ci.c`) kept completely out of the upstream patch.
- [ ] Commit message / cover letter explains the verified-equals-booted oracle, cites only public CVEs (CVE-2021-27097, CVE-2021-27138, CVE-2026-46728), and clarifies that verified-but-not-booted is not a bypass.
- [ ] `make sandbox` with `CONFIG_FUZZ=y` (clang, merged from a regular config fragment file with `CONFIG_FUZZ=y` verified after `olddefconfig`) builds cleanly and replays generic seeds (with the matching test control DTB and expected kernel digest staged in `build-fuzz/` when running the full verification + oracle target); default `sandbox_defconfig` also builds cleanly.
- [ ] Every commit carries a valid `Signed-off-by:` trailer (`git commit -s`).
- [ ] `scripts/checkpatch.pl --strict --u-boot patches/*.patch` reports 0 errors and 0 warnings.
- [ ] `get_maintainer.pl patches/*.patch` and standalone `patman send -n` dry-run reviewed; mailing list target is `u-boot@lists.u-boot-project.org`.
- [ ] No unpatched v2026.07 crash, stack trace, or embargoed detail appears anywhere in the patches or cover letter (see [`../../docs/disclosure-policy.md`](../../docs/disclosure-policy.md)).
