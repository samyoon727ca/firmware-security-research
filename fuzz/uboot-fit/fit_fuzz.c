// SPDX-License-Identifier: GPL-2.0+
/*
 * FIT format-check and signature-check fuzz target for the U-Boot sandbox.
 *
 * fit_check_format() is the first thing U-Boot runs on a FIT it has loaded,
 * before any signature is checked, so every byte it reads is attacker-chosen.
 * This target hands it one fuzzer input per call; when the format check
 * passes, it runs fit_config_verify() on the default configuration against a
 * control devicetree holding a required = "conf" key (P2's setup), which
 * reaches the config lookup, hashed-nodes, region building and the RSA check.
 *
 * When that verifies, a semantic oracle checks that verified equals booted:
 * the kernel, fdt and ramdisk bootm would load, looked up by bootm's own
 * fit_image_load() calls, must each hash to the payload the dev key signed.
 * If any does not, the target prints "UBOOT_FIT_ORACLE: verified!=booted" and
 * aborts, so libFuzzer keeps the input as a crash (the CVE-2021-27097 /
 * CVE-2021-27138 / CVE-2026-46728 class, which no sanitizer sees).
 *
 * It uses U-Boot's own fuzz mechanism (CONFIG_FUZZ, FUZZ_TEST) so it can be
 * sent upstream as is. fuzz/uboot-fit/build.sh copies it into test/fuzz/ of
 * the pinned tree at build time; it is not built from this directory.
 *
 * Run: UBOOT_SB_FUZZ_TEST=fuzz_fit_check_format ./u-boot [libFuzzer args]
 * from a directory holding the control devicetree, FIT_FUZZ_CONTROL_DTB, and
 * the signed image digests: FIT_FUZZ_KERNEL_SHA256, FIT_FUZZ_FDT_SHA256 and
 * FIT_FUZZ_RAMDISK_SHA256.
 */

#include <bootstage.h>
#include <hexdump.h>
#include <image.h>
#include <mapmem.h>
#include <os.h>
#include <asm/global_data.h>
#include <stdio.h>
#include <linux/libfdt.h>
#include <linux/string.h>
#include <linux/types.h>
#include <test/fuzz.h>
#include <u-boot/sha256.h>

DECLARE_GLOBAL_DATA_PTR;

/* Inputs above this size are skipped; a real FIT header plus tree fits. */
#define FIT_FUZZ_MAX_LEN	(64 * 1024)

/*
 * Control devicetree with the dev public key, read from the working
 * directory (fuzz/uboot-fit/replay/control-dev.dtb, which ci-replay.sh copies
 * there). The sandbox's own control DTB has no /signature node, against which
 * fit_config_verify() accepts any FIT, so the target refuses to run without it.
 */
#define FIT_FUZZ_CONTROL_DTB	"control-dev.dtb"

/*
 * SHA-256 digests, in hex, of the kernel, fdt and ramdisk payloads the dev key
 * signed, read from the working directory (fuzz/uboot-fit/replay/
 * p2-signed.{kernel,fdt,ramdisk}.sha256, which make_seed.sh writes with the
 * seed and ci-replay.sh copies there). Only the dev key in
 * FIT_FUZZ_CONTROL_DTB can make a FIT verify, and it signed these payloads
 * only, so any other bytes bootm would load are a bypass.
 */
#define FIT_FUZZ_KERNEL_SHA256	"p2-signed.kernel.sha256"
#define FIT_FUZZ_FDT_SHA256	"p2-signed.fdt.sha256"
#define FIT_FUZZ_RAMDISK_SHA256	"p2-signed.ramdisk.sha256"

enum fit_fuzz_img_id {
	FIT_FUZZ_IMG_KERNEL,
	FIT_FUZZ_IMG_FDT,
	FIT_FUZZ_IMG_RAMDISK,
	FIT_FUZZ_IMG_COUNT,
};

struct fit_fuzz_img {
	const char *name;
	const char *digest_file;
	int type;
	int bootstage_id;
};

static const struct fit_fuzz_img fit_fuzz_imgs[FIT_FUZZ_IMG_COUNT] = {
	[FIT_FUZZ_IMG_KERNEL] = {
		.name = "kernel",
		.digest_file = FIT_FUZZ_KERNEL_SHA256,
		.type = IH_TYPE_KERNEL,
		.bootstage_id = BOOTSTAGE_ID_FIT_KERNEL_START,
	},
	[FIT_FUZZ_IMG_FDT] = {
		.name = "fdt",
		.digest_file = FIT_FUZZ_FDT_SHA256,
		.type = IH_TYPE_FLATDT,
		.bootstage_id = BOOTSTAGE_ID_FIT_FDT_START,
	},
	[FIT_FUZZ_IMG_RAMDISK] = {
		.name = "ramdisk",
		.digest_file = FIT_FUZZ_RAMDISK_SHA256,
		.type = IH_TYPE_RAMDISK,
		.bootstage_id = BOOTSTAGE_ID_FIT_RD_START,
	},
};

struct fit_fuzz_digests {
	u8 sha256[FIT_FUZZ_IMG_COUNT][SHA256_SUM_LEN];
};

/*
 * The sandbox's malloc() is U-Boot's own heap, which AddressSanitizer cannot
 * see into, so the input goes into a static buffer instead. The bytes after
 * the input are poisoned for each call: a read past the end of the input is
 * reported even when it stays inside the buffer.
 */
static u8 fit_fuzz_buf[FIT_FUZZ_MAX_LEN] __aligned(8);

#ifdef CONFIG_ASAN
void __asan_poison_memory_region(void const volatile *addr, size_t size);
void __asan_unpoison_memory_region(void const volatile *addr, size_t size);
#else
static inline void __asan_poison_memory_region(void const volatile *addr,
					       size_t size) {}
static inline void __asan_unpoison_memory_region(void const volatile *addr,
						 size_t size) {}
#endif

/* Copy one input into the buffer; false if its size is out of range. */
static bool fit_fuzz_load(const uint8_t *data, size_t size)
{
	/*
	 * fdt_check_header() reads a whole header before it looks at the
	 * size, as every caller has at least that much memory behind the
	 * pointer. Shorter inputs would only report that harness artefact.
	 */
	if (size < sizeof(struct fdt_header) || size > sizeof(fit_fuzz_buf))
		return false;

	__asan_unpoison_memory_region(fit_fuzz_buf, sizeof(fit_fuzz_buf));
	memcpy(fit_fuzz_buf, data, size);
	__asan_poison_memory_region(fit_fuzz_buf + size,
				    sizeof(fit_fuzz_buf) - size);
	return true;
}

/*
 * Abort because @name, one of the run files, is missing from the working
 * directory or not valid, and say where it comes from: a campaign started
 * from any directory but the run directory stops here.
 */
static void __attribute__((noreturn)) fit_fuzz_no_file(const char *name)
{
	printf("fit_fuzz: no valid %s in the working directory; copy fuzz/uboot-fit/replay/%s there (ci-replay.sh does, into build/sandbox/)\n",
	       name, name);
	os_abort();
}

/* The control DTB, read once; aborts if it holds no key to check against. */
static const void *fit_fuzz_control_fdt(void)
{
	static void *blob;
	int size, keys;

	if (blob)
		return blob;
	if (os_read_file(FIT_FUZZ_CONTROL_DTB, &blob, &size) ||
	    fdt_check_full(blob, size))
		fit_fuzz_no_file(FIT_FUZZ_CONTROL_DTB);
	keys = fdt_subnode_offset(blob, 0, FIT_SIG_NODENAME);
	if (keys < 0 || fdt_first_subnode(blob, keys) < 0) {
		printf("fit_fuzz: %s has no /%s key\n", FIT_FUZZ_CONTROL_DTB,
		       FIT_SIG_NODENAME);
		os_abort();
	}

	return blob;
}

/*
 * fit_config_verify() on the default configuration, with the dev control DTB
 * as gd->fdt_blob, the key blob U-Boot's boot path verifies against. The
 * sandbox's own blob is put back afterwards. Returns 0 if it verifies, else
 * the error.
 */
static int fit_fuzz_config_verify(const void *fit)
{
	const void *saved = gd->fdt_blob;
	int conf, ret;

	gd->fdt_blob = fit_fuzz_control_fdt();
	conf = fit_conf_get_node(fit, NULL);
	ret = conf < 0 ? conf : fit_config_verify(fit, conf);
	gd->fdt_blob = saved;

	return ret;
}

static void fit_fuzz_read_digest(const char *file, u8 out[SHA256_SUM_LEN])
{
	char *hex;
	int size;

	if (os_read_file(file, (void **)&hex, &size) ||
	    size < 2 * SHA256_SUM_LEN || size > 2 * SHA256_SUM_LEN + 1 ||
	    (size > 2 * SHA256_SUM_LEN && hex[2 * SHA256_SUM_LEN] != '\n') ||
	    hex2bin(out, hex, SHA256_SUM_LEN))
		fit_fuzz_no_file(file);
	os_free(hex);
}

/* The signed image digests, read once; aborts if any file is not valid. */
static const struct fit_fuzz_digests *fit_fuzz_signed_digests(void)
{
	static struct fit_fuzz_digests digests;
	static bool loaded;
	int i;

	if (loaded)
		return &digests;
	for (i = 0; i < FIT_FUZZ_IMG_COUNT; i++)
		fit_fuzz_read_digest(fit_fuzz_imgs[i].digest_file,
				     digests.sha256[i]);
	loaded = true;

	return &digests;
}

/* Verified FITs whose image bootm would not load: refused, not a bypass. */
static unsigned long fit_fuzz_not_booted;

/*
 * The verified-equals-booted oracle. Call it only once fit_config_verify()
 * has accepted the default configuration of @fit. It looks up the kernel, fdt
 * and ramdisk as bootm does for "bootm <addr>" (boot_get_kernel() in
 * boot/bootm.c, boot_get_fdt() / boot_get_fdt_fit() in boot/image-fdt.c and
 * boot/image-fit.c, and boot_get_ramdisk() in boot/image-board.c): the same
 * fit_image_load() calls on the same buffer, starting from the default
 * configuration and propagating the chosen configuration name to the fdt and
 * ramdisk lookups, with IH_ARCH_DEFAULT, IH_TYPE_{KERNEL,FLATDT,RAMDISK},
 * images.verify on (as bootm_start() leaves it unless the "verify" variable
 * says no) and the dev control DTB as the key blob, so fit_image_load() runs
 * its own config and image hash checks first. All three calls pass
 * FIT_LOAD_IGNORED so the sandbox fuzzer never copies to an attacker-chosen
 * load address (which would overwrite sandbox RAM or abort in phys_to_virt)
 * and never leaks U-Boot's unfreed aligned_alloc() buffer on non-8-byte-
 * aligned sandbox map tags for IH_TYPE_FLATDT; every lookup, signature, hash,
 * arch, type and OS check runs identically. If any returned payload does not
 * hash to @want, bootm would load unsigned bytes: the process aborts with the
 * marker line, and libFuzzer saves the input.
 *
 * If fit_image_load() fails, bootm refuses the image and boots nothing, so
 * that is not a bypass: it is counted, and the input passes. Returns 0 if all
 * three images matched, else the fit_image_load() error.
 *
 * The sandbox gives a pointer outside its RAM a sandbox address by allocating
 * a map tag the first time it sees that pointer, and keeps it: once for the
 * buffer, and once per image data offset in it, never once per input.
 */
static int fit_fuzz_oracle(const void *fit, const struct fit_fuzz_digests *want)
{
	/* A zeroed copy of bootm's global "images", as bootm_start() makes it. */
	struct bootm_headers hdrs = { .verify = 1 };
	const void *saved = gd->fdt_blob;
	const char *conf = NULL;
	ulong addr = map_to_sysmem(fit);
	int i;

	for (i = 0; i < FIT_FUZZ_IMG_COUNT; i++) {
		const struct fit_fuzz_img *img = &fit_fuzz_imgs[i];
		u8 got[SHA256_SUM_LEN];
		ulong data, len;
		const void *buf;
		int ret;

		gd->fdt_blob = fit_fuzz_control_fdt();
		ret = fit_image_load(&hdrs, addr, NULL, &conf,
				     IH_ARCH_DEFAULT, img->type,
				     img->bootstage_id, FIT_LOAD_IGNORED,
				     &data, &len);
		gd->fdt_blob = saved;
		if (ret < 0) {
			printf("fit_fuzz: oracle: verified, but bootm would not load the %s (%d); not a bypass, %lu so far\n",
			       img->name, ret, ++fit_fuzz_not_booted);
			return ret;
		}

		buf = map_sysmem(data, len);
		sha256_csum_wd(buf, len, got, CHUNKSZ_SHA256);
		unmap_sysmem(buf);
		if (memcmp(got, want->sha256[i], sizeof(got))) {
			/*
			 * Marker on a line of its own: the checks above can
			 * leave one open.
			 */
			printf("\nfit_fuzz: oracle: %s digest mismatch\nUBOOT_FIT_ORACLE: verified!=booted\n",
			       img->name);
			os_abort();
		}
	}

	return 0;
}

static int fuzz_fit_check_format(const uint8_t *data, size_t size)
{
	/* Read at the first call (libFuzzer's empty input), not at a first hit. */
	const struct fit_fuzz_digests *want = fit_fuzz_signed_digests();

	/* The real size, so FIT_FULL_CHECK bounds the tree by the input. */
	if (fit_fuzz_load(data, size) && !fit_check_format(fit_fuzz_buf, size) &&
	    !fit_fuzz_config_verify(fit_fuzz_buf))
		fit_fuzz_oracle(fit_fuzz_buf, want);

	return 0;
}
FUZZ_TEST(fuzz_fit_check_format, 0);
