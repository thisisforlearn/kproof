// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Vaibhav (kproof)
// Guest helper for the GFS2 lf_depth harness (findings3/fix-gfs2-harness.md
// Phase B; findings3/fix-gfs2-helper.md).
//
// Why this exists: the previous guest-side locate used `grep -aob f000`
// whose busybox semantics broke on CI run 48768468619 (GREP_F000_RC=2).
// This helper replaces all of that shell/grep/dd/od logic with a plain
// libc scan of the image file, compiled -static for the guest (no libc
// in the initramfs beyond the binary itself, same rule as the SELinux
// trigger ci/guest/selinux_trigger.c).
//
// Usage: gfs2_patch_leaf <image_path>
//
// On-disk constants, verified against linux/include/uapi/linux/
// gfs2_ondisk.h (the tree's <linux/gfs2_ondisk.h> is that uapi header):
//   GFS2_MAGIC          0x01161970   (line 16: #define GFS2_MAGIC)
//   GFS2_METATYPE_LF    6            (line 73: #define GFS2_METATYPE_LF)
//   GFS2_FORMAT_LF      600 (0x258)  (line 37: #define GFS2_FORMAT_LF)
// struct gfs2_meta_header (lines 82-92), all big-endian on disk:
//   __be32 mh_magic   @ +0
//   __be32 mh_type    @ +4
//   __be64 __pad0     @ +8   (8 bytes)
//   __be32 mh_format  @ +16
//   __be32 mh_jid     @ +20  (union member, 4 bytes)
//   => sizeof(struct gfs2_meta_header) == 24.
// struct gfs2_leaf (lines 339-357):
//   struct gfs2_meta_header lf_header   @ +0  (24 bytes, above)
//   __be16 lf_depth                     @ +24  == offsetof(gfs2_leaf, lf_depth)
//   __be16 lf_entries                   @ +26
//   __be32 lf_dirent_format             @ +28
//   __be64 lf_next                      @ +32
//   => lf_depth's low byte (values < 256, always true for a valid
//   pre-patch depth) is at block+25, its 00 high byte at block+24.
//   The "+24 offset" claim is therefore verified from the header
//   layout, not assumed.
//
// Algorithm:
//   Scan the image in 4096-byte blocks (the mkfs.gfs2 -b 4096 block
//   size pinned by the workflow, and Phase A's stat-size proof).
//   A candidate is a block whose meta header is header-valid
//   (magic/type/format as above) AND whose 4096 bytes contain the
//   substring "f000" (the first file Phase A created in /mnt/d, so
//   it must be a dirent name inside the leaf holding slot 0).
//   Among candidates choose the LAST (largest offset): journal
//   copies of the same leaf, written during Phase A, precede the
//   live leaf because mkfs lays the journal out before the data
//   blocks the allocator hands out (findings3/fix-gfs2-harness.md
//   SS5 leaf-locate risks). Patching a stale journal copy would
//   fail loud on both checker legs, never false-pass.
//
// Output markers (stdout; check-log.sh gfs2_common_checks greps the
// substrings 'LF_BEFORE=' and 'LF_AFTER=0009' exactly, so the
// spelling/case and the %04x lowercase-hex format are load-bearing):
//   CANDIDATE block=<n> lf_depth=<xxxx>   (per candidate, serial evidence)
//   LEAF_BLOCK=<n> LEAF_OFFSET=<bytes>    (chosen candidate)
//   LF_BEFORE=<xxxx>                      (pre-patch lf_depth, before patch)
//   LF_AFTER=<xxxx>                       (re-read after patch; must be 0009)
// All errors go to stderr prefixed "GFS2-HELPER-ERROR: " and exit
// nonzero. Exit 0 only on successful patch + verify.
//
// Validation gate (per the Phase-B redesign spec): the chosen
// leaf's lf_depth must be exactly 8 -- i_depth for a 4096-byte-block
// exhash directory whose stat size is 2048 (Phase A verifies the
// 2048 size; BIT(8)*8 == 2048). If it is not 8, exit nonzero
// WITHOUT patching: patching a block whose depth does not match
// the proven i_depth could land the 9 in the wrong leaf. NOTE
// (documented discrepancy, see findings3/fix-gfs2-helper.md): the
// earlier harness (fix-gfs2-harness.md SS4) accepted any sane
// 0000..0008 because a split slot-0 leaf could carry a smaller
// depth; this strict ==8 gate is the specified behaviour and
// fails loud (no patch, no mount) if that assumption is wrong.

#define _POSIX_C_SOURCE 200809L
#define _FILE_OFFSET_BITS 64

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#define GFS2_MAGIC_CONST 0x01161970u /* GFS2_MAGIC, gfs2_ondisk.h:16 */
#define GFS2_METATYPE_LF_CONST 6u    /* GFS2_METATYPE_LF, gfs2_ondisk.h:73 */
#define GFS2_FORMAT_LF_CONST 600u    /* GFS2_FORMAT_LF, gfs2_ondisk.h:37 */

#define BLOCK_SIZE 4096u
#define LF_DEPTH_OFFSET 24u /* offsetof(struct gfs2_leaf, lf_depth) */
#define EXPECTED_LF_DEPTH 8u
#define PATCHED_LF_DEPTH 9u /* EXPECTED_LF_DEPTH + 1 */
#define NEEDLE "f000"

static uint32_t get_be32(const unsigned char *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint16_t get_be16(const unsigned char *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

/* Portable substring search (memmem(3) is absent on mingw/Windows). */
static int contains_bytes(const unsigned char *hay, size_t hay_len,
			  const char *needle, size_t needle_len)
{
	size_t i;

	if (needle_len == 0 || hay_len < needle_len)
		return 0;
	for (i = 0; i + needle_len <= hay_len; i++) {
		if (memcmp(hay + i, needle, needle_len) == 0)
			return 1;
	}
	return 0;
}

/* Read exactly len bytes at offset off; return 0 on success. */
static int read_at(int fd, uint64_t off, unsigned char *buf, size_t len)
{
#if defined(_WIN32) || defined(__MINGW32__) || defined(__MINGW64__)
	/* mingw has no pread; the single fd is used by this process only,
	 * so lseek+read is equivalent here. Offsets are small (< 2^31). */
	if (_lseek(fd, (long)off, SEEK_SET) < 0)
		return -1;
	return _read(fd, buf, (unsigned)len) == (int)len ? 0 : -1;
#else
	size_t done = 0;

	while (done < len) {
		ssize_t n = pread(fd, buf + done, len - done, (off_t)(off + done));

		if (n <= 0)
			return -1;
		done += (size_t)n;
	}
	return 0;
#endif
}

/* Write exactly one byte at offset off; return 0 on success. POSIX:
 * pwrite(2) below. mingw/Windows: lseek+write (no pwrite there). */
static int patch_byte(int fd, uint64_t off, unsigned char value)
{
#if defined(_WIN32) || defined(__MINGW32__) || defined(__MINGW64__)
	if (_lseek(fd, (long)off, SEEK_SET) < 0)
		return -1;
	return _write(fd, &value, 1) == 1 ? 0 : -1;
#else
	return pwrite(fd, &value, 1, (off_t)off) == 1 ? 0 : -1;
#endif
}

static int helper_error(const char *what)
{
	fprintf(stderr, "GFS2-HELPER-ERROR: %s (errno=%d: %s)\n", what,
		errno, strerror(errno));
	fflush(stderr);
	return 1;
}

int main(int argc, char **argv)
{
	unsigned char block[BLOCK_SIZE];
	uint64_t block_index = 0;
	uint64_t chosen_block = 0;
	uint64_t chosen_offset = 0;
	uint16_t chosen_depth = 0;
	int have_candidate = 0;
	int fd;

	if (argc != 2) {
		fprintf(stderr,
			"GFS2-HELPER-ERROR: usage: %s <image_path>\n",
			argc > 0 ? argv[0] : "gfs2_patch_leaf");
		return 1;
	}

	fd = open(argv[1], O_RDWR);
	if (fd < 0)
		return helper_error("open image for reading/writing failed");

	for (;;) {
		ssize_t n;
		size_t got = 0;

		/* Fill one 4096-byte block (short/partial tail handled). */
		while (got < BLOCK_SIZE) {
			n = read(fd, block + got, BLOCK_SIZE - got);
			if (n < 0) {
				close(fd);
				return helper_error("read image failed");
			}
			if (n == 0)
				break;
			got += (size_t)n;
		}
		if (got == 0)
			break;
		if (got >= LF_DEPTH_OFFSET + 2 &&
		    get_be32(block + 0) == GFS2_MAGIC_CONST &&
		    get_be32(block + 4) == GFS2_METATYPE_LF_CONST &&
		    get_be32(block + 16) == GFS2_FORMAT_LF_CONST &&
		    contains_bytes(block, got, NEEDLE, sizeof(NEEDLE) - 1)) {
			uint16_t lf_depth = get_be16(block + LF_DEPTH_OFFSET);

			/* Serial evidence line; checker ignores extras. */
			printf("CANDIDATE block=%" PRIu64 " lf_depth=%04x\n",
			       block_index, lf_depth);
			fflush(stdout);
			/* Keep only the LAST candidate (see header). */
			have_candidate = 1;
			chosen_block = block_index;
			chosen_offset = block_index * BLOCK_SIZE;
			chosen_depth = lf_depth;
		}
		block_index++;
		if (got < BLOCK_SIZE)
			break;
	}

	if (!have_candidate) {
		close(fd);
		fprintf(stderr,
			"GFS2-HELPER-ERROR: no header-valid leaf block "
			"containing \"%s\" found\n",
			NEEDLE);
		fflush(stderr);
		return 1;
	}

	printf("LEAF_BLOCK=%" PRIu64 " LEAF_OFFSET=%" PRIu64 "\n",
	       chosen_block, chosen_offset);
	printf("LF_BEFORE=%04x\n", chosen_depth);
	fflush(stdout);

	if (chosen_depth != EXPECTED_LF_DEPTH) {
		close(fd);
		fprintf(stderr,
			"GFS2-HELPER-ERROR: chosen leaf at block=%" PRIu64
			" has lf_depth=%04x, expected %04x (i_depth=8); "
			"not patching\n",
			chosen_block, chosen_depth, EXPECTED_LF_DEPTH);
		fflush(stderr);
		return 1;
	}

	/* Patch the low byte of the big-endian __be16 at +24: +25. */
	if (patch_byte(fd, chosen_offset + LF_DEPTH_OFFSET + 1,
		       (unsigned char)PATCHED_LF_DEPTH) != 0) {
		int rc = helper_error("patch lf_depth low byte failed");

		close(fd);
		return rc;
	}

	{
		unsigned char after[2];
		uint16_t lf_after;

		if (read_at(fd, chosen_offset + LF_DEPTH_OFFSET, after,
			    sizeof(after)) != 0) {
			int rc = helper_error("re-read lf_depth failed");

			close(fd);
			return rc;
		}
		lf_after = get_be16(after);
		printf("LF_AFTER=%04x\n", lf_after);
		fflush(stdout);
		if (lf_after != PATCHED_LF_DEPTH) {
			close(fd);
			fprintf(stderr,
				"GFS2-HELPER-ERROR: LF_AFTER=%04x after "
				"patch, expected %04x\n",
				lf_after, PATCHED_LF_DEPTH);
			fflush(stderr);
			return 1;
		}
	}

	close(fd);
	return 0;
}
