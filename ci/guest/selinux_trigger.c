// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Vaibhav (kproof)
// Guest trigger for the SELinux policydb_read() leak harness
// (findings3/selinux-leak-ci.md §1-2, findings3/fix-selinux-harness.md).
//
// Writes the exact 65-byte malformed policy from the design report
// (sha256 1d02ed683ae652976f1c110f5942be7b467eb5ae7338c7390e355ff17e4b
// 865c) to /sys/fs/selinux/load, 100 times, one write() per fresh
// open. sel_write_load() parses each write() count as a complete
// policy (no reassembly across calls), so the single-write-per-open
// shape is REQUIRED: splitting the blob would make the first chunk
// fail at an earlier next_entry() with goto bad, masking the bug.
//
// The payload walks policydb_read() past one valid commons entry
// (common_read allocates the datum, key, hashtable and node) and
// then fails the classes size_check(16, 0x10000000, fp) with
// fp->len == 0. On the baseline kernel that failure takes the
// buggy `goto out` (policydb.c:3024), skipping policydb_destroy()
// and leaking the commons symtab; the 3-line fix routes it to
// `goto bad`. Both legs must return -EINVAL (-22) from write():
// the load result is a sanity gate, not the discriminator --
// kmemleak/slabinfo presence is (guest script repro-selinux-leak.sh,
// host checker check-log.sh expect-leak/expect-noleak).
//
// The guest must be policy-less (no prior policy load): with no
// policy loaded, security_compute_av() allows SECURITY__LOAD_POLICY
// unconditionally, so -22 here proves the parser rejected the
// blob at the intended check, not the permission gate (-13/EACCES).
//
// Output markers (serial console):
//   SELINUX-TRIGGER: PAYLOAD-LEN=65
//   SELINUX-TRIGGER: PAYLOAD-HEX16=8c:ff:... (first 16 bytes; a
//       sha256 cannot be computed here without libcrypto, so the
//       WRITE_RC=-22 x100 result is the payload-correctness proof)
//   SELINUX-TRIGGER: PAYLOAD-SUM16=0661 (sum of all 65 bytes mod
//       65536 -- guards the whole embedded array on the host-side
//       compile smoke run; the sized [65] initializer would
//       otherwise zero-fill a missing trailing byte silently)
//   LOAD_ATTEMPT <k> WRITE_RC=<rc>   (per attempt; -22 expected)
//   WRITE_RC=-22 count=100           (summary, only if all 100)
//
// Exit status: 0 iff every attempt returned -22 via a single
// complete 65-byte write(); 1 otherwise. Single-purpose by design:
// kmemleak clearing/scans and slabinfo snapshots are the guest
// script's job, not this helper's.

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

#define LOAD_PATH "/sys/fs/selinux/load"
#define ATTEMPTS 100

// Exact 65-byte payload, findings3/selinux-leak-ci.md §1.3.
// Little-endian u32s: POLICYDB_MAGIC, strlen("SE Linux"), "SE Linux",
// version=15, config=0, sym_num=5, ocon_num=6, commons nprim=1/nel=1,
// common len=1/value=1/perm_nprim=0/perm_nel=0, key "c",
// classes nprim=0/nel=0x10000000 (fails size_check).
static const unsigned char payload[65] = {
	0x8c, 0xff, 0x7c, 0xf9, 0x08, 0x00, 0x00, 0x00, 0x53, 0x45, 0x20, 0x4c,
	0x69, 0x6e, 0x75, 0x78, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x05, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
	0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x63, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x10,
};

int main(void)
{
	int i;
	int ok = 0;
	unsigned int sum16 = 0;

	for (i = 0; i < (int)sizeof(payload); i++)
		sum16 += payload[i];
	sum16 &= 0xffffu;

	printf("SELINUX-TRIGGER: PAYLOAD-LEN=%zu\n", sizeof(payload));
	printf("SELINUX-TRIGGER: PAYLOAD-SUM16=%04x\n", sum16);
	printf("SELINUX-TRIGGER: PAYLOAD-HEX16=%02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x:%02x\n",
	       payload[0], payload[1], payload[2], payload[3],
	       payload[4], payload[5], payload[6], payload[7],
	       payload[8], payload[9], payload[10], payload[11],
	       payload[12], payload[13], payload[14], payload[15]);
	fflush(stdout);

	for (i = 0; i < ATTEMPTS; i++) {
		int fd = open(LOAD_PATH, O_WRONLY);

		if (fd < 0) {
			printf("LOAD_ATTEMPT %d WRITE_RC=%d OPEN_FAIL\n",
			       i, -errno);
			fflush(stdout);
			continue;
		}

		// Exactly one write() per fresh open (*ppos == 0): the
		// count is the policy length sel_write_load() parses.
		ssize_t n = write(fd, payload, sizeof(payload));

		if (n < 0)
			printf("LOAD_ATTEMPT %d WRITE_RC=%d\n", i, -errno);
		else
			printf("LOAD_ATTEMPT %d WRITE_RC=%zd\n", i, n);
		fflush(stdout);

		if (n == -1 && errno == EINVAL)
			ok++;
		close(fd);
	}

	if (ok == ATTEMPTS) {
		printf("WRITE_RC=-22 count=%d\n", ok);
		fflush(stdout);
		return 0;
	}

	printf("SELINUX-TRIGGER: WRITE_RC summary incomplete ok=%d/%d\n",
	       ok, ATTEMPTS);
	fflush(stdout);
	return 1;
}
