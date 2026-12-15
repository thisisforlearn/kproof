// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Vaibhav (kproof)
// Guest write helper for the EHCI companion_store harness
// (findings5/fix-ehci-harness.md; fix patches/usb-ehci-companion-fix.patch).
//
// Writes "<value>\n" to the sysfs attribute given as argv[1] in a
// single write() loop and, on failure, prints strerror(errno) to
// stderr. The busybox printf builtin returns a generic rc=1 with
// no message on write failure (run 49310594076: errno text empty
// on both legs), so the errno string (ENOENT from the wrapped
// INT_MIN negation vs EINVAL from the patched reject) -- the
// host checker's discriminator -- must come from a real write(2)
// caller. Static binary: the initramfs guest has no libc.

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	char buf[64];
	int len, fd, off;

	if (argc != 3) {
		fprintf(stderr, "usage: ehci_write <path> <value>\n");
		return 2;
	}

	len = snprintf(buf, sizeof(buf), "%s\n", argv[2]);
	if (len < 0 || len >= (int)sizeof(buf)) {
		fprintf(stderr, "ehci-write: value too long\n");
		return 2;
	}

	fd = open(argv[1], O_WRONLY);
	if (fd < 0) {
		fprintf(stderr, "ehci-write: open failed: %s\n",
			strerror(errno));
		return 1;
	}

	off = 0;
	while (off < len) {
		ssize_t n = write(fd, buf + off, len - off);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			fprintf(stderr, "ehci-write: write failed: %s\n",
				strerror(errno));
			close(fd);
			return 1;
		}
		if (n == 0) {
			fprintf(stderr, "ehci-write: write returned 0\n");
			close(fd);
			return 1;
		}
		off += (int)n;
	}

	close(fd);
	return 0;
}
