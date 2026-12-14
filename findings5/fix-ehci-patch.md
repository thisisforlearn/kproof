# EHCI companion_store INT_MIN fix — 2026-12-14

## Deliverable

- Patch: `patches/usb-ehci-companion-fix.patch`
  (SHA256 `ECB9171BB628ACC163AF144D960E9CFCCDA70ABD2327C2F3FCFD205E796FFD5D`)
- Subject: `usb: ehci-hub: reject INT_MIN in companion_store`
- Kernel tree modified: none. No build/run performed (per permissions).

## Verification discrepancy (file location)

The task named `drivers/usb/host/ehci-hub.c`, but re-verification shows
`companion_store` is not in that file. A grep for `companion_store` under
`drivers/usb/host/` finds it only at
`drivers/usb/host/ehci-sysfs.c:33`. Both files are `#include`d into
`ehci-hcd.c` (`ehci-hub.c` at line 308, `ehci-sysfs.c` at line 312),
which is presumably the source of the naming mix-up. The patch therefore
touches `ehci-sysfs.c`. The mandated subject prefix `usb: ehci-hub:` is
kept verbatim as instructed; the local tree is shallow (`git rev-parse
--is-shallow-repository` → `true`, single HEAD `36727e33d`), so recent
ehci-hub commit titles could not be checked in-tree to confirm the
prefix convention from history — only the `usb:` subsystem prefix is
asserted, per the task.

## UB mechanism (confirmed in-tree)

`drivers/usb/host/ehci-sysfs.c`, `companion_store()` (lines 33-57):

```c
ehci = hcd_to_ehci(dev_get_drvdata(dev));
new_owner = PORT_OWNER;		/* Owned by companion */
if (sscanf(buf, "%d", &portnum) != 1)	/* line 42 */
	return -EINVAL;
if (portnum < 0) {			/* line 44 */
	portnum = - portnum;		/* line 45 */
	new_owner = 0;			/* Owned by EHCI */
}
if (portnum <= 0 || portnum > HCS_N_PORTS(ehci->hcs_params))	/* 48 */
	return -ENOENT;
```

- Parsing is `sscanf(buf, "%d", &portnum)` — not `kstrtoint` and not a
  direct `simple_strtol` call. (Kernel `vsscanf` parses to `long long`
  and assigns to `int *` at `lib/vsprintf.c:3715-3716`; rewriting the
  parser is out of scope for this minimal fix.)
- Writing `-2147483648` yields `portnum == INT_MIN`. The negation at
  line 45, `-portnum`, is signed integer overflow: undefined behaviour,
  caught deterministically by `CONFIG_UBSAN_SIGNED_OVERFLOW`.
- Without UBSAN it wraps back to `INT_MIN` and is rejected by the
  `portnum <= 0` check at line 48, so there is no out-of-bounds access —
  the bug is the UB itself (matches findings5/usb-hunt.md §2, 3/5).

## Reachability

`create_sysfs_files()` (`ehci-sysfs.c:143-157`) creates the `companion`
attribute on the controller device
(`ehci_to_hcd(ehci)->self.controller`, line 145) only when
`!ehci_is_TDI(ehci)` (lines 148-150), i.e. EHCI controllers without an
integrated transaction translator (the common PCI case, including
QEMU's piix3/ich9 EHCI). Trigger (root):

```
echo -2147483648 > /sys/bus/pci/devices/<ehci>/companion
```

## Fix

Two lines inserted at the parse site, immediately after the `sscanf`
check and before the `portnum < 0` negation:

```c
	if (portnum == INT_MIN)
		return -EINVAL;
```

`INT_MIN` needs no new include: `ehci-sysfs.c` is included from
`ehci-hcd.c:312`, after `ehci-hcd.c` includes `<linux/kernel.h>`
(line 13), which includes `<linux/limits.h>` (`include/linux/kernel.h:17`).

### Why `-EINVAL`, not clamp

Sibling sysfs stores reject unrepresentable/out-of-range input with
`-EINVAL` rather than clamping:

- `autosuspend_store()` (`drivers/usb/core/sysfs.c:413-415`): the same
  `sscanf("%d")` pattern, rejected with `-EINVAL` when the value would
  overflow the subsequent `value * 1000`.
- `uframe_periodic_max_store()` (`ehci-sysfs.c:86-93`, same file):
  `kstrtouint` failure → `-EINVAL`; out-of-range value → `-EINVAL`.

`INT_MIN`'s magnitude (2147483648) is not representable as a signed
`int` port number in either sign interpretation, so it is invalid input,
not a representable-but-nonexistent port (which keeps the existing
`-ENOENT` at line 49). Clamping would silently invent a different port
or require an arbitrary clamped value only to fail the range check
afterwards. The only behaviour change is for `INT_MIN` input, which
previously invoked UB (and, under wrap semantics, returned `-ENOENT`);
it now returns `-EINVAL` definedly.

### Fixes tag

None: the tree is shallow (single commit `36727e33d`), so the
introducing commit is not identifiable from the available history.

## Validation

All run from `D:\bugs-in-linux\linux` unless noted; patch is LF-only
(working-tree CRLF from `core.autocrlf=true` handled by `git apply`).

- `git apply --check ../patches/usb-ehci-companion-fix.patch` → rc 0
- checkpatch (MSYS2 perl, cwd `linux/`):
  `& D:\MSYS2\usr\bin\perl.exe scripts/checkpatch.pl --strict ../patches/usb-ehci-companion-fix.patch`
  → rc 0, verbatim total:

  ```
  total: 0 errors, 0 warnings, 0 checks, 8 lines checked
  ../patches/usb-ehci-companion-fix.patch has no obvious style problems and is ready for submission.
  ```

  (checkpatch also printed two perl "uninitialized value
  $maintained_status{...}" notices from `checkpatch.pl:1183` while
  resolving maintainers for the touched file; these are tool noise
  against the shallow tree, not patch findings, and do not affect the
  0/0/0 total.)
- `git send-email --dry-run --confirm=never ../patches/usb-ehci-companion-fix.patch`
  → rc 0, `Result: OK`, subject rendered as
  `[PATCH] usb: ehci-hub: reject INT_MIN in companion_store`.
- `git apply --stat` (rc 0), exact — matches the in-patch diffstat:

  ```
   drivers/usb/host/ehci-sysfs.c |    2 ++
   1 file changed, 2 insertions(+)
  ```

  `git apply --numstat`: `2	0	drivers/usb/host/ehci-sysfs.c`
- Length/whitespace scan (MSYS2 perl): `lines=44 maxlen=74 over75=0
  trailing_ws_lines=0 crlf=0` — every line (headers, body, diff) ≤ 75.
- Kernel untouched: `git status --porcelain -- drivers/usb/host/ehci-sysfs.c
  drivers/usb/host/ehci-hub.c drivers/usb/host/ehci-hcd.c` is empty.

## Method / scratch

Edited copy built under `artifacts/tmp-ehcifix/` (`a/` = pristine LF
copy, `b/` = edited copy) and the diff produced with
`git diff --no-index --src-prefix= --dst-prefix= a/... b/...`, then
assembled with the mandated mbox headers (`From: Vaibhav Agarwal
<contectforbusiness@proton.me>`, `Date: Mon, 14 Dec 2026 12:00:00
+0000`, `Signed-off-by` only, no other trailers). Scratch is removed
after validation; the only deliverables are this file and
`patches/usb-ehci-companion-fix.patch`.
