# kproof findings8 — USB gadget OTG descriptor fix (2026-12-15)

Patch: `patches/usb-gadget-otg-fix.patch`
Subject: `[PATCH] usb: gadget: make OTG descriptor per-gadget instead of file-global`
Base: kernel tree `36727e33dc6a7655d52370afb22696a0b418d70c` (shallow, v7.4-rc6 era).
Kernel tree not modified (verified: `git status` clean for both touched files,
SHA256 of tree copies identical to the pristine copies used to build the diff).
No build/run performed, per instructions.

## Candidate 1 — re-verified in-tree before patching

All hunt claims confirmed by direct re-read:

- `drivers/usb/gadget/configfs.c:35` — one file-global
  `static const struct usb_descriptor_header *otg_desc[2];` for *all*
  configfs gadgets.
- `configfs_composite_bind()` (`configfs.c:1757-1768`): the descriptor is
  allocated (`usb_otg_descriptor_alloc()`, `config.c:160-173`) and initialised
  (`usb_otg_descriptor_init()`, `config.c:176-213`, from the binding gadget's
  `otg_caps`) only when `!otg_desc[0]` — i.e. by/ from the *first* OTG gadget
  that binds. Every later OTG gadget aliases it:
  `c->descriptors = otg_desc;` (`configfs.c:1777-1778`).
- `configfs_composite_unbind()` (`configfs.c:1845-1846`): *any* gadget's unbind
  unconditionally `kfree(otg_desc[0]); otg_desc[0] = NULL;`. A second gadget
  bound to a different UDC keeps `c->descriptors` pointing at the static array
  whose `[0]` is now NULL (and the 3/8-byte heap descriptor is freed).
- No per-gadget storage exists to alias to: `struct usb_composite_dev` /
  `struct usb_configuration` (`include/linux/usb/composite.h:303-306`) have no
  OTG-descriptor field; `config->descriptors` (a pointer to the static array)
  is the only link. `struct usb_gadget` carries only `is_otg`/`otg_caps`
  (`include/linux/usb/gadget.h:468`, `gadget_is_otg()` at 622-631).
- Consumer 1, silent truncation: `config_buf()` (`composite.c:585-592`) passes
  `config->descriptors` to `usb_descriptor_fillbuf()` (`config.c:43-51`), which
  stops at the first NULL entry — gadget B's config blob loses its OTG
  descriptor after gadget A unbinds.
- Consumer 2, crash: `composite_setup()` `USB_DT_OTG` case
  (`composite.c:1858-1882`) computes a length of 3 or 8 bytes from
  `gadget->otg_caps` and does `memcpy(req->buf, config->descriptors[0], value)`
  with no NULL check on `config->descriptors` or `descriptors[0]`. After A
  unbinds this is `memcpy(dst, NULL, 3..8)` on B — host-reachable. (The race
  variant: B's setup is serialised by B's `gi->spinlock` and A's unbind only
  takes A's, so mid-free UAF read is also possible; the sequential NULL case
  needs no race.)
- Sub-issue, same root cause: a bind failure after line 1760 leaked the global.
  `gadget_bind_driver()` (`udc/core.c:1671-1673`) goes to `err_bind`
  (1703-1713) *without* calling `unbind` when `driver->bind()` fails, so the
  allocation stayed cached and a later gadget inherited a descriptor built
  from another gadget's `otg_caps`.
- Legacy drivers (e.g. `legacy/acm_ms.c:57,199-210,243-244`) use the same
  static pattern per module, but each legacy driver is a singleton:
  `gadget_bind_driver()` rejects a second bind of the same driver
  (`udc/core.c:1659-1661`, "Driver binds to only one gadget"). The aliasing
  across *independent* gadgets is configfs-specific, since multiple configfs
  gadgets can be bound to different UDCs simultaneously.

## Fix (in `patches/usb-gadget-otg-fix.patch`)

Ownership change, matching how `struct gadget_info` already owns the
per-gadget `usb_composite_driver`/`usb_composite_dev`/strings
(kzalloc'd per gadget in `gadgets_make()`, `configfs.c:1995`):

1. `configfs.c`: delete the file-global; add
   `const struct usb_descriptor_header *otg_desc[2];` to `struct gadget_info`
   (patched line 57). The array is embedded, so it cannot dangle; only the
   heap descriptor it points to is freed.
2. New helper `configfs_free_otg_desc(gi)` (patched lines 1685-1693): clears
   `->descriptors` on every config of this gadget only, then
   `kfree(gi->otg_desc[0])` and NULLs the slot.
3. Bind (patched lines 1766-1776, 1787): allocate/init only when
   `!gi->otg_desc[0]`, from *this* gadget's caps; point this gadget's configs
   at `gi->otg_desc`.
4. Teardown on both exits (patched lines 1836, 1855): `configfs_free_otg_desc()`
   is called from `err_comp_cleanup:` in `configfs_composite_bind()` **and**
   from `configfs_composite_unbind()`. This fixes the bind-failure leak
   (the `err_bind` path never calls unbind, so bind must clean up itself) and
   leaves `gi->otg_desc[0] == NULL`, so a rebind allocates a fresh descriptor
   from the new gadget's caps instead of inheriting a stale one. No double
   free is possible: only one of {bind-error cleanup, unbind} frees a given
   allocation, and the slot is NULLed immediately. Start/connect failures
   after a successful bind still go through unbind (`udc/core.c:1700-1701`)
   and free exactly once.
5. `composite.c` (patched lines 1870-1871): the `USB_DT_OTG` case now bails to
   `done:` (value stays `-EOPNOTSUPP`, ep0 stalls — the same result as the
   existing `!config` case) when `!config->descriptors ||
   !config->descriptors[0]`, instead of dereferencing NULL in `memcpy`.
   This is the same consumer that crashes under Candidate 1, and it also
   protects legacy/other composite drivers whose configs carry no OTG
   descriptor on an OTG-capable gadget.

Why not a refcount on the shared descriptor: the descriptor's *contents*
depend on the binding gadget (`usb_otg_descriptor_init()` reads that
gadget's `otg_caps`), so two gadgets on UDCs with different caps cannot
correctly share one instance even with refcounting. Per-gadget allocation
is both the minimal change and semantically required.

Prefix justification: `usb: gadget:` is the subsystem prefix for
`drivers/usb/gadget/` (both touched files: `configfs.c`, `composite.c`),
matching upstream subject convention for this directory.

No `Fixes:` tag: this is a shallow clone at a single commit
(`git log` for both files shows only `36727e33`), so the introducing commit
is not identifiable from the available history. Stated in the commit body.

## Candidate 2 decision: NOT included (deferred to its own patch)

Candidate 2 (legacy `composite_bind()` failure path NULL-dereferencing
`cdev->driver` in `__composite_unbind()`, `composite.c:2334-2338,2424-2432,2548-2550`)
was re-verified but deliberately excluded, per the "fix C1 only unless C2 is a
trivially-safe same-area guard" constraint:

- It is a different lifecycle path (legacy singleton drivers,
  `composite_bind`/`__composite_unbind`), not the configfs bind/unbind path
  this patch fixes; the OTG subject would not describe it.
- It is not a one-line guard: `__composite_unbind()` dereferences
  `cdev->driver->strings[0]` and `gstr->strings` (2337-2338) and
  `cdev->driver->unbind` (2353), so merely moving `cdev->driver = composite;`
  earlier in `composite_dev_prepare()` still leaves the `strings`/`strings[0]`
  assumptions. A correct fix needs its own reasoning plus a failslab
  fault-injection proof (hunt scored it 3/5 for that reason).
- Mixing it in would make this patch harder to review/backport. Recommend a
  separate patch scoped to `composite_dev_prepare()`/`__composite_unbind()`.

The `composite.c` hunk that *is* included is the defensive `USB_DT_OTG` NULL
check — the exact consumer of the Candidate 1 fault, same-area by construction.

## QEMU proof spec (dummy_hcd, guest-as-host works)

Assessment: guest-as-host via dummy_hcd in a *single* guest kernel works and
is the intended use. `CONFIG_USB_DUMMY_HCD` help (`udc/Kconfig:428-448`):
"looping all data transfer requests back to a USB gadget driver in the same
host". `dummy_hcd_init()` (`dummy_hcd.c:2857-2989`) allocates `num` pairs;
pair *i* shares one `struct dummy` between HCD platform device `dummy_hcd.i`
(2910-2911) and UDC platform device `dummy_udc.i` (2914-2915), registers the
HCDs then the UDCs. With `num=2` (`dummy_hcd.c:103`) the guest gets two
independent host↔gadget loops — no QEMU USB passthrough/emulated hub is
involved; QEMU only runs the guest. Each dummy gadget has `is_otg = 1` under
`CONFIG_USB_OTG` (`dummy_hcd.c:1127-1129`) but no `otg_caps`, so
`usb_otg_descriptor_alloc()` makes the 3-byte OTG 1.x descriptor and
`composite_setup()` computes `otg_desc_len = 3` — the deterministic
`memcpy(dst, NULL, 3)` case. UDC configfs names are `dummy_udc.0`/`dummy_udc.1`
(parent platform-device name, `udc/core.c:1433-1434`).

Config symbols (verified against this tree's Kconfig):

```
CONFIG_PM=y                        # USB_OTG depends on PM (usb/core/Kconfig:59-61)
CONFIG_USB=y                       # host stack in same guest
CONFIG_USB_GADGET=y
CONFIG_USB_OTG=y                   # dummy sets is_otg only #ifdef this
CONFIG_USB_DUMMY_HCD=y             # depends on USB=y || (USB=m && USB_GADGET=m)
CONFIG_USB_CONFIGFS=y              # gadget/Kconfig:228; selects USB_LIBCOMPOSITE
CONFIG_USB_CONFIGFS_F_LB_SS=y      # stateless function; selects USB_F_SS_LB
CONFIG_KASAN=y                     # recommended, to capture the NULL-deref splat
CONFIG_DEBUG_INFO=y                # recommended
```

`dummy_hcd.num=2` on the kernel command line for the built-in case
(module-param syntax at `dummy_hcd.c:103`); if built as modules instead
(`USB=m`, `USB_GADGET=m`, all gadget drivers `m`), `modprobe dummy_hcd num=2`.
No `CONFIG_USBFS` symbol exists in this tree — `devio.o` is unconditional in
usbcore (`drivers/usb/core/Makefile:11`), so `CONFIG_USB=y` alone provides
usbdevfs (`/dev/bus/usb/...`) for the raw trigger.

Procedure (in-guest, as root):

```sh
mount -t configfs none /sys/kernel/config
mount -t usbfs none /dev/bus/usb   # if not already mounted
for g in gA gB; do
  mkdir /sys/kernel/config/usb_gadget/$g
  cd /sys/kernel/config/usb_gadget/$g
  echo 0x1d6b > idVendor; echo 0x0104 > idProduct
  mkdir -p strings/0x409
  echo "kproof" > strings/0x409/manufacturer
  echo "$g"    > strings/0x409/product
  mkdir -p configs/c.1 functions/SourceSink.0
  ln -s functions/SourceSink.0 configs/c.1/
done
echo dummy_udc.0 > gA/UDC
echo dummy_udc.1 > gB/UDC
```

(`SourceSink.0`: instance name is exact — `DECLARE_USB_FUNCTION(SourceSink, ...)`
at `f_sourcesink.c:1316`, matched by `strcmp` in `functions.c:21`.)

Then, identifying gadget B's usbfs node (appears after the second bind;
distinct product string):

1. Baseline: raw `GET_DESCRIPTOR(CONFIG)` (`bRequestType=0x80, bRequest=6,
   wValue=0x0200, wLength=255`) on B returns a config blob containing an OTG
   descriptor (type `0x09`, len 3); raw `GET_DESCRIPTOR(OTG)`
   (`wValue=0x0900` — `USB_DT_OTG` is 0x09, `ch9.h:250` — `wLength=8`) returns
   3 bytes (`03 09 03`: len, type, SRP|HNP).
2. Unbind A only: `echo "" > /sys/kernel/config/usb_gadget/gA/UDC`.
3. Re-read B's config descriptor. Unpatched kernel: OTG descriptor gone,
   `wTotalLength` shrinks by 3 (silent truncation). Patched: unchanged.
4. Issue `GET_DESCRIPTOR(OTG)` to B via usbfs `USBDEVFS_CONTROL`
   (`usbdevice_fs.h:187`; `struct usbdevfs_ctrltransfer` with
   `bRequestType=0x80, bRequest=6, wValue=0x0900, wIndex=0, wLength=8`), or
   equivalently an in-guest test module calling
   `usb_control_msg(udev, usb_rcvctrlpipe(udev,0), USB_REQ_GET_DESCRIPTOR,
   0x80, 0x0900, 0, buf, 8, 1000)`. Unpatched kernel: NULL-pointer dereference
   at `memcpy` in `composite_setup()` (`composite.c:1882`, guest oops).
   Patched kernel: B still returns its own 3-byte OTG descriptor; no splat.
5. Negative control: rebind A (`echo dummy_udc.0 > gA/UDC`) — on the patched
   kernel A gets a fresh descriptor from its own gadget; repeat step 4 on
   both gadgets.

Note: the stock host stack does not issue a standalone `GET_DESCRIPTOR(OTG)`
during enumeration — `usb_enumerate_device_otg()` (`hub.c:2450-2470`) scans
the already-fetched config blob — which is why step 4 uses a raw control
transfer. The race/UAF variant (loop step 4 while toggling A's bind) is
unnecessary; the sequential form above is deterministic.

## Validation (all run 2026-12-15, kernel tree untouched)

- `git apply --check patches/usb-gadget-otg-fix.patch` → exit 0.
  `git apply --check --whitespace=error ...` → exit 0.
- `perl scripts/checkpatch.pl --strict patches/usb-gadget-otg-fix.patch` →
  `total: 0 errors, 0 warnings, 0 checks, 82 lines checked` /
  "has no obvious style problems and is ready for submission"
  (perl emitted harmless uninitialised-value warnings from checkpatch's
  maintainer lookup on this shallow tree; the total line is as shown).
- `git send-email --dry-run` (to author's own address, no send) → exit 0,
  "Result: OK". (The dry-run log rewrites `From:` from local git config;
  the patch header itself carries the required
  `From: Vaibhav Agarwal <contectforbusiness@proton.me>`.)
- Encoding: patch is LF-only (142 lines, 0 CRLF; perl scan). Trailing-space
  scan hits only the 10 diff context lines that are a single space-prefixed
  empty line (standard diff representation of blank context lines), and
  `--whitespace=error` apply-check passes.
- Diffstat in patch header matches the actual diff exactly:
  2 files changed (`composite.c` 3 lines, `configfs.c` 25 lines),
  19 insertions(+), 9 deletions(-) — confirmed via `git apply --stat`.
- Commit body lines verified ≤ 75 columns by the assembly script.

## Files

- Created: `patches/usb-gadget-otg-fix.patch` (only patch artifact).
- Created: this file, `findings8/fix-gadget-patch.md`.
- Scratch (edited copies, scripts, raw diff): `artifacts/tmp-gadgetfix/`
  — `a/` pristine copies, `b/` edited copies of the two kernel files.
- Kernel tree (`linux/`) unmodified; no commit/push/build/run; nothing
  written outside `D:\bugs-in-linux`.
