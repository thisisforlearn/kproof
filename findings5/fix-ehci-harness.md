# EHCI companion_store INT_MIN harness — 2026-12-14

## Verdict: GO on the `!TDI` companion attribute

A stock QEMU EHCI controller **does** yield `!ehci_is_TDI(ehci)` on
this harness kernel, so `create_sysfs_files()` creates the
`companion` attribute and the guest trigger is reachable (evidence
in §Verification (1)–(2) below). Two load-bearing discrepancies in
the premises were found and handled in the harness — neither is a
device NO-GO, but both would have silently broken a naive
implementation:

1. **UBSAN detector (discrepancy, corrected):** there is no
   `CONFIG_UBSAN_SIGNED_OVERFLOW` symbol in this tree (named in
   `findings5/usb-hunt.md:138-139` and `findings5/fix-ehci-patch.md:48`),
   and mirroring the GFS2 leg's `UBSAN_SHIFT` alone does **not**
   instrument the INT_MIN negation (`-fsanitize=shift` checks
   shifts, not negation). In this tree the only source of
   `-fsanitize=signed-integer-overflow` is `CONFIG_UBSAN_INTEGER_WRAP`
   (`scripts/Makefile.ubsan:20-27`), gated on `BROKEN`
   (`lib/Kconfig.ubsan:119-125`). The `ehci` build case therefore
   mirrors GFS2 (`UBSAN` + `UBSAN_SHIFT`, `UBSAN_TRAP` disabled)
   **plus** forces+asserts `UBSAN_INTEGER_WRAP` and its `BROKEN`
   dependency gate. Without this addition the baseline leg could
   never produce its signature: a detector NO-GO, not a device one.
2. **UBSAN report format (discrepancy, corrected):** the in-kernel
   reporter does not print a userspace-style `runtime error:` line
   for this check. `lib/ubsan.c` prints
   `UBSAN: negation-overflow in drivers/usb/host/ehci-sysfs.c:45:3`
   (`ubsan_prologue`, `lib/ubsan.c:225-226`, reason string at
   `:297`), followed by
   `negation of -2147483648 cannot be represented in type 'int':`
   (`:301-302`). The checker pattern is anchored to that kernel
   form (with the `signed-integer-overflow` reason and the generic
   sanitizer `runtime error:` file:line form accepted as
   alternates), mirroring how the GFS2 checker anchors to
   `shift-out-of-bounds` + `dir.c:1569` rather than relying on the
   `runtime error:` alternative alone.

## Deliverables (harness only; no kernel/patch changes, no build/run)

- Created `ci/scripts/repro-ehci.sh` (guest driver).
- Edited `ci/scripts/build-kernel.sh` (`ehci` case only, plus the
  driver lists/header enumerations).
- Edited `ci/scripts/check-log.sh` (new `expect-ehci-crash` /
  `expect-ehci-clean` modes only; all existing modes untouched).
- Edited `ci/scripts/run-qemu.sh` (adds `-device usb-ehci` **only**
  when `KPROOF_DRIVER=ehci`, appended after the shared argv; every
  other leg's QEMU argv is byte-identical).
- Edited `ci/scripts/make-initramfs.sh` (comments only — the generic
  `REPRO_SCRIPT` mechanism already packs any guest script; no
  functional change).
- Edited `.github/workflows/kproof-verify.yml` (2 new `ehci` legs;
  16 → 18 legs; all existing legs kept verbatim).
- Edited `ci/README.md` (leg rows, Pieces rows, new
  **EHCI companion INT_MIN harness** section).
- Kernel tree `linux/` and `patches/` untouched
  (`git -C linux status --porcelain` on the EHCI files: clean;
  repo `git status` shows only the six harness files above plus
  the new guest script). Nothing committed/pushed; no kernel
  build, no QEMU run (per permissions).

## Verification (kernel read-only, re-derived in-tree)

### (1) `ehci_is_TDI()` and which QEMU EHCI flavor is `!TDI` — GO

- Definition (`drivers/usb/host/ehci.h:681-689`):
  `#ifdef CONFIG_USB_EHCI_ROOT_HUB_TT` →
  `ehci_is_TDI(e)` is `(ehci_to_hcd(e)->has_tt)`; `#else` → the
  constant `(0)`.
- Attribute creation (`drivers/usb/host/ehci-sysfs.c:143-157`):
  `create_sysfs_files()` creates `dev_attr_companion`
  (`DEVICE_ATTR_RW(companion)`, `:58`) on
  `ehci_to_hcd(ehci)->self.controller` **only if**
  `!ehci_is_TDI(ehci)` (`:148-150`), called from `ehci_run`
  (`ehci-hcd.c:677`). Comment in-tree: "with integrated TT there
  is no companion!".
- `has_tt` setters in the PCI glue (`drivers/usb/host/ehci-pci.c`):
  `hcd->has_tt = 1` **only** for Intel CE4100
  (`PCI_DEVICE_ID_INTEL_CE4100_USB` = `0x2e70`, `:144-145`) and for
  a TDI-vendor EHCI (`PCI_VENDOR_ID_TDI` +
  `PCI_DEVICE_ID_TDI_EHCI`, `:147-149`). Every other PCI EHCI
  leaves `has_tt` at its zero-initialised value. (The remaining
  `has_tt = 1` sites are non-PCI platform glue: ehci-fsl/-mv/
  -orion/-platform/-xilinx-of.)
- QEMU EHCI devices (verified against QEMU master
  `hw/usb/hcd-ehci-pci.c`, fetched 2026-12-14): `usb-ehci` =
  Intel `PCI_DEVICE_ID_INTEL_82801D` (ICH4); `ich9-usb-ehci1` /
  `ich9-usb-ehci2` = Intel `PCI_DEVICE_ID_INTEL_82801I_EHCI1/2`
  (ICH9). **None** is CE4100 (`0x2e70`) and none is TDI-vendor, so
  `has_tt` stays 0 for every stock QEMU EHCI flavor. The kernel
  binds `ehci-pci` by PCI class (`PCI_DEVICE_CLASS(
  PCI_CLASS_SERIAL_USB_EHCI)`, `ehci-pci.c:395-402`), independent
  of the exact device ID.
- The pc machine's integrated PIIX3 function is UHCI-only (no
  EHCI), consistent with the task premise, so an explicit
  `-device` is required — hence the conditional `-device usb-ehci`
  in `run-qemu.sh`. `usb-ehci` was chosen over `ich9-usb-ehci1`
  because it is QEMU's standalone EHCI PCI device (the ich9
  functions are the q35 machine's companion-equipped pair:
  `companion = true` → `hotpluggable = false` in QEMU). Either
  flavor is `!TDI` by the analysis above.
- Belt-and-braces: the harness kernel **disables**
  `CONFIG_USB_EHCI_ROOT_HUB_TT` (`drivers/usb/host/Kconfig:175-176`,
  bool, no default), which makes `ehci_is_TDI(e)` the constant 0
  (`ehci.h:687`) regardless of device — the attribute is created
  even if a future QEMU flavor changed IDs. **GO.**

### (2) Exact sysfs path — the PCI controller device, not `usbN`

`device_create_file(controller, &dev_attr_companion)` with
`controller = ehci_to_hcd(ehci)->self.controller`
(`ehci-sysfs.c:145,150`). For the PCI glue that struct device is
the PCI device itself (`hcd->self.controller = dev`,
`drivers/usb/core/hcd.c:2600`; `ehci-pci.c:92` even recovers it
via `to_pci_dev(hcd->self.controller)`). Runtime path:

```
/sys/bus/pci/devices/<bdf>/companion
  → /sys/devices/pciXXXX:XX/<bdf>/companion
```

(also the path mandated in `findings5/fix-ehci-patch.md:63`).
It is **not** `/sys/bus/usb/devices/usbN/companion` — `usbN` is
the root-hub `usb_device`, a different struct device. The guest
searches `/sys/bus/pci/devices/*/companion` first, logs the
chosen path (`companion-attr-found path=…`), and only falls back
to scanning other `/sys` locations diagnostically. This matches
the task's trace requirement and proves the search target.

### (3) `companion_store` parse and return values, baseline vs patched

`drivers/usb/host/ehci-sysfs.c:33-57`: `sscanf(buf, "%d",
&portnum)` (`:42`, kernel `vsscanf` into `int`, per the patch
report) → `if (portnum < 0) portnum = -portnum;` (`:44-45`) →
range check `portnum <= 0 || portnum > HCS_N_PORTS(...)` returns
`-ENOENT` (`:48-49`) → success returns `count` (`:56`).

Writing `-2147483648` (`portnum == INT_MIN`):

| Leg | Path | Store returns | Guest write rc | UBSAN |
|---|---|---|---|---|
| Baseline | UB negation at `:45` (recover-mode report), wraps to `INT_MIN`, range check `-ENOENT` | `-ENOENT` | non-zero | **yes** |
| Patched | `if (portnum == INT_MIN) return -EINVAL;` before the negation (`patches/usb-ehci-companion-fix.patch`) | `-EINVAL` | non-zero | **no** |

**The write rc does not discriminate** (both legs fail the write;
busybox `$?` is a generic non-zero for a failed redirection and
cannot distinguish `-ENOENT` from `-EINVAL`). The UBSAN report
is the sole oracle — hence the checker design below. The patch
report's sibling-store rationale (`autosuspend_store`,
`uframe_periodic_max_store` → `-EINVAL`) is unchanged.

### (4) UBSAN symbols — GFS2 mirror plus the required addition

GFS2 case (`build-kernel.sh`): `-e UBSAN -e UBSAN_SHIFT`,
`-d UBSAN_TRAP` (recover mode: verbose report, no trap). The
`ehci` case mirrors exactly that **and adds**
`-e BROKEN -e UBSAN_INTEGER_WRAP` (see Verdict discrepancy 1):

- `CONFIG_UBSAN` (`lib/Kconfig.ubsan:5`) + `CONFIG_UBSAN_SHIFT`
  (`:89-91`, `cc-option -fsanitize=shift`) — mirrored from GFS2.
- `CONFIG_UBSAN_TRAP` (`:16-18`) disabled — recover mode, so the
  baseline guest logs the report and finishes (the guest prints
  `done` on both legs; `panic_on_oops=1` does not engage because
  a recover-mode UBSAN report is not an oops, and `panic_on_warn`
  is never set). A trap-mode build would instead die on the
  first report and could not print `done`.
- `CONFIG_UBSAN_INTEGER_WRAP` (`lib/Kconfig.ubsan:119-135`;
  `depends on BROKEN`, `!COMPILE_TEST`, and cc-option gates for
  `-fsanitize=signed-integer-overflow` et al.),
  `scripts/Makefile.ubsan:20-27` adds
  `-fsanitize=signed-integer-overflow` (plus unsigned/implicit
  truncation, with the `size_t`-only ignorelist
  `scripts/integer-wrap-ignore.scl`). `CONFIG_BROKEN`
  (`init/Kconfig:26-27`) is forced and asserted only as proof
  the gate survived `olddefconfig`; no BROKEN-gated driver is
  enabled by that alone. EHCI objects are not excluded from
  UBSAN (no `UBSAN_SANITIZE := n` in
  `drivers/usb/host/Makefile`), and `ehci-hcd.o` is the
  translation unit that `#include`s `ehci-sysfs.c`, so the
  `:45` negation is instrumented.

## Harness design as implemented

- **Build** (`KPROOF_DRIVER=ehci`): forces+asserts
  `CONFIG_USB=y`, `CONFIG_USB_PCI=y`, `CONFIG_USB_EHCI_HCD=y`,
  `CONFIG_USB_EHCI_PCI=y` (chains verified: `USB`
  `drivers/usb/Kconfig:44-45` under `USB_SUPPORT :29-42`;
  `USB_PCI :82-85`; `USB_EHCI_HCD`
  `drivers/usb/host/Kconfig:153-155`; `USB_EHCI_PCI :209-212`
  inside `if USB_EHCI_HCD`, default y — USB/EHCI-HCD are already
  `=y` in `x86_64_defconfig:215,219`, forced anyway so drift
  fails loud), disables `USB_EHCI_ROOT_HUB_TT`, and the UBSAN
  set of §(4) incl. `CONFIG_BROKEN` in the assert list.
- **Guest** (`repro-ehci.sh`, busybox ash, `set -u` only, 180 s
  watchdog, `KPROOF-REPRO:` markers): params from `/proc/cmdline`
  (`kproof_driver=ehci` enforced; no bar/off/devhint tokens);
  preflights `ehci-pci` (built-in) + `setsid`; locates the attr
  (§(2)), logs `companion-attr-found path=…` and the current
  value; writes `-2147483648` via a `setsid` child capturing rc
  (`companion write attempt returned rc=…`); re-reads, logs
  `still alive …` + `done`. **Attr absent:** logs
  `companion-attr-absent` (+ PCI inventory) and powers off
  **without `done`** — the loud NO-GO both checker modes fail on.
  The guest's prose deliberately avoids spelling the kernel's
  exact UBSAN line format, so its own log can never self-match
  the checker's anchored pattern.
- **Checker** (`expect-ehci-crash` / `expect-ehci-clean`, shared
  `ehci_common_checks`): absent-marker → explicit NO-GO fail;
  requires `companion-attr-found path=`, a present write-rc
  line, and `done`. Crash additionally requires
  `UBSAN: (negation-overflow|signed-integer-overflow) in …ehci-sysfs.c:<line>`
  (or the `…ehci-sysfs.c:<line>:<col>: runtime error:` form) —
  absence **fails** (a no-UBSAN baseline proves nothing). Clean
  requires write rc present and **non-zero** (`-EINVAL`) and
  **no** `ehci-sysfs` UBSAN report; unrelated UBSAN reports
  (expected with whole-kernel integer-wrap instrumentation) are
  explicitly not vetoed — the pattern is scoped to this site.
- **QEMU:** `-device usb-ehci` appended only for
  `KPROOF_DRIVER=ehci` (§(1)); no other leg changes.
- **Workflow:** `ehci` baseline (`build_apply_patch=false`,
  `patch_files=""` → `expect-ehci-crash`) and patched
  (`build_apply_patch=true`,
  `patch_files="usb-ehci-companion-fix.patch"` →
  `expect-ehci-clean`); initramfs step packs `repro-ehci.sh`
  with `EXTRA_REQUIRED_APPLETS="setsid cat ls basename"`;
  evaluate step dispatches the two new modes. `make-initramfs.sh`
  needed no functional change (generic `REPRO_SCRIPT` mechanism).

## Validation (no build/QEMU run, per permissions)

MSYS2 bash (scratch validator run from `D:\bugs-in-linux`,
removed afterwards; tree left clean):

- `bash -n` PASS for each of `repro-ehci.sh`, `build-kernel.sh`,
  `check-log.sh`, `run-qemu.sh`, `make-initramfs.sh`;
  `bash --posix -n` (ash proxy) PASS for `repro-ehci.sh`.
- YAML parse (PyYAML): **18 legs**, `ehci` ×2 — baseline
  `apply_patch=false, patch_files=""`, patched
  `patch_files="usb-ehci-companion-fix.patch"` (patched-only, as
  required). All 16 pre-existing legs unchanged.
- Synthetic logs through `check-log.sh` (kernel-format UBSAN
  line `UBSAN: negation-overflow in
  drivers/usb/host/ehci-sysfs.c:45:3`):

  | Case | Mode | Result |
  |---|---|---|
  | baseline UBSAN + attr-found + rc + done | `expect-ehci-crash` | **PASS** |
  | patched `-EINVAL` (rc≠0) + done, incl. an *unrelated* UBSAN line | `expect-ehci-clean` | **PASS** (scoping works) |
  | `companion-attr-absent` (even with a UBSAN line present) | both modes | **FAIL** (NO-GO, loud) |
  | attr-found + done, **no** UBSAN | `expect-ehci-crash` | **FAIL** |
  | attr-found + UBSAN present | `expect-ehci-clean` | **FAIL** |
  | baseline UBSAN log run as clean | `expect-ehci-clean` | **FAIL** |
  | old BAR mode (`expect-crash` w/o rip_regex) still gated | — | **FAIL as before** (regression spot-check) |

- `git diff --stat`: 6 files, 339 insertions, 23 deletions
  (plus the new guest script); kernel/patches untouched.

## First-CI-run assumptions / risks

1. `-device usb-ehci` probes as `ehci-pci` on the pc machine and
   the guest logs `companion-attr-found` under
   `/sys/bus/pci/devices/0000:00:…`. If `companion-attr-absent`
   appears instead, that is the designed NO-GO — inspect the
   guest's PCI inventory dump in the serial log before touching
   the checker.
2. `CONFIG_UBSAN_INTEGER_WRAP=y` (with forced `BROKEN`) survives
   `olddefconfig` — its cc-option gates
   (`-fsanitize=signed-integer-overflow` etc.) must pass on the
   runner's GCC, and the resulting whole-kernel
   instrumentation noise/time must still fit the 900 s QEMU
   timeout under TCG. The build asserts fail loud if the gate
   drops; the checker scopes to `ehci-sysfs` so unrelated
   reports cannot veto the patched leg. If boot noise proves
   untenable, the fallback is a NO-GO at the detector (documented
   here), **not** a loosening of the checker.
3. The kernel prints the `lib/ubsan.c` negation form exactly as
   grepped (`:45` on the pinned tree; the pattern accepts any
   line number and the two alternates, so drift is tolerated).
4. `suppress_report` (`lib/ubsan.c:131-134`) reports each
   location once — sufficient, since the guest writes exactly
   once.
