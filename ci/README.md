# kproof CI harness

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2026 Vaibhav (kproof)

End-to-end proof for the generic PCI BAR-bind bug class
(`findings2/pci-bar-pattern.md`): a PCI driver's probe maps a fixed BAR
with `pcim_iomap_region(s)` and immediately dereferences the cookie with
a raw `readl()`/`readl_relaxed()`, with no check that the BAR is
`IORESOURCE_MEM`. Force-binding the driver via `driver_override` to a PCI
device whose target BAR is an I/O port makes `pci_iomap()` return a tiny
port cookie (`port + 0x10000`), and the raw read faults. GitHub Actions
builds a pinned mainline kernel per matrix driver, boots it in QEMU with
a busybox initramfs, runs the generic guest driver, and checks the
serial console. One generic harness serves all three drivers; only the
matrix values (config, BAR, offset, QEMU device hint, RIP regex, patch
file) differ.

| Driver (harness key) | Sysfs driver | Kernel config (=y) | BAR | Fault offset | QEMU target device | RIP regex (expected-crash) |
|---|---|---|---|---|---|---|
| `m_can_pci` | `m_can_pci` | `CAN_M_CAN_PCI` (+ parents `CAN`, `CAN_DEV`, `CAN_M_CAN`) | 0 | `0x00` (CREL read, `m_can.c:1691` via `iomap_read_reg`, `m_can_pci.c:35-40`) | `ne2k_pci` (BAR0 I/O ports + INTx; hint `ne2k`) | `iomap_read_reg\|m_can_read\|m_can_check_core_release\|m_can_pci_probe` |
| `intel-ish` | `intel-ish-ipc` | `INTEL_ISH_HID` (+ parents `INPUT`, `HID_SUPPORT`, `HID`) | 0 | `0x38` (`IPC_REG_HOST_COMM` read, `ipc.c:175-177` via inline `ish_reg_read`, `ipc.c:30-35`) | `ne2k_pci` (BAR0 I/O ports + INTx; hint `ne2k`) | `ish_reg_read\|ish_set_host_rdy\|ish_hw_start\|ish_init\|ish_probe` |
| `dw_mmc_pci` | `dw_mmc_pci` | `MMC_DW_PCI` (+ `MMC_DW`, `MMC`, and `COMPILE_TEST=y` — `MMC_DW` is arch-restricted, asserted only here) | 2 | `0x70` (`SDMMC_HCON` read, `dw_mmc.c:3273`; `mci_readl` is a macro, `dw_mmc.h:494-495`) | `piix3-ide` (8086:7010, integrated in the QEMU `pc` machine; BAR2 = secondary IDE command I/O port; hint `piix3-ide`) | `dw_mci_probe\|dw_mci_pci_probe\|mci_readl` |

Expected CR2 (all drivers): `BAR port + 0x10000 + fault offset`, where
`0x10000` is the PIO offset from `__pci_ioport_map()` and the BAR port is
the guest-discovered I/O BAR start. The guest prints it in its
`KPROOF-REPRO: target=… bar<N>=0x… expected_cr2=0x… driver=…` marker
before binding; the host checker compares it against the oops `CR2`.

- **baseline** job (kernel as-is): must hit
  `BUG: unable to handle page fault for address:` with a co-located
  `RIP: 0010:<symbol matching the driver's RIP regex>` line within the
  following 30 lines, **and** the oops `CR2` must equal the guest's
  `expected_cr2`. The CR2 equality ties the fault to this device and
  this accessor; a BUG header or a matching RIP alone does not pass.
- **patched** job (exactly the matrix driver's patch file (`m-can-bar-fix.patch`, `intel-ish-bar-fix.patch`, or `dw-mmc-bar-fix.patch`)
  applied first — only that one file, via `PATCH_FILE`; checkpatch
  `--strict` on that patch must report no `ERROR`s): must *not*
  page-fault, oops, or panic; the guest must have selected the I/O-BAR
  device (`KPROOF-REPRO: target=…` marker), the bind must have been
  rejected by the patched probe (`bind attempt returned rc=<non-zero>` —
  the fix returns `-ENODEV` before iomapping a non-MEM BAR), and the
  guest reproducer must run to completion (`KPROOF-REPRO: done`). A
  silent skip (no target selected, bind never attempted/completed)
  fails.

This harness generalises the proven intel-qep proof for the identical
BAR pattern (git history: `ci/scripts/repro-intel-qep.sh`,
`ci/scripts/check-log.sh` pre-generalisation; both adapted from the ioat
proof). `ci/scripts/repro-intel-qep.sh` and
`patches/intel-qep-bar-fix.patch` remain in the tree as the historical
green artifact / reference patch, but neither is referenced by the
current workflow matrix.

## Pieces

| File | Role |
|---|---|
| `.github/workflows/kproof-verify.yml` | orchestration: 3 drivers × {baseline, patched} = 6 jobs (names `"<driver> baseline\|patched"`, `fail-fast: false`) → clone pinned kernel → checkpatch (patched only, matrix patch only) → build kernel → initramfs → QEMU → evaluate → upload logs |
| `ci/scripts/build-kernel.sh` | defconfig + built-in (asserted `=y` after `olddefconfig`): the `KPROOF_DRIVER`'s config chain (table above; `COMPILE_TEST=y` asserted only for `dw_mmc_pci`), `PCI`, `DEBUG_INFO_NONE`, `BLK_DEV_INITRD`, `RD_GZIP`, `SERIAL_8250`, `SERIAL_8250_CONSOLE`, `BINFMT_SCRIPT`, `DEVTMPFS`; builds `bzImage` only (no `modules_install`); applies exactly `$PATCH_DIR/$PATCH_FILE` when `APPLY_PATCH=true` (no glob-all fallback; missing `PATCH_FILE`/file fails loud) |
| `ci/scripts/repro-bar-bind.sh` | generic guest driver `/init` runs: mounts pseudo-fs, sets `panic_on_oops=1`, parses `kproof_driver=/kproof_bar=/kproof_off=/kproof_devhint=` from `/proc/cmdline`, preflights the registered built-in sysfs driver and `setsid`, scans `/sys/bus/pci/devices/*` for an IORESOURCE_IO BAR\<N\> (`start != 0`), logs every candidate (bdf/vendor/device/irq/bound driver/BAR start) and the chosen device, logs the target + expected CR2 marker, unbinds the current driver (if any), sets `driver_override=<sysfs driver>`, binds from a child shell (`setsid /bin/sh -c …`, so an oops cannot take PID 1 down), logs the bind rc, prints `done` and powers off; 180 s watchdog poweroff. No `modprobe` (built-in drivers only) |
| `ci/scripts/make-initramfs.sh` | packs busybox + the guest driver (`/repro-bar-bind.sh`, run by `/init`) into `initramfs.cpio.gz` (no kernel modules; matrix driver is built into the kernel) and asserts the busybox applets the guest actually uses (`sh mount sleep poweroff ls printf cat basename readlink setsid`) exist |
| `ci/scripts/run-qemu.sh` | QEMU: `-machine pc`, `-cpu max`, 512M RAM, `-device ne2k_pci,romfile=` (the `ne2k`-hint target; override with `QEMU_PCI_DEVICE`), plus the `pc` machine's integrated `piix3-ide` (the `piix3-ide`-hint target — no `-device` needed), `-nic none`, serial → log, `-d int,guest_errors` debug log (extra `-d` flags only via the opt-in `QEMU_EXTRA_D`). Forwards `KPROOF_DRIVER/KPROOF_BAR/KPROOF_OFF/KPROOF_DEVHINT` env to the guest as validated `kproof_*=` kernel-cmdline tokens |
| `ci/scripts/check-log.sh` | `check-log.sh <log> <expect-crash\|expect-clean> <rip_regex>` — the pass/fail signatures described above (30-line BUG/RIP co-location window + CR2 arithmetic for crash; no BUG/oops/panic + target marker + non-zero bind rc + `done` for clean) |

Kernel is pinned to the analyzed snapshot `36727e33dc6a` (7.4.0-rc6) by
default; dispatch with `kernel_ref=master` to test current mainline.

## Run it manually on GitHub

Actions → **kproof kernel verify** → Run workflow. Typical wall time
is dominated by the kernel build and QEMU boot under emulation and
varies with runner load, so no fixed duration is promised. The
bounds that cap a run are: workflow job timeout 150 min, kernel-build
step timeout 120 min, QEMU host timeout 900 s in the workflow
(`QEMU_TIMEOUT` env) / 600 s script default, and the guest watchdog
180 s. Artifacts per job: required —
`serial-<driver>-baseline|patched` with `serial.log`, `bzImage`,
`initramfs.cpio.gz`, `.config`; best-effort debug —
`debug-<driver>-baseline|patched` with `qemu-debug.log`, `vmlinux`,
`checkpatch.log` (patched only).

## Run it locally (Linux host)

```sh
# from a Linux checkout of this repo, with qemu-system-x86 + busybox-static:
export LINUX_DIR=$PWD/linux BUILD_DIR=$PWD/build INITRAMFS_DIR=$PWD/initramfs
export SERIAL_LOG=$PWD/serial.log KERNEL_IMAGE=$BUILD_DIR/arch/x86/boot/bzImage
export INITRAMFS_IMAGE=$PWD/initramfs.cpio.gz
export KPROOF_DRIVER=m_can_pci   # or: intel-ish | dw_mmc_pci
# bzImage only — build-kernel.sh does no modules_install; the guest
# test path (matrix driver built-in) needs no modules:
APPLY_PATCH=false bash ci/scripts/build-kernel.sh
bash ci/scripts/make-initramfs.sh
KPROOF_DRIVER=m_can_pci KPROOF_BAR=0 KPROOF_OFF=0x00 KPROOF_DEVHINT=ne2k \
  bash ci/scripts/run-qemu.sh || true
bash ci/scripts/check-log.sh serial.log expect-crash \
  'iomap_read_reg|m_can_read|m_can_check_core_release|m_can_pci_probe'
# patched leg (example values for m_can_pci; adjust per the table):
# APPLY_PATCH=true PATCH_FILE=m-can-bar-fix.patch bash ci/scripts/build-kernel.sh
# ... rebuild initramfs, re-run QEMU ...
# bash ci/scripts/check-log.sh serial.log expect-clean \
#   'iomap_read_reg|m_can_read|m_can_check_core_release|m_can_pci_probe'
```

Notes:

- The guest busybox must provide `setsid`: the driver runs the bind in
  the child's own session (`setsid /bin/sh -c …`) so a faulting write
  cannot kill PID 1. `make-initramfs.sh` asserts the required applets.
- `QEMU_TIMEOUT` defaults to 600 s in `run-qemu.sh`; set
  `QEMU_TIMEOUT=900` locally to match the workflow bound.

## Assumptions to validate on first CI run

1. QEMU's `ne2k_pci` exposes BAR0 as an I/O port with a non-zero start
   (`IORESOURCE_IO`, `start != 0`) **and** an INTx route (`irq != 0` in
   `/sys/bus/pci/devices/*/irq`) on the `pc` machine — `m_can_pci` and
   `intel-ish` both gate on `pci_alloc_irq_vectors(…, PCI_IRQ_ALL_TYPES)`
   before the faulting read, so the guest refuses non-INTx candidates
   for the `ne2k` hint instead of risking a false clean. (Alternatives
   with an IO BAR0 + INTx: `rtl8139`.)
2. QEMU's `pc` machine integrates the PIIX3 IDE function (8086:7010)
   with BAR2 as an I/O port (secondary IDE command block), verified in
   the guest by the driver's candidate/chosen log lines
   (`vendor=0x8086 device=0x7010`) — `dw_mmc_pci` maps BAR2 and reads
   `SDMMC_HCON` at `+0x70` with no IRQ gate before the fault. The guest
   logs the chosen device's vendor/device/irq/bound-driver for this
   evidence on every run.
3. Each matrix driver's exact `=y` config (table) registers its sysfs
   driver at boot (`m_can_pci` / `intel-ish-ipc` / `dw_mmc_pci`). The
   guest preflight checks `/sys/bus/pci/drivers/<sysfs driver>`; a
   module build (`=m`) or a dropped parent (e.g. `COMPILE_TEST` unset
   for `dw_mmc_pci` on x86_64) would fail there loudly, which is why
   `build-kernel.sh` asserts the exact `=y` set.
4. On the baseline, each probe reaches its driver's first raw read
   (table, fault-offset column) after the untyped iomap, with no
   earlier fault or `-ENODEV` on the foreign device, and faults at
   CR2 = port + `0x10000` + offset. The patched leg additionally
   requires the bind write to return non-zero (probe rejected the BAR):
   if a future kernel returned 0 for a rejected probe, the clean
   signature would need revisiting.
5. `panic=-1` + `oops=panic` + guest `panic_on_oops=1` + QEMU
   `-no-reboot` end the baseline guest right after the fault; the guest
   watchdog (180 s) and the host QEMU timeout (900 s workflow / 600 s
   script default) bound every other path.
6. Patch filenames in the workflow matrix are the actual files in
   `patches/` (`m-can-bar-fix.patch`, `intel-ish-bar-fix.patch`,
   `dw-mmc-bar-fix.patch`, following the `<driver>-bar-fix.patch`
   convention of `intel-qep-bar-fix.patch`; note `m-can`/`dw-mmc` are
   short file stems, not the sysfs driver names). `build-kernel.sh`
   and checkpatch both consume exactly the matrix `patch_file` value —
   if a patch file is renamed, update the matrix value (and only that)
   to match. Single-file selection matters: `patches/` also holds the
   reference `intel-qep-bar-fix.patch` and the unrelated
   `f2fs-evict-fix.patch`, neither of which a patched job here applies.
