# kproof CI harness

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2026 Vaibhav (kproof)

End-to-end proof for the intel-qep I/O-port BAR0 bug
(`findings2/pci-bar-pattern.md` §1): `intel_qep_probe()` maps BAR 0 with
`pcim_iomap_region()` and immediately dereferences the cookie with a raw
`readl()` of `INTEL_QEPCON` (offset `0x00`) in `intel_qep_init()`, with no
check that the BAR is `IORESOURCE_MEM`. Force-binding the driver via
`driver_override` to a PCI device whose BAR 0 is an I/O port makes
`pci_iomap()` return a tiny port cookie, and the raw `readl()` faults.
GitHub Actions builds a pinned mainline kernel, boots it in QEMU with a
busybox initramfs, runs the guest driver, and checks the serial console.

- **baseline** job (kernel as-is): must hit
  `BUG: unable to handle page fault for address:` with a co-located
  `RIP: 0010:intel_qep_(readl|init|probe)` line within the following
  30 lines, **and** the oops `CR2` must equal the `expected_cr2` the guest
  printed in its target marker — `BAR0 port + 0x10000 + 0x00` (PIO offset
  `0x10000` from `__pci_ioport_map`, plus the `INTEL_QEPCON` offset
  `0x00`). The CR2 equality ties the fault to this device and this
  accessor; a BUG header or an intel_qep RIP alone does not pass.
- **patched** job (every top-level `patches/*.patch` applied first,
  checkpatch `--strict` must report no `ERROR`s): must *not* page-fault,
  oops, or panic; the guest must have selected the I/O-BAR device
  (`INTEL-QEP-REPRO: target=…` marker), the bind must have been rejected
  by the patched probe (`bind attempt returned rc=<non-zero>` — the fix
  returns `-ENODEV` before iomapping a non-MEM BAR), and the guest
  reproducer must run to completion (`INTEL-QEP-REPRO: done`). A silent
  skip (no target selected, bind never attempted/completed) fails.

This harness is adapted from the proven ioat proof for the identical BAR
pattern (git history: `ci/scripts/repro-ioat.sh` at `58ddda9`,
`ci/scripts/check-log.sh` at `21cad7f`), which produced a green
baseline-oops/patched-clean pair. The adaptations for intel-qep are:
built-in driver instead of a loadable module, `QEPCON` offset `0x00`
instead of ioat's `0x8` in the CR2 arithmetic, and a 30-line co-location
window for the BUG header + RIP instead of independent greps.

## Pieces

| File | Role |
|---|---|
| `.github/workflows/kproof-verify.yml` | orchestration: clone pinned kernel → checkpatch (patched only) → build kernel → initramfs → QEMU → evaluate → upload logs |
| `ci/scripts/build-kernel.sh` | defconfig + built-in (asserted `=y` after `olddefconfig`): `INTEL_QEP` (the driver under test; must be `=y`, never `=m` — the guest loads no modules), `COUNTER` (its Kconfig parent: `INTEL_QEP` sits inside `if COUNTER` in `drivers/counter/Kconfig`, so `COUNTER=y` is required for `INTEL_QEP=y` to survive), `PCI`, `DEBUG_INFO_NONE`, `BLK_DEV_INITRD`, `RD_GZIP`, `SERIAL_8250`, `SERIAL_8250_CONSOLE`, `BINFMT_SCRIPT`, `DEVTMPFS`; builds `bzImage` only (no `modules_install`); applies `patches/*.patch` when `APPLY_PATCH=true` |
| `ci/scripts/repro-intel-qep.sh` | guest driver `/init` runs: mounts pseudo-fs, sets `panic_on_oops=1`, preflights the registered built-in driver and `setsid`, finds the first PCI device with an IORESOURCE_IO BAR0 (`start != 0`), logs the target + expected CR2, unbinds its current driver, sets `driver_override=intel-qep`, binds from a child shell (`setsid /bin/sh -c …`, so an oops cannot take PID 1 down), logs the bind rc, prints `done` and powers off; 180 s watchdog poweroff |
| `ci/scripts/make-initramfs.sh` | packs busybox + the guest driver into `initramfs.cpio.gz` (no kernel modules; intel-qep is built into the kernel) and asserts the busybox applets the guest actually uses (`sh mount sleep poweroff ls printf basename readlink setsid`) exist |
| `ci/scripts/run-qemu.sh` | QEMU: `-machine pc`, `-cpu max`, 512M RAM, `-device ne2k_pci,romfile=` (PCI device with an I/O-port BAR0; override with `QEMU_PCI_DEVICE`), `-nic none`, serial → log, `-d int,guest_errors` debug log (extra `-d` flags only via the opt-in `QEMU_EXTRA_D`) |
| `ci/scripts/check-log.sh` | the pass/fail signatures described above |

Kernel is pinned to the analyzed snapshot `36727e33dc6a` (7.4.0-rc6) by
default; dispatch with `kernel_ref=master` to test current mainline.

## Run it manually on GitHub

Actions → **kproof kernel verify** → Run workflow. Typical wall time
is dominated by the kernel build and QEMU boot under emulation and
varies with runner load, so no fixed duration is promised. The
bounds that cap a run are: workflow job timeout 150 min, kernel-build
step timeout 120 min, QEMU host timeout 900 s in the workflow
(`QEMU_TIMEOUT` env) / 600 s script default, and the guest watchdog
180 s (`INTEL_QEP_WATCHDOG_SECS`). Artifacts per job: required —
`serial.log`, `bzImage`, `initramfs.cpio.gz`, `.config`; best-effort
debug — `qemu-debug.log`, `vmlinux`, `checkpatch.log` (patched only).

## Run it locally (Linux host)

```sh
# from a Linux checkout of this repo, with qemu-system-x86 + busybox-static:
export LINUX_DIR=$PWD/linux BUILD_DIR=$PWD/build INITRAMFS_DIR=$PWD/initramfs
export SERIAL_LOG=$PWD/serial.log KERNEL_IMAGE=$BUILD_DIR/arch/x86/boot/bzImage
export INITRAMFS_IMAGE=$PWD/initramfs.cpio.gz
# bzImage only — build-kernel.sh does no modules_install; the guest
# test path (intel-qep built-in) needs no modules:
APPLY_PATCH=false bash ci/scripts/build-kernel.sh
bash ci/scripts/make-initramfs.sh
bash ci/scripts/run-qemu.sh || true
bash ci/scripts/check-log.sh serial.log expect-crash   # baseline
# repeat with APPLY_PATCH=true and expect-clean for the patched kernel
```

Notes:

- The guest busybox must provide `setsid`: the driver runs the bind in
  the child's own session (`setsid /bin/sh -c …`) so a faulting write
  cannot kill PID 1. `make-initramfs.sh` asserts the required applets.
- `QEMU_TIMEOUT` defaults to 600 s in `run-qemu.sh`; set
  `QEMU_TIMEOUT=900` locally to match the workflow bound.

## Assumptions to validate on first CI run

1. QEMU's `ne2k_pci` exposes BAR0 as an I/O port with a non-zero start
   (`IORESOURCE_IO`, `start != 0`) — the guest scans
   `/sys/bus/pci/devices/*/resource` for exactly that and fails loud if
   none is found. (Alternatives with an IO BAR0: `rtl8139`, `piix3-ide`.)
2. `CONFIG_INTEL_QEP=y` (built-in) registers
   `/sys/bus/pci/drivers/intel-qep` at boot. The guest preflight checks
   for that directory; a module build (`=m`) would fail there loudly,
   which is why `build-kernel.sh` asserts the exact `=y`.
3. On the baseline, `intel_qep_probe()` reaches `intel_qep_init()`'s
   first `readl(regs + 0x00)` after `pcim_iomap_region(pci, 0, …)` with
   no earlier fault or `-ENODEV` on the foreign device, and faults at
   CR2 = port + `0x10000` + `0x00`. The patched leg additionally
   requires the bind write to return non-zero (probe rejected the BAR):
   if a future kernel returned 0 for a rejected probe, the clean
   signature would need revisiting.
4. `panic=-1` + `oops=panic` + guest `panic_on_oops=1` + QEMU
   `-no-reboot` end the baseline guest right after the fault; the guest
   watchdog (180 s) and the host QEMU timeout (900 s workflow / 600 s
   script default) bound every other path.
