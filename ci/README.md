# ioat_pci_probe I/O-port BAR0 reproducer

End-to-end QEMU harness for the bug analyzed in
`findings/ioat-probe.md`: binding `ioatdma` to a PCI device whose BAR0 is an
I/O-port BAR makes `ioat_pci_probe()` dereference the ioport cookie
(`port + 0x10000`) with raw MMIO accessors and fault at
`drivers/dma/ioat/init.c:1365`.

## Layout

```
.github/workflows/kernel-qemu.yml  GitHub Actions workflow (matrix: baseline/patched)
ci/scripts/build-kernel.sh         defconfig + tweaks, build, modules_install, depmod
ci/scripts/make-initramfs.sh        busybox initramfs with the modules and /init
ci/scripts/repro-ioat.sh           guest-side reproducer (runs as root in the guest)
ci/scripts/run-qemu.sh             host-side QEMU launcher + serial capture
ci/scripts/check-log.sh            serial log evaluation (expect-crash / expect-clean)
```

The fix is **not** in this repo yet: `patches/*.patch` must be added for the
`patched` job to run (the job fails with a clear error if the directory is
empty).

## How baseline and patched differ

Both matrix jobs build the same kernel from the same pinned commit:

- `baseline` (`apply_patch: false`): no patch is applied. The guest must oops.
- `patched` (`apply_patch: true`): every `patches/*.patch` is applied with
  `git apply` before the build. The guest must **not** oops, and the probe
  must reject the device (the bind attempt must return non-zero).

The workflow runs `workflow_dispatch` only. Dispatch it with an empty
`kernel_ref` to test the analyzed snapshot
(`36727e33dc6a7655d52370afb22696a0b418d70c`, 7.4.0-rc6), or with
`kernel_ref: master` to test current mainline. Add a `push:` trigger if you
want every push to run it, but note that pushes without a patch will fail
the `patched` job.

## What "pass" means

The serial log is checked by `ci/scripts/check-log.sh`:

- `expect-crash` (baseline) passes only if the log contains **all** of:
  - `BUG: unable to handle page fault for address:`
  - `RIP: 0010:ioat_pci_probe+0x...`
  - `CR2` equal to `BAR0 + 0x10008`, where `BAR0` is the I/O-port address
    printed by the guest (`IOAT-REPRO: expected_cr2=0x...`). This is
    `PIO_OFFSET` (0x10000, `lib/iomap.c`) plus `IOAT_VER_OFFSET` (0x8,
    `registers.h`).
- `expect-clean` (patched) passes only if the log contains no oops at all,
  the guest selected a device, attempted the bind, and the bind returned
  non-zero (probe rejected the device).

A #PF oops does not print `file:line`: the kernel's RIP line is `%pS`
(`symbol+offset/size`). The function name plus the exact CR2 arithmetic is
the precise signature; a vague word match is not used.

## Running locally

Requires a Linux host with `bash`, `make`/`gcc`, `qemu-system-x86_64`,
static busybox, `cpio`, `kmod` and `depmod`.

```sh
export LINUX_DIR=$PWD/linux            # a Linux source tree
export BUILD_DIR=$PWD/out/build
export INITRAMFS_DIR=$PWD/out/initramfs
export INITRAMFS_IMAGE=$PWD/out/initramfs.cpio.gz
export SERIAL_LOG=$PWD/out/serial.log
export KERNEL_IMAGE=$BUILD_DIR/arch/x86/boot/bzImage

APPLY_PATCH=false bash ci/scripts/build-kernel.sh
BUSYBOX="$(command -v busybox)" bash ci/scripts/make-initramfs.sh
bash ci/scripts/run-qemu.sh || true
bash ci/scripts/check-log.sh "$SERIAL_LOG" expect-crash
```

This harness cannot run on the Windows workspace: the kernel build and QEMU
require Linux.

## Assumptions to validate on first CI run

1. **Fetching a SHA**: `git fetch --depth 1 origin <sha>` works on GitHub for
   `torvalds/linux`. If not, dispatch with `kernel_ref: master`.
2. **QEMU device**: `ne2k_pci` on `q35` exposes BAR0 as `IORESOURCE_IO` with a
   non-zero start. If not, override `QEMU_PCI_DEVICE` (e.g. `pci-serial`) in
   `run-qemu.sh` or the workflow, or adjust the device scan in
   `repro-ioat.sh`.
3. **BAR assignment**: the guest firmware/kernel assigns the I/O BAR before
   the reproducer runs (the script skips `start == 0` devices).
4. **Module loading**: busybox `modprobe` loads `ioatdma` (plus its `dca`
   dependency) from the depmod-generated `modules.dep`.
5. **Force bind**: `driver_override` + `bind` still bypasses the PCI ID table
   at the pinned kernel (this is the mechanism syzbot used).
6. **Console**: the 8250 serial console is `ttyS0` on q35 with `-nographic`.
7. **Shutdown**: `panic=-1` + `-no-reboot` makes QEMU exit right after the
   oops and the serial log is complete; `poweroff -f` works for the patched
   run; the guest watchdog and the host `timeout` are only backstops.
8. **Patch format**: `patches/*.patch` are `git format-patch`/`git diff`
   style patches that apply cleanly to the pinned tree with `git apply`.
9. **Toolchain**: the kernel builds with the runner's GCC after disabling
   `CONFIG_WERROR`; `CONFIG_DEBUG_INFO_NONE=y` keeps the build fast.
10. **busybox**: `busybox-static` provides a static binary; a dynamically
    linked busybox is rejected by `make-initramfs.sh`.
11. **CR2 arithmetic**: `PIO_OFFSET` is `0x10000` on x86 (`CONFIG_GENERIC_IOMAP`)
    and `IOAT_VER_OFFSET` is `0x8`; if either changes upstream the CR2 check
    fails loudly instead of silently passing.

## Timeouts

- Job: 150 min, kernel build step: 120 min.
- Guest watchdog: 180 s (`IOAT_WATCHDOG_SECS`).
- Host QEMU timeout: 600 s (`QEMU_TIMEOUT`).

## Artifacts

Each matrix job uploads `serial.log` and the kernel `.config` as
`serial-baseline` / `serial-patched` (14 days).
