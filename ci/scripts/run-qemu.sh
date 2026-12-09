#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Boot the built kernel + initramfs in QEMU and capture the serial
# console. QEMU supplies an emulated PCI device with an I/O-port BAR0
# (ne2k_pci by default; its BAR0 is an IORESOURCE_IO BAR) -- that is
# the device the guest force-binds intel-qep to.
#
# Required environment:
#   KERNEL_IMAGE    - path to arch/x86/boot/bzImage
#   INITRAMFS_IMAGE - path to the initramfs cpio.gz
#
# Optional environment:
#   SERIAL_LOG      - serial console log (default: ./serial.log; truncated
#                     to empty at startup so a stale log from an earlier
#                     run can never be evaluated)
#   QEMU_TIMEOUT    - host-side wall-clock limit in seconds (default: 600;
#                     the workflow overrides this to 900 for the patched
#                     leg under TCG -- audit M5)
#   QEMU            - qemu binary (default: qemu-system-x86_64)
#   QEMU_MEM        - guest RAM (default: 512M)
#   QEMU_PCI_DEVICE - emulated PCI device with an I/O-port BAR0
#                     (default: ne2k_pci; alternatives with an IO BAR0:
#                     rtl8139, piix3-ide)
#   QEMU_DEBUG_LOG  - QEMU -d log file (default: qemu-debug.log)
#   QEMU_EXTRA_D    - extra comma-separated QEMU -d flags appended to the
#                     default `int,guest_errors` (default: empty). Opt-in
#                     diagnostic only: instruction-trace flags log every
#                     translated block and can eat the timeout, the disk,
#                     and artifact budget (audit B1) -- never set this in
#                     the default workflow.
set -euo pipefail

: "${KERNEL_IMAGE:?KERNEL_IMAGE must point at the built bzImage}"
: "${INITRAMFS_IMAGE:?INITRAMFS_IMAGE must point at the initramfs image}"

SERIAL_LOG="${SERIAL_LOG:-serial.log}"
QEMU_TIMEOUT="${QEMU_TIMEOUT:-600}"
QEMU="${QEMU:-qemu-system-x86_64}"
QEMU_MEM="${QEMU_MEM:-512M}"
QEMU_PCI_DEVICE="${QEMU_PCI_DEVICE:-ne2k_pci}"
QEMU_DEBUG_LOG="${QEMU_DEBUG_LOG:-qemu-debug.log}"
QEMU_EXTRA_D="${QEMU_EXTRA_D:-}"

# Truncate the serial log before any check that can fail, so a stale log
# from a previous run can never survive into evaluation (audit m4-class
# stale-log hazard): if QEMU is missing or the images are absent, the
# evaluate step sees an empty log, not last run's passing one.
mkdir -p "$(dirname "$SERIAL_LOG")"
: > "$SERIAL_LOG"

command -v "$QEMU" >/dev/null 2>&1 || { echo "::error::$QEMU not found" >&2; exit 127; }
"$QEMU" --version | head -n 1
[ -f "$KERNEL_IMAGE" ] || { echo "::error::$KERNEL_IMAGE not found" >&2; exit 1; }
[ -f "$INITRAMFS_IMAGE" ] || { echo "::error::$INITRAMFS_IMAGE not found" >&2; exit 1; }

# Default debug flags are deliberately minimal (audit B1): the
# instruction-trace flag logs every translated block and can eat the TCG
# timeout/disk. Extra flags are appended only when QEMU_EXTRA_D is
# explicitly set (see header).
QEMU_DEBUG_FLAGS="int,guest_errors"
if [ -n "$QEMU_EXTRA_D" ]; then
    QEMU_DEBUG_FLAGS="$QEMU_DEBUG_FLAGS,$QEMU_EXTRA_D"
fi

qemu_args=(
    # Pin the i440FX machine family explicitly: `pc` is QEMU's rolling
    # alias for the newest i440FX machine, so the revision follows the
    # runner's QEMU version -- the family is pinned (not pc vs q35),
    # not an exact versioned pc-i440fx-<ver> (audit2 m4).
    -machine pc
    -m "$QEMU_MEM"
    -smp 2
    -cpu max
    -kernel "$KERNEL_IMAGE"
    -initrd "$INITRAMFS_IMAGE"
    -append "console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 panic=-1 oops=panic loglevel=7"
    # PCI device with an I/O-port BAR0 (IORESOURCE_IO, start != 0): the
    # guest force-binds intel-qep to it. romfile= disables the option
    # ROM (ioat-era proven args). -nic none stays so no default NIC is
    # added on top of this device.
    -device "${QEMU_PCI_DEVICE},romfile="
    -nic none
    -nographic
    -no-reboot
    -d "$QEMU_DEBUG_FLAGS"
    -D "$QEMU_DEBUG_LOG"
)

echo "Running: $QEMU ${qemu_args[*]}"
echo "Serial console -> $SERIAL_LOG"
echo "QEMU debug log -> $QEMU_DEBUG_LOG"

# -nographic multiplexes the serial console onto stdio. The guest is
# expected to power off (patched) or panic+reboot (baseline); -no-reboot
# makes QEMU exit instead of rebooting. timeout is the last-resort guard.
set +e
timeout --signal=TERM --kill-after=20 "$QEMU_TIMEOUT" \
    "$QEMU" "${qemu_args[@]}" >"$SERIAL_LOG" 2>&1
rc=$?
set -e

case "$rc" in
    0)   echo "QEMU exited normally" ;;
    124) echo "QEMU was killed after the ${QEMU_TIMEOUT}s timeout" ;;
    137) echo "QEMU was force-killed after the ${QEMU_TIMEOUT}s timeout" ;;
    *)   echo "QEMU exited with status $rc" ;;
esac

exit "$rc"
