#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Boot the built kernel + initramfs in QEMU and capture the serial console.
#
# Required environment:
#   KERNEL_IMAGE    - path to arch/x86/boot/bzImage
#   INITRAMFS_IMAGE - path to the initramfs cpio.gz
#
# Optional environment:
#   SERIAL_LOG      - serial console log (default: ./serial.log)
#   QEMU_TIMEOUT    - host-side wall-clock limit in seconds (default: 600)
#   QEMU            - qemu binary (default: qemu-system-x86_64)
#   QEMU_MEM        - guest RAM (default: 512M; low RAM helps provoke the
#                     icache-shrinker eviction route)
#   QEMU_DEBUG_LOG  - QEMU -d log file (default: qemu-debug.log)
set -euo pipefail

: "${KERNEL_IMAGE:?KERNEL_IMAGE must point at the built bzImage}"
: "${INITRAMFS_IMAGE:?INITRAMFS_IMAGE must point at the initramfs image}"

SERIAL_LOG="${SERIAL_LOG:-serial.log}"
QEMU_TIMEOUT="${QEMU_TIMEOUT:-600}"
QEMU="${QEMU:-qemu-system-x86_64}"
QEMU_MEM="${QEMU_MEM:-512M}"
QEMU_DEBUG_LOG="${QEMU_DEBUG_LOG:-qemu-debug.log}"

command -v "$QEMU" >/dev/null 2>&1 || { echo "::error::$QEMU not found" >&2; exit 127; }
"$QEMU" --version | head -n 1
[ -f "$KERNEL_IMAGE" ] || { echo "::error::$KERNEL_IMAGE not found" >&2; exit 1; }
[ -f "$INITRAMFS_IMAGE" ] || { echo "::error::$INITRAMFS_IMAGE not found" >&2; exit 1; }

qemu_args=(
    -m "$QEMU_MEM"
    -smp 2
    -cpu max
    -kernel "$KERNEL_IMAGE"
    -initrd "$INITRAMFS_IMAGE"
    -append "console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 panic=-1 oops=panic loglevel=7"
    -nic none
    -nographic
    -no-reboot
    -d int,guest_errors,in_asm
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
