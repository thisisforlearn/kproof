#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Minimal guest finisher for the ACPI _EJD type-confusion harness
# (findings8/fix-acpi.md; ci/README.md).
#
# There is nothing to trigger in the guest: the crafted SSDT is
# attached by QEMU (-acpitable, run-qemu.sh acpi legs only) and its
# \_SB.DEV0 _EJD method is evaluated during boot-time ACPI scan
# (acpi_bus_attach() -> acpi_bus_get_ejd()), before /init starts.
# On the baseline kernel the guest panics during that scan and
# never reaches this script; on the patched kernel _EJD is ignored
# (AE_TYPE) and DEV0 enumerates normally. This script therefore
# only proves the guest booted far enough to reach /init AND that
# the SSDT device is present in sysfs, then powers off. The
# host-side checker (check-log.sh expect-acpi-clean) gates on the
# presence marker + the "done" marker below; a clean boot without
# the device (SSDT not attached) cannot pass.
#
# NOTE: busybox ash; use `set -u` only (no set -e), as in
# repro-sbitmap-kunit.sh, so a failed mount cannot take the
# finisher down before it logs and powers off.
set -u

export PATH=/bin
WATCHDOG_SECS=180
MARK="KPROOF-REPRO:"

log() { printf '%s %s\n' "$MARK" "$*"; }

# --- watchdog --------------------------------------------------------------
# Same pattern as repro-sbitmap-kunit.sh (180s subshell): if anything
# below hangs, this still powers the guest off so the host QEMU
# timeout is not the thing that ends the run.
(
    sleep "$WATCHDOG_SECS"
    log "watchdog fired after ${WATCHDOG_SECS}s"
    poweroff -f
) &
WATCHDOG_PID=$!
log "watchdog armed (${WATCHDOG_SECS}s, pid $WATCHDOG_PID)"

# --- pseudo filesystems ----------------------------------------------------
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true

log "guest reached init (ACPI scan of the crafted SSDT already ran during boot)"

# --- crafted SSDT device must be present -----------------------------------
found=""
for dev in /sys/bus/acpi/devices/*; do
    [ -f "$dev/hid" ] || continue
    hid=$(cat "$dev/hid" 2>/dev/null || true)
    if [ "$hid" = "INT0001" ]; then
        found="$dev"
        break
    fi
done

if [ -n "$found" ]; then
    log "acpi-device-present path=$found hid=INT0001"
    log "done"
else
    # No done marker: the patched-leg checker must fail on this
    # (SSDT missing/not loaded is a harness setup failure, not a
    # clean pass). Log the inventory for triage, then power off.
    log "acpi-device-absent (no INT0001 device under /sys/bus/acpi/devices)"
    ls /sys/bus/acpi/devices 2>/dev/null || true
fi
poweroff -f
