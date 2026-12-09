#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Guest-side reproducer for the intel_qep_probe() I/O-port BAR0 fault
# (findings2/pci-bar-pattern.md §1).
#
# Adaptation of the proven ioat guest driver (git history:
# ci/scripts/repro-ioat.sh, commits 21cad7f..58ddda9, which produced a
# green baseline-oops/patched-clean proof for the identical BAR pattern):
# the same child-shell bind pattern, the same ${start#0x} stripping fix
# from 58ddda9, the same 180s watchdog. Differences: intel-qep is built
# into the kernel (=y, no module to load) and the raw accessor offset is
# INTEL_QEPCON (0x00), so EXPECTED_CR2 = BAR0 + 0x10000 + 0x0.
#
# Runs as root inside the initramfs (invoked by /init). It:
#   1. verifies the built-in intel-qep driver is registered
#      (/sys/bus/pci/drivers/intel-qep exists),
#   2. finds the first PCI device whose BAR0 is an IORESOURCE_IO BAR
#      with start != 0 (QEMU supplies ne2k_pci, BAR0 = I/O ports),
#   3. unbinds its current driver, sets driver_override=intel-qep, and
#      force-binds intel-qep from a child shell.
# On the baseline kernel intel_qep_probe() maps BAR0 with
# pcim_iomap_region() (getting a raw I/O-port cookie) and immediately
# dereferences it via intel_qep_readl(INTEL_QEPCON=0x00) in
# intel_qep_init() -> page fault -> panic (panic_on_oops=1). On the
# patched kernel the probe rejects the non-MEM BAR before iomapping,
# the bind write fails (rc != 0), and this script prints "done" and
# powers off.
#
# NOTE: this runs under busybox ash, whose pipefail support is not
# guaranteed, so it uses `set -u` only. Every command that is allowed
# to fail is guarded explicitly; there is no `set -e`, so a failed bind
# (the patched case) cannot take PID 1's shell down via the child.
set -u

export PATH=/bin
WATCHDOG_SECS="${INTEL_QEP_WATCHDOG_SECS:-180}"
MARK="INTEL-QEP-REPRO:"

log() { printf '%s %s\n' "$MARK" "$*"; }

# --- watchdog --------------------------------------------------------------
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

# --- panic on oops ---------------------------------------------------------
# Subshell form (f2fs v5 lesson): a redirection failure on a builtin in the
# main shell must never kill PID 1's child driver before it can log.
# Without panic_on_oops a baseline oops could be non-fatal and the run
# would be ambiguous; with it, the guest panics right after the BUG and
# QEMU (-no-reboot) exits. A failed write is logged loudly.
if ( echo 1 > /proc/sys/kernel/panic_on_oops ) 2>/dev/null; then
    log "panic_on_oops=1 set"
else
    log "ERROR: cannot set panic_on_oops=1"
fi

# --- preflight -------------------------------------------------------------
# intel-qep is built in (=y; build-kernel.sh asserts CONFIG_INTEL_QEP=y
# exactly, never =m). If it were a module, nothing would be registered
# here and binding via driver_override would silently do nothing --
# fail loud instead.
if [ -d /sys/bus/pci/drivers/intel-qep ]; then
    log "preflight ok: /sys/bus/pci/drivers/intel-qep present (built-in driver registered)"
else
    log "ERROR: /sys/bus/pci/drivers/intel-qep missing (intel-qep not built-in? CONFIG_INTEL_QEP must be =y)"
    ls -l /sys/bus/pci/drivers 2>/dev/null || true
    poweroff -f
    exit 1
fi

# setsid is required so the bind runs in the child's own session: an
# oops in the write() path must never take PID 1 down with it.
if command -v setsid >/dev/null 2>&1; then
    log "preflight ok: setsid available"
else
    log "ERROR: setsid not available (initramfs applet missing)"
    poweroff -f
    exit 1
fi

# --- find a PCI device with an I/O-port BAR0 --------------------------------
# /sys/bus/pci/devices/<bdf>/resource line 0 is "start end flags" in hex.
# IORESOURCE_IO is 0x100. Prints the BAR0 start on success. The ${var#0x}
# stripping is the ioat fix from 58ddda9: the kernel prints "0x%016llx"
# values, and $((0x0x...)) would be a syntax error in ash.
bar0_io_start() {
    _start=""
    _flags=""
    _end=""
    _rest=""
    _res="$1/resource"
    [ -r "$_res" ] || return 1
    read -r _start _end _flags _rest < "$_res" || return 1
    [ -n "${_start:-}" ] || return 1
    [ -n "${_flags:-}" ] || return 1
    _start=${_start#0x}
    _flags=${_flags#0x}
    case "$_start" in ''|*[!0-9a-fA-F]*) return 1 ;; esac
    case "$_flags" in ''|*[!0-9a-fA-F]*) return 1 ;; esac
    _start=$((0x$_start))
    _flags=$((0x$_flags))
    [ "$_start" -ne 0 ] || return 1
    [ $(( _flags & 0x100 )) -ne 0 ] || return 1
    printf '%d\n' "$_start"
}

TARGET=""
BAR0=0
for dev in /sys/bus/pci/devices/*; do
    if start=$(bar0_io_start "$dev"); then
        TARGET="$dev"
        BAR0="$start"
        break
    fi
done

if [ -z "$TARGET" ]; then
    log "ERROR: no PCI device with an I/O-port BAR0 (start != 0) found"
    ls -l /sys/bus/pci/devices 2>/dev/null || true
    poweroff -f
    exit 1
fi

DEVNAME=$(basename "$TARGET")
# intel_qep_readl(INTEL_QEPCON) at offset 0x00 on the PIO cookie, where
# pci_iomap() returns port + PIO_OFFSET (0x10000): expected fault
# address = BAR0 + 0x10000 + 0x0. The host checker (check-log.sh)
# parses this marker and compares it against the oops CR2.
EXPECTED_CR2=$((BAR0 + 0x10000 + 0x0))
log "target=$DEVNAME bar0=0x$(printf '%x' "$BAR0") expected_cr2=0x$(printf '%x' "$EXPECTED_CR2")"

# --- steal the device and force-bind intel-qep ------------------------------
if [ -e "$TARGET/driver/unbind" ]; then
    CURRENT_DRIVER=$(basename "$(readlink "$TARGET/driver")")
    log "unbinding $CURRENT_DRIVER from $DEVNAME"
    printf '%s\n' "$DEVNAME" > "$TARGET/driver/unbind" || log "WARN: unbind failed (continuing)"
fi

log "setting driver_override=intel-qep on $DEVNAME"
printf '%s\n' intel-qep > "$TARGET/driver_override"

# Run the bind from a child process in its own session (setsid +
# /bin/sh -c, the ioat v1 child-shell pattern): an oops in the write()
# path kills the faulting task, and we do not want that to be PID 1.
# On the baseline the oops panics the guest (panic_on_oops=1) before
# this returns; on the patched kernel the probe rejects the I/O BAR
# and the bind write returns a non-zero rc.
log "binding intel-qep to $DEVNAME (an oops is expected on baseline)"
setsid /bin/sh -c "printf '%s\n' '$DEVNAME' > /sys/bus/pci/drivers/intel-qep/bind"
BIND_RC=$?
log "bind attempt returned rc=$BIND_RC"

sleep 2
log "still alive after the bind attempt"
log "done"
poweroff -f
