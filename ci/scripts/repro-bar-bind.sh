#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Generic guest driver for the PCI BAR-bind reproducer harness (matrix
# drivers: m_can_pci, intel-ish, dw_mmc_pci). Adapted from the proven
# intel-qep guest driver (ci/scripts/repro-intel-qep.sh, itself adapted
# from the ioat driver): same child-shell bind pattern, same ${var#0x}
# stripping fix, same 180s watchdog, panic_on_oops=1.
#
# Parameters arrive on the kernel command line (run-qemu.sh builds them
# from KPROOF_DRIVER/KPROOF_BAR/KPROOF_OFF/KPROOF_DEVHINT):
#   kproof_driver=<m_can_pci|intel-ish|dw_mmc_pci>
#   kproof_bar=<decimal BAR index, 0..5>
#   kproof_off=<fault offset within the BAR cookie, hex, e.g. 0x38>
#   kproof_devhint=<ne2k|piix3-ide>
# No module loading: every matrix driver is built into the kernel (=y,
# asserted by build-kernel.sh) and registered at boot.
#
# It:
#   1. preflights /sys/bus/pci/drivers/$SYS_DRIVER (built-in) + setsid,
#   2. scans /sys/bus/pci/devices/* for a device whose BAR <bar> is an
#      IORESOURCE_IO BAR (flag 0x100) with start != 0, logging every
#      candidate (bdf, vendor/device, irq, bound driver, BAR start),
#   3. picks per devhint (below), logs the KPROOF-REPRO target marker
#      with expected_cr2 = BAR port + 0x10000 (PIO_OFFSET) + off,
#   4. unbinds the native driver (if any), sets driver_override, and
#      binds the matrix driver from a setsid child shell.
# On the baseline kernel the driver's first raw readl on the PIO cookie
# page-faults -> panic (panic_on_oops=1). On the patched kernel the
# probe rejects the non-MEM BAR, the bind write returns rc != 0, and
# this script prints "done" and powers off.
#
# NOTE: busybox ash; use `set -u` only (no set -e, no pipefail): every
# fallible command is guarded so the patched (bind fails) path cannot
# take PID 1's shell down.
set -u

export PATH=/bin
WATCHDOG_SECS=180
MARK="KPROOF-REPRO:"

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
# Subshell form (f2fs v5 lesson): a redirection failure on a builtin in
# the main shell must never kill PID 1's child driver before it can log.
if ( echo 1 > /proc/sys/kernel/panic_on_oops ) 2>/dev/null; then
    log "panic_on_oops=1 set"
else
    log "ERROR: cannot set panic_on_oops=1"
fi

# --- parameters from /proc/cmdline -----------------------------------------
CMDLINE=$(cat /proc/cmdline 2>/dev/null || true)
DRIVER_KEY=""
BAR=""
OFF=""
DEVHINT=""
for tok in $CMDLINE; do
    case "$tok" in
        kproof_driver=*)   DRIVER_KEY=${tok#kproof_driver=} ;;
        kproof_bar=*)      BAR=${tok#kproof_bar=} ;;
        kproof_off=*)      OFF=${tok#kproof_off=} ;;
        kproof_devhint=*)  DEVHINT=${tok#kproof_devhint=} ;;
    esac
done

case "$BAR" in
    ''|*[!0-9]*)
        log "ERROR: kproof_bar missing or not decimal (got '$BAR')"
        poweroff -f; exit 1 ;;
esac
if [ "$BAR" -gt 5 ]; then
    log "ERROR: kproof_bar=$BAR out of range (0..5)"
    poweroff -f; exit 1
fi

# kproof_off is hex, with or without a 0x prefix.
_offhex="$OFF"
case "$_offhex" in
    0x*|0X*) _offhex=${_offhex#??} ;;
esac
case "$_offhex" in
    ''|*[!0-9a-fA-F]*)
        log "ERROR: kproof_off missing or not hex (got '$OFF')"
        poweroff -f; exit 1 ;;
esac
OFF_DEC=$((0x$_offhex))

case "$DEVHINT" in
    ne2k|piix3-ide) ;;
    *)
        log "ERROR: kproof_devhint must be ne2k or piix3-ide (got '$DEVHINT')"
        poweroff -f; exit 1 ;;
esac

# Matrix key -> sysfs PCI driver name. intel-ish is the harness key;
# the driver's .name is KBUILD_MODNAME (composite intel-ish-ipc in
# drivers/hid/intel-ish-hid/Makefile; kbuild may render it with
# underscores, so resolve against the registered name below).
# (drivers/hid/intel-ish-hid/ipc/pci-ish.c:469-472, probe ish_probe).
case "$DRIVER_KEY" in
    m_can_pci)   SYS_DRIVER=m_can_pci ;;
    intel-ish)   SYS_DRIVER=intel-ish-ipc ;;
    dw_mmc_pci)  SYS_DRIVER=dw_mmc_pci ;;
    *)
        log "ERROR: kproof_driver must be m_can_pci, intel-ish or dw_mmc_pci (got '$DRIVER_KEY')"
        poweroff -f; exit 1 ;;
esac
# Resolve hyphen/underscore rendering of the registered driver name.
if [ ! -d "/sys/bus/pci/drivers/$SYS_DRIVER" ]; then
    for _cand in intel_ish_ipc intel_ish_hid_ipc; do
        if [ -d "/sys/bus/pci/drivers/$_cand" ]; then
            log "driver name resolved: $SYS_DRIVER -> $_cand"
            SYS_DRIVER="$_cand"
            break
        fi
    done
fi
log "params: driver_key=$DRIVER_KEY sys_driver=$SYS_DRIVER bar=$BAR off=0x$_offhex devhint=$DEVHINT"

# --- preflight -------------------------------------------------------------
# The matrix driver is built in (=y; build-kernel.sh asserts the exact
# symbol). If it were a module, nothing would be registered here and
# binding via driver_override would silently do nothing -- fail loud.
if [ -d "/sys/bus/pci/drivers/$SYS_DRIVER" ]; then
    log "preflight ok: /sys/bus/pci/drivers/$SYS_DRIVER present (built-in driver registered)"
else
    log "ERROR: /sys/bus/pci/drivers/$SYS_DRIVER missing ($SYS_DRIVER not built-in?)"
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

# --- find PCI devices with an I/O-port BAR <bar> ----------------------------
# /sys/bus/pci/devices/<bdf>/resource line <bar+1> is "start end flags"
# in hex. IORESOURCE_IO is 0x100. Prints the BAR start (decimal) on
# success. ${var#0x} stripping: the kernel prints 0x%016llx values and
# $((0x0x...)) would be a syntax error in ash (ioat fix pattern).
bar_io_start() {
    _dev="$1"
    _bar="$2"
    _want=$((_bar + 1))
    _n=0
    _start=""
    _flags=""
    [ -r "$_dev/resource" ] || return 1
    while read -r _line || [ -n "${_line:-}" ]; do
        _n=$((_n + 1))
        [ "$_n" -eq "$_want" ] || continue
        set -- $_line
        _start=${1#0x}
        _flags=${3#0x}
        case "$_start" in ''|*[!0-9a-fA-F]*) return 1 ;; esac
        case "$_flags" in ''|*[!0-9a-fA-F]*) return 1 ;; esac
        _start=$((0x$_start))
        _flags=$((0x$_flags))
        [ "$_start" -ne 0 ] || return 1
        [ $(( _flags & 0x100 )) -ne 0 ] || return 1
        printf '%d\n' "$_start"
        return 0
    done < "$_dev/resource"
    return 1
}

# Preference tiers:
#   ne2k hint (m_can_pci, intel-ish; both need INTx before the fault):
#     tier 1: bound driver name contains "ne2k" or "8139", or
#             vendor/device is a known QEMU NIC id (10ec:8029 ne2k_pci,
#             10ec:8139 rtl8139, 8086:100f), with irq != 0.
#     tier 2: first IO-BAR candidate with irq != 0 (INTx capable).
#     No fallback to a non-INTx device: pci_alloc_irq_vectors() would
#     fail before the BAR access and could masquerade as the patched
#     clean-reject on the baseline too.
#   piix3-ide hint (dw_mmc_pci; no IRQ gate before the fault):
#     tier 1: vendor/device 8086:7010 (PIIX3 IDE, integrated in the
#             QEMU pc machine; BAR2 = secondary IDE command port).
#     tier 2: first IO-BAR candidate.
FIRST=""
FIRST_START=0
FIRST_INTX=""
FIRST_INTX_START=0
PREF=""
PREF_START=0

for dev in /sys/bus/pci/devices/*; do
    [ -d "$dev" ] || continue
    start=$(bar_io_start "$dev" "$BAR") || continue

    devname=$(basename "$dev")
    vendor=$(cat "$dev/vendor" 2>/dev/null || printf '?')
    device=$(cat "$dev/device" 2>/dev/null || printf '?')
    irq=$(cat "$dev/irq" 2>/dev/null || printf '?')
    curdrv=""
    if [ -e "$dev/driver" ]; then
        curdrv=$(basename "$(readlink "$dev/driver")")
    fi
    log "candidate=$devname vendor=$vendor device=$device irq=$irq driver=${curdrv:-none} bar${BAR}=0x$(printf '%x' "$start")"

    if [ -z "$FIRST" ]; then
        FIRST="$dev"
        FIRST_START="$start"
    fi

    irq_dec=0
    case "$irq" in
        ''|*[!0-9]*) irq_dec=0 ;;
        *) irq_dec="$irq" ;;
    esac
    if [ "$irq_dec" -ne 0 ] && [ -z "$FIRST_INTX" ]; then
        FIRST_INTX="$dev"
        FIRST_INTX_START="$start"
    fi

    v=${vendor#0x}
    d=${device#0x}
    case "$DEVHINT" in
        ne2k)
            is_pref=0
            case "$curdrv" in
                *ne2k*|*8139*) is_pref=1 ;;
            esac
            case "$v:$d" in
                10ec:8029|10ec:8139|8086:100f) is_pref=1 ;;
            esac
            if [ "$is_pref" -eq 1 ] && [ "$irq_dec" -ne 0 ] && [ -z "$PREF" ]; then
                PREF="$dev"
                PREF_START="$start"
            fi
            ;;
        piix3-ide)
            if [ "$v" = "8086" ] && [ "$d" = "7010" ] && [ -z "$PREF" ]; then
                PREF="$dev"
                PREF_START="$start"
            fi
            ;;
    esac
done

TARGET=""
PORT=0
if [ -n "$PREF" ]; then
    TARGET="$PREF"
    PORT="$PREF_START"
elif [ "$DEVHINT" = "ne2k" ]; then
    if [ -n "$FIRST_INTX" ]; then
        TARGET="$FIRST_INTX"
        PORT="$FIRST_INTX_START"
    else
        log "ERROR: no INTx-capable PCI device with an I/O-port BAR$BAR (irq != 0) found"
        ls -l /sys/bus/pci/devices 2>/dev/null || true
        poweroff -f
        exit 1
    fi
else
    if [ -n "$FIRST" ]; then
        TARGET="$FIRST"
        PORT="$FIRST_START"
    else
        log "ERROR: no PCI device with an I/O-port BAR$BAR (start != 0) found"
        ls -l /sys/bus/pci/devices 2>/dev/null || true
        poweroff -f
        exit 1
    fi
fi

DEVNAME=$(basename "$TARGET")
_chosen_vendor=$(cat "$TARGET/vendor" 2>/dev/null || printf '?')
_chosen_device=$(cat "$TARGET/device" 2>/dev/null || printf '?')
_chosen_irq=$(cat "$TARGET/irq" 2>/dev/null || printf '?')
_chosen_drv="none"
if [ -e "$TARGET/driver" ]; then
    _chosen_drv=$(basename "$(readlink "$TARGET/driver")")
fi
log "chosen target=$DEVNAME vendor=$_chosen_vendor device=$_chosen_device irq=$_chosen_irq bound_driver=$_chosen_drv devhint=$DEVHINT"

# Expected fault address: pci_iomap() returns port + PIO_OFFSET
# (0x10000) for an IO BAR; the raw accessor dereferences cookie + off.
# e.g. m_can_pci off 0x00 (CREL), intel-ish off 0x38 (IPC_REG_HOST_COMM),
# dw_mmc_pci off 0x70 (SDMMC_HCON). The host checker (check-log.sh)
# parses this marker and compares it against the oops CR2.
EXPECTED_CR2=$((PORT + 0x10000 + OFF_DEC))
log "target=$DEVNAME bar${BAR}=0x$(printf '%x' "$PORT") expected_cr2=0x$(printf '%x' "$EXPECTED_CR2") driver=$SYS_DRIVER"

# --- steal the device and force-bind the matrix driver ----------------------
if [ -e "$TARGET/driver/unbind" ]; then
    CURRENT_DRIVER=$(basename "$(readlink "$TARGET/driver")")
    log "unbinding $CURRENT_DRIVER from $DEVNAME"
    printf '%s\n' "$DEVNAME" > "$TARGET/driver/unbind" || log "WARN: unbind failed (continuing)"
fi

log "setting driver_override=$SYS_DRIVER on $DEVNAME"
printf '%s\n' "$SYS_DRIVER" > "$TARGET/driver_override"

# Run the bind from a child process in its own session (setsid +
# /bin/sh -c, the ioat/intel-qep child-shell pattern): an oops in the
# write() path kills the faulting task, and we do not want that to be
# PID 1. On the baseline the oops panics the guest (panic_on_oops=1)
# before this returns; on the patched kernel the probe rejects the
# I/O BAR and the bind write returns a non-zero rc. Only if this path
# completes do we print "done" below (the patched case).
log "binding $SYS_DRIVER to $DEVNAME (an oops is expected on baseline)"
setsid /bin/sh -c "printf '%s\n' '$DEVNAME' > /sys/bus/pci/drivers/$SYS_DRIVER/bind"
BIND_RC=$?
log "bind attempt returned rc=$BIND_RC"

sleep 2
log "still alive after the bind attempt"
log "done"
poweroff -f
