#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Guest driver for the plx_dma fault-on-unbind reproducer harness
# (findings4/plx-dma.md; fix patches/plx-dma-bar-fix.patch). Adapted
# from the proven generic BAR-bind guest driver
# (ci/scripts/repro-bar-bind.sh): same device-scan / devhint logic,
# same ${var#0x} stripping fix, same setsid child-shell bind pattern,
# same 180s watchdog, panic_on_oops=1.
#
# Parameters arrive on the kernel command line (run-qemu.sh builds them
# from KPROOF_DRIVER/KPROOF_BAR/KPROOF_OFF/KPROOF_DEVHINT):
#   kproof_driver=plx_dma
#   kproof_bar=0
#   kproof_off=0x238
#   kproof_devhint=ne2k
# No module loading: plx_dma is built into the kernel (=y, asserted by
# build-kernel.sh: CONFIG_PLX_DMA=y) and registered at boot.
#
# Why two phases (bind + unbind) where the generic BAR harness needs
# only the bind: plx_dma_probe() never dereferences the BAR. On the
# baseline kernel it maps BAR0 via pcim_iomap_regions() (a stored PIO
# cookie for an I/O BAR, plx_dma.c:511), registers the dmaengine
# device, and returns 0 -- the bind write SUCCEEDS. The cookie is first
# dereferenced on sysfs unbind: plx_dma_remove() (plx_dma.c:606) calls
# __plx_dma_stop() unguarded, whose first access is
# readl(bar + PLX_REG_CTRL) at plx_dma.c:203 (PLX_REG_CTRL = 0x238,
# plx_dma.c:29). So:
#
#   1. preflight /sys/bus/pci/drivers/plx_dma (built-in) + setsid,
#   2. scan /sys/bus/pci/devices/* for a device whose BAR0 is an
#      IORESOURCE_IO BAR (flag 0x100) with start != 0, preferring an
#      INTx-capable ne2k/8139-class NIC (probe's
#      pci_alloc_irq_vectors() gate; same tiers as repro-bar-bind.sh),
#   3. log the KPROOF-REPRO target marker with
#      expected_cr2 = BAR port + 0x10000 (PIO_OFFSET) + 0x238,
#   4. unbind the native driver (if any), set driver_override=plx_dma,
#      and bind from a setsid child shell:
#        - bind rc != 0 (patched: probe rejects the non-MEM BAR0 with
#          -ENODEV before pcim_iomap_regions()): log
#          "patched-bind-rejected", skip the unbind trigger, print
#          "done", power off.
#        - bind rc == 0 (baseline: probe stored the PIO cookie):
#          trigger the fault with a root sysfs unbind from a setsid
#          child shell. On the baseline the readl in __plx_dma_stop()
#          page-faults -> panic (panic_on_oops=1 + oops=panic), so the
#          "done" marker below is never reached. If the unbind ever
#          returns without faulting (remove path changes), the guest
#          completes and prints "done" -- and the host crash-mode
#          checker (check-log.sh expect-crash) then FAILS loudly for
#          lack of the BUG/RIP/CR2 signature. That asymmetry is by
#          design: a no-fault baseline proves nothing.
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

if [ "$DRIVER_KEY" != "plx_dma" ]; then
    log "ERROR: kproof_driver must be plx_dma (got '$DRIVER_KEY')"
    poweroff -f; exit 1
fi

case "$BAR" in
    ''|*[!0-9]*)
        log "ERROR: kproof_bar missing or not decimal (got '$BAR')"
        poweroff -f; exit 1 ;;
esac
# plx_dma_probe() maps BAR0 only (pcim_iomap_regions(pdev, 1, ...),
# plx_dma.c:570), so any other BAR index cannot reach the fault here.
if [ "$BAR" -ne 0 ]; then
    log "ERROR: kproof_bar must be 0 for plx_dma (got $BAR)"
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
# PLX_REG_CTRL (plx_dma.c:29) is the first register __plx_dma_stop()
# dereferences (plx_dma.c:203) and the offset the host checker ties
# the oops CR2 to; anything else is a harness bug, not a variant.
if [ "$OFF_DEC" -ne 568 ]; then
    log "ERROR: kproof_off must be 0x238 (PLX_REG_CTRL) for plx_dma (got '$OFF')"
    poweroff -f; exit 1
fi

case "$DEVHINT" in
    ne2k) ;;
    *)
        log "ERROR: kproof_devhint must be ne2k for plx_dma (got '$DEVHINT')"
        poweroff -f; exit 1 ;;
esac

SYS_DRIVER=plx_dma
log "params: driver_key=$DRIVER_KEY sys_driver=$SYS_DRIVER bar=$BAR off=0x$_offhex devhint=$DEVHINT"

# --- preflight -------------------------------------------------------------
# plx_dma is built in (=y; build-kernel.sh asserts the exact symbol).
# If it were a module, nothing would be registered here and binding via
# driver_override would silently do nothing -- fail loud.
if [ -d "/sys/bus/pci/drivers/$SYS_DRIVER" ]; then
    log "preflight ok: /sys/bus/pci/drivers/$SYS_DRIVER present (built-in driver registered)"
else
    log "ERROR: /sys/bus/pci/drivers/$SYS_DRIVER missing ($SYS_DRIVER not built-in?)"
    ls -l /sys/bus/pci/drivers 2>/dev/null || true
    poweroff -f
    exit 1
fi

# setsid is required so the bind/unbind run in the child's own session:
# an oops in the write() path must never take PID 1 down with it.
if command -v setsid >/dev/null 2>&1; then
    log "preflight ok: setsid available"
else
    log "ERROR: setsid not available (initramfs applet missing)"
    poweroff -f
    exit 1
fi

# --- find PCI devices with an I/O-port BAR0 ---------------------------------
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

# Preference tiers (copied from repro-bar-bind.sh, ne2k hint only;
# plx_dma_probe() needs pci_alloc_irq_vectors() to succeed BEFORE the
# BAR is ever dereferenced on unbind, so an INTx-capable target is a
# hard requirement, not a preference):
#   tier 1: bound driver name contains "ne2k" or "8139", or
#           vendor/device is a known QEMU NIC id (10ec:8029 ne2k_pci,
#           10ec:8139 rtl8139, 8086:100f), with irq != 0.
#   tier 2: first IO-BAR candidate with irq != 0 (INTx capable).
# No fallback to a non-INTx device: pci_alloc_irq_vectors() would fail
# in probe (-ENODEV-ish) before the cookie is stored and could
# masquerade as the patched clean-reject on the baseline too.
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
done

TARGET=""
PORT=0
if [ -n "$PREF" ]; then
    TARGET="$PREF"
    PORT="$PREF_START"
elif [ -n "$FIRST_INTX" ]; then
    TARGET="$FIRST_INTX"
    PORT="$FIRST_INTX_START"
else
    log "ERROR: no INTx-capable PCI device with an I/O-port BAR$BAR (irq != 0) found"
    ls -l /sys/bus/pci/devices 2>/dev/null || true
    poweroff -f
    exit 1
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
# (0x10000) for an IO BAR; __plx_dma_stop() dereferences cookie +
# PLX_REG_CTRL (0x238) on unbind. The host checker (check-log.sh,
# expect-crash CR2 gate) parses this marker and compares it against
# the oops CR2 -- same format as repro-bar-bind.sh.
EXPECTED_CR2=$((PORT + 0x10000 + OFF_DEC))
log "target=$DEVNAME bar${BAR}=0x$(printf '%x' "$PORT") expected_cr2=0x$(printf '%x' "$EXPECTED_CR2") driver=$SYS_DRIVER"

# --- steal the device and force-bind plx_dma --------------------------------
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
# PID 1. Probe never touches the BAR, so on the baseline this returns
# rc=0 with the poisoned cookie stored; on the patched kernel the
# probe rejects the I/O BAR0 (-ENODEV) and the bind write returns
# rc != 0 -- which is the patched-leg proof (see the branch below).
log "binding $SYS_DRIVER to $DEVNAME"
setsid /bin/sh -c "printf '%s\n' '$DEVNAME' > /sys/bus/pci/drivers/$SYS_DRIVER/bind"
BIND_RC=$?
log "bind attempt returned rc=$BIND_RC"

if [ "$BIND_RC" -ne 0 ]; then
    # Patched kernel: probe rejected the non-MEM BAR0 before
    # pcim_iomap_regions(), so the device was never bound and there is
    # nothing to unbind. Skip the unbind trigger entirely (writing to
    # the plx_dma unbind file for an unbound device would just return
    # an error and prove nothing about the fix).
    log "patched-bind-rejected: $SYS_DRIVER probe rejected I/O BAR$BAR on $DEVNAME (bind rc=$BIND_RC); skipping unbind trigger"
    sleep 2
    log "still alive after the bind attempt"
    log "done"
    poweroff -f
    exit 0
fi

# Baseline kernel: bind rc=0, plx_dma is registered on a PIO cookie.
# Trigger phase: root sysfs unbind -> plx_dma_remove() ->
# __plx_dma_stop() -> readl(bar + 0x238) (plx_dma.c:606, :203). The
# write runs in a setsid child too, for the same PID-1 reason. On the
# baseline this page-faults and panics the guest (panic_on_oops=1)
# before the child returns, so nothing below executes.
log "bind succeeded (baseline expectation: probe stored the PIO cookie); triggering unbind of $SYS_DRIVER from $DEVNAME (an oops is expected on baseline)"
log "unbind attempt: writing $DEVNAME to /sys/bus/pci/drivers/$SYS_DRIVER/unbind"
setsid /bin/sh -c "printf '%s\n' '$DEVNAME' > /sys/bus/pci/drivers/$SYS_DRIVER/unbind"
UNBIND_RC=$?
log "unbind attempt returned rc=$UNBIND_RC"

# Reached only when the unbind did NOT fault. On a correct baseline
# this never happens (the guest panicked in the write above); on the
# patched kernel this branch is also unreachable (bind was rejected).
# If it is ever reached, log it loudly with the remove-path evidence
# (the kernel prints are already on the serial console; the dmesg tail
# below keeps the relevant lines adjacent to this marker) and fall
# through to "done" -- the host crash-mode checker then fails for lack
# of the BUG/RIP/CR2 signature, which is the intended loud failure.
log "WARN: unbind returned rc=$UNBIND_RC without faulting (expected #PF at cookie+0x238 in __plx_dma_stop/plx_dma_remove on baseline)"
log "dmesg tail follows (remove-path evidence):"
dmesg 2>/dev/null | tail -n 40 || true

sleep 2
log "still alive after the unbind attempt"
log "done"
poweroff -f
