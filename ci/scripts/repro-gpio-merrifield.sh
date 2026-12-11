#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Guest driver for the gpio-merrifield BAR1 probe reproducer harness
# (findings4/gpio-merrifield.md; fix
# patches/gpio-merrifield-bar-fix.patch). Adapted from the proven
# generic BAR-bind guest driver (ci/scripts/repro-bar-bind.sh,
# piix3-ide branch): same device-scan / devhint logic, same
# ${var#0x} stripping fix, same setsid child-shell bind pattern,
# same 180s watchdog, panic_on_oops=1. Unlike repro-plx.sh there is
# no second (unbind) phase: the fault is the FIRST raw access in
# probe itself, so the bind is the whole trigger.
#
# Parameters arrive on the kernel command line (run-qemu.sh builds them
# from KPROOF_DRIVER/KPROOF_BAR/KPROOF_OFF/KPROOF_DEVHINT):
#   kproof_driver=gpio-merrifield
#   kproof_bar=1
#   kproof_off=0x00
#   kproof_devhint=piix3-ide
# No module loading: gpio-merrifield is built into the kernel (=y,
# asserted by build-kernel.sh: CONFIG_GPIO_MERRIFIELD=y) and registered
# at boot.
#
# Probe order in mrfld_gpio_probe() (drivers/gpio/gpio-merrifield.c):
#   pcim_enable_device()                        :77-79
#   base = pcim_iomap_region(pdev, 1, ...)      :81   BAR1 FIRST
#   irq_base = readl(base + 0 * sizeof(u32))    :85   first raw access
#   ...
#   priv->reg_base = pcim_iomap_region(pdev, 0) :96   BAR0 second path
# For an I/O-port BAR1, pci_iomap() returns a PIO port cookie
# (port + PIO_OFFSET 0x10000), not an ioremap, and the readl at :85
# dereferences it. Nothing preempts the fault: the ACPI pinctrl
# lookup (:103) and pci_alloc_irq_vectors(..., PCI_IRQ_ALL_TYPES)
# (:111) are both AFTER :85, and the probe never uses the device id /
# driver_data, so the dummy driver_override id is harmless. Hence
# this guest needs NO INTx-capable target (unlike the ne2k tiers):
#
#   1. preflight /sys/bus/pci/drivers/gpio-merrifield (built-in) + setsid,
#   2. scan /sys/bus/pci/devices/* for a device whose BAR1 is an
#      IORESOURCE_IO BAR (flag 0x100) with start != 0, preferring the
#      piix3-ide (8086:7010; BAR1 = primary IDE command port, 0x1f0
#      in the pc machine), then the first IO-BAR1 candidate,
#   3. log the KPROOF-REPRO target marker with
#      expected_cr2 = BAR1 port + 0x10000 (PIO_OFFSET) + 0x00,
#   4. unbind the native driver (if any), set
#      driver_override=gpio-merrifield, and bind from a setsid child:
#        - baseline: readl(base + 0) at :85 page-faults -> panic
#          (panic_on_oops=1 + oops=panic) mid-bind; "done" never prints.
#        - patched: probe rejects the non-MEM BAR1 with -ENODEV
#          before pcim_iomap_region(), the bind write returns rc != 0,
#          and this script prints "done" and powers off.
#      If the bind ever returned 0 without faulting, this script still
#      prints "done" -- and the host crash-mode checker then FAILS
#      loudly for lack of the BUG/RIP/CR2 signature. That asymmetry is
#      by design: a no-fault baseline proves nothing.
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

if [ "$DRIVER_KEY" != "gpio-merrifield" ]; then
    log "ERROR: kproof_driver must be gpio-merrifield (got '$DRIVER_KEY')"
    poweroff -f; exit 1
fi

case "$BAR" in
    ''|*[!0-9]*)
        log "ERROR: kproof_bar missing or not decimal (got '$BAR')"
        poweroff -f; exit 1 ;;
esac
# mrfld_gpio_probe() iomaps BAR1 first (:81) and readls it at :85, so
# BAR1 is the decisive fault path; any other BAR index cannot reach
# the :85 fault here. (BAR0 at :96 is the secondary path, reached
# only after a MEM BAR1 -- not this harness's trigger.)
if [ "$BAR" -ne 1 ]; then
    log "ERROR: kproof_bar must be 1 for gpio-merrifield (got $BAR)"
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
# The first BAR1 access is readl(base + 0 * sizeof(u32)) at :85, so the
# cookie offset is 0x00; anything else is a harness bug, not a variant.
if [ "$OFF_DEC" -ne 0 ]; then
    log "ERROR: kproof_off must be 0x00 for gpio-merrifield (got '$OFF')"
    poweroff -f; exit 1
fi

case "$DEVHINT" in
    piix3-ide) ;;
    *)
        log "ERROR: kproof_devhint must be piix3-ide for gpio-merrifield (got '$DEVHINT')"
        poweroff -f; exit 1 ;;
esac

# Matrix key -> sysfs PCI driver name. The driver's .name is the
# literal "gpio-merrifield" (drivers/gpio/gpio-merrifield.c:136, in
# the pci_driver struct passed to module_pci_driver at :140), so the
# registered sysfs name is exactly that -- no KBUILD_MODNAME
# resolution is involved (unlike intel-ish-ipc). The underscore
# candidate below is a defensive fallback only, in the same spirit as
# repro-bar-bind.sh's intel-ish name resolution: it fires only if the
# literal name is not registered.
SYS_DRIVER=gpio-merrifield
if [ ! -d "/sys/bus/pci/drivers/$SYS_DRIVER" ]; then
    for _cand in gpio_merrifield; do
        if [ -d "/sys/bus/pci/drivers/$_cand" ]; then
            log "driver name resolved: $SYS_DRIVER -> $_cand"
            SYS_DRIVER="$_cand"
            break
        fi
    done
fi
log "params: driver_key=$DRIVER_KEY sys_driver=$SYS_DRIVER bar=$BAR off=0x$_offhex devhint=$DEVHINT"

# --- preflight -------------------------------------------------------------
# gpio-merrifield is built in (=y; build-kernel.sh asserts the exact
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

# --- find PCI devices with an I/O-port BAR1 ---------------------------------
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

# Preference tiers (copied from repro-bar-bind.sh, piix3-ide hint;
# gpio-merrifield has NO IRQ gate before the :85 fault --
# pci_alloc_irq_vectors is at :111, after it -- so no INTx
# requirement applies, and a non-INTx target cannot masquerade as a
# clean reject):
#   tier 1: vendor/device 8086:7010 (PIIX3 IDE, integrated in the
#           QEMU pc machine; BAR1 = primary IDE command port 0x1f0,
#           BAR2 = secondary -- BAR1 is the primary channel here).
#   tier 2: first IO-BAR1 candidate.
FIRST=""
FIRST_START=0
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

    v=${vendor#0x}
    d=${device#0x}
    if [ "$v" = "8086" ] && [ "$d" = "7010" ] && [ -z "$PREF" ]; then
        PREF="$dev"
        PREF_START="$start"
    fi
done

TARGET=""
PORT=0
if [ -n "$PREF" ]; then
    TARGET="$PREF"
    PORT="$PREF_START"
elif [ -n "$FIRST" ]; then
    TARGET="$FIRST"
    PORT="$FIRST_START"
else
    log "ERROR: no PCI device with an I/O-port BAR$BAR (start != 0) found"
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
# (0x10000) for an IO BAR; mrfld_gpio_probe() dereferences cookie + 0
# (readl(base + 0 * sizeof(u32)), gpio-merrifield.c:85). The host
# checker (check-log.sh) parses this marker and compares it against
# the oops CR2 -- same format as repro-bar-bind.sh.
EXPECTED_CR2=$((PORT + 0x10000 + OFF_DEC))
log "target=$DEVNAME bar${BAR}=0x$(printf '%x' "$PORT") expected_cr2=0x$(printf '%x' "$EXPECTED_CR2") driver=$SYS_DRIVER"

# --- steal the device and force-bind gpio-merrifield ------------------------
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
# PID 1. On the baseline the probe's first readl on the BAR1 PIO
# cookie page-faults and the oops panics the guest (panic_on_oops=1)
# before this returns; on the patched kernel the probe rejects the
# I/O BAR1 (-ENODEV) and the bind write returns a non-zero rc. Only if
# this path completes do we print "done" below (the patched case).
log "binding $SYS_DRIVER to $DEVNAME (an oops is expected on baseline)"
setsid /bin/sh -c "printf '%s\n' '$DEVNAME' > /sys/bus/pci/drivers/$SYS_DRIVER/bind"
BIND_RC=$?
log "bind attempt returned rc=$BIND_RC"

sleep 2
log "still alive after the bind attempt"
log "done"
poweroff -f
