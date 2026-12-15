#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Guest driver for the EHCI companion_store INT_MIN reproducer harness
# (findings5/fix-ehci-patch.md; fix patches/usb-ehci-companion-fix.patch).
# Patterned on ci/scripts/repro-plx.sh / repro-gpio-merrifield.sh:
# parameters from /proc/cmdline, KPROOF-REPRO: markers, setsid child
# writes, 180s watchdog. Unlike the BAR-bind guests there is no bind
# and no panic: every symbol is built in (=y, asserted by
# build-kernel.sh), the EHCI PCI device is probed at boot, and on the
# baseline the UB is a recoverable UBSAN report (UBSAN_TRAP disabled),
# so the guest completes and prints "done" on BOTH legs. The host
# checker (check-log.sh expect-ehci-crash / expect-ehci-clean) is the
# discriminator: the baseline must show the kernel UBSAN
# negation-overflow report for ehci-sysfs, the patched leg must show
# a non-zero write rc and no such report.
#
# Parameters arrive on the kernel command line (run-qemu.sh builds
# them from KPROOF_DRIVER): kproof_driver=ehci. No kproof_bar/off/
# devhint tokens exist on this leg (the workflow matrix carries none
# for ehci, and run-qemu.sh emits a token only for a non-empty env).
#
# Trigger (drivers/usb/host/ehci-sysfs.c):
#   companion_store(): sscanf(buf, "%d", &portnum)   :42
#                      if (portnum < 0) portnum = -portnum;  :44-45
#                      return -ENOENT if out of range        :48-49
# Writing -2147483648 gives portnum == INT_MIN; the negation at :45
# is signed integer overflow (UB). Runs 49298503845/49304417291
# showed clang -O2 folds the negation into the range checks and
# drops the sanitizer check (no report), and -O0 does not compile
# this TU (inline asm constraints), so the oracle is the errno:
# baseline wraps back to INT_MIN and the range check returns
# -ENOENT; patched rejects with -EINVAL before the negation. The
# guest captures the write's stderr text (strerror) for the host
# checker; a UBSAN negation report, if one ever fires, is accepted
# as equivalent baseline evidence.
#
# The companion attribute is created by create_sysfs_files()
# (ehci-sysfs.c:143-157) on ehci_to_hcd(ehci)->self.controller --
# for the PCI glue that is the PCI device (drivers/usb/core/hcd.c
# sets hcd->self.controller = dev at probe), NOT the root-hub
# usb_device -- and only when !ehci_is_TDI(ehci). The harness kernel
# disables CONFIG_USB_EHCI_ROOT_HUB_TT, which makes ehci_is_TDI(e)
# the constant 0 (ehci.h:687), so the attribute always exists for a
# probed PCI EHCI. Runtime path: /sys/bus/pci/devices/<bdf>/companion
# (symlink to /sys/devices/pciXXXX:XX/<bdf>/companion).
#
# If no companion attribute exists anywhere, this guest logs the
# "companion-attr-absent" marker and powers off WITHOUT the "done"
# marker: that is a harness NO-GO signal (wrong QEMU EHCI flavor or
# config dropped the attribute) and both checker modes fail loud on
# it, instead of the patched leg passing on a silent skip.
#
# NOTE: busybox ash; use `set -u` only (no set -e, no pipefail): every
# fallible command is guarded so a failed write (the expected patched
# -EINVAL and baseline -ENOENT alike) cannot take PID 1's shell down.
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
# (The expected baseline UBSAN report is recoverable and does not oop;
# this is belt-and-braces parity with the other matrix guests.)
if ( echo 1 > /proc/sys/kernel/panic_on_oops ) 2>/dev/null; then
    log "panic_on_oops=1 set"
else
    log "ERROR: cannot set panic_on_oops=1"
fi

# --- parameters from /proc/cmdline -----------------------------------------
CMDLINE=$(cat /proc/cmdline 2>/dev/null || true)
DRIVER_KEY=""
for tok in $CMDLINE; do
    case "$tok" in
        kproof_driver=*)   DRIVER_KEY=${tok#kproof_driver=} ;;
    esac
done

if [ "$DRIVER_KEY" != "ehci" ]; then
    log "ERROR: kproof_driver must be ehci (got '$DRIVER_KEY')"
    poweroff -f; exit 1
fi

log "params: driver_key=$DRIVER_KEY"

# --- preflight -------------------------------------------------------------
# ehci-pci is built in (=y; build-kernel.sh asserts CONFIG_USB_EHCI_PCI
# plus the EHCI core). If it were a module, nothing would be registered
# here and no companion attribute would exist -- fail loud.
if [ -d "/sys/bus/pci/drivers/ehci-pci" ]; then
    log "preflight ok: /sys/bus/pci/drivers/ehci-pci present (built-in driver registered)"
else
    log "ERROR: /sys/bus/pci/drivers/ehci-pci missing (ehci-pci not built-in?)"
    ls -l /sys/bus/pci/drivers 2>/dev/null || true
    poweroff -f
    exit 1
fi

# setsid is required so the write runs in the child's own session: the
# store path must never take PID 1 down with it.
if command -v setsid >/dev/null 2>&1; then
    log "preflight ok: setsid available"
else
    log "ERROR: setsid not available (initramfs applet missing)"
    poweroff -f
    exit 1
fi

# --- locate the companion attribute ----------------------------------------
# Primary location (traced above): the PCI controller device dir.
# The usbN root-hub fallbacks are searched only as diagnostics -- if
# the attribute were ever (re)located there, the found marker still
# logs the chosen path verbatim so the serial log shows which.
ATTR=""
for dev in /sys/bus/pci/devices/*; do
    [ -d "$dev" ] || continue
    if [ -e "$dev/companion" ]; then
        ATTR="$dev/companion"
        break
    fi
done
if [ -z "$ATTR" ]; then
    for dev in /sys/bus/usb/devices/* /sys/devices/pci*/*/*; do
        [ -d "$dev" ] || continue
        if [ -e "$dev/companion" ]; then
            ATTR="$dev/companion"
            break
        fi
    done
fi

if [ -z "$ATTR" ]; then
    # HARNESS NO-GO: no !TDI EHCI companion attribute in this guest
    # (no EHCI device probed, a TDI/root-hub-TT flavor where the attr
    # is not created, or the config dropped EHCI). Log the absent
    # marker, dump the PCI inventory for triage, and power off
    # WITHOUT "done": both checker modes must FAIL on this, never
    # pass. This is the loud failure the design requires.
    log "companion-attr-absent: no companion attribute found under /sys/bus/pci/devices (expected the PCI EHCI controller device; see create_sysfs_files in ehci-sysfs.c) -- HARNESS NO-GO"
    ls -l /sys/bus/pci/devices 2>/dev/null || true
    for dev in /sys/bus/pci/devices/*; do
        [ -d "$dev" ] || continue
        log "pci candidate=$(basename "$dev") vendor=$(cat "$dev/vendor" 2>/dev/null || printf '?') device=$(cat "$dev/device" 2>/dev/null || printf '?') class=$(cat "$dev/class" 2>/dev/null || printf '?')"
    done
    poweroff -f
    exit 1
fi

_devdir=$(dirname "$ATTR")
log "companion-attr-found path=$ATTR device=$(basename "$_devdir")"

BEFORE=$(cat "$ATTR" 2>/dev/null || true)
log "companion value before write: [$BEFORE]"

# --- trigger: write INT_MIN from a setsid child -----------------------------
# The expected baseline signature (kernel log, synchronous with the
# store) is the UBSAN negation report naming ehci-sysfs; do not spell
# the exact kernel line format here -- the host checker's anchored
# pattern must never be able to match this guest's own log line.
# Patched expectation: the write fails (-EINVAL in the kernel) and
# this shell sees a generic non-zero rc; baseline expectation: the
# UBSAN report fires, then -ENOENT, also a non-zero rc.
log "writing -2147483648 to $ATTR (baseline: wrapped negation falls into the -ENOENT range check; patched: -EINVAL reject before the negation)"
mkdir -p /tmp 2>/dev/null || true
ERRF=/tmp/ehci-write.err
( : > "$ERRF" ) 2>/dev/null || ERRF=""
if [ -x /ehci_write ]; then
    setsid /ehci_write "$ATTR" "-2147483648" 1>/dev/null 2>"$ERRF"
else
    setsid /bin/sh -c "printf '%s\n' '-2147483648' > '$ATTR'" 1>/dev/null 2>"$ERRF"
fi
WRITE_RC=$?
log "companion write attempt returned rc=$WRITE_RC"
WRITE_ERR=$(cat "$ERRF" 2>/dev/null || true)
log "companion write errno: [$WRITE_ERR]"

sleep 2

AFTER=$(cat "$ATTR" 2>/dev/null || true)
log "companion value after write: [$AFTER]"
log "still alive after the companion write attempt"
log "done"
poweroff -f
