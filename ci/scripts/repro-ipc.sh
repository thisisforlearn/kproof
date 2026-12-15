#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Guest driver for the SysV IPC sem_undo namespace harness
# (findings7/ipc-hunt.md F1, findings7/fix-ipc-patch.md SS4,
# findings7/fix-ipc-harness.md; fix patches/ipc-sem-undo-ns-fix.patch).
# Patterned on ci/scripts/repro-selinux-leak.sh (KPROOF-REPRO: markers,
# done marker only on helper rc 0) and ci/scripts/repro-ehci.sh
# (setsid helper run, 180s watchdog). Packed by make-initramfs.sh as
# /repro-ipc.sh and run by /init; the static C trigger
# /ipc_semundo_trigger (ci/guest/ipc_semundo_trigger.c) does the whole
# two-phase sequence itself and prints the IPC-VARIANT-A/B value lines
# the host checker parses. This driver only mounts pseudo-filesystems,
# preflights, runs the helper under setsid, logs its rc, and prints
# "KPROOF-REPRO: done" ONLY if the helper completed both phases
# (rc 0). The guest does not know which leg it is on:
#   - baseline: helper completes (variant A values {A=1,B=4} wrong-set
#     apply, and/or a kernel sanitizer report in variant B), rc 0,
#     done printed; the checker verdicts on the VALUES / report, not
#     on done and not on the helper rc.
#   - patched: helper completes with {A=0,B=5} plus clean variant B,
#     rc 0, done printed; the checker additionally requires done (a
#     correct-value line without a completed run proves nothing).
#   - semid collision failed (INCONCLUSIVE marker from the helper,
#     rc 2): no done marker; both checker modes fail loud.
#
# Parameters arrive on the kernel command line (run-qemu.sh builds
# them from KPROOF_DRIVER): kproof_driver=ipc. No kproof_bar/off/
# devhint tokens exist on this leg.
#
# NOTE: busybox ash; use `set -u` only (no set -e), as in
# repro-selinux-leak.sh / repro-ehci.sh, so a failed mount cannot take
# the driver down before it logs and powers off. Busybox applets used
# beyond shell builtins: sh mount sleep poweroff printf cat setsid
# (asserted host-side by make-initramfs.sh via EXTRA_REQUIRED_APPLETS
# for this leg; setsid/cat are also in its symlink superset).
#
# Watchdog budget (180s; host QEMU_TIMEOUT=900 in the workflow covers
# boot plus this): the helper sequence is pure syscalls (sub-second at
# native speed; allow generously under TCG + a sanitizer build whose
# variant B baseline report can be verbose), so the watchdog is a
# hang guard only, not a timing budget.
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
log "guest reached init (ipc sem_undo namespace driver)"

# --- pseudo filesystems ----------------------------------------------------
mount -t proc proc /proc 2>/dev/null || log "mount proc failed"
mount -t sysfs sysfs /sys 2>/dev/null || log "mount sysfs failed"
mount -t devtmpfs devtmpfs /dev 2>/dev/null || log "mount devtmpfs failed"

# --- panic on oops ---------------------------------------------------------
# Subshell form (ehci guest precedent): a redirection failure on a
# builtin in the main shell must never kill PID 1's child driver
# before it can log. A sanitizer report by itself is not an oops and
# does not panic here; oops=panic on the cmdline still applies.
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

if [ "$DRIVER_KEY" != "ipc" ]; then
    log "ERROR: kproof_driver must be ipc (got '$DRIVER_KEY')"
    poweroff -f; exit 1
fi

log "params: driver_key=$DRIVER_KEY"

# --- preflight -------------------------------------------------------------
# CONFIG_SYSVIPC/IPC_NS/USER_NS/KASAN are built in (=y, asserted by
# build-kernel.sh). Missing helper or setsid is a setup failure,
# never a pass: power off without the done marker.
setup_ok=1
if [ ! -x /ipc_semundo_trigger ]; then
    log "SETUP_FAIL no executable /ipc_semundo_trigger (helper not packed?)"
    setup_ok=0
fi
if ! command -v setsid >/dev/null 2>&1; then
    log "SETUP_FAIL setsid not available (initramfs applet missing)"
    setup_ok=0
fi
# /proc/sys/kernel/unprivileged_userns_clone, where present, must not
# block the actor's unshare(CLONE_NEWUSER). Absence is fine (the
# knob is distro-specific and absent on a mainline-built kernel).
if [ -e /proc/sys/kernel/unprivileged_userns_clone ]; then
    log "unprivileged_userns_clone=$(cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null || printf '?')"
fi
if [ "$setup_ok" -ne 1 ]; then
    log "setup failed; powering off without done marker"
    poweroff -f
    exit 1
fi

# --- trigger: setsid helper run --------------------------------------------
# The helper's stdout goes straight to the serial console: its
# IPC-VARIANT-A / IPC-VARIANT-B value lines and INCONCLUSIVE marker
# are the checker's evidence. Do not redirect or filter them here.
# setsid puts the whole actor tree in its own session so nothing in
# the sequence can take PID 1 (this driver) down with it.
log "running /ipc_semundo_trigger under setsid"
setsid /ipc_semundo_trigger
trigger_rc=$?
log "TRIGGER_RC=$trigger_rc"

sleep 1

# --- done marker only on a complete helper run ------------------------------
if [ "$trigger_rc" -eq 0 ]; then
    log "done"
else
    log "trigger incomplete (rc=$trigger_rc); no done marker"
fi
poweroff -f
