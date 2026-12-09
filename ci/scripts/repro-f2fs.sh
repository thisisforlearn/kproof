#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Guest-side driver for the f2fs_evict_inode reproducer.
#
# Runs as root inside the initramfs (invoked by /init). Runs the vendored
# syzbot C reproducer (/f2fs-repro, static binary) a few times: on the
# baseline kernel it panics with "kernel BUG at fs/f2fs/inode.c:988";
# with the fix it prints "inode is dirty" warnings and keeps going.
#
# A watchdog powers the VM off after F2FS_WATCHDOG_SECS so a wedged
# reproducer can never hang the CI job.
#
# NOTE: this runs under busybox ash, whose pipefail support is not
# guaranteed, so it uses `set -u` only. Every command that may fail is
# guarded explicitly; a failed run must not kill PID 1's shell script.
set -u

export PATH=/bin
WATCHDOG_SECS="${F2FS_WATCHDOG_SECS:-240}"
RUN_SECS="${F2FS_RUN_SECS:-30}"
ITERATIONS="${F2FS_ITERATIONS:-3}"
MARK="F2FS-REPRO:"

log() { printf '%s %s\n' "$MARK" "$*"; }

# --- watchdog --------------------------------------------------------------
(
    sleep "$WATCHDOG_SECS"
    log "watchdog fired after ${WATCHDOG_SECS}s"
    poweroff -f
) &
log "watchdog armed (${WATCHDOG_SECS}s)"

# --- pseudo filesystems ----------------------------------------------------
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true

# Make any oops fatal: panic -> reboot -> QEMU (-no-reboot) exits. This is
# what ends the baseline run right after the BUG.
echo 1 > /proc/sys/kernel/panic_on_oops 2>/dev/null || true

if [ ! -x /f2fs-repro ]; then
    log "ERROR: /f2fs-repro missing or not executable"
    poweroff -f
    exit 1
fi

# The reproducer forks children that mount its embedded image on
# /dev/loop0..5 and then sleeps forever in the parent; bound each run.
run_once() {
    if timeout 0.1 true 2>/dev/null; then
        timeout -s KILL "$RUN_SECS" /f2fs-repro
        return $?
    fi
    # Fallback without a timeout applet: background + kill after RUN_SECS.
    /f2fs-repro &
    rp=$!
    ( sleep "$RUN_SECS"; kill -9 "$rp" 2>/dev/null ) &
    wait "$rp" 2>/dev/null
    return $?
}

log "starting iterations=$ITERATIONS run_secs=$RUN_SECS"
i=0
while [ "$i" -lt "$ITERATIONS" ]; do
    log "iteration $i starting"
    run_once
    rc=$?
    log "iteration $i finished rc=$rc"
    i=$((i + 1))
    sleep 1
done

log "done"
poweroff -f
