#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Guest-side driver for the f2fs_evict_inode reproducer.
#
# Runs as root inside the initramfs (invoked by /init). Runs the vendored
# syzbot C reproducer (/f2fs-repro, static binary) ITERATIONS times: on the
# baseline kernel it panics with "kernel BUG at fs/f2fs/inode.c:988";
# with the fix it prints "inode is dirty" warnings and keeps going.
#
# Each run is launched under setsid(1) so the whole process tree (the
# parent, its 6 workers, and their per-cycle grandchildren) forms one
# process group. A background killer SIGKILLs that group after RUN_SECS;
# run_once then re-kills the group and asserts no live member survives,
# so no orphan worker can leak into the next iteration (audit B2).
# BusyBox `timeout` is deliberately NOT used: it signals only its direct
# child and would orphan the workers exactly as the old driver did.
#
# After EVERY iteration, teardown() syncs, drops caches (icache/dcache
# prune pressure), umounts every remaining f2fs mount (forces
# generic_shutdown_super -> evict_inodes), then syncs and drops caches
# again. This forces eviction of inodes stranded by the killed run and
# frees /dev/loop0..5 slots for the next iteration.
#
# "F2FS-REPRO: done" is printed ONLY if the fail flag stayed clear and
# teardown completed after the final iteration; otherwise
# "F2FS-REPRO: failed ..." is printed instead (audit B3).
#
# A watchdog powers the VM off after WATCHDOG_SECS so a wedged
# reproducer can never hang the CI job.
#
# Budget (defaults): RUN_SECS=30 x ITERATIONS=3 = 90s of repro, plus a
# per-iteration allowance of 15s for group cleanup (<=5 x 1s) and
# teardown (sync/umount/drop_caches) = 45s, i.e. ~135s worst case,
# comfortably under the 240s watchdog. run_once fails the run if the
# configured arithmetic would not fit under the watchdog.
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

# Cleanup-loop bounds for the process-group survivor assertion.
CLEANUP_TRIES=5

log() { printf '%s %s\n' "$MARK" "$*"; }

fail_flag=0
teardown_ok=0
mark_fail() {
    fail_flag=1
    log "ERROR: $*"
}

# Numeric sanity BEFORE arming the watchdog (a non-numeric WATCHDOG_SECS
# would make its `sleep` fail instantly and power off mid-preflight).
# Invalid values fall back to the defaults and set the fail flag.
case "$RUN_SECS" in
    ''|*[!0-9]*) mark_fail "RUN_SECS='$RUN_SECS' is not a non-negative integer, resetting to 30"; RUN_SECS=30 ;;
esac
case "$ITERATIONS" in
    ''|*[!0-9]*) mark_fail "ITERATIONS='$ITERATIONS' is not a non-negative integer, resetting to 3"; ITERATIONS=3 ;;
esac
case "$WATCHDOG_SECS" in
    ''|*[!0-9]*) mark_fail "WATCHDOG_SECS='$WATCHDOG_SECS' is not a non-negative integer, resetting to 240"; WATCHDOG_SECS=240 ;;
esac

# --- watchdog --------------------------------------------------------------
(
    sleep "$WATCHDOG_SECS"
    log "watchdog fired after ${WATCHDOG_SECS}s"
    poweroff -f
) &
log "watchdog armed (${WATCHDOG_SECS}s)"

# --- pseudo filesystems ----------------------------------------------------
# /init normally mounted these already; failures here are caught loudly by
# the preflight checks below (/proc/filesystems, /dev/loop0).
mount -t proc proc /proc 2>/dev/null || log "mount proc failed (already mounted by /init?)"
mount -t sysfs sysfs /sys 2>/dev/null || log "mount sysfs failed (already mounted by /init?)"
mount -t devtmpfs devtmpfs /dev 2>/dev/null || log "mount devtmpfs failed (already mounted by /init?)"

# Make any oops fatal: panic -> reboot -> QEMU (-no-reboot) exits. This is
# what ends the baseline run right after the BUG.
echo 1 > /proc/sys/kernel/panic_on_oops 2>/dev/null || log "ERROR: cannot set panic_on_oops=1"

# --- preflight (loud markers; any failure sets the fail flag) --------------
log "preflight starting"
if [ -x /f2fs-repro ]; then
    log "preflight ok: /f2fs-repro executable"
else
    mark_fail "preflight: /f2fs-repro missing or not executable"
fi

if command -v setsid >/dev/null 2>&1; then
    log "preflight ok: setsid available"
else
    mark_fail "preflight: setsid not available (initramfs applet missing)"
fi

if [ -e /dev/loop0 ]; then
    log "preflight ok: /dev/loop0 exists"
else
    mark_fail "preflight: /dev/loop0 missing (devtmpfs/loop nodes unavailable)"
fi

mkdir -p /tmp 2>/dev/null || true
if [ -d /tmp ] && ( : > /tmp/.f2fs-repro-probe ) 2>/dev/null; then
    rm -f /tmp/.f2fs-repro-probe
    log "preflight ok: /tmp writable"
else
    mark_fail "preflight: /tmp not writable"
fi

grep f2fs /proc/filesystems 2>/dev/null || true
if grep -q f2fs /proc/filesystems 2>/dev/null; then
    log "preflight ok: f2fs listed in /proc/filesystems"
else
    mark_fail "preflight: f2fs not listed in /proc/filesystems"
fi

# Budget arithmetic (defaults: 3*30 + 3*15 = 135s < 240s). Numeric
# sanity was already enforced before the watchdog was armed; re-check
# the flag so a reset-to-default above still fails the run loudly.
if [ "$fail_flag" -eq 0 ]; then
    budget_secs=$((ITERATIONS * RUN_SECS + ITERATIONS * 15))
    log "budget: iterations*run_secs=$((ITERATIONS * RUN_SECS))s + cleanup/teardown allowance=$((ITERATIONS * 15))s = ${budget_secs}s < watchdog ${WATCHDOG_SECS}s"
    if [ "$budget_secs" -ge "$WATCHDOG_SECS" ]; then
        mark_fail "budget ${budget_secs}s does not fit under watchdog ${WATCHDOG_SECS}s"
    fi
fi
log "preflight done fail_flag=$fail_flag"

# --- teardown: force eviction of stranded inodes, free loop slots -------
# sync -> drop_caches (prune evictable inodes even while mounted) ->
# umount every f2fs mount (generic_shutdown_super -> evict_inodes) ->
# sync -> drop_caches again. Every step is best-effort but logged.
teardown() {
    log "teardown starting"
    sync 2>/dev/null || true
    echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || log "teardown: drop_caches write failed (continuing)"
    mp_list=$(awk '$3 == "f2fs" { print $2 }' /proc/mounts 2>/dev/null) || true
    for mp in $mp_list; do
        log "teardown: umount $mp"
        umount "$mp" 2>/dev/null || log "teardown: umount $mp failed (continuing)"
    done
    sync 2>/dev/null || true
    echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || log "teardown: drop_caches write failed (continuing)"
    log "teardown done"
    teardown_ok=1
    return 0
}

# True if any non-zombie process still belongs to process group $1.
# Primary survivor test is `kill -0 -$rp` in run_once; this /proc scan
# only disambiguates the case where that succeeds solely because of
# not-yet-reaped zombie members (orphans reparent to PID 1, a shell
# script, which may lag reaping them).
group_has_live_members() {
    _gpgid="$1"
    for d in /proc/[0-9]*; do
        [ -f "$d/stat" ] || continue
        s=$(sed 's/^.*) //' "$d/stat" 2>/dev/null) || continue
        # Fields after comm: state ppid pgrp ...
        st=$(printf '%s\n' "$s" | awk '{ print $1 }')
        pg=$(printf '%s\n' "$s" | awk '{ print $3 }')
        if [ "$pg" = "$_gpgid" ] && [ "$st" != "Z" ] && [ "$st" != "X" ] && [ -n "$st" ]; then
            return 0
        fi
    done
    return 1
}

# --- one bounded run --------------------------------------------------------
# The reproducer parent sleeps forever by construction, so a healthy run
# ends only when the killer SIGKILLs the group: expected rc=137
# (128+SIGKILL). Any other rc, or any live survivor in the group after
# cleanup, sets the fail flag.
run_once() {
    setsid /f2fs-repro &
    rp=$!
    ( sleep "$RUN_SECS"; kill -9 "-$rp" 2>/dev/null ) &
    kp=$!
    wait "$rp" 2>/dev/null
    rc=$?
    # Cancel the killer if the repro exited before RUN_SECS elapsed.
    kill "$kp" 2>/dev/null || true
    wait "$kp" 2>/dev/null || true
    # Aggressive group cleanup + survivor assertion.
    n=0
    while [ "$n" -lt "$CLEANUP_TRIES" ]; do
        kill -9 "-$rp" 2>/dev/null || true
        if ! kill -0 "-$rp" 2>/dev/null; then
            break
        fi
        n=$((n + 1))
        sleep 1
    done
    if kill -0 "-$rp" 2>/dev/null; then
        if group_has_live_members "$rp"; then
            mark_fail "iteration $i: live survivors remain in process group $rp after cleanup"
        else
            log "iteration $i: process group $rp has only zombie(s) left (PID 1 reaping pending), treating as dead"
        fi
    fi
    if [ "$rc" -ne 137 ]; then
        mark_fail "iteration $i: unexpected rc=$rc (expected 137, group-killed while parent sleeps)"
    fi
    return "$rc"
}

log "starting iterations=$ITERATIONS run_secs=$RUN_SECS"
if [ "$fail_flag" -ne 0 ]; then
    log "preflight failed; skipping iterations"
else
    i=0
    while [ "$i" -lt "$ITERATIONS" ]; do
        teardown_ok=0
        log "iteration $i starting"
        run_once
        rc=$?
        log "iteration $i finished rc=$rc"
        teardown
        if [ $? -ne 0 ] || [ "$teardown_ok" -ne 1 ]; then
            mark_fail "iteration $i: teardown did not complete"
        fi
        i=$((i + 1))
        sleep 1
    done
fi

if [ "$fail_flag" -eq 0 ] && [ "$teardown_ok" -eq 1 ]; then
    log "done"
else
    log "failed fail_flag=$fail_flag teardown_ok=$teardown_ok"
fi
poweroff -f
