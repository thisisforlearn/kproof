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
# Each run is launched under setsid(1): the parent and its 6 workers
# share the leader's session, but per-cycle grandchildren call setpgrp()
# into their own groups (audit2-guest M3), so a plain `kill -9 -$rp`
# misses them. A background killer SIGKILLs the group after RUN_SECS;
# run_once then re-kills the group AND runs kill_session, which scans
# /proc/[0-9]*/stat for every pid whose session (field 6) equals the
# leader pid and SIGKILLs it, looping until none live remain, so no
# orphan worker/grandchild can leak into the next iteration.
# BusyBox `timeout` is deliberately NOT used: it signals only its direct
# child and would orphan the workers exactly as the old driver did.
#
# While the repro cycles, a guest-side producer (dirty_producer_loop)
# periodically creates+chmods a uniquely-named file inside each live
# f2fs mount and immediately drops caches BEFORE any sync (audit2 B1
# option (a)): this dirties NON-ROOT inodes, drops their refs on close,
# and prunes zero-ref inodes before any healing sync can run.
#
# After EVERY iteration, teardown() drops caches FIRST (prune before
# heal), umounts every remaining f2fs mount (forces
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
# per-iteration allowance of 15s for cleanup (group loop, kill_session
# scans, bounded producer-stop poll) and teardown = 45s, i.e. ~135s
# nominal worst case, comfortably under the 240s watchdog (which is
# the real backstop if a step hangs in D-state). run_once fails the
# run if the configured arithmetic would not fit under the watchdog.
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

# Stop flag for the dirty-producer background loop (removed before each
# run_once to start it, created by run_once to stop it; see below).
PRODUCER_STOP=/tmp/.kproof_producer_stop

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
# drop_caches FIRST (prune evictable inodes even while mounted, before
# any sync can heal them -- audit2-guest B1) -> umount every f2fs mount
# (generic_shutdown_super -> evict_inodes) -> sync -> drop_caches again.
# Every step is best-effort but logged. teardown_ok is set ONLY from the
# actual step outcomes: it requires the initial drop_caches write to
# have succeeded and the umount loop to have actually executed (with no
# umount failure and no f2fs mount remaining afterwards); failures are
# logged, set teardown_ok=0, and teardown continues best-effort.
teardown() {
    log "teardown starting"
    teardown_ok=0
    _td_ok=1
    # Prune FIRST, before any sync (a leading sync heals dirty inodes).
    if echo 3 > /proc/sys/vm/drop_caches 2>/dev/null; then
        log "teardown: drop_caches (prune-before-sync) done"
    else
        log "teardown: drop_caches write failed (continuing)"
        _td_ok=0
    fi
    mp_list=$(awk '$3 == "f2fs" { print $2 }' /proc/mounts 2>/dev/null) || true
    for mp in $mp_list; do
        log "teardown: umount $mp"
        if umount "$mp" 2>/dev/null; then
            log "teardown: umount $mp done"
        else
            log "teardown: umount $mp failed (continuing)"
            _td_ok=0
        fi
    done
    sync 2>/dev/null || { log "teardown: sync failed (continuing)"; _td_ok=0; }
    if echo 3 > /proc/sys/vm/drop_caches 2>/dev/null; then
        log "teardown: second drop_caches done"
    else
        log "teardown: second drop_caches write failed (continuing)"
        _td_ok=0
    fi
    # Survivor-mount assertion: no f2fs mount may remain afterwards.
    _td_left=$(awk '$3 == "f2fs" { print $2 }' /proc/mounts 2>/dev/null) || true
    if [ -n "$_td_left" ]; then
        log "teardown: f2fs mount(s) remain after umount: $_td_left"
        _td_ok=0
    fi
    teardown_ok="$_td_ok"
    log "teardown done teardown_ok=$teardown_ok"
    if [ "$teardown_ok" -eq 1 ]; then
        return 0
    fi
    return 1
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

# True if any non-zombie process still belongs to session $1 (the setsid
# leader pid). Grandchildren call setpgrp() into their own groups, so a
# pgid-only scan misses them; session (stat field 6) survives setpgrp.
# /proc/<pid>/stat fields: 1=pid 2=comm 3=state 4=ppid 5=pgrp 6=session.
# Stripping "<pid> (<comm>) " (greedy to the last ')', robust for
# comm="f2fs-repro" which has no spaces) shifts fields by 2, so session
# is $4 of the stripped line (and state is $1).
session_has_live_members() {
    _sess_want="$1"
    for d in /proc/[0-9]*; do
        [ -f "$d/stat" ] || continue
        s=$(sed 's/^.*) //' "$d/stat" 2>/dev/null) || continue
        st=$(printf '%s\n' "$s" | awk '{ print $1 }')
        sess=$(printf '%s\n' "$s" | awk '{ print $4 }')
        if [ "$sess" = "$_sess_want" ] && [ "$st" != "Z" ] && [ "$st" != "X" ] && [ -n "$st" ]; then
            return 0
        fi
    done
    return 1
}

# kill_session <leader-pid>: SIGKILL every live pid whose session equals
# the leader pid, rescanning until none remain (bounded by
# CLEANUP_TRIES scans, ~1s apart). Returns 0 only when a rescan finds no
# live session member; returns 1 if survivors remain (incl. D-state).
kill_session() {
    _ks_leader="$1"
    _ks_n=0
    while [ "$_ks_n" -lt "$CLEANUP_TRIES" ]; do
        _ks_found=0
        for d in /proc/[0-9]*; do
            [ -f "$d/stat" ] || continue
            _ks_pid=${d#/proc/}
            [ "$_ks_pid" = "$$" ] && continue
            s=$(sed 's/^.*) //' "$d/stat" 2>/dev/null) || continue
            st=$(printf '%s\n' "$s" | awk '{ print $1 }')
            sess=$(printf '%s\n' "$s" | awk '{ print $4 }')
            if [ "$sess" = "$_ks_leader" ] && [ "$st" != "Z" ] && [ "$st" != "X" ] && [ -n "$st" ]; then
                log "kill_session: SIGKILL pid=$_ks_pid session=$sess state=$st"
                kill -9 "$_ks_pid" 2>/dev/null || true
                _ks_found=1
            fi
        done
        if [ "$_ks_found" -eq 0 ]; then
            return 0
        fi
        _ks_n=$((_ks_n + 1))
        sleep 1
    done
    # Survivor assertion via rescan.
    if session_has_live_members "$_ks_leader"; then
        return 1
    fi
    return 0
}

# --- guest-side dirty producer (audit2-guest B1 option (a)) ----------------
# Background loop running for the duration of one run_once: every ~2s,
# scan /proc/mounts for live f2fs mounts; for each, create/truncate a
# uniquely-named regular file inside it, chmod 600 it (metadata dirty),
# close it (shell redirection drops the refs), then IMMEDIATELY
# `echo 3 > /proc/sys/vm/drop_caches` -- BEFORE any sync anywhere -- so
# the zero-ref dirtied NON-ROOT inode is pruned (kswapd-shape evict
# route) instead of being healed by a sync/umount writeback. A mount
# left read-only by the repro's remount-ro will refuse the write; that
# is logged and the loop moves on (RW windows between repro cycles are
# the productive ones). Stopped via $PRODUCER_STOP (see run_once).
dirty_producer_loop() {
    _dp_n=0
    while [ ! -e "$PRODUCER_STOP" ]; do
        _dp_list=$(awk '$3 == "f2fs" { print $2 }' /proc/mounts 2>/dev/null) || true
        for _dp_mp in $_dp_list; do
            _dp_n=$((_dp_n + 1))
            _dp_file="$_dp_mp/.kproof_dirty_$$_$_dp_n"
            if printf x > "$_dp_file" 2>/dev/null; then
                chmod 600 "$_dp_file" 2>/dev/null || log "producer: chmod 600 failed for $_dp_file (mp=$_dp_mp)"
                log "producer: dirtied $_dp_file (mp=$_dp_mp), pruning via drop_caches before any sync"
            else
                log "producer: write failed for $_dp_file (mp=$_dp_mp, read-only mount?)"
            fi
            if echo 3 > /proc/sys/vm/drop_caches 2>/dev/null; then
                log "producer: drop_caches done after dirty $_dp_file (mp=$_dp_mp)"
            else
                log "producer: drop_caches failed (mp=$_dp_mp)"
            fi
        done
        sleep 2
    done
}

# --- one bounded run --------------------------------------------------------
# The reproducer parent sleeps forever by construction, so a healthy run
# ends only when the killer SIGKILLs the group: expected rc=137
# (128+SIGKILL). Any other rc, or any live survivor in the group after
# cleanup, sets the fail flag.
run_once() {
    # Start the guest-side dirty producer for this run's window: clear
    # its stop flag, launch the loop in the background, keep its pid.
    rm -f "$PRODUCER_STOP" 2>/dev/null || true
    dirty_producer_loop &
    dp=$!
    setsid /f2fs-repro &
    rp=$!
    ( sleep "$RUN_SECS"; kill -9 "-$rp" 2>/dev/null ) &
    kp=$!
    wait "$rp" 2>/dev/null
    rc=$?
    # Cancel the killer if the repro exited before RUN_SECS elapsed.
    kill "$kp" 2>/dev/null || true
    wait "$kp" 2>/dev/null || true
    # Stop the producer BEFORE cleanup/teardown: touch its stop flag and
    # poll briefly for the loop to notice (<= one 2s sleep), so it cannot
    # race teardown's mounts. Bounded: if it is stuck (e.g. in D-state on
    # a hung mount) SIGKILL its pid and continue without waiting -- the
    # watchdog remains the backstop for a truly wedged IO.
    : > "$PRODUCER_STOP" 2>/dev/null || true
    _dp_wait=0
    _dp_stopped=0
    while [ "$_dp_wait" -lt 5 ] && kill -0 "$dp" 2>/dev/null; do
        _dp_st=$(sed 's/^.*) //' "/proc/$dp/stat" 2>/dev/null | awk '{ print $1 }')
        if [ -z "$_dp_st" ] || [ "$_dp_st" = "Z" ] || [ "$_dp_st" = "X" ]; then
            _dp_stopped=1
            break
        fi
        sleep 1
        _dp_wait=$((_dp_wait + 1))
    done
    if [ "$_dp_stopped" -eq 1 ]; then
        wait "$dp" 2>/dev/null || true
    elif kill -0 "$dp" 2>/dev/null; then
        log "iteration $i: producer pid $dp did not stop via flag, SIGKILLing it"
        kill -9 "$dp" 2>/dev/null || true
    else
        wait "$dp" 2>/dev/null || true
    fi
    # Aggressive group cleanup + survivor assertion. The negative-pgid
    # kill catches the session's group; kill_session additionally scans
    # by session (field 6) because grandchildren setpgrp() away into
    # groups the negative-pgid kill can never signal (audit2 M3).
    n=0
    while [ "$n" -lt "$CLEANUP_TRIES" ]; do
        kill -9 "-$rp" 2>/dev/null || true
        if ! kill -0 "-$rp" 2>/dev/null; then
            break
        fi
        n=$((n + 1))
        sleep 1
    done
    if ! kill_session "$rp"; then
        mark_fail "iteration $i: live session survivors remain (session=$rp) after kill_session cleanup"
    fi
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
            # Stop here (audit2 M5): continuing on a leaked mount /
            # busy loop slot only compounds collisions next iteration.
            break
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
