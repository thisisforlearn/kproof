#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Guest-side driver v4 (own-mount producer) for the f2fs evict-inode bug.
#
# Runs as root inside the initramfs (invoked by /init). NO syz C binary is
# used any more (the vendored minimized repro was inert: audits 2-3 showed
# its mount/chmod/remount cycle could not strand FI_DIRTY_INODE, and CI
# run 4 forensics showed its guest create failing 4/4 on the corrupted
# root). Instead this driver recreates, from busybox ash, the syzbot
# CrashLog sequence (extid 5c81eb8c0a380fa578b5, master a881f0a8):
#
#   f2fs mount (loop, fault_injection=174, fault_type=0x3bfe8c, lazytime)
#   -> mkdir lower/upper/work/mnt/my_configfs/sys on the f2fs root
#   -> stat ./sys/file0, cgroup limit_in_bytes create/open attempts
#   -> overlay mount lowerdir=lower,upperdir=upper,workdir=work,
#      index=on,nfs_export=on,uuid=off on ./mnt
#   -> overlay + direct-upper file churn (create/write/chmod/stat/mkdir/
#      rmdir cycles; guest-created inodes get fresh nids 10+)
#   -> memory pressure (dd hog in RAM) to provoke a kswapd prune
#   -> drop_caches prune BEFORE any sync (the syzbot crash is a kswapd
#      prune evict; see findings/fix4-producer.md for the full mapping)
#   -> umount overlay -> sync -> umount f2fs -> drop_caches again
#
# Three iterations, each from a FRESH gunzipped copy of /f2fs-image.gz
# (the embedded syzbot image, ci/repro/f2fs-image.gz). Per iteration the
# mount counter/injection state resets with the fresh sbi; the full
# 0x3bfe8c mask (console-proven pair with rate 174) is used, NOT the
# footer-only mask of v3.
#
# Fail-flag policy (decided for v4): an f2fs mount failure, an overlay
# mount failure (after the whole fallback ladder), a gunzip failure, or
# a mount left behind after teardown FAILS the run (mark_fail) -- the
# producer did not run as designed. Best-effort recreations (xattr ops,
# cgroup path, stat of nonexistent files, individual churn ops) are
# logged with their rc but are non-fatal. "F2FS-REPRO: done" is printed
# ONLY if the fail flag stayed clear through every iteration.
#
# NOTE on the host checker (read ci/scripts/check-log.sh): expect-clean
# requires >=2 "iteration N finished rc=0" lines (v4 logs rc=0 only
# when an iteration completed with the fail flag clear; see the
# _iter_rc forcing at the iteration log site). The baseline
# (expect-crash) leg is unaffected by iteration markers.
#
# Budget (defaults): per iteration worst case = gunzip 15s + f2fs mount
# 10s + mkdir/stat/cgroup recreations 10s + overlay ladder 15s + churn
# 20s + pressure dd capped 20s (timeout) + prune/umount/drop_caches
# teardowns 30s = 120s; x3 iterations = 360s < 480s watchdog below
# (host QEMU_TIMEOUT=900 covers TCG wall-clock inflation). BusyBox ash
# has no guaranteed pipefail, so this uses `set -u` only; every failable
# command is guarded and logged.
set -u

export PATH=/bin
WATCHDOG_SECS="${F2FS_WATCHDOG_SECS:-480}"
ITERATIONS="${F2FS_ITERATIONS:-3}"
PER_ITER_BUDGET_SECS=120
DD_TIMEOUT_SECS="${F2FS_DD_TIMEOUT_SECS:-20}"
PRESSURE_MB="${F2FS_PRESSURE_MB:-300}"
OPS_CYCLES="${F2FS_OPS_CYCLES:-20}"
MARK="F2FS-REPRO:"
IMAGE_GZ=/f2fs-image.gz

log() { printf '%s %s\n' "$MARK" "$*"; }

fail_flag=0
mark_fail() {
    fail_flag=1
    log "ERROR: $*"
}

# Numeric sanity BEFORE arming the watchdog (a non-numeric WATCHDOG_SECS
# would make its `sleep` fail instantly and power off mid-preflight).
# Invalid values fall back to the defaults and set the fail flag.
case "$WATCHDOG_SECS" in
    ''|*[!0-9]*) mark_fail "WATCHDOG_SECS='$WATCHDOG_SECS' is not a non-negative integer, resetting to 480"; WATCHDOG_SECS=480 ;;
esac
case "$ITERATIONS" in
    ''|*[!0-9]*) mark_fail "ITERATIONS='$ITERATIONS' is not a non-negative integer, resetting to 3"; ITERATIONS=3 ;;
esac
case "$DD_TIMEOUT_SECS" in
    ''|*[!0-9]*) mark_fail "DD_TIMEOUT_SECS='$DD_TIMEOUT_SECS' is not a non-negative integer, resetting to 20"; DD_TIMEOUT_SECS=20 ;;
esac
case "$PRESSURE_MB" in
    ''|*[!0-9]*) mark_fail "PRESSURE_MB='$PRESSURE_MB' is not a non-negative integer, resetting to 300"; PRESSURE_MB=300 ;;
esac
case "$OPS_CYCLES" in
    ''|*[!0-9]*) mark_fail "OPS_CYCLES='$OPS_CYCLES' is not a non-negative integer, resetting to 20"; OPS_CYCLES=20 ;;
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
# what ends the baseline run right after the BUG. A failed write fails the
# run loudly (audit3 M2 hygiene): without it a non-fatal oops could pass
# crash mode while the patched leg also silently mismatch.
if echo 1 > /proc/sys/kernel/panic_on_oops 2>/dev/null; then
    log "panic_on_oops=1 set"
else
    mark_fail "cannot set panic_on_oops=1"
fi

# --- preflight (loud markers; any failure sets the fail flag) --------------
log "preflight starting"
for tool in setsid gunzip losetup mount umount mkdir rmdir cp rm chmod stat \
            touch cat dd timeout grep awk sed ls sync sleep poweroff; do
    if command -v "$tool" >/dev/null 2>&1; then
        log "preflight ok: $tool available"
    else
        mark_fail "preflight: $tool not available (initramfs applet missing)"
    fi
done

if [ -e /dev/loop0 ] || [ -b /dev/loop0 ]; then
    log "preflight ok: /dev/loop0 present"
else
    mark_fail "preflight: /dev/loop0 missing (devtmpfs/loop nodes unavailable)"
fi

if [ -r "$IMAGE_GZ" ]; then
    log "preflight ok: $IMAGE_GZ readable"
else
    mark_fail "preflight: $IMAGE_GZ missing or unreadable (make-initramfs packs ci/repro/f2fs-image.gz)"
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

grep overlay /proc/filesystems 2>/dev/null || true
if grep -q overlay /proc/filesystems 2>/dev/null; then
    log "preflight ok: overlay listed in /proc/filesystems"
else
    mark_fail "preflight: overlay not listed in /proc/filesystems"
fi

# Budget arithmetic (defaults: 3*120 = 360s < 480s watchdog).
if [ "$fail_flag" -eq 0 ]; then
    budget_secs=$((ITERATIONS * PER_ITER_BUDGET_SECS))
    log "budget: iterations*per_iter_budget=$((ITERATIONS * PER_ITER_BUDGET_SECS))s < watchdog ${WATCHDOG_SECS}s"
    if [ "$budget_secs" -ge "$WATCHDOG_SECS" ]; then
        mark_fail "budget ${budget_secs}s does not fit under watchdog ${WATCHDOG_SECS}s"
    fi
fi
log "preflight done fail_flag=$fail_flag"

# Globals set by mount_f2fs for the current iteration.
cur_loopdev=""

# run_logged <label> <cmd...> : run, log rc, return rc. Output stays on
# serial (shell/kernel errors must never be swallowed silently).
run_logged() {
    _lbl="$1"
    shift
    "$@"
    _rc=$?
    log "$_lbl rc=$_rc cmd=$*"
    return "$_rc"
}

# mount_f2fs <image> <mountpoint> : ladder
#   A) busybox `mount -o loop,...` (busybox sets up the loop device)
#   B) losetup a free loop device, then mount it (no `loop` opt)
# The fault opts are the syzbot console pair (rate 174, type 0x3bfe8c =
# 3931788, lazytime). Arming proof is kernel-side: each successful mount
# prints "build fault injection rate: 174" / "type: 0x3bfe8c" on serial.
# Returns 0 on success (cur_loopdev set only on path B), 1 if both fail.
mount_f2fs() {
    _img="$1"
    _mp="$2"
    cur_loopdev=""
    mkdir -p "$_mp" 2>/dev/null || true
    if mount -t f2fs -o loop,fault_injection=174,fault_type=3931788,lazytime "$_img" "$_mp"; then
        log "f2fs mount OK via loop-opt: $_mp (watch serial for build fault injection rate/type lines)"
        return 0
    else
        log "f2fs mount via loop-opt FAILED rc=$? for $_mp (trying losetup ladder)"
    fi
    _dev=$(losetup -f 2>/dev/null) || _dev=""
    if [ -n "$_dev" ]; then
        log "losetup -f picked $_dev"
        if losetup "$_dev" "$_img"; then
            log "losetup $_dev $_img done"
            cur_loopdev="$_dev"
            if mount -t f2fs -o fault_injection=174,fault_type=3931788,lazytime "$_dev" "$_mp"; then
                log "f2fs mount OK via losetup: $_dev on $_mp (watch serial for arming lines)"
                return 0
            else
                log "f2fs mount via losetup FAILED rc=$? for $_mp"
                losetup -d "$_dev" 2>/dev/null || true
                cur_loopdev=""
            fi
        else
            log "losetup $_dev $_img FAILED rc=$?"
        fi
    else
        log "losetup -f returned no device (busybox losetup variant?)"
    fi
    return 1
}

# mount_overlay_ladder <f2fs_mountpoint> : try the syzbot overlay opts,
# then progressively drop opts busybox/kernel may reject:
#   1) full:  index=on,nfs_export=on,uuid=off   (syzbot verbatim)
#   2) no uuid=off
#   3) plain lowerdir/upperdir/workdir only
# Kernel note (fs/overlayfs/params.c in tree): index/nfs_export/uuid are
# unconditional runtime mount opts; CONFIG_OVERLAY_FS_INDEX only sets the
# default, it does not gate parsing. Ladder step 3 is for a busybox mount
# that mangles unknown opts, not for kernel config.
# Returns 0 iff some step mounted (logged distinctly); 1 if all failed.
mount_overlay_ladder() {
    _mp="$1"
    _tgt="$_mp/mnt"
    _base="lowerdir=$_mp/lower,upperdir=$_mp/upper,workdir=$_mp/work"
    if mount -t overlay -o "$_base,index=on,nfs_export=on,uuid=off" overlay "$_tgt"; then
        log "OVERLAY MOUNT OK ladder=1-full (index=on,nfs_export=on,uuid=off) on $_tgt"
        grep " $_tgt " /proc/mounts 2>/dev/null || true
        return 0
    else
        log "overlay mount ladder=1-full FAILED rc=$? on $_tgt (trying ladder=2)"
    fi
    if mount -t overlay -o "$_base,index=on,nfs_export=on" overlay "$_tgt"; then
        log "OVERLAY MOUNT OK ladder=2-no-uuid (index=on,nfs_export=on) on $_tgt"
        grep " $_tgt " /proc/mounts 2>/dev/null || true
        return 0
    else
        log "overlay mount ladder=2 FAILED rc=$? on $_tgt (trying ladder=3)"
    fi
    if mount -t overlay -o "$_base" overlay "$_tgt"; then
        log "OVERLAY MOUNT OK ladder=3-plain (no index/nfs_export/uuid) on $_tgt"
        grep " $_tgt " /proc/mounts 2>/dev/null || true
        return 0
    else
        log "overlay mount ladder=3 FAILED rc=$? on $_tgt (all ladder steps failed)"
    fi
    return 1
}

# --- one iteration -----------------------------------------------------------
# Order is load-bearing and mirrors the crash: churn dirty inodes, apply
# RAM pressure (kswapd prune route), drop_caches prune, and only THEN any
# sync (umount path) -- a sync first would heal dirty inodes. On the
# baseline kernel the BUG panics mid-sequence here (guest dies: correct).
run_iteration() {
    _i="$1"
    _img="/tmp/img$_i"
    _mp="/mnt$_i"
    _mounted=0
    _ovl_mounted=0
    cur_loopdev=""

    log "iteration $_i: cp $IMAGE_GZ -> $_img.gz"
    cp "$IMAGE_GZ" "$_img.gz" || mark_fail "iteration $_i: cp of f2fs image failed"
    if [ "$fail_flag" -eq 0 ]; then
        if gunzip "$_img.gz"; then
            log "iteration $_i: gunzip done -> $_img"
        else
            mark_fail "iteration $_i: gunzip of f2fs image failed"
        fi
    fi

    if [ "$fail_flag" -eq 0 ]; then
        if mount_f2fs "$_img" "$_mp"; then
            _mounted=1
        else
            mark_fail "iteration $_i: f2fs mount failed (both ladder steps)"
        fi
    fi

    if [ "$_mounted" -eq 1 ]; then
        # syzbot mkdirat set, relative to the f2fs root, in program order.
        for _d in lower upper work mnt my_configfs sys; do
            if mkdir "$_mp/$_d" 2>/dev/null; then
                log "mkdir $_mp/$_d rc=0"
            else
                log "mkdir $_mp/$_d rc=$? FAILED (best-effort; overlay mount will likely fail loudly)"
            fi
        done

        # stat ./sys/file0 (syzbot: stat on a name that does not exist in
        # the image; recreates the lookup/dirty path, rc logged only).
        if stat "$_mp/sys/file0" >/dev/null 2>&1; then
            log "stat $_mp/sys/file0 rc=0"
        else
            log "stat $_mp/sys/file0 rc=$? (expected failure: name absent)"
        fi
        # Root itself is the one pathname-reachable inode in the truncated
        # image (its dentry block is beyond EOF; children are not).
        if stat "$_mp" >/dev/null 2>&1; then
            log "stat $_mp (root) rc=0"
        else
            log "stat $_mp (root) rc=$?"
        fi
        # Explicit atime touch on root: dirties FI_DIRTY_INODE (sync dirty
        # on f2fs; logged for the trace, non-fatal).
        if touch -a "$_mp/." 2>/dev/null; then
            log "touch -a $_mp/. rc=0"
        else
            log "touch -a $_mp/. rc=$? (best-effort)"
        fi

        # lsetxattr recreations (syzbot). Busybox has no lsetxattr applet
        # and setfattr is not in the guest image: skipped deliberately,
        # documented divergence. The churn below dirties inodes instead.
        if command -v setfattr >/dev/null 2>&1; then
            log "xattr recreation: setfattr present but trusted.overlay.opaque/security.capability recreations SKIPPED in v4 (see fix4-producer.md)"
        else
            log "xattr recreation: no setfattr/lsetxattr tool in guest; trusted.overlay.opaque + security.capability ops SKIPPED (documented divergence)"
        fi

        # openat ./cgroup.cpu/test/memory.limit_in_bytes recreation:
        # create the path on f2fs, then open/read it. Best-effort.
        run_logged "mkdir -p cgroup path" mkdir -p "$_mp/cgroup.cpu/test" || \
            log "mkdir -p $_mp/cgroup.cpu/test rc=$? (best-effort)"
        if : > "$_mp/cgroup.cpu/test/memory.limit_in_bytes" 2>/dev/null; then
            log "create memory.limit_in_bytes rc=0"
        else
            log "create memory.limit_in_bytes rc=$? (best-effort)"
        fi
        run_logged "cat memory.limit_in_bytes" cat "$_mp/cgroup.cpu/test/memory.limit_in_bytes" || \
            log "cat memory.limit_in_bytes rc=$? (best-effort)"

        # Overlay mount (syzbot final op). Failure after the full ladder
        # fails the run: the producer did not run as designed.
        if mount_overlay_ladder "$_mp"; then
            _ovl_mounted=1
        else
            mark_fail "iteration $_i: overlay mount failed on all ladder steps"
        fi

        # Churn: direct-upper files (fresh nids 10+) and, if the overlay
        # mounted, files through it (copy-up creates upper inodes; mkdir/
        # rmdir cycles exercise the overlay workdir/index cleanup path
        # that printed "cleanup of 'work/#1' failed" in the crash log).
        # Every op logged with rc; failures non-fatal (root-dir creates on
        # this corrupted image may legitimately fail -- loud, not fatal).
        _n=0
        while [ "$_n" -lt "$OPS_CYCLES" ]; do
            _f="$_mp/upper/probe$_n"
            if printf 'x\n' >> "$_f" 2>/dev/null; then
                chmod 600 "$_f" 2>/dev/null || log "churn: chmod $_f rc=$?"
                stat "$_f" >/dev/null 2>&1 || log "churn: stat $_f rc=$?"
                log "churn: upper file $_f rc=0 cycle=$_n"
            else
                log "churn: create $_f rc=$? FAILED cycle=$_n"
            fi
            if [ "$_ovl_mounted" -eq 1 ]; then
                _of="$_mp/mnt/fileA"
                if printf 'y\n' >> "$_of" 2>/dev/null; then
                    chmod 644 "$_of" 2>/dev/null || log "churn: chmod $_of rc=$?"
                    stat "$_of" >/dev/null 2>&1 || log "churn: stat $_of rc=$?"
                    log "churn: overlay file $_of rc=0 cycle=$_n"
                else
                    log "churn: create $_of rc=$? FAILED cycle=$_n"
                fi
            fi
            _n=$((_n + 1))
        done
        if [ "$_ovl_mounted" -eq 1 ]; then
            _n=0
            while [ "$_n" -lt 5 ]; do
                if mkdir "$_mp/mnt/dirA" 2>/dev/null; then
                    printf 'z\n' > "$_mp/mnt/dirA/f" 2>/dev/null || log "churn: create dirA/f rc=$?"
                    rm -f "$_mp/mnt/dirA/f" 2>/dev/null || log "churn: rm dirA/f rc=$?"
                    rmdir "$_mp/mnt/dirA" 2>/dev/null || log "churn: rmdir dirA rc=$?"
                    log "churn: overlay mkdir/rmdir cycle=$_n rc=0"
                else
                    log "churn: mkdir dirA rc=$? FAILED cycle=$_n"
                fi
                _n=$((_n + 1))
            done
        fi

        # Memory pressure BEFORE any sync: fill RAM with a hog file on the
        # ramfs root so kswapd reclaims (the crash route). dd is capped by
        # timeout; rc=124 (partial hog) is acceptable pressure, logged.
        log "pressure: dd ${PRESSURE_MB}M hog to /tmp/hog (timeout ${DD_TIMEOUT_SECS}s)"
        timeout "$DD_TIMEOUT_SECS" dd if=/dev/zero of=/tmp/hog bs=1M count="$PRESSURE_MB" 2>/dev/null
        _rc=$?
        if [ "$_rc" -eq 124 ]; then
            log "pressure: dd timed out rc=124 (partial hog kept as pressure)"
        elif [ "$_rc" -eq 0 ]; then
            log "pressure: dd done rc=0"
        else
            log "pressure: dd rc=$_rc (continuing: drop_caches prune still runs)"
        fi

        # Prune BEFORE sync (no sync/umount has run yet in this iteration).
        if echo 3 > /proc/sys/vm/drop_caches 2>/dev/null; then
            log "prune: drop_caches (post-pressure, pre-sync) done"
        else
            log "prune: drop_caches write rc=$? FAILED (continuing)"
        fi

        # Teardown order: umount overlay -> sync -> umount f2fs ->
        # drop_caches again. No sync before the prune above.
        if [ "$_ovl_mounted" -eq 1 ]; then
            if umount "$_mp/mnt" 2>/dev/null; then
                log "teardown: umount overlay $_mp/mnt done"
                _ovl_mounted=0
            else
                log "teardown: umount overlay $_mp/mnt rc=$? FAILED (continuing)"
            fi
        fi
        if sync 2>/dev/null; then
            log "teardown: sync done"
        else
            log "teardown: sync rc=$? FAILED (continuing)"
        fi
        if umount "$_mp" 2>/dev/null; then
            log "teardown: umount f2fs $_mp done"
            _mounted=0
        else
            log "teardown: umount f2fs $_mp rc=$? FAILED (retrying once after sync)"
            sync 2>/dev/null || true
            if umount "$_mp" 2>/dev/null; then
                log "teardown: umount f2fs $_mp done on retry"
                _mounted=0
            else
                log "teardown: umount f2fs $_mp still FAILED rc=$?"
            fi
        fi
        if [ -n "$cur_loopdev" ]; then
            losetup -d "$cur_loopdev" 2>/dev/null || log "teardown: losetup -d $cur_loopdev rc=$?"
            cur_loopdev=""
        fi
        if echo 3 > /proc/sys/vm/drop_caches 2>/dev/null; then
            log "teardown: second drop_caches done"
        else
            log "teardown: second drop_caches write rc=$? FAILED (continuing)"
        fi
    fi

    # A mount left behind leaks the loop device and the tmp image; fail
    # loudly and let the caller stop (next iteration would collide).
    _left=$(awk -v mp="$_mp" '$2 == mp { print $2 }' /proc/mounts 2>/dev/null) || true
    if [ -n "$_left" ]; then
        mark_fail "iteration $_i: mountpoint $_mp still mounted after teardown: $_left"
    fi
    rm -f /tmp/hog "$_img" "$_img.gz" 2>/dev/null || true
    log "iteration $_i teardown done mounted=$_mounted overlay_mounted=$_ovl_mounted"
    if [ "$_mounted" -ne 0 ]; then
        return 1
    fi
    return 0
}

log "starting iterations=$ITERATIONS watchdog=${WATCHDOG_SECS}s per_iter_budget=${PER_ITER_BUDGET_SECS}s"
if [ "$fail_flag" -ne 0 ]; then
    log "preflight failed; skipping iterations"
else
    i=0
    while [ "$i" -lt "$ITERATIONS" ]; do
        _fail_before="$fail_flag"
        log "iteration $i starting"
        run_iteration "$i"
        _iter_fn_rc=$?
        _iter_rc="$_iter_fn_rc"
        if [ "$fail_flag" -ne "$_fail_before" ]; then
            _iter_rc=1
        fi
        log "iteration $i finished rc=$_iter_rc"
        # Only a leaked mount (run_iteration returned 1: still mounted
        # after teardown) stops the loop -- continuing would collide on
        # the busy loop device. Other per-iteration failures (mount/
        # overlay/gunzip) already set the fail flag but the next fresh
        # iteration still runs: 3 attempts, done gated on the flag.
        if [ "$_iter_fn_rc" -ne 0 ]; then
            log "iteration $i left a mount behind; stopping"
            break
        fi
        i=$((i + 1))
        sleep 1
    done
fi

if [ "$fail_flag" -eq 0 ]; then
    log "done"
else
    log "failed fail_flag=$fail_flag"
fi
poweroff -f
