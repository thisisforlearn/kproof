#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Guest-side driver v5 (own-mount producer) for the f2fs evict-inode bug.
#
# Runs as root inside the initramfs (invoked by /init). NO syz C binary is
# used any more (the vendored minimized repro was inert: audits 2-3 showed
# its mount/chmod/remount cycle could not strand FI_DIRTY_INODE, and CI
# run 4 forensics showed its guest create failing 4/4 on the corrupted
# root). Instead this driver recreates, from busybox ash, the syzbot
# CrashLog sequence (extid 5c81eb8c0a380fa578b5, master a881f0a8):
#
#   f2fs mount (loop, fault_injection=174, fault_type=0x3bfe8c, lazytime,
#      active_logs=4,noinline_xattr,nobarrier,user_xattr,mode=lfs,
#      alloc_mode=default)   [blob opts added in v5; exact cmd logged]
#   -> mkdir lower/upper/work/mnt/my_configfs/sys on the f2fs root
#   -> footer churn on the long-lived mount (stat root + file0/file1)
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
# v5 fixes over v4 (CI run 48378148174 baseline died in <1s, see
# findings/fix5-producer.md):
#  - v4 used the POSIX special builtin `:` with a redirection in the
#    main shell: when the create failed (E2BIG from the corrupted
#    root), non-interactive ash terminated instead of taking the else
#    branch. All plain-file creates are now subshell-wrapped colon
#    redirects, so a redirection failure kills only the subshell.
#  - Stderr suppression removed from mkdir/mount/cp/gunzip/churn creates
#    so errno text lands on serial (kept only where rc is already
#    logged AND the text is not evidence: sysctl echoes, dd records,
#    internal grep/stat probes with aggregated rc logging).
#  - If lower/upper/work/mnt cannot be created on the f2fs root, the
#    whole overlay quadruplet falls back to /tmp/ovl-$i: a tmpfs is
#    mounted there first (ramfs /tmp has no xattrs, which overlay
#    index/uuid handling wants on upper; mount failure degrades to
#    plain ramfs dirs, logged); logged distinctly, producer weakened
#    (upper inodes are not f2fs's).
#  - Footer churn: 300x stat(root/file0/file1) on the one long-lived
#    mount to accumulate the per-sbi time_to_inject counter past 174
#    within a single mount lifetime, with dmesg footer-count polls.
#
# Fail-flag policy (decided for v4, kept in v5): an f2fs mount failure,
# an overlay mount failure (after the whole fallback ladder), a gunzip
# failure, or a mount left behind after teardown FAILS the run
# (mark_fail) -- the producer did not run as designed. The tmpfs
# overlay-dirs fallback above is NOT itself a failure (it is the
# logged degraded path that still lets the ladder/churn run), but it
# is logged distinctly. Best-effort recreations (xattr ops, cgroup
# path, stat of nonexistent files, individual churn ops) are logged
# with their rc but are non-fatal. "F2FS-REPRO: done" is printed ONLY
# if the fail flag stayed clear through every iteration.
#
# NOTE on the host checker (read ci/scripts/check-log.sh): expect-clean
# requires >=2 "iteration N finished rc=0" lines (v5 logs rc=0 only
# when an iteration completed with the fail flag clear; see the
# _iter_rc forcing at the iteration log site). The baseline
# (expect-crash) leg is unaffected by iteration markers.
#
# Budget (defaults): per iteration worst case = gunzip 15s + f2fs mount
# 10s + mkdir/stat/cgroup recreations 10s + footer churn 15s + overlay
# ladder 15s + churn 20s + pressure dd capped 20s (timeout) +
# prune/umount/drop_caches teardowns 30s = 135s, rounded up to a 140s
# allowance; x3 iterations = 420s < 480s watchdog below (60s headroom;
# host QEMU_TIMEOUT=900 covers TCG wall-clock inflation). BusyBox ash
# has no guaranteed pipefail, so this uses `set -u` only; every failable
# command is guarded and logged. No `exit` is used in any helper
# (returns only); `set -u` makes unbound-variable use fatal, so every
# helper initializes its locals before any branch can read them.
set -u

export PATH=/bin
WATCHDOG_SECS="${F2FS_WATCHDOG_SECS:-480}"
ITERATIONS="${F2FS_ITERATIONS:-3}"
PER_ITER_BUDGET_SECS=140
DD_TIMEOUT_SECS="${F2FS_DD_TIMEOUT_SECS:-20}"
PRESSURE_MB="${F2FS_PRESSURE_MB:-300}"
OPS_CYCLES="${F2FS_OPS_CYCLES:-20}"
FOOTER_ITERS="${F2FS_FOOTER_ITERS:-300}"
MARK="F2FS-REPRO:"
IMAGE_GZ=/f2fs-image.gz
# Exact f2fs mount opts (v5): syzbot console fault pair (174 / 0x3bfe8c)
# + lazytime, plus the blob fragments active_logs=4,noinline_xattr,
# nobarrier,user_xattr,mode=lfs,alloc_mode=default. Built once here and
# used verbatim for both the attempted command and its log line, so the
# serial log always shows the exact command that was executed.
F2FS_MOUNT_OPTS="fault_injection=174,fault_type=3931788,lazytime,active_logs=4,noinline_xattr,nobarrier,user_xattr,mode=lfs,alloc_mode=default"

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
case "$FOOTER_ITERS" in
    ''|*[!0-9]*) mark_fail "FOOTER_ITERS='$FOOTER_ITERS' is not a non-negative integer, resetting to 300"; FOOTER_ITERS=300 ;;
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
mount -t proc proc /proc || log "mount proc failed (already mounted by /init?)"
mount -t sysfs sysfs /sys || log "mount sysfs failed (already mounted by /init?)"
mount -t devtmpfs devtmpfs /dev || log "mount devtmpfs failed (already mounted by /init?)"

# Make any oops fatal: panic -> reboot -> QEMU (-no-reboot) exits. This is
# what ends the baseline run right after the BUG. A failed write fails the
# run loudly (audit3 M2 hygiene): without it a non-fatal oops could pass
# crash mode while the patched leg also silently mismatch. Subshell form:
# a redirection failure can then never take the main shell down with it,
# whatever builtin quirks a given ash build has (v5 early-exit audit).
if ( echo 1 > /proc/sys/kernel/panic_on_oops ) 2>/dev/null; then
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

mkdir -p /tmp || true
# Subshell form is load-bearing here (kept from v4): `:` is a POSIX
# special builtin, and a redirection failure on a special builtin makes
# a non-interactive shell exit. Inside "( ... )" only the subshell dies;
# its exit status is the `if` condition and the parent shell continues.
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

# Budget arithmetic (defaults: 3*140 = 420s < 480s watchdog).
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
    _lbl=""
    _rc=0
    # `shift` is a POSIX special builtin: with fewer than 2 args its
    # failure would be fatal in non-interactive ash. Guard first so
    # shift can only ever run when it is guaranteed to succeed.
    if [ "$#" -lt 2 ]; then
        log "run_logged: bad call ($# args, need label + command)"
        return 2
    fi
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
# The opts are F2FS_MOUNT_OPTS: the syzbot console fault pair (rate 174,
# type 0x3bfe8c = 3931788, lazytime) plus the blob fragments
# active_logs=4,noinline_xattr,nobarrier,user_xattr,mode=lfs,
# alloc_mode=default (v5). The exact mount command is logged before
# each attempt using the same variables that execute it. Arming proof
# is kernel-side: each successful mount prints "build fault injection
# rate: 174" / "type: 0x3bfe8c" on serial.
# Returns 0 on success (cur_loopdev set only on path B), 1 if both fail.
mount_f2fs() {
    _img=""
    _mp=""
    _dev=""
    _img="$1"
    _mp="$2"
    cur_loopdev=""
    mkdir -p "$_mp" || true
    log "mount_f2fs attempt loop-opt cmd: mount -t f2fs -o loop,$F2FS_MOUNT_OPTS $_img $_mp"
    if mount -t f2fs -o "loop,$F2FS_MOUNT_OPTS" "$_img" "$_mp"; then
        log "f2fs mount OK via loop-opt: $_mp (watch serial for build fault injection rate/type lines)"
        return 0
    else
        log "f2fs mount via loop-opt FAILED rc=$? for $_mp (trying losetup ladder)"
    fi
    _dev=$(losetup -f) || _dev=""
    if [ -n "$_dev" ]; then
        log "losetup -f picked $_dev"
        if losetup "$_dev" "$_img"; then
            log "losetup $_dev $_img done"
            cur_loopdev="$_dev"
            log "mount_f2fs attempt losetup cmd: mount -t f2fs -o $F2FS_MOUNT_OPTS $_dev $_mp"
            if mount -t f2fs -o "$F2FS_MOUNT_OPTS" "$_dev" "$_mp"; then
                log "f2fs mount OK via losetup: $_dev on $_mp (watch serial for arming lines)"
                return 0
            else
                log "f2fs mount via losetup FAILED rc=$? for $_mp"
                losetup -d "$_dev" || log "mount_f2fs: losetup -d $_dev cleanup rc=$?"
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

# mount_overlay_ladder <ovl_base> : try the syzbot overlay opts, then
# progressively drop opts busybox/kernel may reject:
#   1) full:  index=on,nfs_export=on,uuid=off   (syzbot verbatim)
#   2) no uuid=off
#   3) plain lowerdir/upperdir/workdir only
# <ovl_base> is the directory holding the lower/upper/work/mnt
# quadruplet: the f2fs mountpoint in the strong path, or /tmp/ovl-$i
# in the v5 tmpfs fallback. Target is always <ovl_base>/mnt.
# Kernel note (fs/overlayfs/params.c in tree): index/nfs_export/uuid are
# unconditional runtime mount opts; CONFIG_OVERLAY_FS_INDEX only sets the
# default, it does not gate parsing. Ladder step 3 is for a busybox mount
# that mangles unknown opts, not for kernel config.
# Returns 0 iff some step mounted (logged distinctly); 1 if all failed.
mount_overlay_ladder() {
    _ovlbase=""
    _tgt=""
    _base=""
    _ovlbase="$1"
    _tgt="$_ovlbase/mnt"
    _base="lowerdir=$_ovlbase/lower,upperdir=$_ovlbase/upper,workdir=$_ovlbase/work"
    log "overlay mount attempt ladder=1-full cmd: mount -t overlay -o $_base,index=on,nfs_export=on,uuid=off overlay $_tgt"
    if mount -t overlay -o "$_base,index=on,nfs_export=on,uuid=off" overlay "$_tgt"; then
        log "OVERLAY MOUNT OK ladder=1-full (index=on,nfs_export=on,uuid=off) on $_tgt"
        grep " $_tgt " /proc/mounts 2>/dev/null || true
        return 0
    else
        log "overlay mount ladder=1-full FAILED rc=$? on $_tgt (trying ladder=2)"
    fi
    log "overlay mount attempt ladder=2-no-uuid cmd: mount -t overlay -o $_base,index=on,nfs_export=on overlay $_tgt"
    if mount -t overlay -o "$_base,index=on,nfs_export=on" overlay "$_tgt"; then
        log "OVERLAY MOUNT OK ladder=2-no-uuid (index=on,nfs_export=on) on $_tgt"
        grep " $_tgt " /proc/mounts 2>/dev/null || true
        return 0
    else
        log "overlay mount ladder=2 FAILED rc=$? on $_tgt (trying ladder=3)"
    fi
    log "overlay mount attempt ladder=3-plain cmd: mount -t overlay -o $_base overlay $_tgt"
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
    # Every local is initialized here, before any branch: under `set -u`
    # reading an unbound variable is fatal in ash, and several of these
    # (fallback/leak vars) are read on paths where they were never set
    # by the strong path. This is the v5 reordered-branch audit.
    _i=""
    _img=""
    _mp=""
    _mounted=0
    _ovl_mounted=0
    _ovl_base=""
    _ovl_on_f2fs=0
    _ovl_tmpfs=0
    _ovlbase_left=""
    _lower_ok=0
    _upper_ok=0
    _work_ok=0
    _mnt_ok=0
    _leaked=0
    _left=""
    _ovl_left=""
    _rc=0
    _n=0
    _f=""
    _of=""
    _d=""
    _fi=0
    _root_rc=0
    _f0_rc=0
    _f1_rc=0
    _root_ok=0
    _root_fail=0
    _f0_ok=0
    _f0_fail=0
    _f1_ok=0
    _f1_fail=0
    _have_dmesg=0
    _footer_count=0
    _footer_seen=0
    _i="$1"
    _img="/tmp/img$_i"
    _mp="/mnt$_i"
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
        # Unsuppressed (v5): the mkdir errno text is primary evidence
        # (run 5: E2BIG from the corrupted root depth). Per-dir success
        # is tracked for the overlay quadruplet (lower/upper/work/mnt).
        for _d in lower upper work mnt my_configfs sys; do
            if mkdir "$_mp/$_d"; then
                log "mkdir $_mp/$_d rc=0"
                case "$_d" in
                    lower) _lower_ok=1 ;;
                    upper) _upper_ok=1 ;;
                    work)  _work_ok=1 ;;
                    mnt)   _mnt_ok=1 ;;
                esac
            else
                log "mkdir $_mp/$_d rc=$? FAILED (best-effort; overlay fallback below decides)"
                case "$_d" in
                    lower) _lower_ok=0 ;;
                    upper) _upper_ok=0 ;;
                    work)  _work_ok=0 ;;
                    mnt)   _mnt_ok=0 ;;
                esac
            fi
        done

        # Overlay quadruplet selection (v5 fallback ladder for dirs):
        # strong path = all of lower/upper/work/mnt created on f2fs.
        # If any member is missing (brief trigger: upper/work, the
        # load-bearing pair; lower/mnt are equally required by the
        # overlay mount), recreate the WHOLE quadruplet under
        # /tmp/ovl-$i so the ladder can still run.
        # Fallback upper inodes are NOT f2fs inodes: producer weakened,
        # logged distinctly, but the mount still counts as the
        # overlay-mounted success path (no mark_fail for the fallback
        # itself). The f2fs root churn below runs either way.
        _ovl_base="$_mp"
        _ovl_on_f2fs=1
        if [ "$_lower_ok" -eq 1 ] && [ "$_upper_ok" -eq 1 ] && [ "$_work_ok" -eq 1 ] && [ "$_mnt_ok" -eq 1 ]; then
            log "overlay dirs: f2fs quadruplet $_ovl_base/{lower,upper,work,mnt} on_f2fs=1"
        else
            _ovl_base="/tmp/ovl-$_i"
            _ovl_on_f2fs=0
            log "overlay dirs fallback: tmpfs (upper NOT on f2fs — producer weakened, logged) base=$_ovl_base lower_ok=$_lower_ok upper_ok=$_upper_ok work_ok=$_work_ok mnt_ok=$_mnt_ok"
            # /tmp itself is ramfs rootfs (no xattr support, which
            # overlay index/uuid handling wants on the upper dir), so
            # mount a real tmpfs on the fallback base first. Best-
            # effort: failure degrades to ramfs dirs and the overlay
            # ladder below decides loudly; success is umounted in
            # teardown (tracked by _ovl_tmpfs, leak-checked).
            mkdir -p "$_ovl_base" || log "overlay dirs fallback: mkdir $_ovl_base rc=$?"
            if mount -t tmpfs tmpfs "$_ovl_base"; then
                _ovl_tmpfs=1
                log "overlay dirs fallback: tmpfs mounted on $_ovl_base"
            else
                log "overlay dirs fallback: tmpfs mount on $_ovl_base rc=$? FAILED (ramfs dirs; overlay ladder may fail loudly)"
            fi
            for _d in lower upper work mnt; do
                if mkdir -p "$_ovl_base/$_d"; then
                    log "overlay dirs fallback: mkdir $_ovl_base/$_d rc=0"
                else
                    log "overlay dirs fallback: mkdir $_ovl_base/$_d rc=$? FAILED (overlay ladder will fail loudly)"
                fi
            done
        fi

        # stat ./sys/file0 (syzbot: stat on a name that does not exist in
        # the image; recreates the lookup/dirty path, rc logged only).
        # Single attempt, so stderr stays unsuppressed (v5): the errno
        # text lands on serial next to the rc line.
        if stat "$_mp/sys/file0" >/dev/null; then
            log "stat $_mp/sys/file0 rc=0"
        else
            log "stat $_mp/sys/file0 rc=$? (expected failure: name absent)"
        fi
        # Root itself is the one pathname-reachable inode in the truncated
        # image (its dentry block is beyond EOF; children are not).
        if stat "$_mp" >/dev/null; then
            log "stat $_mp (root) rc=0"
        else
            log "stat $_mp (root) rc=$?"
        fi
        # Explicit atime touch on root: dirties FI_DIRTY_INODE (sync dirty
        # on f2fs; logged for the trace, non-fatal).
        if touch -a "$_mp/."; then
            log "touch -a $_mp/. rc=0"
        else
            log "touch -a $_mp/. rc=$? (best-effort)"
        fi

        # Footer accumulation on the long-lived mount (v5): the syzbot
        # crash needs the per-sbi time_to_inject counter to reach 174
        # within ONE mount lifetime, but run-4/5 mounts lived ~seconds
        # with only 10-50 footer-eligible calls each (counter resets
        # per mount). This mount stays alive for the whole iteration,
        # so stat-churn it: root (ino 3, iget/node-cache sanity) plus
        # the root-child names file0/file1 (lookup through the
        # corrupted depth; failures expected and counted). ~300 iters
        # x 3 stats; dmesg footer count polled every 50 iters (grep
        # applet is preflight-verified; dmesg is soft-checked here
        # because make-initramfs symlinks it but does not require-list
        # it, and polling must never gate the loop: the count cap is
        # what terminates it). Per-iter stderr is aggregated (900
        # identical failure lines would flood serial); iter0 rc's are
        # logged individually, the rest as aggregate rc counts.
        log "footer churn starting: iters=$FOOTER_ITERS mp=$_mp (stat root + file0 + file1 per iter)"
        if command -v dmesg >/dev/null 2>&1; then
            _have_dmesg=1
            log "footer churn: dmesg available (polling inject-count every 50 iters)"
        else
            _have_dmesg=0
            log "footer churn: dmesg NOT available (count-only loop, polling skipped)"
        fi
        _fi=0
        while [ "$_fi" -lt "$FOOTER_ITERS" ]; do
            stat "$_mp" >/dev/null 2>&1
            _root_rc=$?
            if [ "$_root_rc" -eq 0 ]; then _root_ok=$((_root_ok + 1)); else _root_fail=$((_root_fail + 1)); fi
            stat "$_mp/file0" >/dev/null 2>&1
            _f0_rc=$?
            if [ "$_f0_rc" -eq 0 ]; then _f0_ok=$((_f0_ok + 1)); else _f0_fail=$((_f0_fail + 1)); fi
            stat "$_mp/file1" >/dev/null 2>&1
            _f1_rc=$?
            if [ "$_f1_rc" -eq 0 ]; then _f1_ok=$((_f1_ok + 1)); else _f1_fail=$((_f1_fail + 1)); fi
            if [ "$_fi" -eq 0 ]; then
                log "footer churn iter0: stat $_mp rc=$_root_rc; stat $_mp/file0 rc=$_f0_rc; stat $_mp/file1 rc=$_f1_rc (file0/file1 failures expected if root lookup fails)"
            fi
            _fi=$((_fi + 1))
            if [ $((_fi % 50)) -eq 0 ]; then
                if [ "$_have_dmesg" -eq 1 ]; then
                    _footer_count=$(dmesg 2>/dev/null | grep -c 'inject inconsistent footer' || true)
                else
                    _footer_count=0
                fi
                case "$_footer_count" in
                    ''|*[!0-9]*) _footer_count=0 ;;
                esac
                log "footer churn progress iter=$_fi/$FOOTER_ITERS root_ok=$_root_ok root_fail=$_root_fail file0_ok=$_f0_ok file0_fail=$_f0_fail file1_ok=$_f1_ok file1_fail=$_f1_fail footer_count=$_footer_count"
                if [ "$_footer_count" -gt 0 ]; then
                    _footer_seen=1
                    log "footer churn: 'inject inconsistent footer' observed at iter=$_fi (count=$_footer_count); stopping churn early, mount continues"
                    break
                fi
            fi
        done
        if [ "$_footer_seen" -eq 0 ] && [ "$_have_dmesg" -eq 1 ]; then
            _footer_count=$(dmesg 2>/dev/null | grep -c 'inject inconsistent footer' || true)
            case "$_footer_count" in
                ''|*[!0-9]*) _footer_count=0 ;;
            esac
            if [ "$_footer_count" -gt 0 ]; then
                _footer_seen=1
            fi
        fi
        log "footer churn done iters_done=$_fi/$FOOTER_ITERS root_ok=$_root_ok root_fail=$_root_fail file0_ok=$_f0_ok file0_fail=$_f0_fail file1_ok=$_f1_ok file1_fail=$_f1_fail footer_count=$_footer_count footer_seen=$_footer_seen"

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
        # v5 fix for the run-5 death (CI 48378148174, serial line 436:
        # "/repro-f2fs.sh: line 340: can't create ... Argument list too
        # long" followed immediately by the init-wrapper poweroff):
        # v4 had a colon-redirect create in the MAIN shell. `:` is a
        # POSIX special builtin, and POSIX/non-interactive ash
        # semantics are that a redirection failure on a special
        # builtin makes the shell terminate -- the else branch below
        # was dead code on exactly the failure it exists to handle.
        # The subshell-wrapped form confines the fatal redirection to
        # the subshell; the parent sees only its status. Chosen over
        # an external `cat /dev/null` create because it needs no
        # applet assumptions, has
        # no fork/exec of a second binary, and mirrors the v4 /tmp
        # probe idiom already in this script. Stderr is suppressed
        # here because rc is logged in both branches AND the preceding
        # unsuppressed mkdir -p prints the same errno for this path
        # prefix on serial (run-5 line 433).
        if ( : > "$_mp/cgroup.cpu/test/memory.limit_in_bytes" ) 2>/dev/null; then
            log "create memory.limit_in_bytes rc=0"
        else
            log "create memory.limit_in_bytes rc=$? FAILED (best-effort, non-fatal)"
        fi
        run_logged "cat memory.limit_in_bytes" cat "$_mp/cgroup.cpu/test/memory.limit_in_bytes" || \
            log "cat memory.limit_in_bytes rc=$? (best-effort)"

        # Overlay mount (syzbot final op) on whichever quadruplet was
        # selected above ($_ovl_base: f2fs mountpoint, or /tmp/ovl-$i
        # tmpfs fallback). Failure after the full ladder fails the run:
        # the producer did not run as designed. A successful fallback
        # mount is the overlay-mounted success path, logged distinctly
        # by the dirs-fallback line (no mark_fail for the fallback).
        log "overlay mount: base=$_ovl_base on_f2fs=$_ovl_on_f2fs ovl_tmpfs=$_ovl_tmpfs"
        if mount_overlay_ladder "$_ovl_base"; then
            _ovl_mounted=1
        else
            mark_fail "iteration $_i: overlay mount failed on all ladder steps (base=$_ovl_base on_f2fs=$_ovl_on_f2fs)"
        fi

        # Churn: direct-upper files and, if the overlay mounted, files
        # through it (copy-up creates upper inodes; mkdir/rmdir cycles
        # exercise the overlay workdir/index cleanup path that printed
        # "cleanup of 'work/#1' failed" in the crash log). On the strong
        # path upper inodes are fresh f2fs nids 10+; on the tmpfs
        # fallback they are ramfs inodes (weaker, logged above). Every
        # op logged with rc, stderr unsuppressed (v5) so errno text
        # lands on serial; failures non-fatal (root-dir creates on this
        # corrupted image may legitimately fail -- loud, not fatal).
        # printf is a regular (non-special) builtin: a redirection
        # failure on it returns 1 to the `if` without exiting ash.
        _n=0
        while [ "$_n" -lt "$OPS_CYCLES" ]; do
            _f="$_ovl_base/upper/probe$_n"
            if printf 'x\n' >> "$_f"; then
                chmod 600 "$_f" || log "churn: chmod $_f rc=$?"
                stat "$_f" >/dev/null || log "churn: stat $_f rc=$?"
                log "churn: upper file $_f rc=0 cycle=$_n"
            else
                log "churn: create $_f rc=$? FAILED cycle=$_n"
            fi
            if [ "$_ovl_mounted" -eq 1 ]; then
                _of="$_ovl_base/mnt/fileA"
                if printf 'y\n' >> "$_of"; then
                    chmod 644 "$_of" || log "churn: chmod $_of rc=$?"
                    stat "$_of" >/dev/null || log "churn: stat $_of rc=$?"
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
                if mkdir "$_ovl_base/mnt/dirA"; then
                    printf 'z\n' > "$_ovl_base/mnt/dirA/f" || log "churn: create dirA/f rc=$?"
                    rm -f "$_ovl_base/mnt/dirA/f" || log "churn: rm dirA/f rc=$?"
                    rmdir "$_ovl_base/mnt/dirA" || log "churn: rmdir dirA rc=$?"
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
        # Subshell form (v5): see panic_on_oops note -- a sysctl write
        # failure must only ever fail this command, never the shell.
        # Suppression kept here: rc is logged in both branches and the
        # errno text adds nothing over procfs.
        if ( echo 3 > /proc/sys/vm/drop_caches ) 2>/dev/null; then
            log "prune: drop_caches (post-pressure, pre-sync) done"
        else
            log "prune: drop_caches write rc=$? FAILED (continuing)"
        fi

        # Teardown order: umount overlay -> sync -> umount f2fs ->
        # drop_caches again. No sync before the prune above. The
        # overlay target is $_ovl_base/mnt (f2fs or tmpfs fallback),
        # never a hardcoded $_mp/mnt. Stderr unsuppressed (v5).
        if [ "$_ovl_mounted" -eq 1 ]; then
            if umount "$_ovl_base/mnt"; then
                log "teardown: umount overlay $_ovl_base/mnt done"
                _ovl_mounted=0
            else
                log "teardown: umount overlay $_ovl_base/mnt rc=$? FAILED (continuing)"
            fi
        fi
        if sync; then
            log "teardown: sync done"
        else
            log "teardown: sync rc=$? FAILED (continuing)"
        fi
        if umount "$_mp"; then
            log "teardown: umount f2fs $_mp done"
            _mounted=0
        else
            log "teardown: umount f2fs $_mp rc=$? FAILED (retrying once after sync)"
            sync || true
            if umount "$_mp"; then
                log "teardown: umount f2fs $_mp done on retry"
                _mounted=0
            else
                log "teardown: umount f2fs $_mp still FAILED rc=$?"
            fi
        fi
        if [ "$_ovl_tmpfs" -eq 1 ]; then
            if umount "$_ovl_base"; then
                log "teardown: umount tmpfs fallback base $_ovl_base done"
                _ovl_tmpfs=0
            else
                log "teardown: umount tmpfs fallback base $_ovl_base rc=$? FAILED (continuing)"
            fi
        fi
        if [ -n "$cur_loopdev" ]; then
            losetup -d "$cur_loopdev" || log "teardown: losetup -d $cur_loopdev rc=$?"
            cur_loopdev=""
        fi
        if ( echo 3 > /proc/sys/vm/drop_caches ) 2>/dev/null; then
            log "teardown: second drop_caches done"
        else
            log "teardown: second drop_caches write rc=$? FAILED (continuing)"
        fi
    fi

    # A mount left behind leaks the loop device and the tmp image; fail
    # loudly and let the caller stop (next iteration would collide).
    # Both the f2fs mount and the overlay target (either base) count.
    _left=$(awk -v mp="$_mp" '$2 == mp { print $2 }' /proc/mounts 2>/dev/null) || true
    _ovl_left=""
    _ovlbase_left=""
    if [ -n "$_ovl_base" ]; then
        _ovl_left=$(awk -v mp="$_ovl_base/mnt" '$2 == mp { print $2 }' /proc/mounts 2>/dev/null) || true
    fi
    if [ -n "$_ovl_base" ] && [ "$_ovl_on_f2fs" -eq 0 ]; then
        _ovlbase_left=$(awk -v mp="$_ovl_base" '$2 == mp { print $2 }' /proc/mounts 2>/dev/null) || true
    fi
    if [ -n "$_left" ] || [ -n "$_ovl_left" ] || [ -n "$_ovlbase_left" ]; then
        mark_fail "iteration $_i: still mounted after teardown f2fs=$_left (mp=$_mp) overlay=$_ovl_left overlay_base=$_ovlbase_left (base=$_ovl_base)"
        _leaked=1
    fi
    # Tmpfs fallback dirs are per-iteration scratch: remove them only
    # once nothing is mounted on them (a leaked overlay/tmpfs mount
    # above already fails the run and stops the loop).
    if [ "$_ovl_on_f2fs" -eq 0 ] && [ -n "$_ovl_base" ] && [ -z "$_ovl_left" ] && [ -z "$_ovlbase_left" ]; then
        rm -rf "$_ovl_base" || log "iteration $_i: cleanup rm -rf $_ovl_base rc=$? (non-fatal: scratch)"
    fi
    rm -f /tmp/hog "$_img" "$_img.gz" || true
    log "iteration $_i teardown done mounted=$_mounted overlay_mounted=$_ovl_mounted ovl_base=$_ovl_base on_f2fs=$_ovl_on_f2fs ovl_tmpfs=$_ovl_tmpfs leaked=$_leaked"
    if [ "$_mounted" -ne 0 ] || [ "$_leaked" -ne 0 ]; then
        return 1
    fi
    return 0
}

log "starting iterations=$ITERATIONS watchdog=${WATCHDOG_SECS}s per_iter_budget=${PER_ITER_BUDGET_SECS}s footer_iters=$FOOTER_ITERS f2fs_opts=$F2FS_MOUNT_OPTS"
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
