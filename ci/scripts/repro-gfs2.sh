#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Guest driver for the GFS2 lf_depth harness (findings3/gfs2-fix.md
# SS4-5, findings2/gfs2-lfdepth.md SS3-4; findings3/fix-gfs2-harness.md).
# Packed by make-initramfs.sh as /repro-gfs2.sh and run by /init on
# the gfs2 legs; the pristine `mkfs.gfs2 -p lock_nolock` image is
# packed beside it as /gfs2-image.gz (host step in the workflow).
# The kernel under test is identical on both legs and this script
# does not know which leg it is on -- the host checker
# (expect-gfs2-crash / expect-gfs2-clean in check-log.sh)
# discriminates baseline (UBSAN + spin) from patched (fast EIO).
#
# Protocol (single pass, markers prefixed "GFS2-REPRO:"):
#   Phase A (create): gunzip /gfs2-image.gz to /tmp/gfs2.img, loop-
#     mount it rw, mkdir /mnt/d, touch 120 files f000..f119 (120 is
#     past the ~80-file stuffed capacity for 4-char names, so the
#     directory converts to exhash with i_depth=8 / size 2048 at
#     4096-byte blocks -- findings3/gfs2-fix.md SS4.2), verify count
#     and stat size, sync, umount. Any failure sets the fail flag.
#   Phase B (locate + patch, only if Phase A passed): run the static
#     C helper /gfs2_patch_leaf (ci/guest/gfs2_patch_leaf.c, compiled
#     -static in the workflow and packed by make-initramfs.sh via
#     GFS2_HELPER_BINARY) on $IMG. The helper scans the image in
#     4096-byte blocks, keeps header-valid gfs2_leaf blocks whose
#     bytes contain "f000" (magic 01161970, type 6/LF, format 600),
#     chooses the LAST candidate (largest offset; journal copies of
#     the same leaf precede the live leaf -- GFS2 lays the journal
#     out before the data blocks, findings3/fix-gfs2-harness.md
#     leaf-locate risks), requires lf_depth == 8 (i_depth for the
#     4096-block exhash dir Phase A proved via stat size 2048),
#     patches its low byte at block+25 (offsetof lf_depth = 24,
#     big-endian __be16 verified in linux/include/uapi/linux/
#     gfs2_ondisk.h:339-343, so +24 is the 00 high byte) from 8 to
#     9 = i_depth+1, and re-reads to log LF_AFTER=0009; it also logs
#     LEAF_BLOCK=/LEAF_OFFSET=, LF_BEFORE= and per-candidate lines.
#     This replaces the old busybox `grep -aob f000` + dd/od locate,
#     which broke on CI run 48768468619 (GREP_F000_RC=2 -- busybox
#     grep lacks working -aob there; findings3/fix-gfs2-helper.md).
#     On helper failure (nonzero rc) FAIL LOUD and do not mount ro --
#     patching the wrong block/depth assumptions would prove nothing.
#   Phase C (trigger, only if A+B passed): loop-mount ro, log
#     MOUNT_RO_RC=0, drop_caches attempt, `timeout 20 ls -A /mnt/d`
#     capturing LS_RC, print the done marker (only here: A+B passed
#     and ls returned), then a guarded umount and poweroff.
#     On the baseline kernel ls spins inside getdents64 in the
#     kernel: the guest `timeout` sends SIGTERM but the task never
#     returns to userspace to handle it (findings3/gfs2-fix.md
#     SS5.1), so neither LS_RC nor done prints and the 240s watchdog
#     below powers the guest off -- the serial log still carries the
#     UBSAN report, which is the baseline signature. Accepted.
#
# Mount protocol (verified in fs/gfs2/ops_fstype.c): nolock is built
# into GFS2 unconditionally (Kconfig:24-25; ops_fstype.c:969-971
# selects nolock_ops for proto "lock_nolock" with no ifdef -- there
# is no CONFIG_GFS2_FS_LOCKING_NOLOCK symbol). The protocol is
# chosen by the `lockproto=` mount option (fsparam_string
# "lockproto", ops_fstype.c:1411,1452-1453), falling back to the
# on-disk sb_lockproto when the option is absent (init_names(),
# ops_fstype.c:338-346) -- which `mkfs.gfs2 -p lock_nolock` already
# wrote. This script passes lockproto=lock_nolock explicitly AND
# relies on the mkfs-written superblock as the fallback, so either
# path alone would mount nolock; a bare `-o lock_nolock` token is
# NOT a defined gfs2 mount parameter and is never used.
#
# NOTE: busybox ash; use `set -u` only (no set -e), as in
# repro-selinux-leak.sh, so a failed mount cannot take the driver
# down before it logs and powers off. Busybox applets used beyond
# shell builtins: gunzip mount umount losetup mknod mkdir wc sync
# stat ls timeout touch tail dmesg sleep poweroff printf (asserted
# host-side via EXTRA_REQUIRED_APPLETS for this leg; all are in
# make-initramfs.sh's symlink superset). Phase B needs no grep/dd/od:
# the static helper binary /gfs2_patch_leaf does the scan/patch.
#
# Watchdog budget (240s; host QEMU_TIMEOUT=900 in the workflow
# covers boot plus this): gunzip + 120 touches with journal commits
# under TCG, a helper scan over a 64MiB image, and (patched leg) a
# fast EIO -- all well inside 240s of guest time. On the baseline leg
# the watchdog is the terminator by design (see Phase C).
set -u

export PATH=/bin
WATCHDOG_SECS=240
MARK="GFS2-REPRO:"
IMG="/tmp/gfs2.img"
IMAGE_GZ="/gfs2-image.gz"
FAIL=0
LOOP_DEV=""
LOOP_USED=0

log() { printf '%s %s\n' "$MARK" "$*"; }

note_fail() {
    FAIL=1
    log "FAIL: $*"
}

# --- watchdog --------------------------------------------------------------
(
    sleep "$WATCHDOG_SECS"
    log "watchdog fired after ${WATCHDOG_SECS}s"
    poweroff -f
) &
WATCHDOG_PID=$!
log "watchdog armed (${WATCHDOG_SECS}s, pid $WATCHDOG_PID)"
log "guest reached init (gfs2 lf_depth driver)"

# --- pseudo filesystems ----------------------------------------------------
mount -t proc proc /proc 2>/dev/null || log "mount proc failed"
mount -t sysfs sysfs /sys 2>/dev/null || log "mount sysfs failed"
mount -t devtmpfs devtmpfs /dev 2>/dev/null || log "mount devtmpfs failed"
mkdir -p /mnt /tmp 2>/dev/null || log "mkdir mountpoints failed"

# Loop-mount $IMG on /mnt. $1 = extra mount options ("" rw, "ro").
# Sets LOOP_DEV/LOOP_USED for the matching unmount; returns the
# mount rc. Prefer an explicit losetup (BLK_DEV_LOOP min-count 8
# pre-creates /dev/loop0..7 under devtmpfs); fall back to busybox
# mount's own -o loop handling if losetup setup fails.
loop_mount() {
    _opts="lockproto=lock_nolock"
    if [ -n "${1:-}" ]; then
        _opts="$_opts,$1"
    fi
    LOOP_DEV=""
    LOOP_USED=0
    if [ ! -e /dev/loop0 ]; then
        mknod /dev/loop0 b 7 0 2>/dev/null || true
        log "MKNOD_LOOP0 attempted (node was missing)"
    fi
    losetup /dev/loop0 "$IMG" 2>/dev/null
    _losetup_rc=$?
    log "LOSETUP_RC=$_losetup_rc"
    if [ "$_losetup_rc" -eq 0 ]; then
        mount -t gfs2 -o "$_opts" /dev/loop0 /mnt 2>/dev/null
        _mount_rc=$?
        log "MOUNT_RC=$_mount_rc opts=$_opts dev=/dev/loop0"
        if [ "$_mount_rc" -eq 0 ]; then
            LOOP_DEV=/dev/loop0
            LOOP_USED=1
            return 0
        fi
        losetup -d /dev/loop0 2>/dev/null || true
        return "$_mount_rc"
    fi
    mount -t gfs2 -o "loop,$_opts" "$IMG" /mnt 2>/dev/null
    _mount_rc=$?
    log "MOUNT_RC=$_mount_rc opts=loop,$_opts dev=$IMG"
    if [ "$_mount_rc" -eq 0 ]; then
        LOOP_DEV="$IMG"
        LOOP_USED=0
        return 0
    fi
    return "$_mount_rc"
}

loop_umount() {
    umount /mnt 2>/dev/null
    _umount_rc=$?
    if [ "$LOOP_USED" -eq 1 ] && [ -n "$LOOP_DEV" ]; then
        losetup -d "$LOOP_DEV" 2>/dev/null || true
    fi
    LOOP_DEV=""
    LOOP_USED=0
    return "$_umount_rc"
}

# Log the tail of the kernel log after a mount attempt (mount
# protocol / join-cluster lines land there).
log_dmesg_tail() {
    dmesg 2>/dev/null | tail -n 5 | while IFS= read -r _dline; do
        log "DMESG: $_dline"
    done
    return 0
}

# --- Phase A: unpack, mount rw, create the exhash directory ---------------
log "PHASE_A_BEGIN"
if [ ! -f "$IMAGE_GZ" ]; then
    note_fail "no $IMAGE_GZ packed (gfs2 image step did not pack the image?)"
else
    gunzip -c "$IMAGE_GZ" > "$IMG" 2>/dev/null
    _gunzip_rc=$?
    log "GUNZIP_RC=$_gunzip_rc"
    if [ "$_gunzip_rc" -ne 0 ]; then
        note_fail "gunzip of $IMAGE_GZ failed rc=$_gunzip_rc"
    fi
fi

if [ "$FAIL" -eq 0 ]; then
    _img_size=$(wc -c < "$IMG" 2>/dev/null || printf 'MISSING')
    log "IMAGE_SIZE=$_img_size"
    loop_mount ""
    _mount_a_rc=$?
    log "MOUNT_RW_RC=$_mount_a_rc"
    log_dmesg_tail
    if [ "$_mount_a_rc" -ne 0 ]; then
        note_fail "rw mount of gfs2 image failed rc=$_mount_a_rc (see DMESG lines)"
    fi
fi

if [ "$FAIL" -eq 0 ]; then
    mkdir -p /mnt/d 2>/dev/null
    _mkdir_rc=$?
    log "MKDIR_RC=$_mkdir_rc"
    if [ "$_mkdir_rc" -ne 0 ]; then
        note_fail "mkdir /mnt/d failed rc=$_mkdir_rc"
    else
        _i=0
        while [ "$_i" -lt 120 ]; do
            _name=$(printf 'f%03d' "$_i")
            touch "/mnt/d/$_name" 2>/dev/null || note_fail "touch /mnt/d/$_name failed"
            _i=$((_i + 1))
        done
        sync 2>/dev/null || true
        _count=$(ls /mnt/d 2>/dev/null | wc -l || printf 'MISSING')
        while :; do
            case "$_count" in
                ' '*) _count=${_count#?} ;;
                *) break ;;
            esac
        done
        log "FILE_COUNT=$_count"
        if [ "$_count" != "120" ]; then
            note_fail "expected 120 files in /mnt/d, found '$_count'"
        fi
        # Exhash plausibility: size 2048 <=> i_depth 8 at 4096-byte
        # blocks (findings3/gfs2-fix.md SS4.2). Try the formatted
        # size first, then the plain stat output; log both rc/size.
        _stat_size=$(stat -c %s /mnt/d 2>/dev/null)
        _stat_fmt_rc=$?
        _stat_out=$(stat /mnt/d 2>&1)
        _stat_rc=$?
        log "STAT_FMT_RC=$_stat_fmt_rc STAT_FMT_SIZE=$_stat_size"
        log "STAT_RC=$_stat_rc"
        log "STAT_OUT=$_stat_out"
        if [ "$_stat_size" = "2048" ]; then
            log "STAT_SIZE_PLAUSIBLE=yes (2048 => exhash i_depth=8)"
        else
            case "$_stat_out" in
                *2048*)
                    log "STAT_SIZE_PLAUSIBLE=yes-via-plain-stat (2048)"
                    ;;
                *)
                    note_fail "dir size is not 2048 (stat_fmt='$_stat_size'); exhash/i_depth=8 assumption broken"
                    ;;
            esac
        fi
    fi
fi

if [ "$FAIL" -eq 0 ] || [ -n "$LOOP_DEV" ]; then
    sync 2>/dev/null || true
    loop_umount
    _umount_a_rc=$?
    log "UMOUNT_A_RC=$_umount_a_rc"
    if [ "$_umount_a_rc" -ne 0 ] && [ "$FAIL" -eq 0 ]; then
        note_fail "umount after Phase A failed rc=$_umount_a_rc (image may be dirty)"
    fi
fi
log "PHASE_A_END fail=$FAIL"

# --- Phase B: locate slot leaf via f000, verify header, patch one byte ----
# Skipped entirely unless Phase A passed: patching an unverified
# image would prove nothing.
if [ "$FAIL" -ne 0 ]; then
    log "PHASE_B_SKIPPED (Phase A failed)"
else
    log "PHASE_B_BEGIN"
    # Static C helper (packed as /gfs2_patch_leaf by make-initramfs.sh
    # via GFS2_HELPER_BINARY; see header): scans $IMG in 4096-byte
    # blocks, verifies leaf headers, chooses the LAST f000 candidate,
    # requires lf_depth==8, patches block+25 to 9, re-reads and logs
    # CANDIDATE/LEAF_BLOCK=/LF_BEFORE=/LF_AFTER= (the tokens
    # check-log.sh greps). Replaces the broken busybox grep/dd/od
    # locate (GREP_F000_RC=2 on run 48768468619). Helper output goes
    # straight to the console (helper errors to stderr, merged here).
    if [ ! -x /gfs2_patch_leaf ]; then
        note_fail "/gfs2_patch_leaf missing/not executable (helper compile/pack step did not pack it?)"
    else
        /gfs2_patch_leaf "$IMG" 2>&1
        _helper_rc=$?
        log "GFS2_HELPER_RC=$_helper_rc"
        if [ "$_helper_rc" -ne 0 ]; then
            note_fail "gfs2_patch_leaf failed rc=$_helper_rc (see GFS2-HELPER-ERROR / CANDIDATE lines above)"
        fi
    fi
    log "PHASE_B_END fail=$FAIL"
fi

# --- Phase C: ro mount, ls trigger, done, guarded umount -------------------
if [ "$FAIL" -ne 0 ]; then
    log "PHASE_C_SKIPPED (Phase A/B failed); powering off without done marker"
else
    log "PHASE_C_BEGIN"
    loop_mount "ro"
    _mount_ro_rc=$?
    log "MOUNT_RO_RC=$_mount_ro_rc"
    log_dmesg_tail
    if [ "$_mount_ro_rc" -ne 0 ]; then
        note_fail "ro mount of patched gfs2 image failed rc=$_mount_ro_rc"
    else
        log "MOUNT_RO_OK"
        echo 3 > /proc/sys/vm/drop_caches 2>/dev/null
        log "DROP_CACHES_RC=$?"
        timeout 20 ls -A /mnt/d > /tmp/ls.out 2>&1
        LS_RC=$?
        log "LS_RC=$LS_RC"
        while IFS= read -r _lsline; do
            log "LS_OUT: $_lsline"
        done < /tmp/ls.out
        # ls returned (patched kernel: fast EIO) -- the done marker
        # is printed BEFORE the guarded umount, which may itself
        # stall on a withdrawn filesystem and must not gate it.
        log "done"
        timeout 10 umount /mnt 2>/dev/null
        _umount_c_rc=$?
        log "UMOUNT_C_RC=$_umount_c_rc"
        if [ "$LOOP_USED" -eq 1 ] && [ -n "$LOOP_DEV" ]; then
            losetup -d "$LOOP_DEV" 2>/dev/null || true
        fi
    fi
    log "PHASE_C_END fail=$FAIL"
fi

poweroff -f
