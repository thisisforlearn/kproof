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
#   Phase B (locate + patch, only if Phase A passed): find the leaf
#     block holding f000 via `grep -aob f000`, align the hit down to
#     its 4096-byte block, and verify the gfs2_leaf header there
#     (magic 01161970, type 6/LF, format 600) plus a sane lf_depth
#     (bytes +24..25 = 0000..0008; i_depth is 8 so lf_depth <= 8 on a
#     kernel-written leaf -- see the SS4.3 locator asserts in
#     findings3/gfs2-fix.md). Journal copies of the same leaf are
#     also hits; among header-valid candidates the LAST (largest
#     offset) is used -- GFS2 lays the journal out before the data
#     blocks the allocator hands out, so the live leaf is the last
#     copy (findings3/fix-gfs2-harness.md, leaf-locate risks). Then
#     patch exactly one byte: lf_depth low byte at block+25
#     (offsetof lf_depth = 24, big-endian __be16, so +24 is the 00
#     high byte and +25 holds the value) from <=8 to 9 = i_depth+1,
#     and re-read to log LF_AFTER=0009. If no header-valid leaf is
#     found or the re-read differs, FAIL LOUD and do not mount ro --
#     patching the wrong block/depth assumptions would prove nothing.
#   Phase C (trigger, only if A+B passed): loop-mount ro, log
#     MOUNT_RO_RC=0, drop_caches attempt, `timeout 20 ls -f /mnt/d`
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
# shell builtins: gunzip mount umount losetup mknod mkdir grep cat
# wc sync stat ls dd od tr timeout touch dmesg sleep poweroff
# printf (od asserted host-side via EXTRA_REQUIRED_APPLETS for this
# leg; all are in make-initramfs.sh's symlink superset).
#
# Watchdog budget (240s; host QEMU_TIMEOUT=900 in the workflow
# covers boot plus this): gunzip + 120 touches with journal commits
# under TCG, a grep over a 64MiB image, and (patched leg) a fast
# EIO -- all well inside 240s of guest time. On the baseline leg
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

# Read $2 hex bytes at byte offset $1 of $IMG as one hex string.
read_hex() {
    dd if="$IMG" bs=1 skip="$1" count="$2" 2>/dev/null | od -An -tx1 | tr -d ' \n'
}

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
    grep -aob 'f000' "$IMG" > /tmp/hits.txt 2>/dev/null
    _grep_rc=$?
    log "GREP_F000_RC=$_grep_rc"
    _leaf_block=""
    _leaf_lf_before=""
    while IFS= read -r _hit; do
        [ -n "$_hit" ] || continue
        _off=${_hit%%:*}
        case "$_off" in
            ''|*[!0-9]*) continue ;;
        esac
        _block=$(((_off / 4096) * 4096))
        _magic=$(read_hex "$_block" 4)
        _type=$(read_hex $((_block + 4)) 4)
        _format=$(read_hex $((_block + 16)) 4)
        _lf=$(read_hex $((_block + 24)) 2)
        _valid=0
        if [ "$_magic" = "01161970" ] && [ "$_type" = "00000006" ] && [ "$_format" = "00000258" ]; then
            case "$_lf" in
                000[0-8]) _valid=1 ;;
            esac
        fi
        log "CANDIDATE hit=$_off block=$_block magic=$_magic type=$_type format=$_format lf_depth=$_lf valid=$_valid"
        if [ "$_valid" -eq 1 ]; then
            _leaf_block="$_block"
            _leaf_lf_before="$_lf"
        fi
    done < /tmp/hits.txt
    if [ -z "$_leaf_block" ]; then
        note_fail "no header-valid leaf block found via f000 hits (wrong block/depth assumptions; see CANDIDATE lines)"
    else
        log "LEAF_BLOCK=$_leaf_block"
        log "LF_BEFORE=$_leaf_lf_before"
        # Patch the low byte of the big-endian __be16 lf_depth at
        # block+25 (offsetof=24; +24 is the 00 high byte): 9 =
        # i_depth(8)+1, exactly the deterministic underflow case.
        printf '\011' | dd of="$IMG" bs=1 seek=$((_leaf_block + 25)) count=1 conv=notrunc 2>/dev/null
        _patch_rc=$?
        log "PATCH_RC=$_patch_rc seek=$((_leaf_block + 25))"
        sync 2>/dev/null || true
        _lf_after=$(read_hex $((_leaf_block + 24)) 2)
        log "LF_AFTER=$_lf_after"
        if [ "$_patch_rc" -ne 0 ]; then
            note_fail "dd patch failed rc=$_patch_rc"
        fi
        if [ "$_lf_after" != "0009" ]; then
            note_fail "LF_AFTER=$_lf_after, expected 0009 (patch byte did not land; printf/dd syntax or wrong block)"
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
        echo 3 > /proc/drop_caches 2>/dev/null
        log "DROP_CACHES_RC=$?"
        timeout 20 ls -f /mnt/d > /tmp/ls.out 2>&1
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
