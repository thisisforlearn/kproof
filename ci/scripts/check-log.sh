#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Evaluate the QEMU serial log for the f2fs_evict_inode reproducer.
#
# Usage: check-log.sh <serial.log> <expect-crash|expect-clean>
#
#   expect-crash (baseline): PASS only if a
#       "kernel BUG at fs/f2fs/inode.c:<n>!" line is followed, within
#       30 lines, by a co-located post-evict frame -- either the
#       non-inlined "f2fs_post_evict_inode+0x..." frame or the inlined
#       "RIP: ... f2fs_post_evict_inode ... [inline]" form syzbot's
#       real trace prints (audit2-guest B2: +0x-only can never match
#       an inlined crash) -- AND at least one fault-injection arming
#       line is present. A lone BUG at inode.c:877
#       (f2fs_pre_evict_inode) is the wrong assertion and FAILs.
#   expect-clean (patched):  FAIL if any inode.c kernel BUG or any
#       "Kernel panic" appears anywhere; REQUIRE the fix's
#       post-evict-specific "f2fs_post_evict_inode: inode is dirty,
#       ino:" warning (distinct from the delete-path f2fs_evict_inode
#       warning), at least one arming line, the guest's
#       "F2FS-REPRO: done" marker, and at least 2
#       "iteration N finished rc=0" lines (v4 own-mount iterations
#       log rc=0 only when the fail flag stayed clear for that
#       iteration; the v3 "finished rc=137" setsid-kill artifact
#       no longer exists).
set -euo pipefail

LOG="${1:?usage: check-log.sh <serial.log> <expect-crash|expect-clean>}"
MODE="${2:?usage: check-log.sh <serial.log> <expect-crash|expect-clean>}"

fail() {
    echo "FAIL: $*" >&2
    echo "---- last 150 lines of $LOG ----" >&2
    tail -n 150 "$LOG" >&2 || true
    exit 1
}

[ -f "$LOG" ] || fail "serial log $LOG does not exist"
[ -s "$LOG" ] || fail "serial log $LOG is empty"

# Baseline signature: with CONFIG_F2FS_CHECK_FS=y, f2fs_bug_on() is BUG(),
# which prints "kernel BUG at fs/f2fs/inode.c:<line>!" and oopses in
# f2fs_post_evict_inode (called from f2fs_evict_inode). Line numbers
# drift between kernel versions, so match the file, then corroborate
# with a co-located post-evict stack frame (inlined RIP form accepted,
# see POST_EVICT_RE). The OTHER BUG_ON in this file, inode.c:877 in
# f2fs_pre_evict_inode, must never count.
BUG_RE='kernel BUG at fs/f2fs/inode\.c:'
# Accept the non-inlined +0x frame, the inlined RIP form
# ("... f2fs_post_evict_inode fs/f2fs/inode.c:988 [inline]"), and any
# RIP line naming the function (audit2-guest B2). The :877 rejection
# below stays: a window anchored on an inode.c:877! BUG line is never
# eligible, however the following frames look.
POST_EVICT_RE='(f2fs_post_evict_inode\+0x|f2fs_post_evict_inode .*\[inline\]|RIP:.*f2fs_post_evict_inode)'
# Post-evict-specific warn (patch v4 renders the prefix with __func__,
# i.e. literally "f2fs_post_evict_inode: inode is dirty, ino:...").
# Anchoring on the function prefix is what distinguishes it from the
# byte-similar delete-path warn "f2fs_evict_inode: inode is dirty,
# ino:...", which baseline also prints (audit2-guest B3). Do not
# require ino= : the patched text uses "ino:%llu".
WARN_RE='f2fs_post_evict_inode: inode is dirty, ino:'
# Mount-time arming proof, printed per armed mount. Both modes
# require >=1 such line (audit2-guest M7): without it a crash/warn
# proves nothing about the armed repro.
ARMING_RE='build fault injection rate: 174'

bug_seen=false
saw_877=false
saw_other_bug=false
crash_ok=false
while IFS= read -r bugline; do
    bug_seen=true
    case "$bugline" in
        *"fs/f2fs/inode.c:877!"*)
            saw_877=true
            continue
            ;;
    esac
    saw_other_bug=true
    lineno=${bugline%%:*}
    case "$lineno" in
        ''|*[!0-9]*) continue ;;
    esac
    start=$((lineno + 1))
    end=$((lineno + 30))
    if sed -n "${start},${end}p" "$LOG" | grep -qE "$POST_EVICT_RE"; then
        crash_ok=true
        break
    fi
done < <(grep -nE "$BUG_RE" "$LOG" || true)

case "$MODE" in
expect-crash)
    if [ "$crash_ok" = true ]; then
        grep -q "$ARMING_RE" "$LOG" || fail "BUG signature present but no fault-injection arming evidence ('$ARMING_RE') in log; cannot attribute crash to the armed repro"
        echo "PASS: reproduced the f2fs_evict_inode kernel BUG (inode.c BUG with co-located f2fs_post_evict_inode frame)"
        exit 0
    fi
    if [ "$bug_seen" = true ] && [ "$saw_877" = true ] && [ "$saw_other_bug" = false ]; then
        fail "only kernel BUG is at fs/f2fs/inode.c:877 (f2fs_pre_evict_inode) -- wrong assertion, not the FI_DIRTY_INODE eviction BUG"
    fi
    fail "no kernel BUG at fs/f2fs/inode.c:<n> with a f2fs_post_evict_inode frame (incl. inlined RIP form) within the following 30 lines"
    ;;
expect-clean)
    [ "$bug_seen" = false ] || fail "patched kernel still BUGs at fs/f2fs/inode.c (see log tail above)"
    if grep -qE 'Kernel panic' "$LOG"; then
        fail "patched kernel panicked (see log tail above)"
    fi
    grep -q "$ARMING_RE" "$LOG" || fail "no fault-injection arming evidence ('$ARMING_RE') in log; cannot attribute run to the armed repro"
    grep -q "$WARN_RE" "$LOG" || fail "fix warning ('$WARN_RE') never fired; the dirty-inode eviction path was not exercised (a delete-path 'f2fs_evict_inode: inode is dirty' warn does not count)"
    grep -q 'F2FS-REPRO: done' "$LOG" || fail "guest reproducer never completed (no 'F2FS-REPRO: done' marker)"
    finished_count=$(grep -c 'finished rc=0' "$LOG" || true)
    [ "$finished_count" -ge 2 ] || fail "expected at least 2 'iteration N finished rc=0' lines, got $finished_count"
    echo "PASS: no BUG/panic, fix warning fired, reproducer completed"
    ;;
*)
    fail "unknown mode '$MODE' (use expect-crash or expect-clean)"
    ;;
esac
