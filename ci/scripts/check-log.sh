#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Evaluate the QEMU serial log for the f2fs_evict_inode reproducer.
#
# Usage: check-log.sh <serial.log> <expect-crash|expect-clean>
#
#   expect-crash (baseline): PASS only if a
#       "kernel BUG at fs/f2fs/inode.c:<n>!" line is followed, within
#       30 lines, by a stack frame "f2fs_post_evict_inode+0x..."
#       (co-located match: the BUG and the frame must belong to the
#       same crash, audit B1). A lone BUG at inode.c:877
#       (f2fs_pre_evict_inode) is the wrong assertion and FAILs.
#   expect-clean (patched):  FAIL if any inode.c kernel BUG or any
#       "Kernel panic" appears anywhere; REQUIRE the fix's
#       "inode is dirty, ino:" warning, the guest's
#       "F2FS-REPRO: done" marker, and at least 2
#       "finished rc=137" iteration lines.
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
# with a co-located post-evict stack frame. The OTHER BUG_ON in this
# file, inode.c:877 in f2fs_pre_evict_inode, must never count.
BUG_RE='kernel BUG at fs/f2fs/inode\.c:'
POST_EVICT_RE='f2fs_post_evict_inode\+0x'
WARN_RE='inode is dirty, ino:'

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
        echo "PASS: reproduced the f2fs_evict_inode kernel BUG (inode.c BUG with co-located f2fs_post_evict_inode frame)"
        exit 0
    fi
    if [ "$bug_seen" = true ] && [ "$saw_877" = true ] && [ "$saw_other_bug" = false ]; then
        fail "only kernel BUG is at fs/f2fs/inode.c:877 (f2fs_pre_evict_inode) -- wrong assertion, not the FI_DIRTY_INODE eviction BUG"
    fi
    fail "no kernel BUG at fs/f2fs/inode.c:<n> with a f2fs_post_evict_inode+0x frame within the following 30 lines"
    ;;
expect-clean)
    [ "$bug_seen" = false ] || fail "patched kernel still BUGs at fs/f2fs/inode.c (see log tail above)"
    if grep -qE 'Kernel panic' "$LOG"; then
        fail "patched kernel panicked (see log tail above)"
    fi
    grep -q "$WARN_RE" "$LOG" || fail "fix warning ('$WARN_RE') never fired; the dirty-inode eviction path was not exercised"
    grep -q 'F2FS-REPRO: done' "$LOG" || fail "guest reproducer never completed (no 'F2FS-REPRO: done' marker)"
    finished_count=$(grep -c 'finished rc=137' "$LOG" || true)
    [ "$finished_count" -ge 2 ] || fail "expected at least 2 'finished rc=137' iteration lines, got $finished_count"
    echo "PASS: no BUG/panic, fix warning fired, reproducer completed"
    ;;
*)
    fail "unknown mode '$MODE' (use expect-crash or expect-clean)"
    ;;
esac
