#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Evaluate the QEMU serial log for the f2fs_evict_inode reproducer.
#
# Usage: check-log.sh <serial.log> <expect-crash|expect-clean>
#
#   expect-crash (baseline): the log must contain the kernel BUG in
#                            f2fs_post_evict_inode (fs/f2fs/inode.c).
#   expect-clean (patched):  no kernel BUG / panic anywhere, the fix's
#                            "inode is dirty" warning must have fired at
#                            least once (proves the trigger really reached
#                            eviction with a dirty inode), and the guest
#                            must have run the reproducer to completion.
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
# f2fs_evict_inode/f2fs_post_evict_inode. Line numbers drift between
# kernel versions, so match the file, then corroborate with the function.
BUG_RE='kernel BUG at fs/f2fs/inode\.c:'
FUNC_RE='f2fs_(post_)?evict_inode'
WARN_RE='inode is dirty, ino='

has_bug=false
if grep -qE "$BUG_RE" "$LOG" && grep -qE "$FUNC_RE" "$LOG"; then
    has_bug=true
fi

case "$MODE" in
expect-crash)
    [ "$has_bug" = true ] || fail "expected the f2fs_evict_inode kernel BUG, but it is absent"
    echo "PASS: reproduced the f2fs_evict_inode kernel BUG"
    ;;
expect-clean)
    [ "$has_bug" = false ] || fail "patched kernel still BUGs in f2fs_evict_inode"
    if grep -qE 'Kernel panic' "$LOG"; then
        fail "patched kernel panicked (see log tail above)"
    fi
    grep -q "$WARN_RE" "$LOG" || fail "fix warning never fired; the dirty-inode eviction path was not exercised"
    grep -q 'F2FS-REPRO: done' "$LOG" || fail "guest reproducer never completed (no 'F2FS-REPRO: done' marker)"
    echo "PASS: no BUG/panic, fix warning fired, reproducer completed"
    ;;
*)
    fail "unknown mode '$MODE' (use expect-crash or expect-clean)"
    ;;
esac
