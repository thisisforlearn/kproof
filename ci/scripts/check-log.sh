#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Evaluate the QEMU serial log for the generic PCI BAR-bind reproducer
# (matrix drivers: m_can_pci, intel-ish, dw_mmc_pci; ci/README.md).
#
# Usage: check-log.sh <serial.log> <expect-crash|expect-clean> <rip_regex>
#   <rip_regex> is a grep -E alternation of the expected faulting /
#   probe-path symbol names for the matrix driver (passed explicitly by
#   the workflow matrix; env RIP_RE is accepted as a fallback if the
#   third argument is omitted). Verified per-driver values (symbol
#   names read from the kernel source; see findings3/fix-bar-harness.md):
#     m_can_pci:  iomap_read_reg|m_can_read|m_can_check_core_release|m_can_pci_probe
#     intel-ish:  ish_reg_read|ish_set_host_rdy|ish_hw_start|ish_init|ish_probe
#     dw_mmc_pci: dw_mci_probe|dw_mci_pci_probe|mci_readl
#
#   expect-crash (baseline): PASS only if a
#       "BUG: unable to handle page fault for address:" header is
#       followed, within 30 lines, by a co-located
#       "RIP: 0010:<symbol matching rip_regex>" line, AND the oops CR2
#       equals the expected_cr2 the guest printed in its KPROOF-REPRO
#       target marker (BAR port + 0x10000 PIO offset + fault offset).
#       The co-location window and the CR2 equality tie the fault to
#       this device and this accessor, not just any oops.
#   expect-clean (patched):  FAIL if any page-fault BUG, any
#       "Oops: [#1]", or any "Kernel panic" appears; REQUIRE the guest
#       KPROOF-REPRO target marker (device + expected_cr2 selected), a
#       non-zero bind rc (the patched probe rejected the I/O BAR before
#       iomapping), and the guest "done" marker. A silent skip cannot
#       pass.
#
# Adapted from the proven ioat/intel-qep checkers in git history: same
# sed extraction of expected_cr2 / CR2 and the same bind-rc logic, with
# the RIP expectation parameterised by <rip_regex> for the matrix.
set -euo pipefail

LOG="${1:?usage: check-log.sh <serial.log> <expect-crash|expect-clean> <rip_regex>}"
MODE="${2:?usage: check-log.sh <serial.log> <expect-crash|expect-clean> <rip_regex>}"
RIP_RE="${3:-${RIP_RE:-}}"

fail() {
    echo "FAIL: $*" >&2
    echo "---- last 150 lines of $LOG ----" >&2
    tail -n 150 "$LOG" >&2 || true
    exit 1
}

[ -n "$RIP_RE" ] || fail "no RIP regex given (third argument, or RIP_RE env)"
[ -f "$LOG" ] || fail "serial log $LOG does not exist"
[ -s "$LOG" ] || fail "serial log $LOG is empty"

# Baseline signature pieces. The #PF header comes from the x86 fault
# handler; the RIP line is %pS ("symbol+offset/size"). The caller's
# alternation covers inlining choices at different optimisation levels
# (static inline helpers such as m_can_read/ish_reg_read/mci_readl may
# appear either by name or folded into their callers).
OOPS_HDR_RE='BUG: unable to handle page fault for address:'
RIP_FULL_RE="RIP: 0010:(${RIP_RE})(\+0x[0-9a-f]+)?"

# Co-location window: a BUG header whose following 30 lines contain the
# matching RIP. (The CR2 register line sits inside the same oops dump;
# its value is checked separately below, exactly as the ioat checker
# did.)
bug_seen=false
crash_ok=false
while IFS= read -r bugline; do
    bug_seen=true
    lineno=${bugline%%:*}
    case "$lineno" in
        ''|*[!0-9]*) continue ;;
    esac
    start=$((lineno + 1))
    end=$((lineno + 30))
    if sed -n "${start},${end}p" "$LOG" | grep -qE "$RIP_FULL_RE"; then
        crash_ok=true
        break
    fi
done < <(grep -nE "$OOPS_HDR_RE" "$LOG" || true)

# CR2 must equal BAR port + PIO_OFFSET (0x10000) + fault offset.
# repro-bar-bind.sh prints the expected value before triggering the
# bind; this is the ioat checker's arithmetic check, unchanged.
check_cr2() {
    expected_hex=$(sed -n 's/.*expected_cr2=0x\([0-9a-fA-F]*\).*/\1/p' "$LOG" | tail -n 1)
    cr2_hex=$(sed -n 's/.*CR2: \([0-9a-fA-F]\{16\}\).*/\1/p' "$LOG" | tail -n 1)
    [ -n "$expected_hex" ] || fail "no 'KPROOF-REPRO: ... expected_cr2=0x...' marker in $LOG"
    [ -n "$cr2_hex" ] || fail "no 'CR2: ...' register dump in $LOG"
    if [ "$((16#$expected_hex))" -ne "$((16#$cr2_hex))" ]; then
        fail "CR2 mismatch: oops CR2=0x$cr2_hex, expected 0x$expected_hex (BAR port + 0x10000 + fault offset)"
    fi
    echo "CR2 check OK: 0x$cr2_hex == BAR port + 0x10000 + fault offset"
}

case "$MODE" in
expect-crash)
    if [ "$crash_ok" = true ]; then
        check_cr2
        echo "PASS: reproduced the I/O-port BAR page fault (BUG header + co-located RIP matching '$RIP_RE' within 30 lines, CR2 arithmetic verified)"
        exit 0
    fi
    if [ "$bug_seen" = true ]; then
        fail "page-fault BUG present but no co-located RIP matching '$RIP_RE' within the following 30 lines"
    fi
    fail "no 'BUG: unable to handle page fault for address:' header with a co-located RIP matching '$RIP_RE' within 30 lines"
    ;;
expect-clean)
    [ "$bug_seen" = false ] || fail "patched kernel still page-faults (BUG header present; see log tail above)"
    if grep -qE 'Oops: [0-9a-f]+ \[#1\]' "$LOG"; then
        fail "patched kernel oopsed for some other reason; the test is not clean"
    fi
    if grep -qE 'Kernel panic' "$LOG"; then
        fail "patched kernel panicked (see log tail above)"
    fi
    # Arming equivalent: the guest must have selected the I/O-BAR
    # device, attempted the bind, and the patched probe must have
    # rejected it (non-zero bind rc) -- a silent skip must not pass.
    grep -q 'KPROOF-REPRO: target=' "$LOG" || fail "reproducer never selected a PCI device (no 'KPROOF-REPRO: target=' marker)"
    rc=$(sed -n 's/.*KPROOF-REPRO: bind attempt returned rc=\([0-9-]*\).*/\1/p' "$LOG" | tail -n 1)
    [ -n "$rc" ] || fail "no bind return code in $LOG (bind never completed)"
    [ "$rc" -ne 0 ] || fail "matrix driver bound successfully to the I/O-BAR device; probe should have rejected it"
    grep -q 'KPROOF-REPRO: done' "$LOG" || fail "guest reproducer never completed (no 'KPROOF-REPRO: done' marker)"
    echo "PASS: no BUG/panic/oops, probe rejected the I/O-BAR device (bind rc=$rc), reproducer completed"
    ;;
*)
    fail "unknown mode '$MODE' (use expect-crash or expect-clean)"
    ;;
esac
