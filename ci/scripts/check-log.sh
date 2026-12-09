#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Evaluate the QEMU serial log for the intel-qep I/O-port BAR0 reproducer
# (findings2/pci-bar-pattern.md §1).
#
# Usage: check-log.sh <serial.log> <expect-crash|expect-clean>
#
#   expect-crash (baseline): PASS only if a
#       "BUG: unable to handle page fault for address:" header is
#       followed, within 30 lines, by a co-located
#       "RIP: 0010:intel_qep_(readl|init|probe)" line (the first raw
#       readl of QEPCON in intel_qep_init, called from probe; readl/init
#       are static/inline there, so any of the three names can appear
#       at the RIP), AND the oops CR2 equals the expected_cr2 the guest
#       printed in its target marker (BAR0 port + 0x10000 PIO offset +
#       0x00 QEPCON offset). The CR2 equality is the precise signature:
#       it ties the fault to this device and this accessor, not just
#       any intel-qep oops.
#   expect-clean (patched):  FAIL if any page-fault BUG, any
#       "Oops: [#1]", or any "Kernel panic" appears; REQUIRE the guest
#       target marker (device + expected_cr2 selected), a non-zero
#       bind rc (the patched probe rejected the I/O BAR before
#       iomapping), and the guest "done" marker. A silent skip cannot
#       pass.
#
# Adapted from the proven ioat checker in git history (21cad7f::
# ci/scripts/check-log.sh): same sed extraction of expected_cr2 / CR2
# and the same bind-rc logic, with the ioat oops/RIP greps replaced by
# a 30-line co-location window (independent greps could pair a BUG
# header from one fault with an intel_qep RIP from an unrelated one).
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

# Baseline signature pieces. The #PF header comes from the x86 fault
# handler; the RIP line is %pS ("symbol+offset/size"). Allowing
# readl|init|probe covers inlining choices at different optimisation
# levels: intel_qep_readl is a static inline, intel_qep_init is a
# static called once from intel_qep_probe.
OOPS_HDR_RE='BUG: unable to handle page fault for address:'
RIP_RE='RIP: 0010:intel_qep_(readl|init|probe)(\+0x[0-9a-f]+)?'

# Co-location window: a BUG header whose following 30 lines contain the
# intel_qep RIP. (The CR2 register line sits inside the same oops dump;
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
    if sed -n "${start},${end}p" "$LOG" | grep -qE "$RIP_RE"; then
        crash_ok=true
        break
    fi
done < <(grep -nE "$OOPS_HDR_RE" "$LOG" || true)

# CR2 must equal BAR0 + PIO_OFFSET (0x10000) + INTEL_QEPCON (0x00).
# repro-intel-qep.sh prints the expected value before triggering the
# bind; this is the ioat checker's arithmetic check, unchanged.
check_cr2() {
    expected_hex=$(sed -n 's/.*expected_cr2=0x\([0-9a-fA-F]*\).*/\1/p' "$LOG" | tail -n 1)
    cr2_hex=$(sed -n 's/.*CR2: \([0-9a-fA-F]\{16\}\).*/\1/p' "$LOG" | tail -n 1)
    [ -n "$expected_hex" ] || fail "no 'INTEL-QEP-REPRO: ... expected_cr2=0x...' marker in $LOG"
    [ -n "$cr2_hex" ] || fail "no 'CR2: ...' register dump in $LOG"
    if [ "$((16#$expected_hex))" -ne "$((16#$cr2_hex))" ]; then
        fail "CR2 mismatch: oops CR2=0x$cr2_hex, expected 0x$expected_hex (BAR0 port + 0x10000 + QEPCON 0x00)"
    fi
    echo "CR2 check OK: 0x$cr2_hex == BAR0 port + 0x10000 + 0x00"
}

case "$MODE" in
expect-crash)
    if [ "$crash_ok" = true ]; then
        check_cr2
        echo "PASS: reproduced the intel_qep I/O-port BAR0 page fault (BUG header + co-located intel_qep RIP within 30 lines, CR2 arithmetic verified)"
        exit 0
    fi
    if [ "$bug_seen" = true ]; then
        fail "page-fault BUG present but no co-located 'RIP: 0010:intel_qep_(readl|init|probe)' within the following 30 lines"
    fi
    fail "no 'BUG: unable to handle page fault for address:' header with a co-located intel_qep RIP within 30 lines"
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
    grep -q 'INTEL-QEP-REPRO: target=' "$LOG" || fail "reproducer never selected a PCI device (no 'INTEL-QEP-REPRO: target=' marker)"
    rc=$(sed -n 's/.*INTEL-QEP-REPRO: bind attempt returned rc=\([0-9-]*\).*/\1/p' "$LOG" | tail -n 1)
    [ -n "$rc" ] || fail "no bind return code in $LOG (bind never completed)"
    [ "$rc" -ne 0 ] || fail "intel-qep bound successfully to the I/O-BAR0 device; probe should have rejected it"
    grep -q 'INTEL-QEP-REPRO: done' "$LOG" || fail "guest reproducer never completed (no 'INTEL-QEP-REPRO: done' marker)"
    echo "PASS: no BUG/panic/oops, probe rejected the I/O-BAR0 device (bind rc=$rc), reproducer completed"
    ;;
*)
    fail "unknown mode '$MODE' (use expect-crash or expect-clean)"
    ;;
esac
