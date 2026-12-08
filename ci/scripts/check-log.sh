#!/usr/bin/env bash
# Evaluate the QEMU serial log.
#
# Usage: check-log.sh <serial.log> <expect-crash|expect-clean>
#
#   expect-crash (baseline): the log must contain the ioat_pci_probe page-fault
#                            oops and CR2 must equal BAR0 + 0x10008.
#   expect-clean (patched):  the log must contain no oops at all, and the
#                            ioatdma probe must have rejected the device.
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

# The precise oops signature:
#   * the #PF header from arch/x86/mm/fault.c, and
#   * RIP inside ioat_pci_probe (readb() is inlined there).
# A #PF oops does not print file:line: the RIP line is %pS, i.e.
# "symbol+offset/size".  The crash site is therefore pinned down by the
# function name plus the exact CR2 arithmetic check below.
OOPS_HDR_RE='BUG: unable to handle page fault for address:'
RIP_RE='RIP: 0010:ioat_pci_probe(\+0x[0-9a-f]+)?'

has_ioat_oops=false
if grep -qE "$OOPS_HDR_RE" "$LOG" && grep -qE "$RIP_RE" "$LOG"; then
    has_ioat_oops=true
fi

# CR2 must equal BAR0 + PIO_OFFSET (0x10000) + IOAT_VER_OFFSET (0x8).
# repro-ioat.sh prints the expected value before triggering the bind.
check_cr2() {
    expected_hex=$(sed -n 's/.*expected_cr2=0x\([0-9a-fA-F]*\).*/\1/p' "$LOG" | tail -n 1)
    cr2_hex=$(sed -n 's/.*CR2: \([0-9a-fA-F]\{16\}\).*/\1/p' "$LOG" | tail -n 1)
    [ -n "$expected_hex" ] || fail "no 'IOAT-REPRO: expected_cr2=0x...' marker in $LOG"
    [ -n "$cr2_hex" ] || fail "no 'CR2: ...' register dump in $LOG"
    if [ "$((16#$expected_hex))" -ne "$((16#$cr2_hex))" ]; then
        fail "CR2 mismatch: oops CR2=0x$cr2_hex, expected 0x$expected_hex (BAR0 + 0x10008)"
    fi
    echo "CR2 check OK: 0x$cr2_hex == BAR0 + 0x10008"
}

case "$MODE" in
expect-crash)
    [ "$has_ioat_oops" = true ] || fail "expected an ioat_pci_probe page-fault oops, but it is absent"
    check_cr2
    echo "PASS: reproduced the ioat_pci_probe I/O-port BAR0 oops"
    ;;
expect-clean)
    if [ "$has_ioat_oops" = true ]; then
        fail "patched kernel still oopses in ioat_pci_probe"
    fi
    if grep -qE 'Oops: [0-9a-f]+ \[#1\]' "$LOG"; then
        fail "patched kernel oopsed for some other reason; the test is not clean"
    fi
    # A silent skip must not count as a pass: the reproducer has to have
    # selected a device, attempted the bind, and the probe has to have
    # rejected it (non-zero return).
    grep -q 'IOAT-REPRO: target=' "$LOG" || fail "reproducer never selected a PCI device"
    rc=$(sed -n 's/.*IOAT-REPRO: bind attempt returned rc=\([0-9-]*\).*/\1/p' "$LOG" | tail -n 1)
    [ -n "$rc" ] || fail "no bind return code in $LOG (bind never completed)"
    [ "$rc" -ne 0 ] || fail "ioatdma bound successfully to the I/O-BAR0 device; probe should have rejected it"
    echo "PASS: no oops, and the probe rejected the I/O-BAR0 device (rc=$rc)"
    ;;
*)
    fail "unknown mode '$MODE' (use expect-crash or expect-clean)"
    ;;
esac
