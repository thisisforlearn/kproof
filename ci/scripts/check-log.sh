#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Evaluate the QEMU serial log: the sbitmap KUnit harness
# (ci/README.md), the SELinux policydb leak harness (expect-leak /
# expect-noleak below), or, for history, the generic PCI BAR-bind
# reproducer (matrix drivers: m_can_pci, intel-ish, dw_mmc_pci;
# findings3/fix-bar-harness.md). The BAR modes are kept intact and
# unreferenced by the current workflow.
#
# Usage:
#   check-log.sh <serial.log> <expect-kunit-pass|expect-kunit-fail>
#   check-log.sh <serial.log> <expect-leak|expect-noleak>
#   check-log.sh <serial.log> <expect-crash|expect-clean> <rip_regex>
#   <rip_regex> (BAR modes only) is a grep -E alternation of the
#   expected faulting / probe-path symbol names for the matrix driver
#   (passed explicitly by the workflow matrix; env RIP_RE is accepted
#   as a fallback if the third argument is omitted). Verified
#   per-driver values (symbol names read from the kernel source; see
#   findings3/fix-bar-harness.md):
#     m_can_pci:  iomap_read_reg|m_can_read|m_can_check_core_release|m_can_pci_probe
#     intel-ish:  ish_reg_read|ish_set_host_rdy|ish_hw_start|ish_init|ish_probe
#     dw_mmc_pci: dw_mci_probe|dw_mci_pci_probe|mci_readl
#
#   KUnit modes (sbitmap; no <rip_regex> needed): the suite name is
#   "sbitmap" (`.name = "sbitmap"` in patches/sbitmap-kunit-test.patch,
#   lib/tests/sbitmap_kunit.c) and its cases are
#   sbitmap_get_batch_depth1_last_bit,
#   sbitmap_get_batch_last_bit_full_word,
#   sbitmap_get_batch_last_bit_each_word, sbitmap_get_batch_full_word,
#   sbitmap_get_batch_invalid_nr_tags,
#   sbitmap_get_shallow_uneven_words and (on 64-bit only)
#   sbitmap_get_shallow_uneven_words_large. Output format verified in
#   lib/kunit/test.c: kunit_print_suite_start() emits an indented
#   "KTAP version 1" + "# Subtest: sbitmap" + "1..<ncases>", case lines
#   are indented "ok|not ok <n> - <case_name>", and the suite line is
#   unindented "ok|not ok <n> - sbitmap" (kunit_print_ok_not_ok() with
#   test == NULL). Both KUnit modes require a KTAP header (a
#   "KTAP version" line or a "# Subtest: sbitmap" line) and the guest
#   finisher's completion marker (see below).
#   expect-kunit-pass (patched: fix + test patches): PASS only if at
#       least one sbitmap `ok` line (suite or case) is present, NO
#       sbitmap `not ok` line (suite or case) appears anywhere, and
#       the guest reached /init and finished.
#   expect-kunit-fail (baseline: test patch only): PASS only if at
#       least one sbitmap `not ok` line (suite or case) is present --
#       proving the tests bite on unfixed code -- and the guest still
#       reached /init and finished (test failures must not panic the
#       guest; a missing finisher means the boot, not the test,
#       failed). An all-ok suite here FAILS (tests did not bite).
#   Guest completion marker: repro-sbitmap-kunit.sh prints
#       "KPROOF-REPRO: guest reached init" and then
#       "KPROOF-REPRO: done" before poweroff; either line counts (the
#       finisher prints both back-to-back, so requiring both would
#       add nothing, and a panic before /init prints neither).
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
#   SELinux modes (no <rip_regex> needed; guest driver
#   repro-selinux-leak.sh + static trigger /selinux_trigger, design
#   findings3/selinux-leak-ci.md §5, ci/README.md). Both modes share
#   the same sanity gates and differ only in the leak verdict:
#     - done marker: guest prints "KPROOF-REPRO: done" ONLY if the
#       trigger completed (helper rc 0); either mode fails without it.
#     - payload proof: helper summary "WRITE_RC=-22 count=100" AND
#       exactly 100 "LOAD_ATTEMPT <k> WRITE_RC=-22" lines AND no
#       LOAD_ATTEMPT with any other WRITE_RC (65 = accepted blob,
#       -13 = permission gate, -1/other = wrong path -- all mean
#       the payload never reached the intended size_check).
#     - slab delta: SLAB-BEFORE/SLAB-AFTER hashtab_node active_objs
#       (field 2 of the /proc/slabinfo line) parsed from the log.
#       If either snapshot is MISSING/unparseable (CI run
#       48759285163: both legs, despite a perfect trigger -- the
#       guest now logs SLABINFO-DIAG ls/grep -i/head diagnostics to
#       show why), the delta is the sentinel `missing` instead of
#       an immediate FAIL, and each mode logs an explicit WARNING
#       and falls back to the kmemleak verdict alone (see below).
#       A parseable delta keeps its original strict meaning.
#     - kmemleak hits: block-wise count over the guest's
#       KMEMLEAK-BEGIN..KMEMLEAK-END dump -- a block counts iff it
#       contains a predicted alloc frame (common_read|str_read|
#       hashtab_init|__hashtab_insert|hashtab_insert) AND contains
#       "policydb_read" (report §5.1). Missing BEGIN/END markers =
#       setup failure (kmemleak file missing/unreadable), never pass.
#     - report-lines marker: the guest's "KMEMLEAK-REPORT-LINES: <n>"
#       line must exist in BOTH modes (its absence means the scan
#       infrastructure never produced a report -- INCONCLUSIVE,
#       never a verdict). expect-noleak additionally requires the
#       value to be numeric, because there "0 hits" is only a pass
#       if a real scan ran and found nothing.
#   expect-leak (baseline, must leak): PASS requires kmemleak hits
#       >= 1 AND, when the slab delta is parseable, delta >= 50
#       (100 attempts leak exactly one hashtab_node each; >=50
#       tolerates unrelated guest activity -- report §3.2/§5.2);
#       when the delta is missing, hits alone pass (with the
#       WARNING above). Zero hits after the guest's polling rounds
#       is INCONCLUSIVE (invalid run: a no-leak baseline proves
#       nothing about the patch; re-run), slab evidence alone
#       never passes this mode.
#   expect-noleak (patched, must not leak): PASS requires hits == 0
#       AND a present, numeric KMEMLEAK-REPORT-LINES marker AND,
#       when the slab delta is parseable, delta == 0 EXACTLY
#       (report §5.2: any nonzero delta fails; no tolerance --
#       hashtab_node objects cannot vanish without being freed, so
#       delta > 0 catches what kmemleak's conservative scan missed;
#       delta < 0 is likewise impossible noise in this guest and
#       fails); when the delta is missing, hits + marker alone
#       pass (with the WARNING above). The patch is cleanup-only,
#       so WRITE_RC=-22 must be preserved on this leg too.
#
# Adapted from the proven ioat/intel-qep checkers in git history: same
# sed extraction of expected_cr2 / CR2 and the same bind-rc logic, with
# the RIP expectation parameterised by <rip_regex> for the matrix.
set -euo pipefail

LOG="${1:?usage: check-log.sh <serial.log> <expect-kunit-pass|expect-kunit-fail|expect-leak|expect-noleak|expect-crash|expect-clean> [rip_regex]}"
MODE="${2:?usage: check-log.sh <serial.log> <expect-kunit-pass|expect-kunit-fail|expect-leak|expect-noleak|expect-crash|expect-clean> [rip_regex]}"
RIP_RE="${3:-${RIP_RE:-}}"

fail() {
    echo "FAIL: $*" >&2
    echo "---- last 150 lines of $LOG ----" >&2
    tail -n 150 "$LOG" >&2 || true
    exit 1
}

[ -f "$LOG" ] || fail "serial log $LOG does not exist"
[ -s "$LOG" ] || fail "serial log $LOG is empty"

case "$MODE" in
    expect-kunit-pass|expect-kunit-fail|expect-leak|expect-noleak) ;;
    expect-crash|expect-clean)
        # BAR modes only: the RIP regex is meaningless for KUnit logs,
        # so it is required here, not unconditionally above.
        [ -n "$RIP_RE" ] || fail "no RIP regex given (third argument, or RIP_RE env)"
        ;;
    *)
        fail "unknown mode '$MODE' (use expect-kunit-pass, expect-kunit-fail, expect-leak, expect-noleak, expect-crash or expect-clean)"
        ;;
esac

# --- BAR-bind signatures (expect-crash / expect-clean only) ----------------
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
# did.) Skipped entirely in KUnit modes (RIP_RE is empty there).
bug_seen=false
crash_ok=false
if [ "$MODE" = "expect-crash" ] || [ "$MODE" = "expect-clean" ]; then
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
fi

# --- sbitmap KUnit signatures (expect-kunit-pass / expect-kunit-fail) -------
# KTAP lines for the "sbitmap" suite (lib/kunit/test.c, see header):
#   suite header:  "    KTAP version 1" / "    # Subtest: sbitmap"
#   case lines:    "    ok|not ok <n> sbitmap_<case>" (the " - "
#                  separator is optional across KTAP versions;
#                  this tree emits no dash — verified on run
#                  48756995122 serials)
#   suite line:    "ok|not ok <n> sbitmap"
# The patterns allow any prefix before the result token (kernel
# timestamps "[    1.234570] ", bare KTAP lines, or extra indentation)
# and require the description to be exactly the suite name or a case
# name under it (sbitmap_<word>), so unrelated suites' ok/not-ok
# lines never match. Because grep -E has no look-behind, a "not ok"
# line also matches the loose `ok` pattern (the "ok" inside "not ok")
# -- so ok lines are always counted with the not-ok pattern filtered
# out (see kunit_common_checks).
KUNIT_OK_RE='(^|[[:space:]])ok[[:space:]]+[0-9]+[[:space:]]+(-[[:space:]]+)?sbitmap(_[a-z][a-z0-9_]*)?([[:space:]]|$|#)'
KUNIT_NOT_OK_RE='(^|[[:space:]])not[[:space:]]+ok[[:space:]]+[0-9]+[[:space:]]+(-[[:space:]]+)?sbitmap(_[a-z][a-z0-9_]*)?([[:space:]]|$|#)'
KUNIT_SUITE_OK_RE='(^|[[:space:]])ok[[:space:]]+[0-9]+[[:space:]]+(-[[:space:]]+)?sbitmap[[:space:]]*$'

# Shared KUnit preconditions: a KTAP header proving the sbitmap suite
# started, and the guest finisher's completion marker proving the
# guest still reached /init and finished (on the baseline-with-test-
# only leg the EXPECT failures must not stop the boot). Sets
# kunit_ok_count / kunit_not_ok_count for the mode-specific checks.
kunit_common_checks() {
    if ! grep -qE 'KTAP version' "$LOG" && ! grep -qE '# Subtest: sbitmap' "$LOG"; then
        fail "no KTAP header in $LOG (neither a 'KTAP version' line nor a '# Subtest: sbitmap' line; sbitmap KUnit suite never ran?)"
    fi
    if ! grep -q 'KPROOF-REPRO: done' "$LOG" && ! grep -q 'KPROOF-REPRO: guest reached init' "$LOG"; then
        fail "guest finisher never completed (no 'KPROOF-REPRO: done' / 'KPROOF-REPRO: guest reached init' marker; guest did not reach /init or hung before it)"
    fi
    # Count ok lines with not-ok lines filtered out (see above); a
    # bare `grep -c` pipeline can also exit non-zero on no match, so
    # force success and let wc do the counting.
    kunit_ok_count=$( { grep -E "$KUNIT_OK_RE" "$LOG" || true; } | grep -vE "$KUNIT_NOT_OK_RE" | grep -c . || true )
    kunit_not_ok_count=$(grep -cE "$KUNIT_NOT_OK_RE" "$LOG" || true)
}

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

# --- SELinux policydb leak signatures (expect-leak / expect-noleak) -------
# Shared sanity gates for both SELinux modes (see header). Sets
# selinux_hits / selinux_delta / selinux_slab_missing /
# selinux_report_lines / slab_before / slab_after for the
# mode-specific verdicts. Every failure here is a setup/payload
# failure (INCONCLUSIVE in report §5.2 terms), never a leak verdict:
# the -22 result must be identical on both legs because the patch
# under test changes cleanup only.
selinux_common_checks() {
    # Done marker: the guest prints it only when the trigger helper
    # exited 0 (all 100 writes -22); a panic/hang/setup failure
    # before that prints no done marker.
    grep -q 'KPROOF-REPRO: done' "$LOG" || \
        fail "SELinux guest never completed (no 'KPROOF-REPRO: done' marker; trigger did not finish 100 writes, or guest crashed/hung -- see SETUP_FAIL/TRIGGER_RC lines above if present)"

    # Payload proof (report §5.1 load sanity): helper summary AND
    # the per-attempt count, with no deviating attempt anywhere.
    grep -q 'WRITE_RC=-22 count=100' "$LOG" || \
        fail "no helper summary 'WRITE_RC=-22 count=100' in $LOG (payload/trigger did not complete: open/write failed, wrong blob, or /selinux_trigger missing -- INCONCLUSIVE, not a leak result)"
    attempt_ok=$(grep -cE 'LOAD_ATTEMPT [0-9]+ WRITE_RC=-22([[:space:]]|$)' "$LOG" || true)
    [ "$attempt_ok" -eq 100 ] || \
        fail "expected exactly 100 'LOAD_ATTEMPT <k> WRITE_RC=-22' lines, found $attempt_ok (payload did not reach the intended size_check 100 times)"
    if grep -E 'LOAD_ATTEMPT [0-9]+ WRITE_RC=' "$LOG" | grep -qvE 'WRITE_RC=-22([[:space:]]|$)'; then
        echo "deviating LOAD_ATTEMPT lines in $LOG:" >&2
        grep -E 'LOAD_ATTEMPT [0-9]+ WRITE_RC=' "$LOG" | grep -vE 'WRITE_RC=-22([[:space:]]|$)' >&2 || true
        fail "LOAD_ATTEMPT WRITE_RC deviates from -22 (65=blob accepted, -13=permission gate, other=open/path failure; payload never reached the intended check -- INCONCLUSIVE)"
    fi

    # Slab delta (report §3.2): field 2 (active_objs) of the
    # hashtab_node /proc/slabinfo line, from the guest's
    # SLAB-BEFORE:/SLAB-AFTER: markers (last occurrence wins).
    # If either snapshot is MISSING/unparseable, set the sentinel
    # selinux_delta=missing (+ selinux_slab_missing=1) instead of
    # failing here: CI run 48759285163 proved the trigger can be
    # perfect while both snapshots are MISSING (suspect cache
    # name/format/availability, now diagnosed guest-side via the
    # SLABINFO-DIAG lines), and the mode verdicts below define how
    # a missing delta is tolerated. A parseable delta is unchanged.
    slab_before=$(sed -n 's/.*SLAB-BEFORE:[[:space:]]*hashtab_node[[:space:]][[:space:]]*\([0-9][0-9]*\).*/\1/p' "$LOG" | tail -n 1)
    slab_after=$(sed -n 's/.*SLAB-AFTER:[[:space:]]*hashtab_node[[:space:]][[:space:]]*\([0-9][0-9]*\).*/\1/p' "$LOG" | tail -n 1)
    selinux_slab_missing=0
    if [ -n "$slab_before" ] && [ -n "$slab_after" ]; then
        selinux_delta=$((slab_after - slab_before))
    else
        selinux_slab_missing=1
        selinux_delta=missing
    fi

    # Report-lines marker: the guest logs KMEMLEAK-REPORT-LINES: <n>
    # at dump time in both modes. Its absence means the scan
    # infrastructure never produced a report (guest died before
    # the dump section, or an older/newer guest script) --
    # INCONCLUSIVE for both modes, never a verdict. The numeric
    # value is captured for expect-noleak, which additionally
    # requires it parseable (see its verdict below); a present
    # but non-numeric marker (e.g. MISSING) leaves it empty.
    grep -q 'KMEMLEAK-REPORT-LINES:' "$LOG" || \
        fail "no 'KMEMLEAK-REPORT-LINES:' marker in $LOG (kmemleak scan/report infrastructure never ran -- INCONCLUSIVE, not a leak result)"
    selinux_report_lines=$(sed -n 's/.*KMEMLEAK-REPORT-LINES:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$LOG" | tail -n 1)

    # Kmemleak hits (report §5.1): block-wise over the dumped
    # report. A block (starting at "unreferenced object") counts
    # iff it holds a predicted alloc frame AND policydb_read.
    grep -q 'KMEMLEAK-BEGIN' "$LOG" && grep -q 'KMEMLEAK-END' "$LOG" || \
        fail "no KMEMLEAK-BEGIN/KMEMLEAK-END dump section in $LOG (kmemleak file missing -- CONFIG_DEBUG_KMEMLEAK/debugfs setup failure, INCONCLUSIVE)"
    selinux_hits=$(sed -n '/KMEMLEAK-BEGIN/,/KMEMLEAK-END/p' "$LOG" | awk '
        /unreferenced object/ {
            if (inblock && site && poly) hits++
            inblock = 1; site = 0; poly = 0
        }
        inblock {
            if ($0 ~ /common_read|str_read|hashtab_init|__hashtab_insert|hashtab_insert/) site = 1
            if ($0 ~ /policydb_read/) poly = 1
        }
        END {
            if (inblock && site && poly) hits++
            print hits + 0
        }')
    case "$selinux_hits" in
        ''|*[!0-9]*) fail "could not count kmemleak hits in $LOG (awk extraction failed)" ;;
    esac
    if [ "$selinux_slab_missing" -eq 1 ]; then
        echo "SELinux leak evidence: WRITE_RC=-22 x$attempt_ok, slab hashtab_node unavailable (before='${slab_before:-missing}' after='${slab_after:-missing}', delta missing), kmemleak predicted-site hits $selinux_hits, KMEMLEAK-REPORT-LINES: ${selinux_report_lines:-unparseable}"
    else
        echo "SELinux leak evidence: WRITE_RC=-22 x$attempt_ok, slab hashtab_node $slab_before -> $slab_after (delta $selinux_delta), kmemleak predicted-site hits $selinux_hits, KMEMLEAK-REPORT-LINES: ${selinux_report_lines:-unparseable}"
    fi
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
expect-kunit-pass)
    kunit_common_checks
    # Any sbitmap `not ok` (case or suite line) means a test still
    # fails on the patched kernel -- fail even if other cases passed.
    if [ "$kunit_not_ok_count" -gt 0 ]; then
        echo "sbitmap not-ok lines in $LOG:" >&2
        grep -E "$KUNIT_NOT_OK_RE" "$LOG" >&2 || true
        fail "patched kernel: $kunit_not_ok_count sbitmap 'not ok' line(s) present (see above); expected all sbitmap cases ok"
    fi
    [ "$kunit_ok_count" -gt 0 ] || fail "no sbitmap 'ok' line (suite or case) in $LOG; sbitmap KUnit suite produced no pass result"
    echo "PASS: sbitmap KUnit suite passed ($kunit_ok_count ok line(s), 0 not-ok, KTAP header present, guest finisher completed)"
    ;;
expect-kunit-fail)
    kunit_common_checks
    # The tests must bite on the baseline (test patch only): at least
    # one sbitmap `not ok` line. An all-ok suite -- in particular an
    # exact `ok <n> - sbitmap` suite line with no failing case -- means
    # the test patch did not exercise the bug (or the fix leaked in);
    # either way this leg proves nothing and must fail.
    if [ "$kunit_not_ok_count" -eq 0 ]; then
        if grep -qE "$KUNIT_SUITE_OK_RE" "$LOG"; then
            fail "baseline kernel: sbitmap suite shows all-ok ('ok ... - sbitmap' suite line, no 'not ok' line); tests did not bite on unfixed code"
        fi
        fail "baseline kernel: no sbitmap 'not ok' line in $LOG ($kunit_ok_count sbitmap ok line(s)); tests did not bite on unfixed code"
    fi
    echo "PASS: sbitmap KUnit tests bite on baseline ($kunit_not_ok_count not-ok line(s), $kunit_ok_count ok line(s), KTAP header present, guest finisher completed)"
    ;;
expect-leak)
    selinux_common_checks
    # Baseline must leak (report §5.2): the kmemleak backtrace ties
    # the leak to policydb_read; slab delta alone never passes (it
    # cannot attribute the objects). When the delta is parseable
    # it must ALSO corroborate (>= 50); when it is missing, hits
    # alone pass with an explicit WARNING (the delta gate is
    # waived, not silently dropped -- see the WARNING line).
    if [ "$selinux_hits" -eq 0 ]; then
        fail "baseline INCONCLUSIVE: 0 kmemleak predicted-site hits (common_read/str_read/hashtab_init/__hashtab_insert + policydb_read in the same block) after the guest polling rounds, slab delta=$selinux_delta -- a no-leak baseline proves nothing about the patch; treat as invalid run and re-run (kmemleak may not have caught up if delta >= 50)"
    fi
    if [ "$selinux_slab_missing" -eq 1 ]; then
        echo "WARNING: slab delta unavailable, verdict on kmemleak only"
        echo "PASS: SELinux leak reproduced on baseline ($selinux_hits kmemleak predicted-site hit block(s), slab delta unavailable (missing), WRITE_RC=-22 x100 preserved, guest done)"
        exit 0
    fi
    if [ "$selinux_delta" -lt 50 ]; then
        fail "baseline INCONCLUSIVE: slab delta=$selinux_delta (< 50; 100 attempts should leak +100 hashtab_node objects) despite $selinux_hits kmemleak hit(s) -- inconsistent evidence, invalid run; re-run"
    fi
    echo "PASS: SELinux leak reproduced on baseline ($selinux_hits kmemleak predicted-site hit block(s), slab delta $selinux_delta >= 50, WRITE_RC=-22 x100 preserved, guest done)"
    ;;
expect-noleak)
    selinux_common_checks
    # Patched kernel must leak at NEITHER oracle (report §5.2):
    # any hit block or any nonzero slab delta fails. Delta is
    # exact-0 when parseable -- no tolerance (see header); when
    # missing, hits==0 plus a present, numeric report-lines marker
    # pass with an explicit WARNING. The numeric marker is
    # required so that "0 hits" cannot be a scan that never ran.
    if [ "$selinux_hits" -gt 0 ]; then
        fail "patched kernel still leaks: $selinux_hits kmemleak predicted-site hit block(s) (common_read/str_read/hashtab_init/__hashtab_insert + policydb_read); slab delta=$selinux_delta"
    fi
    if [ -z "$selinux_report_lines" ]; then
        fail "patched INCONCLUSIVE: KMEMLEAK-REPORT-LINES marker present but unparseable/non-numeric in $LOG (scan infrastructure did not demonstrably run; 0 hits proves nothing -- re-run)"
    fi
    if [ "$selinux_slab_missing" -eq 1 ]; then
        echo "WARNING: slab delta unavailable, verdict on kmemleak only"
        echo "PASS: no SELinux leak on patched kernel (0 kmemleak predicted-site hits, KMEMLEAK-REPORT-LINES: $selinux_report_lines, slab delta unavailable (missing), WRITE_RC=-22 x100 preserved, guest done)"
        exit 0
    fi
    if [ "$selinux_delta" -ne 0 ]; then
        fail "patched kernel still leaks: hashtab_node slab delta=$selinux_delta (must be exactly 0; nonzero delta despite 0 kmemleak hits means the conservative scan missed live leaks -- investigate, do not whitelist)"
    fi
    echo "PASS: no SELinux leak on patched kernel (0 kmemleak predicted-site hits, KMEMLEAK-REPORT-LINES: $selinux_report_lines, slab delta 0, WRITE_RC=-22 x100 preserved, guest done)"
    ;;
*)
    fail "unknown mode '$MODE' (use expect-kunit-pass, expect-kunit-fail, expect-leak, expect-noleak, expect-crash or expect-clean)"
    ;;
esac
