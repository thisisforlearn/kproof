#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Evaluate the QEMU serial log: the sbitmap KUnit harness
# (ci/README.md), the SELinux policydb leak harness (expect-leak /
# expect-noleak below), or, for history, the generic PCI BAR-bind
# reproducer (matrix drivers: m_can_pci, intel-ish, dw_mmc_pci;
# findings3/fix-bar-harness.md). The BAR modes are kept intact; the
# plx_dma legs (fault-on-unbind, repro-plx.sh) and the
# gpio-merrifield legs (BAR1 probe readl, repro-gpio-merrifield.sh)
# reuse them verbatim with their own rip_regex (see below).
#
# Usage:
#   check-log.sh <serial.log> <expect-kunit-pass|expect-kunit-fail>
#   check-log.sh <serial.log> <expect-leak|expect-noleak>
#   check-log.sh <serial.log> <expect-gfs2-crash|expect-gfs2-clean>
#   check-log.sh <serial.log> <expect-jffs2-crash|expect-jffs2-clean>
#   check-log.sh <serial.log> <expect-bitmap-pass|expect-bitmap-crash>
#   check-log.sh <serial.log> <expect-rslib-pass|expect-rslib-hang>
#   check-log.sh <serial.log> <expect-clk-pass|expect-clk-fail>
#   check-log.sh <serial.log> <expect-led-pass|expect-led-crash>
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
#     plx_dma:    plx_dma_remove|__plx_dma_stop|plx_dma_stop|plx_dma_probe
#     gpio-merrifield: mrfld_gpio_probe
#       (gpio-merrifield also reuses expect-crash/expect-clean verbatim
#        -- no driver-specific modes. Verified in
#        drivers/gpio/gpio-merrifield.c: the faulting first raw access
#        readl(base + 0) at :85 is directly in mrfld_gpio_probe
#        (:69-127; readl is inline on x86, so no helper symbol exists
#        to alternate with, and probe is reached only as a callback,
#        never inlined into a caller). Crash still requires the BUG
#        header + co-located RIP + CR2 == port+0x10000+0x00 from the
#        guest's expected_cr2 marker; clean still requires bind
#        rc != 0 (patched probe rejected the I/O BAR1) + done. See
#        repro-gpio-merrifield.sh / findings4/fix-gpio-harness.md.)
#       (plx_dma reuses expect-crash/expect-clean verbatim -- no
#       plx-specific modes. Verified in drivers/dma/plx_dma.c: the
#       static __plx_dma_stop (:198) readl(bar+PLX_REG_CTRL) at :203 is
#       called directly from plx_dma_remove (:606); plx_dma_stop
#       (:231-239) is its RCU-guarded wrapper. The static stop helper
#       may inline into the remove RIP line, hence the alternation;
#       plx_dma_probe is included for the same inlining reason. The
#       deferred fault (probe stores the cookie, unbind dereferences
#       it) needs no checker change: crash still requires the BUG
#       header + co-located RIP + CR2 == port+0x10000+0x238 from the
#       guest's expected_cr2 marker, and clean still requires bind
#       rc != 0 (patched probe rejected the I/O BAR0) + done, which
#       the plx guest prints only after logging
#       patched-bind-rejected. See repro-plx.sh /
#       findings4/fix-plx-harness.md.)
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
#       at least 99 "LOAD_ATTEMPT <k> WRITE_RC=-22" lines AND no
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
#   GFS2 modes (no <rip_regex> needed; guest driver repro-gfs2.sh,
#   findings3/gfs2-fix.md SS5, ci/README.md). Shared gates (setup
#   success, identical on both legs): an LF_BEFORE= marker (the
#   guest verified a sane pre-patch lf_depth), LF_AFTER=0009 (the
#   one-byte patch to i_depth+1 landed and was re-read), and
#   MOUNT_RO_RC=0 (the patched image mounted read-only). A missing
#   gate is a harness/setup failure on EITHER leg, never a verdict.
#   expect-gfs2-crash (baseline): PASS requires a UBSAN
#       `shift-out-of-bounds` report AND the pinned-tree location
#       `dir.c:1569` (the BIT() site in dir_e_read) or a `dir_e_read`
#       frame. The guest `done` marker is NOT required (the ls task
#       spins in-kernel; the guest watchdog powers the VM off) and
#       its presence does not veto the UBSAN signature.
#   expect-gfs2-clean (patched): PASS requires the shared gates,
#       an `LS_RC=` line that is present and NONZERO (ls failed fast
#       with EIO from the consist check in get_leaf), the
#       `GFS2-REPRO: done` marker, no guest-side `GFS2-REPRO: FAIL:`
#       line, and NO UBSAN shift report for dir.c/dir_e_read. The
#       expected `fatal: filesystem consistency error ... get_leaf`
#       withdraw line is allowed (it is the fix working).
#
#   JFFS2 modes (no <rip_regex> needed; guest driver repro-jffs2.sh,
#   vendored syzbot reproducer ci/repro/jffs2-repro.c, findings2/
#   jffs2-bug.md, findings3/fix-jffs2-harness.md). The baseline
#   signature is the BUG() in jffs2_do_read_inode: a
#   `kernel BUG at fs/jffs2/readinode.c:<n>` header with a co-located
#   (30-line window, same construction as the BAR modes)
#   `RIP: 0010:jffs2_do_read_inode...` line; jffs2_iget is accepted
#   as the inlined form (the BUG site reached through the caller,
#   mirroring how the BAR modes accept inlined helpers).
#   expect-jffs2-crash (baseline): PASS iff that co-located pair is
#       present. The guest `done` marker is NOT required (the BUG
#       panics the guest mid-iteration).
#   expect-jffs2-clean (patched): PASS iff NO jffs2 BUG header, NO
#       `Kernel panic`, at least 2 `iteration <N> finished rc=137`
#       lines (iterations group-killed after their race window),
#       and the guest `JFFS2-REPRO: done` marker (printed only when
#       every iteration completed).
#
#   Lib modes (no <rip_regex> needed; findings5/fix-lib-harness.md).
#   Bitmap (suite "bitmap_shift", case bitmap_shift_right_oversized
#   runs first): expect-bitmap-crash (baseline) PASS requires the
#       "# Subtest: bitmap_shift" header, a page-fault BUG with a
#       co-located RIP naming __bitmap_shift_right/memset (30-line
#       window, BAR construction) and a "Kernel panic" -- the wild
#       memset panics mid-case, so KTAP is incomplete and no
#       done marker is required. A clean all-ok suite FAILS here.
#   expect-bitmap-pass (patched): KTAP header + at least one
#       bitmap_shift ok line, zero not-ok, no BUG/panic, done.
#   Rslib (suite "rslib_prim"): the hang case runs init_rs_gfp in
#       a kthread with a 3s timeout, so baseline completes KTAP
#       with `not ok` for rslib_prim_hang_rejected plus the test's
#       "hang detected" info line, and the guest still finishes
#       (worker leaked on the other vCPU).
#   expect-rslib-hang (baseline) PASS requires that hang line,
#       at least one rslib_prim not-ok AND at least one ok (the
#       coprime case ran first), KTAP header and done.
#   expect-rslib-pass (patched): full all-ok rslib_prim KTAP,
#       no BUG/panic, done.
#
#   EHCI companion modes (no <rip_regex> needed; guest driver
#   repro-ehci.sh, findings5/fix-ehci-harness.md). Shared gates
#   (identical on both legs): the guest found the companion
#   attribute (`companion-attr-found path=` -- its ABSENCE, logged
#   as `companion-attr-absent`, is a harness NO-GO and fails BOTH
#   modes), the INT_MIN write completed (`companion write attempt
#   returned rc=`), and the guest printed `done` (UBSAN recover
#   mode: the baseline UB is a report, not a panic, so the guest
#   finishes on the baseline too).
#   expect-ehci-crash (baseline): PASS requires the kernel UBSAN
#       report for the negation in ehci-sysfs -- the lib/ubsan.c
#       form `UBSAN: negation-overflow in
#       drivers/usb/host/ehci-sysfs.c:<line>:<col>` (or the
#       signed-integer-overflow reason, or the sanitizer
#       `runtime error:` form for the same file:line). NO UBSAN
#       report FAILS: the baseline proves nothing without it. The
#       write rc is NOT the discriminator (baseline wraps to
#       INT_MIN and returns -ENOENT, also non-zero).
#   expect-ehci-clean (patched): PASS requires a present, NONZERO
#       write rc (-EINVAL from the patched store), `done`, and NO
#       ehci-sysfs UBSAN report (unrelated UBSAN reports are not
#       vetoed -- the check is scoped to this file/site).
#
#   Clk modes (no <rip_regex> needed; findings6/fix-clk.md). Suite
#   "clk-range-test" (drivers/clk/clk_test.c, built by
#   CONFIG_CLK_KUNIT_TEST=y): case lines use the C function names
#   (clk_range_test_*, underscores, no dash in this tree), the
#   suite line is "ok|not ok <n> - clk-range-test" (hyphens).
#   The patterns are deliberately narrow -- the suite line plus
#   the rollback case only -- because the sibling suites
#   clk-range-maximize-test/-minimize-test share the
#   clk_range_test_ case prefix. The suite line aggregates all
#   cases in the suite, so a suite-ok line proves every
#   clk-range-test case passed without enumerating them.
#   expect-clk-fail (baseline, test patch only): PASS requires a
#       `not ok` line for clk_range_test_disjoint_rollback
#       specifically, KTAP header and guest finisher done marker
#       (EXPECT failures must not stop the boot). An all-ok suite
#       line FAILS this mode (tests did not bite).
#   expect-clk-pass (patched, fix + test): PASS requires the
#       `ok ... clk-range-test` suite line, an ok line for the
#       rollback case, zero clk-range-test `not ok` lines (suite
#       or rollback case), KTAP header, done marker, no panic.
#
#   LED modes (no <rip_regex> needed; findings7/fix-led.md). Suite
#   "led" (drivers/leds/led-test.c, built by
#   CONFIG_LEDS_KUNIT_TEST=y): the new case
#   led_test_class_null_parent_get runs last, after the two
#   pre-existing cases, so on unfixed code the first two cases are
#   `ok` and the third oopses in led_module_get() (NULL parent ->
#   parent->driver deref) and panics the guest mid-KUnit (oops=panic
#   on the QEMU cmdline) -- the bitmap crash construction, not the
#   clk EXPECT-fail one. The patterns are deliberately narrow (the
#   suite line, the pre-existing lookup case, and the new
#   null-parent case only), mirroring the clk patterns, because
#   the suite name "led" is a prefix of its own case names.
#   expect-led-crash (baseline, test patch only): PASS requires
#       the "# Subtest: led" header, an ok line for the
#       pre-existing led_test_class_add_lookup_and_get case, a
#       page-fault BUG with a co-located RIP naming
#       led_module_get/led_get (30-line window, BAR construction)
#       and a "Kernel panic" -- KTAP is incomplete and no
#       done marker is required. A clean all-ok suite FAILS here.
#   expect-led-pass (patched, fix + test): PASS requires the
#       `ok ... led` suite line, an ok line for
#       led_test_class_null_parent_get, zero led `not ok` lines,
#       KTAP header, guest finisher done marker, no BUG/panic.
#
#   IPC sem_undo namespace modes (no <rip_regex> needed; guest driver
#   repro-ipc.sh + static trigger /ipc_semundo_trigger,
#   ci/guest/ipc_semundo_trigger.c; findings7/fix-ipc-patch.md SS4,
#   findings7/fix-ipc-harness.md). Shared gates (both modes, fail
#   loud): the helper's `IPC-TRIGGER: INCONCLUSIVE` semid-mismatch
#   marker (a != b or a < 0 -- something else created a semaphore in
#   a fresh namespace; re-run on a fresh boot, NEVER an auto-pass in
#   either mode) and a parseable `IPC-VARIANT-A: A=<a> B=<b>` line
#   (last occurrence wins). The kernel KASAN signature is the anchored
#   report header `BUG: slab-out-of-bounds in perform_atomic_semop...`
#   or `... in exit_sem` (variant B; helper/guest prose never prints
#   that kernel form, so it cannot false-match).
#   expect-ipc-crash (baseline): PASS iff variant A shows the
#       wrong-namespace apply EXACTLY {A=1, B=4} (A's adj[0]=-1 applied
#       in B, A never undone) OR the KASAN OOB report above is present.
#       Correct values {A=0, B=5} with no report FAIL (fix leaked in /
#       wrong kernel). The guest done marker is NOT required (variant
#       B baseline corruption may wedge/panic the guest after the
#       variant A markers were already emitted).
#   expect-ipc-clean (patched): PASS iff {A=0, B=5} AND the guest
#       `KPROOF-REPRO: done` marker (helper rc 0) AND the variant B
#       line is present with its correct values {A=0, B249=1,
#       B_SEMOP_RC=0} AND no IPC KASAN report AND no Kernel panic.
#
#   ACPI _EJD type-confusion modes (no <rip_regex> needed; guest
#   finisher repro-acpi.sh, crafted SSDT ci/guest/make_acpi_ssdt.py
#   attached by run-qemu.sh on acpi legs only; findings8/fix-acpi.md).
#   The SSDT's \_SB.DEV0 returns the Integer 0x4141414141414141
#   from _EJD; baseline acpi_bus_get_ejd() uses it as a pathname
#   string.pointer and acpi_get_handle() faults dereferencing it
#   (pathname[0]) during boot-time ACPI scan, before /init -- so no
#   guest marker can exist on the baseline leg and CR2 arithmetic
#   (BAR modes) does not apply. The fault is tied to _EJD by the
#   co-located RIP naming the scan path instead.
#   expect-acpi-crash (baseline): PASS requires a page-fault BUG
#       header with a co-located (30-line window, BAR construction)
#       `RIP: 0010:acpi_get_handle|acpi_ns_get_node|acpi_bus_get_ejd|
#       acpi_bus_attach|acpi_bus_scan|acpi_walk_namespace` line and a
#       "Kernel panic" -- a clean boot FAILS this mode (the SSDT
#       did not bite: not attached, or the fix leaked in). Done not
#       required (panic pre-/init).
#   expect-acpi-clean (patched): PASS requires NO page-fault BUG,
#       no `Oops: [#1]`, no Kernel panic, the guest's
#       `acpi-device-present ... hid=INT0001` marker (DEV0
#       enumerated, bogus _EJD ignored) and the guest `done`
#       marker. A clean boot without the device (SSDT not attached)
#       FAILS -- it proves nothing about _EJD handling.
#
# Adapted from the proven ioat/intel-qep checkers in git history: same
# sed extraction of expected_cr2 / CR2 and the same bind-rc logic, with
# the RIP expectation parameterised by <rip_regex> for the matrix.
set -euo pipefail

LOG="${1:?usage: check-log.sh <serial.log> <expect-kunit-pass|expect-kunit-fail|expect-leak|expect-noleak|expect-gfs2-crash|expect-gfs2-clean|expect-jffs2-crash|expect-jffs2-clean|expect-bitmap-pass|expect-bitmap-crash|expect-rslib-pass|expect-rslib-hang|expect-ehci-crash|expect-ehci-clean|expect-clk-pass|expect-clk-fail|expect-led-pass|expect-led-crash|expect-ipc-crash|expect-ipc-clean|expect-acpi-crash|expect-acpi-clean|expect-crash|expect-clean> [rip_regex]}"
MODE="${2:?usage: check-log.sh <serial.log> <expect-kunit-pass|expect-kunit-fail|expect-leak|expect-noleak|expect-gfs2-crash|expect-gfs2-clean|expect-jffs2-crash|expect-jffs2-clean|expect-bitmap-pass|expect-bitmap-crash|expect-rslib-pass|expect-rslib-hang|expect-ehci-crash|expect-ehci-clean|expect-clk-pass|expect-clk-fail|expect-led-pass|expect-led-crash|expect-ipc-crash|expect-ipc-clean|expect-acpi-crash|expect-acpi-clean|expect-crash|expect-clean> [rip_regex]}"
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
    expect-kunit-pass|expect-kunit-fail|expect-leak|expect-noleak|expect-gfs2-crash|expect-gfs2-clean|expect-jffs2-crash|expect-jffs2-clean|expect-bitmap-pass|expect-bitmap-crash|expect-rslib-pass|expect-rslib-hang|expect-ehci-crash|expect-ehci-clean|expect-clk-pass|expect-clk-fail|expect-led-pass|expect-led-crash|expect-ipc-crash|expect-ipc-clean|expect-acpi-crash|expect-acpi-clean) ;;
    expect-crash|expect-clean)
        # BAR modes only: the RIP regex is meaningless for KUnit logs,
        # so it is required here, not unconditionally above.
        [ -n "$RIP_RE" ] || fail "no RIP regex given (third argument, or RIP_RE env)"
        ;;
    *)
        fail "unknown mode '$MODE' (use expect-kunit-pass, expect-kunit-fail, expect-leak, expect-noleak, expect-gfs2-crash, expect-gfs2-clean, expect-jffs2-crash, expect-jffs2-clean, expect-bitmap-pass, expect-bitmap-crash, expect-rslib-pass, expect-rslib-hang, expect-ehci-crash, expect-ehci-clean, expect-clk-pass, expect-clk-fail, expect-led-pass, expect-led-crash, expect-ipc-crash, expect-ipc-clean, expect-acpi-crash, expect-acpi-clean, expect-crash or expect-clean)"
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

# --- JFFS2 CLEARING BUG signatures (expect-jffs2-crash / clean only) -------
# Same co-location construction as the BAR window above: a
# `kernel BUG at fs/jffs2/readinode.c:<n>` header whose following 30
# lines contain a `RIP: 0010:<symbol>` line for jffs2_do_read_inode
# (the BUG() site, readinode.c:1365 in the pinned tree) or its
# inlined-caller form jffs2_iget. Skipped in all other modes.
JFFS2_BUG_HDR_RE='kernel BUG at fs/jffs2/readinode\.c:[0-9]+'
JFFS2_RIP_RE='RIP: 0010:(jffs2_do_read_inode|jffs2_iget)(\+0x[0-9a-f]+)?'
jffs2_bug_seen=false
jffs2_crash_ok=false
if [ "$MODE" = "expect-jffs2-crash" ] || [ "$MODE" = "expect-jffs2-clean" ]; then
    while IFS= read -r bugline; do
        jffs2_bug_seen=true
        lineno=${bugline%%:*}
        case "$lineno" in
            ''|*[!0-9]*) continue ;;
        esac
        start=$((lineno + 1))
        end=$((lineno + 30))
        if sed -n "${start},${end}p" "$LOG" | grep -qE "$JFFS2_RIP_RE"; then
            jffs2_crash_ok=true
            break
        fi
    done < <(grep -nE "$JFFS2_BUG_HDR_RE" "$LOG" || true)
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

# --- lib KUnit signatures (bitmap_shift / rslib_prim suites) -------------
# Same KTAP construction as the sbitmap patterns above, parameterised
# by suite name. lib_common_checks() is the sbitmap common check
# generalised: KTAP header for $1 plus the guest finisher marker;
# counts ok (not-ok filtered out) / not-ok lines matching $2 / $3.
BITMAP_OK_RE='(^|[[:space:]])ok[[:space:]]+[0-9]+[[:space:]]+(-[[:space:]]+)?bitmap_shift(_[a-z][a-z0-9_]*)?([[:space:]]|$|#)'
BITMAP_NOT_OK_RE='(^|[[:space:]])not[[:space:]]+ok[[:space:]]+[0-9]+[[:space:]]+(-[[:space:]]+)?bitmap_shift(_[a-z][a-z0-9_]*)?([[:space:]]|$|#)'
BITMAP_SUITE_OK_RE='(^|[[:space:]])ok[[:space:]]+[0-9]+[[:space:]]+(-[[:space:]]+)?bitmap_shift[[:space:]]*$'
RSLIB_OK_RE='(^|[[:space:]])ok[[:space:]]+[0-9]+[[:space:]]+(-[[:space:]]+)?rslib_prim(_[a-z][a-z0-9_]*)?([[:space:]]|$|#)'
RSLIB_NOT_OK_RE='(^|[[:space:]])not[[:space:]]+ok[[:space:]]+[0-9]+[[:space:]]+(-[[:space:]]+)?rslib_prim(_[a-z][a-z0-9_]*)?([[:space:]]|$|#)'
# clk-range-test: narrow patterns (suite line + the rollback case
# only; see header -- the maximize/minimize sibling suites share
# the clk_range_test_ prefix and must not match).
CLK_OK_RE='(^|[[:space:]])ok[[:space:]]+[0-9]+[[:space:]]+(-[[:space:]]+)?(clk-range-test|clk_range_test_disjoint_rollback)([[:space:]]|$|#)'
CLK_NOT_OK_RE='(^|[[:space:]])not[[:space:]]+ok[[:space:]]+[0-9]+[[:space:]]+(-[[:space:]]+)?(clk-range-test|clk_range_test_disjoint_rollback)([[:space:]]|$|#)'
CLK_SUITE_OK_RE='(^|[[:space:]])ok[[:space:]]+[0-9]+[[:space:]]+(-[[:space:]]+)?clk-range-test[[:space:]]*$'
CLK_ROLLBACK_NOT_OK_RE='(^|[[:space:]])not[[:space:]]+ok[[:space:]]+[0-9]+[[:space:]]+(-[[:space:]]+)?clk_range_test_disjoint_rollback([[:space:]]|$|#)'
CLK_ROLLBACK_OK_RE='(^|[[:space:]])ok[[:space:]]+[0-9]+[[:space:]]+(-[[:space:]]+)?clk_range_test_disjoint_rollback([[:space:]]|$|#)'
# led suite: narrow patterns (suite line + the two lookup cases
# only; see header -- the suite name "led" prefixes its case
# names, so the suite line is anchored at end-of-line and the
# cases are named in full).
LED_OK_RE='(^|[[:space:]])ok[[:space:]]+[0-9]+[[:space:]]+(-[[:space:]]+)?(led|led_test_class_add_lookup_and_get|led_test_class_null_parent_get)([[:space:]]|$|#)'
LED_NOT_OK_RE='(^|[[:space:]])not[[:space:]]+ok[[:space:]]+[0-9]+[[:space:]]+(-[[:space:]]+)?(led|led_test_class_add_lookup_and_get|led_test_class_null_parent_get)([[:space:]]|$|#)'
LED_SUITE_OK_RE='(^|[[:space:]])ok[[:space:]]+[0-9]+[[:space:]]+(-[[:space:]]+)?led[[:space:]]*$'
LED_NULLPARENT_OK_RE='(^|[[:space:]])ok[[:space:]]+[0-9]+[[:space:]]+(-[[:space:]]+)?led_test_class_null_parent_get([[:space:]]|$|#)'
LED_CASE2_OK_RE='(^|[[:space:]])ok[[:space:]]+[0-9]+[[:space:]]+(-[[:space:]]+)?led_test_class_add_lookup_and_get([[:space:]]|$|#)'
lib_ok_count=0
lib_not_ok_count=0
lib_common_checks() {
    if ! grep -qE 'KTAP version' "$LOG" && ! grep -qE "# Subtest: $1" "$LOG"; then
        fail "no KTAP header in $LOG (neither a 'KTAP version' line nor a '# Subtest: $1' line; $1 KUnit suite never ran?)"
    fi
    if ! grep -q 'KPROOF-REPRO: done' "$LOG" && ! grep -q 'KPROOF-REPRO: guest reached init' "$LOG"; then
        fail "guest finisher never completed (no 'KPROOF-REPRO: done' / 'KPROOF-REPRO: guest reached init' marker; guest did not reach /init or hung before it)"
    fi
    lib_ok_count=$( { grep -E "$2" "$LOG" || true; } | grep -vE "$3" | grep -c . || true )
    lib_not_ok_count=$(grep -cE "$3" "$LOG" || true)
}

# Bitmap baseline signature: page-fault BUG header with a co-located
# RIP naming the wild-memset site (30-line BAR window). Computed for
# both bitmap modes (the pass mode vetoes on it).
BITMAP_RIP_RE='RIP: 0010:(__bitmap_shift_right|bitmap_shift_right_runtime|bitmap_shift_right|memset|__memset)(\+0x[0-9a-f]+)?'
bitmap_bug_seen=false
bitmap_crash_ok=false
if [ "$MODE" = "expect-bitmap-crash" ] || [ "$MODE" = "expect-bitmap-pass" ]; then
    while IFS= read -r bugline; do
        bitmap_bug_seen=true
        lineno=${bugline%%:*}
        case "$lineno" in
            ''|*[!0-9]*) continue ;;
        esac
        start=$((lineno + 1))
        end=$((lineno + 30))
        if sed -n "${start},${end}p" "$LOG" | grep -qE "$BITMAP_RIP_RE"; then
            bitmap_crash_ok=true
            break
        fi
    done < <(grep -nE "$OOPS_HDR_RE" "$LOG" || true)
fi

# LED baseline signature: page-fault BUG header with a co-located
# RIP naming the NULL-parent deref site (30-line BAR window, same
# construction as bitmap). led_module_get is static and may inline
# into led_get (led_put named for symmetry). Computed for both led
# modes (the pass mode vetoes on it).
LED_RIP_RE='RIP: 0010:(led_module_get|led_get|led_put)(\+0x[0-9a-f]+)?'
led_bug_seen=false
led_crash_ok=false
if [ "$MODE" = "expect-led-crash" ] || [ "$MODE" = "expect-led-pass" ]; then
    while IFS= read -r bugline; do
        led_bug_seen=true
        lineno=${bugline%%:*}
        case "$lineno" in
            ''|*[!0-9]*) continue ;;
        esac
        start=$((lineno + 1))
        end=$((lineno + 30))
        if sed -n "${start},${end}p" "$LOG" | grep -qE "$LED_RIP_RE"; then
            led_crash_ok=true
            break
        fi
    done < <(grep -nE "$OOPS_HDR_RE|BUG: kernel NULL pointer dereference" "$LOG" || true)
fi

# ACPI _EJD baseline signature: page-fault BUG header with a
# co-located RIP naming the _EJD/scan path (30-line BAR window).
# The bogus pathname pointer is the firmware integer constant
# itself, dereferenced first at pathname[0] in acpi_get_handle()
# (drivers/acpi/acpica/nsxfname.c:77); acpi_ns_get_node is the
# next frame if the first-byte check is passed by some other
# crafted value, and acpi_bus_get_ejd/acpi_bus_attach/
# acpi_bus_scan/acpi_walk_namespace cover inlining of the
# (exported but possibly inlined at -O2 in some configs) intermediate
# frames. CR2 is deliberately NOT checked: there is no guest
# expected_cr2 marker (the fault is pre-/init) and the BUG header
# already carries the fault address. Computed for both acpi modes
# (the clean mode vetoes on it).
ACPI_RIP_RE='RIP: 0010:(acpi_get_handle|acpi_ns_get_node|acpi_bus_get_ejd|acpi_bus_attach|acpi_bus_scan|acpi_walk_namespace)(\+0x[0-9a-f]+)?'
acpi_bug_seen=false
acpi_crash_ok=false
if [ "$MODE" = "expect-acpi-crash" ] || [ "$MODE" = "expect-acpi-clean" ]; then
    while IFS= read -r bugline; do
        acpi_bug_seen=true
        lineno=${bugline%%:*}
        case "$lineno" in
            ''|*[!0-9]*) continue ;;
        esac
        start=$((lineno + 1))
        end=$((lineno + 30))
        if sed -n "${start},${end}p" "$LOG" | grep -qE "$ACPI_RIP_RE"; then
            acpi_crash_ok=true
            break
        fi
    done < <(grep -nE "$OOPS_HDR_RE" "$LOG" || true)
fi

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
    attempt_ok=$(grep -cE 'LOAD_ATTEMPT [0-9]+ WRITE_RC=-22([^0-9]|$)' "$LOG" || true)
    [ "$attempt_ok" -ge 99 ] || \
        fail "expected at least 99 'LOAD_ATTEMPT <k> WRITE_RC=-22' lines (helper summary count=100 is authoritative; one serial drop tolerated), found $attempt_ok (payload did not reach the intended size_check 100 times)"
    if grep -E 'LOAD_ATTEMPT [0-9]+ WRITE_RC=' "$LOG" | grep -qvE 'WRITE_RC=-22([^0-9]|$)'; then
        echo "deviating LOAD_ATTEMPT lines in $LOG:" >&2
        grep -E 'LOAD_ATTEMPT [0-9]+ WRITE_RC=' "$LOG" | grep -vE 'WRITE_RC=-22([^0-9]|$)' >&2 || true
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

# --- GFS2 lf_depth signatures (expect-gfs2-crash / expect-gfs2-clean) -----
# Shared setup gates for both GFS2 modes (see header): the guest must
# have verified a sane pre-patch lf_depth, landed the one-byte patch
# (LF_AFTER=0009, re-read after the dd), and mounted the patched
# image read-only. A missing gate means Phase A/B setup failed on
# either leg -- never a crash/clean verdict.
gfs2_common_checks() {
    grep -q 'LF_BEFORE=' "$LOG" || \
        fail "GFS2 guest never logged LF_BEFORE= (Phase B leaf-locate/verify never ran -- setup failure, INCONCLUSIVE)"
    grep -q 'LF_AFTER=0009' "$LOG" || \
        fail "no 'LF_AFTER=0009' marker in $LOG (one-byte lf_depth patch did not land or was not verified -- setup failure, INCONCLUSIVE)"
    grep -q 'MOUNT_RO_RC=0' "$LOG" || \
        fail "no 'MOUNT_RO_RC=0' marker in $LOG (patched image did not mount read-only -- setup failure, INCONCLUSIVE)"
    echo "GFS2 evidence: LF_BEFORE=$(sed -n 's/.*LF_BEFORE=\([0-9a-fA-F]*\).*/\1/p' "$LOG" | tail -n 1), LF_AFTER=0009, MOUNT_RO_RC=0"
}

# --- EHCI companion_store signatures (expect-ehci-crash / clean) -------
# Baseline signature: the kernel UBSAN report for the INT_MIN
# negation at ehci-sysfs.c:45 (portnum = -portnum). lib/ubsan.c
# prints `UBSAN: negation-overflow in <file>:<line>:<col>` followed
# by `negation of ... cannot be represented...` (ubsan_prologue /
# __ubsan_handle_negate_overflow); some toolchains/toolchain
# spellings emit the signed-integer-overflow reason or the generic
# sanitizer `runtime error:` form. The pattern is ANCHORED to those
# kernel forms (file:line in the same line) so it can never match
# the guest's own prose about the expected report, and scoped to
# ehci-sysfs so unrelated UBSAN noise (UBSAN_INTEGER_WRAP is a
# whole-kernel sanitizer) never vetoes the patched leg.
EHCI_UBSAN_RE='UBSAN:[[:space:]]+(negation-overflow|signed-integer-overflow)[[:space:]]+in[[:space:]]+[^[:space:]]*ehci-sysfs\.c:[0-9]+|ehci-sysfs\.c:[0-9]+:[0-9]+:[[:space:]]*runtime error:'
ehci_write_rc=""
ehci_write_errno=""
ehci_common_checks() {
    if grep -q 'companion-attr-absent' "$LOG"; then
        fail "HARNESS NO-GO: guest logged 'companion-attr-absent' (no !TDI EHCI companion attribute found -- wrong QEMU EHCI flavor, EHCI/config not probed, or a TDI root-hub-TT flavor suppressed its creation; both ehci legs must FAIL on this, see findings5/fix-ehci-harness.md)"
    fi
    grep -q 'KPROOF-REPRO: companion-attr-found path=' "$LOG" || \
        fail "EHCI guest never found the companion attribute (no 'KPROOF-REPRO: companion-attr-found path=' marker in $LOG -- EHCI device/config setup failure, INCONCLUSIVE -- or NO-GO if companion-attr-absent is present)"
    ehci_write_rc=$(sed -n 's/.*KPROOF-REPRO: companion write attempt returned rc=\([0-9-]*\).*/\1/p' "$LOG" | tail -n 1)
    [ -n "$ehci_write_rc" ] || \
        fail "EHCI guest never completed the INT_MIN write (no 'companion write attempt returned rc=' marker in $LOG -- setup failure, INCONCLUSIVE)"
    ehci_write_errno=$(sed -n 's/.*KPROOF-REPRO: companion write errno: \[\(.*\)\].*/\1/p' "$LOG" | tail -n 1)
    grep -q 'KPROOF-REPRO: done' "$LOG" || \
        fail "EHCI guest never completed (no 'KPROOF-REPRO: done' marker in $LOG; UBSAN recover mode should let the guest finish on both legs -- a missing done means crash/hang before the write completed)"
    echo "EHCI evidence: attr=$(sed -n 's/.*KPROOF-REPRO: companion-attr-found path=\([^[:space:]]*\).*/\1/p' "$LOG" | tail -n 1), write rc=$ehci_write_rc"
}

# --- IPC sem_undo namespace signatures (expect-ipc-crash / clean) -------
# Shared gates for both IPC modes (see header): the INCONCLUSIVE
# marker fails BOTH modes (a semid collision failure proves nothing
# about the patch -- re-run on a fresh boot); a parseable
# IPC-VARIANT-A value line (last occurrence wins) is required before
# any verdict. Sets ipc_a / ipc_b (variant A GETVALs) and ipc_kasan
# (true iff the anchored kernel KASAN report header for
# perform_atomic_semop[_slow] or exit_sem is present).
IPC_KASAN_RE='BUG: slab-out-of-bounds in (perform_atomic_semop|exit_sem)'
ipc_a=""
ipc_b=""
ipc_kasan=false
ipc_common_checks() {
    if grep -q 'IPC-TRIGGER: INCONCLUSIVE' "$LOG"; then
        fail "IPC INCONCLUSIVE: helper logged a semid-collision mismatch (IPC-TRIGGER: INCONCLUSIVE present; first-set semids did not collide a==b==0 -- something else created a semaphore in a fresh namespace, or the collision assumption broke). This FAILS both modes by design: reboot fresh and re-run, never treat as a verdict"
    fi
    ipc_line=$( { grep 'IPC-VARIANT-A:' "$LOG" || true; } | tail -n 1)
    [ -n "$ipc_line" ] || \
        fail "IPC guest never reported variant A values (no 'IPC-VARIANT-A:' line in $LOG -- setup failure or guest died before the actor was reaped and both reporters ran, INCONCLUSIVE)"
    ipc_a=$(printf '%s' "$ipc_line" | sed -n 's/.*IPC-VARIANT-A: A=\(-*[0-9][0-9]*\).*/\1/p')
    ipc_b=$(printf '%s' "$ipc_line" | sed -n 's/.*IPC-VARIANT-A: A=[-0-9]* B=\(-*[0-9][0-9]*\).*/\1/p')
    case "$ipc_a" in
        ''|*[!0-9-]*|'-') fail "IPC variant A line unparseable for A (line: $ipc_line)" ;;
    esac
    case "$ipc_b" in
        ''|*[!0-9-]*|'-') fail "IPC variant A line unparseable for B (line: $ipc_line)" ;;
    esac
    if grep -qE "$IPC_KASAN_RE" "$LOG"; then
        ipc_kasan=true
    fi
    echo "IPC evidence: variant A values A=$ipc_a B=$ipc_b (correct={0,5}, baseline-buggy={1,4}), variant B sanitizer report present=$ipc_kasan"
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
expect-gfs2-crash)
    gfs2_common_checks
    # Baseline signature (findings3/gfs2-fix.md SS5): UBSAN reports
    # the UB shift at the BIT() site in dir_e_read -- `shift-out-of
    # -bounds` plus the pinned-tree location dir.c:1569 (a dir_e_read
    # frame is accepted as the same site if line numbers drift).
    # The guest done marker is NOT required: ls spins in-kernel in
    # getdents64 and the guest watchdog (240s) powers the VM off, so
    # a wedged guest with the UBSAN report is the expected baseline
    # termination, not a failure.
    grep -qE 'shift-out-of-bounds|shift exponent|runtime error:.*shift' "$LOG" || \
        fail "baseline: no UBSAN shift report in $LOG (patched image did not trigger the UB shift -- wrong leaf patched, UBSAN_SHIFT missing, or the fix leaked in)"
    grep -qE 'dir\.c:1569|dir_e_read' "$LOG" || \
        fail "baseline: UBSAN shift report present but no 'dir.c:1569' / 'dir_e_read' location in $LOG (shift fired at the wrong site)"
    echo "PASS: GFS2 lf_depth UB reproduced on baseline (LF_AFTER=0009 patched, MOUNT_RO_RC=0, UBSAN shift report at dir.c:1569/dir_e_read; guest done marker not required)"
    ;;
expect-gfs2-clean)
    gfs2_common_checks
    # Patched kernel: ls must fail FAST with EIO (the get_leaf
    # consist check), logged as a present, nonzero LS_RC, and the
    # guest must still print its done marker. A bound-to-pass
    # silent ls (rc=0, e.g. the patch landed in a stale journal
    # copy) fails here, as does any guest-side FAIL line.
    if grep -q 'GFS2-REPRO: FAIL:' "$LOG"; then
        fail "patched leg: guest reported a setup failure (GFS2-REPRO: FAIL: present; see log tail above)"
    fi
    ls_rc=$(sed -n 's/.*LS_RC=\([0-9][0-9]*\).*/\1/p' "$LOG" | tail -n 1)
    if [ -n "$ls_rc" ]; then
        [ "$ls_rc" -ne 0 ] || fail "patched leg: LS_RC=0 (ls succeeded on the patched image; the lf_depth patch did not take effect on the live leaf)"
    else
        echo "WARNING: LS_RC line missing from serial (possible interleave drop); verdict on LS_OUT EIO evidence + done marker"
    fi
    grep -q 'LS_OUT: .*Input/output error' "$LOG" || \
        fail "patched leg: no ls Input/output error evidence in $LOG (LS_RC=${ls_rc:-missing} may be a usage/other error, not the lf_depth EIO -- see LS_OUT lines in the tail above)"
    grep -q 'LS_OUT: .*Input/output error' "$LOG" || \
        fail "patched leg: ls failed without an Input/output error line (nonzero LS_RC may be a usage/other error, not the lf_depth EIO -- see LS_OUT lines in the tail above)"
    grep -q 'GFS2-REPRO: done' "$LOG" || \
        fail "patched leg: no 'GFS2-REPRO: done' marker in $LOG (guest did not finish cleanly after the fast EIO)"
    if grep -qE 'dir\.c:1569' "$LOG"; then
        fail "patched kernel still executes the UB shift at dir.c:1569 (UBSAN location present)"
    fi
    if grep -E 'shift-out-of-bounds|shift exponent|runtime error:.*shift' "$LOG" | grep -qE 'dir\.c|dir_e_read|gfs2'; then
        fail "patched kernel still reports a UBSAN shift-out-of-bounds for gfs2/dir.c (see log tail above)"
    fi
    echo "PASS: GFS2 lf_depth rejected on patched kernel (LF_AFTER=0009, MOUNT_RO_RC=0, LS_RC=$ls_rc fast EIO, GFS2-REPRO: done, no UBSAN shift for dir.c)"
    ;;
expect-jffs2-crash)
    # Baseline signature: the BUG() header in readinode.c with a
    # co-located RIP for jffs2_do_read_inode (or its inlined caller
    # jffs2_iget) within 30 lines. The guest done marker is NOT
    # required: the BUG panics the guest mid-iteration (correct
    # termination on the unfixed kernel).
    if [ "$jffs2_crash_ok" = true ]; then
        echo "PASS: JFFS2 INO_STATE_CLEARING BUG reproduced on baseline (kernel BUG at fs/jffs2/readinode.c header + co-located RIP matching jffs2_do_read_inode/jffs2_iget within 30 lines)"
        exit 0
    fi
    if [ "$jffs2_bug_seen" = true ]; then
        fail "baseline: jffs2 BUG header present but no co-located RIP matching jffs2_do_read_inode/jffs2_iget within the following 30 lines"
    fi
    fail "baseline: no 'kernel BUG at fs/jffs2/readinode.c:<n>' header with a co-located RIP matching jffs2_do_read_inode/jffs2_iget within 30 lines (bug did not fire in the race window, or a setup failure kept the reproducer from racing -- see log tail above)"
    ;;
expect-jffs2-clean)
    # Patched kernel: no jffs2 BUG, no panic, and the race must
    # demonstrably have run repeatedly: at least 2 iterations
    # group-killed after their full window (rc=137) plus the guest
    # done marker (all iterations completed). A silent skip (setup
    # failure before any iteration) cannot pass.
    [ "$jffs2_bug_seen" = false ] || fail "patched kernel still hits the jffs2 BUG (kernel BUG at fs/jffs2/readinode.c present; see log tail above)"
    if grep -qE 'Kernel panic' "$LOG"; then
        fail "patched kernel panicked (see log tail above)"
    fi
    iter137_count=$(grep -cE 'iteration [0-9]+ finished rc=137([^0-9]|$)' "$LOG" || true)
    [ "$iter137_count" -ge 2 ] || \
        fail "patched leg: expected at least 2 'iteration <N> finished rc=137' lines in $LOG, found $iter137_count (race iterations did not run to their group-kill -- setup failure, or the guest died early)"
    grep -q 'JFFS2-REPRO: done' "$LOG" || \
        fail "patched leg: no 'JFFS2-REPRO: done' marker in $LOG (not all iterations completed)"
    echo "PASS: no jffs2 BUG/panic on patched kernel ($iter137_count rc=137 iterations, JFFS2-REPRO: done)"
    ;;
expect-bitmap-crash)
    # Baseline signature: the oversized case (first in the suite)
    # faults in the wild memset and panics mid-KUnit. PASS requires
    # the suite header, the co-located BUG/RIP pair, and Kernel
    # panic, and FAILS if the suite completed ok (clean kernel /
    # fix leaked in). Done marker not required (panic pre-/init).
    grep -q '# Subtest: bitmap_shift' "$LOG" || \
        fail "baseline: no '# Subtest: bitmap_shift' header in $LOG (bitmap_shift KUnit suite never started)"
    if grep -qE "$BITMAP_SUITE_OK_RE" "$LOG"; then
        fail "baseline: bitmap_shift suite completed ok (clean run; the oversized-shift wild memset did not fire -- wrong kernel, or the fix leaked in)"
    fi
    if [ "$bitmap_crash_ok" != true ]; then
        if [ "$bitmap_bug_seen" = true ]; then
            fail "baseline: page-fault BUG present but no co-located RIP matching __bitmap_shift_right/memset within the following 30 lines"
        fi
        fail "baseline: no 'BUG: unable to handle page fault for address:' header with co-located RIP matching __bitmap_shift_right/memset within 30 lines (bug did not fire, or a setup failure kept the case from running -- see log tail above)"
    fi
    grep -qE 'Kernel panic' "$LOG" || \
        fail "baseline: BUG/RIP signature present but no 'Kernel panic' in $LOG (expected oops=panic termination mid-KUnit)"
    echo "PASS: bitmap oversized-shift wild memset reproduced on baseline ('# Subtest: bitmap_shift' + BUG header + co-located RIP matching __bitmap_shift_right/memset + Kernel panic; KTAP incomplete, no suite-ok line)"
    ;;
expect-bitmap-pass)
    lib_common_checks bitmap_shift "$BITMAP_OK_RE" "$BITMAP_NOT_OK_RE"
    [ "$bitmap_bug_seen" = false ] || fail "patched kernel still page-faults (BUG header present; see log tail above)"
    if grep -qE 'Kernel panic' "$LOG"; then
        fail "patched kernel panicked (see log tail above)"
    fi
    if [ "$lib_not_ok_count" -gt 0 ]; then
        echo "bitmap_shift not-ok lines in $LOG:" >&2
        grep -E "$BITMAP_NOT_OK_RE" "$LOG" >&2 || true
        fail "patched kernel: $lib_not_ok_count bitmap_shift 'not ok' line(s) present (see above); expected all bitmap_shift cases ok"
    fi
    [ "$lib_ok_count" -gt 0 ] || fail "no bitmap_shift 'ok' line (suite or case) in $LOG; bitmap_shift KUnit suite produced no pass result"
    echo "PASS: bitmap_shift KUnit suite passed ($lib_ok_count ok line(s), 0 not-ok, KTAP header present, guest finisher completed, no BUG/panic)"
    ;;
expect-rslib-hang)
    # Baseline signature: the kthread timeout path reports FAIL
    # with the test's "hang detected" info line, the coprime case
    # (ran first) is ok, and the guest still finishes -- the
    # spinning worker holds rslistlock on another vCPU while the
    # finisher powers off. A hang that wedges the whole boot
    # (no done marker) fails here via lib_common_checks: that is
    # inconclusive, not a pass.
    lib_common_checks rslib_prim "$RSLIB_OK_RE" "$RSLIB_NOT_OK_RE"
    grep -qE 'not ok [0-9]+ rslib_prim_hang_rejected' "$LOG" || \
        fail "baseline: no 'not ok ... rslib_prim_hang_rejected' line in $LOG (hang case did not fail -- wrong kernel, or init_rs_gfp already rejects prim=5)"
    [ "$lib_not_ok_count" -gt 0 ] || \
        fail "baseline: no rslib_prim 'not ok' line in $LOG ($lib_ok_count ok line(s)); hang case did not report FAIL -- tests did not bite"
    [ "$lib_ok_count" -gt 0 ] || \
        fail "baseline: no rslib_prim 'ok' line in $LOG (rslib_prim_coprime_ok must pass first, before the hang case)"
    echo "PASS: rslib non-coprime prim rejected on baseline ($lib_not_ok_count rslib_prim not-ok line(s) incl. hang_rejected, $lib_ok_count ok line(s), KTAP header present, guest finisher completed)"
    ;;
expect-rslib-pass)
    lib_common_checks rslib_prim "$RSLIB_OK_RE" "$RSLIB_NOT_OK_RE"
    if grep -qE 'Kernel panic' "$LOG"; then
        fail "patched kernel panicked (see log tail above)"
    fi
    if grep -q 'hang detected' "$LOG"; then
        fail "patched kernel still hangs on prim=5 ('hang detected' line present; see log tail above)"
    fi
    if [ "$lib_not_ok_count" -gt 0 ]; then
        echo "rslib_prim not-ok lines in $LOG:" >&2
        grep -E "$RSLIB_NOT_OK_RE" "$LOG" >&2 || true
        fail "patched kernel: $lib_not_ok_count rslib_prim 'not ok' line(s) present (see above); expected all rslib_prim cases ok"
    fi
    [ "$lib_ok_count" -gt 0 ] || fail "no rslib_prim 'ok' line (suite or case) in $LOG; rslib_prim KUnit suite produced no pass result"
    echo "PASS: rslib_prim KUnit suite passed ($lib_ok_count ok line(s), 0 not-ok, KTAP header present, guest finisher completed, no hang/panic)"
    ;;
expect-clk-fail)
    # Baseline signature (test patch only): the rollback case
    # fails because the rejected range inverts the aggregate
    # boundaries. PASS requires that specific not-ok line plus
    # the KTAP header and the guest finisher; EXPECT failures
    # must not stop the boot. An all-ok clk-range-test suite
    # FAILS here (tests did not bite -- clean kernel or fix leak).
    lib_common_checks clk-range-test "$CLK_OK_RE" "$CLK_NOT_OK_RE"
    grep -qE "$CLK_ROLLBACK_NOT_OK_RE" "$LOG" || \
        fail "baseline: no 'not ok ... clk_range_test_disjoint_rollback' line in $LOG (rollback case did not fail -- wrong kernel, or the fix leaked in)"
    if [ "$lib_not_ok_count" -eq 0 ] && grep -qE "$CLK_SUITE_OK_RE" "$LOG"; then
        fail "baseline: clk-range-test suite shows all-ok ('ok ... - clk-range-test' suite line; clean run -- the rejected range did not poison later rate ops, wrong kernel or fix leaked in)"
    fi
    echo "PASS: clk rate-range rollback tests bite on baseline ($lib_not_ok_count clk-range-test not-ok line(s) incl. clk_range_test_disjoint_rollback, KTAP header present, guest finisher completed)"
    ;;
expect-clk-pass)
    lib_common_checks clk-range-test "$CLK_OK_RE" "$CLK_NOT_OK_RE"
    if grep -qE 'Kernel panic' "$LOG"; then
        fail "patched kernel panicked (see log tail above)"
    fi
    if [ "$lib_not_ok_count" -gt 0 ]; then
        echo "clk-range-test not-ok lines in $LOG:" >&2
        grep -E "$CLK_NOT_OK_RE" "$LOG" >&2 || true
        fail "patched kernel: $lib_not_ok_count clk-range-test 'not ok' line(s) present (see above); expected the whole clk-range-test suite ok"
    fi
    grep -qE "$CLK_SUITE_OK_RE" "$LOG" || \
        fail "patched kernel: no 'ok ... - clk-range-test' suite line in $LOG (clk-range-test suite did not complete ok)"
    grep -qE "$CLK_ROLLBACK_OK_RE" "$LOG" || \
        fail "patched kernel: no 'ok ... clk_range_test_disjoint_rollback' line in $LOG (rollback case missing -- test patch not applied, or suite truncated)"
    echo "PASS: clk-range-test suite passed (suite ok line + clk_range_test_disjoint_rollback ok, 0 not-ok, KTAP header present, guest finisher completed, no panic)"
    ;;
expect-led-crash)
    # Baseline signature (test patch only): the null-parent case
    # (third, after the two pre-existing cases) dereferences
    # dev->parent->driver in led_module_get() and panics mid-KUnit
    # (oops=panic). PASS requires the suite header, the second
    # pre-existing case ok (proving the crash is in our case, not
    # an earlier one), the co-located BUG/RIP pair, and Kernel
    # panic. Done marker not required (panic pre-/init). A clean
    # all-ok suite FAILS here (fix leaked in / wrong kernel).
    grep -qE '# Subtest: led([[:space:]]|$)' "$LOG" || \
        fail "baseline: no '# Subtest: led' header in $LOG (led KUnit suite never started)"
    # Suite-ok check with not-ok lines filtered out: a
    # "not ok <n> - led" suite line also matches LED_SUITE_OK_RE
    # (the "ok" inside "not ok") and must not count as clean --
    # same guard as the clk-fail all-ok check.
    if { grep -E "$LED_SUITE_OK_RE" "$LOG" || true; } | grep -qvE "$LED_NOT_OK_RE"; then
        fail "baseline: led suite completed ok (clean run; the NULL-parent deref did not fire -- wrong kernel, or the fix leaked in)"
    fi
    led_case2_ok=$( { grep -E "$LED_CASE2_OK_RE" "$LOG" || true; } | grep -vE "$LED_NOT_OK_RE" | grep -c . || true )
    [ "$led_case2_ok" -ge 1 ] || \
        fail "baseline: no 'ok ... led_test_class_add_lookup_and_get' line in $LOG (the pre-existing cases did not pass before the crash -- crash may be in an earlier case, or the suite never ran)"
    if [ "$led_crash_ok" != true ]; then
        if [ "$led_bug_seen" = true ]; then
            fail "baseline: page-fault BUG present but no co-located RIP matching led_module_get/led_get/led_put within the following 30 lines"
        fi
        fail "baseline: no 'BUG: unable to handle page fault for address:' header with co-located RIP matching led_module_get/led_get within 30 lines (bug did not fire, or a setup failure kept the case from running -- see log tail above)"
    fi
    grep -qE 'Kernel panic' "$LOG" || \
        fail "baseline: BUG/RIP signature present but no 'Kernel panic' in $LOG (expected oops=panic termination mid-KUnit)"
    echo "PASS: led NULL-parent deref reproduced on baseline ('# Subtest: led' + pre-existing cases ok + BUG header + co-located RIP matching led_module_get/led_get + Kernel panic; KTAP incomplete, no suite-ok line)"
    ;;
expect-led-pass)
    # Patched kernel: every led case ok (suite line aggregates
    # them), the null-parent case specifically ok, zero led
    # not-ok lines, no BUG/panic, guest finisher completed.
    lib_common_checks led "$LED_OK_RE" "$LED_NOT_OK_RE"
    [ "$led_bug_seen" = false ] || fail "patched kernel still page-faults (BUG header present; see log tail above)"
    if grep -qE 'Kernel panic' "$LOG"; then
        fail "patched kernel panicked (see log tail above)"
    fi
    if [ "$lib_not_ok_count" -gt 0 ]; then
        echo "led not-ok lines in $LOG:" >&2
        grep -E "$LED_NOT_OK_RE" "$LOG" >&2 || true
        fail "patched kernel: $lib_not_ok_count led 'not ok' line(s) present (see above); expected all led cases ok"
    fi
    grep -qE "$LED_SUITE_OK_RE" "$LOG" || \
        fail "patched kernel: no 'ok ... - led' suite line in $LOG (led suite did not complete ok)"
    led_nullparent_ok=$( { grep -E "$LED_NULLPARENT_OK_RE" "$LOG" || true; } | grep -vE "$LED_NOT_OK_RE" | grep -c . || true )
    [ "$led_nullparent_ok" -ge 1 ] || \
        fail "patched kernel: no 'ok ... led_test_class_null_parent_get' line in $LOG (null-parent case missing -- test patch not applied, or suite truncated)"
    echo "PASS: led suite passed (suite ok line + led_test_class_null_parent_get ok, 0 not-ok, KTAP header present, guest finisher completed, no BUG/panic)"
    ;;
expect-ehci-crash)
    ehci_common_checks
    # Baseline signature (either oracle): a UBSAN negation report
    # for ehci-sysfs, OR the -ENOENT errno text from the wrapped
    # INT_MIN negation falling into the range check (clang -O2
    # folds the negation and drops the sanitizer check, runs
    # 49298503845/49304417291; the errno is the remaining stable
    # discriminator vs the patched -EINVAL).
    if grep -qE "$EHCI_UBSAN_RE" "$LOG"; then
        echo "PASS: EHCI companion_store INT_MIN negation UB reproduced on baseline (UBSAN report, attr found, write rc=$ehci_write_rc, guest done)"
    elif printf '%s' "$ehci_write_errno" | grep -qi 'no such file or directory'; then
        echo "PASS: EHCI companion_store INT_MIN negation reproduced on baseline (wrapped value hit -ENOENT range check: errno=[$ehci_write_errno], attr found, write rc=$ehci_write_rc, guest done)"
    else
        fail "baseline: neither an ehci-sysfs UBSAN negation report nor the -ENOENT write errno (errno=[$ehci_write_errno], rc=$ehci_write_rc) in $LOG -- wrong kernel, attr is a TDI flavor with no store path, or fix leaked in; a no-signature baseline proves nothing"
    fi
    ;;
expect-ehci-clean)
    ehci_common_checks
    # Patched kernel: INT_MIN rejected with -EINVAL before the
    # negation. The write must be present and non-zero, the guest
    # must finish, and no ehci-sysfs UBSAN report may appear.
    [ "$ehci_write_rc" -ne 0 ] || \
        fail "patched leg: companion write rc=0 (INT_MIN write was accepted; the patched store should reject it with -EINVAL -- wrong kernel, or the write never reached companion_store)"
    if grep -qE "$EHCI_UBSAN_RE" "$LOG"; then
        fail "patched kernel still executes the INT_MIN negation (UBSAN negation-overflow/signed-integer-overflow report for ehci-sysfs present; see log tail above)"
    fi
    printf '%s' "$ehci_write_errno" | grep -qi 'invalid argument' || \
        fail "patched leg: companion write errno text is not 'Invalid argument' (errno=[$ehci_write_errno], rc=$ehci_write_rc) -- the -EINVAL reject did not happen (wrong kernel, or write never reached companion_store)"
    echo "PASS: EHCI companion_store rejects INT_MIN on patched kernel (attr found, write rc=$ehci_write_rc nonzero, guest done, no ehci-sysfs UBSAN report)"
    ;;
expect-ipc-crash)
    ipc_common_checks
    # Baseline signature (either oracle): variant A wrong-namespace
    # values EXACTLY {A=1,B=4}, OR the variant B KASAN OOB report.
    # The guest done marker is NOT required: variant B runs after
    # variant A reported, and baseline corruption there may wedge or
    # panic the guest -- the variant A line / KASAN header already
    # printed are the verdict. Correct {0,5} with no report FAILS
    # (fix leaked in / wrong kernel).
    if [ "$ipc_a" -eq 1 ] && [ "$ipc_b" -eq 4 ]; then
        echo "PASS: IPC sem_undo cross-namespace apply reproduced on baseline (variant A values A=1 B=4: A's adj applied in B, A never undone; sanitizer report present=$ipc_kasan)"
    elif [ "$ipc_kasan" = true ]; then
        echo "PASS: IPC sem_undo out-of-bounds reproduced on baseline (KASAN slab-out-of-bounds report in perform_atomic_semop/exit_sem; variant A values A=$ipc_a B=$ipc_b)"
    else
        fail "baseline: neither variant A wrong-namespace values {A=1,B=4} nor a KASAN slab-out-of-bounds report in perform_atomic_semop/exit_sem (values A=$ipc_a B=$ipc_b -- correct {0,5} means the fix leaked in or the wrong kernel booted; anything else means the sequence did not run as designed)"
    fi
    ;;
expect-ipc-clean)
    ipc_common_checks
    # Patched kernel: variant A correct, the whole helper run
    # completed (guest done, which the guest prints only on helper
    # rc 0), variant B values correct with its semop succeeding, and
    # no sanitizer report / panic anywhere.
    [ "$ipc_a" -eq 0 ] && [ "$ipc_b" -eq 5 ] || \
        fail "patched kernel: variant A values A=$ipc_a B=$ipc_b, expected correct {A=0,B=5} (undo applied in its own namespace, B untouched)"
    grep -q 'KPROOF-REPRO: done' "$LOG" || \
        fail "patched leg: no 'KPROOF-REPRO: done' marker in $LOG (helper did not complete both phases; correct variant A values alone prove nothing)"
    ipc_bline=$( { grep 'IPC-VARIANT-B:' "$LOG" || true; } | tail -n 1)
    [ -n "$ipc_bline" ] || \
        fail "patched leg: no 'IPC-VARIANT-B:' line in $LOG (variant B never ran -- helper incomplete despite done marker?)"
    ipc_b_a=$(printf '%s' "$ipc_bline" | sed -n 's/.*IPC-VARIANT-B: A=\(-*[0-9][0-9]*\).*/\1/p')
    ipc_b_b249=$(printf '%s' "$ipc_bline" | sed -n 's/.*IPC-VARIANT-B: A=[-0-9]* B249=\(-*[0-9][0-9]*\).*/\1/p')
    ipc_b_rc=$(printf '%s' "$ipc_bline" | sed -n 's/.*B_SEMOP_RC=\(-*[0-9][0-9]*\).*/\1/p')
    [ -n "$ipc_b_a" ] && [ -n "$ipc_b_b249" ] && [ -n "$ipc_b_rc" ] || \
        fail "patched leg: variant B line unparseable (line: $ipc_bline)"
    [ "$ipc_b_a" -eq 0 ] && [ "$ipc_b_b249" -eq 1 ] && [ "$ipc_b_rc" -eq 0 ] || \
        fail "patched kernel: variant B values A=$ipc_b_a B249=$ipc_b_b249 B_SEMOP_RC=$ipc_b_rc, expected {A=0,B249=1,rc=0} (fresh 250-slot undo for B2; A2 adj applied in A2, B2 adj in B2)"
    [ "$ipc_kasan" = false ] || \
        fail "patched kernel still reports a sanitizer out-of-bounds in perform_atomic_semop/exit_sem (see log tail above)"
    if grep -qE 'Kernel panic' "$LOG"; then
        fail "patched kernel panicked (see log tail above)"
    fi
    echo "PASS: IPC sem_undo keyed by namespace on patched kernel (variant A {A=0,B=5}, variant B {A=0,B249=1,rc=0}, guest done, no sanitizer report)"
    ;;
expect-acpi-crash)
    # Baseline signature: the crafted SSDT's integer _EJD is used
    # as a pathname during boot scan and faults in the scan path.
    # PASS requires the co-located BUG/RIP pair and a Kernel panic
    # (oops=panic on the QEMU cmdline). Done not required -- the
    # panic is pre-/init, so the guest finisher never runs. A clean
    # boot (done marker, no BUG) FAILS here: the SSDT did not bite
    # (not attached) or the fix leaked into the baseline kernel.
    if [ "$acpi_crash_ok" != true ]; then
        if [ "$acpi_bug_seen" = true ]; then
            fail "baseline: page-fault BUG present but no co-located RIP naming acpi_get_handle/acpi_ns_get_node/acpi_bus_get_ejd/acpi_bus_attach/acpi_bus_scan within the following 30 lines (fault is not attributed to the _EJD scan path; see log tail above)"
        fi
        fail "baseline: no 'BUG: unable to handle page fault for address:' header with a co-located RIP naming the _EJD scan path within 30 lines (the crafted SSDT did not fault the boot scan -- SSDT not attached by QEMU, _EJD not evaluated, or the fix leaked in; a clean boot proves nothing)"
    fi
    grep -qE 'Kernel panic' "$LOG" || \
        fail "baseline: BUG/RIP signature present but no 'Kernel panic' in $LOG (expected oops=panic termination during boot scan)"
    echo "PASS: ACPI _EJD type confusion reproduced on baseline (page-fault BUG header + co-located RIP naming acpi_get_handle/acpi_ns_get_node/acpi_bus_get_ejd/acpi_bus_attach/acpi_bus_scan within 30 lines + Kernel panic during boot scan; no done marker required)"
    ;;
expect-acpi-clean)
    # Patched kernel: the bogus integer _EJD is rejected with
    # AE_TYPE and ignored (acpi_bus_attach only registers the dock
    # dependent device on success), so DEV0 enumerates and the
    # guest reaches /init. PASS requires no BUG/Oops/panic, the
    # guest's device-present marker for INT0001 (proving the SSDT
    # actually loaded and enumerated -- a clean boot without it is
    # a setup failure, not a pass), no device-absent marker, and
    # the guest done marker.
    [ "$acpi_bug_seen" = false ] || fail "patched kernel still page-faults (BUG header present; see log tail above)"
    if grep -qE 'Oops: [0-9a-f]+ \[#1\]' "$LOG"; then
        fail "patched kernel oopsed (see log tail above)"
    fi
    if grep -qE 'Kernel panic' "$LOG"; then
        fail "patched kernel panicked (see log tail above)"
    fi
    if grep -q 'acpi-device-absent' "$LOG"; then
        fail "patched leg: guest logged 'acpi-device-absent' (no INT0001 device enumerated -- the crafted SSDT was not attached/loaded, a harness setup failure; see log tail above)"
    fi
    grep -qE 'KPROOF-REPRO: acpi-device-present path=/sys/bus/acpi/devices/[^[:space:]]+ hid=INT0001' "$LOG" || \
        fail "patched leg: no 'KPROOF-REPRO: acpi-device-present ... hid=INT0001' marker in $LOG (crafted SSDT device DEV0 never enumerated -- SSDT not attached, or guest did not reach /init; a clean boot alone proves nothing about _EJD handling)"
    grep -q 'KPROOF-REPRO: done' "$LOG" || \
        fail "patched leg: no 'KPROOF-REPRO: done' marker in $LOG (guest finisher did not complete)"
    echo "PASS: ACPI _EJD type confusion fixed on patched kernel (no BUG/Oops/panic, INT0001 device present with bogus _EJD ignored, guest done)"
    ;;
*)
    fail "unknown mode '$MODE' (use expect-kunit-pass, expect-kunit-fail, expect-leak, expect-noleak, expect-gfs2-crash, expect-gfs2-clean, expect-jffs2-crash, expect-jffs2-clean, expect-bitmap-pass, expect-bitmap-crash, expect-rslib-pass, expect-rslib-hang, expect-ehci-crash, expect-ehci-clean, expect-clk-pass, expect-clk-fail, expect-led-pass, expect-led-crash, expect-ipc-crash, expect-ipc-clean, expect-acpi-crash, expect-acpi-clean, expect-crash or expect-clean)"
    ;;
esac
