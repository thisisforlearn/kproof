#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Guest driver for the SELinux policydb_read() leak harness
# (findings3/selinux-leak-ci.md §3-5, findings3/fix-selinux-harness.md;
# ci/README.md). Packed by make-initramfs.sh as
# /repro-selinux-leak.sh and run by /init; the static C trigger
# /selinux_trigger (ci/guest/selinux_trigger.c) does the 100 policy
# load attempts.
#
# Detection protocol (design report §3.3/§4.2, both legs identical --
# the guest does not know which leg it is on):
#   1. mount proc/sysfs/selinuxfs/debugfs (log failures; missing
#      kmemleak or load node is a setup failure, never a pass)
#   2. echo clear > /sys/kernel/debug/kmemleak (drop boot noise;
#      guarded -- a failure is logged and the run continues, the
#      checker only counts blocks matching the predicted backtrace)
#   3. slabinfo baseline: SLAB-BEFORE from /proc/slabinfo
#      (hashtab_node active_objs; +100 expected on baseline, +0
#      patched, because exactly one hashtab_node leaks per attempt),
#      bracketed by SLABINFO-DIAG diagnostics (ls -l, grep -i hashtab,
#      head -3) so a missing/unmatched cache line is diagnosable from
#      the serial log instead of a bare MISSING (CI run 48759285163:
#      both legs printed SLAB-BEFORE/AFTER: MISSING even after 100
#      triggers -- name/format/availability of the cache line was
#      indistinguishable from those markers alone)
#   4. /selinux_trigger: 100 x single 65-byte write() to
#      /sys/fs/selinux/load, fresh open each time; every write must
#      return -22 (EINVAL) on BOTH legs
#   5. sync, then kmemleak polling: up to 18 rounds of
#      `echo scan` + sleep 5 + line count (~90s of sleeps; each
#      KMEMLEAK-POLL round is logged), breaking early once the
#      report is non-empty. Kmemleak's conservative scan can miss
#      orphans while the just-freed newpolicy slot still looks like
#      a pointer, and under TCG emulation a scan (a full + confirm
#      pass under scan_mutex, contending with the auto-scan thread)
#      may not have reported within the old fixed 2s x2 sleeps --
#      CI run 48759285163 showed KMEMLEAK-REPORT-LINES: 0 on the
#      baseline leg despite a perfect trigger. On the patched leg
#      the count stays 0 and the full poll budget runs before the
#      dump; that 0-after-real-scans is the expect-noleak evidence.
#   6. dump the full kmemleak report between KMEMLEAK-BEGIN/END
#      markers (plus a filtered smoke-grep section and the total
#      line count), then the SLAB-AFTER snapshot (same grep -i
#      diagnostics as step 3)
#   7. "KPROOF-REPRO: done" ONLY if the trigger completed all 100
#      writes with WRITE_RC=-22 (helper rc == 0); any other outcome
#      logs the failure and powers off without the done marker, so
#      the host checker fails on its specific gate.
#
# The guest boots policy-less by construction (nothing here loads a
# real policy): with no policy loaded, the load permission gate
# allows the write, so -22 proves the parser reached the intended
# size_check. Never pass selinux=0 (that disables the load node);
# run-qemu.sh adds enforcing=0 + kmemleak=on for this leg only.
#
# NOTE: busybox ash; use `set -u` only (no set -e), as in
# repro-sbitmap-kunit.sh, so a failed mount cannot take the driver
# down before it logs and powers off. Busybox applets used beyond
# shell builtins: sh mount mkdir grep cat wc sync sleep poweroff
# printf, plus ls and head for the slabinfo diagnostics in step 3
# (asserted host-side by make-initramfs.sh via EXTRA_REQUIRED_APPLETS
# for this leg; ls/head are also in its symlink superset).
#
# Watchdog budget (480s; host QEMU_TIMEOUT=900 in the workflow
# covers boot plus this): mounts + setup asserts a few seconds,
# slab diagnostics sub-second each in guest time (a few full
# /proc/slabinfo generations), trigger ~10s at native speed (allow
# generously under TCG), kmemleak polling up to ~90s of sleeps
# (18 x 5s) plus the synchronous scan time inside each `echo scan`,
# and the serial dumps at the end (a baseline report is thousands
# of lines under TCG). The old 240s watchdog left too little
# margin once polling replaced the fixed 2s x2 sleeps.
set -u

export PATH=/bin
WATCHDOG_SECS=480
MARK="KPROOF-REPRO:"

log() { printf '%s %s\n' "$MARK" "$*"; }

# --- watchdog --------------------------------------------------------------
(
    sleep "$WATCHDOG_SECS"
    log "watchdog fired after ${WATCHDOG_SECS}s"
    poweroff -f
) &
WATCHDOG_PID=$!
log "watchdog armed (${WATCHDOG_SECS}s, pid $WATCHDOG_PID)"
log "guest reached init (selinux policydb leak driver)"

# --- pseudo filesystems ----------------------------------------------------
mount -t proc proc /proc 2>/dev/null || log "mount proc failed"
mount -t sysfs sysfs /sys 2>/dev/null || log "mount sysfs failed"
mkdir -p /sys/fs/selinux /sys/kernel/debug /sys/kernel/security 2>/dev/null || \
    log "mkdir mountpoints failed"
mount -t selinuxfs selinuxfs /sys/fs/selinux 2>/dev/null || \
    log "mount selinuxfs failed"
mount -t debugfs debugfs /sys/kernel/debug 2>/dev/null || \
    log "mount debugfs failed"
mount -t securityfs securityfs /sys/kernel/security 2>/dev/null || \
    log "mount securityfs failed (non-fatal; load node is selinuxfs)"

# --- setup asserts (missing file = setup failure, never a pass) -------------
setup_ok=1
if [ ! -e /sys/fs/selinux/load ]; then
    log "SETUP_FAIL no /sys/fs/selinux/load (selinuxfs mount or CONFIG_SECURITY_SELINUX missing?)"
    setup_ok=0
fi
if [ ! -e /sys/kernel/debug/kmemleak ]; then
    log "SETUP_FAIL no /sys/kernel/debug/kmemleak (debugfs mount or CONFIG_DEBUG_KMEMLEAK missing?)"
    setup_ok=0
fi
if [ ! -x /selinux_trigger ]; then
    log "SETUP_FAIL no executable /selinux_trigger (helper not packed?)"
    setup_ok=0
fi
if [ "$setup_ok" -ne 1 ]; then
    log "setup failed; powering off without done marker"
    poweroff -f
fi

# --- drop boot-noise leaks before triggering (report §3.3) ------------------
if ! echo clear > /sys/kernel/debug/kmemleak 2>/dev/null; then
    log "kmemleak clear failed (continuing; checker counts only predicted-site blocks)"
fi

# --- slabinfo baseline -------------------------------------------------------
# Diagnostics first (step 3 header): if the exact-name grep below
# finds nothing, these lines say whether /proc/slabinfo exists at
# all (ls -l; also captures the error text), what matching
# lines look like case-insensitively (grep -i hashtab), and what
# the file header/first caches look like (head -3). All failures
# are logged and non-fatal (no set -e).
log "SLABINFO-DIAG-BEFORE-BEGIN"
slab_ls=$(ls -l /proc/slabinfo 2>&1 || true)
log "SLABINFO-LS: $slab_ls"
slab_hashtab=$(grep -i hashtab /proc/slabinfo 2>/dev/null || true)
if [ -n "$slab_hashtab" ]; then
    printf '%s\n' "$slab_hashtab" | while IFS= read -r slab_hit; do
        log "SLABINFO-HASHTAB: $slab_hit"
    done
else
    log "SLABINFO-HASHTAB: (no matching lines)"
fi
slab_head=$(head -3 /proc/slabinfo 2>/dev/null || true)
if [ -n "$slab_head" ]; then
    printf '%s\n' "$slab_head" | while IFS= read -r slab_line; do
        log "SLABINFO-HEAD: $slab_line"
    done
else
    log "SLABINFO-HEAD: (unavailable)"
fi
log "SLABINFO-DIAG-BEFORE-END"
slab_before=$(grep '^hashtab_node ' /proc/slabinfo 2>/dev/null || true)
if [ -n "$slab_before" ]; then
    log "SLAB-BEFORE: $slab_before"
else
    log "SLAB-BEFORE: MISSING"
fi

# --- trigger: 100 single-write 65-byte policy loads -------------------------
/selinux_trigger
trigger_rc=$?
log "TRIGGER_RC=$trigger_rc"

# --- kmemleak polling (report §3.3/§4.2; see header step 5) -----------------
# Up to 18 rounds (~90s of sleeps): one synchronous `echo scan`,
# sleep 5, count report lines, break as soon as the count is > 0
# (baseline leaks appear; further scans only re-report). On the
# patched leg the count stays 0, the full budget runs, and the
# dump below then shows the empty report -- that is what lets
# expect-noleak distinguish "scanned, nothing leaked" from the old
# fixed two 2s sleeps, which under TCG could read the report
# before any scan had confirmed a leak (CI run 48759285163:
# KMEMLEAK-REPORT-LINES: 0 on BOTH legs). Each round is logged as
# KMEMLEAK-POLL: try=N lines=M (M may be a non-number if wc itself
# failed; the final KMEMLEAK-REPORT-LINES line below re-counts).
sync 2>/dev/null || true
poll_try=0
kmem_lines=0
while [ "$poll_try" -lt 18 ]; do
    poll_try=$((poll_try + 1))
    if ! echo scan > /sys/kernel/debug/kmemleak 2>/dev/null; then
        log "kmemleak poll scan failed (try=$poll_try)"
    fi
    sleep 5
    kmem_lines=$(wc -l < /sys/kernel/debug/kmemleak 2>/dev/null || printf 'MISSING')
    # busybox wc prints a bare count; strip any leading blanks so
    # the numeric test below works with either wc flavour.
    while :; do
        case "$kmem_lines" in
            ' '*) kmem_lines=${kmem_lines#?} ;;
            *) break ;;
        esac
    done
    log "KMEMLEAK-POLL: try=$poll_try lines=$kmem_lines"
    case "$kmem_lines" in
        ''|*[!0-9]*) ;;
        *) [ "$kmem_lines" -gt 0 ] && break ;;
    esac
done

# --- kmemleak dump ------------------------------------------------------------
kmem_lines=$(wc -l < /sys/kernel/debug/kmemleak 2>/dev/null || echo MISSING)
log "KMEMLEAK-REPORT-LINES: $kmem_lines"
log "KMEMLEAK-FILTERED-BEGIN"
grep -E 'hashtab_init|common_read|str_read|policydb_read|__hashtab_insert|hashtab_insert' \
    /sys/kernel/debug/kmemleak 2>/dev/null | \
    while IFS= read -r hitline; do
        log "KMEMLEAK-HIT-LINE: $hitline"
    done
log "KMEMLEAK-FILTERED-END"
log "KMEMLEAK-BEGIN"
cat /sys/kernel/debug/kmemleak 2>/dev/null || log "kmemleak cat failed"
log "KMEMLEAK-END"

# --- slabinfo after -----------------------------------------------------------
# Same case-insensitive hashtab grep as the baseline, so a cache
# line that appears (or changes name/format) across the trigger is
# visible even when the exact '^hashtab_node ' marker grep misses.
log "SLABINFO-DIAG-AFTER-BEGIN"
slab_hashtab=$(grep -i hashtab /proc/slabinfo 2>/dev/null || true)
if [ -n "$slab_hashtab" ]; then
    printf '%s\n' "$slab_hashtab" | while IFS= read -r slab_hit; do
        log "SLABINFO-HASHTAB: $slab_hit"
    done
else
    log "SLABINFO-HASHTAB: (no matching lines)"
fi
log "SLABINFO-DIAG-AFTER-END"
slab_after=$(grep '^hashtab_node ' /proc/slabinfo 2>/dev/null || true)
if [ -n "$slab_after" ]; then
    log "SLAB-AFTER: $slab_after"
else
    log "SLAB-AFTER: MISSING"
fi

# --- done marker only on a complete trigger ----------------------------------
if [ "$trigger_rc" -eq 0 ]; then
    log "done"
else
    log "trigger incomplete (rc=$trigger_rc); no done marker"
fi
poweroff -f
