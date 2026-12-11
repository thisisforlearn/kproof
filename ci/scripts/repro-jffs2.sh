#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Guest-side driver for the jffs2 INO_STATE_CLEARING BUG
# (extid 40179a6b1f86287d2848; mechanism findings2/jffs2-bug.md,
# patch findings3/fix-jffs2-patch.md, this harness
# findings3/fix-jffs2-harness.md).
#
# Runs as root inside the initramfs (invoked by /init). The static C
# reproducer /jffs2-repro (vendored syzbot ReproC, ci/repro/jffs2-repro.c)
# is fully self contained: it builds a 384 KiB jffs2 image at
# /tmp/jffs2.img, binds it to a loop device, writes "<loop>,65536" to
# /sys/module/block2mtd/parameters/block2mtd (works with the built-in
# CONFIG_MTD_BLOCK2MTD=y: see block2mtd_setup() in the kernel source),
# mounts jffs2 at /tmp/jffs2_mnt, and races 10 dentry readers against
# 10 open_by_handle_at readers (ino 2) plus 2 writers and a GC kicker
# for 20 s. It does NOT sleep forever: on completion it umounts,
# detaches the loop device and returns 0 ("Completed testing run
# cleanly."). This driver therefore runs it under its own session
# (setsid) and group-kills it after RUN_SECS=20 s measured from
# launch -- a few seconds before the reproducer's own 20 s race timer
# (started after setup) plus teardown would let it exit 0 -- so a
# completed iteration normally logs rc=137 (128+SIGKILL). A natural
# rc=0 (reproducer finished first) is also accepted as a completed
# iteration by this driver, but the host checker (expect-jffs2-clean)
# requires >= 2 rc=137 lines; see the harness report for the timing
# argument. Any other rc (e.g. 1 = setup failure inside the repro)
# fails the run.
#
# Between iterations the leftover mount/loop state is torn down
# (umount /tmp/jffs2_mnt, losetup -d the loop devices, remove the
# image/mountpoint): a group-killed reproducer cannot run its own
# cleanup, and the next iteration must start from a clean slate.
# block2mtd devices themselves accumulate (mtd0, mtd1, ...; there is
# no sysfs remove parameter) -- harmless: the reproducer discovers
# the newest MTD by scanning /proc/mtd for its loop device name
# (last match wins).
#
# On the baseline kernel the BUG at fs/jffs2/readinode.c:1365 panics
# the guest mid-iteration (panic=-1/oops=panic on the cmdline): the
# correct termination, no done marker. On the patched kernel every
# iteration is group-killed after its race window and the driver
# prints "JFFS2-REPRO: done" only if all iterations completed.
#
# Budget (defaults): 8 iterations x (20 s run + <=5 s teardown +
# 1 s gap) ~= 208 s < 480 s watchdog below; the host QEMU_TIMEOUT=900
# in the workflow covers TCG wall-clock inflation. `set -u` only
# (busybox ash has no guaranteed pipefail); every failable command is
# guarded and logged. No `exit` in helpers (returns only).
set -u

export PATH=/bin
WATCHDOG_SECS="${JFFS2_WATCHDOG_SECS:-480}"
RUN_SECS="${JFFS2_RUN_SECS:-20}"
ITERATIONS="${JFFS2_ITERATIONS:-8}"
TEARDOWN_TIMEOUT_SECS=5
MARK="JFFS2-REPRO:"
REPRO=/jffs2-repro
MNT=/tmp/jffs2_mnt
IMG=/tmp/jffs2.img

log() { printf '%s %s\n' "$MARK" "$*"; }

fail_flag=0
mark_fail() {
    fail_flag=1
    log "ERROR: $*"
}

# Numeric sanity BEFORE arming the watchdog (a non-numeric value
# would make its `sleep` fail instantly and power off mid-preflight).
case "$WATCHDOG_SECS" in
    ''|*[!0-9]*) mark_fail "WATCHDOG_SECS='$WATCHDOG_SECS' is not a non-negative integer, resetting to 480"; WATCHDOG_SECS=480 ;;
esac
case "$RUN_SECS" in
    ''|*[!0-9]*) mark_fail "RUN_SECS='$RUN_SECS' is not a non-negative integer, resetting to 20"; RUN_SECS=20 ;;
esac
case "$ITERATIONS" in
    ''|*[!0-9]*) mark_fail "ITERATIONS='$ITERATIONS' is not a non-negative integer, resetting to 8"; ITERATIONS=8 ;;
esac

# --- watchdog --------------------------------------------------------------
(
    sleep "$WATCHDOG_SECS"
    log "watchdog fired after ${WATCHDOG_SECS}s"
    poweroff -f
) &
log "watchdog armed (${WATCHDOG_SECS}s)"

# --- pseudo filesystems ----------------------------------------------------
# /init normally mounted these already; failures here are caught loudly
# by the preflight checks below.
mount -t proc proc /proc || log "mount proc failed (already mounted by /init?)"
mount -t sysfs sysfs /sys || log "mount sysfs failed (already mounted by /init?)"
mount -t devtmpfs devtmpfs /dev || log "mount devtmpfs failed (already mounted by /init?)"

# Make any oops fatal: panic -> reboot -> QEMU (-no-reboot) exits. This
# is what ends the baseline run right after the BUG. Subshell form: a
# redirection failure can then never take the main shell down with it.
if ( echo 1 > /proc/sys/kernel/panic_on_oops ) 2>/dev/null; then
    log "panic_on_oops=1 set"
else
    mark_fail "cannot set panic_on_oops=1"
fi

# --- preflight (loud markers; any failure sets the fail flag) --------------
log "preflight starting"
for tool in setsid kill mount umount losetup mkdir rm sync cat grep awk timeout sleep poweroff; do
    if command -v "$tool" >/dev/null 2>&1; then
        log "preflight ok: $tool available"
    else
        mark_fail "preflight: $tool not available (initramfs applet missing)"
    fi
done

if [ -x "$REPRO" ]; then
    log "preflight ok: $REPRO executable"
else
    mark_fail "preflight: $REPRO missing or not executable (make-initramfs packs it via REPRO_BINARY/REPRO_BINARY_DEST=jffs2-repro)"
fi

if [ -e /sys/module/block2mtd/parameters/block2mtd ]; then
    log "preflight ok: /sys/module/block2mtd/parameters/block2mtd present (CONFIG_MTD_BLOCK2MTD=y)"
else
    mark_fail "preflight: block2mtd sysfs parameter missing (CONFIG_MTD_BLOCK2MTD not built-in?)"
fi

if grep -q jffs2 /proc/filesystems 2>/dev/null; then
    log "preflight ok: jffs2 listed in /proc/filesystems"
else
    mark_fail "preflight: jffs2 not listed in /proc/filesystems"
fi

mkdir -p /tmp || true
# Subshell form: `:` is a POSIX special builtin; a redirection failure
# on it in the main shell would terminate ash. Inside "( ... )" only
# the subshell dies.
if [ -d /tmp ] && ( : > /tmp/.jffs2-repro-probe ) 2>/dev/null; then
    rm -f /tmp/.jffs2-repro-probe
    log "preflight ok: /tmp writable"
else
    mark_fail "preflight: /tmp not writable"
fi

# Budget arithmetic (defaults: 8 * (20 + 5) = 200 s < 480 s watchdog).
if [ "$fail_flag" -eq 0 ]; then
    budget_secs=$((ITERATIONS * (RUN_SECS + TEARDOWN_TIMEOUT_SECS)))
    log "budget: iterations*(run+teardown)=${budget_secs}s < watchdog ${WATCHDOG_SECS}s"
    if [ "$budget_secs" -ge "$WATCHDOG_SECS" ]; then
        mark_fail "budget ${budget_secs}s does not fit under watchdog ${WATCHDOG_SECS}s"
    fi
fi
log "preflight done fail_flag=$fail_flag"

# --- session kill ------------------------------------------------------------
# kill_session <pid> : SIGKILL the child's whole process
# group/session. The child was started via setsid, so it is its own
# session leader and process-group id == pid; the "-pid" target
# takes down the reproducer main thread and all its reader/writer
# threads (same group) atomically. SIGKILL directly (no TERM grace):
# a TERM death would report rc=143, while the harness contract logs
# rc=137 (128+SIGKILL) for a completed iteration. Falls back to
# signalling the pid alone if the group signal fails. (Setsid/session
# discipline in the style of repro-f2fs.sh's preflight; note the
# current repro-f2fs.sh v5 carries no kill_session helper of its own
# -- it never group-kills a child -- so this helper is written for
# this reproducer, whose main thread would otherwise linger in
# pthread_joins past the race window.)
# Returns the child's wait status (137 when SIGKILLed, or its
# natural exit code if it already exited).
kill_session() {
    _pid=""
    _rc=0
    _pid="$1"
    if kill -0 "$_pid" 2>/dev/null; then
        kill -KILL -"$_pid" 2>/dev/null || kill -KILL "$_pid" 2>/dev/null || true
    fi
    wait "$_pid"
    _rc=$?
    return "$_rc"
}

# --- leftover teardown -------------------------------------------------------
# cleanup_leftovers : undo whatever a (possibly killed) reproducer left
# behind so the next iteration starts clean. Every step is best-effort
# and logged; a mount still present afterwards sets the fail flag
# (the next iteration would collide on the mountpoint). Bounded by
# TEARDOWN_TIMEOUT_SECS for the umount. Returns 0 iff /tmp/jffs2_mnt
# is not left mounted.
cleanup_leftovers() {
    _left=""
    _n=""
    # Umount the reproducer's mountpoint if still mounted.
    _left=$(awk -v mp="$MNT" '$2 == mp { print $2 }' /proc/mounts 2>/dev/null) || true
    if [ -n "$_left" ]; then
        log "cleanup: umount $MNT (timeout ${TEARDOWN_TIMEOUT_SECS}s)"
        timeout "$TEARDOWN_TIMEOUT_SECS" umount "$MNT"
        _rc=$?
        log "cleanup: umount $MNT rc=$_rc"
        _left=$(awk -v mp="$MNT" '$2 == mp { print $2 }' /proc/mounts 2>/dev/null) || true
        if [ -n "$_left" ]; then
            log "cleanup: umount $MNT retrying once after sync"
            sync || true
            timeout "$TEARDOWN_TIMEOUT_SECS" umount "$MNT"
            log "cleanup: umount $MNT retry rc=$?"
            _left=$(awk -v mp="$MNT" '$2 == mp { print $2 }' /proc/mounts 2>/dev/null) || true
        fi
    fi
    # Detach any loop devices the reproducer bound (errors expected
    # for unbound devices; logged only).
    for _n in 0 1 2 3 4 5 6 7; do
        losetup -d "/dev/loop$_n" 2>/dev/null || true
    done
    rm -rf "$MNT" 2>/dev/null || true
    rm -f "$IMG" 2>/dev/null || true
    _left=$(awk -v mp="$MNT" '$2 == mp { print $2 }' /proc/mounts 2>/dev/null) || true
    if [ -n "$_left" ]; then
        return 1
    fi
    return 0
}

# --- one iteration -----------------------------------------------------------
# Sets the global iter_repro_rc to the reproducer's own exit status
# (137 group-killed, 0 natural completion, other = setup failure);
# the caller logs it verbatim as "iteration N finished rc=<iter_repro_rc>".
iter_repro_rc=1
run_iteration() {
    _i=""
    _pid=""
    _rc=0
    _i="$1"
    iter_repro_rc=1

    log "iteration $_i: cleanup before run"
    if cleanup_leftovers; then
        log "iteration $_i: cleanup before run ok"
    else
        mark_fail "iteration $_i: leftover mount at $MNT before run"
    fi

    log "iteration $_i: starting $REPRO under setsid (run_secs=$RUN_SECS)"
    setsid "$REPRO" &
    _pid=$!
    log "iteration $_i: repro pid=$_pid"
    sleep "$RUN_SECS"
    if kill -0 "$_pid" 2>/dev/null; then
        log "iteration $_i: repro still running after ${RUN_SECS}s, group-killing session $_pid"
        kill_session "$_pid"
        _rc=$?
    else
        wait "$_pid"
        _rc=$?
        log "iteration $_i: repro exited on its own before kill rc=$_rc"
    fi
    iter_repro_rc="$_rc"
    log "iteration $_i: repro finished rc=$_rc"

    log "iteration $_i: cleanup after run"
    if cleanup_leftovers; then
        log "iteration $_i: cleanup after run ok"
    else
        mark_fail "iteration $_i: leftover mount at $MNT after run"
    fi

    # Completed = group-killed after the full race window (137), or
    # exited 0 naturally. Anything else is a setup failure inside
    # the reproducer (e.g. mount/loop/block2mtd parameter error).
    # NOTE: check iter_repro_rc, not _rc -- cleanup_leftovers reuses
    # the global _rc for its own umount status.
    if [ "$iter_repro_rc" -eq 137 ] || [ "$iter_repro_rc" -eq 0 ]; then
        return 0
    fi
    mark_fail "iteration $_i: repro rc=$iter_repro_rc (expected 137 group-kill or 0 natural completion)"
    return 1
}

log "starting iterations=$ITERATIONS run_secs=$RUN_SECS watchdog=${WATCHDOG_SECS}s"
if [ "$fail_flag" -ne 0 ]; then
    log "preflight failed; skipping iterations"
else
    i=0
    while [ "$i" -lt "$ITERATIONS" ]; do
        _fail_before="$fail_flag"
        log "iteration $i starting"
        run_iteration "$i"
        _iter_fn_rc=$?
        # The iteration marker carries the reproducer's own rc
        # verbatim (137 = group-killed after the race window,
        # expected on the patched leg; 0 = natural completion).
        # The checker (expect-jffs2-clean) counts the rc=137 lines;
        # a cleanup/setup failure instead withholds the done marker
        # via fail_flag (and stops the loop below).
        log "iteration $i finished rc=$iter_repro_rc"
        if [ "$_iter_fn_rc" -ne 0 ]; then
            log "iteration $i failed; stopping"
            break
        fi
        i=$((i + 1))
        sleep 1
    done
fi

if [ "$fail_flag" -eq 0 ]; then
    log "done"
else
    log "failed fail_flag=$fail_flag"
fi
poweroff -f
