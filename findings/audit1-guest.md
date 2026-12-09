# AUDIT 2 — guest reproducer + log checker (kproof, 2026-12-09)

Scope: `ci/scripts/repro-f2fs.sh`, `ci/scripts/check-log.sh`, skim of
`ci/repro/f2fs-repro.c`, `ci/scripts/run-qemu.sh` / `make-initramfs.sh` /
`build-kernel.sh` as context, kernel tree at `D:\bugs-in-linux\linux`
(read-only). Static analysis only; nothing run, built, or modified.

Verified kernel facts used below:

- BUG() print format on x86 in this tree: `lib/bug.c:259-260`
  `pr_crit("kernel BUG at %s:%u!\n", file, line)` — so the real line is
  e.g. `kernel BUG at fs/f2fs/inode.c:988!`. `BUG_RE` at
  `check-log.sh:34` (`kernel BUG at fs/f2fs/inode\.c:`) matches that.
- The target BUG is `fs/f2fs/inode.c:988`
  (`f2fs_bug_on(sbi, is_inode_flag_set(inode, FI_DIRTY_INODE))` in
  `f2fs_post_evict_inode`), reached via `fs/f2fs/inode.c:1049`.
  With `CONFIG_F2FS_CHECK_FS=y`, `f2fs_bug_on` is `BUG_ON`
  (`fs/f2fs/f2fs.h:33-34`); otherwise it is `WARN_ON`
  (`fs/f2fs/f2fs.h:36-40`). `build-kernel.sh:51-57` forces `=y`.
- There is a *second* BUG_ON in the same file/function family:
  `fs/f2fs/inode.c:877` (`f2fs_bug_on(sbi, get_dirty_pages(inode))` in
  `f2fs_pre_evict_inode`, called from `f2fs_evict_inode` at
  `inode.c:1044`). Same file, same caller chain, wrong bug.
- The pre-existing baseline warn in the delete path is
  `f2fs_evict_inode: inode is dirty, ino:%llu` (`inode.c:958-961`,
  colon, decimal) and `f2fs_evict_inode: inconsistent node id, ino:%llu`
  (`inode.c:927-930`). The submitted patch's warn is
  `"%s: inode is dirty, ino=%llx"` with `__func__`
  (`patches/f2fs-evict-fix.patch:41-42` →
  `f2fs_post_evict_inode: inode is dirty, ino=<hex>`).
  `f2fs_warn` is unratelimited (`fs/f2fs/f2fs.h:2130-2131`).
- Loop devices: `CONFIG_BLK_DEV_LOOP_MIN_COUNT` defaults to 8
  (`drivers/block/Kconfig:179-182`); `drivers/block/loop.c:1713`
  defaults `max_loop` to it and `loop.c:2208-2210` pre-creates
  indices `0..max_loop-1` at init. So `/dev/loop0..5` exist *iff*
  devtmpfs is actually mounted and nothing lowered the count.
- `oops=panic` early param sets `panic_on_oops = 1`
  (`kernel/panic.c:1234-1242`), i.e. `run-qemu.sh:39` already provides
  the panic-on-oops behaviour `repro-f2fs.sh:42` re-sets.
- Hung-task detector default is 120 s, print-only
  (`lib/Kconfig.debug:1261-1264`; `panic_on_hung_task` is not set by
  any cmdline in `run-qemu.sh:39`).

## BLOCKER

### B1. `expect-crash` (and the `expect-clean` BUG gate) accepts the *wrong* BUG — independent greps, no co-location

`check-log.sh:34-41`:

```sh
BUG_RE='kernel BUG at fs/f2fs/inode\.c:'
FUNC_RE='f2fs_(post_)?evict_inode'
...
if grep -qE "$BUG_RE" "$LOG" && grep -qE "$FUNC_RE" "$LOG"; then has_bug=true; fi
```

The two patterns are searched independently over the whole log.

False-pass scenario (baseline PASS on wrong bug): the kernel BUGs at
`fs/f2fs/inode.c:877` (`f2fs_pre_evict_inode`: dirty pages remained) —
a different assertion in a different helper — while `FUNC_RE` is
satisfied by *any* earlier occurrence of the string
`f2fs_evict_inode`, e.g. the baseline warns at `inode.c:929` /
`inode.c:960` (`f2fs_evict_inode: ...`), or a stack frame
`f2fs_evict_inode+0x...` from the 877 call chain itself
(`inode.c:1044`). Result: `PASS: reproduced the f2fs_evict_inode
kernel BUG` for a crash that is not the `inode.c:988`
`FI_DIRTY_INODE` assertion the whole exercise claims to prove.
`BUG_RE` deliberately omits the line number (`check-log.sh:30-33`
comment), so nothing distinguishes 877 from 988.

False-pass scenario (patched PASS despite BUG): converse — if the
patched kernel BUGs in `inode.c` but the stack tail containing
`f2fs_evict_inode` is lost to the `panic=-1` + `-no-reboot` exit
(`run-qemu.sh:39,42`) and no earlier warn printed the string, then
`has_bug` stays `false`, the `expect-clean` BUG gate at
`check-log.sh:49` is bypassed, and only the `Kernel panic` grep
stands in the way. One dropped 1-line stack tail converts a real
patched-kernel BUG into a PASS (provided warn+done already fired).

Demanded fix: replace the two independent greps with co-located
matching: find a `kernel BUG at fs/f2fs/inode.c:<n>!` line and require,
within the following ~30 lines, a *stack frame*
`f2fs_post_evict_inode\+0x|f2fs_evict_inode\+0x` (exclude warn-text
lines `f2fs_evict_inode:`), and explicitly reject
`kernel BUG at fs/f2fs/inode.c:877!`. Keep the no-hardcoded-988
drift tolerance, but anchor on the post-evict frame, not on any
occurrence of the substring anywhere in a multi-thousand-line log.

### B2. `timeout -s KILL` kills only the parent; 6 orphan workers survive into every later iteration and fight over `/dev/loop0..5`

`repro-f2fs.sh:53-55` runs `timeout -s KILL "$RUN_SECS" /f2fs-repro`.
BusyBox `timeout` SIGKILLs only its direct child PID (it creates no
new process group and kills no group). The fallback at
`repro-f2fs.sh:58-62` does `kill -9 "$rp"` — same single PID.

But `f2fs-repro.c:2252-2258` `main()` forks 6 workers (`procid`
0..5) and then `sleep(1000000)`s forever; killing `main` orphans all
six. The workers never get `PR_SET_PDEATHSIG` and never `setpgrp`:
that happens only in `setup_test()` (`f2fs-repro.c:763-770`), called
by the *grandchild* (per-cycle executor, `f2fs-repro.c:840-845`),
not by the `procid` workers (`f2fs-repro.c:2253-2256`). Each worker
then loops forever (`f2fs-repro.c:828-860`, `for (;;)` at :831),
mounting the embedded image on `/dev/loop<procid>`
(`f2fs-repro.c:573`), executing 3 calls, and `remove_dir()`-ing
(:858) on a ~5 s cycle cap (:853-856).

Concrete collisions on iterations 2 and 3:

- Loop-device slot collision: iteration *N+1* forks workers with the
  same `procid` 0..5, hence the same `/dev/loop<procid>`. If an
  orphan still has its image mounted/bound there,
  `setup_loop_device()` (`f2fs-repro.c:517-532`) gets `EBUSY` on
  `LOOP_SET_FD`, tries `LOOP_CLR_FD` (silently fails while mounted,
  :527), retries `LOOP_SET_FD` once, fails again, returns -1
  (:529-532); `syz_mount_image` returns -1 (:574-575) and the cycle
  silently does nothing. If the orphan is between cycles, the new
  worker can steal the slot and the orphan's next mount fails
  instead. Which of the now-12 workers actually mount in a given
  30 s window is a race. `reset_loop()` (`f2fs-repro.c:752-761,836`)
  issues `LOOP_CLR_FD` on the shared slot with the result ignored.
- CPU/memory contention: 12 looping workers × grandchildren on
  2 vCPUs at 512M RAM (`run-qemu.sh:14-15,34-35`); `setup_test`
  sets `oom_score_adj=1000` on grandchildren (`f2fs-repro.c:767`),
  making them preferred OOM victims under this pressure.
- Benefit side-effect that corrupts attribution: orphans keep
  cycling during later iterations and even after `F2FS-REPRO: done`
  is printed (`repro-f2fs.sh:76`) until `poweroff -f` (:77) actually
  stops the kernel — so a warn/BUG attributed to "iteration 2" may
  come from iteration 0's orphans, and an `expect-clean` warn may
  fire during shutdown umounts, after the nominal test ended.

So "3 iterations" is fiction: it is 1 bounded run plus unbounded
orphan churn with halved effective mount probability per slot.

Demanded fix: kill the whole tree between iterations and *prove*
it is dead before starting the next. Exact minimum: launch the
repro in its own session (`setsid`, see M7 — applet currently
missing), kill `-KILL -<pgid>`, `wait`, then assert no
`/f2fs-repro` remains (e.g. scan `/proc/*/cmdline`) and assert each
`/dev/loop0..5` accepts `LOOP_CLR_FD`/is free before the next
iteration; fail the guest run (distinct marker) if cleanup fails.
Alternatively fix `main()`/`loop()` in the vendored repro to
`prctl(PR_SET_PDEATHSIG)` in each `procid` worker — but the guest
must not rely on the vendored binary behaving; do the group kill in
the driver.

### B3. `F2FS-REPRO: done` is unconditional; per-iteration `rc` is logged and thrown away

`repro-f2fs.sh:65-77`: every iteration logs `rc` (:69-71) and then
ignores it; after the loop it unconditionally prints `done` (:76)
and powers off. `check-log.sh:54` treats that string as "guest
reproducer completed".

False-pass contributions: `done` is printed even if all three runs
returned instantly with usage errors (see M5), even if every mount
failed (worker exits, `setup_loop_device` -1, `mkdtemp` failure —
all silent, see M6), and even if `rc` was 1/126/127 rather than the
expected 137 (parent SIGKILLed by timeout; the parent *never*
returns 0 by construction since `sleep(1000000)` at
`f2fs-repro.c:2258` precedes `return 0`). `done` therefore proves
only "the shell loop iterated 3 times and was not panicked/power-
offed first". The sole semantic gate left is `WARN_RE`
(`check-log.sh:53`), and B1/M2 show that gate is itself fragile.
`expect-clean` also never checks for `iteration 2 finished`
markers, so a driver that ran 3 instant-fail iterations and a
driver that ran 3 full 30 s iterations are indistinguishable to the
checker except via the warn.

Demanded fix: in `repro-f2fs.sh`, after each `run_once`, treat
unexpected `rc` as failure: expected is exactly 137 (128+SIGKILL
from the timeout) — log a distinct `F2FS-REPRO: ERROR iteration $i
rc=$rc` and skip `done` (or still print `done` only on 3×137). In
`check-log.sh`, require the `iteration 2 finished rc=137` marker in
addition to `done`, and require warn *after* `iteration 0 starting`
ordering if attribution matters.

## MAJOR

### M1. `expect-crash` needs no panic, no ordering, no absence of `done`

`check-log.sh:44-47` passes on `has_bug` alone. A baseline log in
which the BUG line prints but the kernel does not panic (e.g. if
`oops=panic` is dropped from the cmdline and the
`panic_on_oops` write at `repro-f2fs.sh:42` fails because the
`/proc` mount at :36 failed silently — both currently redundant,
see verified facts) and the guest runs to `done` + clean poweroff
still PASSes as "reproduced". Likewise a BUG string emitted before
`iteration 0 starting` (boot-time f2fs activity — none expected,
but the checker cannot tell) counts. Demanded fix: `expect-crash`
must also require `Kernel panic` (the documented end state,
`ci/README.md:72-74`) and require the BUG line to appear after the
first `F2FS-REPRO: iteration 0 starting` marker.

### M2. `WARN_RE` is coupled to one patch's punctuation, not to the eviction path

`check-log.sh:36,53`: `WARN_RE='inode is dirty, ino='` matches only
the current patch's `ino=%llx` format
(`patches/f2fs-evict-fix.patch:42`). The neighbouring baseline warn
uses `ino:%llu` (`inode.c:960`).

False-fail scenario: the fix is revised to match neighbouring style
(`"f2fs_evict_inode: inode is dirty, ino:%llu"`, as in
`findings/f2fs-evict.md:181`'s proposed patch) or to `%llu`
decimal — kernel fixed, warn fires, grep misses `ino=`, job FAILs
forever with "fix warning never fired". False-pass fragility in the
other direction: the regex discards the function prefix, so any
future/other `inode is dirty, ino=` text (a different call site,
a `dmesg` echo) satisfies it without proving
`f2fs_post_evict_inode` ran.

Demanded fix: match the path, not the punctuation:
`f2fs_post_evict_inode: inode is dirty, ino[=:]` (accepts both
separators, requires the post-evict function that only the patched
code path prints via `__func__`; the delete-path warn prints
`f2fs_evict_inode:` at `inode.c:960` and must not match).

### M3. Warn may legitimately never fire on a correct patched kernel (delete-path race + timing window)

Two independent sinks:

1. If eviction takes the delete path first, `f2fs_delete_inode`
   already handles dirty state: on error it warns (colon form,
   `inode.c:958-961`) and calls `f2fs_inode_synced(inode)` (:962),
   clearing `FI_DIRTY_INODE` — so `f2fs_post_evict_inode` (:988,
   patched :41-44) then sees a clean inode and prints nothing. The
   patched kernel behaved correctly; `expect-clean` FAILs on
   missing warn. Which path a given eviction takes depends on
   `i_nlink`/error state (`inode.c:1046-1047`) — i.e. on fuzzed-image
   details and race timing, not on the fix.
2. The window is 3×30 s of *nominal* runs (B2 makes later windows
   unreliable), and final `poweroff -f` (`repro-f2fs.sh:77`) is
   BusyBox force-poweroff: it invokes `reboot(RB_POWER_OFF)`
   directly without sync/umount, so an eviction that would only
   happen at clean umount/shutdown may be pre-empted by the
   poweroff the driver itself issues the moment the loop ends.
   `execute_call`'s own cycle does umount via `remove_dir`
   (`f2fs-repro.c:858`, :636-637), but any inode that survives to
   shutdown is evicted, if at all, during `device_shutdown` —
   after `done`, racily.

Demanded fix: before declaring the warn a hard gate, log evidence
of eviction attempts per iteration (e.g. count of
`executing program` lines from `execute_one`, `f2fs-repro.c:796`,
per iteration in the guest driver output the checker can count),
lengthen `RUN_SECS` or loop until first warn with a bounded retry
budget, and perform an explicit sync/umount of leaked mounts
before poweroff instead of relying on `poweroff -f`. At minimum,
document/flake-rate this: a single green patched run proves
nothing about M3.1 rarity.

### M4. Stale serial log can satisfy the checker; QEMU failure is swallowed

`check-log.sh:27-28` only requires the log exists and is non-empty.
The workflow runs `bash ci/scripts/run-qemu.sh || true`
(`.github/workflows/kproof-verify.yml:105`), discarding rc
including host-timeout 124 (`run-qemu.sh:55-67`). Locally
(`ci/README.md:53-55`) the same `serial.log` path is reused;
`run-qemu.sh` truncates it only at the QEMU invocation (:56),
*after* prechecks (:28-31) that can exit before truncation. If a
re-run's QEMU never starts (binary missing, bad image path) but a
previous patched run's log sits at `$SERIAL_LOG`, the freshly
invoked `expect-clean` PASSes on a log from a different kernel
boot. The hosted workflow's fresh runner masks this; the documented
local flow does not. The `|| true` also means a QEMU that hung
until host-kill *after* `done`+warn but before poweroff completes
PASSes — a hung shutdown is indistinguishable from success.

Demanded fix: `run-qemu.sh` must `rm -f "$SERIAL_LOG"` before all
prechecks (fail closed on empty), and the workflow/checker must
capture and surface the QEMU rc (124 must be a FAIL unless the log
already contains a complete PASS signature *and* the hang is
explicitly accepted policy). `check-log.sh` should require a boot
banner (`Linux version <release>`) matching the expected kernel
release string.

### M5. Timeout probe tests a different command than the one used; busybox `-s KILL`+fractional support unverified

`repro-f2fs.sh:53-55`:

```sh
if timeout 0.1 true 2>/dev/null; then
    timeout -s KILL "$RUN_SECS" /f2fs-repro
```

The probe validates `timeout <frac> true`, not
`timeout -s KILL <n> <prog>`. If the guest BusyBox build lacks the
`-s` option (or fractional-second parsing), the probed form
succeeds and the real form dies with usage error rc≈1 instantly,
every iteration; combined with B3, `done` prints in ~3 s with zero
repro execution — deterministic false FAIL (no warn, and no BUG in
baseline) with a log that looks like a completed run. Conversely,
under load (12 spinning orphan workers, B2), even a correct
`timeout 0.1 true` can exceed 100 ms to fork/exec and return 124,
flipping that iteration to the fallback path nondeterministically;
the probe is re-run per iteration (:53 inside `run_once`), so path
selection can change mid-test.

Demanded fix: probe the exact production form once, before the
loop: `timeout -s KILL 0.1 true` and require its rc to be 0;
cache the result; if it fails, use the fallback for all iterations
and log which backend was chosen. Log the chosen backend in a
`F2FS-REPRO:` marker.

### M6. Loop-node / devtmpfs / mount failures are silent and indistinguishable from "bug not triggered"

`repro-f2fs.sh:36-38` mounts proc/sys/devtmpfs each with
`2>/dev/null || true`. If devtmpfs mounting fails (already-mounted
stacking, missing `CONFIG_DEVTMPFS` despite `build-kernel.sh:59`,
`/dev` not empty), `/dev/loop0..5` may not exist. Today
`BLK_DEV_LOOP_MIN_COUNT=8` (verified above) covers 0..5 *when the
nodes are published*, but nothing in the guest asserts
`[ -e /dev/loop5 ]`, creates nodes (`mknod … c 7 $i`, applet exists
in `make-initramfs.sh:51`), or falls back to `/dev/loop-control`.
On the repro side, `open(loopname, O_RDWR)` failure is swallowed
(`f2fs-repro.c:517-521` → `return -1` at :574-575) and the cycle
continues (`chmod`/`remount` calls on a non-mounted cwd). Net
effect of any such failure: 90 s of churn, `done` printed, then
`expect-clean`/`expect-crash` FAIL for "warn/BUG never fired" with
nothing in the log distinguishing *mount never worked* from
*eviction never happened*.

Demanded fix: after mounting devtmpfs, assert `/dev/loop0` …
`/dev/loop5` exist (and `/proc/sys/kernel/panic_on_oops` is
writable); `mknod` any missing loop nodes (major 7) and retry
mount once; on failure print `F2FS-REPRO: ERROR …` and power off
without `done`. The checker should treat that marker as harness
failure, not kernel failure.

### M7. Initramfs lacks the applets any correct cleanup needs

`make-initramfs.sh:50-54` symlinks a fixed applet list: it includes
`timeout`, `kill`, `sleep`, `poweroff`, `mknod` — but **no**
`setsid`, `ps`, `pgrep`/`pkill`. Even a fixed driver (B2) cannot
create a new session for the repro or verify no survivors remain,
using only what is packed. (BusyBox `kill` builtin can signal a
negative pgid, but nothing can create the pgid or enumerate
survivors.)

Demanded fix: add `setsid` and `ps` (or implement survivor scan via
`/proc/*/cmdline` with `cat`/`grep`, both already packed) to the
applet list in `make-initramfs.sh:50-54`, and use them per B2.

### M8. Temp-dir/cwd assumptions are implicit and leak mounts+dirs on the rootfs

`use_temporary_dir()` (`f2fs-repro.c:61-71`) does
`mkdtemp("./syzkaller.XXXXXX")` relative to the inherited cwd —
the guest driver never `cd`s anywhere, so this is `/` on the
initramfs ramfs (writable today, `ci/README.md:64-65` assumption
2), and each `loop()` cycle adds `./<iter>` subdirs
(`f2fs-repro.c:832-835`) cleaned only by `remove_dir` (:858) if the
worker survives. Killed/timed-out cycles (B2 orphans excepted —
orphans keep cleaning their own dirs) leak `syzkaller.*` trees and
their mounts under `/`; 512M RAM backs the ramfs. If the rootfs
were ever read-only or `/` full, `mkdtemp` fails → `exit(1)`
(:65-66) silently kills that worker. `/tmp` is created by
`make-initramfs.sh:45-46` but never used or mounted as tmpfs by
anyone.

Demanded fix: guest driver explicitly `mkdir -p /tmp` (already in
image), mount tmpfs there (`CONFIG_TMPFS=y` is forced,
`build-kernel.sh:58`), `cd /tmp` before launching the repro, and
after each iteration's group-kill, unmount/remove leftover
`syzkaller.*` trees. Assert writability with a probe `mktemp`
equivalent before iteration 0.

## MINOR

### m1. Fallback killer subshell is leaked; PID-reuse kill is theoretical but the leak is real

`repro-f2fs.sh:60-62`: `( sleep "$RUN_SECS"; kill -9 "$rp" ) &` —
the subshell PID is never stored, `wait`ed, or killed. If the repro
exits early, the killer sleeps on and later `kill -9`s the stale
numeric PID. Practical PID reuse within 30 s requires wrap-around
at `pid_max` (default 4M) — implausible in this guest — so rate
this Minor, but the leaked subshell/zombie per early-exit iteration
and the inability to cancel it are real. Fix: `kp=$!; wait "$rp";
kill "$kp" 2>/dev/null; wait "$kp" 2>/dev/null`.

### m2. Timeout arithmetic is sound nominally, unbounded in D-state

Nominal: 3×30 s + 2×1 s sleeps + probes ≈ 92 s
(`repro-f2fs.sh:20-22,67-74`) ≪ watchdog 240 s (:20, armed :28-33)
≪ host `QEMU_TIMEOUT=600` (`run-qemu.sh:23,55`). Hung-task prints
at 120 s and does not panic (verified), so it neither rescues nor
breaks bounds. Holes: (a) fallback `wait "$rp"` (:61) blocks
forever if the repro parent is in uninterruptible D-state under a
hung f2fs lock — SIGKILL cannot complete it; the watchdog's
`poweroff -f` (:31) then runs the same `kernel_power_off` path
that may hang on the same lock, repeated identically, so the real
bound degenerates to the host `timeout --kill-after=20 600`
(`run-qemu.sh:55`) — acceptable only because M4 swallows that rc.
(b) `F2FS_WATCHDOG_SECS`/`F2FS_RUN_SECS`/`F2FS_ITERATIONS` env
overrides (:20-22) are unchecked: `WATCHDOG_SECS=0` powers off
instantly (false FAIL), huge `RUN_SECS`×`ITERATIONS` pushes past
both bounds (host-kill path above). Nothing sets them in the
workflow, but unknown kernel-cmdline params leak into PID 1's
environment, so this is reachable by hand. Fix: validate numeric
ranges in the driver (e.g. watchdog ≥ iterations×run+30), and in
the fallback, if `wait` still blocks at watchdog, escalate to
`echo b > /proc/sysrq-trigger` equivalent or accept host bound
explicitly in the checker.

### m3. `panic_on_oops=1` + `oops=panic` + `panic=-1` make *any* oops fatal, including unrelated ones

Triple redundancy (`repro-f2fs.sh:42`, `run-qemu.sh:39`) is good
for baseline termination but means any stray oops in an unrelated
subsystem during a patched run → panic → `expect-clean` FAIL, and
during baseline boot (before the repro even mounts) → VM exit with
no BUG signature → baseline FAIL. Neither failure implicates f2fs.
Fix: keep as-is for determinism, but the checker should
distinguish "panic before iteration 0" (harness/config failure)
from "panic after repro start" in its FAIL message; optionally
drop the guest-side echo (:42, redundant given cmdline) to remove
one silent-failure mode (`|| true` hides a failed write).

### m4. Serial-drain race at panic exit can truncate the stack tail

`panic=-1` reboots instantly and QEMU `-no-reboot` exits on the
reset (`run-qemu.sh:39,42`). The `kernel BUG at …!` line itself is
printed via polled console output (`lib/bug.c:260`) so it reaches
QEMU; the following stack frames traverse the emulated UART FIFO
and host chardev — a reset landing mid-drain loses the tail. This
feeds B1's false-negative direction. No log rotation exists
(single `> "$SERIAL_LOG"` redirect, `run-qemu.sh:56`), so
truncation risk is only this exit race plus host-kill at 600 s.
Fix: co-location window (B1) must not depend on frames beyond the
BUG line alone — also accept the frame in the `RIP:` line and the
preceding `Call Trace` header if present; consider `panic=5`
(5 s to drain) instead of `panic=-1` in `run-qemu.sh:39` if
truncation is ever observed.

### m5. `build-kernel.sh` accepts `=m` for built-ins the guest never loads

`build-kernel.sh:71-78` asserts `^CONFIG_…=[ym]$`. `=m` passes,
but `repro-f2fs.sh` never `modprobe`s/`insmod`s anything (applets
exist, unused), and modules packed by `make-initramfs.sh:84-86`
would sit idle — an `=m` F2FS/LOOP would silently produce
"mount/loop unavailable" false FAILs (M6). Today `scripts/config
-e` (:51-57) sets `=y`, so this is latent. Fix: assert `=y`
exactly for `F2FS_FS`, `F2FS_CHECK_FS`, `F2FS_FAULT_INJECTION`,
`OVERLAY_FS`, `BLK_DEV_LOOP`. (Note: this vendored repro contains
no overlay mount — `execute_call` is f2fs-mount/chmod/remount-RO,
`f2fs-repro.c:2208-2234` — so `OVERLAY_FS` is currently decorative
contrary to `ci/README.md:26`.)

### m6. `set -u` is safe as written; noted so nobody "fixes" it blind

`repro-f2fs.sh:17,20-22`: all env reads use `:-` defaults, `i`/`rp`
are assigned before use, `log()`'s `"$*"` (:25) is safe even with
zero args in ash. No `set -e` hazards: every fallible command is
guarded or in condition context. The one sharp edge is future
edits adding `log` with no args under a stricter shell — none
today. No fix demanded; do not add `set -e` (the `wait` non-zero
status at :61-62 and timeout 137 at :54 would kill PID 1's child
shell script mid-loop, losing `done`).

## What is actually verified OK (no credit for luck)

- `BUG_RE` substring matches the real `lib/bug.c:260` format;
  line-number omission is a deliberate drift trade (priced in B1).
- `/dev/loop0..5` coverage: default `MIN_COUNT=8` pre-creates them
  (`drivers/block/Kconfig:182`, `loop.c:2208-2210`) — today's
  kernel, provided devtmpfs publishes them (M6).
- Panic termination is triply redundant (cmdline `oops=panic` →
  `kernel/panic.c:1238-1239`; cmdline `panic=-1`; guest echo),
  so baseline end-state does not hinge on the silent `|| true`
  mount/echo at `repro-f2fs.sh:36-42`.
- Nominal timeout budget 92 s < 240 s < 600 s has real margin
  (m2 covers the D-state/env holes).
- `f2fs_warn` is not ratelimited, so WARN_RE has no rate-limit
  false-negative (`fs/f2fs/f2fs.h:2130-2131`).

## Verdict: FIX-FIRST

B1 admits a wrong-bug PASS today, B2 invalidates iterations 2–3
(repro attribution, loop-slot races, orphan churn past `done`),
and B3/M2/M5 mean the remaining gates are punctuation-coupled and
backend-unverified. None of these require redesign — co-located
BUG matching, process-group kill + survivor assertion, rc-gated
`done`, path-based warn regex, exact-form timeout probe, loop-node
assertion, and two initramfs applets — but until B1–B3 land, a
green run proves less than the README claims and a red run may
indict a correct kernel. Re-audit after fixes; do not ship as-is.
