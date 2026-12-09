# FIX 3B — armed repro v2 corrections: footer-only mask + guest producer + checker v3 (kproof, 2026-12-09)

Inputs read fully first: `findings/audit2-guest.md` (B1–B3, M1–M7),
`findings/fix-guest.md`, `findings/fix-repro-opts.md`. Kernel tree
(`D:\bugs-in-linux\linux`) read-only; the patch file was only grepped
read-only to confirm the v4 warn rendering the checker now anchors to.

Edited (only): `ci/repro/f2fs-repro.c` (fault-opts append block only),
`ci/scripts/repro-f2fs.sh`, `ci/scripts/check-log.sh`, plus this file.
Scratch/test harness under `artifacts/fix3-guest-tests/` only. No
kernel/other repo files touched, nothing committed/pushed/built, no
QEMU run (forbidden here — stated again under Validation limits).

## Diagnosis-to-fix mapping (per audit item)

| Audit item | Fix applied | Where |
|---|---|---|
| **B1** armed repro dirties only root inode; every eviction preceded by a healing sync (remount-RO, teardown `sync`, umount sync); prune route absent | (a) Guest-side producer: while repro workers cycle, `dirty_producer_loop` scans `/proc/mounts` every ~2 s for f2fs mounts, creates a uniquely-named file (`printf x > "$mp/.kproof_dirty_$$_$n"`), `chmod 600`, drops refs on close, then **immediately** `echo 3 > /proc/sys/vm/drop_caches` before any sync — dirties a NON-ROOT inode and prunes it before healing. Each action logged with mountpoint. Teardown reordered prune-first (below). | `repro-f2fs.sh:292-313` (producer), `:320+` (`run_once` start/stop), `:163-203` (teardown) |
| **B2** checker required `f2fs_post_evict_inode+0x`; real inlined crash prints `RIP: ... f2fs_post_evict_inode ... [inline]` and never that string | `POST_EVICT_RE='(f2fs_post_evict_inode\+0x\|f2fs_post_evict_inode .*\[inline\]\|RIP:.*f2fs_post_evict_inode)'`, still required within 30 lines after the BUG line. Explicit `:877!` rejection kept: a window anchored on an `inode.c:877!` line is never eligible (synthetic case 3 puts a post frame in a 877 window and still FAILs). | `check-log.sh:52`, loop unchanged `:69-88` |
| **B3** patch warn byte-identical to baseline delete-path warn; full mask bit 9 manufactures delete-path warns that heal FI → clean leg could PASS an unpatched kernel | `WARN_RE='f2fs_post_evict_inode: inode is dirty, ino:'` (function-prefixed; no `ino=` required). Couples to patch v4, verified read-only in working tree: `patches/f2fs-evict-fix.patch:80-82` renders `"%s: inode is dirty, ino:%llu", __func__` inside `f2fs_post_evict_inode`, i.e. exactly this prefix — and uses unratelimited `f2fs_warn` (also closes audit m2 on the patch side). Delete-path-only log now FAILs (synthetic case 5). Mask narrowing (M1) also removes bit 9. | `check-log.sh:59,108`; mask `f2fs-repro.c:624` |
| **M1** full mask `0x3bfe8c` manufactures stop-checkpoints (CHECKPOINT/WRITE_IO/NO_SEGMENT/footer-on-writeback…) that set CP_ERROR and suppress BUG **and** warn | Appended `fault_type` changed `3931788` → **`2097152` (bit 21, footer-only)**; rate stays 174. Comment in code states the rationale (full-mask bits suppress/fake warns per B3/M1; footer-only keeps the read-path NEED_FSCK-only effect syzbot's console proves). Bounded-append guard (whole-literal-fits check) unchanged; new literal is also 39 chars (both values 7 digits), so the 42+39<256 arithmetic is unchanged. | `f2fs-repro.c:611-627` |
| **M2** `inode.c:877` pre-evict BUG can mask 988 / false-fail patched | Mitigated, not eliminated: footer-only mask removes the write/truncate/IO fault bits (10/11/14/19/20) most likely to strand dirty pages at evict. Checker behaviour deliberately unchanged (877-only → FAIL crash; any inode.c BUG → FAIL clean). No claim made that 877 cannot fire. | mask above; checker `:71-76,103` unchanged |
| **M3** group-kill blind spot: grandchildren `setpgrp()` away; pgid survivor scan shares the blind spot | New `kill_session`: scans `/proc/[0-9]*/stat`, strips `"<pid> (<comm>) "` greedily to the last `)` (comm `f2fs-repro` has no spaces), reads session as **$4 of the stripped line = original field 6** (state=$1 after strip — documented in code), SIGKILLs every live (non-Z/X, incl. D-state) pid with `session == leader pid`, rescans until none remain (bounded `CLEANUP_TRIES`), survivor assertion by rescan. Called in `run_once` cleanup augmenting (not replacing) the negative-pgid group kill; existing pgid scan kept as secondary. rc=137 expectation on the leader `wait` unchanged. | `repro-f2fs.sh:225-279`, call site in `run_once` |
| **M5** `teardown_ok=1` unconditional; failures invisible; loop continued after failure | `teardown_ok` now derived only from actual outcomes: starts 0, requires the initial drop_caches write to succeed, every `umount` to succeed, the later sync/second drop_caches to succeed, and a rescan to find **no f2fs mount remaining**. All steps still best-effort/logged and continue on failure; `teardown` returns 1 on failure and the iteration loop **breaks** after `mark_fail` instead of compounding loop-slot collisions. Tradeoff stated honestly: a guest where drop_caches is unwritable now FAILs loudly (no `done`) instead of passing silently — the intended direction. | `repro-f2fs.sh:163-203`, loop break |
| **M7** crash leg needed no arming evidence / panic / ordering | Both modes now require ≥1 `build fault injection rate: 174` line (`ARMING_RE`) before PASS. (Panic/ordering not added: task specified arming-evidence + the existing signature gates; co-located 988-window + arming is the demanded minimum. Residual: a 988 from an *unarmed* prune route on a log that also contains an unrelated arming line from another mount would still pass attribution — arming lines are per-mount and the log is whole-run.) | `check-log.sh:63,93,107` |
| **B1 (teardown half)** leading `sync` heals before prune | Teardown order is now **drop_caches → umounts → sync → drop_caches**; the leading sync is removed. Producer likewise prunes before any sync. | `repro-f2fs.sh:163-190` |

Verified-OK v2 behaviour preserved unchanged: preflight, watchdog
(fail-flag on bad numerics before arming), `setsid` launch + killer +
`wait` rc=137 contract, `done` gating on `fail_flag`+`teardown_ok`,
checker clean-mode no-BUG/no-panic, `F2FS-REPRO: done`, ≥2
`finished rc=137`, 150-line dump on fail. Audit M4 (busybox
setsid/kill/wait probe) and M6 (loop0-only preflight) were **not** in
this task's list and remain open residuals — see below.

## What changed, concretely

### `ci/repro/f2fs-repro.c` (append block only, `:611-627`)
`fault_type=3931788` → `fault_type=2097152`; comment rewritten to say
why narrowed (syzbot console pair noted honestly, full mask's
stop-checkpoint/delete-warn manufacture cited, footer read-path
effect kept). Guard logic byte-identical.

### `ci/scripts/repro-f2fs.sh`
- `dirty_producer_loop` (`:292-313`): background, ~2 s cadence, stop
  flag `$PRODUCER_STOP=/tmp/.kproof_producer_stop` (`:64`). Started in
  `run_once` before `setsid` (flag removed, pid kept in `$dp`);
  stopped in `run_once` right after the leader `wait`/killer-cancel by
  touching the flag and polling boundedly (≤5 s, zombie-aware via
  `/proc/$dp/stat` state, SIGKILL fallback without unbounded `wait`).
- `kill_session` + `session_has_live_members` (`:225-279`) as above.
- `teardown` (`:154-203`) prune-first + outcome-derived
  `teardown_ok` + remaining-mount rescan assertion; loop breaks on
  teardown failure.
- Header comments updated (the old "whole tree forms one process
  group" claim was false per M3 and is corrected).

Busybox-ash care: no `local`, no `[[`, no `pipefail` (word appears
only in the explanatory comment); `${d#/proc/}` and function
backgrounding are POSIX ash; loop-variable splitting of mount lists
is intentional (documented limitation from v2: mountpoints with
spaces appear `\040`-escaped in `/proc/mounts` and will fail umount
visibly — repro mountpoints contain none).

### `ci/scripts/check-log.sh`
`POST_EVICT_RE` (inlined forms), `WARN_RE` (post-specific),
`ARMING_RE='build fault injection rate: 174'` required in both modes.
Nothing else weakened: 877 window rejection, clean-mode any-BUG and
panic gates, `done` + ≥2×`finished rc=137`, 150-line dump all kept.

## Synthetic test results (executed, MSYS2 bash, python-generated logs)

Harness: `artifacts/fix3-guest-tests/run_checker_tests.py` (generates
the 8 logs in the same directory, runs the real checker, exit 0 iff
all verdicts match). Result: **8/8 as expected**.

| # | Case | Mode | Expected | Got |
|---|---|---|---|---|
| 1 | inlined RIP crash (`RIP: ... f2fs_post_evict_inode fs/f2fs/inode.c:988 [inline]`), armed | crash | PASS | PASS |
| 2 | non-inlined `f2fs_post_evict_inode+0x...` crash, armed | crash | PASS | PASS |
| 3 | 877-only BUG (post frame deliberately inside its window), armed | crash | FAIL | FAIL (“only … 877 … wrong assertion”) |
| 4 | inlined crash, **no** arming line | crash | FAIL | FAIL (arming evidence) |
| 5 | delete-path warn only (`f2fs_evict_inode: inode is dirty, ino:29`) + done + 3×137, armed | clean | FAIL | FAIL (post warn never fired) |
| 6 | post-evict warn + done + 3×137, armed | clean | PASS | PASS |
| 7 | post-evict warn + done, **no** arming line | clean | FAIL | FAIL (arming evidence) |
| 8 | any `inode.c` BUG (877) present, armed | clean | FAIL | FAIL (still BUGs) |

Static validation:
- `D:\MSYS2\usr\bin\bash.exe -n` on both scripts: exit 0.
  `D:\MSYS2\usr\bin\sh.exe -n ci/scripts/repro-f2fs.sh`: exit 0.
- Python scan: all three edited files LF-only (0 CR); teardown order
  drop_caches < umount < sync verified programmatically; producer
  contains `printf x >`, `chmod 600`, `drop_caches`, `sleep 2`,
  `.kproof_dirty_`; new fault literal length 39, value 2097152 =
  `1<<21`.
- Harness wrinkle (recorded for reproducibility): invoking MSYS2
  bash from Python without MSYS bin on `PATH` made the *checker*
  fail with `grep: command not found` — a host-env artifact, fixed
  in the harness by prepending `D:\MSYS2\usr\bin` (Windows form) to
  `PATH`. Not a checker bug.

## Residual risks (honest)

1. **Producer race remains probabilistic — this is the big one.**
   The repro's RW window per cycle is short (mount → chmod →
   remount-RO inside one grandchild call sequence, then the worker
   umounts in `remove_dir`); a 2 s producer scan may catch a mount
   RW, RO (write fails, logged), or miss it entirely in a given
   cycle. Over 3×30 s × 6 workers many cycles occur, so hits are
   likely but **not guaranteed per run**, and `drop_caches` pruning
   a specific zero-ref inode still depends on the LRU/shrinker
   actually evicting it (no memory pressure is induced). B1's
   demanded route (a) is implemented; whether it fires in the real
   guest is an empirical question only a QEMU run can answer.
2. **No QEMU run was performed** (forbidden in this task), so busybox
   ash semantics for the new code (background function + `$$` in
   subshell, `kill -0` on reaped vs zombie children, `sed|awk` stat
   parsing against real `/proc`) are syntax-checked only. Failure
   modes are loud by design: stuck producer → SIGKILL branch +
   watchdog backstop; session survivors → `mark_fail`; teardown
   shortfall → no `done` → checker FAIL, never silent PASS.
3. **Checker↔patch v4 coupling:** clean PASS now *requires* the
   `__func__`-rendered prefix. Verified present in the working-tree
   patch read-only (`patches/f2fs-evict-fix.patch:78-85`, also
   unratelimited `f2fs_warn`, addressing m2). If that patch change
   were reverted/dropped, expect-clean would false-FAIL loudly —
   correct direction, but the two must land together.
4. **Footer-only mask is a narrowing, not proof:** per
   `fix-repro-opts.md` §2d, footer injection on the *writeback* path
   still stops the checkpoint (now the only way this mask can, on a
   specific inode's writeback attempt) — the claim is only that the
   manufactured-suppression surface (M1) and fake delete-warns (B3)
   are removed and the proven read-path effect kept. Whether 174
   eligible footer calls occur per mount before evict is again
   empirical.
5. **Open audit items outside this task's scope:** M4 (busybox
   setsid/kill/wait synthetic probe in preflight), M6 (loop0..5 +
   tool-availability preflight), m3 (rc137 count anchoring), m5
   (stale-log banner). Not addressed here per the explicit task
   list; they remain for a follow-up. M2 is mitigated by mask
   trimming only (see table).

## Files

- Modified: `ci/repro/f2fs-repro.c` (append block only),
  `ci/scripts/repro-f2fs.sh`, `ci/scripts/check-log.sh`
- Written: `findings/fix3-guest.md` (this file)
- Scratch: `artifacts/fix3-guest-tests/run_checker_tests.py` + 8
  generated `.log` files (regenerable by running the harness)
- Untouched: kernel tree, patch, workflows, docs, all other repo files
