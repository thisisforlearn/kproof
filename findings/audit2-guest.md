# AUDIT ROUND 2-B — guest driver + armed repro + checker (kproof, 2026-12-09)

Scope (read-only except this file): `findings/audit1-guest.md`,
`findings/fix-guest.md`, `findings/fix-repro-opts.md`,
`ci/scripts/repro-f2fs.sh`, `ci/scripts/check-log.sh`,
`ci/repro/f2fs-repro.c` (armed helper at `:608-618`), kernel at
`D:\bugs-in-linux\linux\fs\f2fs\` + `fs/super.c`, `fs/inode.c`,
`lib/bug.c`, `arch/x86/kernel/dumpstack.c`, `include/linux/printk.h`,
`patches/f2fs-evict-fix.patch`. Nothing built/run/booted.

Verified kernel facts used:

- Target guard/Bug: `fs/f2fs/inode.c:986-988` — BUG fires only if
  `!f2fs_cp_error(sbi) && !SBI_CP_DISABLED` and `FI_DIRTY_INODE` set at
  `f2fs_post_evict_inode`. The patch retains the same guard for its warn
  (`patches/f2fs-evict-fix.patch:62-69`), so anything that sets CP error
  suppresses BUG **and** patched warn identically.
- `f2fs_pre_evict_inode` BUG at `inode.c:877` runs *before* delete/post in
  the same evict call (`inode.c:1044,1046-1049`). Only two `f2fs_bug_on`
  sites exist in `inode.c` (877, 988).
- `time_to_inject` (`f2fs.h:2149-2169`): one shared atomic counter per
  sbi; increments only on calls whose type bit is set; fires when the
  counter reaches `inject_rate` (174), resets to 0. Not per-type, not
  probabilistic per call.
- `f2fs_stop_checkpoint` (`super.c:4949-4958`): clears **all** fault info
  (`FAULT_ALL` memset, `super.c:82-85` — injection disarmed for that sbi)
  and `f2fs_handle_critical_error` sets `CP_ERROR_FLAG` (`super.c:4893`).
- Patched warn is `f2fs_warn_ratelimited` with literal text
  `"f2fs_evict_inode: inode is dirty, ino:%llu"`
  (`patches/f2fs-evict-fix.patch:67-69`) — byte-identical to the baseline
  delete-path warn at `inode.c:959-961`.
- `f2fs_warn_ratelimited` (`f2fs.h:2141-2142`) → `f2fs_printk(sbi,true,…)`
  (`super.c:452-470`) → `printk_ratelimited` at the *single* call site in
  `f2fs_printk` (`super.c:466`). The `static DEFINE_RATELIMIT_STATE`
  (`include/linux/printk.h:698-706`) is therefore **one global bucket**
  (burst 10 per 5·HZ, `ratelimit_types.h:9-10`) shared by every
  `f2fs_*_ratelimited` caller (footer warn `node.c:1586`, inject
  info `f2fs.h:2164`, etc.), not per-callsite.

## BLOCKER

### B1. Armed opts do not create the stranding producer in *this* repro — trigger plausibly never fires

The append at `f2fs-repro.c:608-618` correctly arms injection (see
Verified OK), but arming is not the missing producer. What the vendored
repro actually dirties is only the **root inode**: mount
(`f2fs-repro.c:2223-2225`), `chmod("./file0",0)` from cwd = mountpoint
root (`:2234-2235`), then bind remount-RO (`:2247-2249`). Kernel
`__f2fs_remount` to RO runs `sync_inodes_sb()` + `f2fs_sync_fs(sb,1)`
(`super.c:3017-3022`) — a full healing writeback of that root inode
*inside the repro cycle itself*, microseconds after the chmod.

Every later eviction opportunity in v2 is also preceded by a sync that
heals a healable inode:

1. repro remount-RO sync (`super.c:3018-3022`);
2. guest teardown `sync` first (`repro-f2fs.sh:146`), before any prune;
3. umount's `generic_shutdown_super`: `sync_filesystem(sb)` at
   `fs/super.c:702` **before** `evict_inodes(sb)` at `:709`.

The only writeback failure that strands `FI_DIRTY_INODE` with the guard
clear is the silent `-ENOENT` return in `f2fs_update_inode_cache`
(`inode.c:766-767`; `-EFSCORRUPTED`/footer and all other errors go to
`stop_checkpoint` at `inode.c:769-776`, suppressing the BUG). `-ENOENT`
requires a truncated NAT entry (`NULL_ADDR`/`NEW_ADDR`) for the dirtied
inode. But the root inode's NAT entry was usable at mount — mount
`iget`s the root successfully (CI logs show `Mounted with checkpoint
version` hundreds of times) — so for the root inode the writeback in
(1)–(3) simply succeeds and clears FI (`inode.c:665` via
`f2fs_update_inode`). No evidence in the packet shows the root NAT entry
becoming truncated between mount and chmod.

The other stranding route — evict-before-writeback of a lazytime-dirtied
inode (syzbot's kswapd-prune stack, `fix-repro-opts.md` §1a) — is also
absent here:

- The repro dirties no non-root inode (no overlay ops, no file ops
  beyond root chmod; grep-equivalent: only the 3 calls at
  `f2fs-repro.c:2223-2249`). Syzbot's prune victim was a non-root inode
  (its stack is `prune_icache_sb → dispose_list → evict`; footer hit on
  nid 29). Root cannot be prune-evicted while mounted at all:
  `inode_lru_isolate` skips `icount_read(inode) > 0` (`fs/inode.c:966-973`)
  and `s_root` holds a reference for the life of the mount.
- Guest teardown orders `sync` → `drop_caches` → `umount`
  (`repro-f2fs.sh:146-152`), so even a hypothetically dirtied zero-ref
  non-root inode is healed by step 1 before the prune in step 2, and
  umount's internal sync (`fs/super.c:702`) heals before its evict.
  The second `drop_caches` after umount is moot (umount already evicted
  every zero-ref inode or freed the sb). `fix-guest.md` §(c)'s claim
  that this teardown "forces eviction of inodes stranded by the killed
  run" is true only for inodes already stranded by the `-ENOENT` route —
  which B1 argues the root inode is not.

Consequence: baseline `expect-crash` can still legitimately never fire
across 3×30 s × 6 workers, and patched `expect-clean` warn may never
fire from the post-evict path (but see B3 — it may fire from the wrong
path and PASS anyway). The full-mask side effects (M1) and the
`inode.c:877` pre-evict BUG (M2) are then the most likely *visible*
outcomes, i.e. the armed repro can only produce noise or the wrong crash.

Demanded fix (any one, with log evidence which route fired):
(a) restore a producer of a dirtied **non-root** inode with refs dropped
before any sync (e.g. the syzbot overlay/file ops, or guest-side chmod
of a regular file inside the mount followed by close/drop_caches
**before** any sync/umount), and move teardown prune ahead of the first
sync; or (b) prove with instrumentation/log evidence (evicted ino +
`FI_DIRTY_INODE` state, or `inject inconsistent footer` + no prior
`Stopped filesystem`) that a specific dirtied inode in this image takes
the silent `-ENOENT` route. "Hundreds of mounts + fault lines in serial"
is not that proof.

### B2. Checker requires `f2fs_post_evict_inode+0x`; the real inlined crash never prints that string

`check-log.sh:41` `POST_EVICT_RE='f2fs_post_evict_inode\+0x'`, window
`:61-63`. `f2fs_post_evict_inode` is `static`, single-caller
(`inode.c:1049` only), no `noinline` — at kernel `-O2` it is inlined
into `f2fs_evict_inode`, exactly as in the syzbot sample quoted in
`fix-repro-opts.md` §1a:

```
kernel BUG at fs/f2fs/inode.c:988!
RIP: 0010:f2fs_post_evict_inode fs/f2fs/inode.c:988 [inline]
RIP: 0010:f2fs_evict_inode+0x2025/0x2070 fs/f2fs/inode.c:1049
```

(`fix-guest.md` validation-limit 3 already flagged this and deferred
it "per task spec". The spec is wrong against its own evidence.)
Inlined form: the RIP line has a space, not `+0x`; the Call Trace then
contains only `f2fs_evict_inode+0x…`. `POST_EVICT_RE` can therefore
**never** match a real inlined 988 crash → deterministic baseline
false-FAIL. If a given build does not inline, RIP is
`f2fs_post_evict_inode+0x…/0x…` within ~4 lines of the BUG line
(`lib/bug.c:260` print → `Oops:` header `dumpstack.c:418-425` → CPU line
→ RIP `dumpstack.c:140`) and it passes — i.e. the gate is a coin flip
on compiler inlining decisions, not on bug presence.

Window size itself: BUG→RIP ≈ 3–4 lines; BUG→first Call Trace frame
(`f2fs_evict_inode+0x`, after ~13–16 register/header lines,
`process_64.c:78-126`, `dumpstack.c:193`) ≈ 15–18 lines. 30 lines is
enough nominally for either anchor, with only ~12 lines of margin for
interleaved printk from the other 5 workers / `dump_stack()` floods
from `f2fs_stop_checkpoint` (`super.c:4920`) before the frame lands.
`panic=-1` drain truncation (round-1 m4) eats the *tail* (Call Trace
frames), not the early RIP lines — another reason to anchor on RIP.

Demanded fix: accept the inlined RIP form in the window, e.g.
`f2fs_post_evict_inode(\+0x| .*\[inline\])` or
`RIP:.*f2fs_post_evict_inode`, and keep the explicit `:877!` rejection
(`check-log.sh:51-54`). Alternatively anchor on the BUG line being
exactly `inode.c:988!` (line-drift be damned — this tree is pinned at
988, verified) plus `f2fs_evict_inode+0x` in-window. Do not keep
`+0x`-only.

### B3. `WARN_RE` cannot distinguish the patch from baseline — patched leg can PASS on an unpatched kernel

Patch warn text (`patches/f2fs-evict-fix.patch:68`):
`f2fs_evict_inode: inode is dirty, ino:%llu`.
Baseline delete-path warn (`inode.c:959-961`): **identical string**,
same `f2fs_warn` prefix. `check-log.sh:42,85` matches only the shared
substring `inode is dirty, ino:`. Round-1 M2 demanded a
`f2fs_post_evict_inode:`-anchored regex based on the (incorrect)
assumption that the patch used `__func__`; `fix-guest.md` then wired
the colon form without noticing the collision.

This is not hypothetical with the armed mask: bit 9
`FAULT_EVICT_INODE` in `f2fs_delete_inode` (`inode.c:909-910`) forces
`err=-EIO` → `error_check` → `f2fs_update_inode_cache` → if FI still
set, print the identical warn and **`f2fs_inode_synced()` heals FI**
(`inode.c:958-964`). Post-evict then sees a clean inode: no BUG on
baseline, no post warn on patched. Guest completes, `done` prints,
`WARN_RE` matches the *delete-path* warn → `expect-clean` PASSes a
kernel in which the patched code path may never have executed — and
would equally PASS with the patch reverted, provided the delete heal
suppressed the post BUG that cycle. The patched leg therefore proves
nothing about the fix.

Demanded fix: make the patched warn distinguishable (literal
`f2fs_post_evict_inode: inode is dirty, ino:%llu` or `__func__`) in the
patch **and** anchor `WARN_RE` to it, excluding the delete-path line.
Until then, `expect-clean` PASS must not be cited as fix evidence.
(Removing bit 9 from the mask is not sufficient: the delete warn fires
on any delete error with FI set, fault or not.)

## MAJOR

### M1. Full mask `0x3bfe8c` manufactures suppression of the very BUG/warn it is meant to trigger

Bits set in 3931788 (verified: 2,3,7,9,10,11,12,13,14,15,16,17,19,20,21).
One shared counter (`f2fs.h:2160-2167`): the type of the 174th eligible
call is whichever type happens to land on phase 174 — during mount
recovery that is dominated by PAGE_ALLOC/PAGE_GET/SLAB_ALLOC/FOOTER
calls, with CHECKPOINT/NO_SEGMENT/WRITE_IO sprinkled through the
cycle's syncs. Suppression-capable firings, each → `stop_checkpoint`
→ CP_ERROR + fault disarm (`super.c:4893,4949-4958`) → guard at
`inode.c:986` suppresses BUG *and* patched warn for that mount's life:

- `FAULT_CHECKPOINT` (12): `segment.c:431-432` (`f2fs_balance_fs`),
  `gc.c:80-82` — fires during remount-RO/teardown sync checkpoints.
- `FAULT_NO_SEGMENT` (20): `segment.c:2945-2948` → `-ENOSPC` →
  `stop_checkpoint` at `segment.c:3072-3073`.
- `FAULT_WRITE_IO` (14): `data.c:340-341`; if the bio is CP_DATA,
  `stop_checkpoint(STOP_CP_REASON_WRITE_FAIL)` at `data.c:363-365`.
- `FAULT_INCONSISTENT_FOOTER` (21) **on the writeback path**:
  `node.c:1581` → `-EFSCORRUPTED` → `inode.c:769-776` stop. (On read
  paths it only sets `SBI_NEED_FSCK`, `node.c:1585` — the syzbot hit.)
- ENOMEM-class bits (2 PAGE_ALLOC `f2fs.h:3168-3169`, 3 PAGE_GET
  `:3187-3188`, 15 SLAB_ALLOC `:3282-3283`, 7 BLOCK `:2705-2708`,
  11 READ_IO `data.c:279-280`, 10 TRUNCATE `file.c:985-986`,
  16 DQUOT_INIT `super.c:3328-3329`, 17 LOCK_OP `checkpoint.c:210-211`,
  19 BLKADDR_CONSISTENCE `file.c:752-753`): mount/read/write failures
  that waste cycles, abort mounts, or (via update-cache retry
  exhaustion, `inode.c:772-776`) again land in stop_checkpoint.
  Bit 13 DISCARD has no `time_to_inject` site (obsolete) — dead weight.

Per mount the counter resets (fresh sbi), so this is per-mount phase
luck repeated over hundreds of mounts: many mounts will be poisoned
early (first fire during recovery), some will survive clean — but
combined with B1 (no producer), the clean mounts still have no BUG to
fire. Note `errors=` defaults to `MOUNT_ERRORS_CONTINUE`
(`super.c:2632`; no `errors=panic` is appended for f2fs — see Verified
OK), so stop_checkpoint does **not** panic (`super.c:4911-4915`):
suppression is silent except for the `Stopped filesystem due to
reason:` warn + `dump_stack()` (`super.c:4920,4928`), which also floods
the serial log the checker windows over (B2 margin).

Demanded fix: use a trimmed mask for this minimized repro — footer-only
(`fault_type=2097152`, bit 21) as `fix-repro-opts.md` §Recommendation
already proposes as fallback — or at minimum log per-mount `inject …`
lines and require in the job evidence that ≥1 mount reached evict
with no prior `Stopped filesystem`. The syzbot mask was proven with
the syzbot program (overlay ops, kswapd prune timing); transplanting
the mask without the program timing is not evidence.

### M2. `inode.c:877` (pre-evict dirty-pages BUG) can mask 988 on baseline and false-fail patched

`f2fs_evict_inode` calls pre-evict first (`inode.c:1044`); a dirty-pages
BUG there panics before post-evict ever runs. The patch explicitly
leaves 877 untouched. Armed faults that fail writes/truncates
(bits 7,10,14,19,20) increase the chance of an inode reaching evict
with dirty pages/pages still attached in this corrupted image; evict
order over `s_inodes` is arbitrary, so a dirty-pages inode can be
evicted — and panic — before any target inode. Outcomes: baseline
FAILs (correctly per checker, but for the wrong reason — target bug
masked, not absent) and patched FAILs on a kernel whose 988 fix is
correct. Checker behaviour is right (877-only → FAIL,
`check-log.sh:51-54,75-77`; any inode.c BUG → clean FAIL, `:81`), but
the *trigger design* manufactures this risk and the packet contains no
evidence `get_dirty_pages()` is empty for every inode this image
evicts at umount.

Demanded fix: evidence (log/instrumentation) that mounts/evictions in
this repro do not trip 877, or trim the mask (M1) to faults that
cannot leave dirty pages at evict. Do not "fix" by relaxing the
checker to accept 877.

### M3. Group-kill misses the grandchildren that `setpgrp()` away; survivor scan shares the blind spot

`fix-guest.md` claims `setsid` puts "the whole process tree" in one
group. False for the per-cycle grandchildren: `setup_test()`
(`f2fs-repro.c:780-782`) calls `prctl(PR_SET_PDEATHSIG)` **and
`setpgrp()`** — the grandchild leaves the setsid group (`-rp`) into its
own group under its own pid. `kill -9 "-$rp"` (`repro-f2fs.sh:188,198`)
therefore never signals a grandchild directly. Grandchildren normally
die via PDEATHSIG when their worker parent is group-killed — except
(a) the fork→prctl race: if the worker dies before `setup_test` sets
PDEATHSIG, the grandchild is reparented to PID 1 and the pending
death-signal never fires; (b) grandchild in uninterruptible mount/IO
(D-state) delays SIGKILL completion.

`group_has_live_members` (`repro-f2fs.sh:165-178`) only matches
`pgrp == $rp` in `/proc/*/stat` — escaped grandchildren have
`pgrp != rp`, so the scan reports "only zombies / dead" while a live
grandchild still holds cwd inside the mount, the loop binding, and a
thread in `execute_call`. Teardown `umount "$mp"` on such a mount
fails busy, is logged-and-continued (`:151`), and `teardown_ok=1` is
set unconditionally (`:156`) — see M5. Next iteration's worker then
hits `EBUSY` on the same `/dev/loop<procid>` (`f2fs-repro.c:527-537`)
and silently no-ops that cycle. Attribution across iterations is
again compromised, just with a smaller window than round-1 B2.

Demanded fix: survivor assertion must scan by ancestry/cmdline, not
only pgid (e.g. any `/proc/[0-9]*/stat` whose ppid chain or
`/proc/*/cmdline` is `/f2fs-repro`, or scan for processes with cwd
under the leaked `syzkaller.*` trees), must treat D-state members as
live-and-failing with a longer grace, and must fail the run if any
f2fs mount remains after teardown (M5). Alternatively patch the
vendored `setup_test()` to not `setpgrp()` — but guest must not rely
on the vendored binary behaving (round-1 B2 demand stands).

### M4. `setsid` + `wait` rc=137 contract is still unverified busybox behaviour; a fork makes every run rc=0

`run_once` (`repro-f2fs.sh:186-194`): `setsid /f2fs-repro & rp=$!; …
wait "$rp"`. If the `setsid` child is already a process-group leader,
busybox/util-linux `setsid` forks and `$!` is the short-lived parent:
`wait` returns 0 immediately, `rc=0 ≠ 137` → `mark_fail` → no `done` →
patched false-FAIL (loud, but deterministic under job-control
launchers). `fix-guest.md` argues non-interactive ash background jobs
are not group leaders — plausible, unproven against the actual
busybox binary (no busybox on the Windows host; nothing in the packet
exercises it). Same unverified bucket: busybox ash `kill -9/-0 -$rp`
negative-pgid syntax, and ash `wait` returning 128+9=137 for a
SIGKILLed leader. Failures here are loud (no silent PASS), hence
Major not Blocker — but the whole 135 s budget rests on it.

Robust demanded fix: validate in preflight with a synthetic probe
(`setsid sleep 5 & p=$!; check /proc/$p/stat pgrp==sid==$p; kill -9
-$p; wait $p; require 137`), and/or restructure `run_once` to not
depend on leader `wait` at all: sleep `RUN_SECS` in the driver, then
group-kill, then `wait` opportunistically. Killer-subshell leak
(round-1 m1 analogue): `kill "$kp"` TERMs the subshell but orphans
its `sleep` child (`:188`) — harmless (sleep exits silently, the
shell that would run `kill -9 -rp` is dead; pgid-reuse within the
window needs pid wrap) — Minor, but cancel via killing the subshell's
job or `kill -9` the sleep pid if tidy-up is wanted.

### M5. `teardown_ok=1` is unconditional; teardown failures are invisible to `done` gating

`teardown()` (`repro-f2fs.sh:144-158`) logs drop_caches/umount
failures and then always `teardown_ok=1; return 0`. So `done`
(`:238`) can print with every umount busy-failed, loop slots still
bound, mounts still present — exactly the leak state teardown exists
to prevent (M3). The loop even continues to the next iteration after
`mark_fail` for survivors/rc (`:223-235` has no break), compounding
loop-slot collisions. Budget note: nominal 3×30 + 3×15 = 135 s <
watchdog 240 s (`:132-136`) is arithmetically fine, and the two
inter-iteration `sleep 1`s (`:234`) fit in margin, but teardown steps
(`sync`, each `umount`, drop_caches) have no timeout — a sync/umount
hung in D-state on a fault-poisoned sb blows the 15 s/iteration
allowance silently; the watchdog's `poweroff -f` (`:75-79`) walks the
same shutdown path and can hang identically, degenerating to the host
kill (whose rc the checker never sees — round-1 M4 residual, M7).

Demanded fix: teardown returns failure if any `umount` fails or any
f2fs mount remains in `/proc/mounts` afterwards (retry loop then
`mark_fail`), asserts loop slots free (`LOOP_CLR_FD` probe or
re-mount test), breaks the iteration loop on `mark_fail`, and either
time-boxes sync/umount or explicitly documents that the watchdog/host
bound, not the 15 s allowance, is the real backstop.

### M6. Preflight still checks only `/dev/loop0`; `/tmp` probe proves nothing about repro cwd

`repro-f2fs.sh:107-111` asserts loop0 only. Workers 1–5 need
`/dev/loop1..5` (`f2fs-repro.c:578` `snprintf("/dev/loop%llu",procid)`,
procid 0..5 at `:2267`); a missing loop1 provides a silent 1/6-rate
repro with a clean-looking log (round-1 M6 demanded all six +
`mknod` fallback — not implemented). Today `BLK_DEV_LOOP_MIN_COUNT`
default 8 pre-creates 0..7 *iff* devtmpfs publishes them, and a
devtmpfs mount failure is only logged (`:87`), caught indirectly only
via loop0. The `/tmp` writability probe (`:113-119`) is disconnected:
the driver never `cd`s (round-1 M8 undone), so `use_temporary_dir()`
mkdtemps `./syzkaller.XXXXXX` under the inherited cwd `/` on ramfs
regardless of the probe, and leaked `syzkaller.*` trees from
group-killed workers are never removed (teardown umounts but does not
`rm -rf`) — small today (≤6 trees/iteration), but the probe gives
false assurance. Also unchecked: `awk`/`sed`/`umount` availability —
if `awk` were missing, `mp_list` is empty, the survivor scan's `pg`
is empty (false "dead"), and teardown still reports ok. And
`panic_on_oops` write failure (`:91`) logs but does not `mark_fail`,
unlike every other preflight.

Demanded fix: assert loop0..5 (mknod major 7 for missing), check
`awk sed umount sync` via `command -v`, `mark_fail` on
`panic_on_oops` failure, and either `cd /tmp` (with tmpfs mount) or
drop the probe and assert cwd writability where the repro actually
creates trees.

### M7. `expect-crash` still needs no panic, no ordering, no arming evidence (round-1 M1 unimplemented)

`check-log.sh:70-79` PASSes on `crash_ok` alone. Round-1 demanded
`Kernel panic` + BUG-after-`iteration 0 starting`; `fix-guest.md`
implemented only co-location. Residual false-pass surface is now
small (a 988 BUG line + post frame in-window is strong — only post
emits 988), but: a BUG that prints without panicking (if `oops=panic`
were ever dropped and the guest `echo` at `repro-f2fs.sh:91` failed)
still PASSes while the guest runs to `done`; a 988 from an *unarmed*
route (prune-before-writeback needs no fault opts) PASSes without
proving the §3 append did anything; no `build fault injection rate:
174` line is required before the BUG (`fix-repro-opts.md` §5 suggested
exactly this gate, not adopted). For a baseline-vulnerability claim
988+frame suffices; for the claim "the armed repro triggers it" it
does not.

Demanded fix: in `expect-crash`, additionally require `Kernel panic`
and ≥1 `build fault injection rate: 174` line before the BUG line
(and warn-after-start ordering for cleanliness). Cheap; closes the
last independent-grep-shaped hole in crash mode.

## MINOR

- **m1. Both-877-and-988 acceptance is unreachable-and-harmless.**
  Checker continues past a `:877!` line (`check-log.sh:51-54`) and can
  PASS on a later 988. With `oops=panic` a 877 BUG is fatal — the
  kernel cannot report a second BUG after it in the same boot — so
  the both-lines log implies `oops=panic` was off, in which case 988
  is still the target signature and PASS is defensible. No fix
  demanded beyond noting it; the 877-hardcode itself is drift-fragile
  (a future 877→878 shift mislabels the FAIL message at `:75-77`,
  though outcome stays FAIL since pre-evict stacks have no post
  frame).
- **m2. Patched warn ratelimit suppression (shared bucket).**
  Independent of B3's identity problem: even with a distinct string,
  `f2fs_warn_ratelimited` shares the single `f2fs_printk` bucket
  (burst 10/5 s, kernel-facts above) with every footer-warn/inject
  line the armed churn generates across 6 sbis. A post-evict warn
  landing as the 11th+ ratelimited f2fs print in a 5 s window is
  silently dropped → patched false-FAIL unless another evict warn
  wins a slot in a later window (likely over 90 s, not guaranteed;
  teardown umounts cluster evictions into exactly the busiest
  windows). Note the delete-path warn is *un*ratelimited
  (`f2fs_warn`, `inode.c:959`), which is why B3's false-pass may mask
  this false-fail in practice. Demanded fix with B3: patch should use
  unratelimited `f2fs_warn` (matching its delete-path neighbour) with
  a post-specific string; checker then needs no ratelimit reasoning.
- **m3. `rc=137` count ≥2 is weaker than, and inconsistent with, the
  guest's own gate.** Guest `done` already requires `fail_flag=0`
  (every iteration rc=137, `:212-214`) ⇒ 3×137 lines modulo serial
  drain. Checker `:87-88` requiring ≥2 tolerates losing one finished
  line to drain but not losing `done` itself (required at `:86`) —
  asymmetric. Substring `finished rc=137` is also unanchored to
  `F2FS-REPRO:`. Fragility if busybox `wait` semantics differ is
  covered in M4 (loud direction). Anchor to
  `F2FS-REPRO: iteration .* finished rc=137` and require ==3, or
  drop the count and rely on `done`+guest gate explicitly.
- **m4. Done-then-hang is indistinguishable from success.** `done`
  prints before `poweroff -f` (`repro-f2fs.sh:238-243`); a wedged
  shutdown after warn+done PASSes `expect-clean`. Host-side rc
  handling is outside this round's files; noted so the PASS claim is
  scoped to "warn fired and iterations completed", not "guest shut
  down cleanly".
- **m5. Stale-log acceptance remains in checker.** `check-log.sh:31-32`
  requires only existence/non-empty; no `Linux version` banner check
  (round-1 M4). Masked by fresh CI runners, live in the documented
  local flow if QEMU prechecks fail before truncation. Demand banner
  match (host fix preferred: truncate at script start).
- **m6. Env hardening residue.** Numeric sanity (`:64-72`) is good,
  but `RUN_SECS=0` passes budget and yields zero-length iterations
  counted as rc=137 successes (killer fires before workers fork;
  warn-gate then fails loud on patched — no false PASS, pure waste);
  leading-zero values (`08`) hit ash octal arithmetic. Reject 0 and
  leading zeros, or strip them. `ITERATIONS=0` correctly yields
  `failed` (teardown_ok stays 0).
- **m7. Baseline BUG during teardown is handled correctly** (for the
  record): panic inside teardown umount/sync kills the guest before
  `done`; `expect-crash` needs no `done` ⇒ PASS on signature. Patched
  warn during teardown/final poweroff likewise PASSes (no
  warn-before-done ordering required, `check-log.sh:85-86`) — correct,
  since final-poweroff evictions happen after `done` by construction.
  The asymmetry to watch is only m4's hang case.

## Verified OK (actual code, not comments)

Armed append (`f2fs-repro.c:585-619`) — the math in
`fix-repro-opts.md` §3 is correct against this copy:

- `opts[256]` zeroed (`:586`), `strncpy(opts, mount_opts, 224)`
  (`:589`). Blob first NUL at offset 42 (`lazytime,noinline_xattr,
  lazytime,nobarrier` = 8+1+14+1+8+1+9 = 42; bytes at
  `:922-925`), so `strlen(opts)==42` after strncpy's zero-pad;
  pre-existing empty `if (strlen(mount_opts) > …)` stub at `:587-588`
  is harmless (`strlen` stops at 42).
- Literal `",fault_injection=174,fault_type=3931788"` is 39 chars
  (1+15+4+1+10+8). Guard `cur_len + strlen(fault_opts) <
  sizeof(opts)` (`:616`) with `sizeof(opts)==256` (array, not decayed
  pointer) is exactly "whole literal + NUL fits": max safe `cur_len`
  216; `cur_len ≤ 224` always (memset zero at `[224]` bounds strlen
  even for a NUL-free 224-char input), no size_t overflow, no
  truncation-to-wrong-value path. For this blob 42+39=81 < 256, append
  always taken; hypothetical ≥217-char opts would silently skip
  arming (generic-helper wart, irrelevant to this callsite).
- Declarations at `:614-615` open a fresh block after `else if … {` —
  block-top declarations, legal C89/C99/gnu17 alike; nothing declared
  after a statement inside the block. No warning expected under
  `-static -O2` (file mixes declarations freely, e.g. `:660ff`).
  `strcat` safety follows from the guard + NUL guarantee above; no
  `strcat` fortify issue with a compile-time-known 39-char source.
- Chain order (`:590-618`): `iso9660` → `ext` (the
  `errors=continue` append at `:601-602` is **inside the ext branch
  only**, gated on `has_remount_ro`/`errors=panic` in the opts) →
  `xfs` → `gfs2` → `f2fs`. Branches are mutually exclusive. For
  `fs="f2fs"` (`memcpy "f2fs\0"` at `:918`, exact `strcmp` at `:608`;
  `strncmp(fs,"ext",3)`/`strncmp(fs,"gfs2",4)` do not match),
  `has_remount_ro` is never computed and no `errors=` is appended —
  opts at append time is the pristine 42-char string. Kernel default
  is therefore `MOUNT_ERRORS_CONTINUE` (`super.c:2632`), which is the
  desired non-panicking stop behaviour (`super.c:4911-4915`).
- Bytes the kernel receives: `strcat` overwrites the NUL at 42,
  writes through offset 80, NUL at 81, `[82..255]` still zero →
  mount data is exactly
  `lazytime,noinline_xattr,lazytime,nobarrier,fault_injection=174,fault_type=3931788`.
  `fault_type=3931788 ≤ BIT(FAULT_MAX)` passes `super.c:965-966`
  validation; rate/type apply+print at `super.c:1774-1779`.
- Guest v2 correctly kills round-1's `timeout` backend (M5) and
  gates `done` on `fail_flag` (B3) at the shell level; checker
  clean-mode any-inode.c-BUG gate (`check-log.sh:81`) correctly
  closes round-1 B1's patched-false-pass direction; numeric/budget
  preflight before watchdog arming (`repro-f2fs.sh:64-80,131-137`)
  correctly fixes round-1 m2's instant-poweroff footgun for the
  default and malformed-non-numeric cases.

## Verdict: FIX-FIRST (NO-GO as-is)

Blockers B1–B3 are each independently fatal to the test's meaning:
B1 the armed repro plausibly never strands a dirtied inode in this
program (root healed by remount-RO/teardown/umount syncs; prune
cannot evict the mounted root; no non-root inode is ever dirtied),
B2 the baseline checker rejects the real inlined 988 stack shape the
packet itself quotes, and B3 the patched warn string is
byte-identical to a baseline warn that fault bit 9 actively
manufactures — `expect-clean` can PASS a kernel whose fix never ran.
M1's full mask then suppresses target BUG/warn via stop_checkpoint
on a per-mount phase basis, and M3 shows the group-kill/survivor
machinery has a `setpgrp` blind spot with `teardown_ok`
unconditionally papering over the leaks.

Minimum to re-audit: (1) a named producer route with serial evidence
(non-root dirtied inode evicted before heal, or proven `-ENOENT`
stranding for the evicted ino), teardown prune-before-sync;
(2) checker accepts inlined RIP form; (3) patch warn made
post-specific + unratelimited, checker anchored to it; (4) trimmed
fault mask (footer-only first) with stop_checkpoint absence checked;
(5) survivor scan by ancestry/cmdline + teardown failure propagation;
(6) setsid/kill/wait busybox probe in preflight. The buffer append
itself (point 1 of the brief) needs **no change** — it is the one
part of v2 that verifies clean.
