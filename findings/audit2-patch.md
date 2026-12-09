# AUDIT 2-A — kernel patch v3 re-attack: `patches/f2fs-evict-fix.patch`

Auditor posture: v3 assumed still broken until proven otherwise. Tree audited:
`linux/` HEAD `36727e33dc6a` (read-only). Patch under audit is the v3 file
committed in `c0ff207`: restored guard + `f2fs_warn_ratelimited` +
`SBI_NEED_FSCK` + `SBI_IS_DIRTY` in `f2fs_post_evict_inode()`
(patch lines 67-72), `From:` header (patch line 1), rewritten commit message
(patch lines 3-50).

Reproduced myself, read-only, in `linux/` (MSYS2 perl 5.42, in-tree
`scripts/checkpatch.pl`):

```
$ perl scripts/checkpatch.pl --strict ../patches/f2fs-evict-fix.patch
WARNING: The commit message has 'syzkaller', perhaps it also needs a 'Fixes:' tag?
total: 0 errors, 1 warnings, 0 checks, 16 lines checked        (exit 1, warning only)

$ perl scripts/checkpatch.pl ../patches/f2fs-evict-fix.patch
total: 0 errors, 1 warnings, 16 lines checked                  (exit 1, warning only)

$ git apply --check / --check --cached   -> exit 0; --stat matches patch lines 52-53
$ git send-email --dry-run --to=linux-f2fs-devel@lists.linux.dev patches/f2fs-evict-fix.patch
git-send-email: No subject line in .../f2fs-evict-fix.patch?   (exit 255)   <-- see BLOCKER 1
```

File hygiene verified: 3,368 bytes, 0 CR, ends LF, subject 57 chars
(patch line 3), no raw line >75, no trailing whitespace except the two
legitimate single-space diff context lines.

**No BLOCKER was found in the kernel logic.** The guard, both flags, ordering
vs `f2fs_inode_synced()`, sbi lifetime, and ratelimit locking all survive
re-attack (evidence under "Verified, not findings"). The submission is
nonetheless not shippable as the exact file, and the shipped repro's warn
expectation is racy by construction. Details ranked below.

---

## BLOCKER 1 (submission format) — the exact file cannot be sent: `git send-email` rejects it ("No subject line")

**Evidence.** Patch line 1 is `From: Vaibhav Agarwal <...>` followed by a blank
line and the bare title at patch line 3. There is no `Subject:` header, no
`Date:` header, and no mbox `From <sha> ...` separator. Verified exit 255
above (`git-send-email line 909`): with a `From:` header present the tool
parses headers and then demands `Subject:` — it does not fall back to the
first body line. `findings/fix2-patch.md:33` claimed only "`git apply` accepts
the header", which is true (apply `--check` exit 0, reproduced) and irrelevant:
upstream submission goes through `git send-email`/`git am`, not `git apply`
on the raw file. Round-1 Minor 8/fix2's "0 ERROR" checkpatch result does not
cover this either: checkpatch tolerates the missing headers, send-email/am's
mailinfo parser does not.

**Demanded fix.** Regenerate the artifact as a real format-patch email:
mbox separator (or at minimum `From:` + `Date:` + `Subject: [PATCH] f2fs: ...`
headers) with the title moved into `Subject:`. Re-run
`git send-email --dry-run` and `git am`-style parsing on the regenerated file
and quote the output in the fix report. Code and body need no change.

## MAJOR 1 (repro validity, not kernel logic) — in the armed repro the patched warn is racy-conditional, and a checker that *requires* the warn string will false-fail correct behaviour

Exact trace with the shipped fault mask `0x3bfe8c` (rate 174; bit 12 =
`FAULT_CHECKPOINT` set, bit 21 = `FAULT_INCONSISTENT_FOOTER` set;
`fs/f2fs/f2fs.h:43-71`, `findings/fix-repro-opts.md:81-85`):

1. `FAULT_CHECKPOINT` fires only at `fs/f2fs/segment.c:431-432`
   (`f2fs_balance_fs`) and `fs/f2fs/gc.c:80-82` (background GC thread — timing
   nondeterministic vs the repro's synchronous ops).
2. On fire: `f2fs_stop_checkpoint()` (`fs/f2fs/super.c:4949-4958`) disarms all
   injection (`FAULT_ALL`, `:4955`) and `f2fs_handle_critical_error()` sets
   `CP_ERROR_FLAG` (`:4893`, reason `STOP_CP_REASON_FAULT_INJECT`=1,
   `include/linux/f2fs_fs.h:79-80`) and warns `Stopped filesystem due to
   reason: 1` (`super.c:4928`). The guard (patch lines 65-66) then suppresses
   both warn and flags at evict — correctly, per round-1 Blocker 1.
3. The other armed route to the same suppression: footer injection hit in the
   *writeback* path returns `-EFSCORRUPTED` from
   `f2fs_update_inode_cache()`, which goes to `stop_checkpoint`
   (`fs/f2fs/inode.c:769-776`), again setting CP error and suppressing the
   warn (`findings/fix-repro-opts.md` §2d table). Footer hits on *read* paths
   only set `SBI_NEED_FSCK` (`fs/f2fs/node.c:1585`, no CP flag) and do not
   suppress.
4. `time_to_inject` uses one shared per-sbi counter for *all* types
   (`f2fs.h:2160-2166`): which site receives the 174th increment — a harmless
   read-path footer vs the checkpoint site above — depends on the exact
   interleaving of repro ops with the async GC thread. Per-mount outcome is
   therefore a lottery, not a deterministic property of the patch.

So the warn is **reachable but not guaranteed**: the syzbot console proves a
guard-clear evict exists under this mask (no `Stopped filesystem` line before
the BUG, `fix-repro-opts.md:173-177`), but nothing in the patched kernel can
promise the warn string on any given repro iteration. A patched-kernel checker
that requires `"f2fs_evict_inode: inode is dirty"` will intermittently FAIL a
correct kernel (the iterations where injection stops the checkpoint first).

**Demanded fixes (checker/repro side; do NOT weaken the kernel guard to chase
the repro — that would reintroduce round-1 Blocker 1):**
- Patched-mode pass criterion must accept *either* the warn *or* evidence of
  guarded suppression (`Stopped filesystem due to reason: 1` fault-inject or
  `: 5` update-inode, `f2fs_fs.h:80,84`) with no BUG at `inode.c:988`.
- For a deterministic warn demonstration, run one diagnostic iteration with a
  footer-only mask (`fault_type=2097152`, bit 21 alone), which removes every
  stop-checkpoint-capable bit while keeping the read-path footer effect
  (already the fallback in `fix-repro-opts.md:324-327`).

## MAJOR 2 — `f2fs_warn_ratelimited` here shares one global bucket across all f2fs ratelimited messages; first-call semantics are safe, burst exhaustion is not disclosed

**Evidence.**

- `f2fs_warn_ratelimited` → `f2fs_printk(sbi, true, ...)`
  (`fs/f2fs/f2fs.h:2141-2142`) → `printk_ratelimited(...)` at a *single*
  expansion site inside `f2fs_printk` (`fs/f2fs/super.c:464-470`). The macro's
  `static DEFINE_RATELIMIT_STATE(_rs, ...)` (`include/linux/printk.h:698-706`)
  therefore lives in `f2fs_printk` and is shared by **every**
  `f2fs_warn/err/info_ratelimited` caller (36 call sites in-tree), across all
  mounts/sbis — including the footer path's `f2fs_info_ratelimited`
  "inject inconsistent footer" (`f2fs.h:2164`) and
  `f2fs_warn_ratelimited` "inconsistent node block" (`fs/f2fs/node.c:1586`)
  that fire in this very repro. The suppression notice, when it comes, even
  names the wrong function: `__func__` at the expansion site is
  `"f2fs_printk"` (`include/linux/ratelimit_types.h:46`,
  `lib/ratelimit.c:86-88`).
- Bucket: burst 10 per 5 s (`include/linux/ratelimit_types.h:9-10`). First
  call in a fresh window always prints (uninitialised state is seeded with
  `burst` then decremented to a pass, `lib/ratelimit.c:67-94`), so a true
  1-inode/1-mount repro on a quiet boot sees the warn. The 11th ratelimited
  f2fs message within 5 s — easily reached across the repro's repeated
  mount/inject cycles — silently drops it.
- Kernel-side consequence is benign and worth stating: suppression loses only
  the log text. `SBI_NEED_FSCK`/`SBI_IS_DIRTY` are set unconditionally after
  the warn call (patch lines 70-71), and `set_sbi_flag(SBI_NEED_FSCK)` still
  fires its tracepoint (`f2fs.h:2413-2418`). Safety persistence does not depend
  on the warn printing.
- Locking re-attack (prompt item 5): **no hazard.** `___ratelimit` takes only
  `raw_spin_trylock_irqsave` (`lib/ratelimit.c:60`), falls back to a lockless
  atomic check under contention (`:60-65`), and unlocks before `printk` is
  called (`printk.h:704-705`). At this call site no locks are held: VFS drops
  `inode->i_lock` before `->evict_inode` (`fs/inode.c:808-818`), delete-path
  locks are released before `f2fs_post_evict_inode` runs
  (`fs/f2fs/inode.c:915-917,966-967`), and the `DIRTY_META` spinlock is taken
  only afterwards inside `f2fs_inode_synced()` (`fs/f2fs/super.c:1950`). A
  permitted printk can still stall kswapd on a serial console, but the global
  10/5 s cap bounds exactly that.

**Demanded fix.** Keep the ratelimited call if desired — it is defensible now
that the guard bounds frequency — but the commit must disclose the tradeoff in
one clause (patch lines 38-39 currently say only "eviction also runs in
reclaim"): e.g. that the warn may be suppressed under the shared f2fs
ratelimit while the NEED_FSCK/IS_DIRTY flags are set regardless. Alternatively
revert to plain `f2fs_warn` like both delete-path precedents
(`fs/f2fs/inode.c:928,959`) now that the restored guard makes the storm case
impossible — pick one and justify it; the current text justifies neither
against the precedent.

## MAJOR 3 — Signed-off-by address still unverified (`contectforbusiness@proton.me`)

**Evidence.** Round-1 Minor 7 asked to verify the address; fix2 kept it
verbatim by instruction and documented the risk (`findings/fix2-patch.md:153-157`).
V3 is internally consistent — `From:` (patch line 1) == `Signed-off-by:` (patch
line 50) — which is why my checkpatch run shows 0 errors vs v2's nominal-author
ERROR. Consistency is not correctness: if "contect" is a typo for a
"contact" mailbox, the DCO trail points at a nonexistent address or, worse, a
stranger's `proton.me` account who registered that misspelling. No in-tree
evidence can resolve this; only the author can.

**Demanded fix.** Author confirms out-of-band that the exact address is theirs
and monitored; if not, correct both patch lines 1 and 50 together and re-run
checkpatch. Do not let "kept verbatim per task instruction" ship a
possibly-dead sign-off upstream.

## MINOR 1 — Commit message: remaining factual imprecisions (patch lines 3-50, line by line)

Verified accurate and **not** findings: void `f2fs_update_inode_cache` +
silent `-ENOENT` return (`fs/f2fs/inode.c:755,766-767`); `f2fs_write_inode`
returning 0 after it (`:810-813`); qualified "suppresses VFS re-dirtying"
(`fs/f2fs/super.c:1925-1928` + `fs/f2fs/inode.c:48-49` — correct, the
`sync=true` DIRTY_META listing at `super.c:1931-1934` is not VFS re-dirtying);
cp-error `-EIO` (`inode.c:798-799`) and CP-disabled `‑ENOSPC` (`:801-804`,
via `f2fs_is_checkpoint_ready`, `fs/f2fs/segment.h:734-744`) bullets;
"same condition that previously BUGged" (patch lines 25-27) matching the code;
persistence chain `SBI_IS_DIRTY` → `f2fs_put_super` checkpoint condition
(`fs/f2fs/super.c:2032-2033`) → `update_ckpt_flags` copying `CP_FSCK_FLAG`
(`fs/f2fs/checkpoint.c:1646-1647`); RO in-memory-only clause (patch lines
35-36) vs `-EROFS` at `checkpoint.c:1935-1936`; `f2fs_inode_synced` description
(unlink + clear, syncs nothing, `super.c:1946-1963`); `:877` scope sentence —
`f2fs_bug_on(sbi, get_dirty_pages(inode))` at `fs/f2fs/inode.c:877` indeed
follows `truncate_inode_pages_final()` at `:871` inside
`f2fs_pre_evict_inode()` (`:851`), a different invariant, and the title
(patch line 3) is now correctly scoped to `f2fs_post_evict_inode()`.

Remaining defects, each demanded fixed in the message text:

1. **Syzbot route/date conflation (patch lines 16-19).** "shows the crash on
   master a881f0a8 on 2026-12-09 via kswapd prune and via umount" attaches one
   master+date to both routes. The evidence base has the 2026-12-09/`a881f0a8`
   crash on the *kswapd* stack, and the `generic_shutdown_super` umount stack
   as a separate (older, undated-in-section) bug-page sample. Split the
   clauses or drop the shared date/master for the umount route.
2. **Citation drift.** Patch line 31 cites `fs/f2fs/checkpoint.c:1917` for
   re-dirtying; the `set_sbi_flag(sbi, SBI_IS_DIRTY)` is at `:1919`, condition
   at `:1917-1918` — cite `:1917-1919`. Patch lines 11-12 say "the NAT lookup
   in fs/f2fs/node.c" with no line; the `-ENOENT` for `NULL_ADDR`/`NEW_ADDR`
   is `fs/f2fs/node.c:1504-1508` (via `read_node_cache`, `node.c:1613`). Add it.
3. **CHECK_FS=n "matching" overstates sameness (patch line 27).** Under the
   guard, CHECK_FS=n used `WARN_ON` (unratelimited, with stack) +
   `SBI_NEED_FSCK` only (`fs/f2fs/f2fs.h:36-40`). V3 changes CHECK_FS=n
   behaviour too: ratelimited warn without stack, plus `SBI_IS_DIRTY`. The
   *effect* matches; say "matching the CHECK_FS=n tolerance (warn + NEED_FSCK
   under the guard), now also setting IS_DIRTY for persistence" instead of
   implying identity.
4. **RO semantics under-said (patch lines 35-36).** State explicitly that the
   warn still fires on RO (guard does not exclude `sb_rdonly`) and only
   persistence is lost — that warn may be the *only* signal on RO, which is a
   deliberate choice a reviewer will ask about. (Setting `SBI_IS_DIRTY` on RO
   is otherwise harmless: `f2fs_write_checkpoint` returns `-EROFS` before any
   state change, `checkpoint.c:1935-1936`.)

## MINOR 2 — `Fixes:` WARNING (checkpatch exit 1): do not add `acff9409dd40` on current evidence; add one explanatory clause instead

My own runs confirm fix2's claim precisely: **0 ERRORs** with and without
`--strict`; exit 1 is solely this WARNING. Upstream treats checkpatch warnings
as reviewable, not gating, so leaving it is acceptable *if explained*. Adding
`Fixes: acff9409dd40...` ("Revert 'f2fs: remove unreachable lazytime mount
option parsing'") is **not** justified on the present bisect quality:

- The tag rests on an automated syzbot cause-bisect for a crash that is
  demonstrably racy (shared-counter fault injection + kswapd timing, MAJOR 1
  above). Crash/no-crash bisection under that nondeterminism can land on any
  commit that perturbs timing/config.
- Mechanistically the revert introduced neither the `FI_DIRTY_INODE` BUG_ON,
  the silent `-ENOENT`, nor the guard; at most it re-exposed the lazytime
  dirty-without-writeback window. Tagging it would direct stable backports at
  a tree-state predicate ("revert present") rather than at the defective code
  this patch actually changes, and implies the revert was a mistake, which
  nobody has argued.
- `findings/fix2-patch.md:134` calls the bisect "dubious" but gives no reason;
  the message should carry the reason, not the adjective.

**Demanded fix.** Keep the WARNING, add one body clause: syzbot's cause-bisect
points at `acff9409dd40`, not tagged `Fixes:` because the bisect is
crash-racy and the commit re-exposed rather than introduced the state. Add a
proven `Fixes:` only after a deterministic repro (same image/opts, repeated
good/bad runs across the parent/child pair).

## MINOR 3 — `SBI_IS_DIRTY` side effects beyond `put_super` are real but undisclosed; one concurrent-checkpoint race delays (not loses) persistence

Prompt items 1/5 asked specifically about `set_sbi_flag` side effects and
double-flag ordering. Findings:

- **Consumers of `SBI_IS_DIRTY` are exactly:** `f2fs_put_super` checkpoint
  condition (`fs/f2fs/super.c:2032`), `kill_f2fs_super` pre-evict checkpoint
  (`:5776`), the checkpoint shortcut (`fs/f2fs/checkpoint.c:1948-1951` — a set
  bit forces a full checkpoint instead of the FASTBOOT/SYNC/DISCARD skip), and
  `f2fs_freeze` returning `-EINVAL` when set (`fs/f2fs/super.c:2181-2182`).
  The last is the only user-visible cost of setting it at arbitrary evict time
  (live kswapd prune, not just umount): a shrinker eviction racing a freeze
  can make that one freeze attempt fail spuriously until the next checkpoint
  clears the bit (`checkpoint.c:1903`). Transient and self-healing, and the
  unconditional set is the right tradeoff (gating on `SBI_IS_CLOSE` would
  reopen round-1 Blocker 2 for live-evicted inodes whose fs was otherwise
  clean). Demand: one clause in the message acknowledging `SBI_IS_DIRTY` is
  the superblock-dirty state, not a put_super-only token.
- **Ordering vs a concurrent checkpoint is safe, with a narrow delay window.**
  NEED_FSCK-first (patch lines 70-71) is the good order: a checkpoint whose
  `update_ckpt_flags` (`checkpoint.c:1813,1619-1647`, under `cp_lock`) lands
  between the two `set_bit`s still copies `CP_FSCK_FLAG`.
  `set_sbi_flag` itself is a bare `set_bit` plus, for NEED_FSCK only, an
  unconditional `f2fs_fault_report` tracepoint (`fs/f2fs/f2fs.h:2408-2418`) —
  note this fires per dirty inode evicted, unratelimited, even if the bit was
  already set (same behaviour as the CHECK_FS=n macro and both delete-path
  precedents; under the restored guard frequency is bounded to genuinely
  anomalous evictions, so this is a note, not a demanded change).
  The residual race: an eviction landing after `update_ckpt_flags` (`:1813`)
  but before `clear_sbi_flag(SBI_IS_DIRTY)` (`:1903`) of an in-flight
  checkpoint has its `IS_DIRTY` cleared without `CP_FSCK_FLAG` written, and
  the re-dirty check at `:1917-1919` only re-sets it for dirty node/IMETA
  caches, not for NEED_FSCK. `SBI_NEED_FSCK` itself is never cleared in-kernel
  (only at init, `super.c:4563`), and on umount the lost bit is rescued
  anyway: live checkpoints clear `CP_UMOUNT_FLAG` (`checkpoint.c:1634`), so
  both kill/put_super conditions (`super.c:5776,2032`) fire the checkpoint
  that persists it. Only a crash inside that window loses it — the same
  crash-before-signal loss the message already discloses (patch lines 42-44),
  so no code change demanded; the message claim is correctly scoped to
  "makes put_super run a checkpoint", not a persistence guarantee.

## Verified, not findings (searched for breakage, none found)

- **Guard/RO/CP-disabled states:** warn+flags fire only under
  `!f2fs_cp_error && !SBI_CP_DISABLED` (patch lines 65-66), identical to the
  old BUG condition (`fs/f2fs/inode.c:986-988`). `SBI_CP_DISABLED_QUICK` is
  correctly *not* excluded — it does not disable checkpoints
  (`checkpoint.c:1938`, `fs/f2fs/segment.h:736-737` key on `SBI_CP_DISABLED`
  only). RO is not excluded and never was; on RO the flags are in-memory only
  (Minor 1.4), no state corruption (`checkpoint.c:1935-1936`).
- **Guard TOCTOU:** `f2fs_cp_error` reads `ckpt_flags` unlocked
  (`f2fs.h:3847-3850,2450-2452`) — pre-existing in the original BUG site; a
  stop-checkpoint landing mid-block at worst sets flags on a stopped fs whose
  checkpoint then returns `-EIO` (`checkpoint.c:1952-1954`). Not introduced.
- **Ordering vs `f2fs_inode_synced()`:** check-then-clear preserved; the
  unconditional call below (originally `fs/f2fs/inode.c:994`, shifted +6 in the
  patched file) still unlinks DIRTY_META and clears `FI_DIRTY_INODE`
  (`fs/f2fs/super.c:1946-1963`) under `I_FREEING` exclusivity — no concurrent
  re-dirty race, no double-warn on delete routes (they clear the flag first,
  `inode.c:931,962`).
- **sbi lifetime:** `F2FS_I_SB(inode)` and `sbi->sb->s_id` in the ratelimited
  printk (`super.c:467`) are safe at evict — sbi is freed only in
  `kill_f2fs_super` after `kill_block_super` (evictions + `put_super`)
  completes (`super.c:5788-5796`).
- **Return semantics:** `f2fs_post_evict_inode`/`f2fs_evict_inode` are `void`;
  removing the BUG changes no errno propagation. Eviction proceeding to
  node-cache invalidation and record work after the warn is the intended,
  precedent-backed path.
- **Style:** continuation indent (patch lines 68-69, 4 tabs + 6 spaces) is
  checkpatch-canonical for the 21-char name — my `--strict` run reports
  0 checks, corroborating fix2. The literal `"f2fs_evict_inode: ..."` string
  mismatches the immediate function name by design (matches both precedents'
  grep identity, round-1 Minor 6); accepted, not a finding.

---

## Verdict: FIX-FIRST

Kernel logic: ship-shape — round-1 Blockers 1-2 and Majors 3-5 are genuinely
fixed in v3, and no new correctness hole was found in the guard, flags,
locking, lifetime, or ordering. Do not ship the artifact as-is: BLOCKER 1
(regenerate as a sendable format-patch email), MAJOR 3 (author confirms the
sign-off address), MAJOR 1/2 + Minors 1-3 (checker pass-criteria that accept
guarded suppression, ratelimit-suppression disclosure, message cite/clause
fixes, `Fixes:` explanation instead of tag). All are message/format/test-side
fixes; none requires changing the hunk itself.
