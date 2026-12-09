# AUDIT 1 — kernel patch correctness: `patches/f2fs-evict-fix.patch`

Auditor posture: patch assumed broken until proven otherwise. Tree audited:
`linux/` HEAD `36727e33dc6a` (read-only; `git apply --check` clean, exit 0 — the
hunk applies, which is the only thing verified in the patch's favour besides the
items under "Verified, not findings" below).

Patch under audit: replaces, in `f2fs_post_evict_inode()`
(`fs/f2fs/inode.c:986-988`), the guarded `f2fs_bug_on(FI_DIRTY_INODE)` with an
unguarded warn + `SBI_NEED_FSCK`. Core direction (don't panic at evict on this
state) is defensible and precedented. The shipped form is not.

---

## BLOCKER 1 — Dropping the `!f2fs_cp_error && !SBI_CP_DISABLED` guard converts an intentionally-suppressed expected state into a spurious warn storm; commit's equivalence claim is false

**Evidence**
- Original guard, `fs/f2fs/inode.c:986-988`:
  `if (likely(!f2fs_cp_error(sbi) && !is_sbi_flag_set(sbi, SBI_CP_DISABLED))) f2fs_bug_on(...)`.
  The authors deliberately excluded two states from even CHECK_FS=n's
  WARN+NEED_FSCK (`fs/f2fs/f2fs.h:36-40`).
- In `f2fs_cp_error` state, dirty-at-evict is *expected by construction*:
  `f2fs_write_inode()` returns `-EIO` without clearing `FI_DIRTY_INODE`
  (`fs/f2fs/inode.c:798-799`; `f2fs_cp_error` = `CP_ERROR_FLAG`,
  `fs/f2fs/f2fs.h:3847-3850`; set via `f2fs_stop_checkpoint`,
  `fs/f2fs/super.c:4949-4958`).
- In `SBI_CP_DISABLED` + no-space state it is likewise expected:
  `f2fs_write_inode()` returns `-ENOSPC` after re-dirtying
  (`fs/f2fs/inode.c:801-804`); checkpoint-not-ready under CP-disabled is
  `fs/f2fs/segment.h:734-744`.
- The cited delete-path precedent has *no* such guard
  (`fs/f2fs/inode.c:927-932` ENOENT site; `:958-964` error site), but it is
  reached only after a *failed deletion* (`f2fs_truncate()` error `:906-913`,
  or `f2fs_remove_inode_cache()` failure `:915-916`, or ENOENT there). Dirty
  there is post-failure anomaly in a dying inode — not normal live operation
  with checkpointing stopped. The precedent does not transfer.

**Concrete failure scenario**
Device/checkpoint error stops the checkpoint; thousands of inodes remain
`FI_DIRTY_INODE` (per `:798-799`). Umount `evict_inodes()` then walks every
one. Pre-patch: silent, by design. Post-patch: one unratelimited `f2fs_warn`
plus one `f2fs_fault_report` tracepoint (`fs/f2fs/f2fs.h:2413-2418`,
`fs/f2fs/super.c:4943-4947`) *per inode*, to a serial console, during
shutdown — on an fs that is already stopped and already maximally diagnosed.
Same, minus the error, for CP-disabled+ENOSPC eviction floods.

**Commit-message consequence:** patch lines 15-16 (`with CHECK_FS=n the
identical state is already tolerated as WARN + SBI_NEED_FSCK`) are false as
written: under the guard, CHECK_FS=n tolerates these states *silently*, with
no WARN and no NEED_FSCK. The patch is therefore not "merely" de-panicking
CHECK_FS=y behaviour; it widens warn+flag into two states it previously
excluded. That false premise is the patch's stated justification.

**Correction demanded:** restore the guard around the warn, e.g. warn only
under `likely(!f2fs_cp_error(sbi) && !is_sbi_flag_set(sbi, SBI_CP_DISABLED))`
(replacing `f2fs_bug_on`, keeping the `likely()`), and state explicitly in the
message what happens (warn? flag? neither?) in cp-error/CP-disabled/RO
states and why. If a warn outside the guard is truly wanted, use
`f2fs_warn_ratelimited` (`fs/f2fs/f2fs.h:2141-2142`) and say so. Do not ship
the blanket guard drop with the current justification.

## BLOCKER 2 — `SBI_NEED_FSCK` set at evict time is not guaranteed to reach disk; on the proven umount route it can be silently lost

**Evidence — the full trace the commit omits**
- `SBI_NEED_FSCK` is only an in-memory bit (`fs/f2fs/f2fs.h:1480,2408-2418`;
  setting it fires a tracepoint only — `set_sbi_flag` does **not** set
  `SBI_IS_DIRTY`).
- It reaches disk only inside `update_ckpt_flags()` during a checkpoint write
  (`fs/f2fs/checkpoint.c:1646-1647` → `CP_FSCK_FLAG`), and is restored at next
  mount from that on-disk flag (`fs/f2fs/super.c:5379-5380`).
- Umount order: `kill_f2fs_super()` writes its checkpoint *before* eviction
  (`fs/f2fs/super.c:5776-5782`), then `generic_shutdown_super()` evicts
  (`fs/super.c:702,709`) and only then calls `put_super`
  (`fs/super.c:722-723`). `f2fs_put_super()` writes a second checkpoint only
  if `SBI_IS_DIRTY` is set or `CP_UMOUNT_FLAG` is clear
  (`fs/f2fs/super.c:2032-2039`).
- A completed checkpoint *clears* `SBI_IS_DIRTY` (`fs/f2fs/checkpoint.c:1903`)
  and *sets* `CP_UMOUNT_FLAG` (`fs/f2fs/checkpoint.c:1631-1632`). So after the
  pre-evict checkpoint, both halves of the put_super condition are false.
- RO / CP-disabled / cp-error make persistence impossible outright:
  `f2fs_write_checkpoint()` early-returns `-EROFS` on RO
  (`fs/f2fs/checkpoint.c:1935-1936`), `0` when CP-disabled
  (`:1938-1940`), `-EIO` on cp-error (`:1952-1954`) — `update_ckpt_flags`
  never runs.
- The flag is sometimes rescued incidentally (e.g. checkpoint-end re-dirty at
  `fs/f2fs/checkpoint.c:1917-1919` if DIRTY caches survive), but that depends
  on list membership/counters, is nowhere argued in the commit, and does not
  hold for e.g. a `sync=false`-dirtied inode (`fs/f2fs/super.c:1931-1934`
  only queues to DIRTY_META when `sync` is true).

**Concrete failure scenario**
Clean-mounted fs (on-disk `CP_UMOUNT_FLAG` set from previous umount,
`SBI_IS_DIRTY` clear, `I_DIRTY` lazytime atime dirties an inode,
`FI_DIRTY_INODE` set). Umount: pre-evict checkpoint skipped (clean +
CP_UMOUNT, `fs/f2fs/super.c:5776`); evict sets NEED_FSCK in memory;
put_super skips its checkpoint (clean + CP_UMOUNT,
`fs/f2fs/super.c:2032`); sbi freed (`fs/f2fs/super.c:5790-5796`). Next mount
never sees `CP_FSCK_FLAG`. The metadata loss the BUG used to scream about is
now dropped *silently* — worse than noisy, because the commit claims NEED_FSCK
is the safety net replacing the panic. The delete-path precedent has the same
latent hole; copying it uncritically does not fix it.

**Correction demanded:** when setting `SBI_NEED_FSCK` here, also
`set_sbi_flag(sbi, SBI_IS_DIRTY)` (pattern precedent:
`fs/f2fs/checkpoint.c:1917-1919`; `fs/f2fs/file.c:2579-2581`), so
put_super's condition (`fs/f2fs/super.c:2032`) fires and the flag is copied
to disk. Additionally state in the commit what NEED_FSCK means in RO /
cp-error / CP-disabled states where no checkpoint can write it, or handle
those states explicitly. Prove the umount-route persistence with a trace or
test in the resubmission; "precedent does it" is not proof.

## MAJOR 3 — Commit message: root-cause narrative overclaims; several statements are wrong or unproven

Each item must be fixed in the resubmitted message. Evidence base:
`findings/fresh-f2fs.md:85-106` itself classifies the producing route and
evicted ino as *inferred, not proven* (confidence medium-low), while the
patch presents them as established fact.

1. **"f2fs_update_inode_cache() returns -ENOENT" (patch:6)** — wrong.
   `f2fs_update_inode_cache()` returns `void` (`fs/f2fs/inode.c:755`); the
   internal cache lookup returns `-ENOENT` (`fs/f2fs/node.c:1504-1508`,
   NAT `NULL_ADDR`/`NEW_ADDR`) and the caller silently `return`s
   (`fs/f2fs/inode.c:766-767`). Also "truncated node block" is one possible
   cause of NULL/NEW_ADDR, not the proven one for this crash.
2. **"the VFS clears I_DIRTY on success" (patch:7-8)** — misleading.
   `f2fs_write_inode()` returns `0` unconditionally after
   `f2fs_update_inode_cache()` (`fs/f2fs/inode.c:810-813`) regardless of the
   silent ENOENT bail-out. It is not VFS success; it is f2fs falsely
   reporting success. Rewrite accordingly.
3. **"the inode is never re-queued" (patch:9-10)** — false absolute.
   `f2fs_inode_dirtied()` short-circuits the *stat/flag* path
   (`fs/f2fs/super.c:1925-1928`) and `f2fs_mark_inode_dirty_sync()` then skips
   VFS `mark_inode_dirty_sync` (`fs/f2fs/inode.c:48-49`), but with
   `sync=true` the inode is still added to the DIRTY_META list if unlisted
   (`fs/f2fs/super.c:1931-1934`), and checkpoint re-processes it
   (`fs/f2fs/checkpoint.c:1441-1445`). Qualify to "VFS re-dirtying is
   suppressed".
   Note also that `f2fs_update_inode_cache()` has non-writeback callers
   (checkpoint `fs/f2fs/checkpoint.c:944,1445`); the message's writeback-only
   framing is incomplete.
4. **"The same state is reached when an inode is evicted by the icache
   shrinker before its writeback ever ran" (patch:10-11)** — asserted, not
   proven. VFS evict waits for writeback (`fs/inode.c:817`) and syncs
   metadata writeback for linked inodes before `evict_inode`
   (`fs/inode.c:824-829`), so this route needs a specific mechanism (which
   dirty state without `I_METADATA_WRITEBACK`?) — none is given. Downgrade to
   "may also be reached" or supply the trace. (The kswapd-prune *caller* is
   proven, `findings/fresh-f2fs.md:34-42`; the pre-writeback *mechanism* is
   not.)
5. **"syncing the inode metadata list" (patch:19)** — misdescription.
   `f2fs_inode_synced()` does not sync/write anything; it unlinks the inode
   from DIRTY_META and clears the flag, discarding the unsynced update
   (`fs/f2fs/super.c:1946-1962`). The two precedent sites are also distinct
   and must be described distinctly: ENOENT-remove-cache
   (`fs/f2fs/inode.c:919-933`, message "inconsistent node id") vs
   truncate+update failure (`fs/f2fs/inode.c:953-964`). "Do the same here"
   (patch:20) is also imprecise: the patch does not call
   `f2fs_inode_synced()` in its block (it relies on the unconditional one at
   `fs/f2fs/inode.c:994` — fine, but say that), and its message differs from
   both precedents (see Minor 6).
6. **"still crashing on current master" (patch:15)** — undated and
   unverifiable as written. The evidence is: syzbot crash 2026-12-09 on
   `a881f0a88e12`, local tip `36727e33dc6a` still has the BUG
   (`findings/fresh-f2fs.md:9-18`). Date it or drop it.

**Correction demanded:** rewrite the message with the guard honestly
described, the ENOENT producer described accurately (void caller, internal
-ENOENT, inferred route), "never re-queued" qualified, prune-before-writeback
mechanism either proven or hedged, precedents cited by site, and the
NEED_FSCK persistence story (Blocker 2) stated. A maintainer will reject the
current text on facts alone.

## MAJOR 4 — Unratelimited `f2fs_warn` in reclaim/evict context: no deadlock found, but unbounded printk is a reclaim-path hazard

**Evidence**
- `f2fs_warn` is `f2fs_printk(sbi, false, ...)` (`fs/f2fs/f2fs.h:2130-2131`)
  → plain `printk` (`fs/f2fs/super.c:471-477`); the ratelimited variant exists
  and is not used (`fs/f2fs/f2fs.h:2141-2142`, `fs/f2fs/super.c:464-470`).
- Per-call safety in evict context: **no sleeping/locking hazard found.**
  VFS drops `inode->i_lock` before `op->evict_inode` (`fs/inode.c:808-829`),
  `dispose_list()` `cond_resched()`s between inodes (`fs/inode.c:863-873`),
  the delete path already `f2fs_warn`s in this same stack
  (`fs/f2fs/inode.c:928,959`), and `f2fs_post_evict_inode` already sleeps
  (`mempool_alloc(..., GFP_NOFS)`, `fs/f2fs/inode.c:1018`). `sbi->sb->s_id`
  access in printk (`fs/f2fs/super.c:473`) is safe here: sbi/sb outlive
  eviction (freed only in `kill_f2fs_super`, `fs/f2fs/super.c:5790-5796`,
  after `put_super`).
- The hazard is *rate*: this branch fires per dirty inode evicted, including
  from kswapd `prune_icache_sb` (proven caller,
  `findings/fresh-f2fs.md:40-42`), and — per Blocker 1 — now also in mass
  cp-error/CP-disabled evictions where the delete-path precedents never fire
  at this frequency. Serial-console printk in reclaim stalls kswapd and
  contends the console lock per inode.

**Correction demanded:** `f2fs_warn_ratelimited`, or restore the Blocker-1
guard so frequency is bounded to genuinely anomalous evictions. Either way,
justify the choice in the commit. (This is secondary to Blocker 1; fixing
the guard largely moots it.)

## MAJOR 5 — Scope: patch stops the panic at this line for all producers, but fixes no producer and claims more than it covers

**Evidence**
- Completeness at the BUG site: `fs/f2fs/inode.c:988` is the *only*
  `f2fs_bug_on(..., FI_DIRTY_INODE)` in the tree (other `FI_DIRTY_INODE` uses:
  `fs/f2fs/inode.c:791,927,958`; `fs/f2fs/checkpoint.c:1444`;
  `fs/f2fs/node.c:1989,2052`; `fs/f2fs/super.c:1925-1959` — none is a BUG).
  `f2fs_evict_inode()` unconditionally calls `f2fs_post_evict_inode()`
  (`fs/f2fs/inode.c:1049`), so any ENOENT / ENOSPC-cp-not-ready
  (`fs/f2fs/inode.c:801-804`) / prune route that reaches eviction with the
  flag set now warns instead of panicking. That part of the claim holds.
- What it does not do: the silent producer remains. An ENOENT-stranded inode
  that stays cached loses its metadata update with no signal until eviction;
  a crash/power-loss before eviction records no NEED_FSCK from this inode at
  all (checkpoint retry at `fs/f2fs/checkpoint.c:1444-1445` is again silent
  ENOENT). The findings' optional (b′) warn at `-ENOENT`
  (`findings/fresh-f2fs.md:157-161`) was dropped without a word of
  explanation in the commit.
- Title overreach: "don't BUG on dirty inode at eviction time" — the adjacent
  `f2fs_bug_on(sbi, get_dirty_pages(inode))` in `f2fs_pre_evict_inode`
  (`fs/f2fs/inode.c:877`) is untouched. It is plausibly unreachable after
  `truncate_inode_pages_final()` (`fs/f2fs/inode.c:871`) and VFS's writeback
  wait (`fs/inode.c:817`), but the commit neither says so nor scopes the title.

**Correction demanded:** either add the (b′) warn+NEED_FSCK at the
`-ENOENT` site (`fs/f2fs/inode.c:766-767`) with rationale, or state explicitly
why evict-time-only signalling is sufficient (incl. crash-before-evict);
and scope the title/commit to `f2fs_post_evict_inode()`'s check, addressing
`:877` in one sentence.

## MINOR 6 — Warn text inconsistent with both precedents it claims to copy

Patch: `"%s: inode is dirty, ino=%llx", __func__` → renders
`f2fs_post_evict_inode: inode is dirty, ino=...`. Precedents render
`f2fs_evict_inode: inode is dirty, ino:%llu` (`fs/f2fs/inode.c:960`) and
`f2fs_evict_inode: inconsistent node id, ino:%llu` (`fs/f2fs/inode.c:929`).
`%llx` with `i_ino` itself is idiomatic in this file (e.g.
`fs/f2fs/inode.c:216,275`) and not a defect. **Demand:** match the
precedent string exactly (literal `f2fs_evict_inode:`, `ino:%llu`) so log
grep/syzbot matching sees one condition, or justify the divergence.

## MINOR 7 — Trailer hygiene

- `Signed-off-by: Vaibhav Agarwal <contectforbusiness@proton.me>` (patch:25):
  "contect" reads as a misspelling of "contact". Confirm the exact address
  matches the submission From:; a typo'd sign-off is a dead DCO trail.
  **Demand:** verify/correct.
- `Reported-by:`/`Closes:` for extid `5c81eb8c0a380fa578b5` (patch:23-24) are
  present and consistent with `findings/fresh-f2fs.md:1`. No change demanded
  there.

## MINOR 8 — Style: passes manual checkpatch-strict assessment (no perl on host; assessed by hand)

- Added line 42 of the patch file: 2 tabs + 71 chars = visual column 87 ≤ 100.
  Tabs used, no space-indent in added lines, no trailing whitespace on added
  lines (the two trailing-space hits are standard single-space diff context
  blank lines).
- Subject 47 chars; commit body lines ≤ ~68 chars; single file, minimal hunk.
- No other checkpatch-strict complaints identified manually. This item is
  closed; it does not offset Blockers 1-2.

---

## Verified, not findings (searched for breakage, none found)

- **DIRTY_META cleanup / leak / UAF:** patch does not touch the unconditional
  `f2fs_inode_synced(inode)` at `fs/f2fs/inode.c:994`; that helper (under
  `inode_lock[DIRTY_META]` spinlock) unlinks `gdirty_list`, decrements
  `F2FS_DIRTY_IMETA`, clears `FI_DIRTY_INODE`/`FI_AUTO_RECOVER`
  (`fs/f2fs/super.c:1946-1962`) and is idempotent when already synced
  (`:1951-1954`). Check-before-clear ordering in the patch is safe; eviction
  is under `I_FREEING` exclusivity (`fs/inode.c:802,905`), so no concurrent
  re-dirty race between check and `:994`. Deleted-inode routes clear the flag
  earlier (`fs/f2fs/inode.c:931,962`), so no double-warn there.
- **Locking/sleeping in warn path:** none found — see Major 4 evidence.
- **Applicability:** `git apply --check` against local HEAD succeeds.

## Verdict

FIX-FIRST
