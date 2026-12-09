# hfsplus deadlock verification — `possible deadlock in hfsplus_file_extend`

- Syzbot: `possible deadlock in hfsplus_file_extend (2)`, extid `4cba2fd444e9a16ae758`,
  fetched 2026-12-10 from https://syzkaller.appspot.com/bug?extid=4cba2fd444e9a16ae758
- Status at fetch: upstream open, reported 2024-11-11, prio normal, C + syz repros,
  **1200 crashes**, first 762d ago, last 2d03h ago. Cause bisect: oldest release.
  Fix bisect: failed. Discussions: 11 (original thread + 10 monthly hfs reports,
  latest Dec 2026) — no `[PATCH]` thread (see Duplicate check).
- Code audited read-only: `linux/fs/hfsplus/**` (line numbers below are this tree).
  Prior inputs: `findings/fresh-syzbot.md` rank 5, `findings/fresh-legacyfs.md` Candidate 2.
  No build/run/commit performed; verification is static trace + fetched syzbot stacks.

## 0. Correction to the prior framing (load-bearing)

The two prior analyses describe **two different syzbot bugs**, and the task prompt merges them:

1. **This extid (`4cba…`, `hfsplus_file_extend`)** — its sample stack (both the 2024-11-11
   original and the current 6.16.0-rc7 sample on the bug page) is a
   `WARNING: possible recursive locking detected` where one task, already holding
   **inode A's** `extents_lock`, tries to acquire **inode B's** `extents_lock`
   (different addresses, same `+0x108` offset: e.g. trying `ffff888024c60108`,
   holding `ffff88807a138108`). Path: `file_extend(A)` → `ext_read_extent(A)` →
   dirty write-out → `hfs_bmap_reserve(ext_tree)` → `file_extend(ext_tree inode)`.
2. **Sibling extid `b6ccd31787585244a855` (`possible deadlock in hfsplus_block_allocate`, 457 crashes)**
   — the AB-BA `extents_lock → alloc_mutex` vs `alloc_mutex → extents_lock` circular
   report analyzed in fresh-legacyfs Candidate 2.

Both stem from the same design flaw — `extents_lock` held across btree-reserve and
block-allocate calls that take other extents locks / `alloc_mutex` — but a fix for
only one signature does **not** close the other bug page. The fix below is scoped
accordingly (§3).

Lock inventory (verified): `extents_lock` is **per-inode** (`hfsplus_fs.h:194`, state it
protects at `:184-194`; `mutex_init` at `inode.c:494` and `super.c:86`; **no**
`lockdep_set_subclass`/`lockdep_set_class`/nested annotation anywhere in
`fs/hfsplus/**`, so lockdep merges all instances into one class). `alloc_mutex` is
**global per-sb** (`hfsplus_fs.h:138-140`, protects `free_blocks`; init `super.c:464`).
`tree_lock` is per-btree with explicit subclasses (`hfsplus_fs.h:33-38`, `:551-569`;
taken nested at `bfind.c:29-30`) — the precedent this driver already uses for tree
locks but not for `extents_lock`.

## 1. Both lock chains, every acquisition in order

### Chain R — this extid's sample (recursive-class, A.extents → EXT.extents)

Current sample (pwrite path, 6.16.0-rc7 stack; lines shifted -1 vs this tree):

```
vfs_write → generic_file_write_iter            [sb_writers, inode i_mutex held]
→ hfsplus_write_begin            inode.c:56
→ cont_write_begin → __block_write_begin_int → hfsplus_get_block(user_inode)
    → hfsplus_file_extend(user)  extents.c:249   (before any extents lock)
        LOCK user.extents_lock   extents.c:457
        → hfsplus_ext_read_extent(user, alloc_blocks)  extents.c:461
            → hfs_find_init(ext_tree)            extents.c:220 → LOCK ext tree_lock  bfind.c:29-30
            → __hfsplus_ext_cache_extent         extents.c:222  (WARN_ON locked :187)
                → __hfsplus_ext_write_extent     extents.c:190  (WARN_ON locked :93)
                    [extent_state & NEW branch]
                    → hfs_bmap_reserve(ext_tree, depth+1)  extents.c:104
                        (lockdep_assert_held tree_lock   btree.c:509)
                        → hfsplus_file_extend(ext_tree->inode)  btree.c:515
                            LOCK ext_tree.extents_lock   extents.c:457   ✱ SPLAT
```

Original 2024-11-11 stack (same lock edge, setxattr entry): `lsetxattr(trusted) →
inode_lock → __hfsplus_setxattr` (`xattr.c:371` find_init cat_tree: LOCK cat
`tree_lock`; `:453`) → `hfsplus_create_attr` (`attributes.c:283` find_init:
LOCK attr `tree_lock`; `:288` reserve(attr)) → `file_extend(attr_file)` (:515→457:
LOCK attr.extents) → `ext_read_extent(attr)` (:461→220: LOCK ext `tree_lock/1`) →
`__cache_extent:190` → `__write_extent:104` reserve(ext) → `file_extend(ext)` →
LOCK ext.extents at `:457` ✱ splat. Held list in that report confirms the order:
cat tree_lock, attr tree_lock, ext tree_lock, attr extents_lock — then ext
extents_lock attempted. Trying/held addresses `…422d0108` / `…422d0e88`: again two
distinct inode objects (attr_file vs extents-tree inode).

### Chain A — sibling AB-BA (extents_lock → alloc_mutex), and its reverse edge

Forward edge (any inode I):

```
hfsplus_file_extend(I)  LOCK I.extents_lock          extents.c:457
[:461 ext_read_extent(I) may first nest I→EXT as in Chain R]
→ hfsplus_block_allocate(sb, total_blocks, goal, &len)  extents.c:468 (retry :470)
    LOCK sbi->alloc_mutex                            bitmap.c:35
    → read_mapping_page(alloc_file->i_mapping, …)    bitmap.c:37 (and :81, :132)
```

Reverse edge (alloc-file path; sibling sample's "existing dependency chain #1"):

```
hfsplus_block_allocate  LOCK alloc_mutex             bitmap.c:35
→ read_mapping_page(alloc_file)                     bitmap.c:37
  → hfsplus_read_folio → block_read_full_folio(get_block)   inode.c:28
    [only on pagecache miss, and only if ablock >= alloc_file.first_blocks;
     first-extents shortcut at extents.c:256 otherwise]
    → hfsplus_get_block(alloc_file)  LOCK alloc.extents_lock  extents.c:264
      → hfsplus_ext_read_extent(alloc)                    extents.c:272 → :220 find_init (LOCK ext tree_lock)
        → __hfsplus_ext_cache_extent                      extents.c:222
          → __hfsplus_ext_write_extent (if alloc cached dirty)  extents.c:190
            → hfs_bmap_reserve(ext_tree)                  extents.c:104
              → hfsplus_file_extend(ext_tree inode)       btree.c:515
                LOCK ext.extents_lock                     extents.c:457
                → hfsplus_block_allocate                  extents.c:468
                  LOCK alloc_mutex                        bitmap.c:35   ✱ recursive alloc_mutex
```

Same reverse edge exists in `hfsplus_block_free` (`bitmap.c:182` lock, `:185` read;
callers under extents lock: `extents.c:364,374` via `hfsplus_free_extents`, reached
from `hfsplus_file_truncate` holding `extents.c:579` lock). `hfsplus_get_block`
also reaches `file_extend(I)` at `:249` unlocked (extend-before-lock), and
`inode.c:196-206` wires tree inodes to `hfsplus_btree_aops` while the alloc file
uses `hfsplus_aops` (`super.c:35,43`; alloc inode loaded `super.c:567`). Note the
deliberate guard at `extents.c:261-262`: `get_block` for the extents-tree inode
beyond first extents returns `-EIO` instead of locking — this blocks the
mapping-read route to EXT self-nesting, but **not** the internal
`file_extend(EXT) → ext_read_extent(EXT)` route at `:461` (see §2).

Sibling splat instance: `mkdir → … → hfsplus_create_attributes_file →
file_extend(attr_file)` (`xattr.c:277`) holding attr.extents (`:457`) trying
`alloc_mutex` (`bitmap.c:35`), against the recorded reverse edge above.

## 2. Genuine deadlock vs lockdep false positive — by instance pair

Lockdep merges all `extents_lock` instances into one class, so it reports cycles
and recursion whenever *classes* nest in both orders, regardless of instance.
Real blocking is per-instance. Case split:

| Case | Instances | Verdict |
|---|---|---|
| Chain R, I=user/attr/cat → EXT.extents | different mutexes; no path EXT→I.extents exists | **False positive as deadlock.** Acquisition succeeds, work proceeds. Splat is "missing nesting notation" — but it correctly flags that `extents_lock` is held across a reserve that extends a second inode. |
| Class AB-BA: I.extents→alloc_mutex (I≠alloc_file) vs alloc_mutex→alloc.extents | different extents instances; alloc path never waits on I.extents | **False positive as a 2-task cycle.** I's task just waits for alloc bitmap I/O to finish. This is the pair in the sibling splat (attr vs alloc). |
| alloc.extents ↔ alloc_mutex, 2 tasks | **same instances** | **Genuine deadlock.** T1: `get_block(alloc_file)` holds alloc.extents (`:264`), dirty cached extent → reserve → `file_extend(ext)` → waits alloc_mutex. T2: holds alloc_mutex (`bitmap.c:35`), bitmap page miss beyond alloc first extents → waits alloc.extents (`:264`). Requires: alloc bitmap page beyond `first_blocks` (:256 bypass), pagecache miss, alloc cached extent dirty, ext_tree `free_nodes < depth+1` (`extents.c:104`/`btree.c:514`). Reachable via writeback/`filemap_write_and_wait` of alloc_file (`inode.c:423`, `super.c:272`) racing any `block_allocate`/`block_free`. |
| alloc_mutex self-loop, 1 task | same instance twice | **Genuine self-deadlock** under the same conditions as above, single-threaded: alloc_mutex → alloc.extents → ext.extents → alloc_mutex (Chain A reverse). No second task needed; this also stalls every other `file_extend` waiter forever. |
| EXT → EXT self-loop, 1 task | same instance twice | **Genuine latent self-deadlock.** `file_extend(ext)` holds ext.extents (`:457`) → `:461 ext_read_extent(ext)` → `__cache_extent` → `__write_extent(ext, NEW|DIRTY)` → reserve (`:104`) → `file_extend(ext)` tries ext.extents again. Needs ext alloc > first extents, dirty-NEW cached extent, low ext free_nodes. The `:261` guard does not cover this route (nor `hfsplus_write_inode → ext_write_extent` wrapper `super.c:175`/`extents.c:153`). Not the sampled stack, but same code region; a crafted image can plausibly stage it. |
| EXT.extents ↔ ext tree_lock | same instances, both orders exist | **Genuine class-and-instance cycle.** extents→tree_lock: `file_extend(ext):457 → ext_read:220 find_init`. tree_lock→extents: any reserve under ext tree_lock (`extents.c:104` caller holds it from `:220`) → `file_extend(ext):457`. Two tasks (one in `file_extend(ext)` at `:461`, one in reserve) can deadlock; this is exactly the circular splat syzbot produced for eadavis v2 (§4). |

Bottom line: the *sampled* splats (Chain R, and attr-vs-alloc AB-BA) are
class-only false positives that do not hang, but the surrounding code contains
**genuine same-instance cycles** on alloc.extents/alloc_mutex and
ext.extents/ext-tree_lock. An annotation-only "fix" (subclasses) would silence
Chain R while leaving the real cycles — and would need a subclass order that the
EXT→ALLOC edge (`file_extend(ext) → block_allocate → get_block(alloc)`) violates
anyway. So: fix the alloc edge structurally, and fix the reserve nesting
structurally. Neither is optional for closing both bug pages.

## 3. Fix design

### Pick: (c) reorder the alloc-file path + corrected drop-and-redo around reserve

Option (a) (drop `extents_lock` around `block_allocate`) and option (c) both break
the extents→alloc_mutex cycle. (c) is safer: it changes only `bitmap.c`, keeps
`alloc_mutex` as the sole serializer of bitmap bits + `free_blocks`, and needs no
revalidation of per-inode extent state in `file_extend`. (a)'s revalidation
burden is documented under "Rejected (a)" below — it is substantial, and (a)
still leaves Chains R and the EXT.internal cycles untouched.

**(c) sketch — `hfsplus_block_allocate` / `hfsplus_block_free` (`bitmap.c`):**

```
Phase 1 (no alloc_mutex): scan with read_mapping_page/read_mapping_folio + put
  (alloc.extents may be taken inside get_block — alone, released before alloc_mutex).
  For allocate: find a candidate free run [start, start+len) as a *hint*.
  For free: the range is known ([offset, offset+count)).
Phase 2: pin the folios spanning the candidate range
  (read_mapping_folio + folio_lock + folio_get; usually 1 folio:
   PAGE_CACHE_BITS = 32768 alloc blocks per folio, bitmap.c:17).
Phase 3: LOCK alloc_mutex; rescan ONLY pinned folios (no read_mapping_page →
  no get_block → no alloc.extents while alloc_mutex held).
  - intact: set/clear bits, free_blocks adjust (bitmap.c:155-156 semantics),
    set_page_dirty — exactly as today, now on already-present pages.
  - not intact (concurrent allocation took the run during Phase 1):
    set nothing, unlock, unpin, retry Phase 1 (bounded).
Phase 4: unlock alloc_mutex, folio_unlock + folio_put each pinned folio.
```

Revalidation argument: bitmap bits are still only set under `alloc_mutex`, and
the pinned rescan is authoritative — Phase 1 can be arbitrarily stale. Folio
lock + ref prevents eviction/truncation of alloc-file pages between phases
(alloc file is never truncated; `file_extend` even refuses to grow it,
`extents.c:448-455`). No inode extent state (`first_*`, `cached_*`,
`alloc_blocks`, `extent_state`, `hfsplus_fs.h:184-193`) is touched by
`block_allocate` at all — it mutates only bitmap bits, `*max`, `free_blocks`,
MDB-dirty (`bitmap.c:152-157`) — so no `file_extend` revalidation is needed.
Side benefit to flag, not silently fix: current `bitmap.c` never `put_page`s its
`read_mapping_page` refs (`:37,81,132,185,219`); the pinned version puts them —
call this out in the commit message. `hfsplus_commit_superblock`
(`super.c:206-207`, vh_mutex→alloc_mutex, no page reads under lock) is unaffected.

Residual nesting after (c): `file_extend(I)` still takes I.extents→alloc_mutex,
now acyclic (alloc_mutex is a leaf: nothing under it takes extents/tree locks,
because page reads moved out). Reverse edge alloc_mutex→alloc.extents is gone.

**Companion (required to close this extid) — corrected eadavis v3 in
`__hfsplus_ext_write_extent` NEW branch (`extents.c:100-109`):** before
`hfs_bmap_reserve` at `:104`, drop `hip->extents_lock` **and** `fd->tree->tree_lock`;
after reserve, reacquire in the driver's normal order (extents, then
`mutex_lock_nested(tree_lock, hfsplus_btree_lock_class)` — cf. existing
drop-and-relock of tree_lock around `block_free` at `extents.c:428-433` and
`:594-600,610-615`), then **redo** `hfs_brec_find(fd, …)` (`:99`) instead of
trusting the pre-drop `fd` position, and revalidate against a snapshot taken
before the drop: if `cached_start` changed or `extent_state` NEW|DIRTY was
cleared by a concurrent writer, restart from key build (`:95`) — if the record
now exists and NEW is clear, the write already happened, return success.
Only insert (`:107`) after a fresh ENOENT under both locks. This differs from
eadavis v3 (§4) precisely in the redo+revalidate, without which the stale
`fd->bnode/entryoffset` and mutated `cached_extents` corrupt the tree.
Dropping both locks around reserve also breaks the genuine EXT→EXT self-loop
and the extents↔ext-tree_lock cycle at this site.

### Rejected (a): drop extents_lock around block_allocate in file_extend

What `block_allocate` changes (so what must be rechecked): alloc bitmap bits
(set + page dirty, `bitmap.c:115-157`), `*max` actual length, `free_blocks`,
MDB dirty flag. It returns `start`. It does **not** touch this inode's
`alloc_blocks/first_blocks/cached_*/extent_state` — those are updated by the
caller at `extents.c:485-540`. So dropping the lock around `:468/:470` is
*conceivable*, but after reacquire you must revalidate all of:

1. `goal` (hint only — the two calls partition `[0,total)`, so a stale goal is
   still correct, just fragmented) — cheap.
2. `alloc_blocks` vs snapshot: grown (concurrent extend succeeded) → append our
   `[start,len)` at the *new* logical offset via `add_extent` with recomputed
   offset (`:506-508`); shrunk (concurrent truncate, `:579` lock, `:626`
   `alloc_blocks = blk_cnt`) → **must not append** (would resurrect truncated
   tail beyond i_size): drop lock, `hfsplus_block_free(start,len)`
   (now lock-ordered alloc_mutex→alloc.extents with no extents held — safe only
   post-(c)), retry or `-EAGAIN`.
3. `cached_extents/cached_start/cached_blocks/extent_state` may have been
   replaced/cleared by a concurrent `ext_read_extent` (`:195-205`) or
   truncated (`:621-622`): must re-run `:461` ext_read and re-evaluate the
   `alloc_blocks <= first_blocks` branch (`:485`) before `add_extent`/insert
   (`:530` write_locked). `first_extents` may likewise have been truncated.
4. `zeroout` (`:477`): do it while dropped (bits already owned via bitmap, range
   invisible to others) *before* reacquire; on failure free the range — note
   today's code leaks the bitmap range on zeroout failure (`:479-480` goto out
   without freeing); (a) must not worsen this into a double-free on retry.
5. The retry-fallback allocate (`:470`) shares the same drop; two ranges must
   never both be recorded.

Even done perfectly, (a) does not touch Chain R (`:461→:104→:515` nesting is
before `:468`) nor the tree_lock↔extents cycle. Rejected as primary.

### Rejected (b) alone: split `__hfsplus_file_extend_locked`

The file's existing pattern is real — `__hfsplus_ext_write_extent` (:87, WARN
locked :93) / `__hfsplus_ext_cache_extent` (:181, WARN :187) assume the lock,
with `hfsplus_ext_write_extent_locked` (:133) vs wrapper (:149-155). Splitting
`file_extend` the same way changes **no acquisition**: `hfs_bmap_reserve`
(`btree.c:515`) does not hold the tree inode's extents_lock, so a locked-helper
there still locks ext.extents → Chain R splat unchanged. Misused the other way
(skip locking ext because *source* inode's lock is held) it would corrupt ext
cached/first state — different inode, different lock. (b) is useful hygiene
inside the companion (locked variants for ext_read/write) but is not a fix.

## 4. Duplicate check (2026-12-10)

- **This extid — patches were tested, never merged.** Syzbot patch-test history
  (from the bug page + original thread mirror on Google Groups, msgid
  `6731ef89.050a0220.a83d0.0013.GAE@google.com`):
  1. 2024-11-11 **v1** (E. A. Davis): move `extents_lock` out of `file_extend`
     into callers (`get_block`, `hfs_bmap_reserve`); buggy xattr hunk
     (unlock instead of lock in `create_attributes_file`). Syzbot test: **still
     crashes** (`possible deadlock in hfsplus_bmap_reserve`).
  2. 2024-11-11 **v2**: drop only `hip->extents_lock` around `hfs_bmap_reserve`
     in `__hfsplus_ext_write_extent`. Syzbot test: **still crashes** — new
     circular splat extents_lock↔`tree->tree_lock/1` (the genuine EXT cycle in
     §2; keeping tree_lock while dropping extents was insufficient).
  3. 2024-11-12 **v3**: drop **both** locks around reserve, reacquire both after.
     Syzbot test: **OK / no crash** (single run). Never merged: bug still
     crashing through 2026-12-03, discussions after 2024-11-12 are monthly
     reports only, no `[PATCH]` thread listed. v3 as-is is unsafe (stale `fd`
     after dropping tree_lock, `cached_extents` may change under dropped
     extents_lock, `free_nodes` updated unlocked at `btree.c:518-526` races
     other reserve callers) — the §3 companion is v3 + redo/revalidate, and the
     commit must credit/discuss v2/v3 (`#syz` test results) or reviewers will
     rediscover them.
- **Sibling `b6ccd…` (AB-BA): no patch exists.** Discussions: original report +
  monthly reports only; zero patch-test requests carrying a patch (only
  "retest repro"); one AI *patching* job (2026-05-10) marked failed. Its cause
  bisect points at an unrelated 2023 KVM commit — disregarded.
- **This extid, recent activity:** Aug 2026 "retest repro" requests returned
  "no crash" on single runs, but crashes continued (1200 total, last 2d before
  fetch) — single-run cleanliness is not evidence of a fix (see CI).
- **Lore/patchwork direct search:** attempted 2026-12-10; both returned an
  Anubis bot-wall (no content retrieved). Mitigation: syzbot Discussions index
  lore threads by title (including `[PATCH]` titles — none present for either
  bug), and the original thread was read via the Google Groups mirror. Residual
  risk of an unindexed lore patch is low but nonzero; re-check lore by hand
  before posting.
- Local tree still has the unfixed code at every cited line (§1).

## 5. CI plan and honest rating

Harness shape follows `ci/README.md` (pinned kernel, QEMU + busybox initramfs,
serial-log checker, baseline-vs-patched jobs). This bug needs no fault
injection and no mkfs in the guest:

- **Config:** `CONFIG_HFSPLUS_FS=y` (built-in, no modules), `CONFIG_PROVE_LOCKING=y`
  (provides DEBUG_LOCK_ALLOC; add `CONFIG_DEBUG_MUTEXES=y`), `CONFIG_BLK_DEV_LOOP=y`
  (+`BLK_DEV_LOOP_MIN_COUNT`), tmpfs/devtmpfs/serial as in existing harness.
  Trusted xattrs as root in guest (original repro uses `trusted.*` via
  `lsetxattr`; current sample uses `pwrite` — run both paths).
- **Image:** use the syzbot C repro's embedded image verbatim (self-contained:
  inflate → memfd → `/dev/loopN` → mount `hfsplus`). The image is deliberately
  inconsistent (`hfsplus: inconsistency in B*Tree` at mount in logs) — that
  staging is the trigger, so a fresh `mkfs.hfsplus` (hfsprogs, host-side only)
  skeleton will **not** reproduce; host mkfs is only needed if building a
  from-scratch variant. Copy the image fresh per iteration (mount is rw).
- **Baseline oracle (must fire):** serial log contains
  `WARNING: possible recursive locking detected` (this extid) with
  `hfsplus_file_extend` + `hfsplus_bmap_reserve` frames, and/or
  `possible circular locking dependency` with `hfsplus_block_allocate`.
  Prefer grep over the whole log, not exit codes (lockdep splat does not panic).
- **Patched oracle (must all hold):** (i) zero deadlock WARNINGs across N≥5
  fresh-mount iterations of the extid C repro; (ii) sibling repro (mkdir-heavy,
  `b6ccd…` C repro, which records the alloc edge) also clean — guards against
  fixing R while leaving AB-BA; (iii) concurrent stress ≥60s: thread A
  sequential `pwrite` extending a large file past first extents, thread B
  `mkdir`+`setxattr(trusted)` churn, thread C `sync`/`fsync` (alloc_file
  writeback path) — no WARNING, no hang (guest watchdog), then host-side
  `fsck.hfsplus` clean on the extracted image (catches companion redo bugs
  that lockdep cannot see); (iv) checkpatch clean.
- **Determinism rating:**
  - Lockdep splat (Chain R): **HIGH / deterministic.** Single-threaded,
    staged by the crafted image (dirty-NEW cached extent + full ext tree);
    1200 syzbot crashes across managers; eadavis v1/v2 failures in syzbot tests
    reproduced the same edge reliably enough to iterate on.
  - AB-BA splat (sibling): **HIGH** in a boot that first records the
    alloc_mutex→alloc.extents edge (run the write repro once, then mkdir repro).
  - Actual multi-task hang (§2 genuine cycles): **LOW–MED** — needs
    beyond-first-extents alloc page + miss + dirty + low free_nodes racing;
    do not make the hang the CI oracle; the lockdep signature is.
  - Patched-clean conclusion: **MED** — requires the multi-repro + stress +
    fsck combination above; single "no crash" runs already produced false
    greens in Aug 2026 retests.

Overall CI feasibility: **YES** (loop device only, no hardware), with the
multi-signature patched criteria above being the difference between a green
build and a proof.

## 6. Mergeability score: 2 / 5

For: deterministic public repros for both signatures; root cause fully traced
to two lock-ordering sites; fix follows in-tree precedents (subclassed
tree_lock, drop-tree_lock-around-block_free at `extents.c:428,594`); eadavis
v3 shows the companion direction passes syzbot's test.

Against: hfsplus is effectively maintainer-thin (eadavis v3 passed its syzbot
test in Nov 2024 and still was not merged — 2 years of no pickup is the base
rate); the alloc-path rewrite (c) touches multi-page bitmap scanning and folio
pinning where subtleties (retry livelock, folio_lock ordering vs writeback,
the pre-existing `put_page` leak) invite review rounds; the companion changes
`__hfsplus_ext_write_extent` semantics (drop+redo under fs lock) on a crafted-
corrupt image where reviewers will demand fsck/concurrency proof; fix must
close **two** bug pages or explicitly scope to one, doubling the test matrix.
A (c)-only submission scoped to the sibling `b6ccd…` page (457 crashes, prio
high) is the most mergeable slice (~3/5 alone); the combined submission that
actually closes this extid is 2/5.

## 7. Open questions for the poster

1. Post as one series [(c) alloc path, companion reserve] with both
   `Reported-by:` tags (this extid + `b6ccd31787585244a855`)?
2. EXT→EXT self-loop (§2): add a targeted comment/test, or fix opportunistically
   via the companion (it is fixed at the reserve site, but the
   `write_inode`(ext)→wrapper(`:153`) route deserves a lockdep_assert note)?
3. Fix the `bitmap.c` missing `put_page` refs inside (c), or leave for a
   separate commit to keep the diff reviewable?
