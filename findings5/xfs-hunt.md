# XFS hunt — findings5/xfs-hunt.md

Kernel: `D:\bugs-in-linux\linux` (shallow, HEAD `36727e33d`, 2026-12-07).
READ-ONLY audit, no build/run. All line numbers re-read from the tree on
2026-12-14. Scope audited: `fs/xfs/` only (libxfs verifiers, inode/dir/attr/
symlink paths, dquot, btree, log-recovery intent items, scrub dabtree/symlink,
verify_media/healthmon, exchmaps/bmap items, superblock/AGF/AGI validation).

Threat model used throughout: a crafted XFS image (fields patched, CRCs
recomputed — e.g. via `xfs_db` or a Python crc32c patcher) mounted in QEMU,
then ordinary operations (`readlink`, `unlink`, `getxattr`, mount-time log
recovery). This is the robustness class syzkaller's filesystem fuzzers report
against XFS and that upstream routinely fixes in the on-disk verifiers.
Assertions below are compiled in under `CONFIG_XFS_DEBUG` (`assfail`) and warn
under `XFS_WARN`; on a production build most degrade to a clean
`-EFSCORRUPTED`, which is exactly why the fixes belong in the *verifiers*.

## Duplicate gate (hard gate, per finalist)

Web search (`websearch`) returned HTTP 402 for every query below;
`lore.kernel.org` and PatchWork presented an Anubis bot-wall; the syzbot
dashboard fetch ignored the bug-query filter and returned the generic
upstream page. The local tree is a single-commit shallow clone (no history
to grep). **Verdict for all three candidates: UNVERIFIED — re-run the
lore/PatchWork/syzbot check before submitting any of them.** Recorded queries:

| # | Candidate | Queries attempted | Verdict |
|---|-----------|-------------------|---------|
| 1 | symlink size/nextents verifier gap | `xfs symlink size XFS_SYMLINK_MAXLEN dinode verify assertion xfs_readlink bad symlink length patch` | UNVERIFIED (402 / bot-wall) |
| 2 | DA node level == MAXDEPTH | `xfs da node level XFS_DA_NODE_MAXDEPTH verifier count geo node_ents patch lore` | UNVERIFIED (402 / bot-wall) |
| 3 | BUI recover dangling `bi_owner` | `syzbot xfs bmap intent BUI recover i_delayed_blks use-after-free bi_owner` | UNVERIFIED (402 / bot-wall) |

---

## Candidate 1 — `xfs_dinode_verify()` never bounds symlink size or extent count — 3/5

**Where:** `fs/xfs/libxfs/xfs_inode_buf.c:638-660` (size checks that exist),
`fs/xfs/libxfs/xfs_inode_buf.c:391-478` (`xfs_dinode_verify_fork`, the fork
checks that exist) vs `fs/xfs/xfs_symlink.c:53-58`, `:337-347`, `:275`.

`xfs_dinode_verify()` rejects a symlink/dir with `di_size == 0`
(lines 651-660) and `di_size` with bit 63 set (640-641), and
`xfs_dinode_verify_fork()` rejects a LOCAL data fork whose `di_size` exceeds
the fork (424-426). It never checks the two symlink invariants every runtime
consumer assumes:

1. **`di_size <= XFS_SYMLINK_MAXLEN` (1024).** Creation enforces
   `pathlen < XFS_SYMLINK_MAXLEN` (`xfs_symlink.c:124` area), scrub flags
   `isize >= XFS_SYMLINK_MAXLEN` corrupt (`fs/xfs/scrub/inode.c:553-555`),
   and `xfs_symlink_remote_read()` copies `i_disk_size` bytes into
   caller buffers sized for 1024 (`xfs_iops.c:520` kmalloc(1025);
   `scrub/symlink.c:32,68`). The runtime guards exist but assert:
   `xfs_readlink()` at `xfs_symlink.c:53-58` and `xfs_inactive_symlink()`
   at `:340-347` both do `if (pathlen > XFS_SYMLINK_MAXLEN) { alert;
   ASSERT(0); goto out_corrupt; }`.
2. **Data-fork extent count for a remote symlink.** `xfs_inactive_symlink_rmt()`
   asserts `if_nextents > 0 && <= 2` (`xfs_symlink.c:275`) and
   `xfs_symlink_remote_truncate()` reads at most `XFS_SYMLINK_MAPS` (3)
   mappings into a stack array (`libxfs/xfs_symlink_remote.c:397-400,410-432`,
   `ASSERT(done)` at 429). Nothing in the verifier limits a symlink's
   `di_nextents`; EXTENTS format is accepted for any count that fits the fork
   (`xfs_inode_buf.c:439-442`), and BTREE format is accepted for symlinks at
   all (scrub calls that corrupt, `scrub/inode.c:517-519`).

**Trigger (both asserts, one crafted inode):** take a remote symlink inode,
set `di_format = EXTENTS` with one valid extent, set `di_size = 2000`
(passes every verifier check above), fix the inode CRC. Mount, then
`readlink <link>` → `assfail` at `xfs_symlink.c:57`. Variant with
`di_size = 500` and five valid 1-block extents: `rm <link>` →
`xfs_inactive_symlink()` passes its size check, then `assfail` at
`xfs_symlink.c:275` (and, with asserts off, the `ASSERT(done)` at
`xfs_symlink_remote.c:429` after a partial truncate attempt).

**Fix:** in `xfs_dinode_verify()` (or `xfs_dinode_verify_fork()` for the
extent part): reject `S_ISLNK(mode) && di_size >= XFS_SYMLINK_MAXLEN`
(matching creation and scrub; `>` also defensible), and reject a
non-LOCAL symlink data fork with `di_nextents > XFS_SYMLINK_MAPS`.
Drop the now-unreachable `ASSERT(0)`s in `xfs_readlink()` /
`xfs_inactive_symlink()` if desired.

**QEMU proof:** Medium-High. Patch one inode (mode already S_IFLNK, flip
`di_size`, keep/add one extent record) + CRC; `readlink` the name.
Expect `assfail` in `xfs_readlink` vs clean `-EFSCORRUPTED` on lookup after fix.

## Candidate 2 — DA node verifier admits `level == XFS_DA_NODE_MAXDEPTH`; lookup walks off the path array — 3/5

**Where:** `fs/xfs/libxfs/xfs_da_btree.c:235-238` (verifier),
`:1707-1709` (lookup loop), `:1857-1880` (post-loop dispatch);
`fs/xfs/libxfs/xfs_da_format.h:64` (`XFS_DA_NODE_MAXDEPTH` = 5),
`fs/xfs/libxfs/xfs_da_btree.h:126-129` (path array of 5),
`fs/xfs/scrub/dabtree.c:465-470` (scrub's stricter rule).

`xfs_da3_node_verify()` rejects `level == 0` and `level > 5`, i.e. it admits
level 5. But a level-5 root needs five intermediate nodes (levels 5,4,3,2,1)
*plus* a leaf = 6 path entries, while `xfs_da_state_path.blk[]` has exactly
5 slots. Scrub already encodes the real bound: at the root it flags
`nodehdr.level >= XFS_DA_NODE_MAXDEPTH` corrupt (`scrub/dabtree.c:466`),
and its per-level arrays are also sized `[XFS_DA_NODE_MAXDEPTH]`
(`scrub/dabtree.h:13-14`).

`xfs_da3_node_lookup_int()` loops `for (blk = &path.blk[0], active = 1;
active <= XFS_DA_NODE_MAXDEPTH; blk++, active++)`. With a crafted chain of
five intermediate nodes at levels 5→1 (each `count=1`, `before` pointing at
the next crafted node block, each block otherwise verifier-clean: magic,
owner, blkno, CRC, geo-checked count at `:1798-1802`), the loop fills
`blk[0..4]`, sets `expected_level = 0`, increments `blk` to `&path.blk[5]`
(one past the array — in practice the adjacent `altpath` storage inside the
same `xfs_da_state` allocation, `xfs_da_btree.h:131-141`), and exits.
The `expected_level != 0` guard at `:1857` passes, and the final dispatch
reads `blk->magic` from the out-of-bounds slot and hits `ASSERT(0)` at
`:1877` (zeroed altpath → magic 0 → corrupt path). With asserts off it
returns `-EFSCORRUPTED` only after the OOB read.

**Trigger:** attr fork is the easiest vehicle — grow a file's xattrs until
the attr tree is node+leaves, then patch five attr blocks into a
5,4,3,2,1 node chain (root at DA block 0). `getxattr`/`setxattr` lookup →
`assfail` at `xfs_da_btree.c:1877`. A directory tree crafted the same way
reaches it via any name lookup.

**Fix (either, preferably both):** reject `level >= XFS_DA_NODE_MAXDEPTH`
in `xfs_da3_node_verify()` to match scrub, and/or make the lookup loop
return `-EFSCORRUPTED` when it exits by depth with `blk->magic` still a
node instead of falling into the `ASSERT(0)` dispatch. Note legit kernel
trees never exceed root level 4 (path storage comment,
`xfs_da_btree.h:113-115`), so the tighter verifier bound is safe.

**QEMU proof:** Medium. Needs a 5-block chain patch with CRCs (xfs_db can
rewrite the da-node headers) and one lookup syscall. Expect `assfail`
at `:1877` vs clean `-EFSCORRUPTED`/`-EIO` after fix.

## Candidate 3 — BUI log-recovery error paths release the inode while the pending intent still dereferences it — 2/5

**Where:** `fs/xfs/xfs_bmap_item.c:454-486` (`xfs_bui_recover_work`, adds the
intent to the dfp), `:519-542` (pre-`finish_intent` error exits),
`:555-569` (irele), `:374-386` (`xfs_bmap_update_cancel_item`);
`fs/xfs/libxfs/xfs_defer.c:918-925` (`xfs_defer_cancel_recovery`);
`fs/xfs/xfs_log_recover.c:3533-3545` (cancel-all on recovery failure).

Recovery creates the `xfs_bmap_intent` `bi`, sets `bi_owner` to the
`xlog_recover_iget()` inode, bumps `i_delayed_blks` for MAP ops (line 482-483),
and attaches `bi` to the recovery dfp (`xfs_defer_add_item`, line 484).
`cancel_item` for BUI dereferences that inode:
`bi->bi_owner->i_delayed_blks -= bi->bi_bmap.br_blockcount` (line 382).
But the runtime ownership convention is that `bi` does *not* own an inode
reference — the caller does — and two pre-`xlog_recover_finish_intent()`
error exits in `xfs_bmap_recover_work()` `xfs_irele(ip)` while `bi` is still
queued in the dfp:

* `xfs_trans_alloc()` failure → `goto err_rele` (line 523-524 → 567-569);
* realtime-flag mismatch against the inode (`:529-533`, deterministic) and
  `xfs_iext_count_extend()` failure (`:540-542`) → `goto err_cancel`:
  `xfs_trans_cancel(tp)` cannot cancel `bi` (the dfp was never moved to
  `tp`; that happens inside `xlog_recover_finish_intent`), then the same
  unlock + `xfs_irele(ip)`.

After `recover_work` returns the error, mount-time recovery cancels every
remaining dfp (`xlog_recover_finish()` → `xlog_recover_cancel_intents()` →
`xfs_defer_cancel_recovery()` → `pending_cancel_work()` →
`xfs_bmap_update_cancel_item()`), which writes through the dangling
`bi_owner`. The sibling intent recoveries avoid this by construction: EFI/
CUI/RUI work items hold no inode pointer, ATTRI's cancel path never
dereferences `dp` (`xfs_attr_item.c:457-467`), and XMI's cancel frees the
intent without touching `xmi_ip1/xmi_ip2` (`xfs_exchmaps_item.c:280-286`) —
BUI is the odd one out. Honest caveat: VFS inode freeing is RCU/workqueue
deferred, and the cancel runs immediately after in the same mount thread,
so a KASAN hit is timing-dependent; the pointer is nonetheless dangling and
the write lands in freed/repurposed memory if the grace period elapses
(e.g. under memory pressure during teardown).

**Trigger:** crafted log containing a committed BUI transaction:
`me_owner` = a regular non-RT file, `me_flags = XFS_BMAP_MAP |
XFS_BMAP_EXTENT_REALTIME`, startblock/len valid as an *rt* extent (passes
`xfs_bui_validate()`, `xfs_bmap_item.c:448-451`), no matching BUD.
Mount → recovery takes the mismatch exit at `:529-533` → error →
cancel-all → `bi_owner->i_delayed_blks -= len` on the released inode.
(Building the iclog is the work: take a real BUI-bearing log from a crashed
exchange/reflink operation image and flip the flag/startblock, then fix the
iclog CRC.)

**Fix:** make ownership explicit for recovered BUIs — e.g. have
`xfs_bui_recover_work()` transfer the iget reference to `bi` and release it
in `xfs_bmap_update_cancel_item()` (recover-only flag on the intent), or
cancel/remove the dfp work item before the `err_rele` irele in
`xfs_bmap_recover_work()`. The trans_alloc/mismatch/iext exits must not
irele while `bi` remains queued.

**QEMU proof:** Medium-Low (crafted iclog + CRC work; crash may need
KASAN + allocation pressure to free/poison the inode slab object before
cancel). Expect slab-use-after-free write in
`xfs_bmap_update_cancel_item` (best case) vs clean mount failure after fix.

---

## Rejected / checked-clean (with reasons)

- **Superblock validation** (`libxfs/xfs_sb.c:491-744`): geometry, log size,
  stripe, RT geometry and the rtgroups/zoned sub-validators are thorough.
  Noted but not pursued: `sb_rextsize * sb_blocksize` is computed in 32-bit
  at `:285-286` and `:640-641`, so a crafted product that wraps mod 2^32
  could pass those two comparisons — no concrete downstream crash was
  established (RT extent derivations still have to be self-consistent), so
  it is not filed as a candidate.
- **AGF/AGI verifiers** (`libxfs/xfs_alloc.c:3288-3358`,
  `libxfs/xfs_ialloc.c:2649-2695`): levels, lengths, free counts and
  unlinked buckets are bounded; root block numbers are consumed through
  btree cursors whose block verifiers re-check magic/blkno/owner/level, so
  a wild root yields `-EFSCORRUPTED`, not OOB.
- **Directory data/leaf/block and free-block checks**
  (`libxfs/xfs_dir2_data.c:99-292`, `xfs_dir2_leaf.c:140-188`,
  `xfs_dir2_node.c:100-211`): entry counts are bounded against geometry,
  leaf1 ents-vs-bests overlap is checked, the block-format tail count is
  bounded before `end_offset` is derived, and the free-block header is
  re-checked (nvalid/firstdb/owner) on the read path (`:231-238`) despite
  the verifier's XXX comment at `:120`. The remaining `ASSERT`s in
  leaf-add (`xfs_dir2_leaf.c:731-732`) are guarded on release builds.
- **Attr leaf / shortform** (`libxfs/xfs_attr_leaf.c:384-461,1166-1230`):
  freemap reconstruction and shortform entry walking are bounds-checked;
  shortform is verified at iget (`xfs_inode_fork.c:349-353,707-717`).
- **Refcount/rmap record checks** (`libxfs/xfs_refcount.c:128-178`,
  `libxfs/xfs_rmap.c:302-341`, rt variants included): blockcount, domain/
  refcount pairing, AG/RT-group extent containment including overflow are
  all validated before use.
- **Generic btree sibling cycles**: increments traverse parent pointers
  with lexicographically increasing cursor state, so a rightsib cycle
  cannot loop the cursor; sibling fields are range-checked and
  self-sibling is rejected (`libxfs/xfs_btree.c:67-122,1916-1921`).
- **Dquot buffer verifier** (`libxfs/xfs_dquot_buf.c:39-230`): type bits
  restricted to `XFS_DQTYPE_ANY` with exactly one of USER/GROUP/PROJ,
  sequential ids per chunk, softlimit/timer pairing — no lifetime hole
  found in `xfs_qm_dqread` error paths (`xfs_dquot.c:716-758` destroys the
  dquot on every failure).
- **verify_media / notify_failure rmap query** (`xfs_verify_media.c:35-85`,
  `xfs_notify_failure.c:39-126`): the overlap arithmetic is safe given
  `xfs_btree_query_range`'s LE-first-record behaviour
  (`libxfs/xfs_btree.c:5054-5077`); the copied group-iteration refcounting
  matches `xfs_group_next_range()` semantics (`libxfs/xfs_group.c:99-115`).
- **Exchmaps/XMI recovery** (`xfs_exchmaps_item.c:449-496`): validate +
  iget-handle + estimate-before-alloc ordering is consistent with the
  ATTRI/BUI patterns, and its cancel path does not dereference the inodes
  after release (contrast candidate 3).

## Ranking

| # | Bug | Class | Trigger inputs | Score |
|---|-----|-------|----------------|-------|
| 1 | Symlink `di_size`/`di_nextents` not verifier-bounded → `assfail` in readlink/inactive | crafted inode, mount + `readlink`/`rm` | patched inode + CRC | **3/5** |
| 2 | DA node `level == 5` admitted; lookup runs past `path.blk[5]` → `assfail` | crafted attr/dir tree, one lookup | 5 patched DA blocks + CRCs | **3/5** |
| 3 | BUI recovery pre-finish error paths irele inode still referenced by queued intent → dangling write in cancel | crafted log BUI (RT-flag mismatch), mount recovery | patched iclog + CRC | **2/5** |

Recommended order: 1 and 2 first (small verifier fixes, same hardening
series), 3 separately (ownership design in recovery). All three are
**UNVERIFIED against lore/PatchWork/syzbot** (see gate above) — re-run
those searches before sending anything upstream.
