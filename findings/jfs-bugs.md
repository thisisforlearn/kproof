# JFS bug hunt - two syzbot targets

Date: 2026-12-08
Tree: `D:\bugs-in-linux\linux` (mainline snapshot, shallow clone - no history/blame)
Scope: `fs/jfs/**` only for fixes; generic files read for evidence.

External-access note: `lore.kernel.org` is behind an Anubis anti-bot wall in this
environment, so the two requested lore searches (`?q=extAlloc`, `?q=deactivate_super`)
could not be run directly. I used the Google Groups mirror of the same syzbot
threads plus the patch artifacts hosted on `syzkaller.appspot.com` instead.

---

## Bug 1 - UBSAN: shift-out-of-bounds in extAlloc (2)

Link: https://syzkaller.appspot.com/bug?extid=13e8cd4926977f8337b6

### Status

- OPEN upstream, `prio:high`. C reproducer since 2024/05/03; still reproduced by
  retests in 2026 (the dashboard shows crashes through 2025/08/08 and retests
  through 2026/12/01).
- The reported symptom is UBSAN, but the same bug entry is linked to a real
  memory-safety crash: "BUG: unable to handle kernel paging request in
  dbAdjTree" (4.19 report), i.e. the same corrupt image can take down the kernel.
- No fix is merged in the current tree: `fs/jfs/jfs_extent.c:326-329` is unchanged.

### Root cause

`extBalloc()` uses `bmp->db_maxfreebud` as a shift count with only one
special-cased value:

```c
/* fs/jfs/jfs_extent.c:325-333 */
if (bmp->db_maxfreebud == -1)
        return -ENOSPC;

max = (s64) 1 << bmp->db_maxfreebud;      /* line 329 - UBSAN site */
if (*nblocks >= max && *nblocks > nbperpage)
        nb = nblks = (max > nbperpage) ? max : nbperpage;
else
        nb = nblks = *nblocks;
```

`db_maxfreebud` is a *signed 8-bit* value taken from the on-disk block-allocation
map descriptor, not a trusted in-memory constant:

- `struct dbmap_disk.dn_maxfreebud` is `s8` (fs/jfs/jfs_dmap.h:206);
  the in-memory copy is `signed char` (fs/jfs/jfs_dmap.h:225), aliased by
  `#define db_maxfreebud db_bmap.dn_maxfreebud` (fs/jfs/jfs_dmap.h:252).
- `dbMount()` copies it straight from the on-disk page:
  `bmp->db_maxfreebud = dbmp_le->dn_maxfreebud;` (fs/jfs/jfs_dmap.c:299).
- `dbMount()`'s big sanity check validates `l2nbperpage`, `numag`, `maxag`,
  `agpref`, `agheight`, `agwidth`, `agstart`, `agl2size`, `mapsize` ...
  (fs/jfs/jfs_dmap.c:279-294) but **never** `dn_maxfreebud`.
- It can also be refreshed at runtime from a dmap control page:
  `bmp->db_maxfreebud = dcp->stree[ROOT];` (fs/jfs/jfs_dmap.c:2683) and
  `*l1leaf` / `*l2leaf` (fs/jfs/jfs_dmap.c:3695, 3719). `stree` is `s8`
  (fs/jfs/jfs_dmap.h:139-140, 167-168), so a corrupt tree can feed the shift
  even if the mount-time descriptor was sane.

Observed shift exponents: **108** (2024-05-03 report, `6.9.0-rc6-next`) and
**64** (2025-08-08 report, `6.16.0-syzkaller`). Both are outside the valid range
for `(s64) 1 << n`. Value 63 is *also* undefined (it shifts into the sign bit:
the result is not representable in `s64`), and any negative value other than -1
is undefined as well.

On x86 the shift count is masked to 6 bits at the instruction level, so a value
like 108 silently becomes `1 << 44`: the "max contiguous free" cap is wrong and
allocation continues with an inconsistent map. UBSAN is the visible symptom, not
the whole impact.

### Evidence

- Sample crash (bug page): `UBSAN: shift-out-of-bounds in fs/jfs/jfs_extent.c:329:16`,
  `shift exponent 64 is too large for 64-bit type 's64'`, reached via
  `jfs_get_block -> extAlloc -> extBalloc`.
- 2024 thread report: `shift exponent 108`, same path (`jfs_extent.c:319` at
  that revision), on a loop-mounted JFS image provided by the reproducer.
- Paging-fault report `dbAdjTree+0x6` from the same bug:
  `dbAdjCtl -> dbAllocDmap -> dbAllocNext -> dbAlloc -> extBalloc -> extAlloc`,
  faulting on `tp->dmt_stree[...]` with a huge index derived from a corrupt
  `dmt_leafidx`. Current code has a `WARN_ON_ONCE(lp >= size || lp < 0)` guard
  in `dbAdjTree()` (fs/jfs/jfs_dmap.c:2960-2963), which postdates the 4.19
  crash; the shift has no such guard.

### Existing patches (none merged)

All of these were posted in the syzbot thread; none is in the current tree.

1. 2024-05-31, Jeongjun Park: changed the sentinel check to
   `if (bmp->db_maxfreebud >= 0 && bmp->db_maxfreebud < 63) return -ENOSPC;`.
   Tested by syzbot ("OK"), but logically wrong - it returns ENOSPC for the
   valid range.
2. 2024-06-01, Jeongjun Park (revised after review):
   `if (bmp->db_maxfreebud >= sizeof(s64) * 8 - 1) return -EINVAL;`.
   Tested by syzbot ("OK"). Still misses negative values other than -1.
3. 2024-06-01, Changheon Lee: review suggesting a separate range check
   (`>= sizeof(s64) * 8`); the `- 1` variant is the correct one because of the
   sign bit.
4. 2026-04-17, Tristan Madani: `if (bmp->db_maxfreebud < 0 || bmp->db_maxfreebud > 63)`
   with `jfs_error(...)` and `-EIO`. Submitted twice (`#syz test`); one retest
   surfaced an unrelated JFS UAF (see below), the bug stayed open.

### Fix sketch (not applied)

Minimal, in `extBalloc()` right after the -1 check:

```c
if (bmp->db_maxfreebud < 0 || bmp->db_maxfreebud >= 63) {
        jfs_error(ip->i_sb, "invalid db_maxfreebud: %d\n",
                  bmp->db_maxfreebud);
        return -EIO;
}
```

Notes:
- Use `>= 63`, not `> 63`: `(s64)1 << 63` is signed overflow/UB and yields
  `INT64_MIN`; the 2026 patch as posted still permits that case.
- Better (defense in depth): validate at `dbMount()` next to the existing check
  (fs/jfs/jfs_dmap.c:279-294), and validate/clamp `stree[ROOT]` before assigning
  `db_maxfreebud` at fs/jfs/jfs_dmap.c:2683 (the `jfs_error` there does not stop
  the assignment).
- A more complete fix would validate `dmt_leafidx`, `dmt_nleafs`, `dmt_height`
  and `dmt_budmin` when a dmap/dmapctl page is read, since the dbAdjTree OOB
  came from those fields, not from the shift.

### Confidence

- Root cause (unvalidated signed on-disk value used as shift): **high**.
- Minimal fix stops the UBSAN: **high** (three independent patches were tested
  by syzbot without reproducing the shift).
- Minimal fix stops all crashes from corrupt dmap images: **medium** - the
  dmap tree fields need their own validation.
- Fix size: **small** (6 lines), lowest-risk of the two.

### Related observation (not this bug)

The 2026-04-17 retest of the extBalloc patch instead hit:
`KASAN: slab-use-after-free in lbmIODone+0x1312/0x16c0 fs/jfs/jfs_logmgr.c:2192`,
read of a freed 256-byte lbuf allocated in `lbmLogInit` (jfs_logmgr.c:1819) and
freed by `lbmLogShutdown` (jfs_logmgr.c:1862) during `lmLogShutdown` at umount.
So log-buffer lifetime is not synchronized with in-flight log I/O completion.
This looks like a separate, real JFS bug and is relevant background for the
journal hang below.

---

## Bug 2 - INFO: task hung in deactivate_super (3)

Link: https://syzkaller.appspot.com/bug?extid=cba6270878c89ed64a2d

### Status

- OPEN upstream, `prio:high`. C reproducer since 2024/07/11; dozens of crash
  instances (`Crashes (116)` on the page), latest crashes in 2026.
- Cause bisection: "introduced by" commit `5b67d4397682` ("fs/buffer: use
  sleeping version of `__find_get_block()`"), but the commit author disputes it
  (see below). Fix bisection: failed.
- The bug is filed under JFS, but the reports are a multi-filesystem pile-up;
  JFS is only one of the mounted filesystems.

### Root cause

This is not a single JFS lock inversion. The reproducible pattern is:

1. A `sync` or `quotactl(Q_SYNC)` walker takes `s_umount` **read** for each
   superblock and calls the filesystem's `->sync_fs` while holding it:
   `__iterate_supers()` -> `super_lock(sb, excl=false)` (fs/super.c:952).
2. `->sync_fs` blocks on I/O. In the JFS instance:
   `dquot_quota_sync()` calls `sb->s_op->sync_fs(sb, 1)` (fs/quota/dquot.c:781-786)
   -> `jfs_sync_fs()` -> `jfs_flush_journal(log, wait)` (fs/jfs/super.c:639-655).
3. `jfs_flush_journal()` sleeps **uninterruptibly** on `target->gcwait` until
   `tblkGC_COMMITTED` is set (fs/jfs/jfs_logmgr.c:1555-1564). For lazy
   transactions that bit is only set by the lazycommit kthread in
   `txLazyCommit()` (fs/jfs/jfs_txnmgr.c:2672-2677; work queued by
   `txLazyUnlock()`, jfs_txnmgr.c:2775-2792; thread loop 2700-2773).
   If the log I/O or lazycommit thread cannot make progress, the waiter never
   wakes.
4. `deactivate_super()` then blocks forever trying to acquire `s_umount`
   **exclusive** for the final umount (fs/super.c:582-588), because the reader
   from step 1 never releases it.
5. The reports show the other half of the pile-up outside JFS: HFS's
   `hfs_mdb_commit()` -> `sb_bread()` -> `__find_get_block_slow()` ->
   `folio_lock()` (fs/buffer.c:229-241, 1403-1416); block-device
   `open_mutex` held across `filemap_fdatawrite()` in `sync_bdevs()`
   (block/bdev.c:1378-1392); and writeback workers waiting on the same folios.
   Everyone waits on a folio/buffer lock, nobody releases `s_umount`.

In the 2025-08-31 report the sample crash is entirely HFS:
`syz.4.168` holds `s_umount` read in `hfs_sync_fs()` and sleeps in
`folio_lock()` from `hfs_mdb_commit()`, while `syz-executor` waits for
`s_umount` write in `deactivate_super()`. In the other sample crash the reader
is JFS in `jfs_flush_journal()`. Same failure shape, different filesystem.

### Evidence

- JFS sample crash:
  `deactivate_super+0xac -> __super_lock_excl` (writer) vs.
  `syz.3.32`: `jfs_flush_journal+0x719/0xf50 fs/jfs/jfs_logmgr.c:1561` under
  `dquot_quota_sync -> jfs_sync_fs` while holding `&type->s_umount_key`.
- HFS sample crash (report x=121ba1f0580000):
  `kworker/u8:0` in `writeback_iter -> folio_lock`;
  `syz.5.977` in `__find_get_block_slow -> folio_lock` from
  `hfs_mdb_commit -> hfs_sync_fs -> iterate_supers`;
  `udevd` in `bdev_release` on `&disk->open_mutex`;
  `syz-executor` in `deactivate_super` waiting for `s_umount`.
- `jfs_sync_fs` is under `s_umount` read because `dquot_quota_sync` is called
  from `quota_sync_all` inside `__iterate_supers` (fs/quota/quota.c:69,
  fs/quota/dquot.c:766-786, fs/super.c:931-965).
- `jfs_flush_journal` has no timeout and uses `TASK_UNINTERRUPTIBLE`
  (fs/jfs/jfs_logmgr.c:1556-1564).
- The log lifetime issue above (`lbmIODone` UAF, jfs_logmgr.c:2192) shows that
  log I/O completion can run after the log buffer is freed, which can also
  leave journal waiters stranded.

Discussion (mirrored on Google Groups, thread
`00000000000091e466061cee5be7@google.com`):

- Davidlohr Bueso (author of the bisected commit): "I don't think this
  bisection is right, considering this issue was first triggered last year".
- Tetsuo Handa: "What is common to this report is that deactivate_super() is
  blocked waiting for hfs_sync_fs() to complete and release sb->s_umount lock",
  and suspects the bdev_getblk behavior change made it easier to hit.
- Hillf Danton: on PREEMPT_RT it is legal for RT tasks to occupy a CPU for
  minutes, "RT makes RCU stall and task hung legally acceptable".

### Existing patches

- None for this bug: recent syzbot patch-testing requests on the page are
  retest-only (no patch attached), and the discussion thread contains no fix.
- A previous related JFS bug, "INFO: task hung in deactivate_super (2)"
  (extid aa7397130ec6a8c2e2d9), is marked fixed on 2024/04/08, but this
  instance persists.

### Fix sketch (not applied)

There is no small JFS-only lock fix that is clearly correct; ranked options:

1. **Generic (most likely correct):** do not hold `s_umount` read across a
   blocking `->sync_fs`. E.g. take/drop the passive reference without the
   read lock for the sync walk, or make the umount writer not wait on a
   sync-in-progress reader. This changes VFS semantics and needs core-fs
   review, not a JFS-only patch.
2. **JFS defensive, small:** in `jfs_sync_fs()`, when the caller is the quota
   sync path, flush without waiting (`jfs_flush_journal(log, 0)`) or wait with
   `TASK_KILLABLE` / a bounded timeout that calls `jfs_error()` on expiry, so
   a stuck journal cannot pin `s_umount` forever. This hides a hang rather
   than fixing the stalled commit, but it unblocks umount.
3. **JFS robustness:** fix the log buffer lifetime (wait for all in-flight
   `lbmIODone` before `lbmLogShutdown` frees lbufs) and audit
   `tblkGC_COMMITTED` wakeups so a lazy tblock cannot be lost between
   `txLazyUnlock()` and `txLazyCommit()`.
4. **HFS/buffer instance:** the hfs folio-lock hang is outside JFS; it needs a
   buffer-head/HFS fix (or a revert/mitigation of the bisected commit).

### Confidence

- The hang is real and reproducible: **high**.
- It is a JFS-specific bug: **low** - the stacks implicate HFS, block-device
  page locks, `open_mutex`, and `s_umount`, with JFS as one reader among several.
- A JFS-only patch fixes the reported hang: **low-medium** (option 2 only
  prevents umount from being pinned; option 3 addresses a real log-lifetime bug).
- Fix size: **large/unknown** for the root cause, **small** for the JFS
  defensive wait change.

---

## Summary

1. extAlloc shift: real, simple bug - `dn_maxfreebud` (s8, from disk) reaches `(s64)1 << bmp->db_maxfreebud` at jfs_extent.c:329 with only -1 checked; a 6-line range check (reject <0 or >=63) is the clear minimal fix.
2. extAlloc existing work: four patch iterations exist (2024 Jeongjun Park, 2024 Changheon Lee review, 2026 Tristan Madani), all tested via syzbot, none merged; the 2026 variant still allows the UB case 63.
3. deactivate_super hang: also real, but not a simple JFS bug - a sync/quotactl reader holds s_umount while jfs_flush_journal (or hfs_mdb_commit) waits on I/O; deactivate_super then waits forever for the write lock.
4. deactivate_super patches: none exist; the cause bisect (5b67d439, fs/buffer sleeping __find_get_block) is disputed, fix bisect failed, and the discussion points at generic s_umount/folio-lock/RT behavior.
5. Rank: fix bug 1 first (high realness, 6-line fix); treat bug 2 as a generic multi-fs/RT hang needing VFS or buffer-head work, plus optional JFS hardening (bounded wait, log-buffer lifetime) - and note the separate real UAF in lbmIODone found during retesting.
