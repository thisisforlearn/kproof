# fix4-atime-trace: can atime/lazytime + drop_caches deterministically evict a dirty inode into the f2fs_post_evict_inode BUG? (kproof TRACE, 2026-12-09)

Kernel READ-ONLY at `D:\bugs-in-linux\linux` HEAD `36727e33dc6a7655d52370afb22696a0b418d70c`.
Read: `fs/inode.c`, `fs/{attr,utimes,fs-writeback,super,drop_caches}.c`, `mm/vmscan.c`,
`fs/f2fs/{inode,super,file,node,dir,namei,checkpoint,segment,cache,data,f2fs}.c/h`,
`include/linux/fs.h`, `findings/{audit3-guest,fix-repro-opts,fix4-image}.md`. Nothing modified,
built, or run. Only this file written.

Target (baseline tree, exact): `fs/f2fs/inode.c:986-988`

```c
if (likely(!f2fs_cp_error(sbi) &&
            !is_sbi_flag_set(sbi, SBI_CP_DISABLED)))
        f2fs_bug_on(sbi, is_inode_flag_set(inode, FI_DIRTY_INODE));
```

i.e. BUG iff f2fs-private `FI_DIRTY_INODE` set, CP-error clear, CP not disabled, at
evict of a live (`i_nlink>0`) inode (delete path self-heals first, `fs/f2fs/inode.c:958-964`,
called only for `!i_nlink` at `fs/f2fs/inode.c:1046-1049`).

## VERDICT (up front)

**NO. Atime-only dirty + drop_caches prune is not a viable deterministic producer — probability ~0 for the atime mechanism itself.** The reason is a fork the prior findings conflated:

- *Implicit* atime (relatime touch on read/stat, lazytime mount) sets **only `I_DIRTY_TIME`** and **never sets `FI_DIRTY_INODE`** — there is no f2fs FI to evict with (§1, §2).
- *Explicit* `touch -a` (utimensat) **does** set `FI_DIRTY_INODE`, but it sets VFS `I_DIRTY_SYNC` with it (plus puts the inode on f2fs's checkpoint heal list) — and a VFS-dirty inode is deterministically excluded from prune eviction by `inode_lru_isolate` (§1, §2).

Either way the inode cannot reach `f2fs_post_evict_inode` via prune still dirty. The only code routes to VFS-clean-but-FI-dirty (the state prune *can* evict, and the state the syzbot crash's inode must have been in) require a writeback that returns success while failing to clear FI — the silent `-ENOENT` strand (`fs/f2fs/inode.c:766-767`), which `fix4-image.md` shows does not exist statically for any inode in the embedded image (all NAT valid) nor for guest-created inodes (LOCKED_CACHE heal). Footer injection cannot create that state either (§5). Residual chance is exactly audit3-guest B1's unknown-dynamic residue (~0.1–4% per run, and that was for the write+chmod producer); the atime route adds nothing to it and is slightly worse than write+chmod because explicit touch also enrols the inode for checkpoint healing.

This also falsifies one sentence in `fix-repro-opts.md:152-158` ("prune-before-writeback … so a lazytime-dirtied inode (`f2fs_inode_dirtied` sets FI, `super.c:1925-1928`) can reach `f2fs_post_evict_inode` … without any successful writeback"): (a) implicit lazytime dirtying never calls `f2fs_inode_dirtied`, and (b) prune-before-writeback is blocked in `inode_lru_isolate` before evict is ever reached. Details in §1–§2, §6.

---

## 1. LRU eligibility and dirty marking (Q1, Q6)

### 1.1 When is an inode added to the LRU — audit3 B1 claim verified line-by-line (Q6)

`fs/inode.c:551-568` (`__inode_lru_list_add`; public wrapper `inode_lru_list_add` at `fs/inode.c:573-576`):

```c
static void __inode_lru_list_add(struct inode *inode, bool rotate)
{
        lockdep_assert_held(&inode->i_lock);

        if (inode_state_read(inode) & (I_DIRTY_ALL | I_SYNC | I_FREEING | I_WILL_FREE))
                return;
        if (icount_read(inode))
                return;
        if (!(inode->i_sb->s_flags & SB_ACTIVE))
                return;
        if (!mapping_shrinkable(&inode->i_data))
                return;
        ...
}
```

**Audit3-guest B1's claim is correct**: `fs/inode.c:555` is a real add-LRU gate refusing any inode with `I_DIRTY_ALL | I_SYNC | I_FREEING | I_WILL_FREE` set, and `I_DIRTY_ALL` includes `I_DIRTY_TIME` (`include/linux/fs.h:749-751`: `I_DIRTY_INODE = SYNC|DATASYNC`, `I_DIRTY = INODE|PAGES`, `I_DIRTY_ALL = I_DIRTY|I_DIRTY_TIME`). The only two callers in-tree are `iput_final` (`fs/inode.c:2009`, `__inode_lru_list_add(inode, true)`) and `inode_sync_complete` after writeback (`fs/fs-writeback.c:1513-1519`). So: a dirty inode that drops its last ref is *not* put on the LRU (and `iput_final` returns anyway, `fs/inode.c:2006-2012` — the inode stays hashed, unreferenced, off-LRU); a clean unused inode is (re-)added when its writeback completes.

### 1.2 Does I_DIRTY_TIME-only dirtying of an LRU-resident clean inode keep it prune-eligible? No.

Marking dirty does not unlink the inode from the LRU (no `inode_lru_list_del` in `__mark_inode_dirty`, `fs/fs-writeback.c:2716-2860`; `inode_lru_list_del` is called only from `evict_inodes` and the drop path, `fs/inode.c:906,2033`). It stays physically on `s_inode_lru`, but `inode_lru_isolate` (`fs/inode.c:939-1017`) refuses to evict it. The decisive test, `fs/inode.c:966-974`:

```c
if (icount_read(inode) ||
    (inode_state_read(inode) &
     ~(I_REFERENCED | I_METADATA_WRITEBACK)) ||
    !mapping_shrinkable(&inode->i_data)) {
        list_lru_isolate(lru, &inode->i_lru);
        spin_unlock(&inode->i_lock);
        this_cpu_dec(nr_unused);
        return LRU_REMOVED;
}
```

Any state bit other than `I_REFERENCED|I_METADATA_WRITEBACK` — including `I_DIRTY_TIME`, `I_DIRTY_SYNC`, `I_DIRTY_DATASYNC`, `I_DIRTY_PAGES`, `I_SYNC` — makes isolate *remove the inode from the LRU without evicting it* (`LRU_REMOVED`, comment at `fs/inode.c:958-964`: "Inodes can get referenced, redirtied, or repopulated while they're already on the LRU … Remove them lazily here; iput, sync, or the last page cache deletion will requeue them. Nothing requeues them for I_METADATA_WRITEBACK, evict() writes that out instead."). Audit3 B1's description of `fs/inode.c:966-974` is also correct. After removal the inode is off-LRU and off the prune path entirely until a writeback-clean `inode_sync_complete` re-adds it (§1.1) — at which point f2fs FI has been healed by that same writeback (§2), so the eventual prune evict is clean.

### 1.3 mark_inode_dirty trace: time-only vs inode vs pages

Definitions: `include/linux/fs.h:731-751` (bits), `include/linux/fs.h:2214-2223` (`mark_inode_dirty` → `__mark_inode_dirty(I_DIRTY)`, `mark_inode_dirty_sync` → `__mark_inode_dirty(I_DIRTY_SYNC)`), `include/linux/fs.h:1722-1727` (`inode_time_dirty_flag`: `I_DIRTY_TIME` if `SB_LAZYTIME`, else `I_DIRTY_SYNC`).

`__mark_inode_dirty` (`fs/fs-writeback.c:2716-2860`) has two branches:

- **`flags & I_DIRTY_INODE` (SYNC/DATASYNC)** (`fs/fs-writeback.c:2724-2759`): if `I_DIRTY_TIME` was pending it is cleared and piggybacked into `flags` (`:2732-2739`), then `sb->s_op->dirty_inode(inode, flags & (I_DIRTY_INODE|I_DIRTY_TIME))` is called (`:2750-2752`) — for f2fs that is `f2fs_dirty_inode` → `f2fs_inode_dirtied` → **sets `FI_DIRTY_INODE`** (`fs/f2fs/super.c:1970-1976`, `fs/f2fs/super.c:1925-1929`). `I_DIRTY_INODE` then supersedes `I_DIRTY_TIME` (`flags &= ~I_DIRTY_TIME`, `:2758-2759`). Inode goes to `wb->b_dirty`.
- **else — `I_DIRTY_PAGES` or `I_DIRTY_TIME` only** (`fs/fs-writeback.c:2760-2768`): `dirtytime = flags & I_DIRTY_TIME`; `dirty_inode` is **not** called (comment `:2742-2747`: "only needed for I_DIRTY_INODE, not for just I_DIRTY_PAGES or I_DIRTY_TIME"). `I_DIRTY_TIME`-only inodes go to `wb->b_dirty_time` (`:2830-2836`); pages-only to `b_dirty`.

### 1.4 Explicit `touch -a` (utimensat) is NOT time-only on f2fs

Chain: `vfs_utimes` builds `ATTR_CTIME|ATTR_MTIME|ATTR_ATIME` (+`ATTR_TIMES_SET` when explicit times given) and calls `notify_change` (`fs/utimes.c:41,61-68`) → `inode->i_op->setattr` (`fs/attr.c:555-558`) → `f2fs_setattr` (`fs/f2fs/file.c:1129-1280`, registered for files at `fs/f2fs/file.c:1284` and dirs at `fs/f2fs/namei.c:1430`). `f2fs_setattr` ends unconditionally (`fs/f2fs/file.c:1261-1277`):

```c
__setattr_copy(idmap, inode, attr);
...
f2fs_mark_inode_dirty_sync(inode, true);   /* file.c:1274 */
f2fs_balance_fs(sbi, true);
```

`f2fs_mark_inode_dirty_sync(inode, true)` (`fs/f2fs/inode.c:40-57`): unless `FI_NEW_INODE` or RO, calls `f2fs_inode_dirtied(inode, true)` — **sets `FI_DIRTY_INODE`** and adds the inode to `sbi->inode_list[DIRTY_META]` gdirty list because `sync=true` (`fs/f2fs/super.c:1928-1935`) — then `mark_inode_dirty_sync` sets VFS **`I_DIRTY_SYNC`** (`fs/f2fs/inode.c:56`). Result of explicit `touch -a` on f2fs (lazytime or not): **`FI_DIRTY_INODE` + `I_DIRTY_SYNC` (+gdirty enrolment), no `I_DIRTY_PAGES`, no `I_DIRTY_TIME`** (superseded). `f2fs_balance_fs` normally returns at once when free sections suffice (`fs/f2fs/segment.c:445-446`); it does not write this inode back on the common path.

By contrast *implicit* atime (relatime, on read/readdir): f2fs inode ops have no `.update_time` (`fs/f2fs/file.c:1282-1291`, `fs/f2fs/namei.c:1418-1437`), so `touch_atime` falls back to `generic_update_time` (`fs/inode.c:2346-2349`) → `inode_update_atime` returns `inode_time_dirty_flag` (`fs/inode.c:2174-2175`) = `I_DIRTY_TIME` under lazytime (`SB_LAZYTIME` set from mount opt at `fs/f2fs/super.c:5331-5334`) → `__mark_inode_dirty(I_DIRTY_TIME)` → **no `dirty_inode`, no FI**. Relatime gating itself: `relatime_need_update` (`fs/inode.c:2133-2164`) — true first time (mtime≥atime on the vintage image), then at most once/day.

## 2. Evict-time writeback and f2fs lazytime triggers (Q2)

### 2.1 dispose_list → evict: sync only for I_METADATA_WRITEBACK, which f2fs never sets

`prune_icache_sb` → `list_lru_shrink_walk(inode_lru_isolate)` → `dispose_list` (`fs/inode.c:1025-1034`, `fs/inode.c:863-874`) → `evict` (`fs/inode.c:798-854`). The only pre-evict writeback is (`fs/inode.c:824-829`):

```c
if (inode->i_nlink &&
    (inode_state_read_once(inode) & I_METADATA_WRITEBACK))
        sync_inode_metadata(inode, 1);
if (op->evict_inode) { op->evict_inode(inode); } ...
```

f2fs never sets `I_METADATA_WRITEBACK`: its `super_operations` (`fs/f2fs/super.c:3797-3816`) has no `.sync_inode_metadata` op, and a tree-wide grep shows `set_inode_metadata_writeback` callers only in `fs/buffer.c:654`, `fs/fat/inode.c:906,950`, `fs/ext2/inode.c:1574`, `fs/minix/inode.c:656,687`, `fs/udf/inode.c:2001` — none in `fs/f2fs/`. (Audit3 B1 point 3 correct.) So *if* a dirty f2fs inode could reach `evict()`, no healing sync would run — but §1.2 shows prune's isolate stops it earlier. Hypothetically, if the bit were set, `sync_inode_metadata` (`fs/fs-writeback.c:3115-3124`, WB_SYNC_ALL, metadata-only) would convert TIME→SYNC via `sync_lazytime` (`fs/fs-writeback.c:1829-1833`) and call `f2fs_write_inode` (`fs/fs-writeback.c:1871-1872`), healing or stranding per §2.3.

### 2.2 F2fs lazytime writeback triggers (there is no f2fs .sync_lazytime op)

f2fs registers neither `.sync_lazytime` (no hit in `fs/f2fs/`) nor `.update_time`; generic `sync_lazytime()` therefore degenerates to `mark_inode_dirty_sync` (`fs/fs-writeback.c:1774-1784`), which is the moment `FI_DIRTY_INODE` gets set for a time-only inode. Triggers:

1. **Close-to-open / last iput**: `iput` with `i_nlink>0` calls `sync_lazytime` and retries (`fs/inode.c:2067-2068`), and refuses to drop the last ref while `I_DIRTY_TIME` remains (`fs/inode.c:2071-2074`). Conversion to SYNC+FI happens here; then `iput_final` LRU-add is refused (dirty, §1.1) — inode retained hashed, not evicted.
2. **sync(2)/syncfs/umount/remount-RO**: `sync_inodes_sb` WB_SYNC_ALL (`fs/fs-writeback.c:3035-3075`; SYNC_ALL includes `b_dirty_time`, `:3050-3052,:1127-1131`) → `__writeback_single_inode` calls `sync_lazytime` for WB_SYNC_ALL (`fs/fs-writeback.c:1829-1833`) → convert+FI → `write_inode`.
3. **Expiry**: `dirtytime_expire_interval` default 12h (`fs/fs-writeback.c:64`); `wakeup_dirtytime_writeback` (`fs/fs-writeback.c:2635-2651`) + `time_after(... dirtytime_expire_interval)` conversion (`fs/fs-writeback.c:1831-1833`). Irrelevant on guest timescales unless sysctl lowered.
4. **Checkpoint (explicit-touch inodes only)**: `f2fs_sync_inode_meta` iterates the gdirty list and calls `sync_inode_metadata` + `f2fs_update_inode_cache` directly (`fs/f2fs/checkpoint.c:1441-1445`). Implicit TIME-only inodes are not on gdirty (never dirtied via `f2fs_inode_dirtied`), so checkpoint alone does not heal them — but reaching a checkpoint via sync/remount/umount always runs trigger 2 first.
5. **Evict**: only via the `I_METADATA_WRITEBACK` gate (§2.1) — never for f2fs. The shutdown-only `evict_inodes` path (no dirty check, `fs/inode.c:885-925`) is preceded by `sync_filesystem` in `generic_shutdown_super` (`fs/super.c:702,709`), i.e. trigger 2.

### 2.3 What f2fs_write_inode does with a converted/time inode

`fs/f2fs/inode.c:783-813`: early return 0 only if times are disk-consistent **and** FI clear (`:790-792`, "atime could be updated without dirtying f2fs inode in lazytime mode") — by construction not the FI-set case. Otherwise `f2fs_update_inode_cache` (`fs/f2fs/inode.c:755-781`) → success copies times and clears FI via `f2fs_inode_synced` (`fs/f2fs/inode.c:665`, `fs/f2fs/super.c:1959`); `-ENOENT` **silently returns with FI stranded** (`fs/f2fs/inode.c:766-767`); `-EFSCORRUPTED` → `f2fs_stop_checkpoint` (`fs/f2fs/inode.c:769-776`) → sets `CP_ERROR_FLAG` (`fs/f2fs/super.c:4893`) and memsets all fault info (`fs/f2fs/super.c:4955`), which suppresses the target BUG (guard, `fs/f2fs/inode.c:986-988`) and disarms injection. `f2fs_write_inode` returns 0 regardless (`fs/f2fs/inode.c:810-813`), so VFS clears its dirty bits (`fs/fs-writeback.c:1842-1843`) even on ENOENT strand — *that* VFS-clean/FI-dirty state is the only prune-evictable BUG state, and it requires the ENOENT condition (NAT NULL/NEW with node cache not uptodate, `fs/f2fs/node.c:1504-1508`), absent for image inodes 3–9 and guest-created inodes per `fix4-image.md` §3/§5. The `-ENOSPC` checkpoint-not-ready return (`fs/f2fs/inode.c:801-804`) re-dirties sync and needs `SBI_CP_DISABLED`+low space (`fs/f2fs/segment.h:734-744`), which also trips the guard's `!SBI_CP_DISABLED` term — self-suppressing.

## 3. drop_caches=2 vs kswapd prune (Q3)

Same path, same eligibility rules; differences are context and completeness only. There is no `shrink_icache_memory` in this tree; the per-sb shrinker is `super_cache_scan` (`fs/super.c:388-389` registration).

- **drop_caches**: sysctl handler `drop_caches_sysctl_handler` (`fs/drop_caches.c:51-79`): bit 1 → `drop_pagecache_sb` (invalidate pages, igrab/iput every inode — note the iput here can itself perform the §2.2(1) lazytime conversion, but the result is still VFS-dirty); bit 2 → `drop_slab()` (`fs/drop_caches.c:67-69`); `echo 3` runs bit1 then bit2 in that order.
- `drop_slab` (`mm/vmscan.c:494-509`) loops `drop_slab_node` → `shrink_slab(GFP_KERNEL, nid, memcg, 0)` (`mm/vmscan.c:481-492`) until a full pass frees ≤1 object — i.e. it tries to empty everything, synchronously in the writer's context, before the `echo` returns.
- `shrink_slab` invokes the sb shrinker's `scan_objects = super_cache_scan` (`fs/super.c:181-236`): checks `__GFP_FS` (`:197`), prunes dcache first (`prune_dcache_sb`, `:224-225`) then icache (`prune_icache_sb`, `:226-227`) — dcache-first matters because dentries pin inodes (`icount>0` skip, §1.2).
- **kswapd/direct reclaim**: `shrink_node`/`shrink_lruvec` → `shrink_slab(sc->gfp_mask, ..., sc->priority)` (`mm/vmscan.c:5327`, `mm/vmscan.c:6447-6448`) → identical `super_cache_scan`. Differences: async context and priority-scaled `nr_to_scan`; `current_is_kswapd()` changes only accounting in isolate (`fs/inode.c:995-998`) and the post-evict record workqueue choice (`fs/f2fs/inode.c:1014-1025`) — **not** eligibility. Both paths hit the identical `inode_lru_isolate` dirty gate.

Conclusion for Q3: `drop_caches=2` (or 3) is if anything *more* thorough than kswapd, and still cannot evict a VFS-dirty inode. The syzbot stack (`kswapd → shrink_node → shrink_slab → super_cache_scan → prune_icache_sb → evict → BUG`, `fix-repro-opts.md` §1a) therefore proves the syzbot inode was VFS-clean/FI-dirty at isolate time — i.e. a prior writeback had already stranded FI (ENOENT-class), not that prune evicted a lazily-dirtied inode directly.

## 4. Guest ops feasibility (busybox guest, config as given) (Q4)

### (a) `mount -t f2fs -o loop,fault_injection=174,fault_type=2097152 img mp` — UNVERIFIED, needs runtime proof

Kernel side is fine *if* the options arrive: `fault_injection`/`fault_type` parse at `fs/f2fs/super.c:957-970`, apply at `fs/f2fs/super.c:1774-1779`, print `build fault injection rate: 174` at `fs/f2fs/super.c:92`. BusyBox side cannot be verified from this tree (no busybox source/binary in the trace scope). From knowledge of the busybox mount applet (to be treated as unverified): busybox `mount` handles `-o loop` itself via loop ioctls when built with loop support, and passes unrecognized options for non-vfat filesystems through in the data string to `mount(2)`; if loop handling is absent, `loop` leaks into the f2fs option string and the mount fails loudly on the unknown parameter (f2fs `fsparam` parse is strict). **Proof in-guest is cheap and mandatory**: the serial must show `build fault injection rate: 174` / `type: 0x200000` for that mount; absence = options never arrived. (The in-repo CI repro mounts via syscall from C, `ci/repro/f2fs-repro.c`, so this busybox question only affects a standalone guest producer, not CI.)

### (b) `touch -a file` on relatime+lazytime f2fs — dirties FI, but with SYNC, not time-only

Per §1.4: busybox `touch -a` uses `utimensat`/`futimens` with atime=UTIME_NOW (mtime omitted) → `vfs_utimes` → `f2fs_setattr` → **FI set + VFS `I_DIRTY_SYNC` + gdirty enrolment, no PAGES**. Relatime is irrelevant (explicit times bypass it). So (b)'s hope — "dirty FI without I_DIRTY_SYNC/PAGES" — is exactly backwards on f2fs: explicit touch is a *sync* dirtying. The genuinely time-only route (FI clear) is implicit atime via read/readdir/`touch_atime`, gated by relatime (§1.4).

### (c) Lifecycle walk: create+write+sync+close (clean, LRU) → touch -a → drop_caches

| step | VFS i_state | f2fs FI | on s_inode_lru? | prune outcome |
|---|---|---|---|---|
| create+write+close, then sync/checkpoint | clean (writeback healed, `inode_sync_complete` adds LRU, `fs/fs-writeback.c:1519`) | clear | yes (`I_REFERENCED` maybe) | evictable — but clean, no BUG |
| `touch -a` (utimensat, ref held) | `I_DIRTY_SYNC` set while `icount>0` | **set** (+gdirty) | still physically present | isolate would skip (`icount>0`, `:966`) |
| utimensat returns, path iput (last ref) | `I_DIRTY_SYNC` | set | LRU-add refused (`fs/inode.c:555` gate via `:2009`) → **removed/absent** | not visited by prune at all |
| `echo 3 > drop_caches` now | `I_DIRTY_SYNC` | set | absent, or removed-without-evict if it was still resident (`LRU_REMOVED`, `:966-974`) | **no evict — deterministic** |
| flusher/sync/checkpoint writeback (seconds later, or next sync/remount/umount) | cleared by writeback (`fs/fs-writeback.c:1842`) | **cleared** (valid NAT, heal) | re-added clean | later prune evicts clean inode; FI clear → no BUG |

Implicit-atime variant differs only in row 2–3: `I_DIRTY_TIME`, FI clear; last iput converts to `I_DIRTY_SYNC`+FI (`fs/inode.c:2067-2068` → `fs/fs-writeback.c:1782`) and the same refusal follows. A touch-vs-prune race cannot rescue this: during utimensat/lookup the inode refcount is ≥1, so isolate's `icount>0` skip (`fs/inode.c:966`) already excludes it; the dirtying happens before the final iput drops the count.

Reachability caveat for the embedded image specifically (`fix4-image.md` §3): root's dentry block (5633) lies beyond the truncated 20 MB loop device, so pathname ops on root children (and creating new files in root) fail at lookup with EIO before any dirtying; only the root inode itself (ino 3, iget'ed at mount) is touchable via `.` — and root writeback heals (valid NAT/footer). On a full 64 MiB image the pathname ops would reach their inodes, but every one of them still heals on writeback per `fix4-image.md` §3.

## 5. Footer counter reality check (Q5)

Mechanism: one shared `inject_ops` atomic per sbi (`fs/f2fs/f2fs.h:81-92` struct lives in `F2FS_OPTION(sbi)`; sbi is `kzalloc`'d per mount, `fs/f2fs/super.c:5226`). `__time_to_inject` (`fs/f2fs/f2fs.h:2149-2169`) increments only when rate≠0 and the type bit is set, fires at `>= inject_rate`, resets to 0, and logs `inject inconsistent footer …`. With footer-only mask `2097152` (bit 21, `fs/f2fs/f2fs.h:65`), only footer-sanity calls increment. Footer sanity is reached at `fs/f2fs/node.c:1581-1582` only after nid/type checks pass, from: `__get_node_cache` entry-hit `fs/f2fs/node.c:1639` (every `f2fs_get_{inode,node,xattr}_cache`, LOCKED hits included), checkpoint node write `fs/f2fs/node.c:1811-1815`, and cache bio completions `fs/f2fs/data.c:316,433`.

**Reset behaviour**: fresh mount → zeroed sbi. Any remount → `default_options(..., true)` memsets all fault info (`fs/f2fs/super.c:2898` → `:2655` FAULT_ALL), then apply re-arms only if the remount data carries the opts, resetting `inject_ops=0` (`fs/f2fs/super.c:1774-1776`, `:90`). So the repro's mount/remount-RO cycle resets per iteration (audit3 B2's per-mount bound stands *for that program*), but a **single long-lived mount accumulates across the whole mount life**.

**Can >174 accumulate in one mount with a stat/touch loop? Yes, conditionally.** Per cycle on one file: cached-inode stat = 0 (iget hit returns without `do_read_inode`, `fs/f2fs/inode.c:587-592`); explicit touch = 0 in setattr itself; writeback of that inode = 1 (`f2fs_update_inode_cache` → `__get_node_cache`, `fs/f2fs/inode.c:761`); drop_caches evict + re-stat = 1–2 (iget I_NEW → `do_read_inode` `fs/f2fs/inode.c:437-439`, plus parent dir iget); checkpoint node flush ≈ 1–2 for that node (`fs/f2fs/node.c:1811` + `fs/f2fs/data.c:316`). So ~2–4 eligible calls per (touch + drop_caches + stat) cycle → 174 reachable in roughly 50–90 cycles (seconds to a minute of tight looping), *provided* the inode is actually evicted between cycles (clean after heal) and no remount intervenes. Without drop_caches, only writeback/checkpoint calls count (~1–2/cycle) — still reachable in a few hundred cycles. Full-mask (0x3bfe8c) mounts increment on many additional sites (alloc/block/checkpoint/etc.), reaching 174 far sooner but with uncontrolled phase.

**Does a footer hit break the producer?** On read paths: recoverably. `f2fs_sanity_check_node_footer` sets only `SBI_NEED_FSCK` + `-EFSCORRUPTED` (`fs/f2fs/node.c:1585-1595`, no CP flag); `__get_node_cache` drops the entry's dirty/uptodate state (`fs/f2fs/node.c:1643` → `fs/f2fs/cache.c:91-105`) forcing a disk re-read next time — cached in-memory inode times in a dirty node entry are discarded, but the VFS inode and its FI state are untouched, and the counter resets (`fs/f2fs/f2fs.h:2162`), so looping continues. An iget hit goes `bad_inode` → `iget_failed` → `ERR_PTR(-EFSCORRUPTED)` (`fs/f2fs/inode.c:592-594,633-637`): that one stat/lookup fails, the next succeeds. On the writeback path (`f2fs_update_inode_cache` or checkpoint node write) the same hit is fatal to the producer: `-EFSCORRUPTED` → `stop_checkpoint` → CP_ERROR + full fault disarm (`fs/f2fs/inode.c:769-776`, `fs/f2fs/super.c:4949-4958`), permanently suppressing the BUG on that sbi. **Either way a footer hit never creates the stranded-FI state** — it is a read failure or a mount-poisoning stop, never an ENOENT-style silent strand. Phase of call #174 is guest-influenceable only in distribution (writeback calls are a minority of the loop above), not deterministically steerable by shell ops, and the "good" phase (read hit) gains nothing.

## 6. Cross-check summary (Q6 + discrepancies found)

- `fs/inode.c:555` — **audit3 B1 correct**: genuine dirty gate on LRU add (quoted §1.1), alongside `icount`, `SB_ACTIVE`, `mapping_shrinkable` (`fs/inode.c:557-562`).
- `fs/inode.c:966-974` — **audit3 B1 correct**: isolate removes-but-does-not-evict any inode with bits beyond `I_REFERENCED|I_METADATA_WRITEBACK` or `icount>0`.
- `fix-repro-opts.md` §2d "prune-before-writeback / lazytime sets FI" — **incorrect for prune** (§1.2, §1.4): implicit TIME never sets FI and is isolate-blocked; explicit touch sets FI+SYNC and is isolate-blocked. Its "evict() only syncs if METADATA" premise is right, but unreachable via prune.
- `fix-repro-opts.md` §2d ENOENT-strand route — **correct mechanism, absent precondition** in this image (`fix4-image.md` §3) and for guest-created inodes (LOCKED heal, `fs/f2fs/node.c:1492-1497`).

## Verdict and recommended guest sequence

**Viable deterministic producer? NO.** Atime-only (implicit) → no FI. Explicit touch → FI+SYNC+gdirty → isolate/LRU exclusion is deterministic in code, not probabilistic: P(prune evicts it) = 0. The BUG additionally needs a VFS-clean/FI-dirty inode, which needs an ENOENT-class silent writeback failure that this image/guest-created inodes do not provide, or a footer hit that poisons CP instead. Overall probability via the atime route ≈ 0 (residual unknown-dynamic residue only, cf. audit3's 0.1–4% per-run estimate for its different producer — do not re-run hoping the atime variant changes the LRU rules).

If a runtime falsification run is still wanted (cheap, guest-only), the least-bad sequence — long-lived mount (no remount resets, §5), root target (only pathname-reachable inode in the truncated image, §4c), explicit touch, immediate drop, no sync before drop:

```sh
mount -t f2fs -o loop,lazytime,fault_injection=174,fault_type=2097152 img $mp
i=0; while [ $i -lt 200 ]; do
  touch -a $mp/.                      # explicit: FI+SYNC (expect NO evict)
  echo 3 > /proc/sys/vm/drop_caches   # prune attempt before any sync
  stat $mp/. >/dev/null                # re-iget after heal+evict (footer calls)
  i=$((i+1))
done
umount $mp                             # evict_inodes route (sync heals first)
```

Expected outcome per this trace: no BUG/warn; serial may show `inject inconsistent footer` after ~50–90 cycles (§5) and the run remains negative unless an unknown dynamic strand intervenes.

**Assumptions needing runtime proof** (each independently falsifiable in serial/guest): (1) busybox mount passes `loop`+fault opts through and sets up the loop device (§4a — proof: `build fault injection rate: 174` line); (2) busybox `touch -a` really issues utimensat/futimens and the atime actually changes (proof: stat before/after); (3) `.` is touchable by pathname in the truncated image despite root block 5633 > EOF; (4) mount actually carries lazytime+relatime as intended; (5) inode is clean+LRU-resident before each touch (requires prior heal+evict cycle — not directly observable from guest); (6) no flusher writeback lands between touch and drop_caches on early cycles (timing race, unenforceable from shell); (7) footer counter reaches 174 before any remount and the hit phase is a read, not writeback (proof: `inject inconsistent footer` line, absence of prior `Stopped filesystem due to reason:`); (8) CP_ERROR/SBI_CP_DISABLED stay clear until evict. Items (1)–(3) are prerequisites even to run the falsification; (5)–(7) are why even a "successful" hit would not constitute a deterministic producer.
