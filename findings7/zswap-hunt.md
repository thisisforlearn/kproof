# Wave-7 zswap/zsmalloc/zpool hunt — 2026-12-15

Scope: `linux/mm/zswap.c` (1903 lines), `linux/mm/zsmalloc.c` (2339 lines),
`linux/mm/zpool.c`. Kernel tree read-only; nothing modified/built/run.
All line numbers below were re-read and confirmed in this tree on 2026-12-15.

## Scope note: `mm/zpool.c` does not exist in this tree

`glob mm/z*.c` returns only `zswap.c` and `zsmalloc.c`. zpool was removed
upstream years ago; zswap now talks to zsmalloc directly
(`zs_create_pool`/`zs_malloc` in `zswap_pool_create()`/`zswap_compress()`).
Nothing to hunt in zpool.c; noted so the absence is not mistaken for a miss.

## Duplicate gate (HARD GATE): UNVERIFIED — all sources blocked

- `websearch` (lore/PatchWork/syzbot queries): HTTP 402.
- `webfetch https://lore.kernel.org/all/?q=zswap_pool+percpu_ref+resurrect`:
  Anubis bot-wall ("Making sure you're not a bot!").
- `webfetch` PatchWork API (`patchwork.kernel.org/api/1.5/patches/?query=...`):
  same Anubis wall.

No duplicate evidence either way. **Every finding below is UNVERIFIED for
duplicates** and must be re-checked on lore/PatchWork/syzbot before posting.

---

## F1. zsmalloc `zspage_lock`: reader count can corrupt the writer sentinel — `mm/zsmalloc.c:370-418, 1679-1715`

**Confidence: medium-high (code flaw certain; trigger window narrow). Score: 3/5**
(severity high if hit, but QEMU race proof hard; fix is small and clear).

The hand-rolled rwlock (`struct zspage_lock`, lines 321-325) encodes
unlocked=`0`, writer=`-1`, readers=`>0`:

- `zspage_read_lock()` (370-381): `spin_lock; zsl->cnt++; spin_unlock` —
  **never checks for an active writer**. If `cnt == ZS_PAGE_WRLOCKED (-1)`,
  the increment produces `0`, i.e. "unlocked", while a writer still holds
  the zspage.
- `zspage_write_unlock()` (410-418): `zsl->cnt = ZS_PAGE_UNLOCKED;` —
  a **plain store without `zsl->lock`**, unlike every other accessor
  (376-378, 389-391, 398-406 all take the spinlock). Concurrent with a
  reader increment this is a lost update; a reader that incremented
  `-1 -> 0` during writer tenure and then releases with `cnt--`
  (383-392) leaves `cnt == -1` after the writer's own unlock stored `0`:
  the zspage is then permanently "write-locked" (all future
  `zspage_write_trylock()` fail).

Why this is reachable: `zs_obj_read_sg_begin()`/`zs_obj_write()` call
`zspage_read_lock()` only while holding `pool->lock` read lock
(1135-1141, 1197-1203), and both writers (`zs_page_migrate` 1785,
`__zs_compact` 1966) take `pool->lock` write first, so those readers
cannot increment during writer tenure. **But `lock_zspage()` takes
`zspage_read_lock()` with no `pool->lock` at all** (1692, 1711), and it is
called from the deferred-free worker `async_free_zspage()` (1895) —
which runs asynchronously (`schedule_work`, 1905-1908) exactly on
zspages whose free previously contended. Timeline:

1. Migration/compaction write-locks zspage (`cnt=-1`, `pool->lock` held).
2. Deferred-free worker runs `lock_zspage()`: `zspage_read_lock()` makes
   `cnt=0`; it then traverses/locks zpdescs believing the chain is stable.
3. Writer finishes, `zspage_write_unlock()` stores `0` (or worse, the
   worker's later `cnt--` restores `-1` permanently).
4. Either a second writer now passes `zspage_write_trylock()` while
   `lock_zspage()` is mid-traversal (chain replaced under it by
   `replace_sub_page()`, 1717-1740 → missed/wrong zpdesc locks →
   `__free_zspage_lockless()` frees a page migration still owns), or the
   zspage is stuck at `-1` and migration/compaction permanently `-EBUSY`.

The in-tree TODO at 1767-1772 already acknowledges zspage-destroy races
in this area; this is the concrete counter-corruption mechanism behind
part of it.

Fix direction (for the eventual patch, not applied): make
`zspage_read_lock()` wait until `cnt >= 0` before incrementing (writers
are trylock-only and atomic, so spinning on `zsl->lock` is consistent
with the stated design at 352-369), and take `zsl->lock` in
`zspage_write_unlock()`.

QEMU proof feasibility: **2/5**. Needs `CONFIG_COMPACTION=y`, zram or
zswap pool, memory pressure to drive deferred frees, plus concurrent
compaction (`/sys/kernel/mm/compaction/*` or `echo compact > …`) racing
deferred-free work on the same zspage. KASAN + `CONFIG_DEBUG_SPINLOCK`
help, but the window (writer tenure ≈ one page copy) makes a reliable
repro unlikely; a lockdep/KCSAN splat on `zsl->cnt` is the realistic
best case.

## F2. zswap entry published in xarray before initialization; safety rests entirely on folio-lock + swapcache-count exclusion — `mm/zswap.c:1462-1515, 777-794`

**Confidence: high that the window exists; low that it is reachable today.
Score: 2/5** (latent hazard; a hardening fix — fully initialize before
`xa_store()` — is trivially mergeable, but maintainers may call it
unnecessary churn).

`zswap_store_page()` does, in order: `entry->pool_idx = pool->idx` (1462),
`xa_store(...)` publishes the entry (1464-1466), frees any replaced old
entry (1480-1481), and only then takes the pool ref (1490), objcg ref +
charge (1491-1494), increments counters (1495-1497), and sets
`swpentry`/`objcg`/`referenced`/`lru` (1509-1515).

In that window the entry is visible to every xarray reader with stale
slab-reused fields. The comment at 1499-1508 argues safety from:
(1) folio lock excludes concurrent store/load/invalidate, and
(2) not-yet-on-LRU excludes shrinker writeback.

I verified the exclusion chain for the only out-of-folio-lock invalidate
caller: `zswap_invalidate()` ← `swap_range_free()` (`mm/swapfile.c:1391`)
← `__swap_cluster_free_entries()` (1995-2044), whose
`VM_WARN_ON(!swp_tb_is_shadow(old_tb) || __swp_tb_get_count(old_tb) > 1)`
(2014) proves slots are only freed after swapcache drop, i.e. a slot
whose folio is locked in swapcache (the store path, `VM_WARN_ON_ONCE`
1536-1537) cannot be invalidated concurrently. The other caller is
`zswap_store()` itself (1594, same thread).

Consequence if that invariant ever breaks (future caller, new invalidate
site): `zswap_entry_free()` (777-794) would `list_lru_del()` an entry
whose `lru` list head is still stale slab contents (INIT_LIST_HEAD only
at 1513), `zs_free()`+`zswap_pool_put()` a pool ref that was never taken
for this entry (pool pointer resolved via the pre-publish `pool_idx`,
which after id reuse can name a *different live pool* →
`zs_free()` on the wrong pool), and uncharge an objcg that was never
charged (memcg `MEMCG_ZSWAP_B` underflow). The store thread would then
continue writing `swpentry`/`objcg` into the freed slab object and
`zswap_lru_add()` it — classic UAF + counter corruption.

Recorded as a latent lifetime hazard, not a demonstrated reachable bug.
QEMU proof feasibility: **1/5** (needs fault injection or a hypothetical
new invalidate caller; KASAN cannot catch it without a reproducer).

## F3. Compressor fallback leaks the old parameter string — `mm/zswap.c:397-401`

**Confidence: high. Score: 1/5** (real but trivial; one-line fix).

In `__zswap_pool_create_fallback()`:

```c
if (WARN_ON_ONCE(!crypto_has_acomp(zswap_compressor, 0, 0))) {
    zswap_compressor = ZSWAP_PARAM_UNSET;   /* 399: literal, old heap string never freed */
    return NULL;
}
```

Compare the sibling branch at 389-395, which correctly calls
`param_free_charp(&zswap_compressor)` before reassigning. Here the
previous heap-allocated parameter string (a `kmalloc_parameter()`
allocation tracked in `kernel/params.c:48-61`) is leaked permanently —
it stays on `kmalloced_params` list for the life of the kernel. Reachable
only on the "default compressor unavailable — Kconfig bug?" path (398),
hence the low score. Note the literal assignment itself is safe:
`param_set_charp()`/`param_free_charp()` use `maybe_kfree_parameter()`
(`kernel/params.c:64-77, 262-302`), which no-ops for non-kmalloc_parameter
pointers, so this is a leak, not a `kfree(rodata)`.

QEMU feasibility: **4/5** trivial (`zswap.compressor=<bogus>` at boot →
WARN path → kmemleak report), but impact is a few dozen bytes once.

## F4. Pool-limit percent arithmetic can wrap with root-set tunables — `mm/zswap.c:113-119, 519-527`

**Confidence: high arithmetically; impact negligible. Score: 1/5.**

```c
return totalram_pages() * zswap_max_pool_percent / 100;              /* 521 */
return zswap_max_pages() * zswap_accept_thr_percent / 100;           /* 526 */
```

Both percents are plain `uint` module params (0644, root-writable) with
no range validation. On 32-bit (`unsigned long` = 32-bit),
`totalram_pages()` for a ~4 GiB machine (~2^20 pages) times a percent
near `UINT_MAX` wraps the limit to a small/large arbitrary value.
64-bit needs ~17 TiB RAM to wrap. Failure direction is benign
(reject-to-disk or early shrinker activity), root-only, and the same
pattern is upstream — listed for completeness, likely rejected by
maintainers as non-actionable.

QEMU feasibility: **5/5** (`echo 4294967295 > …/max_pool_percent` as
root), which is precisely why it is not worth a patch.

---

## Evaluated and rejected (checked, not bugs in this tree)

1. **Large-folio swapin `-EIO` data-loss (`zswap_load`, 1661-1668).**
   THP swapin orders are forced to 0 when zswap was ever enabled
   (`thp_swapin_suitable_orders()`, `mm/memory.c:4917-4918`); cluster/VMA
   readahead allocates order-0 folios (`swap_cache_read_folio`,
   `mm/swap_state.c:714`). The `-EIO` branch is defensive dead code.
   `zswap_is_present()` (1608-1623) is sound: pinned ranges are
   size-aligned and ≤ one 16K-page address space.
2. **`zs_lookup_class_index()` int overflow via huge `size`
   (`mm/zsmalloc.c:535-549, 1109-1117`).** `get_size_class_index(int)`
   would go negative for `size` ≳ 2^31, but the only in-tree caller
   (zram, `drivers/block/zram/zram_drv.c:2504-2505`) passes compressed
   lengths ≤ `PAGE_SIZE`, and `zs_malloc()` range-checks before lookup
   (1316-1320). API-hardening at most.
3. **`__zs_compact()` dst zspage not write-locked (1981-1985).**
   `migrate_zspage()` only touches free slots of dst; in-use slots being
   read are protected by `pool->lock` write exclusion for new readers
   and by free-list disjointness for pre-existing readers. Sound.
4. **Compressor-switch pool resurrection (`zswap.c:496-517, 597-637`).**
   `percpu_ref_tryget()` (non-live) on a dying pool is safe here:
   tryget pins the ref so release cannot fire before
   `percpu_ref_resurrect()` (609), and the core serializes the pending
   atomic switch under `percpu_ref_switch_lock` with waitqueue
   completion (`lib/percpu-refcount.c:265-283, 463-478`). Kill/put
   pairing on all paths (create, resurrect, param failure) checks out;
   double-kill is unreachable because the `strcmp` gate (580) prevents
   resurrecting the current pool.
5. **Acomp ctx NULL deref on unprepared CPU (`zswap.c:868, 950` vs
   799-854).** `cpuhp_state_add_instance()` failure aborts pool creation
   before publication (`kernel/cpu.c:2424-2428`, node never linked on
   error — the comment at `zswap.c:333-338` is accurate), and later
   CPU-online prepare failures fail the online operation. No path runs
   compress/decompress on a CPU with `req == NULL`.
6. **`huge_class_size` boundary (`zsmalloc.c:2181-2194`).** Computed by
   script for 4K pages: first class (descending) with
   `pages_per_zspage != 1 && objs_per_zspage != 1` is size 3264
   (chain 4, 5 objs) → `huge_class_size = 3257`; true huge classes
   (chain 1, objs 1) start at 3280. Matches the documented semantics
   ("first huge class", handle-adjusted) that zram relies on
   (`zram_drv.c:2324`). Global set-once is deterministic per config.
7. **Size-class/zspage-count overflow audit.** Scripted all plausible
   configs (x86_64/arm64 4K/16K/64K, 32-bit PAE, UML; chain 4/16):
   `ZS_SIZE_CLASSES` ∈ [253,257] fits the 9-bit `zspage->class`
   bitfield (331); `objs_per_zspage` max 2048 fits `ZS_OBJ_IDX_BITS`
   in every config; `ZS_MIN_ALLOC_SIZE ≤ ZS_MAX_ALLOC_SIZE` holds
   (static_assert at 169-170 is meaningful). No overflow found.
   `pages_allocated` accounting in the new lockless `zs_free()`
   (1461-1485) subtracts `ZS_OBJS_ALLOCATED` under `class->lock` and
   `pages_allocated` after unlock — no double-subtract vs the
   `__free_zspage()` path (911-918), which is used by compaction/async
   under lock. Transient overcount between the two subtractions is
   benign (limit checks are advisory).
8. **Shrinker memcg cursor refcount (`zswap.c:1395-1417, 742-752`).**
   Matches `mem_cgroup_iter()` semantics (iter drops `prev` ref,
   `mm/memcontrol.c:1374-1375`); the extra `tryget_online` ref is put
   after `shrink_memcg()`. No leak/UAF found.
9. **`zswap_shrinker_count()` swapin subtraction (1274-1283).** The
   cmpxchg loop consumes `min(nr_disk_swapins, nr_freeable)`; the
   unsigned subtraction cannot underflow. `mult_frac()` denominators
   are zero-checked at 1262.
10. **Writeback `xa_erase` after verify (`zswap.c:1048-1058`).**
    Between pointer verification and erase, the entry cannot be
    invalidated or replaced: the just-allocated swapcache folio is
    locked by this thread (store/load/invalidate all excluded, see F2
    chain). ABA slab reuse is benign here because decompression reads
    the *current* entry's data.

## QEMU proof summary

| Finding | Proof feasibility | Notes |
|---|---|---|
| F1 zspage_lock cnt | 2/5 | Needs compaction + deferred-free race; KCSAN/lockdep splat realistic, hang unlikely |
| F2 publish window | 1/5 | Latent; no known reachable trigger in this tree |
| F3 param string leak | 4/5 | Bogus default compressor at boot + kmemleak |
| F4 percent wrap | 5/5 | Root sysfs write; no impact |

## Bottom line

One concrete, fixable locking flaw (F1, zsmalloc `zspage_lock` counter
handling vs the pool-lock-free `lock_zspage()` path), one latent
lifetime hazard worth a hardening patch (F2), and two trivial items
(F3/F4). Everything else in the hinted areas — pool accounting,
class-size arithmetic, entry lifetime under current callers,
compressor refcount/resurrection — checked out as sound in this tree.
All findings UNVERIFIED against lore/PatchWork/syzbot (gate blocked,
see top); scores are mergeability-adjusted, not severity-only.
