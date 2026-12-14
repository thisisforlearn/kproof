# mm core hunt — findings5/mm-hunt.md

Kernel: `D:\bugs-in-linux\linux` (shallow, HEAD `36727e33d`, 7.4-rc6).
READ-ONLY audit on 2026-12-14, no build/run. All line numbers re-read
from the tree. Scope (exclusive): `mm/filemap.c`, `mm/shmem.c`,
`mm/swap*.c` (`swap_state.c`, `swapfile.c`, `swap_table.h`, `swap.h`),
`mm/truncate.c`, `mm/readahead.c`, `mm/madvise.c`, fault path in
`mm/memory.c`. Out-of-scope files are cited only as trigger context
and marked as such.

## Duplicate gate (HARD GATE) — UNVERIFIED

Per-finalist lore/PatchWork/syzbot checks could not be completed live:

- `websearch` queries (all returned HTTP 402):
  - `lore.kernel.org shmem_get_partial_folio swapin failure truncate hole punch`
  - `syzbot tmpfs hole punch swapin error stale swap entry partial folio truncate`
  - `"truncate_inode_partial_folio" split fails dirty discard folio bug`
  - `patchwork shmem_undo_range swapin folio partial truncate failure`
- `webfetch https://lore.kernel.org/all/?q=shmem_get_partial_folio`
  → Anubis bot-wall ("Making sure you're not a bot!").
- `webfetch https://patchwork.kernel.org/api/1.1/patches/?name=shmem_get_partial_folio`
  → Anubis bot-wall.

Verdict for both finalists: **UNVERIFIED — re-run lore/PatchWork/syzbot
search before submitting either.** Do not submit on the basis of this
file alone.

---

## Candidate 1 — shmem partial-edge swapin failure is swallowed; hole-punch/truncate silently leaves the old swap entry in place — 3/5

**Where:** `mm/shmem.c:1328-1353` (`shmem_get_partial_folio`),
`mm/shmem.c:1413-1432` (edge handling in `shmem_undo_range`),
`mm/shmem.c:2546-2549` (poison return in `shmem_swapin_folio`),
`mm/shmem.c:1225-1226` (`shmem_free_swap` straddle refusal).

`shmem_get_partial_folio()` exists so that truncate/hole-punch edges
that fall inside a swap entry can be swapped in, zeroed/split by
`truncate_inode_partial_folio()`, and dropped:

```c
if (shmem_swapin_folio(inode, index, &folio, SGP_READ, gfp, NULL, NULL) == -EEXIST)
        goto retry;
return folio;                       /* :1350-1352 */
```

Only `-EEXIST` (raced with another fault) is retried. Every other
swapin error — `-ENOMEM` (folio allocation in the swapin path),
`-EIO` (folio not uptodate, or a poison marker: the swapin entry point
sets `*foliop = NULL` at :2546 and returns `-EIO` at :2548-2549 for
`make_poisoned_swp_entry()` markers), `-EINVAL` (swap device gone) —
falls through with `folio == NULL`, indistinguishable from "no folio
at this index". The callers then skip the partial-folio work
entirely:

```c
folio = shmem_get_partial_folio(inode, lstart >> PAGE_SHIFT);
if (folio) { ... truncate_inode_partial_folio(...); }   /* :1414-1423 */
...
if (!same_folio)
        folio = shmem_get_partial_folio(inode, lend >> PAGE_SHIFT);
if (folio) { ... truncate_inode_partial_folio(...); }   /* :1425-1432 */
```

The interior passes cannot compensate: the first pass starts at
`start = (lstart + PAGE_SIZE - 1) >> PAGE_SHIFT` (:1364), so the
start-edge page is excluded when `lstart` is unaligned, and
`shmem_free_swap()` refuses any entry straddling the range
(`base < index || base + nr_pages - 1 > end` → not freed, :1225).
The second (`whole_folios`) pass starts at the page-rounded `start`
for the same reason, and its swap-entry skip branch
(:1470-1472) advances `start` past a straddling entry. So a failed
edge swapin leaves the swap entry fully intact across a *successful*
punch/truncate: later faults swap the old contents back in, exposing
bytes that were supposed to be punched (hole-punch) or beyond the
new EOF (ftruncate shrink, then re-extend) as stale file data.

Both entry points report success: `shmem_fallocate(PUNCH_HOLE)`
calls the void `shmem_truncate_range()` and returns 0
(`mm/shmem.c:3948,3956`); `shmem_setattr` shrink likewise returns 0
(`mm/shmem.c:1624-1625`, which even special-cases swapin-error
markers in its condition at :1622-1623).

**Trigger A (deterministic-ish, poison marker):**
tmpfs file → write a page → force swap-out → force a swapin I/O
error once (swapfile on dm-flakey in error mode) and read the page
so a poison marker is installed (`shmem_set_folio_swapin_error`) →
`ftruncate(fd, <mid-page offset in that page>)` → `ftruncate`
extend back → read the tail of that page beyond the old EOF: expect
zeroes (hole), get `-EIO`/SIGBUS from the surviving marker. The
hole-punch variant (`fallocate(PUNCH_HOLE)` covering only part of
the poisoned page) should read zeroes inside the hole but gets
`-EIO` there too.

**Trigger B (ENOMEM):** page is swapped out in a memcg whose
remaining memory is mlocked (unevictable), so the swapin allocation
in `shmem_swapin_folio` fails `-ENOMEM`;
`fallocate(FALLOC_FL_PUNCH_HOLE|FALLOC_FL_KEEP_SIZE, off+100, 2000)`
on that page returns 0; unpin; read inside the hole: expect zeroes,
get the pre-punch contents.

**Fix direction:** propagate the swapin error out of
`shmem_get_partial_folio()` (it currently has no error return) and
make the edge handling fall back to splitting/freeing the swap
entry at the page boundary (`shmem_split_large_entry()` +
`shmem_free_swap()` for the covered part) instead of swapping the
folio in — or fail the punch/truncate. At minimum the failure must
not be indistinguishable from an absent folio.

**QEMU proof:** Medium. Needs `CONFIG_SWAP` + a swapfile, tmpfs with
swap-out forced by memcg pressure; Trigger B needs a memcg pinned
with mlocked memory to make swapin allocation fail deterministically.
No KUnit surface exists for this path. Score reflects setup cost,
not doubt about the code path (re-read confirmed).

## Candidate 2 — `truncate_inode_partial_folio()` discards the whole clean folio when the edge split fails; generic caller lacks shmem's dirty guard — 2/5

**Where:** `mm/truncate.c:329-330`, generic caller
`mm/truncate.c:456-475`; contrast `mm/shmem.c:1417,1428,1500-1501`
and the shmem exception in `folio_split_or_unmap()`,
`mm/truncate.c:198`.

```c
if (!folio_test_dirty(folio))
        truncate_inode_folio(folio->mapping, folio);   /* :329-330 */
```

When the large-folio split at the range edge fails, a *clean* folio
is removed from the page cache in its entirety, including the parts
*outside* `[lstart, lend]` that must be preserved. For disk-backed
filesystems that is only a cache eviction (data is re-read), and
shmem's own callers explicitly pre-dirty the folio so this branch
cannot fire: :1417/:1428 `folio_mark_dirty()` before the edge calls,
and :1500-1501 ("Mark the folio dirty so a failed split cannot
discard data outside the range") in the second pass. The generic
caller in `truncate_inode_pages_range()` (`mm/truncate.c:460,471`)
has no such guard, so the discard is safe only by caller convention
(backing store exists). For a memory-only mapping reached through
the generic path (exported `truncate_inode_pages_range` /
`truncate_pagecache_range`, e.g. ramfs-style mappings, or any future
large-folio memory mapping), a clean folio whose split fails
because it is pinned (GUP pin count > 0 prevents
`folio_check_splittable()`) loses the outside-range data
permanently; reads there return zeroes/new contents instead of the
original data.

**Trigger:** large (order > min_order) clean memory-backed folio
(e.g. populated via `MADV_COLLAPSE` on tmpfs-class mapping or
userfaultfd-minor fill, then cleaned), one page GUP-pinned so
`folio_split()` fails, then `ftruncate()` to a mid-folio offset (or
`fallocate(PUNCH_HOLE)` over part of the folio) via the generic
truncate path; read back the part before the truncation point:
expect original contents, get zeroes.

**Fix direction:** mirror the existing shmem exception at
`mm/truncate.c:198` in the split-failure branch — only discard a
clean folio when the mapping has a backing store to re-read from
(not `shmem_mapping()` / not `mapping_inaccessible()`), or move the
dirty-marking into the generic caller. One-line guard; the shmem
callers' pre-dirtying already proves the intended invariant.

**QEMU proof:** Low-Medium. Needs a memory-backed mapping on the
generic truncate path with large folios plus a GUP pin to force
split failure; no ready-made syscall-only reproducer on current
tmpfs (its callers are already guarded), so this is scored as a
latent API-contract hazard rather than a demonstrated tmpfs bug.
Verify reachability with a test-module harness pinning a collapsed
folio before proposing upstream.

---

## Rejected / checked-clean (would-be candidates, with reasons)

- **`shmem_swapin_folio()` NULL-folio `-EIO` deref**
  (`mm/shmem.c:2589,2684-2685` → `shmem_set_folio_swapin_error`
  dereferencing `folio`): unreachable. The `goto failed` with
  `folio == NULL` is only taken with `-ENOMEM` (cluster path returns
  `NULL`, converted at :2585) or `-ENOENT/-EINVAL/-EBUSY` (sync path
  propagates `__swap_cache_alloc` errors); none is `-EIO`. Real
  `-EIO` (not uptodate, :2646-2648) always has a folio. The
  asymmetric `folio &&` guard at :2693 is therefore not load-bearing
  today.
- **Swap-table slab freed without `call_rcu`** (`mm/swapfile.c:419-428`
  vs page case at :426-427): `swap_table_cachep` is created with
  `SLAB_TYPESAFE_BY_RCU` (`mm/swapfile.c:4121-4124`, with an explicit
  safety comment), and `swap_table_get()` re-dereferences
  `ci->table` under its own RCU section and NULL-checks it
  (`mm/swap_table.h:251-265`). Safe as designed.
- **`swap_cluster_populate()` failure leaves percpu/global locks
  held** (`mm/swapfile.c:615-620`): intentional — on the
  `cluster_alloc_swap_entry()` path the caller entered holding the
  percpu local lock (and the global lock for HDD), and the
  sleep-alloc retry in `swap_cluster_alloc_table(locked=false)`
  re-acquires exactly those locks before returning failure; the
  caller drops them. Only `ci->lock` is dropped because no cluster
  is returned.
- **`filemap_get_folios_contig()` sibling break**
  (`mm/filemap.c:2322-2324`): the `xa_is_sibling()` case cannot be
  hit on the first `xas_load()` — `xas_load()` follows siblings to
  the canonical entry (`lib/xarray.c:211-219`, context only) — and
  the batch-advance arithmetic lands on folio boundaries. Dead
  defensive path, not a no-progress bug.
- **`folio_batch_add()` "leak" on full batch** in
  `find_get_entries`/`filemap_get_folios_tag`/`_dirty`/`_contig`:
  `folio_batch_add()` always stores the folio and returns remaining
  space (`include/linux/folio_batch.h:74-79`); breaking on 0 means
  the folio *is* in the batch. No ref leak.
- **`page_cache_ra_order()` with `i_size == 0`** (`mm/readahead.c:488`):
  `limit` wraps to `ULONG_MAX`, but allocation is still bounded by
  `ra->size` (:501-502) and `filemap_read()` re-checks `i_size`
  after `filemap_get_pages()` (`mm/filemap.c:2865-2867`) before
  copying. Wasteful readahead at worst, no data bug found.
  `page_cache_ra_unbounded()` index arithmetic is bounded by the
  caller-supplied window; no overflow reachable from a max lseek
  offset on 64-bit.
- **`filemap_fault()` refcounting** (`mm/filemap.c:3578-3737`):
  `out_retry` put/unlock pairing checks out on every entry
  (`IS_ERR` skip at :3728, read_folio-unlocks contract at :3711-3715);
  `AOP_TRUNCATED_PAGE` is positive (`0x80001`), so the `err < 0`
  put in `filemap_get_pages()` (:2775-2776) cannot double-put the
  ref already dropped in `filemap_update_page()` (:2643-2644).
- **`filemap_map_pages()`/`filemap_map_folio_range()` refcount
  transfer** (`mm/filemap.c:3815-3892,3925-4036`): the
  `ref_from_caller` accounting (consume the caller's 1 ref on first
  mapped PTE, `folio_ref_dec` if none mapped) is consistent with
  `set_pte_range()`/`do_set_pmd()` in the fault path
  (`mm/memory.c:5731-5808,5827-5867`, context) — PMD success consumes
  exactly the one caller ref. No leak/double-put found.
- **`do_swap_page()` OOM/poison exits** (`mm/memory.c:5395-5410`):
  `folio_free_swap()` at `out_page` is a no-op when swap counts
  remain (it checks `folio_maybe_swapped()`,
  `mm/swapfile.c:2181-2182`), so KSM-copy failure cannot free a
  still-referenced swap slot. The `folio != swapcache` unlock/put
  pairing at :5404-5407 is correct.
- **madvise range arithmetic** (`mm/madvise.c:1876-1934,2051-2116`):
  `check_input_range()` rejects `start + PAGE_ALIGN(len)` overflow
  before `madvise_do_behavior()` computes `range->end`; the
  untagged-address path only shrinks `start`. `vector_madvise()`
  re-checks per-iovec. `MADV_REMOVE`'s early `mark_mmap_lock_dropped`
  before validation errors is harmless because `madvise_unlock()`
  unconditionally drops the read lock once (`mm/madvise.c:1834-1835`).
- **`shmem_writeout()` re-add failure** (`mm/shmem.c:2000-2018`):
  on `-EEXIST` from a racing `shmem_free_swap()`, skipping
  `folio_put_swap()` is correct (the truncator already dropped the
  count); the `-ENOMEM` re-add case requires an xarray node
  allocation for a slot that still has its entry, which does not
  allocate. Not demonstrated reachable.
- **`cachestat` range overflow** (`mm/filemap.c:4833-4835`):
  `off + len - 1` wraps for huge pairs, but the result is an empty
  scan returning zeroed stats, not a crash or over-read. Minor
  semantics at most; not counted as a finalist.
- **Swapin readahead windows** (`mm/swap_state.c:925-961,884-923`):
  `swap_vma_ra_win()` win is ≥1 by construction before the
  `win - 1` arithmetic, and left-edge underflow is caught by the
  `(long)left < 0` clamp; cluster readahead clamps `end_offset` to
  `si->max - 1`. No overflow found (the `page_cluster=31` slow path
  is root-sysctl-only and clamped by `si->max`).

## Ranking

| # | Bug | Class | Score |
|---|-----|-------|-------|
| 1 | shmem edge swapin failure swallowed → stale swap entry survives punch/truncate | data leak / wrong data (hole-punch & ftruncate) | **3/5** |
| 2 | `truncate_inode_partial_folio` clean-folio discard on split failure, generic caller unguarded | data loss (memory mappings via generic path) | **2/5** |

Recommended order: 1 first (real tmpfs correctness bug, needs the
error-propagation/split-entry fix design); 2 only with a harness
demonstrating a generic-path memory mapping, as the defensive
one-line guard alongside it.
