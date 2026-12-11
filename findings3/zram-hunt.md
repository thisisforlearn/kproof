# zram + swap broad hunt — 2026-12-11

Scope: `drivers/block/zram/**` and zram-relevant paths in `mm/swapfile.c` only. Tree
snapshot HEAD `36727e33d` (2026-12-07). All sysfs writers below are root-only by design;
bugs are judged as robustness / silent-misconfiguration / perf defects reachable by a
legitimate root setup script, not as privilege-escalation primitives. Guest sequences
assume: `modprobe zram`, set `disksize`/`comp_algorithm`, `mkswap`, `swapon`.
Lore duplicate checks were run 2026-12-11 (several mm-stable merges landed
2026-12-09/10, after this snapshot — flagged per candidate).

---

## C1. `writeback` store: mixing `type=` with `page_index(es)=` silently selects the wrong slots (both orders)

- **Benefit:** robustness (correctness of a data-migration knob). **Mergeability: 3/5.** Confidence: high (code-traced).
- **Evidence:** `drivers/block/zram/zram_drv.c:1291-1333` — the parse loop *scans during
  parsing*: `page_index`/`page_indexes` branches call
  `scan_slots_for_writeback(zram, mode, lo, hi, pp_ctl)` immediately (lines 1320, 1331)
  with `mode` still 0, i.e. no IDLE/HUGE/INCOMPRESSIBLE filter
  (`scan_slots_for_writeback`, lines 1205-1239, mode-0 checks all pass except WB/SAME).
  The `type=` and legacy valueless branches scan and `break` (lines 1298-1299, 1309-1310),
  discarding every parameter after them.
- **Guest sequence A (type ignored for range selection):**
  populate zram, mark page 5 non-idle, then
  `echo "page_index=5 type=idle" > /sys/block/zram0/writeback`.
  Page 5 is written back despite not being idle: the mode-0 scan at line 1320 already
  enqueued it; the later `type=idle` scan is a no-progress duplicate.
- **Guest sequence B (range ignored):**
  `echo "type=idle page_index=5" > /sys/block/zram0/writeback`.
  The `type=` branch scans `[0, nr_pages)`, breaks, and `page_index=5` is never parsed:
  *all* idle slots are written back instead of just slot 5 — a full-device writeback
  (backing-device IO storm, `bd_count` jumps) where the admin asked for one page.
  Store still returns `len` (success) in both cases.
- **Signature:** wrong `bd_stat` delta / unexpected flash wear for a targeted
  `page_index` writeback; no error returned.
- **Fix sketch:** parse the whole string first (record mode + list of ranges), then scan
  once per range with the final mode; or, simpler and matching the documented usage
  (type-only *or* range-only calls), return `-EINVAL` when `type=` and
  `page_index(es)=` are mixed in one store. Remove the mid-parse `break`s.
- **Duplicate check:** Adjacent but distinct from merged "[PATCH] zram: Avoid duplicate
  slots in batched writeback" (mm-stable, 2026-12-10; adds only a `ZRAM_PP_SLOT` skip in
  `scan_slots_for_writeback`). That patch stops double-enqueue; it does not fix the
  mode-0 pre-scan (first, wrong, enqueue remains) or the dropped trailing parameters.
  Parser shape came from "[PATCHv4] zram: modernize writeback interface" (Apr 2025),
  whose docs show type-only and range-only calls separately. No lore patch found
  rejecting or correctly handling the mixed form.

## C2. Sysfs multi-parameter stores silently ignore unknown/misspelled parameter names (and empty stores have side effects)

- **Benefit:** robustness. **Mergeability: 3/5.** Confidence: high.
- **Evidence:**
  - `algorithm_params_store` (`zram_drv.c:1755-1817`): loop handles `priority`, `level`,
    `algo`, `dict`, `deflate.winbits`; anything else falls through silently. A typo
    (`levl=19`, `dictt=/path`) is accepted, `level` stays `ZCOMP_PARAM_NOT_SET`, and the
    device initializes later with defaults — the admin's intended settings silently lost.
    Empty store (`echo > algorithm_params`): loop body never runs, falls into
    `comp_params_store(prio=0, NOT_SET, NULL, …)` (lines 1810-1817 →
    `comp_params_store:1714-1720`), which *resets primary params and frees the dict*
    while returning success.
    Also: `algorithm_params priority=2 level=3` with no algo configured at prio 2 is
    accepted (validation at lines 1804-1814 only runs when `algo` is present); a later
    `recomp_algorithm priority=2 algo=…` calls `comp_params_reset` and discards those
    params without any error at either step.
  - `recomp_algorithm_store` (lines 1876-1902): unknown names ignored; `prio=2` (typo)
    silently sets the algo at default prio 1 instead.
  - `recompress_store` (lines 2571-2624): unknown names ignored (`max_page=5` typo →
    `num_recomp_pages` stays `ULLONG_MAX`, recompresses everything); missing `type=`
    leaves `mode=0` (line 2565) which `scan_slots_for_recompress` treats as "all slots"
    — an empty/typeless store triggers a full recompression pass.
  - `writeback_store` (lines 1274-1334): unknown `foo=bar` falls through; a store
    containing only garbage reaches `zram_writeback_slots` with an empty ctl and
    returns `len` (success) having done nothing.
- **Guest sequence:** `echo "algo=zstd levl=19" > algorithm_params; echo 4G > disksize`
  → succeeds, zstd actually runs at default level; `cat mm_stat`/timing shows no error.
  Or `echo "type=idle max_page=10" > recompress` recompresses all idle slots.
- **Signature:** silent misconfiguration; success return codes on no-op/garbage stores.
- **Fix sketch:** add `else return -EINVAL` for unrecognized param names in all four
  stores; require at least one recognized param in `algorithm_params_store`; require
  `type=` in `recompress_store`; reject `priority=` naming an unconfigured slot in
  `algorithm_params_store` (same validation `validate_algo_priority` already does when
  `algo=` is present).
- **Duplicate check:** No lore patch found rejecting unknown parameter names in these
  stores (lore search "zram algorithm_params unknown" empty). Related merged work is
  different: per-backend parameter *value* validation at `disksize` time (zstd series
  v5/v6, mm-stable) and rejecting a zero-size dict (mm-stable) — neither validates
  parameter *names* at store time. The Jul-2026 "make dict update atomic" patch was
  pushed back by the zram maintainer and simplified; this candidate deliberately does
  not re-propose atomic replacement.

## C3. `mem_limit_store`: `PAGE_ALIGN` overflow wraps huge limits to 0 (= unlimited) / tiny limits; no analogue of the `disksize_store` overflow check

- **Benefit:** robustness (parser). **Mergeability: 2/5.** Confidence: high on arithmetic, low impact (root-only, values near 2^64).
- **Evidence:** `zram_drv.c:384-389`:
  `limit = memparse(buf, &tmp); … zram->limit_pages = PAGE_ALIGN(limit) >> PAGE_SHIFT;`
  No overflow check. Contrast `disksize_store:2906-2910`, which after `PAGE_ALIGN`
  verifies `!num_pages || ((u64)num_pages << PAGE_SHIFT) != disksize` and rejects —
  that guard (merged "[PATCH] zram: reject zero or overflowed disksize in
  disksize_store") was never mirrored here.
- **Arithmetic (verified numerically):**
  - `echo 18446744073709551615 > mem_limit` → `memparse` = U64_MAX;
    `PAGE_ALIGN(U64_MAX)` wraps to 0 → `limit_pages = 0` → `zram_can_store_page`
    (line 209) treats 0 as *no limit*. Any limit in the top partial page
    (`2^64-4095 … 2^64-1`) maps to unlimited instead of the largest representable limit.
  - Suffix wrap inside `memparse`: `18014398509481985K` (= 2^54+1 KiB) wraps modulo
    2^64 to 1024 → aligned 4096 → `limit_pages = 1` (a 4 KiB limit) instead of
    ~2^64 bytes. Trailing garbage after a valid prefix is also accepted
    (`memparse` stops; only the `buf == tmp` check at line 385 exists).
- **Signature:** `mm_stat`/write failures (`-ENOMEM` on swap writes) with a 1-page
  limit after setting an astronomical one; or limit silently absent at the top end.
- **Fix sketch:** reject `limit > U64_MAX - (PAGE_SIZE - 1)` before aligning (mirror
  the disksize check), and/or parse with `kstrtoull` + explicit suffix handling so
  overflow is reported instead of wrapping inside `memparse`.
- **Duplicate check:** disksize overflow fix is in-tree (above); lore search
  "zram mem_limit PAGE_ALIGN" surfaces only the (different, merged 2026-12-09)
  "check mem_limit before allocating zsmalloc object" series. No mem_limit parsing
  overflow patch found.

## C4. `backing_dev_store`: bitmap size computed in `unsigned int` — truncation to 0/small allocation for >128 TiB backing devices, then OOB bit ops

- **Benefit:** robustness (memory safety, extreme-size corner). **Mergeability: 4/5** (one-line type + overflow check). Confidence: high on arithmetic, low reachability (needs >128 TiB backing bdev, e.g. sparse loop file on xfs).
- **Evidence:** `zram_drv.c:732` declares `unsigned int bitmap_sz;`;
  line 776 `bitmap_sz = BITS_TO_LONGS(nr_pages) * sizeof(long);`
  (unsigned-long computation truncated on assignment); line 777 `kvzalloc(bitmap_sz, …)`.
  `nr_pages = i_size_read(inode) >> PAGE_SHIFT` (line 769) has no upper bound.
  Later `zram_reserve_bdev_block` (lines 809-813) does
  `find_next_zero_bit(zram->bitmap, zram->nr_pages, 0)` + `set_bit` over the *untruncated*
  `nr_pages`.
- **Arithmetic:** bitmap bytes = nr_pages/8. A 128 TiB backing device →
  nr_pages = 2^35 → bitmap = 2^32 bytes → truncated `bitmap_sz = 0` →
  `kvzalloc(0)` (ZERO_SIZE_PTR-class) → first `set_bit` writes out of bounds.
  129 TiB → ~32 MiB allocation backing 2^35 bits searched/set.
- **Guest sequence:** create a >128 TiB sparse file, `losetup /dev/loopN file`,
  `echo /dev/loopN > /sys/block/zram0/backing_dev`, set disksize, write pages,
  `echo idle > writeback` → heap corruption / KASAN slab-out-of-bounds in
  `find_next_zero_bit`/`set_bit`.
- **Fix sketch:** make `bitmap_sz` a `size_t`, compute with `array_size(BITS_TO_LONGS(nr_pages), sizeof(long))` and reject on overflow / absurd size before `kvzalloc`.
- **Duplicate check:** merged "[PATCH] zram: refuse to use zero sized block device as
  backing device" is in-tree (line 771) and different. Lore search
  "backing_dev bitmap overflow" found no patch. (The merged Dec-2026 "fix quadratic
  writeback bitmap search" changes the search start position, not this sizing.)

## C5. Perf: unbounded per-slot walks on huge-but-empty devices (`idle`, reset/`zram_meta_free`, swapon discard), plus discard/notify double work

- **Benefit:** perf. **Mergeability: 2/5.** Confidence: high that walks are O(disksize/PAGE) regardless of allocated pages (code inspection; no timing run — kernel not built/run per constraints).
- **Evidence:**
  - `mark_idle` (`zram_drv.c:419-451`): iterates `nr_pages = disksize >> PAGE_SHIFT`,
    taking `slot_lock` (atomic bit test/set on the table word) on every index, called
    from `idle_store` under `dev_lock` read lock (lines 479-487) for the whole walk —
    blocking `reset`/`disksize`/`mem_limit` writers for its duration. No `cond_resched`.
  - `zram_meta_free` (lines 1987-2003): same full-range `slot_free` loop on every reset.
  - `zram_bio_discard` (lines 2700-2736): per-page `slot_lock`+`slot_free` loop.
    Reached at swapon time via `discard_swap` (`mm/swapfile.c:278-309`) for the *entire*
    device when `swapon --discard` is used — i.e. over a freshly `mkswap`ed, empty
    zram — and per freed cluster thereafter. zram advertises
    `max_hw_discard_sectors = UINT_MAX` (`zram_drv.c:3072`), while slot freeing already
    happens synchronously per slot via `swap_slot_free_notify`
    (`mm/swapfile.c:1398-1403` → `zram_slot_free_notify:2823-2838`): with
    `SWAP_FLAG_DISCARD_PAGES`, every freed swap cluster pays 256 extra slot lock/free
    ops in `zram_bio_discard` on slots the notify path already emptied.
  - Scale: disksize is routinely set to multiples of RAM (e.g. 32 GiB → 8,388,608 slots,
    128 MiB table; 256 GiB → 67,108,864 slots, 1 GiB table — `zram_meta_alloc:2005-2028`
    already allocates the table eagerly, so these sizes are reachable). An `idle` store
    or `swapon --discard` on an *empty* 32 GiB device performs ~8.4M slot lock/unlocks
    to discover nothing is allocated.
- **Guest sequence:** `echo 32G > disksize; mkswap /dev/zram0; time swapon --discard /dev/zram0`
  and `time echo all > /sys/block/zram0/idle` on a freshly initialized, empty device;
  both scale with disksize, not with stored data.
- **Fix sketch:** maintain an allocated-slot bitmap (or allocated index list) updated in
  `slot_free`/publish paths and iterate only allocated slots in `mark_idle`,
  `zram_meta_free`, and discard; short-term, add periodic `cond_resched()` and drop the
  swapon-time full-device discard for zram (notify already frees). Reconsider
  advertising discard at all given the synchronous notify path.
- **Duplicate check:** Merged "fix quadratic writeback bitmap search" (Dec 2026) fixes
  the `find_next_zero_bit(…, 0)` restart in the writeback reserve path — a different
  walk. An RFC series "free swapped-out slots in batches" (Dec 2026, in flight) touches
  the notify path, not `mark_idle`/`zram_meta_free`/swapon-discard walks. No patch found
  bounding these three walks by allocated count.

## C6. `disksize_show` reads `zram->disksize` locklessly (outlier; KCSAN data race vs reset/disksize writers)

- **Benefit:** robustness (KCSAN-clean). **Mergeability: 4/5.** Confidence: high.
- **Evidence:** `zram_drv.c:368-374` returns `zram->disksize` with no `dev_lock`,
  while every sibling show (`initstate_show:362`, `comp_algorithm_show:1827`,
  `backing_dev_show:707`, `io_stat_show:1926`, `mm_stat_show`…) takes
  `guard(rwsem_read)(&zram->dev_lock)`, and writers (`disksize_store:2900`,
  `zram_reset_device:2871`) mutate `disksize` under the write lock. `disksize` is a
  `u64`; on 32-bit this is a torn read as well as a race.
- **Guest sequence:** `CONFIG_KCSAN=y`; loop `cat /sys/block/zram0/disksize` while
  cycling `echo 1 > reset; echo 4G > disksize` → KCSAN report
  `data-race in disksize_show` vs `zram_reset_device`/`disksize_store`).
- **Fix sketch:** add `guard(rwsem_read)(&zram->dev_lock);` to `disksize_show` (one line,
  matching siblings).
- **Duplicate check:** lore search "zram disksize_show dev_lock" returns only the
  merged guard-conversion series, which left this show lockless. No specific patch found.

---

## Areas examined and deliberately not promoted

- **Algorithm switch during I/O (sought UAF): not present in this tree.** `comp_algorithm_store`,
  `recomp_algorithm_store`, and `algorithm_params_store` all take `dev_lock` write and
  reject when `init_done(zram)` (`zram_drv.c:1703-1707`, 1795-1797); `disksize_store`
  publishes `disksize`/capacity only after creating all comps under the same lock
  (2930-2931). `reset_store` claims the disk, checks openers, and `sync_blockdev`s before
  `zram_reset_device` frees comps/table (2941-2979, 2869-2884). No config-store path
  swaps `zram->comps[]` under live I/O.
- **`zcomp_stream_put` pairing:** audited `zram_write_page` (2312-2356),
  `read_compressed_page` (2114-2137), `recompress_slot` (2485-2553),
  `decompress_bdev_page` (1375-1385): every `zcomp_stream_get` is paired with exactly one
  `put` on success and all error exits; `zs_obj_write` from `zstrm->buffer` happens
  before the put in publish paths. `zcomp_strm_free` (zcomp.c:48-54) does not NULL
  `local_copy`/`ctx.context`, but in this tree no reachable second-free path was found
  (init failure returns without re-freeing; `stream_get` gates on `buffer`;
  re-init overwrites the pointers) — latent hardening only, not claimed as a bug.
  (Several Nov/Dec-2026 mm patches — split R/W streams, rollback UAF — target a reworked
  zcomp.c not present in this snapshot; not applicable here.)
- **Compression-length truncation:** `comp_len` is bounded by the 2-page zstream buffer
  (`zcomp_compress`, zcomp.c:144-160) and `>= huge_class_size` pages are stored raw
  (2324-2327); `set_slot_size` corruption would need a backend returning >2*PAGE_SIZE,
  which callers preventing by dst_len. Backends not verifying decompressed length ==
  PAGE_SIZE is unreachable with internally-produced data (crafted swap/backing contents
  are out of scope per tasking).
- **`swap_slot_free_notify` trylock/miss_free:** maintainer considered and withdrew
  "drop slot trylock" (Feb 2026): notify is called under a spinlock so the sleeping
  `slot_lock` cannot be used; miss_free is normally 0 since e914d8f00391. Not re-proposed.
- **Already-fixed-in-tree / queued-after-snapshot (duplicate-checked, excluded):**
  disksize zero/overflow rejection (in tree); zero-size dict rejection, zstd global
  params error-path and level-validation series (mm-stable Dec 2026); mem_limit checked
  before allocating and allocation under slot lock (mm-stable 2026-12-09); recompress
  unrecognized `type=` rejected (mm-stable; note C2's residual missing-type/unknown-name
  cases remain); writeback duplicate slots (mm-stable 2026-12-10, see C1); quadratic
  writeback bitmap search (mm-stable); writeback-limit overflow rounding (in tree,
  line 633); zram reset of writeback state (mm-stable); LZ4 dictionaries >64 KiB
  (mm-stable).
