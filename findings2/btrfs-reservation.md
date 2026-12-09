# btrfs reservation bugs — decisive re-verification (Bug 3 + Bug 1)

Date: 2026-12-10
Kernel: `D:\bugs-in-linux\linux` @ `36727e33dc6a` (shallow, 1 commit visible).
Prior: `findings/fresh-btrfs.md` (2026-12-09) read in full. This pass answers its
open question: is the syzbot `-ENOSPC` (a) delayed-ref reserve undercount, or
(b) physical leaf exhaustion?

**Verdict up front: (b) for the syzbot reproducers — confidence ~85–90%.**
Reservation-only (1→3 items) is the correct *accounting* fix and should still
be submitted, but presenting it as closing syzbot Bug 3 (`6931616d57696102d8aa`)
is expected to draw maintainer rejection ("reserve is soft; crafted image is
physically out of leaves"). A physical gate in chunk allocation is the
complementary fix. Overall mergeability **2/5** reservation-only as a
syzbot fix; 3/5 for reservation+gate *if* the QEMU A/B below passes.

---

## 1. Re-verified code (unchanged since 2026-12-09)

### Bug 3 helpers — reserve 1, insert 3

- Inc: `fs/btrfs/delayed-ref.c:135-148` — `delayed_rsv->size +=
  btrfs_calc_insert_metadata_size(fs_info, 1)` at `:145`, under the false
  comment `:140-144` ("does not require changing the free space tree").
  Single caller: `btrfs_make_block_group()` `fs/btrfs/block-group.c:3107`.
- Dec: `delayed-ref.c:154-164` (same 1-item calc `:157`). Callers:
  `btrfs_create_pending_block_groups()` `block-group.c:2958` (`next:` label,
  success+error) and `btrfs_cleanup_pending_block_groups()`
  `transaction.c:2169`.
- Unit: `btrfs_calc_insert_metadata_size()` = `nodesize * BTRFS_MAX_LEVEL * 2 *
  n` (`fs/btrfs/fs.h:1043-1047`; `BTRFS_MAX_LEVEL==8`, `locking.c:40`). At
  nodesize 4096: 1 item = 64 KiB virtual, 3 items = 192 KiB virtual.
- Per pending bg, `block-group.c:2913-2998` inserts delayed-backed items:
  (1) block-group item `insert_block_group_item()` `:2930`;
  (4a) FST FREE_SPACE_INFO `:2945`→`free-space-tree.c:1444`→
  `btrfs_insert_empty_item()` `free-space-tree.c:82`;
  (4b) FST free-space extent `free-space-tree.c:1450`. Needed with FST
  compat_ro = **3**, reserved = **1**. Chunk item (`:2936`, chunk rsv) and
  dev extents (`:2941`, global rsv) are separately reserved.
  Root→rsv map: `block-rsv.c:409-427` (extent/FST/block-group roots →
  `delayed_refs_rsv` `:415-419`; dev/quota → global `:422-424`; chunk →
  chunk rsv `:427`).
- FST gating agrees at both ends: `NEEDS_FREE_SPACE` set iff compat_ro FST
  (`block-group.c:3048-3049`), tested at insert (`free-space-tree.c:1408`,
  `:1467`).

### When does the soft reserve actually fail an insert? (block-rsv fallbacks)

`btrfs_inc_…` only bumps `size`/`full=false` — it reserves no bytes. Bytes are
taken per-COW in `btrfs_alloc_tree_block()` (`extent-tree.c:5368`) via
`btrfs_use_block_rsv()` (`block-rsv.c:506-602`):

1. Fast path: `btrfs_block_rsv_use_bytes(block_rsv, nodesize)` —
   `reserved >= blocksize` (`block-rsv.c:521,289-302`). **This is the only
   step that consults the delayed reserve at insert time, and it only asks
   for one nodesize, not the item calc.**
2. Failfast/Global-recompute (`:525,528`) — never for DELREFS type.
3. `try_reserve`: `btrfs_reserve_metadata_bytes(si, blocksize,
   BTRFS_RESERVE_NO_FLUSH)` (`:549`) → `reserve_bytes()` succeeds iff
   `used + orig <= total_bytes || can_overcommit(...)`
   (`space-info.c:1836-1841`). Virtual space_info arithmetic only.
4. Global reserve consumption (`:583-588`), if same space_info.
5. `BTRFS_RESERVE_FLUSH_EMERGENCY` re-reserve (`:596-599`), succeeding iff
   `used - bytes_may_use + orig <= total` (`space-info.c:1848-1854`).
6. Only then `ERR_PTR(-ENOSPC)` → caller aborts.

Then physical allocation: `btrfs_reserve_extent()`→`find_free_extent()`
(`extent-tree.c:4900`) searches allocator-visible free extents (bg free-space
cache, sourced from FST on FST filesystems); on failure
`LOOP_ALLOC_CHUNK` (`extent-tree.c:4365-4394`) tries `btrfs_chunk_alloc(
CHUNK_ALLOC_FORCE_FOR_EXTENT)` for a new metadata chunk, tolerates its
`-ENOSPC`, retries, and finally returns `-ENOSPC`.

`size` influences behaviour only *before* insert: `btrfs_delayed_refs_rsv_
refill()` (capped at 1× `btrfs_calc_delayed_ref_bytes()` = 1 insert item,
×2 with FST mount opt — `delayed-ref.c:234-249`, `delayed-ref.h:309-328`)
runs at transaction start (`transaction.c:712-733`, 0-item+FLUSH_ALL path)
and inode-item flush (`inode-item.c:672,705`) — **never in the chunk-alloc /
pending-bg path**; and `btrfs_check_space_for_delayed_refs()` (`delayed-
ref.c:31-54`, `size >= delayed+global reserved`) throttles via
`btrfs_should_end_transaction()` (`transaction.c:1060`).

### Bug 1 (quota_enable) — re-verified

- `btrfs_start_transaction(tree_root, 2)` `qgroup.c:1061`; comment `:1053-1060`
  admits 2*n qgroup items unreserved. `start_transaction` reserves
  `calc_insert(2)` + `calc_delayed_ref_bytes(2)` into trans/local-delayed
  rsvs (`transaction.c:684-708`) — virtual only.
- Own inserts: STATUS (`qgroup.c:1095`), per ROOT_REF subvol
  `add_qgroup_item()` `:1157` + FS-tree `:1200`; each = INFO+LIMIT
  (`qgroup.c:765,782`) into quota root = **global rsv** (`block-rsv.c:423`),
  not trans rsv. True count ≈ `2 + 2*(n_rootrefs + 1)`.
- Crash is *not* at those inserts: commit → delayed refs →
  `do_free_extent_accounting()` `extent-tree.c:3187` →
  `btrfs_add_to_free_space_tree()` abort at `free-space-tree.c:1050` (§2).

---

## 2. DECISIVE QUESTION: (a) reserve undercount or (b) physical exhaustion?

### Syzbot evidence fetched 2026-12-10

Bug 3 (`6931616d57696102d8aa`, 27 crashes, last ~5d before fetch, C repro
`Reproduced: ✅` 2026-10-31, config `x=94cb1a71158c9027`): sample stack
`kworker btrfs_async_reclaim_data_space → flush_space(ALLOC_CHUNK_FORCE)
(space-info.c:912) → __btrfs_end_transaction (transaction.c:1119) →
btrfs_create_pending_block_groups (block-group.c:2942)` → abort
`free-space-tree.c:1446`, `R12=0xffffffe4` (-ENOSPC). Line drift vs local
tree is commit skew only; local equivalents `:2985`→fallocate path,
`block-group.c:2945`, `transaction.c:1121`.

Bug 1 (`554a2e08e4abc56984a9`, 50 crashes, last ~1h before fetch incl.
2026-12-09 master `b83b037f`): `btrfs_ioctl_quota_ctl →
btrfs_quota_enable (qgroup.c:1241) → btrfs_commit_transaction (
transaction.c:2283) → __btrfs_run_delayed_refs → __btrfs_free_extent →
do_free_extent_accounting (extent-tree.c:3187)` → abort
`free-space-tree.c:1050`, `R13=-ENOSPC`.

### Code trace of the exact failing insert (Bug 3)

```
fallocate on 100%-full DATA bg
 → async data reclaim kworker → flush_space(ALLOC_CHUNK_FORCE)
   (space-info.c:901-915: join txn, btrfs_chunk_alloc(FORCE), end txn;
    chunk-alloc ENOSPC is swallowed to 0 at :914 — clean outcome possible HERE)
 → Phase 1: btrfs_chunk_alloc → do_chunk_alloc (block-group.c:3806,3808)
   → check_system_chunk + btrfs_create_chunk → create_chunk (volumes.c:6229)
   → btrfs_make_block_group → inc(delayed size += 1 item) (block-group.c:3107)
   → DATA chunk consumes last 1 MiB of device (bytes_used 14→15 MiB)
 → __btrfs_end_transaction: trans reserve released, block_rsv=NULL
   (transaction.c:1118-1119) — no refill anywhere in this path
 → Phase 2: btrfs_create_pending_block_groups (block-group.c:2930-2945)
   (1) bg item COW        → consumes metadata leaf #1 (0x208000)
   (2) dev extent COW     → consumes metadata leaf #2 (0x209000)
   (3) FST INFO insert    → __add_block_group_free_space
     (free-space-tree.c:1444) → btrfs_insert_empty_item → COW of FST leaf
     → btrfs_alloc_tree_block → btrfs_use_block_rsv: fast path miss →
       NO_FLUSH reserve (virtual OK) → global rsv (virtual OK) →
       EMERGENCY reserve (virtual OK) → btrfs_reserve_extent →
       find_free_extent: NO allocatable extent (FST cache = 0 free);
       LOOP_ALLOC_CHUNK: new metadata chunk needs device space —
       free_chunk_space = 0 after step Phase-1 → -ENOSPC
     → abort at free-space-tree.c:1446 → WARN (ENOSPC not suppressed,
       transaction.h:217-226)
```

Three facts make (b) decisive, independent of the reserve size:

1. **Virtual arithmetic has huge headroom; physical cache has none.** The
   crafted image declares metadata `used=0x8000` of 8 MiB in the bg item, so
   every virtual check in §1 passes for 1 *or* 3 items (192 KiB ≪ 8 MiB).
   But the FST free-space cache — the allocator's only source — declares
   exactly one 0x2000 extent (0x208000, 2 leaves). The remaining ~7.9 MiB of
   the metadata chunk is an accounting hole (no extent-tree extents, no FST
   free extent). Larger `size` creates no leaf and no chunk.
2. **No consumer of `size` runs between inc and phase 2.** `inc` happens
   inside phase 1; the only refill/throttle consumers (§1) are on
   transaction-start/inode paths. `flush_space` joins with 0 items.
   Even a hypothetical refill-at-chunk-alloc gate passes (fact 1) and
   changes nothing at phase 2.
3. **The C repro's own comments state the mechanism** ("Phase 2 … consumes
   the 2 free metadata leaves, and when __add_block_group_free_space
   attempts … tree block allocation fails with -ENOSPC", repro.c Physical
   Layout comment; fallocate comment block). Syzbot crash record (27×,
   same site, across commits) corroborates determinism.

Residual ~10–15% uncertainty: whether `find_free_extent` could in some
config fall back to extent-tree-derived space ignoring the FST cache — the
crash itself (27×) shows it does not on the syzbot config.

**Conclusion: (b).** Reservation-only (1+2·FST) will, with ~85–90%
confidence, **not** silence WARN at `free-space-tree.c:1446` on the syzbot
C repro. It remains accounting-correct for healthy filesystems (accurate
`check_space_for_delayed_refs` throttling, earlier clean `-ENOSPC` at
transaction start when *virtual* may_use is the binding constraint, less
global-reserve drain) — submit it as such (`Fixes: e05c33c1b696`), never as
"syzbot Bug 3 fixed" without the A/B in §4.

Bug 1 is the same shape: its failing insert is a commit-time delayed-ref FST
COW (`free-space-tree.c:1050`), the repro scans physical free-block counts
{3,2,4,1,5,…} and triggers at 3 blocks — physical margin, not virtual count.
Raising `start_transaction(..., 2)` → `2+2*(n+1)` fixes its own quota-tree
under-reservation (quota inserts draw on global rsv anyway) but cannot
create metadata leaves at commit. Same verdict, slightly lower confidence
(~80%) because the exact delayed ref freed at commit is not itemised.

### Expected maintainer rejection (reservation-only as syzbot fix)

> "The reserve is soft — `btrfs_use_block_rsv` falls back to the space info
> and global reserve regardless of `delayed_refs_rsv.size`, and your crafted
> image has no physical metadata left and no device space for a new chunk.
> Any third COW would abort there, FST or not. This doesn't fix the
> reproducer."

That objection is correct on the repro. The patch is still mergeable
*reframed* as accounting correctness (precedent: Feb 2026 qgroup-ioctl
reserve patch, §3, merged on exactly this logic with a healthy-fs repro).

### Complementary fix design (to make the crafted repro fail cleanly)

Goal: refuse/decline the chunk allocation *before* phase 1 consumes the
last device space, returning `-ENOSPC` that `flush_space` already swallows
cleanly (`space-info.c:914-915`).

- **Site:** `do_chunk_alloc()` (`block-group.c:3793`), after
  `check_system_chunk()` (`:3806`), before `btrfs_create_chunk()` (`:3808`) —
  `chunk_mutex` held, `trans->allocating_chunk=true` (`:4088`). Applies to
  all chunk types uniformly (a new *metadata* chunk's own phase 2 needs the
  same scratch, but the new bg supplies it — exempt `flags & METADATA` /
  handle mixed specially).
- **Gate (physical, not virtual):** allocating this chunk must leave the
  fs able to source phase-2 scratch COWs (≈3 delayed-backed leaves +
  1 dev/global leaf, worst-case splits are what `calc_insert` abstracts —
  use nodesize×items as a floor, not the full MAX_LEVEL product):
  either (i) allocator-visible free bytes in metadata bgs (sum of bg
  free-space-cache extents) ≥ scratch, or (ii) `free_chunk_space` after
  this chunk ≥ minimum metadata chunk size for the fs profile (so
  `LOOP_ALLOC_CHUNK` in `find_free_extent` can still succeed at phase 2).
  If neither → return `-ENOSPC` (→ `space_info->full` `:4127`, clean).
- **Honest cost:** no existing helper sums allocator-visible metadata free
  bytes per space_info (find_free_extent computes per-bg `avail`
  internally, `extent-tree.c:3970,4140`); a new walk under `groups_sem` +
  `chunk_mutex` is the risky part and the likely maintainer pushback
  (locking/perf). A cheaper virtual-only variant (`refill` loop in
  `do_chunk_alloc`) is **rejected as a fix**: it passes on the crafted
  image (fact 1) and changes nothing — include it in A/B only as a
  falsification control (V2 below).
- Bug 1 analogue: preflight in `btrfs_quota_enable()` before mutating —
  same physical-metadata check (metadata cache free + leftover chunk
  space ≥ commit delayed-ref scratch); on failure return `-ENOSPC`
  *before* `add_qgroup_item` loop (cleanup of half-created quota root is
  the messy alternative — avoid). Complex; flag as follow-up, not bundled.

---

## 3. Duplicate check (2026-12-10 recheck)

- **syzbot pages (fetched today):** Bug 3 — 4 discussions, last 2026-12-07
  (monthly report); "Last patch testing" = retests only (2026-11-14,
  empty patch). Bug 1 — 3 discussions, last 2026-12-07; patch testing =
  2026-10-28 retest only. **No fix attempt posted for either.**
- **marc.info linux-btrfs body search:** extids → only original syzbot
  reports + retest replies (2 hits each, unchanged).
  `btrfs_inc_delayed_refs_rsv_bg_inserts` → 13 hits, newest 2026-11-05
  `delayed_refs_rsv` *leak* fix (realloc csum accounting; shared helper
  name, different mechanism — does not touch bg-insert sizing), then the
  2023 `e05c33c1b696` origin. Nothing dated 2026-12-09→10.
- **Bug 1 near-duplicate, different op:** 2026-02-17 fdmanana
  "[PATCH] btrfs: reserve transaction space for qgroup ioctls" (merged;
  present in-tree `ioctl.c:3687,3770` + `start_transaction(root,2/1)`)
  converts qgroup *assign/create/limit* join→start. It does **not** touch
  `btrfs_quota_enable` (`qgroup.c:1061` still 2). Useful precedent that
  maintainers accept virtual-reserve fixes when a healthy-fs repro aborts
  at delayed refs — and a template for the quota_enable count fix.
- **lore.kernel.org / patchwork.kernel.org:** both Anubis-blocked to the
  fetcher (verified today, same as 2026-12-09); web search unavailable
  (HTTP 402). Residual risk: a patch posted only to lore/patchwork with an
  unrelated subject in the last 24h. marc+syzbot coverage makes this low.

Verdict: **no collision; first-of-kind for both extids.**

---

## 4. CI A/B design (exact guest steps)

No build/run performed in this pass (read-only tasking); this is the
executable design for the implementing agent.

### Bug 3 — vendored syzbot C repro (primary; mkfs.btrfs will NOT reproduce)

1. Build guest kernel: syzbot config `x=94cb1a71158c9027`
   (`CONFIG_BTRFS_FS=y`, loop required). QEMU x86_64, `-smp 1 -m 512`,
   serial console captured by harness.
2. Fetch repro in-guest or bake in:
   `https://syzkaller.appspot.com/text?tag=ReproC&x=147bccb1580000`
   → `gcc -static -O2 repro.c -o repro` (static; needs `/dev/loop-control`,
   writable `/tmp`).
3. Run `./repro` (fresh VM per run — after an abort the fs is RO/poisoned).
   It self-builds the 15 MiB image at `/tmp/btrfs.img` byte-by-byte:
   superblock `compat_ro = FREE_SPACE_TREE|VALID`, SYSTEM 1 MiB @0x100000,
   METADATA 8 MiB @0x200000 with FST free extent 0x208000 len 0x2000
   (**exactly 2 free leaves**), DATA 4 MiB @0xa00000 at 100% used,
   `bytes_used=14 MiB` → exactly 1 MiB unallocated. Loop-mounts
   (`space_cache=v2`, fallback default), `fallocate(fd,0,0,4MiB)`, `sleep(5)`.
   *FST feature is baked into the crafted superblock — no mkfs needed.*
   (Secondary healthy-fs variant only: `mkfs.btrfs --features
   free-space-tree` — verify flag spelling with guest `mkfs.btrfs --help`
   — then fill DATA and shrink metadata cache; expected NOT to trigger.)
4. **Poll (host-side, up to 30 s from the guest `[ * ] Invoking fallocate`
   marker on serial — do not trust the repro's `sleep(5)`):**
   - FAIL signature: `WARNING: fs/btrfs/free-space-tree.c:1446 at
     __add_block_group_free_space` (stack via `flush_space →
     btrfs_create_pending_block_groups → btrfs_add_block_group_free_space`)
     and/or `BTRFS error … transaction aborted` / fs RO.
   - PASS: no WARN+abort in window **and** writable probe succeeds
     (`touch $MNT/probe`). Clean `fallocate` `-ENOSPC` is PASS.
5. **Variants (≥5 runs each, fresh VM):**
   - V0 unpatched @36727e33 — expect FAIL ≥4/5 (determinism HIGH:
     synchronous arithmetic; only kworker timing varies — hence 30 s poll,
     `-smp 1`).
   - V1 reservation-only (1+2·FST in inc+dec, shared helper) — **predicted
     FAIL, same WARN** (this is the falsification test for §2).
   - V2 V1 + virtual refill gate in `do_chunk_alloc` — predicted FAIL
     (control: proves virtual gate insufficient).
   - V3 V1 + physical gate (§2) — predicted PASS (clean ENOSPC).
   Any V1 PASS result refutes §2 and must be reported as such.

### Bug 1 — analogous (secondary)

C repro `…&x=1116e469580000` (config `x=9050e63bb81bd52`): 64 MiB crafted
image, loop-mount, `ioctl(BTRFS_IOC_QUOTA_CTL, ENABLE)` while scanning
metadata free-block counts {3,2,4,1,5,…} (triggers at 3). Poll guest
`/dev/kmsg`/serial ≤30 s for `free-space-tree.c:1050` WARN or EROFS probe.
Variants: V0; V1 `start_transaction` items = `2 + 2*(n_rootrefs+1)`
(pre-count ROOT_REF keys in tree_root *before* start — new read-only scan;
the in-transaction scan at `qgroup.c:1138` can double as validation);
V2 V1+physical preflight. Determinism HIGH-MEDIUM (scan-by-design;
depends on kmsg readability — EROFS fallback in repro).

---

## 5. Scores (fix-confidence weighted)

| Item | Score | Basis |
|---|---|---|
| Bug 3 reservation-only *as syzbot fix* | **2/5** | Accounting correct (85%), repro-silencing ~10–15% (§2) |
| Bug 3 reservation-only *as accounting patch* (`Fixes: e05c33c1b696`, no syzbot claim) | 3/5 | Small, single-helper, precedent exists; maintainer may still ask for gate |
| Bug 3 reservation + physical gate | **3/5** | Decisive if V3 passes; gate helper/locking cost is the risk |
| Bug 1 count fix alone | **2/5** | Own-insert count right, crash site is commit delayed-ref FST COW on physical margin |
| **Overall** | **2/5** | Do not submit reservation-only claiming either extid closed |

Confidence: code recount 90% · decisive-(b) 85–90% (Bug 3) / ~80% (Bug 1) ·
no-duplicate 85% (lore/patchwork Anubis-blocked) · CI design 85%
(repro fetched & read in full; ratings from syzbot's 27×/50× crash records,
no local run per tasking).

## Next steps

1. Run §4 A/B (V0–V3). If V1 unexpectedly passes, drop the gate.
2. Submit reservation patch with `Fixes: e05c33c1b696`; add physical gate
   as a second patch only with V3 evidence + syzbot `Link:`.
3. Bug 1 separately, after Bug 3 empirics; do not bundle.
