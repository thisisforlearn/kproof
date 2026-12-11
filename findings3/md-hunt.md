# Broad hunt: unbounded raid_disks counts in raid1/raid5/raid10 (raid10-class)

- Date: 2026-12-11. Tree read (read-only): `D:\bugs-in-linux\linux`.
- Baseline: sibling `findings2/raid10-bound.md` (verified syzbot
  `WARNING in mempool_init_node (2)` via raid10 `setup_conf` pool,
  `raid_disks=131075`, element 4,194,472 B). This hunt looks for the same
  class — user-controlled `raid_disks` reaching a `kmalloc`-family allocation
  with no upper bound — in the other personalities and in the raid10 reshape
  path the sibling fix does not cover.
- Nothing below is memory corruption: in every primary candidate the
  oversized allocation crosses `KMALLOC_MAX_SIZE` (4 MiB on 4K-page
  x86_64/arm64: `mm/slub.c:5459` `WARN_ON_ONCE_GFP(size > KMALLOC_MAX_SIZE)`,
  returns NULL immediately). Benefit class for all: deterministic
  WARN/panic-on-WARN noise from a privileged (`CAP_SYS_ADMIN`) caller;
  syzbot/CI noise, `prio:low` class. Values just *below* each threshold are
  the dangerous ones (huge successful allocations) and are called out.

## Entry paths (shared by all candidates)

1. **SET_ARRAY_INFO (create)** — `md_set_array_info()`, `drivers/md/md.c:7962`:
   `mddev->raid_disks = info->raid_disks` (user `int`, `md_u.h:84`), no check.
   Persistent case sets `max_disks = MD_SB_DISKS` (27) at `md.c:7980` but that
   bound is only ever applied to device *slot* numbers (`bind_rdev`
   `md.c:2624`, superblock import `md.c:3942`), never to `raid_disks` itself.
   Non-persistent case leaves `max_disks = 0`.
2. **sysfs `raid_disks_store`** — `md.c:4431-4466`. Running array (`pers`):
   goes through `update_raid_disks()` (`md.c:8068-8070`), the only existing
   bound — and it is conditional: `(mddev->max_disks && raid_disks >=
   mddev->max_disks)`. With `max_disks==0` (non-persistent/external) it is
   unbounded. Inactive array: plain assignments at `md.c:4463` (reshape
   branch, also sets `delta_disks`) and `md.c:4466`, no bound at all; `n` is
   `unsigned int` assigned to `int mddev->raid_disks`, so >INT_MAX wraps.
3. **Crafted 1.x superblock** — `super_1_load()` rejects only
   `max_dev > 1920` (`md.c:1860`); `super_1_validate()` then copies
   `mddev->raid_disks = le32_to_cpu(sb->raid_disks)` unchecked at
   `md.c:2032` and sets `max_disks = 1920` at `md.c:2047` (again only slot
   numbers are bound by it). Checksum is a plain 32-bit sum
   (`calc_sb_1_csum`, `md.c:1795-1815`), trivially forgeable in a guest
   harness. Contrast 0.90: since `1a33a379` (2026-09-17, Jérémy Jean /
   Yu Kuai, in-tree at `md.c:1410`) a crafted 0.90 sb with
   `raid_disks > MD_SB_DISKS` is rejected at load — that path is closed.
4. **External metadata** — `md.c:10899-10903`: on superblock re-read,
   `update_raid_disks(mddev, le32_to_cpu(sb->raid_disks))`; external arrays
   have `max_disks==0`, so this inherits the unbounded reshape entry (needs
   mdmon/cluster harness; not a primary candidate).

`max_disks` assignments in-tree (complete grep): `md.c:1558` (super_90, 27),
`md.c:2047` (super_1, 1920), `md.c:7033` (`md_clean`, 0), `md.c:7980`
(SET_ARRAY_INFO persistent, 27).

## Candidate 1 — raid1 `setup_conf` mirrors allocation (SET_ARRAY_INFO)

**Mergeability 4/5.** Benefit: WARN noise (see header).

Evidence (`drivers/md/raid1.c:3044-3055`, inside `setup_conf` called from
`raid1_run` at `raid1.c:3178`):

```c
conf->mirrors = kzalloc(array3_size(sizeof(struct raid1_info),
                                    mddev->raid_disks, 2), GFP_KERNEL);
...
r1bio_size = offsetof(struct r1bio, bios[mddev->raid_disks * 2]);
conf->r1bio_pool = mempool_create_kmalloc_pool(NR_RAID_BIOS, r1bio_size);
```

`struct raid1_info` (`raid1.h:41-50`) = ptr + 3×sector_t = **32 B**, so
mirrors = 64·N bytes. `struct r1bio` (`raid1.h:126-158`): `bios[]` offset 72,
element = 72 + 16·N (`bios` is `struct bio *` ×2N). Pool pre-allocates
`NR_RAID_BIOS`=256 elements (`md.h:28`, `mm/mempool.c:269-276`).

Arithmetic (KMALLOC_MAX_SIZE = 4,194,304):

| sink | size | first >4MiB at |
|---|---|---|
| mirrors (setup order: first) | 64·N | **N=65537** (4,194,368 B) |
| r1bio pool element | 72+16·N | N=262140 (4,194,312 B) |

Unlike raid10, mirrors (64 B/disk) WARNs *before* the pool. At N=65536
mirrors is exactly 4 MiB (passes) and the pool then tries 256 × ~1 MiB ≈
256 MiB of successful allocations — avoid that value in repros.
At N=65537 `kzalloc` returns NULL at once; `setup_conf` aborts `-ENOMEM`.

Guest sketch (mdadm-less, x86_64, fresh boot):

```c
/* loop0 backing: >=16 MiB file, LOOP_SET_FD */
fd = open("/dev/md0", O_RDWR);
info = { .level=1, .size=0x2800, .raid_disks=65537 /*0x10001*/,
         .not_persistent=0, .state=1 /*clean*/, .layout=0,
         .chunk_size=4096 };
ioctl(fd, SET_ARRAY_INFO, &info);      /* md.c:7962, unchecked */
disk = { .number=3, .major=7, .minor=0, .raid_disk=0, .state=6 };
ioctl(fd, ADD_NEW_DISK, &disk);        /* one real device suffices */
ioctl(fd, RUN_ARRAY, 0);
```

Expected: `WARNING at mm/slub.c:5459` via `setup_conf (raid1.c:3044)` ←
`raid1_run (raid1.c:3178)` ← `md_run` ← RUN_ARRAY; RUN_ARRAY returns
`-ENOMEM`, guest alive. Determinism **5/5** (synchronous ioctl, exact
arithmetic; caveat: `WARN_ON_ONCE_GFP` needs fresh boot, pin 4K pages).

Fix: generic bounds in §Fix below cover this; personality-local (defense in
depth): in `setup_conf` reject `array3_size(...) > KMALLOC_MAX_SIZE` /
`r1bio_size > KMALLOC_MAX_SIZE` with `-EINVAL` before `raid1.c:3044`
(precedent: raid5 PPL 64-disk cap, `raid5-ppl.c:1352-1355`; raid5 min-disks
`-EINVAL`, `raid5.c:7698`). Note the pool element threshold (262140) is only
reachable via reshape (Candidate 3), where pool order is opposite.

## Candidate 2 — raid5 `setup_conf` disks allocation (SET_ARRAY_INFO)

**Mergeability 4/5.** Benefit: WARN noise.

Evidence (`drivers/md/raid5.c:7666` `setup_conf`, called from `raid5_run`
at `raid5.c:8177`): the only validation is a *minimum*
(`min_disks` 2, or 4 for level 6, `raid5.c:7661-7664`, `7693-7699`).
Then (`raid5.c:7761-7777`):

```c
conf->raid_disks = mddev->raid_disks;
...
max_disks = max(conf->raid_disks, conf->previous_raid_disks);
conf->disks = kzalloc_objs(struct disk_info, max_disks);   /* :7768 */
if (!conf->disks) goto abort;
...
for (i = 0; i < max_disks; i++) {                          /* :7773 */
    conf->disks[i].extra_page = alloc_page(GFP_KERNEL);
```

`struct disk_info` (`raid5.h:471-475`) = 3 pointers = **24 B**.
First >4 MiB at **N=174763** (24·174763 = 4,194,312 B). At N=174762 the
allocation succeeds (4,194,288 B) and the `extra_page` loop then attempts
174762 single-page allocations (~699 MiB) — slow OOM, wrong signature,
avoid. At 174763 `kzalloc_objs` WARNs via `mm/slub.c:5459` and returns
NULL before the loop; abort is `-ENOMEM` (`raid5.c:7676`).

Note the ctx mempool is *not* a viable raid5 sink (see Checked-negatives):
`raid5_create_ctx_pool` (`raid5.c:7950-7964`) element size grows with
`queue_max_hw_sectors` → `io_opt` (`raid5.c:8013-8015`,
`lim.io_opt = chunk_bytes·(N−1)` at `raid5.c:7991`), but reaching >4 MiB
needs io_opt ≳134 GiB, and the per-CPU scribble allocation
(`scribble_alloc`, `raid5.c:2465-2474`, invoked via cpuhp at setup,
`raid5.c:7541-7546`/`7812`) scales with the same chunk×disks product and
fails (vmalloc OOM, ~700 MiB/CPU at the minimum crossing point) first.

Guest sketch: identical skeleton to Candidate 1 with
`level=5, layout=0` (left-asymmetric, valid per `algorithm_valid_raid5`),
`chunk_size=4096`, **`raid_disks=174763`**, one loop device, RUN_ARRAY.
Determinism **5/5**.

Fix: ceilings in §Fix; local guard in `setup_conf` after the min check
(`raid5.c:7699`): reject when `24·max_disks` (via `array_size`) exceeds
`KMALLOC_MAX_SIZE`, and the same check in `resize_stripes` before
`kzalloc_objs(..., newsize)` at `raid5.c:2626` (reshape path).

## Candidate 3 — raid1 reshape: pool-first WARN (sysfs, running array)

**Mergeability 3/5** (needs a `max_disks==0` ceiling decision, see §Fix).
Benefit: WARN noise.

Evidence: `raid1_reshape()` is raid1's `.check_reshape`
(`raid1.c:3431`), called synchronously from `update_raid_disks()`
(`md.c:8091`). Order is pool-first (`raid1.c:3330-3337`):

```c
new_r1bio_size = offsetof(struct r1bio, bios[raid_disks * 2]);
newpool = mempool_create_kmalloc_pool(NR_RAID_BIOS, new_r1bio_size);
if (!newpool) return -ENOMEM;
newmirrors = kzalloc(array3_size(sizeof(struct raid1_info), raid_disks, 2), ...);
```

Pool element = 72+16·N first >4 MiB at **new N=262140** (4,194,312 B):
`mempool_init_node` (`mm/mempool.c:269-276`) → `mempool_kmalloc`
(`mm/mempool.c:743-747`) → WARN `mm/slub.c:5459`, returns `-ENOMEM` from
reshape, array stays up with old geometry.

Reachability: `update_raid_disks` bound at `md.c:8068-8070` is skipped when
`max_disks==0`. So: create a *non-persistent* raid1 (`not_persistent=1` in
SET_ARRAY_INFO leaves `max_disks=0`), RUN it with ≥1 active in-sync device,
clean state (so no recovery is running, `md.c:8071-8074`), then
`echo 262140 > /sys/block/md0/md/raid_disks`. (`delta_disks` growth has no
other raid1 gate; shrink is the only checked direction, `raid1.c:3321`.)
Resident recently-fixed adjacent code: `2cc5836` (2025-12-26) suspends the
array during sysfs raid_disks update to avoid mempool corruption — the
suspend is in place; the *size* is still unbounded.

Determinism **3/5** (running-array setup + must beat any recovery thread
start; with clean state + no IO it is effectively synchronous).

## Candidate 4 — raid10 reshape check: `mirrors_new` WARN (not in sibling fix)

**Mergeability 3/5.** Benefit: WARN noise. This is the gap in the sibling's
proposed raid10 fix (its hunk 3 guards `setup_conf`/`raid10_start_reshape`
only).

Evidence: `raid10_check_reshape()` (`raid10.c:4202`, raid10's
`.check_reshape` at `raid10.c:5078`), called from `update_raid_disks()`
(`md.c:8091`):

```c
if (mddev->delta_disks > 0) {
    conf->mirrors_new =
        kzalloc_objs(struct raid10_info,
                     mddev->raid_disks + mddev->delta_disks);  /* raid10.c:4246-4248 */
    if (!conf->mirrors_new) return -ENOMEM;
```

`struct raid10_info` (`raid10.h:18-21`) = 24 B → first >4 MiB at new
N=**174763** (4,194,312 B) → WARN `mm/slub.c:5459`, `-ENOMEM` returned to
the store. This fires *before* `raid10_start_reshape()`'s spares check
(`raid10.c:4369-4370`), so no spare devices are needed — unlike the
sibling's `create_r10bio_pool` reshape sink at `raid10.c:4374`, which
requires `spares >= delta_disks` real devices.

Reachability: as Candidate 3 — non-persistent (`max_disks==0`) running
raid10, sane start (2 disks, near=2 layout so `setup_geo` copies==2 at
`raid10.c:4228` and `enough()` at `raid10.c:4239` pass), then
`echo 174763 > .../raid_disks`. Determinism **3/5**.

Fix: include `raid10_check_reshape` in the personality guard (check
`array_size(sizeof(raid10_info), raid_disks+delta_disks)`) — the generic
`update_raid_disks` ceiling in §Fix also covers it.

## Candidate 5 — crafted 1.x superblock reaches all of the above (incl. `delta_disks`)

**Mergeability 3/5.** Benefit: WARN noise from untrusted on-disk metadata
(assemble-time; still needs a privileged assemble).

Crafted sb1 (minor_version 0 → sb at sector 0, `md.c:1839-1841`):
`magic=0xa92b4efc`, `major=1`, `max_dev=64` (≤1920, passes `md.c:1860`),
`super_offset=0`, `level`∈{1,5,10}, `chunksize=8` sectors,
**`raid_disks`** = 65537 / 174763 / 131075 (raid1/raid5/raid10 thresholds),
`size`/`data_size` ≥10 and ≤ backing size, `data_offset` beyond sb,
`dev_number=0`, `dev_roles[0]=0` (active), `sb_csum` = simple sum per
`md.c:1795-1815` over `256+2·max_dev` bytes with csum field zeroed.
Guest: prefill loop backing file with the 4 KiB sb, then
SET_ARRAY_INFO with `raid_disks=0, major_version=1` (assemble mode,
`md.c:7934`), ADD_NEW_DISK(loop0), RUN_ARRAY. Same WARN stacks as
Candidates 1/2 and sibling raid10. Determinism **4/5** for the plain
`raid_disks` field (no timing; only sb crafting to get right).
Note this bypasses any fix placed *only* in `md_set_array_info` — the
sibling already flagged this; it applies identically to raid1/raid5.

`delta_disks` variant (determinism **2/5**, noted not ranked separately):
with `MD_FEATURE_RESHAPE_ACTIVE` set, `super_1_validate` copies
`delta_disks` unchecked (`md.c:2073`). A large negative delta inflates
sizing bases that are *not* `raid_disks`: raid10 `setup_conf` mirrors
(`raid10.c:3820-3821`, `raid_disks + max(0,-delta)`, allocated before the
prev-geometry validation at `raid10.c:3844`) and raid5
`previous_raid_disks = raid_disks - delta` (`raid5.c:7765`, feeds
`max_disks` at `raid5.c:7766`). raid5's run path now cross-checks
inconsistent reshape state before `setup_conf` (`raid5.c:8155-8165`,
Oct-2026 validation series), which may abort earlier there; raid10 has no
equivalent pre-check before the mirrors allocation.

Fix: in `super_1_validate` (after `md.c:2032`), reject
`raid_disks` outside `[1, (4096-256)/2]` — the same 1920 the format already
enforces for `max_dev` — and, when reshape is active, cross-check both
`raid_disks` and `raid_disks-delta_disks` in `[1,1920]`
(precedent: `1a33a379` format-derived rejection at load, `md.c:1410`;
`8ebbaf8` merge notes the Oct-2026 raid5 superblock-validation series).

## Candidate 6 (secondary) — raid1 resync `resync_pages` allocation

**Mergeability 2/5 standalone** (fully covered by Candidate 1's generic
fix). Benefit: delayed WARN.

`r1buf_pool_alloc()` (`raid1.c:168-183`): after the r1bio
(`kzalloc(72+16N)`, fine at these sizes) it does
`kmalloc_objs(struct resync_pages, conf->raid_disks * 2, ...)`.
`struct resync_pages` (`raid1-10.c:22-25`) = 8 + 16·8 = **136 B**, count 2N
→ 272·N bytes; first >4 MiB at **N=15421** (4,194,512 B). At that N,
`setup_conf` passes (mirrors ≈0.94 MiB, pool element ≈247 KiB, pool
prealloc ≈60 MiB), the array RUNs degraded (1 of 15421 active; raid1 needs
≥1, `raid1.c:3204-3209`), and the first resync (`init_resync` →
`mempool_init` at `raid1.c:2684`, lazily from `raid1_sync_request` at
`raid1.c:2733-2735` in the raid1d thread) WARNs at `mm/slub.c:5459` via
`r1buf_pool_alloc (raid1.c:181)`. Needs a not-clean array so resync starts;
determinism **3/5** (thread timing; poll dmesg). No separate fix proposed
beyond the Candidate-1 ceilings (any sane count cap <15421 for persistent,
allocation-size guard otherwise, kills it).

## Checked negatives (same class, not candidates)

- **raid5 ctx_pool via chunk_size** (`raid5.c:7950-7964`): element grows
  via `lim.max_hw_sectors` (`raid5.c:8013-8015`) ← `io_opt`
  (`raid5.c:7991`) ← user `chunk_size`. Crossing 4 MiB needs io_opt
  ≳134 GiB; with the largest valid chunk (1 GiB, `chunk_size` is a signed
  int in bytes, `md_u.h:102`) that needs ≥136 data disks, at which point
  the earlier per-CPU scribble `kvmalloc_array`
  (`raid5.c:2474`, cnt = chunk_sectors/8 = 262144, obj ≈20·(N+2) ≈ 2.8 KiB
  → ~700 MiB/CPU) OOMs first. Shadowed.
- **raid5 stripe slab** (`grow_stripes` `kmem_cache_create` at
  `raid5.c:2435-2437`, object = `struct_size_t(stripe_head, dev, devs)`):
  a huge object fails in `__kmem_cache_create_args` with
  `pr_warn`+`dump_stack` (`mm/slab_common.c:396-406`), not the
  `WARN_ON_ONCE_GFP` signature — and it is unreachable as first failure
  anyway: `disks` alloc (`raid5.c:7768`) and the `extra_page` loop
  (`raid5.c:7773`) precede `grow_stripes` (`raid5.c:7878`). Same for
  `resize_stripes` (`raid5.c:2557-2559`, `ndisks` at `:2626` — the latter
  *is* a Candidate-2-class WARN in reshape, covered by the resize guard).
- **raid5 PPL** (`raid5-ppl.c:1350-1356`): hard cap 64 disks before
  `mempool_init(io_pool, raid_disks)` (`raid5-ppl.c:1379`) and the
  `bioset_init(..., raid_disks)` calls — the in-tree precedent that
  personalities *can* cap locally. raid5-cache log pools are fixed-size
  (`R5L_POOL_SIZE`, `raid5-cache.c:3140-3148`).
- **raid1/raid10 buf pools**: element sizes are fixed or copies-bounded
  (`raid10.c:156-165`, nalloc = copies ≤ 255·255 from layout but pool
  prealloc at `setup_conf` OOMs first for such layouts); raid1's buf-pool
  sink is Candidate 6, not bounded.
- **raid0** (out of scope, noted): `setup_conf` requires
  `cnt == mddev->raid_disks` real devices *before* allocating
  (`raid0.c:151-156`), and uses `kvzalloc` (vmalloc fallback) — not
  reachable with one device.
- **Internal bitmap** (`md-bitmap.c`): `chunksize_store` bounds
  (`md-bitmap.c:2909-2914`); `__bitmap_resize` with chunksize 0 grows
  chunkshift until the bitmap fits the known space (`md-bitmap.c:2419-2427`).
  With an explicit minimal chunksize, `md_bitmap_storage_alloc` allocates
  `filemap` via `kmalloc_objs(struct page *, num_pages)`
  (`md-bitmap.c:1028`) before the per-page `alloc_page` loop
  (`md-bitmap.c:1045-1051`); crossing 4 MiB there needs num_pages >524288,
  i.e. ≳8 TiB of array at 512 B chunks — driver is array size, not
  raid_disks, and the just-below-threshold case is a 2 GiB page loop.
  Not pursued (determinism/effort poor vs. candidates above).
- **md serial pool** (`md.c:253`, `md.c:6840`): fixed element size and
  count (`NR_SERIAL_INFOS`), no user count.

## Duplicate check

- Lore/Patchwork direct fetch: Anubis bot-wall (same as sibling);
  `websearch` returned HTTP 402. State plainly: not exhaustively queried.
- GitHub commit search (torvalds/linux mirror, queried 2026-12-11):
  `raid_disks KMALLOC_MAX` → **0 results**; `"mempool_init_node" raid10` →
  only an unrelated 2018 f2fs commit. `"raid_disks" mempool` → 8 results,
  all adjacent but no bound: `2cc5836` (2025-12-26, suspend array during
  sysfs raid_disks update — mempool *corruption* fix, no size bound),
  `abaf478` (2026-04-28, skip redundant raid_disks update),
  `178d139` (2025-07-07, remove `pool_info`). `"too many devices" md` →
  `1a33a379` (super_90 load bound, Candidate-5 precedent) only.
- The sibling raid10 fix is **not upstream**: local tree still has all
  sinks unbounded (this hunt re-verified raid1/raid5/raid10 lines above),
  and no commit in the search results implements it. A generic md.c bound
  would supersede the personality-local parts of the sibling proposal;
  conversely the sibling's raid10-local hunk would *not* cover Candidates
  1–4 — the fixes are complementary, not duplicates. If the sibling patch
  lands first, Candidates 1/2 remain independently mergeable.

## Fix strategy (summary, per-candidate locations above)

1. `md_set_array_info` (`md.c:7962`): reject `raid_disks < 0`; persistent
   arrays: `raid_disks > MD_SB_DISKS` → `-EINVAL` (format-derived, mirrors
   `1a33a379`).
2. `raid_disks_store` (`md.c:4444`): if `max_disks`, reject
   `n >= max_disks` on the unsigned value before assignment (also closes
   the >INT_MAX wrap); mirrors `update_raid_disks` semantics.
3. `super_1_validate` (`md.c:2032`): reject `raid_disks` outside
   `[1,1920]`; cross-check `delta_disks` endpoints when reshape-active.
4. `max_disks==0` residue (non-persistent/external): maintainers have
   historically allowed >27-disk non-persistent arrays, so avoid a magic
   count cap there; instead add allocation-size guards (`-EINVAL` when the
   `struct_size`/`array_size` result exceeds `KMALLOC_MAX_SIZE`) at the
   sinks: raid1 `setup_conf`+`raid1_reshape`, raid5 `setup_conf`+
   `resize_stripes`, raid10 `setup_conf`+`raid10_check_reshape`+
   `raid10_start_reshape` (extension of sibling hunk 3). Precedents:
   PPL cap (`raid5-ppl.c:1352`), raid5 min-disks `-EINVAL`
   (`raid5.c:7698`), `update_raid_disks` `-EINVAL` (`md.c:8070`).

## Ranking

| # | sink | trigger N | entry | determinism | mergeability |
|---|---|---|---|---|---|
| 1 | raid1 mirrors kzalloc (`raid1.c:3044`) | 65537 | SET_ARRAY_INFO / sysfs / sb1 | 5/5 | 4/5 |
| 2 | raid5 disks kzalloc (`raid5.c:7768`) | 174763 | SET_ARRAY_INFO / sysfs / sb1 | 5/5 | 4/5 |
| 3 | raid1 reshape pool (`raid1.c:3331`) | 262140 | sysfs running, max_disks=0 | 3/5 | 3/5 |
| 4 | raid10 mirrors_new kzalloc (`raid10.c:4247`) | 174763 | sysfs running, max_disks=0 | 3/5 | 3/5 |
| 5 | sb1 raid_disks/delta → 1,2 (+raid10) | as above | crafted sb1 | 4/5 (2/5 delta) | 3/5 |
| 6 | raid1 resync_pages (`raid1.c:181`) | 15421 | RUN + resync thread | 3/5 | 2/5 |

All thresholds assume 4K pages / default `MAX_PAGE_ORDER=10` (4 MiB);
on 16K/64K-page arm64 the thresholds scale by 4×/16× and the minimal
values above would instead attempt very large successful allocations —
pin x86_64 or arm64-4K in CI, fresh boot per run (`WARN_ON_ONCE_GFP`).
