# zram — top candidate re-verification — 2026-12-11

Tree snapshot HEAD `36727e33d` (2026-12-07, single-commit snapshot, no local
history). Prior hunt: `findings3/zram-hunt.md` (C1–C6). This file re-verifies
the single best mergeable candidate, C4; the rest are dropped below with
one-line reasons. All sysfs writers are root-only by design (robustness /
memory-safety against legitimate-but-mistaken root setup), consistent with
the prior hunt's framing.

## Chosen: C4 — `backing_dev_store` bitmap size truncated to `unsigned int`, OOB bit ops at ≥128 TiB backing devices

### Duplicate check (done first; order tried: C4 → C1 → C6, none dropped)

- `lore.kernel.org` and `patchwork.kernel.org` (web + API) are behind an
  Anubis bot wall on 2026-12-11 (fetch returned the challenge page);
  `websearch` returned HTTP 402, Brave 429, DuckDuckGo a captcha, Bing
  noise. Fallback used: `marc.info` archives of `linux-block`/`linux-mm`
  (subject search `q=t` and body search), fetched 2026-12-11.
- C4: subject search `zram bitmap_sz` → **no hits**; `zram backing_dev` →
  only old (2018-era) hits. No patch found fixing the bitmap sizing.
- C1 (checked next): subject search `zram writeback` shows the adjacent
  "[PATCH] zram: Avoid duplicate slots in batched writeback" (raoxu,
  2026-11-10, marc `m=179429134887853`, fetched and read): it adds only a
  `ZRAM_PP_SLOT` skip in `scan_slots_for_writeback`. It does not touch the
  parse loop, the mid-parse scans, or the `break`s. Not a duplicate.
- C6 (checked next): subject search `zram disksize` shows only old
  race fixes (2021/2022, `zram_remove`/`reset` vs `disksize_store`).
  No `disksize_show` locking patch found.

### Mechanism (file:line re-verified)

- `drivers/block/zram/zram_drv.c:732` — `unsigned int bitmap_sz;`
- `zram_drv.c:769` — `nr_pages = i_size_read(inode) >> PAGE_SHIFT;`
  (no upper bound; the only guard is `!nr_pages` → `-EINVAL` at 771-774)
- `zram_drv.c:776` — `bitmap_sz = BITS_TO_LONGS(nr_pages) * sizeof(long);`
  The RHS is computed in `unsigned long` and **truncated to 32 bits** on
  assignment.
- `zram_drv.c:777` — `bitmap = kvzalloc(bitmap_sz, GFP_KERNEL);`
  `!bitmap` → `-ENOMEM` at 778-781.
- `zram_drv.c:785-788` — the truncated pointer is stored as
  `zram->bitmap` together with the **untruncated** `zram->nr_pages`.
- `zram_drv.c:805-813` (`zram_reserve_bdev_block`, called from the
  writeback path at `zram_drv.c:1072-1078` before any slot data is read):
  `find_next_zero_bit(zram->bitmap, zram->nr_pages, 0)` at line 809 and
  `set_bit(blk_idx, zram->bitmap)` at line 813 operate over the full
  `nr_pages` range of the undersized allocation.

Allocation helper trace (why truncation is not rescued by ENOMEM):
`kvzalloc` → `kvmalloc(..., __GFP_ZERO)` (`include/linux/slab.h:1359`) →
`__kvmalloc_node_noprof` (`mm/slub.c:7128`): for `size <= PAGE_SIZE` it
returns the kmalloc result directly (7123-7147 region, `slub.c:7143-7147`),
and `kmalloc(0)` returns `ZERO_SIZE_PTR` (`include/linux/slab.h:271`,
`((void *)16)`), which is non-NULL and therefore passes the `!bitmap`
check at `zram_drv.c:778`.

### Exact arithmetic (4 KiB pages, 64-bit `long`; computed, not estimated)

True bitmap bytes = `ceil(nr_pages / 64) * 8`. The `unsigned int` wraps
every 2^32 bitmap bytes, i.e. every 2^35 pages = **128 TiB** of backing
device at 4 KiB pages (general: wrap backing size = 2^35 × PAGE_SIZE).

| Backing size | nr_pages | True bitmap | Truncated `bitmap_sz` | Alloc result | First bad access |
|---|---|---|---|---|---|
| 127 TiB | 34,091,302,912 (127×2^28) | 4,261,412,864 (2^32−32 MiB) | 4,261,412,864 | fails ENOMEM on a small guest (vmalloc/kmalloc can't satisfy; `mm/slub.c:7158` also rejects >INT_MAX) — store rejected, bug unreachable | — |
| **128 TiB exactly** | 34,359,738,368 (2^35) | 4,294,967,296 (2^32) | **0** | `kvzalloc(0)` → `ZERO_SIZE_PTR`, succeeds, passes `!bitmap` | **immediate**: `find_next_zero_bit` reads at address 0x10 (`zram_drv.c:809`) |
| 128 TiB + 16 MiB | 34,359,742,464 | 4,294,967,808 | 512 | succeeds (512 B kmalloc) | after 4,096 reserves set bits 0–4095, the 4,097th `find_next_zero_bit` scans past the 512 B allocation |
| 129 TiB | 34,628,173,824 | 4,328,521,728 | 33,554,432 (32 MiB) | succeeds | only after ≈268 M reserves exhaust the 32 MiB bitmap — i.e. **not** an immediate crash |

Honest correction to the prior hunt: its "129 TiB → ~32 MiB backing
2^35 bits, first writeback corrupts" overstated immediacy — for
truncated sizes >0 the first `find_next_zero_bit`/`set_bit` land inside
the (too small) allocation and corruption begins only once the truncated
bitmap is exhausted. The clean, deterministic trigger is **exactly
128 TiB** (`bitmap_sz` truncates to 0), with 128 TiB + ε (thousands of
writebacks) as a secondary variant. This also answers the "huge alloc
fails ENOMEM first?" concern: below 128 TiB ENOMEM does save the store,
but at/above the wrap point the allocation is sized by the already-
truncated value, so ENOMEM never gets a chance to fire — and in
`backing_dev_store` nothing before line 776 allocates based on device
size (only `kmalloc(PATH_MAX)` at line 737 and `filp_open` at 754).
`disksize` allocation happens later (`disksize_store`, `zram_drv.c:2912`)
and is guest-controlled small (e.g. 64 MiB below).

Reachability prerequisites, stated plainly (this is the exotic part):
`backing_dev_store` accepts only block devices (`S_ISBLK`, line 764), so
a >128 TiB backing must be a loop device over a sparse file. Loop size
comes from the file size as sectors (`drivers/block/loop.c:141-175`,
`lo_calculate_size` → `loopsize >> 9`, `loff_t`/`sector_t` 64-bit — no
128 TiB cap). The guest filesystem must hold a sparse file that large:
ext4 (max file ≈16 TiB at 4 KiB blocks) is **insufficient**; XFS
(max file size ≫128 TiB) works. Practical checker prep: create a small
XFS image on the host (`mkfs.xfs`), attach it as a second guest disk,
mount it in the guest, `truncate -s 128T` a sparse file there (instant,
no allocation), `losetup` it. Root-only, deterministic, no large RAM
needed (sparse; the only pages ever touched are the few writeback pages).

### Guest trigger sequence (root in guest; config: `CONFIG_ZRAM=y/m`,
`CONFIG_ZRAM_WRITEBACK=y`, `CONFIG_BLK_DEV_LOOP=y/m`, `CONFIG_XFS_FS=y/m`)

```sh
# /dev/vdb = host-prepared XFS image (mkfs.xfs), attached as 2nd disk
mount -t xfs /dev/vdb /mnt/big
truncate -s 128T /mnt/big/backing.img                 # sparse, instant
LOOP=$(losetup -f --show /mnt/big/backing.img)        # /dev/loop0
blockdev --getsize64 $LOOP                            # expect 140737488355328
echo ZRAMTOP-BACKINGDEV-SETUP
echo $LOOP > /sys/block/zram0/backing_dev             # BUG: succeeds (bitmap_sz=0)
echo 64M  > /sys/block/zram0/disksize                 # small on purpose
# populate slots 0..3 with incompressible-ish data
dd if=/dev/urandom of=/dev/zram0 bs=4096 count=4 conv=notrunc
cat /sys/block/zram0/mm_stat                          # slots allocated
echo ZRAMTOP-TRIGGER-WRITEBACK
echo "page_index=0" > /sys/block/zram0/writeback      # -> zram_reserve_bdev_block
echo ZRAMTOP-SURVIVED
```

Expected buggy signature on serial: store of `backing_dev` returns
success (length written, no error), then the writeback store faults in
the bitmap scan — either
`BUG: unable to handle page fault at 0000000000000010` with a trace
through `find_next_zero_bit` → `zram_reserve_bdev_block`
(`zram_drv.c:809`) → `zram_writeback_slots` → `writeback_store`, or,
with `CONFIG_KASAN=y`, a slab-out-of-bounds report on the ZERO_SIZE_PTR
access. `ZRAMTOP-SURVIVED` never prints.

### Fix sketch (minimal, ~4 lines, no API change)

```diff
-	unsigned int bitmap_sz;
+	size_t bitmap_sz;
 ...
-	bitmap_sz = BITS_TO_LONGS(nr_pages) * sizeof(long);
+	bitmap_sz = array_size(BITS_TO_LONGS(nr_pages), sizeof(long));
+	if (bitmap_sz == SIZE_MAX) {	/* overflow, or absurd device */
+		err = -EINVAL;
+		goto out;
+	}
	bitmap = kvzalloc(bitmap_sz, GFP_KERNEL);
```

`array_size()` returns `SIZE_MAX` on overflow (and the subsequent
`kvzalloc` of a multi-GiB true size fails cleanly with `-ENOMEM` on
small guests via `mm/slub.c:7158`). This mirrors the already-merged
disksize overflow rejection at `zram_drv.c:2906-2910` in spirit:
`size_t` + explicit overflow check before allocating.

### Checker design

- Host prep (once): build `xfs.img` with `mkfs.xfs` (≥64 MiB file on
  host), attach to the guest as the second virtio disk. Guest needs
  xfs + loop + zram-writeback in config (above). Guest RAM 512 MiB is
  fine — the trigger uses a 64 MiB disksize and 4 populated pages.
- Guest script prints markers `ZRAMTOP-BACKINGDEV-SETUP`,
  `ZRAMTOP-TRIGGER-WRITEBACK`, `ZRAMTOP-SURVIVED` (and
  `blockdev --getsize64` output) to serial.
- FAIL (bug present) = serial contains any of:
  `Unable to handle kernel NULL pointer dereference` /
  `BUG: unable to handle page fault at 0000000000000010` /
  `KASAN: slab-out-of-bounds` with `find_next_zero_bit` or
  `zram_reserve_bdev_block` in the trace; or `ZRAMTOP-SURVIVED` absent
  while the guest heartbeat stalls.
- PASS (fixed) = `backing_dev` store now fails cleanly (`-ENOMEM`/
  `-EINVAL`, script continues) **or**, on a host with enough RAM for the
  true 4 GiB bitmap, the store succeeds and the writeback completes
  (`bd_count` increments in `bd_stat`, `ZRAMTOP-SURVIVED` prints, read
  back of `/dev/zram0` page 0 matches what was written). Either outcome
  is a pass; a crash/OOB report is the only fail.
- Determinism: maximal — no timing/race involved. The only flaky risk
  is prep-related (guest fs not XFS → `truncate -s 128T` fails with
  EFBIG), which the `blockdev --getsize64` marker exposes immediately.

## Rejected candidates (checks done in order C4 → C1 → C6; C2/C3/C5 on merit)

- **C1 (writeback `type=`/`page_index(es)=` mixing, `zram_drv.c:1291-1333`):**
  real (mid-parse scan with `mode=0` at 1320/1331; `break` at 1299/1310
  drops later params), but the mixed form is undocumented
  (`Documentation/admin-guide/blockdev/zram.rst:409-424` shows type-only
  and range-only calls separately), so the fix invites an API-semantics
  debate (support-the-mix vs `-EINVAL`), and the consequence is wrong-slot
  eviction/flash wear, not corruption — written-back slots remain readable
  via the WB path (`zram_drv.c:954-955`). Correctness bug, lower severity
  and higher discussion risk than C4.
- **C6 (`disksize_show` lockless read, `zram_drv.c:368-374`):** real
  KCSAN race vs writers at `zram_drv.c:2930`/`2880`, and the one-line
  `guard(rwsem_read)` fix is trivial — but on 64-bit the impact is a
  benign torn-value-free print, the checker needs a `CONFIG_KCSAN=y`
  build plus a race loop whose report timing is nondeterministic.
  Lowest consequence of the three checked.
- **C2 (unknown sysfs param names silently ignored across stores):**
  broad `-EINVAL` hardening over four stores; silent-ignore is the
  prevailing sysfs-parser pattern in-tree, diff is wide, severity is
  silent misconfiguration only.
- **C3 (`mem_limit_store` `PAGE_ALIGN` wrap, `zram_drv.c:384-389`):**
  arithmetic correct but needs ~2^64 writer values; outcome is
  unlimited/1-page limit misconfiguration, not memory safety.
- **C5 (O(disksize) walks in `mark_idle`/`zram_meta_free`/discard):**
  plausible perf issue but the fix (allocated-slot tracking) is a
  redesign with real merge friction, and no functional defect.

## Verification performed

Read `findings3/zram-hunt.md` in full; re-read `writeback_store`
(`zram_drv.c:1205-1345`), `backing_dev_store`/`zram_reserve_bdev_block`
(724-816), `disksize_show` (368-374), `disksize_store`/`zram_reset_device`
(2869-2939), `Documentation/admin-guide/blockdev/zram.rst:380-449`,
loop sizing (`drivers/block/loop.c:141-175`), and the `kvzalloc` chain
(`include/linux/slab.h:271,1359`; `mm/slub.c:7128-7161`). Threshold
arithmetic computed numerically (128 TiB → 2^35 pages → 2^32 bitmap
bytes → truncated 0; 128 TiB+16 MiB → 512; 129 TiB → 32 MiB).
Duplicate checks via marc.info as above (lore/patchwork Anubis-blocked;
adjacent duplicate-slots patch fetched and read). Per constraints, the
kernel was not built or run and nothing outside this file was written.
