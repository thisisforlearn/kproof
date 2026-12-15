# kproof MMC/SD-core hunt — 2026-12-15

Tree: `D:\bugs-in-linux\linux` @ `36727e33d` (shallow, 1-commit history,
2026-12-07), read-only — no kernel files modified, nothing built/run/committed.
Scope audited: `drivers/mmc/core/` only (host/controller drivers excluded):
`mmc.c`, `sd.c`, `sdio*.c`, `sd_ops.c`, `mmc_ops.c`, `core.c`, `block.c`,
`queue.c`, `bus.c`, `sdio_bus.c`, `sdio_cis.c`, `debugfs.c`, `host.c`,
`mmc_test.c`, `sd_uhs2.c`. Every line citation below was re-read at the
finalist site after identification.

**Duplicate gate (HARD GATE): UNVERIFIED for all finalists.** On 2026-12-15:
websearch returned HTTP 402 for every query; `lore.kernel.org/all/?q=…` and
`patchwork.kernel.org/project/linux-mmc/list/?q=…` both returned the Anubis
bot wall ("Making sure you're not a bot!"); local `git log --grep=` was
inconclusive because the checkout is shallow, and no prior MMC hunt exists in
`findings6/`. Syzbot *was* partially checked: the open `mmc` subsystem list
(hung-task reports in `mmc_app_cmd`/`mmc_send_io_op_cond`/`sdio_reset`/… and
vub300-era UAFs) and the fixed `subsystems:mmc` list contain no title matching
F1–F5 below. No duplicate was found in the reachable evidence, but **none of
these is confirmed-unsubmitted externally — re-run lore/PatchWork/syzbot
searches before submitting any of them.**

## Summary

| # | Bug | Site | Trigger | Score /5 |
|---|-----|------|---------|----------|
| F1 | `read_blkbits < 9` → unsigned wrap shift (UB) + bogus capacity | `mmc.c:183`, `sd.c:131` → `core.c:1501`, `block.c:2615-2616` | Non-blockaddr SD/MMC card CSD with READ_BL_LEN 0–8 | 3 |
| F2 | SDIO `max_blksize == 0` → `cur_blksize == 0` → divide-by-zero | `sdio_cis.c:197` → `sdio_io.c:166-179,257,264,329-332` | Crafted SDIO FUNCE tuple, multi-block CCCR cap | 2 |
| F3 | Block sysfs handlers deref NULL `md`/`queue.card` on removal race | `block.c:238,269,310,327,330,350-351` | Open/read block sysfs attr while card is removed | 3 |
| F4 | ACMD22 written-blocks trusted unclamped; `<< 9` wraps into `bytes_xfered` | `block.c:1001-1003,1888` | SD write-error recovery, card replies huge written count | 2 |
| F5 | EXT_CSD SEC_CNT/CACHE_SIZE assembled with signed `<< 24` overflow | `mmc.c:419-422,607-610` | eMMC reports top byte ≥ 0x80 (e.g. ≥1 TiB SEC_CNT) | 2 |

Scores weigh severity × mergeability × proof feasibility (QEMU sdhci etc.).

---

## F1 — CSD READ_BL_LEN < 9 makes capacity shifts UB and capacity bogus (3/5)

`drivers/mmc/core/mmc.c:183` and `sd.c:131` (re-read confirmed) decode
`csd->read_blkbits = unstuff_bits(resp, 80, 4)` — a raw 4-bit card field,
0–15 — with **no range check anywhere in the init path**. The very next
shifted uses assume ≥ 9:

- `core.c:1501` (`mmc_init_erase`, called via `mmc_set_erase_size` at
  `mmc.c:1753` during init): `sz = (card->csd.capacity << (card->csd.read_blkbits - 9)) >> 11;`
- `block.c:2615-2616` (`mmc_blk_alloc`): `size = (typeof(sector_t))card->csd.capacity << (card->csd.read_blkbits - 9);`
- `mmc_test.c:612`: same expression.

`read_blkbits` is `unsigned int` (include/linux/mmc/card.h:36), so for a
value < 9 the subtraction wraps to ~2^32−9…: shifting a 64-bit `sector_t` by
that count is undefined behaviour (UBSAN: shift exponent too large); on
x86 the count is masked to 6 bits (e.g. read_blkbits=0 → shift by 55),
producing a wildly wrong `set_capacity()` size instead of the intended
right-shift conversion from sub-512-byte blocks to 512-byte sectors.
Note the decoders *do* guard the analogous write-side shift
(`mmc.c:192`, `sd.c:142`: `if (write_blkbits >= 9)`) — the read side was
simply missed. `core.c:1501` is hit first when `erase_size != 0`
(the `else if (card->erase_size)` branch, core.c:1500); with erase_size==0
(possible when write_blkbits < 9 too) init proceeds to the equally broken
`block.c:2616`.

Trigger: a non-block-addressed (SD v1 / legacy MMC) card — real broken
firmware or a crafted card/emulator — whose CSD READ_BL_LEN field
(bits 83:80) is 0–8. No host misbehaviour needed; parsing happens before
any block device exists.

Fix sketch: validate in both decoders — reject `read_blkbits < 9`
(and arguably `> 11`, the spec range for byte-addressed cards) with
`-EINVAL`, mirroring the existing write_blkbits guard; or convert
capacity with a bidirectional, checked shift at all three sites.
Rejection is the smaller, safer change: the block layer only ever
transfers 512-byte sectors (`block.c:1425`).

Proof (QEMU): **medium-hard** — stock QEMU's SD model always emits
READ_BL_LEN=9, so reproduction needs a patched QEMU sd model (one field)
or a virtual-host harness returning a crafted CSD, under a UBSAN kernel:
expect "shift exponent 4294967287 is too large" at core.c:1501 and a bogus
`mmcblk` size. **3/5.** Duplicate gate: **UNVERIFIED** (see header).

## F2 — SDIO zero max block size propagates to divide-by-zero (2/5)

`drivers/mmc/core/sdio_cis.c:197` (re-read confirmed):
`func->max_blksize = buf[12] | (buf[13] << 8);` from the card's
CISTPL_FUNCE tuple, unchecked. `sdio_bus_probe` then calls
`sdio_set_block_size(func, 0)` (`sdio_bus.c:188`), and
`sdio_io.c:166-179` computes the default as
`min3(func->max_blksize, host->max_blk_size, 512u)` — with max_blksize==0
(or a host with max_blk_size==0) the result is **0**, FBR block-size
registers are written 0, `func->cur_blksize = 0` is stored, and probe
*succeeds*. Any later multi-block transfer divides by it:

- `sdio_io.c:257,264-265,272,279,281-282` (`sdio_align_size`): `sz % func->cur_blksize`, `/ func->cur_blksize` — reached when `cccr.multi_block` is set and size > byte-mode max.
- `sdio_io.c:329-332` (`sdio_io_rw_ext_helper`): `while (remainder >= func->cur_blksize)` with `blocks = remainder / func->cur_blksize`.

Result: kernel divide-by-zero (#DE → oops) in whichever SDIO function
driver first does a >512-byte `sdio_memcpy_*io`/`sdio_align_size` call
(WiFi/BT firmware loads do this in probe). A card reporting
max_blksize==0 is at minimum broken/nonconformant (the field is the
function's maximum supported block size); the core must not turn it
into a panic. `sdio_set_block_size` documents 0 as "use the default",
so a zero *result* is never a legitimate success.

Fix sketch: in `sdio_set_block_size`, after the default computation,
`if (!blksz) return -EINVAL;` before touching the card or storing
`cur_blksize` (this also covers host max_blk_size==0); optionally reject
max_blksize==0 in `cistpl_funce_func`. Defence-in-depth guards in
`sdio_align_size`/helper are optional once the setter is fixed.

Proof (QEMU): **hard** — QEMU has no stock SDIO card model to feed a
crafted FUNCE tuple; needs a custom SDIO emulator/virtual host with
CCCR multi-block bit set + FUNCE max-blk-size 0, then any in-tree SDIO
driver doing a large transfer. Impact is a panic only, hence **2/5.**
Duplicate gate: **UNVERIFIED** (see header).

## F3 — mmc block sysfs handlers ignore `mmc_blk_get()` NULL and NULL `queue.card` (3/5)

`mmc_blk_get()` (`block.c:193-204`, re-read) returns NULL by design when
`disk->private_data` is NULL or the kref has hit zero — every *other*
caller checks (`mmc_blk_open` :378, ioctls :819/:831,
`mmc_blk_alternative_gpt_sector` :858). The sysfs handlers do not:

- `power_ro_lock_show` :237-238: `md = mmc_blk_get(...); card = md->queue.card;` then `card->ext_csd…` at :241 — NULL md deref, or NULL card deref.
- `power_ro_lock_store` :268-269: `mq = &md->queue;` then allocates a request on `mq->queue`.
- `force_ro_show` :306-310: `md->read_only` on possibly-NULL md.
- `force_ro_store` :319,327,330: `md->read_only`, and the `out:` path calls `mmc_blk_put(md)` (:330) — `kref_put(&md->kref)` on NULL.
- `mmc_disk_attrs_is_visible` :346-351: `md->area_type` and `md->queue.card->ext_csd…` unchecked.

The `queue.card == NULL` variant is concrete even while the handler's
own kref keeps `md` alive: removal runs
`del_gendisk → mmc_cleanup_queue` (`queue.c:529` sets `mq->card = NULL`,
after `blk_mq_free_tag_set` at :520) `→ mmc_blk_put` (`block.c:2987-2989`).
A show/store that took the get-ref just before cleanup then reads
`md->queue.card == NULL` and dereferences it at :241/:351, or (store)
allocates a request on a queue whose tag set was just freed. After the
final put, `mmc_blk_kref_release` clears `disk->private_data`
(`block.c:221`) so a still-open sysfs fd read gets NULL from
`mmc_blk_get()` and crashes at :238/:310 instead of returning an error.

Trigger: open `force_ro`/`ro_lock_until_next_power_on` under
`/sys/block/mmcblk0/` (world-readable show side) and read/write it in a
loop while the card is pulled / host removed / driver unbound — unpriv
reader for the show side. This is the standard syzbot sysfs-vs-remove
pattern; the missing checks are an obvious inconsistency with the
guarded callers.

Fix sketch: NULL-check `md` in all five sites (return `-ENODEV`/`-EINVAL`,
or default mode in `is_visible`); NULL-check `md->queue.card` before
`:241`/`:351` and before dispatching the boot-WP request in store;
make `mmc_blk_put()` NULL-tolerant or guard the `out:` put in
`force_ro_store`.

Proof (QEMU): **feasible** — sdhci + SD image in guest, loop
`cat /sys/block/mmcblk0/force_ro` (or keep fd open and read repeatedly)
from one shell while ejecting the card via QEMU monitor / `device_del`
from another; expect NULL-deref oops in `force_ro_show` /
`power_ro_lock_show` instead of clean `-ENODEV`/EOF. Window is racy but
the open-fd variant is wide. **3/5.** Duplicate gate: **UNVERIFIED**.

## F4 — ACMD22 written-block count used unclamped as `bytes_xfered` (2/5)

In write-error recovery, `mmc_blk_mq_rw_recovery` asks the card how
many blocks the failed write actually programmed:
`block.c:1885-1888` (re-read): `brq->data.bytes_xfered = blocks << 9;`
where `blocks` is the raw card reply from `mmc_sd_num_wr_blocks`
(`block.c:954-1013`): `ntohl(*blocks)` (:1003), or for SDUC a be64
clamped only to `UINT_MAX` (:1001) — the code's own comment (:994-999)
notes a single write "could not be more than the block layer limits",
yet nothing enforces that bound. Two failures:

1. **Overflow**: `blocks << 9` on `unsigned int` wraps for
   blocks ≥ 2^23 (4 GiB frame): e.g. 0x00800000 → `bytes_xfered = 0`
   (recovery retries a fully-written request), 0x01000001 → 512
   (spurious 512-byte partial progress, requeue loop).
2. **Over-report**: a bogus/huge count (faulty firmware, crafted card)
   makes `bytes_xfered` exceed `blk_rq_bytes(req)`; `blk_update_request`
   then completes *all* bios with `BLK_STS_OK` (it takes
   `min(bio_size, nr_bytes)` per bio), so sectors that were in recovery
   precisely because the write failed are reported written — silent
   data corruption / lost writeback error.

Trigger: SD card write that errors mid-transfer (host CRC/timeout,
card removed-init race, `CONFIG_FAIL_MMC_REQUEST` for the error half)
where ACMD22 then returns a count > the request's sector count.
The error half is easy to inject; the lying-card half is not.

Fix sketch: clamp at the caller —
`blocks = min(blocks, blk_rq_sectors(req))` before the shift, or use
`check_mul_overflow`/`clamp` to `blk_rq_bytes(req)`; treat a count
above the request size as 0/-EIO rather than trusting it.

Proof (QEMU): **hard** — sdhci+QEMU SD gives honest ACMD22 counts;
needs a card emulator that fails a write then returns 0xFFFFFFFF,
or a virtual-host harness. Deterministic once emulated. **2/5.**
Duplicate gate: **UNVERIFIED** (see header).

## F5 — EXT_CSD sector/cache counts assembled via signed `<< 24` (2/5)

`drivers/mmc/core/mmc.c:418-422` (re-read):
`card->ext_csd.sectors = b0 | b1<<8 | b2<<16 | b3<<24;` and identically
`mmc.c:606-610` for `cache_size`. The bytes are `u8` promoted to
`int`; when the top byte ≥ 0x80, `byte << 24` exceeds INT_MAX — signed
shift overflow, i.e. C UB (UBSAN `signed-integer-overflow`/`shift`
splat), before the (in practice modulo-2^32-correct) assignment to the
`unsigned int` fields (card.h:67,76). SEC_CNT top byte ≥ 0x80 is not
exotic: it is any ≥1 TiB eMMC (2^31 sectors × 512 B), and a crafted
EXT_CSD hits it trivially. Everywhere else in this function the author
was careful to cast to `unsigned long long` first (enhanced area,
mmc.c:296-299) — these two sites were missed.

Fix sketch: cast the top byte (or the whole expression) to `u32`:
`(u32)ext_csd[EXT_CSD_SEC_CNT + 3] << 24 | …`.

Proof (QEMU): **medium** — needs an eMMC returning SEC_CNT with top
byte ≥ 0x80 (patched QEMU emmc model or virtual host) under UBSAN;
splat at mmc.c:422 during init, deterministic. Severity is UB-noise /
future-compiler risk only, hence **2/5.** Duplicate gate:
**UNVERIFIED** (see header).

---

## Checked and rejected (re-read, not finalists)

- **`mmc_part_add` array overflow on re-init** (`mmc.c:322-327`,
  `part[7]`): no — resume/hw-reset reuses `oldcard` and skips
  `mmc_read_ext_csd` entirely (`mmc.c:1737` `if (!oldcard)`), and a
  first init adds at most 2 boot + 4 GP + 1 RPMB = 7 entries.
- **SDIO CIS string allocation** (`sdio_cis.c:55`):
  `sizeof(char*) * nr_strings + size` is bounded by the 255-byte tuple
  (`tpl_link` is u8, :301); `cistpl_funce_common`/`_func` buf accesses
  are covered by the `min_size` table checks in `cis_tpl_parse`.
- **`mmc_sd_switch` group shift** (`sd_ops.c:371-373`): `group * 4`
  would overflow for group ≥ 8, but all in-tree callers pass 0–3 and
  the value is kernel-internal, not card-controlled.
- **EXT_CSD GP/enhanced partition size overflow** (`mmc.c:358-365,
  305-310`): products fit in u64 (GP) — worst case is a comically large
  partition on a lying card, rejected by the card on access; the
  `enhanced_area_size` u32 wrap (`mmc.c:308-310`) is sysfs-display-only
  (no other reader of the field).
- **`mmc_set_data_timeout` multiplication wrap** (`core.c:684-687`):
  `taac_ns * (mult << r2w_factor)` can wrap u32 for crafted
  taac/r2w values, but both fields are 3–7-bit bounded and the effect
  is a wrong (too short) timeout → spurious error/reset, no memory
  unsafety. Worth a saturating-multiply cleanup, not a standalone bug.
- **Block ioctl length validation** (`block.c:436-440,521-527`):
  `buf_bytes = blksz * blocks` is already u64 and capped by
  `MMC_IOC_MAX_BYTES`; remaining weirdness (blksz=0, blksz > host max)
  requires `CAP_SYS_RAWIO` (`block.c:802`), which already permits
  arbitrary raw MMC commands — no privilege boundary crossed.
- **RPMB ioctl bypassing `mmc_blk_check_blkdev`** (`block.c:2658-2661`):
  reaches `mmc_blk_ioctl_cmd` without the CAP_SYS_RAWIO/part check,
  but the chardev is root-only by default devtmpfs modes and
  `mmc_route_rpmb_frames` validates frame sizes/types (:2791-2818);
  `alloc_idata`/`free_idata` error paths (:2724-2753,2850-2868) are
  leak-free on re-read.
- **`mmc_test_probe` cmdq error path** (`mmc_test.c:3225-3235`):
  failing `mmc_cmdq_disable` after dbgfs registration leaks the
  `mmc_test_dbgfs_file` list entries (remove is never called for a
  failed probe; `reenable_cmdq` is also never set anywhere) — real but
  test-module-only trivia, not mergeable material.
- **debugfs `mmc_ios_show` vdd indexing** (`debugfs.c:66,68-71`):
  `(1 << ios->vdd)` is guarded for the array access (`vdd <
  ARRAY_SIZE-1`) and vdd is set from host OCR masks (≤ 23) in-core;
  a hostile *host driver* value is out of the card threat model.
