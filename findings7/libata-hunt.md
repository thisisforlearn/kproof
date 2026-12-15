# kproof wave-7 — libata core bug hunt

Date: 2026-12-15 · Hunter scope (exclusive): `drivers/ata/libata-core.c`,
`libata-scsi.c`, `libata-eh.c`, `libata-trace.c` only (no controller drivers).
Kernel tree read-only at `D:\bugs-in-linux\linux`, HEAD `36727e33d` as observed.
No kernel files modified, no build/run/commit performed. All line numbers below
were re-read and confirmed in-tree on 2026-12-15.

## Duplicate gate (HARD GATE) — how it was run

- **lore (`linux-ide` list): SEARCHED via real browser.** Plain `websearch`
  failed (HTTP 402) and `webfetch` to lore/PatchWork hit the Anubis bot wall,
  so the searches were repeated in the user's browser (tab opened, searched,
  closed). Queries used function names, command names and neighbouring terms
  for every candidate (exact strings recorded per finding). Results are
  quoted per finding.
- **PatchWork: UNVERIFIED.** `patchwork.kernel.org` has no `linux-ide`
  project (`/project/linux-ide/list/` → 404; project list DOM contained no
  ATA/IDE/libata entry). PatchWork duplicate status is therefore
  **UNVERIFIED** for all findings; lore (the primary linux-ide list) was
  searched instead.
- **syzbot: SEARCHED.** Browser DOM text of the syzbot upstream **open**
  list (~1418 titles) and **fixed** list (~7874 titles) on 2026-12-15 was
  searched for `libata`, `ata_scsi`, `cpr_log`, `phys_element`,
  `report_zones`, `ata_eh`, `sector_size`, `sg_miter`, `cdl`,
  `concurrent positioning`, `physical element`, `unload_heads`,
  `security_protocol`. Old unrelated libata entries exist in the fixed list
  (deferred-qc, ATAPI length validation, `ata_msense_control_spgt2`); no
  entry matches any kept finding below.

### Dropped as duplicate (not a finding)

- **ATA PASS-THROUGH(32) sense generation** — `ata_scsi_qc_complete()`
  (`libata-scsi.c:1892,1905`) only treats ATA_12/ATA_16 as passthrough, so
  ATA_32 (variable-length CDB, `libata-scsi.c:5084-5099`) never gets
  `ata_scsi_set_passthru_sense_fields()` / CK_COND handling. Real, but
  already patched upstream: lore shows
  `[PATCH RESEND v4 3/4] ata: libata-scsi: generate SAT sense data for ATA
  PASS-THROUGH(32)` (shao.mingyin, 2026-11-13) plus v1–v3 threads.
  **Dropped per HARD GATE.**

## Summary

| # | Title | File:line (primary) | Score /5 | QEMU stock-ATA proof |
|---|-------|---------------------|----------|----------------------|
| 1 | sg_miter descriptor swizzle reads/writes past segment end (GET PHYSICAL ELEMENT STATUS + REPORT ZONES) | libata-scsi.c:4855-4924, 4171-4231 | 3 | Report-zones variant: possible via SG_IO on stock ahci/ide-hd (see below); phys-element variant: no (needs DEPOP device) |
| 2 | CPR log allocation size is device-controlled and uncapped (up to ~33 MiB kzalloc + read) | libata-core.c:2903-2919 | 2 | No (no CPR log in QEMU IDE) |
| 3 | `cpr_log` leaked on device disable/unload (never freed, pointer left stale) | libata-core.c:6435-6441 | 3 | No (needs CPR device); kmemleak oracle if one existed |
| 4 | IDENTIFY logical sector size stored unvalidated (0 / non-power-of-two) | libata-scsi.c:1159,1188 | 2 | No (QEMU IDENTIFY sector-size words are sane) |
| 5 | CDL success-sense EH only examines device 0 of the link; slave-device success sense silently dropped | libata-eh.c:2041-2048 | 2 | No (needs CDL PATA slave) |
| 6 | SECURITY PROTOCOL IN/OUT and GET PHYSICAL ELEMENT STATUS xlat: no CDB-length check, ATA sector count not validated against the mapped buffer | libata-scsi.c:4796-4849, 4926-4970 | 2 | No (needs TRUSTED / DEPOP device flags) |

Score = mergeability × evidence clarity × QEMU proof feasibility, /5.
Duplicate status per finding: lore = no matching fix found; syzbot = no
matching entry; PatchWork = UNVERIFIED (no linux-ide project, see above).

---

## 1. sg_miter swizzle accesses past the end of a scatterlist segment

**Where (re-confirmed):**
- `ata_scsi_get_phys_element_status_complete()` — `libata-scsi.c:4855-4924`
  (header at 4874-4889, descriptor loop at 4892-4919).
- Sibling with the identical pattern:
  `ata_scsi_report_zones_complete()` — `libata-scsi.c:4171-4231`
  (header 4191-4202, descriptor loop 4204-4226; note the
  `WARN_ON(offset + 64 > miter.length)` at **4223**, i.e. *after* the
  out-of-bounds accesses at 4215-4222).

**Bug.** Both completions iterate `sg_miter_next()` and, per segment, reset
`offset = 0` (`4867` / `4183`), then:

- phys-element: if `bytes == 0` it reads/writes a 32-byte header assumption
  (`hdr[0..15]`, 4876-4886) and sets `offset += 32` (4888) with no check
  that `miter.length >= 32`; the descriptor loop `while (offset <
  miter.length)` (4893) reads/writes `desc[4]`, `desc[14]`,
  `desc[16..23]` and, in the non-all-access branch, `desc[24..31]`
  (4899-4914) with no check that `offset + 32 <= miter.length`.
- report-zones: same shape with 64-byte header/descriptors
  (`hdr[0..23]` at 4193-4200, `offset += 64` at 4201; `rec[8..31]` at
  4215-4222), and the lone guard is a `WARN_ON` after the accesses (4223).

Nothing guarantees an `sg_miter` segment is a multiple of 32/64 bytes or
that descriptors do not straddle segment boundaries: the segment list is
`scsi_sglist(scmd)` (4863 / 4179), i.e. the request's bio vectors. A
privileged SG_IO issuer can supply many small iovecs, producing segments
of e.g. 500 bytes inside a 1024-byte total (total length checks exist —
report-zones requires a 512-multiple at 4265 — but segment boundaries are
arbitrary), or a final segment whose tail is < 32 bytes. On the next
segment the code also restarts `offset` at 0, so a descriptor split across
segments is swizzled at wrong offsets in the second segment. When a short
segment ends at a page boundary, the `get/put_unaligned_*` accesses at
`desc[16..31]` / `rec[24..31]` read and **write past the mapped page**
(the victim is whatever page follows in the linear map). The newer DSM
TRIM writer in the same file shows the intended pattern — it clamps to
`min(miter.length, size - offset)` (`libata-scsi.c:3702-3706`) — these two
completions predate/copied a pattern without that clamp.

Trigger chain is realistic: errors do not save you. Both functions are
installed as `qc->complete_fn` (4967, 4302); on device error the QC goes
through EH (`ata_eh_qc_complete`, `libata-eh.c:1224-1230` →
`__ata_qc_complete`, `libata-core.c:5099-5100` calls `complete_fn`), and
neither completion checks `qc->err_mask` before swizzling.

**Fix sketch.** Do not swizzle per-segment. Either (a) copy the payload
out with `sg_copy_to_buffer()` into a bounded kernel bounce buffer,
swizzle the contiguous buffer, copy back — mirroring
`ata_format_dsm_trim_descr()` at 3694-3725; or (b) carry a running offset
across segments and only swizzle descriptors fully contained in the
current segment (require `offset + 32/64 <= miter.length` before touching
`desc`/`rec`, and require the header to fit in the first segment).
Option (a) is smaller and reviewable.

**QEMU feasibility.** REPORT ZONES variant: `ata_scsi_zbc_in_xlat()`
(4233-4314) does not require a zoned device — it requires a 512-multiple
transfer length equal to `scsi_bufflen()` (4250-4268) and otherwise issues
ZAC MGMT IN / FPDMA_RECV to whatever ATA device is attached. On stock
QEMU ahci + ide-hd the command will abort, go through EH, and still run
the swizzle (see above), so a fragmented-iovec SG_IO with canary bytes
after a short segment is a plausible stock-QEMU reproducer (canary
corruption / KASAN page-boundary report needs the segment placed at a
page end). The phys-element variant needs `ATA_DFLAG_DEPOP`, which QEMU
IDE does not advertise — not provable on stock QEMU.

**Duplicates.** Lore searches for both function names + `sg_miter`:
no results / only the original feature patches (GET PHYSICAL ELEMENT
STATUS series, Hannes Reinecke, 2026-07-13; its review reply). Syzbot
open+fixed lists: no `phys_element` / `report_zones` / `sg_miter` hits.
PatchWork: UNVERIFIED.

**Score: 3/5.** Clear-cut code defect with in-tree precedent for the fix;
proof needs crafted SG_IO segment geometry, and only the report-zones
variant is QEMU-reachable.

## 2. CPR log: allocation and read length taken verbatim from the device GPL directory

**Where (re-confirmed):** `ata_dev_config_cpr()`, `libata-core.c:2892-2962`;
size source at 2903-2914, read at 2918-2919.

**Bug.** `buf_len = ata_log_supported(dev, ATA_LOG_CONCURRENT_POSITIONING_RANGES)`
(2903) returns the device-reported log size in sectors
(`get_unaligned_le16(&dev->gp_log_dir[log * 2])`, `libata-core.c:2234`) —
an untrusted u16 from the device's log directory, up to 65535. The code
then does `buf_len <<= 9` (2913) and `kzalloc(buf_len, GFP_KERNEL)` (2914)
**before** any validation, and reads that many sectors back
(`ata_read_log_page(..., buf, buf_len >> 9)`, 2918-2919). Only afterwards
is the descriptor count checked (2933-2943 — that check, against
`ATA_DEV_MAX_CPR` = 62 and against the buffer size, is present and correct;
the VPD B9 rbuf overflow it prevents is *not* claimed here).

The maximum useful payload is tiny and fixed: 64-byte header +
`ATA_DEV_MAX_CPR` (62) × 32-byte descriptors = 2048 bytes = 4 sectors
(`libata.h:159` defines the cap from the 2048-byte rbuf). A faulty or
malicious device reporting e.g. 0xffff sectors forces a ~33 MiB
`kzalloc` plus a 33 MiB DMA/PIO log read in EH/probe context
(`ata_dev_configure()` path) on every attach/revalidate, before the
count check that would reject the result anyway. This is a
device-controlled allocation/read-length flaw in IDENTIFY-log parsing.

**Fix sketch.** Clamp before allocating: read at most
`DIV_ROUND_UP(64 + ATA_DEV_MAX_CPR * 32, ATA_SECT_SIZE)` sectors
(4), i.e. `buf_len = min(buf_len, needed) << 9`, keeping the existing
nr_cpr validations (they then operate on the clamped buffer; a device
reporting a huge log with ≤62 descriptors in the first 4 sectors still
works, a device reporting >62 is rejected as today).

**QEMU feasibility.** None on stock QEMU (no log 0x47 CPR, ATA version
< 11 short-circuits at 2900). Needs a fake/custom ATA device.

**Duplicates.** Lore: the in-tree nr_cpr hardening is
`[PATCH v3] ata: libata-core: Reject an invalid concurrent positioning
ranges count` (seen in results); no patch found capping the allocation/
read length. Syzbot: no `cpr_log` / `concurrent positioning` hits.
PatchWork: UNVERIFIED.

**Score: 2/5.** Real but bounded transient allocation (≤33 MiB) by a
lying device during probe; fix is two lines.

## 3. `dev->cpr_log` is leaked on every device disable/unload

**Where (re-confirmed):** allocation at `libata-core.c:2945`
(`kzalloc_flex(*cpr_log, cpr, nr_cpr)`), freed only by the swap in
`ata_dev_config_cpr()` at 2958-2960; cleanup entry point
`ata_dev_free_resources()` at `libata-core.c:6435-6441` frees zpodd and
CDL resources only; called from `ata_eh_dev_disable()`,
`libata-eh.c:505-518` (line 517).

**Bug.** `ata_dev_config_cpr()` replaces `dev->cpr_log` via
`swap(dev->cpr_log, cpr_log); kfree(cpr_log);` (2959-2960), so the old
allocation is freed **only when the device is reconfigured again**. The
device-disable path (`ata_eh_dev_disable` → `ata_dev_free_resources`)
frees the CDL allocation (`ata_dev_cleanup_cdl_resources`,
`libata-core.c:2575-2579`, which also NULLs the pointer) but never frees
or NULLs `cpr_log`. If the device is detached/unloaded for good
(EH unload, port detach), the flex allocation (up to ~1.5 KiB) leaks;
`ata_port_free()` (`libata-core.c:5828-5838`) does not recover it either.
While disabled, `dev->cpr_log` also remains a stale non-NULL pointer
(not exploitable today — INQUIRY B9 is gated by the enabled-device check
in `ata_scsi_queuecmd` — but it is exactly the asymmetry with `dev->cdl`
that the CDL cleanup code was written to avoid).

**Fix sketch.** In `ata_dev_free_resources()` add
`kfree(dev->cpr_log); dev->cpr_log = NULL;` (or a small
`ata_dev_cleanup_cpr_resources()` mirroring the CDL helper at
2575-2579). One hunk in `libata-core.c`, no behaviour change otherwise.

**QEMU feasibility.** Not on stock QEMU (needs a CPR-reporting device to
allocate in the first place); with such a device, kmemleak at unload is a
clean oracle.

**Duplicates.** Lore `cpr_log kfree` / `ata_dev_free_resources cpr`: only
the 2024 CDL resource-management series matches (pre-dates CPR); no fix.
Syzbot fixed list has `memory leak` entries for other drivers, none for
`cpr_log`/libata CPR. PatchWork: UNVERIFIED.

**Score: 3/5.** Trivial, obviously-correct lifetime fix; small leak,
proof needs CPR hardware/emulation.

## 4. IDENTIFY logical sector size is stored unvalidated (0 and non-powers of two reach `sdev->sector_size`)

**Where (re-confirmed):** `ata_scsi_dev_config()`, `libata-scsi.c:1159`
assignment, `:1188` (`lim->dma_alignment = sdev->sector_size - 1`), and
the same helper feeds READ CAPACITY (`libata-scsi.c:3012` →
3027-3030/3056-3059).

**Bug.** For non-ATAPI devices the code trusts
`ata_id_logical_sector_size(dev->id)` outright (ATAPI is forced to 512 at
1144). The helper returns 512 unless IDENTIFY word 106 matches the
`0x5000` pattern, in which case it returns
`(words 117-118) * 2` — a purely device-controlled u32. Lying/faulty
devices can therefore yield:

- **0** (words 117-118 == 0 with the pattern set) → stored in
  `sdev->sector_size`; `dma_alignment` becomes `UINT_MAX` (1188), and
  the value is later used as a **divisor** at `ata_check_nblocks()`
  (`libata-scsi.c:1591`, passthrough READ/WRITE path) and as a multiplier
  for `qc->nbytes` (1697). (Whether an SG_IO reaches 1591 depends on the
  sdev surviving sd probing — contingent; the invalid queue limits are
  immediate. Block-layer validation in-tree rejects `dma_alignment >
  PAGE_SIZE` and non-power-of-two logical block sizes with WARNs, so
  today's symptom is a WARN splat + unusable device rather than a clean
  fallback.)
- **Non-power-of-two or < 512** (e.g. words = 500 → 1000 bytes) →
  `dma_alignment = size - 1` is no longer a mask, and every
  `ilog2(sector_size)`-shift consumer in sd computes garbage geometry
  instead of libata rejecting the IDENTIFY data at the source.

ATA logical sector sizes are by definition powers of two ≥ 512 bytes;
anything else is malformed IDENTIFY data, same class as the CHS values
libata already distrusts elsewhere.

**Fix sketch.** In `ata_scsi_dev_config()` (1158-1159): validate the
helper result — if `!sector_size || sector_size < ATA_SECT_SIZE ||
!is_power_of_2(sector_size)`, `ata_dev_warn()` and fall back to
`ATA_SECT_SIZE` (mirroring the ATAPI branch at 1144). Leave the existing
`> PAGE_SIZE` warning (1183-1186) in place for large-but-valid sizes.

**QEMU feasibility.** None on stock QEMU (its IDENTIFY sector-size words
are sane and only powers of two via `logical-block-size=`). Needs a
device/firmware lying in words 106/117-118, or a patched QEMU ide-hd.

**Duplicates.** Lore `ata_id_logical_sector_size` / `ata_scsi_dev_config
sector_size validation`: DSM-TRIM and manage-start-stop patches touch
the area; no validation fix found. Syzbot: no `sector_size` hits.
PatchWork: UNVERIFIED.

**Score: 2/5.** Correct hardening at the right layer, but impact is
mostly probe failure with WARNs; div-by-zero reachability is contingent
on sd probing behaviour.

## 5. CDL success-sense EH fetch only checks device 0 of a link — slave-device sense is silently dropped

**Where (re-confirmed):** `ata_eh_get_success_sense()`,
`libata-eh.c:2039-2104` (dev selection 2041-2048, safeguard `out:` block
2073-2103); caller `ata_eh_link_autopsy()` at `libata-eh.c:2334`; the
action is set per-device in `ata_qc_complete()`,
`libata-core.c:5200-5216` (`ehi->dev_action[dev->devno] |=
ATA_EH_GET_SUCCESS_SENSE`); completion in `ata_eh_finish()`,
`libata-eh.c:4095-4097`.

**Bug.** `struct ata_device *dev = link->device;` (2042) decays to
`&link->device[0]`, and the gate at 2047 checks only
`dev_action[dev->devno]` — device 0. On a master/slave (PATA) link, a
CDL command completing on the **slave** (devno 1) with `ATA_SENSE` set
sets `dev_action[1]`, but this function returns immediately at 2048 —
bypassing both the sense fetch **and** the `out:` safeguard (2073-2103)
whose whole purpose (comment at 2076-2081) is to avoid reporting such a
command as success. `ata_eh_finish()` then completes the QC via the
`ATA_QCFLAG_EH_SUCCESS_CMD` branch (4095-4097) with no sense fetched and
no bogus `ABORTED_COMMAND` sense: a duration-limit-aborted (policy 0xD)
or otherwise sense-carrying "successful" slave command is reported
GOOD to the upper layers — the silent-data-corruption outcome the
safeguard exists to prevent. Secondary: even on the `out:` path,
`ata_scsi_set_sense(dev, ...)` at 2099 uses device 0's flags
(`ATA_DFLAG_D_SENSE`) for every QC on the link, including slave QCs.

For SATA/PMP links (one device per link, devno 0) the bug is inert,
which is presumably why it survived review; CDL on a PATA slave is
exotic, but the code is simply wrong for `ATA_MAX_DEVICES > 1` links.

**Fix sketch.** Iterate the link's devices: proceed if *any*
`dev_action[d] & ATA_EH_GET_SUCCESS_SENSE`; clear the action for all
devices (`ata_eh_done(link, NULL, ...)` clears every per-dev action,
`libata-eh.c:447-450`); and in the `out:` loop pass `qc->dev` (not the
link's device 0) to `ata_scsi_set_sense()`.

**QEMU feasibility.** None on stock QEMU (no CDL support in its IDE
emulation; the `ata_dev_config_cdl()` gates at `libata-core.c:2611-2651`
require ATA ≥ 11, CDL logs and NCQ autosense).

**Duplicates.** Lore `"ata_eh_get_success_sense"`: CDL/sense-code series
only, no slave/devno fix. `"CDL" "success sense" libata-eh`: no results.
Syzbot: no `cdl` / `ata_eh` hits in open or fixed lists. PatchWork:
UNVERIFIED.

**Score: 2/5.** Logic error is unambiguous from the code, but the
trigger (CDL-capable PATA slave) is vanishingly rare.

## 6. SECURITY PROTOCOL and GET PHYSICAL ELEMENT STATUS xlat: short CDBs accepted; ATA sector count never checked against the mapped buffer

**Where (re-confirmed):**
- `ata_scsi_security_inout_xlat()` — `libata-scsi.c:4796-4849`
  (CDB reads at 4801-4804, sector computation 4815-4828, TF setup
  4839-4845, `ata_qc_set_pc_nbytes()` at 4847).
- `ata_scsi_get_phys_element_status_xlat()` — `libata-scsi.c:4926-4970`
  (CDB reads at 4942, 4950, 4954; TF sector count 4951-4952;
  `ata_qc_set_pc_nbytes()` at 4964).
- Queue entry only bounds CDB length above:
  `__ata_scsi_queuecmd()` `libata-scsi.c:5280-5281`.
- Contrast with the sibling that does it right:
  `ata_scsi_zbc_in_xlat()` checks `cmd_len < 16` (4243-4248) and
  `n_block == scsi_bufflen()` + 512-multiple (4250-4268); likewise
  `ata_scsi_rw_xlat` (1641-1678) and `ata_scsi_verify_xlat` (1483-1494)
  check `cmd_len`, and the RW path cross-checks the transfer length
  against the request (`ata_check_nblocks`, used at 1648-1678).

**Bug.** Two related validation gaps in the two newest xlat functions:

1. **No minimum CDB-length check.** A SECURITY PROTOCOL IN/OUT CDB is
   12 bytes and SERVICE_ACTION_IN_16 is 16 bytes, but neither xlat
   verifies `scmd->cmd_len` before reading `cdb[4]`, `cdb[6..9]`
   (security, 4803-4804) or `cdb[6..14]` (phys-element, 4942-4954). The
   queuecmd gate at 5280 only rejects `cmd_len > dev->cdb_len` (32), so
   a short SG_IO CDB (e.g. 2 bytes) has its length/feature fields read
   from bytes beyond the supplied CDB within the fixed
   `MAX_COMMAND_SIZE` array (zero/residual, not an allocation overrun —
   stated precisely to avoid overclaiming). Every neighbouring xlat
   rejects short CDBs with `INVALID_FIELD_IN_CDB`; these two silently
   act on non-supplied bytes.
2. **ATA sector count vs. mapped length mismatch.** Both xlats derive
   the device transfer length from the CDB allocation-length field
   (security: 4815-4828 → `tf->nsect/lbal` at 4840-4841; phys-element:
   4942 `alloc/512` truncated → `tf->nsect/hob_nsect` at 4951-4952),
   while `ata_qc_set_pc_nbytes()` (791-797) sets `qc->nbytes` from the
   *actual* request buffer (`scsi_bufflen + extra_len`), and
   `ata_qc_issue()` maps DMA from `qc->sg/qc->n_elem`, i.e. the buffer
   (`libata-core.c:5324-5330`). Nothing checks the two agree. An SG_IO
   issuer can therefore ask the device for e.g. 1 MiB of DMA into a
   512-byte mapping (or vice versa). On mainstream HBAs the PRDT bounds
   the DMA and the result is a device/HBA error fed to EH — not a proven
   memory overwrite — but the kernel is issuing an ATA command whose
   length contradicts its own DMA mapping, which is precisely what
   `ata_scsi_zbc_in_xlat` (4250-4254) refuses to do, and PIO-DMA/bridge
   controllers are far less predictable than AHCI here. The
   phys-element truncating division at 4942 additionally accepts
   non-512-multiple allocation lengths without rounding the TF count
   up, guaranteeing a mismatch for such requests.

Note finding 1's completion handlers assume the transfer length and
buffer length agree; fixing this finding's length check is a prerequisite
for trusting that assumption.

**Fix sketch.** Mirror `ata_scsi_zbc_in_xlat`: reject
`scmd->cmd_len < 12` (security) / `< 16` (phys-element) with
`ata_scsi_set_invalid_field()`; compute the expected byte count from
the CDB (`len << 9` with INC_512, else the raw allocation length for
security; the raw allocation length for phys-element) and reject with
`PARAMETER_LIST_LENGTH_ERROR` unless it matches `scsi_bufflen(scmd)`
(require 512-multiple for phys-element, as at 4265).

**QEMU feasibility.** None on stock QEMU: security xlat is gated on
`ATA_DFLAG_TRUSTED` (5170-5174, needs the trusted-computing log) and
phys-element on `ATA_DFLAG_DEPOP` (4936); stock QEMU IDE sets neither.

**Duplicates.** Lore exact-phrase searches for both xlat names and for
`SECURITY_PROTOCOL_OUT ... payload length` / `GET PHYSICAL ELEMENT
STATUS ... allocation length`: no results. Syzbot: no related hits.
PatchWork: UNVERIFIED.

**Score: 2/5.** Real inconsistency with sibling xlats and a cheap fix,
but the short-CDB read stays inside the fixed CDB array and the
length-mismatch impact on common HBAs is an EH-inducing device error
rather than proven corruption.

---

## Examined and not kept

- **ATA32 passthrough sense** — real, but duplicate (see gate section).
  Dropped.
- **CHS divide-by-zero** (`libata-core.c:847-850`, `libata-scsi.c:1547-1550`):
  not reachable — `ata_dev_config_chs()` (`libata-core.c:2817-2831`) is
  only used when `!ata_id_has_lba`, and in that branch
  `ata_id_n_sectors()` returns the product of the same three CHS words,
  so `n_sectors > 0` (required to pass the range checks) implies
  `heads`/`sectors` are non-zero; `ata_id_current_chs_valid()`
  (`ata.h:958-968`) additionally rejects zero heads/sectors. No bug.
- **`ata_id_string` / `ata_id_c_string` overflow** (`libata-core.c:1129-1177`):
  all in-tree callers pass constant offsets/lengths fitting the 512-byte
  IDENTIFY page; the `len == 0` underflow in `ata_id_c_string` is not
  reachable from any caller. No bug.
- **`ata_identify_page_supported()` loop** (`libata-core.c:2266-2269`):
  `sector_buf[8]` is a u8, max index read is 9+255=263 < 512. Bounded;
  a lying device can only cause false-positive page matches within the
  buffer. No memory bug.
- **CPR count → VPD B9 overflow**: already validated in-tree
  (`libata-core.c:2933-2943`, `ATA_DEV_MAX_CPR`); not claimed. Only the
  allocation-size issue (finding 2) remains.
- **Sysfs `unload_heads`** (`libata-scsi.c:90-191`): show/store both take
  `ap->lock`, park pulling in EH also takes `ap->lock`
  (`libata-eh.c:3264-3275`) — no race found. One semantic wart, not kept:
  inputs above `ATA_TMOUT_MAX_PARK` are clamped and the park is still
  scheduled, but `rc` retains `-EOVERFLOW` so `write()` reports failure
  for an action that was applied (145-148, 187). Minor API wart, score
  would be 1/5; left for the record.
- **READ/WRITE LONG `sect_size`** (`libata-scsi.c:3531`): user-controlled
  `scsi_bufflen` becomes `qc->sect_size`, including 0, but the only
  division by `sect_size` is on the multi-command path
  (`libata-sff.c:668`), which READ/WRITE LONG cannot take (3605-3608);
  zero-length PIO transfer just times out into EH. No kept bug.
- **`libata-trace.c`** read in full: pure flag-to-string formatting, no
  array indexing or lifetime issues.

## Method note

Read-only audit of the four scoped files (6094 + 5093 + 3728 + 235 lines),
following IDENTIFY-log consumers (CPR/CDL/depop/zoned/trusted), every
`sg_miter` user, every SCSI→ATA xlat function's CDB-length and
transfer-length handling, EH success-sense and deferred-QC lifetime, and
the one libata sysfs attribute. No tests were built or run, per
instructions; QEMU feasibility above is assessed from the emulated
command set, not executed.
