# kproof media-core hunt — findings5/media-hunt.md

- Date: 2026-12-14. Kernel tree: `D:\bugs-in-linux\linux`, VERSION=7 PATCHLEVEL=4 EXTRAVERSION=-rc6.
- Exclusive scope audited (read-only): `drivers/media/v4l2-core/`, `drivers/media/dvb-core/`,
  `drivers/media/common/` (incl. `videobuf2/`). No kernel files modified, nothing built/run.
- Method: manual audit of ioctl/array-size, control-validation, refcount/unregister and
  locking paths; every line number below re-read and confirmed in-tree after drafting.

## HARD GATE — duplicate search (lore / Patchwork / syzbot): UNVERIFIED for all finalists

All of the following were attempted on 2026-12-14 and were unreachable/blocked, so no
finalist can be claimed duplicate-free. Re-run before any submission:

| Attempt | Result |
|---|---|
| `websearch`: `site:lore.kernel.org dvb_demux_release dvb_device_put leak dmxdev`; `site:patchwork.kernel.org dvb_device_put demux dvr release leak`; `syzbot dvb_device leak demux dvr open close kmemleak`; `"vb2_create_bufs" VBI samples_per_line overflow patch` | HTTP 402 for every query |
| `webfetch https://lore.kernel.org/all/?q=dvb_demux_release+dvb_device_put` | Anubis bot wall ("Making sure you're not a bot!") |
| `webfetch https://patchwork.kernel.org/api/1.3/?q=vb2_create_bufs+overflow+VBI` | Anubis bot wall |
| `webfetch https://git.kernel.org/.../log/drivers/media/dvb-core/dmxdev.c` | Anubis bot wall |
| DuckDuckGo html searches (dvb / vb2 / AV1 tile queries) | CAPTCHA challenge |
| Bing `site:lore.kernel.org …` searches (dvb_device_put, validate_av1_tile_info, vb2_create_bufs, dvb_minors) | returned only irrelevant results (dictionary sites, YouTube help, …) — search index unusable for this |
| `https://syzkaller.appspot.com/upstream/fixed` | reachable but response >5 MiB, truncated before any searchable content |

Verdict per finalist: **UNVERIFIED** (not "no duplicate found").

---

## Finalist 1 — DVB demux/dvr: `dvb_device` kref leaked on every open/close — 4/5

- **Where:** `drivers/media/dvb-core/dvbdev.c:106` (`file->private_data = dvb_device_get(dvbdev)`
  in `dvb_device_open`, put only on the error path at :112-113);
  `drivers/media/dvb-core/dmxdev.c:203-243` (`dvb_dvr_release`) and
  `drivers/media/dvb-core/dmxdev.c:1250-1267` (`dvb_demux_release`) — neither calls
  `dvb_device_put()`. Contrast `dvb_generic_release()` at `dvbdev.c:155-172` (`dvb_device_put`
  at :169), used by the frontend (`dvb_frontend.c:2937`), CA (`dvb_ca_en50221.c:1786`) and
  net (`dvb_net.c:1598`) releases.
- **Trigger (no ioctl needed):** `open("/dev/dvb/adapter0/demux0")` / `.../dvr0` then `close()`,
  repeated. `dvb_demux_open` (`dmxdev.c:813`) even overwrites `file->private_data` with the
  filter, discarding the only pointer to the taken reference (recoverable via
  `dmxdev->dvbdev`, already used at :1259-1262).
- **Impact:** +1 leaked kref per open. Registration holds 2 refs (`kref_init` dvbdev.c:516 +
  `dvb_minors[]` get :548); `dvb_remove_device`+`dvb_unregister_device` drop both (:601,:635),
  so after N open/close cycles and adapter removal the `struct dvb_device` (incl. embedded
  media entity) is never freed — unbounded, unprivileged kernel-memory leak (kmemleak:
  `dvb_register_device`), also pinning the `dvbdevfops` module reference accounting.
- **Fix sketch:** `dvb_device_put(dmxdev->dvbdev)` at end of `dvb_demux_release` (after the
  `users--`/wake_up block) and `dvb_device_put(dvbdev)` at end of `dvb_dvr_release`. Safe order:
  `dvb_dmxdev_release` waits for `users==1` before unregistering (dmxdev.c:1464-1474), so the
  registration refs are still held at release time; error paths in `dvb_device_open` already put.
- **Testability:** good. `drivers/media/test-drivers/vidtv` registers a full DVB adapter
  (`vidtv_bridge.c:320,349` `dvb_dmxdev_init`). Open/close demux0/dvr0 in a loop, unload vidtv,
  scan kmemleak (leaks scale with cycle count). No real hardware needed.
- **Duplicate gate:** UNVERIFIED (see table).

## Finalist 2 — videobuf2 `VIDIOC_CREATE_BUFS`: VBI plane-size integer overflow — 3/5

- **Where:** `drivers/media/common/videobuf2/videobuf2-v4l2.c:762-765`:
  `requested_sizes[0] = f->fmt.vbi.samples_per_line * (f->fmt.vbi.count[0] + f->fmt.vbi.count[1]);`
  All operands are `__u32` userspace fields; both the addition and the multiplication are
  computed in 32-bit `unsigned int` and wrap silently. Only a wrapped-to-zero result is
  rejected (:782-784).
- **Trigger:** `VIDIOC_CREATE_BUFS` with `format.type=V4L2_BUF_TYPE_VBI_CAPTURE` (or _OUTPUT),
  e.g. `samples_per_line=0x00010001`, `count[0]=0x0000FFFF`, `count[1]=1` → true size
  ≈ 4.3 GiB+64 KiB, wrapped plane size 64 KiB (choose wrapped value > driver's minimum so
  `queue_setup` size checks, e.g. vivid's `:137`, pass).
- **Impact:** core hands drivers a plane size inconsistent with the format they are told to
  stream. Drivers that trust `sizes[]`/`vb2_plane_size()` while programming DMA from the VBI
  format fields can DMA past the allocation. At minimum it is an inconsistent-size allocation
  primitive reachable from unprivileged ioctl. Driver-dependent exploitability is why this is
  3/5, not higher.
- **Fix sketch:** `check_add_overflow(count[0], count[1], …)` + `check_mul_overflow(…, &size)`,
  return `-EINVAL` on overflow (same pattern as other vb2 size computations).
- **Testability:** medium. vivid VBI nodes reject undersized planes but accept wrapped-large
  sizes; a small ioctl reproducer against vivid-`vbi` demonstrating acceptance of a
  >2^32-true-size format (pre-fix) vs `-EINVAL` (post-fix) is deterministic. No KUnit harness
  exists for `vb2_create_bufs` today.
- **Duplicate gate:** UNVERIFIED.

## Finalist 3 — AV1 ctrl validation: `tile_cols/tile_rows==0` and out-of-range `context_update_tile_id` accepted — 3/5

- **Where:** `drivers/media/v4l2-core/v4l2-ctrls-core.c:803-818` (`validate_av1_tile_info`):
  rejects only `>64` cols/rows and product `>512`. `tile_cols==0`/`tile_rows==0` pass, and
  `context_update_tile_id` (u8, `include/uapi/linux/v4l2-controls.h:3299`) is never checked
  against `tile_cols*tile_rows`.
- **Trigger:** `VIDIOC_TRY_EXT_CTRLS`/`S_EXT_CTRLS` with `V4L2_CID_STATELESS_AV1_FRAME` whose
  `tile_info.tile_cols=0` (div-zero hazard for consumers) or
  `context_update_tile_id >= tile_cols*tile_rows`.
- **Impact:** in-tree consumers already had to defensively guard this exact gap: rockchip
  Verisilicon AV1 wraps its `% tile_cols` / `/ tile_cols` in `if (tile_info->tile_cols)`
  (`drivers/media/platform/verisilicon/rockchip_vpu981_hw_av1_dec.c:657-664`, comment at
  :650-656) and programs the transposed context-update id to hardware; Mediatek stores and
  compares the id unchecked (`vdec_av1_req_lat_if.c:1298,1700`). A zero tile count is
  spec-invalid (AV1 tile_info: TileCols/TileRows are ≥1) — core validation is the right place,
  mirroring the caps added in the same function.
- **Fix sketch:** reject `!tile_cols || !tile_rows`, and
  `context_update_tile_id >= (u32)tile_cols * tile_rows` → `-EINVAL`.
- **Testability:** good. visl implements `V4L2_CID_STATELESS_AV1_FRAME`
  (`drivers/media/test-drivers/visl/visl-core.c:233`); a TRY_EXT_CTRLS reproducer is accepted
  pre-fix / `-EINVAL` post-fix. No hardware needed.
- **Duplicate gate:** UNVERIFIED.

## Finalist 4 — AV1 `tile_group_entry`: `tile_row`/`tile_col` completely unvalidated — 2/5

- **Where:** `drivers/media/v4l2-core/v4l2-ctrls-core.c:1422-1423`:
  `case V4L2_CTRL_TYPE_AV1_TILE_GROUP_ENTRY: break;` — no validation at all, while
  `tile_row`/`tile_col` are free `__u32` (`v4l2-controls.h:3017-3018`).
- **Trigger:** `VIDIOC_S_EXT_CTRLS` with `V4L2_CID_STATELESS_AV1_TILE_GROUP_ENTRY` array
  elements carrying `tile_row/tile_col = 0xFFFFFFFF`.
- **Impact (honest downgrade):** spec-invalid values are stored verbatim. Today's in-tree
  consumers do not index with them (rockchip indexes by loop-computed tile_id,
  `rockchip_vpu981_hw_av1_dec.c:691`; Mediatek only equality-checks them,
  `vdec_av1_req_lat_if.c:1416-1422` — where `tile_row * tile_cols` can itself wrap in u32;
  visl only traces them). So this is a validation-hardening gap that protects current drivers
  from spec-invalid state and future drivers that index `mi_col_starts[tile_col]` /
  `width_in_sbs_minus_1[tile_col]` (arrays capped at 64/65, `v4l2-controls.h:3302-3305`).
- **Fix sketch:** reject `tile_col >= V4L2_AV1_MAX_TILE_COLS || tile_row >= V4L2_AV1_MAX_TILE_ROWS`
  in the `AV1_TILE_GROUP_ENTRY` case (cross-checking against the frame's actual
  tile_cols/rows is not possible in per-element validation).
- **Testability:** same visl TRY_EXT_CTRLS reproducer route as Finalist 3; can land in the
  same patch series.
- **Duplicate gate:** UNVERIFIED.

## Finalist 5 — DVB `dvb_register_device` error paths leave dangling `dvb_minors[minor]` — 2/5

- **Where:** `drivers/media/dvb-core/dvbdev.c:548` installs `dvb_minors[minor]`;
  the `dvb_register_media_device` failure path (:551-564) and `device_create` failure path
  (:570-583) `kfree(dvbdev)` without clearing `dvb_minors[minor]` or dropping its kref
  (contrast `dvb_remove_device` :599-602, which clears it under `minor_rwsem`).
- **Trigger:** probe-time allocation failure injected between :548 and :567
  (fault injection / ENOMEM). Not userspace-triggerable on a healthy system — hence 2/5.
- **Impact:** freed `struct dvb_device` remains reachable via `dvb_minors[]` → next
  `dvb_device_open` (:97-106) dereferences/fops-gets freed memory (UAF); with
  `CONFIG_DVB_DYNAMIC_MINORS` the minor is also permanently leaked (:527-529 scan).
- **Fix sketch:** under `down_write(&minor_rwsem)`, `dvb_minors[minor]=NULL` (+ `dvb_device_put`)
  before the `kfree` in both error paths — or route through `dvb_remove_device()`.
- **Testability:** low-medium. Needs targeted fault injection at probe (e.g. failmedia-register /
  device_create); verifiable by code inspection + KASAN slab-use-after-free on re-open.
- **Duplicate gate:** UNVERIFIED.

---

## Investigated and rejected (re-read confirmed safe / not mergeable)

- `check_array_args` (`v4l2-ioctl.c:3171-3249`): planes ≤ `VIDEO_MAX_PLANES`, EDID ≤256 blocks,
  ext-ctrls ≤ `V4L2_CID_MAX_CTRLS`, routing ≤256 (returns `-E2BIG`) — all multiplications capped.
- MPLANE `num_planes` loops in S/TRY_FMT (`v4l2-ioctl.c:1776,1810,1884,1918`): `v4l_sanitize_format`
  (:1041-1045) clamps to `VIDEO_MAX_PLANES` first. Compat plane loops likewise gated by
  `check_array_args` before `v4l2_compat_get_array_args`.
- DVB `FE_{SET,GET}_PROPERTY`: `num` capped by `DTV_IOCTL_MAX_MSGS` and `memdup_array_user`
  used (`dvb_frontend.c:2164,2196,2377,2456`).
- `dvb_dmxdev_read_sec` (`dmxdev.c:990-1029`): `secheader - todo` copy is invariant-safe
  (`todo ∈ [-3,0]`, `result ≤ hcount ≤ 3+todo`).
- `NET_GET_IF` (`dvb_net.c:1471-1475`): `if_num` is `__u16`, `>= DVB_NET_DEVICES_MAX(10)` check
  plus `array_index_nospec` — no negative-index path.
- `vb2_mmap` offset (`videobuf2-core.c:2541`): wrapped `vm_pgoff<<PAGE_SHIFT` can only alias
  another valid plane offset of the same buffer — no privilege gain.
- `__verify_length`/`__verify_planes_array` (`videobuf2-v4l2.c:64-129`) and
  `vb2_core_remove_bufs` bounds (`videobuf2-core.c:1814-1818`): checked, no overflow path found.
- `v4l2_querymenu` (`v4l2-ctrls-api.c:1229-1241`): indexes `qmenu[i]` assuming `minimum==0` —
  implicit driver contract also relied on by `std_validate_elem`; driver-misuse only, skipped.
- `dvb_vb2_fill_buffer` flush payload uses last chunk `ll` not `ctx->offset`
  (`dvb_vb2.c:292-293`): latent logic smell, not reachable to a wrong-but-in-bounds payload
  with current callers (`dmxdev.c:401-407` always flushes from a fresh buffer) — skipped.
- `__v4l2_device_register_subdev_nodes` cleanup breaks instead of continues on
  `!sd->devnode` (`v4l2-device.c:252-257`): real logic wart on probe-error path, but the
  nodes are still torn down by `v4l2_device_unregister_subdev`; kept below finalist cut.
- `dvb_demux_poll` dereferences `dmxdevfilter` before its NULL check (`dmxdev.c:1216-1219`):
  unreachable — `private_data` is always the filter on a successfully opened fd.
