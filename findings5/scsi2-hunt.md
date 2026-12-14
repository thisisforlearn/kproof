# SCSI core hunt (scsi2) — findings5/scsi2-hunt.md

Kernel: `D:\bugs-in-linux\linux` (shallow, HEAD `36727e33d`, 7.4-rc6 per
Makefile). READ-ONLY audit, no build/run. All line numbers re-read from the
tree on 2026-12-14. ZBC (`sd_zbc*`, `zbc_zone` paths) excluded per brief —
in particular the possibly-uninitialised `sshdr` use at `sd.c:2476-2477`
(`sd_done` → `sd_zbc_complete`) was *not* pursued.

Scope audited: `drivers/scsi/scsi*.c` (sg via `sg.c`, plus `scsi_lib.c`,
`scsi_ioctl.c`, `scsi_common.c`, `scsi_error.c`, `scsicam.c` and probe/remove
paths), `sd.c`, `sr.c`, `sg.c`. Out-of-scope files are cited only as context
and marked as such.

## Threat-model honesty (applies to candidates 1–3)

Candidates 1–3 are *device-supplied-data* robustness bugs: the bytes come
from a (faulty or malicious) SCSI target / HBA, not from an unprivileged
local user. Stock QEMU `scsi-disk`/`scsi-cd` are honest targets and will not
produce the crafted MODE SENSE / READ CAPACITY / sense payloads below;
triggering them needs a custom/fuzzing target (e.g. a patched QEMU device
model, `scsi_debug` with a hacked responder, or real broken firmware).
This is the same class upstream routinely fixes in `sd`/`sr` — cf. the
existing validation already present in-tree at `sr.c:844-845`
(`data.length > ms_len || header_length + block_descriptor_length >
data.length`) and `sd.c:3623-3628` (`sd_read_cpr` VPD length checks):
device-reported lengths must never be trusted as buffer bounds.
Candidate 4 is reachable with a *local sg/block ioctl caller* on an honest
device (QEMU `scsi-disk` feasible) but only lets that caller overrun its
own user buffer, so it is graded on API-contract grounds, not privilege
escalation.

## Duplicate gate (HARD GATE — UNVERIFIED for every candidate)

Per-finalist lore/PatchWork/syzbot checks were attempted on 2026-12-14 and
were **unreachable**, so no candidate could be cleared as non-duplicate:

- Web search (queries below): every attempt failed with `HTTP 402`.
  Queries issued verbatim:
  1. `lore.kernel.org linux-scsi sd cache_type_store MODE_SENSE block_descriptor_length`
  2. `sd_read_io_hints data.length MODE SENSE out of bounds patch`
  3. `scsi_sense_desc_find truncated descriptor patch lore`
  4. `sr get_sectorsize capacity overflow READ CAPACITY patch linux-scsi`
  5. `site:lore.kernel.org scsi_sense_desc_find`
- `webfetch https://lore.kernel.org/linux-scsi/?q=cache_type_store+MODE_SENSE`
  → Anubis bot-wall ("Making sure you're not a bot").
- `webfetch https://patchwork.kernel.org/project/linux-scsi/list/?q=sd_read_io_hints`
  and `https://patchwork.kernel.org/api/patches/?project=linux-scsi&q=sd_read_io_hints`
  → same Anubis bot-wall.
- `webfetch https://syzkaller.appspot.com/upstream/search?q=sd_read_io_hints`
  → HTTP 404; `.../upstream/fixed` → response too large (>5 MiB) to inspect.

**Verdict for candidates 1–4: UNVERIFIED (not dropped — no duplicate
evidence was obtainable; none should be submitted until the lore/PatchWork/
syzbot check is re-run successfully).** The tree has no usable history to
grep instead (single-commit shallow clone).

---

## Candidate 1 — MODE SENSE lengths used as buffer offsets without validation in sd.c (stack OOB write + heap OOB read) — 4/5

**Where:** `drivers/scsi/sd.c:268-278` (`cache_type_store`),
`drivers/scsi/sd.c:3326-3343` (`sd_read_io_hints`), secondarily
`drivers/scsi/sd.c:3370-3391` (`sd_read_app_tag_own`). Root cause helper:
`drivers/scsi/scsi_lib.c:2487-2497` (`scsi_mode_sense` fills
`data.length` / `data.block_descriptor_length` straight from the device
reply with no check against the caller's allocation length `len`).

`scsi_mode_sense()` (scsi_lib.c:2434,2441,2444-2447,2487-2497) memsets and
transfers at most `len` bytes, then trusts two device bytes:

```c
data->length = get_unaligned_be16(&buffer[0]) + 2;       /* MODE_SENSE(10): up to 65537 */
data->block_descriptor_length = get_unaligned_be16(&buffer[6]);
/* MODE_SENSE(6) equivalents at :2493/:2496: buffer[0]+1, buffer[3] */
```

Neither caller below clamps those values to its own buffer size:

**(a) Stack OOB write — `cache_type_store`, sd.c:268-278** (buffer is
`char buffer[64]` on the stack, sd.c:226):

```c
if (scsi_mode_sense(sdp, 0x08, 8, 0, buffer, sizeof(buffer), ...))  /* :268-269 */
        return -EINVAL;
len = min_t(size_t, sizeof(buffer), data.length - data.header_length -
          data.block_descriptor_length);                            /* :271-272 */
buffer_data = buffer + data.header_length +
      data.block_descriptor_length;                                 /* :273-274 */
buffer_data[2] &= ~0x05;                                            /* :275 */
buffer_data[2] |= wce << 2 | rcd;                                   /* :276 */
sp = buffer_data[0] & 0x80 ? 1 : 0;                                 /* :277 */
buffer_data[0] &= ~0x80;                                            /* :278 */
```

With MODE_SENSE(6) (64-byte request, header_length=4) a device returning
`buffer[3]=0xff` gives `buffer_data = buffer+259`; if `buffer[0]` is also
large the subtraction at :271 even goes negative (as `int`, then widened
to `size_t` by `min_t`, so `len` becomes 64 — no protection). The writes
at :275-278 land ~195 bytes past the 64-byte stack buffer. Contrast the
correct pattern already used for exactly this helper in sr.c:844-845.

**(b) Heap OOB read — `sd_read_io_hints`, sd.c:3326-3343** (called
unconditionally from `sd_revalidate_disk`, sd.c:3842, buffer is
`kmalloc(SD_BUF_SIZE=512)` at sd.c:3799 / sd.h:34):

```c
res = scsi_mode_sense(sdp, 0x8, 0x0a, 0x05, buffer, SD_BUF_SIZE, ...); /* :3326-3328 */
start = (void *)buffer + data.header_length + 16;                      /* :3331 */
end = (void *)buffer + ALIGN_DOWN(data.header_length + data.length,
                  sizeof(*end));                                       /* :3332-3333 */
for (desc = start; desc < end; desc++)                                 /* :3339 */
        if (!desc->st_enble || !sd_is_perm_stream(sdkp, desc - start))
                break;
```

512-byte requests use MODE_SENSE(10), so `data.length` can be 65537 while
only 512 bytes were transferred into a 512-byte heap buffer. Descriptors
are 16 bytes (`include/scsi/scsi_proto.h:268-304`); a target that fills
every in-bounds descriptor (offsets 24,40,…,504) with `st_enble=1` and
answers GET STREAM STATUS with `perm=1` (so :3340 does not break out)
walks `desc` to offset 520, 536, … — an unbounded heap over-read past the
`kmalloc(512)`, with `desc - start` also feeding
`permanent_stream_count` at :3343.

**(c) Secondary:** `sd_read_app_tag_own` (sd.c:3370-3391) checks only
`data.length < 6` (:3373-3374), then reads `buffer[offset]` /
`buffer[offset+5]` at :3386/:3391 with
`offset = header_length + block_descriptor_length` (:3384). With plain
MODE_SENSE(6) that stays inside the caller's 512-byte buffer but reads
uninitialised heap beyond the 36 requested bytes; with
`sdev->use_10_for_ms` set (quirk devices) `block_descriptor_length` is a
be16 up to 65535, i.e. a heap OOB read at :3386/:3391.

**Trigger:** faulty/malicious target (see threat-model note). (a) needs
root writing a non-`temporary` value to
`/sys/block/<dev>/device/cache_type`; the MODE SENSE(6) reply byte 3 =
0xff alone suffices — KASAN: stack-buffer-overflow WRITE of size 1 at
sd.c:275. (b) needs no privilege at all: attach the device / rescan —
`sd_revalidate_disk` runs it during probe; reply with length field
0xffff and all descriptors `st_enble=1` (+ perm stream-status replies) —
KASAN: heap-buffer-overflow READ at sd.c:3340. Stock QEMU `scsi-disk`
will *not* do this; a patched QEMU device model / fuzz target that
returns raw crafted MODE SENSE data will.

**Fix:** validate in each sd.c caller (mirroring sr.c:844-845), e.g.
reject/clamp when `data.length > <allocation>` or
`header_length + block_descriptor_length > data.length`, and in
`cache_type_store` additionally require at least 3 bytes at `buffer_data`
(`len >= 3`, offset within the 64-byte buffer) before touching
`buffer_data[0..2]`; in `sd_read_io_hints` clamp `end` to
`buffer + SD_BUF_SIZE`. A central check *only* for
`header+block_descriptor > data.length` in `scsi_mode_sense()` is safe
for all callers, but `data.length > len` must not be rejected centrally:
`sd_read_cache_type` (sd.c:3151-3186) deliberately issues a short first
request and uses the reported length to size a second request.

**QEMU proof:** Medium — needs a custom target model (or an LD_PRELOAD/
fault-injection HBA) returning crafted MODE SENSE; with KASAN the stack
write in (a) and the heap read in (b) are deterministic once the reply
bytes above are supplied. Needs `CONFIG_BLK_DEV_SD=y`.

## Candidate 2 — `scsi_sense_desc_find()` returns descriptors that extend past the sense buffer; callers read/write past the end — 3/5

**Where:** `drivers/scsi/scsi_common.c:252-275` (producer),
`drivers/scsi/scsi_error.c:2663-2670` (`scsi_get_sense_info_fld`, in
scope), callers `drivers/scsi/sd.c:2335-2338` (`sd_completed_bytes`) and
`drivers/scsi/sd.c:2427-2431` (`sd_done`: MEDIUM/HARDWARE error path).

```c
add_sen_len = (add_sen_len < (sb_len - 8)) ? add_sen_len : (sb_len - 8); /* :262-263 */
descp = &sense_buffer[8];
for (desc_len = 0, k = 0; k < add_sen_len; k += desc_len) {
        descp += desc_len;
        add_len = (k < (add_sen_len - 1)) ? descp[1] : -1;               /* :267 */
        desc_len = add_len + 2;                                          /* :268 */
        if (descp[0] == desc_type)
                return descp;                                            /* :269-270 */
        ...
}
```

The function validates the *header* bytes it walks, but returns a
descriptor without ever checking that the descriptor's claimed length
fits in the remaining `sb_len` bytes. A descriptor header in the last
two bytes of the buffer (e.g. at offset 94 of a 96-byte buffer:
`descp[0]=0x00` info type, `descp[1]=0x0a`) is returned happily, and
`scsi_get_sense_info_fld` then does `get_unaligned_be64(&ucp[4])`
(scsi_error.c:2667-2668) — reading offsets 98..105, past
`SCSI_SENSE_BUFFERSIZE` (the sense allocation is a 96-byte
`kmem_cache_create_usercopy` object, scsi_lib.c:69-71).

The same returned pointer is *written* through by
`scsi_set_sense_information()` (scsi_common.c:334-338, writes
`ucp[0..11]`) and `scsi_set_sense_field_pointer()` (:384-391, writes
`ucp[0..7]`) whenever an existing descriptor of the sought type sits at
the tail — there the `buf_len < len + 0xc` guard (:330) uses the total
additional-length byte, not the descriptor's actual end offset, so it
does not save a tail descriptor. (In-tree callers of the `set_*` helpers
currently build fresh sense buffers — scsi_debug.c:9375-9376,
libata-scsi.c:323/332, libiscsi.c:913-915, all after
`scsi_set_sense_buffer()` with length 0 — so the write side is a latent
API bug; the read side via `scsi_get_sense_info_fld` is reachable today.)

**Trigger:** target returns a descriptor-format CHECK CONDITION sense
for a read/write (MEDIUM_ERROR/HARDWARE_ERROR, so `sd_done` calls
`sd_completed_bytes` at sd.c:2430, which calls
`scsi_get_sense_info_fld(sense_buffer, 96, …)` at sd.c:2335) with
`buf[7]` large enough (≥86) to walk to a final info descriptor header
at offset 94 claiming length 10. Result: 8-byte over-read past the
96-byte sense object; the garbage `bad_lba` is range-checked
(sd.c:2346) so impact is a KASAN-detectable OOB read (subject to slab
object rounding — `SLAB_HWCACHE_ALIGN` may pad the 96-byte object),
not a controllable write. Custom/fuzz target required (see threat
model); a tape device takes the identical path through
`scsi_get_sense_info_fld` + `ucp[3]` (context, out of scope: st.c:334-350).

**Fix:** in `scsi_sense_desc_find()`, before returning at :269-270,
require the full descriptor to fit:
`add_len >= 0 && desc_len <= (add_sen_len - k)` (equivalently
`2 + add_len <= sb_len - (descp - sense_buffer)`); treat a truncated
tail descriptor as not found. Defence-in-depth: pass
`min(buf_len, len + 8)` instead of `len + 8` at scsi_common.c:324/:374
so the search never runs past the caller's real buffer either.

**QEMU proof:** Medium-Low — custom target returning the crafted
autosense for a READ(10) past a medium error; expect KASAN
slab/heap-buffer-overflow read in `scsi_get_sense_info_fld` vs clean
`good_bytes=0` after the fix.

## Candidate 3 — sr READ CAPACITY capacity wraps in 32-bit `unsigned int` (`*= 4` for 2048-byte sectors) — 2/5

**Where:** `drivers/scsi/sr.c:762` and `:787` (`get_sectorsize`);
`cd->capacity` is `unsigned int` (context: `drivers/scsi/sr.h:34`);
published at sr.c:803 (`set_capacity(cd->disk, cd->capacity)`, itself
reached again via `sr_probe` sr.c:688 / `sr_revalidate_disk`).

```c
cd->capacity = 1 + get_unaligned_be32(&buffer[0]);   /* :762 */
...
case 2048:
        cd->capacity *= 4;                           /* :787 (512-byte units) */
```

Both operations wrap modulo 2³² with no saturation: a last-block value
of `0xffffffff` yields capacity 0 ("no media"), and e.g. `0x7fffffff`
yields `0xfffffffc` 512-byte sectors (~8 TiB) for a CD/DVD device whose
true ceiling is a few GiB at 2048-byte blocks. The 512-byte-sector case
needs no multiplication but still wraps at :762 (the `max_t(long, …,
last_written)` at :771 does not help — `cd->capacity` is already
truncated on assignment). No memory unsafety: the block layer records a
wildly wrong capacity and I/O beyond the medium simply errors at the
device; impact is misreported geometry / a drive appearing empty or
17,000× too large. Graded low for exactly that reason; included because
it is a clean, one-site overflow in the brief's capacity/geometry class
with an obvious saturate/clamp fix.

**Trigger:** target reporting a huge READ CAPACITY(10) last block with
2048-byte blocks (sr.c:773,786-787). Stock QEMU `scsi-cd` reports the
real image size, so this needs a crafted/faulty target — possibly a
sparse raw image of multi-TiB logical size if the QEMU cdrom model
accepts it (unverified), otherwise a custom device model.

**Fix:** clamp at sr.c:762/:787, e.g. reject/saturate capacities that
would overflow `unsigned int` after the `*4` (or widen `capacity` to
`sector_t`/`u64` — note `sr_done` at sr.c:343-345 also consumes it).
**QEMU proof:** Low feasibility with stock devices; trivial with a
stub target returning `buffer[0..3]=0x7f,0xff,0xff,0xff`,
`buffer[4..7]=2048`, then `blockdev --getsize64 /dev/sr0` shows the
wrapped value.

## Candidate 4 — deprecated `SCSI_IOCTL_SEND_COMMAND`: sense copy length never checked against the caller's buffer (documented OMAX_SB_LEN contract unenforced) — 2/5

**Where:** `drivers/scsi/scsi_ioctl.c:543-654` (`sg_scsi_ioctl`), sense
copy at :634-641; the contract is stated in the function's own comment
at :533-536 ("The length (x + y) must be at least OMAX_SB_LEN bytes long
to accommodate the sense buffer…") but no code enforces it.

```c
if (in_len > PAGE_SIZE || out_len > PAGE_SIZE)   /* :562 */
        return -EINVAL;
bytes = max(in_len, out_len);                    /* :567 */
...
err = scmd->result & 0xff;
if (err) {
        if (scmd->sense_len && scmd->sense_buffer) {
                if (copy_to_user(sic->data, scmd->sense_buffer,
                                 min(scmd->sense_len, 16U)))  /* :638-639 */
                        err = -EFAULT;
```

`in_len`/`out_len` are each capped at PAGE_SIZE (:562), but the 16-byte
sense copy to `sic->data` is bounded only by `min(sense_len, 16)` — never
by `in_len + out_len`/`bytes`, i.e. never by the size of the user
structure the caller actually provided. A caller passing
`inlen=6, outlen=0` (a bare READ(6) CDB in `data[]`) on a command that
returns CHECK CONDITION gets 16 bytes written at `sic->data`,
overrunning its allocation into whatever user pages follow (or faulting
part-way and returning `-EFAULT`, silently replacing the SCSI status).
This is a *user-memory* overrun by the caller's own kernel-assisted
write — no kernel memory is corrupted and the caller could write its own
memory anyway — so it is an ABI-robustness bug, not a bounds-escape:
exactly the kind of thing the :533 comment says must be validated.
(The success path at :643 correctly bounds by `out_len`.)

**Trigger (QEMU `scsi-disk` feasible, no crafted device):** open
`/dev/sg0` (or the block device), issue `SCSI_IOCTL_SEND_COMMAND` with
`inlen=6, outlen=0` and a READ(10)-style command to an out-of-range LBA
so the disk returns CHECK CONDITION with autosense; place a guard page
immediately after the 6-byte `data[]` region to observe the kernel
writing 10+ bytes past it (or returning `-EFAULT` instead of the SCSI
status byte). Needs sg/block-device access as usual for SG ioctls.

**Fix:** before :638, require the documented minimum
(`in_len + out_len >= 16`, both already ≤ PAGE_SIZE so no overflow) and
truncate the copy to at most that many bytes
(`min({sense_len, 16U, in_len + out_len})`), returning the SCSI status
unchanged when sense is truncated. **QEMU proof:** High feasibility —
small C program, guard-page mmap, stock `scsi-disk`; expect bytes past
the allocation written / spurious `-EFAULT` before the fix, clean
status return after.

---

## Rejected / checked-clean (would-be candidates, with reasons)

- **sg `SG_IO` dxfer length** (`sg.c:798-801` rejects
  `dxfer_len >= SZ_256M` *before* `sg_start_req`'s `(int)` cast at
  sg.c:1705; `cmd_len` bounds checked at sg.c:758,1736-1739 and
  scsi_ioctl.c:486-489 against the 32-byte `scmd->cmnd`): clean.
- **sg sense copy in `sg_new_read`** (sg.c:577-579): length is
  `8 + sense_b[7]` capped by both `mx_sb_len` and
  `SCSI_SENSE_BUFFERSIZE`: clean.
- **sg old-interface write arithmetic** (sg.c:657-664): `input_size`
  negativity is checked before use; a >2 GiB `write()` count wraps the
  `int` but then either trips the `< 0` check or yields a small bogus
  length that `blk_rq_map_user_io` faults on safely. Ugly, not unsafe.
- **`sd_probe` error-path refcounts** (sd.c:4075-4080 device_add fail;
  :4104-4110 large-pool fail; :4125-4132 device_add_disk fail): traced
  against `device_add`/`device_unregister` (drivers/base/core.c:3645,
  :4005) and `disk_release` only calling `free_disk` when `GD_ADDED`
  (context: block/genhd.c:1318-1319). On the early paths `GD_ADDED` is
  unset and `gd->fops`/`private_data` are assigned only at sd.c:4088-4089
  *after* the first error exit, so `put_device(disk_dev)` +
  `put_disk(gd)` is balanced — no double-free/UAF. The
  `device_unregister` paths free `sdkp` exactly once via
  `scsi_disk_release` (sd.c:782-791).
- **`sd_remove`/`sr_remove` missing breaker checks**: `sd_remove`
  (sd.c:4278-4282) and `sr_remove` (sr.c:984-987) dereference
  `dev_get_drvdata()` without the NULL check their siblings have
  (`sd_shutdown` sd.c:4231, `sd_suspend_common` sd.c:4303,
  `sr_runtime_suspend` sr.c:149-150), and both call
  `scsi_autopm_get_device()` without a matching put. Not claimed as a
  bug: the driver core clears drvdata only in `device_unbind_cleanup`
  *after* remove (context: drivers/base/dd.c:594-609,764-773), probe
  failures never reach remove, and `__scsi_remove_device` is guarded by
  `SDEV_DEL` (scsi_sysfs.c:1470-1471); the unbalanced autopm "get" in
  remove is a keep-awake-for-teardown pattern also used by st/ch, and
  the device is going away. Defensive NULL check would be harmless but
  is not mergeable-grade on its own. Score if pursued anyway: 1/5.
- **`sd_read_cpr` invalid-range handling** (sd.c:3643-3656): on a bad
  descriptor number it zeroes the local `nr_cpr` but still passes the
  partially-filled `iars` to `disk_set_independent_access_ranges`
  (sd.c:3656). Checked (context: block/blk-ia-ranges.c:191-229,285-313):
  the block layer's `disk_check_ia_ranges` rejects non-contiguous/zero
  ranges and frees the struct, so the only effect is clearing any
  previously registered ranges on a transient bad reply. Logic wart,
  no OOB.
- **Capacity/geometry arithmetic elsewhere**: `logical_to_sectors`
  (sd.h:211-214) shifts a `sector_t` — a target reporting
  `lba = 2⁶⁴−1` in READ CAPACITY(16) (sd.c:2784,2811) wraps to a small
  capacity, and `sd_getgeo`'s `capacity >> 11` into an `int`
  (sd.c:1708) truncates for absurd (>2 PiB) devices: wrong geometry
  only, no memory error. `sd_config_discard` multiplies are capped by
  `SD_MAX_WS16_BLOCKS` (sd.h:51) at sd.c:173-198,201-202. Queue-limits
  validation (context: block/blk-settings.c:359-368) further rejects
  non-power-of-two physical block sizes produced by
  `read_capacity_16`'s `(1 << (buffer[13] & 0xf)) * sector_size`
  (sd.c:2792) — the u32 wrap there can only yield a rejected or
  corrected limit. All low/no impact; not pursued.
- **`scsi_set_sense_information`/`_field_pointer` write side**:
  scsi_common.c:324/:374 pass `len + 8` (device byte) as the search
  length against a `SCSI_SENSE_BUFFERSIZE` buffer. Real as an API flaw
  with a tail descriptor (see candidate 2) but unreachable from current
  in-tree callers, which all feed freshly-built zero-length sense
  buffers; folded into candidate 2's fix rather than claimed separately.

## Ranking

| # | Bug | Class | Privilege needed | Score |
|---|-----|-------|------------------|-------|
| 1 | MODE SENSE lengths → stack OOB write (sd.c:275) + heap OOB read (sd.c:3340) | memory corruption, crafted device | device-side; (a) also root sysfs write | **4/5** |
| 2 | `scsi_sense_desc_find` returns truncated descriptor → OOB read in `scsi_get_sense_info_fld` | OOB read, crafted device | device-side | 3/5 |
| 3 | sr READ CAPACITY `capacity *= 4` u32 wrap | geometry overflow, wrong capacity | device-side | 2/5 |
| 4 | `SCSI_IOCTL_SEND_COMMAND` sense copy ignores inlen+outlen bound | user-buffer overrun / spurious EFAULT, honest device | sg/block access | 2/5 |

All four: **duplicate status UNVERIFIED** (lore/PatchWork/syzbot
unreachable on 2026-12-14 — see gate section; re-run before submitting).
Recommended order: 1 (clearest OOB write, existing validation pattern to
mirror), 2 (small helper fix), then 4, with 3 as a minor saturating-clamp
ride-along.
