# kproof MTD-core hunt — 2026-12-14

Tree: `D:\bugs-in-linux\linux` @ `36727e33d` (shallow, 1-commit history),
read-only — no kernel files modified, nothing built/run/committed.
Scope audited: `drivers/mtd/mtdcore.c`, `drivers/mtd/mtdchar.c`,
`drivers/mtd/mtd_blkdevs.c`, `drivers/mtd/ubi/*.c` (core only; NAND chip
drivers and jffs2 excluded). Every line citation below was re-read at the
finalist site after identification.

**Duplicate gate (HARD GATE): UNVERIFIED for all finalists.** On 2026-12-14:
websearch returned HTTP 402 for every query; `lore.kernel.org/all/?q=…` and
`patchwork.kernel.org/project/linux-mtd/list/?q=…` both returned the Anubis
bot wall ("Making sure you're not a bot!"); `syzkaller.appspot.com` homepage
was reachable but no targeted subsystem query was completed; local
`git log --grep=` was inconclusive because the checkout is shallow.
No duplicate was found in the reachable evidence, but **none of these is
confirmed-unsubmitted externally — re-run lore/PatchWork/syzbot searches
before submitting any of them.**

## Summary

| # | Bug | Site | Trigger | Score /5 |
|---|-----|------|---------|----------|
| F1 | gluebi erase ignores eraseblock alignment, erases beyond requested range | `ubi/gluebi.c:239-258` | `MEMERASE64` on gluebi MTD, sub-LEB length | 3 |
| F2 | MKVOL/RSVOL byte-to-PEB conversion truncates to `int`, bypasses avail check | `ubi/vmt.c:229-243`, `ubi/cdev.c:994-998` | `UBI_IOCMKVOL`/`UBI_IOCRSVOL` with bytes ≈ 2^32·leb_size | 3 |
| F3 | `ubi_start_update`/`ubi_start_leb_change` leave `updating`/`changing_leb` set on error; next write uses NULL/stale `upd_buf` | `ubi/upd.c:121-145,178-185` | `UBI_IOCVOLUP`/`UBI_IOCEBCH` + vmalloc/I-O failure, then `write()` | 2 |
| F4 | `ubi_remove_volume` error rollback restores `volumes[vol_id]` but never clears `is_dead` | `ubi/vmt.c:390,399-408,427-433` | `UBI_IOCRMVOL` + I/O error in vtbl-change/unmap | 2 |

Scores weigh severity × mergeability × proof feasibility (mtdram in QEMU).

---

## F1 — gluebi_erase erases whole LEBs outside the requested range (3/5)

`drivers/mtd/ubi/gluebi.c:239-258` (re-read confirmed):

```c
if (mtd_mod_by_ws(instr->addr, mtd) || mtd_mod_by_ws(instr->len, mtd))
    return -EINVAL;
lnum = mtd_div_by_eb(instr->addr, mtd);
count = mtd_div_by_eb(instr->len, mtd);
...
for (i = 0; i < count - 1; i++) { ... ubi_leb_unmap(..., lnum + i); }
err = ubi_leb_erase(gluebi->desc, lnum + i);
```

Only *writesize* alignment is checked, then addr/len are truncated down to
eraseblock (LEB) units. Consequences:

- `len` smaller than one LEB but writesize-aligned (e.g. len =
  writesize = min_io_size, erasesize = usable_leb_size ≈ 124 KiB):
  `count == 0`, loop skipped, `ubi_leb_erase(lnum)` still erases the
  **entire LEB** — up to ~124 KiB destroyed for a 2 KiB request.
- Unaligned `addr` (writesize-aligned but mid-LEB): `lnum` rounds down, so
  bytes *before* `instr->addr` are erased too.

Other erase implementations reject non-eraseblock-aligned requests
(e.g. `drivers/mtd/devices/mtdram.c:37-54` `check_offs_len`,
`drivers/mtd/chips/cfi_cmdset_0020.c:919,937`, `mtdconcat.c:367,388`);
gluebi is the outlier that silently expands the range. Secondary defect
same function: `out_err` sets `instr->fail_addr` to `lnum * erasesize`
(gluebi.c:265) regardless of which LEB `i` failed.

Trigger: RW-open the gluebi MTD char device (`/dev/mtdN` for a UBI volume),
`ioctl(fd, MEMERASE64, {start=0, length=writesize})` — enters via
`mtdchar.c:930-952` → `mtd_erase` (`mtdcore.c:1464`, range-valid) →
`gluebi_erase`. Caller needs write access to the MTD device, so this is a
correctness/contract bug (destructive beyond requested range), not a
privilege-boundary crossing.

Fix sketch: replace/augment the writesize check at gluebi.c:239 with
eraseblock alignment (`mtd_mod_by_eb` on addr and len, or `(addr+len)`);
set `fail_addr` from `lnum + i`.

Proof (QEMU): mtdram → UBI attach → create dynamic volume → gluebi MTD;
write a pattern to LEB0/LEB1, issue the sub-LEB `MEMERASE64`, read back —
whole LEB0 is 0xFF/success instead of `-EINVAL`. Deterministic. **3/5.**
Duplicate gate: **UNVERIFIED** (see header).

## F2 — UBI volume create/resize PEB-count truncation (3/5)

`drivers/mtd/ubi/vmt.c:229-243` (re-read confirmed), `vol->reserved_pebs`
is `int` (ubi.h:342), `req->bytes` is `__s64` (uapi/mtd/ubi-user.h:359):

```c
vol->reserved_pebs = div_u64(req->bytes + vol->usable_leb_size - 1,
                             vol->usable_leb_size);
if (vol->reserved_pebs > ubi->avail_pebs) { ... -ENOSPC ... }
ubi->avail_pebs -= vol->reserved_pebs;
ubi->rsvd_pebs  += vol->reserved_pebs;
```

The u64 quotient is assigned to `int` *before* the available-PEBs check.
With `bytes = usable_leb_size * (2^32 + 3)` (≈5.4×10^14 for a 128 KiB-erase
device, well inside s64), the quotient 4294967299 truncates to **3**:
the check passes and a 3-PEB volume is created successfully instead of
`-ENOSPC`. A quotient truncating negative instead corrupts the
avail/rsvd accounting transiently (lines 242-243) until
`ubi_eba_create_table` fails with `-ENOMEM` and `out_acc` restores it.
`bytes` near `LLONG_MAX` additionally overflows the signed
`bytes + usable_leb_size - 1` addition (UB before the cast).

Same pattern on resize, `drivers/mtd/ubi/cdev.c:994-998` (re-read):
`pebs = div_u64(req.bytes + desc->vol->usable_leb_size - 1, …)` into an
`int pebs`, then `ubi_resize_volume(desc, pebs)` — a request for
2^32+3 PEBs silently resizes to 3 PEBs. `verify_mkvol_req`
(cdev.c:593-648) and `verify_rsvol_req` (cdev.c:657-667) validate only
`bytes > 0` / negative fields, never the quotient range.
Negative-truncation resize at least fails safely (`ubi_eba_create_table`
kmalloc of a huge/negative count → `-ENOMEM`, eba.c:131), but positive
truncation succeeds with the wrong size.

Trigger: `CAP_SYS_RESOURCE` opener of `/dev/ubi0` (required at
cdev.c:903): `UBI_IOCMKVOL` with the crafted `bytes` above (alignment=1 so
usable_leb_size = leb_size), or `UBI_IOCRSVOL` likewise. Privileged-only,
hence limited severity — but an out-of-range request must fail, not wrap.

Fix sketch: compute the quotient in u64, reject `> INT_MAX` (or
`> ubi->avail_pebs`) before casting, in both `ubi_create_volume` and the
RSVOL path; use `check_add_overflow` for `bytes + usable_leb_size - 1`.

Proof (QEMU): mtdram + UBI attach; `UBI_IOCMKVOL` crafted →
expect `-ENOSPC`, observe success + sysfs `reserved_pebs == 3`.
Deterministic, no fault injection. **3/5.**
Duplicate gate: **UNVERIFIED** (see header).

## F3 — UBI update/LEB-change start functions wedge the volume on error (2/5)

`drivers/mtd/ubi/upd.c:121-145` (re-read confirmed): `ubi_start_update`
sets `vol->updating = 1` (line 121) **before** `vmalloc` (123), then
returns `-ENOMEM` (124-125), a `set_update_marker` error (127-129), an
unmap error (132-135), a `ubi_wl_flush` error (138-140), or a
`clear_update_marker` error for bytes==0 (142-145) — **none of the error
returns clears `updating` or frees `upd_buf`**. `upd_bytes`/`upd_received`/
`upd_ebs` are only set on the success tail (152-155), so they hold stale
values from any previous update.

`drivers/mtd/ubi/upd.c:178-185`: `ubi_start_leb_change` sets
`vol->changing_leb = 1` (180) before `vmalloc` (183); on failure it
returns `-ENOMEM` leaving `changing_leb == 1` and `upd_buf == NULL`.

Caller side (cdev.c:420-424, 456-458) only revokes exclusive mode when
`bytes == 0`, so for bytes > 0 the descriptor also stays `UBI_EXCLUSIVE`.
The next `write()` on that fd dispatches on the stuck flag
(cdev.c:334-337) into `ubi_more_update_data` (copy_from_user from
`vol->upd_buf` at upd.c:296/331 — NULL after a vmalloc failure, stale-sized
after a marker/unmap failure) or `ubi_more_leb_change_data`
(upd.c:394, `vol->upd_buf + vol->upd_received`). Expected observable:
repeated `-EFAULT`/corrupt update state, `-EBUSY` from llseek
(cdev.c:148-152), exclusive held — volume wedged until close
(`vol_cdev_release` cdev.c:125-137 does clear the flags and vfree).
Also note `set_update_marker`/`clear_update_marker` assign
`vol->upd_marker` unconditionally even when the vtbl write fails
(upd.c:57-61, 97-101), so RAM and flash marker state diverge on the same
error paths.

Trigger: open volume RW; `UBI_IOCVOLUP` (bytes > 0, needs
CAP_SYS_RESOURCE, cdev.c:393) or `UBI_IOCEBCH` with the vmalloc (or the
underlying MTD write/unmap in marker-setting) forced to fail; then
`write()` on the same fd.

Fix sketch: set `updating`/`changing_leb` only after successful alloc;
on every error return `vfree(vol->upd_buf); vol->upd_buf = NULL;
vol->updating/changing_leb = 0;` and revoke exclusive in the cdev
callers on error (or have the start functions do the rollback).

Proof (QEMU): **hard** — mtdram never fails erase/write (mtdram.c:56-63),
so reproduction needs vmalloc failure under memory pressure in a
small-RAM guest or a fault-injection build (exact knob to confirm at
repro time), or an error-injectable MTD for the marker/unmap branches.
Impact is volume-wedging/DoS plus writes against a NULL/stale buffer
rather than a clean crash (copy_from_user to NULL returns -EFAULT).
**2/5.** Duplicate gate: **UNVERIFIED** (see header).

## F4 — ubi_remove_volume rollback leaves volume permanently dead (2/5)

`drivers/mtd/ubi/vmt.c:390,396,399-408,427-433` (re-read confirmed):
remove sets `vol->is_dead = true` (390), clears `ubi->volumes[vol_id]`
(396), then on vtbl-change (400-402) or unmap-loop (405-408) error jumps
to `out_err`, which restores `ubi->volumes[vol_id] = vol` (430) — the
rollback — **but never clears `is_dead`** (grep confirms vmt.c:390 is the
only write to volume `is_dead` in-tree). Resulting state: the volume is
back in the volumes array with its cdev/sysfs still registered
(`cdev_device_del` at 411 is success-only), yet `ubi_open_volume`
rejects it forever (`kapi.c:155` `vol->is_dead` → `-ENODEV`) until the
whole UBI device is detached/reattached. Name-uniqueness create checks
skip dead volumes (vmt.c:219), so the zombie also has inconsistent
visibility across APIs. Caveat for the fixer: if unmaps partially
succeeded, simply clearing `is_dead` restores a partly-unmapped volume —
maintainer decision between full restore vs. keeping the volume out of
`volumes[]`; the current half-restored state is wrong either way.

Trigger: `UBI_IOCRMVOL` (cdev.c:941-967, exclusive open first) with an
I/O error injected in `ubi_change_vtbl_record` or `ubi_eba_unmap_leb`
during removal; afterwards open by id returns `-ENODEV` despite the
volume still appearing in sysfs, and a retry of remove still "works"
through other paths — inconsistent.

Fix sketch: in `out_err`, clear `vol->is_dead` under `volumes_lock`
alongside restoring `volumes[vol_id]` (if restore-on-error is kept), or
drop the restore and also remove the cdev on error.

Proof (QEMU): **hard** — needs a failing MTD underneath UBI (nandsim
faults or error injection; `mtd_erase`/`mtd_write` carry
`ALLOW_ERROR_INJECTION`, mtdcore.c:1511,1628), not plain mtdram. **2/5.**
Duplicate gate: **UNVERIFIED** (see header).

---

## Checked and rejected (re-read, not finalists)

- **MEMERASE64 negative-start bypass** (`mtdchar.c:930-952` →
  `mtdcore.c:1477`): false lead. `struct erase_info.addr` is `uint64_t`
  (include/linux/mtd/mtd.h:31), so `addr >= mtd->size` compares unsigned;
  `0xffff…` is rejected. (mtdram's `loff_t` cast at mtdram.c:58 is
  unreachable past that check.)
- **`mtd_check_oob_ops` `offs + ops->len` overflow** (`mtdcore.c:1673`):
  the mixed signed/unsigned sum can wrap in theory, but no ioctl path
  reaches it with a wrapping pair — MEMWRITE/MEMREAD validate
  `end <= mtd->size` with `check_add_overflow` (mtdchar.c:622,729),
  MEMREADOOB64/MEMWRITEOOB64 starts > LLONG_MAX become negative and are
  caught by `offs < 0`, data lengths there are ≤ 4096. Kernel-API-only.
- **MEMREAD return-length accounting** (`mtdchar.c:707-708,726-727,812-813`):
  `orig_len` (pre-mask) minus remaining (truncated) can report more bytes
  than transferred when the user sets upper-32 bits of `len`. But the ABI
  documents "only lower 32 bits are used" (uapi/mtd/mtd-abi.h:117,72);
  garbage-in on an unsupported field — not submitted.
- **mtdchar_read/write `*ppos + count`** (mtdchar.c:141,234): bounded by
  `fixed_size_llseek` to `mtd->size` and `MAX_RW_COUNT`; no wrap reachable.
- **Zero-progress infinite loop** in MEMWRITE/MEMREAD ioctl loops
  (mtdchar.c:678-683,790-795) if a driver returns 0/retlen 0 forever:
  requires a misbehaving `_read_oob/_write_oob` driver; mtdram lacks
  `_read_oob` (ioctl → `-EOPNOTSUPP`, mtdchar.c:610,713) and nandsim
  reports honest retlens. Not reproducible with stock QEMU devices.
- **mtd_blkdevs.c**: `set_capacity` u64 math (line 377), blktrans
  open/release refcounting (190-252) and add/del error paths (281-448)
  audited — no mergeable defect found; the devnum-bounds check bypass via
  the in-list `goto added` (292-323) is unreachable with an out-of-range
  devnum because the gap it fills is bounded by an already-registered
  neighbour.
- **UBI vol_cdev_read/direct_write `*offp > used_bytes` underflow**
  (cdev.c:198-199,273-274): needs `used_bytes` to shrink under an open
  reader, but resize/update both require exclusive access which fails
  while a reader is open (kapi.c:158-184). Not reachable as audited.
