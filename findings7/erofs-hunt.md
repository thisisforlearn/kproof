# EROFS hunt — findings7 (2026-12-15)

Scope: `linux/fs/erofs/` only, read-only audit at HEAD `36727e33d`.
Method: manual re-read of super/inode/data/namei/dir/xattr/zmap/zdata and all
decompressors. No build/run (per constraints); all line references re-read
after drafting. Duplicate gate: **UNVERIFIED — blocked** (see §4).

## 1. Primary bug (4/5): LZ4 in-place overlap check indexes `rq->out[]` with a
##    wrapped unsigned index when `inpages > outpages` (crafted extent EOF)

**Location:** `fs/erofs/decompressor.c:116-125`
(`z_erofs_lz4_handle_overlap()`), reached from
`fs/erofs/zdata.c:1298-1314` (`z_erofs_decompress_pcluster()`).

```c
118: for (i = 0; i < rq->inpages; ++i)
119:     if (rq->out[rq->outpages - rq->inpages + i] != rq->in[i])
120:         break;
125: return out + ((rq->outpages - rq->inpages) << PAGE_SHIFT);
```

`rq->outpages`/`rq->inpages` are `unsigned int`. If `inpages > outpages`,
`rq->outpages - rq->inpages + 0` wraps to ~2^32-1; used as an array index it
becomes a pointer ~34 GiB past `rq->out` and is dereferenced (compare at
line 119). Line 125 has the same underflow in the success path.

### Why the crafted image can reach it

1. Extent inodes are accepted in `z_erofs_fill_inode()`
   (`fs/erofs/zmap.c:668-672`: `COMPRESSED_FULL` + `Z_EROFS_ADVISE_EXTENTS`
   → `goto done`, skipping FO-only checks).
2. `z_erofs_map_blocks_ext()` (`zmap.c:601-619`) takes per-extent
   `plen` (masked, `zmap.c:606`) and fmt; fmt=1 → LZ4 (`zmap.c:607-613`).
3. `z_erofs_map_sanity_check()` (`zmap.c:743-748`) only rejects
   `m_llen < m_plen` when **not** at EOF
   (`map->m_la + map->m_llen < inode->i_size`). A single EOF extent with
   `m_la=0, m_llen=5096, m_plen=12288, i_size=5096` passes; `m_plen<=1MiB`
   and `m_llen<=12MiB` also pass (`zmap.c:754-756`). The extent branch never
   sets `EROFS_MAP_PARTIAL_MAPPED`, so `EROFS_MAP_FULL()` is true.
4. Sequential read/readahead scans both pages in one submission:
   page 0 attaches exclusively/in-place (`zdata.c:1069-1077`,
   `excl=true` on first split → file page placed in
   `compressed_bvecs[pclusterpages-1]`, so `overlapped=true` in
   `z_erofs_parse_in_bvecs()`), page 1 (EOF, 1000 valid bytes) then sets
   `pcl->length=5096` and, because the map is FULL and
   `length==m_llen`, `pcl->partial=false` (`zdata.c:1082-1088`).
5. At decompress: `inpages = PAGE_ALIGN(0+12288)>>12 = 3`,
   `outpages = PAGE_ALIGN(5096+0)>>12 = 2` (`zdata.c:1258,1268,1302-1303`).
   `z_erofs_fixup_insize()` leaves `inputsize=12288` if the first data byte
   at `m_pa` is non-zero → `may_inplace=true` (block-aligned end,
   `decompressor.c:187-188`); `omargin=3040 >= LZ4_DECOMPRESS_INPLACE_MARGIN(12288)=80`
   (`include/linux/lz4.h:648`, `decompressor.c:114-117`). The loop at
   line 118-119 is entered with `outpages-inpages = 2-3` → wrapped index.

FO (non-extent) inodes are not affected the same way: their EOF maps carry
`EROFS_MAP_PARTIAL_MAPPED`, keeping `partial=true`, which blocks this path
(`zdata.c:1086-1088`). The extent branch losing that flag is the root cause;
the missing `outpages>=inpages` guard in the LZ4 helper is the proximate bug.

### Deterministic crafted-image trigger (for QEMU, not run here)

- SB: `blkszbits=12`, `INCOMPAT_COMPR_CFGS` (or LZ4_0PADDING path) with
  `available_compr_algs` including LZ4; sane root dir.
- One regular file, datalayout `COMPRESSED_FULL`, map header
  `h_advise = Z_EROFS_ADVISE_EXTENTS` (recsz 4: advise bit0 only), `z_extents=1`.
- Extent record: `lstart=0`, `plen = (1<<28)|12288` (fmt 1 = LZ4, masked
  plen 12288), `pstart` block/page-aligned with 12288 bytes present in the
  image, first byte non-zero. File `i_size=5096`.
- Mount and sequentially read the whole file (`cat` / readahead covering
  pages 0-1 in one z_erofs submission). Expected with current code: kernel
  page fault/oops in `z_erofs_lz4_handle_overlap()` dereferencing
  `rq->out[4294967295]` instead of a clean `-EIO/-EFSCORRUPTED`.

### Suggested fix (minimal, mergeable)

Guard the in-place optimisation (both uses of the difference):

```c
if (!rq->partial_decoding && may_inplace && rq->outpages >= rq->inpages &&
    omargin >= LZ4_DECOMPRESS_INPLACE_MARGIN(rq->inputsize)) {
```

Falling through copies via `z_erofs_get_gbuf()`/fails cleanly, and
`LZ4_decompress_safe()` then reports the truncated stream. Optionally also
reject `m_plen` grossly exceeding `m_llen` at EOF in
`z_erofs_map_sanity_check()`, but the decompressor guard is the necessary
defence-in-depth fix regardless of map provenance.

**Score 4/5:** arithmetic and reachability chain verified by re-read;
deducted 1 because runtime/QEMU confirmation was prohibited here and the
extent format is experimental. UNVERIFIED for duplicates (§4).

## 2. Minor (2/5, debug-only): crafted inline xattr entry trips `DBG_BUGON(1)`

**Location:** `fs/erofs/xattr.c:283-288` (`erofs_xattr_iter_inline()`).

An inline entry whose `e_name_len`/`e_value_size` make
`erofs_xattr_entry_size()` exceed the remaining `xattr_isize` hits
`DBG_BUGON(1)` before returning `-EFSCORRUPTED`. Crafted inode:
`i_xattr_icount=2` (`xattr_isize=16`, shared_count 0), entry header with
`e_name_len=255, e_value_size=65535` → `entry_sz=65796 > remaining=4`.
Production (no `CONFIG_EROFS_FS_DEBUG`) returns the error cleanly; debug
builds panic on a crafted image via `getxattr`/`listxattr`. Same pattern at
`fs/erofs/decompressor.c:132-136` (LZ4 gbuf too small for a crafted big
pcluster → `DBG_BUGON(1)`, then `-EFAULT`).

Listed for completeness only — erofs intentionally uses `DBG_BUGON` for
on-disk corruption in many places, so a standalone patch may be rejected.
Not recommended as the submission from this hunt. **Score 2/5.**

## 3. Areas checked and rejected (no bug claimed)

- Extent binary-search exact-match handling (`zmap.c:582-591`): re-read —
  `r=min(l+1,r)` still probes the successor extent, correctly bounding
  `lend`; not a bug.
- Interlaced `z_erofs_transform_plain()` first-segment underflow
  (`decompressor.c:269-284`): unreachable as feared — FO/extent plen is
  block-multiple under the interlaced conditions, and
  `outputsize<=inputsize` is enforced (`decompressor.c:267-268`,
  `zmap.c:749-753`).
- Chunk-index page crossing (`data.c:91-150`), compacted-lcluster pack
  reads (`zmap.c:101-239`), dirent/namei bounds (`dir.c`, `namei.c`),
  xattr entry/page alignment (4-byte alignment + slice-bread copies),
  superblock checksum length (`super.c:41-58`): alignment/block-slice
  invariants hold on re-read; no OOB found.
- Error-path leaks: xattr shared array, xattr prefixes, comp cfgs buffers,
  device table entries and symlink link all have matching free/unwind in
  the paths re-read. No leak claimed.

## 4. Duplicate gate — UNVERIFIED (blocked)

- `websearch` (lore/PatchWork/syzbot queries for `z_erofs_map_blocks_ext`,
  extent `lend`, LZ4 `outpages/inpages` overlap): all failed HTTP 402.
- lore.kernel.org direct fetch: Anubis bot-wall page, no search possible.
- PatchWork/syzbot: not reachable with the available tooling in this session.

Per instructions this is recorded as **UNVERIFIED**, not "no duplicates".
Re-run lore/PatchWork/syzbot searches for
`z_erofs_lz4_handle_overlap outpages inpages` and `EROFS extent plen EOF`
before submitting §1; drop it if a prior fix exists.

## 5. Verdict

Submit candidate §1 only (with the one-line guard above), after duplicate
re-check and QEMU confirmation on a crafted extent image. Score **4/5**.
