# Legacy filesystems fresh hunt — gfs2 / hfsplus / hfs (2026-12-09)

Snapshot audited (read-only): `D:\bugs-in-linux\linux`, commit `36727e33d` ("myri10ge: fix arm64 build error"),
`VERSION=7 PATCHLEVEL=4 SUBLEVEL=0 EXTRAVERSION=-rc6`. Scope read: `fs/gfs2/**`, `fs/hfsplus/**`, `fs/hfs/**` only.
No kernel build/run was performed in this Windows workspace; verification is static trace against the code cited
below, plus (candidate 2) the live syzbot bug page fetched on 2026-12-09. CI feasibility assumes the repo's
existing Linux-host QEMU harness (`ci/README.md`): build with the CONFIG named, install the mkfs tool named,
boot QEMU with the crafted image attached, run the trigger, and grep the serial log for the signature.

## Ranked summary

| Rank | Finding | Impact on crafted image | Confidence | CONFIG | mkfs / image tooling | CI-repro feasibility |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | GFS2: unchecked leaf `lf_depth` underflows `BIT(i_depth - lf_depth)` → readdir/dealloc infinite loop | Deterministic hang in `getdents`/`ls` (read-only mount suffices) | High (static) | `CONFIG_GFS2_FS` (built-in `lock_nolock`, no DLM needed) | `mkfs.gfs2` (gfs2-tools/gfs2-utils) to make skeleton, then patch one leaf block with python | **High**: mount `lock_nolock`, `ls` the crafted exhash dir, guest watchdog fires; or UBSAN shift report at `dir.c:1569` |
| 2 | HFS+: lock-order inversion `extents_lock -> alloc_mutex` vs `alloc_mutex -> alloc_file extents_lock` | Lockdep circular-locking report; real deadlock race under concurrent extend + bitmap scan | High for lockdep report (open syzbot bug, C repro), medium for hang | `CONFIG_HFSPLUS_FS` | `mkfs.hfsplus` (hfsprogs) skeleton; simplest is the existing syzbot disk image + C repro | **High** with syzbot repro/image; medium from scratch (needs alloc-file extent layout described below) |
| 3 | HFS (non-plus): `node_size` accepted up to 65536 but `hfs_bnode_write/copy/move/clear` only ever touch `node->page[0]` | Heap/page overflow (memory corruption) on any btree write past page 0 of a multi-page node | Medium-high (code unambiguous; crash signature variable) | `CONFIG_HFS_FS` | `mkfs.hfs` (hfsprogs) skeleton; catalog/extent files must be re-laid-out with 8192-byte nodes (python packer) | **Medium**: mount rw, sync/writeback a catalog record at offset >4096; expect KASAN/corruption/hang rather than one fixed oops line |

---

## Candidate 1 (rank 1): GFS2 unchecked on-disk leaf depth — infinite loop in readdir and in exhash dealloc

### Evidence (current code)

The directory inode's own depth is validated on read-in, including a minimum for exhash dirs:

- `fs/gfs2/glops.c:453-463`
  ```c
  depth = be16_to_cpu(str->di_depth);
  if (unlikely(depth > GFS2_DIR_MAX_DEPTH)) { ... return -EIO; }
  if ((ip->i_diskflags & GFS2_DIF_EXHASH) && depth < ilog2(sdp->sd_hash_ptrs)) { ... return -EIO; }
  ip->i_depth = (u8)depth;
  ```
- `fs/gfs2/ops_fstype.c:271-273`: `sd_hash_ptrs = (sb_bsize/2)/sizeof(u64)` — for a 4096-byte block
  filesystem that is 256, so a valid exhash directory has `i_depth >= 8`.

The leaf depth, by contrast, is never checked against `i_depth` (or anything):

- `fs/gfs2/dir.c:765-780` `get_leaf()` only checks the block is a leaf:
  ```c
  if (!error && gfs2_metatype_check(sdp, *bhp, GFS2_METATYPE_LF)) error = -EIO;
  ```
- `fs/gfs2/dir.c:1400-1404` (in `gfs2_dir_read_leaf()`):
  ```c
  if (leaves == 0)
      *depth = be16_to_cpu(lf->lf_depth);
  ```
- `fs/gfs2/dir.c:1562-1571` (`dir_e_read()`):
  ```c
  while (index < hsize) {
      error = gfs2_dir_read_leaf(inode, ctx, &copied, &depth, be64_to_cpu(lp[index]));
      if (error) break;
      len = BIT(dip->i_depth - depth);
      index = (index & ~(len - 1)) + len;
  }
  ```
- Identical pattern in `gfs2_dir_exhash_dealloc()` at `fs/gfs2/dir.c:2137-2146`:
  ```c
  len = BIT(dip->i_depth - be16_to_cpu(leaf->lf_depth));
  next_index = (index & ~(len - 1)) + len;
  ...
  index = next_index;
  ```

### Trace / consequence

Set the crafted leaf's `lf_depth = i_depth + 1` (e.g. 9 when `i_depth` is 8). Then
`dip->i_depth - depth` is `0xFFFFFFFF` (unsigned), so `BIT(0xFFFFFFFF)` is a shift by a huge amount:
undefined behaviour in C, and on x86-64 the shift count is masked / on arm64 the result is 0, so
`len` truncates to 0 either way (with `CONFIG_UBSAN_SHIFT` this already reports `dir.c:1569`).
With `len == 0`: `index = (index & ~(0-1)) + 0 = 0`. The `while (index < hsize)` loop never advances:

- Readdir path: each iteration re-reads the same leaf. If `lf_entries = 0`, `gfs2_dir_read_leaf`
  returns 0 immediately at `fs/gfs2/dir.c:1413-1414` (`if (!entries) return 0;`), so the loop is
  immediately tight. If entries are non-zero, `do_filldir_main()` skips them all once
  `off < ctx->pos` (`fs/gfs2/dir.c:1300-1313`) but still returns 0, so the loop repeats forever
  inside a single `getdents64` call — the reading task spins, never returns to userspace.
- Dealloc path: `next_index == 0`, `leaf_dealloc()` is called on the same leaf every iteration
  (`fs/gfs2/dir.c:2141-2146`); `rmdir`/truncate of the directory hangs.

### Image trigger outline

1. `mkfs.gfs2 -p lock_nolock` a small image (block size 4096), mount it `lock_nolock` in QEMU
   (the built-in nolock protocol in `fs/gfs2/ops_fstype.c:945-949` needs no DLM/cluster).
2. Create a directory with enough entries to become exhash (or hand-convert: set `GFS2_DIF_EXHASH`
   in the dinode, set `di_depth`/`di_size` to match hash-table size) so `gfs2_dir_read()` takes
   `dir_e_read()` (`fs/gfs2/dir.c:1592-1593`).
3. Point hash slot 0 at a leaf block whose `lf_depth = di_depth + 1`, `lf_entries = 0`, `lf_next = 0`,
   with a valid leaf meta header (so `gfs2_metatype_check` passes).
4. Mount (rw or ro — readdir is a read path) and run `ls -f <dir>` / a getdents loop. Expected:
   guest task hangs, serial log shows no progress; host watchdog kills QEMU. With UBSAN, signature is
   a shift-out-of-bounds report at `fs/gfs2/dir.c:1569`.

### Confidence / disproof attempts

High. I checked the two places validation could hide: `get_leaf()` (metatype only, `dir.c:774`) and
`gfs2_dinode_in()` (`glops.c:453-463`, validates only the *inode* depth, and only an upper bound plus
an exhash minimum — a crafted exhash inode with `di_depth=8` passes, while the leaf depth is a
separate on-disk field that is read at `dir.c:1401` with no comparison). `lf_depth` values the kernel
itself writes are always `<= i_depth` by construction, so legitimate images are unaffected by the fix.

### Fix sketch (not applied)

Validate in `gfs2_dir_read_leaf()` (first leaf) and in `gfs2_dir_exhash_dealloc()`:
`if (lf_depth > dip->i_depth) { gfs2_consist_inode(dip); return -EIO; }`, and defensively treat
`len == 0` as `-EIO` before advancing the index in both loops.

---

## Candidate 2 (rank 2): HFS+ circular locking between `extents_lock` and `alloc_mutex` in block allocation

### Evidence (current code)

Order A — per-inode `extents_lock`, then `alloc_mutex`:

- `fs/hfsplus/extents.c:457`: `mutex_lock(&hip->extents_lock);` (in `hfsplus_file_extend()`)
- `fs/hfsplus/extents.c:468`: `start = hfsplus_block_allocate(sb, sbi->total_blocks, goal, &len);`
  (called with the extents lock held; also the retry at `:470`)
- `fs/hfsplus/bitmap.c:35-37` (in `hfsplus_block_allocate()`):
  ```c
  mutex_lock(&sbi->alloc_mutex);
  mapping = sbi->alloc_file->i_mapping;
  page = read_mapping_page(mapping, offset / PAGE_CACHE_BITS, NULL);
  ```

Order B — `alloc_mutex`, then the allocation file's `extents_lock`: reading the allocation bitmap
goes through the alloc file's address space ops (`fs/hfsplus/super.c:41-44` sets `&hfsplus_aops` for
`HFSPLUS_ALLOC_CNID`; `fs/hfsplus/inode.c:208-218` wires `.read_folio` → `hfsplus_read_folio` →
`block_read_full_folio(folio, hfsplus_get_block)` at `inode.c:28`), and `hfsplus_get_block()` takes
that inode's extents lock whenever the block is not in the first extents:

- `fs/hfsplus/extents.c:256-264`
  ```c
  if (ablock < hip->first_blocks) { dblock = ...; goto done; }
  ...
  mutex_lock(&hip->extents_lock);
  ```
- `fs/hfsplus/extents.c:272`: `res = hfsplus_ext_read_extent(inode, ablock);` — and
  `__hfsplus_ext_cache_extent()` (`extents.c:189-193`) first *writes out* a dirty cached extent, whose
  insert path reserves btree space via `hfs_btree.c:514-515` `hfsplus_file_extend(tree inode)` →
  `hfsplus_block_allocate()` → waits on `alloc_mutex`, all while still holding the alloc file's
  `extents_lock` from `extents.c:264`.

So one thread can hold `alloc_mutex` (inside `hfsplus_block_allocate`, reading the alloc bitmap page
beyond the alloc file's first extents) and block on the alloc file's `extents_lock`, while another
thread holds that same `extents_lock` (inside `hfsplus_get_block` → dirty-extent write-out →
`hfsplus_file_extend` of the extents tree) and blocks on `alloc_mutex`. That is a genuine AB-BA cycle
on the *same* mutex instance (the alloc file's), not merely a lockdep class artefact.

### External corroboration

Syzbot tracks this as open upstream bug `possible deadlock in hfsplus_block_allocate`
(extid `b6ccd31787585244a855`, first reported 2022-11-29, still crashing in the fetched page's crash
list in 2026, with both syz and C repros and a disk image). Its sample report is the same two orders:
`hfsplus_block_allocate+0xa9 fs/hfsplus/bitmap.c:35` trying to acquire `&sbi->alloc_mutex` while
holding `&HFSPLUS_I(inode)->extents_lock` at `hfsplus_file_extend+0x21c fs/hfsplus/extents.c:457`,
against the chain through `hfsplus_get_block+0x391 fs/hfsplus/extents.c:264` reached from
`hfsplus_block_allocate+0xf7 fs/hfsplus/bitmap.c:37` — matching the current line numbers above.
The added value here is the concrete same-instance cycle through the alloc file's dirty cached extent.

### Image / runtime trigger outline

Use the syzbot image + C repro (mount rw, concurrent `mkdir` — which creates the attributes file via
`hfsplus_create_attributes_file` → `hfsplus_file_extend` at `fs/hfsplus/xattr.c:277` — and file writes
that extend other files). From scratch, the needed layout is: alloc file whose bitmap spans beyond its
first extents (so `extents.c:256` does not short-circuit), plus a dirty cached alloc-file extent so
order B reaches the btree write-out. Under `CONFIG_PROVEN_LOCKING=y` the lockdep report alone is a
deterministic-enough CI signature (grep serial log for `possible circular locking dependency` +
`hfsplus_block_allocate`); the actual hang needs the race to close.

### Confidence / disproof attempts

High that the lockdep report reproduces (457 syzbot crashes, still open); medium-high that it is a
true deadlock (needs the beyond-first-extents + dirty-cached-extent conditions; per-inode lock
instances otherwise make some reported chains class-level only).

### Fix sketch (not applied)

Break one order: in `hfsplus_file_extend()`, drop `extents_lock` around `hfsplus_block_allocate()`
(reacquire and revalidate `alloc_blocks`/`cached_*` afterwards), or make the alloc-bitmap read in
`hfsplus_block_allocate()` not take the alloc file's `extents_lock` while `alloc_mutex` is held
(e.g. pre-cache the alloc file's extents under `alloc_mutex` at open). Any fix must keep a single
global order between `alloc_mutex` and every `extents_lock`.

---

## Candidate 3 (rank 3): HFS (non-plus) multi-page bnode writes overflow page 0

### Evidence (current code)

Mount-time validation accepts any power-of-two node size, with no upper bound:

- `fs/hfs/btree.c:244-248`: only `if (!is_power_of_2(size)) goto fail_folio;` and
  `if (!tree->node_count) goto fail_folio;` (`size` is the on-disk `be16` node size, `btree.c:240`).
- `fs/hfs/btree.c:268-269`: `tree->pages_per_bnode = (tree->node_size + PAGE_SIZE - 1) >> PAGE_SHIFT;`
  — so a crafted `node_size` of 8192/65536 yields 2/16 pages per node, and the read path honours that.

The read helpers are multi-page aware — `fs/hfs/bnode.c:45-55` iterates `pagenum` up to
`pages_per_bnode` — but the write helpers are not:

- `fs/hfs/bnode.c:95-118` `hfs_bnode_write()`: `page = node->page[0]; memcpy_to_page(page, off, buf, len);`
  where `off += node->page_offset` and `len` was only capped to the *node* bound:
  `check_and_correct_requested_length()` (`fs/hfs/btree.h:170-189`) caps to `node_size - off`, never to
  `PAGE_SIZE - off`.
- `fs/hfs/bnode.c:133-156` `hfs_bnode_clear()`: `page = node->page[0]; memzero_page(page, off, len);`
- `fs/hfs/bnode.c:158-177` `hfs_bnode_copy()`: both pages hard-wired to `->page[0]`, then
  `memcpy_page(dst_page, dst, src_page, src, len)`.
- `fs/hfs/bnode.c:179-198` `hfs_bnode_move()`: `page = node->page[0]`, `memmove(ptr + dst, ptr + src, len)`.

Concrete reachable overflows with `node_size = 8192` on a 4096-byte-page kernel:

- `fs/hfs/btree.c:379`: `hfs_bnode_clear(node, 0, tree->node_size)` in `hfs_bmap_new_bmap()` zeroes
  8192 bytes into page 0.
- `fs/hfs/btree.c:388-389`: `hfs_bnode_write_u16(node, tree->node_size - 2, 14)` writes at page offset
  8190 of a 4096-byte page.
- `fs/hfs/inode.c:524-552` (`hfs_write_inode`): `hfs_bnode_write(fd.bnode, &rec, fd.entryoffset,
  sizeof(...))` — `entryoffset` is validated only against `node_size` by the bnode-find loop
  (`fs/hfs/bnode.c:426-443`), so a catalog record placed at offset >4096 lands the write past page 0.

The HFS+ sibling was fixed for exactly this: `fs/hfsplus/bnode.c:96-129` (`hfsplus_bnode_write`) loops
over pages with `pagep++`, and `fs/hfs/inode.c:101-113` (`hfs_release_folio`) already special-cases
`tree->node_size >= PAGE_SIZE`, confirming multi-page nodes are an anticipated configuration.

### Trace / consequence

On a crafted HFS image with `node_size` 8192 (header patched, catalog/extent files laid out with
8192-byte nodes whose record-offset tables pass `hfs_bnode_find` validation at `bnode.c:430-443`),
mount rw and trigger any catalog/tree mutation whose record sits past byte 4096 — e.g. writeback of a
file inode (`hfs_write_inode`, `inode.c:551-552`), a btree split that allocates a new bitmap node
(`btree.c:379`), or node deletion (`hfs_bnode_put` → `hfs_bnode_clear(node, 0, node_size)` at
`bnode.c:535`). Each copies/zeroes up to `node_size` bytes into an order-0 page: heap/page corruption
past the page end, surfacing as KASAN reports, corrupted adjacent pages, or a later oops/hang.

### Confidence / disproof attempts

Medium-high. Disproof check: is `node_size > PAGE_SIZE` rejected anywhere else? `hfs_btree_open`
(`fs/hfs/btree.c:244-269`) is the only gate and it checks power-of-two only; `hfs_bnode_create`
(`fs/hfs/bnode.c:490-496`) even zeroes all `pages_per_bnode` pages correctly, so the write-side
page[0] assumption is simply unported. The less deterministic part is the crash signature (overflow
into a neighbouring buddy page is corruption, not always an immediate fault), which is why this ranks
third despite the unambiguous code mismatch.

### Fix sketch (not applied)

Either bound `node_size` at mount (reject `> PAGE_SIZE` for HFS, mirroring the HFS+ range check at
`fs/hfsplus/btree.c:367-373`), or — preferably, since multi-page nodes are already supported on the
read side — rewrite `hfs_bnode_write/clear/copy/move` to walk `node->page[]` exactly as
`hfsplus_bnode_write` (`fs/hfsplus/bnode.c:96-129`) and `hfs_bnode_read` (`fs/hfs/bnode.c:45-55`) do.

---

## Notes

- Candidates were chosen for deterministic crafted-image triggers (mount + one syscall) over
  fuzzer-only races; candidate 2 is the exception, kept because a public C repro + image already
  exists and the lockdep signature is CI-checkable without the race closing.
- Checked and *not* reported (looked hardened in current tree): GFS2 rgrp bitmap geometry
  (`fs/gfs2/rgrp.c:771-794` validates `rd_data0+rd_data` overflow, `rd_bitbytes`, and `rd_length`
  against device size before allocating `rd_bits`); HFS+ bnode/brec record validation
  (`fs/hfsplus/hfsplus_fs.h:592-659`, `fs/hfsplus/bnode.c:592-608`); HFS volume-bitmap search bounds
  (`fs/hfs/bitmap.c` — `goal`/`fs_ablocks` are `u16`, bitmap allocation is exactly 8192 bytes, and
  `len` is capped by `size - start`, so the unbounded-looking write loop stays inside the allocation).
- No files in the kernel tree were modified; fixes above are sketches only.
