# Squashfs hunt — 2026-12-15

Scope audited: `linux/fs/squashfs/` only (kernel tree read-only; no
build/run performed per task constraint). All line numbers below were
re-read and confirmed in the current tree after identifying each issue.

Duplicate gate: **UNVERIFIED for both candidates** — lore.kernel.org and
Patchwork returned Anubis bot pages, DuckDuckGo returned a bot
challenge, the websearch tool returned HTTP 402 for all queries, and
the syzbot dashboard root returned 404. No duplicate could be confirmed
or excluded; do not submit until a human re-checks lore/PatchWork/syzbot.

| # | Title | File:line (root cause) | Score |
|---|-------|------------------------|-------|
| 1 | 64-bit overflow bypasses `bytes_used` checks in `squashfs_read_data()` (+ fragment table check) | `block.c:315`, `block.c:351-352`, `fragment.c:74` | 2/5 |
| 2 | `squashfs_read_table()` short/partial copy returned as success → uninitialized index-table tail used as fragment/id/xattr/lookup entries | `cache.c:541-550` | 3/5 |

No 4–5/5 deterministic kernel-memory OOB was found in scope. The
classic fixed-buffer paths are guarded (see "Checked, not findings").

---

## 1. [2/5] 64-bit overflow in `bytes_used` bounds checks (`block.c`, `fragment.c`)

### Root cause (re-read confirmed)

`fs/squashfs/block.c:315`:

```c
if (index + 2 > msblk->bytes_used) {
```

`fs/squashfs/block.c:351-352`:

```c
if (length <= 0 || length > output->length ||
        (index + length) > msblk->bytes_used) {
```

Both additions are on `u64 index` (disk-controlled) + `int length`.
Near `U64_MAX` the sum wraps to a small value that is `<= bytes_used`,
so the check that is supposed to keep reads inside the filesystem
(comment at `super.c:215-220`) passes. The overflowed `index` is then
used at `block.c:360` in `squashfs_bio_read()`, whose
`round_down/round_up`/sector arithmetic (`block.c:221-235`) is fed a
near-`2^64` offset and produces a huge `bi_sector`.

The same additive pattern exists at `fs/squashfs/fragment.c:74`:

```c
if (fragment_table_start + length > next_table)
```

(wraps when `fragment_table_start` is near `U64_MAX`), unlike the
id/xattr/inode-lookup readers which use subtraction equality checks.

### Crafted-image reachability

Two independent reaches, both mount/post-mount with a normal `cat`/`ls`:

1. **Fragment metadata walk.** `fragment.c:48` takes
   `msblk->fragment_index[block]` with no per-entry validation — the
   mount-time reader at `fragment.c:83-86` validates only `table[0]`
   (`< fragment_table_start`), unlike `id.c`/`xattr_id.c`/`export.c`
   which validate every entry's monotonicity/spacing. Poison
   `fragment_index[block>0] = 0xffffffffffffffff`; a REG/LREG inode
   referencing a fragment in that block calls
   `squashfs_frag_lookup()` (`inode.c:159` / `inode.c:215`) →
   `squashfs_read_metadata()` → `squashfs_read_data()` metadata path
   (`index + 2` wraps to 1).
2. **Fragment data block.** `fragment_entry.start_block` is a raw
   `__le64` stored unchecked at `fragment.c:55` →
   `inode.c:174-177`/`234-237`. Set it to e.g. `2^64-8` with a
   16-byte compressed fragment size; reading the file tail reaches
   `squashfs_get_fragment()` (`file.c:439-441`) →
   datablock path at `block.c:351` (sum wraps to 8).

Arithmetic spot-check (offline Python, devblk=1024, PAGE=4096,
`index=2^64-8`, `length=16`): check passes (wrapped sum 8);
`squashfs_bio_read()` computes a truncated `total_len=2048`,
`page_count=2`, and `bi_sector=0x7ffffffffffffe`.

### Impact / why only 2/5

The intended invariant "no read beyond `bytes_used`" is defeated and a
BIO with an astronomical sector is submitted. In practice the block
layer's device bounds check should reject it with `-EIO`, so **no
kernel-memory OOB is proven** — this is a sanitizer-check bypass /
hardening bug, deterministic to trigger (huge-sector BIO + read error
on a crafted image), not a demonstrated memory corruption.

### Proposed fix (not applied)

Overflow-safe forms, e.g. in `squashfs_read_data()`:

```c
if (index > msblk->bytes_used || 2 > msblk->bytes_used - index)
        ...
if (length <= 0 || length > output->length ||
    index > msblk->bytes_used || length > msblk->bytes_used - index)
```

and in `squashfs_read_fragment_index_table()`:
`fragment_table_start > next_table || length > next_table - fragment_table_start`.
(`bytes_used` is already validated `0 <= bytes_used <= bdev_nr_bytes`
at `super.c:259-261` before these are reachable post-mount.)

---

## 2. [3/5] `squashfs_read_table()` accepts short copies → uninitialized table contents used (`cache.c`)

### Root cause (re-read confirmed)

`fs/squashfs/cache.c:522` allocates the table with plain
`kmalloc(length, …)` (uninitialized). At `cache.c:541-542` it forces
an uncompressed read by OR-ing the datablock flag:

```c
res = squashfs_read_data(sb, block, length |
        SQUASHFS_COMPRESSED_BIT_BLOCK, NULL, actor);
```

`SQUASHFS_COMPRESSED_BIT_BLOCK` is `(1 << 24)`
(`squashfs_fs.h:113`) and `squashfs_read_data()` masks it back out
with `SQUASHFS_COMPRESSED_SIZE_BLOCK` (`squashfs_fs.h:115-116`,
applied at `block.c:304`). For any table `length` whose bit 24 is
already set — i.e. lengths in `[16MiB, 32MiB)`, `[48MiB, 64MiB)`, … —
the OR is a no-op and the mask **subtracts 16MiB**: only
`length - 16MiB` bytes are copied. `cache.c:547` checks only
`res < 0`; a short positive `res` is returned as success at
`cache.c:550`, leaving the tail of the kmalloc'd table
uninitialized, to be consumed by the caller.

Reachable lengths: fragment index bytes
(`SQUASHFS_FRAGMENT_INDEX_BYTES`, `squashfs_fs.h:151-152`) exceed
16MiB once `fragments > ~1.07e9` (field is a plain `__le32` in the
superblock, `super.c:295`); the same applies to inode-lookup
(`export.c:118`) and xattr-id (`xattr_id.c:82`) index tables. All
lengths are bound to the (crafted, sparse-file-backed) device size by
the `next_table` chain checks, so a ~17–18 MiB crafted image suffices.
(The exact-16MiB case masks to 0 and is cleanly rejected at
`block.c:351`; choose `16MiB + 8` so 8 bytes copy and `table[0]`
passes the `fragment.c:83` check.)

### Impact

The uninitialized tail is read as index entries: `fragment.c:48`
uses it as a metadata `start_block` (feeding candidate 1's walk), and
the id/xattr/lookup-table validators (`id.c:96-112`,
`xattr_id.c:108-129`, `export.c:151-169`) loop over uninitialized
values. With CONFIG_KMSAN this is a clean uninitialized-read report;
without it, mount accept/reject and later fragment lookups depend on
heap contents (fresh large kmalloc pages are typically zero, which
the fragment reader — validating only `table[0]` — tolerates).
No out-of-allocation access: allocation is `length` bytes and entry
indices are bounded by the same length formulae.

### Proposed fix (not applied)

In `squashfs_read_table()` (`cache.c:547`), treat a short read as an
error:

```c
if (res < 0 || res != length)
        goto failed;   /* with res = -EIO */
```

Optionally also reject `length & SQUASHFS_COMPRESSED_BIT_BLOCK` up
front, since a length with bit 24 set cannot be represented in the
flags+24-bit-size encoding this helper synthesizes.

---

## Checked, not findings (re-read)

- `inode.c` REG/LREG `fragment_offset` is stored unchecked
  (`inode.c:158,214`), but all consumers go through
  `squashfs_copy_data()` (`cache.c:409`, bounded by `entry->length`)
  or fail on short copies (`file.c:536-537`); huge/negative offsets
  degrade to zero-fill/`-EIO`, not OOB.
- Xattr: `name_size` (u16) is bounded by `rest`/exact-size `target`
  (`xattr.c:62,116,136`); `vsize` >2^31 becomes negative and is
  rejected either by the `vsize > buffer_size` comparison
  (`xattr.c:173`) or by `length < 0` in `squashfs_read_metadata()`
  (`cache.c:446-447`) on skip paths.
- Directory walks: entry/index `size` is capped at
  `SQUASHFS_NAME_LEN` before writing into the `+256+1` buffers
  (`dir.c:176-183`, `namei.c:87-96,177-184`); `dir_count` capped at
  `SQUASHFS_DIR_COUNT` (`dir.c:162-165`, `namei.c:163-166`).
- Symlink: `symlink_size > PAGE_SIZE` rejected (`inode.c:309-312`).
- Decompressor buffers: `block.c:351` rejects compressed inputs
  larger than `output->length`; LZ4/LZO stream buffers are sized
  `max(block_size, SQUASHFS_METADATA_SIZE)` (`lz4_wrapper.c:60-63`,
  `lzo_wrapper.c:35-38`) and every compressed caller passes
  `output->length` ≤ that bound (metadata 8KiB, datablock/frag
  `block_size`, comp-opts one page). `squashfs_read_table()` reads
  are forced uncompressed, so no decompressor output-length bypass
  there (candidate 2 is the encoding collision instead).
- XZ comp-opts: dictionary size shape-checked and non-positive
  values short-circuit before the `1 << n` tests (`xz_wrapper.c:58-66`);
  a crafted ~1.5GiB dict is an allocation-size DoS proportional to a
  documented format option, with `-ENOMEM` handled — not scored.
- LREG `sparse` > `file_size` and xattr `size==0` only corrupt
  `i_blocks` statistics (`inode.c:231-232,440-441`); cosmetic.
- `SQUASHFS_FRAGMENT_CACHE_SIZE=0` would NULL the fragment cache,
  but that is a kernel-config choice, not image-reachable — excluded.

## Method / limits

Static audit of all 30 files in `fs/squashfs/`; exact lines re-read
for both candidates. No kernel build/run/QEMU execution was performed
(task constraint), so trigger steps are deterministic from the code
paths but **runtime-unverified**; candidate 1's arithmetic was
spot-checked offline. Duplicate status for both: **UNVERIFIED**
(search infrastructure blocked as recorded above) — a human must
re-run the lore/PatchWork/syzbot gate before submission.
