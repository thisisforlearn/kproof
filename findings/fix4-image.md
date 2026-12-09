# fix4-image: forensic dissection of the embedded f2fs image (agent B)

Date: 2026-12-09. Read-only python (`struct`/`zlib`) against
`linux/include/linux/f2fs_fs.h` + `linux/fs/f2fs/{inode,node,segment,checkpoint,dir}.c`
in this tree. Scratch (extractor/parser scripts, extracted image, JSON dumps):
`artifacts/fix4-image/` only (`parse.py`, `parse2.py`, `parse3.py`, `parse4.py`,
`parse_final.py`, `image.img`, `blob.z`). No kernel/repo files modified.

## 1. Extraction (exact)

Method (`artifacts/fix4-image/parse.py`): in the C source, find the
`memcpy((void*)0x200000006000, …)` for the `syz_mount_image` image argument,
collect every adjacent `"\xNN…"` string literal until the terminating
`21758);`, decode the C escapes byte-by-byte (`\xNN`, octal, `\"`, `\\`, …;
all blob literals are `\xNN`), and `zlib`-decompress (stream starts `78 9c`).

| source | memcpy line | dst line | literal lines | len line | compressed len | sha256(compressed) |
|---|---|---|---|---|---|---|
| `ci/repro/f2fs-repro.c` | 953 | 954–955 | 955–2234 | 2235 (`21758);`) | 21758 (`0x54fe`) | `96314db824906c8b190778c5dfdebbff9f8a72fadc3ac805192c432e0567c2ea` |
| `artifacts/f2fs-repro.c` | ~917 | 918 | 919–2198 | 2199 (`21758);`) | 21758 | identical (`True`) |

The call is `ci/repro/f2fs-repro.c:2236-2238`
(`syz_mount_image(…, size=0x54fe, img=0x200000006000)`).

Decompressed output (`artifacts/fix4-image/image.img`):

- size **20,699,119 bytes** = 5053.50 blocks of 4096 = **40,427.97 512-B sectors**
  → loop capacity `floor = 40427` sectors, exactly the guest log
  ("capacity 40427 ≈ 20 MB"). `zlib` EOF reached, `unused_data = 0`.
- sha256 **`e359d0b6446f31c60f8b060b7e77ba9e880aab20c8a0b2b9908096f57852f530`**
- last non-zero byte at 18,898,942 (inside block 4611's neighbour region;
  blocks ≥4614 through EOF are zero, EOF at block 5053.49).

**Truncation trap:** the superblock claims 16384 blocks (64 MiB, see §2), but
the embedded decompressed image ends at block 5053. Blocks the SB layout
references at 5633+ (root dentry block, `file3` data) are **beyond EOF / beyond
the loop device** in the guest. This dominates reachability (§4) but not
NAT/node validity (§3).

## 2. On-disk parse

### 2.1 Superblock (`f2fs_super_block` @ 0x400, `F2FS_SUPER_OFFSET=1024`)

| field | value |
|---|---|
| magic | `0xF2F52010` ✔ |
| major/minor | 1 / 14 |
| log_sectorsize / per_block / blocksize | 9 / 3 / 12 → 512 B / 8 / **4096 B** |
| log_blocks_per_seg | 9 → **512 blocks/segment** (2 MiB) |
| segs_per_sec / secs_per_zone | 1 / 1 |
| checksum_offset (SB) | 0 |
| block_count | **16384 blocks = 67,108,864 B (64 MiB)** (but see truncation above) |
| section_count / segment_count | 24 / 31 |
| segment_count_ckpt / sit / nat / ssa / main | 2 / 2 / 2 / 1 / 24 |
| segment0_blkaddr | 512 |
| cp_blkaddr / sit_blkaddr / nat_blkaddr / ssa_blkaddr / main_blkaddr | **512 / 1536 / 2560 / 3584 / 4096** |
| root_ino / node_ino / meta_ino | 3 / 1 / 2 |
| extension_count / cp_payload / feature | 37 / 0 / `0x0` |
| version string | `Linux version 5.18.16-1rodete4-amd64 …` (mkfs/kernel vintage) |
| qf_ino[3] | 0,0,0 |

Derived (`super.c:4508-4521`, `node.c:3388-3394`):
`NAT_ENTRY_PER_BLOCK = 4096/9 = 455`;
logical NAT segments `segment_count_nat/2 = 1` → `nat_blocks = 512`,
**`max_nid = 455×512 = 232,960`** nids (0…232959);
`total_node_count` numeric = 232,960 by the `super.c:4519` formula.
Checkpoint (below) claims `valid_node_count = valid_inode_count = 7`.

### 2.2 Checkpoint area — prior "invalid CP CRC / version 48b305e4" tested

CP packs are 512-block segments apart (`cp_blkaddr` 512 and 1024).
Kernel validation (`checkpoint.c:1136-1207 validate_checkpoint`): a pack is
valid only if **both** its first block (at `cp_blkaddr`) and its last block
(`+cp_pack_total_block_count-1`) pass CRC **and** carry the same
`checkpoint_ver`. CRC = `crc32_le` (raw, no final XOR) seeded with the SB
magic `0xF2F52010`, over the block excluding the 4-byte CRC at
`checksum_offset=4092` (`f2fs.h:2225-2238`, `checkpoint.c:1121-1134`;
replicated bit-exact in python — the binascii variant does **not** match).

| pack | first blk | ver | flags | first CRC stored/calc | last blk | last CRC stored/calc | valid? |
|---|---|---|---|---|---|---|---|
| 1 | 512 | `0x48b305e5` | `0x1c5` | `8e1f80b4` / `8e1f80b4` ✔ | 517 | `8e1f80b4` / **`70cfd29d` ✘** | **NO** |
| 2 | 1024 | `0x48b305e4` | `0x0c5` | `47a382d2` / `47a382d2` ✔ | 1029 | `47a382d2` / `47a382d2` ✔ | **YES** |

- The fsck excerpt in `findings/fresh-f2fs.md:76-77` is reproduced **exactly**:
  `Invalid CP CRC: offset:4092, crc:0x8e1f80b4, calc:0x70cfd29d` = pack 1 last
  block (517). Cause: pack-1 first vs last block differ in **exactly one byte**
  (offset 23, top byte of `valid_block_count`: `0x00`→`0x10`, making it
  `0x10_00000000000b`-ish). One-byte mutation, CRC mismatch.
- Under **this tree's** `validate_checkpoint`, pack 1 is rejected and pack 2
  (`ver = 0x48b305e4`, flags `0xc5` = umount‖compact‖crc‖nat_bits) is selected.
  This **confirms** the prior claim "checkpoint version 0x48b305e4" for the
  fsck/kernel-in-this-tree view. (The "mounted … = 48b305e5" line quoted in
  `fresh-f2fs.md:64` from a newer syzbot guest is **not** reproducible with
  this tree's validation; it presumably reflects a different kernel/image.
  Immaterial: see below.)
- Pack 1 and pack 2 effective state is otherwise **identical** (verified
  byte-level): same `cp_pack_total_block_count=6`, `cp_pack_start_sum=1`,
  counts, curseg segnos/blkoffs, NAT version bitmap (all zero), compact
  summaries, SIT journal, `n_nats=0`. They differ only in version, CRC,
  the `CP_TRIMMED_FLAG (0x100)` bit in pack 1 flags, and that one mutated byte.
  So whichever pack a given kernel picks, the NAT/SIT/inode state below is
  unchanged. (`cur_segno`s: node `[0,1,2,∞…]`, blkoff `[3,6,0,…]`;
  data `[3,11,5,∞…]`, blkoff `[5,0,0,…]`; `next_free_nid = 10`;
  `valid_node = valid_inode = 7`; `user_block_count = 4096`, `valid_block_count = 11`.)

### 2.3 NAT (effective entries, nid 0…16)

Constants (`f2fs_fs.h:23-25`): `NULL_ADDR = 0`, `NEW_ADDR = (block_t)-1 = 0xFFFFFFFF`,
`COMPRESS_ADDR = -2`. Entry = `{u8 ver; le32 ino; le32 block_addr}` (9 B,
`f2fs_fs.h:393-397`).

Effective NAT resolution at mount, per `node.c:577-647` (`f2fs_get_node_info`):
(1) NAT cache (empty at mount) → (2) **CURSEG_HOT_DATA journal** → (3) on-disk
NAT block via `current_nat_addr` (`node.h:209-230`), which selects between the
two segment copies using bit `block_off` of the CP NAT version bitmap.

For this image, with pack 2 selected:

- NAT version bitmap (`__bitmap_ptr`, `f2fs.h:2962-2988`; no large-bitmap flag,
  `cp_payload=0` → NAT bitmap at CP+192+`sit_ver_bitmap_bytesize(64)`):
  **64 bytes, all zero** → bit 0 = 0 → block_off 0 uses copy at `nat_blkaddr+0 = 2560`.
- Compact summaries (`CP_COMPACT_SUM_FLAG` set; `segment.c:4483-4545`):
  start_sum_block = 1024+1 = 1025. HOT_DATA journal: **`n_nats = 0`** (no NAT
  overrides). COLD_DATA journal: `n_sits = 6` (§2.5). Pack 1 identical.
- The alternate NAT copy at 3072 differs from the effective copy in **one
  entry only**: nid 8 (`0x1203` stale vs effective `0x1205`). Trap avoided by
  the bitmap bit being 0 (§3).

Effective NAT (`nat_blkaddr` copy @2560, journal empty):

| nid | ver | ino | blkaddr | class |
|---|---|---|---|---|
| 0 | 0 | 0 | `0x00000000` | NULL_ADDR, reserved/unused |
| 1 | 0 | 1 | `0x00000001` | special node inode (blk 1) |
| 2 | 0 | 2 | `0x00000001` | special meta inode (blk 1) |
| 3 | 0 | 3 | `0x00001001` (4097) | **valid** (root) |
| 4 | 0 | 4 | `0x00001002` (4098) | **valid** |
| 5 | 0 | 5 | `0x00001200` (4608) | **valid** |
| 6 | 0 | 6 | `0x00001201` (4609) | **valid** |
| 7 | 0 | 7 | `0x00001202` (4610) | **valid** |
| 8 | 0 | 8 | `0x00001205` (4613) | **valid** (eff. copy; alt copy `0x1203`=4611 is stale/zero) |
| 9 | 0 | 9 | `0x00001204` (4612) | **valid** |
| 10–16 | 0 | 0 | `0x00000000` | NULL_ADDR, free (10 is first free nid, §5) |

Full-effective-NAT scan (all 512 logical blocks × 455, journal applied):
**exactly 9 non-NULL/NEW entries (nid 1–9 above), 0 NEW_ADDR anywhere,
0 entries with `blkaddr=NULL ∧ ino≠0`.** This **refutes** reading
"NAT entries 4–9 unreachable (`blkaddr:0x1002, 0x1200, …`)" (`fresh-f2fs.md:81-83`)
as a NAT corruption: those blkaddrs are precisely the valid values above.
"Unreachable" in fsck must mean directory-traversal reachability (see §2.4/§4).

### 2.4 Inodes and directory entries

Node footer is **24 bytes** at `block_end-24` (`{nid,ino,flag,cp_ver,next}`,
`f2fs_fs.h:267-273`); `i_nid[5]` at `BS-24-20`. Footer scan of the whole
decompressed image finds exactly 7 inode node blocks: **nid/ino 3,4,5,6,7,8,9**
(inode count 7 = CP `valid_inode_count` ✔), all with `footer.nid == footer.ino`,
flag 0 (dirs, offset 0) or 1 (files, offset 0 after `>>3`):

| nid/ino | node blk | mode | i_inline | i_links | i_size | i_blocks | i_pino | i_name (SPOR) | i_current_depth / i_xattr_nid / i_dir_level | footer (nid,ino,flag,cp_ver,next) |
|---|---|---|---|---|---|---|---|---|---|---|
| 3 | 4097 `0x1001` | `040755` dir | `0x00` | **3** | 4096 | 2 | 0 | — | **4294967295** / **255** / 29 | (3,3,0,`0x48b305e1`,4098) |
| 4 | 4098 `0x1002` | `040755` dir | `0x05` inl-xattr+dentry | 2 | 3488 | 1 | 3 | `file0` | 0 / 0 / 0 | (4,4,0,`0x48b305e1`,4099) |
| 5 | 4608 `0x1200` | `0100406` reg | `0x0b` inl-xattr+data+exist | 1 | 1050 | 1 | 4 | `file0` | — / 0 / 0 | (5,5,1,`0x48b305e1`,4609) |
| 6 | 4609 `0x1201` | `0120777` symlink | `0x0b` | 1 | 39 | 1 | 4 | `file1` | — / 0 / 0 | (6,6,1,`0x48b305e1`,4736) |
| 7 | 4610 `0x1202` | `0100755` reg | `0x0b` | 1 | 10 | 1 | 3 | `file1` | — / 0 / 0 | (7,7,1,`0x48b305e1`,4611) |
| 8 | 4613 `0x1205` | `0100755` reg | `0x01` inl-xattr only | **2** | 9000 | 4 | 3 | `file3` | — / 0 / 0 | (8,8,1,`0x4e0ab06a48b305e2`†,4614) |
| 9 | 4612 `0x1204` | `0100755` reg | `0x0b` | 1 | 100 | 1 | 3 | `file.cold` | — / 0 / 0 | (9,9,1,`0x2e1`†,4608) |

† `cp_ver` garbage (nid 8 high half, nid 9 whole) — **ignored** by footer sanity
(§3). `i_addr[0..]`: root `[5633,0,…]`; nid 8 `[5634,5635,5636,0,…]` (9000 B,
not inline); others `i_nid = [0,0,0,0,0]`, `i_ext` all zero except nid 8
`(fofs0, blk5634, len3)`. SB `feature=0` ⇒ no extra-attr, no inode checksum,
no compression ⇒ `i_addr` at offset 360, no extra-isize shift.

Inline data (at `i_addr+1` le32 reserved, `f2fs.h:3766-3772`):
nid5 = 1050 B of repeated `syzkaller` (with one `\x1f` byte injected);
nid6 = `/tmp/syz-imagegen4217138558/file0/file0` (39 B symlink target);
nid7 = `syzkallers` (10 B); nid9 = 100 B of `syzkaller…`.

**Root directory (ino 3) — direct parse impossible, inferred entries:**
Root is *not* inline (`i_inline=0`, `i_size=4096`), so its dentries live in its
data block `i_addr[0] = 5633`, which is **beyond decompressed EOF (5053 blocks)
and beyond the 40427-sector loop device** (§1). No copy exists elsewhere in the
image (string/footer scans find no other dentry block). Root filenames below are
therefore reconstructed from each child's on-disk `i_pino`+`i_name` (the SPOR
recovery fields, `f2fs_fs.h:319-321`), cross-checked with link counts:

| root entry (inferred) | ino/nid | evidence |
|---|---|---|
| `.` / `..` | 3 / 3 | root self-parent (pino 0) |
| `file0` (dir) | 4 | nid4 `i_pino=3, i_name=file0`, mode dir ⇒ root `i_links` 3 = 2+1 subdir ✔ |
| `file1` (reg) | 7 | nid7 `i_pino=3, i_name=file1` |
| `file3` (reg) | 8 | nid8 `i_pino=3, i_name=file3` (note `i_links=2`: a 2nd hardlink name, if any, was in the missing block 5633 — undeterminable here) |
| `file.cold` (reg) | 9 | nid9 `i_pino=3, i_name=file.cold` |

This **does not reproduce** the fsck claim "`i_links: 3, real links: 2`"
(`fresh-f2fs.md:79-80`): from the embedded image's own child records the real
count is 3. fsck's "real 2" presumably came from traversing the (corrupted-depth)
root in the full 64 MiB image; it cannot be re-derived from the truncated
embedded image. Root corruptions confirmed directly: `i_current_depth =
4294967295` (matches guest `Corrupted max_depth of 3: 4294967295`,
`dir.c:376-381`), `i_xattr_nid = 255` (matches fsck `nid[0xff] ino is 0` —
NAT[255] is NULL), `i_dir_level = 29`.

**Subdir `file0` (ino 4) — direct inline-dentry parse** (correct constants:
`DEF_ADDRS_PER_INODE = (4096-360-20-24)/4 = 923`; inline-xattr default 50 for
inline-dentry inodes, `inode.c:478-480`; `MAX_INLINE_DATA = (923-50-1)×4 =
3488` = `i_size` ✔; NR=182, bitmap 23 B, reserved 7 B, dentry@inode+394,
filenames@inode+2396):

| slot | hash | ino | type | name |
|---|---|---|---|---|
| 0 | 0 | 4 | 2 dir | `.` |
| 1 | 0 | 3 | 2 dir | `..` |
| 2 | `0xed13814a` | 5 | 1 reg | `file0` |
| 3 | `0x45cece8d` | 6 | 7 symlink | `file1` |

Bitmap `0x0f…` (slots 0–3 only). All other slots empty.

### 2.5 SIT (effective valid bitmaps) — the reachability decider

Raw SIT blocks (@1536 cur, @2048 alt; SIT version bitmap all-zero) are
**all-zero entries**, but `build_sit_entries` (`segment.c:5160-5272`, after
`build_curseg`→`restore_curseg_summaries`) overwrites curseg segments from the
SIT journal. Journal (compact block, both packs identical, `n_sits=6`,
entry = segno + `{vblocks,valid_map[64],mtime}` = 78 B; popcount==count for all):

| segno | vblocks (count/type) | valid offsets — **MSB-first** (`f2fs_test_bit`, `f2fs.h:3402-3409`) | blocks |
|---|---|---|---|
| 0 | 3074 (2 / 3) | {1,2} | **4097 (nid3), 4098 (nid4)** |
| 1 | 4101 (5 / 4) | {0,1,2,4,5} | **4608 (nid5), 4609 (nid6), 4610 (nid7), 4612 (nid9), 4613 (nid8)** |
| 2 | 5120 (0 / 5) | {} | — |
| 3 | 4 (4 / 0) | {1,2,3,4} | 5633 (root dir data), 5634–5636 (nid8 data) |
| 5 | 2048 (0 / 2) | {} | — |
| 11 | 1024 (0 / 1) | {} | — |

(In MSB-first order; an LSB-first reading — the trap — would wrongly mark
4097/4098/4608/4609 invalid and 4611 valid.) Block 4611 (alt-copy nid8) is
all-zero **and** SIT-invalid (seg1 off3 clear): double trap, avoided by
effective NAT → 4613.

## 3. Per-inode writeback prediction (kernel path)

For a dirtied inode, `f2fs_write_inode` (`inode.c:783-813`) →
`f2fs_update_inode_cache` (`inode.c:755-781`): `-ENOENT` ⇒ silent return,
flag stranded (`inode.c:766-767`); `-EFSCORRUPTED` ⇒ `f2fs_stop_checkpoint`
+ `SBI_NEED_FSCK` (`inode.c:769-777`). Getting there:
`__get_node_cache` (`node.c:1598-1650`) → `read_node_cache` (`node.c:1477-1518`):
`f2fs_get_node_info` (`node.c:577-678`) — NAT journal miss → NAT block, then
sanity (`node.c:649-660`): valid-range blkaddr failing
`f2fs_is_valid_blkaddr(…, DATA_GENERIC_ENHANCE)` ⇒ **`-EFSCORRUPTED`**;
`NULL_ADDR/NEW_ADDR` blkaddr ⇒ **`-ENOENT`** (`node.c:1504-1508`).
Then block read, inode-chksum verify (disabled: SB feature 0, no extra-attr,
`inode.c:171-196`), footer sanity (`node.c:1545-1596`: only
`nid==footer.nid`, `ino==footer.nid` for inodes, non-xnode offset;
`cp_ver`/next ignored) ⇒ mismatch **`-EFSCORRUPTED`**.
`do_read_inode`/`sanity_check_inode` (`inode.c:280-413`) additionally requires
`i_blocks≠0`, footer ino==nid, xattr_nid≠ino and in-range, dir `i_nlink≠1`,
no inline-data-with-blocks — all pass below (root: xattr_nid 255 is in-range
`< max_nid`, depth/dir_level only consulted at lookup time, `dir.c:376-381`).

| ino | NAT blk (SIT-valid?) | footer | iget sanity | → dirty-writeback if dirtied |
|---|---|---|---|---|
| 3 root | 4097 ✔ seg0/1 | pass | pass (depth garbage only warns+clamps at lookup) | **heal** |
| 4 `file0/` | 4098 ✔ seg0/2 | pass | pass | **heal** |
| 5 `file0/file0` | 4608 ✔ seg1/0 | pass | pass (inline, i_nid=0) | **heal** |
| 6 `file0/file1` | 4609 ✔ seg1/1 | pass | pass (symlink inline) | **heal** |
| 7 `file1` | 4610 ✔ seg1/2 | pass | pass | **heal** |
| 8 `file3` | 4613 ✔ seg1/5 | pass (cp_ver garbage ignored) | pass | **heal** (metadata; data blocks 5634+ are beyond device → data I/O EIO, not inode route) |
| 9 `file.cold` | 4612 ✔ seg1/4 | pass | pass | **heal** |

**No existing inode predicts ENOENT-strand, and none predicts static
EFSCORRUPTED-stop.** The `-ENOENT` route needs NAT `NULL/NEW` (`node.c:1505`) —
no nid 3–9 has it (journal empty, effective NAT valid, §2.3). The
EFSCORRUPTED routes need SIT-invalid/range-invalid blkaddr (`node.c:649-659`,
`checkpoint.c:340-375,403-420`) or footer mismatch — all clear (§2.5, §2.4).
Guest-side fault injection (repro mount opts: rate 174, type `0x3bfe8c`,
`FAULT_INCONSISTENT_FOOTER`/`FAULT_BLKADDR_VALIDITY`, `node.c:1581`,
`checkpoint.c:441`) can *dynamically* flip a read to `-EFSCORRUPTED`, but that
sets CP error (`inode.c:769-777`) and disables the evict BUG_ON guard — it is a
stop, not a strand, and is not a property of the on-disk bytes.

**Reachability caveat (decisive for pathname ops):** root children
(nid 4,7,8,9) are looked up through root's data block **5633 > EOF**
(40427-sector device) ⇒ loop read EIO ⇒ `chmod ./file0` etc. fail at lookup,
*before* any inode is dirtied. Nid 5,6 additionally need nid 4. Only ino 3
itself is reachable without that block (already iget'ed at mount,
`super.c:5469`; `touch -a .`, or depth-clamp on any lookup attempt, dirties it).
The "heal" column above is the prediction *conditional on the inode being
loaded/dirtied* (e.g. full 64 MiB image, or iget by ino); in the truncated
embedded image as-is, pathname chmods on nid 4–9 never reach writeback.

## 4. Deliverable table

| filename (path) | ino/nid | NAT state | predicted dirty-writeback outcome | guest op to dirty it |
|---|---|---|---|---|
| `.` (root) | 3 | valid →4097, SIT seg0off1 ✔ | **heal** (reachable) | `touch -a .` / lookup-triggered depth clamp (`dir.c:377-381`) |
| `file0` (dir, in root) | 4 | valid →4098, SIT seg0off2 ✔ | heal if reached; **pathname-unreachable** in truncated image (root blk 5633 > EOF) | `chmod ./file0` (repro case 1) — fails at root lookup here |
| `file0/file0` (reg, in subdir) | 5 | valid →4608, SIT seg1off0 ✔ | heal if reached (needs root+subdir traversal) | `chmod ./file0/file0`, `touch -a` |
| `file0/file1` (symlink→`/tmp/syz-imagegen…/file0/file0`) | 6 | valid →4609, SIT seg1off1 ✔ | heal if reached | `utimensat(AT_SYMLINK_NOFOLLOW)` / readlink-chmod via target path |
| `file1` (reg, in root) | 7 | valid →4610, SIT seg1off2 ✔ | heal if reached; pathname-unreachable (root blk) | `chmod ./file1` |
| `file3` (reg, in root, 9000 B non-inline) | 8 | valid →4613, SIT seg1off5 ✔ (alt 4611 trap avoided) | **heal** for metadata if reached; contents at 5634+ beyond device ⇒ data EIO | `chmod ./file3`; `touch -a ./file3` |
| `file.cold` (reg, in root) | 9 | valid →4612, SIT seg1off4 ✔ | heal if reached; pathname-unreachable (root blk) | `chmod ./file.cold` |

ENOENT-strand set: **∅** (static). EFSCORRUPTED-stop set: **∅** (static;
only via guest fault injection).

## 5. Inode totals and guest-created nid recycling

**Totals:** SB has no explicit inode-count field. Image has **7 valid inodes**
(nid 3–9; CP `valid_inode_count=valid_node_count=7`, footer scan agrees),
`max_nid = 232,960` possible nids, `available_nids` at mount
`= 232960 − 7 − 3(reserved) = 232,950` (`node.c:3394-3395`).

**Recycling of nid 4–9 by guest creations: NO (for this image), with a code caveat.**

Mount-time reconstruction (`f2fs_build_node_manager`, `node.c:3473-3493`):
1. `init_node_manager`: `next_scan_nid = CP.next_free_nid = 10` (`node.c:3415`).
2. `load_free_nid_bitmap` from nat_bits (`node.c:3344-3376`): nat_bits area at
   pack tail (blk 1535 for pack 2) **validates** — header
   `0x47a382d2_48b305e4 == ver|(crc<<32)` ✔. `full_bits = {}` ,
   `empty_bits = {1…511}` (block 0 in **neither**). So blocks 1–511 are marked
   scanned+all-free in the bitmap; block 0 is **not** marked.
3. `__f2fs_build_free_nids(sync, mount=true)` (`node.c:2584-2668`): starts at
   nid 10 aligned down to block 0; for the first 8 blocks, scans only blocks
   not in `nat_block_bitmap` ⇒ **scans block 0 via `scan_nat_block`**:
   `NEW_ADDR` ⇒ abort `-EFSCORRUPTED` (none here); `NULL_ADDR` ⇒
   `add_free_nid` (nid 0 excluded, `node.c:2411-2413`); valid ⇒ in-use.
   ⇒ free list = **10,11,…,454** (in order); nid 1–9 excluded.
   Then `scan_curseg_cache` (`node.c:2530-2549`): journal `n_nats=0` ⇒ no-op.
4. `f2fs_alloc_nid` (`node.c:2686-2734`) pops the list head (range-checked via
   `is_invalid_nid`, `node.c:2707`). First guest inode ⇒ **nid 10**, then
   11, 12, … New inodes get a fresh node block (NAT `NEW_ADDR` in cache until
   allocated/written, `node.c:1433-1451` pattern); their writeback uses the
   dirty node cache, not the `-ENOENT` disk-NAT path.
5. After 445 allocs (10–454 exhausted), next alloc builds more via
   `scan_free_nid_bits` (`node.c:2551-2582`): materializes nat_bits-empty
   blocks 1… (nid 455…). On-disk NAT for blocks ≥1 is verified all-NULL
   (full scan §2.3), so those are genuinely free.

Nid 4–9 can enter the free list only if their NAT entries become NULL through
guest action (delete/truncate → `set_node_addr(NULL)` + flush adds free nid,
`node.c:1010,3198-3199`) — not at mount. **Caveat vs "guaranteed valid-only":**
the code guarantee is weaker than the data. `scan_free_nid_bits` trusts the
nat_bits empty marking and `add_free_nid(build=true)` checks only the in-memory
NAT cache, not the on-disk entry (`node.c:2451-2454`); had nat_bits marked
block 0 "empty", nid 4–9 would have been handed out despite valid NAT entries
(the stale-free-nid hazard the code itself notes, `node.c:2701`). Here the
marking is truthful (verified against on-disk NAT) and block 0 is directly
scanned, so the conclusion holds **for this image**, by verification, not by
construction. A `NEW_ADDR` in scanned block 0 would instead have aborted the
mount-time build with `-EFSCORRUPTED` (`node.c:2515-2516,2636-2643`) — none exists.

## 6. Verdict on prior claims

| prior claim (`fresh-f2fs.md:76-83`, task brief) | verdict |
|---|---|
| Invalid CP CRC `8e1f80b4 / calc 70cfd29d @4092` | **Confirmed** — pack 1 last block (blk 517), 1-byte mutation (offset 23). Pack 2 both ends valid. |
| Checkpoint version `48b305e4` | **Confirmed** for this tree's validator (pack 2 selected). Pack 1 is `…e5` and invalid; guest-log `e5` not reproducible here; effective state identical either way. |
| NAT entries 4–9 unreachable (`0x1002,0x1200,0x1201,0x1202,0x1205,0x1204`) | **Refuted as NAT corruption** — entries, SIT bits, footers all valid. Unreachability is pathname-only, caused by root dentry block 5633 lying beyond the truncated 20 MB embedded image. |
| Root `i_links 3 vs real 2` | **Not reproduced** from embedded image: child records give real=3 (one subdir). Root fields `depth=0xFFFFFFFF`, `xattr_nid=255`, `dir_level=29` confirmed. |
| Guest motd `Corrupted max_depth of 3: 4294967295` | **Confirmed** in root inode (`i_current_depth`); kernel clamps+dirties at lookup (`dir.c:377-381`), root writeback still heals. |

Bottom line for the evict-BUG fixshortlist: in this image **no pre-existing
inode is ENOENT-stranded or EFSCORRUPTED-stopped on static metadata** — the
strand, when it crashes syzbot, must be produced dynamically (fault injection,
node truncation during the run, ENOSPC/ro routes), not read off the image.
