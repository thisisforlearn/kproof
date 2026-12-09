# GFS2 `lf_depth` verification — unchecked leaf depth → `BIT()` underflow → non-progressing loops (2026-12-10)

Re-verification of Candidate 1 in `findings/fresh-legacyfs.md` against the current tree
(read-only, `D:\bugs-in-linux\linux`, `VERSION=7 PATCHLEVEL=4 SUBLEVEL=0 EXTRAVERSION=-rc6`).
No kernel build/run was performed in this workspace; all claims below are static traces of the
quoted current code, plus the on-disk offset arithmetic in §3 (derived from
`include/uapi/linux/gfs2_ondisk.h`). The decisive CI image plan is §3; the checker is §4.
**Verdict up front: the bug is real and current; the readdir loop is a clean deterministic
infinite loop; the dealloc loop is non-progressing but its exact long-run behaviour
(spin vs. double-free side-effects) is weaker than the prior finding stated — see §1.3.**

---

## 1. Re-verification in current code

### 1.1 `i_depth` is validated, `lf_depth` is not

Inode depth (`fs/gfs2/glops.c:453-463`):

```c
depth = be16_to_cpu(str->di_depth);
if (unlikely(depth > GFS2_DIR_MAX_DEPTH)) {            /* 17: gfs2_ondisk.h:227 */
	gfs2_consist_inode(ip); return -EIO;
}
if ((ip->i_diskflags & GFS2_DIF_EXHASH) &&
    depth < ilog2(sdp->sd_hash_ptrs)) {                /* exhash minimum */
	gfs2_consist_inode(ip); return -EIO;
}
ip->i_depth = (u8)depth;
```

`sd_hash_ptrs = (sb_bsize/2)/sizeof(u64)` (`fs/gfs2/ops_fstype.c:271-273`); for a 4096-byte
block size that is 256, so a valid exhash inode has `i_depth >= 8`.

The leaf side has no equivalent check. `get_leaf()` (`fs/gfs2/dir.c:765-780`) — the single
gate through which every leaf read passes — checks only the metatype:

```c
error = gfs2_meta_read(gl, leaf_no, DIO_WAIT, 0, bhp);
if (!error && gfs2_metatype_check(sdp, *bhp, GFS2_METATYPE_LF)) {
	error = -EIO;
}
```

and `gfs2_dir_read_leaf()` copies the on-disk depth out unchecked (`fs/gfs2/dir.c:1400-1402`):

```c
if (leaves == 0)
	*depth = be16_to_cpu(lf->lf_depth);
entries += be16_to_cpu(lf->lf_entries);
```

Tree-wide `lf_depth` grep over `fs/gfs2` (10 hits, all in `dir.c`): writers at 896
(`new_leaf`), 1129 (split copies new leaf depth into old), 1763 (`dir_new_leaf` inherits the
old leaf's depth for a chained overflow leaf); readers at 1035, 1042, 1050 (split), 1401
(readdir), 2137 (dealloc). No validation of `lf_depth <= i_depth` anywhere. Kernel-written
leaves always satisfy `lf_depth <= i_depth` by construction (`dir_make_exhash` creates depth 0
at `dir.c:938`; splits increment only up to `i_depth`, §1.4), so a validating fix cannot
reject a legitimate image.

### 1.2 Readdir loop — confirmed, tight infinite loop (`dir_e_read`, `dir.c:1562-1571`)

```c
while (index < hsize) {
	error = gfs2_dir_read_leaf(inode, ctx, &copied, &depth, be64_to_cpu(lp[index]));
	if (error)
		break;
	len = BIT(dip->i_depth - depth);                 /* dir.c:1569 */
	index = (index & ~(len - 1)) + len;              /* dir.c:1570 */
}
```

Reached when `gfs2_dir_read()` sees `i_entries != 0` and `GFS2_DIF_EXHASH`
(`dir.c:1589-1593`). With `ctx->pos == 0` the first index is 0, so patching hash slot 0's
leaf fires immediately. With `lf_depth = i_depth + 1` and `len == 0` (§4.1 for why),
`index = (0 & ~0) + 0 = 0` forever:

- `lf_entries == 0`: `gfs2_dir_read_leaf()` returns 0 at once (`dir.c:1413-1414`,
  `if (!entries) return 0;`) — tightest possible spin inside one `getdents64`.
- `lf_entries > 0`: entries are gathered each pass but skipped once `off < ctx->pos`
  (`dir.c:1300-1313`); still returns 0, loop repeats.

Either way the reading task never returns to userspace; it burns in-kernel. This path needs
only a read-only mount.

### 1.3 Dealloc loop — confirmed non-progressing, but temper the prior claim (`dir.c:2130-2149`)

```c
len = BIT(dip->i_depth - be16_to_cpu(leaf->lf_depth));   /* dir.c:2137 */
next_index = (index & ~(len - 1)) + len;                  /* dir.c:2139 */
last = ((next_index >= hsize) ? 1 : 0);
error = leaf_dealloc(dip, index, len, leaf_no, bh, last); /* dir.c:2141 */
brelse(bh);
if (error) goto out;
index = next_index;                                       /* never advances if len==0 */
```

`len == 0` ⇒ `next_index == 0`, `index` never advances. **Correction to the prior finding:**
this is not necessarily a clean infinite spin. Each iteration calls `leaf_dealloc()`
(`dir.c:1985ff`) which frees the *same* leaf block again (`gfs2_free_meta` →
`__gfs2_free_blocks`, `fs/gfs2/rgrp.c:2524-2541`: `rgblk_free` + `rd_free++` +
`gfs2_journal_wipe`, with no already-free check visible at that layer), begins/ends a fresh
transaction, and writes a zero-length hash update (`size = len * sizeof(u64) == 0`,
`dir.c:1997,2073`). The leaf header on disk is untouched by freeing, so `get_leaf()` keeps
passing the metatype check. Expected behaviour is therefore a hung evict
(caller: `evict_unlinked_inode`, `fs/gfs2/super.c:1323-1328`) with repeated double-free
side-effects (block-counter/statfs drift) — it may spin indefinitely or eventually trip a
consistency check deeper in the rgrp/journal code; either way it never completes the
deallocation. The UBSAN report at `dir.c:2137` fires on the first iteration regardless, so
the dealloc variant is still a usable secondary signature, but the **readdir path is the
primary checker** (§4).

### 1.4 Other `lf_depth` consumers (grep-complete)

| Site | Use | Affected? |
|---|---|---|
| `dir.c:896` `new_leaf()` | writes kernel-supplied `depth` | writer only |
| `dir.c:1035` `dir_split_leaf()` | `if (dip->i_depth == lf_depth) return 1; /* can't split */` | equality only; `>` slips through |
| `dir.c:1042` | `new_leaf(..., lf_depth + 1)` | propagates corrupt depth into a newly allocated leaf |
| `dir.c:1050-1058` | `len = BIT(i_depth - lf_depth); half_len = len >> 1; if (!half_len) { warn; consist; -EIO; }` | **incidentally guarded**: with `len` truncating to 0, `half_len == 0` ⇒ `-EIO`. (Allocation of the new leaf at 1042 happens before the guard — wasteful, not the bug.) So the split/insert path does not hang; it errors out ungracefully after allocating. |
| `dir.c:1129` | `oleaf->lf_depth = nleaf->lf_depth` | writer |
| `dir.c:1401,1408` | sets `*depth`; compared `< GFS2_DIR_MAX_DEPTH` for sort decision | benign for `i_depth+1` (=9 < 17) |
| `dir.c:1763` `dir_new_leaf()` | chained leaf inherits old leaf's `lf_depth` | propagates corrupt depth; no `BIT()` here |
| `dir.c:1569` `dir_e_read()` | `BIT(i_depth - depth)` drives loop index | **bug (primary)** |
| `dir.c:2137` `gfs2_dir_exhash_dealloc()` | `BIT(i_depth - lf_depth)` drives loop index | **bug (secondary, §1.3)** |

Note the fix should still validate centrally (§5): the split path's incidental `!half_len`
guard is fragile style, and 1042/1763 propagation is worth cutting off at the source.

---

## 2. Duplicate check (2026-12-10)

Attempts and honest outcomes — several key sources are bot-walled from this environment:

- **Web search tool**: three queries (`gfs2 lf_depth BIT infinite loop dir_e_read`,
  `"lf_depth" gfs2 patch`, `site:lore.kernel.org gfs2 lf_depth`) all failed with HTTP 402.
- **lore.kernel.org** (`?q=lf_depth+gfs2`, `?q="lf_depth"`): returned an Anubis anti-bot
  ("Making sure you're not a bot!") page — no results retrievable.
- **patchwork.kernel.org** (list + API `patches/?search=lf_depth`): same Anubis wall.
- **git.kernel.org** (`linux-gfs2.git/log/fs/gfs2/dir.c`): same Anubis wall.
- **syzbot** (`syzkaller.appspot.com/upstream`): fetched successfully. The search query
  parameters were ignored (generic open-bug listing returned); in the retrieved listing the
  only gfs2-tagged open bug visible was the unrelated
  `INFO: trying to register non-static key in gfs2_release_folio`. No `lf_depth` /
  `dir_e_read` titled bug appeared. (DuckDuckGo HTML search was also captcha-walled.)

**Conclusion:** no duplicate found in any accessible source, and the local tree at 7.4-rc6
contains no validation/fix for this (§1.1). Residual risk is *low-medium*, not zero:
lore/patchwork could not actually be searched from here. Before posting upstream, re-run
`lf_depth` on lore.kernel.org and patchwork (project `linux-fsdevel`/gfs2) from a normal
browser; if a patch exists it will be minutes to spot because the fix is distinctive.

---

## 3. Image crafting plan (decisive — chosen approach)

**Chosen: guest-native creation, then host python patches exactly 2 bytes.**
Rejected alternative (pure-host crafting with `mkfs.gfs2` only): the exhash leaf's block
number, the hash-table location, and stuffed-vs-unstuffed state all depend on allocator
behaviour during creation; replicating them host-side needs a mini-GFS2 writer. The chosen
plan lets the kernel create a perfectly valid exhash directory, then the host parser locates
the leaf *from the image's own on-disk structures* (no hardcoded block numbers except
struct-derived offsets), patches `lf_depth`, and the guest trigger is a plain read-only
`ls`. The only layout assumption is "freshly converted exhash dir is still stuffed"
(asserted and checked in the parser; fallback noted).

### 3.1 Why ~120 files force exhash at `i_depth = 8`

- A stuffed (linear) directory holds at most ~96 dirents in one dinode block
  (`dir.c:1605`: "96 is max number of dirents which can be stuffed into an inode").
- When an insert finds no space and the dir is not exhash, `gfs2_dir_add()` calls
  `dir_make_exhash()` (`dir.c:1847-1851`), which creates one leaf at depth 0
  (`dir.c:938`), fills all `sd_hash_ptrs` hash slots with it (`dir.c:987-988`), and sets
  `dip->i_depth = ilog2(sdp->sd_hash_ptrs)` (`dir.c:993`). For 4096-byte blocks:
  `sd_hash_ptrs = (4096/2)/8 = 256` ⇒ `i_depth = 8`, `di_size = 2048`.
- **120 short-named files** (`f000`…`f119`) is comfortably past the ~96 stuffed limit
  (converts around file ~95) but far below what would need hash doubling
  (`dir_double_exhash`, `dir.c:1858-1867`, only when a leaf at `lf_depth == i_depth`
  refuses to split). A split or two may occur; that does not matter — hash slot 0 still
  points at a leaf, and we patch slot 0's leaf. The directory stays *stuffed* (height 0):
  the 2048-byte hash table fits inline (`4096 − sizeof(dinode) = 3864 ≥ 2048`), and
  `gfs2_dir_read_stuffed()` reads it from `dinode_block + sizeof(struct gfs2_dinode)`
  (`dir.c:256`). This is what makes the host parser simple.

### 3.2 Step-by-step (host + guest)

Host (Ubuntu CI runner, packages: `gfs2-utils` i.e. `mkfs.gfs2`, `python3`):

```sh
truncate -s 256M gfs2lf.img
mkfs.gfs2 -p lock_nolock -b 4096 gfs2lf.img
```

(`-p lock_nolock` uses the in-kernel nolock protocol — no DLM/cluster needed;
`-b 4096` pins `sb_bsize`, which the parser asserts anyway.)

Guest phase 1 — create the directory natively (rw):

```sh
mount -t gfs2 -o lock_nolock /dev/vdb /mnt
mkdir /mnt/d
for i in $(seq -w 0 119); do touch /mnt/d/f$i; done
sync; umount /mnt
```

Host — patch via python parser (§3.3): find the exhash dinode, read hash slot 0, verify
the leaf, write `lf_depth = 9` (= `i_depth + 1`) at `leaf_no*4096 + 24`. Assert every step;
if any assert fails, fail the CI job loudly rather than guess.

```python
import struct
BS = 4096
img = bytearray(open('gfs2lf.img','rb').read())
u32 = lambda o: struct.unpack_from('>I', img, o)[0]
u16 = lambda o: struct.unpack_from('>H', img, o)[0]
u64 = lambda o: struct.unpack_from('>Q', img, o)[0]

sb = 128*512                                    # GFS2_SB_ADDR basic blocks
assert u32(sb+0) == 0x01161970 and u32(sb+4) == 1
assert u32(sb+36) == BS                         # sb_bsize

target = []
for blk in range(len(img)//BS):
    o = blk*BS
    if u32(o) != 0x01161970 or u32(o+4) != 4:   # magic, GFS2_METATYPE_DI
        continue
    if (u32(o+40) & 0o170000) != 0o040000:       # di_mode is a directory
        continue
    if u16(o+138) != 0:                         # di_height == 0 (stuffed; see fallback)
        continue
    if not (u32(o+128) & 0x2):                   # di_flags & GFS2_DIF_EXHASH
        continue
    if u16(o+146) != 8 or u64(o+56) != 2048:     # di_depth, di_size
        continue
    if u32(o+148) != 122:                       # di_entries: . .. + 120 files
        continue
    target.append(o)
assert len(target) == 1, target
dinode = target[0]
leaf_no = u64(dinode + 232)                     # hash[0], stuffed-inline (dir.c:256)
lo = leaf_no*BS
assert u32(lo) == 0x01161970 and u32(lo+4) == 6 and u32(lo+16) == 600   # LF, FORMAT_LF
assert u64(lo+40) == u64(dinode+32)             # lf_inode == di_num.no_addr
old = u16(lo+24); assert old <= 8               # lf_depth sane pre-patch
struct.pack_into('>H', img, lo+24, 9)           # lf_depth = i_depth + 1
open('gfs2lf.img','wb').write(img)
```

Guest phase 2 — trigger (read-only suffices):

```sh
mount -t gfs2 -o lock_nolock,ro /dev/vdb /mnt
timeout 10 ls -f /mnt/d ; echo "ls exit=$?"
```

### 3.3 Offset reference (all big-endian, from `gfs2_ondisk.h`)

| Field | Offset | Derivation |
|---|---|---|
| `sb_bsize` | SB+36 | meta_header(24) + fs_format(4) + multihost(4) + pad0(4) = 36 |
| `di_mode` / `di_size` / `di_num.no_addr` | dinode+40 / +56 / +32 | meta(24) + inum(16) ⇒ mode@40; size after mode,uid,gid,nlink @56; no_addr = +24+8 |
| `di_flags` (EXHASH=0x2) | dinode+128 | …goal_meta/data/generation @104/112/120, flags@128 |
| `di_height` / `di_depth` / `di_entries` | dinode+138 / +146 / +148 | payload@132, pad1@136(2), height@138, pad2@140(4), pad3@144(2), depth@146, entries@148 |
| hash table (stuffed) | dinode+232 | `sizeof(struct gfs2_dinode)` = 188 + `di_reserved[44]` |
| `lf_depth` / `lf_entries` / `lf_next` / `lf_inode` | leaf+24 / +26 / +32 / +40 | meta_header(24), then depth, entries, dirent_format(4), next(8), inode |

**Exactly one byte-pair is patched**: `lf_depth` 0 (or ≤8 after splits) → 9, at
`leaf_no*4096 + 24`. Nothing else in the image changes, so the image stays mountable and
every other check passes — the *only* defect is the one under test.

**Fallback if the parser assert on `di_height` fails** (unstuffed dir): the hash table then
lives in JD data block(s) reached through the dinode's bmap/indirect chain
(`gfs2_dir_read_data`, `dir.c:289-325` — first block at `+sizeof(meta_header)`), and the
parser would need an indirect-block walker. Do not build that for v1: reduce the file count
(e.g. 105) to stay stuffed and re-assert. Height≠0 with only 120 files would itself indicate
unexpected kernel behaviour worth reporting.

---

## 4. Signature & UBSAN semantics

### 4.1 `BIT(0xFFFFFFFF)` on x86-64 in this kernel — verified derivation

`BIT(nr)` is `(UL(1) << (nr))` (`include/vdso/bits.h:7`). At `dir.c:1569` the shift operand is
`dip->i_depth - depth`: `i_depth` is `u8`, `depth` is `unsigned int`, so the subtraction is
unsigned 32-bit: `8u - 9u = 0xFFFFFFFFu` (4294967295). The LHS `UL(1)` is 64-bit
`unsigned long` on x86-64, **but `len` is `u32`** (`dir.c:1543`).

- **With `CONFIG_UBSAN_SHIFT=y`** (lib/ubsan.c:459-498): the sanitizer checks
  `rhs >= type_bit_width(lhs)` (64) ⇒ reports at `fs/gfs2/dir.c:1569`:
  `runtime error: shift exponent 4294967295 is too large for 64-bit type 'unsigned long'`
  (location printed by `ubsan_prologue`, `lib/ubsan.c:471,479-484`). Execution then performs
  the actual shift.
- **Actual shift result (x86-64)**: `shl` masks the count to 6 bits:
  `4294967295 & 63 = 63` ⇒ `1UL << 63 = 0x8000000000000000`; assigning to `u32 len`
  truncates mod 2³² ⇒ **`len == 0`**. (Generally: any masked count ≥32 truncates to 0 in a
  `u32`; masked count <32 would give a nonzero wrong `len`. That happens only if
  `(2³²−k) mod 64 < 32` for `k = lf_depth − i_depth`, e.g. `k=42` ⇒ mask 22. Patching
  exactly `i_depth+1` ⇒ mask 63 ⇒ 0 — deterministic. This is why §3 patches 9, not "some
  large value".)
- **ARM64** (for completeness): `LSL` with count ≥ width yields 0 directly ⇒ `len == 0`.
- Caveat: formally UB, so a compiler *may* assume count < 64. In practice GCC emits the
  masking `shl` (and UBSAN builds insert the check then the same instruction), so `len==0`
  is what the hardware produces; the checker in §4.2 does not depend on this subtlety
  because the UBSAN line itself is the primary signature.

### 4.2 Checker design

Kernel config for the test build: `CONFIG_GFS2_FS=y` (built-in `lock_nolock` suffices,
no DLM), `CONFIG_UBSAN_SHIFT=y` (selects under UBSAN), `CONFIG_UBSAN=y` implied.

| Run | Kernel | Action | Pass criterion |
|---|---|---|---|
| Baseline crash | unpatched | `timeout 10 ls -f /mnt/d` (ro mount) | Serial log contains within a few seconds: `shift-out-of-bounds` + `fs/gfs2/dir.c:1569` + `4294967295 is too large for 64-bit` (the three tokens within one report block — grep each within, say, 3 lines/context window); `ls` does **not** return before the 10 s timeout (guest watchdog / host kills QEMU). |
| Negative control | unpatched | same, against *unpatched* image (depth ≤ 8) | `ls` lists `f000…f119` and exits 0, no UBSAN line. Guards against a broken image builder. |
| Patched | fix applied (§5) | same, patched image | `ls` exits **quickly** (≪10 s) with `Input/output error` (EIO from `gfs2_consist_inode` + `-EIO`), shell prompt returns, **no** UBSAN line. |

Secondary (optional) dealloc check: mount rw, `rmdir /mnt/d` after removing files (evict
path, `super.c:1325`); baseline signature = UBSAN at `dir.c:2137`. Not the primary gate due
to §1.3's double-free nuance.

Grep must be forgiving about exact phrasing: match
`shift-out-of-bounds` AND (`dir\.c:1569` or `4294967295`) in the same report. Do **not**
require the task-hung splat — a spinning in-kernel loop inside `getdents` may not trigger
the hung-task detector before the host timeout, and that is fine.

---

## 5. Fix sketch (not applied; for the upstream patch)

Validate centrally where the on-disk value enters, plus defence-in-depth at both loops:

1. In `get_leaf()` (`dir.c:765`), after the metatype check:
   `if (be16_to_cpu(((struct gfs2_leaf *)bh->b_data)->lf_depth) > dip->i_depth) { gfs2_consist_inode(dip); brelse…; return -EIO; }`
   — covers readdir, dealloc, split (replacing reliance on the incidental `!half_len`
   guard at 1052), and stops 1042/1763 propagation. Chained overflow leaves carry the same
   depth as their head leaf, so no legitimate leaf is rejected.
2. Belt-and-braces in both loops (`dir.c:1569`, `dir.c:2137`): `if (!len) { consist; return/goto -EIO; }`
   before advancing the index. This protects against any future path that reaches `BIT()`
   with `lf_depth > i_depth` without going through `get_leaf()` (cf. `*depth` plumbing at 1401).

Expected effect on the §4.2 patched-kernel run: immediate `-EIO`, `ls` fails fast, no UBSAN.

---

## 6. Mergeability score: **4 / 5**

| Axis | Score | Rationale |
|---|---|---|
| Confidence | 5/5 | Static trace is complete and grep-exhaustive (§1.4); UBSAN derivation checked against `bits.h`/`ubsan.c` (§4.1). Only residual unknown is GCC's UB latitude, mitigated by the UBSAN-first checker. |
| Size | 5/5 | ~6-line validation + 2 guard lines in one file (`fs/gfs2/dir.c`). No ABI/on-disk change; legitimate images unaffected (§1.1). |
| Determinism | 5/5 | Crafted image (§3) is mount+`ls`; baseline = UBSAN line at a fixed `dir.c:1569` then spin; patched = fast EIO. Negative control included. |
| Duplicate risk | 3/5 | No duplicate found in accessible checks, but lore/patchwork/git.kernel.org were Anubis-walled and web-search errored (§2) — must be re-checked manually before posting. |
| Impact | 3/5 | Local DoS only: a crafted/corrupt GFS2 image hangs a reader (ro mount) or an evict (rw). No privilege escalation, no data corruption on the readdir path. Still worth fixing: filesystems must not hang on corrupt metadata, and GFS2-on-disk is routinely handled from untrusted media/backup images. |

**Overall 4/5.** Maintainer context (`MAINTAINERS:11361-11369`): GFS2 is `S: Supported`,
maintainer Andreas Gruenbacher <agruenba@redhat.com>, list `gfs2@lists.linux.dev`, tree
`git.kernel.org/pub/scm/linux/kernel/git/gfs2/linux-gfs2.git`, Bugzilla component `gfs2`.
Single-maintainer "Supported" (not "Maintained") means review bandwidth is the bottleneck —
a small, self-contained patch with the §3/§4 repro attached (image builder + serial-log
before/after) is exactly the shape most likely to be picked up quickly. Suggest `Cc: stable`
for the readdir fix once accepted (the bug is old on-disk-format handling; confirm the
oldest affected release by inspection when writing the patch).

### Bottom line for the coordinator

Prior finding **confirmed with one correction**: `lf_depth > i_depth` is never validated;
`BIT(i_depth − lf_depth)` at `dir.c:1569` (readdir, clean infinite loop) and `dir.c:2137`
(dealloc, non-progressing loop with repeated double-free — prior finding overstated the
"clean spin" here) both truncate `len` to 0 on x86-64. The image plan needs only a
natively-created 120-file exhash dir plus a 2-byte host patch at a struct-derived offset;
the checker is a three-token UBSAN grep (`shift-out-of-bounds` / `dir.c:1569` /
`4294967295`) plus timeout-vs-fast-EIO discrimination. No duplicate was found in any
accessible source (lore/patchwork bot-walled — re-check before posting). **Recommend:
proceed to CI reproduction, then post the §5 fix.**
