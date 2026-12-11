# GFS2 `lf_depth` — finalization: duplicate check, exact fix, guest image + checker (2026-12-11)

Prior candidate: `findings2/gfs2-lfdepth.md` (read in full). Kernel tree read-only:
`D:\bugs-in-linux\linux`, `VERSION=7 PATCHLEVEL=4 SUBLEVEL=0 EXTRAVERSION=-rc6`
(`linux/Makefile:2-5`). No kernel build/run in this workspace; §2–§4 are static traces of
the quoted current code, §5 derives every image offset from
`include/uapi/linux/gfs2_ondisk.h` in this tree.

**Verdict up front: NOT DROPPED.** No duplicate patch was found in any source that could
actually be searched today (syzbot gfs2 subsystem page fetched in full, §1); lore/patchwork
remain Anubis-walled from this environment, so the "no duplicate" conclusion carries a
stated residual risk (§1, §6) — re-run the two URLs from a normal browser before posting.
The fix is a **single hunk in `get_leaf()`** — its signature already carries the inode
(`dip`), and every `lf_depth` reader in the tree passes through it (§2). A one-byte image
patch (`lf_depth` low byte, offset `leaf_no*4096 + 25`) plus a UBSAN/marker checker give a
deterministic CI repro (§4–§5).

---

## 1. Duplicate check (2026-12-11, this session)

| Source | Attempt | Outcome |
|---|---|---|
| lore.kernel.org | `GET https://lore.kernel.org/all/?q=lf_depth` | Anubis anti-bot page ("Making sure you're not a bot!") — no results retrievable. Same wall as 2026-12-10. |
| Patchwork | `GET https://patchwork.kernel.org/api/1.3/patches/?search=lf_depth` | Same Anubis wall — no results. |
| git.kernel.org | `linux-gfs2.git/log/fs/gfs2/dir.c` | Same Anubis wall. |
| Web search tool | `gfs2 lf_depth patch lore.kernel.org`; `"lf_depth" gfs2 BIT dir_e_read fix` | Both failed HTTP 402 (same as prior session). |
| DuckDuckGo HTML | `html.duckduckgo.com/html/?q="lf_depth"+gfs2` | Bot captcha challenge — no results. |
| **syzbot** | `GET https://syzkaller.appspot.com/upstream/s/gfs2` | **Fetched successfully, full gfs2 subsystem listing.** Titles present include `INFO: trying to register non-static key in gfs2_release_folio`, `WARNING in iomap_writepages`, KASAN reports in `gfs2_withdraw_func` / `gfs2_ail_drain` / `gfs2_trans_add_revoke`, hung-task reports, etc. **No `lf_depth`, `dir_e_read`, `shift-out-of-bounds`, or dir.c depth-related bug, and no linked PATCH discussion for any such bug.** The generic upstream open-bug page shows the same single gfs2-tagged open bug (`gfs2_release_folio`). |
| Local tree | `lf_depth` grep over `fs/gfs2` (see §2.1) | 10 hits, all in `dir.c`, no validation of `lf_depth <= i_depth` anywhere at 7.4-rc6. |

**Conclusion: do not DROP** — no patch exists in any accessible source, and the tree itself
is unfixed. Residual risk is *low but non-zero* (unchanged from prior session): lore and
patchwork still could not be searched from this environment. Before posting upstream,
re-run `lf_depth` at `lore.kernel.org/all/?q=lf_depth` and the patchwork search above from
a normal browser; a duplicate fix would be minutes to spot because the §3 hunk is
distinctive. If a patch *is* found there, this candidate drops immediately per protocol.

---

## 2. Bug recap and fix-shape analysis

### 2.1 The defect (one paragraph)

`i_depth` (dinode) is validated at inode load — `depth > GFS2_DIR_MAX_DEPTH (17)` and,
for exhash inodes, `depth < ilog2(sd_hash_ptrs)` both get `gfs2_consist_inode()` + `-EIO`
(`fs/gfs2/glops.c:453-463`). The leaf counterpart `lf_depth` is copied off disk unchecked
(`fs/gfs2/dir.c:1401`) and used as `BIT(dip->i_depth - depth)` at `dir.c:1569` (readdir,
clean infinite loop) and `dir.c:2137` (dealloc, non-progressing loop with repeated
double-free side-effects — correction already made in prior finding §1.3). With
`lf_depth = i_depth + 1` the shift count is `0xFFFFFFFF`, UBSAN reports
`shift-out-of-bounds`, and the `u32 len` truncates to 0 on x86-64, so the loop index never
advances. Readdir needs only a read-only mount. Kernel-written leaves always satisfy
`lf_depth <= i_depth` (writers: depth 0 at `dir.c:938`, split increment only up to
`i_depth`, chained inherit at `dir.c:1763`), so validating can never reject a legitimate
image.

### 2.2 `get_leaf()` already has everything needed — central validate is one hunk

```c
static int get_leaf(struct gfs2_inode *dip, u64 leaf_no,   /* dir.c:765 */
		    struct buffer_head **bhp)
```

`dip` is the first parameter at every call site, and `dip->i_depth` is `u8`
(`fs/gfs2/incore.h:407`), already range-validated by `glops.c:453-463` (≤ 17). **No
signature change, no new plumbing.** Every reader of `lf_depth` in the tree reaches its
leaf buffer through `get_leaf()`:

| Caller | `get_leaf` site | What it then does with `lf_depth` |
|---|---|---|
| `get_first_leaf()` | `dir.c:813` | feeds `gfs2_dirent_search` (`dir.c:839`), `dir_new_leaf` (`dir.c:1746`) |
| `gfs2_dirent_search()` chained walk | `dir.c:853` | scans entries, follows `lf_next` |
| `dir_split_leaf()` | `dir.c:1030` | `BIT(i_depth - lf_depth)` at `dir.c:1050` (§2.4) |
| `gfs2_dir_read_leaf()` pass 1 + pass 2 | `dir.c:1396`, `dir.c:1432` | sets `*depth` (`dir.c:1401`) → `BIT()` at `dir.c:1569` |
| `dir_new_leaf()` chained walk | `dir.c:1756` | inherits depth at `dir.c:1763` |
| `leaf_dealloc()` ×2 (count + free walks) | `dir.c:2021`, `dir.c:2059` | frees chained leaves |
| `gfs2_dir_exhash_dealloc()` | `dir.c:2133` | `lf_depth` → `BIT()` at `dir.c:2137` |

All other `lf_depth` occurrences are kernel-side writers (`new_leaf()` `dir.c:896`,
split write-back `dir.c:1129`, inherit `dir.c:1763`) operating on buffers `get_leaf()`
already vetted. Chained overflow leaves carry the *same* depth as their head leaf
(`dir_new_leaf` inherits it, `dir.c:1763`), so a per-block check in `get_leaf()` rejects a
corrupt head and a corrupt chained leaf alike, and never a legitimate chain.

**Chosen fix shape: validate centrally in `get_leaf()` only.** The alternative —
per-loop `len == 0` guards at `dir.c:1569` and `dir.c:2137` (plus a guard in
`dir_split_leaf`) — is rejected as the *sole* fix because:

1. It would need to be replicated at three `BIT()` sites, and a future fourth site would
   silently reintroduce the bug; the central check makes the invariant
   `lf_depth <= i_depth` hold for every leaf buffer by construction.
2. It leaves `dir.c:1042` (`new_leaf(..., lf_depth + 1)`) and `dir.c:1763` propagating the
   corrupt depth into newly allocated leaves.
3. It leaves the UB shift itself in place at `dir.c:1050` on the split path (§2.4).

Per-loop `!len` guards are therefore **not** included: after the central check they are
unreachable dead code (`lf_depth <= i_depth <= 17` ⇒ `BIT(...) >= 1`), and dead guards
invite reviewer questions without buying safety. The existing `!half_len` guard at
`dir.c:1052` stays untouched as defence for the `lf_depth == i_depth` case (§2.4).

### 2.3 `gfs2_consist_inode()` + `-EIO`, not plain `-EIO` — neighbor precedent

`gfs2_consist_inode(ip)` (`fs/gfs2/util.c:332-347`) logs a fatal consistency error with
inode/function/file/line and withdraws the filesystem. That is the established policy for
**on-disk structural inconsistency** in both files:

- `glops.c:447-449, 454-456, 458-461` — `di_height`/`di_depth` out of range:
  `gfs2_consist_inode(ip); return -EIO;` (the direct analogue: depth validation).
- `dir.c:353-357` (`gfs2_dir_get_hash_table`) — hash-table size ≠ `BIT(i_depth)*8`:
  consist + `-EIO`. This is the same hash/depth invariant.
- `dir.c:833-835` (`gfs2_dirent_search`) — same hsize mismatch: consist + `-EIO`.
- `dir.c:1053-1056` (split guard, §2.4) — warn + consist + `-EIO`. The closest precedent:
  an existing depth-inconsistency check *in a leaf consumer* already chose consist.
- `dir.c:1445-1453` (leaf entry count mismatch), `dir.c:1595-1597` (unstuffed dir in
  `gfs2_dir_read`), `dir.c:2151-2153` (dealloc index ≠ hsize): consist + `-EIO`.

Plain `-EIO` without consist is used for *transient* failures (ENOMEM paths, the
`dent == NULL` case at `dir.c:962`), not for corrupt on-disk metadata. Note the existing
metatype branch in `get_leaf()` itself (`dir.c:774-777`) is not a plain-`-EIO`
precedent either: `gfs2_metatype_check()` withdraws via
`gfs2_metatype_check_ii()` (`fs/gfs2/util.c:392-403`). **Consist + `-EIO` it is** —
consistent policy, and the withdraw is desirable: continuing to operate on a filesystem
whose leaf depths are corrupt is how the dealloc double-free (§2.1) happens.

Behaviour-change note (intended): lookup/search paths (`gfs2_dirent_search`,
`dir_new_leaf`) previously scanned leaf entries without ever looking at `lf_depth`, so a
depth-corrupt-but-entries-intact directory could still be searched. After the fix they
fail with `-EIO` (and withdraw). That matches the `dir.c:833-835` hsize precedent — a
structurally corrupt exhash directory is a consistency error everywhere, not per-caller.

### 2.4 Split path re-verified: incidentally guarded, but wastefully and with its own UB

Re-read `dir_split_leaf()` (`dir.c:1010-1151`) for `lf_depth = i_depth + 1`:

1. `dir.c:1035` — equality test `dip->i_depth == lf_depth` → false, slips through.
2. `dir.c:1040-1047` — `gfs2_trans_add_meta()` on the old leaf, then
   `new_leaf(inode, &nbh, lf_depth + 1)` **allocates a real block** (rgrp allocation,
   revoke removal, metatype set) for a split that is about to be aborted.
3. `dir.c:1050` — `len = BIT(dip->i_depth - lf_depth)` executes the same UB shift
   (`0xFFFFFFFF`); UBSAN fires *here* on an insert, not at 1569/2137.
4. `dir.c:1051-1058` — `half_len = len >> 1 == 0` (x86 truncation) → warn + consist +
   `-EIO`, `goto fail_brelse`. So the prior finding is confirmed: split does not hang,
   it errors out ungracefully *after* allocating.

Two weaknesses the central check removes: the wasted allocation at step 2, and the
step-3 UB for the general case — for `lf_depth = i_depth + 42` the masked shift count is
22, `len` is a wrong non-zero value, `half_len != 0`, and the guard at `dir.c:1052` is
bypassed entirely, corrupting hash-table writes. The central `> i_depth` check rejects
all of these before allocation. After the fix the `dir.c:1052` guard remains reachable
only if `lf_depth == i_depth` ever got past `dir.c:1035` — keep it.

### 2.5 Buffer-head ownership on the new error path

Mirror the existing metatype branch exactly: set `error = -EIO` and return without
`brelse()`. Every `get_leaf()` caller treats an error return as "no buffer transferred"
(no caller `brelse()`s on the error path — e.g. `dir.c:1030-1032`, `dir.c:1396-1398`,
`dir.c:2133-2135`), so adding a `brelse` only in the new branch would be inconsistent
(with the added risk of the pre-existing metatype-branch leak being "fixed" in one place
and queried in review). The bh ref is leaked on a path that has just withdrawn the
filesystem; bundling a leak audit of the metatype branch into this patch is scope creep.
State this in the commit message if the reviewer asks.

---

## 3. The fix — exact hunk (single hunk, `fs/gfs2/dir.c`)

```diff
--- a/fs/gfs2/dir.c
+++ b/fs/gfs2/dir.c
@@ -765,16 +765,23 @@ static int get_leaf(struct gfs2_inode *dip, u64 leaf_no,
 {
 	struct inode *inode = &dip->i_inode;
 	struct gfs2_glock *gl = gfs2_inode_glock(inode);
 	struct gfs2_sbd *sdp = GFS2_SB(inode);
+	struct gfs2_leaf *leaf;
 	int error;
 
 	error = gfs2_meta_read(gl, leaf_no, DIO_WAIT, 0, bhp);
 	if (!error && gfs2_metatype_check(sdp, *bhp, GFS2_METATYPE_LF)) {
 		/* pr_info("block num=%llu\n", leaf_no); */
 		error = -EIO;
+	} else if (!error) {
+		leaf = (struct gfs2_leaf *)(*bhp)->b_data;
+		if (be16_to_cpu(leaf->lf_depth) > dip->i_depth) {
+			gfs2_consist_inode(dip);
+			error = -EIO;
+		}
 	}
 
 	return error;
 }
```

Why `>` and not `>=`: `lf_depth == i_depth` is legitimate (a maximally split leaf) and
has dedicated handling — `dir_split_leaf()` returns 1 ("can't split", `dir.c:1035-1038`)
which drives `dir_double_exhash()` (`dir.c:1858-1866`). The check must not disturb it.

Coverage of the three `BIT()` consumers, all now unreachable with `lf_depth > i_depth`:

| Site | Path | Result with fix |
|---|---|---|
| `dir.c:1569` | `dir_e_read()` → `gfs2_dir_read_leaf()` → `get_leaf()` (`dir.c:1396`) fails first | `-EIO` propagates: read_leaf `goto out`, `dir_e_read` breaks (`dir.c:1566-1567`), `ls` fails fast with EIO. No UBSAN, no spin. |
| `dir.c:2137` | `gfs2_dir_exhash_dealloc()` → `get_leaf()` (`dir.c:2133`) fails first | `goto out` with `-EIO` (`dir.c:2134-2135`); evict aborts (`fs/gfs2/super.c:1325-1327`) on an already-withdrawn FS. No double-free loop. |
| `dir.c:1050` | `dir_split_leaf()` → `get_leaf()` (`dir.c:1030`) fails first | Returns `-EIO` before `gfs2_trans_add_meta()`/`new_leaf()` at `dir.c:1040-1042`. No wasted allocation, no UB shift. |

Also covered for free: `leaf_dealloc()` chained-leaf walks (`dir.c:2021`, `dir.c:2059`)
fail via their existing `goto out_rlist` / `goto out_end_trans` paths, and
`gfs2_dir_read_leaf()`'s second pass (`dir.c:1432`), search (`dir.c:839,853`), and
`dir_new_leaf()` propagation (`dir.c:1763` reads only already-vetted leaves).

Expected patched-kernel behaviour on the §4 image: `ls` prints an EIO error and exits
quickly; the serial shows `fatal: filesystem consistency error ... function = get_leaf`
(from `gfs2_consist_inode_i`, `util.c:338-344`) — the checker (§5) requires the *absence*
of UBSAN plus fast EIO/marker, and tolerates (indeed expects) that fatal line.

Suggested commit message shape:

```
gfs2: validate lf_depth against i_depth when reading a leaf

get_leaf() only checked the metadata type of a directory leaf.  A leaf
with lf_depth > i_depth makes BIT(i_depth - lf_depth) shift by a huge
amount; the resulting len truncates to 0 and the readdir and dealloc
loops never advance their hash index.  Reject such leaves centrally in
get_leaf(), where the dinode is already available, following the
di_depth validation in gfs2_get_inode().
```

---

## 4. Guest image plan (CI-concrete)

Chosen approach unchanged from the prior finding: **guest creates a valid exhash
directory natively; host patches exactly one byte** in hash slot 0's leaf. Two boots:
boot 1 creates + cleanly unmounts, host patches, boot 2 triggers. Boot 1 may use the
baseline kernel (creation never produces `lf_depth > i_depth`, so either kernel works).

### 4.1 Host: `mkfs.gfs2` availability (Ubuntu)

- Package: **`gfs2-utils`** on Ubuntu/Debian — *not* "gfs2-tools". Verified:
  <https://packages.ubuntu.com/noble/gfs2-utils> (3.5.1-1, universe) and the file-list
  search showing `/usr/sbin/mkfs.gfs2` is provided by `gfs2-utils`.
  CI install: `apt-get install -y gfs2-utils python3`.
- Defaults (manpage <https://manpages.ubuntu.com/manpages/noble/en/man8/mkfs.gfs2.8.html>):
  block size default **4096** (`-b` : "The default block size is 4096 bytes"), one
  journal by default, `lock_dlm` default protocol (`-p lock_nolock` : "enables
  single-node locking"). Pin both explicitly anyway so the parser asserts below are
  properties of the recipe, not of tool defaults:

```sh
truncate -s 256M gfs2lf.img
mkfs.gfs2 -p lock_nolock -b 4096 -O gfs2lf.img   # -O: no overwrite prompt
```

`lock_nolock` is the in-kernel single-node protocol: no DLM/cluster daemons needed in
guest or host, and `CONFIG_GFS2_FS=y` alone suffices (§5).

### 4.2 Guest boot 1: create the exhash directory natively (rw)

Busybox guest, image attached as `/dev/vdb`:

```sh
mount -t gfs2 -o lock_nolock /dev/vdb /mnt
mkdir /mnt/d
i=0
while [ $i -lt 120 ]; do touch "/mnt/d/f$(printf %03d $i)"; i=$((i+1)); done
sync
stat -c 'dir size = %s' /mnt/d          # expect 2048 (see below)
ls /mnt/d | wc -l                       # expect 120
umount /mnt
poweroff -f
```

Notes:

- The loop avoids `seq` (not guaranteed as a busybox applet in every build).
- **Verifying exhash / `i_depth = 8` in-guest:** there is *no* per-inode `i_depth`
  export — gfs2 sysfs (`fs/gfs2/sys.c`) is per-superblock only, and `stat` does not
  expose it. Use the two indirect checks instead, both derived in-tree:
  1. **Count ≥ stuffed threshold ⇒ exhash.** A stuffed directory holds at most ~96
     dirents (`dir.c:1605`); with the actual dirent size for 4-char names
     (`GFS2_DIRENT_SIZE(4) = 48`, `gfs2_ondisk.h:315`; 40-byte `gfs2_dirent` +
     name, 8-aligned) stuffed capacity in the 3864-byte dinode payload
     (4096 − 232) is ~80 entries, so conversion happens around file ~78.
     120 files is comfortably past it: `gfs2_dir_add()` calls
     `dir_make_exhash()` (`dir.c:1847-1851`) when no space is found and the dir is
     not yet exhash.
  2. **`stat` size = 2048 ⇒ `i_depth = 8`.** `dir_make_exhash()` sets
     `i_size = sb_bsize / 2` (`dir.c:990`) and `i_depth = ilog2(sd_hash_ptrs)`
     (`dir.c:993`); with `sd_hash_ptrs = (4096/2)/8 = 256`
     (`fs/gfs2/ops_fstype.c:271-273`), `i_depth = 8`. The invariant
     `i_size == BIT(i_depth) * 8` is enforced on every hash-table fetch
     (`dir.c:353-357`), so a 2048-byte directory size is exactly `i_depth = 8`.
- **Ground truth is the host parser (§4.3)**, which asserts `di_depth == 8`,
  `di_size == 2048`, `di_entries == 122`, EXHASH set, height 0 on the unpatched image
  and fails the CI job loudly otherwise (§4.5 fallbacks). The in-guest checks are a
  cheap early sanity signal, not the authority.

### 4.3 Host: locate slot 0's leaf, patch ONE byte with `dd`

On-disk offsets, all derived from `include/uapi/linux/gfs2_ondisk.h` in this tree
(big-endian throughout):

| Field | Offset | Derivation |
|---|---|---|
| `gfs2_meta_header` size | 24 | magic+type+pad0+format+pad1 = 4+4+8+4+4 (`gfs2_ondisk.h:82-92`) |
| **`lf_depth`** | **24** | `sizeof(meta_header)` then `__be16 lf_depth` (`gfs2_ondisk.h:339-343`) |
| `lf_entries` / `lf_dirent_format` / `lf_next` / `lf_inode` | 26 / 28 / 32 / 40 | sequential; `lf_next` 8-aligned at 32 (`gfs2_ondisk.h:343-350`) |
| `sizeof(struct gfs2_leaf)` | 104 | 40 + 64-byte union (`gfs2_ondisk.h:347-356`) |
| `sb_bsize` | SB+36 | meta(24) + fs_format(4) + multihost(4) + pad0(4) (`gfs2_ondisk.h:113-120`) |
| `di_mode` / `di_num.no_addr` / `di_size` | dinode+40 / +32 / +56 | meta(24) + inum(no_formal@24, no_addr@32, `gfs2_ondisk.h:57-60`); mode@40; size after mode,uid,gid,nlink @56 (`gfs2_ondisk.h:265-274`) |
| `di_flags` (EXHASH = 0x2, `gfs2_ondisk.h:251`) | dinode+128 | goal_meta/data/generation @104/112/120, flags@128 |
| `di_height` / `di_depth` / `di_entries` | dinode+138 / +146 / +148 | payload@132, pad1@136(2), height@138, pad2@140(4), pad3@144(2), depth@146, entries@148 (`gfs2_ondisk.h:289-298`) |
| `sizeof(struct gfs2_dinode)` = stuffed hash-table offset | 232 | fields through `di_ctime_nsec` end at 188, + `di_reserved[44]` (`gfs2_ondisk.h:265-308`); kernel reads hash from `b_data + sizeof(struct gfs2_dinode)` (`dir.c:256`) |

**Offset formula (verified):**

```
patch_byte_offset = leaf_no * 4096 + 24 + 1      # +25: low byte of the big-endian __be16
leaf_no           = be64 at (dinode_offset + 232)  # hash slot 0, stuffed-inline
```

Why `+25` and not `+24`: `lf_depth` is a big-endian `__be16` whose value is ≤ 8, so its
high byte (at +24) is `0x00` and the value lives in the low byte (at +25). Writing the
single byte `0x09` at `leaf_no*4096 + 25` sets `lf_depth = 9 = i_depth + 1` with a true
one-byte `dd`. (Writing `0x09` at +24 instead would set depth 2304 — still UB at the
`BIT()` site, but `len` would be a wrong non-zero 256, not the deterministic 0 the
checker wants. The prior finding's "2-byte patch" and this one-byte patch produce the
identical on-disk result; the parser asserts the high byte is 0 first.)

Locator script (read-only; prints the values the `dd` step consumes, asserts everything):

```python
import struct, sys
BS = 4096
NFILES = int(sys.argv[1]) if len(sys.argv) > 1 else 120
img = open('gfs2lf.img', 'rb').read()
u32 = lambda o: struct.unpack_from('>I', img, o)[0]
u16 = lambda o: struct.unpack_from('>H', img, o)[0]
u64 = lambda o: struct.unpack_from('>Q', img, o)[0]

sb = 128 * 512                                   # GFS2_SB_ADDR
assert u32(sb) == 0x01161970 and u32(sb + 4) == 1
assert u32(sb + 36) == BS                        # sb_bsize

target = []
for blk in range(len(img) // BS):
    o = blk * BS
    if u32(o) != 0x01161970 or u32(o + 4) != 4:  # magic, GFS2_METATYPE_DI
        continue
    if (u32(o + 40) & 0o170000) != 0o040000:      # di_mode: directory
        continue
    if u16(o + 138) != 0:                        # di_height == 0 (stuffed)
        continue
    if not (u32(o + 128) & 0x2):                 # di_flags & GFS2_DIF_EXHASH
        continue
    if u16(o + 146) != 8 or u64(o + 56) != 2048: # di_depth, di_size
        continue
    if u32(o + 148) != NFILES + 2:               # di_entries: . .. + files
        continue
    target.append(o)
assert len(target) == 1, target
dinode = target[0]
leaf_no = u64(dinode + 232)                      # hash[0]
lo = leaf_no * BS
assert u32(lo) == 0x01161970 and u32(lo + 4) == 6 and u32(lo + 16) == 600  # LF, FORMAT_LF
assert u64(lo + 40) == u64(dinode + 32)          # lf_inode == di_num.no_addr
assert img[lo + 24] == 0                         # lf_depth high byte
old = img[lo + 25]
assert old <= 8                                  # lf_depth sane pre-patch
print(f"LEAF_NO={leaf_no}")
print(f"PATCH_OFFSET={lo + 25}")
print(f"OLD_LF_DEPTH={old}  (patch: 0x09 = i_depth 8 + 1)")
```

Patch step (host), keeping an unpatched copy for the negative control (§5):

```sh
cp gfs2lf.img gfs2lf.orig.img
OFF=$(python3 locate_leaf.py 120 | sed -n 's/^PATCH_OFFSET=//p')
test -n "$OFF"
printf '\011' | dd of=gfs2lf.img bs=1 seek=$OFF count=1 conv=notrunc status=none
dd if=gfs2lf.img bs=1 skip=$((OFF-1)) count=2 status=none | od -An -tx1   # expect: 00 09
```

`printf '\011'` is octal 9, portable across coreutils and busybox `printf`.

### 4.4 Guest boot 2: trigger (read-only mount suffices)

```sh
mount -t gfs2 -o lock_nolock,ro /dev/vdb /mnt
echo GFS2_TRIGGERED
ls -f /mnt/d
echo "GFS2_LS_EXIT=$?"
echo GFS2_DONE
poweroff -f
```

`ls -f` (unsorted) walks the hash table from index 0 (`dir_e_read`,
`dir.c:1550-1565`), so slot 0's patched leaf is the first leaf read. The
`GFS2_TRIGGERED` / `GFS2_DONE` markers on the serial console are what the host checker
greps (§5); on the baseline kernel `GFS2_DONE` never appears.

### 4.5 Fallbacks if the parser asserts fail

- **No exhash dinode found / entry count mismatch** (threshold different than modelled —
  e.g. a future stuffed-capacity change): rebuild with more files. The count is a single
  parameter (`NFILES` in boot 1 and the locator argument):
  `python3 locate_leaf.py 300` with the boot-1 loop bound at 300. 300 short-named files
  is far past any plausible stuffed capacity; `i_depth` stays 8 because doubling needs
  a full leaf at `lf_depth == i_depth == 8` (`dir.c:1858-1866`), implausible for 300
  files across 256 hash slots.
- **`di_height != 0` or `di_depth != 8`** (hash table unstuffed / doubled): do **not**
  `dd` blindly — hash slot 0 no longer sits at `dinode+232`. Either (a) rebuild with
  fewer files (e.g. 100, still past the ~80 stuffed capacity for `fNNN` names) to stay
  stuffed at height 0, or (b) extend the locator with an unstuffed walker following
  `gfs2_dir_read_data()` (`dir.c:283-325`, first data block at `+sizeof(meta_header)`).
  Option (a) is the v1 answer; (b) is only needed if (a) proves impossible.
- **`old > 8` pre-patch**: the guest created something unexpected (deep splits pushing a
  leaf to depth 8 is fine — `old == 8` still patches to 9; `old > 8` means `i_depth`
  was not 8). Fail the job and inspect; do not patch.

---

## 5. Checker (baseline vs patched)

Kernel config for both test kernels: `CONFIG_GFS2_FS=y` (built-in `lock_nolock`, no DLM),
`CONFIG_UBSAN=y`, `CONFIG_UBSAN_SHIFT=y`.

| Run | Kernel | Image | Pass criterion |
|---|---|---|---|
| Baseline crash | unpatched | patched (§4.3) | Serial contains within seconds: `shift-out-of-bounds` + `fs/gfs2/dir.c:1569` + `4294967295 is too large for 64-bit` (the three tokens in one report block — grep each within a small context window). `GFS2_TRIGGERED` seen, **`GFS2_DONE` absent** at the host deadline (§5.1). |
| Negative control | unpatched | `gfs2lf.orig.img` (unpatched copy) | `ls -f /mnt/d` lists the files, exit 0, `GFS2_DONE` present, no UBSAN. Guards against a broken image builder. |
| Patched | §3 fix applied | patched (§4.3) | `ls` exits **quickly** (≪ deadline) with EIO (`ls: cannot open directory ... Input/output error`), `GFS2_LS_EXIT` non-zero, **`GFS2_DONE` present**, **no UBSAN line**. The `fatal: filesystem consistency error ... function = get_leaf` withdraw line (§2.3) is expected and allowed. Driver must then `poweroff -f` immediately — do not `sync`/`umount` a withdrawn FS. |

Optional secondary (not a gate): rw-mount the patched image, remove files + `rmdir`
(evict path, `super.c:1323-1327`); baseline signature is UBSAN at `dir.c:2137`. Tempered
by the dealloc double-free nuance (prior finding §1.3).

Grep guidance: require `shift-out-of-bounds` AND (`dir\.c:1569` or `4294967295`) in the
same report. Do **not** require a hung-task splat — a spinning in-kernel loop inside
`getdents` may not trigger the detector before the host deadline, and that is fine.

UBSAN semantics (from prior finding §4.1, re-verified): `BIT(nr)` is `UL(1) << nr`;
at `dir.c:1569` the count is `8u - 9u = 0xFFFFFFFFu`; `CONFIG_UBSAN_SHIFT` reports
"shift exponent 4294967295 is too large for 64-bit type 'unsigned long'" and execution
continues with the masked `shl` count 63 → `len` (`u32`) truncates to 0. Patching
exactly `i_depth + 1` makes this deterministic; a larger patched depth could mask to a
non-zero wrong `len`.

### 5.1 Timeout mechanics — the guest `timeout` cannot reap the spinning task

Critical detail for the driver script: on the baseline kernel the `ls` task spins
*inside* `getdents64` in TASK_RUNNING state. `timeout 10 ls -f /mnt/d` in the guest sends
SIGTERM at 10 s, but a task that never returns to userspace never handles the signal —
`timeout` then blocks in `waitpid` on its child forever. So:

- The guest-side `timeout` is belt-and-braces only; **the authoritative baseline kill is
  the host watchdog**: if `GFS2_DONE` has not appeared within the deadline (e.g. 60 s
  from boot), the host kills QEMU. Baseline pass = UBSAN tokens seen + `GFS2_DONE`
  absent at kill. No orphan concern (task's note): there is a single guest process tree
  and the VM itself is discarded.
- On the patched kernel the same script works cleanly: `ls` returns EIO immediately,
  `GFS2_DONE` prints, `poweroff -f` runs, host sees the marker and a clean exit.

---

## 6. Mergeability

| Axis | Score | Rationale |
|---|---|---|
| Confidence | 5/5 | Static trace complete; every `lf_depth` reader enumerated (§2.2 table); split-path guard re-verified including the pre-guard allocation and the masked-count bypass (§2.4); UBSAN derivation checked against `bits.h`/`ubsan.c` (prior §4.1). |
| Size | 5/5 | One hunk, +7/−0 lines, one file (`fs/gfs2/dir.c`). No ABI/on-disk change; legitimate images unaffected (§2.1). |
| Determinism | 5/5 | §4 image is mount + `ls`; baseline = UBSAN at a fixed `dir.c:1569` then spin (host-killed, §5.1); patched = fast EIO + `GFS2_DONE`; negative control included. |
| Duplicate risk | 3/5 | syzbot gfs2 subsystem fully checked today — clean (§1). lore/patchwork still Anubis-walled from this environment: must re-check from a browser before posting. |
| Impact | 3/5 | Local DoS only: crafted/corrupt GFS2 image hangs a reader (ro) or wedges evict (rw, with double-free side-effects). No privilege escalation. Still worth fixing: filesystems must not hang on corrupt metadata, and GFS2 images are routinely handled from untrusted media. |

**Overall 4/5** (unchanged). Maintainer context (from prior finding): GFS2 is
`S: Supported`, Andreas Gruenbacher <agruenba@redhat.com>, list `gfs2@lists.linux.dev`.
Suggest `Cc: stable` once accepted (old on-disk-format handling; confirm oldest affected
release at patch-writing time). Attach to the post: §4 image builder + §5 before/after
serial logs.

### Bottom line

`lf_depth > i_depth` is never validated; the one-line invariant belongs in `get_leaf()`
(`dir.c:765`), which already receives `dip` and is the sole gate for all three `BIT()`
consumers — a single `gfs2_consist_inode()` + `-EIO` hunk (§3) following the
`glops.c:453-463` / `dir.c:353-357` / `dir.c:1053-1056` precedents fixes readdir, dealloc,
and split (including its wasteful pre-guard allocation and masked-count bypass), making
per-loop guards unnecessary. The CI repro is concrete: Ubuntu `gfs2-utils` `mkfs.gfs2
-p lock_nolock -b 4096`, guest creates 120 files (300-file fallback, §4.5), host `dd`s one
byte at `leaf_no*4096 + 25` (offsetof `lf_depth` = 24, big-endian low byte), baseline =
UBSAN `shift-out-of-bounds` at `dir.c:1569` + spin killed by the host watchdog, patched =
fast EIO + `GFS2_DONE`, no UBSAN. No duplicate found in syzbot or the local tree (lore/
patchwork Anubis-walled — re-check §1 URLs before posting). **Recommend: proceed to CI
reproduction, then post the §3 patch.**
