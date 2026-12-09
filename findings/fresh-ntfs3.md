# ntfs3 fresh hunt — 2026-12-09

Tree: `36727e33dc6a7655d52370afb22696a0b418d70c` (2026-12-07, shallow).
Scope read: `fs/ntfs3/**` (dir, frecord, index, record, run, bitmap, attrib,
inode, file, xattr, attrlist, super, lznt, fsntfs, namei, fslog sampled),
plus `fs/iomap/buffered-io.c` and `include/linux/highmem.h` where paths leave
ntfs3. Syzbot subsystem page checked 2026-12-09: 13 open ntfs3 bugs.
Every candidate below was verified in the code above; pending patches named
in syzbot discussions are **not** in this tree (verified by the cited lines
still being present). Fix sketches are NOT applied.

Headline: the July-2026 commit `7a5aa6c45072` ("release ni_lock before
dir_emit in ntfs_readdir") produced a cluster of still-open bugs (ranks 1–2,
both crashing "now" on syzbot master newer than this tree). Ranks 3–6 are
older, also still present.

## Ranked table

| rank | file:line | bug class | severity | confidence | CI-repro feasibility in QEMU |
|---|---|---|---|---|---|
| 1 | `fs/ntfs3/dir.c:568-573` + `fs/ntfs3/frecord.c:759-760` | UAF read: `root->ihdr` walked after `ni_unlock`, writeback frees/swaps the primary MFT record (`swap`+`kfree`) or frees emptied subrecords | High (KASAN slab-UAF, 2 syzbot IDs) | High (code + syzbot stacks; patches pending, not in tree) | High — syzbot C repro exists for `ntfs_read_hdr`; crafted dir inode with attr_list + concurrent getdents/writeback, KASAN kernel |
| 2 | `fs/ntfs3/dir.c:574-575,618-619,625` | Double `ni_unlock` (mutex unlock imbalance) on every `ntfs_read_hdr` error / ctx-full path | Medium-High (lockdep WARN, UB on unlocked mutex) | High (traced all paths; syzbot stack at `dir.c:625`) | High — crafted corrupt root entry (`-EINVAL`) or tiny `getdents` buffer (`+1` ctx-full) on any dir; deterministic, no race |
| 3 | `fs/ntfs3/bitmap.c:352-354` (merge at `254,270`, extension `294-308`) | Free-extent tree corruption: duplicate-start insert WARN ignored, `count++` anyway, node only in count tree | Medium (tree/`wnd->count` inconsistency, leaked node, potential double-allocation) | High that bug fires (syzbot C repro, retest Dec 2026 still reports); Medium on exact sub-mechanism | High — mount rw, unlink/evict crafted file with overlapping runs; syzbot C repro |
| 4 | `fs/ntfs3/attrib.c:987,330-332` vs `fs/ntfs3/inode.c:909-916` | Lock-order inversion deadlock: mmap-fault folio lock → `run_lock`, truncate holds `run_lock` write → folio lock | Medium (hung tasks, DoS) | Medium (mechanism verified in tree; syzbot last crash ~121d ago, Nov-2026 retest ambiguous: 1 crash, 1 no-crash) | Medium — needs 2 threads (mmap fault vs truncate of resident file) racing; syz repro exists, may need retries |
| 5 | `fs/ntfs3/inode.c:850-854`, `fs/ntfs3/frecord.c:1944-1948`, `fs/ntfs3/attrib.c:337-338` | iomap folio-state desync: direct `folio_mark_uptodate` bypasses iomap ifs tracking → `ifs_free` WARN at evict | Low (WARN_ONCE; no corruption shown) | Medium-High (3 syzbot IDs, one crash sample traced to `ntfs_evict_inode`) | High — syzbot C repro for evict case; read/truncate/evict crafted resident/sparse file |
| 6 | `fs/ntfs3/super.c:637-639,650-652` | Ignored `proc_create_data` failure → unconditional `remove_proc_entry` of never-created entries in `ntfs_put_super` | Low (WARN only) | High (code unchanged; syzbot crashed on this exact HEAD 2026-12-08) | Medium-Low — needs fault injection (`fail_nth`/slab fail) during mount; plain QEMU mount will not fail the allocation |

---

## 1. UAF: `ntfs_readdir` walks `root->ihdr` in freed MFT record memory

**Evidence.**

`ntfs_readdir` takes `ni_lock`, loads subrecords, gets `root`, then drops the
lock before walking the root entries (`fs/ntfs3/dir.c:539-573`):

```c
ni_lock(ni);
if (!ni->mi_loaded && ni->attr_list.size) { ... ni_load_all_mi(ni); ... }
root = indx_get_root(&ni->dir, ni, NULL, NULL);
...
ni_unlock(ni);                       /* dir.c:568 */
err = ntfs_read_hdr(sbi, ni, &root->ihdr, 0, pos, name, ctx);  /* dir.c:573 */
```

`root` is an interior pointer into an MFT record buffer:
`indx_get_root` returns `resident_data_ex(a, ...)` (`fs/ntfs3/index.c:1044`),
where `a` is found by `ni_find_attr` across primary **and subrecords**
(`fs/ntfs3/index.c:1036`). The comment at `dir.c:562-567` claims lifetime is
"bound to the inode" and protected by shared `i_rwsem`. Both halves are false:

* `ni_write_inode` does not take `i_rwsem`; it only `ni_trylock(ni)`
  (`fs/ntfs3/frecord.c:3196-3200`). Once readdir unlocks, writeback wins.
* If `attr_list.dirty`, writeback calls `ni_try_remove_attr_list`
  (`fs/ntfs3/frecord.c:3264-3266`), whose rollback path does
  `swap(mrec, ni->mi.mrec); kfree(mrec);` (`fs/ntfs3/frecord.c:757-761`) —
  freeing the very buffer `&root->ihdr` points into (the buffer was
  `kmalloc(record_size)` in `mi_init`, `fs/ntfs3/record.c:105`).
* Even on the success path, `ni_try_remove_attr_list` compacts attributes
  in-place in the primary (`fs/ntfs3/frecord.c:684,711-724,745`) and then
  `ni_write_inode` writes and `mi_put`s emptied subrecords
  (`fs/ntfs3/frecord.c:3277-3299`) — freeing a subrecord buffer that may
  contain `ATTR_ROOT`, mid-walk.

The reader meanwhile loops in `ntfs_read_hdr` dereferencing `e->size`
(`fs/ntfs3/dir.c:426-427`) and passes `&e->ref` down
`ntfs_dir_emit` → `ntfs_iget5` (`fs/ntfs3/dir.c:396`, `fs/ntfs3/inode.c`
`ntfs_read_mft` reading `ref->seq`) — exactly the two syzbot stacks:
"KASAN: slab-use-after-free Read in ntfs_read_hdr" (extid
`7f14bc1da1f4da6518e5`, C repro) and "...in ntfs_iget5_flags" (extid
`62769d828b0914efeb09`). Syzbot AI bisection attributes both to
`7a5aa6c45072`; I verified the mechanism independently above.

**Trigger (crafted image).** RW-mounted NTFS image with a directory inode
with an attribute list (`attr_list.size>0`, `dirty` set during runtime ops
such as link/unlink/rename on that dir) and enough root entries. Thread A:
`getdents64` on the dir (small user buffer widens the window: `dir_emit`
faults into user pages). Thread B: any op that dirties the dir + writeback
(`syncfs`, `fsync`, or background writeback) hitting the rollback `swap`
path (attribute insertion into primary fails — crafted record sizes make
this deterministic-ish) or emptying subrecords. Read of size 2 at
`e->size`/`ref->seq` in freed kmalloc-1k triggers KASAN.

**Confidence / disproof.** High. Would be disproven if some other lock
pinned `mi.mrec` during unlocked walk — none exists: `ni_lock` is the only
guard (`fs/ntfs3/ntfs_fs.h:1250-1268`) and writeback explicitly only
trylocks it. Note the `mi_loaded` block (`dir.c:541-551`) does not close
this: it loads subrecords under lock but the buffers remain freeable/
mutable by the trylock path afterwards.

**Existing patches (not in tree).** Two competing fixes on lore:
"[PATCH] ntfs3: snapshot root index entries before unlocking" (2026-11-11,
for the iget5 report) and "[PATCH] ntfs3: avoid freeing the primary MFT
record during attribute list removal" (2026-12-03, for read_hdr). The
second alone is insufficient per above: in-place compaction and emptied-
subrecord `mi_put` still race the walk. The snapshot approach (copy the
ihdr+entries or collect names/refs under lock, emit after unlock) closes
all three sub-cases. Defense-in-depth bonus fix: rollback in
`ni_try_remove_attr_list` should `memcpy` back instead of `swap`+`kfree`.

## 2. Double `ni_unlock` in `ntfs_readdir` error paths

**Evidence.** Lock taken at `dir.c:539`; root branch unlocks at `dir.c:568`,
and on any `ntfs_read_hdr` error jumps straight to `out:`:

```c
err = ntfs_read_hdr(...);   /* dir.c:573 */
if (err)
    goto out;               /* dir.c:574-575 — still unlocked */
ni_lock(ni);                /* dir.c:577 — only on success */
```
`out:` unconditionally unlocks again (`fs/ntfs3/dir.c:625`). Identical
pattern in the node loop: unlock `dir.c:610`, error `goto out` at
`dir.c:618-619`, relock only on success at `dir.c:621`. `ni_unlock` is a
plain `mutex_unlock` (`fs/ntfs3/ntfs_fs.h:1265-1268`). All other `goto out`
paths from the locked state are balanced; these two are not — I traced
every exit.

`ntfs_read_hdr` returns `-EINVAL` for corrupt entries (`dir.c:423-429,438`)
and `+1` when ctx is full (`dir.c:444-447`) — the latter is the *normal*
small-buffer `getdents` path, no corruption needed. Syzbot:
"WARNING: bad unlock balance in ntfs_readdir" (extid `5c0ed4f2974a8b100ed4`,
17,643 crashes, still crashing "now" on master `b83b037f`); sample stack
shows the third unlock at `dir.c:625` with only `f_pos_lock` +
`i_mutex_dir` held. Cause commit again `7a5aa6c45072`.

**Trigger.** Either (a) crafted dir whose root `INDEX_HDR` has an entry
with `e_size < sizeof(NTFS_DE)` or `off+e_size > used` → `-EINVAL`, or
(b) any directory, `getdents64` with a buffer small enough that
`dir_emit` returns false in the root branch → `+1`. Deterministic WARN.

**Confidence / disproof.** High — pure control-flow reachability, no race.
Disproven only if `mutex_unlock` on an unlocked mutex were harmless; with
lockdep it WARNS (proven), and it is UB for the rtmutex owner tracking
regardless.

**Existing patch (not in tree).** "[PATCH v3] fs/ntfs3: fix double
ni_unlock() in ntfs_readdir()" (2026-12-05; v1/v2 Oct 2026). Fix sketch:
track locked state (or relock before `goto out` at both sites) and make
`out:` unlock only if held. Must be coordinated with fix 1 — a snapshot
redesign should restructure this function's lock lifetime wholesale.

## 3. `wnd_add_free_ext`: duplicate free-extent start corrupts bitmap trees

**Evidence.** `rb_insert_start` WARNS and returns false on duplicate start
key (`fs/ntfs3/bitmap.c:200-219`, WARN at 217), but the caller ignores the
result, inserts into the count tree anyway, and increments `wnd->count`:

```c
rb_insert_start(&wnd->start_tree, e);   /* bitmap.c:352 */
rb_insert_count(&wnd->count_tree, e);   /* bitmap.c:353 */
wnd->count += 1;                        /* bitmap.c:354 */
```

Merging before insert only handles exact adjacency: left neighbour merged
only if `e->start.key + e->count.key == bit` (`bitmap.c:254`), right
neighbours only while `e->start.key <= end_in` (`bitmap.c:265-285`). When
`wnd->uptodated != 1` (tree incomplete — extent limit dropped fragments,
`bitmap.c:240-244,312-322`), the backward/forward scan at
`bitmap.c:294-308` extends `bit`/`end_in` over bitmap-free runs with no
re-check against existing tree extents, so the final insert can land
exactly on an existing start (duplicate → WARN, node orphaned from
`start_tree`, still counted and present in `count_tree`) or overlap one.

Callers: `wnd_set_free` clears bits then calls `wnd_add_free_ext`
(`bitmap.c:750,760`), reached via `mark_as_free_ex`
(`fs/ntfs3/fsntfs.c:2518,2528`) from `run_unpack` with `RUN_DEALLOCATE`
(`fs/ntfs3/run.c:1141-1147`) during `ni_delete_all` on evict/unlink.
Syzbot sample stack is exactly this path, WARN at `rb_insert_start`
(bitmap.c:217) from `wnd_add_free_ext+0xb92`. Consequences beyond the
WARN: `wnd_close` walks only `start_tree` (`bitmap.c:131-139`) so the
orphan leaks; `wnd->count` is inflated (extent-limit accounting wrong);
`wnd_allocate` picks the biggest extent from `count_tree`
(`bitmap.c:1077`) which may now describe a range overlapping a
`start_tree` extent — potential double-allocation of clusters.

**Trigger.** Crafted image: file whose runlist (freed on unlink/evict)
covers free ranges that overlap/are adjacent to already-free extents in
ways the exact-adjacency merge misses, especially on a volume fragmented
enough that `uptodated != 1`. Then `unlink`/`umount` (evict). Syzbot C
repro exists (extid `323f07d372f692a127b3`); Dec-2026 retest on newer
master still reports.

**Confidence / disproof.** High that the WARN/inconsistency fires
(syzbot + code); Medium on which precise overlap shape my extension-scan
theory requires — disprovable by checking whether the repro's volume has
`uptodated == -1` at crash time (add temporary printk in a test kernel).
Either way the ignored return at `bitmap.c:352-354` is a real invariant
break waiting for any duplicate-start caller.

**Existing patch (not in tree).** "[PATCH] fs/ntfs3: merge overlapping
free extents in wnd_add_free_ext()" (2026-11-05). AI-generated patch
attempts in May 2026 failed syzbot testing (💥). Fix sketch: merge any
existing extent overlapping `[bit, bit+len)` (not only exact adjacency),
re-check after the uptodated-extension scan, and do not `count++`/insert
into count tree when start insert fails.

## 4. Deadlock: `attr_data_get_block` vs `attr_make_nonresident` lock inversion

**Evidence.** Reader side: mmap fault holds the folio lock →
`ntfs_read_folio` → `iomap_read_folio` (`fs/ntfs3/inode.c:863`) →
`ntfs_iomap_begin` → `attr_data_get_block` (`fs/ntfs3/inode.c:985-986`),
which does `down_read(&ni->file.run_lock)` (`fs/ntfs3/attrib.c:987`),
escalating to `ni_lock` + `down_write(run_lock)` on cache miss
(`attrib.c:999-1006`). Writer side: `ntfs_set_size` holds `ni_lock` +
`down_write(run_lock)` across `attr_set_size` (`fs/ntfs3/inode.c:909-919`)
→ `attr_set_size_ex` resident branch (`attrib.c:482-484`) →
`attr_set_size_res` converts when `new_size > record_size`
(`attrib.c:405-408`) → `attr_make_nonresident` locks folio 0 with
`__filemap_get_folio(..., FGP_LOCK|FGP_CREAT, ...)` (`attrib.c:330-341`).
Order inversion: fault path is folio→run_lock, truncate path is
run_lock→folio. Syzbot sample (extid `ca081116e9150ecfe495`) shows both
tasks hung 143s in exactly these frames (`attr_data_get_block` down_read
vs `attr_make_nonresident` folio_lock).

**Trigger.** RW mount; small resident file (crafted image or created
file); thread A touches an mmap of it (fault at offset 0), thread B
concurrently `truncate(fd, >record_size)`. Interleaving: B acquires
`run_lock` write first, A faults in and blocks on `run_lock` holding the
folio, B blocks on the folio. Race-timing dependent.

**Confidence / disproof.** Medium: lock-order mechanism is unambiguous in
current code, but syzbot has no crash since ~2026-08 (last: 121d before
2026-12-09) and the 2026-11-03 retests were split (one report, one
no-crash) — the window may have narrowed (e.g. resident fast-path changes
in the iomap conversion) without the inversion being removed. Disproven
if `attr_data_get_block`'s read-side `run_lock` acquisition can never
sleep while a fault folio is locked (it can: `down_read` at attrib.c:987
is the hung frame in the sample).

**Existing patches.** None found in syzbot discussions (monthly reports
only); two fix-bisect attempts returned OK inconclusively. Fix sketch:
drop/retry around the folio lock in `attr_make_nonresident` (don't sleep
on folio lock while holding `run_lock` write — e.g. `FGP_TRYLOCK` +
defer the pagecache fill, or fill via the new clusters instead), or take
`run_lock` after ensuring no fault can be in `attr_data_get_block`
(truncate already holds inode lock — faults don't, which is the hole).

## 5. iomap folio uptodate desync (`ifs_free` WARN family)

**Evidence.** iomap tracks per-block state in `ifs` attached to the folio
and asserts at free: `ifs_is_fully_uptodate(folio, ifs) ==
folio_test_uptodate(folio)` (`fs/iomap/buffered-io.c:294-295`, in
`ifs_free` at 286-297). ntfs sets the folio flag directly in several
places without touching ifs state:

* `ntfs_read_folio` fast path: `folio_zero_range` +
  `folio_mark_uptodate` for `i_valid <= vbo` (`fs/ntfs3/inode.c:850-854`),
  bypassing `iomap_read_folio` at `inode.c:863`;
* compressed path in `ni_read_folio_cmpr`: same for `vbo >= i_size`
  (`fs/ntfs3/frecord.c:1944-1948`);
* resident→nonresident conversion: `folio_fill_tail` (which itself only
  copies/zeroes, `include/linux/highmem.h:676-700`) +
  `folio_mark_uptodate` + dirty (`fs/ntfs3/attrib.c:337-341`).

Three syzbot IDs trace here: "WARNING in ntfs_evict_inode" (extid
`3db654d91b471c4d7a7d`, sample: `ifs_free` WARN via
`truncate_inode_pages_final` from `ntfs_evict_inode`,
`fs/ntfs3/inode.c:2029`), "WARNING in ifs_free" (extid
`d3a62bea0e61f9d121da`), "WARNING in iomap_read_inline_data (2)" (extid
`079e16bc964fb91acb4a` — inline path at `buffered-io.c:418-441` uses
`iomap_set_range_uptodate` at :440, the sync ntfs's direct marks skip).
Cause per syzbot bisection: the Dec-2025 iomap conversion
(`099ef9ab9203`). Crafted-image angle: `valid_size`/`data_size` from
on-disk attrs set `i_valid` vs `i_size` (`fs/ntfs3/inode.c:592-601`),
so a crafted resident/sparse file steers reads into the bypass paths;
unmount/evict then trips the WARN.

**Confidence / disproof.** Medium-High for the evict/ifs_free pair (one
stack proves it); Medium that all three IDs are one root cause — the
inline-data variant may be a distinct WARN site. Disproof for a given
stack: show the folio had no ifs attached (then no WARN possible) —
syzbot stacks show ifs present.

**Existing patches (not in tree).** "[PATCH] ntfs3: sync uptodate with
iomap folio state in read_folio" (2026-09-21) reportedly passed one
syzbot retest ("OK") but the bugs remain open and the bypasses above are
still present here, so it was not merged or is incomplete. Fix sketch:
route these paths through `iomap_set_range_uptodate` /
`ifs` helpers when `folio->private` exists, or attach/sync state before
marking. Severity stays Low: proven impact is the WARN; no data
corruption demonstrated.

## 6. `ntfs_create_procdir` ignores `proc_create_data` failure

**Evidence.** 

```c
e = proc_mkdir(sb->s_id, proc_info_root);
if (e) {
    proc_create_data("volinfo", 0444, e, &ntfs3_volinfo_fops, sb);  /* super.c:637 */
    proc_create_data("label", 0644, e, &ntfs3_label_fops, sb);      /* super.c:638 */
    sbi->procdir = e;                                               /* super.c:639 */
}
```
Removal assumes both children exist (`fs/ntfs3/super.c:650-652`), called
from `ntfs_put_super` (`super.c:771`), itself reached on failed-mount
teardown after `ntfs_create_procdir` at `super.c:1810`. If either
`proc_create_data` returns NULL (allocation failure in `__proc_create`),
`remove_proc_entry` on the missing name WARNS (syzbot sample:
`remove_proc_entry+0x35a` at `fs/proc/generic.c:742`, via
`ntfs_remove_procdir` super.c:650). Syzbot extid
`d7aeb9ab7b1cc022914e` crashed on this exact HEAD (`36727e33`) on
2026-12-08. Not image-triggerable per se — needs fault injection during
mount (syzbot C repro), hence rank 6 despite High code confidence.

**Existing patches (not in tree).** Two competing: "[PATCH] fs/ntfs3:
handle proc_create_data() failure in ntfs_create_procdir()" and "[PATCH]
fs/ntfs3: reject remove procdir if create failure" (both 2026-11-27).
Fix sketch: check returns, only set `sbi->procdir` on full success
(clean up `e` otherwise), or replace triple `remove_proc_entry` with
`remove_proc_subtree(sb->s_id, proc_info_root)`.

---

## Checked, nothing solid claimed

* **Resident/nonresident attr bounds** (`fs/ntfs3/record.c:198-382`):
  `mi_enum_attr` bounds resident `data_size <= asize - data_off`
  (record.c:287-288), `asize <= used <= total` (270-271), svcn/evcn and
  alloc/data/valid size relations (325-375). The one-page resident copy
  in `attr_data_get_block_locked` additionally rejects
  `data_size > PAGE_SIZE` (`fs/ntfs3/attrib.c:1055-1087`) and boot-sector
  record size is capped at 4096 (`fs/ntfs3/super.c:1125-1129`,
  `fs/ntfs3/ntfs_fs.h:46`). No bypass found.
* **Runlist unpack** (`fs/ntfs3/run.c:1026-1168`): signed-offset and
  length overflow checks (`check_add_overflow` at 1101, 1110, 1131),
  `next_vcn > evcn+1` bound (1114), LCN within volume (1133), zero
  len/dlcn rejected (1078, 1095). Solid.
* **EA/xattr parsing** (`fs/ntfs3/xattr.c:73-187`): whole-buffer walk
  validates `packed_size <= ea_size <= remaining` whether or not
  `ef->size` is set (161-176) before `find_ea`/`ntfs_get_ea` copy
  `elength` bytes (xattr.c:288-308). Solid.
* **Index headers** (`fs/ntfs3/index.c:615-690,912-963`): `index_hdr_check`
  enforces alignment, `end<=tot<=bytes`, per-entry `key_size` fit and
  subnode-flag consistency; `indx_init` applies it to the root resident
  value; buffer path applies it via `index_buf_check`. One residual
  smell — `ntfs_dir_emit` reads `fname->type`/`dup` before
  `de_fname_fits` (`fs/ntfs3/dir.c:347-368`) — is covered by those
  checks on all paths I traced (iget-time `indx_init`, `indx_read`
  buffer check), so not claimed.
* **LZNT decompress** (`fs/ntfs3/lznt.c:227-295,361-458`): offset,
  truncation, and chunk-fit checks at 270, 274-275, 385, 404-407. Solid.
* **Fixup validation** (`fs/ntfs3/fsntfs.c:174-210`): `fo` parity/bounds,
  `fn*SECTOR_SIZE <= bytes` checked before the sector-tail rewrite loop.
  Solid.
* **Stale syzbot leads not ranked:** "possible deadlock in mi_read (2)"
  (extid `17f812893d5906837f33`; sample chain
  `ntfs_link`→`mi_read` ni_lock at `fs/ntfs3/record.c:148` — plausible
  lockdep chain via `ntfs_look_free_mft`, but no closed cycle traced in
  current code and a July-2026 dir_emit patch series is in flight;
  needs a lockdep repro to claim), "possible deadlock in
  page_cache_ra_order" (no crash in 46d), "BUG in evict (2)" (shared
  with jfs, last 326d), KMSAN iov_iter_alignment (last 240d). Also noted:
  `ntfs_dir_emit` still calls `ntfs_iget5` under the unlocked-readdir
  regime (`dir.c:395-401`) — relevant to rank 1's window widening, and
  the subject of the unmerged "[PATCH 1/2] remove ntfs_iget5 call in
  ntfs_dir_emit" (2026-07-01), but no standalone deadlock cycle verified.

## Method note

Syzbot was used only as a hint list (13 open ntfs3 bugs, subsystem page
2026-12-09); every ranked item was then re-derived from this tree's code
and its pending-patch status confirmed by the absence of the fix in the
cited lines. No kernel-tree files were modified; no builds run.
