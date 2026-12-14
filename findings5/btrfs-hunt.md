# Btrfs hunt — findings5 (2026-12-14)

Scope: `fs/btrfs/` only. Kernel tree: `linux/` at commit `36727e33d`
(shallow, `Makefile`: 7.4-rc6). Read-only audit; no build/run performed.
All line numbers re-read and confirmed in this tree on 2026-12-14.

## Dedup hard-gate status (applies to every candidate below)

Every finalist was searched on 2026-12-14; **no source was reachable**, so
every verdict is **UNVERIFIED** (not "confirmed novel"):

| Query (per candidate) | lore.kernel.org | PatchWork | syzbot / web search |
|---|---|---|---|
| `btrfs drop_level drop_progress BUG_ON level 0 corruption tree-checker` | Anubis bot-wall (`webfetch`) | Anubis bot-wall | `websearch` HTTP 402 |
| `"btrfs_root_drop_level" corruption patch lore` | — | — | `websearch` HTTP 402 |
| `"check_extent_item" total_refs zero btrfs patch` | — | — | `websearch` HTTP 402 |
| `"check_dev_extent_item" btrfs length overflow patch` | — | — | `websearch` HTTP 402 |
| `"check_raid_stripe_extent" btrfs patch` | — | — | `websearch` HTTP 402 |
| `btrfs_free_dev_extent BUG_ON dev extent length corruption` | Anubis bot-wall | Anubis bot-wall | `websearch` HTTP 402 |
| `btrfs remove_extent_data_ref BUG_ON num_refs refs_to_drop` | — | — | `websearch` HTTP 402 |
| `btrfs check_raid_stripe_extent tree checker key offset length` | — | — | `websearch` HTTP 402 |
| `syzkaller.appspot.com` direct fetch | — | — | Transport error |
| DuckDuckGo HTML search for drop_level patch | — | — | CAPTCHA challenge |

No duplicate was confirmed; no candidate was dropped on dedup grounds.
Re-run lore/PatchWork/syzbot searches before submitting any of these.

Common trigger note: corrupt-image bugs below assume the image is patched
offline (e.g. Python `struct` edits to the relevant leaf/root item) and the
tree-block metadata checksum (crc32c over the block) is recomputed, then
backed by a VM disk and mounted in QEMU. Tree-checker runs on every leaf
read (`fs/btrfs/disk-io.c:457`), so bypassing it requires the crafted item
to *pass* the checker — which is exactly the gap in each candidate.

---

## 1. `drop_level > root level` passes tree-checker → NULL-deref / `path->nodes[-1]` OOB at mount — 4/5

**Checker gap:** `fs/btrfs/tree-checker.c:1410-1432` (`check_root_item`)
rejects `drop_level >= BTRFS_MAX_LEVEL` and the specific case
`drop_progress.objectid != 0 && drop_level == 0`, but never compares
`drop_level` against the root's own level (`btrfs_root_level(&ri)`,
checked only for `< BTRFS_MAX_LEVEL` at line 1404). A root item with
`level = 0`, `drop_level = 1`, non-zero `drop_progress` passes cleanly.

**Consumer 1 (relocation recovery, mount-time NULL deref):**
`fs/btrfs/relocation.c:1648-1659` (`merge_reloc_root`):
`level = btrfs_root_drop_level(...)` (1), `BUG_ON(level == 0)` passes,
`path->lowest_level = 1`, `btrfs_search_slot()` on a level-0 tree:
`fs/btrfs/ctree.c:2316-2319` hits `level == 0` and goes to `done` before
the `lowest_level` check (line 2329), leaving `path->nodes[1] == NULL`.
Line 1658 then calls `btrfs_node_key_to_cpu(path->nodes[1], …)` on NULL.
Reachable at mount via `btrfs_recover_relocation`
(`fs/btrfs/disk-io.c:3219` → `fs/btrfs/relocation.c:5760`
`merge_reloc_roots`) when a reloc root item has refs > 0.

**Consumer 2 (dead-subvolume drop, OOB path access):**
`fs/btrfs/extent-tree.c:6337-6378` (`btrfs_drop_snapshot` restart branch):
same `BUG_ON(level == 0)` bypass; the loop resets
`level = btrfs_header_level(root->node)` (6354), then breaks only when
`level == btrfs_root_drop_level(root_item)` (6372). With
`drop_level > root level` it never matches, decrements past 0 to -1
(6378), and dereferences `path->nodes[-1]` / `path->slots[-1]` (6356-6366).
Dead roots are queued at mount (`fs/btrfs/root-tree.c:283-300`) and dropped
by the cleaner (`fs/btrfs/transaction.c:2728-2730`).

**QEMU trigger:** mkfs image with a subvolume whose root is a single leaf
(level 0). Patch its root item: `refs = 0` (dead-subvol variant) or a
`BTRFS_TREE_RELOC_OBJECTID` root item with `refs > 0` and `root_key.offset`
= the subvolume id (reloc variant); set `drop_progress.objectid = 256`,
`drop_level = 1`, `level = 0`; fix leaf csum. Mount in QEMU → panic/oops
in `merge_reloc_root` (reloc) or in the cleaner’s `btrfs_drop_snapshot`
(dead subvol) on first transaction commit.

**Fix:** in `check_root_item`, reject
`drop_progress.objectid != 0 && drop_level > btrfs_root_level(&ri)`
(extending the existing check at 1426-1432). Defense-in-depth: replace
the `BUG_ON(level == 0)` at `relocation.c:1649` and `extent-tree.c:6338`
with `-EUCLEAN` returns when `level == 0 || level > root level`.

**Dedup:** UNVERIFIED (see table). **Score: 4/5** — deterministic
mount-time crash, minimal checker fix, existing guard shows intent.

## 2. Extent item with `total_refs == 0` passes tree-checker → `BUG_ON(refs == 0)` in drop restart — 4/5

**Checker gap:** `fs/btrfs/tree-checker.c:1601-1620` reads
`total_refs = btrfs_extent_refs(leaf, ei)` but the only refcount sanity
check is at lines 1807-1813 (`inline_refs > total_refs`). An
`EXTENT_ITEM`/`METADATA_ITEM` with `refs = 0` and no inline refs
(e.g. skinny metadata item of exactly `sizeof(*ei)`, or tree-block item
of `sizeof(*ei) + sizeof(tree_block_info)` with no inline refs) passes.
An on-disk extent item is deleted when its refcount reaches 0, so a
committed 0-ref extent item is corruption.

**Consumer:** `fs/btrfs/extent-tree.c:6363-6370` (drop_snapshot restart
branch) calls `btrfs_lookup_extent_info()` for the root node and then
`BUG_ON(wc->refs[level] == 0)`. The two non-restart callers guard this
exact condition with `-EUCLEAN` (`extent-tree.c:5654-5658` and
`5955-5960`), so line 6370 is an overlooked `BUG_ON` on corrupt metadata.
(Secondary: inline-ref accumulation at `tree-checker.c:1749,1766` also
sums u64 counts into `inline_refs` with no overflow check, so two counts
near 2^63 can wrap the sum under `total_refs`; the `total_refs == 0`
case needs no wrap trick.)

**QEMU trigger:** image with a dead subvolume (root item `refs = 0`),
non-zero `drop_progress`, `drop_level = 1`, and a subvolume root of
level ≥ 1 (fill the subvol with enough files to get an internal node).
Patch the extent-tree leaf: the root node’s extent item `refs := 0`.
Mount → cleaner drops the dead root → restart branch →
`BUG_ON(wc->refs[level] == 0)` panic at `extent-tree.c:6370`.

**Fix:** reject `total_refs == 0` in `check_extent_item` (after line
1603), use `check_add_overflow()` when accumulating `inline_refs`
(lines 1749/1766), and replace `BUG_ON` at `extent-tree.c:6370` with the
same `-EUCLEAN` handling used at 5654-5658.

**Dedup:** UNVERIFIED (see table). **Score: 4/5** — clean checker fix,
clear panic path, mirrors existing guards.

## 3. RAID-stripe-tree extent never validates stride physicals / key length → wrapped BIO offset — 3/5

**Checker gap:** `fs/btrfs/tree-checker.c:2058-2075`
(`check_raid_stripe_extent`) checks only that `key->objectid` is
sector-aligned and the `RAID_STRIPE_TREE` incompat bit is set. It does
not check: `key->offset` (stripe length) is non-zero/aligned or that
`objectid + offset` does not overflow; `item_size` is a multiple of
`sizeof(struct btrfs_raid_stride)` (consumer divides, `raid-stripe-tree.h:56-58`);
or any stride’s `devid`/`physical` (alignment, within-device).

**Consumer:** `fs/btrfs/raid-stripe-tree.c:455-497`
(`btrfs_get_raid_extent_offset`): `found_end = found_logical +
found_length` (458, wraps unchecked), `in_range()` test (465), then
`stripe->physical = physical + offset` (497) with no overflow or
device-boundary check. A crafted stride `physical` near `U64_MAX`
(aligned) plus a small in-chunk `offset` wraps to a small device offset;
the BIO is then issued to the wrong on-disk location (potentially the
superblock/backup-superblock region) instead of failing with `-EIO`.
No mount-time verification of stripe-tree physicals was found.

**QEMU trigger:** `mkfs.btrfs` with the raid-stripe-tree incompat
feature, ≥3 loop devices, balance a file’s chunk to RAID6, write data.
Patch the stripe-tree leaf: set one stride’s `physical` to
`0xFFFFFFFFFFFFF000` (keep devid and item size valid), fix leaf csum.
Overwrite the file range in that chunk in QEMU → BIO targets wrapped
offset near 0 on the device (observable as superblock-area corruption /
data landing at the wrong offset) rather than `-EUCLEAN`/`-EIO`.

**Fix:** in `check_raid_stripe_extent` require aligned non-zero
`key->offset` with `check_add_overflow(objectid, offset)`, require
`item_size % sizeof(struct btrfs_raid_stride) == 0` and ≥ 1 stride, and
require stride physicals sector-aligned; in
`btrfs_get_raid_extent_offset` reject `physical + offset` overflow and
`physical + offset > dev->disk_total_bytes` with `-EUCLEAN`.

**Dedup:** UNVERIFIED (see table). **Score: 3/5** — real checker gap and
wrong-offset write primitive, but setup needs RST + RAID56 and the
impact is corruption rather than an immediate panic.

## 4. Dev-extent item: no size / zero-length / overflow validation → `BUG_ON` in `btrfs_free_dev_extent` — 2/5

**Checker gap:** `fs/btrfs/tree-checker.c:2142-2206`
(`check_dev_extent_item`) reads `struct btrfs_dev_extent` fields without
first requiring `item_size == sizeof(*de)`, checks only alignment of
`length` (2183-2189; 0 is aligned), and its overlap check
`prev_key->offset + prev_len > key->offset` (2198) itself wraps.

**Consumer:** `fs/btrfs/volumes.c:2002-2003` (`btrfs_free_dev_extent`):
`BUG_ON(found_key.offset > start || found_key.offset +
btrfs_dev_extent_length(leaf, extent) < start)` — the second clause
fires for a zero-length previous dev extent, or when
`offset + length` wraps below `start`. Reached from chunk removal:
`volumes.c:3547` (`btrfs_remove_dev_extents`).

**Caveat (why only 2/5):** normal mount verification
(`verify_one_dev_extent`, `volumes.c:8694-8702` length-vs-chunk and
8744-8751 device-boundary, the latter also wrap-prone) rejects most
crafted dev extents, and verified stripes always exact-match a dev
extent offset, so the `ret > 0` BUG_ON branch is mainly reachable when
verification is bypassed (`-o ignorebadroots`, `volumes.c:8820-8821`)
or after post-mount inconsistency. As checker hardening it is still a
legitimate, trivially mergeable fix.

**QEMU trigger:** patch a dev-tree leaf dev extent to `length = 0`
(aligned, passes checker) with a chunk stripe `physical` interior to
the device; mount with `ignorebadroots`; run
`btrfs device remove <dev> <mnt>` in QEMU → search misses the exact
key, previous dev extent has `offset + 0 < start` → `BUG_ON` panic at
`volumes.c:2002`.

**Fix:** in `check_dev_extent_item` require
`item_size == sizeof(*de)`, `length != 0`, and
`check_add_overflow(key->offset, length, &end)`; use the checked end
in the overlap test. Defense-in-depth: replace the `BUG_ON` at
`volumes.c:2002` with `-EUCLEAN`.

**Dedup:** UNVERIFIED (see table). **Score: 2/5** — valid hardening fix,
but exploitability is gated by `ignorebadroots`/post-mount state.
