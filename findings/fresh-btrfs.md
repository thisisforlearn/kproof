# btrfs reservation bugs — fresh verification (Bug 3 primary, Bug 1 secondary)

Date: 2026-12-09
Kernel source: `D:\bugs-in-linux\linux` @ `36727e33dc6a7655d52370afb22696a0b418d70c`
("myri10ge: fix arm64 build error", shallow clone). Prior analysis:
`D:\bugs-in-linux\findings\btrfs-warnings.md` (2026-12-08).

Access notes: lore.kernel.org and git.kernel.org are behind an Anubis bot check
that the fetcher cannot pass (verified 2026-12-09: git.kernel.org commit page
returns the Anubis "Making sure you're not a bot!" page). Mailing-list evidence
below is from marc.info linux-btrfs archives instead. Web search integration
unavailable (HTTP 402). Syzbot bug pages and C reproducers fetched directly
from syzkaller.appspot.com.

## Status

- Bug 3 (`WARNING in __add_block_group_free_space`, extid
  `6931616d57696102d8aa`): **CONFIRMED still present in current code** at the
  accounting level. Open upstream, `prio:high`, still crashing on master
  (syzbot: last crash 5d before 2026-12-09 fetch; C repro confirmed
  `Reproduced: ✅` 2026-10-31; crashes continue through 2026-12-04).
- Bug 1 (`WARNING in btrfs_add_to_free_space_tree (2)`, extid
  `554a2e08e4abc56984a9`): **CONFIRMED still present**, same reservation
  family, still crashing on master (last crash ~6h before fetch).
- Bug 2: deprioritized per tasking (catch-all/inconsistency); not re-verified.
- **No existing patch** for either extid found (see "Existing patches").
- Important downgrade vs prior analysis: the minimal "reserve 3 items"
  fix is *accounting-correct* but is **not proven to silence the crafted
  syzbot reproducer**, because that reproducer fails on *physical* metadata
  exhaustion and the delayed-refs reserve is a soft limit at insert time.
  See "Bug 3 fix — sufficiency caveat". An A/B QEMU test is required before
  claiming the syzbot bug fixed.

---

## Bug 3 — `__add_block_group_free_space` ENOSPC abort

### Reservation site (what is reserved)

`fs/btrfs/delayed-ref.c:135-148`:

```c
void btrfs_inc_delayed_refs_rsv_bg_inserts(struct btrfs_fs_info *fs_info)
{
	struct btrfs_block_rsv *delayed_rsv = &fs_info->delayed_refs_rsv;

	spin_lock(&delayed_rsv->lock);
	/*
	 * Inserting a block group item does not require changing the free space
	 * tree, only the extent tree or the block group tree, so this is all we
	 * need.
	 */
	delayed_rsv->size += btrfs_calc_insert_metadata_size(fs_info, 1);
	delayed_rsv->full = false;
	spin_unlock(&delayed_rsv->lock);
}
```

Release site, `fs/btrfs/delayed-ref.c:154-164`, symmetric 1 item:

```c
	const u64 num_bytes = btrfs_calc_insert_metadata_size(fs_info, 1);
```

`btrfs_calc_insert_metadata_size(fs_info, n)` = `nodesize * BTRFS_MAX_LEVEL * 2 * n`
(`fs/btrfs/fs.h:1043-1047`) — i.e. worst-case COW path cost per inserted item.

The comment at `delayed-ref.c:140-144` ("does not require changing the free
space tree") is **false in current code** (see insert inventory below).

### Callers of inc/dec (complete)

- `btrfs_inc_delayed_refs_rsv_bg_inserts()` — single caller:
  `btrfs_make_block_group()` at `fs/btrfs/block-group.c:3107`, immediately
  after linking the new bg onto `trans->new_bgs` (`block-group.c:3106`).
- `btrfs_dec_delayed_refs_rsv_bg_inserts()` — two callers:
  - `btrfs_create_pending_block_groups()` at `fs/btrfs/block-group.c:2958`
    (per-bg, on both success and error paths via the `next:` label);
  - `btrfs_cleanup_pending_block_groups()` at `fs/btrfs/transaction.c:2169`
    (transaction-abort cleanup of still-pending block groups).

Any fix must change inc and both dec paths consistently (they share the one
helper pair, so a helper-level fix covers all three).

### Insert inventory — what `btrfs_create_pending_block_groups()` actually inserts

`fs/btrfs/block-group.c:2913-2998`, per pending block group:

1. **Block group item** — `insert_block_group_item()` (`block-group.c:2930`,
   defined `:2778-2823`, `btrfs_insert_item()` at `:2815`) into the extent
   tree or block group tree. **1 item, charged to `delayed_refs_rsv`**
   (both roots get `&fs_info->delayed_refs_rsv` in
   `btrfs_init_root_block_rsv()`, `fs/btrfs/block-rsv.c:415,417`).
2. **Chunk item** — `btrfs_chunk_alloc_add_chunk_item()` (`block-group.c:2936`,
   only if `BLOCK_GROUP_FLAG_CHUNK_ITEM_INSERTED` unset) into the chunk tree.
   **Not charged to this reserve**: chunk root uses `chunk_block_rsv`
   (`block-rsv.c:427`), reserved separately via
   `check_system_chunk()`/`reserve_chunk_space()` (`block-group.c:4242-4253,4232-4235`).
3. **Dev extent item(s)** — `insert_dev_extents()` (`block-group.c:2941-2942`,
   `btrfs_insert_empty_item()` at `:2846`) into the dev tree, 1 per stripe.
   **Not charged to this reserve**: dev root uses `global_block_rsv`
   (`block-rsv.c:422`).
4. **Free-space-tree items (only when FST compat_ro is set)** —
   `btrfs_add_block_group_free_space()` (`block-group.c:2945`):
   - early-returns unless `FREE_SPACE_TREE` compat_ro
     (`fs/btrfs/free-space-tree.c:1467-1468`);
   - `__add_block_group_free_space()` (`free-space-tree.c:1401-1460`) runs
     because `btrfs_make_block_group()` sets
     `BLOCK_GROUP_FLAG_NEEDS_FREE_SPACE` exactly when compat_ro FST is set
     (`block-group.c:3048-3049`), and clears it at `free-space-tree.c:1408`;
   - **4a. FREE_SPACE_INFO item**: `add_new_free_space_info()`
     (`free-space-tree.c:1444` → `btrfs_insert_empty_item()` at
     `free-space-tree.c:82`). **1 item, charged to `delayed_refs_rsv`**
     (FST root, `block-rsv.c:416`).
   - **4b. Whole-bg free-space item**: `__btrfs_add_to_free_space_tree(trans,
     block_group, path, start, length)` (`free-space-tree.c:1450`, defined
     `:1000-1019`). The nested `__add_block_group_free_space()` is a no-op
     (flag already cleared); `using_bitmaps()` reads the just-inserted info
     (`flags=0`, `free-space-tree.c:806-815`), so the extent path
     `add_free_space_extent()` inserts **1 FREE_SPACE_EXTENT item**.
     (Bitmap path `modify_free_space_bitmap()` would also be 1 item for a
     fresh bg.) **Charged to `delayed_refs_rsv`.**

Context that makes this reserve the *only* source: `__btrfs_end_transaction()`
releases the transaction reserve and sets `trans->block_rsv = NULL`
(`fs/btrfs/transaction.c:1118-1119`) immediately before calling
`btrfs_create_pending_block_groups()` (`transaction.c:1121`), so all inserts
above draw on their roots' reserves — items 1, 4a, 4b on `delayed_refs_rsv`.

### Recount

| Inserts charged to `delayed_refs_rsv` per pending bg | Count |
|---|---|
| Reserved today (`delayed-ref.c:145`, `:157`) | **1** |
| Needed without FST (item 1 only) | 1 |
| Needed with FST compat_ro (items 1 + 4a + 4b) | **3** |

**Shortfall: 2 insert-items per block group on every FST filesystem.**
Chunk/dev inserts (items 2–3) are excluded — they have their own reserves
(chunk/global), though physically all draw blocks from the same metadata
space_info pool (relevant to the sufficiency caveat below).

Origin (marc.info, `linux-btrfs`, 2023-09-28, msg
`e05c33c1b696f1af1b4fdb3d0989fbcdbdeb5340.1695895841.git.fdmanana@suse.com`):
commit `e05c33c1b696` "btrfs: stop reserving excessive space for block group
item insertions" (Filipe Manana) replaced
`trans->delayed_ref_updates++` + `btrfs_update_delayed_refs_rsv()` — which
reserved `btrfs_calc_delayed_ref_bytes(fs_info, 1)`, i.e. 1 insert-item
worth, **×2 when FST mount option set** (`fs/btrfs/delayed-ref.h:309-328`) —
with the new 1-item helpers, arguing "we only need to insert a block group
item". That reasoning missed the two FST inserts in the same pending-bg
sequence. Note even the pre-existing amount (2 with FST) was < 3 needed;
the commit widened an existing under-reservation from 3-vs-2 to 3-vs-1.

### Exact crash path today (syzbot sample, extid 6931616…)

`fallocate()` → async reclaim kworker → `flush_space(ALLOC_CHUNK_FORCE)`
(`fs/btrfs/space-info.c:1455,902-912`) →
`__btrfs_end_transaction()` (`transaction.c:1121`) →
`btrfs_create_pending_block_groups()` (`block-group.c:2945`) →
`btrfs_add_block_group_free_space()` → `__add_block_group_free_space()` →
`add_new_free_space_info()` (`free-space-tree.c:1444`) →
`btrfs_insert_empty_item()` COW allocation fails `-ENOSPC` (R12 =
`0xffffffe4`) → `btrfs_abort_transaction(trans, ret)` at
`free-space-tree.c:1446` → `WARN_ON(btrfs_abort_should_print_stack(-ENOSPC))`
in the abort macro (`fs/btrfs/transaction.h:257-270`; `-ENOSPC` not in the
suppress list at `transaction.h:217-226`). Matches current tree line numbers.

### Minimal fix sketch (NOT applied)

Make the bg-inserts reserve match the delayed-backed inserts actually made:

```c
/* fs/btrfs/delayed-ref.c */
static u64 bg_inserts_metadata_size(struct btrfs_fs_info *fs_info)
{
	unsigned int items = 1;	/* block group item */

	if (btrfs_fs_compat_ro(fs_info, FREE_SPACE_TREE))
		items += 2;	/* FREE_SPACE_INFO + free-space extent */

	return btrfs_calc_insert_metadata_size(fs_info, items);
}
```
Use it in both `btrfs_inc_delayed_refs_rsv_bg_inserts()` (`delayed-ref.c:145`)
and `btrfs_dec_delayed_refs_rsv_bg_inserts()` (`delayed-ref.c:157`); fix the
stale comments (`delayed-ref.c:131-144,150-153`). Single-caller inc
(`block-group.c:3107`) needs no change; both dec callers share the helper.

Rationale for compat_ro test at inc time: `NEEDS_FREE_SPACE` is set iff
compat_ro FST is set at bg creation (`block-group.c:3048-3049`), and
`btrfs_add_block_group_free_space()` re-tests the same flag at insert time
(`free-space-tree.c:1467`) — the two tests agree unless FST is being enabled
mid-flight (the mount-option-vs-compat_ro mismatch noted at
`delayed-ref.h:317-325`). A conservative variant tests
`btrfs_test_opt(fs_info, FREE_SPACE_TREE) || compat_ro`, mirroring
`btrfs_calc_delayed_ref_bytes()`; costs a harmless over-reservation in the
rare transition window. Maintainer preference between the two is a review
question; either is accounting-sound.

### Bug 3 fix — sufficiency caveat (where prior analysis was too confident)

Reserving 3 instead of 1 is the *correct accounting*, but two facts mean it
may not, by itself, stop the syzbot WARN:

1. **The reserve is soft at insert time.** `btrfs_inc_…` only bumps
   `delayed_rsv->size` (`delayed-ref.c:145`); bytes are actually taken by
   `btrfs_use_block_rsv()` (`fs/btrfs/block-rsv.c:506-602`), which on
   insufficiency falls back to reserving directly from the space_info
   (`:549`), then the global reserve (`:585`), then emergency flush
   (`:596`) — none of which consults the bg-insert size. And no
   `btrfs_delayed_refs_rsv_refill()` call exists in the chunk-allocation
   path between `btrfs_make_block_group()` (inc) and phase-2 insertion.
2. **The crafted image fails on physical blocks, not just accounting.**
   Per the C repro's own layout (below): exactly 2 free metadata leaves;
   bg-item COW and dev-extent COW consume both; the FST-info COW then has
   no leaf and no unallocated device space (the DATA chunk took the last
   1 MiB). Bigger virtual reserve creates no leaf.

Where the 3-item reserve *does* help: on a healthy filesystem it makes
subsequent refill/reservation decisions (transaction start refill at
`transaction.c:721`, commit-time refill, `btrfs_check_space_for_delayed_refs`
at `transaction.c:1060`) account for the true pending-bg cost, so chunk
allocation is less likely to be started when metadata cannot cover phase 2 —
turning a mid-commit abort into an earlier clean `-ENOSPC`, and reducing
global-reserve pressure. That is the invariant the delayed-refs contract
("space to process must be reserved when queued") requires.

**Required empirical check:** A/B the syzbot C repro in QEMU, unpatched vs
3-item patch. Outcomes to distinguish:
- (a) patched: no WARN, fallocate fails cleanly / fs stays writable → fix
  sufficient for syzbot purposes; submit accounting fix.
- (b) patched: same WARN at `free-space-tree.c:1446` → necessary companion
  fix: gate chunk allocation on refilling `delayed_refs_rsv` to its
  (corrected) size *before* phase 1 consumes device space (fail chunk alloc
  `-ENOSPC` cleanly), i.e. in `btrfs_chunk_alloc()`/`create_chunk()`
  (`fs/btrfs/volumes.c:6189,6257`) after `btrfs_make_block_group()` or
  before it. Do not submit (a)-only claims without this test.

Alternative considered and not recommended as first step: charge the two
FST inserts via `trans->delayed_ref_updates` /
`btrfs_update_delayed_refs_rsv()` — more principled long-term, but touches
more paths and has the same soft-reserve/physical caveat.

---

## Bug 1 — `btrfs_add_to_free_space_tree (2)` ENOSPC during quota enable (re-verified, brief)

Extid `554a2e08e4abc56984a9`. Lines unchanged in current tree:

- Abort site: `fs/btrfs/free-space-tree.c:1049-1050` in
  `btrfs_add_to_free_space_tree()` (`:1021-1055`).
- Caller: `do_free_extent_accounting()` → `btrfs_add_to_free_space_tree()`
  at `fs/btrfs/extent-tree.c:3187-3191`, reached from delayed-ref processing
  during `btrfs_commit_transaction()` ← `btrfs_quota_enable()` at
  `fs/btrfs/qgroup.c:1241` ← `BTRFS_IOC_QUOTA_CTL`
  (`fs/btrfs/ioctl.c`, per syzbot stack). Error `-ENOSPC` (R13 =
  `0xffffffe4`).
- Under-reservation: `btrfs_quota_enable()` starts its transaction with
  only 2 items, `btrfs_start_transaction(tree_root, 2)` at
  `fs/btrfs/qgroup.c:1061`; its own comment (`qgroup.c:1053-1060`) admits
  the per-subvolume QGROUP_INFO/QGROUP_LIMIT items (2 per subvol root,
  inserted in the loop at `qgroup.c:1157-1158` plus `qgroup.c:1200`) are
  not reserved. At commit, the transaction reserve is released before
  delayed refs run, so FST COWs from freed extents draw on
  `delayed_refs_rsv`/global reserve — same soft-vs-physical caveat as Bug 3.

Fix direction (unchanged from prior analysis, still needs pinpointing):
count subvolume roots before starting the transaction and reserve
`2 + 2*nroots` items, and/or refill `delayed_refs_rsv` before commit at
`qgroup.c:1241`. Which inner FST call fails first is still not proven
item-by-item; the C repro (below) scans free-metadata-block counts
1..24 and fails at 3 blocks, i.e. it is a margin/physical-exhaustion
repro as much as an accounting one. Treat Bug 1 as *blocked on the same
A/B empirics* as Bug 3; do not claim the 2-item→2n change alone fixes it
without testing.

---

## Existing patches — verdict: NONE for either extid

- marc.info linux-btrfs body search for Bug 3 extid (`6931616d57696102d8aa`):
  exactly 2 hits — the original syzbot report (2026-08-10) and a syzbot
  retest reply (2026-10-31). No patch, no maintainer reply proposing a fix.
- marc.info body search for Bug 1 extid (`554a2e08e4abc56984a9`): likewise
  only the syzbot report (2026-08-23) and a retest (2026-10-28).
- marc.info body search for `btrfs_inc_delayed_refs_rsv_bg_inserts`:
  13 hits; the only directly relevant one is the 2023 `e05c33c1b696` patch
  that *introduced* the under-reservation (quoted above). Others are
  unrelated (2019 reflink race; Mar 2025 block-group refcount series by
  Boris Burkov; Nov 2026 delayed_refs_rsv *leak* fix for realloc-shrink
  csum accounting by Shunbo Shi — different mechanism, does not touch
  bg-inserts sizing).
- Syzbot "Last patch testing requests" for both bugs: empty patch field —
  retests only, no fix attempts posted for testing.
- Prior analysis's related-but-different items (`f9a4e3015db1` qgroup-ioctl
  reservations, FST validation patches, orphan-FST autofix) remain
  different failure modes; none touches `btrfs_*_delayed_refs_rsv_bg_inserts`.

Verdict: **first-of-their-kind fixes; no collision risk.**

---

## CI feasibility — Bug 3 in a plain QEMU guest

### Will a plain mkfs.btrfs image reproduce it? No.

The bug needs, simultaneously: FST enabled; a 100%-full DATA block group;
exactly one chunk's worth of unallocated device space (so forced chunk
allocation succeeds and exhausts the device); and a metadata space with
only ~2 free leaves declared in the FST (so phase-2 COWs run dry at the
FST insert). A healthy `mkfs.btrfs` filesystem lets metadata chunk
allocation escape to remaining device space and will not abort
deterministically. **A crafted on-disk image is required** — but it is
small and generated by the reproducer itself:

### Exact guest steps (vendored C repro — recommended CI route)

Syzbot provides a self-contained C reproducer (AI-generated, verified
`Reproduced: ✅` 2026-10-31, still crashing 2026-12-04 on master):

1. Build guest kernel with `CONFIG_BTRFS_FS=y` (loop device required;
   syzbot config `x=94cb1a71158c9027` is the exact tested config).
2. In-guest (root): compile the syzbot C repro statically
   (`gcc -static -O2 repro.c -o repro`), no other dependencies
   (`/tmp` writable, `/dev/loop-control` available).
3. Run `./repro`. It:
   - builds a **15 MiB** image at `/tmp/btrfs.img` byte-by-byte
     (superblock at 0x10000, crc32c leaves for chunk/root/extent/dev/fs/
     csum/FST/reloc/uuid trees): SYSTEM chunk 1 MiB @0x100000, METADATA
     8 MiB @0x200000 with **exactly 2 free leaves** declared in the FST
     extent @0x208000, DATA 4 MiB @0xa00000 marked 100% used
     (`used = DATA_CHUNK_SIZE`, FST extent_count=0), `bytes_used =
     14 MiB` leaving exactly 1 MiB unallocated;
   - loop-attaches it (`LOOP_CTL_GET_FREE` → `LOOP_SET_FD`), mounts at
     `/tmp/btrfs_mnt` (`space_cache=v2`, fallback default);
   - opens pre-created file `f`, calls `fallocate(fd, 0, 0, 4 MiB)` →
     async data-space reclaim (`ALLOC_CHUNK_FORCE`) allocates the last
     1 MiB as a DATA chunk, phase-2 inserts consume the 2 metadata
     leaves (bg item, dev extent), FST-info insert fails `-ENOSPC`;
   - `sleep(5)`s for the kworker, exits 0 either way.
4. Assert in CI by polling guest console/`dmesg` (up to ~30 s, not just
   the fixed 5 s sleep) for:
   - `WARNING: fs/btrfs/free-space-tree.c:1446 at __add_block_group_free_space`
     with stack `btrfs_add_block_group_free_space →
     btrfs_create_pending_block_groups (block-group.c:2945) →
     __btrfs_end_transaction (transaction.c:1121) → flush_space →
     do_async_reclaim_data_space`, error register `0xffffffe4`;
   - and/or fs forced read-only / abort message
     (`BTRFS error … transaction aborted`).
   Post-patch pass criterion: **absence** of the WARN+abort within the
   poll window (clean `fallocate` failure is acceptable), plus fs still
   writable (probe create succeeds).

Image size/complexity: **15 MiB generated in-guest by ~1000 lines of C**;
no network fetch, no `mkfs.btrfs` needed at runtime. (Syzbot also hosts a
non-bootable disk asset per crash — checked 2026-12-09:
`…/98fce4d0b21b/non_bootable_disk-*.raw.xz`, 38,577,976 bytes compressed —
but URL-per-commit churn makes it unsuitable as a CI fixture; vendor the
C repro, whose image construction is fully self-contained.)

Bug 1's C repro is analogous: 64 MiB crafted image built in-memory,
loop-mount, `ioctl(BTRFS_IOC_QUOTA_CTL, BTRFS_QUOTA_CTL_ENABLE)` while
scanning metadata free-block counts {3,2,4,1,5,…} (fails at 3), detection
via `/dev/kmsg` string `free-space-tree.c:1050` or EROFS probe. Same
vendoring approach works.

### Determinism rating

- **Bug 3: HIGH.** Allocation exhaustion is synchronous arithmetic, not a
  race: every run must allocate the DATA chunk and then fail the FST COW
  in the same order. Syzbot ran it successfully across many master
  commits (27 recorded crashes for this extid; AI repro confirmed).
  Only nondeterminism is *when* the async kworker runs — mitigate by
  polling dmesg/EROFS up to ~30 s instead of trusting `sleep(5)`, and/or
  `-smp 1` to match syzbot. Expect ≥95% per-run hit rate on the exact
  syzbot config; slightly lower on distro configs (mount-option and
  nodesize differences), another reason to pin the syzbot config.
- **Bug 1: HIGH-MEDIUM.** Deterministic scan-and-trigger by design
  (first candidate, 3 blocks, is the known trigger); detection depends
  on `/dev/kmsg` readability — EROFS-probe fallback exists in the repro.
  49 recorded crashes; still crashing within hours of fetch.

---

## Confidence

- Bug 3 code-level root cause (comment false; 1 reserved vs 3 needed on
  FST filesystems; single inc caller, two dec callers): **High (90%)** —
  direct line-quoted recount against current tree.
- Bug 3 minimal fix (reserve 1 + 2·FST in both helpers) being the correct
  *accounting* fix: **High (85%)**. It fully silencing the syzbot crafted
  repro: **Low-Medium (~40%)** — soft-reserve + physical-exhaustion
  caveat above; must be settled by the QEMU A/B test, and if needed the
  companion chunk-alloc gate must be added. Do not report the syzbot bug
  "fixed" on accounting grounds alone.
- Bug 1 same-family mechanism: **Medium (60%)**; exact failing inner call
  and sufficient fix unproven — same A/B requirement.
- Existing-patch verdict (none for either extid): **High (85%)** — marc
  extid searches are exhaustive for list traffic; residual risk is a patch
  posted only to lore with non-extid subject, mitigated by the
  function-name marc search (13 hits, none applicable).
- CI feasibility/determinism (crafted image required; vendored C repro
  route; HIGH for Bug 3): **High (85%)** — repro fetched and read in full;
  ratings rest on syzbot's own cross-commit crash record, not a local run
  (no kernel build/run performed in this verification pass, per tasking).

## Next steps (for the implementing agent)

1. QEMU A/B: unpatched kernel + Bug 3 C repro → expect WARN at
   `free-space-tree.c:1446`. Apply 3-item sketch locally (in a build tree,
   not this read-only source) → re-run ≥5×. Record clean-fail vs same-WARN.
2. If same WARN: implement companion gate (refill-or-fail before chunk
   allocation consumes device space), retest; only then post patch with
   `Fixes: e05c33c1b696` and the syzbot Link.
3. Repeat A/B for Bug 1 with its C repro before attempting a qgroup.c fix.
