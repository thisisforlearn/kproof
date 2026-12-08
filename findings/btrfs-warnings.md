# btrfs WARN cluster - triage findings

Date: 2026-12-08
Kernel source: `D:\bugs-in-linux\linux` @ `36727e33dc6a` ("myri10ge: fix arm64 build error"), shallow clone.
That commit is also the kernel of the most recent syzbot crash for bug 1 (2026/12/08 13:34), so the
line numbers in the reports match this tree.

Access note: lore.kernel.org sits behind an Anubis bot check that the direct fetcher cannot pass;
it was searched through the user's real browser. The web-search integration was unavailable
(HTTP 402), so no other search engine was used.

## Common mechanism (applies to all three)

All three reports are `WARN_ON(btrfs_abort_should_print_stack(__error))` inside the
`btrfs_abort_transaction()` macro (`fs/btrfs/transaction.h:257-270`). The WARN is the
"first abort since mount" canary, not the bug itself. `btrfs_abort_should_print_stack()`
(`fs/btrfs/transaction.h:217-226`) suppresses the stack only for `-EIO`, `-EROFS` and `-ENOMEM`;
everything else, including `-ENOSPC`, prints one. The useful information is the error that
preceded the abort, recovered below from the raw reports/logs and from the error register
(`0xffffffe4` = -28 = -ENOSPC, `0xfffffffe` = -2 = -ENOENT).

---

## Bug 1 - "WARNING in btrfs_add_to_free_space_tree (2)"

- extid: `554a2e08e4abc56984a9`
- URL: https://syzkaller.appspot.com/bug?extid=554a2e08e4abc56984a9

### Status
Open, upstream, `prio:high`. First crash 111 days ago, still crashing on master 2026/12/08.
C repro reported 2026/08/23. syzbot AI cause bisection says "introduced by" a5ed9182
("Btrfs: implement the free space B-tree", 2015) - i.e. bisection saturated at the
introduction of the free space tree feature, not a useful culprit.

### Root cause
The abort is `-ENOSPC` (register `R13 = 0xffffffe4`; the reproducer log literally says
"Starting targeted Btrfs Free Space Tree (-ENOSPC) reproducer"). Path from the crash:

`btrfs_quota_enable()` -> `btrfs_commit_transaction()` -> `btrfs_run_delayed_refs()` ->
`run_delayed_tree_ref()` (a DROP ref) -> `__btrfs_free_extent()`; the extent's refcount hits 0 ->
`do_free_extent_accounting()` -> `btrfs_add_to_free_space_tree()` ->
`__btrfs_add_to_free_space_tree()` -> an FST metadata update (`btrfs_search_prev_slot()`,
`btrfs_insert_empty_item()` or a bitmap conversion) needs to COW/allocate a tree block and
cannot reserve metadata space -> abort.

The violated invariant is the btrfs delayed-ref contract: space needed to process a delayed ref
must have been reserved when the ref was queued, so `btrfs_run_delayed_refs()` at commit time
cannot fail with `-ENOSPC`. Here the FST update for the freed extent is not fully covered by
`delayed_refs_rsv` (`fs/btrfs/delayed-ref.h:309-328`, which already doubles the estimate when
the FST mount option is set) nor by the global reserve, which is the documented overflow buffer
(`fs/btrfs/block-rsv.c:60-64`). The quota-enable transaction is started with a reservation for
only 2 items (`fs/btrfs/qgroup.c:1053-1061`) while it inserts a QGROUP_INFO item per subvolume
root, updates the quota tree, and then commits - generating FST updates for every quota-tree
block it COWs and frees.

### Evidence (file:line in this tree)
- `fs/btrfs/free-space-tree.c:1046-1050` - abort in `btrfs_add_to_free_space_tree()` after
  `__btrfs_add_to_free_space_tree()` fails (`-ENOSPC`).
- `fs/btrfs/extent-tree.c:3187-3191` - `do_free_extent_accounting()` calls
  `btrfs_add_to_free_space_tree()` after the extent refcount reached 0.
- `fs/btrfs/qgroup.c:1061` - `btrfs_start_transaction(tree_root, 2)` for quota enable;
  comment at 1053-1060 admits per-subvolume items are not reserved.
- `fs/btrfs/qgroup.c:1241` - quota enable commits the transaction itself.
- `fs/btrfs/transaction.c:2267-2283` - at commit, metadata rsv is released and
  `trans->block_rsv = NULL` before delayed refs are run.
- `fs/btrfs/block-rsv.c:506-601` - `btrfs_use_block_rsv()`: delayed refs rsv -> space_info ->
  global reserve -> emergency flush; the final `-ENOSPC` means all were exhausted.
- `fs/btrfs/block-rsv.c:409-420` - the FST root uses `delayed_refs_rsv`.

### Existing patches
No patch for this specific crash. The syzbot thread is a duplicate report
(https://lore.kernel.org/all/6a8a83d2.91706f20.16b6e3.02c2.GAE@google.com/).
Closely related prior work: `f9a4e3015db1` "btrfs: reserve enough transaction items for
qgroup ioctls" (https://lore.kernel.org/all/20260324111931.3257972-4-sashal@kernel.org/),
which fixed the same kind of ENOSPC abort for *other* qgroup ioctls by replacing
`btrfs_join_transaction()` with `btrfs_start_transaction()`. That fix is already in this tree
(no `btrfs_join_transaction()` callers remain in qgroup.c), which is why this crash is a
remaining instance of the same problem in the quota-enable path.

### Fix sketch (not applied)
Reserve for the real amount of work in `btrfs_quota_enable()`: e.g. start the transaction with
a number of items that covers the subvolume-root QGROUP_INFO/QGROUP_LIMIT inserts plus the FST
side effects, or explicitly refill `delayed_refs_rsv` (`btrfs_delayed_refs_rsv_refill()`) before
`btrfs_commit_transaction()` at `fs/btrfs/qgroup.c:1241`. A narrower alternative is to make the
FST update from the delayed-ref path fall back to pinning the extent and deferring the free
space update instead of aborting, but that changes free-space accounting semantics and is not
recommended without a btrfs maintainer.

### Confidence
Medium. Mechanism (ENOSPC while COWing the FST from delayed-ref processing during quota enable)
is directly supported by the trace, error register and reproducer title. The exact
under-reservation is not proven item-by-item because the report does not show which inner FST
call failed.

### Next step
Run the C repro with `CONFIG_BTRFS_DEBUG`/`ENOSPC_DEBUG` and dump the block reserves; or add a
temporary trace/print at each `ret` in `__btrfs_add_to_free_space_tree()` to identify the failing
sub-call and its exact error. The reproducer scans metadata block counts 1..24 and fails at 3
free blocks, which points at a margin/accounting shortfall rather than at a corrupt FST.

---

## Bug 2 - "WARNING in btrfs_run_delayed_refs (2)"

- extid: `810ea5febd3b79bdd384`
- URL: https://syzkaller.appspot.com/bug?extid=810ea5febd3b79bdd384

### Status
Open, upstream, `prio:high`. First crash 1269 days ago (2023), last crash a few hours before the
report page was read in 2026. C repro from 2023/06/22. Cause bisection pointed at
`f8f210dc8470` "btrfs: calculate the right space for delayed refs when updating global reserve"
(2023) - implausible as a root cause for the later `-ENOENT` variant and likely bisection noise.

### Root cause
This is a catch-all WARN at the abort in `btrfs_run_delayed_refs()`
(`fs/btrfs/extent-tree.c:2246-2250`), and the underlying error has *changed over time*:

- 2023 crashes (raw report): `failed to run delayed ref for logical 5251072 num_bytes 4096
  type 176 action 1 ref_mod 1: -28` -> metadata tree-block ref ADD, `-ENOSPC`.
- 2026 sample crash: `failed to run delayed ref for logical 5402624 num_bytes 61440 type 178
  action 1 ref_mod 1: -2` -> data-extent ref ADD, `-ENOENT`.

For the `-ENOENT` variant the plausible sources (all without an intervening abort, which is why
the WARN is at extent-tree.c rather than deeper) are:
- `btrfs_update_block_group()` returns `-ENOENT` when no block group covers the extent
  (`fs/btrfs/block-group.c:3557-3559`), reached from `alloc_reserved_extent()`
  (`fs/btrfs/extent-tree.c:4976-4982`), or
- `insert_extent_data_ref()` returns `-ENOENT` when the keyed data backref matching the extent
  item is missing (`fs/btrfs/extent-tree.c:478-498`).

Both mean the mounted image has an extent tree that is internally inconsistent (extent item
outside any block group, or refcount without matching backref). The `-ENOSPC` variant is the
same reservation-shortfall family as bugs 1 and 3. So this bug is not one invariant: it is
"first transaction abort from delayed-ref processing", fed by crafted images and by metadata
reservation shortfalls.

### Evidence (file:line in this tree)
- `fs/btrfs/extent-tree.c:1862-1871` - `run_one_delayed_ref()` prints the `type/action/ref_mod/ret`
  line and returns the error.
- `fs/btrfs/extent-tree.c:2246-2250` - abort/WARN site.
- `fs/btrfs/block-group.c:3557-3559` - `-ENOENT` when the block group is missing.
- `fs/btrfs/extent-tree.c:478-498` - `insert_extent_data_ref()` `-ENOENT` when the data ref
  item cannot be matched.
- `fs/btrfs/delayed-ref.h:26-29` - action 1 = `BTRFS_ADD_DELAYED_REF`; type 176/178 =
  `BTRFS_TREE_BLOCK_REF_KEY`/`BTRFS_EXTENT_DATA_REF_KEY`.

### Existing patches
None found. Lore threads are only the syzbot report
(https://lore.kernel.org/all/0000000000003a29fe05feb87e4e@google.com/) and monthly btrfs
digests. Fix bisection repeatedly failed; several retests with the old repro produced "no
crash" on newer kernels, consistent with a state/image-dependent bug.

### Fix sketch (not applied)
There is no single justified fix. For the `-ENOENT` variant, the robust approach is validation:
reject at mount time extent items that lie outside any block group or whose refcount has no
matching backref (tree-checker / extent-tree mount checks), and turn the hard abort into a
clean error for the already-detected inconsistency. For the `-ENOSPC` variant, the reservation
fixes sketched for bugs 1 and 3 are the relevant direction. Cosmetic alternative: do not WARN
for `-ENOSPC` aborts, but that only hides the report.

### Confidence
Medium that this is an image-inconsistency / reservation catch-all rather than one bug; low
that a single root cause exists. The 2026 `-ENOENT` source (block group lookup vs data ref
lookup) is not distinguishable from the trimmed report.

### Next step
Decode the C repro image and run `btrfs check` on it to see which inconsistency it contains; or
instrument `btrfs_update_block_group()` and `insert_extent_data_ref()` to log which one returns
`-ENOENT` on the 2026 crash. Splitting this syzbot bug by crash signature would help.

---

## Bug 3 - "WARNING in __add_block_group_free_space"

- extid: `6931616d57696102d8aa`
- URL: https://syzkaller.appspot.com/bug?extid=6931616d57696102d8aa

### Status
Open, upstream, `prio:high`. First crash 125 days ago, still crashing. C repro reported
2026/08/10. AI cause bisection again saturated at a5ed9182 (2015 FST), i.e. not useful.

### Root cause
The abort is `-ENOSPC` (register `R12 = 0xffffffe4`). Stack:

`fallocate()` -> `btrfs_async_reclaim_data_space()` -> `do_async_reclaim_data_space()` ->
`flush_space()` -> `__btrfs_end_transaction()` -> `btrfs_create_pending_block_groups()` ->
`btrfs_add_block_group_free_space()` -> `__add_block_group_free_space()` ->
`add_new_free_space_info()` -> `btrfs_insert_empty_item()` -> COW allocation -> `-ENOSPC`.

Every new block group on an FST filesystem is marked `BLOCK_GROUP_FLAG_NEEDS_FREE_SPACE`
(`fs/btrfs/block-group.c:3048-3049`). When the pending block group is materialised,
`btrfs_create_pending_block_groups()` inserts the block group item and then calls
`btrfs_add_block_group_free_space()` (`fs/btrfs/block-group.c:2945`), which inserts a
FREE_SPACE_INFO item (`fs/btrfs/free-space-tree.c:1444`) and a FREE_SPACE_EXTENT item for the
whole block group (`fs/btrfs/free-space-tree.c:1450`).

The reservation for all of this is `btrfs_inc_delayed_refs_rsv_bg_inserts()`
(`fs/btrfs/block-group.c:3107`), which reserves exactly
`btrfs_calc_insert_metadata_size(fs_info, 1)` - one item insertion - and its comment claims
"Inserting a block group item does not require changing the free space tree, only the extent
tree or the block group tree" (`fs/btrfs/delayed-ref.c:135-148`). That claim is false in the
current tree: the same per-block-group sequence inserts two FST items as well. The violated
invariant is therefore: the delayed-refs reservation for a pending block group must cover all
metadata items that pending-block-group creation inserts. With a nearly full metadata space
(the crafted image is 15 MiB with a hand-written FST leaf), the two FST inserts exhaust the
one-item reservation and the transaction aborts.

### Evidence (file:line in this tree)
- `fs/btrfs/free-space-tree.c:1408-1453` - `__add_block_group_free_space()`: clears
  NEEDS_FREE_SPACE, inserts info item (1444-1448), inserts whole-bg extent (1450-1453).
- `fs/btrfs/block-group.c:2945` - `btrfs_add_block_group_free_space(trans, block_group)`
  called from `btrfs_create_pending_block_groups()`.
- `fs/btrfs/block-group.c:2958` - matching `btrfs_dec_delayed_refs_rsv_bg_inserts()`.
- `fs/btrfs/block-group.c:3107` - reservation taken when the block group is created.
- `fs/btrfs/delayed-ref.c:135-167` - reservation/release helpers and the incorrect comment.
- `fs/btrfs/transaction.c:1118-1121` - `trans->block_rsv = NULL` immediately before
  `btrfs_create_pending_block_groups()`, so the FST root's `delayed_refs_rsv`
  (`fs/btrfs/block-rsv.c:409-420`) is the only space source.

### Existing patches
No direct fix. Relevant history and adjacent work:
- `e05c33c1b696` "btrfs: stop reserving excessive space for block group item insertions"
  (https://lore.kernel.org/all/e05c33c1b696f1af1b4fdb3d0989fbcdbdeb5340.1695895841.git.fdmanana@suse.com/)
  reduced this exact reservation from the FST-doubled amount to one item, arguing only the
  block group item is inserted. That is the likely origin of the FST shortfall.
- FST validation patches (different failure modes, same tree):
  "free-space-tree: reject items past the block group on conversion"
  (https://lore.kernel.org/all/20261207174235.2950703-1-piyus@iiitd.ac.in/) and
  "free-space-tree: reject mismatched extent and bitmap items"
  (https://lore.kernel.org/all/20260510152848.3844894-1-rollkingzzc@gmail.com/).
- "btrfs: add mount time auto fix for orphan fst entries"
  (https://lore.kernel.org/all/f58857f1ac741bd1fb4fa2e7ec56ed87815bb1f5.1766198159.git.wqu@suse.com/).
- Independent report of the same WARN-on-abort in `btrfs_create_pending_block_groups`:
  https://lore.kernel.org/all/CAO-4RZ2FQ5EaMV0H1016JZXzV_+57bro9=iwRmQtctR1s=fpsw@mail.gmail.com/
- syzbot report thread: https://lore.kernel.org/all/6a791c94.01d0871a.3a0d52.009a@google.com/

### Fix sketch (not applied)
Make the bg-inserts reservation match what pending block group creation does. E.g. add a
helper that computes

```
items = 1;                                  /* block group item */
if (btrfs_fs_compat_ro(fs_info, FREE_SPACE_TREE))
        items += 2;                         /* FST info + FST extent */
return btrfs_calc_insert_metadata_size(fs_info, items);
```

use it in both `btrfs_inc_delayed_refs_rsv_bg_inserts()` and
`btrfs_dec_delayed_refs_rsv_bg_inserts()`, and fix the stale comment. Alternatively charge the
two FST insertions to `trans->delayed_ref_updates` before
`btrfs_update_delayed_refs_rsv()` so the normal per-ref accounting covers them. The first is a
local, low-risk change; the second is more principled but touches more paths.

### Confidence
High for the mechanism: the panic stack itself shows `add_new_free_space_info` ->
`btrfs_insert_empty_item`, the error is `-ENOSPC`, and the reservation comment contradicts the
code. Medium that a 3-item reservation is fully sufficient in all corner cases (leaf splits,
bitmap conversion).

### Next step
Run the C repro with `ENOSPC_DEBUG` and dump `delayed_refs_rsv` (reserved/size) at the failure;
apply the 3-item sketch locally and re-run the repro. Also confirm whether the crafted FST leaf
is deliberately full, forcing a split.

---

## Ranking

1. Bug 3 (`__add_block_group_free_space`) - real logic/accounting bug with a pinpointed cause (bg-inserts rsv ignores the FST inserts), smallest fix (reservation helper), deterministic C repro; best bug to fix first.
2. Bug 1 (`btrfs_add_to_free_space_tree`) - same reservation-shortfall family in the quota-enable commit, unprivileged DoS, deterministic targeted repro, but the exact inner FST call and shortfall are not pinpointed.
3. Bug 2 (`btrfs_run_delayed_refs`) - a catch-all abort WARN whose signature changed from `-ENOSPC` (2023) to `-ENOENT` (2026); best explained as an intentionally inconsistent crafted image, no single root cause, no small justified fix.
Bugs 1 and 3 likely share a root-cause family (metadata reservation does not cover FST updates); bug 2 is separate.
All three are deterministic, non-racy aborts; none shows evidence of a race.
