# Btrfs drop_level tree-checker fix — implementation report (2026-12-14)

Patch: `patches/btrfs-drop-level-fix.patch`
(SHA256 `F34273158EE1D08C81303FE1335F8C15DFE980D7680D0E0E8FBD15DB919DD259` at write time)
Source read: `findings5/btrfs-hunt.md` F1, `findings5/TRIAGE.md` item 4.
Kernel tree read-only at `36727e33d` (shallow, single commit in clone);
nothing in `linux/` was modified (see Validation).

## Re-verification in current tree

**Validation site.** `fs/btrfs/tree-checker.c:1340-1442` (`check_root_item`).
Sibling bounds present today: `btrfs_root_level(&ri) >= BTRFS_MAX_LEVEL`
rejected at line 1404, `btrfs_root_drop_level(&ri) >= BTRFS_MAX_LEVEL`
at line 1410, both via `generic_err(...)` + `return -EUCLEAN`. No comparison
of `drop_level` against the root's own level anywhere in the function.

**Root level available at check time.** Yes, from the on-disk item itself:
`ri` is filled by `read_extent_buffer()` at lines 1368-1369, and
`btrfs_root_level()` is the stack accessor for `ri.level`
(`fs/btrfs/accessors.h:729`, `BTRFS_SETGET_STACK_FUNCS(root_level, ..., level, 8)`),
already used at line 1404. `level` and `drop_level` sit before
`generation_v2` in `struct btrfs_root_item` (`include/uapi/linux/btrfs_tree.h:941-942`),
so even legacy-size items (zero-padded into `ri`) carry both fields.
No `btrfs_root` object is needed (none exists at leaf-check time anyway).

**CVE-2026-43046 zero case: already in this tree — not duplicated.**
Lines 1416-1432 already reject `drop_progress.objectid != 0 && drop_level == 0`
with a comment describing exactly the `merge_reloc_root()` /
`btrfs_drop_snapshot()` `BUG_ON` at mount. I verified this code is present;
the CVE-id string itself does not occur in `fs/btrfs/` (grep: no matches),
so the CVE attribution is taken from `findings5/TRIAGE.md`. The patch only
adds the missing opposite bound next to that check, and its commit message
says "complements" on that basis.

**Consumers / mount reachability (re-read, current line numbers).**

- `fs/btrfs/relocation.c:1640-1659` (`merge_reloc_root`): when
  `drop_progress.objectid != 0`, `level = btrfs_root_drop_level(root_item)`
  (1648), `BUG_ON(level == 0)` (1649) passes for `drop_level > root level`,
  `path->lowest_level = level` (1650), `btrfs_search_slot()` runs, then
  line 1658 dereferences `path->nodes[level]`. On a level-0 tree
  `btrfs_search_slot()` exits via the `level == 0` branch
  (`fs/btrfs/ctree.c:2316-2319`) before the `lowest_level` test at
  line 2329, so `path->nodes[drop_level]` stays NULL → NULL-deref.
  Mount path: `fs/btrfs/disk-io.c:3219` (`btrfs_recover_relocation`) →
  `fs/btrfs/relocation.c:5760` (`merge_reloc_roots`) → `merge_reloc_root`.
- `fs/btrfs/extent-tree.c:6325-6379` (`btrfs_drop_snapshot` restart branch):
  same `BUG_ON(level == 0)` bypass at 6337-6338; the loop resets
  `level = btrfs_header_level(root->node)` (6354), touches
  `path->nodes[level]` (6356) / `path->slots[level]` (6366 area), and
  breaks only when `level == btrfs_root_drop_level(root_item)` (6372).
  With `drop_level > root level` it never matches, `level--` (6378)
  underflows to -1 → `path->nodes[-1]` OOB. Dead roots are queued at
  mount (`fs/btrfs/root-tree.c:283-300`).
- The checker runs on every leaf read (`fs/btrfs/disk-io.c:457`,
  `btrfs_check_leaf`), which is why passing it is the whole bypass:
  e.g. `level=0, drop_level=1, drop_progress.objectid!=0` passes today.

**Inclusivity.** `drop_level == root level` is legitimate and kept valid
(strict `>`):
writers save checkpoints at internal levels up to the root —
`extent-tree.c:6411-6418` (`wc->drop_level = wc->level`, then
`btrfs_set_root_drop_level`), `relocation.c:1736-1738` (checkpoint level
after the `BUG_ON(level == 0)` at 1731, bounded by the tree height);
and the restart loop is written to break immediately on equality
(`extent-tree.c:6372`, starting from the root node's level at 6354).
`drop_level > root level` is impossible for a kernel-written item: a
search/restore never populates a path level above the tree root.

**Gating on `drop_progress`.** Both consumers consult `drop_level` only
when `drop_progress.objectid != 0` (`relocation.c:1640`, `extent-tree.c:6325`),
and every writer clears the pair together (`relocation.c:714-716, 1514-1516,
1560-1561, 5582-5584`; `inode.c:4783-4785`; `disk-io.c:877`). The new check is
therefore gated the same way as the existing `drop_level == 0` check, which
is the minimal change covering every reachable dereference. (An unconditional
`drop_level > level` check was considered and rejected as out-of-scope
strictness for idle roots, mirroring the adjacent check.)

## The fix

In `check_root_item()`, immediately after the existing `drop_level == 0`
check, extended comment + one new sibling-style check:

```c
	if (unlikely(btrfs_disk_key_objectid(&ri.drop_progress) != 0 &&
		     btrfs_root_drop_level(&ri) > btrfs_root_level(&ri))) {
		generic_err(leaf, slot,
			    "invalid root drop_level %u greater than root level %u",
			    btrfs_root_drop_level(&ri),
			    btrfs_root_level(&ri));
		return -EUCLEAN;
	}
```

Error handling matches the surrounding validations exactly
(`generic_err` + `-EUCLEAN`, `unlikely(...)`). The change touches solely
`fs/btrfs/tree-checker.c`: 18 insertions, 0 deletions (comment 10 lines + check 8 lines).

Patch header per instructions: mbox `From 0000...`, `From: Vaibhav Agarwal
<contectforbusiness@proton.me>` (spelling as-is), `Date: Mon, 14 Dec 2026
12:00:00 +0000`, subject `btrfs: tree-checker: reject root items with
drop_level exceeding root level`, body ≤75 cols plus the Subject line at
exactly 75 chars of subject text. `Signed-off-by:` only.

**Fixes: tag omitted.** The clone is shallow with a single commit
(`36727e33d myri10ge: fix arm64 build error`); `git log -- fs/btrfs/tree-checker.c`
shows only that commit, so neither the `drop_level` validation's nor the
CVE-2026-43046 fix's introducing commit is identifiable in-tree. Stated here
rather than guessed in the patch.

**Subject vs recent btrfs titles:** not cheaply checkable — the shallow clone
has no btrfs history to compare against — so the prescribed subject is used
unchanged. Its `btrfs: tree-checker:` prefix matches the subsystem + file.

## Validation (all run 2026-12-14, kernel tree untouched)

Patch produced by edited-copy + `git diff --no-index` in
`artifacts\tmp-btrfsfix\` (`a/` = pristine copy, `b/` = edited copy);
the diff hunk spliced into the patch is byte-identical to that raw diff
after normalising the `a/a/`/`b/b/` prefixes (36 lines, Compare-Object clean).

| Check | Command (cwd) | Result |
|---|---|---|
| apply | `git apply --check --verbose ../patches/btrfs-drop-level-fix.patch` (`linux/`) | exit 0, `Checking patch fs/btrfs/tree-checker.c...` |
| checkpatch strict | `D:\MSYS2\usr\bin\perl.exe scripts/checkpatch.pl --strict ../patches/btrfs-drop-level-fix.patch` (`linux/`) | **exit 0; `total: 0 errors, 0 warnings, 0 checks, 30 lines checked`** / `has no obvious style problems and is ready for submission.` (two MSYS2-perl env warnings about uninitialized `%maintained_status` on stderr; totals are 0/0/0) |
| send-email dry-run | `git send-email --dry-run ../patches/btrfs-drop-level-fix.patch` (`linux/`) | exit 0, `Result: OK` (dry-run log rewrites Date/From from local git identity; the patch file's own headers are as prescribed) |
| diffstat | `git apply --stat` / `--numstat` | `fs/btrfs/tree-checker.c \| 18 ++++++++++++++++++` — `1 file changed, 18 insertions(+)`; numstat `18 0` |
| LF / whitespace | byte scan of patch | CR count 0 (LF-only), tabs preserved; only "trailing-space" line is the diff context blank line (single space prefix, line 76 of patch) which is required diff syntax |
| body width | line-length scan | all body lines ≤ 75 cols; Subject text exactly 75 chars |
| kernel untouched | `git -C linux status --porcelain -- fs/btrfs/tree-checker.c` | empty (clean). Other pre-existing dirty files under `linux/` (netfilter etc.) were already dirty before this task and were not touched |

Condition truth table (new check only; `level/drop_level/progress`):
`0/1/256 → REJECT`; `1/1/256 → pass` (equality valid); `2/1/256 → pass`;
`3/2/256 → pass`; `0/1/0 → pass` (gated, consumers ignore `drop_level` when
progress is zero); `0/0/256 → pass new check` but rejected by the pre-existing
CVE-2026-43046 check immediately above it.

Note: no build/run performed (per permissions); correctness evidence is the
apply/checkpatch/dry-run validation above plus the code-path re-read.
