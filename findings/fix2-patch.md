# FIX 2 — kernel patch v3 (headers + alignment): `patches/f2fs-evict-fix.patch`

Fixer: FIXER 2A (kernel patch v3: headers + alignment), 2026-12-09.
Baseline: v2 in `patches/f2fs-evict-fix.patch` (see `findings/fix-patch.md`),
addressing `findings/audit1-patch.md`. Kernel tree `linux/` READ-ONLY and
unmodified (`git -C linux status --short -- fs/f2fs/inode.c` clean).

Files changed by this fix (only the two permitted):

- `patches/f2fs-evict-fix.patch` — v3, 3,368 bytes, LF.
- `findings/fix2-patch.md` — this report.

Scratch (git-ignored): `artifacts/tmp-patch-v3/` (`a/`/`b/` blob copies,
`build_patch.py`, `v2.patch.bak`, checkpatch captures). Nothing was written
outside `D:\bugs-in-linux` except invoking the preinstalled MSYS2 perl.
No commit/push/build/QEMU.

## Change list (v2 -> v3, complete)

Verified by `git diff --no-index` of v3 against a saved v2 copy
(`artifacts/tmp-patch-v3/v2.patch.bak`): exactly three kinds of change,
nothing else. Trailers, commit body/subject, code tokens, guard, flags,
and hunk location are byte-identical to v2.

1. **Author header (fixes the lone v2 `ERROR:`).** New lines 1-2:
   ```
   From: Vaibhav Agarwal <contectforbusiness@proton.me>

   ```
   This matches the existing `Signed-off-by: Vaibhav Agarwal
   <contectforbusiness@proton.me>` trailer (now patch line 50), so
   checkpatch can infer the nominal author and match the sign-off.
   `git apply` accepts the header (see validation below).
2. **Warn continuation indentation (patch lines 68-69).** `3 tabs` ->
   `4 tabs + 6 spaces` on both continuation lines of the
   `f2fs_warn_ratelimited(sbi, ...)` call. See the deviation note below.
3. **Index line (consequence of 2).** `index 9164a2b..7ac5bb7` ->
   `index 9164a2b..2671ad5` (new blob hash of the edited `inode.c`).
   Pre-image hash `9164a2b` unchanged, confirming the diff is against the
   tree blob. Diffstat, hunk header (`@@ -984,8 +984,14 @@`), and counts
   are unchanged, because no lines were added/removed — only re-indented.

Regeneration technique (same as v2): pristine blob from
`git -C linux show HEAD:fs/f2fs/inode.c` (LF, 0 CR bytes) copied to
scratch `a/`+`b/`; only `b/` edited (original 3-line snippet asserted
present exactly once, replaced); diff via
`git diff --no-index --src-prefix= --dst-prefix= a/fs/f2fs/inode.c b/fs/f2fs/inode.c`
(correct `a/`/`b/` paths and index line); assembled as
`From:` header + blank line + v2 commit message unchanged + `---` +
diffstat + diff, all LF. Result: 0 CR bytes, ends with LF, 0 trailing-
whitespace lines except the 2 legitimate single-space diff context
lines (patch lines 61, 73); added lines ≤83 visual columns (tab=8).

## Deviation note on Task 1 (precedent indentation) — evidence first

Task 1 asked to copy the *exact* continuation indentation of the
delete-path precedent (`fs/f2fs/inode.c:958-964`, raw bytes
`\t\tf2fs_warn(sbi,` / `\t\t\t"f2fs_evict_inode: inode is dirty, ino:%llu",` /
`\t\t\tinode->i_ino);`) on the grounds that this fixes the alignment
`CHECK`. That premise does not survive contact with the real tool, and
this was verified before deviating:

- **v2 already contained that exact indentation** (`\t\t` call,
  `\t\t\t` continuations) and real checkpatch on v2 reported:
  `CHECK: Alignment should match open parenthesis` at `#66`
  (`fs/f2fs/inode.c:990`), reproduced at the start of this fix.
- Why: checkpatch's required indent (`scripts/checkpatch.pl:4068-4071`)
  is `oldindent + "\t"*(pos/8) + " "*(pos%8)` where
  `pos = length(name)+1` (`pos_last_openparen`, `checkpatch.pl:2645`).
  For the precedent's `f2fs_warn` (9 chars) `pos=10`; for
  `f2fs_warn_ratelimited` (21 chars) `pos=22`, giving required indent
  `\t\t` + 2 tabs + 6 spaces = **4 tabs + 6 spaces**, aligning the
  continuation under the first argument `sbi` (column after `(`).
  A literal 3-tab copy is therefore 14 columns short for the longer name.

Applied instead: the precedent's *principle* (both continuation lines
share one indent, one tab-step past the call line for the short name;
paren-aligned for the long name) realised as checkpatch's own
`goodtabindent`: `4 tabs + 6 spaces` on both continuation lines
(patch lines 68-69). Corroboration on scratch copies only:
`checkpatch.pl --strict --fix-inplace` on a v2+`From:` copy rewrote the
first continuation line to exactly this indent (its second line is left
at 3 tabs only because the alignment check fires per-line; both lines
here share the indent, as both precedent lines share theirs); and
`--fix-inplace` on a copy of the final v3 patch is byte-identical
(no-op), i.e. v3 is already in checkpatch-canonical form. If the main
agent prefers the literal 3-tab form regardless, that is a one-line
revert — but it reintroduces the `CHECK` documented above.

## Validation results

All run 2026-12-09 with the REAL in-tree checkpatch, cwd
`D:\bugs-in-linux\linux`:

| Check | Result |
|---|---|
| `git -C linux apply --check patches/f2fs-evict-fix.patch` | exit 0 (`Checking patch fs/f2fs/inode.c...`) |
| `git -C linux apply --check --cached ...` | exit 0 |
| `git -C linux apply --stat ...` | `fs/f2fs/inode.c \| 10 ++++++++--`, `1 file changed, 8 insertions(+), 2 deletions(-)` — matches patch diffstat (lines 52-53); `--numstat` = `8  2  fs/f2fs/inode.c` |
| Trailing whitespace / CR scan | 0 hits (excl. single-space context lines 61, 73); 0 CR bytes; ends LF |
| `perl scripts/checkpatch.pl --strict` (MSYS2 perl 5.42, in-tree) | **0 `ERROR:` lines**, 0 checks, 1 warning (see below) |

### Final checkpatch output (stdout, verbatim)

```
WARNING: The commit message has 'syzkaller', perhaps it also needs a 'Fixes:' tag?

total: 0 errors, 1 warnings, 0 checks, 16 lines checked

NOTE: For some of the reported defects, checkpatch may be able to
      mechanically convert to the typical style using --fix or --fix-inplace.

D:\bugs-in-linux\patches\f2fs-evict-fix.patch has style problems, please review.

NOTE: If any of the errors are false positives, please report
      them to the maintainer, see CHECKPATCH in MAINTAINERS.
```

checkpatch exit code is 1 solely because of the one remaining
`WARNING:` below (v2 exited 1 with `1 errors, 1 warnings, 1 checks`;
the error and the check are both gone). Tool noise on **stderr**,
distinct from verdict lines on stdout: perl's
`Use of uninitialized value $maintained_status{"fs/f2fs/inode.c"} in
pattern match (m//) at scripts\checkpatch.pl line 1183`
(get_maintainer data gap on this tree) — not emitted by the patch and
not a checkpatch finding.

## Residual WARNING/CHECK justification

- **CHECK: none.** Zero checks remain (alignment fixed as above).
- **WARNING (1, accepted, documented):**
  `The commit message has 'syzkaller', perhaps it also needs a 'Fixes:'
  tag?` — heuristic only. No `Fixes:` tag was invented: the introducing
  commit is unproven (syzbot cause-bisect `acff9409dd40` is dubious),
  and fabricating a tag risks pointing at the wrong commit. Accept as-is
  per task instruction; add a proven `Fixes:` later if bisect evidence
  firms up.
- **ERROR: none.** The v2
  `Missing Signed-off-by: line by nominal patch author ''` error is
  eliminated by the `From:` header (patch line 1), which now matches
  the `Signed-off-by:` trailer.

No build or runtime test was performed (kernel tree read-only; task
forbids building). The code change is identical to audited v2 except
for the two continuation-line indents described above.
