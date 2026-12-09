# FIX 3 — kernel patch v4: `patches/f2fs-evict-fix.patch`

Fixer: FIXER 3A (kernel patch v4), 2026-12-09. Audit addressed:
`findings/audit2-patch.md` (BLOCKER 1 format, MAJOR 1–3, Minors 1–3), on top
of `findings/audit1-patch.md` / `findings/fix-patch.md` /
`findings/fix2-patch.md`. Kernel tree `linux/` READ-ONLY and unmodified
(`git -C D:\bugs-in-linux\linux status --short -- fs/f2fs/inode.c` empty).

Files changed by this fix (only the two permitted):

- `patches/f2fs-evict-fix.patch` — v4, 4,211 bytes, LF, true format-patch.
- `findings/fix3-patch.md` — this report.

Scratch (under `artifacts/tmp-patch-v4/` only): `build_patch.py`, `a/`/`b/`
blob copies, `edited-C.c`, `test-{A,B,C,D,E}.patch` formatting variants,
`rt3/` roundtrip repo. No kernel/other repo file modified, no
commit/push/build/QEMU, no config files changed, nothing written to `C:\`.

## Code change (v3 -> v4, logic otherwise identical)

Guard (`!f2fs_cp_error(sbi) && !SBI_CP_DISABLED`), `SBI_NEED_FSCK`, and
`SBI_IS_DIRTY` are unchanged from audited v3. The only code change is the
warn call: `f2fs_warn_ratelimited` -> plain `f2fs_warn`, with a `__func__`
string distinct from the baseline delete-path warn (task item 1;
audit2 MAJOR 2's preferred alternative):

```c
	if (likely(!f2fs_cp_error(sbi) &&
				!is_sbi_flag_set(sbi, SBI_CP_DISABLED)) &&
				is_inode_flag_set(inode, FI_DIRTY_INODE)) {
		f2fs_warn(sbi,
			  "%s: inode is dirty, ino:%llu", __func__,
			  inode->i_ino);
		set_sbi_flag(sbi, SBI_NEED_FSCK);
		set_sbi_flag(sbi, SBI_IS_DIRTY);
	}
```

This renders `f2fs_post_evict_inode: inode is dirty, ino:N` (checker
anchors on this), distinct from the delete-path precedents'
`f2fs_evict_inode: inode is dirty, ino:N` (`fs/f2fs/inode.c:959-961`,
`:928-930`). Rationale, also disclosed in the commit message: the
restored guard bounds frequency to anomalous cp-ok evictions (the
delete-path precedents use plain `f2fs_warn`), and plain warn avoids the
single global f2fs ratelimit bucket shared with footer warns
(`f2fs_printk`'s one `printk_ratelimited` site, audit2 MAJOR 2), which
could suppress the only signal — materially on RO, where the warn is the
only trace. `f2fs_warn_ratelimited` no longer appears in the patch
(grep count 0).

Formatting was iterated against real checkpatch on scratch variants:
3-tab continuation (precedent-literal, variant B) and 3-tab inode line
for a 2-line form (variant E) both drew
`CHECK: Alignment should match open parenthesis`. Chosen form is
3 tabs + 2 spaces = column 26, aligning under the first argument `sbi`
after `f2fs_warn(` — checkpatch-clean (0 checks, below). Single-line and
aligned 2-line forms also passed checkpatch but deviate from the
precedent's 3-line shape; the 3-line aligned form was kept.

## Format regeneration (BLOCKER 1)

Regenerated as a true format-patch via edited-copy
`git diff --no-index --src-prefix= --dst-prefix= a/fs/f2fs/inode.c b/fs/f2fs/inode.c`
in scratch (pristine LF blob from `git -C linux show HEAD:fs/f2fs/inode.c`,
only `b/` edited; pre-image index `9164a2b` unchanged, new blob `00b0e15`):

```
From 0000000000000000000000000000000000000000 Mon Sep 17 00:00:00 2001
From: Vaibhav Agarwal <contectforbusiness@proton.me>
Date: Wed, 9 Dec 2026 18:00:00 +0000
Subject: [PATCH] f2fs: don't BUG on dirty inode in f2fs_post_evict_inode()
```

followed by blank line, body, trailers (incl. `Signed-off-by:` matching
the `From:` header exactly), `---`, diffstat, and diff. `git send-email
--dry-run` now exits 0 and parses the subject (evidence below); v3 exited
255 with "No subject line".

## Message corrections (task item 3; audit2 Minors 1–3, MAJOR 2)

All applied, body lines ≤75 cols (max line in file = 75, subject line
incl. `Subject: [PATCH] ` prefix = 74; no line >75):

- **Syzbot date conflation fixed** (Minor 1.1, verified against
  `findings/fresh-f2fs.md`): umount route (`generic_shutdown_super`) is
  now stated separately as the bug-page sample, and only the kswapd
  crash carries master/date: "the latest crash on 2026-12-09 on master
  a881f0a8 via kswapd prune". Caller proven / mechanism inferred split
  kept.
- **Citation drift fixed** (Minor 1.2): `fs/f2fs/checkpoint.c:1919` (the
  `set_sbi_flag(sbi, SBI_IS_DIRTY)` re-dirty line, verified in-tree), not
  1917; NAT `-ENOENT` cite added: `fs/f2fs/node.c:1504-1508`.
- **CHECK_FS=n stated accurately** (Minor 1.3, from `fs/f2fs/f2fs.h:33-41`
  verbatim): `CHECK_FS=y` -> `BUG_ON`; `CHECK_FS=n` -> only
  `WARN_ON(condition)` + `SBI_NEED_FSCK`, no `SBI_IS_DIRTY`. Body now
  says the patch matches "the CHECK_FS=n tolerance under the guard
  (warn + SBI_NEED_FSCK), now also setting SBI_IS_DIRTY for
  persistence" — effect match, not identity.
- **RO clause** (Minor 1.4): "On read-only mounts the warn still fires,
  but no checkpoint can persist NEED_FSCK (-EROFS), so there it remains
  in-memory only."
- **`SBI_IS_DIRTY` side-effect clause** (Minor 3): named as "the
  superblock-dirty state", not a put_super-only token.
- **No Fixes tag explained** (Minor 2): "This patch carries no Fixes
  tag: syzbot's cause-bisect points at acff9409dd40 (lazytime revert),
  but that racy AI bisect is unproven attribution and re-exposed rather
  than introduced the state, so it is not cited as established." No tag
  fabricated.
- **Ratelimit-removal rationale disclosed** (MAJOR 2 / task item 1):
  plain `f2fs_warn`, as both delete-path precedents, guard-bounded, and
  avoids the single global f2fs ratelimit bucket shared with footer
  warns which could suppress the only signal.

Audit2 MAJOR 1 (checker pass-criteria must accept guarded suppression,
not require the warn string) and MAJOR 3 (author must verify the
`contectforbusiness@proton.me` address out-of-band) are checker/author
side and cannot be fixed inside the patch text beyond what is done here:
the plain warn removes the ratelimit-bucket suppression route to a
missing warn, and `From:` == `Signed-off-by:` exactly. Both remain noted
under Residual risks.

## Validation results (2026-12-09, all must-pass checks run)

| Check | Result |
|---|---|
| `git -C D:\bugs-in-linux\linux apply --check patches/f2fs-evict-fix.patch` | exit 0 (`Checking patch fs/f2fs/inode.c...`); also `--check --cached` exit 0 |
| `git apply --stat` / `--numstat` | `fs/f2fs/inode.c \| 10 ++++++++--`, `1 file changed, 8 insertions(+), 2 deletions(-)`; numstat `8  2  fs/f2fs/inode.c` — matches patch diffstat (lines 65–66) |
| Python trailing-ws/CR scan | 4,211 bytes, 0 CR bytes, ends LF; trailing-ws hits only lines 74, 86 (`b' '`, the two legitimate single-space diff context lines); 0 bad lines excluding those |
| Real checkpatch, `D:\MSYS2\usr\bin\perl.exe scripts\checkpatch.pl --strict ../patches/f2fs-evict-fix.patch` from `linux/` top-level | **0 `ERROR:` lines**, 0 checks, 1 WARNING (Fixes heuristic, justified below); stdout verbatim below |
| `git send-email --dry-run ../patches/f2fs-evict-fix.patch` from `linux/` | exit 0, `Result: OK`; subject parsed correctly (excerpt below). No server/config needed or changed |
| Roundtrip (scratch git repo `rt3/`, `core.autocrlf=false`) | `git apply` clean; resulting `inode.c` byte-identical to intended edited copy (32,284 bytes) |

### Final checkpatch output (stdout, verbatim)

```
WARNING: The commit message has 'syzkaller', perhaps it also needs a 'Fixes:' tag?

total: 0 errors, 1 warnings, 0 checks, 16 lines checked

NOTE: For some of the reported defects, checkpatch may be able to
      mechanically convert to the typical style using --fix or --fix-inplace.

../patches/f2fs-evict-fix.patch has style problems, please review.

NOTE: If any of the errors are false positives, please report
      them to the maintainer, see CHECKPATCH in MAINTAINERS.
```

checkpatch exit code is 1 solely from the remaining WARNING. Its text is
a heuristic triggered by `syzkaller` in the `Reported-by:` trailer; per
audit2 Minor 2 the WARNING is acceptable when explained, and the body
now carries the explanation (racy, unproven `acff9409dd40` bisect;
re-exposed, did not introduce). Adding a fabricated `Fixes:` tag to
silence it would be worse. Tool noise on **stderr**, distinct from the
verdict lines above: perl's `Use of uninitialized value
$maintained_status{"fs/f2fs/inode.c"} ... at scripts\checkpatch.pl line
1183` (get_maintainer data gap on this tree) — not emitted by the patch.

### `git send-email --dry-run` excerpt (exit 0)

```
(mbox) Adding cc: Vaibhav Agarwal <contectforbusiness@proton.me> from line 'From: Vaibhav Agarwal <contectforbusiness@proton.me>'
Dry-OK. Log says:
...
Subject: [PATCH] f2fs: don't BUG on dirty inode in f2fs_post_evict_inode()
...
Result: OK
```

This is the exact failure that was audit2 BLOCKER 1 in v3
(`git-send-email: No subject line ...`, exit 255); the format-patch
Subject header fixes it.

## Residual risks

- **Producer unchanged (by scope):** silent `-ENOENT` still strands
  metadata until eviction; crash before evict loses this signal.
  Pre-existing, stated in the message as follow-up.
- **Read-only mounts:** warn still fires; `NEED_FSCK`/`IS_DIRTY` are
  in-memory only (`-EROFS`, no persistence). Stated in the message.
- **Checker criteria (audit2 MAJOR 1, not patch-fixable):** in the armed
  repro the warn is reachable but not guaranteed (fault-injection
  stop-checkpoint races); a patched-kernel checker must accept guarded
  suppression (`Stopped filesystem due to reason: 1`/`: 5`, no BUG) as
  pass. Plain warn removes only the ratelimit-bucket suppression route.
- **Sign-off address (audit2 MAJOR 3):** `contectforbusiness@proton.me`
  kept verbatim per task instruction; `From:` == `Signed-off-by:`.
  Author must confirm out-of-band that the address is theirs/monitored
  before submission; if it is a typo, both lines change together.
- **Adjacent BUG untouched:** `get_dirty_pages()` at `inode.c:877`
  remains, different invariant (stated in the message).
- No build or runtime test performed (kernel read-only; task forbids).
