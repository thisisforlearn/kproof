# FIX — kernel patch v2: `patches/f2fs-evict-fix.patch`

Fixer: FIXER 1 (kernel patch v2), 2026-12-09. Tree: `linux/` HEAD
`36727e33dc6a` (read-only, not modified). Audit addressed:
`findings/audit1-patch.md` (Blockers 1–2, Majors 3–5, Minors 6–7).

Files changed by this fix (only the two permitted):

- `patches/f2fs-evict-fix.patch` — rewritten whole file (3,300 bytes, LF).
- `findings/fix-patch.md` — this report.

Scratch (git-ignored via `/artifacts/`, `.gitignore:5`): generation and
validation scripts plus `a/`/`b/` file copies under
`artifacts/tmp-patch-v2/` (`build_patch.py`, `validate_patch.py`).
No kernel-tree file was modified; `git status -- fs/f2fs/inode.c`
in `linux/` is clean (pre-existing unrelated netfilter modifications
in that tree were already present and untouched).

## The code change (v2)

In `f2fs_post_evict_inode()` (`fs/f2fs/inode.c:986-988`), the guarded
`f2fs_bug_on()` is replaced by warn + flags under the *same* guard.
Real TAB indentation; warn string/format copied from the delete-path
precedent at `fs/f2fs/inode.c:958-964`:

```c
	if (likely(!f2fs_cp_error(sbi) &&
				!is_sbi_flag_set(sbi, SBI_CP_DISABLED)) &&
				is_inode_flag_set(inode, FI_DIRTY_INODE)) {
		f2fs_warn_ratelimited(sbi,
			"f2fs_evict_inode: inode is dirty, ino:%llu",
			inode->i_ino);
		set_sbi_flag(sbi, SBI_NEED_FSCK);
		set_sbi_flag(sbi, SBI_IS_DIRTY);
	}
```

Verified prerequisites in-tree: `f2fs_warn_ratelimited` defined at
`fs/f2fs/f2fs.h:2141-2142`; `SBI_IS_DIRTY` enum at `fs/f2fs/f2fs.h:1478`;
`f2fs_put_super()` checkpoint condition (`SBI_IS_DIRTY || !CP_UMOUNT_FLAG`)
at `fs/f2fs/super.c:2032-2033`; `update_ckpt_flags()` copies
`SBI_NEED_FSCK` to `CP_FSCK_FLAG` at `fs/f2fs/checkpoint.c:1646-1647`;
both-flags precedent at `fs/f2fs/file.c:2579-2581` and re-dirty at
`fs/f2fs/checkpoint.c:1917-1919`. `f2fs_inode_synced()` below the new
block (`fs/f2fs/inode.c:994`) is unchanged.

## What changed vs v1, per audit item

- **Blocker 1 (guard dropped → warn storm; false CHECK_FS=n claim):**
  Guard restored around warn + both flags. Dirty-at-evict under
  `cp_error` (`f2fs_write_inode()` returns `-EIO`, flag kept,
  `inode.c:798-799`) or `SBI_CP_DISABLED`+ENOSPC (`inode.c:801-804`)
  stays silent, as before. Commit message states this explicitly and
  the CHECK_FS=n equivalence is now scoped "under the guard"
  (macro at `f2fs.h:36-40`).
- **Blocker 2 (NEED_FSCK persistence):** Now also
  `set_sbi_flag(sbi, SBI_IS_DIRTY)`, so `f2fs_put_super()` runs its
  checkpoint and `update_ckpt_flags()` persists `CP_FSCK_FLAG` on the
  umount route. Commit message says `SBI_NEED_FSCK` alone is
  in-memory only, cites the `file.c`/`checkpoint.c` precedents, and
  states in one clause that on read-only mounts no checkpoint can
  persist it.
- **Major 3 (message overclaims):** Fully rewritten. Subject retitled
  to name `f2fs_post_evict_inode()`. Route now described accurately:
  `f2fs_update_inode_cache()` is `void` and silently returns on the
  internal lookup's `-ENOENT` (`inode.c:766-767`; NAT `NULL_ADDR`/
  `NEW_ADDR` in `node.c:1504-1508`); `f2fs_write_inode()` returns `0`
  (`inode.c:810-813`) reporting success while `FI_DIRTY_INODE`
  remains; `f2fs_inode_dirtied()` short-circuit "suppresses VFS
  re-dirtying" (absolute "never re-queued" removed). Route hedged as
  "one inferred route"; syzbot evidence dated (master `a881f0a8`,
  2026-12-09, kswapd prune and umount/`generic_shutdown_super`) with
  caller proven / mechanism inferred split.
  `f2fs_inode_synced()` correctly described as unlinking from
  DIRTY_META and clearing the flag — it does not sync anything.
- **Major 4 (unratelimited warn in reclaim):** Now
  `f2fs_warn_ratelimited()`; commit justifies it (evict runs in
  reclaim/kswapd prune).
- **Major 5 (scope/producers):** Commit states producers are
  unchanged, the silent `-ENOENT` remains a follow-up, a crash before
  evict already lost this signal today (no regression), and the
  adjacent `get_dirty_pages()` BUG in `f2fs_pre_evict_inode()`
  (`inode.c:877`) is untouched as a different invariant checked after
  `truncate_inode_pages_final()`.
- **Minor 6 (warn text):** Exact precedent string
  `"f2fs_evict_inode: inode is dirty, ino:%llu"` (patch line 66), no
  `%s: ..., ino=%llx` divergence.
- **Minor 7 (trailers):** `Reported-by:`/`Closes:` kept verbatim for
  extid `5c81eb8c0a380fa578b5` (patch lines 46–47). `Signed-off-by:`
  address kept **verbatim as instructed by the task specification**
  (`contectforbusiness@proton.me`, patch line 48) — see Residual
  risks; the audit's suspicion was not silently "corrected".
- **Assembly (hand-written patch → checkpatch trailing whitespace):**
  Regenerated mechanically: kernel `inode.c` copied to scratch
  `a/`+`b/` trees (LF-normalized to match the git blob; the working
  tree copy is CRLF), only `b/` edited, diff produced by
  `git diff --no-index` with empty src/dst prefixes (paths
  `a/fs/f2fs/inode.c` / `b/fs/f2fs/inode.c`), then assembled with
  `artifacts/tmp-patch-v2/build_patch.py` as commit message + `---`
  + computed diffstat + diff, all LF. Blob hashes in the index line
  (`9164a2b..7ac5bb7`) confirm the pre-image is the tree blob.

## Validation results

All run 2026-12-09 on the regenerated `patches/f2fs-evict-fix.patch`:

| Check | Result |
|---|---|
| `git -C linux apply --check` | exit 0 ("Checking patch fs/f2fs/inode.c...") |
| `git -C linux apply --check --cached` | exit 0 |
| `git apply --stat` / `--numstat` | `10` changed, `8 insertions, 2 deletions`; matches patch diffstat lines 50–51 exactly |
| Trailing whitespace scan (python, all lines; single-space context lines excepted) | **0 hits**; 2 legitimate single-space context lines, 0 CR bytes, file ends with LF |
| Message line lengths | subject 57 chars; all body lines ≤66 excl. URL (`Closes:` = 68); trailers 61–68 chars — all ≤75 |
| Added code lines | visual length ≤75 cols at tab=8 (limit 100); TAB-only indentation, no spaces in indent |
| Roundtrip (scratch git repo under ignored `artifacts/`) | `git apply` clean; resulting `inode.c` byte-identical to intended `b/` copy |
| `checkpatch.pl --strict` (MSYS2 perl 5.42, in-tree) | **No trailing-whitespace findings** (grep count 0 — the 2 v1 errors are gone). Remaining: 1 CHECK alignment, 1 WARNING (Fixes heuristic), 1 ERROR (Signed-off author inference) — see below |

Remaining checkpatch items, deliberately not "fixed" beyond spec:

- `CHECK: Alignment should match open parenthesis` (`#66`): the
  continuation uses the precedent's +1-tab delta, same as every
  in-tree `f2fs_warn_ratelimited()` call (`file.c:2022`,
  `dir.c:1021`, `node.c:1437`). Paren-exact alignment would deviate
  from the mandated precedent style for a longer function name.
- `WARNING: ... 'syzkaller', perhaps it also needs a 'Fixes:' tag?`
  Heuristic; no introducing commit was identified, so none was
  fabricated.
- `ERROR: Missing Signed-off-by: line by nominal patch author ''`:
  artifact of running checkpatch directly on a `From:`-less patch
  file. The `Signed-off-by:` trailer is present (patch line 48);
  checkpatch cannot infer a nominal author without an email header,
  which the specified file format (v1 format) does not carry.

No build or runtime test was performed (kernel tree read-only; task
forbids building). The change introduces no new symbols/APIs.

## Residual risks

- **Producer unchanged (by scope):** the silent `-ENOENT` in
  `f2fs_update_inode_cache()` still strands metadata updates with no
  signal until eviction, and a crash/power loss before eviction
  records no `SBI_NEED_FSCK` from this path — pre-existing behaviour,
  stated in the commit message as a follow-up. This patch only
  avoids the panic at evict time.
- **Read-only mounts:** `SBI_IS_DIRTY`/`SBI_NEED_FSCK` are set in
  memory but no checkpoint can persist `CP_FSCK_FLAG` (`-EROFS`);
  stated in the commit message. Same inherent hole the delete-path
  precedent has, now mitigated on all writable paths.
- **Mechanism inferred:** the `-ENOENT` route and either syzbot
  caller's mechanism are inferred, not proven; the proven facts are
  the caller stacks and the BUG site. Commit message hedges
  accordingly.
- **`contectforbusiness@proton.me`:** kept verbatim per explicit
  task instruction despite audit Minor 7. If the spelling is in fact
  a typo, the DCO trail is dead — the author should confirm the
  address out-of-band before submission; this fix intentionally did
  not second-guess the specified address.
- **Adjacent BUG untouched:** `f2fs_bug_on(..., get_dirty_pages())`
  at `inode.c:877` remains; if ever reached it still BUGs under
  CHECK_FS=y (different invariant, after
  `truncate_inode_pages_final()` per commit message).
- **checkpatch --strict exit code:** as invoked on the raw patch
  file in-tree, checkpatch still exits 1 for the three items
  explained above (none is a code defect in the diff; the two v1
  trailing-whitespace errors — the actual regeneration target — are
  eliminated).
