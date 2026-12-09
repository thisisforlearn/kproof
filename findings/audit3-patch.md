# AUDIT 3-A (FINAL) — kernel patch v4 re-attack: `patches/f2fs-evict-fix.patch`

Auditor posture: assume v4 still broken; every audit2 demand re-proven or
marked failed. Kernel read-only at `linux/` HEAD
`36727e33dc6a7655d52370afb22696a0b418d70c` (pre-image blob
`rev-parse HEAD:fs/f2fs/inode.c` = `9164a2b5d9f0...`, matching patch index
line 69). All evidence below reproduced by me this round.

```
$ git send-email --dry-run D:\bugs-in-linux\patches\f2fs-evict-fix.patch   (repo root)
  -> exit 0, "Result: OK"
  -> parsed: Subject: [PATCH] f2fs: don't BUG on dirty inode in f2fs_post_evict_inode()
  -> MAIL FROM:<contectforbusiness@proton.me>   (round-2 v3: exit 255, "No subject line")

$ git mailinfo (parse test) -> exit 0; Author/Email/Subject/Date all parsed,
  Subject sans "[PATCH] " = "f2fs: don't BUG on dirty inode in f2fs_post_evict_inode()"

$ D:\MSYS2\usr\bin\perl.exe scripts/checkpatch.pl --strict ../patches/f2fs-evict-fix.patch
  (cwd linux/)
WARNING: The commit message has 'syzkaller', perhaps it also needs a 'Fixes:' tag?
total: 0 errors, 1 warnings, 0 checks, 16 lines checked                  (exit 1, warning only)
  stderr tool noise only: uninitialized $maintained_status at checkpatch.pl:1183
  (also re-run non-strict: identical 0 errors / 1 warning)

$ git -C linux apply --check / --check --cached  -> exit 0 / 0
$ git -C linux apply --stat / --numstat          -> 1 file, 8 insertions, 2 deletions
                                                    (matches patch lines 65-66 exactly)
```

File hygiene: 4,211 bytes, 0 CR bytes, ends LF; no line >75 chars (longest =
74, the `Subject:` header line incl. `Subject: [PATCH] ` prefix; subject sans
prefix = 57); trailing-whitespace hits only patch lines 74/86, the two
legitimate single-space diff context lines.

**No BLOCKER was found in the v4 kernel logic, and every patch-side audit2
demand is genuinely present.** Two items audit2 demanded outside the patch
text remain open as process/runtime preconditions (MAJOR 3 address
confirmation; checker runtime still unexecuted). Details below.

---

## Per-item audit2 verification table

| Audit2 item | Demand | v4 status | Evidence (this round) |
|---|---|---|---|
| BLOCKER 1 (format) | Regenerate as real format-patch email; prove `git send-email --dry-run` + mailinfo parsing | **FIXED, verified** | Patch lines 1-4 are mbox separator + `From:` + `Date:` + `Subject: [PATCH] ...`. My dry-run from repo root: **exit 0**, subject parsed as quoted above. `git mailinfo` exit 0, author/date/subject parsed. Applies clean (`--check`/`--cached` exit 0). |
| MAJOR 1 (warn racy in armed repro) | Checker must accept guarded suppression, **or** deterministic footer-only (`fault_type=2097152`) diagnostic run; do not weaken guard | **ADDRESSED repro-side, residual race (not a patch defect)** | Fixer 3B (`findings/fix3-guest.md:21,128-135`) narrowed mask to footer-only and kept run-level warn-required (`ci/scripts/check-log.sh:59,108`). Patch side: plain warn (below) removes the ratelimit-suppression route. Residual writeback-footer stop paths still exist (`fs/f2fs/node.c:1811-1814`, `fs/f2fs/inode.c:769-776` — see New Attack 5). Runtime/QEMU run still pending, so "achievable" is judgement, not measurement. |
| MAJOR 2 (shared ratelimit bucket) | Disclose tradeoff **or** revert to plain `f2fs_warn` like delete-path precedents, justified | **FIXED (plain-warn alternative taken)** | Patch lines 80-84: plain `f2fs_warn(sbi, "%s: inode is dirty, ino:%llu", __func__, inode->i_ino)`. `ratelimited` grep count in patch = 0. Disclosure at patch lines 44-47: guard-bounded, avoids "the single global f2fs ratelimit bucket shared with footer warns, which could suppress the only signal" — matches `f2fs_printk` single-site `printk_ratelimited` (`fs/f2fs/super.c:464-470`, per audit2) and footer `f2fs_warn_ratelimited` at `fs/f2fs/node.c:1586`. |
| MAJOR 3 (sign-off address unverified) | Author confirms `contectforbusiness@proton.me` out-of-band; fix From+Signed-off-by together if wrong | **STILL OPEN (process, cannot be closed in-tree)** | Consistency verified: patch line 2 `From:` == line 63 `Signed-off-by:` (both `Vaibhav Agarwal <contectforbusiness@proton.me>`), which is why checkpatch shows 0 ERROR. Consistency ≠ ownership/control of the mailbox. No in-tree evidence can resolve this; fix3-patch.md:186-189 correctly keeps it as residual. This is now the **only** audit2 MAJOR not closed by artifact changes. |
| MINOR 1.1 (syzbot date conflation) | Split umount vs kswapd clauses; one master+date per route | **FIXED** | Patch lines 20-22: umount (`generic_shutdown_super`) stated as bug-page sample, then separately "the latest crash on 2026-12-09 on master a881f0a8 via kswapd prune". Matches `findings/fresh-f2fs.md:11` (2026-12-09/`a881f0a88e12`) and `:34` (kswapd path, not umount). |
| MINOR 1.2 (citation drift) | `checkpoint.c:1917-1919`; add `node.c` ENOENT cite | **FIXED** | Patch line 36 cites `fs/f2fs/checkpoint.c:1919` — verified in-tree: the `set_sbi_flag(sbi, SBI_IS_DIRTY)` re-dirty is exactly `:1919` (condition `:1917-1918`). Patch line 15-16 adds `fs/f2fs/node.c:1504-1508` — verified: `NULL_ADDR`/`NEW_ADDR` → `-ENOENT` at `node.c:1505-1507`. |
| MINOR 1.3 (CHECK_FS=n overclaimed identity) | Say effect-match (warn + NEED_FSCK under guard), now also IS_DIRTY | **FIXED** | Patch lines 9-11 state the macro accurately vs `fs/f2fs/f2fs.h:33-41` (`CHECK_FS=y`→`BUG_ON` `:34`; `=n`→`WARN_ON` + `SBI_NEED_FSCK` only `:36-40`), and lines 31-33 say "matching the CHECK_FS=n tolerance under the guard (warn + SBI_NEED_FSCK), now also setting SBI_IS_DIRTY for persistence" — effect match, difference disclosed. |
| MINOR 1.4 (RO semantics under-said) | State warn still fires on RO; only persistence lost | **FIXED** | Patch lines 40-42: "On read-only mounts the warn still fires, but no checkpoint can persist NEED_FSCK (-EROFS), so there it remains in-memory only." Matches `fs/f2fs/checkpoint.c:1935-1936`. |
| MINOR 2 (Fixes WARNING) | Do not fabricate tag; add explanatory clause (racy bisect, re-exposed not introduced) | **FIXED as demanded (warning intentionally remains)** | No `Fixes:` tag added (correct). Patch lines 55-59 carry the clause: cause-bisect `acff9409dd40`, "racy ... unproven attribution and re-exposed rather than introduced the state, so it is not cited as established." checkpatch still exit 1 solely for this heuristic WARNING (0 ERROR) — acceptable per audit2. Nit N1 below on the word "AI". |
| MINOR 3 (IS_DIRTY side effects / race) | One clause: IS_DIRTY is superblock-dirty state, not put_super-only token | **FIXED (clause present, claim correctly scoped)** | Patch lines 38-40: "SBI_IS_DIRTY, the superblock-dirty state, makes f2fs_put_super() run a checkpoint, so update_ckpt_flags() copies CP_FSCK_FLAG to disk." Scoped to put_super behaviour, not an absolute persistence guarantee (concurrent-checkpoint clearing race at `checkpoint.c:1903` vs `:1917-1919` remains as audit2 analysed, no code change demanded there). Dual-flag precedent verified: `fs/f2fs/file.c:2579,2581`. |

Round-1/2 kernel-logic verdicts carry over unchanged and were re-spot-checked:
guard identical to old BUG condition (`fs/f2fs/inode.c:986-988`), `SBI_CP_DISABLED_QUICK`
correctly not excluded, check-before-clear ordering vs unconditional
`f2fs_inode_synced()` (`fs/f2fs/inode.c:994`; helper `fs/f2fs/super.c:1946-1963`
unlinks DIRTY_META + clears `FI_DIRTY_INODE`, syncs nothing), no double-warn on
delete routes (delete path clears the flag first, `fs/f2fs/inode.c:931,962`).

---

## New attacks (round 3)

### N-A. `__func__` rendering — distinct string, inlining-proof (attacked, holds)

Patch lines 80-82 render `f2fs_post_evict_inode: inode is dirty, ino:N` inside
`f2fs_post_evict_inode()` (`fs/f2fs/inode.c:970`), distinct from both
delete-path precedents' `f2fs_evict_inode: ...` (`fs/f2fs/inode.c:928-930,959-961`).
`__func__` is a lexical string literal of the enclosing function: even if the
compiler inlines `f2fs_post_evict_inode()` into its sole caller
`f2fs_evict_inode()` (`fs/f2fs/inode.c:1049`), the emitted string stays
`"f2fs_post_evict_inode"`. The checker anchor
(`ci/scripts/check-log.sh:59`: `f2fs_post_evict_inode: inode is dirty, ino:`)
therefore matches the patched kernel's warn and cannot match the baseline
delete-path warn. Caveat: this is a language-semantics argument; no build was
permitted/performed this round, and runtime confirmation is part of the
pending QEMU run.

### N-B. Plain (unratelimited) warn in prune/kswapd context (attacked, holds with disclosed bound)

Re-verified lock context: no f2fs locks are held at the warn site — VFS drops
`inode->i_lock` before `->evict_inode`; the delete path releases its
lock-context (`fs/f2fs/inode.c:915-917`) and freeze protection (`:966-967`)
before `f2fs_post_evict_inode()` runs; `DIRTY_META` spinlock is taken only
afterwards inside `f2fs_inode_synced()`. The precedents already plain-warn in
this same stack (`:928,959`), and the enclosing function already sleeps
(`mempool_alloc(..., GFP_NOFS)`, `:1018`). Frequency bound is real: the
restored guard excludes exactly the mass-eviction states (`f2fs_cp_error`,
`SBI_CP_DISABLED`, where dirty-at-evict is expected by construction per
`f2fs_write_inode()` `fs/f2fs/inode.c:798-804`). Residual theoretical flood —
thousands of ENOENT-stranded inodes on a cp-ok mount, one serial-console line
each in kswapd — is identical in kind to the delete-path precedents and to the
pre-existing unratelimited `SBI_NEED_FSCK` tracepoint (`f2fs_fault_report` per
`set_sbi_flag`, `fs/f2fs/f2fs.h:2413-2418`). Audit2 explicitly accepted this
alternative ("pick one and justify it"); v4 picks plain and justifies it
(patch lines 44-47). Not a finding beyond the disclosed bound.

### N-C. Guard/`likely()` semantics (attacked, holds)

`likely(!f2fs_cp_error && !SBI_CP_DISABLED) && FI_DIRTY_INODE` (patch lines
75-79) is semantically the old condition restricted to the dirty case; no
state is newly included or excluded vs the BUG site. Flags are set
unconditionally once inside the block (patch lines 83-84), so printk
suppression (now impossible by construction) could never have lost persistence
anyway.

### N-D. NEED_FSCK+IS_DIRTY persistence trace (re-traced, holds on writable cp-ok mounts)

Umount route: `kill_f2fs_super()` checkpoint (`fs/f2fs/super.c:5776-5782`) runs
*before* eviction under `kill_block_super` (`:5788`); eviction then sets both
bits; `f2fs_put_super()` condition `SBI_IS_DIRTY || !CP_UMOUNT_FLAG`
(`fs/f2fs/super.c:2032-2038`) therefore fires a checkpoint, and
`update_ckpt_flags()` copies `SBI_NEED_FSCK`→`CP_FSCK_FLAG`
(`fs/f2fs/checkpoint.c:1646-1647`). Live (kswapd) evictions persist at the next
checkpoint. RO/cp-error/CP-disabled remain in-memory-only, now stated in the
message (patch lines 40-42, and guard paragraph lines 25-33). The one narrow
concurrent-checkpoint clearing window (audit2 Minor 3) is unchanged and
correctly outside the message's scoped claim.

### N-E. Footer-only mask interplay + warn-required checker (the live residual)

With `fault_type=2097152` (bit 21 = `FAULT_INCONSISTENT_FOOTER`,
`fs/f2fs/f2fs.h:65` — verified `1<<21`), `__time_to_inject()` increments its
shared counter only for footer-eligible calls (`fs/f2fs/f2fs.h:2157-2166`),
i.e. the single site `fs/f2fs/node.c:1581` reached via three callers:
`__get_node_cache` (`node.c:1639`), `__write_node_cache` (`node.c:1811`), and
data paths (`data.c:316,433`). Of these, two land on stop-checkpoint routes:
`__write_node_cache` → `f2fs_stop_checkpoint(...CORRUPTED_NID)` (`node.c:1814`),
and `__get_node_cache` returning `-EFSCORRUPTED` into
`f2fs_update_inode_cache()` → `stop_checkpoint` reason UPDATE_INODE
(`fs/f2fs/inode.c:769-776`). Either sets CP error and disarms injection for
that mount, after which the guard suppresses both BUG (baseline) and warn
(patched). Read-path hits set only `SBI_NEED_FSCK` (`node.c:1585`).

Judgement requested by the task: the patched warn becomes reachable **only**
via (dirty stranded inode, CP flags clear, eviction before any writeback-path
footer hit on that mount) — footer injection itself does not strand
`FI_DIRTY_INODE` (established in `fix-repro-opts.md` §2d); the stranding is the
silent `-ENOENT` (`inode.c:766-767`) or prune-before-writeback. At **run
level** (checker requires ≥1 warn across all iterations/mounts,
`check-log.sh:108`, with per-mount re-arming and a per-mount counter that may
never reach 174), a warn firing is *probable* if the guest producer actually
evicts a stranded live inode — but it is not deterministic, and per-iteration
it is not guaranteed. The checker therefore remains one unlucky writeback-
footer race (or one producer miss, `fix3-guest.md:104-114`) away from
false-FAILing a correct kernel. This is a repro/checker residual, disclosed
honestly by Fixer 3B; it is not a patch defect, and audit2's alternative
preferred criterion (accept guarded-suppression evidence) was traded for the
footer-only diagnostic run. **Runtime execution is still pending** — no QEMU
run this round (forbidden), so achievability is argued, not measured.

### N-F. `FAULT_EVICT_INODE` removal (attacked, improvement confirmed)

Bit 9 (`fs/f2fs/f2fs.h:53`) fires only in the delete path
(`fs/f2fs/inode.c:909-910`, `i_nlink==0`). Under the old full mask it
manufactured delete-path warns that heal `FI_DIRTY_INODE`
(`f2fs_inode_synced`, `:962`) — a fake-pass / BUG-masking route on an
unpatched kernel. Footer-only `2097152` has bit 9 clear, so that manufacture
is gone; the patched post-evict warn is reachable only via live inodes
(`i_nlink>0` bypassing delete, `inode.c:1046-1049`), which is exactly the
syzbot BUG population. No adverse patch interaction: the patch touches only
`f2fs_post_evict_inode()`, downstream of and disjoint from the delete path.

### Nits (non-blocking, optional polish — no further patch change demanded)

- **N1.** Patch line 57 "that racy AI bisect" — "AI" is unexplained jargon for
  a maintainer reading lore; "syzbot's automated bisect" would say the same
  thing plainly. Content demands are met; wording only.
- **N2.** `Date: Wed, 9 Dec 2026 18:00:00 +0000` (patch line 3) is same-day and
  the weekday is correct (2026-12-09 = Wednesday, verified). Note
  `git send-email --dry-run` stamps its own send-time `Date:` in the emitted
  mail regardless, so lore dating does not depend on this header being exact.
- **N3.** Trailer order `Reported-by:` / `Closes:` / `Signed-off-by:`
  (patch lines 61-63), subject 57 ≤ 75, body ≤ 75 incl. (exempt) URL line at
  68, single hunk / single file minimal — all verified above; no action.

---

## Verdict: FIX-FIRST (process-only; zero further code or message corrections demanded)

The v4 patch artifact itself is ship-shape: BLOCKER 1 and MAJOR 2 and all of
Minors 1-3 are verified fixed, checkpatch is 0 ERROR, send-email/mailinfo/
apply all pass, and no new kernel-logic hole was found under re-attack
(guard, flags, persistence, locking, `__func__` distinctness, delete-path and
fault-mask interplay all hold). Do not send yet for exactly two external
preconditions, neither fixable inside `patches/f2fs-evict-fix.patch`:

1. **MAJOR 3 (open):** author confirms out-of-band that
   `contectforbusiness@proton.me` is his monitored address (both patch lines
   2 and 63 change together if not) before the DCO sign-off goes to lore.
2. **Runtime pending:** one QEMU run of the footer-only armed repro on the
   patched kernel to convert the N-E judgement ("warn-required checker
   achievable at run level, not guaranteed per iteration") from argument to
   measurement; the checker should ideally also accept guarded-suppression
   evidence per audit2 MAJOR 1 if the run false-fails.

Once (1) is confirmed, this becomes SHIP as-is; (2) gates the repro claim,
not the patch submission.
