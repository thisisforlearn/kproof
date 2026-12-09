# IMA `ima_calc_file_hash()` self-deadlock — verification of fresh-ima Candidate 1

Date: 2026-12-10. Prior finding: `findings/fresh-ima.md` Candidate 1 (claimed
85% confidence). Kernel tree: `linux/` at VERSION=7, PATCHLEVEL=4-rc6
(`linux/Makefile:2-5`), read-only; no code modified.

## Verdict: REFUTED for the current tree — do not submit a fix patch

The claimed recursion (`dentry_open()` → `file_post_open` →
`process_measurement()` → `iint->mutex` self-deadlock) does not occur in
current code. `dentry_open()` never calls `security_file_post_open()`:
that hook is only invoked from the pathname-open path (`do_open()`), which
IMA's internal re-open does not traverse. This has been true since the
`file_post_open` hook was introduced (commit `8f46ff5767b0`, 2024-02-15,
"security: Introduce file_post_open hook") and IMA was moved onto it as a
proper LSM (merge `cc4a875cf3b3`, 2024-03-12) — i.e. since ~v6.9. Before
that, IMA's check hung off `file_open`, which `do_dentry_open()` *does*
call, so the deadlock shape was plausible on pre-2024 kernels.

Residual confidence in the candidate as a current-tree bug: ~5% (only via
a future VFS change making `dentry_open()` fire `file_post_open`, or an
exotic filesystem `->open()` that calls `security_file_post_open()`
itself — the only such in-tree caller besides `do_open()` is NFSd,
`fs/nfsd/vfs.c:935`, not reachable from an in-kernel `dentry_open`).

Mergeability of any fix patch for this candidate: **1/5** (see §4).
Recommendation: no patch; at most an optional comment-only hardening
noting the `dentry_open` assumption (§4.5), mergeability 3/5, low value.

---

## 1. Mechanism re-verification (current code)

### 1.1 Lock sites — as previously reported (confirmed)

`process_measurement()` takes `inode_lock`, drops it, then takes
`iint->mutex` for the whole collect/store/appraise/audit sequence:

```c
// security/integrity/ima/ima_main.c:300-319
	inode_lock(inode);
	if (action) {
		iint = ima_inode_get(inode);
		...
	}
	inode_unlock(inode);
	...
	mutex_lock(&iint->mutex);	// :319, unlocked only at :475 (out_locked)
```

Collection is documented and called under that lock
(`security/integrity/ima/ima_api.c:239` "Must be called with
iint->mutex held", `:300` calls `ima_calc_file_hash()`), and the flag
machinery that consumes the hash lives at `ima_main.c:321-390`
(`IMA_CHANGE_ATTR`/`IMA_CHANGE_XATTR` clearing `IMA_DONE_MASK`
`:321-341`, stacked-fs invalidation `:347-365`, action filtering
`:371-377`, `IMA_HASH` handling `:380-390`; `IMA_DONE_MASK` includes
`IMA_COLLECTED`, `security/integrity/ima/ima.h:172-174`). All confirmed;
fresh-ima's citations here are accurate.

### 1.2 The re-open — confirmed, but it does not re-enter IMA

```c
// security/integrity/ima/ima_crypto.c:264-274
	/* Open a new file instance in O_RDONLY if we cannot read */
	if (!(file->f_mode & FMODE_READ)) {
		int flags = file->f_flags & ~(O_WRONLY | O_APPEND |
				O_TRUNC | O_CREAT | O_NOCTTY | O_EXCL);
		flags |= O_RDONLY;
		f = dentry_open(&file->f_path, flags, file->f_cred);
```

Following `dentry_open()` in the current tree:

```c
// fs/open.c:1138-1156
struct file *dentry_open(const struct path *path, int flags,
			 const struct cred *cred)
{
	...
	f = alloc_empty_file(flags, cred);
	if (!IS_ERR(f)) {
		error = vfs_open(path, f);	// -> do_dentry_open()
```

```c
// fs/open.c:939-1024 (do_dentry_open, condensed)
	error = security_file_open(f);		// :977  <-- only LSM file hook
	error = fsnotify_open_perm_and_set_mode(f);
	...
	error = open(inode, f);			// fs ->open()
```

`security_file_post_open()` is **not** called anywhere on this path.
Tree-wide callers of `security_file_post_open()` are exactly two:
`fs/namei.c:4853` inside `do_open()` (the `path_openat`/`do_filp_open`
syscall path, after `vfs_open_consume()`), and `fs/nfsd/vfs.c:935`
(NFSd's explicit call after its own open). `do_dentry_open()` calls only
`security_file_open(f)` (`fs/open.c:977`), for which IMA registers no
hook: IMA's hook table (`ima_main.c:1354-1377`) registers `ima_file_check`
solely as `file_post_open` (`:1358`), and a tree-wide grep shows IMA is
the *only* `file_post_open` registrant under `security/`. The plumbing
itself is a plain `call_int_hook(file_post_open, ...)`
(`security/security.c:2783-2785`) with no recursion through internal
opens.

Therefore fresh-ima step 4 ("That open fires `file_post_open` → nested
`process_measurement()`", `fresh-ima.md:112-116`) is incorrect for this
tree: the nested call never happens, the same-inode `iint->mutex` is
never re-requested by the same task, and no self-deadlock occurs. The
outer task simply hashes via the internal read-only instance and
`fput()`s it (`ima_crypto.c:283-284`).

### 1.3 Second caller (`ima_check_last_writer`) — also safe

```c
// security/integrity/ima/ima_main.c:206-231 (condensed)
	mutex_lock(&iint->mutex);			// :215
	if (atomic_read(&inode->i_writecount) == 1) {
		...
		if (iint->flags & IMA_NEW_FILE ||
		    ima_detect_file_change(iint, inode, file)) {
			iint->flags &= ~(IMA_DONE_MASK | IMA_NEW_FILE);
			...
			if (update)
				ima_update_xattr(iint, file);	// :227
		}
	}
	mutex_unlock(&iint->mutex);
```

`ima_update_xattr()` (`ima_appraise.c:604-624`) calls
`ima_collect_measurement()` at `:617` under the same lock — same
`dentry_open()` analysis applies: no `file_post_open`, no re-entry. The
nested instance's `fput()` → `ima_file_free()` → `ima_check_last_writer()`
returns immediately because the internal instance is `O_RDONLY`
(`ima_main.c:212-213`: `if (!(mode & FMODE_WRITE)) return;`), so there is
not even re-entry into the last-writer path itself.

### 1.4 Other possible re-entry vectors while `iint->mutex` is held

Checked and excluded: `integrity_kernel_read()` on the re-opened file
(`ima_crypto.c:222`, plain `kernel_read`, no IMA hook);
`security_file_open` hooks of other LSMs (none take `iint->mutex`);
fsnotify open-permission events (may block on a fanotify listener while
the mutex is held — a long-hold concern, not a self-deadlock);
crypto module auto-loading during signature verification, already
guarded by `ima_kernel_module_request()` (`ima_main.c:1307-1313`, the
`crypto-pkcs1(rsa,*)` recursion precedent); template-field re-hash via
`ima_calc_file_hash()` from `ima_template_lib.c:391` (same non-hooked
`dentry_open`).

## 2. Duplicate check (decisive)

Syzbot extid: `fresh-ima.md` itself contains no extid; the linked bug is
from `findings/syzbot-shortlist.md:27` —
`cb9e66807bcb882cd0c5`, "INFO: task hung in process_measurement (3)".

Fetched https://syzkaller.appspot.com/bug?extid=cb9e66807bcb882cd0c5
on 2026-12-10. Findings:

- **Status:** `upstream: reported C repro on 2025/05/21 17:47`,
  prio:high, subsystems integrity/lsm, 125 crashes (latest listed
  2026/11/08). Still open. Patch-testing table shows only empty-patch
  retests — **no patch has ever been attached to this bug**.
- **The sample stacks are a different mechanism.** Blocked tasks wait at
  `inode_lock` in `process_measurement` (old line 260, current `:300`) —
  *before* `iint->mutex` is even taken — while another task holds the
  inode lock in a filesystem write path (`bch2_direct_write` in the
  original 2025-05-21 report via `creat()`; `fuse_cache_write_iter` in
  the current sample). The C reproducer mounts a bcachefs image and
  races `creat`/direct-write threads. This is "fs holds `inode_lock`
  (possibly stuck), IMA open waits behind it", not an iint self-deadlock.
- **Fix bisection is misleading:** syzbot marks it fixed-by
  `f2c61db29f27` "Remove bcachefs core code" (2025-09-29) — removing the
  reproducer's filesystem, not fixing IMA; crashes continued afterwards
  on other filesystems (fuse samples above). Status remains "reported".
- **Discussion (Apr 2026):** Paul Moore asked Mimi Zohar/Roberto Sassu
  for fix status ("I thought it was being resolved"); Roberto replied
  his impression is the filesystem gets stuck (`iint->mutex` likely held
  by a task in I/O wait), "possible lock inversion missed" but none
  found. No fix in flight was mentioned.
- **Similar-bug family confirms title conflation:** "(2)"
  (extid `1de5a37cb85a2d536330`) was fixed 2025-05-06 by an **exfat**
  infinite-loop fix (`a5324b3a488d`) — again a waiter at `inode_lock`
  behind a spinning fs truncate. None of the "(n)" variants shows a
  nested `ima_calc_file_hash → dentry_open → ima_file_check →
  mutex_lock` stack.

Lore/patchwork direct fetches (`lore.kernel.org`, `patchwork.kernel.org`)
were bot-walled (Anubis) on 2026-12-10 and web search was
uninformative (402/quoted-token noise); the duplicate verdict rests on
the syzbot bug page (discussions + patch-testing history), the GitHub
commit-search API, and in-tree code. No patch, posted or merged, was
found that touches the `ima_calc_file_hash()` re-open deadlock — because
in current kernels there is nothing to fix (§1.2), and the live syzbot
bug is the unrelated `inode_lock` waiter above.

**Important framing consequence:** even a hypothetical fix for
Candidate 1 would **not** close extid `cb9e66807bcb882cd0c5`; claiming
`Closes:` for it would be wrong and syzbot retests would still crash.

## 3. Fix-design evaluation (options 1–3 vs in-tree precedent)

Because the mechanism is already absent, all three options are
unnecessary; they are evaluated here for completeness and for the
"what if VFS changes" hardening question.

### 3.1 The precedent: `__ima_inode_hash()` (`ima_main.c:728-786`)

Read in full. It already implements collect-without-the-real-lock:

1. Finds the real iint; locks it only to test `IMA_COLLECTED` (`:734-738`).
2. If uncollected and a file is available: **unlocks the real iint**,
   zero-inits a stack `tmp_iint` + `mutex_init` (`:740-745`), and calls
   `ima_collect_measurement(&tmp_iint, ...)` (`:747-748`) holding no real
   lock — so the `dentry_open()` path runs with nothing held.
3. Locks the *temporary* iint (`:758`), copies the hash out, unlocks,
   `kfree(tmp_iint.ima_hash)` (`:782-783`).

Key properties for adoption into `process_measurement()`:

- It **never adopts**: real `ima_hash`, `IMA_COLLECTED`, and
  `real_inode.version` are untouched; every `ima_file_hash()` call on an
  uncollected inode re-hashes from scratch (double-hash cost is inherent
  and accepted there because callers like dm-verity/fscrypt advisories
  just need a hash value).
- Concurrent callers each hash into their own stack temp — safe, wasted
  work only. Temp lifetime is the caller's stack frame; adoption would
  have to transfer the `ima_hash` allocation and NULL the temp pointer
  to avoid the `:782` free.
- `ima_collect_measurement()` captures `i_version`/change-cookie
  *before* hashing (`ima_api.c:279-284`) and stores it after
  (`:315-319`), so a temp iint does carry the version its hash describes
  — usable for a staleness check at adoption time.

### 3.2 Option 1 — internal open skipping `file_post_open`

**Already the status quo.** `dentry_open()` is exactly an internal open
that gets `security_file_open` but not `security_file_post_open`
(`fs/open.c:977` vs `fs/namei.c:4853`). No new variant, flag, or
`security.c` plumbing is needed or would be accepted as anything but
dead code. If one *were* needed (hypothetically, if `dentry_open` ever
gained the post-open call), the scope would be: a
`dentry_open_with_flags(..., bool skip_post_open)`-style VFS flag in
`fs/open.c` + `include/linux/fs.h`, possibly a per-LSM selective skip in
`security/security.c:2783` (no precedent exists for selectively skipping
one LSM's hook — `call_int_hook` runs all registrants; the kernel-read
hooks at `security.c:2995-3009` are a different pattern: an explicit
separate hook invoked by `kernel_read_file()` callers, not a bypass of
an open hook) — i.e. a VFS+LSM cross-subsystem change with real
regression surface for LSM folks, justified by nothing. **Score: 1/5.**

### 3.3 Option 1b — fail `-EBADF` for non-readable files

Loses appraisal, as sketched in fresh-ima. Concretely against current
code: `ima_collect_measurement()` tolerates `-EBADF`
(`ima_api.c:303`), stores a zeroed digest without setting
`IMA_COLLECTED` (`:306-323`), `process_measurement()` then still stores
a zero-hash measurement (`ima_main.c:438-441`), skips appraisal
(`:442` requires `rc == 0`), and in enforcing mode returns `-EACCES`
via the `must_appraise` tail (`:481-483`) — so *every* legitimate
write-only open of a root-owned file under `appraise_tcb` (editors,
package managers) is denied even when correctly signed, and in
non-enforcing modes a bogus zero-hash entry pollutes the measurement
list/PCR. Fail-closed but functionally breaking; maintainers will not
trade a working appraisal path for this. **Score: 1/5.**

### 3.4 Option 2 — collect-then-lock mirroring `__ima_inode_hash()`

Semantics-preserving in principle, but the adoption protocol is where
the risk lives, and `process_measurement()`'s flag logic makes a naive
move incorrect:

- The clearing logic at `ima_main.c:321-365` (`test_and_clear_bit` on
  `IMA_CHANGE_ATTR`/`IMA_CHANGE_XATTR`, stacked-fs invalidation) must
  run **after** reacquiring the lock and deciding adoption — run before
  an unlocked collect, a concurrent collector consumes the clear, and
  the invalidation is lost (stale hash then measured as current).
- Adoption, under the real lock, must be atomic w.r.t. other
  collectors: adopt temp `ima_hash` + version and set `IMA_COLLECTED`
  only if real `IMA_COLLECTED` is still clear **and** the file version
  still equals the temp's captured version. If another task won the
  race, discard the temp (wasted full-file hash — bounded, same as
  `__ima_inode_hash` behavior). If the file changed mid-hash, the
  version check catches it only on filesystems with
  i_version/change-cookie; elsewhere `ima_detect_file_change()` assumes
  change (`ima_main.c:188-204`) and adoption must be refused/re-hashed.
- Who else can collect concurrently: any `FILE_CHECK`/`MMAP_CHECK`/
  `BPRM_CHECK`/`READ_FILE` on the same inode, `ima_update_xattr()` from
  last-writer close, and `ima_file_hash()` callers — all serialized by
  `iint->mutex` today, all potentially hashing in parallel under
  option 2 (CPU cost only, if the protocol above is implemented
  correctly). Temp-iint lifetime is trivially safe (stack, single
  owner) until adoption transfers the heap `ima_hash` pointer.

Correct but a large, race-prone restructure of the hottest IMA path to
fix a deadlock that no longer exists. **Score: 2/5** (would be the
right shape *if* the bug were real; still nontrivial review risk).

### 3.5 Option 3 — drop `iint->mutex` around open+hash

Simplest variant: in `process_measurement()`, unlock before
`ima_collect_measurement()` when the file lacks `FMODE_READ`, relock
after. Under the (absent) nested-open scenario the nested call would
complete a full measure/appraise itself; the outer must then re-derive
its action subset after relock — `ima_store_measurement()` is
`measured_pcrs`-guarded (`ima_api.c:380-381`) and audit is
`IMA_AUDITED`-guarded (`:407`), but re-running appraisal and the
`:321-390` flag logic against state the nested call mutated needs the
same care as option 2, plus a window where the lock is dropped between
flag-clearing and collect (lost-update risk identical to §3.4).
Also fixes only the `process_measurement` caller; the
`ima_check_last_writer` → `ima_update_xattr` caller would need the same
treatment separately. **Score: 2/5.**

### 3.6 Recommended disposition

**Submit nothing.** If defence-in-depth against a future VFS change is
wanted, the minimal acceptable form is a comment at `ima_crypto.c:264`
documenting that this re-open depends on `dentry_open()` not invoking
`file_post_open` (cf. the existing explanatory comment for the
crypto module-request guard, `ima_main.c:1289-1306`) — comment-only,
reviewer-trivial, but of marginal value. **Score: 3/5** for that alone;
headline mergeability for a real fix patch remains **1/5**.

## 4. CI plan and determinism

Config: `CONFIG_IMA=y`, `CONFIG_IMA_APPRAISE=y` (enforcing default,
`ima_main.c:34-38`); cmdline `ima_policy=tcb,appraise_tcb
hung_task_timeout_secs=10` (no TPM needed —
`ima_init.c` proceeds in TPM-bypass mode, PCR extends are no-ops).
Guest: initramfs root, root-owned regular file (the maskless
`appraise fowner=0` rule, `ima_policy.c:223-230`, matches the write
open; `tcb` adds the measure rules).

Reproducer logic (in-guest, as root):

```
echo BEFORE; timeout-ish marker
fd = open("/target", O_WRONLY);   // unsigned root-owned regular file
echo AFTER fd-or-errno; echo PASS; poweroff
```

Expected on the current tree (7.4-rc6): **no hang, deterministically.**
The open traverses collect → `dentry_open()` (no post-open) → hash →
appraise (fails fast as unsigned in enforcing mode, or succeeds under
`ima_appraise=log|fix` with a fix-mode variant) and returns promptly;
`AFTER`/`PASS` markers appear well within a 30 s host timeout. Detection
is twofold and both should stay silent: (a) marker absence at timeout;
(b) `hung_task` splat at 10 s / SysRq-`w` stack showing a task in
`process_measurement → ima_collect_measurement → ima_calc_file_hash →
dentry_open → … → mutex_lock_slowpath` — expected stack on a *pre-v6.9*
kernel reproducing the historical bug, and expected **absent** now.

Determinism rating: **high for the negative result** — the non-repro is
a structural property of the call graph (§1.2), not a race; repeated
runs cannot hang on this path. The only nondeterminism is flavoured by
policy/filesystem (superblock flags, `O_DIRECT`, fsverity) changing
whether appraisal passes, never whether it deadlocks. (Caveat: this CI
does **not** exercise syzbot `cb9e66807bcb882cd0c5`, whose trigger is a
busy/stuck `inode_lock`, §2 — do not use that bug's reproducer as the
regression test for this candidate.)

## 5. Summary scores

| Item | Mergeability (1–5, design-risk weighted) |
|---|---|
| Option 1 (internal-open bypass) | 1 — already status quo; new plumbing is dead code |
| Option 1b (`-EBADF`) | 1 — breaks write-open appraisal, zero-hash pollution |
| Option 2 (collect-then-lock + adoption) | 2 — correct shape if bug existed; high race/review risk |
| Option 3 (drop mutex around collect) | 2 — partial (one caller), lost-update care needed |
| Comment-only hardening | 3 — optional, low value |
| **Headline: submit a fix for Candidate 1** | **1 — mechanism refuted; do not submit** |

## References

- Prior: `findings/fresh-ima.md` Candidate 1; extid source
  `findings/syzbot-shortlist.md:27` (`cb9e66807bcb882cd0c5`).
- Syzbot: https://syzkaller.appspot.com/bug?extid=cb9e66807bcb882cd0c5
  (status, stacks, discussions, patch-testing history); original report
  thread https://groups.google.com/d/msgid/syzkaller-bugs/682e11b1.050a0220.ade60.09e5.GAE@google.com ;
  Apr-2026 maintainer discussion
  https://groups.google.com/d/msgid/syzkaller-bugs/69dde155.050a0220.3030df.004d.GAE@google.com
- Hook history (GitHub commit search): `8f46ff5767b0` "security:
  Introduce file_post_open hook" (2024-02-15); merge `cc4a875cf3b3`
  "ima: Move to LSM infrastructure" series (2024-03-12).
- In-tree: `security/integrity/ima/ima_main.c:206-231,254-488,681-689,
  728-786,1354-1377`; `ima_api.c:233-338,380-381,407`;
  `ima_crypto.c:258-286`; `ima_appraise.c:604-624`;
  `ima_policy.c:223-230,1030-1033`; `ima.h:150,170-174`;
  `security/security.c:2773-2787`; `fs/open.c:939-1024,1138-1157`;
  `fs/namei.c:4853`; `fs/nfsd/vfs.c:935`.
