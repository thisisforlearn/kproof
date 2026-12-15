# kproof — VFS core hunt (wave 7, BUG HUNTER VFS)

- Date: 2026-12-15
- Kernel (read-only): `D:\bugs-in-linux\linux`, 7.4-rc6, commit
  `36727e33dc6a7655d52370afb22696a0b418d70c` ("myri10ge: fix arm64 build error")
- Exclusive scope audited line-by-line: `fs/namei.c`, `fs/open.c`,
  `fs/read_write.c`, `fs/locks.c`, `fs/dcache.c`, `fs/inode.c`
  (out-of-scope files were read only as call-context for triggers).
- No kernel files modified, nothing built/run/committed (per constraints);
  every candidate below was re-read at the cited lines after being spotted.
- **Duplicate gate: UNVERIFIED (blocked), not "no duplicates found".**
  Attempts on 2026-12-15: `websearch` (lore/PatchWork/syzbot queries for each
  candidate: `OPENAT2_REGULAR __O_REGULAR`, `fchroot failfs FD_FAILFS_ROOT
  fs_struct users`, `evict_inodes s_inode_list_lock`, `flock64_to_posix_lock
  OFFSET_MAX`) all failed `HTTP 402`; direct fetch of
  `lore.kernel.org/all/?q=OPENAT2_REGULAR` and PatchWork API both returned an
  Anubis bot-check page. No dedup claim is made for any candidate; re-run the
  lore/PatchWork/syzbot searches before submitting any of them.

Scores are /5 overall (correctness × severity × QEMU syscall-proof feasibility).

---

## 1. `fs/locks.c:526-530` — signed-overflow bypass in `flock64_to_posix_lock()` with negative `f_pos` (SEEK_CUR)

**Score: 3/5** (deterministic syscall proof in QEMU; low real-world severity —
bogus advisory lock range on an unsigned-offset inode, no memory corruption,
but it is UB and defeats the function's own negative-range validation).

### Code (re-read)

```c
// fs/locks.c:510-555
static int flock64_to_posix_lock(struct file *filp, struct file_lock *fl,
				 struct flock64 *l)
{
	switch (l->l_whence) {
	case SEEK_SET: fl->fl_start = 0; break;
	case SEEK_CUR: fl->fl_start = filp->f_pos; break;        // :518
	case SEEK_END: fl->fl_start = i_size_read(file_inode(filp)); break;
	default: return -EINVAL;
	}
	if (l->l_start > OFFSET_MAX - fl->fl_start)               // :526
		return -EOVERFLOW;
	fl->fl_start += l->l_start;                               // :528
	if (fl->fl_start < 0)                                     // :529
		return -EINVAL;
	...
	} else
		fl->fl_end = OFFSET_MAX;                            // :545 (l_len==0)
```

`OFFSET_MAX` is `type_max(loff_t)` = `LLONG_MAX` (`include/linux/fs.h:1338-1339`).

### Bug

With a negative base (`fl_start < 0`, reachable via SEEK_CUR on a
`FOP_UNSIGNED_OFFSET` file whose `f_pos` is negative — see trigger),
line 526 computes `OFFSET_MAX - fl_start` = `LLONG_MAX + |fl_start|`, a signed
overflow. For `fl_start = -5` this wraps to `LLONG_MIN+4`. A user
`l_start = LLONG_MIN` then passes the check (`LLONG_MIN > LLONG_MIN+4` is
false), line 528 wraps `fl_start` to a large *positive* value
(`LLONG_MAX-4`), the `fl_start < 0` guard at :529 is bypassed, and the lock is
granted over `[LLONG_MAX-4, OFFSET_MAX]` instead of being rejected with
`-EOVERFLOW`/`-EINVAL`. The same arithmetic is UB under UBSan.

### Syscall trigger

```c
int fd = open("/proc/self/mem", O_RDWR);          // FOP_UNSIGNED_OFFSET, fs/proc/base.c:979
llseek(fd, -5, SEEK_SET);                          // mem_lseek() fs/proc/base.c:949-954
                                                 // sets f_pos=-5 unconditionally
struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_CUR,
		    .l_start = LLONG_MIN, .l_len = 0 };
fcntl(fd, F_SETLK, &fl);                         // expected -EOVERFLOW/-EINVAL, actually 0
```

Path: `fcntl(F_SETLK)` → `fcntl_setlk()` (`fs/locks.c:2565`) →
`flock_to_posix_lock()` (:560) → `flock64_to_posix_lock()` (:510) →
`check_fmode_for_setlk()` passes (O_RDWR) → `posix_lock_inode()` grants the
range. Proof of the bogus range: `F_GETLK` from a second fd, or
`/proc/locks` showing the lock starting at 9223372036854775802.
DRM accel files (`FOP_UNSIGNED_OFFSET`, `include/drm/drm_accel.h:32`) are the
other class of `f_pos`-negative-capable files reaching this code.

### Suggested fix

Reject a negative base before the overflow check and use checked arithmetic:

```c
if (fl->fl_start < 0)
	return -EINVAL;
if (check_add_overflow(fl->fl_start, l->l_start, &fl->fl_start) ||
    fl->fl_start > OFFSET_MAX)
	return -EOVERFLOW;
```

---

## 2. `fs/open.c:634` — `fchroot(FD_FAILFS_ROOT)` shared-`fs_struct` check is an unlocked TOCTOU race

**Score: 2/5** (real race, but the QEMU proof is probabilistic and the impact
is confined to tasks sharing one `fs_struct`: a sibling thread's root can be
poisoned to failfs despite the explicit guard; the check is also a plain data
race on `fs->users`).

### Code (re-read)

```c
// fs/open.c:629-640 (SYSCALL_DEFINE2(fchroot,...) at :621)
if (fd == FD_FAILFS_ROOT) {
	if (!ns_capable(current_user_ns(), CAP_SYS_CHROOT)) {
		if (!task_no_new_privs(current))
			return -EPERM;
		if (current->fs->users != 1)              // :634 plain unlocked read
			return -EINVAL;
		if (current_chrooted())                   // :637 snapshot check
			return -EPERM;
	}
	failfs_get_root(&path);
} ...
error = security_path_chroot(&path);              // :660
if (!error)
	set_fs_root(current->fs, &path);          // :661-662
```

### Bug

`fs->users` (plain `int`, `include/linux/fs_struct.h:12`) is incremented/
decremented under `read_seqlock_excl(&fs->seq)` — e.g. CLONE_FS share in
`kernel/fork.c:1644-1650` (`fs->users++` under the seq lock), `exit_fs()` /
`unshare_fs_struct()` in `fs/fs_struct.c:104-165`. Line 634 reads it with no
lock (data race) and, worse, the check is not atomic with
`set_fs_root()` at :662: a sibling thread that `clone(CLONE_FS)`s (or a thread
sharing the fs that chroots) between :634 and :662 makes the "single user"
and "not chrooted" guarantees false by the time the root is replaced. The
selftest `fchroot_sentinel_shared_fs_struct`
(`tools/testing/selftests/filesystems/failfs/failfs_test.c:445`) only covers
the already-shared case; the race window (including the
`security_path_chroot` LSM call at :660) defeats the stated intent
("A shared fs_struct lets a sibling exec setuid past the check above",
:633 comment). The same snapshot problem applies to `current_chrooted()`.

### Syscall trigger (for QEMU proof)

Unprivileged thread with `no_new_privs` loops:
`fchroot(FD_FAILFS_ROOT, 0)`; sibling thread loops
`clone(..., CLONE_FS|SIGCHLD, ...)` + immediate `getcwd()`/absolute
`open("/", O_RDONLY)`. A hit shows the sibling — created/shared after the
victim's `users==1` check — with its root replaced (absolute lookups fail
`-EOPNOTSUPP` through failfs). Expect low hit rate per iteration; the
maintainer-grade evidence is the lockless read + non-atomic check/set pair,
with the race as corroboration.

### Suggested fix

Add a `set_fs_root_if_unique()` helper (or equivalent) in `fs/fs_struct.c`
that performs the `users==1` check and the root swap under
`write_seqlock(&fs->seq)`, and use it for the sentinel branch; re-validate
`current_chrooted()` under the same lock.

---

## 3. `fs/read_write.c:1329-1333` — `do_sendfile()` max-bytes clamp bypassed by signed overflow for unsigned-offset inputs

**Score: 2/5** (correctness/UB; observable impact is small because downstream
splice/write paths re-validate, so treat as a hardening fix in the same class
as candidate 1, not a standalone security bug).

### Code (re-read)

```c
// fs/read_write.c:1283-1376 do_sendfile()
retval = rw_verify_area(READ, fd_file(in), &pos, count);   // :1308
if (retval < 0) return retval;
if (count > MAX_RW_COUNT) count = MAX_RW_COUNT;            // :1311-1312
...
out_pos = fd_file(out)->f_pos;                             // :1324
if (!max)
	max = min(in_inode->i_sb->s_maxbytes, out_inode->i_sb->s_maxbytes); // :1327
if (unlikely(pos + count > max)) {                         // :1329 signed overflow
	if (pos >= max) return -EOVERFLOW;
	count = max - pos;
}
...
if (pos > max) retval = -EOVERFLOW;                        // :1374-1375, after transfer
```

### Bug

`rw_verify_area()` (`fs/read_write.c:449-452`) deliberately *allows*
`(loff_t)(pos + count) < 0` when the input file has `FOP_UNSIGNED_OFFSET`
(unsigned offsets may exceed `LLONG_MAX` in u64 terms). `do_sendfile()` then
uses signed `pos + count` at :1329: with `pos` near `LLONG_MAX` and
`count` up to `MAX_RW_COUNT`, the sum wraps negative, the clamp is skipped,
and a too-large transfer is attempted; only the post-transfer check at
:1374 converts the result to `-EOVERFLOW` *after* bytes may already have been
copied (`do_splice_direct()` :1351 / `splice_file_to_pipe()` :1357).
`pos + count` is signed-overflow UB here.

Trigger shape (same reachability as candidate 1):
`sendfile(out_fd, in_fd=/proc/self/mem fd with f_pos = LLONG_MAX-10 via
llseek(SEEK_SET), NULL offset, huge count)`. Expected: clamped short
transfer (`count = max - pos`) or `-EOVERFLOW` before copying; actual:
unclamped splice attempt at the wrapped offset/length. Note the address is
not a mapped user address in practice, which is why this is scored low —
the fix is still the correct, mergeable pattern.

### Suggested fix

Do the comparison/clamp in u64 (pos is validated non-negative in the signed
domain by `rw_verify_area()` for signed files, and must be handled unsigned
for `FOP_UNSIGNED_OFFSET` files):

```c
if ((unsigned long long)pos + count > (unsigned long long)max &&
    pos >= 0) { ... }
```

or use `check_add_overflow(pos, (loff_t)count, &end)` and treat overflow as
"`pos >= max` → -EOVERFLOW, else clamp".

---

## Investigated and rejected (re-read confirmed; do not re-report)

- **`OPENAT2_REGULAR` / `__O_REGULAR` (`fs/open.c:1234-1330`, `fs/namei.c:4825`)** —
  audited all bypass shapes: legacy `open()` int flags (bit masked off in
  `build_open_how()` :1214), `O_PATH` combination (rejected pre-translation
  at :1303-1306), `__O_TMPFILE` (blocked by the `O_DIRECTORY|OPENAT2_REGULAR`
  check :1299-1301 plus the `__O_TMPFILE`-requires-`O_DIRECTORY` rule
  :1290-1291), empty-path/dirfd (`do_open()` check at `fs/namei.c:4825`
  applies to the final dentry), trailing-slash, symlink-to-non-regular,
  atomic_open-fini­sh_open filesystems (ceph/cifs/nfs/gfs2 check
  `__O_REGULAR` in their `->atomic_open`; fuse/9p only `finish_open` for
  newly-created regular files), and `F_GETFL` leakage (`do_dentry_open()`
  strips the carrier bit at `fs/open.c:1016`). No VFS-internal bypass found;
  the atomic_open side-effect angles live in out-of-scope fs files.
- **`do_dentry_open()` O_DIRECT `-EINVAL` at `fs/open.c:1021-1022`** — looks
  like a leak but `FMODE_OPENED` is set at :1004 before the check, and every
  caller (`path_openat()` `fput_close()` `fs/namei.c:5025`,
  `dentry_create()`/`vfs_lookup_open()` `__free(fput)`, `dentry_open()`
  `:1151`) drops the file, so `__fput()` performs the full cleanup
  (fops_put, put_file_access, path_put). Not a leak.
- **`must_set_pos()` SEEK_DATA/SEEK_HOLE negative offset → `-ENXIO`
  (`fs/read_write.c:122-138`)** — consistent with `iomap_seek_data/hole`
  (`fs/iomap/seek.c:41-42,87-88`, also `-ENXIO`); long-standing behaviour on
  both generic and iomap filesystems. Not a bug.
- **`evict_inodes()` resume-walk (`fs/inode.c:885-925`)** — dropping
  `s_inode_list_lock` mid-walk is safe: the current inode is kernel-owned via
  `I_FREEING` (set under `i_lock` :905, excluded by other evictors :900),
  off the LRU (:906), and still on `s_inodes` until evicted by this walk;
  `evict()` waits out `I_LRU_ISOLATING` (:809). No UAF found.
- **Dcache negative-dentry counter (`fs/dcache.c:148,444-445,524-594,2268,2815`)** —
  audited every LRU/shrink-list/instantiate/unlink transition
  (`d_lru_add/del`, `d_lru_isolate`, `d_lru_shrink_move`, `d_shrink_add/del`,
  `__d_instantiate`, `dentry_unlink_inode`, `dentry_kill`); the
  "counted only on the sb LRU" invariant holds on all paths checked.
  The `dentry-negative` sysctl only affects `d_delete()` (:2815) by design
  (documented at :2785-2795), it was not treated as a bug.
- **`flock64_to_posix_lock()` length/addr checks for non-negative bases
  (`fs/locks.c:534-543`) and posix merge/split arithmetic (:1308-1427)** —
  the `l_len>0` overflow check and the `right->fl_start = fl_end+1`
  (:1421) overflow are unreachable when ranges satisfy
  `0 <= fl_start <= fl_end <= OFFSET_MAX`, which candidates 1's bypass is
  the only way to violate from userspace. The `l_len<0` path cannot overflow
  once `fl_start >= 0` is enforced (:529).

## Bottom line

Submit candidate 1 first (small, deterministic, clear regression risk from
the new `FOP_UNSIGNED_OFFSET` feature touching old signed-offset
assumptions), candidate 2 with a lock-based fix, and candidate 3 bundled
with 1 as the same audit pattern. All three need the lore/PatchWork/syzbot
duplicate search re-run once access is available (gate above: UNVERIFIED).
