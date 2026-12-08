# Findings: "INFO: task hung in __start_renaming" (syzbot extid 2fefb910d2c20c0698d8)

## Status

**NOT an ext4 bug.** The syzbot entry is filed under the ext4 subsystem, but the
evidence shows a VFS inode-hash livelock triggered by an ntfs3 mount:

- The C repro mounts **ntfs3**, not ext4 (`syz_mount_image$ntfs3(...)`, call 0 of
  the reproducer; mount wrapper in the repro text at
  https://syzkaller.appspot.com/text?tag=ReproC&x=17615658580000).
- Cause bisection: first bad commit `1e3c3784221a` ("fs: rework I_NEW handling
  to operate without fences", Mateusz Guzik, merged via vfs.git) - a generic
  inode-hash change, no ext4 involvement.
  Bisect log: https://syzkaller.appspot.com/x/bisect.txt?x=17739742580000
- The upstream thread subject is `[syzbot] [ntfs3?] INFO: task hung in
  __start_renaming`; the author of the bisected commit later diagnosed the
  livelock himself and a fix was folded by Christian Brauner (2025-11-25).
- Dashboard state on 2026-12-08: still marked open (`prio:high`), but the
  current mainline snapshot in this workspace already contains the fixed form
  of the code (`fs/inode.c:1946-1952`), so the entry is stale/flaky-repro
  rather than an unresolved mainline bug.
- No jbd2, journal handle or ext4 fast-commit code is on the hung path in this
  report.

## Hang analysis (file:line)

### Hung victim: rename waiting for a directory i_rwsem

- `fs/namei.c:3871` `__start_renaming()`; at `fs/namei.c:3884` it calls
  `lock_rename(rd->old_parent, rd->new_parent)`.
- `fs/namei.c:3788` `lock_rename()`: takes `s_vfs_rename_mutex`
  (`fs/namei.c:3795`) and then `lock_two_directories()` (`fs/namei.c:3753`),
  which does `inode_lock_nested()` on the two parent directories
  (`fs/namei.c:3761-3777`) -> `down_write(&dir->i_rwsem)`.
- The syzbot stack is exactly this wait:
  `rwsem_down_write_slowpath` -> `down_write_nested` ->
  `inode_lock_nested` -> `lock_rename` -> `__start_renaming+0x148`
  (report shows `fs/namei.c:3852`/`3777` depending on kernel revision).
- Several syz threads are parked here, each holding `sb_writers` plus one
  `i_mutex_dir_key/1` and waiting for another directory rwsem. They are
  victims, not the lock owner.

### Lock owner: open(O_CREAT) spinning in insert_inode_locked()

- `fs/namei.c:4437` `lookup_open()` holds the parent directory i_rwsem
  (`inode_lock(dir_inode)`, `fs/namei.c:4468`) and calls
  `dir_inode->i_op->create()` at `fs/namei.c:4575` (ntfs_create ->
  ntfs_create_inode -> ntfs_new_inode -> `insert_inode_locked()`), releasing
  the directory lock only at `fs/namei.c:4585-4588`.
- `fs/inode.c:1903` `insert_inode_locked()` runs a `while (1)` loop
  (`fs/inode.c:1912`). The bisected commit changed it to (pre-fix form):

  ```c
  __iget(old);
  isnew = !!(inode_state_read(old) & I_NEW);
  spin_unlock(&old->i_lock);
  spin_unlock(&inode_hash_lock);
  if (isnew) {
          wait_on_new_inode(old);
          if (unlikely(!inode_unhashed(old))) {
                  iput(old);
                  return -EBUSY;
          }
  }
  iput(old);   /* loop back to find the same inode again */
  ```

  If the found inode is **hashed but not I_NEW**, the `!inode_unhashed()`
  early return is skipped, `iput(old)` drops only the temporary reference
  (the dentry still pins the inode, so it stays hashed), and the loop finds
  the same inode forever. The task never leaves `lookup_open`, so the
  directory rwsem is never released.
- syzbot's NMI backtraces confirm the on-CPU spinning in
  `insert_inode_locked()` (`fs/inode.c`), called from
  `ntfs_new_inode`/`ntfs_create_inode`, while the other tasks sleep in
  `lock_rename`.
- `fs/inode.c:525` `wait_on_new_inode()` is the related wait helper for the
  I_NEW case (sleeps on `__I_NEW`); it is not the loop above.

### ext4 exposure to the same VFS livelock (the only ext4 connection)

- `fs/ext4/ialloc.c:1354` `__ext4_new_inode()` also calls
  `insert_inode_locked(inode)`, and it runs under the parent directory i_rwsem
  (VFS `->create` path). Its error path assumes a prompt `-EBUSY`:
  "Likely a bitmap corruption causing inode to be allocated twice"
  (`fs/ext4/ialloc.c:1355-1364`, sets `EXT4_GROUP_INFO_IBITMAP_CORRUPT` and
  returns `-EIO`).
- The ext4 kunit test `fs/ext4/ialloc-test.c:2448-2467` explicitly covers the
  doubly-allocated inode / `insert_inode_locked()` collision case.
- Consequence: on a corrupted ext4 image where ext4 allocates an inode number
  that is already hashed and fully initialized in the inode cache, the buggy
  VFS loop would spin forever instead of returning `-EBUSY`, producing the
  same `__start_renaming` hung-task signature on an ext4 mount. This is a
  potential ext4-impacting defect of the VFS commit, but it is not what the
  target reproducer exercises.

## Root cause

A livelock in the VFS inode hash, not a filesystem lock inversion and not a
circular wait with jbd2:

`insert_inode_locked()` must return `-EBUSY` when an inode with the same
(sb, ino) stays hashed, and only retry when that inode became unhashed (its
initialization failed and it is being evicted). The bisected commit gated the
hashed check on `isnew`, so for a hashed non-`I_NEW` inode the function loops
indefinitely while its caller holds the parent directory's `i_rwsem`.
Renames then hang forever in `lock_rename()`/`__start_renaming` waiting for
that directory lock. ntfs3's create path is what the repro hits; ext4's
`__ext4_new_inode()` could hit the same loop on a doubly-allocated inode.

## Related hangs: jbd2_log_do_checkpoint and ext4_fc_commit

No shared cause with the __start_renaming hang; they share only the symptom
(uninterruptible D state):

- `fs/jbd2/checkpoint.c:154` `jbd2_log_do_checkpoint()` blocks waiting for
  journal progress: `jbd2_log_wait_commit()` at `fs/jbd2/checkpoint.c:230`
  (buffer still part of another transaction) or `wait_on_buffer()` at
  `fs/jbd2/checkpoint.c:244` (buffer locked by writeback/other user). This is
  a journal/writeback stall.
- `fs/ext4/fast_commit.c:1586` `ext4_fc_commit()` waits on journal/fast-commit
  state at `jbd2_fc_begin_commit()` (`fs/ext4/fast_commit.c:1605`),
  `jbd2_fc_wait_bufs()` (`fs/ext4/fast_commit.c:1652`) and
  `jbd2_fc_end_commit()` (`fs/ext4/fast_commit.c:1658`). This is a
  fast-commit buffer/commit stall.
- A directory rwsem held across a stuck journal operation can also hang
  renames (e.g. `ext4_rename()` starts its handle at
  `fs/ext4/namei.c:3741` while VFS holds both parent directories), but then
  the lock holder is in jbd2, not in `insert_inode_locked()`. Nothing in the
  target report involves jbd2, and no evidence links these three bugs to one
  cause.

## Existing patches

- Mateusz Guzik's fix restores the unconditional check in every `isnew`-gated
  helper (iget_locked/iget5_locked/ilookup/inode_insert5/
  insert_inode_locked). It was tested by syzbot as OK on 2025-11-24 (patch
  https://syzkaller.appspot.com/x/patch.diff?x=1347d612580000), and Christian
  Brauner replied "Now folded" on 2025-11-25.
- Guzik's intermediate `BUG_ON(inode_unhashed(...))` debug patch was
  instrumentation, not a fix.
- syzbot branch tests: `vfs-6.19.directory.locking` -> no crash;
  `vfs-6.19.inode` (contains the bisected commit) -> still crashes. This
  isolated the inode-hash change.

## Fix sketch (not applied)

Minimal, in `fs/inode.c` `insert_inode_locked()` - always decide on the final
hashed state after the wait, regardless of `isnew`:

```c
if (isnew)
        wait_on_new_inode(old);
if (unlikely(!inode_unhashed(old))) {
        iput(old);
        return -EBUSY;      /* caller (ext4/ntfs3/...) handles collision */
}
iput(old);                  /* truly unhashed: retry the lookup */
```

This is exactly the form already present in the local tree at
`fs/inode.c:1946-1952`. Optional hardening: add a comment/`WARN_ON` that the
retry loop only continues for an unhashed inode, and keep ext4's
`-EBUSY` corruption handling (`fs/ext4/ialloc.c:1354-1364`) reachable.

## Confidence

**High (~0.9).** Supported by: syzbot bisection to the VFS I_NEW commit, the
ntfs3 mount in the C repro, NMI stacks showing the spin in
`insert_inode_locked()` under `lookup_open` with the directory lock held, the
commit author's own final root-cause analysis, an OK syzbot test of the
flattening patch, and the fixed form being present in the current tree.
Remaining uncertainty: why the dashboard entry is still open (likely flaky
repro / stale report), and the exact ntfs3 operation that makes an existing
hashed inode collide.

## Repro next step

1. Build a kernel with the pre-fix nested form (or revert
   `fs/inode.c:1946-1952` to gate the check on `isnew`) and run the C
   reproducer against the provided ntfs3 image; expect the
   `__start_renaming` hung-task report within the hung-task timeout.
2. Add a loop counter/`WARN_ON_ONCE` in `insert_inode_locked()` to capture the
   colliding `(sb, ino)` and the inode state; this proves the livelock
   directly.
3. For the ext4 variant: craft a corrupted ext4 inode bitmap so
   `__ext4_new_inode()` selects an ino whose inode is already cached and
   fully initialized, then create a file in that directory and attempt a
   rename; verify `insert_inode_locked()` returns `-EBUSY` and ext4 reports
   "failed to insert inode ... doubly allocated?" instead of hanging.
