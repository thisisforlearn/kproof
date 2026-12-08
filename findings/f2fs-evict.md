# f2fs: kernel BUG in f2fs_evict_inode (4) — FI_DIRTY_INODE BUG_ON during umount

- syzbot bug: https://syzkaller.appspot.com/bug?extid=5c81eb8c0a380fa578b5
- Sample crash report (2026-08-07, upstream `0d8395707651`): https://syzkaller.appspot.com/x/report.txt?x=166a57b9580000
- Console log for that crash: https://syzkaller.appspot.com/x/log.txt?x=14b24132580000
- Kernel config (syzbot): https://syzkaller.appspot.com/text?tag=KernelConfig&x=30772517ee66ef58 (`CONFIG_F2FS_CHECK_FS=y`)
- Local source: `D:\bugs-in-linux\linux` (shallow mainline snapshot, Dec 2026)

## Status

**likely** — the BUG_ON is statically verified reachable with `FI_DIRTY_INODE` still set at
eviction time; the exact image-specific route for the line-992 instance is inferred, because
that crash has no C/syz repro (the older crash rows in the same syzbot bug do have repros).

Classification: **real kernel robustness bug**, not merely "invalid image" triage. The
crafted image mounts successfully, no error is returned to userspace, and the kernel then
BUGs during `umount`. `CONFIG_F2FS_CHECK_FS=y` turns `f2fs_bug_on()` into `BUG_ON()`
(`fs/f2fs/f2fs.h:33-41`); without it the same state is a WARN + `SBI_NEED_FSCK`, but with
`panic_on_warn` (or the syzbot AI assessment already tagging this DoS/exploitable) it is
still fatal. A malformed image is untrusted input and must not reach a BUG_ON.

## Root cause

`f2fs_evict_inode()` can be entered with `FI_DIRTY_INODE` still set on an inode whose VFS
dirty state was already cleared. `f2fs_post_evict_inode()` then asserts:

`fs/f2fs/inode.c:986-988`
```c
	if (likely(!f2fs_cp_error(sbi) &&
				!is_sbi_flag_set(sbi, SBI_CP_DISABLED)))
		f2fs_bug_on(sbi, is_inode_flag_set(inode, FI_DIRTY_INODE));
```

`FI_DIRTY_INODE` is f2fs's in-memory "inode metadata needs write" flag. It is set by
`f2fs_inode_dirtied()` (`fs/f2fs/super.c:1919-1943`, called from `f2fs_dirty_inode()` /
`f2fs_mark_inode_dirty_sync()`) and is only cleared by `f2fs_inode_synced()`
(`fs/f2fs/super.c:1946-1963`), which is called from `f2fs_update_inode()` after a
successful metadata write, from `truncate_node()` when the inode's own node is freed
(`fs/f2fs/node.c:1012-1016`), and from the error paths of `f2fs_delete_inode()`.

Two structural problems allow the dirty flag to survive to eviction:

1. **The delete path is only taken for `i_nlink == 0`.** `fs/f2fs/inode.c:1046-1047`:
   ```c
   	if (!inode->i_nlink && !is_bad_inode(inode))
   		f2fs_delete_inode(inode);
   ```
   For every other inode (root, quota, directories, files still hashed, or a corrupted
   inode with a bogus non-zero `i_links`), nothing between `f2fs_pre_evict_inode()` and
   the BUG_ON is guaranteed to clear `FI_DIRTY_INODE`. `f2fs_remove_dirty_inode()` only
   unlinks data-page dirty inodes; it does not clear the flag.

2. **A writeback failure can silently "succeed".** `f2fs_write_inode()` ends with
   `f2fs_update_inode_cache(inode); ... return 0;` (`fs/f2fs/inode.c:810-813`), and
   `f2fs_update_inode_cache()` has a silent early return (`fs/f2fs/inode.c:760-767`):
   ```c
   	node_entry = f2fs_get_inode_cache(sbi, inode->i_ino);
   	if (IS_ERR(node_entry)) {
   		int err = PTR_ERR(node_entry);

   		/* The node block was truncated. */
   		if (err == -ENOENT)
   			return;
   ```
   `-ENOENT` is produced by `read_node_cache()` when the NAT entry is `NULL_ADDR` or
   `NEW_ADDR` (`fs/f2fs/node.c:1504-1507`). The NULL_ADDR case is exactly the
   "fuzzed image: dnode of inode A is also referenced by inode B; after A is evicted the
   node is dropped" scenario documented in commit `a509a55f8eec` (see below).
   On this return the VFS clears `I_DIRTY` (write_inode returned 0) while
   `FI_DIRTY_INODE` stays set. Worse, `f2fs_mark_inode_dirty_sync()` short-circuits once
   the flag is set (`fs/f2fs/inode.c:40-49`), so the inode is never queued for writeback
   again:
   ```c
   	if (f2fs_inode_dirtied(inode, sync))
   		return;
   ```
   The only remaining cleanup is the BUG_ON.

Other error exits in `f2fs_update_inode_cache()` call `f2fs_stop_checkpoint()`, which sets
`CP_ERROR_FLAG` and is therefore excluded by the guard at line 986; `-ENOENT` is the one
failure that is silently swallowed.

### Why lazytime matters (syzbot bisect)

f2fs enables `SB_LAZYTIME` by default (`default_options()` sets `LAZYTIME`,
`fs/f2fs/super.c:2639`; applied in `f2fs_fill_super()` at `fs/f2fs/super.c:5331-5334`).
Under lazytime, a timestamp update only sets `I_DIRTY_TIME` and does not call
`->dirty_inode`; `FI_DIRTY_INODE` is set later, when writeback calls `sync_lazytime()`
during `sync_filesystem()` at umount. If that writeback hits the `-ENOENT` path above, the
flag is stranded with no VFS dirty state to retry it. This matches the cause bisection
"introduced by `acff9409dd40` Revert 'f2fs: remove unreachable lazytime mount option
parsing'" (the report's first crash is 2024-11-16, right after that revert). Without
lazytime the timestamp writeback happens earlier, when the node may still exist.

A second, independent route to the same BUG_ON: `f2fs_write_inode()` returns `-ENOSPC`
when `!f2fs_is_checkpoint_ready(sbi)` (`fs/f2fs/inode.c:801-804`). The guard only excludes
`SBI_CP_DISABLED` and cp_error, not "checkpoint ready but no free segments"
(`has_enough_free_secs()` false, `fs/f2fs/segment.h:734-744`) on a nearly-full crafted
image. The inode is then redirtied but the post-evict BUG_ON still sees the flag.

## Trigger path

1. Crafted f2fs image is mounted. In the crashing instance the mount succeeds
   (`F2FS-fs (loop4): Mounted with checkpoint version = 48b305e4` in the log), i.e. the
   image passed mount-time sanity checks.
2. Workload touches inodes from the image (readdir, lookup, stat, rename). The log shows
   `f2fs_fill_dentries: corrupted namelen=24152` and
   `checksum invalid, nid = 8, ino_of_node = 8` just before the crash
   (`f2fs_inode_chksum_verify()`, `fs/f2fs/inode.c:171-196`). An fsck log from the same
   bug family shows NAT entries 4-9 unreachable and inode 3 (`root`) with
   `i_links: 3, real links: 2, dots: 0` - i.e. inode/node ownership in the image is
   inconsistent.
3. A node block shared by two inodes gets truncated/freed while another inode still
   references it (the exact scenario in the `a509a55f8eec` commit message: "in the fuzzed
   image, dnode #8 belongs to inode #7, after inode #7 eviction, dnode #8 was dropped.
   However there is dirent that has ino #8").
4. The still-live inode is dirtied (`FI_DIRTY_INODE` set) by lazytime timestamp update or
   read-extent-cache update (`fs/f2fs/extent_cache.c:832-833`).
5. At `umount`, `generic_shutdown_super()` runs `sync_filesystem()` then
   `evict_inodes()` (`fs/super.c:702`, `fs/super.c:709`). Writeback of the dirty inode goes
   through `f2fs_write_inode()` -> `f2fs_update_inode_cache()` -> `f2fs_get_inode_cache()`
   -> `-ENOENT`, which returns silently. `evict_inodes()` then evicts the inode with
   `FI_DIRTY_INODE` set and `CP_ERROR_FLAG`/`SBI_CP_DISABLED` clear, so
   `f2fs_bug_on()` at `fs/f2fs/inode.c:988` fires.

The reported stack is exactly:
```
kernel BUG at fs/f2fs/inode.c:992!
RIP: f2fs_evict_inode+0x19ec/0x2250
 evict+0x3c2/0xad0 fs/inode.c:825
 dispose_list fs/inode.c:867
 evict_inodes fs/inode.c:921
 generic_shutdown_super fs/super.c:633
 kill_block_super -> kill_f2fs_super -> deactivate_locked_super -> cleanup_mnt
```
Line 992 in that tree is the `f2fs_bug_on(sbi, is_inode_flag_set(inode, FI_DIRTY_INODE))`
check: the same check is `fs/f2fs/inode.c:901` in v6.12, `fs/f2fs/inode.c:920` in v6.13
(the line numbers of the crashes in this syzbot bug family differ only by tree version)
and `fs/f2fs/inode.c:988` in the local tree. The pre-evict check
`f2fs_bug_on(sbi, get_dirty_pages(inode))` is a separate, much earlier BUG_ON.

## Existing reports / patches

- syzbot bug (open, prio:high, first crash 2024-11-16, still recurring):
  https://syzkaller.appspot.com/bug?extid=5c81eb8c0a380fa578b5
- Original report thread, with no developer reply (only syzbot retests):
  https://lore.kernel.org/all/67388dcc.050a0220.bb738.0008.GAE@google.com/
- `a509a55f8eec` "f2fs: fix to avoid panic in f2fs_evict_inode" (Chao Yu, merged
  2025-07-08, CVE-2025-38577): https://lore.kernel.org/all/20250708095657.3081188-1-chao@kernel.org/
  This fixed the `i_nlink == 0` variant by calling `f2fs_inode_synced()` when both
  truncate and update fail (code present locally at `fs/f2fs/inode.c:953-964`). It does
  not cover inodes that skip `f2fs_delete_inode()` or the `-ENOENT` writeback path.
- `d5c367ef8287` "f2fs: fix f2fs_bug_on when uninstalling filesystem call
  f2fs_evict_inode." (Qi Han, 2024-09-18): re-dirties the inode on `!checkpoint_ready`
  (`fs/f2fs/inode.c:801-804`); it makes the checkpoint able to retry but does not remove
  the BUG_ON.
- `CVE-2022-49364` "f2fs: fix to clear dirty inode in f2fs_evict_inode()":
  https://lore.kernel.org/all/2025022644-CVE-2022-49364-29dc@gregkh/ (older instance of
  the same class).
- No patch for this bug was found in lore (`?q=f2fs_evict_inode`,
  `?q=FI_DIRTY_INODE+f2fs`, `?q=f2fs_update_inode_cache`); syzbot's fix bisection
  attempts on the bug page also found no fixing commit. The local tree still contains
  the BUG_ON.

## Fix sketch (NOT applied)

Minimal robustness fix: never BUG on this state; warn, mark fsck-needed and let the
existing `f2fs_inode_synced()` at `fs/f2fs/inode.c:994` clean the DIRTY_META list.

```diff
--- a/fs/f2fs/inode.c
+++ b/fs/f2fs/inode.c
@@ -984,9 +984,11 @@ static void f2fs_post_evict_inode(struct inode *inode)
 	stat_sub_compr_blocks(inode,
 			atomic_read(&fi->i_compr_blocks));
 
-	if (likely(!f2fs_cp_error(sbi) &&
-				!is_sbi_flag_set(sbi, SBI_CP_DISABLED)))
-		f2fs_bug_on(sbi, is_inode_flag_set(inode, FI_DIRTY_INODE));
+	if (is_inode_flag_set(inode, FI_DIRTY_INODE)) {
+		f2fs_warn(sbi, "f2fs_evict_inode: inode is dirty, ino:%llu",
+				inode->i_ino);
+		set_sbi_flag(sbi, SBI_NEED_FSCK);
+	}
 
 	/*
 	 * anyway, it needs to remove the inode from sbi->inode_list[DIRTY_META]
```

Optional second hunk to close the silent writeback hole (prevents the flag from being
stranded in the first place):

```diff
--- a/fs/f2fs/inode.c
+++ b/fs/f2fs/inode.c
@@ -763,8 +763,13 @@ void f2fs_update_inode_cache(struct inode *inode)
 		int err = PTR_ERR(node_entry);
 
 		/* The node block was truncated. */
-		if (err == -ENOENT)
+		if (err == -ENOENT) {
+			f2fs_warn(sbi, "f2fs: inode %llu node was truncated",
+					inode->i_ino);
+			f2fs_inode_synced(inode);
+			set_sbi_flag(sbi, SBI_NEED_FSCK);
 			return;
+		}
```

(A more conservative variant would make `f2fs_update_inode_cache()` return the error and
`f2fs_write_inode()` propagate it, so the VFS keeps the inode dirty; the post-evict hunk is
still needed because eviction bypasses writeback.)

## Confidence

- That `f2fs_bug_on(FI_DIRTY_INODE)` at `fs/f2fs/inode.c:988` is a genuine
  malformed-image-triggerable BUG_ON and not intended behavior: **high**. The guard
  itself only excludes cp_error/CP-disabled, the code has prior fuzzed-image fixes
  around it, and mount succeeds before the crash.
- That the remaining mechanism is a stranded `FI_DIRTY_INODE` (VFS-clean inode), most
  likely via the `-ENOENT` silent return of `f2fs_update_inode_cache()` on a truncated
  node, possibly with lazytime delaying the writeback: **medium**. The `-ENOSPC`
  checkpoint-not-ready variant is an alternative.
- Exact corrupted inode/fields in the sample image: **uncertain** (no repro for the
  line-992 crash; log only shows nid 8 checksum failure).

## Next step for QEMU reproduction

1. Build a KASAN kernel from the local tree with `CONFIG_F2FS_FS=y`,
   `CONFIG_F2FS_CHECK_FS=y`, `CONFIG_F2FS_FAULT_INJECTION=y`.
2. Download the disk image of the crashing run (listed on the bug page, e.g.
   https://storage.googleapis.com/syzbot-assets/6cacf03defdd/disk-0d839570.raw.xz),
   decompress and attach it to a loop device.
3. `mount -t f2fs -o lazytime,noinline_xattr,user_xattr /dev/loop0 /mnt`
   (lazytime is f2fs' default anyway), then `ls -la`, `stat` and open the image's inodes
   to load and dirty them, then `umount /mnt`.
4. Expect `kernel BUG at fs/f2fs/inode.c:988` (with `CONFIG_F2FS_CHECK_FS=y`), stack
   `evict_inodes -> generic_shutdown_super -> kill_f2fs_super`.
5. Enable tracepoints `f2fs:f2fs_evict_inode`, `f2fs:f2fs_dirty_inode`,
   `f2fs:f2fs_truncate_node`, `f2fs:f2fs_write_inode` (or ftrace function graph around
   `f2fs_update_inode_cache`) to capture the evicted `ino`, and whether the flag was set
   by the lazytime/read-extent path and whether `f2fs_get_inode_cache()` returned
   `-ENOENT`. If the image alone does not reproduce (multi-threaded repro needed), run
   the syz reproducer from the older crash rows with `syz-execprog` in the VM and check
   which BUG_ON line it reaches.
