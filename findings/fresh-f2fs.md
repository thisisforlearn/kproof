# f2fs: fresh verification of "kernel BUG in f2fs_evict_inode (4)" (extid 5c81eb8c0a380fa578b5)

Verified 2026-12-09 against mainline at `D:\bugs-in-linux\linux` (shallow, tip
`36727e33d`) and live syzbot. Supersedes reachability in `findings\f2fs-evict.md`
with repro/image evidence fetched today.

## Status

**CONFIRMED BUG, still open upstream.** syzbot: upstream, prio:high, reported
C repro 2024-11-16, first crash 757d ago, **2692 crashes**, last crash
**2026-12-09 09:43 on master `a881f0a88e12`** (fetched today, "last: 6h45m").
Local tree still has the BUG_ON at `fs/f2fs/inode.c:988`. No fixing patch found
(see Patch verdict). Classification unchanged: real robustness bug — a crafted
image mounts, and the kernel panics in eviction; `CONFIG_F2FS_CHECK_FS=y`
(verified in latest crash config `x=d4caaca205c5490b`:
`CONFIG_F2FS_FS=y`, `CONFIG_F2FS_CHECK_FS=y`,
`CONFIG_F2FS_FAULT_INJECTION=y`) makes `f2fs_bug_on()` a `BUG_ON`
(`fs/f2fs/f2fs.h:33-41`), otherwise WARN+`SBI_NEED_FSCK` (`f2fs.h:36-40`).

## Evidence

### Stacks (two evict callers, same line)

Bug-page sample (umount path, line 992 in that tree =
local `fs/f2fs/inode.c:988`):

```
kernel BUG at fs/f2fs/inode.c:992!
RIP: f2fs_evict_inode+0x1b6b/0x1b80
 evict fs/inode.c:825 -> evict_inodes fs/inode.c:921
 -> generic_shutdown_super -> kill_f2fs_super -> cleanup_mnt
```

Latest crash 2026-12-09 (report `x=123a63d5580000`, **kswapd path, not umount**):

```
kernel BUG at fs/f2fs/inode.c:988!
RIP: f2fs_post_evict_inode fs/f2fs/inode.c:988 [inline]
RIP: f2fs_evict_inode+0x2025/0x2070 fs/f2fs/inode.c:1049
 evict -> dispose_list -> prune_icache_sb -> super_cache_scan
 -> shrink_slab -> kswapd
```

So "mount, touch, umount" is only one of two proven routes; memory-pressure
icache pruning while mounted also reaches it. Any fix must tolerate the state
at evict regardless of caller.

### Repro and image construction (fetched today)

Older crash rows have full repros, e.g. 2026-08-07 (`0d8395707651`): syz + C
repro (`x=1236fcc6580000` / `x=10c4d7b9580000`). The C repro calls
`syz_mount_image$f2fs` on `./file0` with mount opts beginning
`lazytime,noinline_xattr,nobarrier,...fault_injection=0000000000000000256,...`
plus a garbage tail (active_logs/fault_type blobs), an embedded zlib image
(`len = 0x54fe` ≈ 21.8 KB compressed), `chdir=1`, then creates
`lower/upper/work/mnt`, stats `./sys/file0`, and mounts **overlayfs** with the
f2fs mount as lower. Console log of latest crash:

```
loop0: detected capacity change from 0 to 40427
F2FS-fs (loop0): build fault injection rate: 174
F2FS-fs (loop0): build fault injection type: 0x3bfe8c
F2FS-fs (loop0): invalid crc value
F2FS-fs (loop0): Mounted with checkpoint version = 48b305e5
F2FS-fs (loop0): inject inconsistent footer in f2fs_sanity_check_node_footer
  of __get_node_cache
F2FS-fs (loop0): inconsistent node block, node_type:1, nid:29, ino:29, ofs:0, ...
overlayfs: cleanup of 'work/#1' failed (-2)
[kswapd0] kernel BUG at fs/f2fs/inode.c:988!
```

`fsck.f2fs` log for the 2026-08-07 `mount_0` image
(`x/fsck.log?x=14b53e49580000`) proves the inconsistent fields that must
co-exist for mount-but-corrupt state:

- `Invalid CP CRC: offset:4092, crc:0x8e1f80b4, calc:0x70cfd29d`; CKPT
  version `48b305e4`, checkpoint state `c5` (nat_bits|crc|compacted|unmount).
  Mount still succeeds (log above).
- `(sanity_check_nid:404) nid[0xff] ino is 0`; inode `0x3` (root):
  `i_links: 3, real links: 2`, `dots: 0`.
- NAT entries 4–9 unreachable (`blkaddr:0x1002, 0x1200, 0x1201, 0x1202,
  0x1205, 0x1204`); SIT bitmap, valid_block_count, valid_node_count,
  valid_inode_count all mismatch CP. `total FS sectors = 131072 (64 MB)`.

Precise stranded-state construction (proven parts vs inferred):

1. **Proven:** image passes mount sanity; inodes are loadable and get dirtied
   (lazytime is default, `fs/f2fs/super.c:5332` `sb->s_flags |= SB_LAZYTIME`;
   cause bisect = `acff9409dd40` lazytime-revert). Fault injection (mount-opt
   driven, rate 174/type `0x3bfe8c`) corrupts a node footer on the
   `__get_node_cache` path for nid=29 (`fs/f2fs/node.c:1581-1595`:
   `time_to_inject(FAULT_INCONSISTENT_FOOTER)` → `-EFSCORRUPTED` +
   `SBI_NEED_FSCK`, but *not* CP error).
2. **Proven statically:** inode is evicted with `FI_DIRTY_INODE` set and
   `f2fs_cp_error(sbi)`/`SBI_CP_DISABLED` clear, because only the
   `-ENOENT` writeback failure is silent (below) — other failures in
   `f2fs_update_inode_cache()` call `f2fs_stop_checkpoint()`
   (`fs/f2fs/inode.c:774-777`), setting CP error and tripping the guard.
3. **Inferred, not proven from this trace:** which ino is evicted (trace has
   no ino; nid=29 footer injection immediately precedes the crash but is not
   proven to be the evicted inode), and whether its flag was stranded via
   `-ENOENT` (NAT `NULL_ADDR`/`NEW_ADDR`, `fs/f2fs/node.c:1504-1508`) after
   node truncation, via `-ENOSPC` checkpoint-not-ready
   (`fs/f2fs/inode.c:801-804`), or via writeback never running before
   kswapd pruning. All three end at the same BUG_ON; the fix must not depend
   on distinguishing them.

### Code path re-verified in current tree

- Setter/short-circuit: `f2fs_inode_dirtied()` returns 1 without re-queueing
  if already set (`fs/f2fs/super.c:1925-1928`; consumes at
  `fs/f2fs/inode.c:48-49` in `f2fs_mark_inode_dirty_sync()`), so a stranded
  flag suppresses all later VFS dirtying. Only clearer (besides evict-time
  `f2fs_inode_synced()`, `fs/f2fs/super.c:1946-1963`) is successful
  `f2fs_update_inode()` (`fs/f2fs/inode.c:665`) or own-node truncation
  (`fs/f2fs/node.c:1012-1016`, only when `dn->nid == dn->inode->i_ino`).
- Silent failure: `f2fs_update_inode_cache()` `fs/f2fs/inode.c:766-767`
  `if (err == -ENOENT) return;` ("The node block was truncated"), while
  `f2fs_write_inode()` then returns 0 (`fs/f2fs/inode.c:810-813`) — VFS
  clears `I_DIRTY`, `FI_DIRTY_INODE` stays. `-ENOENT` originates at
  `fs/f2fs/node.c:1505-1507` (NAT blkaddr `NULL_ADDR`/`NEW_ADDR`, reachable
  via shared/truncated node in fuzzed image).
- Evict gap: `f2fs_evict_inode()` calls `f2fs_delete_inode()` only for
  `!inode->i_nlink && !is_bad_inode(inode)` (`fs/f2fs/inode.c:1046-1047`).
  Delete path already does warn+`f2fs_inode_synced()`+`SBI_NEED_FSCK` on
  `-ENOENT` (`:919-933`) and on error (`:958-964`) — the precedent for the
  fix. Live inodes (root/quota/dirs/corrupt non-zero `i_links`, cf. inode 3
  above) skip it and hit `fs/f2fs/inode.c:986-988`:
  ```c
  if (likely(!f2fs_cp_error(sbi) && !is_sbi_flag_set(sbi, SBI_CP_DISABLED)))
      f2fs_bug_on(sbi, is_inode_flag_set(inode, FI_DIRTY_INODE));
  ```
  immediately followed by the cleanup that makes panic unnecessary:
  `f2fs_inode_synced(inode);` at `:994` (unlinks DIRTY_META, no UAF/leak).

## Fix verdict: (a), plus optional warn-only (b′); reject (b) alone

**(a) Replace post-evict `f2fs_bug_on` with warn + `SBI_NEED_FSCK` — recommended, mandatory.**
Minimal (one hunk, evict-only), safe (inode is being destroyed; metadata at
issue is already unwritable — node gone, cp not ready, or ro — and `:994`
already does the list cleanup), and precedented twice in the same function
(`:927-932`, `:958-963`). Decisive minimality argument: with
`CONFIG_F2FS_CHECK_FS=n` the identical state is already tolerated as
WARN+NEED_FSCK (`fs/f2fs/f2fs.h:36-40`); (a) merely stops `CHECK_FS=y`
turning a tolerated state into a panic. It covers *all* routes (ENOENT,
ENOSPC, ro-switch, prune-before-writeback), not just one producer.

**(b) Clear dirty state on `-ENOENT` in `f2fs_update_inode_cache()`/
`f2fs_truncate_node` — rejected as sole fix.** `truncate_node` already clears
correctly for own-node (`node.c:1015`). Clearing in
`update_inode_cache()` cannot distinguish legitimate post-truncate deletion
(`i_nlink==0`, already handled in delete path) from corruption on a *live*
inode: it would silently discard the metadata update and the fsck signal,
from all callers (checkpoint `checkpoint.c:944,1445`, `file.c`, writeback).
And it misses the ENOSPC/ro/prune routes entirely — BUG_ON remains reachable.

**(b′) Optional second hunk:** in the `-ENOENT` branch, warn +
`set_sbi_flag(SBI_NEED_FSCK)` *without* clearing, to surface corruption at
writeback time instead of only at evict. Safe: checkpoint meta sync is
bounded (`checkpoint.c:1424-1426` `while (total--)`), so no spin. Keep (a)
regardless.

**(c) Nothing else needed.** Converting `update_inode_cache()` to return an
error and propagating from `f2fs_write_inode()` is more invasive, changes
many callers, and still cannot help eviction-bypasses-writeback (kswapd
prune). Not justified.

### Fix sketch (NOT applied)

```diff
--- a/fs/f2fs/inode.c
+++ b/fs/f2fs/inode.c
@@ -983,9 +983,11 @@ static void f2fs_post_evict_inode(struct inode *inode)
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
@@ -765,6 +765,9 @@ void f2fs_update_inode_cache(struct inode *inode)
 
 		/* The node block was truncated. */
 		if (err == -ENOENT) {
+			f2fs_warn(sbi, "f2fs: inode %llu node was truncated",
+					inode->i_ino);   /* optional (b') */
+			set_sbi_flag(sbi, SBI_NEED_FSCK);
 			return;
 		}
```

## Patch verdict

**No upstream patch for extid 5c81eb8c0a380fa578b5.** Checked 2026-12-09:

- Syzbot page: 21 discussions, all syzbot monthly reports/bisect bots; the
  only thread replies are bot bisect mail (cause `acff9409dd40` lazytime
  revert). Fix-bisect attempts 2025-01-30 and 2025-03-01 both `OK (0)` =
  no fixing commit. AI job 2026-05-16: "DenialOfService: Exploitable,
  FilesystemTrigger" (correctness still ❓).
- mail-archive `linux-f2fs-devel` search (lore.kernel.org itself returned
  Anubis bot-wall today): extid → only bot bisect + monthly reports through
  Feb 2026; `f2fs_update_inode_cache` and `f2fs_post_evict` → zero hits.
  `FI_DIRTY_INODE` hits are sibling/older work: Julian Sun's ro-fs guard
  patch (for *different* extid `ebea2790...`; notably its readonly exception
  is absent from current `:986-988`, so do not assume merged) and Jan–Mar
  2025 atomic-file dirty-state patches. Sibling fixes already in tree
  (`a509a55f8eec` delete-path, `d5c367ef8287` checkpoint-ready re-dirty at
  `:801-804`) do not cover this route. Caveat: lore direct was bot-walled;
  mail-archive mirror + syzbot page + local tree are the evidence base.

## CI plan + determinism

**Feasible, do not use the whole-disk image.** Verified sizes via HEAD today:

- `mount_0.gz` (the actual f2fs image, 2026-08-07 crash): **21,789 bytes**
  (`storage.googleapis.com/syzbot-assets/692d51b3cd8e/mount_0.gz`); same
  image is embedded zlib in the C repro. Decompressed: sparse 20 MB
  (latest loop capacity 40427 sectors) to 64 MB (131072 sectors, fsck).
- Whole root disks `disk-0d839570.raw.xz` = 145,166,060 B and latest
  `non_bootable_disk-a881f0a8.raw.xz` = 38,577,976 B — downloadable but
  unnecessary; they are syzbot rootfs images, and "non-bootable" ones still
  need your own rootfs. Kernel `bzImage-*.xz` also linked per-crash, or
  build local with `F2FS_FS/F2FS_CHECK_FS/F2FS_FAULT_INJECTION=y` + KASAN.

Plan: QEMU x86_64 (q35, as in traces) + initramfs/busybox rootfs, 256–512 MB
RAM (to provoke kswapd pruning), attach extracted image as loop/file drive.
Prefer **running the compiled syzbot C repro** (`x=10c4d7b9580000`, static,
self-contained puff/loop/mount+overlay sequence) over hand-rolled shell,
because the mount-opt garbage blob (fault-injection rate/type) is hard to
reproduce from shell and the overlay+pressure dance matters. Success =
serial contains `kernel BUG at fs/f2fs/inode.c:988` /
`f2fs_post_evict_inode`; after fix (a), expect the new warn with ino, no BUG.
Loop the repro N times per boot to absorb kswapd timing. Effort: ~0.5–2 days
to script (image extract + QEMU harness dominates; runtime minutes/boot).

**Determinism rating: 4/5 with the C repro** (2692 crashes on master through
today, syzbot repeatedly retests this exact repro; main variance is
kswapd/evict timing, mitigated by repetition + low RAM).
**2/5 hand-rolled** mount+stat+umount: the umount stack exists, but the
latest route needs fault injection + memory pressure; a naive script likely
misses it.

## Confidence

- BUG_ON reachable with stranded `FI_DIRTY_INODE`, CP flags clear: **high**
  (static proof + 2692 dynamic crashes incl. today).
- Exact evicted ino and single producing route (ENOENT vs ENOSPC vs
  prune-before-writeback; role of nid=29): **medium-low** — fix (a) is
  deliberately route-agnostic; the warn in (a) will identify the ino on
  first reproduction.
- Fix (a) minimal/safe; (b) alone insufficient: **high**.
- CI with C repro: **medium-high**; hand-rolled: low-medium.
