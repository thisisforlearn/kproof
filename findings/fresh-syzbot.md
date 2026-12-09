# Fresh syzbot triage — upstream Linux open bugs (2026-12-09)

Source: https://syzkaller.appspot.com/upstream fetched 2026-12-09.
Dashboard at fetch time: "open (1162)" rows; the `?with_repro=true` filter yielded 949 rows
with a reproducer, of which 447 also showed **no PATCH** in the Discussions column.
From those I kept only rows meeting ALL of: reproducer present (C preferred; syz-only only if
trivially replayable), no PATCH in Discussions, recently crashing (last seen ≤ ~30d for the main
table, recurring count ≥ 2), and CI-feasible in a plain x86-64 QEMU guest (loop/mtdram block
devices, filesystem images, sockets/netlink/ioctl, sysfs/configfs — virtual devices only, no real
NIC/GPU/USB hardware, no fault injection that a guest cannot do itself).

Excluded as instructed (previous hunt): ioat_pci_probe, f2fs_evict_inode, atkbd UAF,
ocfs2 deadlock chain, ACPI _PRT UAF, btrfs WARNING cluster, wireless reg hangs
(crda_timeout_work / reg_process_self_managed_hints), ext4 __start_renaming hang,
maple-tree race, jfs extAlloc shift, the 5 DVB bugs, the 5 rxe bugs, USB f_uac1/f_uac2 leaks,
SELinux KCSAN race, wireguard stats races.

Method notes / caveats:
- "Last seen" / counts are as fetched 2026-12-09 and drift within hours.
- I opened individual bug pages for the top 6 and for every flagged-near-miss below, and checked
  the suspect code paths in the local mainline tree (HEAD 36727e33dc6a, 2026-12-07) to confirm
  the pattern is still present. Line numbers from crash reports may differ from local HEAD.
- Dashboard "no PATCH" is NOT proof no patch exists: page-level checks found real patches /
  AI-patch versions hidden behind a 💬 icon (see Flags). AI cause-bisects frequently point at
  ancient, implausible commits (2005, 2014) and should be treated as hints, not facts.

## Ranked top 15

| rank | title | subsystem | repro | count | last seen | cause bisect | fix bisect | CI verdict | URL |
|---|---|---|---|---|---|---|---|---|---|
| 1 | kernel BUG in jffs2_do_read_inode | jffs2 | C | 4 | 3d12h | done (AI) ⚠2005 commit | — | YES-MED (mtdram) | https://syzkaller.appspot.com/bug?extid=40179a6b1f86287d2848 |
| 2 | WARNING in mempool_init_node (2) | raid (md/raid10) | syz, C | 5 | 3d02h | done (AI) | — | YES (loop md) | https://syzkaller.appspot.com/bug?extid=0b6aa84041fda6dffa9d |
| 3 | kernel BUG in rxrpc_destroy_all_connections (2) | net/afs (rxrpc) | syz, C | 32 | 4d11h | done (AI) | — | YES-MED (AF_RXRPC+netns) | https://syzkaller.appspot.com/bug?extid=89001660f14fb7684c83 |
| 4 | WARNING in ext4_iomap_begin (3) | ext4 | syz, C | 361 | 11d | oldest-release (inconclusive) | failed | YES (loop ext4) ⚠AI-patching job | https://syzkaller.appspot.com/bug?extid=626aa13bf52efc3aa86e |
| 5 | possible deadlock in hfsplus_file_extend (2) | hfsplus | syz, C | 1200 | 1d23h | oldest-release | failed | YES (loop hfsplus) | https://syzkaller.appspot.com/bug?extid=4cba2fd444e9a16ae758 |
| 6 | BUG: NULL pointer dereference in dm_bufio_client_create | dm (dm-thin) | syz, C | 4 | 25d | done (AI) ⚠2014 commit | — | YES (loop dm-thin) ⚠patch-tests Nov 2026 | https://syzkaller.appspot.com/bug?extid=41e0d7cdfb1ecfc4a007 |
| 7 | KASAN: slab-use-after-free Read in lmLogInit | jfs | syz, C | 39 | 21d | failed | failed | YES (loop jfs) 🚩PATCH posted 2026-11-09, unmerged | https://syzkaller.appspot.com/bug?extid=d16facb00df3f446511c |
| 8 | WARNING in rcu_sync_dtor (2) | exfat | syz, C | 945 | 10d | done (f761fcdd, exfat shutdown ioctl 2024) | — | YES (loop exfat) 🚩3 AI patch versions in moderation (Aug 2026) | https://syzkaller.appspot.com/bug?extid=823cd0d24881f21ab9f1 |
| 9 | possible deadlock in __configfs_open_file (2) | configfs / ima | C | 58 | 1d11h | done (AI) ⚠2026-07 ima hooks | — | MED (configfs+IMA in guest) | https://syzkaller.appspot.com/bug?extid=c87014f645f2fd24312e |
| 10 | general protection fault in diRead (2) | jfs | syz, C | 1080 | 18h | error | — | YES (loop jfs) 🚩AI patch in moderation (May 2026) | https://syzkaller.appspot.com/bug?extid=8f731999dc47797f064f |
| 11 | possible deadlock in kernfs_link_sibling (2) | kernfs/sysfs | C | 10660 | <1d | — | — | YES-MED (sysfs/cgroup kernfs) | https://syzkaller.appspot.com/bug?extid=dd764a450d93885d847f |
| 12 | WARNING in io_ring_exit_work (2) | io-uring | syz | 13550 | 7h56m | — | — | YES-MED (io_uring+SIGSTOP) ⚠syz-only on dashboard; fix-acceptance unclear | https://syzkaller.appspot.com/bug?extid=557a278955ff3a4d3938 |
| 13 | WARNING in __dev_change_net_namespace (3) | wpan/cfg80211, net core | syz, C | 124 | 6h27m | — | — | MED (hwsim virtual radios) 🚩AI patch in moderation (May 2026) | https://syzkaller.appspot.com/bug?extid=3344d668bbbc12996d46 |
| 14 | WARNING in do_syscall_64 (2) | kvm-x86 (Xen) | syz, C | 8 | 4d09h | done (AI) | — | LOW-CONDITIONAL (PREEMPT_RT + nested KVM/Xen; plain TCG QEMU cannot) | https://syzkaller.appspot.com/bug?extid=9163f51a35c2f0823135 |
| 15 | WARNING in blk_mq_dispatch_rq_list | block | C | 36 | 25d | — | — | MED (loop/null-blk/scsi_debug in guest) 🚩patch-retest request 2026-11-28 | https://syzkaller.appspot.com/bug?extid=49b69d460fb5134ee1d7 |

🚩 = fix/patch may already exist despite dashboard showing no PATCH (see Flags). Ranks 7, 8, 10, 13
carry such flags and should be re-checked on lore/syzbot AI-patch pages before starting work.

## Top 6 in detail

### 1. kernel BUG in jffs2_do_read_inode — jffs2, C repro
- URL: https://syzkaller.appspot.com/bug?extid=40179a6b1f86287d2848
- Signature: `kernel BUG at fs/jffs2/readinode.c:1365`, RIP `jffs2_do_read_inode+0x699/0x6a0`,
  preceded by "requested to read a nonexistent ino 2" / "Eep. Trying to read_inode #2 when it's
  already in state 5!". Stack: `jffs2_iget` ← `generic_fh_to_dentry` ← `do_handle_open`
  (open_by_handle_at path). Verified present locally: `fs/jffs2/readinode.c:1364-1365` `default: BUG();`
  with no `INO_STATE_CLEARING` case in the switch at lines 1339-1366.
- Repro: C only (reported 2026-12-03). Bisects: cause done (AI; points at a 2005 commit — treat as
  noise), fix — (none). Crashes: 4, first 7d09h ago, last 3d12h ago (torvalds + kasan managers,
  Dec 2026). Discussions: only the original syzbot report (Dec 05); a "retest repro" patch-test
  request exists (Dec 05) but no PATCH thread.
- Likely fix shape (hypothesis): handle `INO_STATE_CLEARING` (state 6, set in
  `jffs2_do_clear_inode` at readinode.c:1423) the same way as READING/PRESENT — fail the iget
  cleanly instead of BUG().
- CI verdict: **YES-MED** — plain x86-64 guest with `mtdram` + a crafted jffs2 image (in the C repro)
  mounted, then `name_to_handle_at`/`open_by_handle_at`. Deterministic BUG (ud2), no timing luck.

### 2. WARNING in mempool_init_node (2) — md/raid10, syz+C repro
- URL: https://syzkaller.appspot.com/bug?extid=0b6aa84041fda6dffa9d
- Signature: `WARNING: mm/slub.c:5459 at ___kmalloc_large_node`, via `mempool_init_node`
  (mm/mempool.c:272) ← `mempool_create_node_noprof` ← `create_r10bio_pool` (drivers/md/raid10.c:115)
  ← `setup_conf` (raid10.c:3831) ← `raid10_run` ← `md_run` ← `md_ioctl`. Sample is arm64 GCE, but
  the >4MiB kmalloc warning logic is arch-generic. Verified locally: `raid_disks_store()`
  (drivers/md/md.c:4466) assigns `mddev->raid_disks = n` with no upper bound in the
  non-persistent branch, and `md_set_array_info()` checks `max_disks` only when non-zero
  (md.c:8069); for non-persistent arrays `max_disks == 0` (md.c:7033).
- Repro: syz + C (reported 2026-12-06). Bisects: cause done (AI, raid10 2021 commit — plausible
  area, exact commit doubtful), fix —. Crashes: 5 within ~4 hours on 2026-12-06 (ci-upstream-gce-arm64),
  last 3d02h ago. Discussions: original report only.
- Likely fix shape: bound `raid_disks` (e.g. reject > MD_SB_DISKS or a sane cap) in
  `md_set_array_info()`/`raid_disks_store()` before `pers->run()`, or validate in raid10 `setup_conf`.
- CI verdict: **YES** — loop devices + md ioctls/sysfs writes in guest (`SET_ARRAY_INFO` with level 10 /
  `raid_disks` store), no real disks needed; needs CONFIG_MD_RAID10.

### 3. kernel BUG in rxrpc_destroy_all_connections (2) — net/rxrpc, syz+C repro
- URL: https://syzkaller.appspot.com/bug?extid=89001660f14fb7684c83
- Signature: `rxrpc: Assertion failed` then `kernel BUG at net/rxrpc/conn_object.c:488`,
  RIP `rxrpc_destroy_all_connections.cold`, workqueue `cleanup_net` (netns teardown). Verified
  locally: `BUG_ON(leak)` at net/rxrpc/conn_object.c:486 and `ASSERT(list_empty(&rxnet->conn_proc_list))`
  at line 488, after "AF_RXRPC: Leaked conn" pr_err loop.
- Repro: syz + C (reported 2026-08-06). Bisects: cause done (AI; 5800b1cf Apr 2025 "rxrpc: Allow
  CHALLENGEs to be passed to the app…" — plausible given recency), fix —. Crashes: 32, first 129d ago,
  last 4d11h ago (includes ci-qemu-upstream and torvalds Dec 2026). Discussions: original thread
  (6 replies, last 2026-09-28) + monthly afs reports; no PATCH label.
- Likely fix shape: ensure service connections are removed from `conn_proc_list`/reaped before
  `rxrpc_destroy_all_connections` asserts, or downgrade the leak BUG_ON to a recoverable path.
- CI verdict: **YES-MED** — AF_RXRPC sockets are plain in-guest syscalls; trigger is connection
  setup followed by netns deletion (sample shows netdevsim/bond/bridge teardown noise from the
  harness, core trigger is rxrpc+netns). No hardware.

### 4. WARNING in ext4_iomap_begin (3) — ext4 inline-data DIO, syz+C repro
- URL: https://syzkaller.appspot.com/bug?extid=626aa13bf52efc3aa86e
- Signature: `WARNING: fs/ext4/inode.c:3785 at ext4_iomap_begin` on `ext4_has_inline_data(inode)`,
  via `iomap_iter` ← `__iomap_dio_rw` ← `ext4_dio_write_iter` — i.e. direct-IO write on an
  inline-data inode. Verified locally: `WARN_ON_ONCE(ext4_has_inline_data(inode))` still at
  fs/ext4/inode.c:4027 (returns -ERANGE after warning).
- Repro: syz + C (reported 2024-10-31, "mounted in repro (corrupt fs)", ci2-upstream-fs).
  Bisects: cause = oldest tested release (inconclusive), fix bisect failed. Crashes: 361, last 11d ago.
  Discussions: monthly ext4 reports only; page shows an AI "patching" job (May 2026) — no human
  PATCH thread found. ⚠ Check the AI patch before duplicating.
- Likely fix shape: handle inline-data in the DIO path (fall back to buffered write / return a
  clean error without WARN), mirroring the other `ext4_has_inline_data` branches in inode.c.
- CI verdict: **YES** — loop-mounted ext4 image built with inline_data (repro ships the image),
  `pwrite` with O_DIRECT in guest. Deterministic WARNING.

### 5. possible deadlock in hfsplus_file_extend (2) — hfsplus, syz+C repro
- URL: https://syzkaller.appspot.com/bug?extid=4cba2fd444e9a16ae758
- Signature: lockdep "possible recursive locking detected": task already holds
  `&HFSPLUS_I(inode)->extents_lock` and tries to acquire it again at
  `hfsplus_file_extend+0x1fc fs/hfsplus/extents.c:458`. Verified locally: `hfsplus_file_extend`
  takes `mutex_lock(&hip->extents_lock)` at fs/hfsplus/extents.c:457 and calls
  `hfsplus_block_allocate()` (line 468) while holding it; a recursive path (via block allocation /
  alloc-file extension) re-enters.
- Repro: syz + C (reported 2024-11-11). Bisects: cause = oldest release, fix bisect failed.
  Crashes: 1200, last 1d23h ago. Discussions: monthly hfs reports only (latest Dec 2026), no PATCH.
- Likely fix shape: avoid the recursive acquisition — drop/reacquire around the nested call, or
  split the __-locked helper, following the locked/unlocked helper pattern already used in this file
  (e.g. lines 93/187 WARN_ON locked checks).
- CI verdict: **YES** — loop-mounted hfsplus image (repro provides it; mkfs.hfsplus only needed
  host-side to build the image), ordinary writes in guest. Lockdep report is deterministic.

### 6. BUG: NULL pointer dereference in dm_bufio_client_create — dm-thin, syz+C repro
- URL: https://syzkaller.appspot.com/bug?extid=41e0d7cdfb1ecfc4a007
- Signature: `Unable to handle kernel NULL pointer dereference at virtual address 00000024`,
  RIP `dm_bufio_client_create+0x298 drivers/md/dm-bufio.c:2585` (sample is 32-bit ARM Versatile;
  offset differs on x86-64 but the NULL `bdev` deref is arch-generic). Verified locally:
  `pool_ctr()` distinct-device check is a string compare `strcmp(argv[0], argv[1])` at
  drivers/md/dm-thin.c:3314 — bypassable with two different paths to the same device.
- Repro: syz + C (reported 2026-11-01). Bisects: cause done (AI; 2014 dm commit — doubtful as
  "introduction", mechanism is plausible: meta dev opened RO, then data dev open upgrades mode and
  frees the table device, leaving `metadata_dev` dangling/NULL → `dm_bufio_client_create(NULL…)`),
  fix —. Crashes: 4, first 39d ago, last 25d ago. Discussions: original thread (2 replies,
  Nov 05); ⚠ page shows patch-test requests Nov 05 (incl. a named submitter) and Nov 14
  "retest repro" — someone has likely tested a fix; check lore before writing your own.
- Likely fix shape: compare underlying `bdev`s (not path strings) in `pool_ctr`, and/or re-fetch
  `metadata_dev` after opening the data device.
- CI verdict: **YES** — device-mapper thin-pool creation over two loop devices in guest
  (same loop device via different paths), pure ioctls. Verify first on x86-64 (sample crashes known
  are arm32; count is low).

## 🚩 Flags: fix may already exist upstream despite "no PATCH" on the dashboard

1. **KASAN in lmLogInit (jfs) — PATCH already posted.** Dashboard shows only 💬, but the bug page
   lists `Re: [PATCH] jfs: fix double free of the log superblock buffer in lmLogInit()`
   (last reply 2026-11-09) and 12 patch-test requests (latest retest 2026-11-17).
   https://syzkaller.appspot.com/bug?extid=d16facb00df3f446511c — mechanism verified locally
   (double `lbmFree(bpsuper)`: fs/jfs/jfs_logmgr.c:1380-1381 → errout30 at 1404-1410, after
   `lbmIOWait(bpsuper, lbmFREE)` already freed it), and still unmerged at local HEAD 2026-12-07.
   Ranked #7 only because the patch is unmerged and the bug still crashes; do not duplicate the patch.
2. **Squashfs trio (linux-next only — do NOT target mainline).**
   - general protection fault in security_d_instantiate: https://syzkaller.appspot.com/bug?extid=d8a69701a6e796ad5d3e (71 crashes)
   - general protection fault in lookup_one_qstr_excl: https://syzkaller.appspot.com/bug?extid=03fdf84c0915fd48f361 (38 crashes)
   - general protection fault in step_into_slowpath: https://syzkaller.appspot.com/bug?extid=d393ed2b27449be4992b (18 crashes)
   All crashes are `ci-upstream-linux-next-kasan-gce-root` on linux-next commits 84abb955/909ef7a9
   (2026-11-15..23, last seen 16d ago). The AI-bisected introducing commit 5213b0a0 (2026-11-11,
   "Squashfs: fix variables in directory code…") is **not in local mainline** (HEAD 2026-12-07):
   fs/squashfs/namei.c has no `squashfs_dir_space()` and ends at line 226, and the DIR case in
   fs/squashfs/inode.c has no `i_size < 3` check — the faulty pattern (positive `err` returned via
   ERR_PTR, RAX=6/0x20 in samples) exists only in the -next series. Sibling squashfs bugs from the
   same series already carry PATCH on the dashboard (kernel BUG in vfs_get_tree
   extid=7b1d0ea11475e857d063; GPF in __d_obtain_alias extid=5d7ba5f6127ed887f459; GPF in lookup_open
   extid=0b7a8fb8279a59e8a188), so fixes are likely landing in -next before merge. CI-feasible only
   against linux-next, not against mainline.
3. **WARNING in bdev_getblk (udf) — excluded, patch series exists.** Dashboard shows 💬, but the
   page's Discussions include `[PATCH v2 0/5] fs: Deferred inode reclaim` (2026-09-30).
   https://syzkaller.appspot.com/bug?extid=7f94fe3ce0f6613e12b8
4. **AI patch versions in moderation** (dashboard shows no PATCH, but syzbot AI has generated
   patches not yet posted to lists): exfat rcu_sync_dtor (x3, Aug 2026 — rank 8),
   jfs diRead (x1, May 2026 — rank 10), __dev_change_net_namespace/wpan (x1, May 2026 — rank 13).
   ext4_iomap_begin (rank 4) and blk_mq_dispatch_rq_list (rank 15, patch-retest 2026-11-28) have
   AI-patching / patch-test activity on their pages.
5. **Fix-bisect-done (excluded):** general protection fault in rtlock_slowlock_locked (jfs,
   extid=08df3e4c9b304b37cb04, fix bisect = done) — a fixing commit likely already exists.

## Near misses (not ranked, for completeness)
- WARNING in inet_sock_destruct (6) — net, syz+C, 648 crashes, last 7d: https://syzkaller.appspot.com/bug?extid=5b3b7e51dda1be027b7a — socket-triggerable in guest, but root cause unknown (bisects failed, 11 monthly-report threads) and fix size uncertain.
- WARNING in kernfs_remove_by_name_ns (3) — kernfs, syz+C, 817 crashes, last 1d: https://syzkaller.appspot.com/bug?extid=93cbdd0ab421adc5275d — ancient (2021), sysfs-feasible, but likely entangled with rank 11.

All bug rows above come from pages actually fetched 2026-12-09; nothing was invented.
Re-check each bug page before starting work — statuses change daily.
