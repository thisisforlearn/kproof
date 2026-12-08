# ocfs2: ip_xattr_sem / allocator-inode / transaction lock inversion

Kernel tree analysed: `D:\bugs-in-linux\linux` (shallow clone), `Makefile` says
`7.4.0-rc6`. No git history available, so commit attribution below comes from
lore.kernel.org, not from local git.

Targets:

- `possible deadlock in ocfs2_reserve_suballoc_bits` -
  https://syzkaller.appspot.com/bug?extid=5d516fba7bc3c966c9a9
- related `possible deadlock in ocfs2_setattr` -
  https://syzkaller.appspot.com/bug?extid=d78497256d53041ee229

## Status

**CONFIRMED: genuine lock-order inversion (ABBA), not a lockdep artifact.**
The dependency edges below each correspond to real code in the reported
kernels, and syzbot has C reproducers. The critical `transaction ->
ip_xattr_sem` leg was later fixed upstream by *"ocfs2: fix circular locking
dependency in ocfs2_init_acl()"* (CVE-2026-93252, merged to mm-nonmm-stable
2026-08-13, backported to 5.10-7.2 stable in Sep 2026). That fix is present in
this 7.4-rc6 snapshot. Both syzbot pages are still shown as open because they
were never marked fixed on the dashboard.

Residual issue: the `ip_xattr_sem -> ip_alloc_sem` order still exists in this
tree (`xattr.c`, `refcounttree.c`) against `ip_alloc_sem -> transaction`
(`file.c`, `dir.c`, `file.c:ocfs2_truncate_file`). A separate reflink fix was
posted 2026-07-31 but is not in this snapshot.

## The locks

| Name in reports | Code | Class |
|---|---|---|
| `&oi->ip_xattr_sem` | `inode.h:28`, per inode | rw_semaphore, protects in-core xattr state |
| `&oi->ip_alloc_sem` / `&ocfs2_file_ip_alloc_sem_key` | `inode.h:25`, per inode | rw_semaphore, protects allocation/extent state |
| `&journal->j_trans_barrier` | `journal.c` | rw_semaphore, held for the life of a transaction |
| `sb_internal#2` | `journal.c:377` / `415` | `sb_start_intwrite()` on the superblock |
| `jbd2_handle` | `fs/jbd2/transaction.c` | journal handle |
| `&ocfs2_sysfile_lock_key[...]` | `inode.c:288` | per-system-file-type inode `i_rwsem` (EXTENT_ALLOC, LOCAL_ALLOC, INODE_ALLOC, ...) |

Lockdep notation `A --> B` means "A held, then B acquired".

## Lock chain A - `possible deadlock in ocfs2_reserve_suballoc_bits`

First report 6.11-rc3, 2024-08-19 (`670c12ce09a8`); recurring on 7.x
(e.g. the 7.0-rc1 report from sanan.hasanou, 2026-06-26, and a crash on
2026-07-08 in the dashboard list). Full text from the 2024 reporter:

- Current task holds `ip_xattr_sem`, wants `EXTENT_ALLOC_SYSTEM_INODE`:
  - `ocfs2_xattr_set()` holds `ip_xattr_sem` at `xattr.c:3584` (6.11)
  - -> `ocfs2_init_xattr_set_ctxt()` -> `ocfs2_reserve_new_metadata_blocks()`
    -> `ocfs2_reserve_suballoc_bits()`
  - -> `inode_lock(EXTENT_ALLOC inode)` at `suballoc.c:786` (6.11)
- Existing chain printed by lockdep:
  `EXTENT_ALLOC --> jbd2_handle --> ip_xattr_sem`
  - `EXTENT_ALLOC -> jbd2_handle`: while `ocfs2_reserve_suballoc_bits()`
    holds the extent-alloc `i_rwsem`, `ocfs2_block_group_alloc()` calls
    `ocfs2_start_trans()`, which takes `sb_internal`, `j_trans_barrier`
    and a jbd2 handle.
  - `jbd2_handle -> ip_xattr_sem`: `ocfs2_mknod()` starts a transaction
    (`namei.c:359`, 6.11) and then calls `ocfs2_init_acl()`, which does
    `down_read(&OCFS2_I(dir)->ip_xattr_sem)` at `acl.c:366` (6.11).

Cycle: `ip_xattr_sem -> EXTENT_ALLOC -> jbd2_handle -> ip_xattr_sem`.

Also in the same chain (2026 reports): `LOCAL_ALLOC inode -> sb_internal`
(`ocfs2_reserve_local_alloc_bits()` -> `ocfs2_local_alloc_slide_window()` ->
`ocfs2_start_trans()`, `localalloc.c:636/669`) and
`sb_internal -> j_trans_barrier` (`journal.c:377/379`).

Current tree (`7.4-rc6`):

- `ocfs2_reserve_suballoc_bits()` `suballoc.c:884`, `inode_lock` `:904`,
  `ocfs2_block_group_alloc()` `:950`; its `ocfs2_start_trans()` `suballoc.c:801`.
- `ocfs2_reserve_new_metadata_blocks()` `suballoc.c:1077`, call `:1100`.
- `ocfs2_init_xattr_set_ctxt()` `xattr.c:3672`, reserve `:3700`.
- `ocfs2_xattr_set()` `xattr.c:3970`, `ip_xattr_sem` `:4024`, reserve `:4083`.
- `ocfs2_reserve_local_alloc_bits()` `localalloc.c:615`, `inode_lock` `:636`,
  slide `:669`.
- `ocfs2_start_trans()` `journal.c:360`, `sb_start_intwrite()` `:377`,
  `down_read(j_trans_barrier)` `:379`.

## Lock chain B - `possible deadlock in ocfs2_setattr`

First report 6.11-rc4, 2024-08-21 (`521b1e7f4cf0`). The dashboard's later sample
(2026) shows the same cycle with `sb_internal#2` as the final lock:

- Current task holds `ip_alloc_sem`, wants `sb_internal`:
  - `ocfs2_setattr()` `down_write(ip_alloc_sem)` at `file.c:1258` (6.11)
  - -> `ocfs2_start_trans()` at `file.c:1259` -> `sb_start_intwrite()`
- Existing chain: `sb_internal --> ip_xattr_sem --> ip_alloc_sem`
  - `sb_internal -> ip_xattr_sem`: the mknod path above starts the
    transaction and then `ocfs2_init_acl()` takes `ip_xattr_sem`.
  - `ip_xattr_sem -> ip_alloc_sem`: `ocfs2_xattr_set()` holds
    `ip_xattr_sem` and calls `ocfs2_try_remove_refcount_tree()`, which does
    `down_write(ip_alloc_sem)` at `refcounttree.c:931` (6.11).

Cycle: `ip_alloc_sem -> sb_internal -> ip_xattr_sem -> ip_alloc_sem`.

The 7.0-rc1 reports additionally show the mirror leg
`ip_xattr_sem -> sb_internal -> j_trans_barrier` and
`ip_alloc_sem -> ip_xattr_sem` with `EXTENT_ALLOC` in the chain, i.e. the same
X/A/T triangle seen from other corners.

Current tree (`7.4-rc6`):

- `ocfs2_setattr()` `file.c:1141`; `ip_alloc_sem` `:1287` and `:1299`;
  `ocfs2_start_trans()` `:1288` and `:1300`; `ocfs2_acl_chmod()` `:1334`
  (called after the transaction was committed at `:1316`).
- `ocfs2_try_remove_refcount_tree()` `refcounttree.c:980`,
  `ip_xattr_sem` `:987`, `ip_alloc_sem` `:988`; called from
  `ocfs2_xattr_set()` `xattr.c:4118` (after `up_write` at `:4116`) and from
  `ocfs2_truncate_file()` `file.c:548` (after `up_write` at `:544`).
- `ocfs2_reflink()` `refcounttree.c:4292`, `ip_xattr_sem` `:4325`,
  `ip_alloc_sem` `:4326`.
- `ocfs2_remove_refcount_tree()` `refcounttree.c:811` takes
  `inode_lock(EXTENT_ALLOC inode)` `:859` and starts a transaction `:870`.

## Root cause

`ip_xattr_sem` is acquired **while a journal transaction is already live**
in the inode-creation path (`ocfs2_mknod()` -> `ocfs2_init_acl()`), whereas
the xattr-update path acquires `ip_xattr_sem` **before** allocation
reservations and transaction start, and under it takes the allocator
system-file inode `i_rwsem` (and `ip_alloc_sem`).

The allocator inode `i_rwsem` is itself held across `ocfs2_start_trans()`
when a block group has to be grown, and `ip_alloc_sem` is held across
`ocfs2_start_trans()` in setattr/truncate/dir-expand. That produces the
closed triangles:

```
X -> E -> jbd2_handle/j_trans_barrier -> X     (chain A)
X -> A -> sb_internal -> X                      (chain B)
```

`j_trans_barrier` is an rw_semaphore with writer preference: a checkpoint
thread waiting for it in write mode (`ocfs2_commit_cache()`,
`journal.c:328`) can block new readers, which makes the cycle more than
theoretical - the classic "three tasks, each holding one lock and waiting
for the next" deadlock.

## Evidence

- Real acquisition sites exist for every edge (table above), and the
  reported stacks show all of them in one lockdep graph.
- The reports recurred over two years on 6.11 through 7.0-rc1 (syzbot
  dashboard and lore: `6a3eeebf`, `6a3eee9b`, `6a3eef42`, `6a3eef11`).
- syzbot produced C reproducers; the 2024 `ocfs2_setattr` report notes
  "reported C repro".
- Upstream treated it as real: the init_acl patch was reviewed by Joseph Qi
  and merged, and CVE-2026-93252 was assigned.
- Counter-argument on record: ZhengYuan Huang's "annotate parent ACL lookup
  for lockdep" patch (2026-03-28, resend 2026-08-04) argued the mknod leg is
  not a real deadlock because VFS holds `dir->i_rwsem` exclusively, so
  `ocfs2_xattr_set(dir)` cannot run concurrently. That argument only covers
  holders that take the inode's `i_rwsem`; `vfs_set_acl()`/`vfs_remove_acl()`
  callers (e.g. overlayfs) can hold `ip_xattr_sem`/`ip_alloc_sem` without it.
  The annotation was not the fix that was merged.
- Caveat on lockdep precision: `ip_xattr_sem` and `ip_alloc_sem` are
  per-inode but share one lock class, so lockdep can report combinations that
  would need the same inode in mutually exclusive states. This is why the
  "false positive" argument exists. It does not make the observed lock-order
  inversion bogus; it only affects reachability of a specific instance.

## Existing patches (lore, searched via the text proxy because lore's web UI is behind Anubis)

Searches: `?q=ocfs2_reserve_suballoc_bits`, `?q=ocfs2_acl_init_prepare`,
`?q=ocfs2+ip_xattr_sem`.

- **2024-08-21, Edward Adam Davis**: replace `down_read(ip_xattr_sem)` in
  `ocfs2_init_acl()` with `down_read_trylock()` and return `-EBUSY` on
  failure. syzbot tested it OK, but it is a band-aid (spurious mknod
  failures) and was not merged.
- **2025-07-14, Diogo Jahchan Koike**: "ocfs2: fix lock acquisition order in
  refcounttree" (Tetsuo Handa review). Related to the X/A order; not the
  final fix.
- **2026-03-28 / 2026-08-04, ZhengYuan Huang**: "ocfs2: annotate parent ACL
  lookup for lockdep" - `down_read_nested()` subclass for the parent ACL
  lookup. Silences lockdep; not merged.
- **2026-03-30, ZhengYuan Huang**: "ocfs2: fix lock inversion between
  ip_alloc_sem and transaction start" - move `ocfs2_start_trans()` before
  `ip_alloc_sem` in `ocfs2_setattr()`. Joseph Qi replied that it is more
  complicated because most places (e.g. `ocfs2_truncate_file()`) take
  `ip_alloc_sem` first. Not merged; current `file.c` still takes A first.
- **2026-06-26, sanan.hasanou**: four reports at 7.0-rc1 (`reserve_suballoc_bits`,
  `init_acl`, `xattr_set`, `reserve_local_alloc_bits`).
- **2026-07-15 .. 2026-07-30, Krystian Kaniewski**: RFC v2-v7 "ocfs2: fix
  circular locking dependency in ocfs2_init_acl()", forwarded through syzbot.
  Reviewed by Joseph Qi (`f98ff905-...@linux.alibaba.com`), added to
  mm-nonmm-unstable 2026-08-04, merged to mm-nonmm-stable 2026-08-13,
  CVE-2026-93252, backported to 5.10/5.15/6.1/6.6/6.12/6.18/7.2 stable in
  Sep 2026. **This is the fix visible in the current tree.**
- **2026-07-31, Joseph Qi**: "ocfs2: fix circular locking dependency in
  reflink" - swaps `ip_xattr_sem`/`ip_alloc_sem` order in
  `ocfs2_try_remove_refcount_tree()` and `ocfs2_reflink()` to A before X.
  Current `refcounttree.c:987/988` and `:4325/4326` still show X before A,
  so this patch is not in this snapshot.
- The `ocfs2_reserve_suballoc_bits` search also returns only syzbot monthly
  ocfs2 reports and unrelated suballoc patches (BUG_ON/UAF/divide-by-zero);
  no other deadlock fix for this target.

## Fix sketch

Primary fix (already upstream in this tree, `acl.c`/`namei.c`/`xattr.c`):

1. Split ACL inheritance into a prepare step before the transaction:
   `ocfs2_acl_init_prepare()` reads the parent's default ACL under
   `ip_xattr_sem` at a point where no journal handle is held, computes the
   new inode's ACLs and mode into `struct ocfs2_acl_state`.
2. Pass that state to `ocfs2_calc_xattr_init()` (credit accounting) and to
   `ocfs2_init_acl()` (storage), so `ocfs2_init_acl()` never takes
   `ip_xattr_sem`.
3. Drop `ip_xattr_sem` from `ocfs2_xattr_set_handle()`; the new inode is
   unpublished and cannot be raced.
4. Call the prepare/release pair in both `ocfs2_mknod()` and
   `ocfs2_init_security_and_acl()`.

Risk: low. The parent directory's `i_rwsem` is held for the whole mknod, so
the default ACL cannot change between prepare and use; credit calculation now
uses the in-memory ACL instead of a re-read, so it must match the stored
value exactly; every error path must call `ocfs2_acl_init_release()`.

Residual work (still present in 7.4-rc6):

- `ip_xattr_sem -> ip_alloc_sem` in `ocfs2_xattr_set()` (`xattr.c:4024/4032`)
  and `ocfs2_try_remove_refcount_tree()` (`refcounttree.c:987/988`) versus
  `ip_alloc_sem -> transaction` in `ocfs2_setattr()` (`file.c:1287/1288`),
  `ocfs2_truncate_file()` (`file.c:498`) and `ocfs2_expand_inline_dir()`
  (`dir.c:3018/3067`).
- Cleanest options: pick one global order and enforce it, either
  `ip_alloc_sem` outer (matches write/truncate paths and the pending reflink
  patch; requires changing the xattr-set order) or `ip_xattr_sem` outer
  (matches xattr paths; requires removing A-before-transaction from setattr,
  truncate and dir-expand, which Joseph Qi called out as hard). Never take
  `ip_xattr_sem` while holding a journal handle.
- Do not use the trylock band-aid or a pure lockdep annotation; both leave
  the inversion in place.

## Confidence

- Chain reconstruction and root cause: **high** (every edge traced to code,
  multiple independent reports over two years, CVE assigned).
- Genuine inversion vs. lockdep false positive: **high** for the inversion;
  **medium** on reachability of each exact instance, because the per-inode
  semaphores share lockdep classes.
- Current-tree status: **high** that the `transaction -> ip_xattr_sem` leg
  from `ocfs2_mknod()` is gone (the merged init_acl fix is present); **medium**
  on whether the two dashboard entries are stale versus still reproducible
  through another path, since no post-fix crash report was available and
  there is no local git history.
- Residual X/A/transaction cleanup: **medium** (the ordering exists, the
  pending reflink patch is not in this snapshot).
