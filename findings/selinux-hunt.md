# SELinux bug hunt - security/selinux

**Tree:** `D:\bugs-in-linux\linux`, Linux 7.4.0-rc6 (`Makefile:1-6`), shallow clone at commit `36727e33d` ("myri10ge: fix arm64 build error", 2026-12-07). `git status` shows no modification under `security/selinux`, so every issue below is present in current mainline.

**Read for this hunt:** `security/selinux/hooks.c` (inode/superblock/task/file init, permission checks, AVD cache, `task_to_inode`, setxattr/setsecurity), `avc.c` (whole file), `ss/sidtab.c` (whole file), `ss/context.h`, `ss/services.c` (policy load/commit, AVC computation, SID-to-context), `selinuxfs.c` (policy load, booleans, inode creation, fill_super), `include/objsec.h`, `include/avc.h`, `include/security.h`; callers `fs/proc/base.c`, `fs/proc/fd.c`, `fs/open.c`, `fs/namei.c`, `fs/inode.c`.

## Ranked candidates

| # | Candidate | Location | Kind | Impact | Confidence |
|---|---|---|---|---|---|
| 1 | KCSAN race on `isec->sid` between `selinux_inode_permission()` and `selinux_task_to_inode()`; the AVD cache can be keyed with a SID other than the one the decision was computed for | `hooks.c:3217`, `3251`, `3304`, `4732-4743` | data race (`race:harmful`) | wrong `av_decision` persisted in per-task cache; transient stale `/proc/<pid>` label decisions | High - syzbot report, patch on list acked by maintainer |
| 2 | `task_avdcache_reset()` does not clear `permissive_neveraudit`, so a stale "permissive+neveraudit" verdict survives SID/policy changes | `hooks.c:3182-3188`, `3238-3255`, `3286-3287`; `objsec.h:58-64` | stale cache flag | full bypass of `inode_permission`/`inode_getattr` checks for the task | High - by code analysis |
| 3 | `setenforce 1` flushes the AVC but does not advance `avc_policy_seqno()`, so per-task AVD cache entries survive the flush | `selinuxfs.c:171-173`; `avc.c:570-590`, `958-977`, `1212-1216` | cache invalidation gap | a cached permissive-mode grant can still allow access after enforcement is turned on | Medium - needs a granted AVC bit |
| 4 | Parent directory link count leaked in `sel_make_dir()` when `d_alloc_name()` fails | `selinuxfs.c:1767-1773` | error-path leak | wrong `i_nlink` on selinuxfs dir after -ENOMEM | Low |

---

## 1. KCSAN data race on `isec->sid` / `isec->sclass` (selinux_inode_permission vs selinux_task_to_inode)

### Evidence

`struct inode_security_struct` (`objsec.h:72-80`):

```c
struct inode_security_struct {
	struct inode *inode; /* back pointer to inode object */
	struct list_head list; /* list of inode_security_struct */
	u32 task_sid; /* SID of creating task */
	u32 sid; /* SID of this object */
	u16 sclass; /* security class of this object */
	unsigned char initialized; /* initialization flag */
	spinlock_t lock;
};
```

Writer (`hooks.c:4732-4743`):

```c
static void selinux_task_to_inode(struct task_struct *p,
				  struct inode *inode)
{
	struct inode_security_struct *isec = selinux_inode(inode);
	u32 sid = task_sid_obj(p);

	spin_lock(&isec->lock);
	isec->sclass = inode_mode_to_security_class(inode->i_mode);
	isec->sid = sid;
	isec->initialized = LABEL_INITIALIZED;
	spin_unlock(&isec->lock);
}
```

This is reached from `/proc/<pid>` dentry revalidation (`fs/proc/base.c:2030-2036` `pid_update_inode`, `2043-2063` `pid_revalidate`) on every lookup, i.e. while the inode is live and usable.

Reader (`hooks.c:3289-3307`):

```c
	isec = inode_security_rcu(inode, requested & MAY_NOT_BLOCK);
	if (IS_ERR(isec))
		return PTR_ERR(isec);
	perms = file_mask_to_av(inode->i_mode, mask);

	rc = task_avdcache_search(tsec, isec, &avdc);
	if (likely(!rc)) {
		...
	} else {
		/* Cache miss. */
		rc = avc_has_perm_noaudit(sid, isec->sid, isec->sclass,
					  perms, 0, avdp);
		task_avdcache_update(tsec, isec, avdp);
	}
```

and in the cache helpers (`hooks.c:3206`, `3217`, `3245`, `3251`):

```c
	if (isec->sclass != SECCLASS_DIR)
		return -ENOENT;
	...
		if (tsec->avdcache.dir[iter].isid == isec->sid) {
	...
	if (isec->sclass != SECCLASS_DIR)
		return;
	...
	tsec->avdcache.dir[spot].isid = isec->sid;
```

`isec->lock` serializes all writers (`hooks.c:4738-4742`, `3529-3534` post_setxattr, `3699-3703` setsecurity, `1596-1607` inode_doinit), but the readers above take no lock and use no `READ_ONCE()`/`data_race()`.

### Which field is shared

- `isec->sid` (u32, `objsec.h:76`) - the field in the syzbot report (4-byte write at `hooks.c:4740`, 4-byte read inside `selinux_inode_permission`). It is read at least three separate times per cache miss: `3217` (search), `3304` (AVC decision), `3251` (cache update), plus `3171` (audit).
- `isec->sclass` (u16, `objsec.h:77`) - written at `4739`, read at `3206/3245/3304`.
- `isec->initialized` (`objsec.h:78`) is also written at `4741`, but every lockless read is wrapped in `data_race()` (`hooks.c:318`, `334`, `354`, `1451`), which is why KCSAN does not report it.

### Is it harmful?

Memory-safety-wise: no. `u32`/`u16` naturally aligned accesses are single-copy atomic on every SMP architecture Linux supports, so no torn value can be observed, and any SID value is bounds-checked in the SID table (`sidtab.c:225-234` returns NULL unless `index < count`; `sidtab.c:241-256` falls back to the unlabeled SID). A stale or mixed class is bounded by the class map.

Authorization-wise: yes, and syzbot labels it `race:harmful`. The concrete harm is not the single stale read but the multi-read sequence feeding the new AVD cache:

1. `task_avdcache_search()` compares against `isec->sid` (read A) - miss.
2. `avc_has_perm_noaudit()` computes the decision for `isec->sid` (read B).
3. `task_avdcache_update()` stores the entry under `isec->sid` (read C) together with the decision from step 2 (`hooks.c:3251-3252`).

If a concurrent `selinux_task_to_inode()` stores a new SID between reads B and C, the cache holds a decision computed for the old SID under the new SID key. Cache lookups match only on that key (`hooks.c:3217`), so later checks on *any* directory with the new SID reuse the wrong decision until eviction, a policy-sequence change, or a SID change; forked children inherit the entry (`hooks.c:4422-4426`). Even without the cache, a check can run against a label the inode no longer has (a `/proc/<pid>` TOCTOU while the target task transitions).

The sibling report `KCSAN: data-race in ioctl_has_perm / selinux_inode_post_setxattr` (syzbot extid `8619c7745c88e275aab7`, labelled `race:benign`) is the same read/write pattern (`isec->sid`/`sclass` at `hooks.c:3969-3971` vs `3530-3534`) but without a persistent cache, which is consistent with the harm above coming from the cache.

### Trigger

Task A walks `/proc/B` (directory permission check) while another thread looks up `/proc/B` and B executes a domain transition. The KCSAN report was produced by syzkaller on the KCSAN instance; a plain reproducer is not required to prove the window, since both sides are on live code paths in different tasks.

### Existing patch (checked on the list)

`[PATCH] selinux: read the inode SID once in selinux_inode_permission()` from Jiayi Zhang, 2026-12-05, `https://lore.kernel.org/all/20261205084009.3099383-1-zhangjiayi1014@gmail.com/T/`, acknowledged by Stephen Smalley on 2026-12-07. It reads `isec->sid` and `isec->sclass` once with `READ_ONCE()`, passes them to the cache search, the AVC check, the cache update and the audit record, and converts the writers to `WRITE_ONCE()`. It is **not** in this tree (`hooks.c:3304` still reads `isec->sid` directly).

### Fix sketch

Read SID and class once into locals (`READ_ONCE`) at the top of `selinux_inode_permission()` and use those values everywhere; mark all stores to `isec->sid`/`sclass` on in-use inodes with `WRITE_ONCE()` (or take `isec->lock` on the read side, which is heavier and unnecessary since the class of a directory is stable). The same one-read pattern applies to `audit_inode_permission()`, `inode_sid_has_perm()` and `ioctl_has_perm()`.

---

## 2. `task_avdcache_reset()` leaves `permissive_neveraudit` set: stale allow-fast-path

### Evidence

Cache fields and the fast-path test (`objsec.h:47-64`):

```c
struct task_security_struct {
#define TSEC_AVDC_DIR_SIZE (1 << 2)
	struct {
		u32 sid; /* current SID for cached entries */
		u32 seqno; /* AVC sequence number */
		unsigned int dir_spot; /* dir cache index to check first */
		struct avdc_entry dir[TSEC_AVDC_DIR_SIZE]; /* dir entries */
		bool permissive_neveraudit; /* permissive and neveraudit */
	} avdcache;
} __randomize_layout;

static inline bool task_avdcache_permnoaudit(struct task_security_struct *tsec,
					     u32 sid)
{
	return (tsec->avdcache.permissive_neveraudit &&
		sid == tsec->avdcache.sid &&
		tsec->avdcache.seqno == avc_policy_seqno());
}
```

Reset (`hooks.c:3182-3188`) - note it refreshes `sid` and `seqno` but **not** `permissive_neveraudit`:

```c
static inline void task_avdcache_reset(struct task_security_struct *tsec)
{
	memset(&tsec->avdcache.dir, 0, sizeof(tsec->avdcache.dir));
	tsec->avdcache.sid = current_sid();
	tsec->avdcache.seqno = avc_policy_seqno();
	tsec->avdcache.dir_spot = TSEC_AVDC_DIR_SIZE - 1;
}
```

The flag is only ever written here (`hooks.c:3253-3254`), and only for directory-class inodes; `task_avdcache_update()` returns early for everything else (`hooks.c:3244-3246`):

```c
	/* focused on path walk optimization, only cache directories */
	if (isec->sclass != SECCLASS_DIR)
		return;

	/* update cache */
	spot = (tsec->avdcache.dir_spot + 1) & (TSEC_AVDC_DIR_SIZE - 1);
	tsec->avdcache.dir_spot = spot;
	tsec->avdcache.dir[spot].isid = isec->sid;
	tsec->avdcache.dir[spot].avd = *avd;
	tsec->avdcache.permissive_neveraudit =
		(avd->flags == (AVD_FLAGS_PERMISSIVE|AVD_FLAGS_NEVERAUDIT));
```

Both consumers return 0 immediately when the test passes (`hooks.c:3286-3287` and `3357-3358`):

```c
	if (task_avdcache_permnoaudit(tsec, sid))
		return 0;
```

`AVD_FLAGS_PERMISSIVE`/`NEVERAUDIT` depend on the *source context's type* and the current policy (`ss/services.c:1153-1163`), not on the target inode, so the test is valid only while `(sid, seqno)` still identifies the policy state the flag was derived from. `task_avdcache_reset()` overwrites exactly those two fields while keeping the flag, so it "blesses" the stale flag for the new state.

### Trigger (why reset happens but the flag persists)

1. Task T is in domain D1 which is both permissive and neveraudit; a directory permission check sets `permissive_neveraudit = true` (`hooks.c:3253-3254`).
2. T's SID changes to D2 without touching the task blob: on exec `new_crsec->sid` is set in `selinux_bprm_creds_for_exec()` (`hooks.c:2395-2408`) and installed with the new creds, or on `setcon` (`hooks.c:7007`, `commit_creds(new)` at `7013`). Nothing resets the AVD cache; fork even copies it (`hooks.c:4422-4426`).
   Alternatively, a policy reload changes D1's permissive/neveraudit bits while T keeps the same SID.
3. T performs one `inode_permission()` on a **non-directory** inode. Example: `faccessat(fd, "", R_OK, AT_EMPTY_PATH)` - `AT_EMPTY_PATH` becomes `LOOKUP_EMPTY` (`fs/namei.c:235`), no directory is walked, and `inode_permission()` is called directly on the fd's inode (`fs/open.c:504`). In `selinux_inode_permission()` the fast test fails (old `sid`), `task_avdcache_search()` calls `task_avdcache_reset()` (sid/seqno now current, flag still `true`) and misses, then `task_avdcache_update()` returns early because the inode is not a directory.
4. Every later `selinux_inode_permission()`/`selinux_inode_getattr()` call for T now passes `task_avdcache_permnoaudit()` and returns 0 - SELinux inode checks are bypassed for D2, including path walks and opens, until T's SID or the policy sequence changes again (and even then one non-dir check is enough to re-arm it).

Without step 3 on a non-directory (e.g. a normal path walk checks its directories first), the directory check refreshes the flag from the real `avd`, which masks the bug. That is why it is not seen in ordinary workloads, but it is fully reachable from userspace with an fd and `faccessat2()`.

### Consequence

A task that leaves a permissive+neveraudit domain can keep "allow everything" for inode permission and getattr checks, defeating enforcement for file opens/exec.

### Disproof test

Instrument `task_avdcache_permnoaudit()` to WARN when it returns true while a fresh `security_compute_av(current_sid(), <last isid>, SECCLASS_DIR)` does not have both flags, or simply add `tsec->avdcache.permissive_neveraudit = false;` to `task_avdcache_reset()` in a scratch build and replay the sequence above (dir check in permissive domain, exec to enforcing domain, `faccessat2(fd, "", R_OK, AT_EMPTY_PATH)`, then open a file that policy denies). The bypass disappears only with the flag clear (or with a per-check revalidation).

### Fix sketch

Clear `permissive_neveraudit` in `task_avdcache_reset()` (and, for robustness, treat the flag as valid only together with an entry actually derived in the current `(sid, seqno)` state, e.g. update it from every check rather than only directory checks). Do not apply here.

---

## 3. `setenforce 1` does not invalidate the per-task AVD cache

### Evidence

`sel_write_enforce()` (`selinuxfs.c:158-180`):

```c
		enforcing_set(new_value);
		if (new_value)
			avc_ss_reset(0);
```

`avc_ss_reset()` (`avc.c:958-977`) flushes the AVC and then:

```c
	avc_latest_notif_update(seqno, 0);
```

`avc_latest_notif_update()` only bumps `latest_notif` if the argument is greater (`avc.c:570-590`):

```c
	} else {
		if (seqno > selinux_avc.avc_cache.latest_notif)
			WRITE_ONCE(selinux_avc.avc_cache.latest_notif, seqno);
	}
```

With `seqno == 0` and `latest_notif >= 1` after any policy load (`services.c:2262-2265`), the sequence number is unchanged; `avc_policy_seqno()` (`avc.c:1212-1216`) therefore still matches the per-task cache entry, and `task_avdcache_search()` does not reset (`hooks.c:3209-3212`).

### Trigger and consequence

In permissive mode a denied check grants the requested bits into the AVC node (`avc_denied()` -> `avc_update_node(AVC_CALLBACK_GRANT, ...)`, `avc.c:1000-1013`). A later `avc_has_perm_noaudit()` on the same triple copies that node's `avd` (`avc.c:1171`) with the granted bits, and a cache-miss directory check stores it in the task cache (`hooks.c:3251-3252`). After `setenforce 1`, the AVC is flushed but the task cache is not, so a cache hit can still allow permissions the policy denies. The same reasoning does not apply to permissive *domains* (`AVD_FLAGS_PERMISSIVE` remains correct), only to grants made in global permissive mode.

### Disproof test

In a permissive system, force a denial+grant for `(S, Y, SECCLASS_DIR, R)` (e.g. by checking R on Y once), then let task S fill its AVD cache for Y *after* the grant, run `setenforce 1`, and re-check R on Y. If it is allowed through the cache although `security_compute_av(S, Y, SECCLASS_DIR)` denies R, the gap is real. If the cache entry cannot be filled after the grant (because the task cache always precedes AVC lookup), the issue is unreachable in practice.

### Fix sketch

Make every AVC flush that must invalidate derived caches advance `latest_notif` (e.g. pass the current policy sequence + 1 in `avc_ss_reset(0)` call sites, or add an explicit per-task cache invalidation callback to `avc_ss_reset()`). Do not apply here.

---

## 4. (low) Parent link count leaked in `sel_make_dir()` on allocation failure

`selinuxfs.c:1756-1773`:

```c
	inode = sel_make_inode(dir->d_sb, S_IFDIR | S_IRUGO | S_IXUGO);
	if (!inode)
		return ERR_PTR(-ENOMEM);
	...
	inc_nlink(inode);
	/* bump link count on parent directory, too */
	inc_nlink(d_inode(dir));

	return sel_attach(dir, name, inode);
```

`sel_attach()` can fail (`d_alloc_name()` returns NULL, `selinuxfs.c:1066-1077`), in which case it `iput()`s the new inode but the parent's `i_nlink` remains incremented for a child that was never created. This is only a bookkeeping leak on `-ENOMEM` (the error path of `sel_fill_super()`/`sel_make_policy_nodes()`), but it leaves the selinuxfs root/class directory with a permanently wrong link count. Fix sketch: only `inc_nlink(d_inode(dir))` after the dentry has been attached successfully.

---

## Examined without a finding

- **AVC node lifetime / refcounts.** Every allocation (`avc_alloc_node()`) is balanced by exactly one `atomic_dec` in `avc_node_delete()`, `avc_node_replace()` or `avc_node_kill()` (`avc.c:432-460`); nodes are unlinked with `hlist_del_rcu()`/`hlist_replace_rcu()` and freed only through `call_rcu()` (`avc.c:440-460`), and extended-permission data is deep-copied per node (`avc.c:350-381`), so no shared ownership/UAF was found. Reclaim and flush delete only under the per-slot lock (`avc.c:462-495`, `929-952`).
- **SID table and SID-to-string cache.** `sidtab` entries are freed only after the policy is retired and `synchronize_rcu()` (`ss/services.c:2289-2291`); the string cache publishes entries with `rcu_assign_pointer()` and frees victims with `kfree_rcu()` (`ss/sidtab.c:563-636`); callers of `sidtab_entry_to_string()` hold RCU across the call (`ss/services.c:1402-1424`).
- **`sb_finish_set_opts()` igrab race.** `isec->inode` is read under `sbsec->isec_lock` and `igrab()` is done after unlocking (`hooks.c:599-615`), which looks racy, but inodes are RCU-freed (`fs/inode.c:380-392`) and `igrab()` rejects `I_FREEING`, so a use-after-free was not demonstrable - not claimed.
- **Superblock mount-option error paths.** The `selinux_set_mnt_opts()`/`selinux_sb_clone_mnt_opts()` state writes at `hooks.c:866-867` and `1005-1014` are only reached during mount setup before the superblock is in use; no leak or live-inode race was found there.

## Summary

1. The syzbot `race:harmful` KCSAN report is on `isec->sid` (`objsec.h:76`): `selinux_task_to_inode()` writes it under `isec->lock` while `selinux_inode_permission()` reads it locklessly, three times per cache miss.
2. The accesses cannot tear (u32), so the harm is authorization, not memory safety: the AVD cache can store a decision computed for SID X under SID Y, persisting a wrong allow/deny for other directories and forked children.
3. The missing annotations are `READ_ONCE()`/`WRITE_ONCE()` on the SID and class (or `isec->lock` on the read side); a patch doing exactly this is on the list (Jiayi Zhang, 2026-12-05) and was acked by Stephen Smalley, but is not in this tree.
4. Independently, `task_avdcache_reset()` fails to clear `permissive_neveraudit`, so after a SID or policy change one non-directory permission check leaves the task permanently on the "permissive+neveraudit" allow-fast-path - a full inode-permission bypass.
5. A third, lower-confidence invalidation gap exists because `avc_ss_reset(0)` on `setenforce 1` does not advance the policy sequence number used by the task AVD cache; the AVC node lifetime and SID table code were audited and no UAF/refcount bug was found.
