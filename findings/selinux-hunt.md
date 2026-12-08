# SELinux bug hunt - security/selinux

**Tree:** `D:\bugs-in-linux\linux`, Linux 7.4.0-rc6 (`Makefile:1-6`), shallow clone at commit `36727e33d` ("myri10ge: fix arm64 build error", 2026-12-07). `git status` shows no modification under `security/selinux`, so every issue below is present in current mainline.

**Read for this hunt:** `security/selinux/hooks.c` (inode/superblock/task/file init, permission checks, AVD cache, `task_to_inode`, setxattr/setsecurity), `avc.c` (whole file), `ss/sidtab.c` (whole file), `ss/context.h`, `ss/policydb.c` (policy load and destroy paths), `ss/services.c` (policy load/commit, AVC computation, SID-to-context), `selinuxfs.c` (policy load, booleans, inode creation, fill_super), `include/objsec.h`, `include/avc.h`, `include/security.h`; callers `fs/proc/base.c`, `fs/proc/fd.c`, `fs/open.c`, `fs/namei.c`, `fs/inode.c`.

## Ranked candidates

| # | Candidate | Location | Kind | Impact | Confidence |
|---|---|---|---|---|---|
| 1 | KCSAN race on `isec->sid` between `selinux_inode_permission()` and `selinux_task_to_inode()`; the AVD cache can be keyed with a SID other than the one the decision was computed for | `hooks.c:3217`, `3251`, `3304`, `4732-4743` | data race (syzbot `race:harmful`) | wrong `av_decision` persisted in per-task cache; transient stale `/proc/<pid>` label decisions | High - syzbot report, patch on list acked by maintainer |
| 2 | `setenforce 1` flushes the AVC but does not advance `avc_policy_seqno()`, so per-task AVD cache entries survive the flush | `selinuxfs.c:171-173`; `avc.c:570-590`, `958-977`, `1212-1216` | cache invalidation gap | a cached permissive-mode grant can still allow access after enforcement is turned on | Medium - needs a granted AVC bit |
| 3 | `range_read()` leaks MLS category ebitmaps when range validation or hash insertion fails | `policydb.c:2267-2296` | error-path leak | kernel memory leak per malformed policy load | High - code; fix merged in selinux/dev |
| 4 | `policydb_read()` jumps to `out` on `size_check()` failure, so `security_load_policy()`'s error path never calls `policydb_destroy()` | `policydb.c:3022-3024`, `3218-3225`; `services.c:2328-2330`, `2390-2401` | error-path leak | kernel memory leak per malformed policy load | High - code; no patch found |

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

It is reached from `/proc/<pid>` dentry revalidation (`fs/proc/base.c:2030-2036` `pid_update_inode`, `2043-2063` `pid_revalidate`) on every lookup, while the inode is live and usable.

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

and the cache helpers (`hooks.c:3206`, `3217`, `3245`, `3251`):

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

`isec->lock` serializes writers (`hooks.c:4738-4742`, `3529-3534` post_setxattr, `3699-3703` setsecurity, `1596-1607` inode_doinit), but the readers above take no lock and use no `READ_ONCE()`/`data_race()`.

### Which field is shared

- `isec->sid` (u32, `objsec.h:76`) - the field in the syzbot report (4-byte write at `hooks.c:4740`, 4-byte read inside `selinux_inode_permission`). It is read at least three separate times per cache miss: `3217` (search), `3304` (AVC decision), `3251` (cache update), plus `3171` (audit).
- `isec->sclass` (u16, `objsec.h:77`) - written at `4739`, read at `3206/3245/3304`.
- `isec->initialized` (`objsec.h:78`) is written at `4741` too, but every lockless read is wrapped in `data_race()` (`hooks.c:318`, `334`, `354`, `1451`), which is why KCSAN does not report it.

### Is it harmful?

Memory-safety-wise: no. `u32`/`u16` naturally aligned accesses are single-copy atomic on every SMP architecture Linux supports, so no torn value can be observed, and any SID value is bounds-checked by the SID table (`sidtab.c:225-234` returns NULL unless `index < count`; `sidtab.c:241-256` falls back to the unlabeled SID). A stale or mixed class is bounded by the class map.

Authorization-wise: yes, and syzbot labels the report `race:harmful`. The concrete harm is the multi-read sequence feeding the AVD cache:

1. `task_avdcache_search()` compares against `isec->sid` (read A) - miss.
2. `avc_has_perm_noaudit()` computes the decision for `isec->sid` (read B).
3. `task_avdcache_update()` stores the entry under `isec->sid` (read C) together with the decision from step 2 (`hooks.c:3251-3252`).

If a concurrent `selinux_task_to_inode()` stores a new SID between reads B and C, the cache holds a decision computed for the old SID under the new SID key. Lookups match only on that key (`hooks.c:3217`), so later checks on *any* directory with the new SID reuse the wrong decision until eviction, a policy-sequence change, or a SID change; forked children inherit the entry (`hooks.c:4422-4426`). Even without the cache, a check can run against a label the inode no longer has (a `/proc/<pid>` TOCTOU while the target task transitions).

The sibling report `KCSAN: data-race in ioctl_has_perm / selinux_inode_post_setxattr` (syzbot extid `8619c7745c88e275aab7`, labelled `race:benign`) is the same read/write pattern (`isec->sid`/`sclass` at `hooks.c:3969-3971` vs `3530-3534`) but without a persistent cache, consistent with the harm above coming from the cache.

### Trigger

Task A walks `/proc/B` (directory permission check) while another thread looks up `/proc/B` and B executes a domain transition. Syzkaller produced the report on the KCSAN instance; no C reproducer is needed to prove the window because both sides are on live code paths in different tasks.

### Existing patch (checked on the list)

`[PATCH] selinux: read the inode SID once in selinux_inode_permission()` from Jiayi Zhang, 2026-12-05, `https://lore.kernel.org/all/20261205084009.3099383-1-zhangjiayi1014@gmail.com/T/`, acknowledged by Stephen Smalley on 2026-12-07. It reads `isec->sid` and `isec->sclass` once with `READ_ONCE()`, passes them to the cache search, the AVC check, the cache update and the audit record, and converts the writers to `WRITE_ONCE()`. It is **not** in this tree (`hooks.c:3304` still reads `isec->sid` directly).

### Fix sketch

Read SID and class once into locals (`READ_ONCE`) at the top of `selinux_inode_permission()` and use those values everywhere; mark all stores to `isec->sid`/`sclass` on in-use inodes with `WRITE_ONCE()` (or take `isec->lock` on the read side, which is heavier and unnecessary since the class of a directory is stable). The same one-read pattern applies to `audit_inode_permission()`, `inode_sid_has_perm()` and `ioctl_has_perm()`.

---

## 2. `setenforce 1` does not invalidate the per-task AVD cache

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

With `seqno == 0` and `latest_notif >= 1` after any policy load (`services.c:2262-2265`), the sequence number is unchanged. `avc_policy_seqno()` (`avc.c:1212-1216`) therefore still matches the per-task cache entry, and `task_avdcache_search()` does not reset it (`hooks.c:3209-3212`).

### Trigger and consequence

In permissive mode a denied check grants the requested bits into the AVC node (`avc_denied()` -> `avc_update_node(AVC_CALLBACK_GRANT, ...)`, `avc.c:1000-1013`). A later `avc_has_perm_noaudit()` on the same triple copies that node's `avd` (`avc.c:1157-1177`) including the granted bits, and a cache-miss directory check stores it in the task cache (`hooks.c:3251-3252`). After `setenforce 1`, the AVD is flushed but the task cache is not, so a cache hit can still allow permissions the policy denies. The same reasoning does not apply to permissive *domains* (`AVD_FLAGS_PERMISSIVE` remains correct), only to grants made in global permissive mode.

### Disproof test

On a permissive system, force a denial+grant for `(S, Y, SECCLASS_DIR, R)`, let a task with SID S fill its AVD cache for Y *after* the grant, run `setenforce 1`, and re-check R on Y. If it is allowed through the cache although `security_compute_av(S, Y, SECCLASS_DIR)` denies R, the gap is real. If the cache entry cannot be filled after the grant (the task cache always precedes the AVC lookup), the issue is unreachable.

### Fix sketch

Make every AVC flush that must invalidate derived caches advance `latest_notif` (e.g. pass the current policy sequence + 1 at the `avc_ss_reset(0)` call sites, or add an explicit per-task cache invalidation callback to `avc_ss_reset()`).

---

## 3. `range_read()` leaks MLS category bitmaps on error

### Evidence

`policydb.c:2267-2296`:

```c
		rc = -ENOMEM;
		r = kzalloc_obj(*r);
		if (!r)
			goto out;

		rc = mls_read_range_helper(r, fp);
		if (rc)
			goto out;

		rc = -EINVAL;
		if (!mls_range_isvalid(p, r)) {
			pr_warn("SELinux:  rangetrans:  invalid range\n");
			goto out;
		}

		rc = hashtab_insert(&p->range_tr, rt, r, rangetr_key_params);
		if (rc)
			goto out;

		rt = NULL;
		r = NULL;
	}
	hash_eval(&p->range_tr, "rangetr", NULL);
	rc = 0;
out:
	kfree(rt);
	kfree(r);
```

`mls_read_range_helper()` fills `r->level[0].cat` / `r->level[1].cat` ebitmaps. On either error after that point, `kfree(r)` frees the struct but not the bitmap nodes, and `r` is the only owner.

### Trigger

Load a policy whose range-transition table contains an MLS range that fails `mls_range_isvalid()`, or make the `hashtab_insert()` fail (duplicate key/ENOMEM). Requires the privilege to load a SELinux policy.

### Existing patch

`[PATCH] selinux: Free MLS range category bitmaps on load failure` (Haoxiang Li, 2026-12-04), acked by Stephen Smalley and merged into `selinux/dev` by Paul Moore (reply `9449aac3`, 2026-12-04). It is not in this mainline commit, so the leak is still present here.

### Fix sketch

Destroy `r->level[0].cat` and `r->level[1].cat` before freeing `r` on the two failure paths (as the pending patch does).

---

## 4. `policydb_read()` `size_check()` failure bypasses `policydb_destroy()`

### Evidence

`policydb.c:3019-3028`:

```c
		/* every read_f() implementation reads at least 128 bytes
		 * for any valid entry
		 */
		rc = size_check(4 * sizeof(u32), nel, fp);
		if (rc)
			goto out;

		rc = symtab_init(&p->symtab[i], nel);
```

but the function's tail is (`policydb.c:3218-3225`):

```c
	rc = 0;
out:
	return rc;
bad:
	kfree(rtk);
	kfree(rtd);
	policydb_destroy(p);
	goto out;
```

and the only caller, `security_load_policy()` (`services.c:2328-2330` and `2390-2401`), does not destroy the policydb on this error:

```c
	rc = policydb_read(&newpolicy->policydb, fp);
	if (rc)
		goto err_sidtab;
...
err_sidtab:
	kfree(newpolicy->sidtab);
err_policy:
	kfree(newpolicy);
```

so everything parsed so far (initial SID table entries, symbol tables, ebitmaps) is leaked. `policydb_init()` zeroes the whole struct (`policydb.c:530-541`), and `policydb_destroy()` handles zeroed tables (`hashtab_destroy()` on a NULL table is a no-op), so `goto bad` would be safe here - the nearby role-transition check at `policydb.c:3074-3076` does exactly that.

### Trigger

Load a policy that is truncated at a symbol-table entry count: `4 * sizeof(u32) * nel > fp->len`. Requires policy-load privilege. Repeated attempts leak memory.

### Fix sketch

Change the `goto out` to `goto bad` (or make `security_load_policy()` use `err_policydb` for a `policydb_read()` failure). No existing patch for this specific line was found on the list.

---

## Examined without a finding

- **AVC node lifetime / refcounts.** Every allocation (`avc_alloc_node()`) is balanced by exactly one `atomic_dec` in `avc_node_delete()`, `avc_node_replace()` or `avc_node_kill()` (`avc.c:432-460`); nodes are unlinked with `hlist_del_rcu()`/`hlist_replace_rcu()` and freed only through `call_rcu()` (`avc.c:440-460`), and extended-permission data is deep-copied per node (`avc.c:350-381`), so no shared ownership/UAF was found. Reclaim and flush delete only under the per-slot lock (`avc.c:462-495`, `929-952`).
- **SID table and SID-to-string cache.** `sidtab` entries are freed only after the policy is retired and `synchronize_rcu()` (`services.c:2289-2291`); the string cache publishes entries with `rcu_assign_pointer()` and frees victims with `kfree_rcu()` (`sidtab.c:563-636`); callers of `sidtab_entry_to_string()` hold RCU across the call (`services.c:1402-1424`).
- **`sb_finish_set_opts()` igrab race.** `isec->inode` is read under `sbsec->isec_lock` and `igrab()` is done after unlocking (`hooks.c:599-615`), which looks racy, but inodes are RCU-freed (`fs/inode.c:380-392`) and `igrab()` rejects `I_FREEING`, so a use-after-free was not demonstrable - not claimed.
- **AVD `permissive_neveraudit` staleness (hypothesis rejected).** `task_avdcache_reset()` (`hooks.c:3182-3188`) does not clear the flag, but it is only reached from `task_avdcache_search()` for directory inodes (`hooks.c:3206-3212`), and `task_avdcache_update()` runs in the same `selinux_inode_permission()` invocation and rewrites the flag from the fresh decision (`hooks.c:3253-3254`). It therefore cannot be paired with the refreshed SID/seqno, so no stale-fast-path bug is claimed.
- **selinuxfs error paths.** `sel_make_dir()` increments the parent link count before `sel_attach()` can fail (`selinuxfs.c:1756-1773`), leaking one link count on `-ENOMEM`; minor bookkeeping only, not ranked. No memory leak was found in `sel_fill_super()` because `sel_kill_sb()` frees `s_fs_info` on the get_tree failure path.

## Summary

1. The syzbot `race:harmful` KCSAN report is on `isec->sid` (`objsec.h:76`): `selinux_task_to_inode()` writes it under `isec->lock` while `selinux_inode_permission()` reads it locklessly, three times per cache miss.
2. The accesses cannot tear (u32), so the harm is authorization, not memory safety: the AVD cache can store a decision computed for SID X under SID Y, persisting a wrong allow/deny for other directories and forked children.
3. The missing annotations are `READ_ONCE()`/`WRITE_ONCE()` on the SID and class (or `isec->lock` on the read side); a patch doing exactly this is on the list (Jiayi Zhang, 2026-12-05) and was acked by Stephen Smalley, but is not in this tree.
4. Two policy-load error paths still leak kernel memory: `range_read()` drops MLS category bitmaps after a failed range check/insertion (fix merged into selinux/dev, not mainline), and `policydb_read()` returns through `out` on `size_check()` failure so `policydb_destroy()` is never called.
5. A lower-confidence invalidation gap remains around `setenforce`: `avc_ss_reset(0)` flushes AVC nodes without advancing `avc_policy_seqno()`, so per-task AVD entries holding permissive-mode grants survive the switch to enforcing; the AVC node lifetime and SID table code were audited and no UAF/refcount bug was found.
