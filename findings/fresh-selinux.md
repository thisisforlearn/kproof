# SELinux re-verification — candidates #2, #3, #4

**Date:** 2026-12-09. **Tree:** `D:\bugs-in-linux\linux`, Linux 7.4.0-rc6 (`Makefile:1-6`), commit `36727e33d` (shallow, depth 1; no changes under `security/selinux`).
**Prior hunt:** `findings/selinux-hunt.md` — read first. Its numbering differs: old #1 = KCSAN race (acked patch, skipped here per task), old #2 = this report's **#3**, old #3 = `range_read()` leak (fix in selinux/dev, out of scope), old #4 = this report's **#4**. This report's **#2** was *rejected* in the old hunt (its "Examined without a finding" section) and is re-examined below.

## Overall ranking

| Rank | Candidate | Real? | Security impact | Fix size | CI feasibility (QEMU) | Confidence |
|---|---|---|---|---|---|---|
| **1** | #4 `policydb_read()` `goto out` leak | Yes — code-certain | Privileged-only kernel-memory exhaustion (DoS) | 3 lines (`goto bad` ×3) | **Best**: needs *no* valid policy; crafted header + kmemleak, deterministic | High (90%) |
| **2** | #3 `setenforce 1` leaves granted AVD entries | Yes, narrow conditions | Authz bypass window: denied dir access still allowed after enforcing flip | Medium (~15 lines, generation counter; naive seqno bump is wrong — see §3) | Medium: custom minimal policy + fork choreography, deterministic once booted | Medium-high (75%) |
| **3** | #2 stale `permissive_neveraudit` | **No — not exploitable as-is** | None demonstrable (sid+seqno guards + unconditional rewrite) | 1 line (hardening) | Low value: test passes pre-fix; regression test only | High that it is *not* a bug (85%) |

Ranked purely by impact: #3 > #4 > #2. Ranked by probability of a provable, fixable kproof result: **#4 > #3 > #2** (headline ranking above).

---

## #2 — `task_avdcache_reset()` does not clear `permissive_neveraudit`

**Status: NOT EXPLOITABLE (confirmed on re-verification). One-line hardening only.**

### Evidence

`objsec.h:47-64`:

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

`hooks.c:3182-3188` — the reset under suspicion:

```c
static inline void task_avdcache_reset(struct task_security_struct *tsec)
{
	memset(&tsec->avdcache.dir, 0, sizeof(tsec->avdcache.dir));
	tsec->avdcache.sid = current_sid();
	tsec->avdcache.seqno = avc_policy_seqno();
	tsec->avdcache.dir_spot = TSEC_AVDC_DIR_SIZE - 1;
}
```

`permissive_neveraudit` is indeed not cleared. But the fast paths that consume it are:

- `hooks.c:3286-3287` (`selinux_inode_permission`): `if (task_avdcache_permnoaudit(tsec, sid)) return 0;`
- `hooks.c:3357-3358` (`selinux_inode_getattr`): `if (task_avdcache_permnoaudit(tsec, current_sid())) return 0;`

### Why the stale flag cannot be observed

1. **Sid/seqno guards.** After a SID transition (exec/dyntransition) or a policy reload (seqno advance, `services.c:2261-2265` → `avc_ss_reset(seqno)`), `task_avdcache_permnoaudit()` returns false because `tsec->avdcache.sid`/`seqno` still hold the *old* values. The flag is only ever read behind those two equality checks.
2. **Reset is only reached for directories, and always followed by rewrite.** `task_avdcache_search()` (`hooks.c:3206-3212`) returns `-ENOENT` for non-`SECCLASS_DIR` *before* the reset check, and on sid/seqno mismatch calls `task_avdcache_reset()` then returns `-ENOENT`. The caller (`hooks.c:3302-3306`) then unconditionally runs `avc_has_perm_noaudit()` + `task_avdcache_update()`, and for a directory `task_avdcache_update()` always rewrites the flag from the fresh decision:

   ```c
   // hooks.c:3253-3254
   tsec->avdcache.permissive_neveraudit =
       (avd->flags == (AVD_FLAGS_PERMISSIVE|AVD_FLAGS_NEVERAUDIT));
   ```

   Between `reset()` and `update()` the same task cannot observe its own `tsec` through either fast path (no audit/re-entry in the `noaudit` variant; `tsec` is per-`task_struct`, copied at fork by `*new_tsec = *old_tsec` at `hooks.c:4425`, so sibling threads have their own copies).
3. **Non-directory paths never reset, but stay guarded.** `selinux_inode_getattr` on a file after a transition/policy change: guard (1) fails on sid/seqno, falls through to `path_has_perm()`. Correct, just slow.
4. **The flag is a pure function of (sid, seqno).** In `security_compute_av()`, both bits come only from the *source* context's type (`services.c:1153-1163`: permissive_map/neveraudit_map lookup on `scontext`, early `goto allow` before the target is even examined). So within one sid+seqno epoch every directory decision carries identical flags, and the cached flag cannot disagree with a fresh computation in that epoch.

### Fix sketch (hardening, not a bugfix)

```diff
 static inline void task_avdcache_reset(struct task_security_struct *tsec)
 {
 	memset(&tsec->avdcache.dir, 0, sizeof(tsec->avdcache.dir));
 	tsec->avdcache.sid = current_sid();
 	tsec->avdcache.seqno = avc_policy_seqno();
 	tsec->avdcache.dir_spot = TSEC_AVDC_DIR_SIZE - 1;
+	tsec->avdcache.permissive_neveraudit = false;
 }
```

Worth including in a series, but expect "not a bug" pushback if sent alone. **Confidence it is exploitable: ~15%.**

### Patch-existence verdict

None found. marc.info body search for `permissive_neveraudit` / `avdcache` on `linux-security-module`: no hits (but see caveat below — the marc index tops out at 2015). lore.kernel.org search is Anubis-blocked; the websearch tool returned HTTP 402 on all queries. **Verdict: no upstream patch known; evidence is weak-negative.** Confidence 60%.

### CI plan

Not useful as a bug proof (expected pre-fix result = deny, same as post-fix). Only value: a regression/invariant test — permissive+neveraudit type accesses a dir, dyntransitions to a restricted type, `stat`/open must be denied. ~1 day of policy work for no discriminating power. **Skip as primary candidate.**

---

## #3 — `setenforce 1` flushes AVC but does not invalidate per-task AVD cache grants

**Status: REAL, narrow conditions. Best security impact of the three.**

### Evidence

`selinuxfs.c:171-173`:

```c
		enforcing_set(new_value);
		if (new_value)
			avc_ss_reset(0);
```

`avc.c:958-977` (`avc_ss_reset`) flushes the AVC, runs reset callbacks, then:

```c
	avc_latest_notif_update(seqno, 0);
```

`avc.c:583-586`: with `seqno == 0` and `latest_notif >= 1` (set at first policy load, `services.c:2261-2265`), the update is a no-op. `avc_policy_seqno()` (`avc.c:1212-1216`) is unchanged, so `task_avdcache_search()` (`hooks.c:3209-3212`) does **not** reset per-task entries after a permissive→enforcing flip.

How a poisoned entry is created (the subtlety the old hunt flag
...[truncated 12059 chars]