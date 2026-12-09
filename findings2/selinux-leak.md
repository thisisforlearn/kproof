# SELinux `policydb_read()` `goto out` leak — re-verification (candidate #4)

**Date:** 2026-12-10. **Tree:** `D:\bugs-in-linux\linux`, HEAD `36727e33dc6a7655d52370afb22696a0b418d70c` (read-only; no build/run performed per assignment constraints).
**Prior:** `findings/fresh-selinux.md` ranks this #1 (line 10) but the file on disk is truncated at lines 126–127 (literal `...[truncated 12059 chars]`), so its #4 section is absent; prior detail used here is from `findings/selinux-hunt.md:219-270` (§4), whose line numbers still match this tree.

**Verdict: REAL, code-certain. Three `goto out` in the symtab loop bypass `policydb_destroy()`; the sketched fix (`goto bad` ×3) is correct and double-free-safe on all three paths. No duplicate patch found; one adjacent active series (v7, 2026-12-07) collides textually but does not fix it. Mergeability 4/5.**

---

## 1. Line-by-line re-verification

### 1.1 The failure paths (`policydb.c:3012-3043`, `3218-3226`)

```c
	for (i = 0; i < info->sym_num; i++) {
		rc = next_entry(buf, fp, sizeof(u32) * 2);
		if (rc)
			goto bad;
		nprim = le32_to_cpu(buf[0]);
		nel = le32_to_cpu(buf[1]);

		/* every read_f() implementation reads at least 128 bytes
		 * for any valid entry
		 */
		rc = size_check(4 * sizeof(u32), nel, fp);
		if (rc)
			goto out;                    /* 3022-3024  BUG */

		rc = symtab_init(&p->symtab[i], nel);
		if (rc)
			goto out;                    /* 3026-3028  BUG */

		if (i == SYM_ROLES) {
			rc = roles_init(p);
			if (rc)
				goto out;            /* 3030-3033  BUG */
		}

		for (j = 0; j < nel; j++) {
			rc = read_f[i](p, &p->symtab[i], fp);
			if (rc)
				goto bad;            /* correct */
		}
		p->symtab[i].nprim = nprim;
	}
```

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

`size_check()` (`policydb.h:361-373`) is pure arithmetic: `-EINVAL` on `check_mul_overflow(bytes,num)` or `bytes*num > fp->len` (bytes remaining). The three `goto out` are the *only* `goto out` in `policydb_read()` (2880–3226). Every other failure in the function goes to `bad`, including the analogous role-transition `size_check` at 3074–3076 (`goto bad`) and every `read_f[i]()` failure at 3038–3039 — i.e. a failure *inside* entry parsing destroys the db, but a failure in the loop prologue does not. That asymmetry is the tell.

### 1.2 Caller does not clean up (`services.c:2328-2330`, `2396-2401`)

```c
	rc = policydb_read(&newpolicy->policydb, fp);
	if (rc)
		goto err_sidtab;        /* skips err_policydb! */
	...
err_policydb:
	policydb_destroy(&newpolicy->policydb);
err_sidtab:
	kfree(newpolicy->sidtab);
err_policy:
	kfree(newpolicy);
```

On `goto out` from `policydb_read`, `security_load_policy()` frees only the `sidtab` struct (still empty — `policydb_load_isids()` is at 2338, never reached) and the `newpolicy` container. The `policydb` is embedded in `newpolicy`, so freeing the container orphans every allocation it points to. Leak confirmed.

**Fix-location warning:** do *not* instead reroute the caller to `err_policydb` for all `policydb_read()` failures. Paths that already `goto bad` have destroyed the db; a second `policydb_destroy()` is unsafe — `hashtab_destroy()` (`hashtab.c:69-86`) NULLs `htable` but leaves `size` set, so a second `hashtab_map(&p->symtab[i].table, …)` in `policydb_destroy()` dereferences `h->htable[i]` on NULL. The correct fix is inside `policydb_read()` only: `out` → `bad` at 3024, 3028, 3033.

### 1.3 What is allocated at the failure point (per iteration `i`)

Before the loop:

- `policydb_init()` (2892; def. 530–541): `memset(p,0)`, `avtab_init`, `cond_policydb_init`, `ebitmap_init` ×4 — zeroing only, no heap.
- `policydb_str`: `str_read` kmalloc at 1290, freed at 2936 (`policydb_str = NULL`). Not referenced by `p`.
- Version-gated ebitmaps: `policycaps` (≥22), `permissive_map` (≥23), `neveraudit_map` (≥35) via `ebitmap_read` (2975–2991) — heap nodes iff bits set in file. (The minimal trigger in §3 uses v15 and skips these.)

Iteration `i` (each prior iteration completed, `p->symtab[i].nprim` set at 3042):

- symtab `i` htable: `symtab_init` → `hashtab_init` (`hashtab.c:43`, `kzalloc_objs`, size = `roundup_pow_of_two(nel)`, 0 if `nel==0`).
- per entry `j < nel`, via `read_f[i]` (table at 2022–2032): datum `kzalloc_obj` (e.g. `common_read:1367`), key string (`str_read:1290` kmalloc), `hashtab_node` (`__hashtab_insert`, `hashtab.c:57`, kmem_cache), plus nested structures (commons/classes: permissions symtab htable+nodes; types/users: ebitmaps, rules; etc.).

At the exact failure points:

| Path | State of `symtab[i]` | Leaked if `goto out` |
|---|---|---|
| `size_check` fails (3024) | Still zeroed (init not yet called for `i`) | All symtabs `0..i-1` (htable, nodes, keys, datums, nested) + ebitmaps pre-loop |
| `symtab_init` fails (3028) | `hashtab_init` zeroes `nel/size/htable` before allocating (`hashtab.c:38-46`); on `-ENOMEM` `htable==NULL, size==0` | Same as above |
| `roles_init` fails (3033, `i==SYM_ROLES==2`) | htable allocated by `symtab_init`; `roles_init` (388–417) self-cleans on failure (`out: kfree(key); kfree(role)`) and only inserts (returns 0) on success — no inserted `object_r` on failure | Previous symtabs + current htable (+ ebitmaps) |

Filling at `i==0` with huge `nel` leaks nothing (newpolicy container is freed); at least one prior symtab — or a pre-loop ebitmap — must be populated. §3 exploits exactly one commons entry.

### 1.4 `goto bad` completeness / double-free trace

`bad:` (3221–3225) = `kfree(rtk); kfree(rtd); policydb_destroy(p); goto out;`

- **`rtk`/`rtd`:** initialised `NULL` (2883–2884); first allocated at 3083/3088 (after the loop), NULLed after each successful insert (3122–3123). At all three loop failures both are `NULL` → `kfree(NULL)` no-op. **No double-free.**
- **`policydb_destroy()` (931–1009) on this state:** symtabs — `hashtab_map(destroy_f[i])` + `hashtab_destroy` over all `SYM_NUM`; zeroed tables: `size==0` so map loop no-ops, destroy does `kfree(NULL)` (`hashtab.c:74-85`). Populated tables: `destroy_f` frees key/datum/nested correctly. `sym_val_to_name[]`, `class/role/user/type_val_to_struct` are all still `NULL` (populated only in `policydb_index()`, 3045, after the loop) → `kvfree/kfree(NULL)` safe. `te_avtab`/cond avtab zeroed (`cond_policydb_destroy` `conditional.c:159-164`: `kfree(NULL)` + `avtab_destroy` + `cond_list_destroy` with `cond_list_len==0`). `ocontexts[]`, `genfs`, `role_allow`, `role_tr`, `filename_trans`, `range_tr` all zeroed/NULL at this stage; `type_attr_map_array` guarded (`if (p->type_attr_map_array)`, 999). Pre-loop ebitmaps destroyed 1005–1008.
- **By-design proof:** the function head already `goto bad` at 2897 (magic `next_entry` failure) when the db is fully zeroed and `rtk==rtd==NULL`, and the post-loop `size_check` at 3074 `goto bad`s with strictly more state. `bad` is the intended error label for every stage of this function; `out` is only the success/`rc==0` exit (3218).

**Fix (3 lines, verified):**

```diff
 		rc = size_check(4 * sizeof(u32), nel, fp);
 		if (rc)
-			goto out;
+			goto bad;
 		rc = symtab_init(&p->symtab[i], nel);
 		if (rc)
-			goto out;
+			goto bad;
 		if (i == SYM_ROLES) {
 			rc = roles_init(p);
 			if (rc)
-				goto out;
+				goto bad;
 		}
```

Candidate `Fixes:` target: the patch that introduced the `size_check` instance (§4) — commit hash to be taken from patchwork on submission; the `symtab_init`/`roles_init` `goto out` predate it.

---

## 2. Cheap re-check of #2/#3 (verdicts stand, no new evidence)

- **#2 (`permissive_neveraudit` not cleared):** unchanged — `task_avdcache_reset()` (`hooks.c:3182`) still omits the flag, rewrite still at `hooks.c:3253`. Fresh report's sid+seqno-guard argument was not contradicted by anything seen here.
- **#3 (`setenforce 1` / `avc_ss_reset(0)`):** unchanged — `selinuxfs.c:171-173` still `enforcing_set(new_value); if (new_value) avc_ss_reset(0);`.

Neither touches the policy-load path; both verdicts carry over as-is.

---

## 3. Minimal guest trigger (65 bytes, deterministic path)

### 3.1 Payload construction

Version 15 (`POLICYDB_VERSION_BASE`) is the cheapest valid version: no policycaps/permissive/neveraudit ebitmap reads before the loop (2975–2991 all skipped), config `0` (no MLS), compat entry `sym_num = SYM_NUM-3 = 5`, `ocon_num = OCON_NUM-3 = 6` (`policydb.c:64-68`, `policydb.h:214-234`). One valid commons entry (allocations to leak), then the classes header with `nel = 0x10000000` so `size_check(16, nel, fp)` needs 2^32 bytes remaining vs 0 → `-EINVAL` → `goto out`.

| off | len | field | value / why |
|---|---|---|---|
| 0 | 4 | magic | `0xf97cff8c` LE (`SELINUX_MAGIC`, `include/uapi/linux/magic.h:16`) |
| 4 | 4 | string len | `8` == `strlen("SE Linux")` (2909) |
| 8 | 8 | string | `SE Linux` (no NUL; `str_read` appends, 1300) |
| 16 | 4 | version | `15` ∈ [MIN=15, MAX=35] (2946) |
| 20 | 4 | config | `0` (no MLS, no reject+allow-unknown conflict, 2968) |
| 24 | 4 | sym_num | `5` (3003) |
| 28 | 4 | ocon_num | `6` (3004) |
| 32 | 4 | commons nprim | `1` |
| 36 | 4 | commons nel | `1` → `size_check(16,1,fp)`: 16 ≤ 25 remaining ✓ |
| 40 | 4 | common key len | `1` |
| 44 | 4 | common value | `1` |
| 48 | 4 | common perm nprim | `0` |
| 52 | 4 | common perm nel | `0` → `claimed(0)==perm_claimed_mask(0)` ✓ (`common_read:1407`) |
| 56 | 1 | common key | `c` |
| 57 | 4 | classes nprim | `0` |
| 61 | 4 | classes nel | `0x10000000` → `size_check` needs 4294967296 > 0 remaining ✗ `goto out` |

Hex (65 B):
`8cff7cf9 08000000 5345204c 696e7578 0f000000 00000000 05000000 06000000 01000000 01000000 01000000 01000000 00000000 00000000 63 00000000 00000010`

Generator (host, python): `struct.pack('<II8sIIIIIIIIIcII', 0xf97cff8c, 8, b'SE Linux', 15,0,5,6, 1,1, 1,1,0,0, b'c', 0, 0x10000000)` — verified locally: commons `size_check` sees 25 B remaining (needs 16 ✓); classes `size_check` sees 0 (needs 2^32 ✗).
Busybox-only guest: `printf '\x8c\xff\x7c\xf9\x08\x00\x00\x00\x53\x45\x20\x4c\x69\x6e\x75\x78\x0f\x00\x00\x00\x00\x00\x00\x00\x05\x00\x00\x00\x06\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x63\x00\x00\x00\x00\x00\x00\x00\x00\x10' > /tmp/p.bin`

Amplification (optional): loop the write ~100×, or set commons `nprim=nel=N` with N distinct keys/values (each entry 17 B). Repetition is simpler and exercises the same path.

### 3.2 Guest plan

Config fragment: `CONFIG_SECURITY_SELINUX=y` (built-in), `CONFIG_SECURITYFS=y`, `CONFIG_SYSFS=y`, `CONFIG_DEBUG_KERNEL=y`, `CONFIG_DEBUG_KMEMLEAK=y` (selects `DEBUG_FS/STACKTRACE/KALLSYMS/CRC32/STACKDEPOT`, `mm/Kconfig.debug:201-209`; selects `SLUB_DEBUG` recommended — debugfs help note at `mm/Kconfig.debug:220-221`: "Enabling SLUB_DEBUG may increase the chances of finding leaks"), `CONFIG_DEBUG_KMEMLEAK_AUTO_SCAN=y` (default, 246–257).

Init (minimal initramfs, **no policy pre-loaded** — see gate note below):

```sh
mount -t proc proc /proc; mount -t sysfs sysfs /sys
mount -t selinuxfs selinuxfs /sys/fs/selinux        # load node lives here, not securityfs
mount -t debugfs debugfs /sys/kernel/debug
echo scan > /sys/kernel/debug/kmemleak; cat /sys/kernel/debug/kmemleak > /tmp/before
for i in $(seq 100); do cat /tmp/p.bin > /sys/fs/selinux/load; done  # each: single write, EINVAL expected
echo scan > /sys/kernel/debug/kmemleak; sleep 2
grep -A15 -E 'common_read|policydb_read' /sys/kernel/debug/kmemleak
grep hashtab_node /proc/slabinfo
```

Notes: `sel_write_load` (`selinuxfs.c:527-582`) rejects partial writes (`*ppos`, 537–538) and empty writes — one `write()` per attempt (a fresh open resets `ppos`). Failure message is `pr_warn_ratelimited` (559), so dmesg may suppress repeats — do not use dmesg as the oracle.

Gate: `sel_write_load:543-546` requires `SECURITY__LOAD_POLICY` via `avc_has_perm(current_sid(), SECINITSID_SECURITY, …)`. With **no policy loaded**, `security_compute_av` allows everything (`if (!selinux_initialized()) goto allow;`, `services.c:1140-1141`) → the crafted write reaches `policydb_read` unconditionally. This is also the standard syzkaller setup (2019 report below reached `sel_write_load` the same way). If the guest init loads a real policy first, the writer instead needs a domain with `load_policy` (typically `kernel_t`/init in permissive or a type granted in that policy) — avoid that complexity by booting policy-less.

Expected pre-fix kmemleak signature (≈4 objects per attempt, `comm` = writer process):

```
unreferenced object … (size …):
  comm "cat" …
  backtrace:
    … kmem_cache_alloc … kzalloc_obj … common_read/…  (policydb.c:1367, comdatum)
    … kmalloc … str_read (policydb.c:1290) ← common_read (policydb.c:1396)  (key "c")
    … kzalloc_objs … hashtab_init (hashtab.c:43) ← symtab_init (symtab.c:45) ← policydb_read
    … kmem_cache_zalloc(hashtab_node) (hashtab.c:57) ← symtab_insert ← common_read:1415
    … policydb_read ← security_load_policy (services.c:2328) ← sel_write_load (selinuxfs.c:557) ← vfs_write
```

Secondary signal: `hashtab_node` active-object count in `/proc/slabinfo` grows by ≥1 per attempt pre-fix, flat post-fix (global counter — use a before/after delta in a quiet minimal guest).

Post-fix expectation: write still returns `-EINVAL`, **no** new kmemleak objects with the above backtrace, slab delta 0.

### 3.3 Determinism — honest assessment

- **Trigger path: deterministic.** No race, no fault injection, no allocator pressure: `size_check` is arithmetic on remaining input length; the single commons entry is valid by construction.
- **Detection via kmemleak: probable, not guaranteed on first scan.** Kmemleak is a conservative pointer scan; the only references to the leaked objects live in the just-freed `newpolicy` slab slot. Until that slot is reused/poisoned, a scan may still treat the objects as referenced (false negative). Mitigations, in order: loop the trigger (each attempt reuses the slot and adds objects), `CONFIG_SLUB_DEBUG=y` (poisoning on free), `echo clear` baseline before triggering then `echo scan` after, short sleep + re-scan, and the independent `/proc/slabinfo` `hashtab_node` delta. Debugfs mount is required (`mm/Kconfig.debug:223-224`); `DEBUG_KMEMLEAK` selects `DEBUG_FS` but the mount itself is init's job. Pool size (default 16000 tracked objects, `mm/Kconfig.debug:226-237`) is ample for 100 attempts in a minimal guest.
- Runtime proof was **not** executed for this report (build/run prohibited by assignment); all above is code-derived with arithmetic verified locally.

---

## 4. Duplicate check (decisive; lore via real browser — plain fetch is Anubis-blocked)

Method: `lore.kernel.org/all/?q=…` in a real browser (2026-12-10). Plain `webfetch` returns the Anubis bot page for every lore URL (verified ×3); the `websearch` tool returns HTTP 402 (verified ×3). Patchwork was checked in-browser; its unauthenticated view ignores `?q=` (shows the 50 most-recent "need action" series) — inspected in full, see below.

| Query | Results | Relevant hits |
|---|---|---|
| `policydb_read size_check` | 16 | **[PATCH v7] selinux: validate primary symbol count** (Kyuwon Cho, 2026-12-07) v3–v7; `check length fields` series |
| `"size_check" selinux policydb_destroy` | **5, all the same v3–v7 series** | none fix `goto out` |
| `"goto out" policydb_read` | ~500 | top: v7/sashiko reply, strict-parsing backports, `check length fields` |
| `selinux policydb_read leak` | 79 | syzbot 2019 (below); 2013-era "Fix memory leak upon loading policy"; kmemleak `filename_trans_read` thread |
| `"policydb_read" "goto bad" leak` | 13 | only libsepol (userspace) patches — no kernel fix |
| `"symtab_init" "goto out" selinux` | ~66 | 2019 `fix memory leak in policydb_init()` (below); `check length fields` |

Key threads opened and read:

1. **v7 validate-primary-count** — https://lore.kernel.org/all/179667071635.365795.6134294516477600043@skku.edu/ (2026-12-07, "New" on patchwork). Adds `nprim` bounds + `goto bad` checks *before* the `size_check` comment and converts index allocations to `kvzalloc`; its diff context shows the `size_check`/`symtab_init` `goto out` lines **unchanged**. Not a duplicate — but same loop, same function, posted 3 days ago: expect a trivial rebase/context conflict and possible "fold into v8" response. Coordinate (cc the author).
2. **Origin of the bug** — [PATCH v3 04/14] selinux: check length fields in policies (Christian Göttsche, 2025-05-11), https://lore.kernel.org/all/20250511173055.406906-4-cgoettsche@seltendoof.de/ . The diff literally inserts:
   ```c
   +		rc = size_check(4 * sizeof(u32), nel, fp);
   +		if (rc)
   +			goto out;
   ```
   directly above the pre-existing `symtab_init … goto out;`, while the same patch's role-transition `size_check` correctly uses `goto bad`. So the `size_check` instance was born buggy (2025); the other two `goto out`s are older. Review thread (Smalley replies 2025-05-14) did not flag it.
3. **syzbot 2019** — "memory leak in policydb_read", https://lore.kernel.org/all/0000000000009b2fe9058e55abbf@google.com/ (fault-injection kmemleak; leaked object from `roles_init` called via old `policydb_init`). Fixed by Ondrej Mosnáček's "[PATCH v2 1/3] selinux: policydb - fix memory leak in policydb_init()" (2019-07-29, found via query 6). Different alloc site and path — precedent that maintainers accept exactly this class of fix, not a duplicate of the current 3 lines (current `policydb_init:530-541` no longer calls `roles_init`).
4. **Patchwork** (https://patchwork.kernel.org/project/selinux/list/, recent-50 view): no `policydb_read`/`size_check` leak patch; nearest entry is the v7 series above (2026-12-07, New). Search parameter is ignored without login, so patchwork evidence is "recent-50 inspected" rather than a filtered search — stated honestly.
5. **syzbot discussions:** no post-2019 syzbot report for this signature in the lore leak query (79 results). Residual risk: a syzbot bug filed only on the dashboard without a lore thread cannot be excluded from here; rated low.

**Duplicate verdict: no existing patch fixes these three lines. Duplicate risk LOW; textual-collision risk with the active v7 series MEDIUM.**

---

## 5. Maintainer framing / impact

- **Maintainers** (`MAINTAINERS:25487-25503`): SELinux SECURITY MODULE, `S: Supported`, Paul Moore + Stephen Smalley, `selinux@vger.kernel.org`, patchwork project `selinux`, tree `pcmoore/selinux.git` (→ `linux-next` via `selinux/dev`).
- **Precedent (decisive for "root-only ⇒ won't fix?"):** the identical severity class — leak on malformed-policy load failure in `range_read()` — was acked by Stephen Smalley and merged into `selinux/dev` by Paul Moore in Dec 2026: "[PATCH] selinux: Free MLS range category bitmaps on load failure" (Haoxiang Li, 2026-12-04), https://lore.kernel.org/all/20261204050408.1459808-1-haoxiang_li2024@163.com/ , merge reply https://lore.kernel.org/all/63fafa6e13d713cec26f287be2e96046@paul-moore.com/ . Current practice accepts small, obviously-correct load-error-path leak fixes. This patch is strictly simpler (3 label changes vs manual bitmap destruction).
- **Impact, stated plainly:** exploitation requires `SECURITY__LOAD_POLICY` (`selinuxfs.c:543-546`) — root/CAP_MAC_ADMIN in an authorised domain, or any code running policy-less pre-init. Not unprivileged. But each failed attempt permanently leaks kernel memory (htable + node + key + datum + nested per entry) with no rate limit beyond the ratelimited printk; repetition is an unbounded kernel-memory-exhaustion DoS and slab fragmentation, persisting after the (failed) load. For a security subsystem whose load path exists to install trust policy, an unbounded leak on attacker-shaped (privileged-but-possibly-compromised management daemon) input is a legitimate, if low-severity, fix. Do not oversell: suggest stable inclusion via the `Fixes:` tag on the 2025 `size_check` patch (and note the two older `goto out`s), severity low.

Suggested submission: 3-line patch, `Fixes:` the check-length-fields commit, cc Kyuwon Cho (v7 author) + selinux@vger, noting the one-line context adjacency to the v7 hunk at `policydb_read` loop entry. If Paul Moore prefers, offer it as an additional patch folded into a v8 of the validate-primary-count series.

---

## 6. Mergeability score (1–5, 5 = best)

| Dimension | Score | Basis |
|---|---|---|
| Confidence (bug real & fix correct) | **5** | Code-certain; `bad:` zero-state safety proven by function head + 3074 precedent; double-free traced impossible. Runtime not executed (assignment ban) — hence not separately charging confidence, charged under determinism. |
| Fix size | **5** | 3 lines, one file, no behaviour change on success paths. |
| Determinism (CI provability) | **3** | Trigger path deterministic; kmemleak detection subject to conservative-scan false negatives until slot reuse/poisoning (mitigations in §3.3, plus slabinfo corroboration). |
| Duplicate risk (5 = no duplicate) | **4** | No fixing patch found in lore (5-result exact query) or patchwork recent-50; −1 for active adjacent v7 series (collision, not duplication) and patchwork search caveat. |
| Impact | **2** | Privileged-only, low-severity memory-exhaustion DoS; correct framing is reliability/hardening of a security load path. |

**Overall mergeability: 4/5** — a small, safe, precedent-backed fix likely to be accepted (possibly folded into the v7 series); the two things standing between this and 5/5 are an executed guest/kmemleak run and coordination with the in-flight v7 patch.
