# SELinux `policydb_read()` leak — patch implementation (Patch Implementer 3)

**Date:** 2026-12-11. **Tree:** `D:\bugs-in-linux\linux`, HEAD `36727e33dc6a7655d52370afb22696a0b418d70c` (shallow, single-commit checkout). Kernel tree not modified (verified: `git status --short -- security/selinux/ss/policydb.c` is empty; pre-existing unrelated dirty files elsewhere in the tree were present on arrival and untouched).

**Deliverables created (only these two, per permissions):**

- `patches/selinux-policydb-leak-fix.patch` — 3100 bytes, 79 LF lines, sha256 `0dc69c79c88b7d6e0b321cd72c3a0d3e8a4308d4a690981f249567b408a774e5`, CR count 0.
- `findings3/fix-selinux-patch.md` — this file.

Scratch (edited copies, raw diff, assembler) only under `artifacts\tmp-selinux\`. No build/run/commit/push performed.

**Verdict: patch as specified is correct. All three `goto out` → `goto bad`; `bad:` is correct and complete at each site; no site needs a different label. Duplicate recheck clean. `Fixes:` tag is proven and included.**

---

## 1. Re-verification in current `security/selinux/ss/policydb.c`

### 1.1 The three sites (exact current lines, unchanged from prior agents)

```c
3012:	for (i = 0; i < info->sym_num; i++) {
3013:		rc = next_entry(buf, fp, sizeof(u32) * 2);
3014:		if (rc)
3015:			goto bad;
3016:		nprim = le32_to_cpu(buf[0]);
3017:		nel = le32_to_cpu(buf[1]);
3018:
3019:		/* every read_f() implementation reads at least 128 bytes
3020:		 * for any valid entry
3021:		 */
3022:		rc = size_check(4 * sizeof(u32), nel, fp);
3023:		if (rc)
3024:			goto out;                    /* BUG 1 */
3025:
3026:		rc = symtab_init(&p->symtab[i], nel);
3027:		if (rc)
3028:			goto out;                    /* BUG 2 */
3029:
3030:		if (i == SYM_ROLES) {
3031:			rc = roles_init(p);
3032:			if (rc)
3033:				goto out;            /* BUG 3 */
3034:		}
3035:
3036:		for (j = 0; j < nel; j++) {
3037:			rc = read_f[i](p, &p->symtab[i], fp);
3038:			if (rc)
3039:				goto bad;            /* correct */
3040:		}
3041:
3042:		p->symtab[i].nprim = nprim;
3043:	}
```

A grep for `goto out;` over the whole file confirms these are the **only** three in `policydb_read()` (2880–3226), apart from the `bad:` block's own `goto out;` at 3225. The exit block is:

```c
3218:	rc = 0;
3219: out:
3220:	return rc;
3221: bad:
3222:	kfree(rtk);
3223:	kfree(rtd);
3224:	policydb_destroy(p);
3225:	goto out;
3226: }
```

Caller side (`security/selinux/ss/services.c`), re-checked today:

```c
2328:	rc = policydb_read(&newpolicy->policydb, fp);
2329:	if (rc)
2330:		goto err_sidtab;        /* skips err_policydb */
...
2396: err_policydb:
2397:	policydb_destroy(&newpolicy->policydb);
2398: err_sidtab:
2399:	kfree(newpolicy->sidtab);
2400: err_policy:
2401:	kfree(newpolicy);
```

So on `goto out` the caller frees only the sidtab struct and the `newpolicy` container; the embedded `policydb` allocations (prior symtabs — htables, nodes, keys, datums, nested structures — current roles htable at site 3, plus pre-loop policycaps/permissive/neveraudit ebitmaps when present at versions ≥22/23/35) are orphaned. The minimal 65-byte trigger from `findings3/selinux-leak-ci.md` §1 (one valid commons entry, then classes `nel=0x10000000` failing `size_check` at 3022 with 0 bytes left) leaks exactly that one commons symtab — ≈66 requested bytes / attempt — and repetition is unbounded.

### 1.2 Per-site safety of `goto bad` (re-derived from source ► quotes)

Common to all three sites:

- **`rtk`/`rtd` are NULL.** `policydb.c:2883-2884`: `struct role_trans_key *rtk = NULL; struct role_trans_datum *rtd = NULL;` First allocation is after the loop, at 3083 (`rtk = kmalloc_obj(*rtk)`) / 3088 (`rtd = kmalloc_obj(*rtd)`). Hence `bad:`'s `kfree(rtk); kfree(rtd);` are `kfree(NULL)` no-ops at 3024, 3028 and 3033. No double-free.
- **`policydb_destroy()` (931–1009) is safe on this state.** It loops all `SYM_NUM` symtabs doing `hashtab_map(... destroy_f[i] ...)` + `hashtab_destroy(...)`; for a zeroed table (`size==0`, `htable==NULL`) `hashtab_map`/`hashtab_destroy` (`hashtab.c:74-96`) loop zero times and `kfree(NULL)`. `sym_val_to_name[]` are still NULL (`kvfree(NULL)` safe; populated only later in `policydb_index()`, called at 3045 after the loop), as are `class/role/user/type_val_to_struct` (`kfree`/`kvfree(NULL)` safe). `te_avtab`/cond avtab are zeroed (`cond_policydb_destroy` handles NULL/empty), `ocontexts[]`, `genfs`, `role_allow`, `role_tr`, `filename_trans`, `range_tr` are zeroed/NULL at this stage, `type_attr_map_array` is guarded by `if (p->type_attr_map_array)` (999), and the pre-loop ebitmaps are destroyed at 1005–1008. For fully-completed symtabs `destroy_f[i]` frees keys/datums/nested structures correctly.
- **By design:** `bad:` is already used for the identical zeroed-db state at the function head (2895–2897, first `next_entry` failure) and for the analogous post-loop role-transition `size_check` at 3074–3076 (`goto bad`). `bad:` is the function's general error label; `out:` is only the `rc==0` success return (3218–3220). Routing the three prologue failures to `bad:` follows the existing design; no different label is justified at any site.

Site-specific state:

| Site | State at failure | Why `bad:` is complete |
|---|---|---|
| **3024 — `size_check(4*sizeof(u32), nel, fp)` fails** | `symtab[i]` not yet initialised this iteration (still zeroed from `policydb_init()`'s `memset`, or untouched); iterations `0..i-1` complete (`nprim` set at 3042) | Zeroed current table is a no-op for `hashtab_map`/`hashtab_destroy` (size 0); completed prior tables are freed by their `destroy_f`. Nothing allocated for iteration `i` yet, so nothing can be double-freed. |
| **3028 — `symtab_init()` fails** | `symtab_init` (`symtab.c:42-46`) sets `s->nprim = 0` then calls `hashtab_init`. `hashtab_init` (`hashtab.c:33-50`): `h->nel = 0; h->size = 0; h->htable = NULL;` **before** allocating (`kzalloc_objs(..., GFP_KERNEL \| __GFP_NOWARN)` at 43–44); on failure returns `-ENOMEM` with `htable==NULL, size==0` | Failure state is exactly the zeroed-table case above, so `policydb_destroy()` is safe; `hashtab_destroy`'s `kfree(h->htable)` is `kfree(NULL)`. Note `size` is only set after a successful allocation (47), so no dangling-size dereference. |
| **3033 — `roles_init()` fails (`i==SYM_ROLES`)** | Roles htable already allocated by the successful `symtab_init` at 3026. `roles_init` (`policydb.c:388-417`) self-cleans every failure path: early `-ENOMEM` return if `kzalloc_obj(*role)` fails (394–396); otherwise **`out: kfree(key); kfree(role); return rc;` (413–416)** covering the `-EINVAL` bad-value path (398–401), `kstrdup` failure (403–406) and `symtab_insert` failure (408–410, where `__hashtab_insert` allocates the node before linking, `hashtab.c:57-66`, so a failed insert links and leaks nothing). On failure nothing is inserted into the roles table. (Minor: `role->value = ++p->p_roles.nprim` at 399 stays incremented on later failures, but nothing in `policydb_destroy()` indexes by `nprim` and no index array exists yet, so this is inert on the destroy path.) | The current (empty but allocated) roles htable is freed by `hashtab_destroy` in `policydb_destroy()`; the datum/key are already freed by `roles_init` itself, so there is no double-free. Prior symtabs freed as at site 3024. |

Conclusion: the prescribed fix — change **only** the three `goto out;` to `goto bad;` — is correct and complete at all three sites. No other change was made.

## 2. Duplicate recheck (2026-12-11, real browser via lore)

Method: `https://lore.kernel.org/all/?q="policydb_read"+"size_check"` in a real Chrome tab (plain `webfetch`/direct-message fetches intermittently return the Anubis bot page, as prior agents found). Result re-confirmed today:

- **16 results.** Newest is still **[PATCH v7] selinux: validate primary symbol count when loading policy** (Kyuwon Cho, 2026-12-07 20:48 UTC, `179667071635.365795.6134294516477600043@skku.edu`), followed by v6–v2 of the same series. **No newer fix has appeared since the 2026-12-11 agent check** — the top hit/date and result count are identical. Nothing to drop for.
- v7 re-read in full today: its `policydb_read` hunk (`@@ -3016,6 +3022,22 @@`) inserts the class-`nprim` `U16_MAX` cap and `size_check(sizeof(u32), nprim, fp)` with `goto bad` **before** the `/* every read_f() ... */` comment, and converts index allocations to `kvzalloc`/`__GFP_NOWARN`. It does **not** touch the following `size_check(4 * sizeof(u32), nel, fp)` / `symtab_init` / `roles_init` `goto out` lines (context only). The local tree confirms all three lines are still present verbatim at 3024/3028/3033.
- **Duplicate verdict: clean. Duplicate risk LOW; textual-collision risk with the active v7 series MEDIUM** (adjacent hunk in the same loop; worth a cc to Kyuwon Cho / offering to fold into a v8 on submission — submission itself is out of scope here).

## 3. `Fixes:` evidence (proven ► included)

The prior agent traced the introducing patch via lore; I verified it end-to-end today:

1. **Lore origin patch:** `[PATCH v3 04/14] selinux: check length fields in policies` (Christian Göttsche, 2025-05-11 17:30 UTC), `https://lore.kernel.org/all/20250511173055.406906-4-cgoettsche@seltendoof.de/`. Its `policydb.c` hunk literally inserts `rc = size_check(4 * sizeof(u32), nel, fp); if (rc) goto out;` above the pre-existing `symtab_init … goto out;`, while the same patch's role-transition `size_check` correctly uses `goto bad`. So the site-3024 instance was **born buggy** in this patch; the other two `goto out`s are visible as pre-existing context.
2. **Merged commit:** kernel.org cgit (`torvalds/linux.git`, search `qt=grep&q=check+length+fields+in+policies`, opened directly): **`9f515660c8297246c4e3565c814ccd16368d74e9`** — "selinux: check length fields in policies", author Christian Göttsche `<cgzones@googlemail.com>` (2025-05-11), committer Paul Moore (2026-05-06). Its diff contains the identical insertion (`+ goto out;` on the new `size_check`), confirming the lore v3 became this merged commit unaltered in the relevant lines.

Therefore the patch carries:

```
Fixes: 9f515660c829 ("selinux: check length fields in policies")
```

Scope note (stated in the report, and implicit in the patch which fixes all three exits): the tag names the commit that introduced the site-3024 `size_check` failure; the `symtab_init`/`roles_init` escapes in the same loop are fixed for the identical reason in the same three-line change. No `Reported-by:` (proactive/Hunter-found; none fabricated) — **Signed-off-by only**, per instructions.

The one checkpatch warning about this tag (see §5) is a shallow-checkout artifact: this tree has a single squashed commit and no `9f515660c829` object, so checkpatch cannot resolve it locally. The hash was verified against torvalds/linux.git on kernel.org (above), so the tag is solid.

## 4. Patch assembly

- Method: copied `policydb.c` to scratch `a\` and `b\` trees under `artifacts\tmp-selinux\`, edited **only lines 3024, 3028, 3033** in the `b\` copy (`goto out;` → `goto bad;`, indentation preserved: 3 tabs, 3 tabs, 4 tabs), generated the diff with `git diff --no-index` and fixed the `a/a/`/`b/b/` path prefixes to standard `a/`/`b/`. No other lines changed (diffstat below proves it). Note: the Windows checkout files are CRLF in the working tree; scratch copies were LF-normalised before diffing so the emitted patch is pure LF (CR count 0) — `git apply --check` against the actual tree still exits 0 (see §5).
- Headers follow this project's existing patch convention (`patches/f2fs-evict-fix.patch`, `patches/intel-ish-bar-fix.patch`): mbox `From 0000… Mon Sep 17 00:00:00 2001`, `From: Vaibhav Agarwal <contectforbusiness@proton.me>`, `Date: Fri, 11 Dec 2026 12:00:00 +0000`, `Subject: [PATCH] selinux: fix memory leak on policydb_read() size_check failure`.
- **Subject length, transparently:** prescribed subject text = 62 chars; with `[PATCH] ` = 70; raw header line including `Subject: ` = 79. The `[PATCH]` prefix matches format-patch/lore convention for this subsystem (cf. v7 and Göttsche titles) and the prescribed text is kept verbatim. Neither checkpatch `--strict` nor send-email flagged the length. The other lines >75 in the file are the inherent `diff --git …` (76) and `@@ … @@` (85) lines every format-patch for this path length produces.
- **Body structure (as instructed):** problem (early `goto out` bypasses `policydb_destroy()`; caller frees only sidtab+container; repeated malformed loads leak symtabs/ebitmaps unboundedly, ≈66 B/attempt for the 1-entry trigger) → fix (route all three to `bad`) → per-site safety summary (site 3024 uninitialised table; site 3028 `htable==NULL,size==0` on `-ENOMEM`; site 3033 `roles_init` self-cleans and inserts nothing) + common `rtk==rtd==NULL` / `bad:`-at-function-head argument → precedent clause (same class of load-error-path leak as the Dec 2026 `range_read()` MLS range category bitmap fix, except cleanup here is already centralised in `policydb_destroy()`) → `Fixes:` (above) → `Signed-off-by:` only.
  - Precedent caveat, honestly stated: the Dec 2026 `range_read` bitmap patch (Haoxiang Li, lore `20261204050408.1459808-1-haoxiang_li2024@163.com`, acked/merged into `selinux/dev` per the prior agent's verified check) is **not in this tree** — current `range_read()` at `policydb.c:2209-2297` still has the old `out: kfree(rt); kfree(r); return rc;` without bitmap cleanup, and my direct re-fetch of that lore message today hit the Anubis bot page. The commit-message clause therefore says the class was "accepted" for `range_read()` (carrying over the prior agent's verified evidence) rather than claiming it is present here.
- **Diff (exact):**

```diff
@@ -3021,16 +3021,16 @@ int policydb_read(struct policydb *p, struct policy_file *fp)
 		 */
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
 
 		for (j = 0; j < nel; j++) {
```

## 5. Validation (all run 2026-12-11, no build/run of the kernel)

| Check | Command | Result |
|---|---|---|
| Apply check | `git -C linux apply --check patches/selinux-policydb-leak-fix.patch` | **exit 0** |
| Diffstat | `git apply --stat` / `--numstat` | `security/selinux/ss/policydb.c \| 6 +++---` — `1 file changed, 3 insertions(+), 3 deletions(-)`; numstat `3 3 security/selinux/ss/policydb.c` (matches the patch body's diffstat exactly) |
| checkpatch | `D:\MSYS2\usr\bin\perl.exe scripts/checkpatch.pl --strict <patch>` from `linux\` | **total: 0 errors, 1 warnings, 0 checks, 19 lines checked.** Sole warning: `WARNING: Unknown commit id '9f515660c829', maybe rebased or not pulled?` — shallow-tree artifact (single squashed commit locally; hash verified upstream on kernel.org, §3). Two perl `uninitialized value $maintained_status{...}` notices from checkpatch's MAINTAINERS parsing under MSYS2 perl are environmental noise, not patch findings. Exit code 1 is solely due to that one warning. |
| send-email dry run | `git send-email --dry-run <patch>` from `linux\` | **exit 0**, `Dry-OK … Result: OK` (correct From/Subject/Date parsed) |
| LF / whitespace scan | byte scan of patch (python) | CR count **0**; no trailing whitespace on any line except the three inherent single-space unified-diff context-blank lines (lines 66, 71, 78 — space is the context marker, standard `git diff` output); file ends with single LF; no tabs in commit-message body (tabs only inside diff `+`/`-`/context lines, as required) |
| Tree untouched | `git status --short -- security/selinux/ss/policydb.c` | empty (unmodified) |

## 6. Summary

Three-line cleanup-only fix (`goto out` → `goto bad` at `policydb.c:3024,3028,3033`), re-verified safe at each site (`rtk`/`rtd` NULL; `hashtab_init` failure leaves NULL/0; `roles_init` self-cleans), duplicate-clean against the still-open v7 "validate primary symbol count" series as of today, with a proven `Fixes: 9f515660c829` for the Göttsche check-length-fields commit that introduced the `size_check` escape. `patches/selinux-policydb-leak-fix.patch` passes `apply --check` (0), `checkpatch --strict` (0 errors; 1 explained shallow-tree warning), `git send-email --dry-run` (0), LF/ws scan, and exact diffstat `1 file, 3 insertions, 3 deletions`. Runtime/kmemleak proof remains the CI recipe in `findings3/selinux-leak-ci.md` (build/run were out of scope for this assignment). Suggested submission note (not performed): cc Kyuwon Cho (v7 author) given the adjacent hunk, and offer to fold into a v8 if maintainers prefer.
