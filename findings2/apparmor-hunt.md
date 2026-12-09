# AppArmor broad hunt — security/apparmor (2026-12-10)

Scope read end-to-end where relevant: `security/apparmor/policy_unpack.c`
(whole file, priority parser), `policy.c`, `policy_compat.c`, `match.c`,
`label.c` (proxy/labelset lifetime), `policy_ns.c`, `domain.c`/`file.c`
mediation lookup paths, `apparmorfs.c` load/remove/rawdata paths,
`include/policy{,_unpack}.h`, `include/match.h`, `include/cred.h`,
`Kconfig`, `MAINTAINERS`. Kernel tree read-only; no build/run performed.

Maintainer (`MAINTAINERS:2111-2123`): John Johansen (jj/linux-apparmor,
"Supported"), Georgia Garcia. Mergeability below is 1–5 (5 = trivial,
mirrors existing pattern, likely accepted as-is).

Common guest setup for all triggers: kernel with
`CONFIG_SECURITY_APPARMOR=y`, `SECURITY_APPARMOR_INTROSPECT_POLICY=y`
(default y), `SECURITY_APPARMOR_EXPORT_BINARY=y` (default y),
`SECURITY_APPARMOR_COMPRESSED_POLICY=y` (default y),
`SECURITY_APPARMOR_PARANOID_LOAD=y` (default y), `KASAN=y`.
Boot `security=apparmor apparmor=1`, mount securityfs, act as root
(CAP_MAC_ADMIN in init userns), write binary policy to
`/sys/kernel/security/apparmor/profiles/.load` / `.replace`, remove via
`profiles/.remove`.

| # | Title | Class | Severity | Mergeability |
|---|-------|-------|----------|--------------|
| 1 | `rename`/`attach` strings never duplicated → UAF + invalid kfree | UAF / invalid-free | High (default config) | 4/5 |
| 2 | xmatch DFA accept indexes never verified → OOB perms read on exec | OOB read | High | 5/5 |
| 3 | `__create_missing_ancestors` creates orphan parents → load always fails + leak per attempt | Leak / functional | Medium | 2/5 |
| 4 | Renamed-profile replacement dropped in label rewrite | Confinement bypass (functional) | Medium | 2/5 |
| 5 | `unpack_xattrs` sets count before alloc → NULL deref in free path on ENOMEM | NULL deref (OOM only) | Low | 5/5 |

---

## 1. `profile->rename` and `profile->attach.xmatch_str` point into the load buffer and are never duplicated

**Locations**

- `security/apparmor/policy_unpack.c:1169` — `(void) aa_unpack_str(e, &profile->rename, "rename");`
- `security/apparmor/policy_unpack.c:1172` — `(void) aa_unpack_str(e, &profile->attach.xmatch_str, "attach");`
- `security/apparmor/include/policy_unpack.h:390-412` — `aa_unpack_str` returns a pointer into the serialized stream (`*string = src_str`), unlike `aa_unpack_strdup` at `:414-432` which copies.
- `security/apparmor/policy.c:339` — `aa_free_profile()` does `kfree_sensitive(profile->rename)`.
- `security/apparmor/policy.c:275-286` — `free_attachment()` frees `xattrs`/`xmatch` but **not** `xmatch_str` (consistent with a borrowed pointer, inconsistent with `rename` being freed).
- `security/apparmor/policy_unpack.c:1803-1819` — at the end of `aa_unpack()`, if exporting, the decompressed buffer backing every unpacked string is freed and replaced: user-compressed load → `kvfree(udata->data); udata->data = compressed_data;`; otherwise `compress_loaddata(udata)` (`:1707-1729`) frees the original after `compress_zstd` (`:1670-1684`) installs a new compressed allocation.
- `security/apparmor/policy.c:1269-1270` — a profile only holds a rawdata reference (keeping `udata->data` alive) when `aa_g_export_binary` is set. With `export_binary=0`, `aa_replace_profiles()` drops the loaddata refcounts at `:1422` / caller and the buffer is freed while `rename`/`xmatch_str` still point into it.
- Readers of the dangling pointers: `policy.c:1277-1283` rename lookup during the *same* load (already after the free in the compressed paths), `apparmorfs.c:1359-1365` `seq_profile_attach_show()` for `xmatch_str`, and `aa_free_profile()`'s `kfree_sensitive(profile->rename)` on remove/replace.

Contrast with neighbours done correctly: profile `name` is copied by
`aa_policy_init()` (`lib.c:478-500`), `disconnected` uses
`aa_unpack_strdup` (`policy_unpack.c:1199`), xattrs/secmark/trans strings
all use `aa_unpack_strdup`. Only `rename` and `xmatch_str` are borrowed —
and `rename` is additionally `kfree`d as if owned. Even in the best case
(export on, compression level 0, uncompressed load) `rename` is an
interior pointer into a `kvzalloc` allocation, so `kfree_sensitive` on
profile free is an invalid free. The dedup path is also affected:
`policy.c:1255-1259` swaps `udata` for an identical existing loaddata,
but the strings still point into the *new* buffer, which policy_update
then frees.

**Guest trigger**

1. Default config, or boot with `apparmor.export_binary=0`.
2. Load a valid serialized profile (parser-generated renamed profile, or
   crafted per the documented format) containing AA_STRING
   `rename="oldprof"` and AA_STRING `attach="/bin/foo"`.
   - Compressed variant (default config): zstd-compress the blob and
     write it to `profiles/.load`. `aa_unpack()` frees the decompressed
     buffer at `policy_unpack.c:1805-1810`, then
     `aa_replace_profiles()` dereferences the freed `rename` at
     `policy.c:1278`.
   - Uncompressed variant: load succeeds (lookup runs while buffer is
     alive), then read
     `/sys/kernel/security/apparmor/profiles/<...>/attach` (UAF read in
     `seq_profile_attach_show`) and/or remove the profile, hitting the
     invalid `kfree_sensitive(profile->rename)` in `aa_free_profile`.

**Expected signature**

```
BUG: KASAN: slab-use-after-free in __lookup_replace / strcmp
    (rename load, compressed path)
BUG: KASAN: use-after-free in seq_profile_attach_show (attach read)
BUG: invalid-kfree / BUG: corruptedSLAB / GPF in kfree_sensitive
    <- aa_free_profile <- aa_label_kref/label_free_rcu (remove path)
```
For vmalloc-sized policy buffers the freed pages are unmapped, giving a
page fault in `strcmp`/`seq_printf` instead of a KASAN report.

**Fix sketch**

Use the duplicating helper for both optional fields and make ownership
consistent:

```c
(void) aa_unpack_strdup(e, &profile->rename, "rename");
(void) aa_unpack_strdup(e, &profile->attach.xmatch_str, "attach");
```

Change `rename` (`policy.h:262`) and `xmatch_str` (`policy.h:214`) from
`const char *` to `char *`, and add `kfree_sensitive(attach->xmatch_str)`
in `free_attachment()` (`policy.c:275`). `aa_unpack_strdup` already
returns 0/NULL for absent fields, preserving optional semantics (same
pattern as `disconnected`); optionally propagate a distinguishable
ENOMEM if a present field fails to copy.

**Duplicate check:** identical lines in torvalds/linux master fetched
2026-12-10 (`policy_unpack.c:1169,1172`, `policy.c:339`). Lore/syzbot
search was bot-blocked (Anubis) / tool 402; no upstream fix exists in
master. **Mergeability 4/5** — small, mirrors `disconnected`; −1 for the
type change touching `policy.h`.

---

## 2. xmatch DFA accept indexes are not verified — OOB read of `perms[]` on exec attachment

**Locations**

- `policy_unpack.c:1492-1509` `verify_dfa_accept_index()` checks that
  every ACCEPT (and owner+1 ACCEPT2 index) is `< table_size`.
- `policy_unpack.c:1574-1613` `verify_profile()` applies it to the file
  DFA (`:1581`) and the policy DFA (`:1589`) — but **not** to
  `profile->attach.xmatch`. It only calls `verify_perms(xmatch)` (`:1606`),
  which validates the *contents* of perms entries, never the DFA indexes
  into them.
- When xmatch perms are absent, this is masked: `policy_unpack.c:1189-1195`
  calls `aa_compat_map_xmatch()`, which builds a perms table of
  `state_count` entries and remaps accept indexes to state numbers
  (`policy_compat.c:302-311`). When an explicit perms table is present in
  the xmatch pdb (accepted by `unpack_pdb`, `policy_unpack.c:987-1006`),
  no remapping and no index check occurs.
- `match.c:150` notes `verify_dfa()` "does not valid[ate] accept table
  values" — the accept-index check is precisely the missing xmatch step,
  and `PARANOID_LOAD=y` (default) does not help.
- OOB sink: `include/policy.h:156-165` `aa_lookup_perms()` does
  `return &(policy->perms[ACCEPT_TABLE(policy->dfa)[state]])` with no
  bound check. Called unconditionally from `domain.c:431-436`
  `find_attach()` on every unconfined exec that scans profiles with an
  xmatch DFA, and from `domain.c:349` in `aa_xattrs_match()`.

**Guest trigger**

1. Craft/load (as root) one profile whose xmatch pdb contains:
   - a 1-entry perms table (version 1, entry 0 with `allow=MAY_EXEC`), so
     the compat remap at `policy_unpack.c:1189` is skipped;
   - an `aadfa` blob whose tables are otherwise valid (clone the table
     set from a parser-generated `/bin/foo` profile or from
     `nulldfa.in`, keeping BASE/DEF/NXT/CHK within
     `base_idx+255 < trans_count` so paranoid `verify_dfa` passes), but
     with an ACCEPT DATA32 entry patched to e.g. `0x00010000`;
   - the required `xmatch_len` u32 after the pdb (`policy_unpack.c:1182-1188`).
2. Load succeeds silently (this is the bug).
3. As an unconfined user, `execve("/bin/foo", …)` (any exec in the ns
   suffices — `find_attach` looks up perms before testing the match).

**Expected signature**

```
BUG: KASAN: slab-out-of-bounds in aa_lookup_perms
    <- find_attach (domain.c:434) <- aa_bprm_creds_for_exec / transition on execve
Read of size 4 at addr ... by task <exec'ing task>
```
With a large index (e.g. `0x10000000`) this becomes a page fault in
`find_attach` instead. The profile is root-loaded policy, but a
memory-safety parser invariant is violated and the crash is triggered by
an unprivileged task's exec, not by the loader.

**Fix sketch** — mirror the file/policy checks in `verify_profile()`
(after compat mapping, where `verify_profile` already runs):

```c
if (profile->attach.xmatch->dfa &&
    !verify_dfa_accept_index(profile->attach.xmatch->dfa,
                             profile->attach.xmatch->size)) {
    audit_iface(profile, NULL, NULL,
                "Unpack: xmatch Invalid named transition", NULL, -EPROTO);
    return -EPROTO;
}
```

Optionally widen `verify_dfa_accept_index``'s `int table_size` to `u32`
while there. Valid packed-perms policies are unaffected (compat remap
already produces in-range indexes).

**Duplicate check:** torvalds/linux master `policy_unpack.c:1581,1589`
— same two checks, xmatch still missing (fetched 2026-12-10).
**Mergeability 5/5** — one hunk, exactly the existing pattern; no valid
policy can depend on out-of-range indexes since the lookup already
dereferences them.

---

## 3. `__create_missing_ancestors()` creates orphan placeholder profiles — child-before-parent loads always fail and leak one profile per attempt

**Locations**

- `policy.c:557-593` `__create_missing_ancestors()`: allocates each
  missing ancestor with `aa_alloc_null()` but never adds it to any list —
  no `__add_profile()`, no `list_add_rcu`, no `aa_label_insert()`, no fs
  mkdir. It only returns `&profile->base`. The next iteration searches
  the orphan's (empty) children list, so deeper ancestors are orphans too,
  linked only by upward `parent` pointers.
- `policy.c:1297-1317`: caller intends the opposite — comment says
  filling in the missing parent "allows for individual profile loading
  where the child is loaded before the parent… The null profile will be
  replaced once the parent is loaded."
- `policy.c:1336-1352` mkdir loop passes `prof_child_dir(orphan)` (NULL)
  to `__aafs_profile_mkdir()`; `apparmorfs.c:2003-2016` with parent NULL
  does `prof_dir(orphan)` → NULL → `-ENOENT` → `fail_lock`. The load is
  rejected, so the placeholder mechanism can never succeed.
- Leak: the orphan's allocation refcount (1, from `aa_alloc_profile`) is
  never owned — the child gets an extra ref via
  `aa_get_profile(p)` at `policy.c:1323`, and on the fail path the child
  is freed via `aa_put_unpublished_profile` (`:1466`), dropping the
  parent ref back to 1. Nobody can ever free it: it is on no list, in no
  label tree, and `aa_free_profile()` (which puts the parent ref) never
  runs for it. Each failed attempt leaks the profile + ruleset + proxy +
  counted hname + an ns ref (nested orphans chain-leak the same way).

**Guest trigger**

As root, write a single valid profile with hname `parent//child` (no
`parent` loaded, child not in an atomic set with its parent) to
`profiles/.load`. Repeat N times.

**Expected signature**

```
write(.load) = -ENOENT   ("failed to create" audit, policy.c:1348-1351)
kmemleak: unreclaimed aa_profile/aa_ruleset/aa_proxy per attempt
```
No crash — a permanent leak driven by repeated *failed* loads, plus the
intended child-before-parent load path being entirely dead.

**Fix sketch**

In `__create_missing_ancestors()`, actually link each created profile:
track the parent policy list head, set `profile->ns` before adding
(top-level case already does `aa_get_ns(ns)` at `:584`), then
`__add_profile(&parent_policy->profiles, profile)` (ns lock already
held; `__add_profile` also does the label-tree insert). Create fs
entries for the ancestor chain top-down (in the caller before the child
mkdir loop, or recursively in `__aafs_profile_mkdir` when given a parent
profile whose `prof_dir` exists), so `prof_child_dir()` is non-NULL.
Created placeholders then remain in the tree as null profiles until the
real parent replaces them via the existing `__replace_profile()` path —
which is what the caller comment describes. The fail_lock cleanup must
not rmdir placeholders that were intentionally inserted.

**Duplicate check:** torvalds/linux master `policy.c:557ff` — identical,
still no add. **Mergeability 2/5** — correct direction is clear, but
list/label/fs wiring plus failure-cleanup semantics need maintainer
design review.

---

## 4. Profile rename is looked up but never applied in the label rewrite — old profile keeps its rules / conflicting attachments

**Locations**

- `policy_unpack.c:1169` unpacks the optional `rename` name;
  `policy.c:1277-1283` resolves it into `ent->rename` (with
  replacement-allowed checks), and `:1288` even skips parent setup when
  `ent->old || ent->rename` — then the replacement loop at
  `policy.c:1391-1410` only handles `ent->old` (`share_name` +
  `__replace_profile`) and otherwise unconditionally `__add_profile()`s
  the new profile. `ent->rename` is never replaced; it is only put in
  `aa_load_ent_free()` (`policy.c:1618`).
- Pre-label-rewrite upstream code did apply it
  (`__replace_profile(ent->rename, ent->new, …)` in both the
  old-only and rename-only cases); the current tree/master dropped those
  branches with no TODO.

**Guest trigger**

1. Root loads profile `oldbin` attaching `/bin/foo` (enforce).
2. Root loads renamed profile `newbin` with `rename="oldbin"` and
   tighter rules via `.replace`.
3. Expected: `oldbin` replaced by `newbin`; tasks confined by `oldbin`
   migrate via label replacement. Actual: both profiles remain listed
   with the same attachment. `execve("/bin/foo")` hits
   `domain.c:469-475` equal-length/equal-xattr conflict in
   `find_attach()` → `conflicting profile attachments` (`:495-500`) →
   no candidate → task stays unconfined. Tasks already under `oldbin`
   keep the old label/rules indefinitely.

**Expected signature** (no crash)

```
audit: apparmor="DENIED" … info="conflicting profile attachments"
cat …/profiles  → both oldbin and newbin present after a rename load
exec'd task label: unconfined (newbin never applied)
```

**Fix sketch**

Restore rename application adapted to the label model:
rename-only case is a drop-in `__replace_profile(ent->rename, ent->new)`
(new label not yet in tree/list — the function handles both). The
both-`old`-and-`rename` case needs care: after replacing `old`, `new` is
already in the label tree and on a list, so a second
`__replace_profile(rename, new)` would re-insert an in-tree label
(`__label_insert` asserts `!FLAG_IN_TREE`). For the second target,
detach it with a label-remove that redirects its proxy to `new` plus
`__list_remove_profile()` (needs a small exported helper or a new
`aa_label_redirect`-style entry in `label.c`), rather than replacing
again. Audit op should remain `OP_PROF_REPL`.

**Duplicate check:** torvalds/linux master `policy.c:1277-1288,1360` —
same lookup, same missing apply branch (fetched 2026-12-10).
**Mergeability 2/5** — semantic restoration in a delicate area; plausible
the maintainer accepts the rename-only case, discussion expected on
both-present and on whether rename is deprecated.

---

## 5. `unpack_xattrs()` publishes `xattr_count` before allocation — NULL-array dereference on the ENOMEM path

**Locations**

- `policy_unpack.c:601-607`: `profile->attach.xattr_count = size;`
  then `profile->attach.xattrs = kcalloc(...)`, `goto fail` if NULL — with
  the count already set.
- `policy_unpack.c:1290-1293` → `goto fail` → `aa_free_profile()` →
  `policy.c:282-283` `free_attachment()`:
  `for (i = 0; i < attach->xattr_count; i++) kfree_sensitive(attach->xattrs[i]);`
  dereferences a NULL `xattrs` array. (Compare `unpack_secmark`,
  `policy_unpack.c:632-636`, which sets the count only after a successful
  allocation, and the `aa_unpack_array` fail path, where the count is
  still 0 and safe.)

**Guest trigger**

CONFIG_FAULT_INJECTION + failslab armed to fail the `kcalloc` in
`unpack_xattrs` (or severe memory pressure), then root loads a valid
profile containing an `xattrs` struct with array size ≥ 1.

**Expected signature**

```
write(.load) should be -ENOMEM, instead:
BUG: kernel NULL pointer dereference in free_attachment
    <- aa_free_profile <- unpack_profile (fail path)
```

**Fix sketch** — one line: move `profile->attach.xattr_count = size;`
to after the successful `kcalloc` (and/or guard
`if (!attach->xattrs) return;` in `free_attachment`).

**Duplicate check:** torvalds/linux master `policy_unpack.c:601`,
`policy.c:283` — identical. **Mergeability 5/5** (trivial), but impact
is OOM/fault-injection only.

---

## Rejected hypotheses (checked, not exploitable as written)

- **`unpack_dfa()` padding arithmetic** (`policy_unpack.c:455-460`):
  unsigned wrap makes `pad == (size & 7)` always, so `pad ≤ size` and
  `blob+pad` stays in-bounds; a short blob yields length 0, rejected by
  `aa_dfa_unpack`. Correctness relies on the userspace invariant that DFA
  length is 8-aligned; deviation gives a load rejection, not OOB.
- **`verify_perms()` trans-table truncation** (`policy_unpack.c:1557-1562`)
  shrinks `trans` to `xmax+1` after checking `perm->label < trans.size`
  against the pre-truncation size — but `label`/`tag` perms fields have no
  mediation-time dereference in this tree (only accumulation copies in
  `perms.h:121-151`), and every `xindex ≤ xmax` is preserved. Not
  exploitable today.
- **`PARANOID_LOAD=n` skips `verify_dfa`** (`match.c:429-433`), after
  which `aa_dfa_next` in `unpack_pdb` (`policy_unpack.c:1043-1046`) could
  walk unchecked tables. Default is y, the param is read-only
  (`lsm.c:2006-2007`), and the Kconfig help (`Kconfig:108-117`) restricts
  `n` to integrity-checked embedded policy. Configuration-dependent
  trust, not a default-build bug.
- **`unpack_secmark()` uninitialised `size`** on the `aa_unpack_array`
  fail path: the fail block (`policy_unpack.c:655-661`) is guarded by
  `rules->secmark` being non-NULL, which a fresh kzalloc'd profile only
  reaches after `size` is assigned. Fragile style, unreachable as written.
- **`aa_rawdata_eq()` memcmp length** (`policy_unpack.c:102-111`):
  both `size` and `compressed_size` equality are checked before the
  comparison length is taken from the right-hand side.
- **`verify_tags()` index arithmetic** (`policy_unpack.c:731-751`):
  `(u64)i + cnt` avoids 32-bit wrap and the pre-check bounds the inner
  `++i` walk.
- **Label/proxy lifetime paths** (`aa_label_replace/insert`,
  `__proxy_share`, `__label_update`, `find_attach` RCU + revision
  recheck, rawdata dedup via `aa_get_profile_loaddata_not0`): audited for
  refcount/locking; no additional UAF found — the lifetime defects are
  the unpack-string ownership ones in #1 and the orphan alloc-ref leak
  in #3.

Duplicate-check method: fetched torvalds/linux master raw
`policy.c`/`policy_unpack.c` on 2026-12-10 — all five defects are
present verbatim upstream. lore.kernel.org is Anubis-blocked and web
search returned HTTP 402 in this environment, so patch-level duplicate
search on mailing lists could not be completed; the master comparison
shows none of them is fixed upstream.
