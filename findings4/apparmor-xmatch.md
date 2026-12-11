# AppArmor xmatch DFA accept indexes never verified — SHIP-CANDIDATE (conditional)

Verification date: 2026-12-11. Kernel tree read-only at `D:\bugs-in-linux\linux`.
Prior candidate: `findings2/apparmor-hunt.md:113-187` §2 (note: task pointer said
`findings3/apparmor-hunt.md`; that file does not exist in `findings3/` — the hunt
report is in `findings2/`). Re-verified line-by-line in current code below.

**Verdict: SHIP-CANDIDATE, conditional on the main agent's browser re-check of
lore/patchwork** (both Anubis-blocked here, §1). Mechanism re-verified in full;
no duplicate found in any accessible source; torvalds/linux master is unfixed.

---

## 1. Duplicate check (done first)

| Source | Query / URL | Result 2026-12-11 |
|---|---|---|
| lore.kernel.org | `?q="verify_profile" xmatch apparmor` | **Anubis bot page — INCONCLUSIVE** |
| lore.kernel.org | `"xmatch" accept index` (via websearch) | websearch tool HTTP 402 — INCONCLUSIVE |
| patchwork.kernel.org | `project/apparmor-dev/list/?q=verify_profile+xmatch`, `/api/patches/?q=xmatch+apparmor+verify` | **Anubis bot page — INCONCLUSIVE** |
| syzbot | `syzkaller.appspot.com/upstream/s/apparmor`, `?search_text=find_attach` | Subsystem page fetched (apparmor: fixed bugs 7, parent lsm 13; maintainers georgia.garcia@/john.johansen@canonical.com). `search_text` was ignored (unfiltered open list returned); no `aa_lookup_perms`/`find_attach` bug surfaced — **inconclusive for a specific-title search** |
| torvalds/linux master | raw `security/apparmor/policy_unpack.c` via raw.githubusercontent.com | Fetched OK: `verify_profile()` identical to local tree — file check, policy check, `verify_perms(xmatch)` only. **Not fixed/merged upstream.** |
| GitHub code search | `repo:torvalds/linux verify_dfa_accept_index xmatch` | Requires sign-in — inconclusive |
| Local git history | `git log --grep=xmatch/accept/verify_profile` | Local `linux/` checkout is a single squashed commit (`36727e33d`) — history search impossible |

No existing fix patch (merged or unmerged) was found in accessible sources.
Lore/patchwork remain **inconclusive, not clean** — main agent must re-verify
with a real browser before sending. If a patch exists there, this drops.

## 2. Mechanism, re-verified line-by-line

### 2.1 Where xmatch accept indexes live

- `struct aa_policydb` (`security/apparmor/include/policy.h:110-120`): `dfa`,
  anonymous `{ struct aa_perms *perms; u32 size; }`, `trans`, `tags`, `start[]`.
  `size` = number of entries in `perms` (comment at :103-104).
- Profile attachment (`include/policy.h:213-219`):
  `struct aa_attachment { const char *xmatch_str; struct aa_policydb *xmatch; unsigned int xmatch_len; ... }`,
  embedded as `attach` in `struct aa_profile` (:270).
- Unpack order in `unpack_profile()` (`policy_unpack.c:1175`): xmatch pdb is
  unpacked **first**, before `policydb`/file pdbs: `unpack_pdb(e, &profile->attach.xmatch, false, false, &info)`.
  If its DFA is present, `xmatch_len` u32 follows (:1182-1188) and
  `start[AA_CLASS_XMATCH] = DFA_START` (:1188).
- `unpack_pdb()` (`policy_unpack.c:968-1097`): reads optional tags, then
  explicit perms table via `unpack_perms_table()` (:987), sets `pdb->size = size`
  (:994). Perms format (`unpack_perms_table:925-966`, `unpack_perm:901-923`):
  AA_STRUCT `"perms"`, version u32 (must be 1 per entry reader), array of
  entries ×13 u32 (reserved, allow, deny, subtree, cond, kill, complain,
  prompt, audit, quiet, hide, xindex, tag, label), AA_ARRAYEND, AA_STRUCTEND.
  `size` there is a u16 array count (:928, :941).
- If perms present: accept1 is DATA32 index, accept2 only if `"permsv"` > 2
  (:996-1001, comment "perms table present accept is index"). If perms absent
  (packed old format): accept1+accept2 are packed perms (:1002-1006).
  DFA blob follows as AA_BLOB `"aadfa"` via `unpack_dfa()`/`aa_dfa_unpack()`.
- Compat masking (`policy_unpack.c:1189-1195`): only when `!xmatch->perms` does
  `aa_compat_map_xmatch()` run — builds `state_count` perms
  (`policy_compat.c:260-263,302-311`) and **remaps** `ACCEPT_TABLE(dfa)[state] = state * 1`
  (`remap_dfa_accept`, `policy_compat.c:288-299`). With an explicit perms
  table, no remapping and no index check occur anywhere.

### 2.2 What verify_profile checks — and doesn't

`verify_dfa_accept_index()` (`policy_unpack.c:1492-1509`) walks every accept
entry: fails if `ACCEPT_TABLE(dfa)[i] >= table_size`, and if ACCEPT2 has
`ACCEPT_FLAG_OWNER`, also requires `index + 1 < table_size` (owner pairs).

`verify_profile()` (`policy_unpack.c:1574-1613`), quoted structure:

```c
if (rules->file->dfa && !verify_dfa_accept_index(rules->file->dfa,
							rules->file->size)) { ... -EPROTO; }   // :1581-1587
if (rules->policy->dfa &&
    !verify_dfa_accept_index(rules->policy->dfa, rules->policy->size)) { ... -EPROTO; } // :1588-1594
if (!verify_perms(rules->file))   { ... }   // :1596
if (!verify_perms(rules->policy)) { ... }   // :1601
if (!verify_perms(profile->attach.xmatch)) { ... }  // :1606  <-- contents only
```

`verify_perms()` (`:1534-1564`) validates each `perms[i]` entry's fields
(`allow`/deny conflicts, `xindex < trans.size`, tag/label bounds) — it never
looks at DFA accept values. And `verify_dfa()` (paranoid DFA table check,
`match.c:154-236`) explicitly does **not** validate accept values:
*"NOTE: this does not valid accept table values"* (`match.c:150`). So with
default `SECURITY_APPARMOR_PARANOID_LOAD=y` (`Kconfig:108-117`), table
structure is verified but accept-index range for xmatch is checked by nothing.
`verify_profile()` is called per profile in `aa_unpack()` (`policy_unpack.c:1772`).

Confirmed identical in torvalds/linux master (fetched 2026-12-11, §1).

### 2.3 OOB sink on exec

`aa_lookup_perms()` (`include/policy.h:156-165`) — no bounds check:

```c
unsigned int index = ACCEPT_TABLE(policy->dfa)[state];
if (!(policy->perms))
	return &default_perms;
return &(policy->perms[index]);
```

Note the `!perms` early-return: the bug needs an **explicit** perms table
(otherwise compat remap above makes indexes in-range; also `perms==NULL` here
would return `default_perms` — but compat mapping at unpack already guarantees
non-NULL for packed xmatch).

Callers on the exec path:

- `find_attach()` (`domain.c:394-507`): for every profile with `xmatch->dfa`,
  `state = aa_dfa_leftmatch(...)` then **unconditionally**
  `perms = aa_lookup_perms(attach->xmatch, state); if (perms->allow & MAY_EXEC)`
  (`domain.c:431-436`) — lookup happens before any match decision, so *any*
  exec that makes an unconfined (or `AA_X_NAME`-transitioning, `domain.c:606-611`)
  task scan this profile dereferences `perms[ACCEPT[state]]`. Entry point:
  `profile_transition()` → `profile_unconfined()` branch → `find_attach()`
  (`domain.c:697-699`), reached from `aa_bprm_creds_for_exec` on `execve`.
- Secondary sink: `aa_xattrs_match()` `domain.c:349` (only when xattrs set).

`struct aa_perms` is 13×u32 = 52 bytes (`include/perms.h:69-88`), allocated
with `kzalloc_objs` (`policy_unpack.c:943`) — index `size` (1 past a 1-entry
table) reads the KASAN-poisoned tail of the kmalloc object; larger indexes
walk into adjacent slab objects / unmapped pages.

### 2.4 What the crafted policy must contain

Per the unpack format (§2.1), a loadable bad xmatch pdb needs:

1. A profile (`AA_STRUCT "profile"`, name string, flags struct, caps, … —
   easiest: clone a parser-generated profile and patch it, §4).
2. Xmatch pdb with an **explicit** perms table: AA_STRUCT `"perms"`,
   version=1, array size N≥1, N entries of 13 u32 (entry 0: allow=MAY_EXEC,
   rest 0 — must pass `verify_perms`/`verify_perm`, `:1511-1564`).
   Explicit perms is what skips the compat remap (`!perms` guard, `:1189`).
3. Valid `aadfa` DFA blob: must pass `aa_dfa_unpack` + paranoid
   `verify_dfa` (BASE/DEF/NXT/CHK bounds, `match.c:163-199`) — i.e. tables
   cloned from a real parser DFA; accept values themselves are unchecked.
   DFA format (`include/match.h:46-89,58-67`): set header
   `{u32 magic BE 0x1B5E783D, u32 hsize BE, u32 ssize, u16 flags}` then tables
   `{u16 td_id BE (=id+1 on wire, cf. match.c:46), u16 td_flags BE, u32 td_hilen BE, u32 td_lolen BE, data BE}`.
   ACCEPT = wire id 1, DATA32 (flags=4). Patch its entries (big-endian u32
   per state) to an OOB index, e.g. `size` (first past-end) or `0x10`.
4. `xmatch_len` u32 after the pdb (`policy_unpack.c:1182-1188`).

Which text rules generate an explicit-perms xmatch? apparmor_parser itself
cannot generate OOB indexes (it emits indexes into the perms table it just
built — see §3). A regex/wildcard attachment (not exact `strcmp` attach,
which takes the `domain.c:485` path) is what produces the xmatch DFA at all;
template example in §4. Whether the installed parser emits explicit perms
vs packed for xmatch must be checked in CI (dump/inspect the blob for
AA_STRUCT `"perms"` before the first `"aadfa"`); the patcher asserts it and
fails loudly otherwise — if packed, fallback is splicing an explicit perms
struct in front of the cloned aadfa blob (format is length-prefixed TLV, but
8-byte DFA alignment in `unpack_dfa` must be preserved). Hand-patch path is
the decided CI route (§4); text-only generation is not sufficient.

## 3. Fix design

One hunk in `verify_profile()`, after the policy check (`policy_unpack.c:1594`),
mirroring file/policy exactly:

```c
	if (profile->attach.xmatch->dfa &&
	    !verify_dfa_accept_index(profile->attach.xmatch->dfa,
				     profile->attach.xmatch->size)) {
		audit_iface(profile, NULL, NULL,
			    "Unpack: xmatch Invalid named transition", NULL,
			    -EPROTO);
		return -EPROTO;
	}
```

Placement is post-compat-mapping (verify_profile runs after all unpack
mapping, per its doc comment `:1572`), so packed xmatch is checked against
its remapped table. No extra NULL guard needed: `unpack_pdb` always allocates
the pdb (`aa_alloc_pdb`, `:978`) and `unpack_profile` fails otherwise
(`:1176-1179`); `verify_perms(profile->attach.xmatch)` at :1606 already
dereferences it unconditionally.

Why it cannot reject valid policies:

- **Packed path:** compat remap sets `size = state_count` and
  `ACCEPT[i] = i` (`policy_compat.c:263,296`), and ACCEPT2=`0` for factor 1
  (:297), so both checks pass trivially.
- **Explicit path:** the parser (libapparmor serializer — not in this tree;
  userspace at gitlab.com/apparmor per `Documentation/admin-guide/LSM/apparmor.rst:52`)
  builds the perms array first and emits accept indexes as positions in that
  array. The kernel already enforces this invariant for file/policy DFAs
  (:1581,:1589); an xmatch index ≥ size could never be dereferenced safely —
  `aa_lookup_perms` reads it verbatim (`domain.c:434`). No functioning policy
  can depend on it.
- **Owner+1 clause** (inherited from the shared helper): mirrors
  `aa_lookup_condperms` pair semantics (`file.c:202-208`, index/index+1).
  xmatch itself only uses `aa_lookup_perms`, so this clause is stricter than
  strictly required; if a maintainer balks, variant B is a xmatch-only
  index-only check. Parser-generated owner pairs include both entries, so
  risk is theoretical.
- Optional, not in the hunk: `verify_dfa_accept_index` takes `int table_size`
  while `pdb->size` is `u32` (`policy.h:115`). Explicit-path size is u16
  (`policy_unpack.c:928`) so int is safe today; widening to `u32` is a
  possible same-patch cleanup but not needed for equivalence with the
  existing file/policy checks.

Mergeability: **5/5** — one hunk, exact existing pattern, no ABI/format change.

## 4. CI plan

**Kernel config:** `CONFIG_SECURITY_APPARMOR=y` (selects AUDIT, SECURITYFS —
`Kconfig:2-9`; boot with `security=apparmor apparmor=1`, apparmor first in
`CONFIG_LSM`). Defaults already y: `INTROSPECT_POLICY` (:47-50),
`EXPORT_BINARY` (:84-89), `COMPRESSED_POLICY` (:96-100),
`PARANOID_LOAD` (:108-111) — paranoid load does **not** mitigate (§2.2).
There is no `APPARMOR_POLICY_UNPACK` config in `Kconfig`. Add `KASAN=y`
(generic). Debugfs not needed; policy I/O is via securityfs at
`/sys/kernel/security/apparmor/profiles/.load` (`apparmorfs.c:2253,2936`).

**Policy (decided path: parser-compile + binary patch — parser alone cannot
emit OOB):**

1. Host/CI job installs `apparmor` apt package (`apparmor_parser`).
   Template text profile (validate syntax with `apparmor_parser -Q`/compile
   in CI; wildcard attachment forces the regex/xmatch DFA path):
   ```
   profile apparmor-xmatch-test /bin/foo* {
     /bin/foo ux,
     deny /bin/foo r,
   }
   ```
2. `apparmor_parser -o valid.bin test.profile` (binary is written to the
   profile's cache/output per parser flags; `--binary` variants per version).
3. Patcher (python3, stdlib only): walk the AA TLV stream
   (`AA_STRUCT`/`"perms"` at xmatch pdb, first `"aadfa"` blob — xmatch is
   unpacked first, `policy_unpack.c:1175`). Assert explicit perms present;
   record perms array size N. Parse DFA set header + tables (BE, §2.4),
   find ACCEPT (wire id 1, DATA32), rewrite **every** entry to `N` (or
   `N+16` for slab distance) in big-endian u32. Writing all entries makes
   the trigger state-independent (trap state included). If the parser
   emitted packed xmatch instead, patcher must splice the explicit perms
   struct (expected rare with current libapparmor, which uses one policydb
   serializer for xmatch/file/policy) — CI fails loudly rather than silently
   passing if neither holds.
4. Guest initramfs: static `exec`-only helper binary at `/bin/foo`
   (0755; chown 65534 in init script to be nobody-owned — cpio uid
   preservation is fiddly, so chown at boot), plus a tiny setuid-dropper
   (or busybox `setpriv --reuid=65534` / `su nobody -s /bin/sh -c`) carrying
   no AppArmor label (unconfined).

**Trigger (guest, deterministic order):**

```sh
mount -t securityfs securityfs /sys/kernel/security
cat bad.bin > /sys/kernel/security/apparmor/profiles/.load   # as root: succeeds silently = bug
setpriv --reuid=65534 --regid=65534 --clear-groups /bin/foo  # any exec works; /bin/foo is the match target
```

Load requires CAP_MAC_ADMIN in init userns (`policy.c:927-939`,
`aa_policy_admin_capable` via `.load` → `policy_update`, `apparmorfs.c:687-697`).

**Expected signature (pre-fix):**

```
BUG: KASAN: slab-out-of-bounds in aa_lookup_perms
    include/policy.h:164
    <- find_attach (domain.c:434)
    <- profile_transition (domain.c:698) <- aa_bprm_creds_for_exec <- execve
Read of size 4 at addr ... by task <nobody task>
```
(index = size → poisoned kmalloc tail, 52-byte entries; a larger patched
index may instead give `BUG: unable to handle kernel paging request in
find_attach` — accept either in CI matching, prefer exact KASAN line.)

Post-fix expectation: `.load` write returns `-EPROTO` with audit
`info="Unpack: xmatch Invalid named transition"`; exec proceeds unconfined.

**Determinism: 4/5.** Load acceptance is deterministic (no randomness in
unpack/verify; paranoid DFA check ignores accept values by design). Crash on
first exec scanning the profile is unconditional (`domain.c:434` precedes
the MAY_EXEC test). Near-certain KASAN hit at index=size (kmalloc tail
poisoning); exact splat flavour (slab-OOB vs GPF) varies with slab layout
for larger indexes — hence −1.

**Attacker model (honest framing):** policy load is privileged
(CAP_MAC_ADMIN, `policy.c:932`) — this is **not** an unprivileged-load bug.
Frame as parser/policy-loader robustness, the same class as prior LSM
policy-parsing memory-safety fixes (e.g. SELinux policy leak precedent):
a malformed/corrupt/compromised policy blob (parser bug, fuzzed corpus,
supply-chain profile, embedded-policy integrity failure) must not produce
OOB kernel reads later triggered by an *unprivileged* task's exec. Severity
on its own is low-medium; mergeability rests on the one-line invariant fix,
not on exploitability.

## 5. Summary

- Mechanism re-verified end-to-end in current tree and in torvalds/linux
  master: `verify_profile()` checks file/policy accept indexes but not
  xmatch (`policy_unpack.c:1581,1589` vs `:1606`); explicit-perms xmatch
  skips the compat remap that would make indexes safe
  (`policy_unpack.c:1189`, `policy_compat.c:302-311`).
- Sink confirmed: unchecked `perms[ACCEPT[state]]` in `aa_lookup_perms`
  (`include/policy.h:159-164`), reached unconditionally from `find_attach`
  on exec (`domain.c:431-436`).
- Fix: mirror the existing check for `profile->attach.xmatch` in
  `verify_profile()` — one hunk, cannot reject parser-generated policies.
- **SHIP-CANDIDATE** pending main-agent browser re-verification of
  lore/patchwork (Anubis-blocked here; no duplicate found in accessible
  sources, master unfixed).
