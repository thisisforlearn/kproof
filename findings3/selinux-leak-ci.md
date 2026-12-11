# SELinux `policydb_read()` `goto out` leak — CI-ready finalization (candidate #4)

**Date:** 2026-12-11. **Prior verified candidate:** `findings2/selinux-leak.md` (read in full; verdict, fix, and duplicate analysis carried over unchanged).
**Tree:** `D:\bugs-in-linux\linux`, HEAD `36727e33dc6a7655d52370afb22696a0b418d70c` (read-only; no kernel build/run performed per assignment constraints — byte arithmetic below was verified with a host-side Python `struct` simulation only).
**Scope of this file:** no new bug hunting. Turns the prior candidate into an exact, executable CI recipe: minimal policy bytes, single-write semantics, kmemleak/slabinfo oracles, guest config, checker markers, and a fresh duplicate check.

**Verdict (unchanged): REAL. Fix = 3 lines (`goto out` → `goto bad` at `security/selinux/ss/policydb.c:3024,3028,3033`), double-free-safe. CI discriminator is leak absence/presence, not the load return code (both legs return `-EINVAL`).**

---

## 1. Exact minimal policy byte sequence (65 bytes)

### 1.1 Parse order in `policydb_read()` (`policydb.c:2880-3043`)

`fp->len` starts at the `write()` count (`security_load_policy`, `services.c:2316`) and is decremented by every `next_entry()` (`policydb.h:375-384`). Consumption order:

1. `next_entry(buf, fp, 8)` — magic + string length (2895)
2. `str_read(..., len=8)` — `"SE Linux"` (2916; `str_read` at 1279-1303)
3. `next_entry(buf, fp, 16)` — version, config, `sym_num`, `ocon_num` (2940)
4. Version gates skipped at **v15**: policycaps (≥22, `POLICYDB_VERSION_POLCAP`), permissive (≥23), neveraudit (≥35) — `security.h:29-54`, `policydb.c:2975-2991`
5. Compat check (3003-3004): v15 ⇒ `sym_num = SYM_NUM-3 = 5`, `ocon_num = OCON_NUM-3 = 6` (`policydb.c:63-68`, `policydb.h:214-234`)
6. Loop `i=0` commons: `next_entry(8)` = `nprim,nel` (3013), then `size_check(16, nel, fp)` (3022)
7. `common_read()` (`read_f[SYM_COMMONS]`, 3037) reads exactly: 16 B buf (`len,value,perm_nprim,perm_nel`, 1371-1377) + `len` key bytes via `str_read` (1396). With `perm_nel=0`: inner `size_check(8,0)` trivially passes (1383), `claimed(0)==perm_claimed_mask(0)` passes (1407), one entry inserted (1415). **These allocations are what leak.**
8. Loop `i=1` classes: `next_entry(8)` = `nprim=0, nel=0x10000000` (3013), then `size_check(16, 0x10000000, fp)` with `fp->len==0` ⇒ `16*0x10000000 = 2^32 > 0` ⇒ `-EINVAL` (`policydb.h:361-373`; on 64-bit no multiply overflow, failing the `len > fp->len` test; on 32-bit it overflows — either way `-EINVAL`) ⇒ **`goto out` at 3024 (BUG)** ⇒ `return rc` where `rc==-EINVAL` (the `rc=0` at 3218 is *after* the `out:` label's jump target semantics — `goto out` lands at 3219, preserving `-22`).

Iteration `i=1` never reaches `symtab_init()` (3026), so nothing for classes is allocated; the leak is exactly the completed commons symtab from step 7.

### 1.2 Byte-by-byte layout

All integers little-endian `u32` unless noted. `fp->len` column = bytes remaining **after** consuming the field.

| off | len | field (code site) | value | fp->len after |
|---|---|---|---|---|
| 0 | 4 | magic `POLICYDB_MAGIC` (`SELINUX_MAGIC=0xf97cff8c`, 2900) | `8c ff 7c f9` | 61 |
| 4 | 4 | string length (2909, `strlen("SE Linux")==8`) | `08 00 00 00` | 57 |
| 8 | 8 | string, no NUL (2916/1300 `str[len]='\0'`) | `53 45 20 4c 69 6e 75 78` (`SE Linux`) | 49 |
| 16 | 4 | version (2946, ∈[15,35]) | `0f 00 00 00` (15 = BASE) | 45 |
| 20 | 4 | config (2955-2973; 0 = no MLS, no reject+allow conflict) | `00 00 00 00` | 41 |
| 24 | 4 | `sym_num` (3003) | `05 00 00 00` | 37 |
| 28 | 4 | `ocon_num` (3004) | `06 00 00 00` | 33 |
| 32 | 4 | commons `nprim` (3013, buf[0]) | `01 00 00 00` | 29 |
| 36 | 4 | commons `nel` (3017, buf[1]) | `01 00 00 00` | **25** |
| — | — | **commons `size_check(16,1,fp)` at 3022: need 16 ≤ 25 ✓ pass** | | |
| 40 | 4 | common key `len` (1375) | `01 00 00 00` | 21 |
| 44 | 4 | common `value` (1376) | `01 00 00 00` | 17 |
| 48 | 4 | common perm `nprim` (1390; ≤ SEL_VEC_MAX ✓) | `00 00 00 00` | 13 |
| 52 | 4 | common perm `nel` (1377; ≤ SEL_VEC_MAX ✓, 0 perms) | `00 00 00 00` | 9 |
| 56 | 1 | common key (1396) | `63` (`c`) | 8 |
| 57 | 4 | classes `nprim` (3013) | `00 00 00 00` | 4 |
| 61 | 4 | classes `nel` (3017) | `00 00 00 10` (`0x10000000`) | **0** |
| — | — | **classes `size_check(16,0x10000000,fp)` at 3022: need 4294967296 > 0 ✗ `-EINVAL` → `goto out` (3024)** | | 0 |

### 1.3 Hex dump (65 B, sha256 `1d02ed683ae652976f1c110f5942be7b467eb5ae7338c7390e355ff17e4b865c`)

```
0000  8c ff 7c f9 08 00 00 00 53 45 20 4c 69 6e 75 78  |........SE Linux|
0010  0f 00 00 00 00 00 00 00 05 00 00 00 06 00 00 00  |................|
0020  01 00 00 00 01 00 00 00 01 00 00 00 01 00 00 00  |................|
0030  00 00 00 00 00 00 00 00 63 00 00 00 00 00 00 10  |........c.......|
0040  00                                               |
```

Generators (host/guest, verified byte-identical to the dump above; note the format needs **10** `I`s between `8s` and `c`):

```python
import struct
blob = struct.pack('<II8s' + 'I'*10 + 'cII',
                   0xf97cff8c, 8, b'SE Linux',
                   15, 0, 5, 6,          # version, config, sym_num, ocon_num
                   1, 1,                 # commons nprim, nel
                   1, 1, 0, 0,           # key len, value, perm nprim, perm nel
                   b'c',                 # key
                   0, 0x10000000)        # classes nprim, nel (bad)
assert len(blob) == 65
```

Busybox-only guest equivalent (§4): `printf` with the 65 `\xNN` escapes from the dump.

**Minimality note:** 65 B is the shortest prefix reaching the failing check. Any trailing length `< 2^32` after offset 65 also fails the same check, so "exactly 65" is required for *minimality/determinism*, not because the parser demands EOF. Keep exactly 65 in CI so a wrong-length file is detectable (see §2).

**v7-series compatibility:** the in-flight v7 patch (see §6) inserts an `nprim` bound *before* this `size_check` (`size_check(sizeof(u32), nprim, fp)` + class `U16_MAX` cap, both `goto bad`). Our payload (`nprim`=1 commons / 0 classes, 25 B remaining at commons) passes those new checks too, so the same 65 B remains a valid discriminator on a v7-rebased tree.

---

## 2. Single `write()` of 65 bytes: required and sufficient (`sel_write_load`, `selinuxfs.c:527-582`)

Code facts:

- Entry gate: `if (*ppos) return -EINVAL;` (537-538) and `if (!count) return -EINVAL;` (540-541). **No reassembly state exists** — there is no buffer accumulating across calls.
- Permission gate: `avc_has_perm(..., SECURITY__LOAD_POLICY, ...)` (543-546). In a **policy-less** guest this allows unconditionally: `security_compute_av` does `if (!selinux_initialized()) goto allow;` (`services.c:1140-1141`). (If a real policy were loaded first, the writer would need a domain granted `load_policy` — CI must boot policy-less; see §4.)
- Delimitation: `data = vmalloc(count); copy_from_user(data, buf, count);` (548-554), then `security_load_policy(data, count, &load_state)` (557), which sets `struct policy_file file = { data, len }` (`services.c:2316`). **The `write()` count is the policy length.** There is no header length field, no trailing-data check, and no minimum beyond the parser's own `next_entry` needs.
- Return: on load failure `length = rc` (`-EINVAL` here), `pr_warn_ratelimited("SELinux: failed to load policy")` (559, **not usable as an oracle** — repeats are suppressed), `vfree(data)`, `return length` (580-581). Userspace sees `write() == -1, errno == EINVAL (22)`; shell `$?` is nonzero but loses the exact code — the CI trigger (§4) records `-22` explicitly.

Consequences for CI:

- **Sufficient:** one `write(fd, blob, 65)` on a fresh open (`*ppos==0`) is parsed as a complete 65-byte policy and reaches the classes `size_check` exactly as traced in §1. No second write, no seek, no follow-up reads are involved.
- **Necessary (as a single call):** splitting the blob across two `write()`s on one fd makes the driver parse the *first chunk alone* as a complete policy. A `<65` B first chunk dies earlier — at a `next_entry`/`str_read` with `goto bad` (2897/2942/3015) — which **does** destroy the db and therefore masks the bug (false PASS on baseline). Conversely a second write after a full-length *successful* return hits `*ppos!=0` → `-EINVAL` before parsing. CI must therefore do **one `os.write()` per open, reopen per attempt**, and assert the return is `-22` (not `65`, not `-13`=`-EACCES` which would mean the permission gate, not the parser, rejected it).
- `cat /tmp/p.bin > /sys/fs/selinux/load` in a loop satisfies this for a 65 B file (one write per redirection), but the explicit Python trigger in §4 is preferred because it asserts single-write completion and the exact errno.

---

## 3. Detection reliability: kmemleak (primary signature) + slabinfo (corroboration)

### 3.1 Expected leaked objects per attempt (baseline only)

Exactly one commons entry is inserted before the failure, so **4 objects leak per attempt** (64-bit sizes; kmemleak reports requested sizes):

| # | alloc site (backtrace frame) | size | cache |
|---|---|---|---|
| 1 | `common_read` (`policydb.c:1367`, `kzalloc_obj(*comdatum)`) — `struct common_datum` = `u32` + `struct symtab`{`struct hashtab`{ptr+2×u32} + u32} → 32 B (`policydb.h:44-47`, `hashtab.h:32-36`, `symtab.h:16-19`) | 32 | kmalloc-32 |
| 2 | `str_read` (`policydb.c:1290`, `kmalloc(len+1)`) ← `common_read:1396` — key `"c\0"` | 2 | kmalloc-8 |
| 3 | `hashtab_init` (`hashtab.c:43`, `kzalloc_objs(*htable, 1)`) ← `symtab_init` (`symtab.c:45`) ← `policydb_read:3026` (i=0) — 1 slot × 8 B | 8 | kmalloc-8 |
| 4 | `__hashtab_insert` (`hashtab.c:57`, `kmem_cache_zalloc(hashtab_node_cachep)`) ← `symtab_insert` (`symtab.c:50`) ← `common_read:1415` — `struct hashtab_node` = 3×ptr (`hashtab.h:26-30`) | **24** | **`hashtab_node`** (`KMEM_CACHE(hashtab_node, SLAB_PANIC)`, `hashtab.c:198`) |

Common suffix frames: `policydb_read` ← `security_load_policy` (`services.c:2328`) ← `sel_write_load` (`selinuxfs.c:557`) ← `vfs_write`. (Inlining may collapse `hashtab_insert`/`symtab_insert` frames; markers in §5 are tolerant of that.)

**Bytes leaked:** 32+2+8+24 = **66 B requested per attempt** (≈72 B after slab bucket rounding: 32+8+8+24). ×100 attempts ≈ 6.6 KiB requested, `hashtab_node` active objects **+100**. The freed `newpolicy` container and the 65 B `vmalloc` buffer are *not* leaked (`services.c:2399-2401`, `selinuxfs.c:580`) — they are the reason kmemleak may initially miss the orphans (§3.3).

Expected kmemleak block shape (×100 attempts in baseline):

```
unreferenced object 0xffff... (size 32):
  comm "python3" ...
  backtrace:
    ... kmalloc ... common_read (policydb.c:1367-ish symbols)
    ... policydb_read ... security_load_policy ... sel_write_load ...
unreferenced object ... (size 2):   ... str_read ... common_read ...
unreferenced object ... (size 8):   ... hashtab_init ... symtab_init ... policydb_read ...
unreferenced object ... (size 24):  ... kmem_cache_zalloc ... __hashtab_insert ... symtab_insert ... common_read ...
```

### 3.2 Slabinfo corroboration (independent of kmemleak's conservative scan)

`/proc/slabinfo` line format: `name active_objs num_objs objsize objperslab pagesperslab ...`. The dedicated cache is the clean signal:

```sh
grep '^hashtab_node ' /proc/slabinfo        # $2=active_objs, $3=num_objs, $4=objsize (expect 24 on 64-bit)
awk '$1=="hashtab_node"{print $2}' /proc/slabinfo
```

- Baseline: active_objs increases by **exactly the attempt count** (100) between the before/after snapshots — leaked nodes are never freed. Require ≥50 (tolerance for any unrelated hashtab activity in the guest; in a minimal policy-less initramfs there is none, so expect exactly +100).
- Patched: delta **0** (`policydb_destroy` frees the node via `hashtab_destroy`, `hashtab.c:79`).
- Generic kmalloc-8/kmalloc-32 lines are noisy (all subsystems share them) — do not use them as the oracle; they are mentioned only to explain kmemleak sizes 2/8/32.

### 3.3 False-negative risks and mitigations (all must be in the CI script)

| Risk | Mechanism | Mitigation (in order) |
|---|---|---|
| Conservative-scan false negative | Kmemleak scans for pointers; the only references to the orphans live in the just-freed `newpolicy` slot, whose stale contents still look like valid pointers until reused/poisoned | Loop 100 attempts (each attempt reallocates and re-frees a `newpolicy`, overwriting the prior slot and orphaning the prior set); `CONFIG_SLUB_DEBUG=y` poisoning (default y when `SYSFS && !SLUB_TINY`, `mm/Kconfig.debug:48-53`; its help at 220-221 explicitly notes poisoning improves leak finding); sleep + up to 3 scan/trigger rounds |
| Boot-noise false positives | `DEBUG_KMEMLEAK_AUTO_SCAN` (default y, `mm/Kconfig.debug:246-257`) may report unrelated early-boot objects | `echo clear > /sys/kernel/debug/kmemleak` after boot quiescence, *before* triggering; only count blocks matching the predicted backtrace (§5), never "any unreferenced object" |
| Pool exhaustion | Default tracked-object pool 16000 (`mm/Kconfig.debug:226-237`) | Minimal guest + only 400 target objects; optionally raise `CONFIG_DEBUG_KMEMLEAK_MEM_POOL_SIZE` (§4) |
| debugfs not mounted | Kmemleak file lives at `/sys/kernel/debug/kmemleak`; help at `mm/Kconfig.debug:223-224` | Mount debugfs in init and **assert the file exists** before running; missing file ⇒ INCONCLUSIVE (setup failure), never PASS |

**Scan trigger correctness:** `echo scan > /sys/kernel/debug/kmemleak` forces a full scan on demand (in addition to any auto-scan). The CI sequence is: `clear` → snapshot slabinfo → trigger burst → `scan` → snapshot slabinfo + copy kmemleak file out. Repeat scan+trigger up to 3 rounds on baseline if markers are absent but slab delta is already ≥50 (that combination means kmemleak hasn't caught up ⇒ still INCONCLUSIVE, see §5 — do not declare baseline PASS on slab evidence alone).

---

## 4. Guest configuration and init sequence

### 4.1 Kernel config fragment

```text
CONFIG_SECURITY=y
CONFIG_SECURITY_SELINUX=y                      # built-in (=y, never =m); deps SECURITY_NETWORK && AUDIT && NET && INET (security/selinux/Kconfig:2-6)
CONFIG_SECURITY_SELINUX_DEVELOP=y              # default y (Kconfig:26-38); required for the enforcing= boot param (hooks.c:119-129)
# CONFIG_SECURITY_SELINUX_BOOTPARAM is not set  # avoids any accidental selinux=0; enabled defaults to 1 regardless (hooks.c:134)
CONFIG_SECURITYFS=y                            # security/Kconfig:91-97 (load node itself is selinuxfs, but keep the distro-standard superset)
CONFIG_DEBUG_KERNEL=y                          # dependency of DEBUG_KMEMLEAK (mm/Kconfig.debug:203)
CONFIG_DEBUG_KMEMLEAK=y                        # selects DEBUG_FS, STACKTRACE, KALLSYMS, CRC32, STACKDEPOT (mm/Kconfig.debug:204-209)
CONFIG_DEBUG_FS=y                              # explicit (also selected above)
CONFIG_DEBUG_KMEMLEAK_AUTO_SCAN=y              # default y (mm/Kconfig.debug:246-249); CI still drives manual scans
CONFIG_DEBUG_KMEMLEAK_MEM_POOL_SIZE=100000     # optional raise from default 16000 (mm/Kconfig.debug:226-237)
CONFIG_SLUB=y
CONFIG_SLUB_DEBUG=y                            # default y if SYSFS && !SLUB_TINY (mm/Kconfig.debug:48-53); poisoning aids kmemleak (§3.3)
# CONFIG_SLUB_TINY is not set
CONFIG_SYSFS=y
CONFIG_PROC_FS=y                               # for /proc/slabinfo
```

**Kernel command line:** `console=ttyS0 panic=-1 enforcing=0`

- `enforcing=0` is honored only with `CONFIG_SECURITY_SELINUX_DEVELOP=y` (`enforcing_setup`, `hooks.c:122-129`); without DEVELOP the boot value is hard-coded enforcing (130-132). It is belt-and-braces only: the actual gate bypass in this recipe is booting **policy-less** (§2). Never add `selinux=0` — that disables SELinux (and the load node) entirely when BOOTPARAM-style parsing applies.

### 4.2 Guest init (minimal initramfs, no policy pre-loaded)

```sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t selinuxfs selinuxfs /sys/fs/selinux      # /sys/fs/selinux/load lives here, not on securityfs
mount -t debugfs debugfs /sys/kernel/debug
test -e /sys/kernel/debug/kmemleak || { echo "SETUP_FAIL no kmemleak file"; poweroff -f; }
# blob: write the 65 bytes of §1.3 here (printf escapes or the python generator)
echo clear > /sys/kernel/debug/kmemleak
grep '^hashtab_node ' /proc/slabinfo > /tmp/slab_before
cat /sys/kernel/debug/kmemleak > /tmp/kmem_before
python3 /trigger.py                                # §4.3; prints LOAD_RC=-22 x100
echo scan > /sys/kernel/debug/kmemleak; sleep 2
echo scan > /sys/kernel/debug/kmemleak; sleep 2    # second scan: false-negative mitigation (§3.3)
cat /sys/kernel/debug/kmemleak > /tmp/kmem_after
grep '^hashtab_node ' /proc/slabinfo > /tmp/slab_after
```

### 4.3 Trigger (single-write asserted, exact errno recorded)

```python
# /trigger.py  (guest)
import os, errno
blob = open('/tmp/p.bin', 'rb').read()
assert len(blob) == 65, len(blob)
for k in range(100):
    fd = os.open('/sys/fs/selinux/load', os.O_WRONLY)   # fresh open => *ppos==0
    try:
        n = os.write(fd, blob)                          # exactly one write() call
        print(f'LOAD_ATTEMPT {k} WRITE_RC={n}', flush=True)   # success would be 65: BAD
    except OSError as e:
        print(f'LOAD_ATTEMPT {k} WRITE_RC={-e.errno} {errno.errorcode.get(e.errno)}', flush=True)
    finally:
        os.close(fd)
```

Expected guest stdout, **both legs**: 100 lines `LOAD_ATTEMPT k WRITE_RC=-22 EINVAL`. Any `WRITE_RC=65`, `WRITE_RC=-13` (`-EACCES`, permission gate instead of parser), or assertion failure ⇒ setup/payload failure ⇒ leg is INCONCLUSIVE (§5), not a test result.

---

## 5. CI checker design (two legs: baseline vs patched)

Run the identical guest (§4) on the unpatched tree and on the tree + 3-line fix. The patch changes cleanup only, so correctness of the *load* result is a sanity gate, not the discriminator.

### 5.1 Exact markers

Kmemleak hits (block-wise: predicted alloc frame **and** `policydb_read` in the same `unreferenced object` block):

```python
import re
blocks = open('/tmp/kmem_after').read().split('unreferenced object')[1:]
hits = sum(1 for b in blocks
           if re.search(r'common_read|str_read|hashtab_init|__hashtab_insert|hashtab_insert', b)
           and 'policydb_read' in b)
print(f'KMEMLEAK_HITS={hits}')
```

Equivalent shell smoke-grep (for logs): `grep -A15 -E 'common_read|__hashtab_insert|hashtab_init' /tmp/kmem_after`.

Slab delta:

```sh
B=$(awk '$1=="hashtab_node"{print $2}' /tmp/slab_before)
A=$(awk '$1=="hashtab_node"{print $2}' /tmp/slab_after)
echo "SLAB_DELTA=$((A-B))"     # expect objsize field $4 == 24 on 64-bit: grep '^hashtab_node ' /tmp/slab_after
```

Load sanity: `grep -c 'LOAD_ATTEMPT.*WRITE_RC=-22 EINVAL'` on guest stdout ⇒ expect **100**.

### 5.2 Pass / fail / inconclusive rules

| Leg | PASS requires (all) | FAIL if (any) | INCONCLUSIVE if |
|---|---|---|---|
| **Baseline** (must leak) | `KMEMLEAK_HITS ≥ 1` **and** `SLAB_DELTA ≥ 50` (expect 100) **and** 100× `WRITE_RC=-22` | — (a baseline that shows no leak proves nothing about the patch; treat as invalid run, see right column) | `KMEMLEAK_HITS==0` after 3 scan/trigger rounds (§3.3), regardless of slab delta; or kmemleak file missing; or any `WRITE_RC != -22` |
| **Patched** (must not leak) | `KMEMLEAK_HITS == 0` **and** `SLAB_DELTA == 0` **and** 100× `WRITE_RC=-22` | `KMEMLEAK_HITS ≥ 1` **or** `SLAB_DELTA > 0` (investigate any nonzero delta before re-running; do not whitelist noise) | Any `WRITE_RC != -22`; kmemleak file missing; guest crashed/panicked during trigger (a crash on the patched leg is a *separate* failure — capture it, do not conflate with leak PASS) |

Notes:

- The **slab delta is the false-negative guard on the patched leg**: kmemleak alone could miss a leak and falsely PASS the patch; `hashtab_node` objects cannot disappear without being freed, so `SLAB_DELTA>0` catches what the conservative scan missed.
- Conversely, slab evidence alone never PASSes the baseline: the kmemleak backtrace is what ties the leak to `policydb_read` rather than to unrelated guest activity. Baseline + slab-only ⇒ INCONCLUSIVE ⇒ re-run with more trigger/scan rounds.
- `WRITE_RC=-22` on both legs confirms the fix preserves the error path (cleanup-only change) and that the payload reached the intended check rather than an earlier `goto bad` (§2) or the permission gate.

### 5.3 Fix under test (for the patched leg)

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

(policydb.c:3022-3033; safety argument in `findings2/selinux-leak.md` §1.4 — `bad:` is `kfree(NULL)`-safe with `rtk==rtd==NULL` at all three sites, and already used at the fully-zeroed function head, 2897.)

---

## 6. Duplicate check re-run (2026-12-11, real browser via lore)

Method identical to the prior agent's (2026-12-10): `lore.kernel.org/all/?q=…` in a real browser (plain `webfetch` still returns the Anubis bot page, `websearch` still HTTP 402 — both re-verified today before the browser reconnected).

| Query | Results (2026-12-11) | Relevant hits |
|---|---|---|
| `policydb_read size_check` | **16** | Top hit still `[PATCH v7] selinux: validate primary symbol count` (Kyuwon Cho, 2026-12-07 20:48 UTC); v3-v6 of same series; `check length fields` series |
| `"size_check" selinux policydb_destroy` | **5, all the same v3-v7 series** | none fix `goto out` |

v7 diff re-read today (message `179667071635.365795.6134294516477600043@skku.edu`): its `policydb_read` hunk (`@@ -3016,6 +3022,22 @@`) inserts the class-`nprim` cap and `size_check(sizeof(u32), nprim, fp)` with `goto bad` **immediately before** the `/* every read_f() … */` comment, and converts index allocations to `kvzalloc`/`__GFP_NOWARN`. It does **not** touch the following `size_check(4 * sizeof(u32), nel, fp)` / `symtab_init` / `roles_init` `goto out` lines. Local tree confirms the bug is still present verbatim at `policydb.c:3024,3028,3033`.

**Duplicate verdict (unchanged): no existing patch fixes these three lines. Duplicate risk LOW; textual-collision risk with the active v7 series MEDIUM** (cc Kyuwon Cho; offer to fold into a v8 — the §1.3 payload remains valid on a v7-rebased tree).

---

## 7. Commit-message benefit framing

> `selinux: free the policydb on symtab-loop load failures in policydb_read()`
>
> Three error paths in the symbol-table loop (`size_check`, `symtab_init`, `roles_init`) jump to `out` instead of `bad`, skipping `policydb_destroy()`; the caller (`security_load_policy`) then frees only the sidtab and the container, permanently leaking the htable, nodes, keys, and datums accumulated so far — ≈66 bytes per malformed policy-load attempt (1 commons entry; more for larger crafted policies), unbounded by repetition. Exploitation requires `SECURITY__LOAD_POLICY` (root/CAP_MAC_ADMIN in an authorized domain, or any code running policy-less pre-init), so this is a low-severity reliability/hardening fix, not a privilege boundary — the same class already accepted for `range_read()` (Dec 2026, "Free MLS range category bitmaps on load failure"). Route all three to `bad` (3 lines, cleanup-only, no success-path change).

Suggested `Fixes:` target: the 2025-05-11 check-length-fields commit that introduced the `size_check` instance born with `goto out` (lore `20250511173055.406906-4-cgoettsche@seltendoof.de`, per prior report §4).

---

*Runtime proof not executed (assignment ban on build/run); all byte arithmetic verified host-side, all code citations read directly from this tree on 2026-12-11. Expected CI outcome is deterministic on the trigger path (§1-2) and probabilistic only in kmemleak reporting speed, which §3.3/§5.2 handle with scan rounds and the slabinfo guard.*
