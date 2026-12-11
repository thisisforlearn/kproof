# overlayfs — signed overflow in `ovl_get_nlink()` (verification, 2026-12-11)

Prior candidate: `findings3/overlayfs-hunt.md` Candidate 1 (mergeability 3/5).
Tree: `D:\bugs-in-linux\linux` (read-only; nothing built or run — this is a
static re-verification plus an unexecuted reproducer plan).
Verdict: **CONFIRMED in code** — the UB is real and reachable exactly as
described, with three corrections to the prior/threat-model wording (§3).

## 1. Duplicate check — INCONCLUSIVE (no URL, do not claim non-duplicate)

Attempts made 2026-12-11, all failed at transport level:

| Attempt | Result |
|---|---|
| `websearch` ×4 (`ovl_get_nlink` overflow; syzbot overlayfs nlink UBSAN; lore overlayfs nlink xattr; patchwork overlayfs nlink) | HTTP 402 (search integration unavailable) |
| `webfetch https://lore.kernel.org/all/?q="ovl_get_nlink"` | Anubis bot-block page, no content |
| `webfetch https://patchwork.kernel.org/project/linux-fsdevel/list/?q=ovl_get_nlink` | Anubis bot-block page, no content |
| `webfetch https://git.kernel.org/.../log/fs/overlayfs/inode.c` | Anubis bot-block page, no content |
| `webfetch https://syzkaller.appspot.com/dashboard/bugs` | 404 |

In-tree evidence only: this checkout's `fs/overlayfs/inode.c` has no
`check_add_overflow` in `ovl_get_nlink` (see §2), so it is not fixed here.
**Main agent must re-run lore + patchwork + syzbot via real browser before
submitting.** No existing-patch or syzbot URL is claimed.

## 2. Re-verification — type-by-type trace

```c
// fs/overlayfs/inode.c:1008-1054
unsigned int ovl_get_nlink(struct ovl_fs *ofs, struct dentry *lowerdentry,
			   struct dentry *upperdentry, bool indexed,
			   unsigned int fallback)
{
	int nlink_diff;                 // :1012  signed int
	int nlink;                      // :1013  signed int  <-- culprit type
	char buf[13];                   // :1014
	...
	if (!indexed && d_inode(lowerdentry)->i_nlink == 1)   // :1025 early-out
		return fallback;
	err = ovl_getxattr_upper(ofs, upperdentry, OVL_XATTR_NLINK,
				 &buf, sizeof(buf) - 1);      // :1028-1029, size 12
	if (err < 0) goto fail;
	buf[err] = '\0';                                      // :1033
	if ((buf[0] != 'L' && buf[0] != 'U') ||
	    (buf[1] != '+' && buf[1] != '-')) goto fail;    // :1034-1036
	err = kstrtoint(buf + 1, 10, &nlink_diff);            // :1038
	if (err < 0) goto fail;
	nlink = d_inode(buf[0] == 'L' ? lowerdentry : upperdentry)->i_nlink; // :1042
	nlink += nlink_diff;                                  // :1043  SIGNED ADD
	if (nlink <= 0) goto fail;                            // :1045
	return nlink;                                         // :1048 int -> unsigned int
```

Type chain, char by char:

1. **On-disk format** (`inode.c:973-978`, writer `inode.c:980-1006`):
   `"U[+-]NUM"` / `"L[+-]NUM"`, written by `ovl_set_nlink_upper/lower()` via
   `snprintf(buf[13], "U%+i", (int)(inode->i_nlink - realinode->i_nlink))`
   (`inode.c:988-995`, `WARN_ON(len >= sizeof(buf))` at :991). Legitimate
   values are therefore small signed diffs; `Documentation/filesystems/
   overlayfs.rst` does not document this xattr format at all (only hit for
   "nlink" is `unlink` at :293).
2. **Xattr name/read path**: there is **no `ovl_getxattr_typed`** in this
   tree (grep: 0 matches). Read is `ovl_getxattr_upper()` →
   `ovl_do_getxattr()` → `vfs_getxattr()` (`overlayfs.h:292-319`), name from
   `ovl_xattr_table` (`util.c:885-896`): `trusted.overlay.nlink` by default,
   `user.overlay.nlink` with `userxattr` (`OVL_XATTR_NLINK` enum,
   `overlayfs.h:44-55`; postfix `util.c:874`). Size arg is 12, so the
   12-byte value `U+2147483647` fits exactly with `buf[12]='\0'`; a 13-byte
   value (`U+21474836470`) fails in `vfs_getxattr` with `-ERANGE` → `fail:`
   at :1030, never reaching the add. Deterministic boundary.
3. **`i_nlink` type**: `nlink_t` is `u32` (`include/linux/types.h:24`), but
   the field itself is `const unsigned int i_nlink` in a union
   (`include/linux/fs.h:793-796`) — unsigned int regardless.
4. **Parse**: `kstrtoint(buf+1, 10, &nlink_diff)` with `buf+1 = "+2147483647"`.
   `kstrtoint` (`lib/kstrtox.c:262-274`) → `kstrtoll` → checked
   `unsigned long long` accumulation (`_parse_integer_limit`,
   `lib/kstrtox.c:85-93`, using `check_mul_overflow`/`check_add_overflow`),
   then range check `tmp != (int)tmp → -ERANGE` (`lib/kstrtox.c:270-271`).
   **INT_MAX is accepted (returns 0); INT_MAX+1 is rejected before any
   signed arithmetic.** So the parser's multiply-add is overflow-checked
   unsigned arithmetic — it is *not* where UBSAN fires.
5. **The UB operation** is `inode.c:1043`, `nlink += nlink_diff`, `int + int`:
   `nlink` (base, ≥1: 2 for a normal indexed upper inode with upper alias +
   index link, 1 for an orphan index inode) + `2147483647` exceeds
   `INT_MAX` → signed integer overflow (UB in C). The assignment at :1042
   (`unsigned int → int`) is only implementation-defined for base >INT_MAX,
   which our reproducer avoids (base 1 or 2). Negative side is safe:
   `1 + INT_MIN = -2147483647` is representable, then caught by `<= 0`.
6. **Return/consumers** — no second narrowing hazard:
   - Return type is already `unsigned int` (`inode.c:1008`,
     decl `overlayfs.h:827-829`); `return nlink;` (:1048) converts a
     *positive* `int` (≤INT_MAX after the :1045 check) losslessly.
   - Caller 1, `ovl_get_inode()` (`inode.c:1280-1283`, only for new
     non-dir inodes, `I_NEW`): `unsigned int nlink = ovl_get_nlink(...)`
     → `set_nlink(inode, nlink)`, whose parameter is `unsigned int`
     (`fs/inode.c:440`, stored to `__i_nlink` at :449). No re-narrowing.
   - Caller 2, `ovl_verify_index()` (`namei.c:716-717`, mount-time index
     cleanup): compares `== 0` against fallback `0`.
   - On a non-UBSAN build the :1043 add wraps negative, `:1045` sends it to
     `fail:` → returns `fallback` (real inode nlink in caller 1; 0 ⇒ orphan
     in caller 2). Behaviour is already "reject garbage, fall back" — the
     bug is purely that reaching that reject passes through signed-overflow
     UB. **This bounds impact honestly: UBSAN-only, no release-kernel crash.**

Reachability gates (both must be satisfied, both are in the plan):
`!lowerdentry || !upperdentry → fallback` (:1017), and the :1025 early-out
(`!indexed && lower->i_nlink == 1`) skips the read — so caller 1 needs a
hardlinked lower (nlink>1) or `oip->index`; caller 2 passes `indexed=true`
explicitly (`namei.c:716`), so it always reads the xattr.

## 3. Corrections to prior candidate / task premise

1. **The crafted xattr lives on the UPPER/index inode, not on a lower
   file.** `ovl_get_nlink` reads only `ovl_getxattr_upper(upperdentry)`
   (:1028), and the writer stores it on `ovl_dentry_upper(dentry)` (:994).
   Setting `trusted.overlay.nlink` on a lower file before mount does *not*
   reach this code (lower xattrs are hidden/stripped; the value is
   regenerated at copy-up). The prior candidate's guest recipe (set it on
   `/up/work/index/<hex>` after a real copy-up, then remount) was correct;
   any "crafted lowerdir file" variant must be read as "crafted **upper**
   image", with indexable lower hardlinks supplied separately.
2. **Plain `CONFIG_UBSAN=y` does not guarantee the splat in this tree.**
   `scripts/Makefile.ubsan:7-16` maps only alignment/bounds/shift/div/
   bool/enum/unreachable, plus trap-all under `CONFIG_UBSAN_TRAP`.
   `-fsanitize=signed-integer-overflow` appears only under
   `CONFIG_UBSAN_INTEGER_WRAP` (`scripts/Makefile.ubsan:20-27`, consumed via
   `scripts/Makefile.lib:80-81`), which `depends on BROKEN`
   (`lib/Kconfig.ubsan:119-135`) — and `CONFIG_UBSAN_SHIFT` (`:89-95`)
   checks shifts only, irrelevant here. Reproducer configs:
   `CONFIG_UBSAN=y + CONFIG_UBSAN_INTEGER_WRAP=y` (verbose report), or
   `CONFIG_UBSAN=y + CONFIG_UBSAN_TRAP=y` (deterministic trap, poor
   signature on x86 per `lib/Kconfig.ubsan:16-36`). Re-verify against the
   exact test kernel's `.config` before claiming "UBSAN silent ⇒ fixed".
3. **UBSAN operand order**: the report is for the operation as written,
   i.e. `<base> + 2147483647` (e.g. `2 + 2147483647 cannot be represented
   in type 'int'`), not the prior draft's reversed order.

## 4. Reproducer plan (deterministic, guest-only preferred)

### Variant A (preferred — no host image prep, no setfattr dependency)

All as guest root; lower/upper are separately-mounted tmpfs (or an ext4
image mounted directly in guest) so the upper is directly addressable.
Guest busybox may lack `setfattr`, hence the tiny C helper using
`setxattr(2)` — simpler and namespace-exact:

```c
#include <sys/xattr.h>
#include <stdio.h>
int main(int argc, char **argv) {          /* argv[1] = upper index path */
    return setxattr(argv[1], "user.overlay.nlink",   /* match mount opt */
                    "U+2147483647", 12, 0) ? 1 : 0;  /* 12 bytes exactly */
}
```
(Use `"trusted.overlay.nlink"` instead if not mounting with `userxattr`;
guest root has CAP_SYS_ADMIN. The name must match what the overlay looks
up on the upper fs, per §2.2.)

1. `mkdir /lo /up /ovl; mount -t tmpfs tmpfs /lo; mount -t tmpfs tmpfs /up`
2. `echo data > /lo/a; ln /lo/a /lo/b` — lower hardlink, `i_nlink=2`
   (satisfies the :1025 gate for caller 1).
3. `mount -t overlay overlay -o lowerdir=/lo,upperdir=/up,workdir=/up/work,index=on,userxattr /ovl`
4. `echo x > /ovl/a` — triggers copy-up: creates index entry
   `/up/work/index/<hex-fh>` (hardlink to the upper inode) and writes a
   legitimate small `user.overlay.nlink` on it via `ovl_set_nlink_*`.
5. `umount /ovl`; run helper on `/up/work/index/<hex>`
   (same inode as `/up/a`; setting via either name is equivalent, index
   path is the one consulted in the mount-time path). Changing the upper
   while unmounted is the documented-safe window (`overlayfs.rst:675-685`:
   offline upper changes allowed; while-mounted changes are undefined).
6. Remount as step 3, then `stat /ovl/a`. Fresh overlay inode creation →
   `ovl_get_inode` (`inode.c:1281`) → `ovl_get_nlink` → UB at :1043.
   (Cached inodes skip this — remount/eviction is required.)
7. Mount-time variant (also exercises caller 2): after step 5 also
   `rm /up/a` (orphan index, `i_nlink=1`), remount — or simply remount
   after step 5, since `ovl_indexdir_cleanup` runs on mount when an index
   dir exists (`super.c:940-942` → `readdir.c:1334` →
   `ovl_verify_index` → `namei.c:716`). Note `ovl_verify_fh` on the
   origin xattr must pass first (`namei.c:705`), which it does because
   the index entry was kernel-generated in step 4 — another reason not
   to hand-fabricate the image (see Variant B).

Determinism: base is structurally ≥1 in both variants (2 with alias,
1 orphan), `nlink_diff = INT_MAX` always, `:1025` gate always passed.
No race: underlying fs is changed only while overlay is unmounted.

### Variant B (crafted ext4 image for CI, if a persistent artifact is wanted)

A bare `debugfs`-written xattr is **insufficient**: a valid index entry
needs the kernel-generated hex-fh name = encoded lower fh, a matching
`trusted.overlay.origin` xattr on the index inode, and (for caller 1) a
lower hardlink whose fh encodes to that name (`namei.c:660-665,705-712`).
So image prep is two-stage:

1. **Stage 1 (prep VM or privileged CI host, once):** loop-mount the
   fresh ext4 image as `/up`, add `work/`; lower = tmpfs/ext4 dir with
   hardlinked file; mount overlay `index=on`, copy up (§4 steps 3–4),
   unmount overlay, unmount image. This generates the genuine index.
2. **Stage 2 (CI host):** loop-mount image again, `setfattr -n
   trusted.overlay.nlink -v 'U+2147483647' /mnt/up/work/index/<hex>`
   (12 bytes; loop+setfattr preferred — `debugfs ea_set` only as fallback,
   syntax to be validated in CI, not assumed), unmount.
3. **Stage 3 (guest):** attach image as upper/work, mount overlay
   `index=on` over the same-style lower (same fs/UUID/inodes — the origin
   fh must still decode; a copied lower with a different UUID will fail
   verify at `namei.c:705` *before* reaching `ovl_get_nlink`), `stat`.

Variant A avoids stages 1–2 entirely and keeps lower/upper consistent by
construction; recommend A for CI, B only if the harness requires a
prebuilt image.

### Expected signature

With `CONFIG_UBSAN_INTEGER_WRAP=y` (verbose):
```
UBSAN: signed integer overflow
2 + 2147483647 cannot be represented in type 'int'     (1 + ... if orphan)
 fs/overlayfs/inode.c:1043 in ovl_get_nlink
```
via `ovl_get_inode` or `ovl_verify_index`; execution then continues,
wraps negative, `fail:` returns fallback, `stat` succeeds with sane nlink.
With `CONFIG_UBSAN_TRAP=y`: trap/oops at the same line, no verbose text.
Without UBSAN: `pr_warn_ratelimited("failed to get index nlink ...")`
(`inode.c:1051-1052`) and fallback — silent except the warning.

## 5. Fix

Validate the sum, following the in-file precedents: metacopy rejects
bad size/version/len before use (`util.c:1275-1289`), protattr validates
format and warns (`util.c:958-970`), redirect rejects empty/invalid
forms (`util.c:1336-1358`) — and this same parser already validates
prefix/sign and `kstrtoint` range (`inode.c:1034-1040`), missing only the
arithmetic range. `copy_up.c:238` shows the house `check_add_overflow`
idiom. Note parse-time rejection of `nlink_diff > INT_MAX-1` **alone is
insufficient** (`INT_MAX-1 + 2` still overflows) — check the sum:

```c
	nlink = d_inode(buf[0] == 'L' ? lowerdentry : upperdentry)->i_nlink;
	if (check_add_overflow(nlink, nlink_diff, &nlink))
		goto fail;
	if (nlink <= 0)
		goto fail;
```
(Optionally include a `> INT_MAX` sanity guard on the :1042 conversion
for a crafted upper inode whose real `i_nlink` field exceeds INT_MAX —
out of scope for the reproducer; and optionally set `err = -EIO` before
`goto fail` for a clearer log, since `err` is 0 here — existing `fail:`
after `:1045` already prints `err=0`, so this is cosmetic.)
Semantics on wrap-builds are unchanged (overflow → `fail:` → fallback,
caller 2 → orphan), legitimate kernel-written diffs are tiny so nothing
valid is rejected, and the UB disappears on UBSAN builds. Mergeability
unchanged: **3/5** (robustness/UB-only; expect "is it worth it?" pushback,
strengthened slightly by the config caveat in §3.2 — reviewers may ask
which configs actually splat today).

Files read: `findings3/overlayfs-hunt.md` #1; `fs/overlayfs/inode.c`
(`ovl_get_nlink`, `ovl_set_nlink_*`, `ovl_get_inode`),
`fs/overlayfs/namei.c` (`ovl_verify_index`), `fs/overlayfs/util.c`
(xattr table, protattr, metacopy, redirect), `fs/overlayfs/overlayfs.h`,
`fs/overlayfs/readdir.c`/`super.c` (index cleanup reachability),
`include/linux/types.h`, `include/linux/fs.h`, `fs/inode.c` (`set_nlink`),
`lib/kstrtox.c`, `lib/Kconfig.ubsan`, `scripts/Makefile.ubsan`,
`Documentation/filesystems/overlayfs.rst`. Tree untouched; unexecuted.
