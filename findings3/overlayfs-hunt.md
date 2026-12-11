# overlayfs hunt — findings3 (2026-12-11)

Tree: `D:\bugs-in-linux\linux`, READ-ONLY audit of `fs/overlayfs/**` only.
Hunt brief: UAF/refcount in ovl inode/entry lifetime (copy-up, metacopy, index
xattr, redirect), mount-option parse error paths, hash locking, unchecked
xattr lengths from an untrusted lower/upper image, idmap/xino integer issues.
Benefit classes below are robustness/perf only (no privilege-escalation claims).

## Duplicate check (state: INCONCLUSIVE — main agent must re-verify by browser)

1. `websearch` (4 queries: ovl_get_nlink overflow, casefold_set lowerdir
   replace, ovl_copy_up_file SEEK_DATA, "syzbot overlayfs") — all failed
   HTTP 402 (search integration unavailable).
2. `webfetch https://lore.kernel.org/linux-fsdevel/?q=ovl_get_nlink` —
   **Anubis bot-block page**, no content retrieved.
3. `webfetch https://git.kernel.org/.../log/fs/overlayfs` — Anubis-blocked.
4. DuckDuckGo HTML search — bot challenge page, no results.
5. `https://syzkaller.appspot.com/dashboard/bugs` — 404 via fetch tool.

Therefore **no candidate below is confirmed non-duplicate**. The main agent
must re-run lore + syzbot checks (browser, real Chrome) for the exact
function names before submitting any of these. No candidate was found in the
local tree history available here (`git log` in this checkout is shallow —
single commit visible for overlayfs), so local history could neither confirm
nor refute prior fixes.

---

## Candidate 1 — Signed integer overflow in `ovl_get_nlink()` on crafted index nlink xattr

- **Mergeability: 3/5** (robustness, UBSAN-only impact on normal builds)
- **Benefit class:** robustness (malformed persistent xattr must not UB)

### Code evidence

`fs/overlayfs/inode.c:1008-1054` (`ovl_get_nlink`):

```c
err = ovl_getxattr_upper(ofs, upperdentry, OVL_XATTR_NLINK, &buf, sizeof(buf) - 1); // :1028
...
err = kstrtoint(buf + 1, 10, &nlink_diff);                                            // :1038
...
nlink = d_inode(buf[0] == 'L' ? lowerdentry : upperdentry)->i_nlink;                  // :1042
nlink += nlink_diff;                                                                  // :1043  int + int
if (nlink <= 0) goto fail;                                                            // :1045
```

`buf` is 13 bytes (`inode.c:1014`), so the 12-byte value `"U+2147483647"`
(INT_MAX) fits with the NUL at `buf[12]`. `kstrtoint()` accepts INT_MAX.
Base `i_nlink` is ≥1 (≥2 for a real index inode: upper alias + index link),
so `nlink + nlink_diff` overflows signed `int` — undefined behaviour.
(`"U-2147483648"` + base ≥1 does not overflow; only `+INT_MAX`-side does.)

Callers reaching it with a crafted xattr:
- `inode.c:1280-1283` — new-inode creation in `ovl_get_inode()`
  (`nlink = ovl_get_nlink(ofs, lowerdentry, upperdentry, oip->index, nlink)`).
- `namei.c:711-717` — `ovl_verify_index()` orphan check during mount-time
  index cleanup (`ovl_indexdir_cleanup`, `readdir.c:1300`).

Note the early-out at `inode.c:1025` only skips the read when
`!indexed && lower->i_nlink == 1`; the verify-index caller passes
`indexed=true`, and the overlay-lookup caller is reached precisely for
hardlinked/indexed files, so the crafted xattr is consulted.

Every other ovl xattr parser validates before use (metacopy: size/version/len
checks at `util.c:1275-1289`; protattr bounded loop at `util.c:958-965`);
this parser is the outlier with no range check on the addition.

### Guest trigger (deterministic)

Layout: tmpfs lower `/lo`, tmpfs upper `/up` (mounted separately so the
guest can also access the upper directly — the crafted-upper-image model),
overlay at `/ovl`. All steps run as guest root in a VM; no host interaction.

1. `mkdir /lo /up /ovl; mount -t tmpfs tmpfs /lo; mount -t tmpfs tmpfs /up`
2. `echo data > /lo/a; ln /lo/a /lo/b` (lower hardlink, nlink=2)
3. `mount -t overlay overlay -o lowerdir=/lo,upperdir=/up,workdir=/up/work,index=on,userxattr /ovl`
   (`userxattr` makes the xattr name `user.overlay.nlink`, settable by the
   file owner without CAP_SYS_ADMIN; with trusted xattrs use
   `trusted.overlay.nlink` as root — same code path).
4. `echo x > /ovl/a` — copies up `a`, creates the index entry under
   `/up/work/index/<hex-fh>` sharing the upper inode.
5. Directly on the upper tmpfs: find the index inode (or the upper inode
   `/up/a`) and set the crafted value:
   `setfattr -n user.overlay.nlink -v 'U+2147483647' /up/work/index/<hex>`
   (12 bytes, fits the 13-byte parse buffer).
6. Force a fresh overlay inode creation that consults it: unmount/remount
   (or `echo 2 > /proc/sys/vm/drop_caches`), then `stat /ovl/b` (the other
   hardlink alias — not yet cached) or simply re-open `/ovl/a` after remount.
   Mount-time variant: delete the upper alias directly
   (`rm /up/a`, leaving an orphan index entry with nlink=1) and remount with
   `index=on,nfs_export=on` to reach `namei.c:716` via
   `ovl_indexdir_cleanup()` (requires the origin fh in the index entry name
   to still verify — it does, the inode/xattrs are unchanged).

### Expected signature

With `CONFIG_UBSAN=y`:

```
UBSAN: signed integer overflow
 2147483647 + 2 cannot be represented in type 'int'
CPU: ... fs/overlayfs/inode.c:1043 in ovl_get_nlink
```

On a non-UBSAN build the addition wraps to a negative value, the existing
`nlink <= 0` check at `inode.c:1045` sends it to `fail:` and returns the
fallback — i.e. no crash on release kernels, which is exactly why this is a
hardening/UB fix and not a syzbot-style crasher. State this honestly to
reviewers; the fix is still the standard `check_add_overflow()` pattern used
elsewhere in copy-up (`copy_up.c:238`).

### Fix sketch

```c
nlink = d_inode(buf[0] == 'L' ? lowerdentry : upperdentry)->i_nlink;
if (check_add_overflow(nlink, nlink_diff, &nlink))   // inode.c:1042-1043
    goto fail;
if (nlink <= 0)
    goto fail;
```

(or compute in `long` and range-check before the `int` store; preserve the
current "warn once + return fallback" semantics of the `fail:` path).

---

## Candidate 2 — Stale casefold baseline rejects valid `lowerdir=` replacement (fsconfig)

- **Mergeability: 3/5** (API correctness; small, well-scoped fix)
- **Benefit class:** robustness/correctness of the new mount API

### Code evidence

- Baseline is latched on the first layer parsed and never reset:
  `params.c:331-339` (`ovl_mount_dir_check`):
  ```c
  if (!ctx->casefold_set) {
      ofs->casefold = is_casefolded;
      ctx->casefold_set = true;
  }
  if (ofs->casefold != is_casefolded)
      return invalfc(fc, "case-%ssensitive directory on %s is inconsistent", ...);
  ```
- `lowerdir=` replacement *by design* drops all existing lowers:
  `params.c:534-541` comment ("Any existing lower layers are replaced") and
  `params.c:556` (`ovl_reset_lowerdirs(ctx)` at entry to
  `ovl_parse_param_lowerdir`).
- But the reset (`params.c:517-532`, `ovl_reset_lowerdirs`) clears only
  `lowerdir_all`, per-layer `path`/`name`, `ctx->nr`, `ctx->nr_data`.
  It does **not** clear `ctx->casefold_set` (`params.h:36`) or
  `ofs->casefold` (`ovl_entry.h:96`).

Consequence: within one fs_context, replacing the lowerdir set with layers
of the opposite casefold property is rejected against a baseline established
by layers that no longer exist — in both orders (casefolded→plain and
plain→casefolded). The user cannot correct a mistyped `lowerdir=` before
`FSCONFIG_CMD_CREATE`; they must abandon the fsfd. The same sequence is
reachable via a single monolithic mount string with `lowerdir=` twice.

### Guest trigger

Need one casefold-enabled directory: an f2fs mount with casefold
(`mount -t f2fs -o casefold <img> /cf`, CONFIG_UNICODE) or ext4 with the
casefold feature + encoding; a plain tmpfs dir `/plain` is the non-casefold
counterpart. Upper/work on tmpfs (non-casefold) set last.

Via the new mount API (C program or `mount` helpers using fsopen):

```c
fd = fsopen("overlay", 0);
fsconfig(fd, FSCONFIG_SET_STRING, "lowerdir", "/cf", 0);     // ok, latches casefold=true
fsconfig(fd, FSCONFIG_SET_STRING, "lowerdir", "/plain", 0);  // BUG: -EINVAL
// "case-sensitive directory on lowerdir is inconsistent"
```

Expected: second call succeeds (the first lower set was dropped by design),
then `upperdir=`/`workdir=` on tmpfs + `FSCONFIG_CMD_CREATE` mounts fine.
Also test the reverse order, and the mixed case that must *still* fail:
`upperdir=` (non-casefold) set first, then `lowerdir=/cf` — that one is a
genuine inconsistency in the final config and must remain -EINVAL.

### Fix sketch

In `ovl_parse_param_lowerdir()` after `ovl_reset_lowerdirs(ctx)`
(`params.c:556`), clear the baseline **only when no upper/work layer is
currently latched in the context** (those legitimately pin the baseline):

```c
if (!ctx->upper.dentry && !ctx->work.dentry) {
    ctx->casefold_set = false;
    OVL_FS(fc->s_fs_info)->casefold = false;
}
```

`ctx->upper`/`ctx->work` are `struct path` (`params.h:28-29`) and are only
populated by a successful `ovl_add_layer` (`params.c:394-402`), so the guard
exactly preserves the "upper pins casefold" invariant while allowing pure
lower-set replacement. (An equivalent variant: recompute the baseline from
upper/work inside `ovl_reset_lowerdirs` — but that helper has no `ofs`
parameter today, hence the call-site fix above.)

Honest caveat for reviewers: this only matters to users of the new mount API
(or duplicated `lowerdir=` in one monolithic string) who replace a lowerdir
before creating the mount. It is a correctness papercut, not a security bug;
expect "is this worth it?" pushback, hence 3/5 not higher.

---

## Candidate 3 — Oversized/garbage metacopy xattr not validated on the lookup (`data == NULL`) path

- **Mergeability: 2-3/5** (consistency hardening; low impact, trivial fix)
- **Benefit class:** robustness (untrusted lower image input handling)

### Code evidence

`util.c:1244-1296` (`ovl_check_metacopy_xattr`):

```c
res = ovl_path_getxattr(ofs, path, OVL_XATTR_METACOPY,
                        data, data ? OVL_METACOPY_MAX_SIZE : 0);   // :1253-1254
...
} else if (res < OVL_METACOPY_MIN_SIZE) {                          // :1275 reject too small
    return -EIO;
} else if (data) {                                                 // :1279
    if (data->version != 0) return -EIO;                           // :1280-1284
    if (res != data->len)  return -EIO;                            // :1285-1289
}
return res;                                                        // :1292
```

When `data == NULL` the size query returns the raw xattr size and **no upper
bound or header validation is applied**: a crafted 100-byte
`trusted.overlay.metacopy` (limit `OVL_METACOPY_MAX_SIZE` =
`sizeof(struct ovl_metacopy)` = 68, `overlayfs.h:181-182`) returns 100.
The lookup callers then treat any value > MIN as "has digest":

- `namei.c:303-308` (`ovl_lookup_single`, lower-layer metacopy probe):
  `d->metacopy = err;`
- `namei.c:1376-1380` (upper-via-index probe): `d->metacopy = uppermetacopy = err;`
- `namei.c:1411-1412`: `if (metacopy_size > OVL_METACOPY_MIN_SIZE) ovl_set_flag(OVL_HAS_DIGEST, ...)`

So a garbage oversized/version-mismatched metacopy xattr on an untrusted
lower regular file latches `OVL_HAS_DIGEST` at lookup, while the
data-buffer path (verity validation, `util.c:1407`) rejects the same file
with `-ERANGE`/`-EIO` (100 > 68-byte buffer → `-ERANGE` from
`vfs_getxattr`, or version/len mismatch). Behaviour then depends on whether
`verity=` happens to be enabled — lookup succeeds and the file opens as
metacopy (data taken from the next lower layer / lowerdata redirect) in one
configuration and fails in another, for the same on-disk input. The
too-small case is already rejected uniformly (`util.c:1275-1278`); the
oversized case should be too.

### Guest trigger

1. tmpfs lowers `/lo1`, `/lo2`; tmpfs upper `/up`.
   `echo data > /lo2/f` (real data in the deeper layer);
   `echo meta > /lo1/f` then, as root on the lower tmpfs mount:
   `setfattr -n trusted.overlay.metacopy -v "$(printf 'X%.0s' $(seq 100))" /lo1/f`
   (100 bytes > 68; use `user.overlay.metacopy` + `userxattr` mount option
   to avoid needing trusted-xattr privilege on tmpfs).
2. `mount -t overlay overlay -o lowerdir=/lo1:/lo2,upperdir=/up,workdir=/up/work,metacopy=on /ovl`
3. `cat /ovl/f` — succeeds/fails depending on `verity=`:
   without verity the oversized value is accepted as metacopy (digest flag
   spuriously set); with `verity=on` the open fails `-EIO`/`-ERANGE` from
   the re-read at `util.c:1407`. Expected after fix: lookup itself rejects
   the file with `-EIO` (ratelimited `pr_warn`) in both configurations,
   matching the existing too-small handling.

### Fix sketch

One check in `ovl_check_metacopy_xattr` after the size is known, covering
both branches (`util.c` after :1266):

```c
if (res > OVL_METACOPY_MAX_SIZE) {
    pr_warn_ratelimited("metacopy file '%pd' has too big xattr\n", path->dentry);
    return -EIO;
}
```

(`MIN`..`MAX` with `data == NULL` still returns the size — header fields are
only needed by the verity path, which re-reads with a buffer; the point of
this fix is solely to stop unbounded sizes propagating into
`d->metacopy`/`OVL_HAS_DIGEST`.)

Honest caveat: impact is limited to inconsistent accept/reject of crafted
metacopy xattrs and a spurious in-memory flag (whose only consumer is the
verity check that re-validates). Whoever controls a lower's metacopy xattr
already controls where its data is read from when `metacopy=on` — this is
defence-in-depth/consistency, not a security boundary fix. Hence 2-3/5;
submit only if the main agent judges the one-line consistency fix likely to
be welcomed, or fold it into a broader "validate ovl xattrs" series with
Candidate 1.

---

## Investigated and NOT submitted (evidence checked, no bug found)

- **`ovl_listxattr` escaped-name underflow** (`xattrs.c:124-144`): suspected
  `name_len = slen - prefix_len - ESCAPE_LEN` underflow is unreachable —
  `ovl_is_escaped_xattr` (`xattrs.c:7-17`) uses `strncmp` against the full
  escape prefix, so a match implies `slen ≥ prefix+escape+1` (a shorter
  name.contents mismatch stops at the NUL). The preceding
  `WARN_ON(slen > len)` at :128 guards a non-terminated list from a broken
  underlying fs. Safe.
- **`ovl_obtain_alias` error-path `dput`** (`export.c:311-326`): looked like
  a leak/double-put; traced both callers (`ovl_upper_fh_to_d` :680-681,
  `ovl_lower_fh_to_d` :734-735,754-758) — the `dput(upper)` inside
  `ovl_obtain_alias` consumes exactly the `dget` stored in
  `oip.upperdentry` (:315, ownership transferred by `ovl_inode_init`,
  `inode.c:903`), and callers drop their own decoded reference. Balanced on
  success (new and cached inode), error, and NULL-upper (index) paths. Safe.
- **Mount-time `ofs` double-free** (`super.c:1639-1646` vs `params.c:759-775`):
  `sget_fc` copies `fc->s_fs_info` to the sb and clears the fc copy *before*
  `fill_super` runs (`fs/super.c:852-861`), so `ovl_free()` in the fc sees
  NULL after `ovl_fill_super` frees `ofs`. No double-free. (Checked against
  `fs/super.c`/`fs/fs_context.c` for ownership only.)
- **`ovl_copy_up_file` SEEK_DATA hole arithmetic** (`copy_up.c:329-336`):
  `len -= hole_len` can go negative if a lower fs returns SEEK_DATA beyond
  the stat-size snapshot (racing lower writer — unsupported while mounted —
  or a misbehaving FUSE lower). Next iteration `ovl_verify_area(..., len)`
  rejects `totlen < 0` with `-EIO` (`copy_up.c:236`), so impact is a spurious
  copy-up failure, no memory unsafety. Weakest of the leads; not submitted.
  A clamp (`if (hole_len >= len) break;`) would be a fine rider on an
  unrelated copy-up series but is unlikely to stand alone.
- **xino shifts**: `xinoshift = 64 - xinobits` (`inode.c:862`,
  `readdir.c:545`) is only dereferenced under `xinobits` guards at all call
  sites (`inode.c:874,890-892`, `readdir.c:635,794`); `xino_mode` is bounded
  by construction (`super.c:1209-1225`, initial `BITS_PER_LONG-32` at
  `super.c:1480`). No shift-by-64 reachable.
- **`ovl_get_redirect_xattr` length handling** (`util.c:1326-1370`):
  second getxattr bounded by first size, `kzalloc(res+padding+1)` zero-fill
  guarantees termination; embedded NULs truncate validation/lookup
  consistently with downstream `strlen` use. No overflow found; truncation
  semantics only (attacker must already control the redirect xattr).

## Method note

Files read in full or in relevant part: `xattrs.c`, `namei.c`, `util.c`,
`inode.c`, `copy_up.c`, `dir.c`, `export.c`, `file.c`, `readdir.c`,
`super.c`, `params.c`, `overlayfs.h`, `ovl_entry.h`, `params.h`, `Kconfig`.
Kernel tree was not modified, built, or run; all triggers above are
unexecuted reproducer recipes for the main agent's guest.
