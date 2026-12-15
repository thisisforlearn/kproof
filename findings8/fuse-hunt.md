# FUSE core hunt (fs/fuse: inode, dir, file, dev, readdir) — 2026-12-15

Kernel snapshot: `linux/` 7.4.0-rc6 (`36727e33d`), read-only. Scope files audited
in the relevant reply/lifecycle paths: `fs/fuse/inode.c`, `dir.c`, `file.c`,
`dev.c`, `readdir.c` (+ `fuse_i.h`/`fuse_dev_i.h`/`include/uapi/linux/fuse.h`,
`include/linux/time64.h` for invariants). **Excluded as instructed**: the
rejected-nodeid FORGET leak already submitted by Joanne Koong (wave-2/wave-3),
and the other wave-2 candidates (§4, not re-claimed).

Threat model: daemon is untrusted. A daemon can always stall its own mount;
reportable = kernel invariant broken on the wire (here: the
`timespec64` invariant `0 <= tv_nsec < NSEC_PER_SEC`, `time64.h:97-105`).

## Duplicate gate (2026-12-15)

- **lore.kernel.org/all — checked in real browser** (plain fetch is
  Anubis-blocked; websearch tool returned HTTP 402). Queries and why each is
  not a duplicate:
  - `"mtimensec" fuse` (~220 hits): only the 2022 stable backports of
    "fuse: limit nsec" (origin of the existing clamp in
    `fuse_change_attributes_common`, already in-tree), a statx refactor, and
    unrelated series. No clamp-in-init / fillattr fix.
  - `"Sanitize nsecs" fuse` (21), `fuse_fillattr nsec` (4),
    `fuse writeback_cache mtimensec sanitize` (8), `"fuse_init_inode" mtimensec`
    (65), `"NSEC_PER_SEC-1" fuse_fillattr` (24), `fuse_fillattr tv_nsec` (30):
    none describes sanitising a/m/c nsec in `fuse_init_inode` or
    `fuse_fillattr`. The Wong "implement file attributes mask for statx"
    series hits were opened (latest `[PATCH 2/4]`, 2026-04-29): it only adds
    `STATX_ATTR_*` attributes/attributes_mask copying and still calls
    `fuse_fillattr()` unchanged — no a/m/c nsec clamp.
  - `"fix inode initialization race"` (Birthelmer v2/v3, Mar–Apr 2026):
    opened v3 — it only defers `unlock_new_inode()` in `fuse_iget()`. That
    part is **already in this snapshot** (`inode.c:522-546`); it does not
    touch timestamps. Nearby but not a duplicate of either candidate below.
- **syzbot** `upstream/s/fuse` re-fetched 2026-12-15: same 6 open
  `INFO: task hung in …` bugs (`do_new_mount`, `fuse_chan_send`,
  `fuse_conn_destroy`×2, `__fuse_simple_request`, `fuse_simple_request`,
  `fuse_lookup`×3). None is a timestamp/nsec title.
- **Patchwork: UNVERIFIED (blocked).** Direct fetch returned Anubis on
  2026-12-15. The 2026-12-11 enumeration (findings3/fuse-forget.md) found
  no FUSE project among 126 projects, so Patchwork neither confirms nor
  refutes; lore is authoritative for fuse-devel. Duplicate-risk scores are
  provisional on Patchwork only.

Maintainer: Miklos Szeredi (FUSE core, `Supported`).

---

## 1. New writeback-cache inode permanently stores invalid mtime/ctime nsec

**Overall: 4/5** (code confidence 5, fix ease 5, determinism 5,
duplicate-risk 4 — lore/syzbot clear, Patchwork unverified — maintainer 3:
the "broken daemon" objection is possible, but see the in-tree precedent).

### Evidence (re-read confirmed)

`fuse_init_inode()` copies daemon nsec into the inode **unclamped**
(`fs/fuse/inode.c:415-416`):

```c
inode_set_mtime(inode, attr->mtime, attr->mtimensec);
inode_set_ctime(inode, attr->ctime, attr->ctimensec);
```

`inode_set_mtime()` just stores sec/nsec (`include/linux/fs.h:1664-1670`),
no clamp. For a *new* inode, `fuse_iget()` calls this first
(`inode.c:522-528`), then `fuse_change_attributes_i()` (`inode.c:543`).

The existing sanitisation lives in `fuse_change_attributes_common()`
(`inode.c:244-256`, "Sanitize nsecs") — but it only *writes* mtime/ctime
back when the field is not in `cache_mask`:

```c
attr->mtimensec = min_t(u32, attr->mtimensec, NSEC_PER_SEC - 1);   // :246
...
if (!(cache_mask & STATX_MTIME))
        inode_set_mtime(inode, attr->mtime, attr->mtimensec);      // :251-253
```

With `FUSE_WRITEBACK_CACHE` negotiated, `fuse_get_cache_mask()` returns
`STATX_MTIME|STATX_CTIME|STATX_SIZE` for regular files
(`inode.c:304-312`). `fuse_change_attributes_i()` then **backfills** the
attr from the inode (`inode.c:334-341`,
`attr->mtimensec = inode_get_mtime_nsec(inode)` — i.e. the raw init value),
the common helper clamps only its local copy, and the `cache_mask` skip at
`inode.c:251-255` means the clamped copy is never stored. Net effect: the
inode keeps `tv_nsec = daemon u32` (e.g. 4000000000; on 32-bit the
u32→`long` conversion in `inode_set_mtime` is even negative). Every later
refresh repeats the same backfill/skip, so the invalid timespec persists
for the inode's life, and is served by the cached-attr path
(`generic_fillattr`, `dir.c:1586-1590`) and propagated by
`fuse_fill_attr_from_inode()` into submount roots (`inode.c:1657-1662`).

Non-writeback mounts are fine (mask=0 → clamped value stored, overwriting
init), as are non-regular inodes (mask=0). Atime is always stored clamped
(`inode.c:249`) — only mtime/ctime have the init-store + cache-mask skip.

### Guest trigger (custom `/dev/fuse` daemon, no libfuse)

Daemon: INIT reply `major=7, minor=47, flags=FUSE_WRITEBACK_CACHE`
(plus `FUSE_ASYNC_READ|FUSE_BIG_WRITES|FUSE_MAX_PAGES` as usual;
`max_write=131072`, `max_pages=256`). Root GETATTR: dir, nsec=0. Then
victim `statx(mnt/f, …)` (or `os.stat`): LOOKUP reply for `f`:
`nodeid=42, generation=0, attr_valid=3600, attr{mode=S_IFREG|0644,
size=0, ino=42, nlink=1, atimensec=0, mtimensec=4000000000,
ctimensec=4000000000}` (`fuse_invalid_attr` at `dir.c:557-560` checks only
type/size, so this passes).

Pre-patch signature: `stat` returns `st_mtime_ns % 1_000_000_000 ==
4000000000` (i.e. `st_mtime_ns != sec*10**9 + nsec` with nsec ≥ 1e9;
Python `os.stat().st_mtime_ns` exposes it directly), and a second forced
statx after `attr_valid` expiry (GETATTR refresh, still writeback) shows
the same invalid component. Post-patch: nsec component ≤ 999999999.

Deterministic, single-threaded, no race needed. Feasibility: high —
~250-line raw daemon as in findings3 §4, only the INIT flags and two
attr words differ from a normal daemon.

### Fix sketch

Clamp at init, mirroring the common helper, e.g. in `fuse_init_inode()`:

```c
inode_set_mtime(inode, attr->mtime,
                min_t(u32, attr->mtimensec, NSEC_PER_SEC - 1));
inode_set_ctime(inode, attr->ctime,
                min_t(u32, attr->ctimensec, NSEC_PER_SEC - 1));
```

(Equivalently clamp all three nsec fields on `attr` in the new-inode
branch of `fuse_iget()` before `fuse_init_inode()`. Atime is not set by
init, but clamping it there too keeps one sanitisation point.)
Disproof: same daemon above; both first (LOOKUP-created) and refreshed
(GETATTR) stats return nsec < 1e9, and a normal writeback-cache
read/write round-trip still works.

Precedent against a wontfix: the kernel already decided daemon nsec must
be limited ("fuse: limit nsec", stable-backported 2022, in-tree comment
"Sanitize nsecs" `inode.c:244`); this is completing that decided policy
on the one store path it missed, not new policy.

---

## 2. `fuse_fillattr()` returns unclamped a/m/c nsec when attributes are not applied

**Overall: 3/5** (code confidence 5, fix ease 5, determinism 4,
duplicate-risk 4/provisional as above, maintainer 3 — transient-only
impact, no stored corruption).

### Evidence

`fuse_fillattr()` copies all three nsec fields raw (`fs/fuse/dir.c:1400-1405`).
Its callers rely on `fuse_change_attributes()` having clamped the attr
**in place** (`inode.c:245-247`) before the call:

- `fuse_do_getattr()`: change then fillattr (`dir.c:1534-1538`).
- `fuse_do_statx()`: change (only if full `STATX_BASIC_STATS` mask,
  `dir.c:1482-1485`) then fillattr (`dir.c:1491`). Note btime *is*
  clamped at the call site (`dir.c:1490`) — a/m/c are the odd ones out.

But `fuse_change_attributes_i()` can return **before** the clamp/store
(`inode.c:343-347`) when the reply is stale
(`fi->attr_version > attr_version` captured pre-request, `dir.c:1508,1446`)
or `FUSE_I_SIZE_UNSTABLE` is set (truncate/writeback in flight). The
caller then still fills the user's `kstat` from the raw reply. Two
deterministic daemon-orchestrated triggers, no kernel race luck needed —
the daemon controls reply ordering by `unique`:

1. **Stale-version / unstable**: victim thread A stats `/f` (GETATTR held
   by daemon); thread B's stat completes first (bumps `fi->attr_version`)
   — or thread A truncates `/f` and the daemon delays the SETATTR reply
   (sets `SIZE_UNSTABLE`, `dir.c:2225`). Daemon then completes A's GETATTR
   with `mtimensec=4000000000`. `fuse_do_getattr` → change early-returns
   → `fuse_fillattr` returns `tv_nsec=4000000000` in A's stat result.
2. **Partial statx mask**: victim calls `statx(AT_SYMLINK_NOFOLLOW, mask
   incl. BTIME|MTIME)` (takes the `FUSE_STATX` path); daemon replies
   `sx.mask = STATX_TYPE|STATX_MTIME|STATX_BTIME` (not full BASIC_STATS,
   so no `fuse_change_attributes` at `dir.c:1482`) with
   `mtime.tv_nsec=4000000000`. Result mask includes MTIME
   (`dir.c:1488`), user sees the invalid nsec; btime in the same reply is
   clamped (`dir.c:1490`), proving the intended invariant.

Stored inode state is *not* corrupted here (change was skipped), so this
is weaker than §1 — but `statx(2)`/`stat(2)` handing userspace a
`timespec` with `tv_nsec ≥ 1e9` breaks the kernel's own ABI invariant
and any consumer that does `timespec64_to_ns()`-style arithmetic on it.

### Fix sketch

Clamp inside `fuse_fillattr()` itself (one place, covers both callers
and partial-mask/stale paths):

```c
stat->atime.tv_nsec = min_t(u32, attr->atimensec, NSEC_PER_SEC - 1);
stat->mtime.tv_nsec = min_t(u32, attr->mtimensec, NSEC_PER_SEC - 1);
stat->ctime.tv_nsec = min_t(u32, attr->ctimensec, NSEC_PER_SEC - 1);
```

This is independent of §1's fix (different store vs. return path) but
both belong in one "sanitise daemon timestamps everywhere" patch.
Disproof: both triggers above return nsec < 1e9 post-patch; btime and
full-mask GETATTR behaviour unchanged.

---

## 3. Investigated, no claim (re-read confirmed)

- **Request lifecycle / abort (`dev.c`)**: traced `fuse_chan_abort`
  (`dev.c:2030-2103`), `fuse_dev_do_read` io-list window
  (`dev.c:1503-1553`), `fuse_dev_do_write` locked path (`dev.c:1812-1871`),
  `fuse_chan_resend` (`dev.c:1669-1719`), `fuse_dev_release`
  (`dev.c:2115-2151`). Locked io requests are skipped by abort and ended
  by the copying thread; the `FR_PRIVATE` extra ref (`dev.c:2061-2064`)
  keeps the req alive until the copier's `fuse_request_end`. The
  `WARN_ON(!list_empty(&fpq->io))` at `dev.c:2130` is unreachable: any
  op holding a mid-copy `fpq->io` entry holds an `fput` on that struct
  file, so its release cannot run concurrently; a sibling clone has its
  own pq. No UAF claim. (The Oct-2026 processing-install serialization
  patch and Wong's flush-RELEASE-before-DESTROY patch are in-flight
  lore series in this area — checked, excluded as duplicates-in-flight.)
- **Readdir parsing (`readdir.c`)**: `namelen` is checked
  (`> FUSE_NAME_MAX → -EIO`) before any use of `reclen`/name
  (`readdir.c:135-141`, `:311-318`); the 32-bit `FUSE_DIRENT_SIZE` wrap is
  computed but never used. Cached-parse `WARN_ON` re-checks
  (`readdir.c:467-472`) operate on kernel-cached data. `off` cookies are
  opaque by protocol; no monotonicity assumption is made by the kernel
  beyond passing the cookie back.
- **Readdir cache vs `FUSE_NOTIFY_INVAL_INODE`**: `offset<0` is
  attr-only invalidation by protocol (`inode.c:591-598`); with
  `offset>=0` the cache folios are removed and the cached reader
  self-resets (`readdir.c:601-607`). Epoch/mtime/iversion revalidation
  at pos 0 (`readdir.c:550-558`) is the documented design
  (`Documentation/filesystems/fuse/fuse-caches.rst:132-134`). No claim.
- **Copy-file-range mmap race** (`file.c:3056-3068`): the in-code comment
  already acknowledges the launder-before-drop limitation and sketches
  the `invalidate_lock` fix — known/documented, not claimed as new.
  Oversize reply is validated (`file.c:3109-3112`); `pos_out+bytes`
  arithmetic is bounded by VFS `rw_verify_area`/`s_maxbytes` checks.
- **Other reply parsers**: write oversize checked (`file.c:771-773,
  1242-1243, 1287-1288`); `fuse_lseek` goes through `vfs_setpos`
  clamping (`file.c:2717`); GETLK ranges validated (`file.c:2517-2519`);
  `fuse_bmap`/`fuse_statfs` daemon fields are copied to userspace only,
  no kernel arithmetic (`file.c:2653-2681`, `inode.c:659-671`);
  short-read size-shrink guards are unreachable-overflow-safe given
  `MAX_RW_COUNT` and iomap clipping to `i_size ≤ LLONG_MAX`.

## 4. Excluded prior candidates (not re-claimed)

Wave-2 (`findings2/fuse-hunt.md`): FORGET/`fh` leak on rejected entry_out
(now Koong's submitted series, `findings3/fuse-forget.md`); unbounded
INIT `max_write` (`inode.c:1479-1480`); `attr.blksize → 1<<31` UB
(`dir.c:1414,1590`, `inode.c:277-278`); `FUSE_NOTIFY_INVAL_INODE`
`offset+len` overflow (`inode.c:596`). All still present in this
snapshot; none re-scored here — §1/§2 are distinct fields/paths
(a/m/c nsec store+return) from the blksize item.
