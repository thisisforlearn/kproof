# FUSE hunt (fs/fuse) — 2026-12-10

Scope read in full (relevant functions + callers): `fs/fuse/{inode,dir,readdir,dev,
dev_uring,notify,file,ioctl,xattr,cuse,backing,ext_map,iomode,passthrough,poll,
control,req_timeout,acl}.c`, `fs/fuse/{fuse_i,fuse_dev_i,dev,args}.h`,
`include/uapi/linux/fuse.h`, FUSE entries in `MAINTAINERS`. Kernel tree is a
single-commit snapshot (`36727e33d`), so no local history was available.

Duplicate check (2026-12-10):

- syzbot upstream subsystem `fuse` (`https://syzkaller.appspot.com/upstream/s/fuse`):
  exactly 6 open bugs, all `INFO: task hung in …`:
  `do_new_mount (4)` extid `2cb543a665f5f76997cb`,
  `fuse_chan_send` `a531d1b1fb0fa2a75a73`,
  `fuse_conn_destroy (2)` `eede1fb91fb15bbbd5f2`,
  `__fuse_simple_request` `0dbb0d6fda088e78a4d8`,
  `fuse_simple_request` `46fe899420456e014d6b`,
  `fuse_lookup (3)` `b64df836ad08c8e31a47`.
  None matches the candidates below (no refcount/UAF/overflow titles).
- lore/git.kernel.org were Anubis-blocked from this environment on 2026-12-10,
  so a lore duplicate check could **not** be completed; treat duplicate-risk
  scores below as provisional until checked from an unblocked host.

Maintainers (`MAINTAINERS`): FUSE core — Miklos Szeredi, `Supported`,
`git://git.kernel.org/pub/scm/linux/kernel/git/mszeredi/fuse.git`;
IO-URING — Bernd Schubert / Joanne Koong, `Maintained`;
PASSTHROUGH — Amir Goldstein, `Maintained`. Core fixes go to Szeredi.

Threat model used: the daemon is untrusted input (per task). A daemon can
always stall its own mount by not replying; a reportable bug is a kernel
invariant broken on the wire (protocol accounting, overflow/UB, unbounded
kernel-side allocations/sizes), not merely "daemon hangs itself".

---

## 1. Rejected new nodeids leak the daemon's lookup count — and CREATE leaks the file handle

**Confidence: high on code path (95%). Impact: daemon-side nodeid/fh leak per
rejected reply; no kernel UAF/leak. Overall mergeability: 4/5**
(confidence 4, fix-size-ease 5, determinism 5, duplicate-risk 3/provisional,
maintainer-responsiveness 4).

### Evidence

Every successful LOOKUP-like reply that creates/refreshes an inode increments
the kernel's `fi->nlookup` (`fs/fuse/inode.c:538-541`, inside `fuse_iget()`),
and eviction returns exactly that total to the daemon
(`fs/fuse/inode.c:158-161`):

```c
if (fi->nlookup) {
        fuse_chan_queue_forget(fc->chan, fi->forget, fi->nodeid,
                               fi->nlookup);
```

So the kernel's contract is: every daemon lookup increment is eventually
covered by a FORGET. Three rejection paths break that contract because no
inode is ever created, so nothing will ever evict/forget the new nodeid:

**(a) `fs/fuse/dir.c:591-593` (`fuse_lookup_name`)**

```c
err = -EIO;
if (fuse_invalid_attr(&outarg->attr))
        goto out_put_forget;
```

`out_put_forget:` is just `kfree(forget)` — no `fuse_chan_queue_forget()`.

**(b) `fs/fuse/dir.c:1024-1029` (`create_new_entry`, used by mknod/mkdir/
symlink/link)**

```c
err = -EIO;
if (invalid_nodeid(outarg.nodeid) || fuse_invalid_attr(&outarg.attr))
        goto out_put_forget_req;

if ((outarg.attr.mode ^ mode) & S_IFMT)
        goto out_put_forget_req;
```

Again only `kfree(forget)`.

**(c) `fs/fuse/dir.c:896-899` (`fuse_create_open`)** — worse, also leaks `fh`:

```c
err = -EIO;
if (!S_ISREG(outentry.attr.mode) || invalid_nodeid(outentry.nodeid) ||
    fuse_invalid_attr(&outentry.attr))
        goto out_free_ff;      /* fuse_file_free(ff); kfree(forget); */
```

No RELEASE for `outopenp->fh`, no FORGET for `outentry.nodeid`.

### Why this is an oversight, not a design choice (in-tree precedents)

The neighbouring failure paths in the *same functions* do clean up:

- `dir.c:599-605` (`fuse_lookup_name`, `fuse_iget` failure):
  `fuse_chan_queue_forget(…, forget, outarg->nodeid, 1);`
- `dir.c:1031-1035` (`create_new_entry`, `fuse_iget` failure): same queue.
- `dir.c:904-912` (`fuse_create_open`, `fuse_iget` failure) does **both**:
  `fuse_sync_release(NULL, ff, flags);` then
  `fuse_chan_queue_forget(…, outentry.nodeid, 1);`
- `fs/fuse/readdir.c:335-337` (`parse_dirplusfile`): on
  `fuse_direntplus_link()` failure it explicitly calls
  `fuse_force_forget(file, direntplus->entry_out.nodeid)` precisely so the
  daemon's per-entry lookup increment is balanced.

Rejection-before-`iget` is the only path family missing the same treatment.

### Guest trigger (tiny C daemon, `/dev/fuse`)

Common setup: daemon opens `/dev/fuse`, forks, mounts with
`mount(source, mnt, "fuse", 0, "fd=%d,user_id=…,group_id=…")`-style options
(or `fusermount`-equivalent in guest), reads `FUSE_INIT`, replies
`major=7, minor=47, flags=0`. Then, per case:

1. *lookup:* victim does `stat(mnt/blackhole)`. Daemon replies to
   `FUSE_LOOKUP` with `nodeid=42`, `attr.mode=0` (invalid type →
   `fuse_invalid_attr()`, `dir.c:557-560`), `attr.size=0`.
   Kernel: `stat` fails `-EIO`. **Expected on wire:** a `FUSE_FORGET`
   (`nodeid=42, nlookup=1`) follows. **Actual:** none; daemon's
   replies-vs-forgets delta for nodeid 42 stays 1 forever. Repeat the stat
   1000× with fresh nodeids → daemon table grows monotonically.
2. *create:* victim does `open(mnt/f, O_CREAT|O_RDWR)`. Daemon replies to
   `FUSE_CREATE` with `nodeid=43`, `attr.mode=S_IFDIR|0755`, plus
   `fuse_open_out{fh=99}`. Kernel rejects at `dir.c:897`.
   **Expected:** `FUSE_RELEASE fh=99` + `FUSE_FORGET nodeid=43`.
   **Actual:** neither.
3. *mkdir:* victim `mkdir(mnt/d)`, daemon replies `attr.mode=S_IFREG…`
   (type mismatch at `dir.c:1028`). Expected FORGET 44; actual none.

Deterministic signature = daemon-side opcode log: `FORGET` count lags
successful-reply nodeid count by exactly the number of rejections above.

### Fix sketch

On rejection with a *valid, non-root* nodeid
(`nodeid && nodeid != FUSE_ROOT_ID`; root increments are harmless and
forgetting root 1 could underflow a daemon that special-cases root), queue
the already-allocated `forget` link instead of freeing it. For
`fuse_create_open`, first copy `outopenp->fh/open_flags` into `ff`
(cf. `dir.c:901-903`, currently after the check) and call
`fuse_sync_release(NULL, ff, flags)` like the `!inode` path, then queue the
forget. Centralising this as a small helper for the three call sites would
match the `fuse_force_forget()` precedent in readdir.

### Disproof test

Count `FUSE_FORGET`/`FUSE_RELEASE` opcodes in the daemon for N forced
rejections; pre-patch delta = N (nodeids) / N (CREATE fhs), post-patch = 0,
and normal LOOKUP/CREATE/MKDIR flows must not gain extra FORGETs (regression
check: one FORGET per nodeid at evict, no underflow in a libfuse daemon).

---

## 2. `FUSE_INIT` reply: `max_write` is the one unbounded numeric field

**Confidence: high on code (90%), low-medium severity. Overall
mergeability: 3/5** (confidence 4, fix-size-ease 5, determinism 5,
duplicate-risk 3/provisional, maintainer-responsiveness 3 — a "daemon must
not shoot itself" wontfix argument is possible and is the main risk).

### Evidence

`fs/fuse/inode.c:1479-1480` (`process_init_reply`):

```c
fc->max_write = arg->minor < 5 ? 4096 : arg->max_write;
fc->max_write = max_t(unsigned, 4096, fc->max_write);
```

Lower-bounded only. Every sibling INIT field is bounded:
`max_pages` is clamped to the sysctl limit (`inode.c:1391-1394`),
`time_gran` to ≤1e9 (`inode.c:1381-1382`), `max_stack_depth` range-checked
(`inode.c:1439-1441`), `map_alignment` validated (`inode.c:1404-1407`),
`max_background`/`congestion_threshold` capped for unprivileged mounter
(`inode.c:1284-1298`), and `max_readahead` can only shrink `ra_pages`
(`inode.c:1341,1475-1476`).

Two concrete consequences of a daemon reply `max_write=0xFFFFFFFF`:

1. **Legacy `/dev/fuse` reads become impossible.** `fs/fuse/dev.c:1449-1453`:
   ```c
   if (nbytes < max_t(size_t, FUSE_MIN_READ_BUFFER,
                      sizeof(struct fuse_in_header) +
                      sizeof(struct fuse_write_in) +
                      fch->max_write))
           return -EINVAL;
   ```
   On 64-bit, the daemon (e.g. libfuse with a 128 KiB read buffer) gets
   `-EINVAL` on *every* read: no request is ever dispatched, all victim IO
   on the mount hangs. On 32-bit, `size_t` arithmetic wraps
   (`0xFFFFFFFF + ~88` → small), defeating the very check whose comment
   (dev.c:1437-1448) says the buffer must hold "negotiated max_write room".
2. **io_uring:** `fs/fuse/dev_uring.c:317-318` sizes
   `ring->max_payload_sz` from `fch->max_write`, and registration then
   requires `payload->iov_len >= ring->max_payload_sz` (`dev_uring.c:1470`),
   so a huge `max_write` makes ring registration permanently fail
   (`fuse_uring_cmd` even tears `fch->io_uring` down on REGISTER error,
   `dev_uring.c:1702-1707`).

Secondary: the kvec fast path in `fuse_get_user_pages()`
(`fs/fuse/file.c:1627-1640`) bounds a single-segment kernel-iter transfer
only by `min(count, fc->max_write)`; with a huge `max_write` that bound no
longer interacts with `fc->max_pages` the way the user-pages path does.
(CUSE has the same pattern at `fs/fuse/cuse.c:342-343` for both
`max_read`/`max_write`; FUSE scope here is the `/dev/fuse` path.)

### Guest trigger

Daemon replies to `FUSE_INIT` with `major=7, minor=47, max_write=0xFFFFFFFF,
flags=0`, then loops `read(devfd, buf128k, 131072)` logging `errno`.
Victim: `timeout 5 stat mnt/somefile` (or any op generating a request after
mount). **Expected signature (pre-patch):** mount succeeds, daemon's first
post-INIT `read()` returns `-1 EINVAL` repeatedly, victim stalls until
timeout/kill. Post-patch (capped `max_write`): reads succeed and the LOOKUP
is dispatched. On a 32-bit guest the same daemon instead passes the
8 KiB-minimum check with a wrapped bound (observable by reading with an
8192-byte buffer where a sane limit would also pass — the wrap is proven by
code inspection + the 64-bit EINVAL behaviour, not by a crash).

### Fix sketch

Clamp after `max_pages` is finalised, e.g.
`fc->max_write = min(fc->max_write, fc->max_pages << PAGE_SHIFT)` (keeping
the ≥4096 floor), or clamp to an absolute protocol maximum. All request
construction paths are already folio/`max_pages`-capped, so this should be
behaviour-preserving for sane daemons (including virtiofs, which goes
through the same `process_init_reply`).

### Disproof test

Daemon with `max_write=UINT_MAX` as above: pre-patch `read()=-EINVAL`;
post-patch reads succeed and a normal write/read round-trip through the
mount returns correct data, with `fc->max_write` observable as ≤
`max_pages<<PAGE_SHIFT` (e.g. via `/proc/mounts` behaviour of a write
larger than the cap being split by the existing `max_pages` logic).

---

## 3. Daemon-controlled `attr.blksize` reaches a signed `1 << blkbits` shift (UBSan)

**Confidence: high on code (95%), low practical severity. Overall
mergeability: 3/5** (confidence 5, fix-size-ease 5, determinism 4,
duplicate-risk 4/provisional, maintainer-responsiveness 3).

### Evidence

`fs/fuse/inode.c:277-280` (`fuse_change_attributes_common`):

```c
if (attr->blksize)
        fi->cached_i_blkbits = ilog2(attr->blksize);
else
        fi->cached_i_blkbits = inode->i_sb->s_blocksize_bits;
```

`attr->blksize` is a daemon-supplied `u32` (`include/uapi/linux/fuse.h:319`).
`cached_i_blkbits` is `u8` (`fs/fuse/fuse_i.h:266`), so `0x80000000` →
`ilog2` = 31. Both consumers then shift a signed `1`:

- `fs/fuse/dir.c:1409-1414` (`fuse_fillattr`):
  `blkbits = ilog2(attr->blksize); … stat->blksize = 1 << blkbits;`
- `fs/fuse/dir.c:1590` (cached-attr path):
  `stat->blksize = 1 << fi->cached_i_blkbits;`

`1 << 31` is undefined behaviour in C (left shift into the sign bit of a
signed `int`). In-trees consequences: UBSan `shift` splat under
`CONFIG_UBSAN`, and on typical x86-64 codegen the value becomes `INT_MIN`,
sign-extended into `stat->blksize` (`0xffffffff80000000`) returned to
userspace. `fuse_valid_type`/`fuse_valid_size` (`dir.c:546-560`) validate
`mode`/`size` but nothing validates `blksize` (also reachable via
`FUSE_STATX` replies: `dir.c:1434` copies `sx->blksize` into `attr`).

### Guest trigger

Daemon INIT (minor 47) → LOOKUP/GETATTR replies for `/f`:
`attr.mode=S_IFREG|0644, attr.size=0, attr.blksize=0x80000000,
attr_valid=3600`. Victim: `stat mnt/f` (first stat hits `fuse_fillattr`;
a second stat within the timeout hits the cached path at `dir.c:1590`).
**Expected signature:** with UBSan, splat at `dir.c:1414`/`1590`
(`left shift of 1 by 31 places cannot be represented in type 'int'`);
without UBSan, `stat` shows a garbage/huge `st_blksize`
(e.g. Python `os.stat(...).st_blksize` == `0xffffffff80000000` on x86-64).
Repeat with `blksize=0xFFFFFFFF` (also 31) and `blksize=3` (ilog2 truncation
to 1 → reported blksize 2; benign but shows the field is taken raw).

### Fix sketch

Minimal: `1UL << blkbits` at both sites (value is then correct on 32- and
64-bit). Stricter alternative a maintainer may prefer: sanitise in
`fuse_invalid_attr()` — reject non-power-of-two or absurdly large
`blksize`, noting `blksize=0` must stay legal ("use sb default", current
semantics at `inode.c:277-280`).

### Disproof test

Same guest trigger post-patch: no UBSan splat, first and cached `stat`
return identical `st_blksize` (2 GiB for `0x80000000` under the `1UL` fix,
or `-EIO` under the reject-fix — either is a successful disproof of the UB).

---

## 4. (Lower confidence) `FUSE_NOTIFY_INVAL_INODE`: `offset + len` signed overflow

**Overall mergeability: 2/5.** `fs/fuse/inode.c:591-598`
(`fuse_reverse_inval_inode`):

```c
if (offset >= 0) {
        pg_start = offset >> PAGE_SHIFT;
        if (len <= 0)
                pg_end = -1;
        else
                pg_end = (offset + len - 1) >> PAGE_SHIFT;
```

`offset`/`len` are daemon-supplied `int64`s from
`fuse_notify_inval_inode_out` (`notify.c:26-45`), with **no** range check —
unlike the sibling `FUSE_NOTIFY_STORE`/`RETRIEVE` handlers, which reject
`offset >= MAX_LFS_FILESIZE` (`fs/fuse/notify.c:153-154,337-338`) and clamp
with `MAX_LFS_FILESIZE - pos`. `off=LLONG_MAX, len=LLONG_MAX` overflows
signedly at `inode.c:596` (UB; in practice wraps negative, then converts to
a huge `pgoff_t` end — `invalidate_inode_pages2_range` then finds nothing,
so impact is UB/UBSan only). Guest trigger: daemon writes a
`unique=0, error=FUSE_NOTIFY_INVAL_INODE` message with those fields after
INIT; victim need only have the inode looked up. Expected: UBSan
signed-overflow splat at `inode.c:596`. Fix: mirror notify_store (clamp
offset to `MAX_LFS_FILESIZE`, treat overflowing `offset+len` as `pg_end=-1`
i.e. "to EOF", preserving the existing `len<=0` semantics). Included for
completeness; do not cherry-pick ahead of ##1–3.

---

## Investigated and dismissed (no claim)

- **`fuse_dentry_revalidate` increments `nlookup` before the
  invalid-attr/stale check** (`dir.c:437-454`): on inspection this is
  balanced — the daemon did increment its count for that LOOKUP reply, the
  kernel inode (which still exists) carries the increment, and eviction
  (`inode.c:158-161`) returns the true total. Not a leak.
- **`fuse_copy_file_range` oversize reply:** checked,
  `file.c:3109-3112` (`bytes_copied > len → -EIO`).
- **Write replies:** `out.size > count` rejected on sync paths
  (`file.c:771-773,1242-1243,1287-1288`).
- **Readdir parsing:** `namelen`/`reclen` validated before use
  (`readdir.c:136-139,313-316`); cached-parse re-checks under `WARN_ON`
  (`readdir.c:467-472`) on data only the kernel itself cached.
- **FUSE_IOCTL retry iov counts:** separate overflow-safe checks
  (`ioctl.c:361-364`) plus `fuse_verify_ioctl_iov` total-length cap
  (`ioctl.c:75-87`).
- **`dev_uring` `ent_list_request_expired()` NULL `fuse_req`**
  (`dev_uring.c:219-232`): entries enter `ent_w_req_queue` only after
  `ent->fuse_req` is set under `queue->lock` (`dev_uring.c:1128-1130`), and
  `ent_in_userspace` entries lose `fuse_req` only after moving to the commit
  queue; the timeout checker holds `queue->lock`. Fragile invariant, but no
  reachable NULL found — not claimed.
- **INIT `max_background`/`congestion_threshold`:** capped for
  non-`CAP_SYS_ADMIN` mounters (`inode.c:1284-1298`) — the gap in §2 is
  specific to `max_write`.
- **Open-flag/backing-id handling:** passthrough mask and backing-id
  cross-checks present (`iomode.c:177-196`).
