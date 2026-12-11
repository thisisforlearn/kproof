# FUSE rejected-nodeid FORGET leak — verification (2026-12-11)

Prior candidate: `findings2/fuse-hunt.md` §1 (mergeability 4/5, lore blocked).
Kernel READ-ONLY at `D:\bugs-in-linux\linux`; this file is the only write.

## Verdict: DROP — exact duplicate already on the list

**An existing patch covers all three sites (LOOKUP, CREATE/TMPFILE incl. the
`fh` RELEASE, and MKNOD/MKDIR/SYMLINK/LINK via `create_new_entry`). Do not
submit a new patch for this candidate.**

- Joanne Koong, `[PATCH v1 01/13] fuse: fix missing forget requests in error paths`,
  2026-04-24, patch 1/13 of "fuse: dir.c cleanups" to miklos@szeredi.hu +
  fuse-devel@lists.linux.dev:
  https://lore.kernel.org/all/20260424011646.457682-2-joannelkoong@gmail.com/
  Cover letter: https://lore.kernel.org/all/20260424011646.457682-1-joannelkoong@gmail.com/
- Commit message (verbatim): *"If the server returned a valid nodeid but
  invalid attributes, the kernel needs to send a forget request to tell the
  server to release its reference, else this leads to server-side leaks.
  These paths only trigger with a misbehaving server returning invalid
  attributes, so the real-world impact is minimal, but forgets should be
  sent."* `fs/fuse/dir.c | 52 ++++---, 31 insertions, 21 deletions`.

The bug itself is **confirmed present in this snapshot** (§2), so the DROP is
purely "already patched upstream-in-review", not "not a bug". No commit with
this title is in `mszeredi/fuse.git` or torvalds/linux (cgit log-grep, §1),
and the snapshot still has the pre-patch code (no `out_queue_forget`/`out_forget`
label anywhere in `fs/fuse/dir.c`).

---

## 1. Duplicate check (2026-12-11, decisive)

Tooling note: plain `webfetch` of lore.kernel.org / patchwork.kernel.org /
git.kernel.org returns an Anubis PoW page (same block as the prior hunt);
`websearch` failed HTTP 402. The lore/git/patchwork checks below were done in
the real browser (PoW solved automatically, read-only tabs, closed after).
syzbot was fetched directly.

### Lore (lore.kernel.org/all)

Queries run: `fuse forget nodeid invalid`; exact-title
`"fix missing forget requests in error paths"` (**6 results, all Koong v1
thread** — patch, cover, Amir reply, Koong replies; no v2+ found);
`"send forget req when lookup outarg is invalid"` (5 results, §1.1 below);
`fuse_invalid_attr_ftype` (2 results: Amir's suggestion + Koong's reply only);
`"out_queue_forget"` (12 results; only hit for this fix is Koong v1 01/13 and
its 02/13 follow-on cleanup, plus an unrelated passthrough series reusing the
label name in May 2026).

Koong thread state:

- 2026-04-24 01:16 UTC: v1 00/13 + 01/13 posted ("no functional changes
  intended (except for the first patch)").
- 2026-04-24 08:18 UTC: **Amir Goldstein reviews 01/13 constructively** — no
  objection to the fix itself; suggests hiding the repeated validation behind
  `fuse_invalid_attr_ftype(&outarg.attr, mode & S_IFMT)`:
  https://lore.kernel.org/all/aesnPUrYPZD1SrZv@amir-ThinkPad-T480/
- 2026-04-24 17:43 UTC: **Koong: "I will add this helper"** (i.e. a v2 was
  intended): https://lore.kernel.org/all/CAJnrk1ab_9F2=nmmciXdCLVBVTfV27tPKGbUq-PX8MFteO9_8A@mail.gmail.com/
- No Miklos reply in the thread overview; exact-title and helper-name searches
  find no v2 as of 2026-12-11. Git log-grep for `missing forget` in both
  `git.kernel.org/.../mszeredi/fuse.git` and `.../torvalds/linux.git` returned
  **zero commits** (header row only) — i.e. not merged into either tree, hence
  also not into this snapshot. Status: **posted, reviewed, unmerged/in-flight**.

### 1.1 Predecessor patch (same bug, NAKed — mergeability warning)

Zhang Tianci (Bytedance), Feb 2026, same three sites (LOOKUP-only by title,
but the diff also touches `fuse_create_open` and `create_new_entry`):

- v1: https://lore.kernel.org/all/20260202120023.74357-1-zhangtianci.1997@bytedance.com/
- v2: https://lore.kernel.org/all/20260226125001.16287-1-zhangtianci.1997@bytedance.com/

Miklos Szeredi **NAKed v2** on 2026-02-27
(https://lore.kernel.org/all/CAJfpeguobO4UHmb1n+zQUMrSCH0FYh6DLAWNfGYNj29iX9Pxjg@mail.gmail.com/):

> "These are cases when the fuse daemon is broken anyway. Keeping it working
> does not make much sense, and adds complexity to the kernel. So NAK unless
> there's a use case which explains why this would be a good thing."

Difference vs Koong v1: Koong is a FUSE co-maintainer (io_uring FUSE), her
patch is framed as part of a maintainer-requested dir.c cleanup series, and
the only review (Amir) was constructive about shape, not existence. Still,
Miklos is the core maintainer and has not (visibly) blessed 01/13 — the
"broken daemon" objection is the live risk for the patch, and would equally
apply to any resubmission of this candidate.

### Patchwork

No FUSE tracking project exists to search: enumerating all **126 projects**
via `patchwork.kernel.org/api/1.1/projects/` (2026-12-11) yields no
fuse/fuse-devel project, and the current Patchwork UI (v3.4.0a0-korg-2026111901)
has no working global `/search/` route (404). API list filters (`name=`,
`msgid=`) are ignored by this instance (return unfiltered oldest patches).
Conclusion: fuse-devel is lore + maintainer-tree workflow only; patchwork
neither confirms nor refutes — lore is the authoritative check here.

### syzbot

Re-fetched `https://syzkaller.appspot.com/upstream/s/fuse` 2026-12-11:
same **6 open bugs**, all `INFO: task hung in ...` — `do_new_mount (4)`,
`fuse_chan_send`, `fuse_conn_destroy (2)`, `__fuse_simple_request`,
`fuse_simple_request`, `fuse_lookup (3)`. None is a refcount/leak title; no
syzbot coverage of this candidate either way.

---

## 2. Mechanism re-verification (snapshot, all confirmed)

Protocol accounting: every successful `fuse_entry_out` reply makes the daemon
increment its per-nodeid lookup count; the kernel eventually balances it with
`FUSE_FORGET(nodeid, nlookup)` — at inode eviction from the total carried on
the inode (`fs/fuse/inode.c:158-161` in `fuse_evict_inode`):

```c
if (fi->nlookup) {
        fuse_chan_queue_forget(fc->chan, fi->forget, fi->nodeid,
                               fi->nlookup);
```

`fi->nlookup++` happens **only inside `fuse_iget()`** (`fs/fuse/inode.c:538-541`,
also `dir.c:446` revalidate and `readdir.c:226` readdirplus-refresh, both on
already-existing inodes). So any rejection *before* `fuse_iget()` orphans the
daemon's increment forever — no inode exists to evict.

Each of the three functions pre-allocates a `fuse_forget_link` before sending
the request (`fuse_alloc_forget()`, `fs/fuse/dev.c:235-238`). On success the
pre-allocation is simply `kfree()`d, because the inode carries its *own*
`fi->forget` (allocated in `fuse_alloc_inode`, `inode.c:99`) for the eventual
evict-forget. `fuse_chan_queue_forget(chan, forget, nodeid, nlookup)`
(`dev.c:587-596`) sets `forget_one.{nodeid,nlookup}` and hands ownership of
the link to the queue (`fuse_dev_queue_forget`, `dev.c:240-252`, frees it if
disconnected) — i.e. the pre-allocation exists precisely so the error path
can queue a forget without allocating. The bug is that the rejection paths
`kfree()` it instead.

### (a) LOOKUP — `fuse_lookup_name()` (`fs/fuse/dir.c:562-613`)

Request built by `fuse_lookup_init(&args, nodeid, name, outarg)`
(`dir.c:364-380`, opcode `FUSE_LOOKUP`, parent nodeid via `get_node_id(dir)`,
`fuse_i.h:887-890`). Daemon's *new* nodeid comes back in `outarg->nodeid`.

- Error reply / `nodeid==0` (`dir.c:588-589`): `goto out_put_forget` — **correct**,
  no node was created (error replies and 0-means-ENOENT don't increment).
- Rejection (`dir.c:591-593`): `err = -EIO; if (fuse_invalid_attr(...)) goto out_put_forget;`
  where `fuse_invalid_attr` = bad type or `size > LLONG_MAX` (`dir.c:546-560`).
  **Bug**: valid nonzero nodeid, invalid attr → `kfree(forget)` only.
- Precedent in same function (`dir.c:599-606`): `fuse_iget` failure →
  `fuse_chan_queue_forget(fm->fc->chan, forget, outarg->nodeid, 1); goto out;`

### (b) CREATE/OPEN — `fuse_create_open()` (`dir.c:827-940`) — also leaks `fh`

Used by `FUSE_CREATE` (`fuse_atomic_open`, `dir.c:970`) and `FUSE_TMPFILE`
(`fuse_tmpfile`, `dir.c:1114-1115`). Two out-args: `fuse_entry_out outentry`
and `fuse_open_out` reached via `outopenp = &ff->args->open_outarg`
(`dir.c:881-885`) — the daemon's `fh` is already sitting in `ff`'s storage
before the reply is even validated.

- Rejection (`dir.c:896-899`): `!S_ISREG(mode) || invalid_nodeid(nodeid) ||
  fuse_invalid_attr(...)` → `goto out_free_ff` → `fuse_file_free(ff)` +
  `kfree(forget)` (`dir.c:934-937`). `fuse_file_free` is just two `kfree`s
  (`file.c:85-89`) — **no `FUSE_RELEASE` for `outopenp->fh`, no FORGET**.
  `ff->fh/ff->nodeid/ff->open_flags` are only copied from `outopenp` *after*
  the check (`dir.c:901-903`), which is why the wire release can't happen.
- Precedent (`dir.c:904-912`, `fuse_iget` failure): fields already copied, then
  `flags &= ~(O_CREAT|O_EXCL|O_TRUNC); fuse_sync_release(NULL, ff, flags);`
  followed by `fuse_chan_queue_forget(..., outentry.nodeid, 1);`.
  `fuse_sync_release` → `fuse_prepare_release` builds the release from
  `ff->fh`/`ff->nodeid` (`file.c:343,349`) and `fuse_file_put(sync=true)`
  sends it synchronously (`file.c:118-120,422-428`).

### (c) MKNOD/MKDIR/SYMLINK/LINK — `create_new_entry()` (`dir.c:988-1058`)

Shared helper for `FUSE_MKNOD` (`dir.c:1090`, incl. plain `.create` via
`fuse_create`→`fuse_mknod`, `dir.c:1099-1103`), `FUSE_MKDIR` (`dir.c:1144,1150`,
mode `S_IFDIR`), `FUSE_SYMLINK` (`dir.c:1160,1167`, `S_IFLNK`), `FUSE_LINK`
(`dir.c:1362-1368`, mode = existing inode's `i_mode`).

- Rejections (`dir.c:1024-1029`): `invalid_nodeid(outarg.nodeid) ||
  fuse_invalid_attr(...)` and `(outarg.attr.mode ^ mode) & S_IFMT` both
  `goto out_put_forget_req` → `kfree(forget)` only (`dir.c:1053-1057`).
  **Bug** for valid nonzero/non-root nodeids.
- Precedent (`dir.c:1031-1036`): `fuse_iget` failure →
  `fuse_chan_queue_forget(fm->fc->chan, forget, outarg.nodeid, 1); return ERR_PTR(-ENOMEM);`

### Cross-check precedent: readdirplus

`parse_dirplusfile()` explicitly balances any entry it fails to link:
`fuse_force_forget(file, direntplus->entry_out.nodeid)` (`fs/fuse/readdir.c:335-337`),
whose helper sends a forced `FUSE_FORGET` with `nlookup=1` (`readdir.c:277-296`;
note: it allocates a fresh request rather than reusing a pre-allocated link —
the dir.c precedents above are the closer model). Same intent, fourth site.

### Why error replies (`-EIO` in header) are NOT the trigger

If the daemon replies with header `error=-EIO`, `fuse_simple_request` returns
the error and the kernel never looks at an entry_out — the daemon must not
have incremented its count for an error reply. The leak needs a **successful**
reply (`error=0`) carrying a fresh nodeid whose attr/type the kernel then
rejects locally and converts to `-EIO`. (This corrects a literal reading of
the task's "reply -EIO/ENOENT" daemon sketch — see §4.)

---

## 3. Fix design (= Koong v1 01/13, mapped onto this snapshot)

DROP means: no new patch. For the record / for commenting on Koong's thread,
the existing patch's design against snapshot lines is:

**`fuse_lookup_name` (`dir.c:591-606`)** — retarget the invalid-attr goto to a
new `out_queue_forget:` label (`fuse_chan_queue_forget(..., outarg->nodeid, 1)`)
shared with the existing `fuse_iget`-failure path; `out_put_forget` (`kfree`)
remains only for the error-reply/zero-nodeid path. Note Koong queues even for
root nodeid 1 here (nodeid≠0 already guaranteed at `dir.c:588`): protocol-wise
that balances the daemon's +1 for that reply against the root inode's own
separate synthetic count (`fuse_iget(FUSE_ROOT_ID,...)` at mount,
`inode.c:1082`), so it is defensible; a `nodeid != FUSE_ROOT_ID` guard is the
conservative alternative if Miklos prefers. Tests should use nodeid ≥ 2 where
all variants agree.

**`fuse_create_open` (`dir.c:896-912`)** — split the check: `invalid_nodeid()`
first (`goto out_free_ff`, unchanged), then copy
`ff->fh/outopenp->fh, ff->nodeid, ff->open_flags` (snapshot `dir.c:901-903`)
*before* the `!S_ISREG || fuse_invalid_attr` check, which goes to a new
`out_forget:` label shared with the iget-failure path:
`flags &= ~(O_CREAT|O_EXCL|O_TRUNC); fuse_sync_release(NULL, ff, flags);`
**then** `fuse_chan_queue_forget(..., outentry.nodeid, 1);`
Snapshot adaptation is trivial (context differs only in
`fuse_dentry_set_epoch(entry, epoch)` at `dir.c:914` vs the patch-base
`entry->d_time = epoch`).
Refcount/order argument: no inode was created, so nothing will ever
`iput`/evict to send the forget, and `ff` has refcount 1 with no inode
(`fuse_sync_release(NULL, ...)` is the existing error-path contract,
`file.c:325-330,355-358`). RELEASE must go first (synchronous, consumes
`ff->fh/ff->nodeid`) before the FORGET frees the daemon's node that the
release references.
*Residual nit vs Zhang v2:* for `invalid_nodeid` (0 or root) with a valid
`fh`, Koong v1 still `goto out_free_ff` without RELEASE; Zhang v2 did release.
Sending `FUSE_RELEASE` with nodeid 0/1 is itself questionable, so this is a
comment-thread nit, not a blocker or a separate candidate.

**`create_new_entry` (`dir.c:1024-1036`)** — same split: `invalid_nodeid()`
→ `out_put_forget_req` (unchanged); `fuse_invalid_attr || type-mismatch` →
new `out_forget:` (`fuse_chan_queue_forget(..., outarg.nodeid, 1); return
ERR_PTR(err);`), shared with the iget-failure path. `invalid_nodeid()` is
`!nodeid || nodeid == FUSE_ROOT_ID` (`fuse_i.h:892-895`,
`FUSE_ROOT_ID` = `include/uapi/linux/fuse.h:299`), so this exactly encodes
"queue iff a fresh, non-root nodeid was returned" with no extra guard.
Amir's review suggestion (a `fuse_invalid_attr_ftype(attr, mode & S_IFMT)`
helper) and Koong's agreement are the expected v2 shape; no snapshot code
change needed beyond the label split above.

No new allocation, no new locking, no `iput` anywhere: the pre-allocated
`forget` link is consumed instead of freed, exactly as the three existing
iget-failure precedents already do.

---

## 4. CI daemon design (for testing Koong's patch; ~1 file, no libfuse)

Correction to the brief: the daemon must reply **success (`error=0`) with a
malformed `fuse_entry_out`** (and, for CREATE, a `fuse_open_out`), *not*
header `-EIO`/`-ENOENT` — error replies don't increment the daemon count and
exercise none of the buggy paths (§2).

Minimal raw-`/dev/fuse` guest program (single C file, ~250-350 lines,
honest estimate: framing is trivial; the fiddly parts are mount handshake
ordering and LOOKUP-before-opcode sequencing — budget ~1-2 h to write,
half a day to debug in-guest; dependency-free beats libfuse here because
libfuse's own nodeid accounting would mask the thing being measured):

```c
// fd = open("/dev/fuse", O_RDWR); if (fork()==0) {
//   mount("fuse", mnt, "fuse", 0, "fd=<fd>");      // blocks until INIT reply
//   <victim child: stat/mnt/blackhole, open(mnt/f,O_CREAT|O_RDWR),
//                  mkdir(mnt/d), mknod(mnt/n,S_IFREG|0644,0); signal done via pipe>
// } else { loop { read(fd, buf, 131072); switch (opcode) ... } }
```

- Read buffer ≥ `FUSE_MIN_READ_BUFFER` (8192, `fuse.h:731`); use 128 KiB and
  reply INIT with `max_write=131072` to stay consistent.
- `FUSE_INIT` (26): reply `error=0`, `fuse_init_out{major=7, minor=47,
  flags=0}` (`fuse.h:293-296` version; caps at the kernel's 47). flags=0
  keeps `no_create/no_open/no_tmpfile` false so CREATE/TMPFILE are exercised.
- `FUSE_GETATTR` (3, incl. root): reply `fuse_attr_out` with
  `mode=S_IFDIR|0755` for nodeid 1, else `-ENOENT`.
- Per-test-name state machine (VFS may LOOKUP first): name `blackhole` →
  LOOKUP reply entry_out{nodeid=42, generation=0, timeouts=0, attr.mode=0}
  (invalid type → `dir.c:592`); names `f`/`d`/`n` → LOOKUP reply nodeid=0
  (ENOENT), then:
  - `FUSE_CREATE` (35): entry_out{nodeid=43, attr.mode=S_IFDIR|0755} +
    open_out{fh=99, open_flags=0} → rejection at `dir.c:897`.
  - `FUSE_MKDIR` (9): entry_out{nodeid=44, attr.mode=S_IFREG|0644} → type
    mismatch at `dir.c:1028` (expected `S_IFDIR`, `dir.c:1150`).
  - `FUSE_MKNOD` (8): entry_out{nodeid=45, attr.mode=S_IFDIR|0755} → mismatch
    at `dir.c:1028` (or use mode=0 to hit `dir.c:1025`).
  Daemon increments its own model count for nodeids 42-45 on each such reply.
- `FUSE_RELEASE` (18): count by `fh`, reply `error=0` (empty payload —
  `fuse_sync_release` waits for it). `FUSE_FORGET` (2): count
  `header.nodeid × fuse_forget_in.nlookup`; `FUSE_BATCH_FORGET` (42): sum
  `fuse_forget_one[]` (`fuse.h:750-758`) — kernel may coalesce. No reply to either.
- Everything else: reply `-ENOENT` (or 0-length success where a reply is
  mandatory). After the victim signals completion, `poll()`-drain for a
  bounded ~2 s window, print counts, exit non-zero on mismatch.
- **Expected**: unpatched kernel — `FORGET{42,43,44,45}=0`, `RELEASE{99}=0`
  (baseline leak, deterministic); Koong-patched — each ≥1 and RELEASE fh=99
  exactly once. Regression check: a normal LOOKUP/CREATE/MKDIR round-trip in
  the same daemon gains no extra FORGET and no duplicate RELEASE.
- Guest config: `CONFIG_FUSE_FS=y` (or `=m` + insmod), root/CAP_SYS_ADMIN in
  the guest, `/dev/fuse` (c 10:229) present via devtmpfs or explicit mknod.
  Direct `mount(2)` of type `"fuse"` with `fd=` needs no fusermount helper
  when privileged. Run as a selftest-style binary under the existing CI
  guest harness; no kernel config beyond FUSE_FS.

---

## 5. Benefit (and why it may still not merge)

- **Daemon-side leak, unbounded over mount lifetime**: every rejected reply
  leaves one entry in the daemon's nodeid table (and, for CREATE/TMPFILE,
  one open `fh` handle) that can never be reclaimed, because the kernel will
  never send the balancing FORGET/RELEASE. A long-lived mount whose daemon
  has a once-a-day attribute bug — or a client retry-storm against a
  consistently misbehaving daemon — grows daemon memory/handles without
  bound; nodeid reuse by the daemon then collides with its own stale table.
- **Protocol symmetry**: the kernel already queues exactly this forget on
  the neighbouring `fuse_iget`-failure paths and in readdirplus cleanup
  (§2); the fix is completing the kernel's own contract, not adding new
  behaviour. Cost is a label split reusing the already-allocated link.
- **Limits (honest)**: kernel state is never corrupted (no UAF/leak in the
  kernel itself — the `forget` link and `ff` are freed correctly); sane
  daemons never trigger it; impact is "buggy daemon leaks slowly", which is
  precisely Miklos's Feb 2026 NAK rationale for the identical Zhang patch.
  Koong's framing ("minimal impact, but forgets should be sent", as patch
  1/13 of a maintainer-asked cleanup) is the strongest available form of
  this candidate — which is why the correct action is to let that patch
  proceed (optionally comment with the §4 daemon and the §3 invalid-nodeid
  `fh` nit), not to file a competing one.

**Revised mergeability of this candidate as a fresh submission: DROP
(duplicate).** As a patch it would have been ~3/5 (mechanism certain,
fix trivial, but maintainer NAK precedent + existing Koong patch).
