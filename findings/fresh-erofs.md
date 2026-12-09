# Fresh hunt: fs/erofs + fs/netfs (fscache merged into netfs) — 2026-12-09

Tree: `D:\bugs-in-linux\linux` @ `36727e33dc6a7655d52370afb22696a0b418d70c` (shallow).
Scope read: `fs/erofs/**`, `fs/netfs/**` (includes former fscache: `fscache_cookie.c`,
`fscache_io.c`, etc. — there is no `fs/fscache/` anymore), `include/linux/fscache.h` (cookie
struct + wrappers), `include/linux/list.h` (for candidate 1 disproof check).
No kernel tree files were modified. Syzbot hints could not be retrieved in this session
(websearch returned HTTP 402; syzbot dashboard URL guess returned 404), so everything
below is verified (or disproved) against HEAD code only. "Existing patches" = none
present in this tree for these issues; no upstream check was possible.

## Ranked candidates

| # | Area | Defect | Consequence | Confidence |
|---|------|--------|-------------|------------|
| 1 | fscache cookie alloc error path | `fscache_free_cookie()` on a never-list-initialised cookie (`list_del` of zeroed `proc_link`/`commit_link`) | NULL-deref panic or DEBUG_LIST corruption splat instead of graceful `-ENOMEM`->NULL cookie | High (code), Med (reachability: ENOMEM only) |
| 2 | netfs write retry | `netfs_alloc_subrequest()` return dereferenced unchecked in allocate-more loop | NULL-deref panic on allocation failure during write retry with shrunk wsize | High (code), Med (reachability) |
| 3 | netfs read retry | Newly allocated subreq whose `prepare_read` fails is abandoned without consuming its in-flight ref; `sreq_max_segs` limit dead code on same path | Permanent leak of subreq + held rreq ref per failure; segment-limit bypass for reissued reads | High (refcount trace), Med (trigger needs FS `prepare_read` failure mid-retry) |
| 4 | erofs ishare | `d_obtain_alias()` failure returns without `iput(si)` | Shared inode ref leak (pinned in anon sb inode hash) per occurrence | High (code), Low severity (ENOMEM only) |
| 5 | erofs chunked/extent inodes | `chunkbits` low-5-bits value unchecked (up to blkszbits+31); extent binary search `pos+mid*recsz` and `z_extents` unchecked; no `total_blocks` bound like compressed sanity check | Crafted image: chunk/extent index reads wander into arbitrary device blocks, wrong-device/wrong-offset data or EIO; possible long loops. **No kernel-memory OOB proven** (bread/bio/sanity bounds hold) | Med (validation gap), Low (memory-safety impact) |
| 6 | erofs async decompression | Background decompressqueue holds raw `sb*` with no ref; queued work dereferences `sbi` | *Hypothesis only:* UAF if superblock is torn down while work queued. VFS eviction/folio locks may serialise this — not disproven within scope | Low |

---

## 1. fscache: ENOMEM in cookie allocation frees a cookie that was never put on any list

Evidence (`fs/netfs/fscache_cookie.c`):

```c
56  static void fscache_free_cookie(struct fscache_cookie *cookie)
57  {
58      if (WARN_ON_ONCE(!list_empty(&cookie->commit_link))) {
59          spin_lock(&fscache_cookie_lru_lock);
60          list_del_init(&cookie->commit_link);
...
71      write_lock(&fscache_cookies_lock);
72      list_del(&cookie->proc_link);
73      write_unlock(&fscache_cookies_lock);
```

```c
325 static struct fscache_cookie *fscache_alloc_cookie(...)
335     cookie = kmem_cache_zalloc(fscache_cookie_jar, GFP_KERNEL);
...
348     if (fscache_set_key(cookie, index_key, index_key_len) < 0)
349         goto nomem;
351     if (cookie->aux_len <= sizeof(cookie->inline_aux)) {
352         memcpy(cookie->inline_aux, aux_data, cookie->aux_len);
353     } else {
354         cookie->aux = kmemdup(aux_data, cookie->aux_len, GFP_KERNEL);
355         if (!cookie->aux)
356             goto nomem;
357     }
359     refcount_set(&cookie->ref, 1);
...
362     INIT_LIST_HEAD(&cookie->commit_link);
...
367     list_add_tail(&cookie->proc_link, &fscache_cookies);
...
372 nomem:
373     fscache_free_cookie(cookie);
```

`fscache_set_key()` fails only when `index_key_len > sizeof(inline_key)` (16) and its
`kzalloc` fails (`fscache_cookie.c:283-289`); the aux path fails only when
`aux_data_len > sizeof(inline_aux)` (8) and `kmemdup` fails. Caller bounds are
`index_key_len <= 255`, `aux_data_len <= 255` (`fscache_cookie.c:461`), so both failure
branches are reachable with legitimate key/aux sizes under memory pressure.

Trace: on `nomem`, `commit_link` was never `INIT_LIST_HEAD`'d (that is line 362, after
both failure points) and `proc_link` was never added (line 367) — the cookie came from
`kmem_cache_zalloc`, so both heads are all-zero. `fscache_free_cookie` first evaluates
`list_empty(&cookie->commit_link)`: with `next == NULL` this is false, so it enters the
WARN branch and calls `list_del_init` on the zeroed head. `list_del_init` ->
`__list_del_entry` -> `__list_del(entry->prev, entry->next)` with both NULL
(`include/linux/list.h:240-243,259-278`).

Disproof/config dependence (checked, does not save the code):
- Without `CONFIG_DEBUG_LIST`/`LIST_HARDENED`, `__list_del_entry_valid()` returns `true`
  unconditionally (`list.h:150-153`) -> NULL write in `__list_del` -> panic.
- With `CONFIG_LIST_HARDENED`, line 135 dereferences `prev->next` with `prev == NULL`
  before any elision happens -> panic.
- With `CONFIG_DEBUG_LIST` only, the slowpath reports corruption and returns false, so
  the result is a WARN splat + poison writes skipped; the cookie is still freed, so no
  crash, but a spurious "list_del corruption" report on a plain ENOMEM path.
Either way the intended contract ("We never let on to the netfs about errors"
`fscache_cookie.c:447`) is broken on ENOMEM. Note the hash-collision caller
(`fscache_cookie.c:479-482`) is *not* affected: by then the cookie has legitimately
been added to `proc_link` and `commit_link` initialised.

Trigger: any netfs FS (afsv3/cifs/ceph/cachefiles-backed) calling
`fscache_acquire_cookie()` with index key > 16 bytes (common) or aux > 8 bytes while
the matching `kzalloc`/`kmemdup` fails. Deterministic in CI with slab fault injection
(`CONFIG_FAILSLAB`, fail the allocation in `fscache_set_key`/`fscache_alloc_cookie`).

Fix sketch (not applied): initialise both list heads immediately after allocation
(`INIT_LIST_HEAD(&cookie->proc_link)` next to line 362's `commit_link` init, moved
before `fscache_set_key`), and/or guard the two `list_del` sites in
`fscache_free_cookie` with `list_empty()` checks using `list_del_init` semantics.
Moving the inits before the failure points is the minimal correct fix.

## 2. netfs write-retry: unchecked NULL from `netfs_alloc_subrequest()` dereferenced

Evidence (`fs/netfs/write_retry.c:148-197`):

```c
151         do {
152             subreq = netfs_alloc_subrequest(wreq, stream->source);
153             subreq->start      = start;          // <-- no NULL check
154             subreq->stream_nr  = to->stream_nr;
155             subreq->retry_count = 1;
```

`netfs_alloc_subrequest()` returns NULL on allocation failure
(`fs/netfs/objects.c:218-223`: `mempool_alloc_noreserve` for `GFP_KERNEL` requests
returns NULL under exhaustion; `mempool_alloc` for NOFS may also return NULL when the
pool is drained and slab fails). The identical allocate-more loop in the *read* retry
path checks the result and abandons gracefully (`fs/netfs/read_retry.c:202-205`):

```c
202             subreq = netfs_alloc_subrequest(rreq, NETFS_DOWNLOAD_FROM_SERVER);
203             if (!subreq) {
204                 subreq = to;
205                 goto abandon_after;
206             }
```

Reachability: this loop runs only when, during write retry renegotiation, the existing
subrequests were consumed but `len` remains (i.e. `prepare_write` shrank
`stream->sreq_max_len`/wsize so each part is smaller than the remaining span,
`write_retry.c:184-197`). With allocation failure injected at that point, line 153
writes through NULL+offsetof(start) -> panic. If `prepare_write` ever sets
`sreq_max_len == 0`, `part` stays 0, `len` never decreases, and the loop allocates
until failure — arriving at the same NULL deref deterministically.

Trigger: netfs buffered/DIO write retry (e.g. cifs server renegotiating a smaller
wsize after a failed upload) + ENOMEM/fault-injection at the retry allocation.
Fix sketch (not applied): mirror `read_retry.c`: check NULL, mark stream failed /
abandon remaining subreqs, wake collector; also bail if `part == 0`.

## 3. netfs read-retry: ref leak on `prepare_read` failure in allocate-more path (+ dead seg limit)

Refcount lifecycle of a subrequest (verified across files):
- `netfs_alloc_subrequest()` sets `refcount_set(&subreq->ref, 2)` and takes an rreq ref
  (`fs/netfs/objects.c:228-232`). Ref #1 = list membership, ref #2 = in-flight I/O.
- Normal issue: FS/cache termination calls `netfs_read_subreq_terminated()` ->
  `netfs_put_subrequest()` consumes the in-flight ref (`fs/netfs/read_collect.c:654-655`).
- Collector removal from the list consumes the list ref (`read_collect.c:378-385`,
  one `netfs_put_subrequest` per removed entry). Ref reaching 0 frees the subreq and
  puts the rreq (`objects.c:247-257`).
- Normal prepare-failure path honours this: `netfs_cancel_read()` calls
  `netfs_read_subreq_terminated()` (`read_collect.c:662-668`), consuming ref #2 before
  the collector consumes ref #1 (e.g. `buffered_read.c:391-395`, `read_single.c:142-146`).

Bug (`fs/netfs/read_retry.c:201-234`): the allocate-more loop allocates a *new*
subreq (ref=2), inserts it into the stream list (`list_add`, lines 216-219), calls
`rreq->netfs_ops->prepare_read(subreq)` (line 228), and on failure:

```c
229             if (ret < 0) {
230                 subreq->error = ret;
231                 trace_netfs_sreq(subreq, netfs_sreq_trace_reprep_failed);
232                 __set_bit(NETFS_SREQ_FAILED, &subreq->flags);
233                 goto abandon;
234             }
```

`abandon:` (lines 261-272) only marks flags and wakes the collector — it never calls
terminated/cancel for this subreq. The collector later removes it and puts exactly one
ref: 2 -> 1, never freed. The rreq ref taken at `objects.c:232` is likewise never
returned (it is released in `netfs_free_subrequest`). Each occurrence permanently
leaks one subreq + one rreq (mempool objects, a few hundred bytes each), repeatable by
flapping the failure (server disconnect during renegotiation + `prepare_read` failure
on a retry that grew rsize).

Adjacent defect on the same path (lines 222-225):

```c
222             stream->sreq_max_len  = umin(len, rreq->rsize);
223             stream->sreq_max_segs = 0;
224             if (unlikely(stream->sreq_max_segs))
225                 part = netfs_limit_iter(&source, 0, part, stream->sreq_max_segs);
```

`part` is read uninitialised if the branch were taken; it is only saved because the
branch is dead (`sreq_max_segs` was just set to 0). After `prepare_read` (line 228) a
filesystem may legitimately set `stream->sreq_max_segs`, but the subsequent sizing
(line 236, `part = umin(len, stream->sreq_max_len)`) never applies `netfs_limit_iter`,
unlike the pre-existing-subreq loop at lines 154-156. Result: reissued reads from this
path can exceed the FS-negotiated segment limit. Whether that is memory-unsafe depends
on the FS `issue_read` (out of scope to read here); the dead/uninitialised code is
itself a defect.

Trigger: cache-miss read that fails/short-reads, retry renegotiation shrinks rsize so
extra subreqs must be allocated, then `prepare_read` fails (e.g. cifs reconnect
failure, afs server down). Repeat for leak growth; observable via
`/proc/fs/netfs/requests`-style counters / mempool exhaustion under fault injection.
Fix sketch (not applied): on prepare failure in this loop call
`netfs_cancel_read(subreq, ret)` (consumes in-flight ref) before abandoning; move the
`sreq_max_segs` limit application to after `prepare_read`, using the same
`netfs_limit_iter(&source, 0, part, stream->sreq_max_segs)` as line 156.

## 4. erofs ishare: shared-inode ref leaked when `d_obtain_alias()` fails

Evidence (`fs/erofs/ishare.c:58-92`):

```c
58      si = iget5_locked(erofs_ishare_mnt->mnt_sb, xxh32(...), ..., &fp);
61      if (si && (inode_state_read_once(si) & I_NEW)) {
...
68          unlock_new_inode(si);
69      } else {
70          kfree(fp.opaque);
71          if (!si || ...mismatch...) { iput(si); return false; }
...
83      sd = d_obtain_alias(si);
84      if (IS_ERR(sd))
85          return false;                 // <-- si ref from iget5_locked never put
```

`iget5_locked` returns the inode with a reference held (transferred to caller in all
paths). The mismatch path correctly `iput`s (line 73, and `iput(NULL)` is tolerated by
callers elsewhere in this file's idiom). The `d_obtain_alias` failure path (ENOMEM in
`d_alloc`/`d_splice_alias` internals) returns with the ref still held; `vi->sharedentry`
is never set, so `erofs_ishare_free_inode()` (`ishare.c:94-106`, called from
`erofs_evict_inode`, `super.c:1189-1196`) early-returns and never cleans it up. The
shared inode stays pinned in the anon-superblock hash (`erofs_anon_sops`,
`super.c:1056-1060`) forever. One leaked inode+fingerprint per hit; hitting it needs
ENOMEM at exactly that allocation (fault injection / severe pressure), hence low
severity, but it is a clean error-path imbalance.

Trigger: mount erofs with `inode_share`+`domain_id` (experimental
`CONFIG_EROFS_FS_PAGE_CACHE_SHARE`) on an image whose inodes carry ishare xattrs
(mkfs.erofs can produce these; disk format `EROFS_FEATURE_COMPAT_ISHARE_XATTRS`,
`erofs_fs.h:20`), then force `d_obtain_alias` failure via fault injection on first
touch of such an inode.
Fix sketch (not applied): `iput(si)` before the `return false` at line 85 (and drop
the sharedentry list linkage if already added — it is not yet at that point).

## 5. erofs chunked & extent inodes: on-disk sizes not bounded (device-level OOB reads; no kernel-memory OOB proven)

### 5a. Chunk-based inodes: `chunkbits` value unchecked

`fs/erofs/inode.c:199-210` validates only the *format flags* mask:

```c
201         vi->chunkformat = le16_to_cpu(copied.i_u.c.format);
202         if (vi->chunkformat & ~EROFS_CHUNK_FORMAT_ALL) { ... -EOPNOTSUPP }
208         vi->chunkbits = sb->s_blocksize_bits +
209             (vi->chunkformat & EROFS_CHUNK_FORMAT_BLKBITS_MASK);   // low 5 bits: 0..31
```

With chunkformat low bits = 31 and 4 KiB blocks, `chunkbits = 43`,
`chunksize = 8 TiB`. `erofs_map_chunks()` (`fs/erofs/data.c:91-150`) then computes
`nr = map->m_la >> chunkbits` and the index position
`pos = ALIGN(iloc+inode_isize+xattr_isize, unit) + unit*nr` with **no check that the
index `pos` lies within the inode's index area or within `sbi->total_blocks`**, and no
`m_pa`/`m_plen` sanity check of the kind compressed extents get
(`fs/erofs/zmap.c:754-760`: `m_plen <= Z_EROFS_PCLUSTER_MAX_SIZE`, physical end
< 2^48 blocks). Crafting a huge extended `i_size` (`inode.c:111`) makes `nr` point
far past the real chunk-index blocks; those bytes are interpreted as chunk addresses.
In flat-device multi-device images (`erofs_map_dev`, `data.c:217-220`) the resulting
`m_pa` gets `dif->uniaddr` added, so a crafted chunk index can steer reads into other
devices' ranges of the unified address space.

Why this is *not* (yet) a kernel-memory bug — disproofs performed:
- The scan loop accesses `idx[nr]` only while `pos + nr*unit < endpos` where
  `endpos = round_up(pos+1, s_blocksize)` (`data.c:105,137`); since blocksize <=
  PAGE_SIZE (validated `super.c:288-291`) and `idx` is a kmap of the page containing
  `pos`, accesses stay inside the mapped page (checked the PAGE_SIZE-4/unit edge:
  the `++nr` is in the condition, the body does not run past `endpos`).
- `m_llen` accumulation (`+= chunksize` per contiguous chunk, `data.c:134,145`) is
  clamped to `round_up(i_size - m_la, blocksize)` at line 146-147 before use.
- Physical reads go through bio/fileio at `m_pa`, which is masked to 32/48-bit block
  addresses (`data.c:99-100,122,140`); beyond-device offsets produce I/O errors,
  not memory corruption. `1ULL << chunkbits` cannot overflow: max
  blkszbits(<=PAGE_SHIFT) + 31 <= 47 on all current archs.

Consequence today: wrong data returned for crafted images, cross-range reads within
the mount's own device set, EIO loops in iomap iteration (bounded by device size).
Still a real missing-validation defect by erofs's own standards (compressed path has
`z_erofs_map_sanity_check`), and the place a future `idx[]` refactor would turn into
memory corruption.

### 5b. Extent-based compressed inodes: unbounded `z_extents`, overflowable binary search address, `u16` clusterofs truncation

`z_erofs_fill_inode()` (`zmap.c:666-672`) for FULL+EXTENTS takes
`z_lclusterbits = blkszbits + (h_clusterbits & 15)` (up to 27 on x86) and
`z_extents` (up to 2^48) from disk with no cross-check against `i_size`.
Consequences traced:
- Full-index loader `z_erofs_load_full_lcluster` (`zmap.c:24-66`) assigns
  `m->clusterofs = 1 << vi->z_lclusterbits` into a `u16` field (line 43): for
  lclusterbits >= 16 this truncates to 0. The compact loader rejects
  `lclusterbits > 14` (`zmap.c:117`); the full/extent loaders have no equivalent
  bound. Currently the truncated NONHEAD `clusterofs` is mostly unused (lookback
  uses `delta[]`), so impact is latent, not proven exploitable.
- Extent binary search (`zmap.c:562-590`) computes `pos + mid * recsz` with
  `mid < z_extents` up to ~2^47 and `recsz` up to 32: the multiply/add wraps u64,
  so `erofs_read_metabuf` can be pointed at an arbitrary device offset whose bytes
  are then treated as extent records. Mitigated by `z_erofs_map_sanity_check`
  (`zmap.c:727-762`) for *mapped* results (`m_plen` cap, 48-bit physical bound),
  but for *unmapped* (hole) results it returns 0 immediately (line 733-734) without
  checking `m_llen` — and the search sets `lend = la` from disk even when
  `la > lend` (only a `DBG_BUGON`, line 577-580, no-op in release), so
  `map->m_llen = lend - map->m_la` (line 622) can exceed the remaining file size
  for hole extents reported via fiemap/SEEK_HOLE (`z_erofs_iomap_begin_report`,
  `zmap.c:793-831`). Logic/info bug, bounded by iomap core clamping to the
  requested range in fiemap.

Trigger (both 5a/5b): deterministic guest repro is easy — build a valid image with
mkfs.erofs (erofs-utils, `apt install erofs-utils` in CI), then byte-patch the inode
header (chunk format / clusterbits / extents / i_size) with a small Python script,
mount via loop in QEMU, and `dd`/`stat`/`filefrag -v` the file. Expected: EIO,
wrong contents, or bogus fiemap extents — a crash would *disprove* the
"no kernel-memory OOB" assessment and upgrade severity.
Fix sketch (not applied): bound `chunkbits` to a supported maximum at `inode.c:208`;
in `erofs_map_chunks` validate index `pos` against total blocks and apply the same
`pa+plen` sanity as `zmap.c:754-760`; in `z_erofs_fill_inode` cap
`z_lclusterbits` consistently with the compact loader (or widen `clusterofs`);
validate `z_extents <= ceil(i_size / (1<<z_lclusterbits))`, use checked arithmetic
for `pos + mid*recsz`, and return `-EFSCORRUPTED` instead of `DBG_BUGON` when
`la > lend` in the extent search.

## 6. (Low confidence hypothesis) erofs async decompressqueue lifetime

`struct z_erofs_decompressqueue` (`fs/erofs/zdata.c:93-104`) holds a raw
`struct super_block *sb` and a pcluster chain; no inode/sb reference is taken when
work is queued (`z_erofs_decompress_kickoff`, `zdata.c:1424-1462`: `queue_work` at
line 1456 / per-cpu kthread at 1450). The worker
(`z_erofs_decompressqueue_work`, `zdata.c:1404-1414`) dereferences `EROFS_SB(sb)`
throughout `z_erofs_decompress_pcluster` (`zdata.c:1256,1339,1379`) and finally
`kvfree(bgq)`s the queue itself. Superblock teardown frees `sbi`
(`erofs_kill_sb` -> `erofs_sb_free`, `super.c:950-957,1012-1024`) with no flush of
`z_erofs_workqueue` (only module exit destroys it, `zdata.c:450-457`, and
`erofs_shrinker_unregister` drains the pcluster xarray in `put_super` but does not
wait for queued decompression work).

Counter-hypothesis (must be tested before claiming): generic VFS teardown
(`deactivate_super` -> `evict_inodes` -> `erofs_evict_inode` truncating the
mapping, `super.c:1189-1196`) may serialise against pending decompression because
file folios stay locked (`erofs_onlinefolio_*`, `data.c:254-287`) until the backend
finishes them, and bios/folios pin the pages. Within the permitted read scope
(erofs/netfs only) I could not prove or refute a window where the last bio
completes (worker queued, folios finished) yet the work item has not run while the
sb is killed. A KASAN race repro (loop-mounted compressed image on a slow/lazy
device, hammer readahead + umount) is the way to settle it; treat as unproven.

---

## Areas audited and cleared (no bug found — key checks present)

- **Superblock** (`super.c:266-388`): `blkszbits` range 9..PAGE_SHIFT, `dirblkbits`
  must be 0, unknown *incompatible* features rejected, `sb_extslots` bounded to one
  block, ishare prefix id bounds-checked, metabox nid self-loop rejected,
  `sb_size` checked before metabox field use. Unknown *compat* bits ignored by design.
- **Inode** (`inode.c:36-222`): `i_format` mask, datalayout range, negative `i_size`
  rejected, extended-inode block-crossing handled by explicit two-block copy,
  fast-symlink inline bounds checked with overflow-safe end test
  (`inode.c:17-33`), xattr-ibody ACL probe bounds-checked before deref
  (`xattr.c:596-613`).
- **Directories** (`dir.c:10-47`, `namei.c:45-191`): nameoff monotonicity/range
  validated per entry (negative namelen -> `-EFSCORRUPTED`); binary search indexes
  provably within the dir block (`ndirents = nameoff/12` keeps `de[mid]` in-block);
  `erofs_dirnamecmp` reads at most the guaranteed NUL past the sought name.
- **Xattrs** (`xattr.c`): shared-count vs `xattr_isize` bound (`:88-94`); inline
  iterator rejects entries beyond `xattr_isize` (`:283-288`); entry header reads are
  4-byte-aligned positions so they cannot straddle a kmap page; shared-xattr ids are
  u32-unbounded but every fetch goes through `erofs_bread` pagination and name/value
  copies are bounded by the destination buffer/total sizes. Remaining issue is only
  device-level: a crafted shared id can make the driver interpret *other device
  blocks* as xattr entries (bounded reads, returns `-ENODATA`/`-ERANGE`), consistent
  with candidate 5's class.
- **Compressed-index loaders** (`zmap.c`): compact loader bounds `lcn < totalidx`
  and `lclusterbits <= 14` (`:117`); compacted-bit decodes stay within their 8/32-byte
  packs which cannot straddle a page (pack alignment vs 32-byte alignment, verified);
  lookback walks terminate on `-EFSCORRUPTED`; sentinel `Z_EROFS_PCLUSTER_TAIL`
  chains in `zdata.c` are lockref-protected (`z_erofs_get_pcluster`/`put_pcluster`,
  meta pclusters are never shared via the xarray and freed by their sole owner,
  `zdata.c:1376-1379`).
- **Decompressor configs**: LZMA dict size range (`decompressor_lzma.c:93-97`),
  ZSTD windowlog cap (`decompressor_zstd.c:89-93`), LZ4 `max_pclusterblks` cap
  (`decompressor.c:25-30`), DEFLATE windowbits *checked* though unused by the
  in-kernel zlib path (`decompressor_deflate.c:64-67,130`). All compressed extents
  pass `z_erofs_map_sanity_check` plen/dsize/48-bit caps before I/O.
- **Fileio backend** (`fileio.c:23-89`): the synchronous-completion refcount dance
  (alloc ref=2; sync path: complete dec -> submit dec -> free; queued path: submit
  dec now, complete dec later) balances in both orders after tracing; meta-folio
  EOF handling clamps and zero-fills (`fileio.c:153-162`).
- **netfs cache termination** (`read_collect.c:673-687`): `netfs_cache_read_terminated`
  adds cache-reported bytes without clamping against `subreq->len`, but cache ops
  write through the subreq's truncated iterator, so over-reporting requires a broken
  cache backend (trusted), not attacker data. `netfs_reset_iter` underflow on
  `transferred > len` (`misc.c:114-124`) likewise needs an FS contract violation and
  degrades to iterator-bounded behaviour, not memory corruption.
- **fscache cookie state machine** (`fscache_cookie.c:700-837`): aside from candidate
  1, `n_accesses`/`n_active` transitions, LRU get/put pairing
  (`fscache_unuse_cookie_locked:643-660` vs `fscache_cookie_drop_from_lru:912-928`),
  and relinquish counting (`:972-1001`) balanced on the paths read.

## Reproducibility notes for CI

- Candidates 1-3 are ENOMEM/fault-injection class: enable `CONFIG_FAILSLAB` +
  `CONFIG_FAULT_INJECTION`, or the syzbot-style `fail_nth` harness; they do not need a
  malicious server, just allocation failure at the identified site (1: `kzalloc` in
  `fscache_set_key` or `kmemdup` in `fscache_alloc_cookie`; 2/3: mempool allocation in
  retry-grow loops — note mempool reserves make *plain* OOM less reliable than fault
  injection for candidate 2).
- Candidate 5 needs only a patched erofs image (mkfs.erofs from erofs-utils + byte
  patching) mounted read-only in QEMU/kvmtool and a read/fiemap of the crafted file —
  fully deterministic, no server needed.
- Candidate 4 needs `CONFIG_EROFS_FS_PAGE_CACHE_SHARE=y` + an ishare image + fault
  injection at `d_obtain_alias`.
