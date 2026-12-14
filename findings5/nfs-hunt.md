# kproof NFS client hunt — findings5/nfs-hunt.md

Date: 2026-12-14. Kernel snapshot: `linux/Makefile` VERSION=7.4.0-rc6
("Baby Opossum Posse"), HEAD 36727e33dc6a (shallow snapshot, one commit
visible). Scope audited read-only: `fs/nfs/`, `fs/nfs_common/` only
(nfsd files were read solely as callers/callees to establish lifetime).
Static audit only: no build/run. All line numbers re-read and confirmed
in this snapshot before writing.

## Hard gate (duplicate search) — global result

Web was unreachable for the required lore/PatchWork/syzbot checks, so
**every finalist below is UNVERIFIED (not "known unique")** and must be
re-gated before submission:

- `websearch` (batch): `site:lore.kernel.org linux-nfs nfs_open_local_fh uuid dom auth_domain_put localio UAF`
  → HTTP 402.
- `websearch` (batch): `site:patchwork.kernel.org nfs nfs42_complete_copies NFS_CLNT_SRC_SSC_COPY_STATE`
  → HTTP 402.
- `websearch` (batch): `site:lore.kernel.org linux-nfs bl_alloc_deviceid_node nr_volumes blocklayout GETDEVICEINFO`
  → HTTP 402.
- `websearch` retry: `"bl_alloc_deviceid_node" nr_volumes` → HTTP 402.
- `webfetch https://lore.kernel.org/linux-nfs/?q=nfs_open_local_fh+dom`
  → Anubis bot-wall ("Making sure you're not a bot!").
- `webfetch https://patchwork.kernel.org/project/linux-nfs/list/?q=nfs42_complete_copies`
  → Anubis bot-wall.
- `webfetch https://syzkaller.appspot.com/upstream/fixed?search=nfs+localio`
  → response too large (>5 MiB), no verdict obtainable.
- `webfetch` DuckDuckGo HTML for `"nfs42_complete_copies"` → bot challenge.

Verdict for F1/F2/F3: **UNVERIFIED**. No duplicate was found and none
can be excluded; do not submit on the basis of this file alone.

---

## F1 — nfslocalio: `uuid->dom` read unlocked after RCU drop; races `nfs_uuid_put()` clearing/freeing the auth domain

**Score: 4/5** (certainty high, severity high, proof feasibility good)

### Defect (exact lines)

`linux/fs/nfs_common/nfslocalio.c:353-362` (`nfs_open_local_fh`):

```c
rcu_read_lock();
net = rcu_dereference(uuid->net);
if (!net || !nfs_to->nfsd_net_try_get(net)) {
    rcu_read_unlock();
    return ERR_PTR(-ENXIO);
}
rcu_read_unlock();
/* We have an implied reference to net thanks to nfsd_net_try_get */
localio = nfs_to->nfsd_open_local_fh(net, uuid->dom, rpc_clnt, cred,
                                     nfs_fh, pnf, fmode);
```

`uuid->dom` is read at :361 after `rcu_read_unlock()`, with no
`nfs_uuid->lock` held and no `kref_get(&dom->ref)` taken. (`nfs_uuid_get`
exists at nfslocalio.c:31-34 and is used in `nfs_uuid_is_local`
:144/:173 and `nfs_localio_invalidate_clients` :300/:305 — but not here.)

Concurrent writer, `linux/fs/nfs_common/nfslocalio.c:192-206`
(`nfs_uuid_put`, under `nfs_uuid->lock`):

```c
RCU_INIT_POINTER(nfs_uuid->net, NULL);
if (nfs_uuid->dom) {
    auth_domain_put(nfs_uuid->dom);
    nfs_uuid->dom = NULL;
}
```

`auth_domain_put()` is `kref_put_lock()` (net/sunrpc/svcauth.c:231-234);
when the uuid's reference is the last one reaching zero (domain cache
flush / nfsd shutdown dropping the table/request references), the
domain object is freed synchronously by `auth_domain_release()`
(svcauth.c:221-229). Even when it is not the last reference, the
unlocked plain read at :361 races the plain store `= NULL` at :205.
`RCU_INIT_POINTER(net, NULL)` at :201 does not protect `dom`: domains
are not freed via `kfree_rcu`, so holding the RCU section across :361
would not have fixed it either — a `kref_get` under `nfs_uuid->lock`
is required.

### Call path

IO thread: `nfs_generic_pg_pgios` (fs/nfs/pagelist.c:1011-1014) →
`nfs_local_open_fh` (fs/nfs/localio.c:376-397, checks
`nfs_server_is_local` at :383) → `__nfs_local_open_fh` (:343-353) →
`nfs_open_local_fh` (nfslocalio.c:334) → :361 reads `uuid->dom` →
`nfsd_open_local_fh(..., dom, ...)` → `nfsd_file_acquire_local(net,
&rq_cred, dom, &fh, ...)` (fs/nfsd/localio.c:80-81) →
`fh_verify_local(..., client=dom, ...)` dereferences the domain.

Racing thread: nfsd shutdown / netns teardown →
`nfs_localio_invalidate_clients` (nfslocalio.c:279-311, called from
fs/nfsd/filecache.c:977 `__nfsd_file_cache_purge` and
fs/nfsd/nfsctl.c:3102 `nfsd_net_pre_exit`) → `nfs_localio_disable_client`
(:260-265) → `nfs_uuid_put` (:188) → clears `net`, `auth_domain_put(dom)`,
`dom = NULL` (:201-206). The same disable is also reachable from client
IO itself: fs/nfs/localio.c:361-362 (`__nfs_local_open_fh` error path).

### Trigger

Same-host LOCALIO mount (nfsd + NFS client, AUTH_SYS, `localio` probe
succeeded). Thread A does first (uncached-fh) read/write/commit IO to a
file — note the cached-`pnf` fast path in `nfsd_open_local_fh`
(fs/nfsd/localio.c:62-66) returns before using `dom`, so the fh must be
uncached (new file / fresh mount / after `nfs_close_local_fh`).
Thread B concurrently stops nfsd or exits the netns (`exportfs` flush,
`rpc.nfsd` shutdown, container teardown), invoking the invalidate path
between A's :354 net check and :361 `dom` read. Outcomes: A passes
freed `dom` (UAF in `fh_verify_local`/domain lookup) or `NULL` (NULL
deref) instead of an error return. The window is small but the corrupt
read is a plain race (also KCSAN-detectable: unlocked read at :361 vs
locked write at :205).

By contrast the `net` half is handled correctly (`nfsd_net_try_get`
pins it, :355), and the success-path cleanup was checked and is
balanced: `nfs_to_nfsd_file_put_local` (include/linux/nfslocalio.h:
109-122) does `nfsd_net_put()` on the returned net, matching the two
net refs taken per file in fs/nfsd/localio.c:59,91 — not a leak.

### Fix direction (for the eventual patch, not applied here)

Under `nfs_uuid->lock`, after confirming `net != NULL`, do
`kref_get(&nfs_uuid->dom->ref)`; pass that pinned domain to
`nfsd_open_local_fh`; `auth_domain_put()` it on return. Or pin the
uuid with `nfs_uuid_get()`/release around the call and re-check `net`
under the lock. Must also handle `dom == NULL` → `-ENXIO`.

### Proof feasibility

High: run a LOCALIO mount, loop uncached IO in one thread, repeatedly
stop/start nfsd (or delete/recreate the netns) in another; KCSAN or a
NULL/UAF splat in `nfsd_open_local_fh` is the expected signal. No
malicious server needed.

**Gate verdict: UNVERIFIED** (see global note).

---

## F2 — nfs42_complete_copies(): wrong SSC bit tested/cleared in src loop; spuriously flags every copy of the opposite role

**Score: 2/5** (logic certainty high, impact functional hang/mis-cancel, proof setup heavy)

### Defect (exact lines)

`linux/fs/nfs/nfs4state.c:1551-1583`:

```c
spin_lock(&sp->so_server->nfs_client->cl_lock);
list_for_each_entry(copy, &sp->so_server->ss_copies, copies) {
    if ((test_bit(NFS_CLNT_DST_SSC_COPY_STATE, &state->flags) &&
            !nfs4_stateid_match_other(&state->stateid,
            &copy->parent_dst_state->stateid)))
        continue;
    copy->flags = 1;
    if (test_and_clear_bit(NFS_CLNT_DST_SSC_COPY_STATE,
            &state->flags)) {
        clear_bit(NFS_CLNT_SRC_SSC_COPY_STATE, &state->flags);
        complete(&copy->completion);
    }
}
list_for_each_entry(copy, &sp->so_server->ss_src_copies, src_copies) {
    if ((test_bit(NFS_CLNT_SRC_SSC_COPY_STATE, &state->flags) &&
            !nfs4_stateid_match_other(&state->stateid,
            &copy->parent_src_state->stateid)))
        continue;
    copy->flags = 1;
    if (test_and_clear_bit(NFS_CLNT_DST_SSC_COPY_STATE,   /* BUG: DST */
            &state->flags))
        complete(&copy->completion);
}
```

Bits are set on the respective states in fs/nfs/nfs42proc.c:479-482
(`SRC` on `src_lock->open_context->state`, `DST` on the dst state).
Three linked errors:

1. **Src loop tests/clears DST (:1578-1579)** instead of SRC. For a
   cross-server copy the reclaiming src state has only SRC set, so
   `complete()` is never called for its copies.
2. **First-match clears the bit, breaking later matches.** In the dst
   loop the first matching copy clears DST (:1566-1568); every later
   copy then fails the `test_bit(DST) && !match` guard (bit is 0), so
   it gets `flags = 1` (:1565) but no `complete()`.
3. **Opposite-role copies are spuriously flagged.** When only SRC is
   set, the dst loop's guard `(test_bit(DST) && !match)` is false for
   *every* entry in `ss_copies`, so all of them get `copy->flags = 1`
   with no completion (and symmetrically for `ss_src_copies` when only
   DST is set). Waiters interpret `flags` as "cancelled":
   fs/nfs/nfs42proc.c:299-302 (`copy->flags` → `-EAGAIN`,
   `*restart = true`) and the timeout path :325-350.

### Call path

State recovery: `nfs4_state_manager` (nfs4state.c:2572) →
`nfs4_do_reclaim` → `nfs4_reclaim_open_state` (:1622) →
`__nfs4_reclaim_open_state` (:1591) → `nfs42_complete_copies(sp, state)`
(:1617). Waiter side: `handle_async_copy` (nfs42proc.c:239-351) blocks
in `wait_for_completion_interruptible_timeout(&copy->completion)`
(:292-293); copies are queued at :282 (`ss_copies`, under dst `cl_lock`)
and :287 (`ss_src_copies`, under src `cl_lock`).

### Trigger

NFSv4.2 inter-server copy-offload (`copy_file_range`/`clone_file_range`
with async COPY → CB_OFFLOAD pending) on the same dst (or src) server
with ≥2 concurrent async copies sharing the role, followed by lease
expiry / state reclaim of the parent open state. Consequences:
matching copies 2..n never complete (waiter spins through
OFFLOAD_STATUS timeout doubling, nfs42proc.c:318-324, potentially
indefinitely while the server reports `EINPROGRESS`, until signal);
unrelated opposite-role copies are mis-marked cancelled and restarted
or failed with `-EAGAIN`/`-EOPNOTSUPP`.

### Fix direction

Snapshot the DST/SRC bits once, match `parent_dst_state` /
`parent_src_state` per copy first, then `flags = 1` + `complete()` for
**each** match; clear the state bits once after the loops. The two
loops need role-correct bit tests (src loop: SRC).

### Proof feasibility

Low–medium: needs a v4.2 inter-server SSC setup (two servers, async
copy) plus forced state reclaim; the mis-flagging is however provable
by inspection/tracepoints (`nfs4_state_lock_reclaim` region) and the
hang via a hung `copy_file_range` in D state.

**Gate verdict: UNVERIFIED** (see global note).

---

## F3 — blocklayout: server-controlled GETDEVICEINFO volume indices are unvalidated — `nr_volumes==0` underflows to idx −1, slice/concat/stripe indices are unchecked, self-references recurse forever

**Score: 3/5** (certainty high, impact crash, proof needs crafted pNFS block server)

### Defect (exact lines)

`linux/fs/nfs/blocklayout/dev.c:609-625` (`bl_alloc_deviceid_node`):

```c
nr_volumes = be32_to_cpup(p++);                                  /* :609 server-controlled */
volumes = kzalloc_objs(struct pnfs_block_volume, nr_volumes, gfp_mask);
...
ret = bl_parse_deviceid(server, top, volumes, nr_volumes - 1, gfp_mask);  /* :625 */
```

No check that `nr_volumes > 0` (contrast `nfs4_block_decode_volume`
which validates `nr_sigs` :141, `volumes_count > PNFS_BLOCK_MAX_DEVICES`
:183/:201, `sig_len` :153, `designator_len` :222). With
`nr_volumes == 0`, `kzalloc_objs(...,0)` yields ZERO_SIZE_PTR and
:625 passes idx = −1 into `bl_parse_deviceid` (:563-584), whose first
access `volumes[idx].type` (:567) is an out-of-bounds read (crash /
KASAN heap-underflow).

The recursion is likewise unguarded — `bl_parse_deviceid` receives no
volume count, bounds, or depth:

- Slice: `b->slice.volume = be32_to_cpup(p++)` (dev.c:175, server
  index, never range-checked) → `bl_parse_slice` (:490) recurses with
  that index. Index ≥ `nr_volumes` → OOB `volumes[idx]`; index == own
  idx → unbounded self-recursion (kernel stack overflow).
- Concat: indices from `b->concat.volumes[i]` (:192) used unchecked at
  :513. Stripe: `b->stripe.volumes[i]` (:210) unchecked at :545.
  Cycles (A→B→A, or concat containing itself) recurse without limit.
- Zero-count children are accepted: concat/stripe with
  `volumes_count == 0` pass the `> MAX` check (:183/:201), allocate
  ZERO_SIZE_PTR children (:507/:539) and succeed with
  `nr_children == 0`. Later IO mapping then divides by it:
  `bl_map_stripe` does `div_u64(offset, dev->chunk_size)` (dev.c:277)
  and `div_u64_rem(chunk, dev->nr_children, ...)` (:278) — both
  server-controlled (`chunk_size` decoded at :199), so zero →
  divide-by-zero panic in the IO path.

### Call path

Layoutget/IO on a pNFS block-layout mount →
`nfs4_find_get_deviceid` (fs/nfs/pnfs_dev.c:202-244) →
`nfs4_get_device_info` (:99-164, GETDEVICEINFO RPC at :142) →
`server->pnfs_curr_ld->alloc_deviceid_node` = `bl_alloc_deviceid_node`
(fs/nfs/blocklayout/blocklayout.c:971,1037) → decode (:609-619) →
`bl_parse_deviceid` (:625) → `bl_parse_slice/concat/stripe`
(:483-561) recursive.

### Trigger

A (buggy/compromised, or syzbot-faked) pNFS block MDS answers
GETDEVICEINFO with `nr_volumes = 0`, or with a slice volume whose
`volume` index equals its own index (or ≥ nr_volumes), or a
stripe/concat referencing itself/a cycle, or stripe `chunk_size = 0` /
`volumes_count = 0`. Client kernel crashes (OOB/stack-overflow/
divide-by-zero) instead of returning an IO error. NFS servers are
often trusted, but the client must not crash on malformed replies —
the surrounding decode code already follows that policy everywhere
except these indices/counts.

### Fix direction

In `bl_alloc_deviceid_node`: reject `nr_volumes == 0` (and cap against
the xdr length). Thread `nr_volumes` into `bl_parse_deviceid` and
range-check every idx before `volumes[idx]`; add a recursion depth
bound (or visited-index check) for slice/concat/stripe; reject
`volumes_count == 0` and `chunk_size == 0` at decode/parse time.

### Proof feasibility

Medium: needs CONFIG_PNFS_BLOCK_LAYOUT and a server (or fake RPC
responder, syzbot-style) returning a crafted GETDEVICEINFO — the
`nr_volumes=0` variant alone is a one-field change to a valid reply
and is the cheapest reproducer.

**Gate verdict: UNVERIFIED** (see global note).

---

## Hypotheses investigated and rejected (why they are not finalists)

- **LOCALIO pgiodone restart does not reset `hdr->res.count`/`tk_status`**
  (fs/nfs/localio.c:638-655 `nfs_local_pgio_done` accumulates;
  :664-708 `nfs_local_pgio_restart` redoes IO without clearing).
  Real code smell, but the restart trigger is effectively dead for
  v4: local errnos (small negatives, fs/nfs_common/common.c:180-200)
  never match the `-NFS4ERR_*` values `nfs4_read/write_done`
  (fs/nfs/nfs4proc.c:5716-5829) and `nfs4_do_handle_exception` (:517)
  switch on, and `nfs4_sequence_done` (:1066) is a no-op without a
  slot. For v3 it needs the local fs to return `-EJUKEBOX`
  (nfs3proc.c:50-59) — not reachable from a normal local fs. Dropped.
- **`nfsd_file_put_local` net-ref leak** — false alarm:
  `nfs_to_nfsd_file_put_local` (include/linux/nfslocalio.h:109-122)
  puts the returned net; balanced with fs/nfsd/localio.c:59,91.
- **`ll_cred` RCU UAF** (fs/nfs/write.c:1185-1211 vs
  fs/nfs/inode.c:1292) — false alarm: unix/GSS cred destroy is
  `call_rcu(&cred->cr_rcu, ...)` (net/sunrpc/auth_unix.c:71-74,
  auth_gss/auth_gss.c:1346), so RCU readers are protected.
- **`ff_layout_get_mirror_ds` double put** (flexfilelayoutdev.c:
  356,369-370) — balanced: find_get ref + pre-publish inc are both
  dropped on losing the cmpxchg race; node free is `kfree_rcu`
  (flexfilelayoutdev.c:38), so RCU readers in
  `ff_*_layout_has_available_ds` (:602-667) are safe.
- **`pnfs_dev` NOCACHE put race** (pnfs_dev.c:305-315) — the
  two-owner analysis shows the `atomic_add_unless(-1,2)` dance is
  balanced for all interleavings except a thread preempted between
  `test_bit(NOCACHE)` and `add_unless` while the cache ref is dropped
  concurrently; too narrow to claim without a reproducer. Not a
  finalist.
- **Sysfs shutdown UAF** (sysfs.c:264-295) — `server->flags` is touched
  unlocked, but kernfs active-ref/`kobject_del` synchronization in
  `nfs_free_server` (client.c:1141-1164) prevents the obvious UAF;
  could not prove a concrete race. Not a finalist.
- **Session destroy transport deref** (nfs4session.c:588-593) —
  `xprt` is used after RCU unlock, but it is called from
  `nfs41_shutdown_client` (nfs4client.c:179-188) before
  `rpc_shutdown_client` (client.c:269-270), while the rpc_clnt still
  pins the transport. Not a finalist.
- **`nfs4_update_server` ENOMEM list leak** (nfs4client.c:1216-1221) —
  the `cl_hostname == NULL` branch is effectively unreachable for a
  freshly allocated/found client. Not a finalist.
- **`grace.c` unlocked `list_empty`** (fs/nfs_common/grace.c:69-70) —
  plain read races `list_add/del` under `grace_lock`; at most a
  KCSAN report / stale grace check on the server side. Too weak.

## Audit coverage notes

Avoided re-reporting areas checked and found sound: LOCALIO net-ref
accounting, flexfile deviceid RCU pinning (get_mirror_ds,
prepare_stats under i_lock), blocklayout concat/stripe error-path
freeing (dev.c:515-518,548-550 — failing child excluded from
`nr_children` loop, freed exactly once), delegation LRU/return
refcounts (delegation.c:92-102,707-719), callback slot cleanup
(callback_proc.c:551-622 → callback_xdr.c:839-845,1002), nfs42 xattr
shrinker locking (nfs42xattr.c:803-947), direct.c dreq refcounting.
