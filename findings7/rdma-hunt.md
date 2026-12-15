# RDMA core hunt — findings7 (2026-12-15)

Scope (exclusive, per assignment): `drivers/infiniband/core/` ONLY
(rdma core, uverbs, cma) in the READ-ONLY kernel tree at
`D:\bugs-in-linux\linux` (single-snapshot checkout, `36727e33d`,
`Makefile`: 7.4.0-rc6). No kernel file was modified; nothing was built
or run. Every line citation below was re-read in the final pass.
Adapter/driver files outside `core/` were consulted only to confirm or
deny reachability (mlx5 `qp.c`, rxe).

Files read in full or in large part: `rdma_core.c`, `uverbs_ioctl.c`,
`uverbs_uapi.c`, `uverbs_std_types_{mr,qp,cq,counters,device,dmabuf}.c`,
`nldev.c` (resource-dump paths), `restrack.c`, `netlink.c`,
`counters.c`, `verbs.c` (QP/SRQ/MR/PD create/destroy), `ucma.c`
(context-lifetime paths), and the traversal sites in `cma.c`/`cm.c`/
`addr.c`/`cache.c`/`user_mad.c`-adjacent code.

## Duplicate gate (hard gate, recorded)

- lore.kernel.org search: **UNVERIFIED** — Anubis bot wall
  ("Making sure you're not a bot") on the search URL.
- PatchWork API (`patchwork.kernel.org/api/patches/?search=…`):
  **UNVERIFIED** — same Anubis wall.
- Web search tool: failed HTTP 402 on all queries.
- syzbot dashboard (`syzkaller.appspot.com`): reachable, but no
  title-search endpoint was verified conclusively; the open titles
  visible on the front page (`WARNING in rxe_post_recv`,
  `general protection fault in cma_process_remove` with a patch
  pending) are not any finalist below. **UNVERIFIED** for exact-title
  duplicates.
- Substitute actually performed: GitHub REST commit search for
  `torvalds/linux` (merged history only). Per-finalist results are
  recorded inline. **No merged duplicate was found for any finalist;
  unmerged submissions could not be excluded → every finalist is
  marked UNVERIFIED for duplicate status.** Relevant already-merged
  fixes found this way (all present in this tree, and the reason
  several initial hypotheses were dropped — see Rejected):
  - `709ba0e5` / `3481bec4` / `88244ecc` / `8b90e701` (2026-07) —
    restrack `begin_del` hardening for QP/CQ/SRQ/PD/DMAH destroy.
  - `50d5c02a` (2026-06) — `rdma_restrack_sync()` for `mr->pd`
    re-register races; present at `uverbs_cmd.c:865`.
  - `9f4c322b` (2026-09) — NULL-deref fix in dumps of objects
    abandoned by `RDMA_REMOVE_DRIVER_FAILURE` (context check at
    `nldev.c:704,794`). **F1 is the residual post-close lifetime hole
    in that fix.**

## Scoring

`/5` overall = code validity (re-read proof), mergeability (fix size /
maintainer precedent), and proof feasibility with soft-RDMA (rxe) in
QEMU specifically assessed. **No runtime reproduction was performed**
(assignment forbids build/run); "proof feasibility" is reachability
analysis only.

---

## F1. Verdict: `DRIVER_FAILURE`-abandoned CQ/PD restrack entries outlive their uobject — post-close netlink dump is a UAF read (residual of `9f4c322b`)

**Score: 2.5/5** (validity 4, mergeability 3, rxe/QEMU proof 1) —
UNVERIFIED duplicate status.

### Sites

- `drivers/infiniband/core/nldev.c:704-706` (dump side, per `9f4c322b`):
  `if (cq->uobject && cq->uobject->uevent.uobject.context && …)`
  — still dereferences `cq->uobject`.
- `drivers/infiniband/core/nldev.c:794-796`: same pattern for PD
  (`pd->uobject && pd->uobject->context && …`).
- `drivers/infiniband/core/rdma_core.c:957-958`
  (`__uverbs_cleanup_ufile()`): on `RDMA_REMOVE_DRIVER_FAILURE`,
  `obj->object = NULL;` — so `uverbs_destroy_uobject()` skips
  `destroy_hw` entirely (`rdma_core.c:171-178`) and the
  `rdma_restrack_del()` inside e.g. `ib_destroy_cq_user()` is never
  reached. The HW object and its restrack entry are leaked, by design
  (see `9f4c322b` commit message).
- `drivers/infiniband/core/rdma_core.c:181` `uobj->context = NULL;`
  and `:193-202` list-del + `uverbs_uobject_put(uobj)` in
  `uverbs_destroy_uobject()`.
- `drivers/infiniband/core/rdma_core.c:837-840`
  (`release_ufile_idr_uobject()`): at file release, the remaining IDR
  kref is put → `uverbs_uobject_free()` (`rdma_core.c:78-81`,
  `kfree_rcu`) frees the uobject. Nothing nulls the HW back-pointers
  `cq->uobject` (`include/rdma/ib_verbs.h:1720`) / `pd->uobject`
  (`:1679`) — grep confirms no `->uobject = NULL` for CQ/PD anywhere
  in `core/`.
- Reachability of the sweep:
  `drivers/infiniband/core/uverbs_main.c:1002-1008`
  (`uverbs_destroy_ufile_hw()` loop → `WARN_ON(!list_empty(...))` →
  `__uverbs_cleanup_ufile(ufile, RDMA_REMOVE_DRIVER_FAILURE)`) and
  `:1014-1026` (`ib_uverbs_close()` → destroy + `kref_put(&file->ref)`
  → `ib_uverbs_release_file()` → `release_ufile_idr_uobject()`).

### Bug

`9f4c322b` correctly handles dumps that run *while the uverbs file is
still open*: the uobject is alive (IDR kref held), `->context` is
NULL, the new check skips `RES_CTXN`, no crash. But after the file is
released, `release_ufile_idr_uobject()` puts the last uobject kref
and the `ib_ucq_object`/`ib_uobject` slab is freed (`kfree_rcu`),
while the leaked `ib_cq`/`ib_pd` and their restrack entries remain
in the device restrack xarray indefinitely (until device
unregister). Any subsequent unprivileged `rdma res show cq|pd`
(`res_get_common_dumpit` → `rdma_restrack_get()` succeeds on the
leaked entry) then dereferences the freed uobject at
`nldev.c:704` / `:794` to read its `context` field — a KASAN
slab-use-after-free read, and if the slab slot has been reused with a
non-zero "context" word, a further wild deref of
`context->res.id`. This is a long-lived state, not a race, exactly as
in the original bug: the dump holds only the restrack kref, which
keeps the *HW object* alive but says nothing about the uobject.

Note the asymmetry the fix missed: between the sweep and file
release the check works; after file release the first operand
`cq->uobject &&` is still true (dangling non-NULL pointer value read
from the leaked CQ), so the second operand dereferences freed
memory. The same applies to every other dumped type whose fill reads
a uobject-derived field, but CQ and PD are the only ones core
`nldev.c` dereferences directly (grep-verified: only `nldev.c:704`
and `:794` touch `->uobject`/`context`).

### Trigger

1. Process creates CQ (and PD/MR/QP) on a device whose `destroy_cq`
   op persistently fails (the `9f4c322b` mlx5 FW-failure scenario),
   or a PD stranded `-EBUSY` by a failed dependent destroy.
2. Process closes the uverbs fd → cleanup loop fails →
   `RDMA_REMOVE_DRIVER_FAILURE` sweep abandons the objects →
   file release frees the uobjects.
3. Any user runs `rdma res show cq` (or pd) on the still-registered
   device → KASAN UAF in `fill_res_cq_entry()`/`fill_res_pd_entry()`.

### Fix sketch (for the eventual patch; not applied here)

Stop leaking the *restrack entry* on abandon, rather than relying on
dump-side NULL checks against a dying uobject: in
`__uverbs_cleanup_ufile()`'s `RDMA_REMOVE_DRIVER_FAILURE` branch do
not preset `obj->object = NULL`; let `destroy_hw` run, and in the
type free functions (`uverbs_free_cq`, `uverbs_free_pd`, …) when
`why == RDMA_REMOVE_DRIVER_FAILURE` and the driver destroy fails,
`rdma_restrack_del()` the entry (the HW memory stays leaked, it is
merely unlisted) before returning. Post-close dumps then simply do
not find the entry, and the existing `9f4c322b` context checks remain
as the in-window guard. Alternative weaker mitigation — NULL
`cq->uobject`/`pd->uobject` in the sweep — needs per-type back-pointer
knowledge the generic sweep does not have, hence the restrack-del
route is preferred; maintainer input on abandon semantics is likely.

### Duplicate record

GitHub commit search `DRIVER_FAILURE restrack` → exactly 1 hit:
`9f4c322b` itself (merged, in-tree). No merged follow-up covering the
post-close lifetime was found (`nldev restrack` search, 23 hits, shows
the 2026 restrack series `8d186210`…`709ba0e5`, `50d5c02a` — all
in-tree, none addressing uobject lifetime after file release).
Lore/PatchWork/syzbot: UNVERIFIED (see gate).

### Proof feasibility

**1/5 with stock rxe in QEMU.** rxe `destroy_cq`/`dealloc_pd`/
`dereg_mr` do not fail on demand, and the core `-EBUSY` abandon paths
(QP mcast, PD usecnt) resolve in normal close ordering on rxe, so
`RDMA_REMOVE_DRIVER_FAILURE` is not deterministically reachable with
rxe alone. Reproduction needs a driver whose destroy op fails
(mlx5 FW failure, as in `9f4c322b`) or a small fault-injecting test
driver; the observable (KASAN report in `fill_res_cq_entry` on
`rdma res show cq` after fd close) is then deterministic.

---

## F2. Ioctl `CREATE_QP` accepts `SOURCE_QPN` without `CAP_NET_RAW` — legacy path requires it

**Score: 3.5/5** (validity 4, mergeability 4, rxe/QEMU proof 3) —
UNVERIFIED duplicate status.

### Sites

- `drivers/infiniband/core/uverbs_std_types_qp.c:208-215` (ioctl path):
  ```c
  if (uverbs_attr_is_valid(attrs, UVERBS_ATTR_CREATE_QP_SOURCE_QPN)) {
      ret = uverbs_copy_from(&attr.source_qpn, attrs, …);
      attr.create_flags |= IB_QP_CREATE_SOURCE_QPN;
  }
  ```
  No capability check. (The `FLAGS` attribute mask at `:194-200`
  does not even include the `SOURCE_QPN` bit, so this implicit set is
  the only way the flag arrives — and it bypasses the mask's intent.)
- Contrast the same function's raw-packet check at
  `uverbs_std_types_qp.c:135-137` (`rdma_uattrs_has_raw_cap()` →
  `-EPERM`), and the legacy write path at
  `drivers/infiniband/core/uverbs_cmd.c:1450-1456`:
  `if (attr.create_flags & IB_QP_CREATE_SOURCE_QPN) { if (!rdma_uattrs_has_raw_cap(attrs)) ret = -EPERM; … }`
  (plus the raw-packet check at `uverbs_cmd.c:1311-1313`).
- Helper: `drivers/infiniband/core/rdma_core.c:1054-1070`
  (`rdma_uattrs_has_raw_cap()`), already used by both paths above
  except this one branch.
- Effect site (driver consulted for reachability only):
  `drivers/infiniband/hw/mlx5/qp.c:2302-2308` — with
  `IB_QP_CREATE_SOURCE_QPN`, mlx5 uses the user-chosen
  `init_attr->source_qpn` as `underlay_qpn` and allocates the QP as a
  raw-packet QP. rxe ignores `source_qpn` (no matches in
  `drivers/infiniband/sw/rxe/`), so the security effect is
  mlx5-class, but the core validation gap is driver-independent.

### Bug

The feature commit (`2dee0e5`, 2017, found via GitHub search) states
"root privileges (i.e. CAP_NET_RAW) are required" for source-QPN QP
creation, and the legacy path enforces it. The ioctl conversion of
`CREATE_QP` dropped the check for the `SOURCE_QPN` attribute while
keeping it for `RAW_PACKET` type. An unprivileged user (no
`CAP_NET_RAW` in the device's net namespace) can therefore create a
QP with a chosen wire source QPN via `RDMA_VERBS_IOCTL` on drivers
that honor it, spoofing the source QPN of raw-packet traffic — the
exact capability the legacy check exists to gate. This is a
validation-consistency bug in core, with an in-file precedent for the
fix in both directions (legacy create and ioctl raw-packet).

### Trigger

Unprivileged process: open `/dev/infiniband/uverbs0` (rxe device in
QEMU suffices for the core-level observable), get context/PD/CQs,
then issue `RDMA_VERBS_IOCTL` `CREATE_QP` with
`UVERBS_ATTR_CREATE_QP_SOURCE_QPN` set. Legacy
`IB_USER_VERBS_CMD_CREATE_QP` (ex) with `IB_QP_CREATE_SOURCE_QPN`
returns `-EPERM`; the ioctl returns success.

### Fix sketch

In the `SOURCE_QPN` branch at `uverbs_std_types_qp.c:208-215`, add
the legacy check before setting the flag:
```c
if (!rdma_uattrs_has_raw_cap(attrs))
    return -EPERM;
```
mirroring `:135-137` in the same function. No ABI change (attribute
already defined; only the error case is added).

### Duplicate record

GitHub commit search `SOURCE_QPN uverbs` → 2 merged hits only: the
2017 feature (`2dee0e5`, legacy check) and the 2026 UMEM-attributes
QP-create commit (`cd767d98`, mentions source-QPN layout for mlx5,
no capability fix). No merged ioctl-capability fix found.
Lore/PatchWork/syzbot: UNVERIFIED.

### Proof feasibility

**3/5.** In a QEMU guest with rxe (`rdma link add rxe0 type rxe
netdev eth0`), as an unprivileged user, a small hand-crafted
`RDMA_VERBS_IOCTL` program (the attribute encoding is documented in
`include/rdma/rdma_user_ioctl_cmds.h`; ~150 lines of C) shows
ioctl-create succeeding where legacy-create returns `-EPERM`. rxe
ignores the chosen QPN, so the *wire* spoofing effect itself needs
mlx5-class hardware and is not demonstrable on rxe — hence not
scored higher.

---

## F3. `create_xrc_qp_user()` leaks XRCD `usecnt` on both error paths

**Score: 2/5** (validity 4, mergeability 4, rxe/QEMU proof 1) —
UNVERIFIED duplicate status.

### Sites

- `drivers/infiniband/core/verbs.c:1257-1258`:
  `qp->xrcd = qp_init_attr->xrcd; atomic_inc(&qp_init_attr->xrcd->usecnt);`
- Error path 1 — `verbs.c:1261-1264`: `__ib_open_qp()` fails
  (`verbs.c:1199-1207`: `kzalloc` ENOMEM / shared-QP security setup)
  → `return qp;` with the XRCD count never released.
- Error path 2 — `verbs.c:1266-1271`: `xa_store(..., GFP_KERNEL)`
  fails → `ib_close_qp(qp); return ERR_PTR(err);` —
  `ib_close_qp()` (`verbs.c:2108-2128`) only drops the shared-QP
  open-list entry and `real_qp->usecnt`; it does not touch XRCD.
- Caller cleanup also misses it: `verbs.c:1370-1373`
  (`ib_create_qp_user()` → `ib_destroy_qp(qp)` on the *real* QP) goes
  through the normal destroy path, not `__ib_destroy_shared_qp()`.
- The only XRCD decrement paired with this increment is at
  `verbs.c:2146-2149` (`__ib_destroy_shared_qp()`, success path when
  the shared wrapper destroys the real QP) — unreachable on either
  error path above.

### Bug

Each failed XRC-target QP creation permanently leaks one XRCD
`usecnt`. The XRCD object then never reaches `usecnt == 0`, so its
destroy (`uverbs_free_xrcd()`, `uverbs_std_types.c:102-119`, returns
`-EBUSY` while `uxrcd->refcnt`/xrcd usecnt is held) can never
succeed: the XRCD (and its parent ucontext teardown) is pinned
forever, one leaked count per failed create. Contrast the carefully
balanced inc/dec pairs in `ib_create_srq_user()` /
`ib_destroy_srq_user()` (`verbs.c:1090-1114`, `:1140-1164`) in the
same file. Triggerable only via allocation failure (`kzalloc` in
`__ib_open_qp`, or `xa_store(GFP_KERNEL)`), i.e. under memory
pressure or fault injection — hence the low proof score — but the
leak is unconditional once either allocation fails, and syzbot-style
fault injection reaches both sites readily.

### Trigger

Create an `IB_QPT_XRC_TGT` QP (legacy ex-create or ioctl) with
fault injection (`fail_no_mem` / slab injection) failing the
`__ib_open_qp` allocation or the `xa_store` in
`create_xrc_qp_user()`; observe XRCD `usecnt` incremented by one per
attempt and the XRCD subsequently refusing destruction with
`-EBUSY`.

### Fix sketch

Move the increment to the success exit, or decrement on both error
returns in `create_xrc_qp_user()`:
```c
qp = __ib_open_qp(...);
if (IS_ERR(qp)) {
    atomic_dec(&qp_init_attr->xrcd->usecnt);
    return qp;
}
err = xa_store(...);
if (err) {
    ib_close_qp(qp);
    atomic_dec(&qp_init_attr->xrcd->usecnt);
    return ERR_PTR(err);
}
atomic_inc(&qp_init_attr->xrcd->usecnt);   /* if moved here instead */
```
(Prefer incrementing only after both steps succeed, immediately
before `return qp` at `verbs.c:1272`; the success-path decrement in
`__ib_destroy_shared_qp()` is already paired correctly.)

### Duplicate record

GitHub commit search `xrcd usecnt create_xrc_qp` → 0 merged hits;
`nldev restrack` search (23 hits) contains no XRCD-usecnt fix.
Lore/PatchWork/syzbot: UNVERIFIED.

### Proof feasibility

**1/5 on rxe:** the rxe driver has no XRC support at all (no
`XRC` matches under `drivers/infiniband/sw/rxe/`), so
`create_xrc_qp_user()` is unreachable with the soft-RDMA stack;
proof needs an XRC-capable device (mlx5/hns) plus allocation-fault
injection in QEMU — the latter part is easy, the former is not
available. On capable hardware the leak is directly observable via
`/sys/class/infiniband/.../xrcd` counters or repeated failed XRCD
destroys.

---

## Rejected hypotheses (audited, no bug — recorded to prevent re-triage)

1. **Restrack `XA_ZERO_ENTRY` leaking into netlink dumps** — the
   obvious first suspect (`nldev.c:862,1007,1695` `xa_for_each`
   loops, `counters.c:307,421`) is **safe**: `xa_for_each` is built
   on `xa_find`/`xa_find_after`, which loop on `xas_retry()` —
   and `xas_retry()` returns true for zero entries
   (`include/linux/xarray.h:1532-1540`), so zero entries are
   skipped, exactly as the `9f4c322b` commit message states
   ("the XA_ZERO_ENTRY marker … hides the entry from concurrent
   netlink dumps"). The low-level `xas_for_each` *does* yield zero
   entries, which is why `rdma_restrack_count()` checks
   `xa_is_zero()` (`restrack.c:74`) — the one place that needs it.
   Likewise `rdma_restrack_get_byid()` is safe: `xa_load()`
   converts zero to NULL (`lib/xarray.c:1625`).
2. **`fill_stat_counter_qps()` (`nldev.c:991-1025`) QP/counter UAF** —
   no restrack get on the counted QPs, but it holds the QP
   restrack `xa_lock` for the whole loop (blocking
   `rdma_restrack_begin_del()`'s `xa_cmpxchg`), and a manual
   counter-unbind's `counter_release()` blocks in
   `rdma_restrack_del()` waiting for the *counter* res kref that the
   caller (`fill_res_counter_entry` via `res_get_common_*`) holds
   across the fill. QP memory and counter memory are both pinned
   for the read. Safe.
3. **`fill_res_cm_id_entry()` NULL `id.device`** (`nldev.c:674`) —
   CM_IDs enter restrack only via `cma_attach_to_dev()` paths
   (`cma.c:865,922,990,…`) which set `id.device` first, and
   `_destroy_id()` (`cma.c:2062`) calls `rdma_restrack_del()` —
   waiting for dump krefs — before `cma_release_dev()` NULLs the
   device (`cma.c:602`). Safe.
4. **`ucma_get_ctx_dev()` `cm_id` NULL race** (`ucma.c:164-175`) —
   the caller holds a ctx refcount; `ucma_close_id()`
   (`ucma.c:177-192`) only NULLs `ctx->cm_id` after
   `wait_for_completion()` on that same refcount. Safe.
5. **MR `pd` re-register race in nldev** — already fixed in-tree by
   `rdma_restrack_sync()` (`50d5c02a`); the in-place `rereg` path
   syncs at `uverbs_cmd.c:864-865`, and `fill_res_mr_entry()` reads
   `mr->pd` via `READ_ONCE` (`nldev.c:748`). Safe.
6. **DMABUF alloc-begin file leak** (`uverbs_std_types_dmabuf.c:159`
   overwriting `uobj->object`) — the DMABUF type is declared with
   `_fops = NULL` (`:202-204`), so `alloc_begin_fd_uobject()`
   (`rdma_core.c:517-526`) never creates the anon file that the
   handler would leak. No leak. The abort-path
   `fd_destroy_uobj` NULL-`mmap_entry` deref similarly never runs:
   abort goes through `alloc_abort`, not `destroy_hw`
   (`rdma_core.c:167-170`).
7. **`ib_uverbs_poll_cq()` unbounded `copy_to_user`**
   (`uverbs_cmd.c:1214-1226`) — `resp.count < cmd.ne` is bounded by
   `ib_poll_cq()`, and any overrun writes only into the caller's own
   user address space past `outbuf` (which `verify_hdr` checked only
   for `resp_size`). Self-harm only, no kernel-memory consequence.
8. **Legacy ex-create-CQ `flags` not masked** (`uverbs_cmd.c:1045`
   copies `cmd->flags` unchecked; ioctl path masks at
   `uverbs_std_types_cq.c:93-98`) — in-tree drivers ignore unknown
   core CQ flags (rxe) or validate their own UHW flags (mlx5);
   no demonstrated consequence. Defense-in-depth at most.
9. **Duplicate IDs in `IDRS_ARRAY` attrs** (`uverbs_ioctl.c:120-128`) —
   READ duplicates merely take the object read-lock twice and
   release it twice; WRITE duplicates fail the second
   `try_lock`. The sole in-tree user (mlx5 flow actions) inc/dec
   pairs per element. No core memory error shown.
10. **Double `nldev_dellink`** (`nldev.c:1896-1906`) — the
    `dellink` op is mutex-serialised, and
    `ib_unregister_device_and_put()` is explicitly documented and
    implemented to be safe under concurrent callers
    (`device.c:1624-1638`, fenced at `:1567-1569`). The second
    rxe `dellink` is a no-op (`rxe_net_del` tolerates a missing
    netdev). Safe.
11. **`cma_netdev_callback()` list mutation** (`cma.c:5227-5232`) —
    iterations run under the global `lock` mutex and
    `cma_netdev_change()` (`cma.c:5186-5210`) only queues work; it
    does not modify `id_list`/`dev_list`. Safe.

## Bottom line

Ranked for submission: **F2** (ioctl `SOURCE_QPN` capability bypass)
is the smallest, safest fix with an in-file precedent on both the
legacy and ioctl paths, and the only finalist with a feasible
rxe/QEMU observable (return-code asymmetry). **F1** is the strongest
code-validity story — a residual lifetime hole in the just-merged
`9f4c322b` DRIVER_FAILURE fix — but needs a destroy-failing driver
(mlx5-class) to reproduce and a maintainer decision on abandon
semantics (unlist vs leak-the-uobject). **F3** is a trivial one-line
XRCD refcount leak, ENOMEM-only and unreachable on rxe. All three
are code-proven by re-read but **none is runtime-reproduced and none
is duplicate-cleared for unmerged patches (lore/PatchWork
unreachable from this environment; GitHub merged-history searches
found no duplicate)**. Per assignment constraints this hunt made no
patch, no commit, and no build/run; the only file written is this
report.
