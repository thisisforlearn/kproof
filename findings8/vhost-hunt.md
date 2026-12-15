# vhost core hunt — findings8/vhost-hunt.md

Date: 2026-12-15. Kernel (read-only): `D:\bugs-in-linux\linux`, VERSION=7 PATCHLEVEL=4
SUBLEVEL=0 EXTRAVERSION=-rc6 (shallow snapshot, one commit `36727e33d`).
Scope honoured: `drivers/vhost/vhost.c`, `net.c`, `scsi.c`, `vringh.c` only
(`iotlb.c`, `vdpa_sim.c`, `vsock.c`, `lib/iov_iter.c` read *only* as
reachability/mitigation context; no finding is located in them).
Method: full re-read of the descriptor, mem-table and worker paths;
every line below re-read and confirmed in this tree. No kernel file modified,
nothing built or run, no commit/push.

## Hard gate — duplicate search (all candidates: UNVERIFIED)

Per instructions every candidate was gated against lore / PatchWork / syzbot
before being kept. **All external search was blocked, so no candidate can be
claimed non-duplicate:**

- `websearch` (4 queries: translate_desc overflow, SET_MEM_TABLE zero-size,
  syzbot vhost_workers_free UAF, IN_ORDER nheads): HTTP 402 on every query.
- lore.kernel.org (`?q=vhost+translate_desc+overflow`): Anubis bot-wall
  ("could not load its JavaScript … Proof of Work"), no content returned.
- patchwork.kernel.org API (`/api/1.2/patches/?q=vhost translate_desc`):
  same Anubis bot-wall.
- syzkaller dashboard URL: HTTP 404; no syzbot content retrieved.
- Google via webfetch: consent stub only.

Disposition: **UNVERIFIED-DUP** for F1–F5. Before submitting any of these,
re-run lore/PatchWork/syzbot searches from an unblocked network and drop
any that already have a patch/fix posted. Nothing below is asserted to be
unsubmitted; scores assume the duplicate check still passes.

---

## F1 — vringh `range_check()`: zero-length descriptor at addr 0 is inflated to the whole range

Location: `drivers/vhost/vringh.c:154-159,172-174` (re-read confirmed),
consumed at `vringh.c:392-418`, reachable via `vringh_getdesc_user()`
(`vringh.c:742-744`, passes `range_check`).

```c
/* To end of memory? */
if (unlikely(addr + *len == 0)) {          // line 155
    if (range->end_incl == -1ULL)
        return true;
    goto truncate;                          // line 158
}
...
truncate:
    *len = range->end_incl + 1 - addr;      // line 173
```

The `addr + *len == 0` test is meant to detect a descriptor ending exactly
at 2^64, but it also matches `addr==0 && *len==0` — a legal zero-length
guest descriptor. For any range whose `end_incl != U64_MAX` (every normal
user-mode range), this falls into `truncate:` and **increases** `*len` from
0 to `end_incl + 1` (the entire remainder of the range). `range_check` is
documented "May reduce *len" (line 142) — it must never grow it.

Consequences traced in `__vringh_iov()`:

1. The bogus inflated length is stored as a real iov entry
   (`vringh.c:409-411`: `iov_len = len`).
2. The `len != desc.len` split path (`:413-418`) then computes the remainder
   in u32: `desc.len = 0 - len` wraps to a huge u32, `desc.addr += len`,
   and loops at `again:` — i.e. a zero-length descriptor turns into a
   multi-segment traversal with a wrapped remainder length. In the common
   single-range case the second `range_check` fails (`getrange` returns
   false past the end) and the whole getdesc fails with `-EINVAL` while the
   inflated entry is already in the caller's riov/wiov. In contiguous
   multi-range setups (remainder an exact multiple of 2^32, next range
   present) traversal instead continues adding large bogus segments,
   forcing repeated `resize_iovec()` growth from a descriptor that
   claimed zero bytes.

Guest control: descriptor `addr`/`len` come from the other side of the
ring (guest memory in user/iotlb vringh deployments); `addr=0, len=0` is
one crafted descriptor. No host OOB *mapping* is created (all segments stay
inside returned ranges), so severity is integrity/DoS of the consumer, not
direct host-memory disclosure — which is why this is not scored higher.

Fix (one line, mergeable): early-out on zero length before the wrap test,
e.g. `if (!*len) return true;` after the range `BUG_ON`, or guard the
end-of-memory test with `*len &&`. A regression case belongs in
`tools/virtio/vringh_test.c` (zero-len desc at 0 must yield a zero-len iov).

**Score: 2.5/5.** Mergeability high (trivial, obviously correct).
Proof feasibility high: `vringh_getdesc_user` + a stub `getrange` returning
one finite range is a pure host userspace test via the existing
`tools/virtio/vringh_test` harness — no guest VM, no QEMU, no kernel module
needed (see feasibility section). Not higher because the only in-tree
`_user` caller is the test tool; real-world consumer reach is limited.

## F2 — vringh `__vringh_iov()`: returning from an indirect descriptor to index 0 silently truncates the chain

Location: `drivers/vhost/vringh.c:421-432` (re-read confirmed), with
`move_to_indirect()` at `:199-217` and `return_from_indirect()` at `:245-254`.

```c
if (desc.flags & cpu_to_vringh16(vrh, VRING_DESC_F_NEXT)) {
    i = vringh16_to_cpu(vrh, desc.next);
} else {
    if (unlikely(up_next > 0)) {           // line 425
        i = return_from_indirect(...);
        ...
    } else
        break;                              // line 431: chain ends here
}
```

`move_to_indirect()` encodes the parent descriptor's continuation in
`up_next`: parent `next` value if `VRING_DESC_F_NEXT` is set, `-2` if the
indirect descriptor was the last in its chain, `-1` = "not in indirect".
A parent continuation of **index 0 is legitimate** (descriptor chains are a
linked graph; a chain may run e.g. head=1 (indirect) → continuation at
main-table index 0). But the completion test is `up_next > 0`, so
`up_next == 0` falls into `break`: `__vringh_iov()` returns success with
only the indirect segments, silently dropping every descriptor after the
indirect. The vhost-core analogue handles this correctly
(`vhost.c:2815-2826` `next_desc()` returns 0 and the loop continues;
`vhost.c:3060`), which makes the vringh asymmetry a clear logic bug.

Impact: a guest that builds a non-sequential chain through an indirect
descriptor wrapping to index 0 gets a truncated iov from
`vringh_getdesc_{kern,iotlb}` (vdpa-sim/blk/net and mlx5 ctrl-vq consumers)
with no error — data-path truncation/corruption for that buffer, no OOB
(the `i >= desc_max` check at `:434-438` still guards the returned index).
Normal Linux guest drivers allocate descriptors sequentially and only use
indirect at the chain head with a sequential continuation, so this needs a
crafted/fuzzed descriptor table.

Fix (one line): `if (unlikely(up_next >= 0))` — `-1`/`-2` are the only
negative sentinels. Add a `vringh_test` case: indirect at index 1 with
`next=0`, normal descriptor at 0 must be visited.

**Score: 2.5/5.** Mergeability high. Proof feasibility high (host
`vringh_test`-style harness, crafted desc table, no guest needed).
Not higher: needs a non-standard guest descriptor layout; no memory-safety
impact.

## F3 — `VHOST_SET_MEM_TABLE`: zero-size region at guest_phys_addr 0 becomes a whole-address-space mapping; inactive VQs skip all region validation

Locations: `drivers/vhost/vhost.c:2075-2081` (end computation),
`:2084-2085` + `memory_access_ok()` at `:1339-1361` (skip at `:1351-1355`),
`vhost_iotlb_add_range()` end computation in `iotlb.c:63,72-90` (context only).

```c
vhost_iotlb_add_range(newumem,
    region->guest_phys_addr,
    region->guest_phys_addr + region->memory_size - 1,   // lines 2076-2078
    region->userspace_addr, VHOST_MAP_RW)
```

- `memory_size == 0, guest_phys_addr == 0` ⇒ `last = 0 + 0 - 1 = U64_MAX`.
  `iotlb_add_range_ctx` only rejects `last < start` (`iotlb.c:63`) and then
  *special-cases* `[0, ULONG_MAX]` by splitting it into two maps covering
  the entire GPA space (`iotlb.c:72-90`). The ioctl therefore **succeeds**
  and installs a whole-address-space RW map for a region that is supposed
  to be empty, while the same zero-size region at any non-zero GPA is
  rejected (`last = start-1 < start` ⇒ `-EFAULT`). Empty regions have no
  business mapping anything.
- The asymmetry is provably unintended: the IOTLB-message path explicitly
  rejects zero size (`vhost.c:1768-1772` for UPDATE, `:1705-1708` for
  INVALIDATE), but `vhost_set_memory()` has no such check.
- Compounding: `memory_access_ok()` returns `true` unchecked for every VQ
  with `private_data == NULL` (`:1351-1355`), so when no backend is active
  the bogus table is installed without `vq_memory_access_ok()` ever seeing
  it (that check, `:1300-1323`, would reject the huge maps via
  `vhost_overflow`/`access_ok`). The same skip applies to any region whose
  `userspace_addr + memory_size` overflows: wrapped guest ranges are
  caught by `iotlb_add_range`, but overflowing *user* ranges are only
  caught later, at backend activation.

Honest impact bound: the ioctl caller is the owning host VMM (already
trusted to map host memory), and in-tree backends re-check
`vhost_vq_access_ok()` before activation (`net.c:1569`, scsi endpoint setup,
test run), so I could **not** construct a path in `net/scsi/test` where the
whole-space map is actually translated through after installation. This is
a validation hole / defence-in-depth bug (inconsistent ioctl semantics,
bogus state installed), not a demonstrated guest escape. It is still
mergeable: reject `!region->memory_size` in `vhost_set_memory()`, and
validate `vhost_overflow(userspace_addr, memory_size)` for every region
unconditionally instead of only under active backends.

**Score: 2.5/5.** Mergeability high (few lines, matches the IOTLB-msg path).
Proof feasibility trivial: host-side ioctl test against `/dev/vhost-test`
in a host VM — zero-size@0 returns 0 (bug), zero-size@nonzero returns
`-EFAULT`; no guest involved. Not higher: host-VMM-only trigger, activation
re-checks block exploitation in-tree.

## F4 — `translate_desc` / `iotlb_translate` / `iotlb_access_ok`: no explicit `addr+len` wrap check (currently only incidentally rejected)

Locations: `drivers/vhost/vhost.c:2774` (`translate_desc`), `:1943`
(`iotlb_access_ok`), `drivers/vhost/vringh.c:1047` (`iotlb_translate`).
All three compute `last = addr + len - 1` with no overflow test, unlike
`range_check()` which explicitly rejects wrapping guest descriptors
(`vringh.c:161-166`). Guest-controlled `desc.addr/len` reach all three
(`vhost.c:2890-2892, 3031-3033`; vringh iotlb via guest buffer addresses).

Full re-trace of the wrapping case (`addr` near 2^64, `len` crossing the
top) — an honest negative result on exploitability today:

- If `addr+len` wraps to a small non-zero value, `last < addr` and
  `vhost_iotlb_itree_first(umem, addr, last)` finds no overlapping interval
  (no map satisfies `start <= last_wrapped && last >= addr` for normal
  RAM-sized maps, and a `[0,U64_MAX]` map is split into two by
  `iotlb_add_range_ctx`), so translation fails `-EFAULT/-EINVAL` — safe by
  accident of interval semantics, not by validation.
- If `addr+len == 2^64` exactly, `last == U64_MAX` is a valid interval and
  the segment legitimately ends at the top; `len` (u32 in the vhost-core
  path) cannot exceed the top-map remainder without wrapping to non-zero,
  landing back in the first case.
- A wrap-to-continuation would need one un-split map spanning from
  `<= last_wrapped` to `>= addr` (e.g. `[0, U64_MAX-1]`), which normal
  activation checks (`access_ok`/`vhost_overflow`) and the `[0,U64_MAX]`
  split prevent in-tree.

So this is **missing explicit validation that is currently incidentally
mitigated**, worth a small hardening patch (`if (len && addr + len - 1 < addr)
return -EINVAL;` in all three, mirroring `range_check`) so the invariant
does not depend on interval-tree corner semantics and future map shapes.
I am explicitly *not* claiming a present OOB translation.

**Score: 2/5.** Mergeability good, but maintainers may class it as
hardening-only. Proof feasibility medium: host harness with crafted
top-of-GPA + GPA-0 regions (see below) can demonstrate today's `-EFAULT`
vs. a hypothetical wrap, but cannot demonstrate corruption in this tree —
which caps the score.

## F5 — Worker lifetime: `vhost_workers_free(sync=false)` scsi/test teardown relies on flush fencing; release ignores `vhost_scsi_clear_endpoint()` failure (residual UAF risk, not proven)

Locations: `drivers/vhost/vhost.c:733-765` (`vhost_workers_free`, RCU race
documented at `:744-756`, `synchronize_rcu()+flush` only under `sync`),
`drivers/vhost/scsi.c:2449-2451` (release), `drivers/vhost/test.c:166,241`.
Lockless queuers in scope: `vhost_vq_work_queue()` reads `vq->worker` under
RCU then dereferences it (`vhost.c:257-271,244-255`); scsi callers are
`vhost_scsi_release_cmd()` `scsi.c:531`, `vhost_scsi_tmf_flush_work()`
`:1671-1672`, `vhost_scsi_send_evt()` `:1916`.

What I verified: with `sync=false`, `vhost_workers_free` clears
`vq->worker` (`vhost.c:741-742`) and frees workers with no
`synchronize_rcu()` and no flush, so an RCU reader that fetched a worker
pointer just before the clear can still dereference freed memory in
`vhost_worker_queue()` (`worker->work_list`, `worker->ops->wakeup`).
Net (`net.c:1455,1664`) and vsock already pass `sync=true` for exactly this
reason (vsock comment `vsock.c:924-930`, context only). Scsi and test pass
`false`.

Why I am **not** claiming a proven UAF in scsi/test: on the success path,
`vhost_scsi_clear_endpoint()` fences every lockless queuer before release
reaches cleanup — backend cleared under each `vq->mutex` (`scsi.c:2260-2265`),
`vhost_scsi_flush()` waits out all inflight cmds *and* TMFs (`:2267,2301`;
TMF inflight is only released by `vhost_scsi_release_tmf_res()` after its
resp work runs, `:497-504`), events are fenced by the backend check under
`vq->mutex` in `vhost_scsi_do_plug()` (`:2601-2611`) and by
`tpg->vhost_scsi = NULL` under `tv_tpg_mutex` (`:2284-2290`); test is
fenced by `vhost_dev_stop()` poll removal + flush (`test.c:163-166`).

The residual hole is the error path: `vhost_scsi_release()` discards the
return value of `vhost_scsi_clear_endpoint()` (`scsi.c:2449`) and proceeds
to `vhost_dev_cleanup(..., false)` + `kfree(vs)` regardless. If clear fails
early (e.g. `vhost_vq_access_ok()` false at `:2222-2226`), target sessions
are never torn down/flushed, and a later target-core
`vhost_scsi_release_cmd()` completion can queue work through a freed
`vs`/worker. I could not prove `access_ok` can fail at release time after a
successful endpoint setup (mem-table, ring addr, log base and LOG_ALL
feature changes are all re-validated while a backend is active), so this
stays a hardening item: pass `sync=true` in scsi (and test, for symmetry)
and/or bail out of release if clear fails — defence against the exact race
the `sync` parameter exists for, at negligible cost on a teardown path.

**Score: 1.5/5.** Mergeability plausible (one-word change + comment), but
without a reproducer maintainers will ask for one. Proof feasibility low:
needs a host VM with vhost-scsi target configured, an initiator driving
completions, forced clear-endpoint failure, concurrent close, and KASAN —
the most expensive proof of the set (see below).

---

## Investigated and NOT claimed (checked, mitigated in-tree)

- **Log-array overflow via `vhost_get_vq_desc_n`** (`vhost.c:2902-2906,
  3044-3048`): `log[*log_num]++` has no capacity parameter, but every entry
  requires a translated iov, so entries ≤ iovs ≤ caller `iov_size`;
  allocations are `iov_limit` (`vhost.c:530`; net `UIO_MAXIOV+VHOST_NET_BATCH`
  at `net.c:1391`, scsi/test `UIO_MAXIOV`). Bounded. No claim.
- **`iov_size - iov_count` underflow** (`vhost.c:2867,2891-2892,2995,3032`):
  `translate_desc` returns `-ENOBUFS` at capacity (`:2779-2782`) before any
  store past the array; count cannot exceed `iov_size` on the next
  iteration. Pointer arithmetic past one-past-end is formed but never
  dereferenced. No claim.
- **`vhost_free_worker` flush is a no-op when `attachment_cnt==0`**
  (`vhost.c:996-1009` vs early return `:284-285`): re-traced — detach paths
  already did `synchronize_rcu()`+flush under `worker->mutex`
  (`:945-948,498-506`), and both attach/free ioctls are serialised by
  `dev->mutex` in callers (`scsi.c:2520-2522`), so no work can sneak in
  between the check and `kfree`. Dead-looking code, not a UAF. No claim.
- **IN_ORDER `total > vq->num` rejection** (`vhost.c:3191-3197`): with a
  small ring (`num < 64`) a >`num` packet batch fails signalling and wedges
  the queue, but a well-behaved guest cannot have more than `num` buffers
  outstanding; reaching it needs the guest to repost slots before used
  signalling (self-inflicted). Functional only. No claim.
- **`__vringh_complete` multi-entry wrap** (`vringh.c:467-474`): trusts
  kernel callers' `num_used`; not guest-controlled. No claim.
- **Stale `meta_iotlb` after `VHOST_SET_MEM_TABLE`**: meta caches only
  exist in device-IOTLB mode where SET_MEM_TABLE's umem maps are not the
  cached objects, and ring addr/num changes reset meta
  (`vhost.c:2200-2206`); IOTLB update/invalidate also reset (`:1691,1709`).
  No claim.
- **Scsi sgl/`exp_data_len` truncation** (`scsi.c:1453-1464,1568-1594`):
  u32 truncation of >4GiB guest buffers mismatches the mapped sgl length,
  but all copies stay inside the pinned guest iovs. No host OOB. No claim.

## Proof feasibility (QEMU vhost is not in the guest — assessment)

None of the candidates needs a guest kernel under test. The practical
proving ground is a **host VM** (one QEMU instance acting as the machine
running this kernel) with `CONFIG_VHOST_TEST`, `CONFIG_VHOST_NET` and
`CONFIG_VHOST_SCSI` built in/`=m`, where the *test harness process in the
host VM* plays both VMM and guest-ring owner: it `mmap`s ring memory in its
own address space, installs mem regions with `VHOST_SET_MEM_TABLE`, writes
crafted descriptors directly, and kicks via eventfd. The kernel cannot
tell this from QEMU+guest — descriptors are just memory.

- **F1, F2 (vringh): easiest.** `tools/virtio/vringh_test.c` already
  exercises `vringh_getdesc_user` with a stub `getrange` in plain host
  userspace. Adding a zero-len@0 descriptor (F1) and an indirect→0 chain
  (F2) is a small test-programme change; no kernel boot at all for the
  logic (the tree's `vringh.c` compiled into the tool). Hours, not days.
- **F3 (mem table): trivial.** ~50-line host C programme opening
  `/dev/vhost-test`, issuing `VHOST_SET_MEM_TABLE` with zero-size regions
  at GPA 0 vs non-zero; success-vs-`-EFAULT` asymmetry is the reproducer.
  Host VM with vhost-test module only.
- **F4 (translate wrap): medium.** Host harness on `/dev/vhost-net`
  (socketpair/tap backend) with two regions — one ending at the GPA top,
  one at GPA 0, each backed by a canary buffer — then an RX descriptor
  crossing the top. Expected today: `-EFAULT`, queue stalls, canaries
  intact (proving the incidental mitigation); the patch turns an implicit
  interval-tree accident into an explicit `-EINVAL`. Valuable as a
  regression test, weak as a bug demonstration — hence 2/5.
- **F5 (worker sync): hardest.** Needs vhost-scsi target configfs setup in
  the host VM, a real initiator (guest VM or loopback initiator) generating
  completions/TMFs, forced `clear_endpoint` failure mid-teardown, repeated
  open/close under KASAN+lockdep, hoping to hit the RCU window
  (`vhost.c:262-266` vs `:741-742,730`). Even then, the fencing analysis
  above says the success path is safe; the test would mostly prove the
  error path. Recommend proposing F5 as hardening alongside F3-class
  fixes rather than standalone.

Overall: F1/F2 are the best submissions (clean logic bugs, host-only
proofs, one-line fixes). F3 is a solid third. F4 is hardening. F5 should
not be submitted as a bug without a KASAN splat.

## Summary table

| ID | Location | Bug | Score /5 | Dup gate |
|----|----------|-----|----------|----------|
| F1 | `vringh.c:155,173` | zero-len desc @0 inflated to full range | 2.5 | UNVERIFIED (blocked) |
| F2 | `vringh.c:425` | indirect→index0 continuation dropped | 2.5 | UNVERIFIED (blocked) |
| F3 | `vhost.c:2075-2081,1351-1355` | zero-size@0 → whole-GPA map; inactive-VQ validation skip | 2.5 | UNVERIFIED (blocked) |
| F4 | `vhost.c:2774,1943`; `vringh.c:1047` | no explicit addr+len wrap check (incidentally rejected) | 2.0 | UNVERIFIED (blocked) |
| F5 | `vhost.c:733-756`; `scsi.c:2449-2451`; `test.c:166,241` | `sync=false` worker free + ignored clear-endpoint failure (unproven UAF risk) | 1.5 | UNVERIFIED (blocked) |
