# rxe hunt - drivers/infiniband/sw/rxe (Linux 7.4.0-rc6 tree)

Scope: mainline source at `D:\bugs-in-linux\linux` (shallow clone, no git history).
Method: whole-file reads of rxe_recv.c, rxe_net.c, rxe_resp.c, rxe_comp.c, rxe_req.c,
rxe_qp.c, rxe_task.c, rxe_pool.c, rxe_mr.c, rxe_mw.c, rxe_mcast.c, rxe_odp.c,
rxe_queue.{c,h}, rxe_verbs.c, rxe_av.c, rxe_icrc.c, plus callers in the core
(`ib_modify_qp_is_ok`, `ib_map_mr_sg`, `ib_sg_to_pages`) and the skb helpers.
Patch-status check: `lore.kernel.org` is behind Anubis and refused the fetch in this
environment; I used the syzbot bug pages and marc.info (linux-rdma archive) instead.

## Ranked findings

| # | Finding | Code | Kind | Severity | Confidence | Patch status upstream |
|---|---------|------|------|----------|------------|-----------------------|
| 1 | `find_resource()` matches a replayed READ to a FLUSH resource; union aliasing turns it into an arbitrary-MR / DMA-MR kernel read | rxe_resp.c:1330, 686, 1376, 962, 896 | memory disclosure | high | high | patch posted 2026-11-20 (Yiran Qiu), not in this tree |
| 2 | FLUSH request on an RC QP with `max_dest_rd_atomic == 0` writes through `ZERO_SIZE_PTR` in `rxe_prepare_res()` | rxe_resp.c:343, 707 ; rxe_qp.c:181, 720 | kernel oops / DoS | high | high | patch posted 2026-11-22 (Andrew Stellman, v2), not in this tree |
| 3 | Unlocked `skb_peek(&qp->req_pkts)` in the responder races `skb_queue_tail()` (KCSAN, syzbot `96410bbea3c2f06f292f`) | rxe_resp.c:62 vs 53 ; skbuff.h:2187 | data race | medium | high (race) / medium (harm) | skbuff READ_ONCE patch posted 2026-12-08; no rxe-side patch |
| 4 | User-space SQ `producer_index` is used unmasked: requester never runs out of WQEs, ERR-state task re-arms itself forever, QP ref never drops -> `__rxe_cleanup` 50 s timeout | rxe_queue.h:108 ; rxe_req.c:48, 55, 170 ; rxe_task.c:40 ; rxe_pool.c:205 | DoS / livelock | high | high (unmasked use) / medium-high (hang) | patch posted 2026-11-23 ("Don't trust the user space SQ producer index"), not in this tree |
| 5 | Packet enqueued while a task is DRAINED (modify_qp RESET / MAX_DEST_RD_ATOMIC window, or ENOMEM leaves it disabled) is never scheduled; its QP ref is only released on the next packet or after the 50 s destroy timeout | rxe_qp.c:566, 570, 598, 717, 726 ; rxe_task.c:271, 40 ; rxe_resp.c:54 | lost wakeup / hang | medium | medium | no patch found |

---

## 1. READ replay through a FLUSH resource: type confusion in the responder resource union

### Evidence (read in the tree)

`struct resp_res` is a union of per-operation state (rxe_verbs.h:173-199):

```c
struct resp_res {
	int			type;
	int			replay;
	u32			first_psn;
	u32			last_psn;
	u32			cur_psn;
	enum rdatm_res_state	state;

	union {
		struct { u64 orig_val; } atomic;
		struct { u64 va_org; u32 rkey; u32 length; u64 va; u32 resid; } read;
		struct { u32 length; u64 va; u8 type; u8 level; } flush;
	};
};
```

`rxe_prepare_res()` fills PSNs only for READ and ATOMIC/ATOMIC_WRITE, not for FLUSH
(rxe_resp.c:651-694; FLUSH case at 686-691):

```c
	case RXE_FLUSH_MASK:
		res->flush.va = qp->resp.va + qp->resp.offset;
		res->flush.length = qp->resp.length;
		res->flush.type = feth_plt(pkt);
		res->flush.level = feth_sel(pkt);
	}
```

`find_resource()` matches solely on the PSN range and ignores the resource type
(rxe_resp.c:1330-1347):

```c
static struct resp_res *find_resource(struct rxe_qp *qp, u32 psn)
{
	...
		if (res->type == 0)
			continue;
		if (psn_compare(psn, res->first_psn) >= 0 &&
		    psn_compare(psn, res->last_psn) <= 0)
			return res;
```

The duplicate-READ path then treats that resource as a READ (rxe_resp.c:1376-1421):

```c
		res = find_resource(qp, pkt->psn);
		...
			if (iova < res->read.va_org ||
			    resid > res->read.length ||
			    (iova + resid) > (res->read.va_org + res->read.length)) {
				rc = RESPST_CLEANUP;
				goto out;
			}
			if (reth_rkey(pkt) != res->read.rkey) { ... }
			res->cur_psn = pkt->psn;
			res->state = (pkt->psn == res->first_psn) ?
					rdatm_res_state_new : rdatm_res_state_replay;
			res->replay = 1;
			res->read.va_org = iova;
			res->read.va = iova;
			res->read.resid = resid;
			qp->resp.res = res;
			rc = RESPST_READ_REPLY;
```

`read_reply()` then re-resolves the MR from the union-aliased `rkey` and copies from it
(rxe_resp.c:953-998):

```c
	if (res->state == rdatm_res_state_new) {
		if (!res->replay || qp->resp.length == 0) {
			...
		} else {
			mr = rxe_recheck_mr(qp, res->read.rkey);
			if (!mr)
				return RESPST_ERR_RKEY_VIOLATION;
		}
	...
	err = rxe_mr_copy(mr, res->read.va, payload_addr(&ack_pkt),
			  payload, RXE_FROM_MR_OBJ);
```

`rxe_recheck_mr()` validates only that the rkey names a live MR, not PD or access
(rxe_resp.c:920-929):

```c
	mr = rxe_pool_get_index(&rxe->mr_pool, rkey >> 8);
	if (!mr)
		return NULL;
	if (mr->rkey != rkey || mr->state != RXE_MR_STATE_VALID) {
		rxe_put(mr);
		return NULL;
	}
	return mr;
```

And `rxe_mr_copy()` on a DMA MR performs no range check at all
(rxe_mr.c:27-31, 385-411):

```c
	switch (mr->ibmr.type) {
	case IB_MR_TYPE_DMA:
		return 0;
```

### Trigger / path

Attacker owns an RC QP connected to a victim RC QP on the same rxe device.
`res->read.rkey` and `res->read.length` overlap `flush.va` (offset 32 within the
union), and `res->read.va_org` overlaps `flush.length` (offset 24). A FLUSH request's
RETH `va` is attacker-chosen and needs no QP access bit when the FETH persistence
type is zero (rxe_resp.c:216-224 checks access only for GLOBAL/PERSISTENT).
After the FLUSH has overwritten those union words, a retransmitted READ whose PSN
falls in the FLUSH slot's stale PSN range is matched by `find_resource()`, passes
the aliased iova/length/rkey checks (all attacker-chosen), and is replayed by
`read_reply()` through `rxe_recheck_mr()`. The response carries data read from the
target MR at the attacker's iova. With the per-PD DMA MR (`rxe_get_dma_mr`,
rxe_verbs.c:1226-1255) the range check is skipped and the read is arbitrary kernel
memory. rkey = index << 8 | key; the 8-bit key can be brute-forced (<=256 tries).

### Consequence

Kernel memory disclosure (MR contents of any PD, and kernel memory via a DMA MR).
The FLUSH completion clears `qp->resp.res` (rxe_resp.c:1279-1290 via
`send_read_response_ack`), so the next duplicate request starts from `!res` and can
match the stale resource.

### Confidence

High: every step is in the quoted code, and the same analysis is in the posted fix.

### Disproof test

Send a duplicate READ with a PSN inside a FLUSH resource's stale range and an rkey
belonging to another PD's MR; check whether a READ response is emitted at all. With
a type check it must be dropped. (The patch changelog reports exactly this repro.)

### Fix sketch (do not apply)

Tag each `resp_res` with its operation type, match a duplicate only to the same type,
and initialise `first_psn/last_psn/cur_psn` for FLUSH resources in `rxe_prepare_res()`.

### Lore / patch check

Posted: "[PATCH] RDMA/rxe: match a duplicate request to a resource of its own type",
Yiran Qiu, 2026-11-20, message-id `20261120055951.302239-1-eritque-arcus@ikuyo.dev`.
The local `find_resource()` still has the one-argument signature (rxe_resp.c:1330), so
the patch is not in this tree.

---

## 2. FLUSH on a QP with max_dest_rd_atomic == 0 dereferences ZERO_SIZE_PTR

### Evidence

`check_resource()` gates READ/ATOMIC/ATOMIC_WRITE on `max_dest_rd_atomic`, but not
FLUSH (rxe_resp.c:343-361):

```c
	if (pkt->mask & (RXE_READ_OR_ATOMIC_MASK | RXE_ATOMIC_WRITE_MASK)) {
		if (likely(qp->attr.max_dest_rd_atomic > 0))
			return RESPST_CHK_LENGTH;
		else
			return RESPST_ERR_TOO_MANY_RDMA_ATM_REQ;
	}
	...
	return RESPST_CHK_LENGTH;
```

The RC FLUSH opcode has `RXE_FLUSH_MASK` but neither `RXE_READ_OR_ATOMIC_MASK` nor
`RXE_ATOMIC_WRITE_MASK` (rxe_opcode.c:393-403), and `IB_WR_FLUSH` is a valid RC send
opcode (rxe_opcode.c:104-109).

`process_flush()` then calls `rxe_prepare_res()` (rxe_resp.c:704-709), which indexes the
resource array (rxe_resp.c:658-660) and calls `free_rd_atomic_resource()`
(rxe_qp.c:179-182):

```c
static void free_rd_atomic_resource(struct resp_res *res)
{
	res->type = 0;
}
```

When the QP was moved INIT->RTR with `attr->max_dest_rd_atomic == 0`,
`rxe_qp_from_attr()` stores 0 and allocates zero elements (rxe_qp.c:707-729,
151-161):

```c
		int max_dest_rd_atomic = attr->max_dest_rd_atomic ?
			roundup_pow_of_two(attr->max_dest_rd_atomic) : 0;
		...
		qp->attr.max_dest_rd_atomic = max_dest_rd_atomic;
		err = alloc_rd_atomic_resources(qp, max_dest_rd_atomic);
```

`kzalloc_objs(P, 0)` is `kzalloc(0)` and returns `ZERO_SIZE_PTR` (`(void *)16`), not
NULL (include/linux/slab.h:264-271, 1087-1091, 1157-1158; mm/slub.c:5526). So
`qp->resp.resources == (void *)16`, and `rxe_prepare_res()` writes
`res->type = 0` at address 0x10.

### Trigger

User verbs: create RC QP, modify INIT->RTR with max_dest_rd_atomic = 0 (the mask is
required for RC, the value 0 is accepted), RTS; register an MR with
`IB_ACCESS_FLUSH_GLOBAL` (rxe advertises `IB_DEVICE_FLUSH_GLOBAL`,
rxe_param.h:54) and set QP access flags including flush (rxe_qp.c:501-506,
734-735); send an RC FLUSH WQE with FETH level `IB_FLUSH_MR` to itself over loopback
(dest_qpn = own qpn, dmac = own MAC) or to a peer QP.

### Consequence

The responder work item faults at 0x10 (general protection / KASAN null-ptr-deref),
killing the worker; the QP then cannot be destroyed and `__rxe_cleanup` warns
(rxe_pool.c:212). Denial of service; worse with panic_on_oops.

### Confidence

High: the condition is a plain mask test, and the ZERO_SIZE_PTR return is documented.

### Disproof test

Set max_dest_rd_atomic = 0 on an RC QP, send FLUSH, and observe `free_rd_atomic_resource`
with `res == 0x10` under KASAN. With a `RXE_FLUSH_MASK` check the request must be NAKed
with Invalid Request.

### Fix sketch (do not apply)

Add `RXE_FLUSH_MASK` to the guarded mask in `check_resource()` so a FLUSH without
responder resources gets the same Invalid Request NAK as a READ.

### Lore / patch check

Posted: "[PATCH rdma-next v2] RDMA/rxe: Require a responder resource for FLUSH",
Andrew Stellman, 2026-11-22. The local `check_resource()` lacks the FLUSH test, so it
is not in this tree. The patch changelog contains a matching oops in
`free_rd_atomic_resource`.

---

## 3. KCSAN race: unlocked skb_peek() of qp->req_pkts vs skb_queue_tail()

### Evidence

Producer (receive path, may be softirq or the loopback sender task), rxe_resp.c:51-55:

```c
void rxe_resp_queue_pkt(struct rxe_qp *qp, struct sk_buff *skb)
{
	skb_queue_tail(&qp->req_pkts, skb);
	rxe_sched_task(&qp->recv_task);
}
```

Consumer (recv_task), rxe_resp.c:57-68:

```c
	skb = skb_peek(&qp->req_pkts);
	if (!skb)
		return RESPST_EXIT;
	*pkt_p = SKB_TO_PKT(skb);
	return (qp->resp.res) ? RESPST_READ_REPLY : RESPST_CHK_PSN;
```

`skb_peek()` is explicitly documented as requiring the queue lock or a private
queue, and does a plain read (include/linux/skbuff.h:2174-2194):

```c
 *	You must hold
 *	the appropriate locks or have a private queue to do this.
...
	struct sk_buff *skb = list_->next;
```

`skb_queue_tail()` takes `list->lock` and `__skb_insert()` does the writes
(net/core/skbuff.c:4192-4199; include/linux/skbuff.h:2315-2327):

```c
	WRITE_ONCE(((struct sk_buff_list *)prev)->next, newsk);
	WRITE_ONCE(list->qlen, list->qlen + 1);
```

Dequeue paths are locked (`cleanup()` rxe_resp.c:1316, `drain_req_pkts()`
rxe_resp.c:1509, both `skb_dequeue`), so the responder is the only consumer, but the
producer is concurrent.

syzbot report (`https://syzkaller.appspot.com/bug?extid=96410bbea3c2f06f292f`,
crash 2026-12-07): write of `qp->req_pkts.next` (0xffff88810cc353b8) from
`rxe_resp_queue_pkt` via `rxe_loopback` in the sender task vs read from `skb_peek` in
`rxe_receiver`; "value changed: 0xffff88810cc353b8 -> 0xffff888104eae700", i.e. the
head changed from pointing at itself (empty) to an skb.

### Ownership trace

- `qp->req_pkts` is per-QP, filled by `rxe_resp_queue_pkt()` only.
- Skbs are consumed by the recv_task (`rxe_receiver`): peeked (not removed) while
  being processed, removed by `cleanup()`/`drain_req_pkts()` under the queue lock.
- Each queued skb carries one QP ref (from `hdr_check`, rxe_recv.c:153) and one
  ib_device ref; they are dropped in `cleanup()`/`drain_req_pkts()`.
- Task serialisation makes the consumer single; `rxe_qp_reset()` and QP cleanup
  call `rxe_receiver()` directly only after `rxe_disable_task()`.

### Is it harmful?

The raced word is only `head->next`. The producer appends a fully initialised skb
under the lock and the consumer never touches the tail skb's link fields while it is
queued, so the peek itself cannot corrupt the list or free the skb. The real gap is
ordering: the plain read has no acquire, so on a weakly ordered CPU the responder can
dereference the skb before the producer's earlier writes to `skb->cb`
(`struct rxe_pkt_info`: mask/opcode/psn/hdr/paylen, written in `rxe_rcv`) are
visible, and the responder parses stale metadata. On x86 TSO this does not happen;
on arm64 it is architecturally possible. I rate the race real and the practical
memory-corruption risk low-to-medium (syzbot labels it `race:harmful`).

### Disproof test

If the consumer always synchronised with the producer's unlock (e.g. by taking
`qp->req_pkts.lock` around the peek), KCSAN must stop reporting it. A plain
`READ_ONCE()` annotation will also silence KCSAN but will not prove ordering.

### Fix sketch (do not apply)

Take `qp->req_pkts.lock` (irqsave) around the `skb_peek()` in `get_req()` (or peek
under the lock and keep the skb pinned), giving the consumer acquire semantics. A
`READ_ONCE()` in `skb_peek()` alone only hides the report.

### Lore / patch check

Posted 2026-12-08: "[PATCH] skbuff: annotate skb_peek() with READ_ONCE()" (syzbot
discussion for this bug). The local `skb_peek()` has no READ_ONCE
(include/linux/skbuff.h:2187-2194). No rxe-side patch found.

---

## 4. Unmasked user SQ producer index keeps the requester busy forever

### Evidence

`queue_get_producer()` returns the user-owned index unmasked
(rxe_queue.h:100-125):

```c
	case QUEUE_TYPE_FROM_CLIENT:
		/* used by rxe, client owns the index */
		prod = smp_load_acquire(&q->buf->producer_index);
```

`producer_index` lives in the mmap'd UAPI header (include/uapi/rdma/rdma_user_rxe.h:220-226),
so a user process can write any u32.

`__req_next_wqe()` compares the driver's masked index with the raw value
(rxe_req.c:164-175):

```c
	prod = queue_get_producer(q, QUEUE_TYPE_FROM_CLIENT);
	if (index == prod)
		return NULL;
	else
		return queue_addr_from_index(q, index);
```

`req_retry()` loops from the masked consumer until it equals the raw producer
(rxe_req.c:48-56):

```c
	cons = queue_get_consumer(q, QUEUE_TYPE_FROM_CLIENT);
	prod = queue_get_producer(q, QUEUE_TYPE_FROM_CLIENT);
	...
	for (wqe_index = cons; wqe_index != prod;
			wqe_index = queue_next_index(q, wqe_index)) {
```

`queue_next_index()` always masks (rxe_queue.h:95-98), so a producer with any bit
outside `index_mask` can never be reached (the loop also has a `wqe_state_posted`
break at rxe_req.c:60-61, which disappears when the ring only holds in-flight WQEs).

In the ERR state the requester always finds a WQE (same raw/masked mismatch) and
calls `rxe_qp_error()` on every pass (rxe_req.c:672-680, 847-851). `rxe_qp_error()`
schedules the task while it is BUSY, which re-arms it (rxe_task.c:40-50). `do_task()`'s
outer loop has no iteration bound (rxe_task.c:122-178) and only leaves BUSY on a
non-armed state, so the send task re-arms itself forever while holding a QP ref
(rxe_task.c:182-185).

Destroying the QP then blocks in `__rxe_cleanup()` on the outstanding ref and warns
after 50 s (rxe_pool.c:203-214):

```c
			ret = wait_for_completion_timeout(&elem->complete,
					msecs_to_jiffies(50000));
			if (WARN_ON(!ret))
				err = -ETIMEDOUT;
```

### Trigger

User QP, mmap the SQ, write a valid WQE ring, set `producer_index` to
`current_index | 0x80000000` (any high bits), post/send. Matching syzbot bug:
"WARNING in __rxe_cleanup" (`https://syzkaller.appspot.com/bug?extid=fef38133c495aeb48297`),
WARN at rxe_pool.c:212 from `rxe_destroy_qp`.

### Consequence

Unbounded CPU consumption in the rxe workqueue (livelock in `do_task`, or a hard loop
inside `req_retry`), a QP reference that never drops, a 50 s hang in destroy and a
WARNING (panic with panic_on_warn).

### Confidence

High that the index is used unmasked; high that the ERR-state loop re-arms; medium-high
that the reported destroy warning is this path (the syzbot-linked patch says so).

### Disproof test

Set a producer index with high bits and observe that `qp->req.wqe_index` cycles while
`__req_next_wqe()` never returns NULL; a masked producer makes the task go idle.

### Fix sketch (do not apply)

Mask the user index where it is read (or reject values > `index_mask`/`max_wr`) so the
driver's ring bookkeeping is always in the modulo domain.

### Lore / patch check

Posted: "[PATCH rdma-next v1] RDMA/rxe: Don't trust the user space SQ producer index"
(2026-11-23, linked from the syzbot bug above). Not present here: rxe_queue.h:108
still returns the raw value.

---

## 5. Lost wakeup: a packet queued while the task is DRAINED is never scheduled

### Evidence

`rxe_sched_task()` silently drops the request for any state other than IDLE/BUSY
(rxe_task.c:36-51):

```c
	if (task->state == TASK_STATE_IDLE) {
		rxe_get(task->qp);
		task->state = TASK_STATE_BUSY;
		...
	}
	if (task->state == TASK_STATE_BUSY)
		task->state = TASK_STATE_ARMED;
	return false;
```

`rxe_resp_queue_pkt()` (and `rxe_comp_queue_pkt()`, rxe_comp.c:133-138) enqueue first
and schedule second, without caring about the task state (rxe_resp.c:51-55).

`rxe_disable_task()` sets DRAINED (rxe_task.c:261-283) and `rxe_enable_task()` later
sets IDLE (rxe_task.c:285-299), but nothing re-checks the skb queues at enable time.
`rxe_qp_reset()` does exactly this sequence, with direct `rxe_sender()`/
`rxe_receiver()` drains in the middle (rxe_qp.c:563-600):

```c
	rxe_disable_task(&qp->recv_task);
	rxe_disable_task(&qp->send_task);
	...
	rxe_sender(qp);
	rxe_receiver(qp);
	...
	rxe_enable_task(&qp->recv_task);
	rxe_enable_task(&qp->send_task);
```

The `IB_QP_MAX_DEST_RD_ATOMIC` path has the same disable/enable window
(rxe_qp.c:707-729) and on ENOMEM returns at line 727 leaving the task disabled.

### Trigger / path

Peer keeps sending request/ACK packets. In the window between the direct drain
(rxe_qp.c:570-571) and the enable (598-599), `rxe_rcv()` queues an skb (it already
passed the state check in `hdr_check`) and `rxe_sched_task()` sees DRAINED and does
nothing. If traffic then stops, the skb keeps its QP reference (rxe_recv.c:153) and
the ib_device reference forever; destroying the QP waits 50 s in
`__rxe_cleanup()` and warns (rxe_pool.c:203-214), then proceeds. After the timeout
the cleanup path drains the skb (rxe_qp.c:895-903), so this is a hang+WARN, not a
permanent UAF in the normal case - but the QP is destroyed with the outstanding
reference still held by the skb until then, which is exactly the "free the object
anyway" policy documented at rxe_pool.c:208-213.

The ENOMEM variant is more deterministic: after a failed
`IB_QP_MAX_DEST_RD_ATOMIC` modify the recv task stays disabled, every later request
is queued unscheduled, and destroy hangs.

### Consequence

50 s stall in QP destroy + WARNING (panic with panic_on_warn); CPU/traffic can keep
the window open. Same signature as the open syzbot "WARNING in __rxe_cleanup".

### Confidence

Medium. The window and the dropped schedule are directly visible in the code; the
claim that it is the reported syzbot crash is not proven (that report is linked to
finding 4).

### Disproof test

Count `rxe_sched_task()` calls that hit `state >= DRAINING` while running traffic
during modify_qp(RESET); if none occur, the window is not hit. A KCSAN or
instrumented build can confirm.

### Fix sketch (do not apply)

After re-enabling a task, re-schedule if its packet queue is non-empty (or keep the
task in a state where the producer's schedule is remembered, e.g. ARMED), and do not
leave the task disabled when the resource reallocation fails.

### Lore / patch check

No patch found for this window. The related syzbot bug (`__rxe_cleanup`) has only the
producer-index patch linked (finding 4).

---

## 5-line summary

1. Highest severity is a responder-resource type confusion (rxe_resp.c:1330/686/1376): a replayed READ reuses a FLUSH slot and reads arbitrary valid MRs, including a DMA MR, i.e. kernel memory.
2. A FLUSH on an RC QP with max_dest_rd_atomic 0 writes through ZERO_SIZE_PTR (rxe_resp.c:343/707, rxe_qp.c:181), an oops reachable from user verbs.
3. The hinted KCSAN race is real (qp->req_pkts.next, rxe_resp.c:62 vs 53) but mostly an ordering/annotation problem; the pending READ_ONCE patch hides it without adding acquire semantics.
4. User-controlled SQ producer_index is used unmasked (rxe_queue.h:108), which livelocks the send task and makes QP destroy time out in __rxe_cleanup.
5. A packet queued while a task is DRAINED during modify_qp can be lost until destroy times out; findings 1, 2 and 4 already have unmerged patches on the lists, 3 and 5 do not have a complete fix.
