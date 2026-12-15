# Net core hunt — findings (2026-12-15)

Scope audited (read-only): `linux/net/core/` only — `sock.c`, `skbuff.c`,
`dev.c`/`dev.h`, `rtnetlink.c`, `datagram.c`, `scm.c`, `stream.c`,
`sock_diag.c`, `gro.c`/`gso.c`, and the genetlink drivers in that directory
(`netdev-genl.c`, `netdev-genl-gen.c`, `devmem.c`, `page_pool_user.c`,
`netdev_queues.c`, `netdev_rx_queue.c`, `netdev_config.c`). The BPF verifier
and `filter.c` helpers were excluded per instructions (another hunt's scope);
headers were read only to confirm types/limits for in-scope code. Kernel tree
HEAD `36727e33dc6a7655d52370afb22696a0b418d70c` (7.4-rc6, shallow clone, one
commit). The working tree had unrelated pre-existing modifications (netfilter
uapi/`xt_DSCP.c` etc.) when this hunt started; they were not used and not
touched. No kernel files were modified; no build/run was performed.

Score = overall merger/confidence score out of 5, including proof
feasibility (packet/socket repro in QEMU/KUnit).

## Duplicate-search gate (HARD GATE) — status for every finalist

All finalists below are **UNVERIFIED** for duplicates, because two of the
three required services were unreachable from this environment:

- `websearch` (3 queries: lore `net/core skb overflow`, syzbot
  `skbuff/sock refcount UAF`, PatchWork `rtnetlink validation`) — all
  failed `HTTP 402`.
- `lore.kernel.org/all/?q=...` and
  `patchwork.kernel.org/project/netdev/list/?q=skbuff` — both returned an
  Anubis bot-wall ("Making sure you're not a bot!").
- syzbot dashboard was reachable: the net subsystem page
  (`syzkaller.appspot.com/upstream/s/net`) was read in full. Its open
  titles were checked against every finalist below; no title matches
  (`NETDEV` bind-rx page-size, `SO_DEVMEM_DONTNEED` token wrap, queue
  lease mixing, `__zerocopy_sg_from_iter` owner deref). Known open
  syzbot items in neighbouring code that were deliberately **not**
  pursued as duplicates: `general protection fault in napi_disable`
  (PATCH), `BUG: Bad page state in skb_pp_cow_data` (PATCH),
  `KASAN: use-after-free Read in __dev_queue_xmit`, `WARNING in
  dev_shutdown` (PATCH), `possible deadlock in sk_stream_wait_memory`
  (PATCH), `WARNING in inet_sock_destruct`, `INFO: task hung in
  genl_rcv_msg`.

Per instructions, unreachable => UNVERIFIED (not dropped). **Re-run
lore/PatchWork/syzbot searches for each title below before submitting
any of them.**

---

## F1. `NETDEV_CMD_BIND_RX` accepts `rx-page-size` up to 2^31; core never caps the resulting page-pool order

Score: **2/5** (impact 2, code confidence 4, reachability 2 — needs a
driver advertising `QCFG_RX_PAGE_SIZE` plus an aligned dmabuf; proof 2)
— Duplicate: UNVERIFIED

Location: `net/core/netdev-genl.c:1052-1062` (only check is
`is_power_of_2`), policy range at `net/core/netdev-genl-gen.c:31-34`
(`.min = PAGE_SIZE, .max = U32_MAX`), consumed at
`net/core/devmem.c:164-165` and entered into the pool at
`net/core/page_pool.c:283-305`, with the order equality check at
`net/core/devmem.c:481`.

```c
1052  if (info->attrs[NETDEV_A_DMABUF_RX_PAGE_SIZE]) {
1053      u32 rx_page_size = nla_get_u32(info->attrs[NETDEV_A_DMABUF_RX_PAGE_SIZE]);
1055      if (!is_power_of_2(rx_page_size)) { ... return -EINVAL; }
1061      niov_shift = ilog2(rx_page_size);
```

```c
31  static const struct netlink_range_validation netdev_a_dmabuf_rx_page_size_range = {
32      .min = PAGE_SIZE,
33      .max = U32_MAX,
34  };
```

Analysis: `rx-page-size = 2^31` passes the policy range and the
power-of-two test, giving `niov_shift = 31`. In
`net_devmem_bind_dmabuf_to_queue()` this becomes
`mp_params.rx_page_size = 1U << binding->niov_shift` (`devmem.c:165`),
and drivers that honour it derive `pool->p.order =
niov_shift - PAGE_SHIFT = 19` (see the equality check in
`mp_dmabuf_devmem_init()`, `devmem.c:481`). Crucially,
`page_pool_create()` only enforces `pool->p.order > MAX_PAGE_ORDER`
in the non-memory-provider branch (`page_pool.c:302-305`); the
`pool->mp_ops` branch at `page_pool.c:283-301` goes straight to
`mp_ops->init()` with no order bound. Downstream, several helpers
compute the pool buffer size as a signed shift,
`PAGE_SIZE << pool->p.order` (e.g.
`include/net/page_pool/helpers.h:130`, also `net/core/page_pool.c:542,557,580,1070`):
for order 19 on 4K pages that is `4096 << 19`, which overflows signed
`int` (UBSAN: "left shift of 4096 by 19 places cannot be represented")
and, where the result is passed as a `size_t` DMA length, sign-extends
to a near-2^64 length. In-tree drivers that support
`QCFG_RX_PAGE_SIZE` (bnxt, fbnic, mlx5) each validate their own maximum
in their `.ndo_validate_qcfg`, which limits live reachability today —
hence the low score — but the core/genetlink layer is the documented
place where the bound belongs (the YAML range is `U32_MAX`), and a new
driver that trusts `qcfg->rx_page_size` (the pattern in
`net/core/netdev_config.c:89-93`, which copies it into `qcfg`
unchecked before invoking the driver validator) would inherit the
overflow. `BIND_RX` is also `GENL_UNS_ADMIN_PERM`
(`net/core/netdev-genl-gen.c:226-231`), i.e. usable by an unprivileged
user with a suitable dmabuf, so a core-level cap is cheap defence in
depth.

Trigger (where a driver accepts it): unprivileged genetlink
`NETDEV_CMD_BIND_RX` on a devmem-capable RX interface with
`NETDEV_A_DMABUF_RX_PAGE_SIZE = 1<<27` (or larger), a dmabuf whose size
and sg entries are aligned to that size (`devmem.c:268-274,313-320`
require the alignment, so the dmabuf must be at least that large), and
`NETDEV_A_DMABUF_QUEUES` naming an RX queue of a driver with
`QCFG_RX_PAGE_SIZE` support. With current in-tree drivers the
bind fails in `ndo_validate_qcfg` for oversized values; the observable
core defect today is the unbounded accepted range itself plus the
UBSAN shift if any pool is ever created at order ≥ 19.

Proof feasibility (2/5): QEMU with a devmem-capable NIC/driver
(bnxt/fbnic/mlx5) is heavy; the practical proof is unit-level —
capability check is deterministic (bind-rx request with
`rx-page-size = 2^31` is accepted by the policy/`is_power_of_2` gate
at `netdev-genl.c:1052-1062`, producing `niov_shift = 31`), and a
UBSAN kernel + a permissive test driver exercises
`PAGE_SIZE << 19` at `helpers.h:130`. No crash is promised with stock
drivers, hence 2/5.

Suggested fix direction: cap the range in
`Documentation/netlink/specs/netdev.yaml` (and regenerated
`netdev-genl-gen.c`) to a sane maximum such as
`PAGE_SIZE << MAX_PAGE_ORDER`, and/or reject
`ilog2(rx_page_size) - PAGE_SHIFT > MAX_PAGE_ORDER` in
`netdev_nl_bind_rx_doit()` next to the power-of-two test at
`netdev-genl.c:1055-1061`, mirroring the non-MP check at
`page_pool.c:302`.

## F2. `SO_DEVMEM_DONTNEED` token range wraps `u32` and erases unrelated low indices

Score: **2/5** (impact 1, code confidence 5 in the arithmetic,
reachability 3 — needs devmem TCP frags on the socket; proof 2)
— Duplicate: UNVERIFIED

Location: `net/core/sock.c:1114-1120` (`sock_devmem_dontneed()`),
token layout at `include/uapi/linux/uio.h:36-39`
(`__u32 token_start; __u32 token_count;`).

```c
1114  for (i = 0; i < num_tokens; i++) {
1115      for (j = 0; j < tokens[i].token_count; j++) {
1116          if (++num_frags > MAX_DONTNEED_FRAGS)
1117              goto frag_limit_reached;
1119          netmem_ref netmem = (__force netmem_ref)__xa_erase(
1120              &sk->sk_user_frags, tokens[i].token_start + j);
```

Analysis: `token_start + j` is computed in `__u32`/`unsigned int`
arithmetic. A token with `token_start` near `U32_MAX` (e.g.
`0xFFFFFFF0`) and `token_count = 64` wraps mid-loop: indices
`0..~53` are erased from `sk->sk_user_frags` instead of the intended
(presumably non-existent) high indices, and each erased netmem is
returned to the page pool via the bulk path at `sock.c:1126-1131`.
The `MAX_DONTNEED_FRAGS` guard at `sock.c:1116` bounds the loop to
1024 iterations but does not prevent the wrap. The erasing is limited
to the caller's own socket xarray (the user could name those low
indices directly), so this is a correctness/robustness defect rather
than a cross-user primitive — but the kernel silently frees frags
outside the requested range, which can prematurely release devmem
fragments the application still expects to own (subsequent
`SO_DEVMEM_DONTNEED` then reports fewer frees, and the pool may hand
the frag to another receiver). No other parser of
`struct dmabuf_token` range-checks the range end.

Trigger: TCP socket with devmem RX delivering frag tokens (normal
`tcp_devmem` recv path); `setsockopt(SO_DEVMEM_DONTNEED)` with one
token `{token_start = 0xFFFFFFF0, token_count = 64}` — low-index
frags are freed and counted in the return value.

Proof feasibility (2/5): socket-level repro needs a devmem TCP setup
(devmem-capable NIC + dmabuf bind-rx, or the netdev simulator test
harness); the arithmetic itself is trivially unit-testable by
extracting the loop. Deterministic once frags exist, but setting up
live devmem frags in QEMU is the gating cost, hence 2/5.

Suggested fix direction: reject a token whose range wraps, e.g.
`if (tokens[i].token_count > U32_MAX - tokens[i].token_start)
return -EINVAL;` (or compute the index in `u64` and reject ends
beyond the xarray limit) before the inner loop at `sock.c:1115`;
optionally also require `token_count <= MAX_DONTNEED_FRAGS` per token.

## F3. Queue-lease "same physical device" check inspects only the last queue

Score: **2/5** (impact 2, code confidence 5 in the code shape,
reachability 1 — current netkit invariant masks it; proof 2)
— Duplicate: UNVERIFIED

Location: `net/core/netdev-genl.c:1415-1429`
(`netdev_nl_queue_create_doit()`, also defs at
`net/core/netdev_queues.c:61-121`).

```c
1415  rxq_lease = __netif_get_rx_queue(dev_lease, queue_id_lease);
1416  rxq = __netif_get_rx_queue(dev, dev->real_num_rx_queues - 1);
1424  if (rxq->lease && rxq->lease->dev != dev_lease) {
1425      err = -EOPNOTSUPP;   /* "Leasing queues from different devices not supported" */
```

Analysis: the comment at `netdev-genl.c:1418-1423` states the
invariant being enforced — all queues leased by one virtual device
must come from a single physical device, because XDP/DMA capabilities
may differ. The check, however, only looks at
`rxq[real_num_rx_queues - 1]` (the last pre-existing queue) before
calling `ndo_queue_create()` at `:1431` and leasing the new queue at
`:1438`. For the only in-tree creator, netkit
(`drivers/net/netkit.c:358-390`, appends at `rxq_count_old` and every
created queue is leased immediately; queue 0 is the unleased
management queue), "last queue" happens to be equivalent to "any
previously leased queue", so the bug is latent. For any other/future
`queue_mgmt_ops` device whose driver pre-populates several real
queues (some leased at creation, the last one not), creating a queue
leased from a second physical device silently succeeds, mixing
memory providers/DMA devices under one virtual netdev — exactly what
the comment forbids, and `netdev_queue_get_dma_dev()`
(`net/core/netdev_queues.c:36-59`) then resolves per-queue DMA
devices inconsistently. The check also dereferences
`dev->real_num_rx_queues - 1` relying on `netdev_can_create_queue()`
(`netdev_queues.c:66-68`) guaranteeing ≥ 1.

Trigger: virtual device with `queue_mgmt_ops->ndo_queue_create`
where queue 0 is leased from phys-A (by construction) and the last
real queue is unleased; `NETDEV_CMD_QUEUE_CREATE` (admin perm,
`netdev-genl-gen.c:247-252`) leasing a queue from phys-B. Not
reachable with stock netkit (see above), hence score 2.

Proof feasibility (2/5): needs a test/virtual driver violating the
netkit invariant, or a KUnit-style harness around
`netdev_nl_queue_create_doit` with a stub `queue_mgmt_ops`; with
stock netkit the mixed lease is rejected correctly, so a packet-level
QEMU repro is not available today.

Suggested fix direction: iterate all queues
`for (i = 0; i < dev->real_num_rx_queues; i++)` and reject if any
`__netif_get_rx_queue(dev, i)->lease->dev != dev_lease`,
instead of sampling only the last queue at `netdev-genl.c:1416,1424`.

## F4. `__zerocopy_sg_from_iter()` dereferences `skb->sk` without a NULL check on the non-stream path

Score: **2/5** (impact 1, code confidence 5 in the deref, reachability
1 — no current in-tree caller violates the contract; proof 3)
— Duplicate: UNVERIFIED

Location: `net/core/datagram.c:765-772`, convenience wrapper at
`datagram.c:787-796`.

```c
765  truesize = skb->truesize - orig_size;
766  if (sk && sk->sk_type == SOCK_STREAM) {
767      sk_wmem_queued_add(sk, truesize);
768      ...
770  } else {
771      refcount_add(truesize, &skb->sk->sk_wmem_alloc);   /* unchecked */
772  }
```

Analysis: when `sk` is NULL (or non-stream), accounting unconditionally
dereferences `skb->sk`. The exported wrapper
`zerocopy_sg_from_iter(skb, from)` passes `sk = NULL` (`datagram.c:795`),
so its correctness depends entirely on the caller having set an owner
with `skb_set_owner_w()`. All current callers do (tun/tap via
`sock_alloc_send_pskb()`; vsock sets the owner explicitly and documents
the contract at `drivers/net/vsock/virtio_transport_common.c:239-251`),
so there is no live crash — but the function's own contract (exported,
`EXPORT_SYMBOL` at `datagram.c:775`) invites the orphan-skb call that
NULL-derefs, including with `truesize == 0` (the `refcount_add(0, …)`
still evaluates `&skb->sk->sk_wmem_alloc`). A one-line guard makes the
API self-defending and documents the intended accounting skip.

Trigger: none with stock callers; a (future/out-of-tree) caller
passing an orphaned skb (`skb->sk == NULL`) to
`zerocopy_sg_from_iter()` after `skb_copy_datagram_from_iter()` toward
the head succeeds — kernel NULL deref at `datagram.c:771`.

Proof feasibility (3/5): trivially demonstrable from a small KUnit /
test module calling `zerocopy_sg_from_iter()` on a freshly allocated
orphan skb with a valid iter (crash before fix, clean return after);
not demonstrable via a stock socket/packet path, hence 3/5 proof but
low reachability overall.

Suggested fix direction: guard the else branch:
`else if (skb->sk) refcount_add(truesize, &skb->sk->sk_wmem_alloc);`
(or `WARN_ON_ONCE` when an owner was expected), at
`net/core/datagram.c:770-772`.

---

## Areas examined and NOT promoted (with reasons)

- **`pskb_expand_head()` negative `ntail` via `__skb_pad()`**
  (`net/core/skbuff.c:2312-2338,2590-2606`): `__skb_pad()` calls
  `pskb_expand_head(skb, 0, ntail)` with possibly negative `ntail` for
  cloned skbs. Refuted: with `osize = skb_end_offset(skb)` the new
  input size is `headlen_used + data_len + pad` (the tailroom terms
  cancel), `SKB_HEAD_ALIGN()` adds the `skb_shared_info` overhead
  (`include/linux/skbuff.h:256-265`), so the data copy at
  `skbuff.c:2343` and the shinfo copy at `:2345-2347` fit and
  `end_offset` stays ≥ tail. The deliberate shrink in
  `af_netlink.c` (`pskb_expand_head(skb, 0, -delta)`, old tailroom) is
  the same safe algebra.
- **`skb_try_coalesce()` steals the head frag before a failing
  `skb_frags_try_ref()`** (`net/core/skbuff.c:6372-6408`): refuted —
  the headlen branch returns early when `skb_head_is_locked(from)`
  (`skbuff.c:6380-6381`; locked iff `!head_frag || cloned`,
  `include/linux/skbuff.h:5394-5397`), so a cloned `from` never reaches
  the steal at `:6388`, and the comment at `:6401-6405` is accurate.
- **rtnetlink `IFLA_ADDRESS`/`IFLA_BROADCAST` longer than
  `addr_len`** (`net/core/rtnetlink.c:2311-2312` policy
  `NLA_BINARY, .len = MAX_ADDR_LEN`; validation at `:2804-2810` only
  rejects shorter; copies at `:3842-3849`): refuted as memory safety —
  `lib/nlattr.c:498-501` rejects `attrlen > pt->len` (≤ 32) for
  `NLA_BINARY` even on the deprecated/liberal parse path, and both
  destinations are 32-byte arrays (`dev->broadcast[MAX_ADDR_LEN]`,
  `ha->addr[MAX_ADDR_LEN]`/`dev_addr_shadow[MAX_ADDR_LEN]` via
  `dev_addr_mod()`). Oversized-but-≤32 addresses are stored beyond
  `addr_len` and ignored (dumps use `addr_len`, `rtnetlink.c:2221-2222`);
  at most a consistency nit (`!= addr_len` like the FDB checks at
  `rtnetlink.c:4839,4960`).
- **`__sk_queue_drop_skb()` + `kfree_skb()` double destructor**
  (`net/core/datagram.c:328-351,374-382`): refuted for the UDP caller —
  UDP receive skbs have no `skb->destructor` installed (explicit
  `udp_rmem_release`), so the manual destructor call plus the final
  `kfree_skb()` release accounting exactly once. `skb_kill_datagram()`
  passes a NULL destructor and relies on `kfree_skb()`.
- **`sock_diag_broadcast_destroy()` lifetime** (`net/core/sock_diag.c:143-185`,
  `net/core/sock.c:2458-2467`): the queued work holds a raw `sk`
  pointer, but `__sk_free()` defers `sk_destruct()` to that work, so
  the sock (and its net ref) cannot be freed underneath it. No UAF
  constructed. `sock_diag_put_filterinfo()` length is checked against
  `nla_reserve()` failure (`sock_diag.c:100-106`).
- **`scm_fp_copy()` error cleanup and `scm_replace_pid()`**
  (`net/core/scm.c:69-133,150-176`): partially stored fds are all
  `fput()` by `scm_destroy()` on the error path; the pid replacement
  drops the old cred before registering the new pid and the caller
  `put_pid()`s the `find_get_pid()` reference on error. Balanced.
- **`zerocopy_fill_skb_from_devmem()` readable-frag gate**
  (`net/core/datagram.c:715-716`): the `i && skb_frags_readable()`
  condition looks inverted next to `zerocopy_fill_skb_from_iter()`
  (`datagram.c:640`) but is coherent — it rejects *mixing* readable
  frags with devmem (unreadable) frags while allowing appends to an
  existing unreadable skb or a fresh one. Its `int length` parameter
  (`datagram.c:709`) truncates the `size_t` caller length, but the
  loop is bounded by `iov_iter_count()` and `MAX_SKB_FRAGS`, so no
  overrun was constructed.
- **`netdev` dump continuation states** (`page_pool_user.c:108-116`,
  `netdev-genl.c:274-291,611-622`): skip conditions are correct for
  the actual list orders (page pools `hlist_add_head` = descending id,
  resume skips `pp_id < id`); id wrap needs ~2^32 allocations.
  `netdev_nl_page_pool_get_do()`'s `dev_net()` access is short-circuited
  after the `hlist_unhashed()` test for wiped pools
  (`page_pool_user.c:48-52`).
- **`sock.c` buffer sockopts**: `SO_SNDBUF`/`SO_RCVBUF` clamp to
  `INT_MAX/2` before doubling (`sock.c:1344-1352,969-989`);
  `SO_PEEK_OFF` accepts any int via `sk_set_peek_off()`
  (`sock.c:3603-3608`) but negative values simply disable peek-offset
  mode (`datagram.c:177-180`, `*off >= 0` gate) — semantics, not safety.
- **`sk_stream_wait_memory()`** (`net/core/stream.c:121-191`): already
  an open syzbot item (see gate above); not re-reported.
- **GRO/GSO accounting** (`net/core/gro.c:92-232`, `net/core/gso.c:124`,
  `net/core/skbuff.c:4885-4981`): `skb_gro_receive()` length checks
  precede merges; the `u8` cap on `max_segs` at `gso.c:124` only makes
  partial segments smaller than requested (safe direction). No
  accounting overflow reachable from a packet was constructed.
