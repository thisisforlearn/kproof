# NFC subsystem bug hunt (mainline shallow clone, 2026-12-08)

Scope read in full: `net/nfc/core.c`, `net/nfc/llcp_core.c`, `net/nfc/llcp_sock.c`,
`net/nfc/llcp_commands.c`, `net/nfc/netlink.c`, `net/nfc/rawsock.c`, `net/nfc/af_nfc.c`,
`net/nfc/nci/{core,data,rsp,ntf,hci,uart,spi,lib}.c`, `net/nfc/hci/{core,command,hcp,llc,llc_nop,llc_shdlc}.c`,
`net/nfc/digital_{core,dep,technology}.c`; headers `include/net/nfc/*.h`, `include/uapi/linux/nfc.h`.
No tree modifications and no build were performed.

Known-bug cross-check: the syzbot upstream dashboard (fetched 2026-12-08) currently lists these
NFC-tagged open bugs: `memory leak in napi_get_frags` (PATCH posted), `KASAN: slab-out-of-bounds Read
in pn533_recv_frame`, `INFO: task hung in pn533_usb_send_frame`, `INFO: task hung in
port100_get_command_type_mask`, `WARNING in nci_rsp_packet`, `WARNING in nci_unregister_device`,
`general protection fault in nfcmrvl_bulk_complete`, `WARNING in nfc_rfkill_set_block`.
lore.kernel.org could not be queried from this environment (Anubis bot-protection challenge);
known-bug status below therefore comes from the syzbot dashboard only.

## Ranked candidates

| rank | file:line | bug class | severity | confidence |
| --- | --- | --- | --- | --- |
| 1 | net/nfc/llcp_sock.c:774 (with :122) | list corruption -> UAF / soft lockup | high | high |
| 2 | net/nfc/nci/core.c:601 vs :616 | workqueue use-after-destroy race | high | high (known; patch posted) |
| 3 | net/nfc/llcp_core.c:920, :951 | sock refcount leak (missing `nfc_llcp_sock_put`) | medium | high |
| 4 | net/nfc/llcp_sock.c:653-663 | nfc_dev refcount leak for accepted sockets | medium | high |
| 5 | net/nfc/nci/hci.c:373 / :247 | skb leak, stale `rx_skb` -> NULL deref/UAF | medium | medium (needs HCI-capable driver) |

---

## 1. LLCP socket linked into two sock lists (bind, then connect)

**Evidence (code as it is in this tree):**

`llcp_sock_bind()` links the socket into `local->sockets` and leaves it there:

```
net/nfc/llcp_sock.c:122:  nfc_llcp_sock_link(&local->sockets, sk);
net/nfc/llcp_sock.c:126:  sk->sk_state = LLCP_BOUND;
```

`llcp_sock_connect()` only rejects the CONNECTED and CONNECTING states, so a BOUND or LISTEN
socket is accepted, and it links the *same* `sk` into a second list:

```
net/nfc/llcp_sock.c:709:  if (sk->sk_state == LLCP_CONNECTED) { ret = -EISCONN; goto error; }
net/nfc/llcp_sock.c:713:  if (sk->sk_state == LLCP_CONNECTING) { ret = -EINPROGRESS; goto error; }
net/nfc/llcp_sock.c:774:  nfc_llcp_sock_link(&local->connecting_sockets, sk);
```

`nfc_llcp_sock_link()` is `sk_add_node()`, which unconditionally does `hlist_add_head()` on the
single `sk->sk_node`:

```
net/nfc/llcp_core.c:27:  void nfc_llcp_sock_link(struct llcp_sock_list *l, struct sock *sk)
net/nfc/llcp_core.c:29:  	write_lock(&l->lock);
net/nfc/llcp_core.c:30:  	sk_add_node(sk, &l->head);
include/net/sock.h:895:  static inline void __sk_add_node(struct sock *sk, struct hlist_head *list)
include/net/sock.h:897:  	hlist_add_head(&sk->sk_node, list);
```

`hlist_add_head()` overwrites `sk_node.next/pprev`; the first list's `head.first` still points at
`sk`. On a successful connection, `nfc_llcp_recv_cc()` moves the socket back:

```
net/nfc/llcp_core.c:1263:  nfc_llcp_sock_unlink(&local->connecting_sockets, sk);
net/nfc/llcp_core.c:1264:  nfc_llcp_sock_link(&local->sockets, sk);
```

Since `local->sockets.head.first` is already `sk`, `hlist_add_head()` sees `first == n` and sets
`sk->sk_node.next = sk` (self-loop) and `head.first = sk`.

**Trigger path:** `socket(AF_NFC, SOCK_STREAM|SOCK_DGRAM, NFC_SOCKPROTO_LLCP)` ->
`bind(dev_idx, dsap=0)` -> (DEP link up) -> `connect(dev_idx, dsap/remote SAP)` -> peer sends CC
(or DM, or userspace closes the socket while CONNECTING) -> close/teardown.

**Concrete consequence:**
- CC race: any `sk_for_each()` over `local->sockets` (`nfc_llcp_sock_get()` at llcp_core.c:233,
  `nfc_llcp_sock_from_sn()` at :397, `nfc_llcp_socket_release()` at :91) spins forever on the
  self-loop while holding `local->sockets.lock` -> soft lockup.
- Close after CC: `llcp_sock_release()` unlinks by state (llcp_sock.c:667-672); `hlist_del()` of the
  self-referential node leaves `head.first` still pointing at `sk`, which is then freed (sock refs
  balanced) -> use-after-free on the next list walk.
- DM/no-answer race: the connecting node is removed but the `sockets` entry keeps `pprev == NULL`;
  `nfc_llcp_sock_list_pop()` (llcp_core.c:68-81) then pops the same socket forever in
  `nfc_llcp_socket_release()` at device teardown -> hang.

**Confidence:** high for the double insertion (plain hlist semantics); high for the hang/UAF
consequences. What would disprove it: a socket-layer guard elsewhere rejecting connect on a
non-CLOSED LLCP socket - there is none in `llcp_sock_connect()` (llcp_sock.c:686-812) or in
`llcp_sock_bind()`.

**Fix sketch (not applied):** require `sk->sk_state == LLCP_CLOSED` in `llcp_sock_connect()` (and
the raw variant), or unlink from `local->sockets` and release the bind-time `service_name`,
`reserved_ssap` and `local` reference before linking into `connecting_sockets`.

**Known?** No open/known LLCP bug matching this on the syzbot dashboard (searched full upstream
page for "llcp": no hits). lore could not be checked (Anubis).

---

## 2. NCI: rx_wq flushed after cmd_wq, rx_work can re-queue cmd_work

**Evidence:**

```
net/nfc/nci/core.c:601:  	flush_workqueue(ndev->cmd_wq);
net/nfc/nci/core.c:611:  	ndev->flags &= BIT(NCI_UNREG);
net/nfc/nci/core.c:616:  	flush_workqueue(ndev->rx_wq);
```

`nci_rsp_packet()` runs from `nci_rx_work()` and re-queues the command worker:

```
net/nfc/nci/rsp.c:459:  	if (!skb_queue_empty(&ndev->cmd_q))
net/nfc/nci/rsp.c:460:  		queue_work(ndev->cmd_wq, &ndev->cmd_work);
```

`nci_unregister_device()` then destroys the workqueues:

```
net/nfc/nci/core.c:1330: 	nci_close_device(ndev);
net/nfc/nci/core.c:1332: 	destroy_workqueue(ndev->cmd_wq);
```

**Trigger path:** open `/dev/virtual_nci` (drivers/nfc/virtual_ncidev.c), bring the device up,
inject NCI frames from a second thread, close the fd. `nci_rx_work()` can be executing
`nci_rsp_packet()` concurrently with `nci_close_device()`: the `flush_workqueue(cmd_wq)` at :601
returns before rx_work queues cmd_work, and the later `flush_workqueue(rx_wq)` at :616 does not
wait for cmd_work. `destroy_workqueue(cmd_wq)` then finds pending work (WARNING `pwq_busy`) and a
late `queue_work()` hits a destroyed workqueue ("workqueue: cannot queue nci_cmd_work on wq ...").

**Concrete consequence:** use-after-destroy of the `cmd_wq`/pool structures; observed as WARNINGs
and a crash in syzbot. Not a memory leak, but a real lifetime bug.

**Confidence:** high. Known: syzbot `WARNING in nci_rsp_packet`
(https://syzkaller.appspot.com/bug?extid=ebbbf06f152da8ea4716, AI cause bisect points at
4527025d440ce84bf56e75ce1df2e84cb8178616 "nfc: nci: fix circular locking dependency in
nci_close_device") and `WARNING in nci_unregister_device (2)`
(https://syzkaller.appspot.com/bug?extid=c2d417f06523d8133c6a). A patch
"[PATCH] nfc: nci: drain rx_wq before cmd_wq on unregister" was posted 2026-10-23 but the code in
this tree still has the old order.

**Fix sketch:** drain `rx_wq` before `cmd_wq` on unregister (or destroy rx_wq first), and make
`nci_recv_frame()` unable to queue after teardown (purge `rx_q` under the lock after clearing the
flags).

---

## 3. LLCP RX: socket reference leaked when lookup succeeds but type/state is wrong

**Evidence:**

```
net/nfc/llcp_core.c:919:  llcp_sock = nfc_llcp_sock_get(local, dsap, LLCP_SAP_SDP);
net/nfc/llcp_core.c:920:  if (llcp_sock == NULL || llcp_sock->sk.sk_type != SOCK_DGRAM)
net/nfc/llcp_core.c:921:  	return;          /* <- no nfc_llcp_sock_put() */
```

```
net/nfc/llcp_core.c:951:  sock = nfc_llcp_sock_get(local, dsap, LLCP_SAP_SDP);
net/nfc/llcp_core.c:952:  if (sock == NULL || sock->sk.sk_state != LLCP_LISTEN) {
net/nfc/llcp_core.c:953:  	reason = LLCP_DM_NOBOUND;
net/nfc/llcp_core.c:954:  	goto fail;       /* <- no sock_put() */
```

`nfc_llcp_sock_get()` takes a reference on a match:

```
net/nfc/llcp_core.c:236:  if (tmp_sock->ssap == ssap && tmp_sock->dsap == dsap) {
net/nfc/llcp_core.c:237:  	llcp_sock = tmp_sock;
net/nfc/llcp_core.c:238:  	sock_hold(&llcp_sock->sk);
```

**Trigger path:** peer sends a UI PDU whose DSAP equals the SSAP of a bound STREAM (e.g.
listening) socket, or a CONNECT PDU whose DSAP equals the SSAP of a bound-but-not-listening socket.
Every LLCP socket has `dsap == LLCP_SAP_SDP` until connected, so such sockets match the lookup.

**Concrete consequence:** one `sock` reference is leaked per crafted PDU; the socket is never
freed after `close()`, and repeated frames leak unbounded memory. This is exactly the
"memory leak in <nfc function>" class of report.

**Confidence:** high - the missing put is visible on every path. Disproof would be a hidden put in
the caller, but `nfc_llcp_rx_skb()`/`nfc_llcp_rx_work()` only free the skb
(net/nfc/llcp_core.c:1537-1621).

**Fix sketch:** `nfc_llcp_sock_put(llcp_sock)` before `return` in recv_ui, and at the `fail:` label
in recv_connect when a socket reference is held.

**Known?** No LLCP entries on the syzbot dashboard; lore unavailable.

---

## 4. Accepted LLCP sockets leak their nfc_dev reference when the listener is closed

**Evidence:** `nfc_llcp_recv_connect()` takes a device reference for each accepted connection:

```
net/nfc/llcp_core.c:1049:  nfc_get_device(local->dev->idx);
net/nfc/llcp_core.c:1051:  new_sk->sk_state = LLCP_CONNECTED;
```

The reference is normally dropped in `llcp_sock_destruct()` only while the state is CONNECTED:

```
net/nfc/llcp_sock.c:1000:  if (sk->sk_state == LLCP_CONNECTED)
net/nfc/llcp_sock.c:1001:  	nfc_put_device(llcp_sock->dev);
```

But `llcp_sock_release()` on the listening parent forcibly sets the child CLOSED first, without
putting the device:

```
net/nfc/llcp_sock.c:652:  	nfc_llcp_send_disconnect(lsk);
net/nfc/llcp_sock.c:653:  	nfc_llcp_accept_unlink(accept_sk);
net/nfc/llcp_sock.c:654:  	nfc_llcp_sock_unlink(&local->sockets, accept_sk);
net/nfc/llcp_sock.c:656:  	accept_sk->sk_state = LLCP_CLOSED;
net/nfc/llcp_sock.c:663:  	sock_put(accept_sk); /* creation ref */
```

**Trigger path:** peer connects to a listening LLCP socket (child queued in `accept_queue`), then
userspace closes the listening socket without accepting.

**Concrete consequence:** the `struct nfc_dev` reference is never dropped; the whole NFC device
(and its LLCP local) can never be released - a persistent memory leak of the device object per
pending connection. (The same loop is also reached on device teardown via
`nfc_llcp_socket_release()` at llcp_core.c:101-130, but there the child is normally popped from
`local->sockets` first by the outer loop at :91 and its device reference is put at :98-99, so the
reliable path is the listener-close one.)

**Confidence:** high on the reference imbalance. Disproof: a put in a callback reached by
`sock_put()` - `llcp_sock_destruct()` is the only destructor and it is gated on state.

**Fix sketch:** put the device reference (or don't overwrite the state before the final put) when
a CONNECTED `accept_sk` is torn down by the parent.

**Known?** Not on the syzbot dashboard; lore unavailable.

---

## 5. NCI HCI: `conn_info->rx_skb` overwritten / never freed, work not cancelled at teardown

**Evidence:**

```
net/nfc/nci/hci.c:373:  conn_info->rx_skb = skb;       /* overwrites previous */
net/nfc/nci/hci.c:247:  message = (struct nci_hcp_message *)conn_info->rx_skb->data;
net/nfc/nci/hci.c:780:  kfree_skb(skb);                   /* rx_skb still points at it */
net/nfc/nci/hci.c:802:  void nci_hci_deallocate(struct nci_dev *ndev)
net/nfc/nci/hci.c:804:  	kfree(ndev->hci_dev);              /* no msg_rx_work cancel, no queue purge */
```

**Trigger path:** any HCI-over-NCI command issued with `skb == NULL` (e.g. `nci_hci_clear_all_pipes`,
`nci_hci_delete_pipe`, `nci_hci_set_param`) leaks the response skb stored in `rx_skb`. If the
waiting `nci_request()` is completed by a non-RESPONSE HCP message (`nci_hci_hcp_message_rx()`
calls `nci_req_complete(NCI_STATUS_OK)` for COMMAND/EVENT as well, hci.c:402), the caller then
dereferences a stale or NULL `rx_skb` (hci.c:247/602/642) -> NULL deref or KASAN UAF. At device
free, a queued `msg_rx_work` (hci.c:504) can run on freed `hci_dev`.

**Concrete consequence:** skb leak, possible UAF/NULL deref, possible workqueue UAF at unload.

**Confidence:** medium overall - the defects are clear from the code, but reachability requires an
NCI driver that initializes the HCI session (st-nci/microread style). The virtual NCI device
(`drivers/nfc/virtual_ncidev.c`) provides no HCI callbacks, so syzkaller cannot reach this through
`/dev/virtual_nci` alone.

**Fix sketch:** clear `rx_skb` when handing it out, free it in `nci_hci_deallocate()`, cancel
`msg_rx_work` and purge `msg_rx_queue`/`rx_hcp_frags` there, and only complete the request for a
real RESPONSE (or check `rx_skb` before dereferencing).

**Known?** No matching syzbot entry; lore unavailable.

---

## Summary

1. Highest-value new finding: an LLCP socket can be in `local->sockets` and `local->connecting_sockets` at once (bind then connect), corrupting the hlist and leading to a soft-lockup or UAF.
2. Two attacker-triggered sock reference leaks in LLCP RX (`recv_ui`, `recv_connect`) keep sockets alive forever.
3. Listener close leaks the nfc_dev reference taken for each queued accepted LLCP connection.
4. The NCI workqueue teardown race (rx_wq can re-queue cmd_work after cmd_wq was flushed) is still present and is already reported by syzbot; a posted patch is not in this tree.
5. NCI HCI `rx_skb` handling and teardown are unsafe, but only reachable with HCI-capable NCI drivers; lore.kernel.org was unreachable (Anubis), so duplicate status for the new findings is unverified.
