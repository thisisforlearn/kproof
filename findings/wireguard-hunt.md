# WireGuard hunt (drivers/net/wireguard, mainline 7.4.0-rc6 @ 36727e33dc6a)

Scope: whole `drivers/net/wireguard/` tree. I checked the working tree against its own HEAD
(`git status` clean for wireguard) and against the same files at commit 36727e33dc6a; they match,
so every issue below is upstream-in-this-tree code, not a local modification.

Note on lore: lore.kernel.org serves an Anubis JavaScript challenge to non-browser clients, so
`https://lore.kernel.org/all/?q=<function>` could not be fetched directly from this environment.
Known-status below is taken from the syzbot bug pages (which link the lore threads) and the
syzbot dashboard.

## Ranked findings

| # | Finding | Location | Class | Severity | Confidence | Already known? |
|---|---------|----------|-------|----------|------------|----------------|
| 1 | `endpoint_lock` is softirq-safe yet is held across the whole UDP transmit path; an skb destructor taking a non-BH-safe lock under it creates a real ABBA (this is the syzbot "possible deadlock in wg_socket_clear_peer_endpoint_src") | socket.c:172-183, 307-313; timers.c:73,103 | lock inversion / deadlock | DoS (deadlock) | High for the lockdep splat and the inversion; root-cause fix is in tap, not wireguard | Yes: syzbot fc3b1b923a16043b9d3c; patch "tap: don't take consumer_lock in tap_sock_destruct()" |
| 2 | `peer->rx_bytes` (and `tx_bytes`) are plain `u64` updated from two concurrent contexts and read unlocked from netlink; lost updates | receive.c:19-24, 198, 412; socket.c:181-182; netlink.c:112-115 | data race | Low (statistics only) | High (KCSAN-confirmed) | Yes: KCSAN 186ed8409670b81a5b45 (rx_bytes) |
| 3 | `wg_index_hashtable_lookup()` stores back into the shared `entry->peer` while other CPUs read it as `PACKET_PEER(skb)` and pass it to `kref_get()` | peerlookup.c:217-223; queueing.h:68,182,195 | data race | Low (theoretical NULL deref) | High that the race exists; low that it is harmful | Yes: KCSAN 434045ea68296f3f0219 |

Unconfirmed lead (not counted as a finding): syzbot f9737c77df0b77893c53 "BUG: unable to handle
kernel paging request in wg_socket_reinit". Single crash, no repro, and the only "cause" is an
AI bisection to 60a25ef8dacb ("wireguard: device: use exit_rtnl callback..."). I could not
derive a mechanism: `wg_socket_reinit()` swaps `wg->sock4/sock6` under `socket_update_lock` and
frees each old pointer exactly once, and all callers are serialized by `rtnl_lock` and/or
`device_update_lock`. Without a repro or the free stack of the sock I am not claiming it.

---

## 1. `endpoint_lock` held across transmit: softirq-safe lock nests arbitrary skb destructor locks

### Evidence

The peer endpoint is protected by a `rwlock_t` (`peer.h:46`) and the send path holds it for the
entire transmit, including `dev_queue_xmit()`:

`drivers/net/wireguard/socket.c:167-186`
```c
int wg_socket_send_skb_to_peer(struct wg_peer *peer, struct sk_buff *skb, u8 ds)
{
	...
	read_lock_bh(&peer->endpoint_lock);
	if (peer->endpoint.addr.sa_family == AF_INET)
		ret = send4(peer->device, skb, &peer->endpoint, ds,
			    &peer->endpoint_cache);
	else if (peer->endpoint.addr.sa_family == AF_INET6)
		ret = send6(peer->device, skb, &peer->endpoint, ds,
			    &peer->endpoint_cache);
	else
		dev_kfree_skb(skb);
	if (likely(!ret))
		peer->tx_bytes += skb_len;
	read_unlock_bh(&peer->endpoint_lock);
	...
}
```
`send4()`/`send6()` end in `udp_tunnel_xmit_skb()`/`udp_tunnel6_xmit_skb()` (socket.c:85, 151),
i.e. the skb is pushed through qdisc and driver transmit while the lock is held. This is called
from the crypt worker in `send.c:249-254` (`wg_packet_create_data_done()`).

The same lock is taken from timer softirq context, which is what makes it SOFTIRQ-safe:

`drivers/net/wireguard/timers.c:70-75`
```c
		/* We clear the endpoint address src address, in case this is
		 * the cause of trouble.
		 */
		wg_socket_clear_peer_endpoint_src(peer);

		wg_packet_send_queued_handshake_initiation(peer, true);
```
(and the same call from `wg_expired_new_handshake()` at timers.c:100-104)

`drivers/net/wireguard/socket.c:307-313`
```c
void wg_socket_clear_peer_endpoint_src(struct wg_peer *peer)
{
	write_lock_bh(&peer->endpoint_lock);
	memset(&peer->endpoint.src6, 0, sizeof(peer->endpoint.src6));
	dst_cache_reset_now(&peer->endpoint_cache);
	write_unlock_bh(&peer->endpoint_lock);
}
```

### Trigger / full path (from the syzbot report, not from local tap code)

syzbot bug fc3b1b923a16043b9d3c is a `WARNING: SOFTIRQ-safe -> SOFTIRQ-unsafe lock order detected`
with this cycle:

- CPU0 (tap reader) holds `&q->ring.consumer_lock` with interrupts enabled (tap_poll/tap_do_read
  take `spin_lock(&r->consumer_lock)`, i.e. non-BH).
- CPU0 is interrupted; timer softirq runs `wg_expired_retransmit_handshake()` →
  `wg_socket_clear_peer_endpoint_src()` → `write_lock_bh(&peer->endpoint_lock)`.
- CPU1 (`wg_packet_tx_worker`) holds `read_lock_bh(&peer->endpoint_lock)` and enters
  `dev_queue_xmit()`; a qdisc drop frees a tap-owned skb, whose destructor
  (`sock_wfree` → `__sk_free` → `tap_sock_destruct`) calls `ptr_ring_cleanup()` →
  `ptr_ring_consume()` → `spin_lock(&r->consumer_lock)`.

`ptr_ring_cleanup()` taking the consumer lock is visible in the local tree:

`include/linux/ptr_ring.h:695-703`
```c
static inline void ptr_ring_cleanup(struct ptr_ring *r, void (*destroy)(void *))
{
	void *ptr;

	if (destroy)
		while ((ptr = ptr_ring_consume(r)))
			destroy(ptr);
	kvfree(r->queue);
}
```
(`ptr_ring_consume()` is `spin_lock(&r->consumer_lock)` at ptr_ring.h:359-368.)

The lockdep "possible interrupt unsafe locking scenario" is therefore a genuine ABBA, not just a
class warning: CPU0 holds consumer_lock and the timer softirq wants endpoint_lock, while CPU1 holds
endpoint_lock and wants consumer_lock.

### Consequence

Hard deadlock (both CPUs spin forever) is possible when a tap/vhost-style skb destructor takes a
lock that is also taken with IRQs enabled while a retransmit/new-handshake timer fires on that
CPU. In practice syzbot reports it as "possible deadlock", i.e. a lockdep-detected inversion.
On the wireguard side the exposure is that `endpoint_lock` protects only the endpoint and the
per-peer dst cache, yet is held across arbitrary networking code that can run skb destructors.

### Confidence / what would disprove it

High confidence in the inversion (lockdep trace + code above). It would be disproved as a
wireguard bug if the tap destructor is changed to never take `consumer_lock` (which is exactly
the pending patch), leaving no unsafe lock under `endpoint_lock`. It would be disproved as a
real deadlock if no path can hold `consumer_lock` and be interrupted by a softirq taking
`endpoint_lock`; the lockdep trace says otherwise.

### Fix sketch (not applied)

- Outside wireguard: `tap_sock_destruct()` must not take `&q->ring.consumer_lock` (pending patch
  "tap: don't take consumer_lock in tap_sock_destruct()", posted 2026-11-29, lore msgid
  20261129155930.234768-1-ngocthang2710.1999@gmail.com per the syzbot page).
- In wireguard (hardening): do not hold `endpoint_lock` across `udp_tunnel*_xmit_skb()`. Under the
  lock, copy the endpoint into a local `struct endpoint` and obtain/put the cached dst; drop the
  lock; then transmit with the local copy and the dst reference. This keeps the dst-cache
  contract (all cache users still hold the lock) while removing the arbitrary-code nesting.

### Known status

Open syzbot bug fc3b1b923a16043b9d3c (wireguard subsystem, prio:low, C repro, 2 crashes). The
discussion links the tap patch above and the syzbot report thread
(6b0a4de5.ec6686d0.16faa.0148.GAE@google.com). The bug is already known; no wireguard patch exists.

---

## 2. `peer->rx_bytes` / `peer->tx_bytes` are updated concurrently and read without synchronization

### Evidence

`drivers/net/wireguard/receive.c:19-24`
```c
/* Must be called with bh disabled. */
static void update_rx_stats(struct wg_peer *peer, size_t len)
{
	dev_sw_netstats_rx_add(peer->device->dev, len);
	peer->rx_bytes += len;
}
```
Two callers run on different CPUs:
- handshake receive worker (process context): receive.c:197-199
  ```c
  	local_bh_disable();
  	update_rx_stats(peer, skb->len);
  	local_bh_enable();
  ```
- NAPI poll (softirq): receive.c:411-412
  ```c
  	napi_gro_receive(&peer->napi, skb);
  	update_rx_stats(peer, message_data_len(len_before_trim));
  ```

`peer->tx_bytes` has the same problem: it is incremented under a *read* lock, so multiple senders
can do it concurrently (`socket.c:181-182`), and netlink reads both fields with no lock at all:

`drivers/net/wireguard/netlink.c:112-115`
```c
		    nla_put_u64_64bit(skb, WGPEER_A_TX_BYTES, peer->tx_bytes,
				      WGPEER_A_UNSPEC) ||
		    nla_put_u64_64bit(skb, WGPEER_A_RX_BYTES, peer->rx_bytes,
				      WGPEER_A_UNSPEC) ||
```

### Trigger

Traffic in both directions while a handshake packet is being processed: the NAPI thread and the
handshake worker both execute `peer->rx_bytes += len` (read-modify-write) on different CPUs.
Netlink `WG_CMD_GET_DEVICE` dumps the field concurrently.

### Consequence

Lost increments and torn/stale reads: the reported counters can undercount. No memory corruption;
`peer->rx_bytes` cannot overflow into anything (adjacent fields, but a u64 RMW on 64-bit is
unsafe only as a race, not as a wild write). Low severity, but a real data race.

### Confidence / what would disprove it

High for `rx_bytes`: KCSAN report 186ed8409670b81a5b45 shows exactly the two stacks above with
"value changed: 0x388 -> 0x41c". It would be disproved only if the field were made atomic/per-CPU
somewhere I missed; it is a plain `u64` in `peer.h:52`.

### Fix sketch (not applied)

`atomic64_t` (or a per-CPU/u64_stats counter) for `rx_bytes`/`tx_bytes`, with `atomic64_read()` in
`get_peer()`; alternatively protect updates with a spinlock. The device-level counters already
use per-CPU netstats (`dev_sw_netstats_rx_add()`), so the peer counters are the only unguarded ones.

### Known status

Open KCSAN bug 186ed8409670b81a5b45 on the wireguard dashboard ("KCSAN: data-race in
wg_packet_handshake_receive_worker / wg_packet_rx_poll (13)"). The tx_bytes counterpart has the
same pattern but I did not find a separate report for it.

---

## 3. `wg_index_hashtable_lookup()` writes `entry->peer` while `PACKET_PEER(skb)` readers use it

### Evidence

`drivers/net/wireguard/peerlookup.c:200-226`
```c
/*
 * Returns a strong reference to a entry->peer */
struct index_hashtable_entry *
wg_index_hashtable_lookup(struct index_hashtable *table, ...)
{
	...
	rcu_read_lock_bh();
	hlist_for_each_entry_rcu_bh(iter_entry, index_bucket(table, index), index_hash) {
		if (iter_entry->index == index) {
			if (likely(iter_entry->type & type_mask))
				entry = iter_entry;
			break;
		}
	}
	if (likely(entry)) {
		entry->peer = wg_peer_get_maybe_zero(entry->peer);
		if (likely(entry->peer))
			*peer = entry->peer;
		else
			entry = NULL;
	}
	rcu_read_unlock_bh();
	return entry;
}
```
The `entry` here belongs to the keypair/handshake that the packet is using; the same field is read
by other CPUs through:

`drivers/net/wireguard/queueing.h:67-68`
```c
#define PACKET_CB(skb) ((struct packet_cb *)((skb)->cb))
#define PACKET_PEER(skb) (PACKET_CB(skb)->keypair->entry.peer)
```
`drivers/net/wireguard/queueing.h:182` and `:195`
```c
	struct wg_peer *peer = wg_peer_get(PACKET_PEER(skb));
```
and `wg_peer_get()` has no NULL check (`peer.h:74-78`):
```c
static inline struct wg_peer *wg_peer_get(struct wg_peer *peer)
{
	kref_get(&peer->refcount);
	return peer;
}
```

### Trigger

A data packet arrives and `wg_packet_consume_data()` does the index lookup (receive.c:515-519),
while the decrypt worker for another packet with the same keypair runs
`wg_queue_enqueue_per_peer_rx()` (receive.c:493-506). KCSAN 434045ea68296f3f0219 reports exactly
write to `entry->peer` (peerlookup.c:218) vs read in `wg_queue_enqueue_per_peer_rx` (queueing.h:195).

### Consequence

Data race on an 8-byte pointer. The store is either the same pointer (kref succeeded) or NULL
(kref_get_unless_zero failed because the peer refcount is zero). If a NULL store were observed by
a queued skb whose peer ref had already been dropped, `wg_peer_get(NULL)` would dereference near
NULL. In my analysis every queued tx/rx skb still owns a peer reference (send.c:386 for tx; the
lookup reference is transferred to the rx poll, receive.c:518-521 and dropped at receive.c:479),
so the refcount cannot be zero while such a skb exists and the NULL store should be unobservable.
I therefore report the race as certain but the NULL-deref as theoretical, not proven.

### Confidence / what would disprove it

High for the race (KCSAN). The harm claim would be disproved by a proof that no reader can run
while the refcount is zero - which is what my trace suggests. A repro turning this into a crash
would prove harm.

### Fix sketch (not applied)

Do not publish through `entry->peer` in the lookup. Use a local:
```c
struct wg_peer *found = wg_peer_get_maybe_zero(entry->peer);
if (likely(found)) *peer = found; else entry = NULL;
```
and make the `PACKET_PEER()` users take a reference with `wg_peer_get_maybe_zero()` and handle
NULL (drop the skb) instead of `wg_peer_get()`.

### Known status

Open KCSAN bug 434045ea68296f3f0219 ("KCSAN: data-race in wg_index_hashtable_lookup /
wg_packet_decrypt_worker") on the wireguard dashboard.

---

## Summary (5 lines)

1. The hinted syzbot deadlock is real lockdep-wise but is not a wireguard bug: `endpoint_lock` (softirq-safe via timers.c:73/103) is held across xmit (socket.c:172-183), and the unsafe lock is tap's ptr-ring consumer lock taken from `tap_sock_destruct`; a tap patch is pending.
2. Wireguard's own contribution is over-broad lock scope: it protects only the endpoint and dst cache, yet spans `dev_queue_xmit()` and thus arbitrary skb destructors.
3. Two genuine but low-severity data races remain in current wireguard: unsynchronized `peer->rx_bytes`/`tx_bytes` (KCSAN 186ed8409670b81a5b45) and the `entry->peer` store in `wg_index_hashtable_lookup` vs `PACKET_PEER()` readers (KCSAN 434045ea68296f3f0219).
4. The `wg_socket_reinit` paging fault (f9737c77) has no repro and no mechanism I could derive from the code; it is left as an unconfirmed lead, not a finding.
5. No wireguard file in this tree differs from upstream at 36727e33dc6a, so all of the above is upstream-in-this-tree behaviour; nothing was modified or fixed.
