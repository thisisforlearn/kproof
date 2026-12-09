# Fresh broad hunt: net/rds + net/sctp (2026-12-09)

Tree: `D:\bugs-in-linux\linux` mainline (shallow). All line refs below were read
directly in this tree. No kernel files were modified; fix sketches are proposals only.

Method note on syzbot: web search failed (HTTP 402) and the syzbot upstream page
exceeded the fetch size limit, so no dashboard claims are made here. Every
candidate below is code-verified; confidence/disproof are stated per candidate.

## Ranked summary

| # | Area | Bug class | Confidence (logic / crash) | Guest trigger effort |
|---|------|-----------|----------------------------|----------------------|
| 1 | RDS-TCP receive | Peer `h_len` unbounded: `t_tinc` skb buffering, memory exhaustion | High / Medium (OOM, no instant oops) | Medium (2 netns + veth) |
| 2 | SCTP RE-CONFIG timer | `strreset_chunk` freed, pointer not nulled; transport timer handlers lack `base.dead` check | High (dangling ptr) / Medium (narrow race) | Hard (race, see text) |
| 3 | SCTP ERROR chunk | Inner chunk-header read past a 4-byte error TLV (`UNKNOWN_CHUNK` cause) | High / Low-Med (KASAN may miss slack) | Medium (crafted raw SCTP) |
| 4 | RDS conn_create | Passive-conn loser frees only path[0] transport data, unlike the found-conn branch | High (code asymmetry) / Low (unreachable today) | N/A (latent) |
| 5 | SCTP diag | `primary_path` / bind-list first entry dereferenced unchecked | Medium / Low (lock_sock mitigates) | Easy (sock_diag) |

---

## 1. RDS-TCP: peer-controlled `h_len` drives unbounded receive buffering (memory exhaustion)

**Evidence**

- Sender side enforces the protocol limit, 1 MiB:
  - `net/rds/rds.h:57` — `#define RDS_MAX_MSG_SIZE ((unsigned int)(1 << 20))`
  - `net/rds/send.c:1303-1306` — `if (max_t(size_t, payload_len, rdma_payload_len) > RDS_MAX_MSG_SIZE) return -EMSGSIZE;`
- Receiver side does not: after the 64-byte header is assembled, the peer length
  is taken verbatim (`net/rds/tcp_recv.c:207-213`):
  ```c
  if (tc->t_tinc_hdr_rem == 0) {
      tc->t_tinc_data_rem = be32_to_cpu(tinc->ti_inc.i_hdr.h_len);
      ...
  ```
  `h_len` is a peer-controlled `__be32` (up to ~4 GiB).
- Every payload segment is then cloned and queued on the in-progress incoming
  message, with no cap tied to `RDS_MAX_MSG_SIZE` or the socket rcvbuf
  (`net/rds/tcp_recv.c:216-235`):
  ```c
  if (left && tc->t_tinc_data_rem) {
      to_copy = min(tc->t_tinc_data_rem, left);
      clone = pskb_extract(skb, offset, to_copy, arg->gfp);
      ...
      skb_queue_tail(&tinc->ti_skb_list, clone);
      tc->t_tinc_data_rem -= to_copy;
      ...
  ```
  Only when `t_tinc_data_rem` reaches 0 is the message handed to
  `rds_recv_incoming()` (`tcp_recv.c:237-253`). `tcp_read_sock()` drains the TCP
  receive queue, so TCP rcvbuf autotuning does not bound `ti_skb_list` growth:
  the attacker only has to keep the TCP stream fed.
- Congestion-bitmap messages are the one bounded case: `rds_tcp_cong_recv()`
  requires `h_len == RDS_CONG_MAP_BYTES` (`tcp_recv.c:117-118`, 8192 bytes from
  `rds.h:59`), but that check happens *after* the full message has been buffered.

**Trace / consequence**

An unauthenticated TCP peer that gets an RDS-TCP connection accepted (see
trigger constraints below) sends a header with a huge `h_len`, then streams
payload forever. The kernel keeps `pskb_extract()`-cloning skbs onto
`t_tinc->ti_skb_list` indefinitely. Kernel memory grows at attacker bandwidth
rate until OOM. This is a pre-auth, remote memory-exhaustion bug in the sense
that no RDS handshake, bound socket, or valid `h_sport` is needed for the
buffering to start — the accept path creates the conn and brings the path UP
from the TCP connection alone (`net/rds/tcp_listen.c:247-307`).

**Guest trigger (exact socket calls)**

1. In the QEMU guest (root test image): create two net namespaces joined by a
   veth pair (`ip netns add A B`, veth addresses `10.0.0.2/24` in A,
   `10.0.0.1/24` in B). Two namespaces are required because:
   - `rds_tcp_accept_one()` rejects peers whose address is local
     (`tcp_listen.c:220-224`, `rds_tcp_laddr_check()`), and
   - the accept fast path requires `faddr < laddr` (`tcp_listen.c:239`),
     satisfied by `10.0.0.1 < 10.0.0.2`.
2. Victim (ns A): `socket(AF_RDS, SOCK_SEQPACKET, 0)`, optional
   `setsockopt(SOL_RDS, SO_RDS_TRANSPORT, RDS_TRANS_TCP)`, `bind()` to
   `10.0.0.2:<port>`. (The kernel RDS-TCP listener on port 16385 is created
   per-netns by `rds_tcp_init_net()`.)
3. Attacker (ns B): plain `socket(AF_INET, SOCK_STREAM)`, `connect()` to
   `10.0.0.2:16385` from `10.0.0.1`.
4. Attacker sends a 64-byte `struct rds_header`: `h_len = 0x3fffffff` (network
   order), `h_sport` = victim RDS port, `h_dport` = victim RDS port,
   `h_flags = 0`, `h_sequence = 1`.
5. Attacker then streams megabytes of `'A'` indefinitely (or as fast as the
   guest allows) and sleeps; victim process just sleeps in `recvmsg()`.

**Expected signature**

Guest memory climbs without bound while the TCP connection stays open;
`cat /proc/net/sockstat` / slab shows skb growth not charged to the TCP socket;
eventually the OOM killer fires (or the guest panics under memory pressure).
No `rds_recv_incoming()` delivery ever occurs. A patched kernel should drop
the connection at step 4 (see fix).

**Fix sketch (not applied)**

In `rds_tcp_data_recv()`, when the header completes, validate
`h_len <= RDS_MAX_MSG_SIZE` (cong-bitmap flag is already exactly
`RDS_CONG_MAP_BYTES`); on violation, drop the path
(`rds_conn_path_drop(cp, false)` / reset callbacks, mirroring
`rds_tcp_reset_callbacks()`) and stop consuming, instead of buffering.

**Existing patches / mitigations in tree**

None found for the receive length. The send-side 1 MiB check (above) and the
cong-bitmap exact-size check are the only bounds. Contrast SCTP, whose
reassembly is rcvbuf-accounted (see "Investigated" below).

**Confidence:** High that buffering is unbounded as coded; Medium that it
manifests as a hard crash rather than "just" OOM (depends on guest RAM).

---

## 2. SCTP: `strreset_chunk` freed without NULLing; RE-CONFIG transport timer then dereferences it

**Evidence**

- `sctp_association_free()` frees the chunk but leaves the pointer dangling
  (`net/sctp/associola.c:353-354`):
  ```c
  if (asoc->strreset_chunk)
      sctp_chunk_free(asoc->strreset_chunk);
  ```
  Compare `sctp_asconf_queue_teardown()`, which does NULL its pointer after
  freeing (`associola.c:1724-1727`).
- The association's own timers are deleted at `associola.c:364-367`, but the
  *transport* timers (including `reconf_timer`) are only deleted later, when
  transports are freed (`associola.c:376-381` → `net/sctp/transport.c:125-126`).
  A reconf timer that is already expiring/running at free time therefore
  survives into its handler with a held transport (and hence association) ref.
- The reconf timer handler's only guard is a NULL check
  (`net/sctp/sm_sideeffect.c:472-479`):
  ```c
  /* This happens when the response arrives after the timer is triggered. */
  if (!asoc->strreset_chunk)
      goto out_unlock;
  error = sctp_do_sm(... SCTP_EVENT_TIMEOUT_RECONF ...);
  ```
  A dangling non-NULL pointer passes this check. Unlike the association-timer
  handler (`sm_sideeffect.c:293-294`, `if (asoc->base.dead) goto out_unlock;`)
  and the proto-unreach handler (`sm_sideeffect.c:439-440`), the T3-rtx,
  heartbeat, reconf and probe transport-timer handlers
  (`sm_sideeffect.c:231-266, 368-411, 452-487, 490-521`) never check
  `asoc->base.dead`.
- In `ESTABLISHED` state the RECONF timeout maps to `sctp_sf_send_reconf`
  (`net/sctp/sm_statetable.c:958-959`), which dereferences the freed chunk
  (`net/sctp/sm_statefuns.c:1125-1128`): `sctp_chunk_pending(asoc->strreset_chunk)`
  (list read), `sctp_chunk_hold()` (`refcount_inc`, `sm_make_chunk.c:1521-1524`)
  and queues it for retransmit (`sctp_chunk_destroy()` is at
  `sm_make_chunk.c:1498-1508`, kmem_cache_free — a KASAN UAF site).

**Disproof / narrowing (why this is a race, not a straight-line bug)**

Most association teardowns transition to `SCTP_STATE_CLOSED` before
`DELETE_TCB` (`sctp_cmd_assoc_failed()` adds `NEW_STATE(CLOSED)` at
`sm_sideeffect.c:693-694`; `sctp_cmd_init_failed()` likewise at `:652-653`),
and RECONF timeout in CLOSED is `sctp_sf_timer_ignore`
(`sm_statetable.c:952-953`) — no chunk deref. The exploitable window needs
`association_free()` to run while the state is still `ESTABLISHED` with a
RE-CONFIG outstanding. One concrete candidate path: `sctp_sendmsg()` error
cleanup frees a just-created association directly
(`net/sctp/socket.c:2095-2098`:
`if (err < 0 && ... ) sctp_association_free(asoc);`) after
`sctp_sendmsg_to_asoc()` has dropped and retaken the socket lock in
`sctp_wait_for_sndbuf()` — during which the handshake can complete
(→ ESTABLISHED) and a second thread on the same socket can arm a stream-reset
(`sctp_send_reset_streams()` → `sctp_send_reconf()`, reconf timer armed on
transmit at `net/sctp/outqueue.c:983`).

**Guest trigger outline (to be validated in QEMU; timing-sensitive)**

1. Loopback SCTP association between two guest sockets (UDP-style, both
   `127.0.0.1`); enable stream reset on the client
   (`setsockopt(SCTP_RESET_STREAMS)` / `SCTP_ENABLE_RESET_STREAM_REQ`).
2. Thread A: `sendmsg()` a large message with a tiny `SO_SNDBUF` so it blocks
   in `sctp_wait_for_sndbuf()` (lock released).
3. Let the peer complete the handshake (ESTABLISHED); thread B on the same
   socket issues a stream reset, arming `reconf_timer` (RTO-scale).
4. Make thread A's sendmsg fail (timeout/signal) so the
   `socket.c:2096-2097` cleanup frees the ESTABLISHED association.
5. Wait for the reconf timer to fire.

**Expected signature**

KASAN use-after-free read/inc in `sctp_sf_send_reconf` →
`sctp_chunk_pending`/`sctp_chunk_hold`, or a `refcount` splat, shortly after
step 4/5. If the race cannot be made to hit ESTABLISHED, the bug degrades to a
latent dangling pointer (still worth the one-line fix).

**Fix sketch (not applied)**

NULL `asoc->strreset_chunk` after `sctp_chunk_free()` in
`sctp_association_free()`; add the same `asoc->base.dead` early-out used by
`sctp_generate_timeout_event()` to all transport timer handlers
(T3/HB/RECONF/PROBE) in `sm_sideeffect.c`.

**Existing patches**

None in tree for the NULL assignment (verified by reading
`associola.c:353-354`); neighboring code (`addip_last_asconf`,
`associola.c:1724-1727`) shows the intended pattern.

---

## 3. SCTP: ERROR chunk `UNKNOWN_CHUNK` cause reads an inner chunk header that may not exist

**Evidence**

- `sctp_cmd_process_operr()` walks peer error TLVs and, for the
  unknown-chunk cause, dereferences the embedded chunk header with no length
  check (`net/sctp/sm_sideeffect.c:995-1001`):
  ```c
  case SCTP_ERROR_UNKNOWN_CHUNK: {
      struct sctp_chunkhdr *unk_chunk_hdr;
      unk_chunk_hdr = (struct sctp_chunkhdr *)(err_hdr + 1);
      switch (unk_chunk_hdr->type) {   // <-- read here
  ```
- Validation upstream only guarantees the *error* TLV itself fits:
  `sctp_sf_operr_notify()` walks with `sctp_walk_errors` (each errhdr
  `length >= sizeof(struct sctp_errhdr)`, i.e. 4 — `include/net/sctp/sctp.h:438-445`)
  and requires the walk to end exactly at `chunk_end`
  (`net/sctp/sm_statefuns.c:3634-3637`). An error TLV of length exactly 4
  (cause only, no payload) therefore passes, and `err_hdr + 1` points at
  `chunk_end` — past the chunk, and past `skb->len` if this is the last chunk.
- The same function already demonstrates the correct pattern elsewhere:
  `sctp_make_remote_error()` computes `elen` from the errhdr length
  (`net/sctp/ulpevent.c:387`), and the stale-cookie handler explicitly checks
  `ntohs(err->length) < sizeof(*err) + sizeof(__be32)` before reading payload
  (`sm_statefuns.c:2540-2541`).

**Trace / consequence**

2-byte (field) out-of-bounds read past the end of the received SCTP chunk.
Impact today is a wrong branch decision (only `SCTP_CID_ASCONF` matters,
`sm_sideeffect.c:1008-1015`) plus a KASAN-detectable OOB when the skb ends at
an allocation boundary; it is the classic "peer length trusted one level too
deep" pattern. Note `sctp_cmd_process_operr`'s loop condition
(`sm_sideeffect.c:985`, `while (chunk->chunk_end > chunk->skb->data)`) is
satisfied for the 4-byte TLV, and `make_remote_error()` pulls exactly
4 + 0 bytes, so control reaches the unchecked read.

**Guest trigger (exact packets)**

1. Establish a normal loopback SCTP association in the guest (client raw
   control gives us the peer init tag we chose; learn tags from the INIT-ACK
   with an `AF_PACKET` sniffer on `lo` if needed).
2. From a raw socket (`socket(AF_INET, SOCK_RAW, IPPROTO_SCTP)`), send to the
   victim SCTP port a packet with correct CRC32c (SCTP checksum, poly
   `0x82F63B78`, zeroed field), `vtag` = victim's expected inbound tag
   (= our client initiation tag), containing exactly one ERROR chunk:
   chunk flags 0, chunk length 8 (4 hdr + 4 errhdr), err cause =
   `SCTP_ERROR_UNKNOWN_CHUNK`, err length = 4, no payload. Pad to 4-byte
   alignment as SCTP requires.
3. Repeat in a loop (and vary total packet length to land the skb tail on a
   kmalloc boundary) under KASAN.

**Expected signature**

`BUG: KASAN: slab-out-of-bounds in sctp_cmd_process_operr` reading
`unk_chunk_hdr->type`, optimally when the ERROR chunk is packet-final. Without
KASAN boundary luck it will usually be silent (reads skb slack) — hence the
lower crash confidence despite the certain logic flaw.

**Fix sketch (not applied)**

Before the `switch`, require
`ntohs(err_hdr->length) >= sizeof(*err_hdr) + sizeof(*unk_chunk_hdr)` and
`(void *)unk_chunk_hdr + sizeof(*unk_chunk_hdr) <= (void *)chunk->chunk_end`;
otherwise treat as a plain remote-error notification.

**Existing patches**

None in tree; the stale-cookie length check (`sm_statefuns.c:2540`) is the
in-tree precedent.

---

## 4. RDS: passive-conn loser branch frees only path[0] transport data (latent contract mismatch)

**Evidence**

- In `__rds_conn_create()`, the "found a racing conn" branch frees transport
  data for *all* paths, with an explicit comment
  (`net/rds/connection.c:344-352`).
- The sibling "passive conn already exists" branch frees only path 0
  (`connection.c:324-328`):
  ```c
  if (parent->c_passive) {
      trans->conn_free(conn->c_path[0].cp_transport_data);
      free_cp = conn->c_path;
      kmem_cache_free(rds_conn_slab, conn);
      conn = parent->c_passive;
  ```
- `rds_tcp_conn_alloc()` allocates transport data for **all**
  `RDS_MPATH_WORKERS` paths and links every `tc` into the global
  `rds_tcp_conn_list` (`net/rds/tcp.c:448-475`); leaking paths 1..N would leave
  `tc->t_cpath` pointing into the freed `c_path` array, dereferenced later by
  `rds_tcp_destroy_conns()` / `rds_tcp_kill_sock()` (`tcp.c:505-520, 688-702`).

**Why it is (currently) unreachable — disproof**

The parent/passive case only arises for loopback IB (`connection.c:190-201`:
existing `c_loopback` conn, non-loop transport, `laddr == faddr`,
incoming). IB's `rds_ib_conn_alloc()` sets only `c_path[0]` transport data
(`net/rds/ib_cm.c:1268-1269`, via the `c_transport_data` macro in
`rds_single_path.h:17`) and IB is not MP-capable (`rds_ib_transport`,
`net/rds/ib.c:557-584`, no `.t_mp_capable`), so `npaths == 1` and freeing
path[0] is complete. TCP cannot reach the branch: a loopback TCP conn is
either swapped to the loop transport (outgoing, `connection.c:256-263`) or
rejected (incoming, `:264-274` returns `-EOPNOTSUPP`), and the lookup requires
`c_trans != &rds_loop_transport`.

**Trigger / fix**

No guest trigger exists against current transports (would need a new
MP-capable, loopback-passive transport). Defense-in-depth fix: make the
parent branch mirror the found branch (loop over `npaths`, free each
non-NULL `cp_transport_data`). Ranked last among the "real code asymmetry"
items; included so the asymmetry is on record.

---

## 5. SCTP diag: unchecked `primary_path` and bind-list head derefs (defense-in-depth)

**Evidence**

- `inet_diag_msg_sctpasoc_fill()` dereferences both unconditionally
  (`net/sctp/diag.c:32-37`): `asoc->peer.primary_path->T3_rtx_timer`,
  `->ipaddr`, `->dst`, and
  `list_entry(asoc->base.bind_addr.address_list.next, ...)` for the local addr.
- `/proc` code treats a NULL primary as possible and WARNs
  (`net/sctp/proc.c:88-92`), i.e. the invariant is known to be fragile.

**Mitigation found (why confidence is low)**

All diag entry points take `lock_sock(sk)` before filling
(`diag.c:268` dump_one, `:309` sock_dump, `:380` ep_dump), and transport-list
/ primary changes are made under the socket lock (BH rx path or API process
context), so the NULL/empty windows are closed in practice. Also
`sctp_assoc_rm_peer()`'s "first remaining transport" logic
(`associola.c:503-505`) relies on callers never removing the last transport —
an invariant every current caller maintains (see "Investigated" below).

**Trigger sketch (expected: no crash on current tree)**

 sock_diag dump (`NETLINK_SOCK_DIAG`, `IPPROTO_SCTP`) racing association
 creation/teardown on loopback in a tight loop under KASAN. Fix sketch if a
 hit is ever observed: NULL/empty checks in `inet_diag_msg_sctpasoc_fill()`
 mirroring `proc.c:88-92`.

---

## Investigated and disproved (no bug found)

- **SCTP `sctp_assoc_rm_peer()` empty-list `list_entry(head)`**
  (`associola.c:503-505`): would manufacture a bogus primary if the last
  transport were removed. Every caller preserves ≥1 transport: ASCONF DEL_IP
  checks `transport_count == 1` and source-address (`sm_make_chunk.c:3152-3163`),
  checked again per-param in a bundled ASCONF; `del_nonprimary_peers` keeps
  the primary (`associola.c:768-780`); INIT cleanup explicitly keeps
  `peer_addr` for this reason (`sm_make_chunk.c:2527-2536`); restart update
  is gated by `sctp_sf_check_restart_addrs()` (new ⊆ old, new non-empty,
  `sm_statefuns.c:1408-1441`) before `sctp_assoc_update()`.
- **SCTP SACK gap-block lengths**: `sctp_sm_pull_sack()` bounds
  `(num_gap_blocks + num_dup_tsns) * 4` against the chunk length
  (`sm_statefuns.c:6371-6377`), and `sctp_chunk_length_valid` + inqueue
  `pdiscard` clamping (`net/sctp/inqueue.c:212-230`) bound all later walkers.
- **SCTP DATA stream-id**: `sctp_eat_data()` rejects `stream >= incnt` before
  `validate_data()`/ULP delivery (`sm_statefuns.c:6713-6735`); FWD-TSN
  validators check each skip stream `< incnt`
  (`net/sctp/stream_interleave.c:1164-1194`) before `handle_ftsn`.
- **SCTP stream-reset stream lists**: peer lists are bounds-checked against
  `incnt`/`outcnt` (`net/sctp/stream.c:572-576, 662-666`); the IN-request
  chunk-size guard uses `sizeof(outreq)` instead of `inreq`
  (`stream.c:659-661`) — wrong constant, but conservative (rejects ~8 bytes
  early), not exploitable. `sctp_process_strreset_resp()` ADD_OUT shrink
  (`stream.c:1069-1080`) is safe because `outcnt` was raised by exactly
  `nums` in `sctp_send_add_streams()` (`stream.c:467-468` →
  `sctp_stream_alloc_out()` sets `outcnt`, `stream.c:105-120`) and concurrent
  resets are rejected with `-EINPROGRESS` (`stream.c:452-455`).
- **SCTP ASCONF/INIT address params**: `sctp_walk_params` bounds each param
  to the chunk (`include/net/sctp/sctp.h:427-433`); `from_addr_param` checks
  minimum param size (e.g. `net/sctp/protocol.c:260-261`); the ASCONF lookup
  path additionally checks the address param lies inside the chunk
  (`net/sctp/input.c:1208-1214`); SET_PRIMARY inner-length check is safe
  because `sctp_verify_param()` aborts short SET_PRIMARY params first
  (`sm_make_chunk.c:2211-2216`).
- **SCTP AUTH cookie params**: forged cookies (MAC off by default) are gated
  by `sctp_auth_verify_cookie_params()` (random exact length, HMAC list
  bounded/sha1-present/supported, chunk list bounded/no forbidden types,
  `net/sctp/auth.c:398-453`), called before the cookie is memcpy'd into the
  association (`sm_make_chunk.c:1870-1875`); with cookie MAC on, the HMAC
  check at `sm_make_chunk.c:1785-1794` precedes it. `sctp_auth_get_hmac()`
  (`auth.c:523-526`) is only reached after `sctp_auth_asoc_verify_hmac_id()`
  matches against our advertised list (`sm_statefuns.c:4424-4444`).
- **SCTP endpoint BH rcv missing ref**: `sctp_endpoint_bh_rcv()` does not
  hold the endpoint (`net/sctp/endpointola.c:326-427`), unlike
  `sctp_assoc_bh_rcv()` (`net/sctp/associola.c:989`), but it is invoked
  synchronously from `sctp_inq_push()` under `bh_lock_sock()` (rx softirq or
  backlog under socket lock, `net/sctp/input.c:218-246, 291-333`), which
  serializes against `sctp_close()`/`sctp_destroy_sock()`; and it re-checks
  `sctp_sk(sk)->ep` per chunk (`endpointola.c:421-422`).
- **SCTP timer refcounting generally**: mod_timer/hold and timer_delete/put
  pairing is consistent for association timers (`associola.c:364-367`,
  `sm_sideeffect.c:284-307`) and transport timers (`transport.c:180-217,
  109-136`); the handlers' reschedule paths balance hold/put correctly.
  Held transport refs also keep the association alive after `base.dead`
  (transport holds asoc, `transport.c:223-228, 161-162`) — the residual issue
  is only the dangling `strreset_chunk` in candidate 2.
- **RDS ext-header parsing**: `rds_message_next_extension()` bounds
  `offset + ext_len` by `RDS_HEADER_EXT_SPACE` before copying
  (`net/rds/message.c:319-343`); RX-trace indices are validated at setsockopt
  (`net/rds/af_rds.c:420-430` vs array size `net/rds/rds.h:288,310`).
- **RDS bind hash / release**: `rds_find_bound()` checks `SOCK_DEAD` and uses
  `refcount_inc_not_zero` under RCU with `SOCK_RCU_FREE`
  (`net/rds/bind.c:79-85, 265`); `rds_release()` orphans first, then drains
  under `rs_recv_lock` (`net/rds/af_rds.c:59-93`), matching the receiver-side
  check (`net/rds/recv.c:425-445`).
- **RDS TCP cong bitmap**: `BUG_ON(map_page >= RDS_CONG_MAP_PAGES)`
  (`tcp_recv.c:130`) is unreachable because total buffered bytes equal the
  exact-checked `RDS_CONG_MAP_BYTES` by construction.
- **RDS conn_create alloc-failure paths**: partial transport allocations are
  freed by the allocators themselves (TCP: `tcp.c:476-481`; IB:
  `ib_cm.c:1245-1249`); workqueues for the losing conn are destroyed in the
  common `out:` path (`connection.c:367-373`).

## Suggested QEMU order

1. Candidate 1 first: deterministic, no race, needs only veth+netns setup;
   watch guest memory / `sockstat` skb usage.
2. Candidate 3 next: deterministic packet, needs CRC32c + learned vtag;
   run under KASAN with size-varying packets.
3. Candidate 2 last: needs the two-thread race; instrument with a debug
   print in `sctp_sf_send_reconf` to confirm hit rate before calling it a
   crash. The NULL-after-free fix is trivial regardless.
4. Candidates 4-5: static hardening only.
