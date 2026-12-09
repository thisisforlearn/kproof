# CAN stack hunt (kproof, 2026-12-10)

Scope read in full where load-bearing: `net/can/af_can.c`, `raw.c`, `bcm.c`,
`gw.c`, `isotp.c`, `proc.c`, `j1939/{main,socket,transport,bus,address-claim}.c`,
`drivers/net/can/vcan.c`, `vxcan.c`, `slcan/slcan-core.c`,
`drivers/net/can/dev/{skb,length,netlink,rx-offload}.c` (skimmed),
`include/uapi/linux/can{,.h}`, `can/raw.h`, `can/bcm.h`, `can/isotp.h`,
`include/linux/can/{skb,length,core,dev}.h`.
Kernel tree was not modified, built or run. All candidates are static-audit
hypotheses with deterministic guest reproducers; none is runtime-confirmed.
Mergeability: 5 = trivial/obviously correct fix, 1 = speculative/contested.

Common guest setup for candidates 2, 3 and 5:

```sh
modprobe vcan
ip link add dev vcan0 type vcan
ip link set up vcan0          # vcan default MTU is CANXL_MTU (CC+FD+XL caps)
```

## Ranked candidates

| # | Area | Impact | Confidence | Mergeability |
|---|------|--------|------------|--------------|
| 1 | CAN proto_ops lack `.owner` — module unload with open socket | UAF / jump into freed module text | Medium-high (mechanism verified in `net/socket.c`) | 4 |
| 2 | BCM `TX_SEND` skips frame-len validation; XL alias via `can_send()` order | Protocol escape: CC BCM sends CAN XL | High (byte-level trace) | 3 |
| 3 | ISO-TP FF acceptance off-by-one for FD `ll_dl > 8` | `rx.idx > rx.len` invariant break, truncated/misaligned PDU | High (trace), no heap overflow in normal configs | 4 |
| 4 | slcan short/EFF frame parsing reads stale `rbuff` past `rcount` | Fabricated CAN frames from stale serial buffer | High (trace) | 4 |
| 5 | J1939 TP.RTS trusts wire `dat[3]` packet total over allocated length | Premature completion, zero-padded truncated PDU delivered | Medium-high (trace) | 3 |

## 1. PF_CAN protocol modules can be unloaded while sockets are open

Evidence:

- `net/can/raw.c:1127` `raw_ops`, `net/can/bcm.c:2140` `bcm_ops`,
  `net/can/isotp.c:2085` `isotp_ops`, `net/can/j1939/socket.c:1375`
  `j1939_ops` set `.family` and callbacks but **no `.owner`**
  (`struct proto_ops` has `owner` at `include/linux/net.h:238`).
- `net/socket.c:1694`: `__sock_create()` holds the protocol module with
  `try_module_get(sock->ops->owner)` after `pf->create()`, released in
  `__sock_release()` (`net/socket.c:740`, `module_put(owner)`).
  `try_module_get(NULL)` is a no-op success, so nothing is held.
- `net/can/af_can.c:96-112,179-181`: `can_get_proto()` does
  `try_module_get(cp->prot->owner)`, but `can_create()` unconditionally
  `can_put_proto(cp)` before returning. So the only net reference is the
  one `__sock_create()` was supposed to take on `ops->owner` — which is NULL.
- The sockets' `sock->ops`/`sk->sk_prot` still point into the protocol
  module (`raw_ops`, `raw_release`, …). `can_proto_unregister()`
  (`af_can.c:815`) only clears `proto_tab` and calls `proto_unregister()`.

Guest trigger (modules built as `=m`):

```c
int s = socket(AF_CAN, SOCK_RAW, CAN_RAW);   // autoloads can_raw
bind(s, vcan0);                               // keep fd open
// second process, root in guest:
system("rmmod can_raw");                      // expected: "in use"
// then on s:
send(s, &frame, sizeof(frame), 0);            // raw_sendmsg in freed text
```

Expected signature: `rmmod` succeeds while the socket is open; next
sendmsg/recvmsg/bind/setsockopt on the socket calls into freed module
memory (general-protection / `BUG: unable to handle page fault`, possibly
KASAN-class "module" faults depending on reuse). Same for BCM (connect),
ISOTP and J1939 sockets.

Fix sketch: add `.owner = THIS_MODULE` to the four `proto_ops` structs
(raw/bcm/isotp/j1939). `__sock_create()` then takes/releases the module
reference for the life of the socket; `can_create()`'s get/put becomes a
pure lookup guard.

Duplicate check: fetched upstream `master:net/can/raw.c` — same missing
`.owner`, so not fixed upstream as of fetch. No syzbot/lore confirmation
(see Duplicate-check limits below). Syzbot kernels are usually built-in,
which explains why this is unreported.

## 2. BCM TX_SEND: no `len` validation, CAN XL alias through `can_send()`

Evidence:

- `bcm_tx_setup()` validates every frame (`net/can/bcm.c:1120-1126` and
  `:1196-1202`: FD `cf->len > 64`, CC `cf->len > 8` → `-EINVAL`), including
  the staged update path.
- `bcm_tx_send()` (`bcm.c:1597-1641`) copies one frame and calls
  `can_send()` with **no length check at all**.
- `can_send()` classifies XL **first** (`net/can/af_can.c:208-221`):
  `can_is_canxl_skb()` (`include/linux/can/skb.h:106-118`) checks
  `skb->len == CANXL_HDR_SIZE + cxl->len` and `cxl->flags & CANXL_XLF`.
  For a 16-byte CC-shaped skb, the XL flag byte aliases `can_frame.len`
  (offset 4) and the XL `len` (offset 6, u16) aliases
  `__res0 | len8_dlc << 8`. With `len = 0x80` (XLF set) and
  `__res0 = 4, len8_dlc = 0`, the skb is a *valid* 4-byte CAN XL frame and
  `can_is_canfd_skb()` is false (`0x80 > CANFD_MAX_DLEN`, `skb.h:98-104`),
  so BCM's own FD/CC checks never get a chance — it is simply sent as XL
  (`can_send` sets `ETH_P_CANXL`; `can_dropped_invalid_skb()` in
  `drivers/net/can/dev/skb.c:392-395` accepts it because vcan has
  `CAN_CAP_XL` at its default MTU).

Guest trigger:

```c
// receiver: PF_CAN/SOCK_RAW/CAN_RAW socket, CAN_RAW_XL_FRAMES=1,
//           bound to vcan0
// sender:   PF_CAN/SOCK_DGRAM/CAN_BCM socket, connect() to vcan0
struct bcm_msg_head h = { .opcode = TX_SEND, .flags = 0 /* CC, cfsiz=16 */,
                          .nframes = 1 };
struct can_frame f = { .can_id = 0x123, .len = 0x80,
                       .__res0 = 4 /* XL len low byte */, .len8_dlc = 0 };
send(s, buf, sizeof(h) + sizeof(f), 0);
```

Expected signature: `send()` returns success and the XL raw socket receives
a 16-byte `canxl_frame` (`prio=0x123`, `flags=0x80`, `len=4`, payload =
original `data[4..7]`) — i.e. a protocol BCM does not implement (no XL
support anywhere in `bcm.c`) transmits XL frames. Expected: `-EINVAL`,
same as an equivalent `TX_SETUP` frame with `len > 8`. (FD variant:
`len=0x80`, FD `__res0/__res1 = 60` on a 72-byte skb.)

Fix sketch: validate in `bcm_tx_send()` exactly like `bcm_tx_setup()`
(CC `len <= 8`, FD `len <= CANFD_MAX_DLEN`); ideally factor the check into
one helper used by TX_SETUP/TX_SEND/RTR-setup. Do not "fix" `can_send()`
ordering — the dual-use aliasing is documented in
`include/uapi/linux/can.h:185-189` and raw relies on it.

## 3. ISO-TP: First Frame accepted with `FF_DL` one byte short (CAN FD)

Evidence (`net/can/isotp.c:573-648`, `isotp_rcv_ff`):

- `off = (ll_dl > CAN_MAX_DLEN) ? 1 : 0;` (line 607, for an "SF_DL ESC
  offset"), then acceptance is
  `rx.len + ae + off + ff_pci_sz < ll_dl` → reject (line 609).
- The copy loop (lines 630-631) copies `ll_dl - ae - ff_pci_sz` bytes
  unconditionally — `off` is **not** part of the FF layout, so for
  `ll_dl > 8` the loop copies one byte more than the minimum accepted
  `rx.len`, leaving `so->rx.idx == rx.len + 1`.
- `isotp_rcv_cf()` (`isotp.c:702-706`) then writes one more byte at
  `rx.buf[rx.len]` before noticing `idx >= len`, and delivers a truncated
  PDU via lines 721-726. The `idx <= len` invariant the rest of the state
  machine relies on is broken (also feeds the
  `rx.len - rx.idx` unsigned check at line 664 on short CFs).

Why no heap overflow today: `rx.buflen` is at least the 8300-byte embedded
`sbuf` (or `max_pdu_size >= 4095`), so the one-byte overshoot lands well
inside the buffer — this presents as silent data corruption, which is
likely why it survived. It becomes a real OOB write if the buffer
accounting ever tightens to `rx.len`.

Guest trigger:

```c
// receiver: ISOTP socket, LL_OPTS {mtu=CANFD_MTU, tx_dl=64},
//           bind rx_id=0x123 tx_id=0x124 on vcan0
// attacker: CAN_RAW socket, CAN_RAW_FD_FRAMES=1, bound to vcan0
canfd_frame ff = { .can_id = 0x123, .len = 12, .flags = CANFD_FDF,
  .data = { 0x10, 0x09, /* FF_DL=9, then 10 payload bytes P0..P9 */ } };
// FF_DL 9 passes: 9 + 0 + 1(off) + 2 >= 12, but 10 bytes are copied.
send(...); // receiver replies FC.CTS (0x30) on 0x124
canfd_frame cf = { .can_id = 0x123, .len = 12, .flags = CANFD_FDF,
  .data = { 0x21, Q0, ... } };  // CF seq 1
send(...);
recv(isotp_s, buf, sizeof buf, 0);
```

Expected signature: receiver accepts the FF (no `-EBADMSG`/abort), and
`recvmsg` returns 9 bytes `P0..P8` — `P9` silently dropped, `Q0` written
past the logical PDU and discarded. Expected: FF rejected at frame 1
(`FF_DL` must cover the whole first frame).

Fix sketch: drop `off` from the FF acceptance test
(`rx.len + ae + ff_pci_sz < ll_dl`) and, defensively, bound the copy loop
by `rx.len` as well as `ll_dl`.

## 4. slcan: truncated frames are completed from stale receive buffer

Evidence (`drivers/net/can/slcan/slcan-core.c:178-258`):

- Entry check is only `rcount < SLCAN_FRAME_MSG_LEN_MIN` (= 5, line 186;
  the SFF minimum). EFF frames need 10 bytes before the DLC is even
  readable; the code indexes `rbuff[9]` for the DLC (line 212).
- After parsing `len` (0-8), the data loop (lines 234-245) reads
  `2*len` hex chars via `*cmd++` with **no check against `rcount`** —
  it reads whatever previous frames left in `rbuff[]`. `slcan_unesc()`
  (lines 469-487) resets `rcount` on CR but never clears the buffer,
  and the destination `cf` is fully populated from those stale bytes.
- Reads stay inside the 32-byte `rbuff[SLCAN_MTU]`
  (`sizeof("T1111222281122334455667788EA5F\r")+1`), so KASAN does not
  fire; only stale-data delivery results. (After boot the buffer is
  zeroed, so `hex_to_bin('\0')` fails — the bug needs a prior longer
  frame, which is one extra write.)

Guest trigger (pty pair, `N_SLCAN` ldisc on the slave):

```c
// 1. seed: valid max-length SFF frame
write(master, "t1238" "0011223344556677" "\r", ...);
// 2. truncated EFF frame: declares len=2, carries 1 data byte ("11")
write(master, "T00000012811\r", ...);
// raw/J1939 receiver on slcan0
```

Expected signature: step 2 is delivered as a 2-byte CAN frame whose second
payload byte is fabricated from the seeded frame's hex at the same buffer
offsets, instead of being dropped as a decode/short-frame error;
`rx_errors` is not incremented.

Fix sketch: require `rcount >= cmd_offset + (rtr ? 0 : 2*len)` for both
SFF (`1+3+1`) and EFF (`1+8+1`) before decoding data. Use `>=`, not `==`,
to keep accepting the optional trailing timestamp some adapters append.

## 5. J1939 TP: wire packet-total overrides allocated message length

Evidence (`net/can/j1939/transport.c:1679-1689`, `j1939_xtp_rx_rts_session_new`):

```c
session->pkt.total = (len + 6) / 7;          // from RTS total size
if (type != ETP) {
    if (dat[3] != session->pkt.total)
        netdev_alert(... "strange total" ...);   // alert only!
    session->pkt.total = dat[3];                 // attacker's byte wins
    session->pkt.block = min(dat[3], dat[4]);
}
```

The receive buffer is allocated/zeroed for `len`
(`j1939_session_fresh_new`, `transport.c:1560-1595`). Completion is driven
by `pkt.total` (`j1939_xtp_rx_dat_one` final/EOMA paths, lines
1954-1978; delivery in `j1939_session_completed`, lines 1240-1260), so a
small `dat[3]` completes the session early and delivers the full-length,
zero-padded buffer (undelivered tail is zeros from `skb_put_zero`).

Guest trigger (unicast TP over vcan; attacker = raw socket):

```c
// victim: CAN_J1939 socket bound to vcan0, sa=0x80, pgn=J1939_NO_PGN
// attacker: CAN_RAW bound to vcan0, sends EFF CC frames, sa=0x81:
//  RTS:  pgn 0xEC80 (TP.CM to 0x80), data =
//        {0x10, 100, 0, /*dat[3]=*/1, /*dat[4]=*/1, pgn_lo, pgn_mid, pgn_hi}
//  victim replies CTS(0x11, ...)
//  DAT:  pgn 0xEB80, data = {0x01, <7 payload bytes>, pad}
//  victim sends EOMA; its loopback echo completes the rx session.
recv(j1939_s, buf, 200, 0);
```

Expected signature: `recvmsg` returns a 100-byte message (7 real bytes +
93 zero bytes) after a single data packet, instead of the session timing
out / aborting when 14 further packets never arrive or `dat[3]` mismatches
`ceil(100/7)=15`. A large `dat[3]` (e.g. 255 for a 9-byte claim) instead
makes every DAT abort with "no skb found"/FAULT — inconsistent handling
in both directions.

Fix sketch: treat `dat[3] != (len + 6) / 7` (TP case) as a protocol error
and abort the session (e.g. `J1939_XTP_ABORT_FAULT`) instead of alerting
and trusting the byte; keep `pkt.block = min(total, dat[4])` sanity.

## Rejected / verified-clean hypotheses

- **ISO-TP timer release races**: cancel order (`txfrtimer` before
  `echotimer`, `isotp.c:1542-1545` and claim path `:1170-1172`),
  `tx_gen`/`tx_result` publication and `synchronize_rcu()` before
  `sock_put()` all check out on re-read.
- **J1939 bind/rebind priv refcount double-put**: after recounting
  (create + rx-register + `j1939_sk_bind` destruct ref + `jsk_add` list ref)
  the `j1939_sk_bind` error path and `j1939_sk_netdev_event_unregister`
  are balanced; `jsk_del` drops only the `jsk_add` ref.
- **slcan state-frame `alloc_can_err_skb()` failure**: `can_change_state()`
  explicitly handles `!cf` (`drivers/net/can/dev/dev.c:174-175`).
- **BCM op free vs. timer restart**: `bcm_remove_op()` cancels, defers via
  RCU to work that cancels again before `kfree()` — a handler re-arming
  between the two cancels is still covered.
- **Non-canonical CAN FD lengths** (e.g. `len=9..11` through raw on vcan):
  `can_is_canfd_skb()` checks only `len <= 64` (`skb.h:103`), but this is
  the established SocketCAN model (drivers sanitize to DLC on hardware);
  not filed as a bug.
- **GW checksum indices** beyond `cf->len`: bounded by
  `cgw_chk_csum_parms` to the frame allocation (8/64 bytes) after the
  `cf->len > max_len` rejection in `can_can_gw_rcv` — garbage-in, not OOB.

## Duplicate-check limits

The websearch tool returned HTTP 402, lore.kernel.org presented an Anubis
bot wall, and the syzbot dashboard URL returned 404, so no syzbot IDs or
lore thread IDs could be confirmed. Spot-checks that did complete:
upstream `master` copies of `net/can/raw.c` and `net/can/isotp.c` fetched
from GitHub contain the same `.owner` omission (candidate 1) and the same
FF `off` logic (candidate 3), i.e. neither is fixed upstream. For
candidates 2, 4 and 5 no duplicate was found in the local tree (comments
show prior syzbot hardening in BCM/ISOTP/J1939, but none of these paths);
treat "no duplicate found" as unverified beyond the local tree.
