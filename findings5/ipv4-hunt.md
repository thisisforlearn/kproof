# kproof — IPv4/TCP hunt (net/ipv4 only)

- Date: 2026-12-14
- Kernel (READ-ONLY, not modified): `D:\bugs-in-linux\linux`,
  shallow HEAD `36727e33dc6a7655d52370afb22696a0b418d70c`
  ("myri10ge: fix arm64 build error", 2026-12-07).
- Scope honoured: only `net/ipv4/` audited. No kernel files modified,
  no build/run/commit/push performed. This file is the only output.
  Scratch dir `artifacts\tmp-ipv4\` created, unused.
- Method: manual audit of packet-reachable parsers in
  ip_options/ip_input/ip_fragment/inet_fragment/icmp/igmp/ping/raw/
  ip_sockglue/arp/ipconfig/gre_demux/ip_gre/ipip/ip_vti/tunnel4/
  fou_core/esp4/ah4/ipcomp/xfrm4_*/tcp_input/tcp_ipv4/tcp_ao/tcp_fastopen/
  syncookies/tcp_offload/udp_offload/af_inet/inetpeer/inet_fragment,
  plus memcpy/BUG()/length-arithmetic sweeps. Every finalist below was
  re-read at the cited lines after drafting.

## Hard gate (duplicate search) — UNVERIFIED for both finalists

Per instructions, each finalist must pass a lore/PatchWork/syzbot
search before submission. All web routes were attempted on
2026-12-14 and were unreachable; **no finalist is claimed
non-duplicate**. Re-run this gate before sending any patch; drop a
finalist if a hit is found.

| # | Queries attempted | Route / result | Verdict |
|---|---|---|---|
| F1 | `linux kernel ipconfig ic_do_bootp_ext DHCP option length out of bounds patch lore.kernel.org`; `site:lore.kernel.org ipconfig bootp ext_len ic_bootp_recv truncated option`; `"ic_do_bootp_ext" OR "ic_bootp_recv" ipconfig option length patch` | websearch: HTTP 402 (×3). webfetch `lore.kernel.org/all/?q=ic_do_bootp_ext+ipconfig`: Anubis bot-wall. webfetch `patchwork.kernel.org/api/patches/?q=ic_do_bootp_ext`: Anubis bot-wall. syzkaller homepage fetched, no targeted bug search completed. | **UNVERIFIED** |
| F2 | `linux tcp_gro_receive thlen doff options compare out of bounds patch syzbot`; `site:patchwork.kernel.org tcp_gro_receive doff thlen`; `"tcp_gro_receive" "doff" options flush patch kernel` | websearch: HTTP 402 (×3). webfetch `lore.kernel.org/all/?q=tcp_gro_receive+doff+thlen`: Anubis bot-wall. webfetch `patchwork.kernel.org/api/patches/?q=tcp_gro_receive+doff`: Anubis bot-wall. webfetch `git.kernel.org/.../log/net/ipv4/ipconfig.c`: Anubis bot-wall. syzbot targeted search not completed. | **UNVERIFIED** |

---

## F1. ipconfig: truncated DHCP/BOOTP option OOB read (len-byte deref + unconditional 4-byte copy)

Score: **2/5** (path determinism high in a lab boot, crash
determinism low — boot-window only, allocation slack).

### Location (re-read confirmed)

- `net/ipv4/ipconfig.c:1090-1094` (DHCP pre-loop) and
  `net/ipv4/ipconfig.c:1153-1157` (BOOTP loop):

  ```c
  while (ext < end && *ext != 0xff) {
      u8 *opt = ext++;
      if (*opt == 0) continue;
      ext += *ext + 1;          /* <-- *ext is the len byte */
  ```

- `net/ipv4/ipconfig.c:936-942,970-972` (`ic_do_bootp_ext`, called
  from `:1159` whenever the *next* option pointer is `< end`):

  ```c
  case 1:  memcpy(&ic_netmask, ext+1, 4); break;   /* subnet mask */
  case 3:  memcpy(&ic_gateway, ext+1, 4); break;   /* gateway     */
  case 26: memcpy(&mtu, ext+1, sizeof(mtu)); break;/* MTU: 2 bytes */
  ```

  No check that the option's claimed length (`*ext` after the
  `switch (*ext++)` at `:935`, i.e. the len byte) is >= 4 (or >= 2
  for MTU). Contrast the DHCP pre-loop's own option 54 handling at
  `:1103` (`if (opt[1] >= 4) memcpy(...)`), which shows the intended
  invariant.

### Packet path

`bootp_packet_type.func = ic_bootp_recv` (`:666-668`, registered
`:812`) → checks at `:1005-1051` (not OTHERHOST, ihl==5 —
wait, `:1020` h->ihl != 5, IP checksum `:1032`, UDP ports 67→68
`:1035`, `tot_len` vs UDP len `:1038`, `ext_len >= 0` `:1046`,
`pskb_may_pull(skb, skb->len)` `:1050`) → xid/op check `:1071-1072`
→ magic-cookie check `:1079-1080`, `end = b + tot_len` `:1081` →
DHCP loop `:1090` then BOOTP loop `:1153` → `ic_do_bootp_ext(opt)`
`:1159`. No UDP checksum verification is performed in this path.

### Triggers (two variants, same root cause)

1. **Len-byte deref at `end`**: make the final byte of the datagram
   (`tot_len-1`, relative to IP header start) a non-zero,
   non-`0xff` option *type* byte with no following len byte.
   `opt = ext++` leaves `ext == end`; line 1094/1157 then reads
   `*ext` — one byte past `tot_len`.
2. **Over-read in `ic_do_bootp_ext`**: option 1/3 with claimed
   len 0..3 (or option 26 with len 0..1), followed by ≥1 byte so
   that `ext_next = opt+2+len < end` and the `:1158` guard passes.
   The unconditional `memcpy(...,4)` then reads up to 3 bytes past
   `end` (worst case: len=0 and exactly one byte after the len
   byte). The bytes land in `ic_netmask`/`ic_gateway`/`ic_dev_mtu`.

Note the string/DNS/NTP cases in `ic_do_bootp_ext` are *not* the
bug: the `:1158` guard (`ext_next < end`) proves their claimed
length fits inside the packet. Only the fixed-size addr/MTU
copies ignore the claimed length.

### Prerequisites / repro shape (QEMU)

`CONFIG_IP_PNP` + DHCP/BOOTP enabled, kernel cmdline `ip=dhcp`
(or `ip=bootp`), guest waiting in IP autoconfig on a NIC attached
to an attacker-controlled L2 segment. Attacker sniffs the
DISCOVER/REQUEST (xid is random — `:257` — but on the wire),
replies with a crafted DHCPOFFER/DHCPACK (op=2, matching xid,
UDP 67→68, valid IP checksum, cookie `63 82 53 63`) ending in
variant 1 or 2 above. Reachability of the vulnerable lines is
deterministic once xid is known; whether KASAN fires depends on
whether the NIC driver's skb allocation ends within 1–3 bytes of
`tot_len` (virtio/e1000 buffers usually have slack), hence 2/5.

### Fix sketch (not applied)

In both loops, require `ext < end` (i.e. a len byte exists) before
`ext += *ext + 1` / before reading `*ext`. In
`ic_do_bootp_ext`, gate case 1/3 on `*ext >= 4` and case 26 on
`*ext >= 2` (after `switch (*ext++)`, `*ext` is the len byte), or
pass `end` in and bound every copy by it.

### Duplicate gate

UNVERIFIED — see table above. Do not submit until lore/PatchWork/
syzbot searches succeed.

---

## F2. tcp_gro_receive: option-compare loop reads past cached packet's header when doff differs

Score: **2/5** (GRO path deterministic with crafted back-to-back
flow; KASAN crash depends on head-allocation slack).

### Location (re-read confirmed)

`net/ipv4/tcp_offload.c:293,314-316`:

```c
unsigned int thlen = th->doff * 4;          /* :293, current pkt */
...
th2 = tcp_hdr(p);                            /* :310, cached pkt */
flush = (flags ^ tcp_flag_word(th2)) & ~(TCP_FLAG_FIN|TCP_FLAG_PSH);
for (i = sizeof(*th); i < thlen; i += 4)     /* :314 */
    flush |= *(u32 *)((u8 *)th + i) ^
             *(u32 *)((u8 *)th2 + i);        /* :315-316 */
```

`thlen` comes from the *current* packet. `p` (from
`tcp_gro_lookup`, `:306`) was pulled only to *its own*
`th2->doff*4` by `tcp_gro_pull_header`
(`include/net/gro.h:611-636`, `skb_gro_may_pull(hlen = off+thlen)`
per packet). If current `doff` > cached `doff`, the loop reads
`th2[20 .. thlen)` — bytes beyond p's pulled TCP header
(its payload / uninitialised head slack), up to 36 bytes past a
20-byte header. The doff mismatch already sets `flush` via
`tcp_flag_word` (words[3] includes doff), but the loop executes
unconditionally before `flush` is used (`:354`).

Contrast `gue_gro_receive` in `net/ipv4/fou_core.c:439-446`, which
compares the full GUE `word` (includes hlen) and `continue`s
*before* its `memcmp` of option bytes — the guard TCP GRO lacks.

### Packet path

NAPI GRO → `inet_gro_receive` (`net/ipv4/af_inet.c:1471`, requires
`*iph == 0x45` at `:1494`, valid IP csum, non-fragment) →
`tcp4_gro_receive` (`tcp_offload.c:438-460`, checksum-validated,
`tcp_gro_pull_header` `:448`) → `tcp_gro_receive(head, skb, th)`.

### Trigger shape

Two same-flow packets in one GRO poll, GRO enabled on the device
(default on virtio/veth):

1. pkt1: doff=5, ACK only (no SYN/FIN/PSH/URG/RST — see flush
   forces at `:368-370`), payload ≥1 byte, seq=S. Stays in the
   GRO list (`flush = len < mss(1)` is false).
2. pkt2: same 4-tuple/ports, ack_seq identical, same flags,
   seq=S+len(pkt1 payload), **doff=15** (60-byte header, options
   area present), payload ≥1 byte, valid TCP/IP checksums.

pkt2's `tcp_gro_lookup` finds pkt1; the loop at `:314` then reads
`th2+20..th2+56`. In-order/seq/ack conditions are attacker-chosen
and deterministic; whether this faults depends on p's head
allocation (fraglist GRO / `pskb_may_pull`-linearised heads sized
near the pulled header are the favourable case), hence 2/5.

### Fix sketch (not applied)

Compute `thlen2 = th2->doff * 4`; if `thlen != thlen2`, set
`flush` and skip the loop, or bound the loop by
`min(thlen, thlen2)` after forcing flush on mismatch.

### Duplicate gate

UNVERIFIED — see table above.

---

## Investigated and dropped (re-read, not finalists)

- `icmp_build_probe` IPv6 branch (`net/ipv4/icmp.c:1366-1367`,
  unconditional `dev_hold(dev)` on `ipv6_dev_find` result):
  `netdev_hold` is NULL-safe (`include/linux/netdevice.h:4583`
  `if (dev)`), `ipv6_dev_find` returns NULL or an RCU-borrowed dev
  (`net/ipv6/addrconf.c:2035,2040`), and the caller runs under
  `rcu_read_lock` from `ip_local_deliver_finish`
  (`net/ipv4/ip_input.c:246-248`). The `!dev → NO_IF` path at
  `icmp.c:1377` then works. Not a bug.
- `igmp_heard_query` → `igmp_marksources` with `ih3->nsrcs`
  (`net/ipv4/igmp.c:1119`): on v1/v2/8-byte paths `mark==0` forces
  `gsquery=0`, so `!im->gsquery || igmp_marksources(...)`
  short-circuits and the nsrcs/srcs arguments are never evaluated;
  on the v3 path nsrcs is pulled at `:1055-1059` first. Not
  reachable.
- TCP AccECN (`tcp_parse_options` sets `accecn` with no opsize
  check, `net/ipv4/tcp_input.c:4710-4713`): downstream
  `tcp_accecn_option_init` (`include/net/tcp_ecn.h:456`) returns
  before any `be24` read when `optlen < 3`, and
  `tcp_accecn_process_option` (`tcp_input.c:475`) breaks on
  `optlen < TCPOLEN_ACCECN_PERFIELD`, loop also bounded `i < 3`.
  Parser guarantees opsize ≥ 2 and opsize ≤ remaining. Not a bug.
- TCP-AO/MD5 auth options (`tcp_do_parse_auth_options`,
  `net/ipv4/tcp.c:4987-5033`): opsize ≤ remaining enforced;
  `tcp_ao_verify_hash` compares packet maclen to key maclen before
  `crypto_memneq` (`tcp_ao.c:963,975`). `tcp_ao_hdr_maclen`
  underflow (length < 4) is rejected by `opsize <= sizeof(hdr)`
  at `tcp.c:5022`. Not a bug.
- `__ip_options_echo` (`net/ipv4/ip_options.c:77-187`): all
  copies bounded by invariants from `__ip_options_compile`
  (optlen ≤ remaining l, ≤40 total, per-option min lengths);
  RR/TS needaddr/needtime paths re-check `soffset+3 > optlen`
  (`:98,113,119`) and return -EINVAL. Padding stays within the
  40-byte `__data`. Not a bug found.
- `esp_remove_trailer` `BUG()` (`net/ipv4/esp4.c:692-693`):
  only called from `esp_input_done2` on AEAD decrypt success
  (`err==0`); a successful decrypt implies `cryptlen >= alen`
  (tag present), so `skb->len - alen - 2` stays within the skb
  and the padlen check at `:697` rejects garbage. Assertion
  appears unreachable. Dropped.
- CIPSO `cipso_v4_validate` (`net/ipv4/cipso_ipv4.c:1545-1686`):
  `tag_len > opt_len - opt_iter` rejected (`:1585`) before any
  `tag[3]` access, and `tag_len < BLEN(4)` rejected (`:1592`
  etc.) before level/category reads. `opt_iter` is u8 but
  `opt_iter+tag_len <= opt_len <= 255` by construction. Not a bug.
- FOU/GUE flags (`validate_gue_flags`, `include/net/gue.h:91-129`,
  called from `fou_core.c:177,394,1170`): PRIV/REMCSUM lengths
  checked against `hlen<<2`, which is pulled first
  (`fou_core.c:171,387,1166`). Not a bug.
- GRE/ERSPAN (`gre_parse_header` `gre_demux.c:62-143`,
  `erspan_rcv` `ip_gre.c:267-364`): every header/option/metadata
  read is preceded by `pskb_may_pull` of the exact length
  (incl. `erspan_hdr_len(ver)` at `ip_gre.c:309`). Not a bug.
- `ip_cmsg_send` IP_RETOPTS ownership (`ip_sockglue.c:279-288`):
  `ipcm_init_sk` leaves `ipc.opt == NULL`
  (`include/net/ip.h:100-112`), so `ip_options_get`'s
  `kfree(*optp)` (`ip_options.c:537`) only frees a previous
  cmsg-owned allocation; sendmsg callers free exactly once
  (`free` flag). No double-free/UAF found.
- `tcp_ao_prepare_reset` `rnext_key` deref (`tcp_ao.c:859-860`):
  `*allocated_traffic_key=false` is set first (`:790`); on
  non-listen sockets `ao_info` presence implies current/rnext
  keys are set by add-key (`:1710-1713`) or connect-init
  (`:1190-1193`), the last key cannot be deleted on established
  sockets, and the listen branch does not touch `rnext_key`.
  No remote trigger found. Dropped.
- IGMPv3 query `nsrcs` pull, ARP `arp_hdr_len(dev)` pull
  (`arp.c:992` + hln/pln check `:997`), SYN-cookie/fastopen
  cookie copies (`tcp_parse_fastopen_option` bounded by
  `TCP_FASTOPEN_COOKIE_MAX`), `tcp_sacktag_write_queue`
  (opsize validated in `tcp_parse_options` before `sacked`
  offset is stored), PMTU clamp
  (`route.c:1074-1077`), ipconfig RARP pull (`ipconfig.c:537`):
  all checked, no bug found.

## Bottom line

Two real, localised OOB-read bugs (F1 ipconfig, F2 TCP GRO),
both with clear minimal fixes and crafted-packet paths, both
scored 2/5 mainly because KASAN visibility depends on skb
allocation slack and (F1) a boot-time-only window. Both are
**UNVERIFIED against lore/PatchWork/syzbot** (web unreachable —
402/Anubis) and must pass that gate before submission.
