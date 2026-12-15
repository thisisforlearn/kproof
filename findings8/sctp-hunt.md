# SCTP hunt — net/sctp/ only (kproof, 2026-12-15)

Scope: `linux/net/sctp/` only. Kernel snapshot `36727e33dc6a7655d52370afb22696a0b418d70c`
(2026-12-07, single-commit tree). No kernel files modified; nothing built/run.
All line numbers re-read/confirmed in this snapshot on 2026-12-15.

## Verdict

**No unsubmitted, mergeable candidate survived the hard gate.**
Three real packet-path defects are present in this snapshot, but every one is
already submitted upstream (lore, Jul–Dec 2026) and was dropped as a duplicate
per instructions. They are recorded below with exact packet paths so the
coordinator does not re-file them. Two further leads were investigated and
rejected as non-bugs (see "Rejected leads").

Scores are *would-be* scores (bug quality + QEMU packet-proof feasibility)
for the dropped items; submission score for all of them is 0 (duplicate).

---

## Dropped duplicate 1 — Cookie Preservative parameter over-read (would-be 4/5)

- `net/sctp/sm_make_chunk.c:2187` — `sctp_verify_param()` groups
  `SCTP_PARAM_COOKIE_PRESERVATIVE` with the no-length-check cases
  (lines 2185–2193). The generic walker only guarantees the 4-byte param header.
- `net/sctp/sm_make_chunk.c:2593` — `sctp_process_param()` unconditionally reads
  `param.life->lifespan_increment` (a fixed `__be32`, struct at
  `include/linux/sctp.h:293-296`) and adds it to `asoc->cookie_life` (line 2598).
  Guard at line 2590 is only the sysctl, default **1**
  (`net/sctp/protocol.c:1312`).
- Packet path: crafted singleton INIT to a listening SCTP socket
  (`sctp_sf_do_5_1B_init`, `sm_statefuns.c:349,377-430`: vtag 0, valid
  inithdr, then a trailing Cookie Preservative param with declared length 4)
  → `sctp_verify_init` → `sctp_process_init` → `sctp_process_param`.
  The 4-byte read starts at the receive skb tail; the garbage value lands in
  the State Cookie expiry in the INIT-ACK. Same path via INIT-ACK in
  COOKIE-WAIT and via the embedded INIT in COOKIE-ECHO when cookie auth is off.
- **Duplicate gate: DROPPED.** Submitted 2026-07-29 by Charles Vosburgh,
  "[PATCH net] sctp: validate Cookie Preservative parameter length",
  msg-id `20260729-sctp-cookie-preservative-length-v1-1-1ade32e42668@gmail.com`
  (read in full via lore; includes QEMU runtime test showing the value change).
  Re-submitted 2026-11-27 ("validate Cookie Preservative in the first pass",
  Sun Yiqi / Charles Research; Xin Long replied 2026-11-30). Not yet in this
  2026-12-07 snapshot, but unequivocally already submitted — do not re-file.
- QEMU feasibility (for the record): single guest, loopback, raw crafted INIT
  to a listening socket; observable via INIT-ACK cookie expiry. 4/5.

## Dropped duplicate 2 — Unrecognized-Chunk ERROR cause over-read (would-be 3/5)

- `net/sctp/sm_sideeffect.c:996-1001` — `sctp_cmd_process_operr()` reads
  `unk_chunk_hdr->type` at `err_hdr + 1` for `SCTP_ERROR_UNKNOWN_CHUNK`
  without checking the cause length. A 4-byte cause passes
  `sctp_walk_errors()` (validated in `sctp_sf_operr_notify`,
  `sm_statefuns.c:3634-3637`), so the byte comes from whatever follows the
  cause (e.g. a bundled ASCONF chunk type in the same packet) and can clear
  `asoc->peer.asconf_capable` (lines 1008–1015).
- Packet path: established association; ERROR chunk (8 bytes: chunkhdr +
  4-byte cause) bundled before an ASCONF chunk → `sctp_sf_operr_notify` →
  CMD_PROCESS_OPERR → `sctp_cmd_process_operr`.
- **Duplicate gate: DROPPED.** Submitted 2026-12-02 by Andrew Stellman,
  "[PATCH net] sctp: validate the Unrecognized Chunk cause length",
  msg-id `20261202165010.50048-1-bugs@stellman-greene.com` (read in full;
  identical 4-byte check, QEMU/KASAN tested). Xin Long replied 2026-12-07;
  patchwork-bot row 2026-12-09. Do not re-file.
- QEMU feasibility: single guest loopback, two SCTP sockets (or one socket +
  raw reinjection), established assoc with ADD-IP negotiated. 3/5.

## Dropped duplicate 3 — SACK gap-ack range not validated (would-be 2/5)

- `net/sctp/outqueue.c:1239-1244` (`sctp_sack_update_unack_data`): subtracts
  `end - start + 1` per gap block from the `__u16 unack_data` with no
  `start <= end` check; `sctp_acked()` (`outqueue.c:1801-1804`) likewise
  trusts the ranges. Length itself is bounded by `sctp_sm_pull_sack`
  (`sm_statefuns.c:6373-6377`), so this is integer/logic corruption of
  `unack_data`/rwnd accounting, not an OOB access.
- **Duplicate gate: DROPPED.** Submitted 2026-12-01 by Shawn Shao,
  "[PATCH net] sctp: validate SACK gap-ack block ranges"; v2 2026-12-09;
  netdev-bot/sashiko rows 2026-12-01…12-12. Do not re-file.
- QEMU feasibility: established assoc with data in flight, crafted SACK from
  peer socket on loopback. Observable effect is accounting-only. 2/5.

## Rejected leads (investigated, not bugs)

1. **Header-only ASCONF → NULL `err_param` in violation path.**
   `sctp_verify_asconf` (`sm_make_chunk.c:3220-3287`) can return false with
   `*errp == NULL` (no params walked); caller passes it to
   `sctp_sf_violation_paramlen` (`sm_statefuns.c:3956-3958`) →
   `sctp_make_violation_paramlen` → `sctp_addto_param(..., sizeof(*param), param)`.
   Rejected: `sctp_addto_param` (`sm_make_chunk.c:1052-1070`) memsets the
   target when `data == NULL` (lines 1060–1063). No deref.
2. **`sctp_sf_cookie_wait_abort` lacks `sctp_err_chunk_valid`** (`sm_statefuns.c:2770-2805`,
   cf. `sctp_sf_do_9_1_abort:2733`). Rejected as a bug: it only reads the
   2-byte cause, bounded by `sctp_chunk_length_valid(sizeof(struct sctp_abort_chunk))`
   at line 2795 (which also rejects `pdiscard` chunks). Malformed inner TLVs are
   ignored — protocol laxity only, no memory unsafety.
3. **Delayed-AUTH clone path** (`associola.c:997-1018`, `endpointola.c:356-377`,
   `sctp_sf_authenticate` at `sm_statefuns.c:4405-4481`): reads
   `hmac_id`/`shkey_id` before the sig-length check, but the COOKIE-ECHO-next
   requirement means those bytes are inside the same skb (padding/next chunk),
   and `sig_len` underflow is caught by the exact-length comparison at
   line 4443 before any copy. Also an exact-topic patch was posted
   2026-12-13 ("sctp: auth: discard packet after delayed AUTH failure").

## Areas audited clean (evidence)

- Inqueue chunk parser: `pdiscard` on `<4`-byte and over-tail chunks
  (`inqueue.c:212-230`); peek/pop honour it (`inqueue.c:100-105,132-145`).
- All chunk handlers length-validate before subheader deref:
  DATA/I-DATA (`sm_statefuns.c:3256,3376` + `sctp_eat_data` stream check
  6713 before `validate_data`), SACK (`3466` + pull-sack bound 6375),
  SHUTDOWN/ECNE/CWR (`2918,3141,3195`), HB/HB-ACK (`1199,1275-1283`),
  AUTH (`4505`), FWD/I-FWD-TSN (`4273,4340`), RECONF (`4193` +
  `sctp_verify_reconf` `sm_make_chunk.c:3892-3950`), ASCONF/ASCONF-ACK
  (`3938,4080` + `sctp_verify_asconf`), INIT/INIT-ACK/COOKIE/COOKIE-ECHO
  (`349,544,736,2248`; cookie inner lengths `sm_make_chunk.c:1761-1782`).
- INIT params other than Cookie Preservative: Adaptation exact-length
  (`sm_make_chunk.c:2195`), RANDOM exact (`2239`), CHUNKS ≤260 (`2256`),
  HMAC-algo/sat/ext loops bounded by param length (`2019,2053,2268,2617`),
  address params via length-checking `from_addr_param`
  (`protocol.c:260`, `ipv6.c:594`), SET_PRIMARY inner check (`2673-2675`).
  (SUPPORTED_ADDRESS_TYPES OOB was also submitted 2026-08-18, luoqing.)
- ASCONF lookup paths: init-lookup walk (`input.c:1157`), asconf-lookup
  inner-length check (`input.c:1202-1214`), walk-lookup bounds (`1254-1294`).
- ERROR/ABORT walks: `sctp_walk_errors` + exact-end check
  (`sm_statefuns.c:190-197,3634-3637`), stale-cookie body guard (`2540-2541`,
  itself a Jul-2026 submitted fix already in snapshot).
- RECONF responses: duplicate/wrapped response guard
  (`stream.c:948-951,1101-1112`), stream-count bound in in-req (`stream.c:659-661`);
  duplicate-RECONF fixes submitted/applied Aug 2026.
- setsockopt: dispatch copies with `memdup_sockptr` capped
  (`socket.c:4657-4665`) and every handler gates `optlen` before deref
  (e.g. reset-streams `4169-4178`, add-streams `4208`, scheduler/event `4226,4363`);
  getsockopt AUTH-chunk/HMAC copies length-gated (`socket.c:7035,7120,7170`).
- Association lifetime: transport hold/put in lookups
  (`input.c:1014-1027,1063-1071`), backlog holds (`input.c:354-366`),
  INIT-error cleanup keeps peer transport (`sm_make_chunk.c:2527-2537`,
  matching the Nov-2026 "preserve peer transport" submission).

## Duplicate-search record (hard gate)

- lore.kernel.org/linux-sctp + /all: searched via real browser (see below) for
  `COOKIE_PRESERVATIVE`, `lifespan_increment`, `sctp_verify_param length INIT`,
  `"sctp: validate"`, `"sctp: fix"`, `out-of-bounds read sctp`, `[BUG] sctp KASAN`,
  `syzbot sctp 2026`, `__pskb_pull_tail`. Full texts read for the
  Cookie-Preservative (2026-07-29) and Unrecognized-Chunk (2026-12-02) patches.
  Other in-flight SCTP submissions found and excluded from claims: SACK pull
  length (Nov 2026, in snapshot), SACK gap ranges (Dec 2026, above),
  validate-in-first-pass cookie preservative (Nov 2026), delayed-AUTH discard
  (2026-12-13), abandoned-messages/partial-delivery series (2026-12-13),
  association-migration UAF v4 (Nov/Dec 2026), sendmsg/peeloff race (Nov 2026),
  GSO frag_list unshare (Nov 2026, syzbot `__pskb_pull_tail` fix),
  ASCONF-ACK unpadded-iteration lockup (Aug 2026), cookie AUTH-state (Aug 2026).
- PatchWork: `patchwork.kernel.org/project/netdevbpf/list/` reached in browser
  (the `?q=` filter was ignored by the list view — recorded as limited);
  patchwork-bot application rows for the relevant patches were captured from
  the lore threads instead (Unrecognized-Chunk 2026-12-09; Adaptation
  2026-07-30; STALE_COOKIE 2026-07-10; SACK-pull 2026-11-17).
- syzbot: dashboard search landed on the instances index (no direct bug query
  completed — **UNVERIFIED via dashboard**); syzbot SCTP reports were instead
  checked through their lore threads (`__pskb_pull_tail` Oct/Nov 2026 —
  fixed by the Nov GSO series; `sctp_setsockopt` stack-corruption Oct 2026 —
  thread exists, no patch claimed here).
- Tool blockers encountered and worked around: `websearch` returned
  HTTP 402/429; `webfetch` to lore/PatchWork hit the Anubis bot wall. The
  browser session passed the check and was used for all lore/PatchWork reads;
  its tab was closed afterwards.

## Bottom line

net/sctp in this snapshot has been heavily hardened through 2026; the only
concrete packet-path defects I could confirm are already submitted upstream.
Nothing to file from this hunt. Recommend: no patch, no email; keep the three
dropped items on a do-not-refile list.
