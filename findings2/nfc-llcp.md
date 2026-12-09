# NFC LLCP double-link — verification, duplicate check, CI design (2026-12-10)

**VERDICT: DROP as a new submission — certain duplicate, already posted and
Reviewed-by. Keep only as BACKUP (see §5).**

- Bug+mechanism: **CONFIRMED** at HEAD `36727e33dc6a` by direct code reading.
- Duplicate: **YES — decisive.** Three posted series for this exact bug
  (2026-09-18, 2026-10-09→11-25 v3); latest is
  `[PATCH nfc v3] nfc: llcp: reject bind and connect while the socket is still linked`
  (Henry Martin, 2026-11-25), `Reviewed-by: Simon Horman` 2026-12-04.
  It is a *superset* of the prior kproof sketch in `findings/fresh-nfc.md`
  (which missed the CLOSED-but-still-linked bind case; §1d).
- Not merged in this tree's HEAD (patch preimage still matches exactly, §2),
  so the bug is live, but posting ours would duplicate in-flight reviewed work.
- CI: smallest harness *does* exist in-tree
  (`tools/testing/selftests/nci/nci_dev.c`) plus one crafted 32-byte
  listen-mode NFC-DEP ACTIVATED NTF (§3). Estimated 0.5–1 day in a working
  kselftest/QEMU setup. Not executed here (read-only task).

Tree untouched; this file is the only write. Kernel reads:
`net/nfc/**`, `include/net/nfc/nci.h`, `drivers/nfc/virtual_ncidev.c`,
`tools/testing/selftests/nci/`, `MAINTAINERS`.

---

## 1. Re-verification against current code

### 1a. bind links, connect double-links

```c
net/nfc/llcp_sock.c:82   lock_sock(sk);
net/nfc/llcp_sock.c:84   if (sk->sk_state != LLCP_CLOSED) { ret = -EBADFD; goto error; }   // bind gate
net/nfc/llcp_sock.c:114  llcp_sock->ssap = nfc_llcp_get_sdp_ssap(local, llcp_sock);
net/nfc/llcp_sock.c:120  llcp_sock->reserved_ssap = llcp_sock->ssap;
net/nfc/llcp_sock.c:122  nfc_llcp_sock_link(&local->sockets, sk);
net/nfc/llcp_sock.c:126  sk->sk_state = LLCP_BOUND;
```

```c
net/nfc/llcp_sock.c:707  lock_sock(sk);
net/nfc/llcp_sock.c:709  if (sk->sk_state == LLCP_CONNECTED) { ret = -EISCONN; goto error; }
net/nfc/llcp_sock.c:713  if (sk->sk_state == LLCP_CONNECTING) { ret = -EINPROGRESS; goto error; }
net/nfc/llcp_sock.c:718  dev = nfc_get_device(addr->dev_idx);        // no state/local/hashed re-check
net/nfc/llcp_sock.c:731  if (dev->dep_link_up == false) { ret = -ENOLINK; ... }  // only real gate
net/nfc/llcp_sock.c:738  if (local->rf_mode == NFC_RF_INITIATOR && addr->target_idx != local->target_idx) -> -ENOLINK
net/nfc/llcp_sock.c:744  llcp_sock->dev = dev;  llcp_sock->local = local;       // overwrites bind's
net/nfc/llcp_sock.c:746  llcp_sock->ssap = nfc_llcp_get_local_ssap(local);
net/nfc/llcp_sock.c:765  llcp_sock->service_name = kmemdup(...);                 // overwrites bind's, no kfree
net/nfc/llcp_sock.c:774  nfc_llcp_sock_link(&local->connecting_sockets, sk);       // SECOND link, same sk_node
net/nfc/llcp_sock.c:780  sk->sk_state = LLCP_CONNECTING;
```

Link primitive is one node per sock (`net/nfc/llcp_core.c:27-31`
`sk_add_node` = `hlist_add_head(&sk->sk_node, …)`; lists defined
`net/nfc/llcp.h:32-35,97-101`), so the second link overwrites `next/pprev`
while `local->sockets` still points at the socket. `llcp_sock_ops.connect =
llcp_sock_connect` (`llcp_sock.c:960`); no socket-layer guard elsewhere.
Confirmed unchanged from prior report.

### 1b. Consequences (unchanged, spot-checked)

1. **Close while CONNECTING:** `llcp_sock_release` unlinks one list by state
   (`llcp_sock.c:667-672`: CONNECTING→`connecting_sockets` only) → dangling
   `sockets` entry → UAF on next walk (`nfc_llcp_sock_from_sn`,
   `llcp_core.c:397-423`, reached from bind via `:461-463`/`:114`), or infinite
   pop loop in teardown (`llcp_core.c:68-81,91` — new evidence: `sk_del_node_init`
   after `:37` is a no-op for the stale entry since `pprev==NULL` after the
   connecting unlink).
2. **CC received:** `nfc_llcp_recv_cc` unlinks connecting then re-links into
   `sockets` (`llcp_core.c:1263-1264`) → self-loop when the socket is
   `sockets.head.first`; subsequent `sk_for_each` spins under `read_lock`.
3. **DM(NOBOUND/REJ):** `llcp_core.c:1329-1333` unlinks connecting only, sets
   CLOSED → same dangling `sockets` pointer as (1).

Comparable paths remain clean: raw bind (`llcp_sock.c:171` CLOSED-only,
raw ops have `sock_no_connect` `:980`), listen (`:213-214` BOUND-only),
accept (`:478` LISTEN-only), `recv_connect` fresh socket linked once,
socketpair is `sock_no_socketpair` (`:962`).

### 1c. Leak claims — refined (two corrections to prior report)

| Claim | Verdict | Evidence |
|---|---|---|
| `local` ref leak | **CONFIRMED** | bind takes a ref via `nfc_llcp_find_local` (`llcp_core.c:313-327`, `nfc_llcp_local_get` at :321) stored at `llcp_sock.c:102`, dropped only in `nfc_llcp_sock_free:1060`. Connect overwrites at :745 with a *new* ref (same local object if same dev → kref permanently +1, local never reaches `local_release` `llcp_core.c:201-215`; different dev → old local's ref leaked). |
| `service_name` leak | **CONFIRMED** | bind `kmemdup` :107; connect overwrites at :765 (or NULLs at :763 when len==0) without `kfree`. `nfc_llcp_sock_free:1051` frees only the current pointer. |
| `ssap`/SAP leak | **CONFIRMED ONLY for WKS binds** (correction) | Connect :746 allocates a *local* SAP (`nfc_llcp_get_local_ssap`, `llcp_core.c:487-504`, sets `local_sap` bit) and overwrites `reserved_ssap` :752; release puts only the current SAP (`llcp_sock.c:674-675`). For a **WKS** bind (SNEP/OBEX/IP, `llcp_core.c:441-454` sets `local_wks` bit) that bit is never cleared → permanent WKS DoS on that local. For the common custom-name bind, `get_sdp_ssap` returns `LLCP_SDP_UNBOUND` (65) *without reserving any bit* (`llcp_core.c:471`), and `put_ssap(65)` is a no-op (`llcp_core.c:543-548`) → **no SAP leak in that case**, contrary to the prior report's blanket claim. |
| `dev` ref leak | **Not a leak** (correction) | Bind already drops its dev ref on success (`nfc_put_device` :127; the local holds its own dev ref, `llcp_core.c:1720`). Connect's overwrite :744 is balanced by `put_dev` :807 on its paths. |

### 1d. Prior fix sketch is incomplete — Henry's `sk_hashed()` form is correct

Prior sketch (fresh-nfc.md §2: reject BOUND/LISTEN in connect only) misses a
second entry to the same corruption, and would not be accepted as-is against
current review practice:

```c
net/nfc/llcp_core.c:1221  if (sk->sk_state == LLCP_CONNECTED) {
net/nfc/llcp_core.c:1223      sk->sk_state = LLCP_CLOSED;   // recv_disc: NO unlink from sockets
                          }
```

`nfc_llcp_recv_disc` (`llcp_core.c:1188-1231`) and the non-connecting branch of
`recv_dm` move a socket to CLOSED **while it stays linked** in
`local->sockets`. Such a socket passes bind's CLOSED check (`:84`) and the
prior sketch's connect check, then double-links on re-bind/re-connect exactly
as in §1a. The correct predicate is therefore *linked-ness*, not state:
`if (sk_hashed(sk))` under `lock_sock(sk)` in **both** `llcp_sock_bind`
(`-EBADFD`) and `llcp_sock_connect` (`-EISCONN` in Henry's v3). This is
precisely the posted v3 (§2) — independently arrived at upstream, which also
validates our mechanism. Any resubmission must use this form, not the
BOUND/LISTEN-only sketch.

---

## 2. Duplicate check — DECISIVE: YES, posted, Reviewed-by, not in HEAD

### 2a. lore (via real browser — Anubis passes there; plain fetch is blocked)

Plain `webfetch`/fetch to `lore.kernel.org` (linux-nfc and all/, incl.
`?q=llcp_sock_connect`, `t=` variants) and to `patchwork.kernel.org`
(incl. its API) returns the Anubis bot page ("Making sure you're not a bot!",
HTTP 200 challenge HTML, zero content). Via the browser tool the same URLs
load normally. Queries run in-browser, 2026-12-10:

| Query | Result |
|---|---|
| `lore.kernel.org/linux-nfc/?q=llcp_sock_connect` | 12 results, all 2022 Kozłowski cleanups + failed-bind fix — **no** BOUND/LISTEN reject |
| `lore.kernel.org/linux-nfc/?q=EBADFD+llcp` | **[No results found]** |
| `lore.kernel.org/linux-nfc/?q="LLCP_BOUND"+connect` | **[No results found]** |
| `lore.kernel.org/linux-nfc/?q=llcp+connect+bind` | 12 results, same 2022 set |
| `lore.kernel.org/all/?q=llcp_sock_connect+BOUND` | **The 2026 series below** (results 1–25+) |

The linux-nfc list archive evidently does not carry the 2026 series
(they were sent to netdev/`all` with linux-nfc Cc'd — see v3 headers:
`oe-linux-nfc@lists.linux.dev` in Cc) — searching only linux-nfc would
have produced a false "no duplicate".

### 2b. The posted duplicates (all for this exact bug)

| When | Series | URL | Disposition in thread |
|---|---|---|---|
| 2026-09-18 | Yuchao Zhang `[PATCH 0/1,1/1] nfc: llcp: reject connect() on sockets not in LLCP_CLOSED state` (4-line `-EBADFD` gate — close to our sketch) | lore.kernel.org/all/20260918033920.85025-1-ndaugoing@gmail.com/ | `Reviewed-by: Simon Horman` 2026-09-21 (…/20260921140852.GR13925@horms.kernel.org/). Superseded by Henry's series; also incomplete per §1d. |
| 2026-10-09 → 11-20 → **11-25** | Henry Martin `[PATCH]…self-loop and soft lockup on bound connect` → `[PATCH net v2]` → **`[PATCH nfc v3] nfc: llcp: reject bind and connect while the socket is still linked`** | v3: lore.kernel.org/all/20261125080706.648722-1-bsdhenrymartin@gmail.com/ ; v1: …/20261009092338.3146149-1-bsdhenrymartin@gmail.com/ | **v3 `Reviewed-by: Simon Horman` 2026-12-04** (…/20261204192734.GC192805@horms.kernel.org/). 18 insertions, `sk_hashed()` in bind+connect, `Fixes: a69f32af86e3`, Cc stable. Changelog: v2 broadened BOUND-only→`sk_hashed`; v3 added bind guard per sashiko review. Reported reproduced on v7.4-rc3 (soft lockup in `nfc_llcp_sock_from_sn`). Thread overview = 2 messages (patch + review); **no applied/merged notice in thread**. |

Adjacent (not this bug, do not conflated): Aldo et al. Sep-2026
`prevent resource leak on repeated connect after DM` series and Horms'
`fix double put of nfc_dev on interrupted connect` thread — these concern
the pre-existing wart in fresh-nfc.md §2 (failed-connect leaves CONNECTING).

### 2c. Other sources

- **HEAD/mainline:** proof of non-merge — current `llcp_sock.c:84-87` and
  `:709-716` match v3's diff preimage exactly; no `sk_hashed` guard in
  bind/connect. So: **posted + reviewed, not yet in mainline at
  `36727e33dc6a`** (v3 reviewed 2026-12-04; typical net/nfc pull timing unknown).
- **patchwork.kernel.org:** plain fetch Anubis-blocked (above). In-browser,
  the legacy URLs `/search/?q=…` and `/project/netdev/list/…` return 404 on
  patchwork v3.4.0a0-korg-2026111901 — could not read patch state there;
  lore thread is authoritative anyway.
- **marc.info:** does not carry linux-nfc — `?l=linux-nfc` returns
  "No such list" (no `nfc` list in marc index). Cannot confirm/deny there.
- **syzbot:** fetched `https://syzkaller.appspot.com/upstream` today
  (1,239,178 bytes) — **0 hits** for `llcp`/`llcp_sock_connect`
  (case-insensitive). No syzbot entry; consistent with Henry's
  "discovered by Tencent CodeBuddy Security" (not syzbot).
- **Web search:** tool returns HTTP 402; DuckDuckGo HTML returns 202
  bot-challenge; Bing result page contains no relevant hit (garbage titles).
  All inferior to the direct lore result above.

**Answer to "found any posted patch?": YES** — URL/state above. Posting a
fresh patch now would be a duplicate of a Reviewed-by series six days ago
in review-time (2026-11-25 → reviewed 12-04).

---

## 3. CI feasibility — smallest guest harness (upgrade: in-tree selftest exists)

### 3a. Reuse: `tools/testing/selftests/nci/nci_dev.c` (915 lines)

Found via `MAINTAINERS:19841,19848` (`tools/testing/selftests/nci/`).
There is no `tools/testing/selftests/drivers/nfc/`; this NCI selftest is
the in-tree virtual-NCI harness. Config: `tools/testing/selftests/nci/config:1-3`
(`CONFIG_NFC=y`, `CONFIG_NFC_NCI=y`, `CONFIG_NFC_VIRTUAL_NCI=y`).
It already does the full DEV_UP handshake against `/dev/virtual_nci`
(driver: `drivers/nfc/virtual_ncidev.c:202-207` miscdev `virtual_nci`,
mode 0600 → root in guest). Reusable verbatim:

- `virtual_dev_open()` thread (`nci_dev.c:332-370`), NCI 1.0 variant:
  `NFC_CMD_DEV_UP` (netlink helper `send_cmd_with_idx` :251-260, fixture
  setup :454-459) drives kernel→user frames; reply with canned arrays
  `nci_reset_rsp` (:45), `nci_init_rsp` (:49-52), `nci_rf_disc_map_rsp` (:58).
  (Skip the NCI2.0 variant `:372-411` — 1.0 is sufficient and simpler.)
- `start_polling()`/`virtual_poll_start()` (`:548-568,592-612`):
  discovery cmd `nci_rf_discovery_cmd` (:39-40) → rsp `nci_rf_disc_rsp`
  (:59, `{0x41,0x03,0x01,0x00}`).
- Generic-netlink socket + family/event-group setup (`:101-249,425-444`)
  for DEV_UP/DEV_DOWN and to receive the TM_ACTIVATED event as sync (§3c).

The selftest's own activated frame (`nci_rf_activate_ntf` `:62-66`) is
ISO14443 poll-mode (interface 0x02, protocol 0x04, mode 0x00) — it creates
a *target* but never raises `dep_link_up`, so it cannot be reused as-is for
LLCP. The gap is exactly one crafted notification (§3b).

### 3b. The one new piece: listen-mode NFC-DEP ACTIVATED NTF (32 bytes)

Path in kernel (each step required; verified by reading):

1. `rf_conn_info` must exist or the NTF handler returns early
   (`net/nfc/nci/ntf.c:854-857`). It is created on RF_DISCOVER_RSP-OK
   (`net/nfc/nci/rsp.c:228-243`) — hence step `start_polling` above.
   Note: keep the selftest's protocol mask (no NFC-DEP bit) for START_POLL —
   adding `NFC_PROTO_NFC_DEP_MASK` would make the kernel first send
   CORE_SET_CONFIG local-GB/listen-params commands (`net/nfc/nci/core.c:857-868`)
   needing extra canned replies. The synthetic peer doesn't care.
2. Inject via `write(virtual_nci_fd, …)` (same pattern as `connect_tag`
   at `nci_dev.c:735`, which writes `nci_rf_activate_ntf` the same way;
   `virtual_ncidev_write` → `nci_recv_frame`, `virtual_ncidev.c:129`):

```
61 05 1D  01 03 05 80 FF 01 00  00 00 00 12  11
          <14 dummy ATR_REQ bytes>  46 66 6D
```

Decode: hdr `61 05` = NTF, RF_MGMT OID 0x05 (`include/net/nfc/nci.h:475`;
same header bytes as selftest's `:62`), len `0x1D`=29.
Payload per parser `ntf.c:722-751,806-851`: discovery_id=01,
`rf_interface=0x03` NFC-DEP (`nci.h:120`), `rf_protocol=0x05` NFC-DEP
(`nci.h:113`), `activation_rf_tech_and_mode=0x80` NFC-A passive **listen**
(`nci.h:83,89`), max_data=FF, credits=01, `rf_tech_specific_params_len=00`
(listen-A carries none, `ntf.c:786-788`), data-exch bytes 00/00/00,
`activation_params_len=0x12` = 18 = 1 + 17.
Activation params (listen, `ntf.c:593-605`): `atr_req_len=0x11`=17, then
17 bytes `atr_req`. **The GB bytes must be valid LLCP general bytes:**
`nci_store_general_bytes_nfc_dep` copies from `atr_req+14`
(`ntf.c:666-675`, `NFC_ATR_REQ_GT_OFFSET=14`), and `nfc_tm_activated`
aborts *before* `dep_link_is_up` if `nfc_set_remote_general_bytes` fails
(`net/nfc/core.c:675-684`); that requires `gb_len>=3` and the LLCP magic
`46 66 6d` ("Ffm") at GB offset 0 (`net/nfc/llcp_core.c:689-706`).
GB len = 17−14 = 3 = magic only → `nfc_llcp_parse_gb_tlv` with 0 TLVs
returns 0 (`llcp_commands.c:192-246`). (Shorter `atr_req_len` would also
underflow `remote_gb_len` — do not shrink.)
3. Listen branch (`ntf.c:896-909`): protocol==NFC-DEP →
   `nfc_tm_activated(dev, NFC_PROTO_NFC_DEP_MASK, PASSIVE, gb, 3)` →
   `net/nfc/core.c:683-684` `nfc_dep_link_is_up(dev, 0, …, NFC_RF_TARGET)`
   → `dep_link_up=true` (`core.c:366`), `nfc_llcp_mac_is_up`
   (`core.c:381` → `llcp_core.c:1681-1703`, sets `local->rf_mode=TARGET`).
   As a side benefit, TARGET mode makes the connect-time target check
   (`llcp_sock.c:738`, INITIATOR-only) pass for any `target_idx` (use 0).
4. Alternative (fallback, strictly larger): reuse selftest ISO14443
   activated NTF, then netlink `NFC_CMD_DEP_LINK_UP`
   (`net/nfc/netlink.c:936-964`) → `nci_dep_link_up`
   (`net/nfc/nci/core.c:996-1015`) → RF_DISCOVER_SELECT + second activated
   NTF in `W4_HOST_SELECT` (`ntf.c:890-895`). More frames, more state —
   only if the listen shortcut silently no-ops (check for the genl
   TM_ACTIVATED event; selftest already joins the event group, `:435`).

Frame-reading thread must stay alive after handshake as a drain loop
(`read()`+discard): kernel will send SYMM timer frames and the queued LLCP
CONNECT data-exchange frame; `virtual_nci_send` has a single slot and
*drops* on contention (`virtual_ncidev.c:58-63`), so draining is polite,
not load-bearing. Never reply to data-exchange frames — peer silence is
the point (`nfc_llcp_send_connect` only queues, `llcp_commands.c:467-469`).

Exact DEV_UP/discovery bytes (all from `nci_dev.c`):
reset cmd `20 00 01 01` (:37) → rsp `40 00 03 00 10 01` (:45);
init cmd `20 01 00` (:38) → rsp `40 01 14 …` (:49-52);
disc-map cmd `21 00 07 02 04 03 02 05 03 03` (:42-43, includes
NFC-DEP→interface-03 mapping) → rsp `41 00 01 00` (:58);
discover cmd `21 03 09 04 00 01 01 01 02 01 06 01` (:39-40) →
rsp `41 03 01 00` (:59). No syzkaller data needed.

### 3c. Guest repro steps (single-threaded except NCI threads)

Kernel: `CONFIG_NFC/NCI/VIRTUAL_NCI` as above + `CONFIG_KASAN=y`, as root.

1. Fixture setup verbatim (`nci_dev.c:413-461`) → DEV_UP complete.
2. `start_polling()` verbatim (`:592-612,548-568`) → `rf_conn_info` exists.
3. `write()` the §3b NTF; sync by receiving the genl TM-activated event
   on the netlink socket (pattern `:736-744`) — or, simpler and robust:
   retry step 5's nonblocking connect until it stops returning `-ENOLINK`
   (pre-`dep_link_up` failures are clean: `llcp_sock.c:731-735` exits
   before the field overwrites at :744, so retrying a BOUND socket is safe).
4. `fd=socket(AF_NFC,SOCK_STREAM,NFC_SOCKPROTO_LLCP)`;
   `bind(fd,{dev_idx from IOCTL_GET_NCIDEV_IDX, dsap=0,
   nfc_protocol=NFC_PROTO_NFC_DEP, service_name="urn:nfc:sn:probe"})`
   (non-empty custom name required — empty gets `LLCP_SAP_MAX`,
   `llcp_core.c:471,484` → `-EADDRINUSE`).
5. `fcntl(O_NONBLOCK)`; `connect(fd,{dev_idx, target_idx=0, dsap=0,
   service_name="urn:nfc:sn:probe"})` → expect `-EINPROGRESS`
   (`sock_wait_state` zero-timeout path, `llcp_sock.c:28-31`) — socket now
   CONNECTING and double-linked.
6. `close(fd)` (unlinks connecting only, §1b.1), then probe:
   `fd2=socket(…); bind(fd2,{service_name="urn:nfc:sn:probe2"})` →
   `nfc_llcp_sock_from_sn` dereferences the freed head node
   (`llcp_core.c:397-423`).
   **Expected (unpatched):** `BUG: KASAN: slab-use-after-free in
   nfc_llcp_sock_from_sn / llcp_sock_bind`. **Patched:** step 5 returns
   `-EISCONN` (v3) / `-EBADFD` (our sketch), step 6 clean.
   **Negative control:** omit step 4 (connect fresh socket) → step 6 clean.
7. Teardown via selftest `virtual_deinit`+DEV_DOWN (`nci_dev.c:463-535`)
   only after asserting on dmesg — on unpatched kernels teardown itself
   may spin in `nfc_llcp_socket_release` (`llcp_core.c:91`), which is a
   valid alternate signature but should be checked *after* the KASAN one.

### 3d. Effort estimate (honest)

- In an existing kselftest/QEMU harness that already runs
  `tools/testing/selftests/nci/nci_dev`: **0.5–1 day** — copy fixture
  helpers (~150 lines), add the 32-byte NTF constant + event/retry sync
  (~30 lines), LLCP steps (~40 lines), drain thread toggle.
- From scratch (bootable guest image + kernel config + virtio/serial log
  scraping): **2–3 days**, dominated by image plumbing, not NFC logic.
- Residual risks, in order: (i) listen-NTF silently dropped — mitigated by
  the TM_ACTIVATED event check + §3b.4 fallback; (ii) ATR_REQ/GB offsets —
  nailed down byte-exactly above from `ntf.c:593-605,666-675` +
  `llcp_core.c:689-706`; (iii) KASAN quarantine timing — immediate step 6
  makes it reliable. Repro determinism with harness: **~4/5** (steps are
  deterministic; the shortcut NTF is designed-from-source but was not
  executed in this read-only session). Bare socket-only repro: **0%**
  (`-ENOLINK` at `llcp_sock.c:731` before any link).

Note: sending this harness upstream as a selftest would be a *separate*
contribution the NFC maintainer may welcome — but it is not needed to land
the already-reviewed v3 fix, and should not be bundled with a duplicate patch.

---

## 4. Mergeability scores (1–5, 5 = most favorable to a *new* submitter)

| Axis | Score | Basis |
|---|---|---|
| Correctness confidence | **5/5** | Code-provable double-link (§1a–b); independently confirmed by two upstream authors + sashiko review finding the bind-side case (§1d). Fix predicate (`sk_hashed` under `lock_sock` in bind+connect) is race-safe: no state change on reject path, restores CLOSED⇒unlinked-or-consistent invariant. |
| Fix size | **5/5** | Trivial: Zhang 4 lines, Henry v3 18 insertions incl. comments, 1 file. |
| Repro determinism | **4/5** | With §3 harness: deterministic single-thread trigger, KASAN signature; −1 because the listen-NTF shortcut is source-designed, not yet executed. Henry reports an actual soft-lockup repro on v7.4-rc3. |
| Duplicate risk | **5/5 severity (fatal)** | Three series Sep–Nov 2026; latest v3 Reviewed-by 2026-12-04. A new patch *will* be closed as duplicate. |
| Maintainer responsiveness | **4/5** | NFC `S: Maintained`, David Heidelberg (`MAINTAINERS:19830-19841`), list `oe-linux-nfc@lists.linux.dev`. Netdev-side reviewer (Horms) responded to both Sep and Nov series within days and gave Reviewed-by twice. −1: no merge yet at HEAD (2026-12-07 tree) and David himself did not reply in the fetched threads — final pull timing is his. |

---

## 5. Bottom line

1. Bug real and still present at `36727e33dc6a`; mechanism, consequences,
   and leaks re-verified (§1) with two corrections (dev-ref no leak;
   SAP-bit leak only for WKS binds).
2. **Do not post our patch.** Henry Martin's v3
   (lore.kernel.org/all/20261125080706.648722-1-bsdhenrymartin@gmail.com/,
   Reviewed-by Simon Horman 2026-12-04) fixes the same bug *and* the
   DISC/DM-closed-linked bind case our sketch missed. Yuchao Zhang's
   Sep-2026 series (also Reviewed-by) is a second, narrower duplicate.
3. **BACKUP condition only:** if v3 is not applied after a reasonable
   window (suggest re-check lore/patchwork state in ~2–4 weeks) or is
   dropped by its author, resubmit in Henry's `sk_hashed()` form for both
   bind and connect — not the BOUND/LISTEN-only `-EBADFD` sketch — and
   reference the earlier threads.
4. CI is feasible and cheap via the in-tree
   `tools/testing/selftests/nci/nci_dev.c` fixture + the §3b 32-byte
   listen-mode NFC-DEP NTF; best use is testing/reviewing v3 or as a
   standalone selftest contribution, not as justification for a duplicate fix.
5. **Verdict: DROP (duplicate) / BACKUP (if v3 stalls).**
