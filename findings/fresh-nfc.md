# NFC LLCP double-insertion — fresh verification (2026-12-09)

**Status: CONFIRMED, still present at HEAD `36727e33dc6a` (2026-12-07, shallow clone).**
Previous finding #1 in `findings/nfc-hunt.md` re-verified against current code.
Confidence: high (double link is code-provable; manifestations below).

Tree note: `git status` for `net/nfc/**`, `include/net/nfc*`, `include/uapi/linux/nfc.h`
is clean (unrelated pre-existing modifications elsewhere in the tree, untouched here).
No kernel files were modified; this report is the only file written.

---

## 1. Evidence: bind-then-connect really reaches the second link

### 1a. `llcp_sock_bind()` links into `local->sockets` and stays there

```c
net/nfc/llcp_sock.c:82:   lock_sock(sk);
net/nfc/llcp_sock.c:84:   if (sk->sk_state != LLCP_CLOSED) { ret = -EBADFD; goto error; }
net/nfc/llcp_sock.c:101:  llcp_sock->dev = dev;
net/nfc/llcp_sock.c:102:  llcp_sock->local = local;
net/nfc/llcp_sock.c:107:  llcp_sock->service_name = kmemdup(...)
net/nfc/llcp_sock.c:114:  llcp_sock->ssap = nfc_llcp_get_sdp_ssap(local, llcp_sock);
net/nfc/llcp_sock.c:120:  llcp_sock->reserved_ssap = llcp_sock->ssap;
net/nfc/llcp_sock.c:122:  nfc_llcp_sock_link(&local->sockets, sk);
net/nfc/llcp_sock.c:126:  sk->sk_state = LLCP_BOUND;
```

### 1b. `llcp_sock_connect()` rejects only CONNECTED/CONNECTING

```c
net/nfc/llcp_sock.c:707:  lock_sock(sk);
net/nfc/llcp_sock.c:709:  if (sk->sk_state == LLCP_CONNECTED) { ret = -EISCONN; goto error; }
net/nfc/llcp_sock.c:713:  if (sk->sk_state == LLCP_CONNECTING) { ret = -EINPROGRESS; goto error; }
net/nfc/llcp_sock.c:718:  dev = nfc_get_device(addr->dev_idx);          /* no dev/local/state re-check */
net/nfc/llcp_sock.c:724:  local = nfc_llcp_find_local(dev);
net/nfc/llcp_sock.c:731:  if (dev->dep_link_up == false) { ret = -ENOLINK; ... }   /* only real gate before link */
net/nfc/llcp_sock.c:738:  if (local->rf_mode == NFC_RF_INITIATOR && addr->target_idx != local->target_idx) -> -ENOLINK
net/nfc/llcp_sock.c:774:  nfc_llcp_sock_link(&local->connecting_sockets, sk);   /* SECOND link, same sk_node */
net/nfc/llcp_sock.c:776:  ret = nfc_llcp_send_connect(llcp_sock);
net/nfc/llcp_sock.c:780:  sk->sk_state = LLCP_CONNECTING;
```

Missing checks: no `sk->sk_state != LLCP_CLOSED` (cf. bind :84, raw-bind :171),
no `llcp_sock->local == NULL`, no `!sk_hashed(sk)` test. BOUND (:126) and LISTEN (:223)
sockets sail through :709/:713, pass the two `-ENOLINK` gates if the DEP link is up,
and reach :774. Provable by inspection; no socket-layer guard exists elsewhere
(`llcp_sock_ops.connect = llcp_sock_connect`, `llcp_sock.c:960`).

Link primitive (each `llcp_sock_list` is one `hlist_head` + rwlock, `net/nfc/llcp.h:32-35`):

```c
net/nfc/llcp_core.c:27:  void nfc_llcp_sock_link(struct llcp_sock_list *l, struct sock *sk)
net/nfc/llcp_core.c:30:  	sk_add_node(sk, &l->head);       /* = hlist_add_head(&sk->sk_node, ...) */
net/nfc/llcp_core.c:34:  void nfc_llcp_sock_unlink(...)
net/nfc/llcp_core.c:37:  	sk_del_node_init(sk);
```

A `struct sock` has exactly one `sk_node`, so the second `sk_add_node` overwrites
`next/pprev` while `local->sockets.head.first` (or a predecessor's `next`) still
points at this socket. Corroborating evidence the BOUND→connect transition was
never designed for — connect blindly overwrites bind's state under `lock_sock`:

- `llcp_sock->dev/local` overwritten at :744-745 with no put of bind's references
  (bind's local ref from `nfc_llcp_find_local`, `llcp_core.c:313-327`, is only
  dropped in `nfc_llcp_sock_free`, `llcp_sock.c:1060` → refcount leak / wrong-local put).
- `service_name` overwritten at :765 `kmemdup` without freeing bind's (:107) → leak.
- `ssap/reserved_ssap` overwritten at :746/:752; bind's SDP/WKS reservation (:120)
  is never `put_ssap`'d (release puts the *current* ssap, :674-675) → SAP leak.

### 1c. Consequences (refined vs. previous report)

1. **Close while CONNECTING (no peer needed, position-independent).**
   `llcp_sock_release` unlinks from exactly one list chosen by state:
   `llcp_sock.c:669-672` — CONNECTING → `connecting_sockets` only. The stale
   `sockets` entry (head or predecessor `next`) keeps pointing at the socket;
   `sk_del_node_init` clears its `pprev`, so the `sockets` chain now dangles to
   freed memory after the final `sock_put` (:681 → `llcp_sock_destruct` :994).
   Next `sockets` walk dereferences freed `sk` (UAF) or, in device teardown,
   `nfc_llcp_sock_list_pop` (`llcp_core.c:68-81`) returns the same node forever
   (`del_init` is a no-op when `pprev == NULL`) → infinite loop in
   `nfc_llcp_socket_release` (`llcp_core.c:91`).
2. **CC received (needs peer).** `nfc_llcp_recv_cc` (`llcp_core.c:1263-1264`)
   unlinks `connecting_sockets`, then re-links into `sockets`. If the socket is
   still `sockets.head.first` (typical single-socket case), `hlist_add_head`
   sets `sk_node.next == sk` — a self-loop; every `sk_for_each(&local->sockets.head)`
   (`llcp_core.c:233` sock_get, `:397` sock_from_sn) spins forever under
   `read_lock`. *Nuance vs. previous report:* if another socket was bound after
   this one, the relink accidentally produces a well-formed list
   (A→B→NULL); the self-loop requires the socket to be head at CC time.
   The close path in (1) corrupts regardless of position.
3. **DM(NOBOUND/REJ) received:** `nfc_llcp_recv_dm` unlinks connecting
   (`llcp_core.c:1329-1330`) and sets CLOSED (:1333), leaving the same dangling
   `sockets` pointer as (1); the subsequent failed-connect cleanup
   (`llcp_sock.c:791-804`) unlinks connecting again (idempotent) but never
   touches `sockets`, and nullifies `local/dev`.

### 1d. Comparable paths audit (same bug class?)

| Path | State gate | List op | Verdict |
|---|---|---|---|
| `llcp_raw_sock_bind` (`llcp_sock.c:149`) | CLOSED only (:171) | link `raw_sockets` once (:192) | Safe; and raw ops have `connect=sock_no_connect`, `listen/accept=sock_no_*` (:980-987), so no second entry point |
| `llcp_sock_listen` (:204) | BOUND only (:213-214) | none, state→LISTEN (:223) | No double-link itself, but LISTEN is then connectable via the bug |
| `llcp_sock_accept` (:466) | LISTEN only (:478) | dequeue only; CLOSED child unlinked from `sockets` (:437), CONNECTED child grafted, no re-link | Safe |
| `nfc_llcp_recv_connect` (`llcp_core.c:938`) | parent must be LISTEN (:952) / SN-filter ensures LISTEN-for-STREAM, BOUND-for-DGRAM (:402-408) | fresh `new_sk` (:1001) linked into `sockets` once (:1045); `accept_enqueue` uses the separate `accept_queue` list_head (`llcp_sock.c:411`), not `sk_node`; state→CONNECTED (:1051) | Safe — fresh socket, single membership |
| `nfc_llcp_recv_cc` (`llcp_core.c:1233`) | `sk_hashed` re-check under `lock_sock` (:1256) | unlink connecting → link sockets (:1263-1264) | Correct *iff* socket was only in connecting — invariant broken by §1b |
| `nfc_llcp_recv_dm` (`llcp_core.c:1278`) | `sk_hashed` re-check (:1314) | unlink connecting only (:1330) | Correct for normal clients; victim (not cause) for bind→connect sockets |
| socketpair | — | `sock_no_socketpair` in both ops tables (:962, :985) | N/A |
| `llcp_sock_release` (`llcp_sock.c:616`) | — | unlinks exactly one list by type/state (:667-672) | Cannot clean up a double-linked socket; perpetuates (1) |

Only `llcp_sock_connect` lacks the CLOSED-only gate that bind, raw-bind, listen,
and accept all have. That asymmetry is the bug.

---

## 2. Minimal fix sketch (not applied)

Add the missing state gate in `llcp_sock_connect`, under the existing `lock_sock`,
preserving existing errnos for CONNECTED/CONNECTING:

```diff
--- a/net/nfc/llcp_sock.c
+++ b/net/nfc/llcp_sock.c
@@ llcp_sock_connect(...)
 	lock_sock(sk);
 
+	if (sk->sk_state == LLCP_BOUND || sk->sk_state == LLCP_LISTEN) {
+		ret = -EBADFD;
+		goto error;
+	}
 	if (sk->sk_state == LLCP_CONNECTED) {
 		ret = -EISCONN;
 		goto error;
 	}
```

(`-EBADFD` matches bind :85, listen :215, accept :479. Equally acceptable:
single `if (sk->sk_state != LLCP_CLOSED)` after the CONNECTED special-case.)

**Why this is the right fix, and race-safe:**

- The intended state machine is CLOSED→(bind)→BOUND→(listen)→LISTEN→accept,
  CLOSED→(connect)→CONNECTING→CONNECTED. Connect-from-CLOSED is the only
  legitimate client flow: connect allocates a fresh local SSAP (:746), fresh
  `service_name`, fresh local/dev refs — none of bind's published-service state
  is consulted or preserved. DGRAM users never need it either: bound DGRAM
  sends via BOUND-state `sendmsg` (:838). So rejecting BOUND/LISTEN removes no
  working semantics; it only removes corruption.
- Race safety: the check sits under `lock_sock(sk)` (:707), the same lock that
  serializes every state transition and list move for this socket — bind (:82),
  listen (:211), release (:634), accept-dequeue (:430), `recv_cc` (:1253),
  `recv_dm` (:1311). On rejection nothing changes (no list, ref, or field is
  touched before `goto error` → `release_sock` :810), so RX-path lookups that
  hold a socket ref and re-check under `lock_sock` (`sk_hashed`, :1256/:1314)
  see an unchanged, still-consistent socket. No new lock, no lock-order change
  (check precedes `device_lock` :730 and all list locks). After the fix the
  invariant "one `sk_node` ∈ at most one list" is restored inductively:
  CLOSED ⇒ unhashed (alloc :1025; release/DM unlink before CLOSED), and the
  only CLOSED→linked transitions are bind (→`sockets`), connect (→`connecting`),
  raw-bind (→`raw_sockets`), each single.
- Rejected alternative (unlink-from-`sockets` then proceed in connect): would
  have to undo service publication (`put_ssap` of bind's reserved SAP), free
  `service_name`, drop bind's `local` ref, and — for LISTEN — drain/fail the
  `accept_queue` children parented to this socket. Larger, error-prone, and it
  would silently convert a published/listening socket into a client socket
  (possibly on a *different* device/local, :744-745) — surprising semantics
  no in-tree caller needs. A guard in bind instead (e.g. forbidding later
  connect) is impossible: bind cannot predict future syscalls; the gate must
  live in connect.
- Optional defence-in-depth (separate patch, not required): `WARN_ON(sk_hashed(sk))`
  at the top of `nfc_llcp_sock_link` (`llcp_core.c:27`) to catch any future
  double-link in debug builds.

Adjacent wart noticed, deliberately out of scope: failed-connect cleanup
(`llcp_sock.c:791-804`) never resets CONNECTING→CLOSED, so even a normal
CLOSED-origin failed connect leaves the fd un-rebindable. Pre-existing;
the BOUND/LISTEN gate neither causes nor worsens it.

---

## 3. Existing-patch check (2026-12-09)

- **Merged upstream? No — proven.** HEAD `36727e33dc6a` (2026-12-07) still has
  only the CONNECTED/CONNECTING guards at `llcp_sock.c:709-716` and the
  unconditional link at :774.
- **syzbot upstream dashboard** (fetched today): full open-bug page searched
  case-insensitively for `llcp` / `nfc_llcp` → **zero hits** (sanity: `\bnfc\b`
  → 12 tagged bugs, none LLCP sockets). No syzbot entry, hence no
  syzbot-linked pending patch, for this bug.
- **lore.kernel.org / patchwork.kernel.org / git.kernel.org:** unreachable —
  Anubis bot-protection challenge to non-browser fetches (same as previous
  agent). Balance-of-evidence attempts also failed: web-search tool HTTP 402,
  DuckDuckGo bot challenge, mail-archive.com 404.
- **marc.info:** does not carry linux-nfc at all — `l=linux-nfc`, `l=nfc`,
  `l=linux-nfc-dev`, `l=linux-nfc@vger.kernel.org` all return "No such list",
  and the marc list index contains no `nfc` entry.

**Verdict:** no existing merged fix, no syzbot report. Whether an
unmerged list patch was ever posted cannot be confirmed or excluded from
this environment (lore blocked) — submitter should re-check lore from a
real browser before posting. Confidence: high for "not merged / not on
syzbot", medium for "never posted".

---

## 4. CI feasibility (QEMU guest, no NFC hardware)

### 4a. The prerequisite everyone trips on

The double-add at :774 sits *after* the DEP-link gate:

```c
net/nfc/llcp_sock.c:731:  if (dev->dep_link_up == false) { ret = -ENOLINK; ... }
net/nfc/core.c:366:       dev->dep_link_up = true;   /* in nfc_dep_link_is_up(), exported :385 */
net/nfc/core.c:381:       nfc_llcp_mac_is_up(...)          /* llcp_core.c:1681 */
```

A bare AF_NFC C program **cannot** pass :731 without a device whose driver
calls `nfc_dep_link_is_up()`. In-scope drivers do so from RF-activated events
(NCI core). The no-hardware route used by syzkaller is `/dev/virtual_nci`:
guest userspace emulates the NFC controller — read/write NCI frames on the
fd, bring the device up via generic netlink (`NFC_CMD_DEV_UP`), replay
CORE_RESET/INIT + RF_DISCOVER and inject RF_DISCOVER_NTF / RF_ACTIVATED_NTF
for an NFC-DEP target. That sets `dep_link_up` via `nfc_dep_link_is_up`
(`core.c:363-384`). **An LLCP peer is not needed** for the double-add itself:
`nfc_llcp_send_connect` merely queues the CONNECT PDU on `local->tx_queue`
(`llcp_commands.c:467`) and returns 0; the link at :774 happens before any
peer contact. The harness may simply drop the queued frame and never send CC/DM.

### 4b. Preferred guest repro (deterministic, single-threaded, KASAN signature)

Kernel: `CONFIG_NFC=y`, NCI + virtual_ncidev enabled, `CONFIG_KASAN=y`,
soft-lockup detector on. Run as root (virtual_ncidev).

1. Open `/dev/virtual_nci`; harness thread speaks the canned NCI handshake
   (replay known-good syzkaller virtual_nci byte sequences; reply to
   reset/init/discover, inject activated-notification for a DEP target).
   Do **not** reply to any later LLCP CONNECT data-exchange frame.
2. `fd = socket(AF_NFC, SOCK_STREAM, NFC_SOCKPROTO_LLCP)`.
3. `bind(fd, {sa_family=AF_NFC, dev_idx=0, dsap=0, nfc_protocol=NFC_PROTO_NFC_DEP,
   service_name="urn:nfc:sn:probe"})` → expect 0. (State BOUND; sole member of
   `local->sockets`. A non-empty custom service name is required: empty-name
   bind gets `LLCP_SAP_MAX` from `get_sdp_ssap` (`llcp_core.c:484`) → `-EADDRINUSE`.)
4. `fcntl(fd, F_SETFL, O_NONBLOCK)`, then
   `connect(fd, {dev_idx=0, target_idx=<activated target>, dsap=0,
   service_name="urn:nfc:sn:probe"})` → expect `-1/EINPROGRESS`.
   (Nonblocking matters: `sock_wait_state` returns `-EINPROGRESS` immediately
   on zero timeout, `llcp_sock.c:28-31`, leaving the socket CONNECTING and
   double-linked — no parking thread, no signal, no race. Use the activated
   target_idx to pass the initiator check at :738.)
5. `close(fd)`. Release unlinks `connecting_sockets` only (`llcp_sock.c:670`);
   `sockets.head.first` still points at the now-freed socket (§1c.1). The
   queued CONNECT skb takes no sock reference (`sock_alloc_send_skb` owner is
   wmem-based, `core.c:723`), so destruct/free runs.
6. `fd2 = socket(...); bind(fd2, {..., service_name="urn:nfc:sn:probe2"})`.
   `llcp_sock_bind:114` → `nfc_llcp_get_sdp_ssap` → non-WKS path →
   `nfc_llcp_sock_from_sn` (`llcp_core.c:461`) → `sk_for_each(&local->sockets.head)`
   (:397) dereferences the freed first node at :402-415.

**Expected signature:** `BUG: KASAN: slab-use-after-free in nfc_llcp_sock_from_sn`
/ `llcp_sock_bind` in dmesg; kernel tainted; CI asserts on the KASAN string.
No hang, no lockup timeout needed. **Negative control:** same steps with step 3
omitted (connect on a fresh socket) → probe bind at step 6 succeeds cleanly.
**Patched-kernel control:** step 4 returns `EBADFD`, no splat.

### 4c. Fallback variants

- **Hang variant (no KASAN):** after step 5, tear the device down
  (netlink `NFC_CMD_DEV_DOWN` / close the virtual_nci fd → unregister →
  `local_cleanup` `llcp_core.c:175` → `nfc_llcp_socket_release:91` pop loop):
  `sk_head` returns the dangling node, `sk_del_node_init` no-ops
  (`pprev==NULL`), same socket returned forever → soft-lockup watchdog splat
  stuck in `nfc_llcp_socket_release`/`nfc_llcp_sock_list_pop`, guest hang,
  QEMU timeout. Less deterministic (slab reuse can substitute a live object —
  which still loops, but the splat text may vary).
- **CC self-loop variant (original report):** harness additionally crafts an
  LLCP CC PDU (DSAP = connect-assigned local SSAP ≥ 32, SSAP = requested DSAP)
  inside an NCI data-exchange response → `recv_cc:1264` self-loop (§1c.2) →
  soft lockup in `sk_for_each` under `sockets.lock` on the next lookup.
  Most faithful, most harness work; unnecessary given §4b.

### 4d. Determinism rating

- Bare guest C program, no NCI peer emulation: **0%** — fails deterministically
  with `-ENOLINK` at `llcp_sock.c:734`, never reaches :774. Honest blocker.
- With a canned virtual_ncidev peer (existing syzkaller-style harness):
  **high (~7/10 overall; the LLCP steps themselves are fully deterministic)** —
  single-threaded, no racing close, no signal interruption, no fault
  injection needed; KASAN quarantine + immediate step 6 make the UAF read
  reliable. Residual risk is harness brittleness (NCI replay bytes vs.
  kernel NCI version), not the bug's triggering.

---

## 5. Bottom line

1. Confirmed at HEAD: `bind()`→`connect()` (and `listen()`→`connect()`) double-links
   one `sk_node` into `sockets` + `connecting_sockets` (`llcp_sock.c:122` + `:774`);
   all comparable paths (raw-bind, listen, accept, recv_connect, socketpair) are clean.
2. Minimal fix: reject BOUND/LISTEN in `llcp_sock_connect` under `lock_sock`
   (`-EBADFD`); race-safe because it restores the CLOSED⇒unhashed invariant
   with no new locking and no state change on the reject path. Sketch in §2, not applied.
3. No merged fix (code at HEAD proves it) and no syzbot entry (zero `llcp` hits
   on today's upstream page); lore/patchwork unreachable (Anubis), marc.info
   doesn't carry linux-nfc — a posted-but-unmerged patch can't be fully excluded.
4. CI: needs a virtual_ncidev NCI peer to raise `dep_link_up`, but **no LLCP peer,
   no race, no fault injection** — nonblocking connect + close + probe-bind gives
   a deterministic KASAN slab-use-after-free in `nfc_llcp_sock_from_sn` (§4b);
   softlockup variants in §4c as fallbacks. Bare socket-only repro scores 0%.
5. Confidence: high on bug existence/mechanism and fix correctness; medium-high
   on the exact guest splat (harness-dependent), high that §4b's steps are the
   shortest deterministic trigger once DEP link-up works.
