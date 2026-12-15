# kTLS hunt — `net/tls/` only

Date: 2026-12-15. Tree: `D:\bugs-in-linux\linux`, VERSION 7.4-rc6
(`linux/Makefile:1-3`), single squashed commit `36727e33d`.
Scope honoured: only `linux/net/tls/{tls_main.c,tls_sw.c,tls_strp.c,
tls_device.c,tls_device_fallback.c,tls.h,tls_proc.c,trace.{c,h}}` were
audited for bugs (headers/UAPI were read only to verify sizes/semantics).
No kernel file was modified, no build/run/commit/push was performed, and
no scratch files were created. Every line citation below was re-read and
confirmed in place before inclusion.

## Duplicate gate (HARD GATE) — UNVERIFIED for all findings

Attempts on 2026-12-15, all blocked before any result could be seen:

| Source | Attempt | Result |
|---|---|---|
| Web search | `websearch` (4 queries: `tls_rx_msg_size`, `TLS_TX_MAX_PAYLOAD_LEN`, `tls_strp_msg_hold/async_done`, syzbot TLS) | HTTP 402 |
| lore.kernel.org | `https://lore.kernel.org/all/?q=...` (3 queries) | Anubis bot challenge (“Making sure you're not a bot!”, JS required) |
| PatchWork | `https://patchwork.kernel.org/api/1.3/patches/?q=...&project=netdev` (2 queries) | Anubis bot challenge |
| syzbot | `https://syzkaller.appspot.com/dashboard/titles?q=tls_getsockopt` | HTTP 404 |

Status for every finding below: **UNVERIFIED-DUP**. No duplicate was
found (none could be searched). Re-run lore/PatchWork/syzbot searches
for the exact function names before submitting any of these.

## Findings

### F1. Zero-copy RX: a bad user pointer (`-EFAULT`/`-ENOMEM`) aborts the connection and poisons `sk_err`

Score: **3/5** (certainty 4, impact 2, QEMU loopback proof feasibility 5)

A user-space fault while pinning the receive buffer in the zero-copy
decrypt path is treated exactly like a cryptographic failure:

- `tls_decrypt_sg()` ZC setup: `tls_setup_from_iter()` fails with
  `-EFAULT` when `iov_iter_get_pages2()` cannot pin the user pages
  (`tls_sw.c:1404-1407`, `tls_setup_from_iter` at `tls_sw.c:1187-1239`).
  Allocation failures take the same shape (`-ENOMEM` from
  `tls_alloc_clrtxt_skb`, `tls_sw.c:1321-1323`).
- `tls_decrypt_sw()` propagates the error (`tls_sw.c:1467-1472`).
- `tls_rx_one_record()` converts **every** negative decrypt error into
  a fatal abort: `tls_err_abort(sk, -EBADMSG)` (`tls_sw.c:1592-1598`,
  comment at `tls_sw.c:1580-1582`), i.e. it sets `sk_err = EBADMSG`
  even though no ciphertext was ever authenticated.

Consequences, all deterministic on loopback software TLS:

1. `recvmsg()` returns `-EFAULT`, but the socket is now poisoned
   (`sk_err = EBADMSG`, `sk_error_report` fired).
2. The record was *not* consumed and `rec_seq` was not advanced
   (the abort happens before `tls_advance_record_sn`, `tls_sw.c:1600-1603`),
   so a retry with a fixed buffer actually decrypts and delivers the
   record — `tls_rx_rec_wait()` skips its `sk_err` check while
   `msg_ready` is true (`tls_sw.c:1127-1132`, loop not entered).
3. `sk_err` remains set afterwards and surfaces later as a spurious
   `-EBADMSG` the next time the reader has to wait
   (`sock_error()` consumes it, `tls_sw.c:1128-1131`), and `poll()`
   reports `POLLERR` semantics on a socket that just delivered data.

Non-ZC receives do not have this problem: a copy fault there is
returned retryably and the record is requeued
(`tls_sw.c:1976-1979` → `put_on_rx_list_err`, `tls_sw.c:1936-1938`).

Fix direction (mergeable, small): in `tls_rx_one_record()` only abort
the connection for protocol/crypto errors (e.g. `-EBADMSG`,
`-EMSGSIZE`, `-EINVAL` from the parser); propagate local errors
(`-EFAULT`, `-ENOMEM`) with the record left unconsumed and `sk_err`
untouched, matching `skb_copy_datagram_msg()` failure handling in the
same function family.

QEMU proof sketch (not executed — build/run were out of scope for
this hunt): software TLS 1.2 AES-GCM loopback pair with known keys;
peer sends one valid record; receiver calls `recvmsg` (ZC-eligible:
non-kvec buffer, `tls_sw.c:1907-1909`) with an iovec pointing at an
unmapped page → expect `-EFAULT` today plus `SO_ERROR == EBADMSG`
afterwards; retry with a valid buffer → data is delivered despite
`SO_ERROR`, then a later spurious `-EBADMSG`.

### F2. TLS 1.2 record type `0x00` wedges the RX stream instead of aborting it

Score: **3/5** (certainty 4, impact 1, QEMU loopback proof feasibility 5)

`0` is used as the “no type reported yet” sentinel
(`tls_sw.c:1628-1629`), but nothing stops a TLS 1.2 peer from sending
a record whose outer content-type byte is `0`, and the header parser
copies the byte unchecked (`strp->mark = header[0]`, `tls_sw.c:2258`;
the only checks in `tls_rx_msg_size` are length and version,
`tls_sw.c:2267-2282`). A record with a *valid* AEAD tag and type `0`
(the sending peer necessarily knows the traffic keys) then:

- decrypts successfully, is consumed from the strparser, and is
  queued on `rx_list` (`tls_sw.c:1932-1939`), because
  `tls_record_content_type()` returning `-EBADMSG` for `tlm->control == 0`
  (`tls_sw.c:1636-1639`) is handled by callers as the generic
  “different type, stop here” case;
- on every subsequent `recvmsg`, `process_rx_list()` hits the same
  record at the head of `rx_list` and returns `-EBADMSG`
  (`tls_sw.c:1703-1705`, `1744-1749`; surfaced at `tls_sw.c:1876-1878`).

The connection is never aborted (`tls_err_abort`/`tls_strp_stop` are
never called for this), later valid records behind it are unreachable,
and `poll()` keeps reporting the socket readable
(`tls_sw_sock_is_readable`, `tls_sw.c:2225-2232`). The peer can
already close the connection, so impact is low, but a protocol
violation should be a fatal alert (`-EBADMSG` + abort), not a
permanent wedge with a healthy socket.

Fix direction: reject invalid outer record types in
`tls_rx_msg_size()` (TLS 1.2: only 20/21/22/23; TLS 1.3 outer type is
always 23), or make the `tls_record_content_type()` callers abort the
strparser when it returns `-EBADMSG` instead of requeueing the skb.

QEMU proof sketch: loopback TLS 1.2 pair with test keys; send a
correctly AEAD-sealed record with header type `0x00` and payload
`"x"` (AAD built with type 0, per `tls_make_aad`, `tls.h:364-381`);
receiver gets `-EBADMSG` on every `recvmsg` and never delivers a
following valid data record, while `sendmsg` on the same socket
still works.

### F3. TLS 1.3 rekey (`setsockopt` update) is accepted mid-record and races pending async crypto

Score: **2/5** (certainty 3, impact 2, QEMU loopback proof feasibility 4
for the mid-record half, 1 for the async half)

The TLS 1.3 rekey path in `do_tls_setsockopt_conf()` accepts a new
key/IV/record-seq whenever the existing info is TLS 1.3
(`tls_main.c:658-672`), then calls `tls_set_sw_offload()` which
`crypto_aead_setkey()`s the live TX/RX transform and overwrites
`cctx->iv`/`rec_seq` (`tls_sw.c:2651-2657`, `2678-2680`) — with:

- no `tls_tx_record_is_open()` check (`tls_main.c:834-844`) and no
  `tx_lock` taken, unlike `TLS_TX_MAX_PAYLOAD_LEN`
  (`tls_main.c:846-869`, lock taken at `tls_main.c:893-902`). An open
  record buffered by a `MSG_MORE` send persists across the syscall
  (`tls_sw.c:880`, `961`; `open_rec` stays set until
  `tls_push_record`), so the buffered plaintext is silently encrypted
  under the *new* key/record-seq when the record is finally pushed
  (`tls_sw.c:696-708`) — a record the peer cannot decrypt, since it
  only switches keys after the KeyUpdate handshake record;
- no check of `encrypt_pending`/`decrypt_pending`, so on an
  async-capable transform `setkey` can run while earlier async
  encrypts/decrypts are still in flight on the same `crypto_aead`
  (submission is under `lock_sock`, but the RX reader drops
  `lock_sock` while sleeping in `tls_rx_rec_wait()` via
  `sk_wait_event`, and TX async records remain in `tx_list` after
  `sendmsg` returns with `MSG_MORE`).

Fix direction: for the update path, return `-EBUSY` if a TX record is
open (reuse `tls_tx_record_is_open`) and drain/reject while
`encrypt_pending > 1` / `decrypt_pending > 1` (sentinel is 1,
`tls_sw.c:2506`, `2527`), mirroring the payload-length guard. All
checks are stable under the `lock_sock` already held by
`do_tls_setsockopt()` (`tls_main.c:880-883`); no lock-order change is
needed. Caveat: a well-behaved caller (OpenSSL) flushes before
rekeying, so this is defensive; it is scored accordingly.

QEMU proof sketch: loopback TLS 1.3 pair; sender `sendmsg(MSG_MORE)`
with partial data, then `setsockopt(TLS_TX, newkey)`, then the rest
with `MSG_EOR` → today the setsockopt succeeds and the receiver
aborts with `-EBADMSG` instead of the setsockopt returning `-EBUSY`.

## Investigated and rejected (re-read confirmed; do not submit)

- **TLS 1.3 shortest-record parser gap.** `tls_rx_msg_size()` only
  rejects `data_len < cipher_overhead` (tag) for TLS 1.3
  (`tls_sw.c:2262-2275`), admitting a 16-byte payload field where the
  content-type byte is missing; downstream `data_len =
  rxm->full_len - prot->overhead_size` is then `-1`
  (`tls_sw.c:1298`, `1905`). Traced all callers: the ZC decision
  compares that signed `-1` against a `size_t len`, converting to a
  huge value so ZC is not selected (`tls_sw.c:1907`); non-ZC and
  splice/read_sock paths reach `tls_padding_length()`, whose
  `offset < prot->prepend_size` check returns `-EBADMSG` before any
  copy (`tls_sw.c:166-172`). No OOB today — worth a one-line parser
  hardening (`+ prot->tail_size`), not a standalone bug.
- **ARIA-GCM-256 union overflow (suspected, disproved).**
  `tls12_crypto_info_aria_gcm_256` is 4+8+32+4+8 = 56 bytes, exactly
  the union size dominated by AES-GCM-256 (`tls_main.c:111-118`
  static asserts; `do_tls_setsockopt_conf` copy bounded by
  `optlen == cipher_desc->crypto_info`, `tls_main.c:697-708`). No
  overflow into `crypto_recv`/`list`.
- **`tls_setup_from_iter()` stack `pages[MAX_SKB_FRAGS]` vs.
  `maxpages` (`tls_sw.c:1193`, `1205-1207`).** Per call,
  `iov_iter_get_pages2` page count is
  `ceil((size+start)/PAGE_SIZE)` capped by `maxpages`, with
  `size ≤ data_len ≤ TLS_MAX_PAYLOAD_SIZE` (16 KiB) for any record
  that passed `tls_rx_msg_size`, i.e. ≤5 pages on 4 KiB (fewer on
  larger pages), and the loop re-checks `num_elem` against
  `to_max_pages` each iteration (`tls_sw.c:1200-1204`). No stack
  overflow. (Same idiom as `sk_msg_zerocopy_from_iter`.)
- **RX async-hold double-free (suspected, disproved).** On
  `tls_strp_msg_hold()` failure, `tls_decrypt_sg()` waits and then
  `return err` directly (`tls_sw.c:1432-1439`), exiting before the
  `exit_free_pages`/`kfree(mem)` tail (`tls_sw.c:1447-1452`) that the
  completion callback already performed. Only residue: if that wait
  itself returns a decrypt error in the non-ZC case, the freshly
  allocated cleartext skb (assigned to `darg->skb` at
  `tls_sw.c:1429-1430`) is leaked — one ~16 KiB skb per such socket,
  needs allocation failure plus decrypt failure; noted, not scored.
- **SOL_TLS sockopt NULL-ctx deref after close (suspected,
  disproved).** `do_tls_getsockopt_tx_zc/no_pad/tx_payload_len`
  (`tls_main.c:484-539`) lack the `!ctx` check that the conf handler
  has (`tls_main.c:439-442`), but the race is unreachable via
  syscalls: getsockopt/setsockopt hold an `fdget` file reference, so
  `sock_release()`/`tls_sk_proto_close()` cannot run concurrently;
  an RST alone does not run proto close (`tcp_done()` only sets
  `TCP_CLOSE`, `net/ipv4/tcp.c:5103-5127`).
- **HW-TX `splice_eof` missing for RX=SW/HW (suspected, disproved
  on re-read).** `build_protos()` sets
  `prot[TLS_HW][TLS_SW].splice_eof = tls_device_splice_eof`
  (`tls_main.c:1044`) and HW/HW inherits it (`tls_main.c:1050`);
  HW/BASE is set at `tls_main.c:1040`. The ops side reaches it
  indirectly via `inet_splice_eof` → `prot->splice_eof`.
- **Device-fallback scatterlist bounds.** `fill_sg_in()` walks record
  frags for `sync_size` bytes (`tls_device_fallback.c:255-268`
  without an explicit `num_frags` check), but `tls_get_record()`
  only returns a record with `seq < end_seq`, so
  `sync_size ≤ record->len` and frag sizes sum to `record->len`;
  `sg_in` is sized for the documented worst case
  (`tls_device_fallback.c:374-388`). No out-of-bounds found.
- **RX reader lost-wakeup (suspected, disproved).**
  `tls_rx_reader_release()` wakes before clearing `reader_present`
  (`tls_sw.c:1814-1832`), but `sk_wait_event()` re-acquires
  `lock_sock` before re-checking the condition, and the releaser
  clears the flag before its final `release_sock()`
  (`tls_sw.c:1834-1838`), so the waiter cannot miss it.

## Summary table

| ID | Title | File:line (primary) | Score /5 | Dup status |
|---|---|---|---|---|
| F1 | ZC RX `-EFAULT`/`-ENOMEM` aborts connection, poisons `sk_err` | `net/tls/tls_sw.c:1592-1598` | 3 | UNVERIFIED-DUP |
| F2 | Record type `0x00` wedges RX instead of aborting | `net/tls/tls_sw.c:1636-1639`, `2258` | 3 | UNVERIFIED-DUP |
| F3 | TLS 1.3 rekey accepted mid-record / during async crypto | `net/tls/tls_main.c:658-672`, `net/tls/tls_sw.c:2651-2680` | 2 | UNVERIFIED-DUP |
