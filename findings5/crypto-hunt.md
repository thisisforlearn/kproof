# crypto API / AF_ALG hunt — findings5/crypto-hunt.md

Kernel: `D:\bugs-in-linux\linux` (shallow, HEAD `36727e33dc6a7655d52370afb22696a0b418d70c`,
2026-12-07). READ-ONLY audit, no build/run. All line numbers re-read from the
tree on 2026-12-14.

Scope audited (exclusive): `crypto/{api,algapi,scatterwalk,ahash}.c`,
`crypto/af_alg.c` and its algif friends
(`crypto/algif_{skcipher,aead,hash,rng}.c`, `include/crypto/if_alg.h`).
Not audited: arch cipher implementations, `drivers/crypto`, templates
(`gcm.c`, `cbc.c`, `lskcipher.c`, … — cited only as AF_ALG-reachable callees
where needed to confirm/reject a hypothesis), `crypto/crypto_user.c`.

Privilege note: `/proc/sys/crypto/af_alg_restrict` defaults to 1
(`crypto/af_alg.c:32`), so at level 1 only allowlisted algorithms are
bindable, and allowlisted-but-not-`AF_ALG_UNPRIVILEGED` names
(`cbc(aes)`, `ecb(aes)`, `ccm(aes)`, `hmac(sha256)`, …) additionally need
`CAP_NET_ADMIN`/`CAP_SYS_ADMIN` (`af_alg.c:138-166`). In QEMU as root (or
after writing 0 to `af_alg_restrict`) all triggers below are reachable.

Duplicate check (HARD GATE, per candidate): `websearch` returned HTTP 402;
`webfetch` of `lore.kernel.org/all/?q=af_alg+scatterwalk_ffwd` and of the
PatchWork API (`patchwork.kernel.org/api/1.2/patches/?query=af_alg…`)
returned the Anubis bot-wall; syzbot dashboard fetch failed with a transport
error. Queries attempted included `af_alg scatterwalk_ffwd NULL sg_chain`,
`af_alg nokey_refcnt accept setkey`, `syzbot AF_ALG af_alg_get_rsgl
sg_mark_end`, plus per-candidate terms in each section. Local tree is a
single-commit shallow clone, so no history search was possible either.
**Verdict for every candidate: UNVERIFIED (duplicate check unreachable) —
re-run lore/PatchWork/syzbot before submitting any of these.**

---

## Candidate 1 — Partial `af_alg_sendmsg` leaves `ctx->more` stale; retry is impossible — 3/5

**Where:** `crypto/af_alg.c:1011-1029` (gate + init application),
`:1062-1065` (`-EAGAIN` exit), `:1119` (only place `ctx->more` is stored),
`:1121-1126` (unlock/return).

`ctx->more` is written only on the fully-successful path
(`af_alg.c:1119: ctx->more = msg->msg_flags & MSG_MORE`). Every mid-copy
failure — `af_alg_wait_for_wmem()` returning `-EAGAIN` for
`MSG_DONTWAIT` (`:1062-1065`), page-allocation `-ENOMEM` (`:1071-1091`),
or `memcpy_from_msg()` `-EFAULT` (`:1047-1048`, `:1097-1100`) — goes to
`unlock:` with `ctx->more` still holding the *previous* operation's value,
while `ctx->init = true` (`:1021`) and the partially copied bytes in
`ctx->used`/TX SGL remain. The function then returns `copied ?: err`
(`:1126`), i.e. a positive short count, which is exactly the socket
contract that tells the caller to retry the remainder. The retry is then
rejected at the top of the next call:

```c
if (ctx->init && !ctx->more) {
        if (ctx->used) {
                err = -EINVAL;          /* :1011-1014 */
                goto unlock;
        }
```

whenever the aborted attempt was the first send of a stream (previous
`ctx->more == false`, as after any completed operation or on a fresh
socket) and its `MSG_MORE` intent was never recorded. The caller is
stuck: it cannot continue the stream, it must `recvmsg` and treat the
partially queued bytes as a complete final operation.

**Trigger (deterministic, stock kernel):** root (for `cbc(aes)` at
restrict=1). Bind `skcipher`/`cbc(aes)`, `accept`, `ALG_SET_KEY`,
`setsockopt(SO_SNDBUF, 4096)` on the child (kernel minimum ≈8192).
`sendmsg` 16384 bytes of ciphertext with control message
(`ALG_OP_ENCRYPT` + IV) and flags `MSG_MORE|MSG_DONTWAIT`: the first call
queues ≈8192 bytes (sndbuf-sized), hits `af_alg_wait_for_wmem()` →
`-EAGAIN`, returns 8192. Immediately retry `sendmsg` with the remaining
8192 (with or without a fresh control message): returns `-EINVAL`
instead of queueing the rest. Same result for an AEAD child
(`ccm(aes)`), since both go through `af_alg_sendmsg()`.

**Fix:** record the caller's intent on the error path when bytes were
queued, e.g. at `unlock:` (before `af_alg_data_wakeup`):
`if (copied) ctx->more = msg->msg_flags & MSG_MORE;`
(`copied==0` failures keep the old value, preserving the
`init && !more && !used` retry allowance at `:1011-1019`).

**Duplicate check:** query `af_alg_sendmsg MSG_MORE partial EAGAIN retry
EINVAL` — UNVERIFIED (see header).

**QEMU proof:** trivial C program as above against stock config
(`CONFIG_CRYPTO_USER_API_SKCIPHER=y`, `cbc(aes)`); expect
`send1=8192, send2=-EINVAL` before fix, `send2=8192` after. No custom
config needed. Feasibility: high. Impact is functional (loss of
non-blocking/short-write streaming on AF_ALG), not memory safety — hence
3/5, not higher.

## Candidate 2 — `sg_mark_end(sg + nents - 1)` with no `nents==0` guard (RX and hash paths) — 2/5

**Where:** `crypto/af_alg.c:1258-1265` (`af_alg_get_rsgl`),
`crypto/af_alg.c:594-599` (`af_alg_link_sg`, callee of the former),
`crypto/algif_hash.c:137-142` (`hash_sendmsg`).

Both callers check only `err < 0` after `extract_iter_to_sg()` and then
unconditionally mark the last entry:

```c
err = extract_iter_to_sg(&msg->msg_iter, seglen, &rsgl->sgl.sgt,
                         ALG_MAX_PAGES, 0);
if (err < 0) { … }
sg_mark_end(rsgl->sgl.sgt.sgl + rsgl->sgl.sgt.nents - 1);   /* :1265 */
```

```c
err = extract_iter_to_sg(&msg->msg_iter, LONG_MAX,
                         &ctx->sgl.sgt, npages, 0);
if (err < 0) goto unlock_free;
len = err;
sg_mark_end(ctx->sgl.sgt.sgl + ctx->sgl.sgt.nents - 1);    /* algif_hash.c:142 */
```

`extract_iter_to_sg()` is nevertheless allowed to return 0 with
`nents == 0`: it returns 0 when `maxsize == 0 || sg_max == 0`
(`lib/scatterlist.c:1413-1414`), and its bvec/kvec/folioq/xarray
extractors return 0 when no segment was processed. On that path
`sg_mark_end()` writes `SG_END` into `sgl[-1]`: for `af_alg_get_rsgl`
that is the entry just before `rsgl->sgl.sgl[]` — inside
`struct af_alg_rsgl`/`sg_table` bookkeeping — and `af_alg_link_sg`
(`:597`) has the same `nents - 1` assumption for the previous RSGL.
Worse, in `af_alg_get_rsgl` a 0 return also makes the loop spin:
`len += err` (0) and an unconsumed iterator re-enter the `while` with a
fresh `sock_kmalloc`'d RSGL each iteration (after the first), holding
`lock_sock` until the optmem allocation fails.

**Reachability honesty:** with today's in-tree callers the guards mostly
starve the 0 case — `af_alg_get_rsgl` only runs with `lock_sock` held,
`af_alg_readable()` true and `seglen > 0` computed from
`af_alg_rcvbuf()` in the same iteration (`af_alg.c:1234-1240`), and
`hash_sendmsg` requires `iov_iter_npages() > 0` (`algif_hash.c:129-131`);
user/ubuf iterators return `-EFAULT`, not 0, on bad pages. I could not
construct a stock-syscall iterator that yields `(0, nents==0)` here, so
this is a missing-invariant guard on an exported helper
(`af_alg_get_rsgl` is `EXPORT_SYMBOL_GPL`) rather than a proven
in-tree exploit. It should be presented upstream as such, or dropped if
no reproducer iterator can be produced.

**Trigger (as far as currently constructible):** skcipher/AEAD
`recvmsg` on an accepted `cbc(aes)`/`ccm(aes)` child (or hash `sendmsg`
on `sha256`) whose RX/TX iterator extracts 0 bytes — needs an iterator
type/call context that returns 0 from `extract_iter_to_sg` (e.g. a
future in-kernel caller passing a bvec/xarray iterator to the exported
`af_alg_get_rsgl`). Expected with the bug: one-byte-before-array
`page_link` corruption (`sg_mark_end`) and, in `get_rsgl`, an alloc loop;
after fix: clean `-EIO`.

**Fix:** treat `err == 0` (equivalently `!sgt.nents`) like the error
case in both callers before `sg_mark_end`, and guard
`af_alg_link_sg` against `nents == 0`:

```c
if (err <= 0) { rsgl->sg_num_bytes = 0; return err ?: -EIO; }
```

(and `goto unlock_free` with `err = -EIO` in `hash_sendmsg`).

**Duplicate check:** queries `af_alg_get_rsgl sg_mark_end nents`,
`extract_iter_to_sg return 0 sg_mark_end` — UNVERIFIED (see header).

**QEMU proof:** low feasibility on a stock kernel (no known trigger
iterator); would need a small in-kernel test harness calling
`af_alg_get_rsgl` with a crafted bvec/empty iterator. Score 2/5.

## Candidate 3 — Divide-by-zero if a skcipher reports `chunksize == 0` — 2/5

**Where:** `crypto/algif_skcipher.c:110` (`bs = crypto_skcipher_chunksize(tfm)`),
`:116` (wait predicate uses `bs`), `:137-138` (`excess = len % bs`).

`_skcipher_recvmsg()` does `len % bs` whenever `ctx->more || len < ctx->used`.
`bs` is only normalised at registration: `skcipher_prepare_alg_common()`
sets `chunksize = cra_blocksize` when unset
(`crypto/skcipher.c:681-682`, likewise `crypto/aead.c:238-239`), and
neither that helper nor `crypto_check_alg()` (`crypto/algapi.c:32-65`,
only an upper bound at `:46`) rejects `cra_blocksize == 0`. A skcipher
registering with blocksize 0 (buggy/future driver or template inner)
therefore exposes `chunksize == 0` to AF_ALG, and one `recvmsg` with
`MSG_MORE` data (or a short RX buffer) panics with a #DE divide error in
`_skcipher_recvmsg` instead of returning an error.

**Reachability honesty:** no in-tree skcipher with blocksize/chunksize 0
was found (generic ciphers set ≥1; templates inherit the inner cipher's
blocksize; `arc4` is 1). So this needs a crafted test module / future
driver registration — a registration-validation gap, not a stock-kernel
crash. The in-scope fix belongs in `algif_skcipher.c` (guard) and/or
`skcipher_prepare_alg_common()` (reject `!chunksize` after defaulting).

**Trigger:** register (test module, root) an skcipher with
`cra_blocksize = 0`, no explicit chunksize; `bind`/`accept`/`ALG_SET_KEY`
via AF_ALG (restrict=0), `sendmsg` ≥1 byte with `MSG_MORE`, then
`recvmsg` anything → divide-by-zero at `algif_skcipher.c:138`.

**Fix (AF_ALG layer):** after `:110`, `if (!bs) return -EINVAL;`
(robust fix: also reject `cra_blocksize == 0` in
`skcipher_prepare_alg_common()`).

**Duplicate check:** queries `crypto_skcipher_chunksize 0 divide
algif_skcipher`, `skcipher blocksize 0 registration` — UNVERIFIED
(see header).

**QEMU proof:** medium-low — needs a ~50-line test module registering a
fake skcipher (or a KUnit-style harness) in the QEMU kernel; not
reproducible on a stock config. Score 2/5.

---

## Checked and rejected (with reasons)

- **t`fm`/alg refcount / `nokey` transitions** (`af_alg.c:188-202,464-523`;
  `algif_*_check_key`): invariant `parent nokey_refcnt == #children with
  child nokey_refcnt==1` holds across accept (keyed/nokey), `check_key`
  transition, child destruct (`release_parent` is last in every
  `*_sock_destruct`), and `hash_accept` cloning. `ALG_SET_KEY` on the
  bound socket is correctly blocked (`EBUSY`) once any child transitions
  (`refcnt != nokey_refcnt`, `af_alg.c:420`), so a keyed child's tfm
  cannot change under it. `sock_hold` on the parent at first child
  (`:503-504`) plus the file reference held by the `accept` syscall
  itself close the release/accept race on `refcnt` 1→0→1.
- **`af_alg_accept` error path** (`af_alg.c:480-501`): no leak. On
  failure the caller (`do_accept()` in `net/socket.c:2061-2082`,
  `kernel_accept()` `:3723-3728`) `fput`s/`sock_release`s the new socket;
  all in-tree `accept`/`accept_nokey` implementations either allocate
  fully and set `sk_destruct`+`private` before returning 0, or fail
  before touching either, so the default destruct frees the bare sock.
  `hash_accept` import failure (`algif_hash.c:285-292`) unwinds the same
  way through the child's own destruct.
- **Hash empty-`MSG_MORE` on a fresh socket** (suspected uninitialised
  `crypto_ahash_export`/`final`, e.g. HMAC inner-desc `tfm==NULL`):
  rejected. `hash_sendmsg` with no data and `!continuing` goes to `done`
  *without* setting `ctx->more` (`algif_hash.c:98-102,181-187`);
  `ctx->more` becomes true only after a data chunk has run
  `crypto_ahash_init` (`:157-170`) or in the already-continuing branch.
  Hence `more==true ⇒ req` initialized, for both `recvmsg` finalisation
  and `hash_accept` state export.
- **`af_alg_data_wakeup` empty-final lost wakeup**
  (`af_alg.c:935-952` early-returns on `!ctx->used`): rejected as
  unreachable in supported usage — receivers hold `lock_sock` across
  `af_alg_wait_for_data()` (`algif_skcipher.c:209`, `algif_aead.c:226`),
  and senders need the same lock (`af_alg.c:1004`) to change
  `init`/`more`, so no concurrent empty-final sender can be starved by
  the missing wakeup. (Concurrent send/recv threads on one AF_ALG child
  are not a supported pattern for the same reason.)
- **`scatterwalk_ffwd` returning NULL + `sg_chain(...,NULL)` in
  GCM/CCM** (`crypto/scatterwalk.c:183-203`): rejected. `ffwd` returns
  NULL only when `len` exactly consumes the last entry, i.e. for AEAD
  `assoclen == total` ⇒ `cryptlen == 0`; the prepended tag entry then
  exactly satisfies the `cryptlen+tag` walk and the NULL chain slot is
  never dereferenced (verified for `gcm.c:137-146,220`,
  `ccm.c:267-276,298-316`). Ugly sentinel, no reachable deref found.
- **AEAD assoclen overflow** (`af_alg.c:642-648` rejects
  `>= 0x80000000`; `algif_aead.c:55,122-131,155-164` length algebra):
  `aead_sufficient_data` + the `usedpages < outlen` reduction guarantee
  `assoclen ≤ RX` for the `memcpy_sglist` at `algif_aead.c:197`.
  Checked encrypt/decrypt, empty-plaintext and exact-tag boundaries.
- **IV cmsg validation** (`af_alg.c:627-633,1000-1001,1026`):
  `CMSG_OK` bounds the buffer, the first length check covers `ivlen`
  itself, the second covers `ivlen + sizeof(*iv)` (32-bit `CMSG_LEN`
  wrap is neutralised by the exact `ivlen == ivsize` check), and
  `ctx->iv` is allocated at exactly the tfm's `ivsize`.
- **TX merge / pull accounting** (`af_alg.c:705-795,1037-1057`):
  `merge != 0 ⇒ PAGE_SIZE - sg->offset - sg->length > 0` is invariant
  (merge is `(offset+length) & (PAGE_SIZE-1)` of the tail entry;
  `pull_tsgl` preserves `offset+length`); `count_tsgl` over-counts
  zero-length entries, which `pull_tsgl` skips — `dst` cannot overflow.
- **Key-length validation**: `ALG_SET_KEY` length is gated by
  `sock_kmalloc` optmem accounting (`af_alg.c:271`); legacy skcipher
  setkey checks min/max (`crypto/skcipher.c:416-417`), lskcipher
  likewise (`crypto/lskcipher.c:59-60`), AEAD/hash implementations
  check their own. `setkey_unaligned` `keylen + alignmask` cannot wrap
  for any key that survived the AF_ALG allocation gate.
- **RNG `set_ent` NULL call** (`algif_rng.c:314`): rejected —
  `crypto_register_rng` installs `rng_default_set_ent`
  (`crypto/rng.c:195-196`).
- **`crypto_ahash_import` block-only length byte** (`ahash.c:686-695`,
  `shash.c:288-297`): the `>= plen` check exists; AF_ALG cannot inject
  crafted state (clone exports self-generated state only), so the
  post-copy `-EOVERFLOW` is unreachable from userspace here.
- **`algif_skcipher_export` `GFP_ATOMIC`** (`algif_skcipher.c:88`):
  allocation failure after a successful NOTFINAL crypt returns
  `-ENOMEM` and discards that chunk's output/state (functional loss
  under memory pressure; `GFP_KERNEL` would be more correct in this
  sleeping context). Not scored as a candidate: no deterministic
  trigger isolated (optmem limits earlier allocations first).

## Ranking

| # | Bug | Class | Priv | Score |
|---|-----|-------|------|-------|
| 1 | Partial `af_alg_sendmsg` leaves `ctx->more` stale → retry `-EINVAL` | functional, deterministic | root/capable (or restrict=0) | **3/5** |
| 2 | `sg_mark_end(nents-1)` unchecked on `extract_iter_to_sg()==0` (+ get_rsgl alloc loop) | OOB write (1 entry), reachability unproven on stock iterators | capable | 2/5 |
| 3 | `len % chunksize` divide-by-zero if `chunksize==0` alg registered | panic via crafted/buggy alg registration | root + test module | 2/5 |

Recommended order: submit #1 first (one-line unlock-path fix, trivial
QEMU reproducer); #2 only with a concrete iterator reproducer or framed
explicitly as an exported-helper hardening; #3 as a registration
validation hardening, ideally combined with a `cra_blocksize==0`
rejection in the skcipher/aead prepare helpers. Re-run the
lore/PatchWork/syzbot duplicate check (all UNVERIFIED above) before
sending any of them.
