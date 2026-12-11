# AF_ALG / crypto API hunt — 2026-12-11

Scope read in full: `crypto/af_alg.c` (1316 lines), `crypto/algif_skcipher.c`,
`crypto/algif_hash.c`, `crypto/algif_aead.c`, `crypto/algapi.c` (refcount/spawn
paths), `include/crypto/if_alg.h`, plus cross-checks in
`include/linux/crypto.h` (`crypto_wait_req`), `net/socket.c` (`do_accept`
error cleanup), `lib/scatterlist.c` (`extract_iter_to_sg` contract).
Kernel tree is a single-commit snapshot (`36727e33d`, 2026-12-07), so no local
history/blame was available.

Duplicate check (2026-12-11, provisional):

- syzbot upstream subsystem `crypto`
  (`https://syzkaller.appspot.com/upstream/s/crypto`): fetched page contains
  no `af_alg`/`algif` titled open bug in the returned listing (top item is an
  unrelated `__alloc_workqueue` deadlock). Syzbot pages render paginated
  content, so this is not proof of absence.
- lore.kernel.org and git.kernel.org were Anubis-blocked from this
  environment, and websearch returned HTTP 402, so a lore duplicate check
  could **not** be completed. Treat duplicate-risk scores below as provisional
  until checked from an unblocked host.
- From memory, none of the four candidates matches a known landed fix: the
  well-known AF_ALG fixes (async-completion lifetime, `extract_iter_to_sg`
  conversion, allowlist/`nokey` support) are already present in this tree.

Maintainers (`MAINTAINERS:7143-7157`): CRYPTO API — Herbert Xu and
David S. Miller, `Maintained`, `linux-crypto@vger.kernel.org`, trees
`cryptodev-2.6` / `crypto-2.6`. This is a historically responsive,
high-review-bar subsystem (Herbert Xu is a long-standing maintainer; recent
AF_ALG work — allowlist restriction, nokey accepts, hash rewrite — landed
through this path). Small, well-argued hardening patches on `crypto/af_alg.c`
stand a good chance; locking restructures need a careful series.

Threat model: AF_ALG sockets are reachable by unprivileged userspace
(subject to `crypto.af_alg_restrict` + per-type allowlists). A reportable
bug is a kernel invariant broken by guest syscalls (UAF, refcount imbalance,
OOB write, lockdep/KCSAN splat), not merely wrong crypto output to the
socket owner himself.

Headline: the classic assigned areas are **hardened in this tree** — async
completion lifetime, bind/accept refcounts, AEAD assoclen checks, and
`crypto_spawn_tfm`/`crypto_alloc_*` failure paths all balance (details in
"Checked and rejected" below). The residual candidates are in the newest
code (hash accept, poll, bind `request_module`) and are mostly
robustness/hardening grade.

---

## 1. `hash_accept()` export/import is not atomic; a failed grandchild accept also consumes the parent key slot

**Confidence: medium on the race window (70%), low-medium on impact.
Wrong-digest / liveness only, no memory unsafety found. Overall
mergeability: 2/5**
(confidence 3, fix-size-ease 2, determinism 2, duplicate-risk 3/provisional,
maintainer-responsiveness 4).

### Evidence

`algif_hash.c:244-292` (`hash_accept`, reached via `accept()` on an accepted
hash child socket, or via `hash_accept_nokey`):

```c
lock_sock(sk);
more = ctx->more;
err = more ? crypto_ahash_export(req, state) : 0;
release_sock(sk);                                     /* child lock dropped */
...
err = af_alg_accept(ask->parent, newsock, arg);       /* listener lock, allocs */
...
err = crypto_ahash_import(&ctx2->req, state);         /* algif_hash.c:285 */
```

The export (snapshot of the in-progress ahash state) and the import into the
grandchild are separated by dropping the child socket lock and taking the
listener socket lock inside `af_alg_accept()` (`af_alg.c:464-523`), which
allocates a socket (`sk_alloc`, `af_alg.c:480`) and runs the type's accept
callback — all sleepable points. Meanwhile another thread sharing the child
fd (dup/fork) can `sendmsg(MSG_MORE)` (advancing the ahash state under the
child lock, `algif_hash.c:81+`) or `recvmsg()` (finalising it,
`algif_hash.c:197+`). The grandchild then imports a stale state: its digest
matches neither the state at `accept()` entry nor at return.

Second, in the nokey path the consumption is not rolled back on failure:
`hash_check_key()` (`algif_hash.c:312-345`) decrements the listener's
`nokey_refcnt` and zeroes the child's *before* `hash_accept()` runs
(lines 334-335). If `af_alg_accept()` then fails (e.g. `-ENOMEM` from
`sk_alloc`), the listener's `refcnt != nokey_refcnt` invariant now blocks
`ALG_SET_KEY` forever (`af_alg.c:420-421` returns `-EBUSY`) even though no
grandchild was created and the child has never been used — a permanent
liveness wedge for that listener (key can never be rotated/set).

### Guest trigger outline

```c
/* listener: bind "hmac(sha256)", setkey(K)   (privileged or restrict=0) */
int l = socket(AF_ALG, SOCK_SEQPACKET, 0);
bind(l, &sa /*salg_type="hash", salg_name="hmac(sha256)"*/);
setsockopt(l, SOL_ALG, ALG_SET_KEY, K, len);
int c1 = accept(l, NULL, NULL);
sendmsg(c1, "A", MSG_MORE);                 /* state = H("A") in progress */
/* thread 2, loop: */
int c2 = accept(c1, NULL, NULL);            /* snapshot supposed to be H("A") */
/* thread 1, concurrently: */
sendmsg(c1, "B", MSG_MORE);                 /* or recvmsg(c1) to finalise */
recvmsg(c2, buf, sizeof buf);               /* digest of H("A") or H("AB")? */
```

Repeat with a barrier/spin to hit the window between `release_sock(sk)`
(`algif_hash.c:268`) and `crypto_ahash_import` (`algif_hash.c:285`); the
window includes a socket allocation, so it is wide by kernel standards.

### Expected signature

No KASAN/lockdep splat (each individual lock acquisition is legal). Failure
mode is silent: grandchild digest does not match the documented
snapshot-at-accept semantics, varying run to run. In the nokey failure
variant: `setsockopt(listener, ALG_SET_KEY)` returns `-EBUSY` indefinitely.

### Fix sketch

Hold the child lock across export → `af_alg_accept` → import. Lock order
must stay child→listener, matching `*_check_key()` (child lock, then
`lock_sock_nested(parent, SINGLE_DEPTH_NESTING)`,
`algif_skcipher.c:264-273` and twins). That requires either an
`af_alg_accept_locked()` variant that assumes the listener lock is already
held by the caller (with careful nesting annotation), or restructuring
`hash_accept` to take the listener lock before dropping the child lock.
Separately, only consume `nokey_refcnt` after the grandchild accept has
succeeded (move the decrement in `hash_check_key` consumers to a commit
point), or restore it on the `af_alg_accept` error path.

### Duplicate check

No syzbot `af_alg` title found (see header). Lore check blocked. The
export/across-accept pattern is long-standing (`hash_accept` predates the
nokey work), so a lore search for "hash_accept export import" is essential
before sending; if snapshot non-atomicity was previously accepted as
documented behaviour, this drops to won't-fix.

### Benefit class

Robustness (correctness under concurrent fd sharing). Security impact is
nil-to-low: both racers own the same socket/key.

---

## 2. `sg_mark_end(sgl + nents - 1)` with no `nents == 0` guard in both `extract_iter_to_sg` callers

**Confidence: low that it is reachable today (~20%); high that the code is
one API-contract change away from an OOB write. Overall mergeability: 3/5**
(confidence 2, fix-size-ease 5, determinism 1 (unreachable as analysed),
duplicate-risk 4/provisional, maintainer-responsiveness 4).

### Evidence

`crypto/af_alg.c:1258-1265` (`af_alg_get_rsgl`, skcipher/AEAD RX path):

```c
err = extract_iter_to_sg(&msg->msg_iter, seglen, &rsgl->sgl.sgt,
                         ALG_MAX_PAGES, 0);
if (err < 0) { ... return err; }
sg_mark_end(rsgl->sgl.sgt.sgl + rsgl->sgl.sgt.nents - 1);
```

and identically `crypto/algif_hash.c:137-142` (`hash_sendmsg`).

`extract_iter_to_sg()` (`lib/scatterlist.c:1409-1438`) returns `0` when
`maxsize == 0`, and `extract_user_to_sg()` returns `res` verbatim on its
failure path (`lib/scatterlist.c:1132,1159`), where `res` comes from
`iov_iter_extract_pages()`, which returns `0` when the clamped `maxsize`
is 0 (`lib/iov_iter.c:1861-1863`). A `0` return with `nents == 0` makes
`sg_mark_end(sgl - 1)` write the end bit into the scatterlist entry
**before** the embedded array — inside `struct af_alg_rsgl` that lands on
the preceding `sg_num_bytes`/`list` fields (for the embedded first rsgl,
inside `struct af_alg_async_req`; for a heap rsgl it corrupts its own
list head). Note the extractor's own error path already unpins and resets
`nents` to `orig_nents` (`lib/scatterlist.c:1156-1159`), so the
`err < 0` case is handled correctly by current callers — only the
`err == 0` case is unguarded.

Reachability today is poor: both AF_ALG callers pass `maxsize > 0`
(`af_alg_get_rsgl` derives `seglen` from `msg_data_left()` and
`af_alg_rcvbuf()`, `af_alg.c:1237-1240`; `hash_sendmsg` passes `LONG_MAX`
only after `iov_iter_npages() > 0`, `algif_hash.c:128-138`), and
`iov_iter_extract_pages()` returns `> 0` or `< 0` for non-empty user iters.
This is a latent contract fragility, not a demonstrated bug.

### Guest trigger outline (attempted; expected to fail harmlessly today)

```c
/* skcipher: bound+accepted+keyed socket, data queued via sendmsg(MORE) */
sendmsg(c1, plain, 4096, MSG_MORE);
recvmsg(c1, iov /* crafted so iterator count hits 0 mid-extraction */,
        sizeof buf);   /* aims at extract_iter_to_sg() == 0, nents == 0 */
```

No guest input was found that makes the extractor return 0 to these
callers; the attempt itself is the negative result.

### Expected signature (if ever reached)

KASAN slab-out-of-bounds write is *not* guaranteed (the `-1` entry is
usually still inside the containing `areq`/`rsgl` allocation); more likely
silent list-pointer corruption followed by a crash in
`af_alg_free_areq_sgls()` (`af_alg.c:812-818`) or list traversal.
With the heap-rsgl layout, `sg_mark_end` on `sgl[-1]` stomps the
`list_head`/`sg_num_bytes` of the same `af_alg_rsgl`.

### Fix sketch

Treat `err == 0` like an error in both callers, before `sg_mark_end`:

```c
if (err <= 0) { rsgl->sg_num_bytes = 0; return err ?: -EIO; }
```

and the same in `hash_sendmsg` (`len == 0` → existing `unlock_free` path).
Three lines total; safe regardless of today's reachability.

### Duplicate check

No syzbot title found; lore blocked. The `extract_iter_to_sg` conversion
of AF_ALG (2024-25) is recent enough that an identical guard may exist on a
mailing-list branch — check lore for
"`sg_mark_end` `nents` af_alg" before sending.

### Benefit class

Security (defence against a silent OOB write if the extractor contract or
caller invariants shift) / robustness.

---

## 3. `af_alg_poll()` reads `ctx->more`/`ctx->used` without the socket lock (KCSAN data race)

**Confidence: high on the race (90%). Impact: KCSAN splat + theoretically
torn 32-bit `size_t` read in poll mask only. Overall mergeability: 3/5**
(confidence 5, fix-size-ease 3, determinism 3, duplicate-risk 3/provisional,
maintainer-responsiveness 4).

### Evidence

`crypto/af_alg.c:1153-1172`:

```c
__poll_t af_alg_poll(struct file *file, struct socket *sock, poll_table *wait)
{
    struct af_alg_ctx *ctx = ask->private;
    ...
    if (!ctx->more || ctx->used)            /* unlocked reads */
        mask |= EPOLLIN | EPOLLRDNORM;
    if (af_alg_writable(sk))                /* reads ctx->used again */
```

`ctx->used` (`include/crypto/if_alg.h:151`, plain `size_t`) and the
`more` bitfield (line 154) are written under `lock_sock()` in
`af_alg_sendmsg()` (`af_alg.c:1004-1124`), `af_alg_pull_tsgl()`
(`af_alg.c:743-795`, from recvmsg under lock) and `hash_sendmsg()`
(`algif_hash.c:95+`). `poll` takes no lock — the standard
`sock_poll_wait()` pattern — so a KCSAN kernel with a polling thread and a
sending thread on the same accepted socket reports a race between
`af_alg_poll` and `af_alg_sendmsg`. On 32-bit, the unlocked `size_t` read
can also tear, yielding a spurious poll mask (availability only; the real
`sendmsg`/`recvmsg` paths re-check under lock).

### Guest trigger outline

```c
/* accepted skcipher/aead/hash child socket c1, shared via dup */
thread1: for (;;) poll(&pfd{c1, POLLIN|POLLOUT}, 1, 0);
thread2: for (;;) { sendmsg(c1, buf, 4096, MSG_MORE); recvmsg(c1, buf, 4096); }
```

### Expected signature

Under `CONFIG_KCSAN`: `BUG: KCSAN: data-race in af_alg_poll /
af_alg_sendmsg` (or `af_alg_pull_tsgl`). No KASAN violation; lockdep clean.

### Fix sketch

Snapshot the two fields under `lock_sock()` in `af_alg_poll` (acceptable:
poll already may sleep in `sock_poll_wait`), or convert `used`/`more`
poll-side reads to `READ_ONCE` with the bitfield accessed via a plain
byte reload. The lock is the simpler, obviously-correct option; note
`af_alg_poll` is also reached on listener sockets via the default
`alg_proto_ops` (no poll op there — children only, so `ctx` is valid).
Check no lock-order issue: poll taking the sock lock can contend with a
blocked `crypto_wait_req` holder in recvmsg, but poll merely waits — same
as `sendmsg` would.

### Duplicate check

No syzbot title found; lore blocked. KCSAN-only races in poll are
sometimes closed as "benign, won't fix" if the field is mix-sized, hence
the middling score; the torn-read angle on 32-bit is the stronger argument.

### Benefit class

Robustness (KCSAN-clean, no torn poll masks).

---

## 4. `alg_bind()` passes unsanitised user `salg_type` to `request_module()`

**Confidence: low-medium (~35% that anything loadable results; high that
the string is unsanitised). Impact: modprobe invocation with attacker-
controlled module-name argument. Overall mergeability: 2/5**
(confidence 3, fix-size-ease 5, determinism 2, duplicate-risk 2/provisional,
maintainer-responsiveness 4).

### Evidence

`crypto/af_alg.c:228-235`:

```c
sa->salg_type[sizeof(sa->salg_type) - 1] = 0;
sa->salg_name[addr_len - sizeof(*sa) - 1] = 0;
type = alg_get_type(sa->salg_type);
if (PTR_ERR(type) == -ENOENT) {
    request_module("algif-%s", sa->salg_type);      /* af_alg.c:233 */
    type = alg_get_type(sa->salg_type);
}
```

`salg_type` is a 14-byte field copied from the guest `sockaddr_alg` in
`bind()`; the only sanitisation is NUL-termination at the last byte. Any
byte except NUL (up to 13 chars) reaches `request_module()`, which spawns
`/sbin/modprobe` with `algif-<attacker-string>` as an argument via the
usermodehelper. Modern kmod rejects names containing `/` and other
invalid characters, and the `algif-` prefix prevents a leading `-` from
being parsed as a modprobe option, so exploitation today requires a
modprobe/module-resolution quirk (e.g. path traversal into a writable
module directory name that happens to start with `algif-`). This is a
hardening gap rather than a demonstrated load: the kernel side should not
feed raw user strings to `request_module` when the legitimate namespace
is four known literals (`skcipher`, `hash`, `aead`, `rng`).

### Guest trigger outline

```c
struct sockaddr_alg sa = { .salg_family = AF_ALG,
                           .salg_type = ".../..",   /* <=13 chars, no NUL */
                           .salg_name = "aes" };
bind(l, (struct sockaddr *)&sa, sizeof(sa) + strlen(...));
/* alg_get_type() misses -> request_module("algif-.../...") -> modprobe */
```

### Expected signature

No kernel splat. Observable only via audit of usermodehelper execs
(`modprobe algif-<attacker>`) or in environments where kmod resolves
traversal names. `strace`/auditd on `/sbin/modprobe` argv is the detector.

### Fix sketch

Validate `salg_type` against `[a-z0-9_-]` (and reject leading `-`/`/`)
before `alg_get_type`, or only call `request_module` when the string
exactly matches a known type name. Five lines in `alg_bind()`.

### Duplicate check

No syzbot title found; lore blocked. Similar `request_module` hardening
has been done piecemeal across the tree, so a lore search for
"`request_module` `salg_type`" / "af_alg bind request_module" is required;
if maintainers have previously declined (relying on kmod validation),
this candidate dies.

### Benefit class

Security (defence-in-depth at the unprivileged bind() boundary).

---

## Checked and rejected (assigned areas that are sound in this tree)

- **Socket release vs async completion (skcipher/aead/hash).** Rejected.
  `crypto_wait_req()` uses non-interruptible `wait_for_completion()`
  (`include/linux/crypto.h:381-393`), so the recvmsg thread cannot return
  early on a signal and free `areq`/RX SGL under a still-running driver.
  The syscall holds a file reference for the whole operation and
  `lock_sock()` for skcipher/AEAD recvmsg (`algif_skcipher.c:209`,
  `algif_aead.c:226`), so `*_sock_destruct` (which pulls/frees ctx TX SGL,
  `algif_skcipher.c:358-372`) cannot run concurrently. `af_alg_alloc_areq()`
  stores `sk` without `sock_hold` (`af_alg.c:1181-1206`), which is safe
  only because of that file reference — worth a comment, not a bug.
  RX pages are pinned by `extract_iter_to_sg` (`need_unpin` recorded,
  `af_alg.c:1250-1251`) and freed exactly once in
  `af_alg_free_areq_sgls()` (`af_alg.c:802-830`); the extractor's own error
  path unpins to `orig_nents` and resets `nents`
  (`lib/scatterlist.c:1156-1159`), so AF_ALG's `err < 0` handling does not
  double-unpin.
- **Partial skcipher recvmsg.** The `len % bs` excess is reverted on the
  iterator (`algif_skcipher.c:137-149`) while the RX sgl retains the extra
  pinned capacity; the synchronous wait makes re-extraction in the next
  loop iteration sequential, and drivers bound their walk by `cryptlen`.
  No double-pin/UAF found. `af_alg_pull_tsgl()` page-ref accounting
  (`get_page` into dst vs `put_page` on full consume, `af_alg.c:767-784`)
  balances, including the zero-length `NULL`-page entries left by partial
  pulls (counted by `af_alg_count_tsgl` but skipped by pull — dst is
  over-allocated, never under).
- **Bind/accept refcounts.** Balanced. `alg_bind()` swap/release logic
  (`af_alg.c:246-262`) frees exactly the not-installed tfm on `-EBUSY` and
  the old tfm on rebind (only legal with `refcnt == 0`). On accept error,
  `af_alg_accept()` deliberately does not free `sk2`; the caller
  `do_accept()` fputs the new file (`net/socket.c:2061-2081`) →
  `af_alg_release` → `sock_put` → destruct, and no in-tree `type->accept`
  sets `private`/`sk_destruct` before returning an error (verified in all
  four `*_accept_parent*` implementations). `hash_accept` returning an
  error after a successful `af_alg_accept` (import failure,
  `algif_hash.c:285`) is cleaned up by the same fput path; noted under
  candidate 1 only for the nokey-consumption side effect on the *parent*.
- **`ALG_SET_KEY` vs concurrent use.** The `refcnt == nokey_refcnt` gate
  in `alg_setsockopt()` (`af_alg.c:419-421`) plus the consume-on-first-use
  decrement in `*_check_key()` (`algif_skcipher.c:277-278` and twins, all
  under child→parent lock nesting) close the setkey-during-crypt race:
  once any child has passed `check_key`, equality is broken until that
  child is destroyed, and non-nokey children break it immediately.
  `lock_sock(parent)` is held across the actual `setkey` call. No bypass
  found, including via hash grandchildren and close-then-recheck sequences.
- **AEAD assoclen.** `aead_assoclen` is rejected at cmsg parse if
  `>= 0x80000000` (`af_alg.c:646-647`); `_aead_recvmsg` re-checks
  sufficiency before `outlen = used - as` and `used -= assoclen`
  (`algif_aead.c:111-131`), and the small-recv-buffer trim preserves
  `usedpages >= assoclen + authsize` before `memcpy_sglist(...,
  assoclen)` (`algif_aead.c:155-197`). No overflow on 32-bit either:
  `processed = used + assoclen <= ctx->used` after the checks. The
  `ALG_SET_IV` `ivlen + sizeof` wrap (32-bit) is neutralised by the
  `ivlen != ivsize` equality check before any `memcpy` (`af_alg.c:1000-1001`).
- **`crypto_alloc_*` / spawn failure paths.** `*_bind()` failures return
  `ERR_PTR` and `alg_bind()` `module_put`s the type (`af_alg.c:241-244`);
  `rng_bind` frees its `pctx` on alloc failure (`algif_rng.c:218-222`).
  In `algapi.c`, `crypto_spawn_tfm{,2}` `crypto_mod_put` on every failure
  exit (`algapi.c:818-863`), `crypto_alloc_test_larval` frees on
  `crypto_mod_get` failure (`algapi.c:288-291`), and
  `crypto_register_alg` puts the dup on registration failure
  (`algapi.c:463-466`). No leak found.
- **Empty-op AEAD/skcipher on repeated recvmsg.** Not reachable:
  `af_alg_pull_tsgl()` sets `ctx->init = ctx->more` on full consumption
  (`af_alg.c:793`), so a second `_aead_recvmsg` waits for fresh data
  instead of encrypting an empty plaintext under a reused IV.
- **`hash_sendmsg` empty+`MSG_MORE` (`goto done` skipping `done_more`,
  `algif_hash.c:101-102,181-183`).** Looks like a bug but is the safe
  behaviour: setting `more=true` without recording that init is still
  owed would send the next chunk into `update` on an uninitialised req.
  Current code forces re-init. Semantics wart only; not proposed.
- **`crypto_wait_req` signal interruption.** Uses
  `wait_for_completion()` (not interruptible), so no `-ERESTARTSYS`-then-
  free-areq window exists in skcipher/aead/hash send/recv paths.

## Bottom line

No high-confidence memory-safety bug was found in the AF_ALG core flows —
they are well hardened. The sendable items, in order, are: (3) poll
KCSAN race, (2) `sg_mark_end` guard, (1) `hash_accept` atomicity/nokey
rollback (needs a design decision), (4) `request_module` sanitisation.
All duplicate checks are provisional pending an unblocked lore search.
