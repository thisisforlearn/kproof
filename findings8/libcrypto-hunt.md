# Wave 8 — lib/crypto hunt (2026-12-15)

Tree: `D:\bugs-in-linux\linux`, HEAD `36727e33d` (2026-12-07, shallow
snapshot, 1 commit). Scope (exclusive): `lib/crypto/` — `chacha.c`,
`chacha-block-generic.c`, `poly1305.c`, `aes.c`, `blake2s.c`, and the
arch glue headers for those primitives under
`lib/crypto/{x86,arm,arm64,mips,powerpc,riscv,s390,sparc}/`.
`crypto/` (API layer, wave 5) was used only to check caller reachability;
no files there are proposed for change. Per instructions: no kernel
build/run, no tree modification; all findings are static-audit with
re-read confirmation of every cited line.

## Bottom line

| # | Candidate | Verdict | Score /5 |
|---|-----------|---------|----------|
| 1 | BLAKE2s `__blake2s_init`/`blake2s_final` length validation (`keylen`, `outlen`) | Real memory-safety flaw on misuse; no in-tree caller reaches it; maintainer already suggested the fix shape on lore (Apr 2026) but nobody implemented it and it is absent from this tree | **3** |
| 2 | ChaCha `nrounds` not sanitized at lib entry; MIPS asm hangs/diverges for invalid values | Real arch divergence (incl. infinite loop on MIPS for odd `nrounds`), but only 12/20 are ever passed in-tree; likely rejected as documented API contract | **2** |
| 3 | No lib KUnit for AES ECB/CBC/CTR/XTS/CBC-CTS (FIPS __init tests are single-block AES-128 only) | **DROPPED — duplicate**: Eric Biggers' lore series of 2026-11-16 already adds exactly these suites | dropped |
| 4 | AES-GCM/CCM encrypt-side length limits are WARN-only (decrypt returns `-EBADMSG`) | **DROPPED — duplicate/intentional**: pending lore patch 2026-11-29 (03/11) adds the same WARNs to one-shot GCM; void encrypt API cannot fail anyway | dropped (1) |

## KUnit inventory (does lib/crypto KUnit exist?)

Yes for some primitives, no for bare AES modes. `lib/crypto/tests/Makefile:3-21`
builds, when `CONFIG_KUNIT` is on:

- `aes_cbc_macs_kunit.c` (AES-CMAC/XCBC-MAC/CBC-MAC + RFC vectors,
  `tests/aes_cbc_macs_kunit.c:42-197`)
- `aes_ccm_kunit.c` (incl. `test_aes_ccm_data_len_too_large`, lines 266-339,
  which exercises the `data_len` vs `nonce_len` limit in `aes_ccm_init`)
- `aes_gcm_kunit.c` (McGrew–Viega vectors + AEAD template, lines 352-463)
- `blake2s_kunit.c` (all key/hash lengths 0..32 / 1..32, guarded key and
  output buffers, lines 41-116) — **no invalid-length tests**
- `chacha20poly1305_kunit.c` (ChaCha20/XChaCha20-Poly1305 AEAD vectors;
  exercises `chacha_crypt`/`hchacha_block` only indirectly with 20 rounds,
  and only through the AEAD, no standalone ChaCha/HChaCha suite, no 12-round
  or invalid-`nrounds` coverage in lib tests)
- `poly1305_kunit.c` (RFC vectors + all-ones/reduction/split-update carry
  edge cases, lines 78-220 — very thorough)
- blake2b, curve25519, ghash, md5, mldsa, nh, polyval, sha1/224/256/384/512,
  sha3, siphash, sm3 suites.

There is **no** lib KUnit suite for bare AES-ECB, AES-CBC, AES-CBC-CTS,
AES-CTR/XCTR or AES-XTS in this tree. Their only in-lib() coverage is the
FIPS-gated `__init` self-tests in `lib/crypto/aes.c`, all with the single
16-byte AES-128 `fips_test_key`/`fips_test_data` (`lib/crypto/fips-aes.h:7-25`):
ECB (aes.c:814-831), CBC (1024-1044), CBC-CTS (1047-1073, 32 bytes = two
*full* blocks, so `pn_len == 16` only; partial `pn_len` 1..15 untested),
CTR (1180-1200), XTS (1436-1458, one full block, no CTS, no `cont=true`
split), plus CMAC/GCM/CCM one-block tests. Candidate 3 below is nevertheless
dropped as a duplicate.

---

## Candidate 1 — BLAKE2s: `keylen`/`outlen` are trusted blindly (Score 3/5)

### Code (re-read confirmed)

`include/crypto/blake2s.h:64-86`:

```c
static inline void __blake2s_init(struct blake2s_ctx *ctx, size_t outlen,
				  const void *key, size_t keylen)
{
	ctx->h[0] = BLAKE2S_IV0 ^ (0x01010000 | keylen << 8 | outlen);
	...
	ctx->outlen = outlen;
	if (keylen) {
		memcpy(ctx->buf, key, keylen);                              // :82
		memset(&ctx->buf[keylen], 0, BLAKE2S_BLOCK_SIZE - keylen);  // :83
		ctx->buflen = BLAKE2S_BLOCK_SIZE;
	}
}
```

`ctx->buf` is `u8 buf[BLAKE2S_BLOCK_SIZE]` (64) followed by `buflen`/`outlen`
(`include/crypto/blake2s.h:34-42`). The wrappers funnel here with only a
debug-build warning: `blake2s_init_key()` (`:109-116`,
`WARN_ON(IS_ENABLED(DEBUG) && (... keylen > BLAKE2S_KEY_SIZE))`) and the
one-shot `blake2s()` (`:154-167`, same debug-only `WARN_ON`). The unkeyed
`blake2s_init()` (`:95-98`) has **no warning at all**. Finalization copies
the stored length unchecked, `lib/crypto/blake2s.c:144`:

```c
memcpy(out, ctx->h, ctx->outlen);
```

### Concrete inputs

1. `keylen = 33..64` (e.g. `blake2s_init_key(&ctx, 32, key, 40)`): fits
   `buf[64]`, so no crash — but `h[0]` encodes an illegal BLAKE2s parameter
   (`keylen << 8` at `blake2s.h:67`; spec maximum is 32) and the "key block"
   is the 40-byte key zero-padded: silently produces a non-standard hash
   that interoperates with nothing.
2. `keylen = 65..128` (e.g. one-shot `blake2s(key128, 128, data, 0, out, 32)`,
   where `ctx` is a stack struct at `blake2s.h:158`): `memcpy` at :82 writes
   1..64 bytes past `buf[64]`, overwriting `buflen`/`outlen` and whatever
   follows `ctx` on the stack; then `memset(..., 64 - keylen)` at :83 has a
   wrapped `size_t` length (~2^64) and crashes. Memory corruption first,
   crash second — for keylen 65..72 the corruption lands exactly on
   `ctx->buflen`/`outlen` (struct layout `blake2s.h:39-41`), before the
   `ctx->buflen = BLAKE2S_BLOCK_SIZE` store at :84 could restore one field.
3. `outlen = 64` via the completely unwarned `blake2s_init(&ctx, 64)`:
   `blake2s_final(&ctx, out32)` does `memcpy(out, h, 64)` at
   `blake2s.c:144` — writes 32 bytes past a 32-byte output buffer and reads
   `h[8..]` = raw `t[]`/`f[]`/`buf[]` (key/data tail) into the caller's
   buffer. `outlen = 0` silently yields a zero-length "hash".

### Reachability audit (why this is hardening, not a live exploit)

No in-tree caller passes invalid lengths (re-grepped 2026-12-15):
`drivers/char/random.c:691-692` uses constants (32/32) and `:698,:701`
bounds the variable length with `min_t(size_t, len, BLAKE2S_HASH_SIZE)`;
WireGuard (`drivers/net/wireguard/{noise,cookie}.c`) uses compile-time
constants; `lib/crypto/tests/blake2s_kunit.c:52-58,75-115` loops only
`key_len 0..32`, `out_len 1..32`. So today this needs a future/careless
kernel caller; it is not attacker-reachable.

### Proposed fix shape (not applied — report only)

Clamp loudly at the single funnel `__blake2s_init` (like the maintainer's
own suggestion below), which also covers `blake2s_init`:

```c
if (WARN_ON(keylen > BLAKE2S_KEY_SIZE))
	keylen = BLAKE2S_KEY_SIZE;
if (WARN_ON(outlen > BLAKE2S_HASH_SIZE))
	outlen = BLAKE2S_HASH_SIZE;
```

(`outlen == 0` is memory-safe — `memcpy(...,0)` — only semantically wrong;
a `WARN_ON_ONCE(!outlen)` in `blake2s_final` suffices there.)

### Duplicate gate for candidate 1

Partially known, **not implemented, not a dup of any patch**: lore
2026-04-14/15, Thorsten Blum "[PATCH 2/2] crypto: blake2s - use
memcpy_and_pad in __blake2s_init" (and blake2b 1/2). Eric Biggers replied
(2026-04-15, msg `20260415173759.GA3142@quark`): "nothing stops
__blake2s_init() or blake2s_init_key() from being called with keylen >
BLAKE2S_BLOCK_SIZE... As for keylen > BLAKE2S_KEY_SIZE, that would be a
usage error... It certainly shouldn't be silently truncated... If we add
the truncation, it should at least be noisy: `if (WARN_ON(keylen >
BLAKE2S_KEY_SIZE)) keylen = BLAKE2S_KEY_SIZE;`" The memcpy_and_pad patch
was dropped on readability grounds; the suggested clamp was never merged —
this tree (2026-12-07) still has the raw `memcpy`/`memset` at
`blake2s.h:82-83` (re-read confirmed). No implementing patch found on
lore/Patchwork (log below). Novelty is therefore low-medium: expect "yes,
please send it" rather than a fight, but credit/coordination with that
thread is needed.

### Score: 3/5

Realness 4 (confirmed OOB write on misuse), reachability today 0/5
(no caller), mergeability 3 (maintainer-endorsed shape, but his
"crash is better than truncation" stance may make him prefer `BUG_ON`
or nothing), KUnit feasibility 4: `blake2s_kunit` exists and already has
`alloc_guarded_buf` helpers (`tests/blake2s_kunit.c:72,105`,
`tests/test-utils.h`); add cases `keylen=33,64,65,128` expecting the
clamped-to-32 hash and `outlen=64` into a 32-byte guarded buffer
expecting only 32 bytes written. Caveat: the `WARN_ON` splat during the
test needs the test to tolerate/expect it (upstream KUnit configs that
fail on warnings would need `KUNIT_EXPECT` suppression handling), which
costs one point.

## Candidate 2 — ChaCha `nrounds`: generic warns, MIPS asm hangs (Score 2/5)

### Code (re-read confirmed)

Generic core `lib/crypto/chacha-block-generic.c:16-24` only warns:
`WARN_ON_ONCE(nrounds != 20 && nrounds != 12)` (:22), then loops
`for (i = 0; i < nrounds; i += 2)` (:24). Consequences differ by backend:

- Generic with `nrounds=8`: silently does ChaCha8 (the header
  `include/crypto/chacha.h:10-12` says only 20/12 are allowed, so this is
  an unsupported variant sneaking through). With `nrounds=7`: 4 iterations
  = 8 effective rounds. With `nrounds<=0`: zero iterations, keystream =
  `state+state` — a catastrophic but silent output.
- MIPS asm `lib/crypto/mips/chacha-core.S:258-268` is a do-while:
  `addiu $at,-2` ... `bnez $at,.Loop_chacha_xor_rounds`, entered
  unconditionally after the `bytes==0` early-out (:209-210); the glue
  `lib/crypto/mips/chacha.h:16-31` passes `nrounds` straight through
  (only the length is chunked to 1 GiB). For **odd** `nrounds` (7, 13)
  the counter stays odd forever — infinite loop. For `nrounds=0` (or
  negative, as unsigned) it decrements by 2 through 2^31 values before
  hitting 0 — effectively a hang. Concrete trigger:
  `chacha_crypt(&state, dst, src, 64, 7)` on MIPS never returns; the
  same call via the generic backend returns an 8-round keystream.
- x86/arm64/arm/powerpc/riscv glue (`lib/crypto/x86/chacha.h:52-125`,
  `arm64/chacha.h:38-59`, `arm/chacha.h:37-62`, `powerpc/chacha.h:32-47`,
  `riscv/chacha.h:21-43`) likewise forwards `nrounds` to asm unsanitized.

### Reachability

None in-tree: `crypto/chacha.c:39,45` hard-codes 20/12 in setkey,
`lib/crypto/chacha20poly1305.c:46` passes 20 to `hchacha_block`, and
`include/crypto/chacha.h:42-46` fixes `chacha20_block` at 20.
`chacha_crypt`/`hchacha_block` are `EXPORT_SYMBOL_GPL`
(`lib/crypto/chacha.c:41-53`), i.e. trusted kernel callers only.

### Proposed fix shape

Sanitize once at the lib entry points in `lib/crypto/chacha.c:41-53`,
before arch dispatch (fixes every backend incl. MIPS asm):

```c
if (WARN_ON_ONCE(nrounds != 20 && nrounds != 12))
	nrounds = 20;
```

### Duplicate gate for candidate 2

No patch found implementing this. Adjacent lore: "[PATCH] lib/crypto:
x86/chacha: Eliminate more never-taken branches" (Eric Biggers,
2026-11-04, msg `20261104225526.68557-1-ebiggers@kernel.org`) removes
never-taken *length* branches in x86 asm — it assumes valid rounds
rather than validating them, and signals the maintainer's preference for
deleting defensive branches in this hot path. "[PATCH 2/2] lib/crypto:
mips/chacha: Handle lengths of 2 GiB or more" (2026-10-14) is the length
chunking already present at `mips/chacha.h:20-30`, unrelated to rounds.
Patchwork (linux-crypto proj. 151) query "chacha nrounds": no results.
Syzbot fixed-list full-text search: no ChaCha bug title (see log).

### Score: 2/5

Realness 3 (MIPS hang is real code behaviour for invalid input),
reachability 0 (constants only), mergeability 2 (one predictable branch
in `chacha_crypt`, but runs against the maintainer's documented
20/12-only contract and branch-elimination direction — expect
"documented caller contract, WONTFIX" unless framed as MIPS hang
prevention), KUnit feasibility 2 (no standalone ChaCha suite exists;
the MIPS asm is not exercised by x86 KUnit at all; a generic-clamp test
would need a new suite and WARN-splat tolerance). Include only if
bundled with candidate 1 as a "lib/crypto input validation" series.

## Dropped candidates (duplicate gate)

### Dropped #3 — lib KUnit for AES ECB/CBC/CTR/XTS/CBC-CTS

The coverage gap is genuine in this tree (see inventory above: FIPS
__init tests are 16-byte AES-128 single-block; CBC-CTS FIPS test uses
`pn_len == 16` only; no 192/256-bit, CTS-partial, or `cont=true` cases).
**But it is already submitted**: lore series by Eric Biggers,
2026-11-16 — "[PATCH 1/7] lib/crypto: tests: Add skcipher-test-template.h
and gen-skcipher-testvecs.py", "[PATCH 4/7] ... Add KUnit test suite for
AES-CBC-CTS", "[PATCH 7/7] ... Add KUnit test suite for AES-XTS" (plus
the intermediate ECB/CBC/CTR suites in the same series). No Patchwork
entries were found under linux-crypto (151) for "aes_cbc_cts KUnit"
(empty result), consistent with lore-only posting. Per the hard gate
this is a duplicate: **dropped**, would-be score 3/5. Revisit only the
residual FIPS-__init gaps if that series stalls — KUnit would supersede
them anyway.

### Dropped #4 — AES-GCM/CCM encrypt-side length limits are WARN-only

`lib/crypto/aes.c:1659-1677` `aes_gcm_encrypt_final` only
`WARN_ON_ONCE`s `ad_len > AES_GCM_MAX_AD_LEN (2^61-1)` /
`data_len > AES_GCM_MAX_DATA_LEN (2^36-32)` (:1654-1664) and then encodes
`ad_len*8`/`data_len*8` into the GHASH tail (:1669-1670), which wraps
mod 2^64, while `aes_gcm_decrypt_final` (:1679-1704) returns `-EBADMSG`.
Same asymmetry in CCM: `aes_ccm_encrypt_final` (:2009-2018) WARN-only
vs `aes_ccm_decrypt_final` (:2020-2040) `-EBADMSG` on length mismatch.
Concrete exceedance: one-shot `aes_gcm_encrypt(dst, src, 1ULL<<36, ...)`
(void API, `include/crypto/aes-gcm.h:119-121`) silently wraps the 32-bit
counter (`aes.c:1600-1601` `be32_add_cpu`) — keystream reuse — and emits
a tag for a wrapped length. **Dropped**: (a) unreachable via the crypto
API caller `crypto/aes.c:779-781`, whose `req->cryptlen`/`assoclen` are
`unsigned int` (< 4 GiB ≪ 2^36); (b) the headers assign the limit to the
caller (`aes-gcm.h:204-205,220-221`; `aes-ccm.h:226-227`); (c) lore
"[PATCH 03/11] lib/crypto: aes-gcm: Add one-shot AES-GCM arch hooks"
(Eric Biggers, 2026-11-29, msg `20261129200245.146503-4-...`) already
adds `WARN_ON_ONCE((u64)ad_len > AES_GCM_MAX_AD_LEN)` /
`WARN_ON_ONCE((u64)data_len > AES_GCM_MAX_DATA_LEN)` to the one-shot
encrypt path — WARN-only is the maintainer's chosen semantics for the
void encrypt API. Would-be score 1/5.

## Checked and rejected (not bugs)

- **Poly1305 buffering/final** (`lib/crypto/poly1305.c:37-83`): `buflen`
  invariant 0..15 holds through update; final at `buflen==15` writes the
  `0x01` at `buf[15]`, `memset` length 0 — correct. x86 `poly1305_emit_avx`
  needs no FPU section: the asm (`x86/poly1305-x86_64-cryptogams.pl:1459-1512`)
  is GP-register code that branches on `is_base2_26` (:1461). KUnit
  split-update/all-ones tests (above) already cover the arch
  base-conversion corners.
- **BLAKE2s update with keyed `buflen==64`** (`blake2s.c:111-133`):
  `fill==0`, compresses the key block with inc=64, correct.
- **AES-CBC-CTS `len<16` precompute** (`aes.c:943-954`): `pn_offset`/
  `pn_len` are computed before the `WARN_ON_ONCE(len < AES_BLOCK_SIZE)`
  return, including `len==0` wraparound (`round_down(SIZE_MAX,16)`);
  values are unused after the return — ugly, not exploitable.
- **AES-CTR counter-overflow glue**: RISC-V chunks to
  `round_down(S32_MAX, 32*AES_BLOCK_SIZE)` before the `u32 nblocks`
  assumption (`riscv/aes.h:215-231` vs `:179-181`); x86 splits at the
  64-bit wrap (`x86/aes.h:265-284`) and its s64 asm entry
  (`x86/aes.h:214-224`) is unreachable beyond 8 EiB. CCM/GCM counter
  widths stay within their `inc_be128_ctr` semantics given the
  `aes_ccm_init` `data_len` check (`aes.c:1806-1808`, KUnit-tested).
- **CRC32 ARM glue** (named in scope; lives in `lib/crc/arm/crc32.h`,
  no crc32 exists under `lib/crypto/`): PMULL path requires
  `len >= PMULL_MIN_LEN + 15` and processes `round_down(len,16)` after
  alignment (`lib/crc/arm/crc32.h:31-50`); the `u32 len` asm parameter
  cannot truncate on ARM32 where `size_t` is 32-bit. No finding.
- **AES ECB/CBC non-multiple lengths** already hardened in-lib:
  `WARN_ON_ONCE` + `round_down` (`aes.c:780-811,861-917`); XTS/CTS
  `len < 16` returns after WARN (`aes.c:953-954,991-992,1407-1408`).

## Duplicate-search log (hard gate, 2026-12-15)

Methods note: `websearch` failed (HTTP 402) and direct `webfetch` to
lore/patchwork hit the Anubis bot wall; searches below were run in the
real browser (lore passes its proof-of-work there). Patchwork was queried
via its REST API from the browser with `project=151` (Linux Crypto).

Lore (`lore.kernel.org/all/?q=...`, browser, 2026-12-15):

| Query | Relevant hits | Effect |
|---|---|---|
| `"blake2s_init_key"`, `"blake2s" "outlen" validation` | Blum memcpy_and_pad series + Biggers replies (Apr 2026); Biggers blake2s doc/rename series (2025) | Candidate 1 partially known; clamp unimplemented → kept, score capped at 3 |
| `"chacha_permute" nrounds`, `"chacha_crypt" "nrounds"` | Biggers x86/chacha never-taken-branches (2026-11-04); Adiantum/chacha consolidation threads | No nrounds-validation patch → candidate 2 kept at 2/5 |
| `"aes_gcm_encrypt_final"`, `"AES_GCM_MAX_DATA_LEN"` | Biggers "[03/11] aes-gcm: Add one-shot AES-GCM arch hooks" (2026-11-29) adding one-shot WARN_ON_ONCEs | Candidate 4 dropped as dup/intentional |
| `"lib/crypto" KUnit "aes_cbc_cts"`, `"aes_xts_encrypt" KUnit` | Biggers 2026-11-16 series 1/7..7/7 (skcipher template, CBC-CTS 4/7, XTS 7/7) | Candidate 3 dropped as dup |
| `"chacha_crypt_mips" nrounds` | Kukharenko MIPS ≥2 GiB length patch (2026-10-14) only | Already in tree (chunking); no rounds fix |
| `"aes_ccm_encrypt_final"`, `"aes_fips_test" 192`, `"aes_ctr_riscv" overflow` | Zeroizing/CCM-lib series; no results; riscv aes-ctr migration patches (Sep 2026, in tree) | No dup for remaining items |

Patchwork (`patchwork.kernel.org/api/patches/?project=151&q=...`, browser):
`blake2s keylen` → [], `blake2s outlen` → [], `chacha nrounds` → [],
`aes_gcm_encrypt_final` → [], `aes_cbc_cts KUnit` → [],
`aes_xts_encrypt KUnit` → [], `__blake2s_init` → [null subject]
(inconclusive single entry; the lore thread above is authoritative).

Syzbot (`syzkaller.appspot.com/upstream/fixed`, full 8,252,749-byte page
fetched in browser and substring-searched): no `blake2s` or `aes_gcm`
bug titles; `chacha` hits were hash substrings only; one fixed title
"KMSAN: uninit-value in poly1305_blocks" exists (arch asm uninit read,
unrelated to candidates 1-2, already fixed upstream). The
`/upstream/open` and `/upstream/wontfix` fetches returned 19-byte stubs,
so **syzbot open-bug status is UNVERIFIED** for blake2s/chacha; the
fixed-list evidence plus zero in-tree reachability makes a live syzbot
bug for candidates 1-2 unlikely.

## Method / scope compliance

Files read in full or in relevant part: `lib/crypto/{aes,chacha,
chacha-block-generic,poly1305,blake2s}.c`, arch headers for
x86/arm/arm64/mips/powerpc/riscv/s390/sparc (aes/chacha/poly1305/blake2s
glue), `lib/crypto/tests/{Makefile,blake2s_kunit,poly1305_kunit,
aes_gcm_kunit,aes_ccm_kunit,aes_cbc_macs_kunit}.c`, headers
`include/crypto/{blake2s,chacha,poly1305,aes,aes-gcm,aes-ccm,aes-xts,
aes-cbc,aes-cbc-macs,xts}.h`; caller reachability greps in
`crypto/{aes,chacha}.c`, `drivers/char/random.c`,
`drivers/net/wireguard/`, `kernel/bpf/crypto.c`; spot-check of
`lib/crc/arm/crc32.h`. No kernel build or execution (per instructions);
every cited line was re-read at the cited location after drafting.
Only this report was written (`findings8/libcrypto-hunt.md`); the kernel
tree was not modified.