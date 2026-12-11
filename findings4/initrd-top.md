# Initramfs top candidate — verification of C1 vs C2

Date: 2026-12-11. Tree: `D:\bugs-in-linux\linux` (read-only).
Prior hunt: `findings3/initrd-hunt.md` C1/C2. This file re-verifies both
line-by-line and picks **C2 as the top (submittable) candidate**; C1 is a
verified runner-up for a separate follow-up patch (reasons in §5).

Scope read in full: `init/initramfs.c`, `init/initramfs_test.c`,
`lib/decompress_inflate.c`, `lib/decompress.c`,
`include/linux/decompress/generic.h`; sibling `pos` handling in
`lib/decompress_unxz.c`, `lib/decompress_unzstd.c`,
`lib/decompress_bunzip2.c`, `lib/decompress_unlzma.c`;
error-return handling in `unpack_initramfs` (`init/initramfs.c:722-745`)
and indirect downstream in `init/main.c:1697`. No build/run performed.

Threat-model caveat (from prior hunt, still applies): a fully
attacker-controlled initrd can already place an arbitrary `/init`.
Both candidates are filed as integrity/memory-safety bugs on
*corrupt/truncated* inputs (bit-rot, partial transfer), not as
privilege-escalation from a hostile archive author.

---

## 1. Verdict

| | C1 uncompressed mid-entry truncation silently accepted | C2 gzip `pos = end + 8` overshoot → `len` underflow |
|---|---|---|
| Mechanism verified? | Yes (§2) | Yes (§3) |
| Bug certainty | High, but fix touches a *leniency policy* surface | **Highest: violates the documented `posp` contract for every valid-input class; no legitimate input is affected by the fix** |
| Deterministic boot signature | Yes (silent zero-filled file) | Timeout-distinguishable (hang/fault vs immediate error); exact endpoint garbage-dependent (honest caveat §4) |
| Fix blast radius | Small, but must preserve empty-archive `Start`, no-trailer `Reset`, oversize-skip `Start` | **Caller check only: no valid stream (incl. concatenated archives) changes behaviour** |
| Mergeability | 3–4/5, needs a policy conversation | **4/5, mechanical bounds check** |

**Top candidate: C2.** C1 is not dropped as a bug; it is deferred
because it needs one maintainer policy decision (how much EOF leniency
to keep) that C2 does not.

## 2. C1 re-verification (runner-up, mechanism confirmed)

EOF handling in the uncompressed path, step by step:

- `write_buffer()` (`init/initramfs.c:475-483`) runs FSM actions until
  one returns non-zero, then returns `len - byte_count`.
- The three "need more data" returns are `do_collect` (`:282-283`,
  `remains != 0`), `do_skip` (`:324-326`,
  `this_header + byte_count < next_header`) and `do_copy`
  (`:437-442`, `byte_count < body_len`).
- Back in `unpack_to_rootfs`, the uncompressed branch (`:544-549`)
  does `buf += written; len -= written;` — `written` from
  `write_buffer` is a `long` bounded by the `unsigned long len`
  passed in, so no underflow here — and the `while (!message && len)`
  loop (`:542`) exits with `len == 0`, returning `message` (NULL if
  unset) at `:581` **with no final FSM state check**.
- Terminal states at clean EOF are `Reset` (complete entries, with
  or without `TRAILER!!!`: `do_name`/`do_symlink` set
  `next_state = Reset` at `:374`/`:460`, `do_skip` transitions there,
  `do_reset` at `:334-341` eats zero padding) or `Start` (empty
  archive — loop never runs — and oversize-entry skips, §5). States
  `Collect` (partial header/name/symlink), `CopyFile` (partial data)
  and `SkipIt` (partial skipped body) at EOF therefore mean
  "truncated mid-entry" and are silently accepted today.
- Worst case is `CopyFile`: `do_name` pre-truncates the new file to
  the declared `body_len` (`vfs_truncate`, `:403-404`), `do_copy`
  writes the partial bytes (`:438`) and waits; at EOF the file keeps
  its full declared size with a zero-filled tail. Silent data
  corruption, not just a missing file.
- Differential proof: the *same* truncated payload delivered
  compressed **is** rejected at `:571-572`
  (`state != Reset` → `error("junk at the end of compressed archive")`).
  Compressed and uncompressed handling of one condition disagree.

Intentional leniency that any C1 fix must preserve (all verified in
tree): missing `TRAILER!!!` after complete entries is accepted by
design — comment at `:578` ("without optional TRAILER!!!") and
`initramfs_test_data`/`_hardlink`/`_many` all expect NULL error with
no trailer (`init/initramfs_test.c:237-238, 348-349, 391-392`);
empty built-in archive (`__initramfs_size == 0`, `:725`) must
succeed from initial `Start`; oversize-name entries are *skipped
successfully* (`init/initramfs_test.c:499-501`).

## 3. C2 re-verification (top candidate)

### 3.1 The overshoot, line by line

`__gunzip` (`lib/decompress_inflate.c:42-47`) is called for
initramfs with a complete in-memory buffer and `fill = NULL`
(`init/initramfs.c:561-562`):

1. Header check requires only `len >= 10` and the magic
   (`lib/decompress_inflate.c:101-107`); optional filename skipped
   byte-wise with an `avail_in == 0` guard (`:115-128`).
2. Raw inflate is initialised (`zlib_inflateInit2(strm, -MAX_WBITS)`,
   `:133`) — i.e. the gzip wrapper, not zlib, owns the 10-byte
   header and the 8-byte CRC32+ISIZE trailer.
3. The inflate loop (`:144-178`) flushes output through the caller's
   `flush` (`:159-168`) and stops at `Z_STREAM_END` (`:171-173`).
   At that moment `strm->next_in` points just past the last deflate
   byte and `strm->avail_in` is the number of *remaining* input
   bytes (trailer + any concatenated next archive).
4. Unconditionally afterwards (`:181-183`):
   `*pos = strm->next_in - zbuf + 8;` — comment "add + 8 to skip
   over trailer". **Nothing checks that 8 trailer bytes exist.**
   The CRC/ISIZE themselves are never read or verified (separable,
   preboot-sensitive question; not part of this fix).

Arithmetic for the crafted cases (single-buffer call, `L` = whole
initrd length at this call):

- trailer absent: consumed `= L`, `*pos = L + 8` → overshoot 8.
- `t` trailer bytes present (`1 <= t <= 7`): `*pos = L + (8 - t)`.
- trailer complete: `*pos = L` exactly; concatenated archive after
  the trailer is correctly pointed at. **This is the behaviour the
  fix must not disturb.**

This violates the API contract in
`include/linux/decompress/generic.h:17-18` ("input position
(number of bytes read) will be returned here") — a value larger
than the input length is not "bytes read". Sibling wrappers never
fabricate bytes: xz accumulates only consumed `b.in_pos`
(`lib/decompress_unxz.c:353-354`), zstd only consumed `in.pos`
(`lib/decompress_unzstd.c:318-319`) and explicitly errors on
truncation (`"ZSTD-compressed data is truncated"`, `:295`),
bunzip2 reports `bd->inbufPos` (`lib/decompress_bunzip2.c:740`,
bounded by `inbufCount`), lzma reports `rc.ptr - rc.buffer`
(`lib/decompress_unlzma.c:656`). gzip is the sole outlier, and it
is also the only wrapper whose truncated-input condition is
*success* (`rc = 0`) rather than an error.

### 3.2 Integer types/sizes through the caller (mocked-length trace)

- `unpack_to_rootfs(char *buf, unsigned long len)`
  (`init/initramfs.c:521`); `len` is `unsigned long` (64-bit here).
- `decompress_method(buf, len, …)` (`:558`): `len` converts
  `unsigned long → long` (`lib/decompress.c:63-64`); only the
  `len < 2` magic check happens there (`:68-72`).
- `decompress(buf, len, NULL, flush_buffer, NULL, &my_inptr, error)`
  (`:561-562`): function type is `decompress_fn` with `long len`
  and `long *posp` (`include/linux/decompress/generic.h:5-10`).
  `my_inptr` is `static unsigned long` (`init/initramfs.c:508`)
  passed as `long *` — same size/representation on all supported
  targets, and the gunzip store writes a `long` bit pattern into
  it. Lengths above `LONG_MAX` would truncate in the
  `unsigned long → long` conversion of `len`, but a physically
  present initrd cannot approach that; not part of this bug.
- `flush_buffer(void *, unsigned long)` returns `origLen`
  unconditionally (`:485-505`); gunzip compares it against the
  flushed count (`lib/decompress_inflate.c:161`), which passes.
  `write_buffer` returns `long len - byte_count` (`:482`) with
  `byte_count` an `unsigned long` global (`:238`) — bounded by
  its input, no underflow on this side.
- Back in the caller, after the call:
  `this_header = saved_offset + my_inptr; buf += my_inptr;
  len -= my_inptr;` (`:573-575`) with **no validation**.
  For the no-trailer case, `len` (unsigned long) becomes
  `L - (L + 8) = 2^64 - 8` and `buf` points 8 bytes past the
  logical end. The loop condition `while (!message && len)`
  (`:542`) is still true **iff no error was set** — which is why
  the crafted payload must end in FSM `Reset` (§4): with
  `state != Reset`, `:571-572` sets `message` and the underflowed
  arithmetic is never dereferenced. Precondition noted in the
  prior hunt and confirmed here.
- Secondary wart (same fix site): `my_inptr` is never reset
  between archives/iterations (`:508`, reset block `:539-541`
  covers only `state/this_header/message`). On gunzip error paths
  that `goto gunzip_5` before `:183` (e.g. filename overflow,
  `:122-125`), `*pos` is stale from a previous archive; the
  arithmetic at `:573-575` is then garbage, though normally
  masked because `res != 0` already set `message` (`:563-564`).

Next loop iteration dereferences the wild `buf` at `:544`
(`*buf == '0'`) and `:551` (`!*buf`). In QEMU the first bytes are
inside the page-rounded reserved initrd region
(`reserve_initrd_mem` rounds up, `:635-637`), so the read itself
usually doesn't fault immediately; the `!*buf` branch
(`:551-555`) then walks byte-by-byte through RAM with
`len ≈ 2^64`, until it hits non-zero garbage (→ attempted
decompress → some error) or an unmapped hole (→ paging fault).
Endpoint is garbage/layout-dependent: hang, fault, or a late
garbage-driven error — but never the clean immediate error a
validating caller produces. This non-determinism is stated
honestly in §4 rather than claiming a guaranteed crash.

## 4. Crafted trigger (C2) and expected signatures

Host-side construction (python3, exact bytes):

```python
import zlib, struct

def hdr(ino, mode, nlink, mtime, fsize, namesize):
    return b"070701" + b"".join(b"%08x" % v for v in [
        ino, mode, 0, 0, nlink, mtime, fsize, 1, 1, 0, 0, namesize, 0])

def pad4(b):                      # pad to 4-byte boundary (absolute off)
    return b + b"\0" * ((-len(b)) % 4)

script = b"#!/bin/sh\necho MARKER_INIT_RAN\npoweroff -f\n"
# entry 1: REG "init", mode 0x81ed = REG|0755, namesize 5 ("init\0")
e1 = pad4(hdr(1, 0x81ed, 1, 1, len(script), 5) + b"init\0")
e1 = pad4(e1 + script)
# entry 2: TRAILER!!! (all other fields 0), namesize 11
e2 = pad4(hdr(0, 0, 1, 0, 0, 11) + b"TRAILER!!!\0")
payload = e1 + e2                # ends in state Reset; no trailing junk

co = zlib.compressobj(6, zlib.DEFLATED, -15)
deflate = co.compress(payload) + co.flush()

gzip_hdr = bytes.fromhex("1f8b0800" "00000000" "00ff")   # 10 bytes, FLG=0
crafted  = gzip_hdr + deflate    # <-- 8-byte trailer OMITTED
valid    = crafted + struct.pack("<II", zlib.crc32(payload) & 0xffffffff,
                                 len(payload) & 0xffffffff)
open("crafted-notrailer.gz", "wb").write(crafted)
open("valid.gz", "wb").write(valid)
```

Variants: append the first `t` (1..7) bytes of the valid trailer
for overshoot `8 - t`. The trailer entry is load-bearing: it puts
the FSM in `Reset` so no error is pending at `:571` and the
underflowed `len` is actually used, per §3.2.

Boot (x86_64, `CONFIG_BLK_DEV_INITRD=y`, `CONFIG_DECOMPRESS_GZIP=y`,
`CONFIG_BLK_DEV_RAM=n` so the external-initrd error path is the
printk at `init/initramfs.c:742`, not the `/initrd.image`
fallback at `:739-740`):

```
qemu-system-x86_64 -kernel bzImage -initrd crafted-notrailer.gz \
    -append "console=ttyS0" -nographic -no-reboot -m 512
```

Expected serial difference:

- **Baseline (HEAD):** `Unpacking initramfs...` (`:735`), then
  nothing clean — hang in the `:551-555` zero-walk or a paging
  fault, timeout-distinguishable; `MARKER_INIT_RAN` never prints.
  (A late garbage-driven `"Initramfs unpacking failed: …"` is
  possible on some layouts; the *absence of an immediate,
  deterministic error* is the defect.)
- **Patched, external initrd:** immediate
  `Initramfs unpacking failed: truncated gzip trailer`
  (wrapper-set message wins, `error()` is first-wins at `:66-70`)
  or `… decompressor returned invalid position` (caller-set),
  printed at `:742`. Note the payload's files were already
  extracted via `flush_buffer` before the trailer check, and the
  external error path does **not** roll back or panic
  (`:737-745` returns normally; cf. the retained-file behaviour
  documented in `init/initramfs_test.c:305-310`), so boot then
  proceeds to run `/init` → `MARKER_INIT_RAN`. The marker prints
  *after* the error line — that ordering is the clean signature.
- **Patched, built-in initramfs:** `unpack_initramfs` panics via
  `panic_show_mem("%s", err)` (`:726-727`) with the same message;
  `/init` never runs. This is the intended strict behaviour for
  kernel-generated archives (always well-formed).
- If the initrd had contained no `/init` at all, both patched
  paths above (external) end at the generic
  `panic("No working init found…")` in `init/main.c:1697` —
  included here because the task asked what the downstream
  error handling *should* produce: loud error first, existing
  no-init panic only if no init exists. There is no
  `unpack_to_rootfs` handling in `init/do_mounts.c`; all
  return-value handling is in `unpack_initramfs` above.

Deterministic unit-level variant for CI: a KUnit case calling
`unpack_to_rootfs()` on the crafted bytes (exact-size
`kmalloc`'d buffer) must return non-NULL promptly when patched;
on HEAD it walks out of bounds (KASAN-observable on exact
allocations, modulo slab size-class slack — the return-value
assertion is the portable check, not the splat).

## 5. Fix sketch (C2), placement, and why C1 is second

**Patch 1 — caller validation (mergeable core, `init/initramfs.c`
only).** Reset and validate `my_inptr` around the decompress
call, rejecting `pos < 0` / `pos > len` *before* the
`buf`/`len` adjustment at `:573-575`:

```c
my_inptr = 0;   /* before the decompress() call at :561 */
...
if (my_inptr > len) {         /* unsigned: also catches negative long pos */
    error("decompressor returned invalid position");
    break;
}
```

This preserves every valid case by construction (validated
trailer-complete and concatenated streams have `pos <= len`,
§3.1) and hardens all decompressors against the same class of
bug, matching the `generic.h` contract. It is the one-line-class
bounds check a maintainer can take without touching preboot code.

**Patch 2 — wrapper root cause (`lib/decompress_inflate.c`,
optional companion).** At `Z_STREAM_END` (`:171-173`), only skip
the trailer when `strm->avail_in >= 8`; otherwise
`error("truncated gzip trailer")`, set `rc = -1`, and report the
consumed position without the `+8`. Scope caveat for review:
in streaming `fill()` mode (preboot, `buf == NULL`) the trailer
may legitimately straddle the next fill chunk, so the
availability check should be applied in the single-shot case
where the caller supplied the whole buffer (the
`unpack_to_rootfs` usage, `fill == NULL` → `nofill` at `:94-95`);
Patch 1 alone is sufficient for initramfs and carries none of
that risk. CRC/ISIZE verification remains out of scope.

Sibling consistency: zstd already returns
`"ZSTD-compressed data is truncated"` for exactly this condition
(`lib/decompress_unzstd.c:295`); xz's `in_used` can only equal
bytes actually consumed (§3.1). The fix makes gzip's *failure
mode* match its siblings instead of inventing new semantics.

**Why C1 is not the top submission** (mechanism in §2 stands):
its fix — reject EOF states other than `Reset`/`Start` before
`dir_utime()` at `:577` — must simultaneously preserve three
deliberate leniencies (no-trailer `Reset`, empty-archive `Start`,
oversize-skip `Start` via the stale-`next_state` paths in
`do_header`, prior hunt C4). That is a policy-visible change a
maintainer may want to discuss (e.g. whether a sole
oversize-skipped entry ending in `Start` should stay accepted),
and its external-initrd benefit is a warning print (`:742`)
with partial files retained — valuable, but a judgement call.
C2 needs no such call. Recommend: submit C2 first; C1 (+ its
KUnit truncated-header/name/data cases, preserving the §2
leniencies) as a separate follow-up patch.

## 6. Duplicate check

Online dedup attempted 2026-12-11, methods and outcomes:

- `websearch` (4 queries: lore/truncation, `my_inptr`, gzip
  trailer `pos`, syzbot initrd): HTTP 402 failures.
- lore.kernel.org and patchwork.kernel.org and git.kernel.org:
  Anubis bot wall on every query URL tried.
- DuckDuckGo: bot-challenge page. Bing `site:lore.kernel.org`
  queries: no lore results returned (irrelevant hits only).
- marc.info linux-kernel list search (body/subject for
  `unpack_to_rootfs truncated`, `decompress_inflate trailer`):
  no relevant hit (search semantics returned unrelated mail).
- syzbot dashboard: loads; there is no `initramfs` subsystem
  view (`/upstream/s/initramfs` → HTTP 400) and no initramfs
  bug appeared on the open-bugs listing inspected.

Local-tree dedup: HEAD still contains both defects at the lines
cited; `init/initramfs_test.c` has no truncated-stream or
truncated-entry case (suite list at `:553-563`), and the
2024 ddiss hardening series present in-tree (nulterm checks,
`hex2bin`, PATH_MAX skip — see test comments at `:156-160`,
`:314-317`) does not overlap C1/C2.

**Conclusion: no existing patch found, but online dedup is
inconclusive** (bot walls/402 above). Before posting, re-run a
manual lore search for `unpack_to_rootfs`, `my_inptr`,
`truncated gzip trailer`, `decompress_inflate pos`; if a patch
for either candidate already exists, drop this candidate and
cite that URL instead. No URL is claimed here because none was
verifiable.

## 7. Mergeability / upstream-intent check

- Is mid-entry truncation *documented* accepted behaviour?
  Searched `init/` and
  `Documentation/filesystems/ramfs-rootfs-initramfs.rst`: the
  only EOF leniency anywhere is the *optional trailer after
  complete entries* (`init/initramfs.c:578`, tests in §2). No
  comment or doc accepts a partial header/name/data byte
  stream. For C2, no doc accepts `pos > len`; `generic.h:17-18`
  states the opposite.
- Maintenance reality: `init/initramfs.c` has no dedicated
  `MAINTAINERS` entry (grep found none) and is touched rarely,
  mostly by AKPM-style hardening series (the in-tree ddiss tests
  are the recent model). That history favours exactly this
  shape: tiny bounds check + KUnit case, no behaviour change
  for valid archives. C2 fits that shape in one file; C1 fits
  it in one file plus a semantics discussion (§5).
- Preboot exposure is the main review risk for Patch 2 only;
  Patch 1 (`init/initramfs.c`) cannot affect preboot paths.
  Recommend sending Patch 1 (± Patch 2 scoped per §5) as the
  submission, with the §4 generator in the commit message /
  cover letter.

## 8. Bottom line

C2 survives verification as a contract-violating overshoot with
a zero-risk caller-side fix; C1 survives as a real silent-
acceptance bug but is second in line. Neither is dropped as
invalid; online duplicate status is inconclusive per §6 and
must be re-checked on lore before posting.
