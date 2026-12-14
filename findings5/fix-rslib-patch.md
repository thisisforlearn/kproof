# rslib prim hang — patch implementation (2026-12-14)

Deliverable: `patches/lib-rslib-prim-fix.patch` (7 insertions, 1 file).
Kernel at `linux/` was not modified; validation was by edited copy in
scratch plus `git apply --check` / checkpatch / send-email dry-run only.
No build/run, commit, or push. Scratch (`artifacts\tmp-rslibfix\`) removed
after validation.

## 1. Hang mechanism, re-verified (original line numbers)

`linux/lib/reed_solomon/reed_solomon.c`:

- `codec_init()`: `rs->nn = (1 << symsize) - 1;` (line 83),
  `rs->prim = prim;` (line 85).
- Galois tables are built from `gfpoly`/`gffunc` (lines 104–123); a
  non-primitive field polynomial exits via `goto err` at lines 124–126.
  For the reported case `gfpoly = 0x11d`, `symsize = 8` that check passes.
- The hang is lines 128–131:

  ```c
  /* Find prim-th root of 1, used in decoding */
  for(iprim = 1; (iprim % prim) != 0; iprim += rs->nn);
  /* prim-th root of 1, index form */
  rs->iprim = iprim / prim;
  ```

  So it needs the least `1 + k*nn` divisible by `prim`; then
  `iprim / prim` is the inverse of `prim` modulo `nn` (equivalently,
  alpha-to-the-prim must be a primitive element of the field
  multiplicative group of order `nn`). `rs->iprim` is later used as the
  decode stride (`lib/reed_solomon/decode_rs.c:200`).
- Existing sanity checks in `init_rs_internal()` (lines 221–229) only
  bound `symsize >= 1`, `fcr`/`prim`/`nroots` to `< (1<<symsize)`, and
  `prim > 0`. They pass `init_rs_gfp(8, 0x11d, 0, 5, 2, GFP_KERNEL)`.
- `init_rs_internal()` takes `rslistlock` at line 241 and creates the
  codec at line 266, i.e. `codec_init()` (and the spinning loop) runs
  under the lock; the unlock is line 272. A hang therefore also blocks
  later `init_rs`/`free_rs` users of the same mutex
  (`free_rs()` locks it at line 184).

Proof sketch: loop values are `1 + k*nn`, `k = 0, 1, ...`. The exit
condition `prim | (1 + k*nn)` is the congruence `k*nn ≡ -1 (mod prim)`,
solvable iff `gcd(prim, nn) = 1`. If `d = gcd(prim, nn) > 1`, every step
adds a multiple of `d`, so `iprim ≡ 1 (mod d)` is a loop invariant and
`iprim` can never be `0 (mod prim)`. For `symsize = 8`, `nn = 255` and
`prim = 5`: `255 ≡ 0 (mod 5)`, so `iprim % 5 == 1` for every iteration.
(In C the unbounded signed `iprim` would eventually overflow too; in
practice the thread spins holding the mutex until killed/watchdog.)

Bounded emulation (perl, scratch, exact loop arithmetic): over 10000
steps for `prim = 5`, the only residue seen is `1`; no term within
`2*prim + 10` steps for gcd > 1 cases (`prim` = 3, 5, 15, 17, 51, 85,
255 at `symsize = 8`), while coprime cases terminate (`prim = 11`: 5
steps). Exhaustive check for `symsize` 1..12, all valid `prim`: zero
mismatches against the `gcd == 1` criterion.

## 2. Caller audit (would the fix reject a valid in-tree use?)

`git grep init_rs(_gfp|_non_canonical)?(` over the tree finds only the
`rslib.h` declarations/inline (lines 81, 97–103) and definitions
(`reed_solomon.c:288, 307`) plus these callers — all pass the new check:

| Caller | Call | prim / nn | gcd |
|---|---|---|---|
| `drivers/md/dm-verity-fec.c:487` | `init_rs_gfp(8, 0x11d, 0, 1, roots, gfp_mask)` | 1 / 255 | 1 |
| `drivers/mtd/nand/raw/cafe_nand.c:699` | `init_rs_non_canonical(12, &cafe_mul, 0, 1, 8)` | 1 / 4095 | 1 |
| `drivers/mtd/nand/raw/diskonchip.c:1452` (+ comment 1445–1449) | `init_rs(10, 0x409, FCR, 1, NROOTS)` | 1 / 1023 | 1 |
| `fs/pstore/ram_core.c:223-224` (+ comment 219–222) | `init_rs(ecc_info.symsize, ecc_info.poly, 0, 1, ecc_info.ecc_size)` | 1 / any | 1 |
| `Documentation/core-api/librs.rst:50` | `init_rs(10, 0x409, 0, 1, 6)` | 1 / 1023 | 1 |
| `lib/reed_solomon/test_rslib.c:56,452` | table entry `{8, 0x187, 112, 11, 32, ...}` — the only non-unit prim | 11 / 255 | 1 (terminates in 5 steps) |

## 3. Sibling parameters — scope decision

Only `prim` and `symsize` (through `nn`) enter the looping condition, and
the `gcd(prim, nn)` test covers exactly the non-terminating pairs — no
extra `symsize` bound is needed for this loop (`prim = 1` terminates at
`k = 0` for every `symsize`). `fcr`/`nroots` do not affect the loop;
`gfpoly`/`gffunc` failures already return NULL at lines 124–126 (no hang).
The separate large-`symsize` shift/truncation hazards noted in
`lib2-hunt.md` F2 are a different mechanism than this hang and are
deliberately not claimed/fixed by this minimal patch.

## 4. Fix

In `init_rs_internal()`'s existing sanity block, directly after the
`prim` range check and before allocation (line 237) / `rslistlock`
(line 241):

```c
/*
 * prim must be coprime with nn: codec_init() searches for a
 * multiple of prim of the form 1 + k*nn, which exists only then.
 */
if (gcd(prim, (1 << symsize) - 1) != 1)
    return NULL;
```

plus `#include <linux/gcd.h>` (`gcd()` is `obj-y` in `lib/math/Makefile`,
always built; `prim > 0` is guaranteed by the preceding check, so the
unsigned-long conversion is safe). Returning NULL matches every adjacent
check (lines 222–229) and the `codec_init()` failure path — `init_rs_gfp`
has no errno return channel. Both entry points funnel through
`init_rs_internal()` (`init_rs_gfp` lines 288–292,
`init_rs_non_canonical` lines 307–312), so both are covered.

History/Fixes: the local tree is shallow (`git rev-parse
--is-shallow-repository` = true, single grafted commit `36727e33dc6a…`),
so the commit that introduced the loop/checks is not identifiable
locally; per instructions no `Fixes:` tag was invented. PatchWork/syzbot
recheck remains owed at send time (per `TRIAGE.md`, they were unreachable
during triage).

## 5. Patch validation (all run, cwd `linux/`, MSYS2 perl where noted)

- Assemble: edited copy + `git diff --no-index orig/... new/...`, headers
  normalized to `a/lib/reed_solomon/reed_solomon.c` /
  `b/lib/reed_solomon/reed_solomon.c`; body lines ≤ 64 chars (limit 75);
  subject/author/date as specified; Signed-off-by only, no Fixes.
- `git apply --check ..\patches\lib-rslib-prim-fix.patch` → exit 0.
- Diffstat (exact):

  ```
   lib/reed_solomon/reed_solomon.c |    7 +++++++
   1 file changed, 7 insertions(+)
  ```

- checkpatch: `perl scripts/checkpatch.pl --strict
  ..\patches\lib-rslib-prim-fix.patch` (MSYS2 perl, cwd `linux/`) →
  exit 0, total line verbatim:

  ```
  total: 0 errors, 0 warnings, 0 checks, 19 lines checked
  ```

  followed by "has no obvious style problems and is ready for
  submission." (checkpatch also prints two harmless uninitialized-value
  perl notices about `$maintained_status` for this file path from the
  shallow tree; they do not affect the 0/0/0 total.)
- `git send-email --dry-run ..\patches\lib-rslib-prim-fix.patch` →
  exit 0, `Dry-OK` / `Result: OK`, subject and Cc parsed as expected.
- LF/whitespace scan of the patch file: CR count 0, no BOM, final
  newline present, 61 lines; 0 trailing-whitespace lines among added
  (`+`) lines (the sole trailing-space hit is line 61, the standard
  single-space blank context line of a unified diff); body (pre-`---`)
  max line 64 chars. The prescribed subject line is 77 chars including
  the `Subject: ` prefix.
- Kernel target file unchanged: `git status --porcelain --
  lib/reed_solomon/reed_solomon.c` in `linux/` is empty.
