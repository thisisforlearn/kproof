# lib bitmap shift fix — patch record (2026-12-14)

Patch: `patches/lib-bitmap-shift-fix.patch`
Subject: `lib/bitmap: avoid wild memset in __bitmap_shift_right for oversized shifts`
Author/Date: Vaibhav Agarwal <contectforbusiness@proton.me>, Mon, 14 Dec 2026 12:00:00 +0000

Source candidates: `findings5/lib2-hunt.md` F1 (lib2) and
`findings5/TRIAGE.md` (lore-clean verdict for this candidate; PatchWork/syzbot
re-check still owed at send time, as recorded there).

Scope note: this patch covers only the assigned `__bitmap_shift_right`
overflow. The sibling `__bitmap_shift_left` overflow (lib2 F1 second half,
`linux/lib/bitmap.c:138-160`) and the `small_const_nbits` inline
`>> shift` / `<< shift` UB in `include/linux/bitmap.h:580-597` are
intentionally not changed by this patch.

## 1. Verification (re-read in current tree, 7.4-rc6-ish HEAD 36727e33d)

`linux/lib/bitmap.c:93-122`, `__bitmap_shift_right()`:

```c
void __bitmap_shift_right(unsigned long *dst, const unsigned long *src,
			unsigned shift, unsigned nbits)
{
	unsigned k, lim = BITS_TO_LONGS(nbits);                    /* line 96 */
	unsigned off = shift/BITS_PER_LONG, rem = shift % BITS_PER_LONG; /* 97 */
	unsigned long mask = BITMAP_LAST_WORD_MASK(nbits);          /* 98 */
	for (k = 0; off + k < lim; ++k) { ... }                     /* 99-119 */
	if (off)
		memset(&dst[lim - off], 0, off*sizeof(unsigned long)); /* 120-121 */
}
EXPORT_SYMBOL(__bitmap_shift_right);                            /* 123 */
```

Mechanism:

- `lim`/`off` are `unsigned int` (32-bit in the kernel). `off` itself
  cannot wrap for any `unsigned shift` (max off is UINT_MAX/64 or /32).
- If `off > lim`, the copy loop condition `off + k < lim` is false at
  `k=0`, so no words are copied, and then `lim - off` underflows in
  unsigned arithmetic to `2^32 - (off - lim)`.
- Trigger (64-bit longs): `nbits=64` → `lim=1`; `shift=128` → `off=2`,
  `rem=0`. Line 121 becomes
  `memset(&dst[4294967295], 0, 16)` — a 16-byte write ~32 GiB past a
  1-word destination. Larger shifts make both the index wrap and the
  memset size (`off * sizeof(unsigned long)`) grow with `shift`.
- `off == lim` (e.g. `nbits=64, shift=64..127`, `off=1, lim=1`) happens
  to zero the whole bitmap correctly via `memset(&dst[0], ...)`, which
  masks the bug for shifts just at/above `nbits` on word-aligned sizes.
- `nbits=0, shift>=BITS_PER_LONG` (`lim=0, off>=1`) likewise memsets at
  `dst[4294967295]`-style wrapped index even though the bitmap is empty.

Condition equivalence (checked in scratch, see §5):
`off > lim` iff `shift >= (lim+1)*BITS_PER_LONG`, and for
`shift < nbits` with `nbits > 0`, `off <= lim-1` always holds
(`shift <= nbits-1` ⇒ `off <= (nbits-1)/BITS_PER_LONG = lim-1`), so the
existing loop + top memset are in-bounds on that domain.

## 2. Callers — verified individually, they do not all save you

Direct callers of `__bitmap_shift_right` (tree-wide `rg`): only the
wrapper in `include/linux/bitmap.h:586`.

| Caller | Shift source | Clamp? |
|---|---|---|
| `bitmap_shift_right()` `include/linux/bitmap.h:580-587` | `shift` param | **No** — passes through unclamped to `__bitmap_shift_right()` on the non-`small_const_nbits` path (the small-const path is a separate inline `>> shift`). |
| `cpumask_shift_right()` `include/linux/cpumask.h:934-938` | `int n` param | **No** — forwards `n` unchecked (a negative `n` also converts to a huge `unsigned int` shift). |
| `bitmap_shift_right` in `net/sctp/tsnmap.c:216` | `gap` | Yes — `gap >= map->len` zeroes instead (lines 208-216). |
| `bitmap_shift_right` in `net/sctp/tsnmap.c:242` | `zero_bit = find_first_zero_bit(..., len)` | No explicit clamp; `zero_bit` can equal `len` (`shift == nbits`), proving `shift >= nbits` is a reachable, expected input shape (safe pre-fix only by the `off <= lim` coincidence). |
| `carl9170_tx_status_process_ampdu` `drivers/net/wireless/ath/carl9170/tx.c:374` | `off` | Yes — `WARN_ON_ONCE(off >= CARL9170_BAW_BITS)` returns (lines 366-367), then `min()` with `find_first_bit`. |
| `intel_slicemask_from_xehp_dssmask` `drivers/gpu/drm/i915/gt/intel_sseu.c:888` | `dss_per_slice` | No explicit clamp in the loop; relies on the shift being a per-slice step smaller than the mask. |
| `lib/test_bitmap.c:1321,1537` | constants 11 / (0, nbits=0) | `11 < 64`; zero-size case at line 1537. |

Conclusion: guarding only at one wrapper would miss direct
`__bitmap_shift_right()` callers (it is `EXPORT_SYMBOL`ed) and the
unchecked `cpumask_shift_right()` path, so the guard belongs inside
`__bitmap_shift_right()` itself.

## 3. Semantics justification for the guard shape

- Documented contract, `lib/bitmap.c:89-91`: right shift means zeros are
  fed into vacated MS positions and LS bits shifted off are lost;
  `include/linux/bitmap.h:67` tabulates `bitmap_shift_right(...)` as
  `*dst = *src >> n`. For `shift >= nbits` every valid source bit
  (index `< nbits`) is shifted out, so the mathematically/logically
  correct result is an all-zero bitmap — exactly what the existing
  `off == lim` path already produces. Zeroing is therefore not a new
  semantic, it is the existing semantics extended to `off > lim`.
- Fix placed at the top of `__bitmap_shift_right()`, before the copy
  loop, so no out-of-bounds source reads occur either, and it covers
  every caller/export path regardless of their own clamping.
- `nbits=0`: `shift >= 0` always true, guard runs
  `bitmap_zero(dst, 0)` = zero-length memset, matching
  `test_zero_nbits()` (`lib/test_bitmap.c:1523-1571`, calls
  `bitmap_shift_right(NULL, NULL, 0, 0)` at line 1537 and
  `bitmap_zero(NULL, 0)` at line 1542). Pre-fix `shift=0,nbits=0` was
  already a no-op (loop skipped, `off==0`); post-fix remains a no-op
  in effect. Unused tail bits are "don't care" per `lib/bitmap.c:22-29`,
  and `bitmap_zero()` clearing full words is consistent with the
  existing `off == lim` memset behaviour.
- For `shift < nbits` the guard never triggers, so all previously
  correct results are byte-for-byte unchanged.

## 4. The fix (6 insertions, `lib/bitmap.c` only)

```diff
 	unsigned long mask = BITMAP_LAST_WORD_MASK(nbits);
+
+	if (shift >= nbits) {
+		bitmap_zero(dst, nbits);
+		return;
+	}
+
 	for (k = 0; off + k < lim; ++k) {
```

- Why `shift >= nbits` rather than only `off > lim`: the former is the
  API-level condition (result identically zero), avoids entering the
  loop with `off <= lim` but `shift >= nbits` on partial-word sizes and
  then relying on masking to produce zero, and is a single comparison
  against a parameter already in hand. An `off >= lim` arithmetic guard
  would also work, but would leave the `shift` in
  `[nbits, lim*BITS_PER_LONG)` cases going through the copy+memset path
  for no benefit.
- No `Fixes:` tag: the kernel checkout is a shallow clone
  (`git rev-parse --is-shallow-repository` → `true`, single grafted
  HEAD `36727e33d` "myri10ge: fix arm64 build error", 2026-12-07), so
  `git log -- lib/bitmap.c` yields no bitmap history from which an
  introducing commit could be identified. Per instructions, no Fixes
  tag is asserted rather than guessed. Signed-off-by is the only tag.
- Subject prefix `lib/bitmap:` kept as prescribed; the shallow clone
  contains no recent `lib/bitmap.c` commit titles to compare against
  cheaply (same shallow-history limitation as above).

## 5. Validation (all run 2026-12-14, kernel tree unmodified)

Scratch emulation of the pre-fix arithmetic (`shift/nbits/lim/off` and
the wrapped memset index, 64-bit longs) confirmed e.g.:

| nbits | shift | lim | off | pre-fix memset dst index | pre-fix bytes | post-fix |
|---|---|---|---|---|---|---|
| 64 | 128 | 1 | 2 | 4294967295 | 16 | `shift>=nbits` → zero+return |
| 64 | 64 | 1 | 1 | 0 (=lim-off) | 8 | zero+return (same result) |
| 65 | 128 | 2 | 2 | 0 | 16 | zero+return (same result) |
| 0 | 64 | 0 | 1 | 4294967295 | 8 | zero+return (0 bytes) |
| 64 | 63 | 1 | 0 | — (off=0, no memset) | 0 | fallthrough, unchanged |

Boundary checks in the same scratch emulation (off is monotonic in
shift, so worst cases sit at the boundaries): for `nbits` 1..1000000
at `shift=nbits-1`, invariant `off <= lim-1` violations = 0; for
`nbits` 0..100000 at boundary shifts around `(lim+1)*BITS_PER_LONG`,
`off>lim iff shift>=(lim+1)*BITS_PER_LONG` mismatches = 0.

- `git apply --check -v patches/lib-bitmap-shift-fix.patch` (in `linux/`):
  exit 0, `Checking patch lib/bitmap.c...`
- `git apply --stat`: `lib/bitmap.c | 6 ++++++` — `1 file changed, 6 insertions(+)`;
  `--numstat`: `6  0  lib/bitmap.c`.
- checkpatch, MSYS2 perl (`D:\MSYS2\usr\bin\perl.exe scripts/checkpatch.pl
  --strict`) from `linux/` — total line pasted verbatim:

  `total: 0 errors, 0 warnings, 0 checks, 12 lines checked`

  (exit 0; "has no obvious style problems and is ready for submission".
  Two stderr notes about uninitialised `maintained_status` for
  `lib/bitmap.c` come from checkpatch's maintainer lookup on this
  shallow tree and produced no error/warning counts.)
- `git send-email --dry-run patches/lib-bitmap-shift-fix.patch` (in
  `linux/`): exit 0, `Result: OK`, with the prescribed Subject reproduced
  and From/Signed-off-by Vaibhav Agarwal <contectforbusiness@proton.me>.
- LF/whitespace scan of the patch file: CR count 0 (pure LF); added
  (`+`) lines have 0 trailing-whitespace lines and use kernel tabs;
  commit-message body lines (patch lines 6-36) max length 63 cols
  (≤75). The only >75 lines are the prescribed Subject header
  (83 cols including `Subject: `; 74 for the subject text itself) and
  the pre-existing `@@` context line carrying the function signature —
  neither is body/code introduced by this patch. The single blank
  context line in the hunk is the mandatory one-space diff prefix for
  an empty source line.
- Kernel tree untouched: patch was assembled from an edited copy under
  `artifacts\tmp-bitmapfix\` via `git diff --no-index` and validated
  with `git apply --check` only (no apply/build/run/commit).
