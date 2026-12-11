# lib formatting/parsing KUnit hunt pt.2 — findings4/lib2-kunit.md

Date: 2026-12-11. Tree: `D:\bugs-in-linux\linux`, HEAD `36727e33dc6a` (2026-12-07).
Scope read: `lib/vsprintf.c`, `lib/cmdline.c`, `lib/hexdump.c`, `lib/kstrtox.c`,
`lib/string.c`, `lib/math/rational.c`, `lib/sort.c`, `lib/list_sort.c`,
`lib/bsearch.c`/`include/linux/bsearch.h`, plus their tests in `lib/tests/` and
`lib/math/tests/`. Prior waves (`findings2/lib-kunit.md`,
`findings3/lib-parser.md`) already own `match_number` (dropped here per
instructions), `sbitmap`, and the cosmetic `string_get_size` carry. Nothing
built/run/modified except this file; all traces below were verified with a
local Python transcription of the C algorithm (mod-2^64 vs exact arithmetic).

## Result: one provable candidate

| # | Candidate | Site | KUnit home | Mergeability /10 |
|---|-----------|------|-----------|------------------|
| 1 | `rational_best_approximation()`: `2u * t` wraps modulo ULONG_MAX, semi-convergent wrongly rejected | `lib/math/rational.c:94` | existing `lib/math/tests/rational_kunit.c` (new param row) | 6 |

**Duplicate check first.** lore.kernel.org is Anubis-blocked from this
environment and websearch returns HTTP 402 (same caveat as findings2/3) — a
lore search for `rational_best_approximation` + overflow must still be re-run
before posting. Substitute evidence: torvalds/linux master fetched today from
raw.githubusercontent.com carries the defective line **verbatim**
(`lib/math/rational.c:94`: `if (!d1 || 2u * t > a || (2u * t == a && d0 * dp > d1 * d))`),
so no landed fix exists. No in-flight patch could be excluded from here.

---

## 1. lib/math/rational.c — `2u * t` overflow flips the semi-convergent decision

### Evidence

`lib/math/rational.c:82-98` (the "exceeded bounds" branch):

```c
if ((n2 > max_numerator) || (d2 > max_denominator)) {
	unsigned long t = ULONG_MAX;

	if (d1)
		t = (max_denominator - d0) / d1;
	if (n1)
		t = min(t, (max_numerator - n0) / n1);

	/* This tests if the semi-convergent is closer than the previous
	 * convergent.  If d1 is zero there is no previous convergent as this
	 * is the 1st iteration, so always choose the semi-convergent.
	 */
	if (!d1 || 2u * t > a || (2u * t == a && d0 * dp > d1 * d)) {
		n1 = n0 + t * n1;
		d1 = d0 + t * d1;
	}
	break;
}
```

`t` is the parameter of the largest semi-convergent that still fits the
bounds. The test "2t > a" decides whether that semi-convergent is closer to
the target fraction than the previous convergent. When `t > ULONG_MAX/2`,
`2u * t` wraps modulo 2^64 (on 64-bit; modulo 2^32 on 32-bit), the comparison
flips, and the function returns the previous convergent even though the
semi-convergent is strictly closer. The tie-break products `d0 * dp` and
`d1 * d` on the same line have the same defect class (see §3).

### Exact failing input and hand trace

```c
rational_best_approximation(
	9223372036854775814UL,	/* given_numerator   = 2^63 + 6 */
	9223372036854775813UL,	/* given_denominator = 2^63 + 5 */
	18446744073709551615UL,	/* max_numerator     = ULONG_MAX */
	9223372036854775808UL,	/* max_denominator   = 2^63 */
	&n, &d);
```

Target fraction: `(2^63+6)/(2^63+5) = 1 + 1/(2^63+5)`.

Iteration 1: `a = n/d = 1`, remainder 1. Convergent `n2/d2 = 1/1`, within
bounds. State becomes `n0=1, n1=1, d0=0, d1=1`.

Iteration 2: `n = 2^63+5, d = 1`, so `dp=1`, `a = 2^63+5`, remainder 0.
Convergent `n2 = 1 + a = 2^63+6` (≤ ULONG_MAX, OK) but
`d2 = 0 + a·1 = 2^63+5 > max_denominator (2^63)` → exceeded branch.

`t`: from denominator `(2^63 − 0)/1 = 2^63`; from numerator
`(ULONG_MAX − 1)/1`. So `t = 2^63`.

- **Exact arithmetic (intended):** `2t = 2^64 > a = 2^63+5` → choose the
  semi-convergent: `n1 = 1 + t·1 = 9223372036854775809`,
  `d1 = 0 + t·1 = 9223372036854775808`. Both within bounds.
  Error vs target: `|1/(2^63+5) − 1/2^63| = 5/(2^63·(2^63+5)) ≈ 5.9e-38`.
- **Actual C:** `2u * t = 2 · 2^63 ≡ 0 (mod 2^64)`. `0 > a` is false,
  `0 == a` is false, `!d1` is false → semi-convergent **rejected**, previous
  convergent kept. Returns **`1/1`**. Error: `1/(2^63+5) ≈ 1.08e-19` —
  about 1.8×10^18 times larger.

That the semi-convergent is the best in-bounds approximation, not just the
exact-arithmetic output of the same code: at this stage the intermediate
fractions are `(1+t)/t` for `t = 0..2^63+5`; the in-bounds ones have
`t ≤ 2^63`, and the error `|1/(2^63+5) − 1/t|` decreases strictly as `t`
grows toward `2^63+5`, so the largest allowed `t = 2^63` minimises it; the
only convergents are `1/1` and the target itself `(2^63+6)/(2^63+5)`, the
latter violating `max_denominator`. (Verified numerically: exact-arithmetic
simulation returns `(9223372036854775809, 9223372036854775808)`, the
mod-2^64 simulation returns `(1, 1)`.)

The identical construction at 32-bit width (`2^31` instead of `2^63`:
given `2147483654/2147483653`, max_num `4294967295`, max_den `2147483648`)
fails the same way on 32-bit builds.

### Fix sketch (3 lines, no widening types)

`2t > a` ⟺ `t > a/2` (floor division, both parities), and `2t == a` ⟺
`a` even and `t == a/2`. For the tie-break product comparison
`d0·dp > d1·d` with `d0 > 0`: since `dp` is an integer,
`d0·dp > d1·d` ⟺ `dp > floor(d1·d / d0)`, and `mul_u64_u64_div_u64()`
(`include/linux/math64.h:343`) computes that floor without overflow:

```c
#include <linux/math64.h>
...
if (!d1 || t > a / 2 ||
    (t == a / 2 && !(a & 1) && d0 &&
     dp > mul_u64_u64_div_u64((u64)d1, (u64)d, (u64)d0))) {
```

(`d0 == 0` makes the left product 0, so the tie case is correctly false.)
I verified equivalence of this condition against the exact-arithmetic
condition on 200,000 random inputs (0 mismatches) and that all 8 existing
`rational_kunit` parameter rows still produce their expected values under
the fixed condition. A minimal variant that only fixes the headline bug
(replace `2u * t > a` with `t > a / 2` and `2u * t == a` with the parity
check, leaving the products) is also defensible, but then §3's tie-break
wrap remains on the same line — expect a reviewer to ask for both.

### KUnit test (existing suite, one param row)

`lib/math/tests/rational_kunit.c:15-24` is a parameter table; the new row
needs a `BITS_PER_LONG` guard because the literals exceed 32 bits:

```c
#if BITS_PER_LONG == 64
	{ 9223372036854775814UL, 9223372036854775813UL,
	  18446744073709551615UL, 9223372036854775808UL,
	  9223372036854775809UL, 9223372036854775808UL,
	  "Semi-convergent, 2*t overflow (t = ULONG_MAX/2)" },
#elif BITS_PER_LONG == 32
	{ 2147483654UL, 2147483653UL, 4294967295UL, 2147483648UL,
	  2147483649UL, 2147483648UL,
	  "Semi-convergent, 2*t overflow (t = ULONG_MAX/2)" },
#endif
```

No new case function needed — `rational_test()` (`rational_kunit.c:34-42`)
already asserts `n == exp_num && d == exp_den`. Baseline behaviour: the new
row fails (`n=1, d=1` vs expected `9223372036854775809/9223372036854775808`
on 64-bit); the 8 existing rows pass before and after (regression control).
Suite wiring already exists (`CONFIG_RATIONAL_KUNIT_TEST`,
`lib/math/tests/Makefile:9`); run with
`tools/testing/kunit/kunit.py run rational` or built-in (`=y`) under QEMU
with `grep -E "^(ok|not ok) [0-9]+ rational"`.

### Caller impact — no in-tree caller can observe a change

28 call sites (`git grep rational_best_approximation`, excluding the
definition and the test). The overflow requires `t > ULONG_MAX/2`; in every
iteration past the first, `t ≤ max_numerator` and `t ≤ max_denominator`, so
it requires **both** maxes > ULONG_MAX/2. Every in-tree caller passes a
hardware-field mask (`GENMASK(width-1,0)`, `(1<<5)-1`, `(1<<16)-1`, …), a
small constant (`1`, `fps`, `100`), `INT_MAX`
(`drivers/iio/adc/ad7768-1.c:573`), or the given u32 values themselves
(`v4l2-dv-timings.c:391,430`, `venc.c:313`) — all ≤ UINT_MAX, and for the
"max = given" callers the exceeded branch is never even taken (the reduced
exact fraction fits the bounds). The fix is therefore a strict no-op for
all in-tree callers; it only changes results for inputs with near-ULONG_MAX
maxes, which is exactly the broken region. Honest downside, and why this is
6/10 not higher: those inputs are admittedly exotic for clock programming
(typical given values are Hz rates ≤ ~10^10). The counter-argument for
mergeability is the same one kernel reviewers have accepted for the recent
`cmdline.c`/`get_options` overflow hardening: the API takes `unsigned long`
with no documented precondition excluding large values, the wrong output is
deterministic, and the existing KUnit suite takes a one-row addition.

### Note on the tie-break products (`d0 * dp > d1 * d`, same line)

These also wrap when `dp` (≤ given_denominator) and `d0` are both large
(> ~2^32 on 64-bit, much smaller on 32-bit), flipping the
`2t == a` tie decision. I did not construct a minimal exact failing input
for the tie case alone (the `2t == a` + exceeded + overflow constraints are
simultaneously tight), so it is presented as same-line hardening included
in the fix sketch, not as a standalone claim.

---

## Investigated, no candidate (negative results)

- **cmdline.c** (`get_option`/`get_options`/`memparse`/`next_arg`): re-traced
  after the recent hardening; `cmdline_kunit.c:143-179` already covers the
  range-overflow matrix and `:246-292` the memparse suffix/overflow matrix.
  Remaining quirks are spec-ambiguous, not provable: `get_option()` truncates
  >INT_MAX inputs via `(int)simple_strtoull()` (`lib/cmdline.c:67-69`, no
  documented range contract); `next_arg()` treats `=` at offset 0 as
  "no equals" because 0 is the sentinel (`lib/cmdline.c:250,263-264`).
- **vsprintf.c** (`%pa`/`%pR`/`%pra`, `%pfw`/`%pOF` fwnode/device-node):
  read `address_val` (`lib/vsprintf.c:1859-1881`), `resource_string`,
  `range_string`, `fwnode_string`/`fwnode_full_name_string` and
  `widen_string`. Buffer sizing for `[range ...]`/`[mem ...]` and the
  fourcc output buffer check out exactly; `printf_kunit.c` already covers
  `%pfw`/`%pfwf`/`%pfwP` (`:728-752`) and `%pa`-family forms via
  `%pra`/`%pR` (`:345-408`). Field-width handling for the `%p*` extensions
  is historically inconsistent across extensions (some honour it via
  `widen_string`, `address_val` does not) — real inconsistency, but no
  single documented contract to assert against, so not a provable bug.
  (`skip_atoi` signed-overflow on absurd literal widths was already
  rejected in findings2: format strings are trusted literals.)
- **hexdump.c**: `hex_dump_to_buffer()` overflow return values
  (`lib/hexdump.c:226`) match the would-be length in all
  rowsize/groupsize/ascii combinations traced. Only wart: `len=0` with
  `linebuflen=0` returns `-1` (no-ascii) or `ascii_column` (ascii) instead
  of 0 — but `linebuflen=0` violates the documented "including space for
  terminating NUL" precondition, so not worth a patch slot.
- **kstrtox.c** (new angles only): `_parse_integer_limit` gate
  `res & (~0ull << 60)` (`lib/kstrtox.c:85`) is sound for base ≤ 16
  (`(2^60−1)·16+15 = 2^64−1` fits); `kstrtoudec64` `scale−rv_frac > 19`
  path (`:431-433`) is guarded. No new candidate.
- **string.c** `sized_strscpy`: word-at-a-time tail, the
  `count == sizeof(long)` `ALLBUTLAST_BYTE_MASK` path (`lib/string.c:146-150`)
  and the byte loop traced clean against `string_kunit.c` expectations.
  Generic `strlcat`'s `BUG_ON(dsize >= count)` (`:241`) is a stated
  precondition ("This would be a bug"), not a wrong-output bug.
- **sort.c / list_sort.c / bsearch**: `list_sort` merge takes `a` on
  equality (`lib/list_sort.c:20,56`) — stable as documented.
  `__inline_bsearch` pivot `(num >> 1) * size` (`include/linux/bsearch.h:14`)
  cannot overflow for any real buffer (`num·size ≤ SIZE_MAX` for a mapped
  array). `sort()` heapsort non-stability is by design.
- **ctype**: trivial wrappers over the C character tables; nothing to
  provably break.

## Bottom line

Post the `rational_best_approximation` fix + one KUnit param row
(guarded per `BITS_PER_LONG`). It is the only candidate in this scope with
an exact failing input, a hand-traced wrong output (`1/1` instead of
`(2^63+1)/2^63`), a three-line overflow-safe fix, an existing KUnit suite
that needs no new wiring, and zero in-tree caller impact — discounted to
6/10 solely because the failing magnitudes (max ≈ ULONG_MAX/2) are exotic
for current clock-driver callers. Re-run the lore duplicate search before
posting (blocked here; upstream master still carries the line verbatim).
