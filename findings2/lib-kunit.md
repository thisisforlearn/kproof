# lib/ KUnit-provable bug hunt — findings2/lib-kunit.md

Date: 2026-12-10. Tree: `D:\bugs-in-linux\linux`, HEAD `36727e33dc6a` ("myri10ge: fix arm64 build error", 2026-12-07), VERSION 7.4-rc6. Read-only hunt; nothing built/run/modified except this file.

Duplicate-check caveat (applies to all candidates): the clone is shallow (1 commit, `git log` = HEAD only), lore.kernel.org returns an Anubis bot-check, and websearch returned HTTP 402. As a substitute I fetched the current `torvalds/linux/master` copies of parser.c, sbitmap.c, string_helpers.c, genalloc.c and nlattr.c from raw.githubusercontent.com: every defective line below is present verbatim upstream, i.e. no landed fix was found. A lore search should still be re-run before posting.

## Ranked summary

| # | Candidate | Site | KUnit home | Mergeability /10 |
|---|-----------|------|-----------|------------------|
| 1 | `match_int`/`match_hex`/`match_octal` silently ignore trailing junk | lib/parser.c:148-154 | new `lib/tests/parser_kunit.c` | 8 |
| 2 | `__sbitmap_queue_get_batch()` skips a word whose last bit is the only free one; UB shift for 64-tag batch | lib/sbitmap.c:539,546 | new `lib/tests/sbitmap_kunit.c` | 7.5 |
| 3 | `string_get_size()` rounding carry prints 4 significant figures ("1000 kB", "1024 KiB") | lib/string_helpers.c:118-127 | existing `lib/tests/string_helpers_kunit.c:test_get_size` | 7 |
| 4 | `__map_depth_with_shallow()` loses one shallow bit for uneven last word (allowances sum to shallow-1) | lib/sbitmap.c:211-229 | new `lib/tests/sbitmap_kunit.c` | 5 |
| 5 | `gen_pool_first_fit_align()` silently misaligns / can livelock for align=0 or non-power-of-2 align | lib/genalloc.c:666-681 | new `lib/tests/genalloc_kunit.c` (direct algo call) | 3 |

---

## 1. lib/parser.c — `match_number()` ignores trailing characters (match_int/match_hex/match_octal)

**Evidence:** `lib/parser.c:138-156`. `match_number()` does:

```c
val = simple_strtol(buf, &endp, base);
if (endp == buf)
    ret = -EINVAL;
else if (val < (long)INT_MIN || val > (long)INT_MAX)
    ret = -ERANGE;
else
    *result = (int) val;
```

`*endp` is never checked for `'\0'`. Contrast the sibling APIs in the same file, which require whole-string conversion: `match_u64int()` at `lib/parser.c:170-182` uses `kstrtoull()` and `match_uint()` at `lib/parser.c:210-218` uses `kstrtouint()`, both of which reject trailing junk. `match_int()` (`:194-197`), `match_octal()` (`:249-252`) and `match_hex()` (`:265-268`) all funnel through the buggy helper. There are no parser tests anywhere under lib/tests/.

**Failing inputs (expected vs actual), traceable by hand:**

- `match_int()` on substring `"12abc"`: `simple_strtol(...,0)` stops at `'a'`, returns 12. Actual: returns 0, result=12. Expected: -EINVAL, result untouched.
- `match_hex()` on `"ffz"`: actual 0 / 255. Expected -EINVAL.
- `match_octal()` on `"07x"`: actual 0 / 7. Expected -EINVAL.
- `match_int()` on `"0x10z"`: actual 0 / 16. Expected -EINVAL.

Reachability: substrings produced by `match_token()` (`lib/parser.c:115-123`) with a `%s` capture are handed to `match_int()` et al. by filesystem mount-option parsers, so e.g. `opt=12abc` is silently accepted as `12` instead of rejected. User-controlled (mount options).

**Fix sketch (1 line):**

```c
if (endp == buf)
    ret = -EINVAL;
else if (*endp)
    ret = -EINVAL;
else if (val < (long)INT_MIN || val > (long)INT_MAX)
```

**KUnit sketch** (new file `lib/tests/parser_kunit.c`, suite `"parser"`, wired as `CONFIG_PARSER_KUNIT_TEST` in lib/Kconfig.debug + `obj-$(CONFIG_PARSER_KUNIT_TEST) += parser_kunit.o` in lib/tests/Makefile:59 area):

```c
static void parser_test_match_int_trailing(struct kunit *test)
{
    char s1[] = "12abc", s2[] = "0x10z", s3[] = "-5";
    substring_t sub;
    int res;

    sub = (substring_t){ .from = s1, .to = s1 + strlen(s1) };
    res = 999;
    KUNIT_EXPECT_EQ(test, match_int(&sub, &res), -EINVAL);
    KUNIT_EXPECT_EQ(test, res, 999);

    sub = (substring_t){ .from = s2, .to = s2 + strlen(s2) };
    KUNIT_EXPECT_EQ(test, match_int(&sub, &res), -EINVAL);

    /* hex/octal variants */
    char s4[] = "ffz";
    sub = (substring_t){ .from = s4, .to = s4 + strlen(s4) };
    KUNIT_EXPECT_EQ(test, match_hex(&sub, &res), -EINVAL);

    /* valid control still passes */
    sub = (substring_t){ .from = s3, .to = s3 + strlen(s3) };
    KUNIT_EXPECT_EQ(test, match_int(&sub, &res), 0);
    KUNIT_EXPECT_EQ(test, res, -5);
}
```

Why mergeable: one-line fix, behavior inconsistency with `match_uint`/`match_u64` is self-evident, deterministic pure-string test, no hardware.

## 2. lib/sbitmap.c — `__sbitmap_queue_get_batch()` skips the only free bit; UB shift for nr_tags==64

**Evidence:** `lib/sbitmap.c:515-565`, esp. `:538-546`:

```c
val = READ_ONCE(map->word);
if (val == (1UL << (map_depth - 1)) - 1)
    goto next;
nr = find_first_zero_bit(&val, map_depth);
if (nr + nr_tags <= map_depth) {
    ...
    get_mask = ((1UL << nr_tags) - 1) << nr;
```

The fast-path at :539 compares against bits `0..map_depth-2` all set — i.e. it skips the word exactly when the *last* bit is the only free one. (A full-word skip would be `(1UL << map_depth) - 1`, and is unnecessary anyway since `find_first_zero_bit` + the `nr + nr_tags <= map_depth` check already handles it.) For `nr_tags == 1` this wrongly refuses an available bit. The header doc (`include/linux/sbitmap.h:446-457`) places no `nr_tags >= 2` restriction. Separately, `nr_tags == BITS_PER_LONG` makes `1UL << nr_tags` UB at :546.

**Failing inputs (expected vs actual):**

- depth=1 (single word, map_depth=1, val=0): `(1UL << 0) - 1 == 0 == val` → skip → returns 0. Expected: mask=1, offset=0.
- depth=64, shift=6, bits 0..62 set, `nr_tags=1`: val == `(1UL<<63)-1` → skip → 0. Expected mask=`1UL<<63`, offset=63.
- depth=64, empty, `nr_tags=64`: UB shift (on x86-64 the masked shift yields get_mask=0) → returns 0. Expected mask=`~0UL`, offset=0.

**Fix sketch:**

```c
if (unlikely(sb->round_robin))
    return 0;
if (nr_tags <= 0 || nr_tags > BITS_PER_LONG)
    return 0;
...
/* delete lines 539-540 entirely */
get_mask = ((nr_tags == BITS_PER_LONG ? ~0UL : ((1UL << nr_tags) - 1)) << nr;
```

**KUnit sketch** (new `lib/tests/sbitmap_kunit.c`, suite `"sbitmap"`):

```c
static void sbitmap_test_get_batch_last_bit(struct kunit *test)
{
    struct sbitmap_queue sbq;
    unsigned int offset = 0xdead;
    unsigned long mask;

    KUNIT_ASSERT_EQ(test, sbitmap_queue_init_node(&sbq, 1, -1, false,
                                                  GFP_KERNEL, NUMA_NO_NODE), 0);
    mask = __sbitmap_queue_get_batch(&sbq, 1, &offset);
    KUNIT_EXPECT_EQ(test, mask, 1UL);
    KUNIT_EXPECT_EQ(test, offset, 0);
    sbitmap_queue_free(&sbq);
}

static void sbitmap_test_get_batch_full_word(struct kunit *test)
{
    struct sbitmap_queue sbq;
    unsigned int offset;
    KUNIT_ASSERT_EQ(test, sbitmap_queue_init_node(&sbq, 64, 6, false,
                                                  GFP_KERNEL, NUMA_NO_NODE), 0);
    KUNIT_EXPECT_EQ(test, __sbitmap_queue_get_batch(&sbq, 64, &offset), ~0UL);
    KUNIT_EXPECT_EQ(test, offset, 0);
    sbitmap_queue_free(&sbq);
}
```

No sbitmap KUnit exists today (grep of lib/tests/ is empty), so this also seeds the suite. Impact is caller-dependent (batch-of-1 callers); be honest about that in the commit message.

## 3. lib/string_helpers.c — `string_get_size()` rounding carry breaks the 3-significant-figure contract

**Evidence:** doc at `lib/string_helpers.c:33` promises "3 significant figures". The carry handling at `:118-122` only increments `size`; it never renormalizes:

```c
remainder += rounding[j];
if (remainder >= 1000) { remainder -= 1000; size += 1; }
```

**Failing inputs (expected vs actual), verified by simulating the algorithm:**

- `string_get_size(999500, 1, STRING_UNITS_10)` → actual `"1000 kB"`. Expected `"1.00 MB"` (0.9995 MB rounds to 1.00 at 3 s.f.).
- `string_get_size(1048064, 1, STRING_UNITS_2)` → actual `"1024 KiB"`. Expected `"1.00 MiB"`.
- `string_get_size(99950, 1, STRING_UNITS_10)` → actual `"100.0 kB"` (4 s.f.). Expected `"100 kB"`.
- `string_get_size(9995, 1, STRING_UNITS_10)` → actual `"10.00 kB"`. Expected `"10.0 kB"`.

Existing tests (`lib/tests/string_helpers_kunit.c:551-569`) have no carry cases. Note the carry cases are exactly where `size` gains a digit: 9→10 (j=2), 99→100 (j=1), 999→1000 (j=0).

**Fix sketch** (renormalize on carry; after a carry the thousandths remainder is < 10^digits-to-drop, so truncating via reduced `j` is exact):

```c
if (remainder >= 1000) {
    remainder -= 1000;
    size += 1;
    if (size == divisor[units_base]) {   /* 999 -> 1000 (or 1023 -> 1024) */
        size = 1;
        i++;
        j = 2;
        remainder = 0;
    } else if (j) {
        j--;                              /* drop one fractional digit */
    }
}
```

(`i++` past the last unit is already handled by the `"UNK"` fallback at `:130-133`.)

**KUnit sketch** — add to existing `test_get_size()` in `lib/tests/string_helpers_kunit.c` (macro at :465-472 takes both unit expectations):

```c
test_string_get_size_one(999500,  1, "1.00 MB",  "976 KiB");
test_string_get_size_one(1048064, 1, "1.05 MB",  "1.00 MiB");
test_string_get_size_one(99950,   1, "100 kB",   "97.6 KiB");
test_string_get_size_one(9995,    1, "10.0 kB",  "9.76 KiB");
```

Expected values double-checked by simulating the fixed algorithm (including that all pre-existing cases at :554-568 are unchanged, since none carries a digit). Cosmetic-only impact, hence rank 3 despite the easiest test home.

## 4. lib/sbitmap.c — `__map_depth_with_shallow()` allowances sum to shallow_depth-1 for uneven words

**Evidence:** `lib/sbitmap.c:211-229`:

```c
shallow_word_depth = word_depth * shallow_depth;
reminder = do_div(shallow_word_depth, sb->depth);
if (reminder >= (index + 1) * word_depth)
    shallow_word_depth++;
```

For equal-sized words this distributes the remainder exactly (sum == shallow_depth). For an uneven last word the `(index+1)*word_depth` threshold mixes per-word and cumulative quantities and the sum comes up one short in many configurations.

**Failing input:** depth=7, shift=2 (word depths 4 and 3), shallow_depth=4.

- word 0: 4*4/7 = 2 rem 2; 2 >= 1*4? no → allowance 2.
- word 1: 3*4/7 = 1 rem 5; 5 >= 2*3? no → allowance 1.
- Actual total shallow capacity: 3. Expected (proportional split): [2, 2], total 4.

Also depth=100, shift=6, shallow=10 → actual [6,3] sum 9 vs [6,4] sum 10 (verified by enumeration; the shortfall is systematic — sbitmap_get_shallow can return -1 while a shallow bit remains).

**Fix sketch** — compute each allowance as the difference of cumulative proportional boundaries:

```c
static unsigned int __map_depth_with_shallow(const struct sbitmap *sb,
                                             int index,
                                             unsigned int shallow_depth)
{
    unsigned int word_depth = __map_depth(sb, index);
    u64 start, end;

    if (shallow_depth >= sb->depth)
        return word_depth;

    start = (u64)index << sb->shift;
    end = start + word_depth;
    end *= shallow_depth;   do_div(end, sb->depth);
    start *= shallow_depth; do_div(start, sb->depth);
    return end - start;
}
```

(Products fit u64: both factors <= UINT_MAX.) This preserves the equal-word totals; only the distribution of remainder bits changes (front-loaded → cumulative), which the commit message should call out.

**KUnit sketch** (same new sbitmap suite as #2; count-based so alloc-hint randomness doesn't matter):

```c
static void sbitmap_test_get_shallow_uneven_words(struct kunit *test)
{
    struct sbitmap_queue sbq;
    int n = 0, nr;

    KUNIT_ASSERT_EQ(test, sbitmap_queue_init_node(&sbq, 7, 2, false,
                                                  GFP_KERNEL, NUMA_NO_NODE), 0);
    sbitmap_queue_min_shallow_depth(&sbq, 4);
    while ((nr = sbitmap_queue_get_shallow(&sbq, 4)) >= 0 && n < 16)
        n++;
    KUNIT_EXPECT_EQ(test, n, 4);   /* actual pre-fix: 3 */
    sbitmap_queue_free(&sbq);
}
```

Ranked below #2: the "exact sum" guarantee is inferred from the equal-word behavior and the function's purpose rather than stated in a doc comment, so expect reviewer debate about intended approximation.

## 5. lib/genalloc.c — `gen_pool_first_fit_align()` misaligns (or livelocks) for align=0 / non-power-of-2

**Evidence:** `lib/genalloc.c:666-681`:

```c
align_mask = ((alignment->align + (1UL << order) - 1) >> order) - 1;
align_off = (start_addr & (alignment->align - 1)) >> order;
return bitmap_find_next_zero_area_off(map, size, start, nr, align_mask, align_off);
```

`align` is an `int` (`include/linux/genalloc.h:86`) with no validation anywhere on the `gen_pool_dma_alloc_align()` path (`lib/genalloc.c:395-403`). The power-of-two requirement is only implicit in `bitmap_find_next_zero_area_off()`'s doc (`lib/bitmap.c:441-443`).

**Failing input (deterministic, no hang):** order=0, start_addr=0, align=3, map with bit 0 set, nr=1.

- align_mask = 3-1 = 2 (not one-less-than-a-power-of-2), align_off = 0.
- `bitmap_find_next_zero_area_off(..., align_mask=2, 0)`: first clear bit is 1; `__ALIGN_MASK(1,2)` = 1; last-set-bit check passes → **returns 1**.
- Expected: allocation failure (size) for invalid alignment — or at minimum a 3-aligned offset (3), never 1.

Related: align=0 gives align_mask=ULONG_MAX and the same function resets `start` to 0 each iteration in `bitmap.c:457-469`, livelocking when bit 0 is occupied. (Not used as the KUnit case below because pre-fix it hangs rather than fails.)

**Fix sketch:**

```c
if (alignment->align <= 0 ||
    (alignment->align & (alignment->align - 1)))
    return size;    /* no fit */
```

placed at the top of `gen_pool_first_fit_align()`.

**KUnit sketch** (new `lib/tests/genalloc_kunit.c`; call the exported algo directly with a synthetic map for determinism):

```c
static void genalloc_test_first_fit_align_bad_align(struct kunit *test)
{
    struct gen_pool *pool = gen_pool_create(0, NUMA_NO_NODE);
    struct genpool_data_align data = { .align = 3 };
    DECLARE_BITMAP(map, 64);

    KUNIT_ASSERT_NOT_NULL(test, pool);
    bitmap_zero(map, 64);
    set_bit(0, map);
    KUNIT_EXPECT_EQ(test, gen_pool_first_fit_align(map, 64, 0, 1, &data, pool, 0), 64);
    gen_pool_destroy(pool);
}
```

Ranked last: needs a new suite, realistic callers pass power-of-two constants, and this is defensive validation of an undocumented precondition rather than a wrong result for valid inputs.

---

## Investigated, no candidate (negative results)

- **cmdline.c `get_options`/`get_range`** (`lib/cmdline.c:24-149`): recent overflow hardening (check_sub_overflow :31, INT_MAX guards :134) plus extensive `cmdline_kunit.c:143-179` overflow cases; traced the range/validate paths, no remaining mismatch found. `next_arg` equals-in-quotes quirks are spec-ambiguous, not provable.
- **kstrtox.c**: `_parse_integer_limit` overflow gating (`:85-93`) is sound for bases <= 16; `kstrtoudec64` scale>19 paths are covered by `test-kstrtox.c:759-805`. Legacy module test, not KUnit, but thorough.
- **bitmap-str.c `bitmap_parse`/`bitmap_parselist`**: chunk-count, `-EOVERFLOW` and `bitmap_set_region` overflow (`:194`) handling all consistent with `lib/test_bitmap.c:627-656` expectations. nmaskbits<=0 is a caller-contract violation.
- **string.c `sized_strscpy`, `memchr_inv`, `strnstr`**: traced word-at-a-time tail logic and the `bytes<=16` fast path; covered by `string_kunit.c`.
- **sort.c / list_sort.c**: list_sort merge takes `a` on equality (`lib/list_sort.c:20,56`) — stable as documented. sort.c is heapsort; non-stability is by design (callers must not rely on it).
- **iov_iter**: zero-length copies are short-circuited in `iterate_and_advance2` (`include/linux/iov_iter.h:296-299`) before `iterate_iovec`/`iterate_bvec` can advance a segment; existing `kunit_iov_iter.c` covers the matrix.
- **nlattr.c validation**: NLA_STRING/NUL_STRING fallthrough (`:471-496`), nested-array depth accounting (:525-547 passing depth into `nla_validate_array` which adds 1) and `nla_ok` guards (`include/net/netlink.h:1304-1309`) all check out. One rejected low-confidence item: `nla_policy_len()` (`lib/nlattr.c:693-709`) accumulates into an `int` and would wrap with ~33k policies of len 65535, but no in-tree policy is remotely that large — attackers don't control policies, so not worth a patch slot.
- **vsprintf.c**: `skip_atoi` (`:180-189`) can signed-overflow on a >INT_MAX literal field width, defeating the `set_field_width` clamp (`:2650-2654`), but format strings are trusted kernel literals; rejected as unrealistic. Number formatting itself (`number()`, `put_dec`) traced clean.
- **parser.c `match_wildcard`, glob.c `glob_match`**: brute-forced `match_wildcard` against fnmatch semantics for all patterns/strings over {a,b,*,?} up to lengths 4/5 — zero mismatches. glob's `str_end` sentinel over-advance (`lib/glob.c:84-87,151`) never dereferences past the bound.
- **seq_buf.c, linear_ranges.c, base64.c, uuid.c, hexdump.c, kfifo.c**: read through; boundary arithmetic in each is guarded (kfifo recsize is macro-limited to 1/2; base64 pad/tail state machine rejects non-canonical trailing bits at `:176,181`).

## Bottom line

Post candidates #1 (parser trailing junk) and #2 (sbitmap get_batch last-bit) first — both are one-to-three-line fixes with deterministic KUnit tests and no upstream fix found. #3 is the cheapest existing-suite addition. #4/#5 are real but need intent/defensive-validation buy-in from reviewers.
