# lib/sbitmap.c `__sbitmap_queue_get_batch()` — verification (findings3/sbitmap-batch.md)

Date: 2026-12-11. Tree: `D:\bugs-in-linux\linux`, HEAD `36727e33dc6a7655d52370afb22696a0b418d70c` (2026-12-07, shallow clone). Prior candidate: `findings2/lib-kunit.md` #2 (and #4 for shallow) — read first, re-verified below; two corrections to it in §2.4/§3. Kernel read-only; nothing built/run/modified except this file.

## Verdict summary

| Sub-bug | Site | Verdict |
|---|---|---|
| A. Last-bit skip: word skipped when only its last bit is free | `lib/sbitmap.c:539-540` | **CONFIRMED** (API contract). Low in-tree impact via blk-mq (fallback exists, §3). |
| B. UB shift `1UL << nr_tags` when `nr_tags == BITS_PER_LONG` (+ no `nr_tags` range guard) | `lib/sbitmap.c:546` | **CONFIRMED** (C UB, reachable). Same fix as A. |
| C. Shallow allowances sum to `shallow_depth - 1` for many uneven geometries | `lib/sbitmap.c:211-229` | **CONFIRMED, separate bug/commit.** Intent now confirmed by upstream commit message (§2.5), not just inferred. |

Overall: **KEEP** (not DROP), contingent on a browser re-run of the lore/patchwork searches in §1 before posting — those were Anubis-blocked from this environment. No landed fix exists upstream (§1).

---

## 1. Duplicate check (done first)

Attempts on 2026-12-11:

- `websearch` (3 queries: lore `__sbitmap_queue_get_batch` 2026 patch; patchwork block sbitmap; syzbot sbitmap) — all failed `HTTP 402`.
- `webfetch https://lore.kernel.org/all/?q=[sbitmap]+queue_get_batch` — returned the Anubis bot-check page ("Making sure you're not a bot!"), no results. Same for `https://patchwork.kernel.org/project/linux-block/list/?q=sbitmap` and its API endpoint `api/projects/linux-block/patches/?q=sbitmap`, and for git.kernel.org log view. **In-flight (unlanded) patches therefore cannot be excluded from here.**
- syzbot: fetched `https://syzkaller.appspot.com/upstream` (open-bugs list); no sbitmap-titled bug appeared in the returned page. This is a first-page check only, not a full-text search — stated honestly, not proof of absence.
- Landed-fix check (strong, accessible):
  - `https://raw.githubusercontent.com/torvalds/linux/master/lib/sbitmap.c` fetched 2026-12-11: lines 539 (`if (val == (1UL << (map_depth - 1)) - 1)`) and 546 (`get_mask = ((1UL << nr_tags) - 1) << nr;`) are **verbatim identical** to the local tree. No landed fix.
  - GitHub commits API for `lib/sbitmap.c` (`https://api.github.com/repos/torvalds/linux/commits?path=lib/sbitmap.c`): latest commits are Yu Kuai 2025-08-07 (`45fa9f97e652` "make sbitmap_get_shallow() internal", `42e6c6ce03fd` shallow-depth conversion, see §2.5). No `get_batch` fix commit after them.

Conclusion: no duplicate found; **not DROP**. Before posting, re-run lore + patchwork (linux-block) searches from a real browser and drop/stack if an in-flight patch exists.

## 2. Re-verification, precisely

### 2.1 The function today (`lib/sbitmap.c:515-565`)

```c
unsigned long __sbitmap_queue_get_batch(struct sbitmap_queue *sbq, int nr_tags,
                                        unsigned int *offset)
{
    ...
    if (unlikely(sb->round_robin))
        return 0;                                    /* :523 */
    depth = READ_ONCE(sb->depth);
    hint = update_alloc_hint_before_get(sb, depth);
    index = SB_NR_TO_INDEX(sb, hint);
    for (i = 0; i < sb->map_nr; i++) {
        struct sbitmap_word *map = &sb->map[index];
        unsigned int map_depth = __map_depth(sb, index);   /* h:174-179 */
        sbitmap_deferred_clear(map, 0, 0, 0);
        val = READ_ONCE(map->word);
        if (val == (1UL << (map_depth - 1)) - 1)           /* :539 */
            goto next;
        nr = find_first_zero_bit(&val, map_depth);         /* :542 */
        if (nr + nr_tags <= map_depth) {                   /* :543 */
            ...
            get_mask = ((1UL << nr_tags) - 1) << nr;       /* :546 */
            while (!atomic_long_try_cmpxchg(ptr, &val, get_mask | val))
                ;
            get_mask = (get_mask & ~val) >> nr;            /* :550 */
            if (get_mask) { *offset = nr + (index << sb->shift); ... return get_mask; }
        }
next:   if (++index >= sb->map_nr) index = 0;
    }
    return 0;
}
```

`map_depth` (`include/linux/sbitmap.h:174-179`): `1U << sb->shift` for non-last words, `sb->depth - (index << sb->shift)` for the last word — always in `1..BITS_PER_LONG` for `depth > 0`. For `depth == 0`, `map_nr == 0` (`lib/sbitmap.c:117,120-123`) so the loop never runs: no UB at :539 in that case, just `return 0`.

### 2.2 Sub-bug A — the skip condition is off by one bit

`(1UL << (map_depth - 1)) - 1` is the mask of bits `0..map_depth-2`. Equality with `val` (bits ≥ `map_depth` are never allocated, so are 0 in a well-formed word) means: **every bit except the last is set, the last bit is the word's only free bit.** The code then skips the word entirely (`goto next`), without ever reaching `find_first_zero_bit`.

- For `nr_tags > 1` this skip is harmless: a run starting at the last bit has length 1 < `nr_tags`, so :543 would reject the word anyway.
- For `nr_tags == 1` it is wrong: `nr = map_depth-1`, `nr + 1 <= map_depth` holds, the bit should be allocated.
- If any *other* word can satisfy the request, the loop finds it and the bug is masked. Failure requires every candidate word to be in last-bit-only state — trivially true for `map_nr == 1`.

The header contract (`include/linux/sbitmap.h:446-457`) says only "Try to allocate a batch of free bits… Return: Mask of allocated tags, 0 if none are found", with **no `nr_tags >= 2` restriction**. If the line was meant as a "word full" fast path, it should have been `(1UL << map_depth) - 1` — and even that is redundant, because `find_first_zero_bit` + :543 already reject a full word (`nr == map_depth`).

### 2.3 Sub-bug B — shift UB at :546, reachable exactly at `nr_tags == BITS_PER_LONG`

`1UL << nr_tags` is UB in C if `nr_tags < 0` or `nr_tags >= BITS_PER_LONG` (64 on 64-bit, 32 on 32-bit). Reachability is gated by :543 (`nr + nr_tags <= map_depth`, `nr` = first zero bit):

| `nr_tags` | Enters :546 block? | UB? |
|---|---|---|
| `1 .. BITS_PER_LONG-1` | yes, if a run fits | no |
| `== BITS_PER_LONG` | **yes iff `nr == 0` and `map_depth == BITS_PER_LONG`** (empty enough word) | **UB — shift by width** |
| `> BITS_PER_LONG` | never (`nr + nr_tags > map_depth ≥ nr`, no overflow for `int` values) | no (unreachable) |
| `0` | yes | no; `get_mask == 0`, falls through, returns 0 eventually |
| `< 0` | only via unsigned wrap for `nr ≥ 1` (e.g. `-1`: `nr + ULONG_MAX` wraps to `nr-1 ≤ map_depth`) | **UB (negative shift)** — latent, no in-tree caller passes ≤ 0 (§3) |

On x86-64 the masked shift makes `1UL << 64 == 1UL`, so `get_mask == 0`, the cmpxchg is a no-op and the function returns 0 — but that is incidental to the machine shift, not C semantics; a compiler is entitled to assume `nr_tags < 64` here. (With `CONFIG_UBSAN_SHIFT` this is also a runtime-error splat.) Note :539's shift is safe: `map_depth - 1 ∈ [0, BITS_PER_LONG-1]`.

### 2.4 Minimal failing states (expected vs actual), and corrections to the prior candidate

| # | State | Request | Expected | Actual |
|---|---|---|---|---|
| A1 | `depth=1`, `shift=-1` (auto→6, `map_nr=1`, `map_depth=1`), word = 0 (empty!) | `nr_tags=1` | mask `1`, offset `0` | **0** — `(1UL<<0)-1 == 0 == val` → skip |
| A2 | `depth=BITS_PER_LONG`, `shift=ilog2(BITS_PER_LONG)`, bits `0..BPL-2` set (`word = (1UL<<(BPL-1))-1`), last bit free | `nr_tags=1` | mask **`1`** (see correction), offset `BPL-1` | **0** |
| A3 | `depth=8, shift=2`, words `{0,1,2,4,5,6}` set, only bits 3 and 7 free | `nr_tags=1` | mask `1`, offset `3` or `7` (hint-dependent) | **0** (both words skipped) |
| B1 | `depth=BITS_PER_LONG`, `shift=ilog2(BITS_PER_LONG)`, word empty | `nr_tags=BITS_PER_LONG` | mask `~0UL`, offset `0` | **0** on x86-64 (UB shift → `get_mask=0`); UB in C |

A1 needs no pre-setting at all: an empty 1-tag bitmap cannot batch-allocate its only tag. Deterministic regardless of the random alloc hint (`init_alloc_hint`, `lib/sbitmap.c:20-25`): single word, or `depth=1` forces hint 0.

**Correction 1:** the prior candidate's A2 expected mask "`1UL<<63`" is wrong. The returned mask is normalized at :550 (`(get_mask & ~val) >> nr`), so the correct expectation is mask `1`, `offset=63` (caller adds offset; cf. `block/blk-mq-tag.c:140-141`).

**Sibling comparison — non-batch path is correct:** `__sbitmap_queue_get` (`lib/sbitmap.c:509-513`) → `sbitmap_get` → `__sbitmap_get` (:261-279) → `sbitmap_find_bit` (:231-259) → `sbitmap_find_bit_in_word`/`__sbitmap_get_word` (:158-209), which uses `find_next_zero_bit(word, depth, hint)` with the full `__map_depth` and fails only at `nr >= depth`. The last bit (index `depth-1`) is allocated normally there. The batch path's skip has no counterpart — it is an anomaly, not an intended "avoid the last bit" policy.

### 2.5 Sub-bug C — shallow-depth sum shortfall (`lib/sbitmap.c:211-229`)

```c
shallow_word_depth = word_depth * shallow_depth;
reminder = do_div(shallow_word_depth, sb->depth);
if (reminder >= (index + 1) * word_depth)
    shallow_word_depth++;
```

The per-word allowance is used as a search-depth prefix in `sbitmap_find_bit` (:241-246), so the total number of shallow-allocatable bits in an empty bitmap is the **sum of allowances**. That sum must equal `shallow_depth`: this is now documented intent, not inference — upstream commit `42e6c6ce03fd` (2025-08-07, "lib/sbitmap: convert shallow_depth from one word to the whole sbitmap", https://github.com/torvalds/linux/commit/42e6c6ce03fd3e41e39a0f93f9b1a1d9fa664338) states shallow_depth now applies to the whole bitmap and the helper exists "to calculate available bits in each word" (previously per-word shallow allowed `map_nr ×` the intended limit, e.g. BFQ `shallow_depth=1`).

The `(index+1) * word_depth` threshold mixes a per-word remainder with a cumulative bound and loses one bit whenever the last word is uneven, e.g.:

- `depth=7, shift=2` (word depths 4,3), `shallow=4`: allowances `[2,1]`, sum **3**. Proportional: `[2,2]`.
- `depth=100, shift=6` (64,36), `shallow=10`: `[6,3]`, sum **9** vs `[6,4]`.
- `depth=7, shift=2, shallow=6`: `[3,2]`, sum **5**.

Enumeration (inline reimplementation of :211-229 vs the cumulative formula in §4, `depth<80`, `shift<5`, all `1≤shallow<depth`): **1228 configurations sum to `shallow-1`, 0 sum above `shallow`**; the cumulative formula sums exactly in all of them. (A first enumeration attempt via a `Md()` PowerShell helper was discarded — `Md` aliases `mkdir` — and replaced by the inline version whose output is quoted here.)

## 3. Impact — honest tracing through the only in-tree caller

`git grep __sbitmap_queue_get_batch` over `block lib drivers include` finds exactly one caller chain:

- `blk_mq_get_tags()` (`block/blk-mq-tag.c:130-143`) → `__sbitmap_queue_get_batch(bt, nr_tags, offset)`, guarded to skip batch entirely when `shallow_depth`, `BLK_MQ_REQ_RESERVED`, or `BLK_MQ_F_TAG_QUEUE_SHARED`.

- `__blk_mq_alloc_requests_batch()` (`block/blk-mq.c:460-496`): loops `blk_mq_get_tags(data, data->nr_tags - nr, …)` until satisfied or `tag_mask == 0` (returns `NULL` if `nr==0`, else breaks with partial batch).
- `__blk_mq_alloc_requests()` (`block/blk-mq.c:583-600`): batch is attempted only if `data->nr_tags > 1` (set from `plug->nr_ios` at :632/:3059); on `NULL` it sets `data->nr_tags = 1` and **falls back to `blk_mq_get_tag()`** — the correct non-batch path, which also handles waiting.

Consequences, per sub-bug:

- **A:** As shown in §2.2, A only bites when the *remaining* request in the batch loop is exactly 1 (a later iteration after partial success) **and** every word is last-bit-only. Effect: the batch loop breaks early with a partial batch; the next allocation uses the single-tag path. **No IO error, no stall** — at most a lost batching opportunity under tag pressure (e.g. depth 128, only bits 63/127 free, plug wants one more). The prior candidate's "alloc failure" framing is correct at the `__sbitmap_queue_get_batch` API level (depth=1 returns 0 for an empty bitmap) but must not be sold as an IO failure for blk-mq.
- **B:** Reachable in-tree when `plug->nr_ios == 64` (first batch call passes 64; >64 cannot enter :546, <64 is fine). On x86-64 it degrades to `tag_mask=0` → `NULL` → single-tag fallback. No stall/error in practice on x86-64/ARM64 masked-shift hardware; the real problem is C UB (compiler/UBSAN). A direct API caller asking for exactly `BITS_PER_LONG` tags from an empty full word gets spurious 0.
- **Negative/zero `nr_tags`:** unreachable from blk-mq (loop condition `data->nr_tags > nr`, initial `nr_tags > 1` gate). Guarding is defensive API hygiene, bundled with B's fix.
- **C:** Elevators kyber (`block/kyber-iosched.c:50,410,550`, async = 75% of `nr_requests`), mq-deadline (`block/mq-deadline.c:488,494,559`, async = `nr_requests`), BFQ (`block/bfq-iosched.c:726,7139,7354`, incl. `max(async>>2,1)` limits down to shallow=1) go through `sbitmap_queue_get_shallow` (`lib/sbitmap.c:567-574`) / `blk_mq_set_min_shallow_depth` (`block/blk-mq-sched.h:129-138`). Where C bites, the elevator's async limit is silently one request stricter than configured (never looser — enumeration found no over-allocation). Scheduler depths are usually equal-word geometries where C does not bite (e.g. depth 128/shift 5, shallow 96 → `[24,24,24,24]`), so typical impact is nil; odd `nr_requests` values hit it.

Out-of-tree/future direct callers of the exported-by-header API (note: `__sbitmap_queue_get_batch` itself has **no `EXPORT_SYMBOL`** — only `__sbitmap_queue_get` at `lib/sbitmap.c:513`, `sbitmap_queue_init_node` at :477, `sbitmap_queue_get_shallow` at :574) have no fallback and see plain spurious allocation failure.

## 4. Fix design

### 4.1 Batch (sub-bugs A+B, one hunk, `lib/sbitmap.c:523-546`)

```c
    if (unlikely(sb->round_robin))
        return 0;
    if (nr_tags <= 0 || nr_tags > BITS_PER_LONG)
        return 0;
    ...
    val = READ_ONCE(map->word);
    /* delete :539-540 (the map_depth-1 skip) entirely */
    nr = find_first_zero_bit(&val, map_depth);
    if (nr + nr_tags <= map_depth) {
        ...
        get_mask = ((nr_tags == BITS_PER_LONG ? ~0UL
                                              : ((1UL << nr_tags) - 1)) << nr;
```

Argument:

- Deleting the skip is safe and semantics-preserving for all `nr_tags > 1` cases (the word was going to be rejected at :543 anyway) and fixes A for `nr_tags == 1`. A full word costs one `find_first_zero_bit` — the same word-at-a-time scan the function already does; if a fast path is wanted it must be the safe full-mask form, but simplicity wins.
- The early guard makes the ternary's shift exact: after it, `1 ≤ nr_tags ≤ BITS_PER_LONG`; the only shift-by-width case is explicitly `~0UL`, and `<< nr` is then necessarily `<< 0` (since `nr + BITS_PER_LONG ≤ map_depth ≤ BITS_PER_LONG` ⇒ `nr == 0`). For `nr_tags > BITS_PER_LONG`, returning 0 immediately is equivalent to today's loop outcome (no single word can hold the run). This also closes the negative-`nr_tags` wrap/UB hole.
- Partial-batch cmpxchg semantics (:547-555) are untouched.

### 4.2 Shallow (sub-bug C, separate commit preferred)

Replace the body of `__map_depth_with_shallow` (`lib/sbitmap.c:211-229`) with cumulative proportional boundaries:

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

Argument: allowances are differences of successive values of `floor(cum_bits × shallow / depth)` over word boundaries `0 = b0 < b1 < … < b_mapnr = depth`; the sum telescopes to `floor(depth × shallow/depth) − 0 = shallow_depth` for every geometry (verified by enumeration, §2.5). Each term is ≥ 0 (monotone floors) and ≤ `word_depth`. Products fit `u64` (both factors ≤ `UINT_MAX`). Only the *distribution* of remainder bits changes vs today (Bresenham-style spread vs the old front-loaded attempt) — call this out in the commit message; the total, which is the documented whole-bitmap semantics from `42e6c6ce03fd`, becomes exact. Equal-word totals are preserved.

Recommendation: two commits — (1) batch A+B with its tests, (2) shallow C with its test — since C changes distribution and may draw elevator-owner review.

### 4.3 KUnit tests (new suite; no sbitmap test exists today)

`glob **/*sbitmap*` finds only `lib/sbitmap.c` + `include/linux/sbitmap.h`; `git grep -i sbitmap -- lib/tests tools/testing/selftests` is empty. New file **`lib/tests/sbitmap_kunit.c`**, suite `"sbitmap"`, wired like neighbouring lib tests (`lib/Kconfig.debug:2524` STRING_KUNIT_TEST pattern; `lib/tests/Makefile` `obj-$(CONFIG_…)` lines):

```make
# lib/tests/Makefile
obj-$(CONFIG_SBITMAP_KUNIT_TEST) += sbitmap_kunit.o
```
```kconfig
# lib/Kconfig.debug
config SBITMAP_KUNIT_TEST
	tristate "KUnit test for sbitmap queue allocation" if !KUNIT_ALL_TESTS
	depends on KUNIT
	select SBITMAP
	default KUNIT_ALL_TESTS
```

⚠️ **Must be built-in (`=y`) for CI** (see §5): `__sbitmap_queue_get_batch` is not exported, so a modular (`=m`) test cannot link to it. Do not add an export just for the test.

Test cases (arch-generic via `BITS_PER_LONG`; `sbq.sb.map[0].word` preset is safe — `cleared` is zero from `kvzalloc`, and `sbitmap_deferred_clear(map,0,0,0)` at :537 with `depth==0` returns without touching `word`):

```c
#include <kunit/test.h>
#include <linux/sbitmap.h>
#include <linux/numa.h>
#include <linux/slab.h>

static void sbitmap_get_batch_depth1_last_bit(struct kunit *test)
{
    struct sbitmap_queue sbq;
    unsigned int offset = 0xdead;
    KUNIT_ASSERT_EQ(test, sbitmap_queue_init_node(&sbq, 1, -1, false,
                                                  GFP_KERNEL, NUMA_NO_NODE), 0);
    KUNIT_EXPECT_EQ(test, __sbitmap_queue_get_batch(&sbq, 1, &offset), 1UL);
    KUNIT_EXPECT_EQ(test, offset, 0U);
    sbitmap_queue_free(&sbq);
}

static void sbitmap_get_batch_last_bit_full_word(struct kunit *test)
{
    struct sbitmap_queue sbq;
    unsigned int offset;
    KUNIT_ASSERT_EQ(test, sbitmap_queue_init_node(&sbq, BITS_PER_LONG,
                        ilog2(BITS_PER_LONG), false, GFP_KERNEL, NUMA_NO_NODE), 0);
    sbq.sb.map[0].word = (1UL << (BITS_PER_LONG - 1)) - 1; /* only last bit free */
    KUNIT_EXPECT_EQ(test, __sbitmap_queue_get_batch(&sbq, 1, &offset), 1UL);
    KUNIT_EXPECT_EQ(test, offset, (unsigned int)(BITS_PER_LONG - 1));
    sbitmap_queue_free(&sbq);
}

static void sbitmap_get_batch_full_word(struct kunit *test)   /* sub-bug B */
{
    struct sbitmap_queue sbq;
    unsigned int offset;
    KUNIT_ASSERT_EQ(test, sbitmap_queue_init_node(&sbq, BITS_PER_LONG,
                        ilog2(BITS_PER_LONG), false, GFP_KERNEL, NUMA_NO_NODE), 0);
    KUNIT_EXPECT_EQ(test,
        __sbitmap_queue_get_batch(&sbq, BITS_PER_LONG, &offset), ~0UL);
    KUNIT_EXPECT_EQ(test, offset, 0U);
    sbitmap_queue_free(&sbq);
}

static void sbitmap_get_batch_invalid_nr_tags(struct kunit *test) /* guard, passes pre-fix on x86 too */
{
    struct sbitmap_queue sbq;
    unsigned int offset;
    KUNIT_ASSERT_EQ(test, sbitmap_queue_init_node(&sbq, BITS_PER_LONG,
                        ilog2(BITS_PER_LONG), false, GFP_KERNEL, NUMA_NO_NODE), 0);
    KUNIT_EXPECT_EQ(test, __sbitmap_queue_get_batch(&sbq, 0, &offset), 0UL);
    KUNIT_EXPECT_EQ(test, __sbitmap_queue_get_batch(&sbq, -1, &offset), 0UL);
    KUNIT_EXPECT_EQ(test,
        __sbitmap_queue_get_batch(&sbq, BITS_PER_LONG + 1, &offset), 0UL);
    sbitmap_queue_free(&sbq);
}

static void sbitmap_get_shallow_uneven_words(struct kunit *test)  /* sub-bug C */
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
plus the usual `kunit_case` array / `kunit_suite { .name = "sbitmap" }` / `kunit_test_suite(...)` / `MODULE_LICENSE("GPL")` boilerplate (cf. `lib/tests/glob_kunit.c:113-125`). Optional extra: `depth=100, shift=6, shallow=10` expecting 10 (guard with `#if BITS_PER_LONG == 64`; on 32-bit that geometry is `-EINVAL` at `lib/sbitmap.c:112-113`). A3 from §2.4 can be added asserting `mask==1 && (offset==3 || offset==7)`.

## 5. CI — built-in KUnit, boot-log KTAP, test-only baseline fails

Same pattern as other lib KUnit tests, with the built-in caveat of §4.3:

Fragment (CI scratch file, e.g. via `--kunitconfig`):

```
CONFIG_KUNIT=y
CONFIG_SBITMAP=y
CONFIG_SBITMAP_KUNIT_TEST=y
```

(`CONFIG_SBITMAP` is a plain bool, `lib/Kconfig:577`, normally `select`ed by `BLOCK` at `block/Kconfig:9`; selecting it directly keeps the fragment valid on a minimal UML config that has no block layer. `=y` is mandatory, not `=m`, because `__sbitmap_queue_get_batch` is unexported.)

Run (not executed here — read-only mandate):

```
tools/testing/kunit/kunit.py run --arch=um --kunitconfig=<fragment> 'sbitmap*'
```

Expected KTAP in the boot log / kunit.py output:

- **Baseline (test patch only, no fix):**
  ```
  # Subtest: sbitmap
      not ok 1 - sbitmap_get_batch_depth1_last_bit
      not ok 2 - sbitmap_get_batch_last_bit_full_word
      not ok 3 - sbitmap_get_batch_full_word
      not ok 5 - sbitmap_get_shallow_uneven_words
  not ok 1 - sbitmap
  ```
  (`sbitmap_get_batch_invalid_nr_tags` may already pass on x86-64 pre-fix — it is a regression guard, not a baseline discriminator. With `CONFIG_UBSAN=y` the baseline may additionally splat a shift-out-of-bounds report at `lib/sbitmap.c:546`; do not depend on that.)
- **Fixed:** all cases `ok`, suite line `ok 1 - sbitmap`, kunit.py exit 0. Also re-run with `CONFIG_KUNIT_ALL_TESTS=y` fragment to confirm no collateral damage.

CI gate suggestion: two-stage job — (1) test-only patch must produce the `not ok` markers above (proves the tests bite), (2) test+fix patch must be all-`ok`. grep-able markers: `sbitmap_get_batch_depth1_last_bit`, `sbitmap_get_batch_full_word`, `sbitmap_get_shallow_uneven_words`, `ok 1 - sbitmap`.

## Bottom line

Post the batch fix (A+B, §4.1) with the new `sbitmap` KUnit suite first — deterministic, no hardware, API-contract violation with a one-hunk fix. Post the shallow sum fix (C, §4.2) as a separate commit in the same series. Be honest in both commit messages: in-tree blk-mq impact is efficiency-only today (single-tag fallback), and elevators are at most one request stricter than configured — the bugs are real API/semantics violations, not observed IO failures. Re-run the Anubis-blocked lore/patchwork searches from a browser before sending.
