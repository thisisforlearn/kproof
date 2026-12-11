# sbitmap batch/shallow fixes — patch implementation (findings3/fix-sbitmap-patch.md)

Date: 2026-12-11. Kernel tree `D:\bugs-in-linux\linux` HEAD
`36727e33dc6a7655d52370afb22696a0b418d70c`, read-only (no kernel file
modified; `git status` clean for `lib/sbitmap.c`, `lib/Kconfig.debug`,
`lib/tests/`, `include/linux/sbitmap.h`). Deliverables:

- `patches/sbitmap-batch-fix.patch` — [PATCH 1/2] fix (all three sub-bugs).
- `patches/sbitmap-kunit-test.patch` — [PATCH 2/2] KUnit tests (new file).

Series order: fix first, tests second (kernel convention; CI can still
apply patch 2 alone on baseline to demonstrate failure — it touches
disjoint files).

Correction to the task brief: there is **no existing
`lib/tests/sbitmap_kunit.c`** in this tree (`glob **/*sbitmap*` finds
only `lib/sbitmap.c` + `include/linux/sbitmap.h`, as in
`findings3/sbitmap-batch.md` §4.3). Patch 2 therefore creates the file
plus `CONFIG_SBITMAP_KUNIT_TEST` wiring, following `glob_kunit.c` /
`GLOB_KUNIT_TEST` style.

## 1. Duplicate check (2026-12-11)

- `https://raw.githubusercontent.com/torvalds/linux/master/lib/sbitmap.c`:
  lines 539 (`if (val == (1UL << (map_depth - 1)) - 1)`), 546
  (`get_mask = ((1UL << nr_tags) - 1) << nr;`) and the whole
  `__map_depth_with_shallow()` body (211-229) are **verbatim identical**
  to the local tree. No landed fix for A, B, or C.
- GitHub commits API `repos/torvalds/linux/commits?path=lib/sbitmap.c`:
  latest is `45fa9f97e652` (2025-08-07, "make sbitmap_get_shallow()
  internal", Yu Kuai) on top of `42e6c6ce03fd` (2025-08-07, shallow
  whole-bitmap conversion). Commit search `sbitmap get_batch` returns
  only historical commits (2021-2024, see §4). No pending-batch-fix
  commit landed.
- lore.kernel.org (`?q=sbitmap_queue_get_batch`) and patchwork linux-block
  API: both returned the Anubis bot-check page again on 2026-12-11
  (reconfirming the main-agent result). In-flight unlanded patches
  therefore cannot be excluded from this environment — re-run from a
  real browser before sending.
- Verdict: **KEEP all three sub-bugs** (no DROP).

## 2. Re-verification in current `lib/sbitmap.c`

### A. Last-bit skip — CONFIRMED (`lib/sbitmap.c:539-540`)

```c
val = READ_ONCE(map->word);
if (val == (1UL << (map_depth - 1)) - 1)
    goto next;
nr = find_first_zero_bit(&val, map_depth);
```

`(1UL << (map_depth-1)) - 1` masks bits `0..map_depth-2`; equality means
only the last bit is free, and the word is skipped without reaching
`find_first_zero_bit`. Wrong for `nr_tags == 1` (expected normalised
mask `1` @ offset `map_depth-1`, cf. `:550` `(get_mask & ~val) >> nr`);
harmless for `nr_tags > 1`. Empty `depth=1` bitmap (`val==0 ==
(1UL<<0)-1`) always returns 0.

Fix: delete the skip (and the now-unused `next:` label).
`find_first_zero_bit` + `nr + nr_tags <= map_depth` already reject
unsatisfiable words, so `nr_tags > 1` semantics are unchanged.

### B. UB shift — CONFIRMED (`lib/sbitmap.c:546`)

`get_mask = ((1UL << nr_tags) - 1) << nr;` — UB for
`nr_tags == BITS_PER_LONG` (reachable iff `nr==0` and
`map_depth==BITS_PER_LONG`) and for `nr_tags <= 0` (via unsigned wrap).
On x86-64 this silently yields `get_mask==0` → spurious 0; under
`CONFIG_UBSAN_SHIFT` it splats.

Fix: early guard `if (nr_tags <= 0 || nr_tags > BITS_PER_LONG) return 0;`
(matches previous outcome for `> BITS_PER_LONG`: no word can hold the
run) and mask via `get_mask = (~0UL >> (BITS_PER_LONG - nr_tags)) << nr;`
— same idiom as `lib/sbitmap.c:74`. Post-guard the right-shift is in
`[0, BITS_PER_LONG-1]`; `nr_tags == BITS_PER_LONG` yields `~0UL` shifted
by `nr==0` (forced by `nr + nr_tags <= map_depth <= BITS_PER_LONG`).

### C. Shallow sum — CONFIRMED (`lib/sbitmap.c:211-229`)

```c
shallow_word_depth = word_depth * shallow_depth;
reminder = do_div(shallow_word_depth, sb->depth);
if (reminder >= (index + 1) * word_depth)
    shallow_word_depth++;
```

Python model replicating this arithmetic exactly (same word-boundary
structure), 2026-12-11:

```
(7, 2, 4)    old [2, 1] sum 3   new [2, 2] sum 4
(100, 6, 10) old [6, 3] sum 9   new [6, 4] sum 10
(7, 2, 6)    old [3, 2] sum 5   new [3, 3] sum 6
depth<200, shift<7, 1<=shallow<depth: total=137907
  old_bad=15995  old_over(=sum>shallow)=0  new_bad=0
findings-range (depth<80, shift<5): total=15405 old_bad=1228
```

Matches `findings3/sbitmap-batch.md` §2.5 (1228). Fix: telescoping
cumulative boundaries — allowance =
`floor(end*shallow/depth) - floor(start*shallow/depth)` where
`start = index << shift`, `end = start + word_depth` (u64 + `do_div`);
sum telescopes to exactly `shallow_depth`. Only the distribution of
remainder bits changes; equal-word totals preserved.

## 3. Patches

### [1/2] `patches/sbitmap-batch-fix.patch`

Subject: `sbitmap: fix batch allocation skipping last-bit-free word`
(one fix patch for A+B+C: same file/function area; splitting per-bug
would triple review overhead for one KUnit suite — the brief's
preferred shape). Two hunks in `__map_depth_with_shallow()` +
`__sbitmap_queue_get_batch()` (`lib/sbitmap.c` only).

Fixes tags (both proven via GitHub history, §4):
`Fixes: 9672b0d43782 ("sbitmap: add __sbitmap_queue_get_batch()")` (A+B
introduced there — the 2021 patch contains both the skip line and the
`1UL << map_tags` mask) and
`Fixes: 42e6c6ce03fd ("lib/sbitmap: convert shallow_depth from one word to the whole sbitmap")`
(C introduced there).

### [2/2] `patches/sbitmap-kunit-test.patch`

Subject: `sbitmap: add KUnit tests for batch and shallow allocation`.
New `lib/tests/sbitmap_kunit.c` (suite `"sbitmap"`, 7 cases) +
`CONFIG_SBITMAP_KUNIT_TEST` (`lib/Kconfig.debug`, `select SBITMAP`) +
Makefile line. Cases: `depth1_last_bit`, `last_bit_full_word`,
`last_bit_each_word` (A3, offset ∈ {3,7}), `full_word`
(`nr_tags==BITS_PER_LONG` → `~0UL`, B), `invalid_nr_tags` (0/-1/>BPL
guard; passes pre-fix on x86-64, regression guard only),
`shallow_uneven_words` (7/2/4 → 4 allocations, C),
`shallow_uneven_words_large` (100/6/10 → 10, `#if BITS_PER_LONG == 64`).
No export added for the test; must be built-in (`=y`).

CI fragment: `CONFIG_KUNIT=y`, `CONFIG_SBITMAP=y`,
`CONFIG_SBITMAP_KUNIT_TEST=y`; run
`tools/testing/kunit/kunit.py run --arch=um --kunitconfig=<fragment> 'sbitmap*'`.
Expected: test-only on baseline → `not ok` for depth1/last-bit/full-word/
shallow cases; fix+test → all `ok`. (Not built/run here — read-only
mandate.)

## 4. Introducing-commit evidence (GitHub)

- `9672b0d43782047b1825a96bafee1b6aefa35bc2` "sbitmap: add
  __sbitmap_queue_get_batch()" (2021-10-09, Jens Axboe): diff shows
  `if (map->word == (1UL << (map->depth - 1)) - 1) continue;` and
  `get_mask = ((1UL << map_tags) - 1) << nr;` — source of A and B.
  (`fbb564a55780` later cites it in its own Fixes tag.)
- `42e6c6ce03fd3e41e39a0f93f9b1a1d9fa664338` "lib/sbitmap: convert
  shallow_depth from one word to the whole sbitmap" (2025-08-07, Yu
  Kuai): API message states the helper exists "to calculate available
  bits in each word" — source of C's distribution logic.
- Local tree is a shallow clone (single commit), so these were proven
  via GitHub API/patch fetch, not local `git log`.

## 5. Validation (all run 2026-12-11, kernel untouched)

| Check | Result |
|---|---|
| `git apply --check` fix alone on pristine tree | exit 0 |
| `git apply --check` test alone on pristine tree (baseline-fail CI leg) | exit 0 |
| Combined order in scratch tree (`artifacts/tmp-sbitmap/applytest`, fresh copy): apply fix then test | both exit 0; `sbitmap_kunit.c` created; fixed lines present (`do_div(end,...)` @231, mask @553) |
| `checkpatch.pl --strict` fix patch (MSYS2 perl, from `linux/`) | **0 errors**, 3 warnings, 0 checks, 65 lines. Warnings are shallow-clone artifacts only: "Unknown commit id '9672b0d43782'/'42e6c6ce03fd'" (commits absent from this shallow clone; resolved on a full tree). |
| `checkpatch.pl --strict` test patch | **0 errors**, 1 warning, 0 checks, 169 lines. Warning: generic "added file, does MAINTAINERS need updating?" for the new test file (no MAINTAINERS entry added — kept patch minimal; add if maintainer wants). Alignment CHECKs found in first pass were fixed via checkpatch's own suggested indent and re-verified clean. |
| `git send-email --dry-run` fix patch | exit 0, Result: OK |
| `git send-email --dry-run` test patch | exit 0, Result: OK |
| `git send-email --dry-run` concatenated series (`tmp-sbitmap/series.mbox`) | exit 0, Result: OK |
| Format | LF-only, 0 trailing-whitespace lines, subjects ≤ 75 chars excl. `Subject:`/tag prefix (69/69), `Signed-off-by` on both, mbox `From`+Date headers |

Patches were generated from edited copies under
`artifacts/tmp-sbitmap/{orig,fixed,testtree}` via `git diff --no-index`
+ python assembler (`assemble.py`, scratch only). Nothing else in the
repo was created/modified except the two patches and this file.
