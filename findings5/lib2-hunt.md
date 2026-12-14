# lib core hunt (lib2) — 2026-12-14

Scope: `linux/lib/*.c` excluding `rational.c`, cmdline `match_number`
(`lib/parser.c`, pending elsewhere), `sbitmap.c` (fixed here). Focus files
were read in full or in the relevant regions; every line number below was
re-read and confirmed in the current tree (7.4-rc6). Kernel tree was not
modified; no build/run was performed. Scratch fuzz scripts were used only
under `artifacts\tmp-lib2\` and removed after summarising results.

Duplicate gate: lore.kernel.org was unreachable via plain fetch (Anubis bot
check) and the `websearch` tool failed with HTTP 402 for every query, so
lore was searched through the real browser (proof-of-work awaited).
PatchWork search pages rendered empty / `document.body` was null in the
browser, and a syzbot dashboard query returned 404 — PatchWork/syzbot are
therefore **UNVERIFIED** for every finalist and must be re-checked before
submission. Per-finalist lore queries and verdicts are recorded inline.

## Finalists

### F1. `__bitmap_shift_left/right` overflow into wild `memset` for `shift > nbits` — 3/5

- `lib/bitmap.c:93-122` (`__bitmap_shift_right`), `lib/bitmap.c:138-160`
  (`__bitmap_shift_left`).
- Right shift, 64-bit longs: `nbits=64` (lim=1), `shift=128` → off=2,
  loop at line 99 never runs, then line 121
  `memset(&dst[lim - off], 0, off * sizeof(unsigned long))` with
  `lim - off` unsigned-underflowing to 4294967295 — a 16-byte memset at
  `dst[~4G]` (~32 GiB away). `off == lim` (shift in `[nbits, nbits+63]`
  when nbits is word-aligned) happens to zero correctly, masking the bug.
- Left shift: `nbits=64`, `shift=128` → off=2, loop at line 144 skipped
  (k=-2), line 159 `memset(dst, 0, 16)` writes 2 words into a 1-word
  bitmap; `shift=4096` memsets 512 bytes. Heap overflow proportional to
  `shift`.
- The single-word inline wrappers in `include/linux/bitmap.h:580-597`
  have the sibling problem: `>> shift` / `<< shift` with
  `shift >= BITS_PER_LONG` is UB.
- Semantics are well-defined (result should be all-zero, as in the
  `shift` in `[nbits, 2*nbits)` cases that already work), and
  `lib/test_bitmap.c:1527-1570` (`test_zero_nbits`) already codifies
  zero-size hardening for these functions, so a guard
  (`shift >= nbits` → `bitmap_zero`) fits current direction.
  In-tree callers mostly guarantee `shift < nbits` (e.g.
  `net/sctp/tsnmap.c:207-216` explicitly guards `gap >= map->len`), which
  is why this is hardening/API robustness, not a proven reachable exploit.
- KUnit sketch (in `test_bitmap` style): allocate 1- and 3-word bitmaps,
  set bits, `bitmap_shift_right(b, b, 128, 64)` and
  `bitmap_shift_left(b, b, 4096, 64)`; expect all-zero, no KASAN report.
  Pre-fix these corrupt/crash.
- Gate: lore `"__bitmap_shift_right" shift` (112 hits, none relevant),
  `"bitmap_shift_left" nbits shift patch bitmap` (176 hits, none relevant
  on first page), `"__bitmap_shift" patch` (no results). No duplicate
  found on lore; PatchWork/syzbot UNVERIFIED. **3/5**.

### F2. Reed-Solomon `init_rs_internal` accepts params that hang or hit UB — 3/5

- `lib/reed_solomon/reed_solomon.c:221-229` (sanity checks) and
  `lib/reed_solomon/reed_solomon.c:129` (iprim loop).
- No upper bound on `symsize`: checks use `(1<<symsize)`, so
  `symsize = 31` is signed-overflow UB and `symsize >= 32` is shift UB.
  `include/linux/rslib.h:59,70` documents symbol width 1-15 bits; at
  `symsize >= 17` the `uint16_t` tables (`reed_solomon.c:91,95`) truncate
  field values, and at `symsize >= 16` products such as
  `(fcr + i) * prim` in `lib/reed_solomon/decode_rs.c` can overflow
  `int`. The prior "integer overflow on large fcr or prim" series added
  the fcr/prim range checks but left this hole.
- Infinite loop: `for(iprim = 1; (iprim % prim) != 0; iprim += rs->nn);`
  at line 129 never terminates when `gcd(prim, nn) > 1` (needs
  `1 + k*nn ≡ 0 (mod prim)`). Concrete passing-the-checks example:
  `init_rs_gfp(8, 0x11d, 0, 5, 2, GFP_KERNEL)` — nn=255, `iprim % 5` is
  always 1. This runs under `rslistlock` (locked at line 241, codec
  created at line 266), so it also wedges later `init_rs`/`free_rs` users.
- Fix shape: reject `symsize > 15` and `gcd(prim, nn) != 1` in the
  existing sanity block (before allocation/locking). No in-tree caller
  passes bad values (callers use symsize 8/12, prim=1:
  `drivers/md/dm-verity-fec.c:487`, `drivers/mtd/nand/raw/cafe_nand.c:699`).
- KUnit sketch (in `lib/reed_solomon/test_rslib.c` style): expect NULL for
  `init_rs_gfp(8, 0x11d, 0, 5, 2, ...)` and for `symsize` 16/31. The prim
  case hangs pre-fix, so it can only be run post-fix.
- Gate: lore `"init_rs" symsize patch` (hits: 2022 `init_rs16()` proposal,
  rslib test series — no validation fix), `"iprim" rslib` (hits:
  "Fix 16-bit symbol support" 2024, "Fix integer overflow on large fcr or
  prim" — the latter is the already-applied checks at 221-229, not this
  bug). No duplicate found; PatchWork/syzbot UNVERIFIED. **3/5**.

### F3. `bitmap_fold()` divides by zero when `sz == 0` — 2/5

- `lib/bitmap.c:739-750`, specifically line 749
  `set_bit(oldbit % sz, dst)`.
- If `sz == 0` and `orig` has any set bit, this is an unsigned
  division-by-zero panic. The only in-tree caller,
  `mm/mempolicy.c:399` `nodes_fold(tmp, *orig, nodes_weight(*rel))`,
  passes `sz = 0` whenever `rel` is empty (with non-empty `orig`).
  `bitmap_onto` on an empty relmap is documented to return an empty
  bitmap (`lib/bitmap.c:691-692`), so folding to the already-zeroed
  `dst` (line 746) is the consistent result.
- Reachability caveat: `mpol_relative_nodemask` callers may guarantee a
  non-empty relmap (cpuset mems), so I could not prove a live trigger;
  this is a library-contract panic on a parameter the API does not
  document as requiring `sz > 0`.
- KUnit sketch: `bitmap_fold(dst, orig_with_bit0, 0, 64)` — expect
  all-zero dst, no panic. Post-fix only.
- Gate: lore `"bitmap_fold" "divide by zero" OR sz` was a poor broad query
  (~110k hits, nothing relevant on first page); the 2022
  `bitmap_check_params()` series (unmerged) even proposed *removing*
  parameter checks from `bitmap_fold`, i.e. no fix duplicate, but a
  signal maintainers prefer caller-side validation. PatchWork/syzbot
  UNVERIFIED. **2/5**.

### F4. `crc4()` UB for `bits >= 64` (and out-of-range `c`) — 2/5

- `lib/crc/crc4.c:26-41`: line 31 `(1ull << bits)` is UB for
  `bits == 64` (a natural boundary value for a `uint64_t x`) and for
  `bits > 64`/negative; line 38 `x >> i` is UB for `i >= 64` after the
  align-up at line 34. Separately, line 38 indexes `crc4_tab[16]` with
  unchecked `c` (a `uint8_t`), so a caller passing `c > 15` reads past
  the 16-entry table; masking `c &= 0xf` matches the documented
  "starting crc4" domain (previous returns are always < 16).
- In-tree FSI callers pass frame bit counts from the valid-return
  domain, so this is boundary hardening, not a proven live bug.
- KUnit sketch: `crc4(0, ~0ULL, 64)` and `crc4(0xff, 1, 4)` should be
  defined (full-mask result / masked index) with no UBSan/KASAN report.
- Gate: lore `"crc4" "bits" 64 patch lib` (36 hits, none relevant).
  PatchWork/syzbot UNVERIFIED. **2/5**.

### F5. `next_arg()` misses `=` at position 0 (sentinel conflation) — 2/5

- `lib/cmdline.c:248-282`: `equals = 0` doubles as "none found" and
  "found at i=0" (lines 250, 262-264, 271). Input `"=v"` therefore
  returns param `"=v"`, val=NULL instead of param `""`, val `"v"`.
  Quoted case `"\"a=b\""` splits at the `=` inside the quotes for the
  same reason (equals detection at lines 262-264 ignores `in_quote`).
- Impact is parse correctness for boot/module/init classification of
  malformed or quoted tokens (`parse_args` consumers), not memory
  safety; all neighbouring paths (`args[i-1]` uses) are guarded.
- Fix shape: track found-ness separately (e.g. store `i + 1`), which is
  a two-line change; existing tests are in
  `lib/tests/cmdline_kunit.c:181-238`.
- KUnit sketch: `next_arg("=v")` → param `""`, val `"v"`.
- Gate: lore `"next_arg" lib/cmdline patch equals` (42 hits, none
  relevant). PatchWork/syzbot UNVERIFIED. **2/5**.

## Dropped after duplicate search (would-be findings)

- **`lib/packing.c:61-79` `calculate_box_addr()` — REAL, but DUPLICATE.**
  For `QUIRK_LITTLE_ENDIAN` without `QUIRK_LSW32_IS_FIRST` and
  `pbuflen % 4 != 0`, `offset_of_group = len - ((this_group+1)*4)`
  (line 69) underflows `size_t` for the top truncated group; LE
  in-group offsets (0/1) do not wrap back into range the way BE ones
  accidentally do, producing wild addresses in `pack`/`unpack`
  (lines 155-156, 257). E.g. `pack(buf, 0xab, 39, 32, 5, QUIRK_LITTLE_ENDIAN)`
  computes address `2^64-3`. A userspace emulation of the function over
  len 1..24 × all quirks found 36 LE-only mismatches and zero for BE /
  LSW variants; `lib/packing_test.c` covers 18/19-byte buffers only for
  mid-buffer fields and LSW+LE, not LE-only top-group fields.
  Lore query `calculate_box_addr` found, as the top hit dated
  2026-12-14 (today): `[PATCH net] lib: packing: fix buffer underflow
  in calculate_box_addr()`. **Dropped as duplicate** (score would be 4/5).
- **`lib/vsprintf.c` `skip_atoi` overflow — DROPPED (maintainer-declined
  topic).** `skip_atoi` (lines 180-189) overflows `int` for literal
  widths > INT_MAX before the clamps at lines 2650-2660, and `vsscanf`
  truncates into `s16 field_width` (line 3473, assigned line 3517).
  Lore: 2019 RFC "[PATCH RFC] sscanf: Fix integer overflow with sscanf
  field width" (never applied), and the 2026-03-25/26 thread
  "[PATCH v5 0/2] lib/vsprintf: Fixes size check" where the author
  explicitly agreed *not* to push a `skip_atoi` overflow fix ("better
  to be checked by review process") after maintainer feedback.
  Re-submitting would repeat a declined discussion. **Dropped.**

## Investigated and rejected (negative results)

- `lib/find_bit.c` `FIND_NTH_BIT` returns values `> size` when the nth
  bit is absent (e.g. size=192, weight=8, n=8 → 256). This matches the
  documented contract "returns >= @size" (`include/linux/find.h:226-227`)
  and the existing test expectation (`lib/test_bitmap.c:219`), so not a bug.
- `lib/parser.c` `match_wildcard`: exhaustive comparison vs a DP
  reference for all patterns/strings over `{a,b,*,?}` up to length 6 —
  no mismatches. `lib/glob.c` `glob_match`: ~187k random cases vs a
  regex reference (classes, escapes, malformed `[`) — no mismatches
  after fixing an emulator bug (the `*` backtrack decrement).
- `lib/plist.c` add/del/requeue: faithful Python emulation, 3000×60
  random ops checked against sorted-ascending-prio + FIFO-within-prio +
  prio-ring-head invariants — clean.
- `lib/cmdline.c` `get_options` range overflow: validated-count
  truncation at INT_MAX-range boundaries is codified by the existing
  KUnit cases (`cmdline_test_range_overflow_cases`, incl. expected
  validated=0 for `0-2147483647`); no count/allocation divergence found
  for `parse_int_array` (`lib/string_helpers.c:142-159`).
- `lib/bitmap-str.c` `bitmap_parse`: the final overflow check
  (lines 480-489) is correct — `find_next_bit(maskp, unset_bit,
  nmaskbits)` passes size/offset in that order and checks bits above
  `nmaskbits` in the top chunk; covered by `lib/test_bitmap.c:634-650`.
- `lib/string_helpers.c` `string_unescape` octal handling (`\777` →
  `?7`) is deliberate and codified (`lib/tests/string_helpers_kunit.c:43-45`);
  size accounting in `string_unescape` was traced and does not underflow.
- `lib/kstrtox.c` `_kstrtoudec64` scale arithmetic and
  `_parse_integer_limit` overflow gating (base ≤ 16) checked out.
- Base64 decode (`lib/base64.c:136-187`), hexdump bounds
  (`lib/hexdump.c:128-228`), bsearch inline, interval-tree span
  iteration, and crc16/ccitt/7/8/32/64 generic loops: no concrete
  mergeable defect found within scope.

## Gate summary

| ID | Finding | Score | Lore verdict | PatchWork/syzbot |
|----|---------|-------|--------------|------------------|
| F1 | bitmap shift wild memset | 3/5 | no duplicate in searched hits | UNVERIFIED (unreachable) |
| F2 | rslib symsize/prim validation | 3/5 | related prior series applied; no dup for these holes | UNVERIFIED |
| F3 | bitmap_fold(sz=0) div-by-zero | 2/5 | no fix dup; 2022 check_params series unmerged | UNVERIFIED |
| F4 | crc4 bits>=64 UB / c index | 2/5 | no duplicate in searched hits | UNVERIFIED |
| F5 | next_arg `=` at 0 | 2/5 | no duplicate in searched hits | UNVERIFIED |
| — | packing box_addr underflow | (4/5) | **DUPLICATE, posted 2026-12-14 — dropped** | — |
| — | vsprintf skip_atoi overflow | (2/5) | **Declined by maintainers 2026-03 — dropped** | — |

All finalists need a PatchWork (and syzbot) re-check before actual
submission, since those systems were unreachable from this environment;
lore first-page results found no duplicates for F1-F5.
