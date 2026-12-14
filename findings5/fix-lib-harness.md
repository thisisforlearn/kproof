# lib KUnit harness pair: bitmap shift + rslib prim (2026-12-14)

Harness for `patches/lib-bitmap-shift-fix.patch` (`__bitmap_shift_right`
guard `shift >= nbits` → `bitmap_zero()`, `lib/bitmap.c`) and
`patches/lib-rslib-prim-fix.patch` (`gcd(prim, nn) != 1` → `NULL` in
`init_rs_internal()`, `lib/reed_solomon/reed_solomon.c`), mirroring the
sbitmap two-leg pattern (`findings3/fix-sbitmap-harness.md`): baseline
leg applies the **test patch only**, patched leg applies **fix then
test** (`PATCH_FILES` order), in `.github/workflows/kproof-verify.yml`
(16 legs total now; the 12 existing legs are untouched).

Deliverables: `patches/lib-bitmap-shift-test.patch`,
`patches/lib-rslib-prim-test.patch`; edits to
`ci/scripts/build-kernel.sh`, `ci/scripts/check-log.sh`,
`.github/workflows/kproof-verify.yml`, `ci/README.md` (lib section).
`ci/scripts/make-initramfs.sh` needed **no** change: both drivers use
the default minimal finisher (`repro-sbitmap-kunit.sh`), same as the
sbitmap legs — the workflow's default initramfs branch packs it.
The two fix patches, the kernel tree, and all existing test files
were not modified. No commit/push/build/QEMU run (validation below).

## 1. In-tree facts verified first (kernel = pinned `36727e33dc6a`)

- **Bitmap KUnit suite does not exist in this tree.**
  `lib/test_bitmap.c` (`CONFIG_TEST_BITMAP`, `lib/Kconfig.debug:2562`,
  `lib/Makefile:88`) is a kselftest module (`KSTM_MODULE_LOADERS`,
  `selftest()` at `lib/test_bitmap.c:1575`): failures are `pr_warn`
  lines, there is no KTAP. A KTAP-reporting test therefore has to be
  a new KUnit suite — the task's "existing bitmap suite" premise does
  not hold here, so the test patch creates one, mirroring sbitmap
  wiring exactly (new file in `lib/tests/`, `lib/Kconfig.debug`
  tristate, `lib/tests/Makefile` entry).
- **Small-const bypass is real:** `bitmap_shift_right()`
  (`include/linux/bitmap.h:580-587`) is `__always_inline` and takes
  the inline `*dst = (*src & mask) >> shift` path when
  `small_const_nbits(nbits)` (`include/asm-generic/bitsperlong.h:44`:
  `__builtin_constant_p(nbits) && nbits <= BITS_PER_LONG && nbits > 0`).
  A literal `nbits=64` in the caller would be constant-folded into
  that path and the wild memset would never run. The test therefore
  passes runtime values through a `__noinline` helper
  (`bitmap_shift_right_runtime()`), inside which the parameters
  cannot be compile-time constants, and also calls the exported
  `__bitmap_shift_right()` directly.
- `lib/bitmap.o` is `obj-y` unconditionally (`lib/Makefile:56`), so
  the bitmap test needs no `select` — only `depends on KUNIT`.
- **Rslib test infra:** `lib/reed_solomon/test_rslib.c` exists behind
  `CONFIG_REED_SOLOMON_TEST` (`lib/Kconfig.debug:2445`, selects
  `REED_SOLOMON` + ENC16/DEC16; `obj-$(CONFIG_REED_SOLOMON_TEST) +=
  test_rslib.o`, `lib/reed_solomon/Makefile:7`). It is a boot
  selftest module: `module_init(test_rslib_init)` runs the full
  random-trial table (`Tab[]`, up to 100k trials/entry) and returns
  `-EAGAIN`. Enabling it under TCG would be slow and, worse, a hang
  inside it could not be reported per-case. The test patch therefore
  adds a **new** dedicated symbol `CONFIG_REED_SOLOMON_PRIM_KUNIT_TEST`
  (`depends on KUNIT`, `select REED_SOLOMON` — tristate,
  `lib/Kconfig:255`; dir reached via `lib/Makefile:161`) with its
  file next to `test_rslib.c` in `lib/reed_solomon/`, wired in that
  dir's `Makefile`. `CONFIG_REED_SOLOMON_TEST` is deliberately not
  enabled by the harness.
- Fix parameters re-verified against the reports: bitmap trigger
  `nbits=64, shift=128` → `lim=1, off=2` → `memset(&dst[4294967295],
  0, 16)` (`lib/bitmap.c:96-121` pre-fix); rslib trigger
  `init_rs_gfp(8, 0x11d, 0, 5, 2, GFP_KERNEL)` (`nn=255`,
  `gcd(5,255)=5`) spinning at `reed_solomon.c:129` under
  `rslistlock` (`:241` lock, `:266` `codec_init()`, `:272` unlock).

## 2. Bitmap test (`lib-bitmap-shift-test.patch`, suite `bitmap_shift`)

New `lib/tests/bitmap_shift_kunit.c`, two cases, oversized **first**:

1. `bitmap_shift_right_oversized`: runtime `nbits=64, shift=128`,
   source `bitmap_fill()`ed, dst pre-filled with 1s so a missing
   zeroing is caught. Calls the noinline wrapper helper, expects
   `bitmap_empty(dst, 64)` (documented `*dst = *src >> n`: every
   valid bit shifted out ⇒ all zero), then repeats via direct
   `__bitmap_shift_right()`.
2. `bitmap_shift_right_normal`: runtime `nbits=64, shift=1`, bits
   1+63 set ⇒ weight 2, bits 0+62 set, 63 clear. Guards the
   unchanged small-shift path (never reached on baseline).

Baseline behaviour: the first call performs the wild memset ~32 GiB
past the 1-word stack dst → kernel page fault in
`__bitmap_shift_right`/`memset` → `oops=panic` (run-qemu.sh appends
`panic=-1 oops=panic`) panics **mid-case**, before any
`ok`/`not ok` line for the suite. That is the designed baseline
signature (§4), not a pass-count.

## 3. Rslib test (`lib-rslib-prim-test.patch`, suite `rslib_prim`) — kthread design analysis

New `lib/reed_solomon/rslib_prim_kunit.c`, two cases, coprime
**first** (see ordering note):

1. `rslib_prim_coprime_ok`: direct
   `init_rs_gfp(8, 0x11d, 0, 11, 2, GFP_KERNEL)` (`gcd(11,255)=1`)
   must be non-NULL, then `free_rs()`. Catches an always-NULL
   over-rejecting fix.
2. `rslib_prim_hang_rejected`: `init_rs_gfp(8, 0x11d, 0, 5, 2,
   GFP_KERNEL)` — exact params from `findings5/fix-rslib-patch.md` —
   in a kthread (`kthread_run`), waited on with
   `wait_for_completion_timeout(..., 3 * HZ)`. Patched: returns
   `NULL` promptly → `KUNIT_EXPECT_NULL` passes. Baseline: timeout
   → `kunit_info("... hang detected")` + `KUNIT_FAIL`, case returns.

**Feasibility of the kthread design (the risky part), analysed
against `reed_solomon.c`:**

- The spinning thread holds `rslistlock` for the rest of the guest's
  life. Consequences: (a) no further `init_rs*`/`free_rs` may be
  called — hence the coprime case runs **first** (its `free_rs`
  completes before the lock is ever taken by the spinner), and the
  hang case makes no rslib calls after the timeout; (b) nothing in
  the shutdown path takes `rslistlock` (no in-tree rslib user is
  initialised in this guest), so `poweroff -f` from the finisher is
  not blocked by it; (c) the kernel never waits for the leaked
  kthread on poweroff — `machine_power_off` does not reap
  kthreadd's children. The thread is leaked deliberately, together
  with its worker struct: the worker is `kzalloc()`ated (not
  `kunit_kzalloc`) precisely so the still-referenced memory stays
  valid after the case ends; `kthread_stop()` is never called
  because it would block forever on a thread that never exits, and
  the completion is never completed on baseline, so nothing writes
  to the worker after the timeout either.
- **SMP requirement:** `x86_64_defconfig` sets
  `CONFIG_PREEMPT_VOLUNTARY=y` — a pure in-kernel spin loop has no
  voluntary reschedule point, so on a single vCPU the waiter might
  never be scheduled to observe its own timeout. The workflow runs
  the default `QEMU_SMP=2` on rslib legs (unchanged expression;
  jffs2 alone gets 4), so the finisher/timeout path runs on the
  other vCPU while one CPU spins. This is essential and is
  documented in the workflow header, `ci/README.md`, and here.
  (Fallback if a future single-CPU leg were ever wanted: direct
  call + host-timeout checker — start marker present, no
  completion — but that burns a 900 s QEMU timeout per baseline
  leg; rejected while SMP=2 is the harness default.)
- Watchdog noise tolerated: after ~20 s the spinning CPU may
  produce soft-lockup/RCU-stall splats (prints only; no
  `*_PANIC` config in defconfig). The baseline checker does not
  veto on those, and the guest normally powers off within seconds
  of the 3 s timeout. The checker **does** fail a wedged baseline
  (no finisher `done` marker) as inconclusive — by design; see §4
  synthetic test 9.

## 4. Checker (`ci/scripts/check-log.sh`, new modes only)

Existing modes are behaviour-identical (only the mode whitelist,
usage strings, header docs, and new guarded blocks were added;
sbitmap regression synthetics below still pass). New regexes mirror
the sbitmap KTAP construction per suite name; a shared
`lib_common_checks <suite> <ok_re> <notok_re>` counts ok lines with
not-ok filtered out, requiring the KTAP header + finisher marker.

| Mode | Leg | PASS requires |
|---|---|---|
| `expect-bitmap-crash` | bitmap baseline | `# Subtest: bitmap_shift` **and** page-fault `BUG:` header with co-located (30-line window) `RIP: 0010:(__bitmap_shift_right\|bitmap_shift_right_runtime\|bitmap_shift_right\|memset\|__memset)` **and** `Kernel panic`, **and no** `ok … bitmap_shift` suite line. Done marker not required (panic pre-/init). A clean all-ok kernel fails this mode. |
| `expect-bitmap-pass` | bitmap patched | KTAP header, ≥1 `bitmap_shift` ok, 0 not-ok, no BUG, no panic, done marker. |
| `expect-rslib-hang` | rslib baseline | KTAP header + done marker, `hang detected` line, ≥1 `rslib_prim` not-ok **and** ≥1 ok (coprime case ran first). A clean pass fails this mode; a fully wedged boot (no done) fails it too (inconclusive, not a pass). |
| `expect-rslib-pass` | rslib patched | KTAP header, ≥1 ok, 0 not-ok, no `hang detected`, no panic, done marker. |

## 5. Build + workflow wiring

- `build-kernel.sh`: `bitmap` case forces/asserts `KUNIT` +
  `BITMAP_SHIFT_KUNIT_TEST` `=y`; `rslib` case forces/asserts
  `KUNIT` + `REED_SOLOMON` + `REED_SOLOMON_PRIM_KUNIT_TEST` `=y`
  (exact `=y` asserts after `olddefconfig`, harness-wide rule).
  `CONFIG_TEST_BITMAP` / `CONFIG_REED_SOLOMON_TEST` deliberately
  not enabled (§1).
- Workflow: 4 new matrix legs after gpio-merrifield, same shape as
  sbitmap (`build_apply_patch=true` on both legs; baseline = test
  patch only, patched = `lib-bitmap-shift-fix.patch
  lib-bitmap-shift-test.patch` / `lib-rslib-prim-fix.patch
  lib-rslib-prim-test.patch`, fix first). Evaluate step gains
  `bitmap`/`rslib` branches selecting the §4 modes. Initramfs and
  QEMU steps need no driver branch (default finisher; default
  SMP=2 — see §3). Job count 12 → 16; header docs updated.
- `ci/README.md`: leg-table rows + full “lib bitmap shift + rslib
  prim harness” section + Pieces-row updates.

## 6. Validation (all run 2026-12-14, MSYS2 bash; no build/QEMU)

- Syntax: `bash -n` OK for `build-kernel.sh`, `check-log.sh`,
  `make-initramfs.sh`; `sh -n` OK for `repro-sbitmap-kunit.sh`.
- `git apply --check` in pristine `linux/`: OK for each test patch
  alone **and** for both fix+test combinations (4/4). Target files
  in `linux/` remain clean (`git status --porcelain -- lib/bitmap.c
  lib/test_bitmap.c lib/Kconfig.debug lib/tests/Makefile
  lib/reed_solomon/` empty; unrelated pre-existing netfilter dirt
  in that tree was already there and untouched).
- checkpatch `--strict` (from `linux/`, MSYS2 perl): bitmap test
  `total: 0 errors, 1 warnings, 0 checks, 105 lines checked`;
  rslib test `total: 0 errors, 1 warnings, 0 checks, 119 lines
  checked`. The sole warning on each is the new-file
  “does MAINTAINERS need updating?” notice inherent to adding a
  file (the workflow gates on `ERROR` only). Two other rslib
  warnings found in a first pass (`kzalloc(sizeof)` →
  `kzalloc_obj(*worker)`; split-string) were fixed and removed.
- Workflow YAML: no full YAML parser exists in this environment
  (no python3/PyYAML, ruby, perl YAML, or node yaml package), so
  validation is structural via a node script: 16 matrix entries,
  exactly one per `{driver × baseline/patched}` including the 12
  pre-existing, bitmap/rslib `patch_files` strings exact,
  `build_apply_patch=true` on all 4 new legs, no tab indentation.
  Entries are byte-shaped copies of the sbitmap entries. First CI
  run remains the full-parse check.
- Synthetic serial logs through `check-log.sh` (12/12 as expected):

  | Log | Mode | Result |
  |---|---|---|
  | bitmap crash (BUG+RIP+panic, KTAP incomplete) | `expect-bitmap-crash` | PASS |
  | bitmap pass (all-ok + done) | `expect-bitmap-pass` | PASS |
  | bitmap pass (clean kernel) | `expect-bitmap-crash` | FAIL (correct) |
  | bitmap crash | `expect-bitmap-pass` | FAIL (correct) |
  | rslib hang (hang-detected + not-ok + ok + done) | `expect-rslib-hang` | PASS |
  | rslib pass | `expect-rslib-pass` | PASS |
  | rslib pass (clean) | `expect-rslib-hang` | FAIL (correct) |
  | rslib hang | `expect-rslib-pass` | FAIL (correct) |
  | rslib hang, **no done marker** (wedged) | `expect-rslib-hang` | FAIL (correct: inconclusive ≠ pass) |
  | sbitmap pass / fail logs | `expect-kunit-pass` / `-fail` | PASS (regression) |
  | sbitmap pass log | `expect-kunit-fail` | FAIL (regression guard) |

## 7. Assumptions to validate on first CI run

1. Bitmap baseline RIP symbol: faulting instruction is in
   `__bitmap_shift_right` (memset inlined) or in `memset`/`__memset`
   (called) — the alternation covers both plus the helper; if a
   future optimisation names it differently the crash mode fails
   loudly (never false-passes).
2. KTAP spelling for the new suites matches the sbitmap greps
   (case lines `ok <n> <case>`, suite line `ok <n> <suite>`).
3. Rslib baseline guest reaches `/init` and powers off with one
   vCPU spinning under `QEMU_SMP=2` (§3); soft-lockup splats, if
   any, are tolerated by the checker.
4. `CONFIG_BITMAP_SHIFT_KUNIT_TEST=y` and
   `CONFIG_REED_SOLOMON_PRIM_KUNIT_TEST=y` survive `olddefconfig`
   on the x86_64 defconfig base — the build asserts exact `=y`;
   an assert failure is a harness bug, not a reason to weaken to
   `=m` (the guest loads no modules; the rslib test needs
   `REED_SOLOMON` selected, the bitmap test runs pre-/init).
5. Patched-leg checkpatch step checks all top-level `patches/*.patch`
   with no `ERROR`s — both new test patches are 0-error (§6).

Files changed: `patches/lib-bitmap-shift-test.patch` (new),
`patches/lib-rslib-prim-test.patch` (new),
`ci/scripts/build-kernel.sh`, `ci/scripts/check-log.sh`,
`.github/workflows/kproof-verify.yml`, `ci/README.md`,
`findings5/fix-lib-harness.md` (this file).
`ci/scripts/make-initramfs.sh` unchanged (default finisher reused).
