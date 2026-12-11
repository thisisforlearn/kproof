# sbitmap KUnit harness — implementation (findings3/fix-sbitmap-harness.md)

Date: 2026-12-11. Scope: harness only, per the implementer brief.
Inputs read first: `findings3/fix-sbitmap-patch.md`,
`findings3/sbitmap-batch.md`, `patches/sbitmap-batch-fix.patch` [1/2],
`patches/sbitmap-kunit-test.patch` [2/2], then-current
`ci/scripts/{build-kernel,check-log,make-initramfs,run-qemu}.sh`,
`.github/workflows/kproof-verify.yml`, `ci/README.md`, plus
`ci/scripts/repro-bar-bind.sh` (watchdog pattern, read-only) and
`linux/lib/kunit/test.c` (KTAP format, read-only).

No kernel build, no QEMU run, no commit/push, nothing written to C:\.
Untouched (verified with `git status --porcelain` at the end):
`patches/`, the kernel tree, `ci/scripts/repro-bar-bind.sh`,
`ci/scripts/repro-intel-qep.sh`, top-level README. Scratch validation
files live under `artifacts/tmp-sbitmap-harness/` (gitignored).

## 1. Facts taken from the test patch (not assumed)

- Test symbol: **`CONFIG_SBITMAP_KUNIT_TEST`** — Kconfig hunk in
  `patches/sbitmap-kunit-test.patch:41-56` (`tristate`, `depends on
  KUNIT`, `select SBITMAP`, `default KUNIT_ALL_TESTS`). Makefile line
  at patch `:69`. CI fragment in the patch message (`:26-28`):
  `CONFIG_KUNIT=y`, `CONFIG_SBITMAP=y`, `CONFIG_SBITMAP_KUNIT_TEST=y`.
- Suite name: **`sbitmap`** (`.name = "sbitmap"`, patch `:210`).
- Cases (patch `:197-205`): `sbitmap_get_batch_depth1_last_bit`,
  `sbitmap_get_batch_last_bit_full_word`,
  `sbitmap_get_batch_last_bit_each_word`, `sbitmap_get_batch_full_word`,
  `sbitmap_get_batch_invalid_nr_tags`,
  `sbitmap_get_shallow_uneven_words`, and on 64-bit only
  `sbitmap_get_shallow_uneven_words_large` (`#if BITS_PER_LONG == 64`).
- KTAP format (verified in `linux/lib/kunit/test.c`):
  `kunit_print_suite_start()` (`:167-172`) prints indented
  `KTAP version 1`, `# Subtest: <suite>`, `1..<ncases>`;
  `kunit_print_ok_not_ok()` (`:198-209`) prints suite results
  unindented (`ok|not ok <n> - sbitmap`) and case results indented
  (`ok|not ok <n> - <case>`); suite end via `:241-245`. The executor
  (`lib/kunit/executor.c:294,307`) also prints a top-level
  `KTAP version 1`.

## 2. Changes

### 2.1 `ci/scripts/build-kernel.sh` — `PATCH_FILES`, sbitmap case

- Single-patch `PATCH_FILE` env replaced by **`PATCH_FILES`**
  (space-separated basenames under `PATCH_DIR`, absolute tokens also
  accepted), applied **in order** via a `for patch_file in
  $PATCH_FILES` loop with per-file `git apply --verbose`
  (`build-kernel.sh:61,75-90`). No glob-all fallback.
- Zero-patch guard retained and generalized: `APPLY_PATCH=true` with
  an empty/whitespace-only `PATCH_FILES` fails loud
  (`build-kernel.sh:71-74`); a listed-but-missing file fails loud
  **naming the file** (`build-kernel.sh:82`). A non-empty
  `PATCH_FILES` is always applied (even if `APPLY_PATCH` is unset),
  and the workflow sets `APPLY_PATCH=true` on both legs (see §2.5 —
  the two "apply_patch" concepts are deliberately distinct).
- Driver validation/cases: `intel-ish` replaced by `sbitmap` in both
  the allow-list (`m_can_pci|sbitmap|dw_mmc_pci`,
  `build-kernel.sh:49-54`) and the config case (`:161-167`):
  `scripts/config -e KUNIT -e SBITMAP -e SBITMAP_KUNIT_TEST` with
  `ASSERT_SYMBOLS="CONFIG_KUNIT CONFIG_SBITMAP CONFIG_SBITMAP_KUNIT_TEST"`,
  so the existing exact-`=y` survival loop asserts all three.
  `m_can_pci`/`dw_mmc_pci` cases and the generic asserts
  (`DEBUG_INFO_NONE`, `BLK_DEV_INITRD`, `SERIAL_8250_CONSOLE`, …) are
  unchanged. Rationale comment at `:115-122`: built-in is mandatory
  (cases run at boot before `/init`; `__sbitmap_queue_get_batch()`
  is unexported, so `=m` could not link).

### 2.2 `ci/scripts/repro-sbitmap-kunit.sh` (new) — guest finisher

Minimal finisher (~50 lines): 180 s watchdog subshell
(`sleep` + `poweroff -f` in background, adapted from
`repro-bar-bind.sh:45-51`, no `setsid` — nothing in the guest can
oops, the KUnit cases already ran), mounts proc/sysfs/devtmpfs, logs
`KPROOF-REPRO: guest reached init …`, logs `KPROOF-REPRO: done`,
`poweroff -f`. Header documents that KTAP is already in the serial
log before `/init` because built-in KUnit runs during boot
initcalls. `set -u` only, as in the BAR guest.

### 2.3 `ci/scripts/make-initramfs.sh` — pack the finisher

- Default `REPRO_SCRIPT` now `repro-sbitmap-kunit.sh` next to the
  script (`:27`), packed as `/repro-sbitmap-kunit.sh` (`:134-135`);
  `/init` runs `/bin/sh /repro-sbitmap-kunit.sh` (`:148`).
- Applet verification aligned to the finisher by grepping it:
  external commands actually invoked are `mount` (×3), `sleep`
  (watchdog), `poweroff -f` (watchdog + exit), `printf` (log helper;
  also a shell builtin), plus `sh` as the `/init`/finisher
  interpreter. `required_applets="sh mount sleep poweroff printf"`
  (`:100`) — down from the BAR set (`… ls cat basename readlink
  setsid`): no cmdline/sysfs parsing and no setsid child are used.
  The symlink superset for manual debugging is unchanged.

### 2.4 `ci/scripts/check-log.sh` — KUnit modes, BAR modes intact

New modes `expect-kunit-pass` / `expect-kunit-fail` (no third
argument needed; the RIP-regex requirement and the BUG/RIP co-location
scan now run only for `expect-crash`/`expect-clean`, whose logic is
byte-for-byte the previous logic — see §3 regression logs):

- Shared preconditions (`kunit_common_checks`, `:154-166`): a KTAP
  header (`KTAP version` **or** `# Subtest: sbitmap`) and the guest
  completion marker (`KPROOF-REPRO: done` or
  `KPROOF-REPRO: guest reached init` — the finisher prints both
  back-to-back; a panic/hang before `/init` prints neither).
- `expect-kunit-pass` (`:212-222`): fail if any sbitmap `not ok`
  line exists (lines are echoed to stderr); require ≥1 sbitmap `ok`
  line (case or suite).
- `expect-kunit-fail` (`:224-235`): require ≥1 sbitmap `not ok`
  line; with none, fail — with a distinct message when an exact
  `ok <n> - sbitmap` suite line is present (suite all-ok ⇒ tests did
  not bite ⇒ the leg proves nothing).
- Patterns (`:145-147`): `(^|[[:space:]])ok|not ok <n> -
  sbitmap(_<case>)?…`, allowing any prefix (bare KTAP, indentation,
  or a `[timestamp]` serial prefix) and requiring the description to
  be exactly the suite name or a `sbitmap_<case>` name, so unrelated
  suites never match. `ok` counts are computed with `not ok` lines
  filtered out (grep -E has no look-behind; a `not ok` line contains
  the loose `ok` pattern as a substring).

### 2.5 `.github/workflows/kproof-verify.yml` — two sbitmap legs

Matrix is now exactly 2 legs, both `driver: sbitmap` (`:72,75`):

| Leg | `matrix.apply_patch` | `patch_files` | Checker |
|---|---|---|---|
| baseline | `false` | `sbitmap-kunit-test.patch` | `expect-kunit-fail` |
| patched | `true` | `sbitmap-batch-fix.patch sbitmap-kunit-test.patch` | `expect-kunit-pass` |

Naming, artifact names, and `fail-fast: false` are inherited from the
existing template (`sbitmap baseline|patched`). Two deliberate
distinctions, commented in the workflow (`:17-24,172-178`):

1. **`matrix.apply_patch` ≠ build `APPLY_PATCH`.** The matrix flag is
   only the patched/baseline discriminator (job name, checkpatch
   gating, checker mode). The Build step sets build-env
   `APPLY_PATCH: "true"` on **both** legs, because the baseline leg
   must apply the test patch alone; the ordered list it applies is
   `PATCH_FILES: ${{ matrix.patch_files }}`.
2. **Checkpatch (patched leg only, `if: matrix.apply_patch`)** loops
   **all top-level `patches/*.patch`** (`:131`, nullglob + loud
   zero-patch guard, per-patch logs, no-`ERROR` gate as before),
   not `patches/archive/`. Per the brief all top-level patches are
   validated 0-error and the loop takes seconds. (This differs from
   the previous BAR workflow, which checked only the matrix patch;
   the brief explicitly asked for the all-top-level loop here.)

The Boot step passes only `KPROOF_DRIVER` (no `KPROOF_BAR/OFF/
DEVHINT` env at all), the Evaluate step passes no `RIP_RE` and
selects `expect-kunit-pass`/`expect-kunit-fail` from
`matrix.apply_patch` (`:200-218`). The retired BAR matrix is noted
in the header as superseded/history.

### 2.6 `ci/scripts/run-qemu.sh` — cmdline tokens (comment-level)

No functional change was needed: each `kproof_*=` token was already
appended to `-append` only under `[ -n "${KPROOF_*:-}" ]` guards
(validated charsets). What changed is documentation
(`run-qemu.sh` header + `KPROOF_APPEND` comment): `sbitmap` added to
the driver-key list, and it is now stated that the sbitmap legs omit
BAR/OFF/DEVHINT entirely so no (empty) tokens are emitted and the
finisher needs no parameters. If `KPROOF_DRIVER=sbitmap` is set, a
validated `kproof_driver=sbitmap` token is still forwarded; the
finisher ignores unknown cmdline tokens. (The workflow could drop
even that; forwarding it keeps one uniform contract — env set ⇒
token forwarded, env unset/empty ⇒ no token.)

### 2.7 `ci/README.md` — rewritten for sbitmap

New leg table (`patch_files` strings, checker modes, expected logs),
KTAP marker section (suite, symbol, all 7 case names, verified
output shape, both checker contracts), updated Pieces table, local-run
example with `PATCH_FILES` for both legs, and an assumptions list
(§4 below): built-in KUnit runs at boot before `/init`; patch order
(fix [1/2] then tests [2/2]; baseline test-only on disjoint files);
baseline failures are non-panicking `EXPECT` failures; KTAP spelling;
matrix filenames must match `patches/`; patched-leg checkpatch over
all top-level patches. A closing History section records the retired
BAR-bind harness and what was retained.

## 3. Validation (all run 2026-12-11, scratch under `artifacts/tmp-sbitmap-harness/`)

| Check | Result |
|---|---|
| `bash -n` + `sh -n` (MSYS2 `D:\MSYS2\usr\bin\bash.exe`, `PATH=/usr/bin:/bin`) on `build-kernel.sh`, `check-log.sh`, `make-initramfs.sh`, `run-qemu.sh`, `repro-sbitmap-kunit.sh` | all OK (10/10) |
| YAML parse (`yamlcheck.py`, PyYAML) + assertions: exactly 2 legs, `driver=sbitmap`, baseline `patch_files="sbitmap-kunit-test.patch"`, patched `patch_files="sbitmap-batch-fix.patch sbitmap-kunit-test.patch"`, no `bar/offset/devhint/rip_re` keys, Build env `PATCH_FILES=${{ matrix.patch_files }}` + `APPLY_PATCH=true`, Boot env has no BAR/OFF/DEVHINT, Evaluate has no `RIP_RE` and both checker modes, Checkpatch gated on `matrix.apply_patch` and globbing `patches/*.patch` | OK |
| Synthetic KUnit logs (`synthetic.sh`): baseline-fail log (timestamp-prefixed KTAP, 6 `not ok` cases + `not ok` suite, 1 `ok` guard case, finisher markers) under `expect-kunit-fail` → **PASS**; patched-ok log (7 `ok` cases + `ok` suite, markers) under `expect-kunit-pass` → **PASS**; swapped both ways → **FAIL** (patched log under `expect-kunit-fail` via the explicit all-ok-suite message; baseline log under `expect-kunit-pass` via the not-ok listing) | 4/4 as expected |
| Synthetic BAR regression logs: crash log (BUG header + co-located `RIP: 0010:ish_reg_read…` + `expected_cr2`/`CR2` arithmetic) under `expect-crash` → PASS; clean log (target marker, bind rc=-19, done) under `expect-clean` → PASS; clean-under-`expect-crash` → FAIL; unknown mode → FAIL | 4/4 as expected |
| `build-kernel.sh` guard probes (fake `LINUX_DIR`, MSYS2 bash): `APPLY_PATCH=true` + empty `PATCH_FILES` → rc 1, loud error; `PATCH_FILES=no-such-patch.patch` → rc 1, error **names the missing file**; `KPROOF_DRIVER=intel-ish` → rc 1 unknown driver | OK |
| Applet grep on `repro-sbitmap-kunit.sh` vs `required_applets` in `make-initramfs.sh` | invoked: `mount sleep poweroff printf` (+ `sh` interpreter) = asserted set |
| Scope: `git status --porcelain` | only the 6 permitted edits + new `repro-sbitmap-kunit.sh`; `patches/`, kernel, `repro-bar-bind.sh`, `repro-intel-qep.sh`, top README untouched |

Two checker bugs were **found by the synthetic tests and fixed**
before sign-off (worth knowing for review):

1. Anchoring result patterns at line start (`^[[:space:]]*ok…`)
   missed kernel-timestamp-prefixed serial lines
   (`[    1.234570]   not ok 1 - …`). Patterns now allow any prefix,
   with `not ok` lines filtered out of the `ok` count.
2. The case-name suffix `[a-z_]+` missed
   `sbitmap_get_batch_depth1_last_bit` (contains a digit). Now
   `_[a-z][a-z0-9_]*`. After the fix the synthetic counts are exact:
   baseline log = 7 `not ok` + 1 `ok`; patched log = 8 `ok` (7 cases
   + suite), 0 `not ok`.

Known validation limit (honest): the multi-token probe
`PATCH_FILES="sbitmap-kunit-test.patch no-such-second.patch"` reached
`git apply` on the first (valid) token and died with `git: command
not found` under the MSYS2 `PATH=/usr/bin:/bin` used for syntax
checks (no git there), so the second-token missing-file path was not
exercised end-to-end locally. The loop checks each token before
applying it, the single-missing-file and empty-list guards are
verified above, and CI runners have git. Not a build/QEMU run —
nothing here was compiled or booted.

## 4. Assumptions to validate on first CI run

1. Built-in (`=y`) KUnit executes at boot initcalls before `/init`
   and KTAP lands in the serial log ahead of the finisher markers
   (asserted `=y` for `KUNIT`/`SBITMAP`/`SBITMAP_KUNIT_TEST`).
2. In-tree KTAP spelling still matches `lib/kunit/test.c` as read
   (header, `# Subtest: sbitmap`, `ok|not ok <n> - …` lines).
3. Baseline (test-only) failures are `EXPECT` failures — guest still
   reaches `/init`; both modes require the finisher marker, so a
   panic-before-init fails loudly instead of passing as "tests bite".
4. Patched order fix→tests applies cleanly (pre-validated in
   `findings3/fix-sbitmap-patch.md` §5); baseline test-only likewise.
5. The patched leg's all-top-level `patches/*.patch` checkpatch loop
   stays 0-`ERROR` (per brief, all currently validated; a new
   top-level patch must be validated or archived).
