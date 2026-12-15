# fix-led — LED NULL-parent deref fix + KUnit harness (wave 7)

**KUnit: GO.** Existing `led` suite in `drivers/leds/led-test.c`
(`CONFIG_LEDS_KUNIT_TEST`, `drivers/leds/Kconfig:58-61`,
`depends on KUNIT && LEDS_CLASS`) already covers
register + `led_add_lookup()` + `devm_led_get()` by name — adding
a NULL-parent case needed no new files, config symbols, guest
script, or initramfs changes. Patch + test patch + harness
wiring complete; CI proof pending first 22-leg run.

- Fix: `patches/led-null-parent-fix.patch`
  (`led_cdev_owner()` helper; both `led_module_get()` and
  `led_put()` share it)
- Tests: `patches/led-null-parent-test.patch`
  (`led_test_class_null_parent_get`, third case in the existing
  `led` suite)
- Harness: `build-kernel.sh` `led` case
  (`NEW_LEDS`+`LEDS_CLASS`+`KUNIT`+`LEDS_KUNIT_TEST` =y),
  `check-log.sh` `expect-led-crash`/`expect-led-pass`, workflow
  `led` legs ×2 after the `clk` legs (22 jobs total), `ci/README.md`
  LED section. Default minimal finisher on both legs (no
  `make-initramfs.sh` change — `led` falls into the default
  else-branch like `clk`).
- Duplicate gate: lore-clean per `findings7/TRIAGE.md` (main-agent
  browser search, no results); PatchWork/syzbot recheck still owed
  at send time. This kernel clone is shallow (single commit
  `36727e33d`), so no local title-history or introducing-commit
  audit was possible — hence no `Fixes:` tag (stated in the patch)
  and the prescribed `leds:` subject prefix is unverified against
  tree title history.

## Bug re-verified (2026-12-15, kernel tree HEAD `36727e33d`)

`drivers/leds/led-class.c:232` (`led_module_get()`) and `:285`
(`led_put()`) dereferenced
`led_cdev->dev->parent->driver->owner` unconditionally. These
were the only two `dev->parent` dereferences in the file (grep
re-verified). Reachable paths, all funnelled through those two
sites:

- `led_module_get()` ← `led_get()` (by provider name via
  `led_add_lookup()`, `led-class.c:347-376`) and ←
  `fwnode_led_get()` (`:255-277`), hence also `devm_led_get()`,
  `devm_of_led_get()`, `devm_of_led_get_optional()`.
- `led_put()` pairs every successful get, and is also called from
  the devm release (`devm_led_release`, `:290-295`) and from
  `__devm_led_get()` on devres allocation failure (`:297-311`).

NULL parent is a supported, in-tree registration mode —
`led_classdev_register(NULL, ...)` verbatim (grep re-verified):
`drivers/macintosh/via-pmu-led.c:111`,
`drivers/platform/x86/hp/hp_accel.c:335`,
`drivers/platform/x86/dell/dell-wmi-led.c:175`. The parent is
forwarded to `device_create_with_groups(&leds_class, parent, ...)`
at `led-class.c:537`, so such LEDs have `dev->parent == NULL`
forever. A parent whose driver has been detached
(`parent->driver == NULL`) hits the same fault one deref later.
There is no `led_classdev_get()` symbol in this tree; the
get-by-name API is `led_get()`/`devm_led_get()` above.

## Fix semantics: NULL owner → success, not `-ENODEV`

The fix derives the owner safely
(`parent && parent->driver ? parent->driver->owner : NULL`) and
passes it to the existing `try_module_get()`/`module_put()`
calls. Choosing success for a NULL owner (rather than returning
`-ENODEV` when parent/driver is absent) is deliberate, verified
against this tree:

- `try_module_get(NULL)` returns **true** and `module_put(NULL)`
  is a no-op (`kernel/module/main.c:947-972`, re-read). So
  `-ENODEV` still results exactly when a real owner module is
  dying (`try_module_get` fails) — the existing error shape is
  preserved.
- Built-in providers already rely on this: their
  `parent->driver->owner` is `THIS_MODULE` == NULL, and
  `led_get()` succeeds for them today. The in-tree `led` KUnit
  suite itself exercises it — `kunit_device_register()` sets
  `dev->driver` to a fake driver whose `owner = THIS_MODULE`
  (`lib/kunit/device.c:94,181`, NULL when built-in), and
  `led_test_class_add_lookup_and_get` passes through this path.
- Returning `-ENODEV` for NULL parent would make the three
  parentless in-tree LEDs permanently un-gettable while built-in
  parented LEDs work — an inconsistent contract no caller asks
  for. Sibling getters that error on a missing driver
  (e.g. `drivers/media/.../media-dev.c:691`) guard devices that
  must have a driver by construction; LED registration makes no
  such guarantee (NULL parent is accepted by design). The device
  reference taken by `class_find_device_by_name()` and released
  by `led_put()`'s `put_device()` is unaffected either way.

A shared `led_cdev_owner()` helper (rather than two inline
open-coded derivations) keeps the two sites from drifting apart
again; the helper comment records the NULL-owner contract.

## Test case design

`led_test_class_null_parent_get` (appended last, so the baseline
crash occurs after the two pre-existing cases pass — the checker
requires the second case's ok line to attribute the crash):

1. `led_classdev_register(NULL, cdev)` — the plain (non-devm)
   form, since `devm_led_classdev_register(NULL, ...)` would
   `devres_add()` on a NULL device. Asserts `cdev->dev->parent`
   is NULL (proving the setup actually produced a parentless LED).
2. `led_add_lookup()` (provider = LED name, `dev_id` = consumer
   device name) then `led_get()` by `con_id` — the exact
   orthogonal-driver flow of the existing lookup case, but
   through the non-devm API so the case controls ordering:
   `led_put()` while still registered, then
   `led_classdev_unregister()`. This exercises both fixed sites
   (`led_module_get` on get, `led_put` on release) in the
   correct order. The devm getters funnel through the same pair
   and are covered by code inspection, not duplicated here.
3. Expects the returned pointer to be the registered `cdev`.

On unfixed code step 2 faults at `parent->driver` (address =
offset of `driver` in `struct device`) inside the KUnit thread;
with `oops=panic` on the QEMU cmdline (`ci/scripts/run-qemu.sh:204`,
verified) the guest panics mid-case, before any suite line —
the bitmap-crash checker construction, not a clk-style
EXPECT-fail.

## Harness wiring

- `ci/scripts/build-kernel.sh`: `led` added to the driver lists
  and a `led)` case forcing/asserting `CONFIG_NEW_LEDS`,
  `CONFIG_LEDS_CLASS`, `CONFIG_KUNIT`, `CONFIG_LEDS_KUNIT_TEST`
  =y. Chain verified in-tree: `NEW_LEDS` menuconfig bool
  (`drivers/leds/Kconfig:15-21`) gates `LEDS_CLASS` tristate
  (`:23-27`, inside `if NEW_LEDS`); `LEDS_KUNIT_TEST` tristate
  (`:58-61`) depends on `KUNIT && LEDS_CLASS`;
  `drivers/leds/.kunitconfig` sets exactly these four.
  `x86_64_defconfig` contains none of `NEW_LEDS`/`LEDS_CLASS`
  (grep re-verified), so forcing is required, as with `clk`.
- `ci/scripts/check-log.sh`: new modes `expect-led-crash`
  (baseline: `# Subtest: led` header + pre-existing lookup case
  ok + BUG header with co-located RIP
  `led_module_get|led_get|led_put` within 30 lines + `Kernel
  panic`, no clean suite-ok line, no done marker required) and
  `expect-led-pass` (patched: `ok … led` suite line +
  `led_test_class_null_parent_get` ok, zero led `not ok`, no
  BUG/panic, done marker). Patterns are narrow (suite line
  anchored at end-of-line; cases by full name) because suite
  name `led` prefixes its case names — mirroring the clk
  narrowing. The crash-mode suite-ok check filters `not ok`
  lines out (the wave-6 clk guard lesson: `LED_SUITE_OK_RE`
  otherwise matches inside `not ok … - led`).
- `.github/workflows/kproof-verify.yml`: two `led` matrix legs
  after the `clk` legs (baseline: test patch only,
  `expect-led-crash`; patched: fix then test, `expect-led-pass`),
  header block, matrix count comment 20 → 22, evaluate-step
  branch. No initramfs/QEMU changes (default finisher;
  `oops=panic` already global).
- `ci/README.md`: legs-table rows, Pieces rows, and a
  "LED NULL-parent harness" section after the clk section.

## Validation (2026-12-15, this agent; scratch in
`artifacts/tmp-ledfix/` only — diffs generated in a scratch repo
from LF-normalized copies, never applied to `linux/`)

- `git apply --check` (read-only): **all combos rc=0** —
  1. Git-for-Windows git 2.55.0.windows.1 against the real
     `linux/` tree (CRLF checkout): fix alone, test alone,
     fix+test, test+fix all clean.
  2. MSYS git 2.56.1 against an LF scratch tree (the CI-like
     case; CI clones Linux LF): all combos clean, and both
     patches actually applied there with the expected sites
     (`led_cdev_owner` at led-class.c:230,249,302; new case at
     led-test.c:88,122). Note: MSYS git rejects the LF patches
     against this CRLF Windows checkout — a toolchain/EOL
     artifact of the local tree, not a patch defect; both
     orderings were validated under each toolchain above.
- `scripts/checkpatch.pl --strict` (MSYS perl, from `linux/`):
  - fix: `total: 0 errors, 0 warnings, 0 checks, 39 lines checked` (rc=0)
  - test: `total: 0 errors, 0 warnings, 0 checks, 41 lines checked` (rc=0)
  (MSYS perl lacks the `ply` module, so an `spdxcheck.py`
  traceback precedes the totals in the local log; totals are
  unaffected and CI installs its own toolchain.)
- `bash -n` on `build-kernel.sh` and `check-log.sh`: OK.
- Synthetic checker logs (4/4 + guard + regressions):
  crash log → `expect-led-crash` PASS / `expect-led-pass` FAIL;
  all-ok log → `expect-led-pass` PASS / `expect-led-crash` FAIL
  ("led suite completed ok"); crash log + hypothetical
  `not ok 1 led` suite line → still PASS crash mode (guard);
  existing clk (`expect-clk-fail`) and bitmap
  (`expect-bitmap-crash`) synthetics still PASS (no regression).
- Workflow YAML: parsed with PyYAML — **22 legs, 2 led legs**.
- `git send-email --dry-run` (fix patch, to Lee Jones per
  MAINTAINERS LED SUBSYSTEM): Dry-OK, Result: OK. (Local git
  identity rewrites the dry-run From header; the patch file's
  own `From:` is the prescribed address, and real sending uses
  the `email-git` function per AGENTS.md.)
- `git status` (kproof repo): only the four harness files
  modified + the two new patches (+ this findings file).
  `linux/drivers/leds/` untouched. Note: `linux/` had
  pre-existing unrelated modifications (13 netfilter/litmus
  files) before this task — observed, left untouched; my
  patches do not touch them and apply-check cleanly regardless.

## Assumptions to validate on first CI run

1. Config chain survives `olddefconfig` (asserts fail loud if
   not — harness bug, do not weaken to =m).
2. Baseline termination is a panic (`oops=panic` in
   `run-qemu.sh`, same assumption as the bitmap legs). If a
   future cmdline change dropped it, `expect-led-crash` fails
   loudly on the missing `Kernel panic`, never false-passes.
3. RIP symbol: `led_module_get` is static and may inline into
   `led_get`; the alternation covers both (`led_put` included
   symmetrically). First-run serials confirm.
4. KTAP spelling for suite `led` as grepped (suite line
   `ok|not ok <n> - led`), per `lib/kunit/test.c`. If the
   maintainer prefers `-ENODEV` semantics for parentless LEDs,
   both the fix helper and the test expectation change together
   — the harness structure is unaffected.
