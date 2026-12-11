# kproof CI harness

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2026 Vaibhav (kproof)

End-to-end proof for the lib/sbitmap batch/shallow fixes
(`patches/sbitmap-batch-fix.patch` [1/2], see `findings3/sbitmap-batch.md`
and `findings3/fix-sbitmap-patch.md`) using the new KUnit suite in
`patches/sbitmap-kunit-test.patch` [2/2]. GitHub Actions builds a pinned
mainline kernel per leg, boots it in QEMU with a busybox initramfs, and
checks the KTAP output in the serial console. Because the test is built
in (`CONFIG_SBITMAP_KUNIT_TEST=y`), its cases run during boot initcalls
**before** `/init` starts; the guest only has to reach `/init` and
power off (the minimal finisher in `ci/scripts/repro-sbitmap-kunit.sh`).

## Legs (matrix `driver=sbitmap`)

| Leg | Matrix `apply_patch` | `patch_files` (applied in this order) | Checker | Expected serial log |
|---|---|---|---|---|
| `sbitmap baseline` | `false` | `sbitmap-kunit-test.patch` (test patch **only**) | `expect-kunit-fail` | At least one sbitmap `not ok` line (the tests bite on unfixed code); guest still reaches `/init` and finishes |
| `sbitmap patched` | `true` | `sbitmap-batch-fix.patch sbitmap-kunit-test.patch` (fix [1/2] **then** tests [2/2] — order matters) | `expect-kunit-pass` | Every sbitmap case `ok`, no sbitmap `not ok` line anywhere; guest reaches `/init` and finishes |

`matrix.apply_patch` is the workflow-local patched/baseline
discriminator (job naming, checkpatch gating, checker mode). The Build
step always applies patches (`APPLY_PATCH=true`) from the matrix
`patch_files` string, passed to `build-kernel.sh` as the ordered env
var `PATCH_FILES` — **both** legs, since the baseline leg must apply
the test patch alone to be a meaningful fail leg.

The patched leg additionally runs checkpatch `--strict` (from the
kernel top-level; no `ERROR`s allowed) over **all** top-level
`patches/*.patch` files (not `patches/archive/`). All are validated
0-error and the loop takes seconds. The baseline leg skips checkpatch.

## KTAP markers

Suite name: **`sbitmap`** (`.name = "sbitmap"` in
`lib/tests/sbitmap_kunit.c`, created by
`patches/sbitmap-kunit-test.patch`). Test symbol:
**`CONFIG_SBITMAP_KUNIT_TEST`** (`lib/Kconfig.debug` hunk of the same
patch; `depends on KUNIT`, `select SBITMAP`). Cases (from the test
patch, in order):

- `sbitmap_get_batch_depth1_last_bit`
- `sbitmap_get_batch_last_bit_full_word`
- `sbitmap_get_batch_last_bit_each_word`
- `sbitmap_get_batch_full_word`
- `sbitmap_get_batch_invalid_nr_tags` (regression guard; already
  passes on x86-64 pre-fix)
- `sbitmap_get_shallow_uneven_words`
- `sbitmap_get_shallow_uneven_words_large` (64-bit only,
  `#if BITS_PER_LONG == 64`)

Output format (verified in `lib/kunit/test.c`:
`kunit_print_suite_start()` / `kunit_print_ok_not_ok()`):

```
    KTAP version 1
    # Subtest: sbitmap
    1..7
        ok 1 - sbitmap_get_batch_depth1_last_bit
        ...
    ok 1 - sbitmap
```

(Case-line indentation follows `KUNIT_SUBTEST_INDENT`; the checker
accepts any prefix before the result token — bare KTAP lines,
indented lines, or kernel-timestamp-prefixed serial lines.)

Checker contract (`check-log.sh`, both modes require a KTAP header —
a `KTAP version` line or a `# Subtest: sbitmap` line — and the guest
finisher marker, `KPROOF-REPRO: done` / `KPROOF-REPRO: guest reached
init`):

- **`expect-kunit-pass`**: at least one sbitmap `ok` line (suite or
  case) and **zero** sbitmap `not ok` lines.
- **`expect-kunit-fail`**: at least one sbitmap `not ok` line, and
  the suite must not be all-ok (an `ok <n> - sbitmap` suite line with
  no failing case fails this mode — the tests would not be biting).

The finisher marker is required in **both** modes: on the
baseline-with-test-only leg the `EXPECT` failures must not stop the
boot — a missing marker means the guest never reached `/init` (panic,
hang, test not built-in), not that the tests failed.

## Pieces

| File | Role |
|---|---|
| `.github/workflows/kproof-verify.yml` | orchestration: `sbitmap × {baseline, patched}` = 2 jobs (names `"sbitmap baseline\|patched"`, `fail-fast: false`) → clone pinned kernel → checkpatch (patched leg only, all top-level `patches/*.patch`) → build kernel (`PATCH_FILES` from the matrix) → initramfs → QEMU → evaluate → upload logs |
| `ci/scripts/build-kernel.sh` | defconfig + built-in (asserted `=y` after `olddefconfig`): for `sbitmap`, `KUNIT` + `SBITMAP` + `SBITMAP_KUNIT_TEST`, plus the generic `PCI`, `DEBUG_INFO_NONE`, `BLK_DEV_INITRD`, `RD_GZIP`, `SERIAL_8250`, `SERIAL_8250_CONSOLE`, `BINFMT_SCRIPT`, `DEVTMPFS`; builds `bzImage` only (no `modules_install`); applies `$PATCH_FILES` (space-separated basenames under `patches/`, in order, no glob-all fallback; `APPLY_PATCH=true` with an empty list or a listed-but-missing file fails loud, naming the file) |
| `ci/scripts/repro-sbitmap-kunit.sh` | minimal guest finisher `/init` runs: arms a 180 s watchdog subshell, mounts proc/sys/devtmpfs, logs `KPROOF-REPRO: guest reached init` and `KPROOF-REPRO: done`, powers off. No cmdline parameters, no `setsid` (nothing in the guest can oops — the cases already ran before `/init`) |
| `ci/scripts/make-initramfs.sh` | packs busybox + the guest finisher (`/repro-sbitmap-kunit.sh`, run by `/init`) into `initramfs.cpio.gz` (no kernel modules; the KUnit test is built into the kernel) and asserts the busybox applets the guest actually uses (`sh mount sleep poweroff printf`) exist |
| `ci/scripts/run-qemu.sh` | QEMU: `-machine pc`, `-cpu max`, 512M RAM, `-device ne2k_pci,romfile=`, `-nic none`, serial → log, `-d int,guest_errors` debug log (extra `-d` flags only via the opt-in `QEMU_EXTRA_D`). Forwards `KPROOF_DRIVER/KPROOF_BAR/KPROOF_OFF/KPROOF_DEVHINT` env to the guest as validated `kproof_*=` cmdline tokens **only when the env var is set and non-empty** — the sbitmap legs omit BAR/OFF/DEVHINT, so no empty tokens are emitted and the finisher needs no parameters |
| `ci/scripts/check-log.sh` | `check-log.sh <log> <expect-kunit-pass\|expect-kunit-fail>` — the KTAP signatures above. (The historical BAR modes `expect-crash`/`expect-clean` with a `<rip_regex>` third argument are retained intact for history; see below.) |

Kernel is pinned to the analyzed snapshot `36727e33dc6a` (7.4.0-rc6) by
default; dispatch with `kernel_ref=master` to test current mainline.

## Run it manually on GitHub

Actions → **kproof kernel verify** → Run workflow. Typical wall time
is dominated by the kernel build and QEMU boot under emulation and
varies with runner load, so no fixed duration is promised. The
bounds that cap a run are: workflow job timeout 150 min, kernel-build
step timeout 120 min, QEMU host timeout 900 s in the workflow
(`QEMU_TIMEOUT` env) / 600 s script default, and the guest watchdog
180 s. Artifacts per job: required —
`serial-sbitmap-baseline|patched` with `serial.log`, `bzImage`,
`initramfs.cpio.gz`, `.config`; best-effort debug —
`debug-sbitmap-baseline|patched` with `qemu-debug.log`, `vmlinux`,
`checkpatch.log` (patched leg only).

## Run it locally (Linux host)

```sh
# from a Linux checkout of this repo, with qemu-system-x86 + busybox-static:
export LINUX_DIR=$PWD/linux BUILD_DIR=$PWD/build INITRAMFS_DIR=$PWD/initramfs
export SERIAL_LOG=$PWD/serial.log KERNEL_IMAGE=$BUILD_DIR/arch/x86/boot/bzImage
export INITRAMFS_IMAGE=$PWD/initramfs.cpio.gz
export KPROOF_DRIVER=sbitmap
# baseline leg (test patch only; must FAIL the KUnit cases):
APPLY_PATCH=true PATCH_FILES="sbitmap-kunit-test.patch" \
  bash ci/scripts/build-kernel.sh
bash ci/scripts/make-initramfs.sh
bash ci/scripts/run-qemu.sh || true
bash ci/scripts/check-log.sh serial.log expect-kunit-fail
# patched leg (fix first, then tests; must PASS all cases):
APPLY_PATCH=true \
PATCH_FILES="sbitmap-batch-fix.patch sbitmap-kunit-test.patch" \
  bash ci/scripts/build-kernel.sh
# ... rebuild initramfs, re-run QEMU ...
bash ci/scripts/check-log.sh serial.log expect-kunit-pass
```

Notes:

- `QEMU_TIMEOUT` defaults to 600 s in `run-qemu.sh`; set
  `QEMU_TIMEOUT=900` locally to match the workflow bound.
- No `KPROOF_BAR`/`KPROOF_OFF`/`KPROOF_DEVHINT` env is needed (or
  wanted) for sbitmap: `run-qemu.sh` forwards only non-empty env
  vars, and the finisher reads no `kproof_*` parameters.

## Assumptions to validate on first CI run

1. **KUnit built-in runs at boot, before `/init`.** With
   `CONFIG_KUNIT=y` + `CONFIG_SBITMAP_KUNIT_TEST=y` the suite executes
   as a boot initcall and KTAP reaches the serial console before the
   initramfs `/init` starts, so the log contains the KTAP block
   followed by the finisher's `guest reached init` / `done` markers.
   `=m` would break this twice over: the guest loads no modules and
   would never load the test, and `__sbitmap_queue_get_batch()` is not
   exported, so a modular test could not link. `build-kernel.sh`
   therefore asserts exact `=y` for `KUNIT`, `SBITMAP` and
   `SBITMAP_KUNIT_TEST` after `olddefconfig`.
2. **Patch order on the patched leg matters**: fix
   (`sbitmap-batch-fix.patch`, series [1/2]) first, tests
   (`sbitmap-kunit-test.patch`, [2/2]) second, via the ordered
   `PATCH_FILES` list. The baseline leg applies the test patch alone
   (the two patches touch disjoint files; both orders were validated
   with `git apply --check`, see `findings3/fix-sbitmap-patch.md`).
3. **Baseline failures are plain `EXPECT` failures, not panics**:
   the unfixed code returns wrong masks/counts, the cases report
   `not ok`, and the guest continues to `/init`. If a future change
   made a case assert/panic instead, the finisher marker would go
   missing and *both* legs fail loudly rather than the baseline leg
   passing for the wrong reason.
4. **KTAP spelling**: suite header `KTAP version 1` +
   `# Subtest: sbitmap`, case lines `ok|not ok <n> -
   sbitmap_<case>`, suite line `ok|not ok <n> - sbitmap` — as printed
   by `lib/kunit/test.c`. The first CI run confirms the in-tree
   printer still matches these greps.
5. **Patch filenames in the matrix are the actual files in
   `patches/`** (`sbitmap-batch-fix.patch`,
   `sbitmap-kunit-test.patch`). `build-kernel.sh` consumes the matrix
   `patch_files` value verbatim and fails loud (naming the file) if
   one is missing; if a patch is renamed, update the matrix value
   (and only that) to match.
6. The patched leg's checkpatch step checks **all** top-level
   `patches/*.patch` with `--strict` and allows no `ERROR`s. All are
   currently validated 0-error; a new top-level patch must stay that
   way or move to `patches/archive/`.

## History: generic PCI BAR-bind harness

The previous matrix (PCI drivers `m_can_pci` / `intel-ish` /
`dw_mmc_pci` × {baseline, patched}, proven via `driver_override`
force-bind to a QEMU device with an I/O-port BAR) is retired from
`.github/workflows/kproof-verify.yml` and superseded by the sbitmap
KUnit matrix above. Retained in the tree, unreferenced by the current
workflow: the guest driver `ci/scripts/repro-bar-bind.sh`, the
`expect-crash` / `expect-clean` modes in `ci/scripts/check-log.sh`
(30-line BUG/RIP co-location window + CR2 arithmetic; no-BUG/oops/
panic + target marker + non-zero bind rc + `done`), the `m_can_pci` /
`dw_mmc_pci` cases in `ci/scripts/build-kernel.sh`, and the historical
patches (`patches/intel-qep-bar-fix.patch`,
`patches/intel-ish-bar-fix.patch`, `patches/archive/`). Its design
record is `findings3/fix-bar-harness.md`.
