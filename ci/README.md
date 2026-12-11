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

The same workflow also proves the SELinux `policydb_read()` leak fix
(`patches/selinux-policydb-leak-fix.patch`, the 3-line
`goto out` → `goto bad` cleanup fix; design in
`findings3/selinux-leak-ci.md`, harness record in
`findings3/fix-selinux-harness.md`) with a kmemleak/slabinfo
two-leg discriminator — see **SELinux policydb leak harness** below.

## Legs (matrix `driver=sbitmap`)

| Leg | Matrix `apply_patch` | `patch_files` (applied in this order) | Checker | Expected serial log |
|---|---|---|---|---|
| `sbitmap baseline` | `false` | `sbitmap-kunit-test.patch` (test patch **only**) | `expect-kunit-fail` | At least one sbitmap `not ok` line (the tests bite on unfixed code); guest still reaches `/init` and finishes |
| `sbitmap patched` | `true` | `sbitmap-batch-fix.patch sbitmap-kunit-test.patch` (fix [1/2] **then** tests [2/2] — order matters) | `expect-kunit-pass` | Every sbitmap case `ok`, no sbitmap `not ok` line anywhere; guest reaches `/init` and finishes |
| `selinux baseline` | `false` | *(none — empty `patch_files`, `build_apply_patch=false`)* | `expect-leak` | 100× `WRITE_RC=-22`, kmemleak predicted-site hits ≥ 1 **and** `hashtab_node` slab delta ≥ 50 (expect +100); guest finishes |
| `selinux patched` | `true` | `selinux-policydb-leak-fix.patch` (fix alone) | `expect-noleak` | 100× `WRITE_RC=-22` preserved, kmemleak hits == 0 **and** slab delta == 0; guest finishes |

`matrix.apply_patch` is the workflow-local patched/baseline
discriminator (job naming, checkpatch gating, checker mode). The Build
step passes `APPLY_PATCH` from the matrix `build_apply_patch` string
and the ordered `patch_files` list as `PATCH_FILES` to
`build-kernel.sh` — sbitmap legs always apply (baseline = test patch
alone); the selinux baseline leg sets `APPLY_PATCH=false` with an
empty list and applies **nothing** (the zero-patch guard in
`build-kernel.sh` only fires when `APPLY_PATCH=true`).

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
| `.github/workflows/kproof-verify.yml` | orchestration: `{sbitmap,selinux} × {baseline, patched}` = 4 jobs (names `"<driver> baseline\|patched"`, `fail-fast: false`) → clone pinned kernel → checkpatch (patched legs only, all top-level `patches/*.patch`) → build kernel (`PATCH_FILES`/`APPLY_PATCH` from the matrix) → compile SELinux trigger (selinux legs, `gcc -static`) → initramfs → QEMU (`enforcing=0 kmemleak=on` on selinux legs) → evaluate → upload logs |
| `ci/scripts/build-kernel.sh` | defconfig + built-in (asserted `=y` after `olddefconfig`): for `sbitmap`, `KUNIT` + `SBITMAP` + `SBITMAP_KUNIT_TEST`; for `selinux`, `SECURITY` + `SECURITY_NETWORK` + `SECURITY_SELINUX` + `SECURITY_SELINUX_DEVELOP` + `SECURITYFS` + `DEBUG_KERNEL` + `DEBUG_KMEMLEAK` + `DEBUG_FS` + `SLUB_DEBUG` (deps `AUDIT`/`NET`/`INET`/`SLUB`/`SYSFS`/`PROC_FS` forced too, `SLUB_TINY` + `SECURITY_SELINUX_BOOTPARAM` disabled, kmemleak pool 100000); plus the generic `PCI`, `DEBUG_INFO_NONE`, `BLK_DEV_INITRD`, `RD_GZIP`, `SERIAL_8250`, `SERIAL_8250_CONSOLE`, `BINFMT_SCRIPT`, `DEVTMPFS`; builds `bzImage` only (no `modules_install`); applies `$PATCH_FILES` (space-separated basenames under `patches/`, in order, no glob-all fallback; `APPLY_PATCH=true` with an empty list or a listed-but-missing file fails loud, naming the file; `APPLY_PATCH=false` with an empty list applies nothing — the selinux baseline leg) |
| `ci/scripts/repro-sbitmap-kunit.sh` | minimal guest finisher `/init` runs: arms a 180 s watchdog subshell, mounts proc/sys/devtmpfs, logs `KPROOF-REPRO: guest reached init` and `KPROOF-REPRO: done`, powers off. No cmdline parameters, no `setsid` (nothing in the guest can oops — the cases already ran before `/init`) |
| `ci/scripts/repro-selinux-leak.sh` | SELinux guest driver `/init` runs on selinux legs: 240 s watchdog, mounts proc/sysfs/selinuxfs/debugfs, clears kmemleak, `SLAB-BEFORE`, runs `/selinux_trigger`, two scan rounds, kmemleak dump between markers, `SLAB-AFTER`, done marker only if the trigger completed |
| `ci/guest/selinux_trigger.c` | static C trigger (compiled `gcc -static` in the workflow, packed as `/selinux_trigger`): embeds the exact 65-byte payload, 100× single `write()` per fresh open to `/sys/fs/selinux/load`, prints `LOAD_ATTEMPT`/`WRITE_RC=-22 count=100` markers, exits 0 iff all 100 are `-22` |
| `ci/scripts/make-initramfs.sh` | packs busybox + the guest driver (`$REPRO_SCRIPT` under its basename, run by `/init`; default `/repro-sbitmap-kunit.sh`) into `initramfs.cpio.gz` (no kernel modules; the KUnit test is built into the kernel) and asserts the busybox applets the guest actually uses exist (default `sh mount sleep poweroff printf`, plus `$EXTRA_REQUIRED_APPLETS`). On the selinux leg it also packs `$REPRO_BINARY` as `/$REPRO_BINARY_DEST` (default `/selinux_trigger`; must be static, ldd-checked) |
| `ci/scripts/run-qemu.sh` | QEMU: `-machine pc`, `-cpu max`, 512M RAM, `-device ne2k_pci,romfile=`, `-nic none`, serial → log, `-d int,guest_errors` debug log (extra `-d` flags only via the opt-in `QEMU_EXTRA_D`). Forwards `KPROOF_DRIVER/KPROOF_BAR/KPROOF_OFF/KPROOF_DEVHINT` env to the guest as validated `kproof_*=` cmdline tokens **only when the env var is set and non-empty** — the sbitmap legs omit BAR/OFF/DEVHINT, so no empty tokens are emitted and the finisher needs no parameters. `KPROOF_APPEND_EXTRA` (validated plain `key=value` tokens, e.g. `enforcing=0 kmemleak=on` on selinux legs, **never** `selinux=0`) is appended the same guarded way |
| `ci/scripts/check-log.sh` | `check-log.sh <log> <expect-kunit-pass\|expect-kunit-fail\|expect-leak\|expect-noleak>` — the KTAP signatures above and the SELinux leak gates below. (The historical BAR modes `expect-crash`/`expect-clean` with a `<rip_regex>` third argument are retained intact for history; see below.) |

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

## SELinux policydb leak harness

Proof for `patches/selinux-policydb-leak-fix.patch` (3 lines:
`goto out` → `goto bad` at `security/selinux/ss/policydb.c:3024,3028,3033`;
design record `findings3/selinux-leak-ci.md`, patch record
`findings3/fix-selinux-patch.md`, harness record
`findings3/fix-selinux-harness.md`). The patch is cleanup-only, so
**both legs return `-EINVAL` from the load** — the discriminator is
leak presence/absence (kmemleak + slabinfo), not the return code.

**Payload (exact 65 bytes, sha256
`1d02ed683ae652976f1c110f5942be7b467eb5ae7338c7390e355ff17e4b865c`):**
embedded verbatim in the static trigger `ci/guest/selinux_trigger.c`
(compiled in the workflow with `gcc -static`, packed as
`/selinux_trigger`). Layout (little-endian `u32`s): `POLICYDB_MAGIC`,
length 8, `"SE Linux"`, version 15, config 0, `sym_num` 5, `ocon_num` 6,
one valid commons entry (`nprim=1, nel=1`, key `"c"`, 0 perms), then
classes `nprim=0, nel=0x10000000` with 0 bytes left — the classes
`size_check(16, 0x10000000, fp)` fails `-EINVAL` *after* the commons
symtab was allocated. On the baseline kernel the buggy `goto out`
skips `policydb_destroy()` and leaks that symtab (≈66 B, 4 objects,
exactly one `hashtab_node` per attempt); the fix destroys it.

**Single-write requirement:** `sel_write_load()` parses each
`write()` count as a complete policy (no reassembly; a second write
on the same fd hits `*ppos != 0`). The trigger therefore does
**one `write(fd, payload, 65)` per fresh `open("/sys/fs/selinux/load")`,
100 times**, asserting each returns `-22` (`-13` would mean the
permission gate, not the parser, rejected it; the guest boots
**policy-less**, so the gate allows and `-22` proves the parser
reached the intended check). Splitting the blob across writes would
fail at an earlier `goto bad` and mask the baseline leak (false
pass) — never "fix" the trigger to chunk or `cat` a file in a loop
without the per-write errno record. No `selinux=0` anywhere: it
disables SELinux and the load node. The boot adds `enforcing=0`
(honored only with `CONFIG_SECURITY_SELINUX_DEVELOP=y`, asserted)
and `kmemleak=on` (the `early_param` in `mm/kmemleak.c`) via
`KPROOF_APPEND_EXTRA`; `CONFIG_SECURITY_SELINUX_BOOTPARAM` is
disabled in the build so no `selinux=0` kill switch exists.

**Guest protocol (`ci/scripts/repro-selinux-leak.sh`, watchdog
240 s, identical on both legs):** mount proc/sysfs/selinuxfs/
debugfs (+securityfs, failures logged; missing load node or
kmemleak file = setup failure, no pass) → `echo clear >
/sys/kernel/debug/kmemleak` (guarded; drops boot noise) →
`SLAB-BEFORE:` snapshot → `/selinux_trigger` → `sync`, sleep,
**two** `echo scan` rounds each followed by a sleep (kmemleak's
conservative scan can miss orphans while the just-freed
`newpolicy` slot still looks like a pointer; repeated scans after
the 100 reallocations are the mitigation) →
`KMEMLEAK-REPORT-LINES: N`, a filtered smoke-grep section, and the
full report between `KMEMLEAK-BEGIN`/`KMEMLEAK-END` markers →
`SLAB-AFTER:`. The `KPROOF-REPRO: done` marker is printed **only**
if the trigger completed all 100 writes (helper rc 0).

**Checker rules (`check-log.sh`, both modes):** done marker
required; helper summary `WRITE_RC=-22 count=100` **and** exactly
100 `LOAD_ATTEMPT <k> WRITE_RC=-22` lines with no deviating attempt;
`SLAB-BEFORE:`/`SLAB-AFTER:` `hashtab_node` active_objs parsed for
the delta; kmemleak hits counted **block-wise** over the
`KMEMLEAK-BEGIN..END` dump (a block counts iff it contains
`common_read|str_read|hashtab_init|__hashtab_insert|hashtab_insert`
**and** `policydb_read` — report §5.1).

- **`expect-leak` (baseline) PASS:** hits ≥ 1 **and** slab
  delta ≥ 50 (100 attempts leak exactly +100; 50 tolerates
  unrelated guest activity). Zero hits is **INCONCLUSIVE** (invalid
  run, re-run) — slab evidence alone never passes the baseline,
  because only the kmemleak backtrace attributes the leak to
  `policydb_read`.
- **`expect-noleak` (patched) PASS:** hits == 0 **and** slab delta
  **== 0 exactly** (no tolerance; any nonzero delta fails even with
  0 hits — that combination means the conservative scan missed
  live leaks, and `hashtab_node` objects cannot vanish unfreed).

**Assumptions to validate on first CI run:** (1) the config symbol
set survives `olddefconfig` on the x86_64 defconfig base — the
build asserts exact `=y` for each (deps verified against current
Kconfig: `SECURITY_SELINUX` needs `SECURITY_NETWORK && AUDIT && NET
&& INET`, `DEBUG_KMEMLEAK` needs `DEBUG_KERNEL`, `SLUB_DEBUG` needs
`SYSFS && !SLUB_TINY`; defconfig already ships most of them `=y`).
If an assert fails, the leg is a harness bug — do not weaken to
`=m`. (2) Kmemleak catches the orphans within the two scan rounds
(the slab guards make a miss loud, not silent, on both legs).
(3) The guest stays policy-less (nothing loads a real policy before
the trigger), so `-22` cannot come from the permission gate.
(4) `hashtab_node` objsize is 24 on 64-bit (checker compares only
active_objs, so a different size would not break it, but a missing
cache line means `CONFIG_SECURITY_SELINUX` did not survive).

Manual local run (selinux legs, Linux host with QEMU):

```sh
export KPROOF_DRIVER=selinux
gcc -static -O2 -o /tmp/selinux_trigger ci/guest/selinux_trigger.c
# baseline leg (no patch; MUST leak):
APPLY_PATCH=false PATCH_FILES="" bash ci/scripts/build-kernel.sh
REPRO_SCRIPT=$PWD/ci/scripts/repro-selinux-leak.sh \
REPRO_BINARY=/tmp/selinux_trigger REPRO_BINARY_DEST=selinux_trigger \
EXTRA_REQUIRED_APPLETS="mkdir grep cat wc sync" \
  bash ci/scripts/make-initramfs.sh
KPROOF_APPEND_EXTRA="enforcing=0 kmemleak=on" \
  bash ci/scripts/run-qemu.sh || true
bash ci/scripts/check-log.sh serial.log expect-leak
# patched leg: APPLY_PATCH=true PATCH_FILES="selinux-policydb-leak-fix.patch",
# ... rebuild, then check with expect-noleak.
```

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
