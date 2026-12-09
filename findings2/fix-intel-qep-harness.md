# fix-intel-qep-harness — CI harness pivot f2fs → intel-qep (Implementer B)

Date: 2026-12-10. Scope: CI harness only. No patch, kernel, top-level
README, or `repro-f2fs.sh` changes; nothing committed, pushed, built, or
run under QEMU.

## Proven baseline recovered from git history

- `git log --all --oneline -- ci/scripts/repro-ioat.sh` → `21cad7f`
  (harness added), `58ddda9` (strip `0x` fix), `3d1f0a6` (deleted in the
  f2fs pivot).
- Guest: `git show 58ddda9:ci/scripts/repro-ioat.sh` — 180 s watchdog,
  `panic_on_oops=1`, BAR0 scan via `/sys/bus/pci/devices/*/resource`
  line 1 with `${start#0x}` stripping + hex validation + `IORESOURCE_IO`
  (0x100) flag test, unbind → `driver_override` → bind from a
  `/bin/sh -c` child (protects PID 1), `bind attempt returned rc=$?`
  log, `done` + poweroff.
- Checker: `git show 21cad7f:ci/scripts/check-log.sh` — `sed` extraction
  of `expected_cr2=0x…` and `CR2: <16 hex>`, 16# equality, bind-rc
  extraction for the clean leg, 150-line fail dump. Retained verbatim
  in structure; signatures adapted (see below).
- QEMU device: `git show 58ddda9:ci/scripts/run-qemu.sh` —
  `-device ne2k_pci,romfile=` + `-nic none` + `-cpu max`. Retained
  (default via `QEMU_PCI_DEVICE`, 512M kept from the f2fs harness).

## What changed

Target call path (`findings2/pci-bar-pattern.md` §1, re-verified in
`linux/drivers/counter/intel-qep.c`): `intel_qep_probe:378` →
`pcim_iomap_region(pci, 0, …):397` → `intel_qep_init(qep):407` →
`intel_qep_readl(qep, INTEL_QEPCON=0x00):91` (`:18`, `:76-79`).
Driver `.name = "intel-qep"` (`:494`). No `IORESOURCE_MEM` check.

### `ci/scripts/build-kernel.sh`
- Removed the F2FS block (`F2FS_FS`, `F2FS_CHECK_FS`, `F2FS_FS_XATTR`,
  `F2FS_FS_POSIX_ACL`, `F2FS_FAULT_INJECTION`), the overlay block
  (`OVERLAY_FS[_INDEX|_NFS_EXPORT]`, `-d OVERLAY_FS_METACOPY`),
  `BLK_DEV_LOOP` + the `BLK_DEV_LOOP_MIN_COUNT=8` set/assert, and
  `TMPFS` (no longer on the test path; guest uses the initramfs rootfs).
- Added `-e COUNTER -e INTEL_QEP -e PCI`. Kconfig evidence:
  `drivers/counter/Kconfig:21-28` `menuconfig COUNTER` (tristate) with
  `if COUNTER`; `:60-63` `INTEL_QEP` tristate `depends on X86 && PCI`,
  inside that `if` — so `COUNTER=y` is required for `INTEL_QEP=y`
  (with `COUNTER=m` the driver could only be `=m`). Kept `MODULES`
  handling as-is (defconfig `=y`, unused; no module loading).
- Asserts now (exact `=y`): `CONFIG_INTEL_QEP CONFIG_COUNTER
  CONFIG_PCI CONFIG_DEVTMPFS CONFIG_BLK_DEV_INITRD CONFIG_RD_GZIP
  CONFIG_SERIAL_8250 CONFIG_SERIAL_8250_CONSOLE CONFIG_BINFMT_SCRIPT
  CONFIG_DEBUG_INFO_NONE`. Kept DEBUG_INFO_NONE + the BTF/WERROR/
  MODULE_SIG disables and the bzImage-only build.

### `ci/scripts/repro-intel-qep.sh` (new; guest, busybox ash, `set -u`)
Ioat-shaped, no f2fs/overlay/pressure code:
1. 180 s watchdog (`INTEL_QEP_WATCHDOG_SECS`, default 180 — same bound
   the proven ioat guest used), pseudo-fs mounts, `panic_on_oops=1`
   (subshell-guarded write, loud on failure).
2. Preflight: `/sys/bus/pci/drivers/intel-qep` must exist (built-in
   registration; a module build fails loud here) and `setsid` must be
   available. Failures log, power off, exit 1.
3. First PCI device with IORESOURCE_IO BAR0 + `start != 0` (ioat
   `bar0_io_start()` incl. the `58ddda9` `${x#0x}` fix).
   `EXPECTED_CR2 = port + 0x10000 + 0x0` (PIO offset + QEPCON 0x00,
   vs ioat's `+ 0x8` VER offset). Marker:
   `INTEL-QEP-REPRO: target=<bdf> bar0=0x… expected_cr2=0x…`.
4. Unbind current driver (logged), `driver_override=intel-qep`,
   bind in a child: `setsid /bin/sh -c "printf … > …/intel-qep/bind"`,
   then `bind attempt returned rc=$?`. Baseline: the oops panics the
   guest before this returns. Patched: rc != 0, then `done` + poweroff.

### `ci/scripts/run-qemu.sh`
- Added `-device "${QEMU_PCI_DEVICE:-ne2k_pci},romfile="` (ioat proven
  args). Kept `-machine pc`, `-cpu max`, 512M, `-nic none`, and the
  opt-in `QEMU_EXTRA_D`. Removed the f2fs icache-shrinker RAM comment.

### `ci/scripts/make-initramfs.sh`
- Packs `repro-intel-qep.sh` → `/repro-intel-qep.sh`; `/init` runs it.
- Removed `/f2fs-image.gz` copying and the now-dead `F2FS_IMAGE_GZ` /
  `REPRO_BINARY` env handling (no other guest consumer of the image:
  the intel-qep guest never reads it — confirmed by grepping the new
  guest script; `repro-f2fs.sh` is simply no longer packed/referenced).
- Required-applet list now equals the guest's actually-used external
  commands (`sh mount sleep poweroff ls printf basename readlink
  setsid`); symlink list remains a harmless superset.

### `ci/scripts/check-log.sh` (rewritten)
- Crash: `BUG: unable to handle page fault for address:` header with
  `RIP: 0010:intel_qep_(readl|init|probe)` within the following
  30 lines (co-location window, replacing ioat's independent greps),
  AND CR2 == guest-printed `expected_cr2` (ioat sed/16# logic kept).
  readl/init/probe alternatives cover inlining (readl is a static
  inline, init a single-call static in probe).
- Clean: no BUG header, no `Oops: [#1]`, no `Kernel panic`; target
  marker present; last `bind attempt returned rc=` non-zero; `done`
  marker present. 150-line fail dump kept.

### `.github/workflows/kproof-verify.yml`
Header comment only (intel-qep signatures + built-in note). The
checkpatch step is byte-identical (`git diff` shows the header hunk
only). No `REPRO_BINARY`/f2fs compile references remained to remove.

### `ci/README.md`
Rewritten for intel-qep: signatures incl. CR2 arithmetic
(port + 0x10000 + 0x0), guest steps, assumptions (ne2k BAR0 IO port
with non-zero start in QEMU; built-in registration; bind-rc semantics),
and timeouts read from the sources (job 150 min, build step 120 min,
QEMU 900 s workflow / 600 s default, guest watchdog 180 s).

## Left in place, unwired
`ci/scripts/repro-f2fs.sh` is untouched and no longer packed by
`make-initramfs.sh` nor referenced by the workflow — main agent decides
deletion later, per brief.

## Validation (no kernel build / no QEMU run, per permissions)
- MSYS2 bash (`D:\MSYS2\usr\bin\bash.exe`, `PATH=/usr/bin:/bin`):
  `bash -n` OK for build-kernel/run-qemu/make-initramfs/check-log;
  `sh -n` + `bash -n` OK for repro-intel-qep.sh; `sh -n` OK for the
  untouched repro-f2fs.sh.
- Workflow YAML parses (`python yaml.safe_load` OK).
- Synthetic checker tests (scratch in
  `artifacts/intel-qep-harness-scratch/`, run under MSYS2 bash):
  baseline log (`BUG` + `RIP: 0010:intel_qep_init+0x17/0x9e` 5 lines
  later + `CR2: 000000000001c040` == expected `0x1c040` for port
  `0xc040`) → `expect-crash` PASS rc=0; patched log (target marker,
  `bind attempt returned rc=1`, `done`, no BUG/panic) →
  `expect-clean` PASS rc=0; wrong CR2 (`…c048`) → FAIL rc=1 with
  mismatch message; baseline log as `expect-crash`→`expect-clean`
  cross-check → FAIL rc=1. Overall rc=0.
- `git status`/`git diff`: only the six permitted files modified +
  `repro-intel-qep.sh` created (+ this report). `patches/`, `linux/`,
  top-level `README.md`, `repro-f2fs.sh` untouched.
