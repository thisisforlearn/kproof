# fix-bar-harness — generic BAR-bind QEMU harness for 3 drivers

Date: 2026-12-11. Implementer B. Tree: `D:\bugs-in-linux\linux` (read-only
verification). Scope: edited only the permitted harness files
(`ci/scripts/build-kernel.sh`, `run-qemu.sh`, `make-initramfs.sh`,
`check-log.sh`, `.github/workflows/kproof-verify.yml`, `ci/README.md`),
created `ci/scripts/repro-bar-bind.sh`, and this report. Did **not** edit
`repro-intel-qep.sh` (left as the historical green artifact, now
unreferenced by the workflow — main agent decides deletion), `patches/`,
the kernel, or the top README. No commit/push/build/QEMU run; nothing
written outside `D:\bugs-in-linux`.

## 1. Verified driver values (from the tree, not assumed)

### m_can_pci — BAR0, offset 0x00, INTx device (ne2k hint)

- Config: `CAN_M_CAN_PCI` tristate, `depends on PCI`
  (`drivers/net/can/m_can/Kconfig:11-13`), inside `if CAN_M_CAN` (`:9`;
  menuconfig `CAN_M_CAN` at `:2-4` selects `CAN_RX_OFFLOAD`), itself
  sourced inside `if CAN_DEV` (`drivers/net/can/Kconfig:23`, source at
  `:251`; `CAN_DEV` menuconfig `:3-6` depends on `CAN`, `net/can/Kconfig:6`).
  Build forces `CAN/CAN_DEV/CAN_M_CAN/CAN_M_CAN_PCI=y` and asserts all four.
- BAR: `M_CAN_PCI_MMIO_BAR 0` (`m_can_pci.c:19`); `pcim_iomap_regions` at
  `m_can_pci.c:101`. IRQ gate `pci_alloc_irq_vectors(…, PCI_IRQ_ALL_TYPES)`
  at `m_can_pci.c:121` — INTx-capable target required.
- Fault: `M_CAN_CREL = 0x0` (`m_can.c:32`), read at `m_can.c:1691` in
  `m_can_check_core_release` (`m_can.c:1681`) via static-inline `m_can_read`
  (`m_can.c:331`) → ops `.read_reg = iomap_read_reg` (`m_can_pci.c:35-40,81`)
  → `readl(base + 0x0)`. Probe symbol `m_can_pci_probe` (`m_can_pci.c:87`);
  sysfs driver name `m_can_pci` (`:192-194`).
- RIP regex (matrix): `iomap_read_reg|m_can_read|m_can_check_core_release|m_can_pci_probe`.
  `m_can_read` is inline (may vanish), `iomap_read_reg` is the out-of-line
  faulting frame (function-pointer ops table); the two extra verified
  call-chain names cover inlining variance.

### intel-ish — BAR0, offset 0x38, INTx device (ne2k hint); sysfs name `intel-ish-ipc`

- Config: `INTEL_ISH_HID` tristate `depends on X86`
  (`drivers/hid/intel-ish-hid/Kconfig:5-8`); its menu requires
  `(X86_64 || COMPILE_TEST) && PCI` (`:3`) — **no COMPILE_TEST needed on
  x86_64**. The menu is sourced inside `if HID` (`drivers/hid/Kconfig:1548`,
  `endif # HID` at `:1556`); `HID` (`:15-18`) and `HID_SUPPORT` menuconfig
  (`:5-8`) depend on `INPUT`. Build forces `INPUT/HID_SUPPORT/HID/INTEL_ISH_HID=y`
  and asserts all four.
- Probe symbol — **correction to the task's suggested names**:
  `intel_ish_probe` and `pci_ish_probe` **do not exist** in this tree
  (grep-confirmed). The probe is `ish_probe` (`ipc/pci-ish.c:180`), wired
  at `:472` (`.probe = ish_probe`) with `.name = KBUILD_MODNAME` (`:470`).
  `KBUILD_MODNAME` is `intel-ish-ipc`: `obj-$(CONFIG_INTEL_ISH_HID) += intel-ish-ipc.o`
  from `ipc/ipc.o + ipc/pci-ish.o` (`drivers/hid/intel-ish-hid/Makefile:16-18`).
  So the guest harness key `intel-ish` maps to sysfs driver `intel-ish-ipc`.
- Fault: `pcim_iomap_regions(pdev, 1 << 0, …)` (`pci-ish.c:203`),
  IRQ gate at `:224`, then `ish_init` (`:247` → def `:127`) →
  `ish_hw_start` (`pci-ish.c:132` → def `ipc/ipc.c:858`) →
  `ish_set_host_rdy` (`ipc.c:860` call, def `:175`) →
  `ish_reg_read(dev, IPC_REG_HOST_COMM)` (`ipc.c:177`), where
  `ish_reg_read` is static-inline `readl(hw->mem_addr + offset)`
  (`ipc.c:30-35`) and `IPC_REG_HOST_COMM = IPC_REG_BASE + 0x38` with base 0
  (`ipc/hw-ish-regs.h:14,28`). Offset `0x38`, BAR0.
- RIP regex (matrix): `ish_reg_read|ish_set_host_rdy|ish_hw_start|ish_init|ish_probe`
  (all five verified above; replaces the non-existent suggested names).

### dw_mmc_pci — BAR2, offset 0x70, piix3-ide device (piix3-ide hint)

- Config: `MMC_DW_PCI` `depends on MMC_DW && PCI`
  (`drivers/mmc/host/Kconfig:871-873`), but `MMC_DW` (`:804-806`) depends
  on `ARC || ARM || ARM64 || MIPS || RISCV || CSKY || COMPILE_TEST` —
  x86_64 needs **`COMPILE_TEST=y`** (asserted *only* in the dw_mmc_pci
  case). `MMC` menuconfig depends on `HAS_IOMEM` (`drivers/mmc/Kconfig:6-8`).
  Build forces `COMPILE_TEST/MMC/MMC_DW/MMC_DW_PCI=y` and asserts all four.
- BAR: `pcim_iomap_region(pdev, BAR_2, …)` (`dw_mmc-pci.c:53`). Probe
  `dw_mci_pci_probe` (`dw_mmc-pci.c:32`; `entries` unused); sysfs name
  `dw_mmc_pci` (`:82`), `.probe` at `:84`.
- Fault: shared `dw_mci_probe` (`dw_mmc.c:3191`) → `:3273`
  `SDMMC_GET_HDATA_WIDTH(mci_readl(host, HCON))`; `SDMMC_HCON 0x070`
  (`dw_mmc.h:310`). **`mci_readl` is a macro** (`dw_mmc.h:494-495`,
  `readl_relaxed((dev)->regs + SDMMC_##reg)`) — it emits no symbol, so
  the real RIP symbol is `dw_mci_probe`. Offset `0x70`, BAR2.
- RIP regex (matrix): `dw_mci_probe|dw_mci_pci_probe|mci_readl`
  (`mci_readl` token kept per design; harmless, never matches a symbol).

### Patch filenames (actual, verified present in `patches/` at validation time)

`m-can-bar-fix.patch`, `intel-ish-bar-fix.patch`, `dw-mmc-bar-fix.patch`
(follow the `<stem>-bar-fix.patch` convention of the existing
`intel-qep-bar-fix.patch`; stems `m-can`/`dw-mmc` are not sysfs names).
These landed concurrently from the patch implementer while this harness
was being written; the matrix was aligned to the actual filenames and
each was existence-checked against the matrix values (see §4).
`patches/` also holds `intel-qep-bar-fix.patch` (reference, not in the
matrix) and `f2fs-evict-fix.patch` (unrelated) — which is exactly why
patched jobs apply/check **only** the matrix `patch_file`.

## 2. Changes

- **`ci/scripts/build-kernel.sh`** — reads required `KPROOF_DRIVER`
  (`m_can_pci|intel-ish|dw_mmc_pci`, fail-loud otherwise); common config
  block unchanged in shape (incl. *not* touching `MODULES`, as before;
  `DEBUG_INFO_NONE`, `-d DEBUG_INFO_BTF*`, WERROR/MODULE_SIG disables kept);
  per-driver `scripts/config -e` chains per §1 with exact-`=y` asserts
  (common set + per-driver set; `COMPILE_TEST=y` asserted only for
  dw_mmc_pci). `INTEL_QEP`/`COUNTER` block removed. `APPLY_PATCH=true`
  now applies exactly `$PATCH_DIR/$PATCH_FILE` (relative or absolute);
  unset `PATCH_FILE` or missing file fails loud (zero-patch guard, no
  glob-all fallback).
- **`ci/scripts/repro-bar-bind.sh`** (new, guest) — busybox-ash, `set -u`
  only, following the proven intel-qep/ioat pattern (watchdog 180 s,
  `panic_on_oops=1` subshell form, `${var#0x}` stripping, setsid child
  bind, `-e`-free guarding). Parses `kproof_driver=/kproof_bar=/kproof_off=/kproof_devhint=`
  from `/proc/cmdline` with validation (bar decimal 0–5, off hex,
  devhint `ne2k|piix3-ide`, driver key mapped to sysfs name incl.
  `intel-ish → intel-ish-ipc`). Preflight: `/sys/bus/pci/drivers/$SYS_DRIVER`
  + `setsid` (no modprobe — built-ins). Scans `/sys/bus/pci/devices/*`,
  reads resource line `bar+1`, requires IO flag `0x100` + start ≠ 0, logs
  every candidate (`vendor/device/irq/bound driver/BAR start`). Preference:
  ne2k hint → tier 1 bound-driver contains `ne2k`/`8139` or vendor
  `10ec:8029|10ec:8139|8086:100f`, with `irq != 0`; tier 2 first
  INTx (`irq != 0`) candidate; **no** non-INTx fallback (an IRQ-gate
  failure would look like the patched clean-reject on the baseline too).
  piix3-ide hint → tier 1 `8086:7010`; tier 2 first candidate. Logs
  `KPROOF-REPRO: target=<bdf> bar<N>=0x<port> expected_cr2=0x<port+0x10000+off> driver=<sysfs>`
  **before** unbind/override/bind; `done` is printed only if the bind
  attempt returns (patched path).
- **`ci/scripts/check-log.sh`** — new argv:
  `check-log.sh <log> <mode> <rip_regex>` (`RIP_RE` env fallback if the
  third argument is omitted; empty regex fails). Crash: `BUG: unable to
  handle page fault for address:` header + `RIP: 0010:(<rip_regex>)…`
  within the following 30 lines + CR2 equality vs the guest
  `expected_cr2` marker (existing sed-ioat arithmetic unchanged). Clean:
  no BUG header / `Oops: [#1]` / panic; requires `KPROOF-REPRO: target=`,
  non-zero `bind attempt returned rc=`, and `KPROOF-REPRO: done`.
  `fail()` 150-line dump retained.
- **`ci/scripts/run-qemu.sh`** — keeps `-machine pc`, `-cpu max`, 512M,
  `-device ${QEMU_PCI_DEVICE:-ne2k_pci},romfile=`, `-nic none`. Added
  comment + behavior: piix3-ide is integrated in the `pc` machine (no
  `-device piix3-ide` added; exactly one `-device` arg). Builds the
  guest cmdline from `KPROOF_DRIVER/KPROOF_BAR/KPROOF_OFF/KPROOF_DEVHINT`
  env (each appended only when set, character-validated — driver/devhint
  `[a-z0-9_-]`, bar decimal, off hex — invalid values exit 1 before QEMU).
- **`ci/scripts/make-initramfs.sh`** — packs `repro-bar-bind.sh` as
  `/repro-bar-bind.sh`; `/init` runs it and logs with the `KPROOF-REPRO:`
  prefix. Required-applets assert aligned to actual guest external usage:
  `sh mount sleep poweroff ls printf cat basename readlink setsid`
  (`cat` added for `/proc/cmdline`/sysfs reads). No f2fs-image packing
  existed to drop (verified current state); guards (image-inside-staging,
  reused-staging warning, dynamic-busybox reject) unchanged.
- **`.github/workflows/kproof-verify.yml`** — 6-job matrix
  (3 drivers × baseline/patched, `fail-fast: false`, job names
  `"m_can_pci baseline"` etc., artifact names include driver) as an
  explicit `include:` list. Build step env: `KPROOF_DRIVER`,
  `PATCH_FILE=${{ matrix.patch_file }}`, `APPLY_PATCH`. Boot step env:
  `KPROOF_DRIVER/KPROOF_BAR/KPROOF_OFF/KPROOF_DEVHINT` (consumed by
  run-qemu.sh). Evaluate step passes `RIP_RE` as argv 3 to check-log.sh.
  Checkpatch step: logic byte-identical in structure (kernel cwd,
  per-patch logs, rc/`total:`/`ERROR` handling, zero-patch guard) but
  scoped to exactly the matrix patch file via `PATCH_FILE` env.
  **YAML gotcha caught in validation:** matrix key `off` parses as
  boolean `False` under YAML 1.1 parsers, so the key is named `offset`
  (`${{ matrix.offset }}` → `KPROOF_OFF` env).
- **`ci/README.md`** — rewritten as the generic harness: per-driver
  table (config chain, BAR, offset, QEMU device, RIP regex, CR2 formula),
  pieces table, manual-GitHub/local runs with the new env/argv, and
  assumptions (INTx routing for ne2k on `pc`, integrated piix3-ide
  BAR2-IO verified via guest candidate/chosen log lines, exact-`=y`
  registration, single-file patch selection).

## 3. Validation (all local, no build/QEMU/commit)

Tooling: MSYS2 `D:\MSYS2\usr\bin\bash.exe` with `PATH=/usr/bin:/bin`;
scratch under `artifacts/bar-harness-scratch/`.

- **Syntax:** `bash -n` clean for build-kernel/check-log/run-qemu/
  make-initramfs; `sh -n` clean for repro-bar-bind.sh (and untouched
  repro-intel-qep.sh). All 8 workflow `run:` blocks extracted from the
  parsed YAML and `bash -n` clean.
- **YAML:** parsed (PyYAML) — 6 matrix combos with correct
  driver/apply_patch/patch_file/bar/offset/devhint values; this parse is
  what caught the `off:`→`False` key bug (§2). Every matrix
  `patch_file` existence-checked in `patches/` (all present).
- **Synthetic checker tests** (`gen_logs.py` + `run_tests.sh`, fabricated
  logs per driver: ne2k port `0xc040`, piix3 BAR2 port `0x1702`):
  m_can_pci CR2 `0x1c040`, intel-ish CR2 `0x1c078`, dw_mmc_pci CR2
  `0x11772`. Per driver: crash log **PASS** (rc 0), clean log **PASS**
  (rc 0, bind rc=19 parsed), wrong-CR2 log (CR2 = expected+8) **FAIL**
  (rc 1, CR2-mismatch message) — 9/9 as expected.
- **Fake-QEMU test:** stub `qemu-system-x86_64` capturing argv proves
  run-qemu.sh forwards all four `kproof_*` tokens intact in one
  `-append` string, emits exactly one `-device` (`ne2k_pci,romfile=` —
  piix3-ide appears only inside the devhint token), and rejects
  `KPROOF_OFF='0x38;rm'` before invoking QEMU.
- **Scope:** `git status` shows modifications only to the six permitted
  files plus new `ci/scripts/repro-bar-bind.sh`; `repro-intel-qep.sh`
  unmodified. (Untracked `patches/{m-can,intel-ish,dw-mmc}-bar-fix.patch`
  are the concurrent patch implementer's, not touched here.)

## 4. Residual risks / first-CI-run checks (unchanged in kind from intel-qep)

1. Guest script logic (candidate scan/preference/bind) is syntax-checked
   only — it cannot run host-side (hardcoded `/sys`, `/proc`), and QEMU
   runs were out of scope here. First CI run must confirm: ne2k INTx
   (`irq != 0`, hint tiering picks the NIC and not piix3-ide for the
   BAR0 drivers — note piix3-ide BAR0 is also IO+INTx-capable, so even a
   tier-2 piix3 pick would fault for m_can/intel-ish, but guest
   candidate/chosen lines make the actual pick auditable), and piix3-ide
   BAR2-IO for dw_mmc_pci.
2. RIP symbol under the real compiler: `m_can_read`/`ish_reg_read` are
   inline and `mci_readl` is a macro — the regexes were widened to the
   verified out-of-line frames (§1), but if a future inlining moves the
   faulting `readl` into a different named frame, baseline jobs will
   fail loudly on the co-location check (not silently pass).
3. Clean-leg false-pass guard relies on the guest refusing non-INTx
   targets for the ne2k hint; if QEMU routing ever assigns the NIC no
   INTx, baseline fails loud (good) rather than the patched leg passing
   vacuously.
