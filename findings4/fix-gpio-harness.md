# gpio-merrifield BAR1 harness — implementation record

Date: 2026-12-11. Patch under proof: `patches/gpio-merrifield-bar-fix.patch`
(per-BAR `IORESOURCE_MEM` rejects in `mrfld_gpio_probe()` before each
`pcim_iomap_region()`; record `findings4/fix-gpio-patch.md`, design
`findings4/gpio-merrifield.md`). Kernel tree `linux/` read-only — not
modified. No build, no QEMU run, no commit/push performed.

**Verdict: GO — `X86_INTEL_MID` is `=y`-buildable on the x86_64 defconfig
base** (static Kconfig verification, §1). All harness pieces are wired
and validated (§5); first-CI-run risks are listed in §6.

## 1. Buildability — GO (verified symbol by symbol)

- `GPIO_MERRIFIELD` (`drivers/gpio/Kconfig:1922-1925`): tristate
  "Intel Merrifield GPIO support", `depends on X86_INTEL_MID`, `select
  GPIO_TANGIER`. No `|| COMPILE_TEST` escape — none needed (below).
  It sits inside `if GPIOLIB` (`:21`) under `menuconfig GPIOLIB` (bool,
  no `default y`, `:12-19`), and `x86_64_defconfig` sets neither
  `GPIOLIB` nor `X86_INTEL_MID`/`GPIO_MERRIFIELD` (grep: only
  `CONFIG_PCI=y` at `:124` matched) — so the fragment must force them.
- `GPIO_TANGIER` (`drivers/gpio/Kconfig:780-782`): tristate, `select
  GPIOLIB_IRQCHIP`. Auto-selected by `GPIO_MERRIFIELD`.
- `X86_INTEL_MID` (`arch/x86/Kconfig:629-638`): bool, depends on
  `X86_EXTENDED_PLATFORM` (`:631`; bool `default y`, `:561-563`), on
  `X86_PLATFORM_DEVICES` (`:632`; menuconfig `default y`, depends on
  `X86`, `drivers/platform/x86/Kconfig:6-9`), on `PCI` (`:633`; `=y` in
  `x86_64_defconfig:124` and in build-kernel's common assert), on
  `X86_64 || (EXPERT && PCI_GOANY)` (`:634` — the first disjunct holds
  on the x86_64 defconfig base, so **EXPERT is not required**), and on
  `X86_IO_APIC` (`:635`; `def_bool y`, `arch/x86/Kconfig:1114-1116`,
  via `X86_LOCAL_APIC` on x86_64). Every dependency is satisfiable
  without `EXPERT`/`COMPILE_TEST`; `X86_INTEL_MID=y` transitively
  proves `X86_IO_APIC=y`. It also selects `I2C`/`DW_APB_TIMER`/
  `INTEL_SCU_PCI` (`:636-638`) — pulled in automatically, not asserted
  (not on the repro path).
- Probe verified in `drivers/gpio/gpio-merrifield.c` (`mrfld_gpio_probe`
  `:69-127`): `pcim_enable_device` `:77-79` (no BAR-type check anywhere
  in the file); BAR1 `pcim_iomap_region(pdev, 1, …)` **first** at `:81`;
  first raw access `readl(base + 0 * sizeof(u32))` at `:85` (second at
  `:86`); BAR1 unmap `:89`; BAR0 `pcim_iomap_region(pdev, 0, …)` second
  at `:96` (secondary fault path via `devm_tng_gpio_probe` `:121` →
  tangier `reg_base` accesses); ACPI lookup `:103` and
  `pci_alloc_irq_vectors` `:111` both **after** `:85` — no preemption,
  no IRQ gate. `pcim_iomap_region` (`drivers/pci/devres.c:604-631`) is
  `pci_request_region` + `pci_iomap` with no type validation;
  `pci_iomap_range` (`drivers/pci/iomap.c:51-54`) returns
  `__pci_ioport_map()` for `IORESOURCE_IO` BARs. Sysfs driver name is
  the literal `.name = "gpio-merrifield"` (`:136`, `module_pci_driver`
  `:140`) — no `KBUILD_MODNAME` resolution (unlike intel-ish-ipc); the
  id table is only `PCI_VDEVICE(INTEL, 0x1199)` (`:129-133`), bypassed
  by `driver_override`.

## 2. Build case (`ci/scripts/build-kernel.sh`, edited)

New `KPROOF_DRIVER=gpio-merrifield` case (header lists, validator case,
and `$KPROOF_DRIVER` dispatch updated). Fragment — built-in, never
`=m`, per the harness-wide no-modules invariant (the guest force-binds
via `driver_override` and loads no modules):

```
scripts/config -e GPIOLIB -e X86_EXTENDED_PLATFORM \
               -e X86_PLATFORM_DEVICES -e X86_INTEL_MID -e GPIO_MERRIFIELD
```

Asserts (exact `=y` after `olddefconfig`, common loop):
`CONFIG_GPIOLIB CONFIG_X86_EXTENDED_PLATFORM CONFIG_X86_PLATFORM_DEVICES
CONFIG_X86_INTEL_MID CONFIG_GPIO_MERRIFIELD CONFIG_GPIO_TANGIER`
(the last proves the `GPIO_MERRIFIELD → GPIO_TANGIER` select survived).
A failed assert is a harness bug by design — do not weaken to `=m`.

## 3. Guest (`ci/scripts/repro-gpio-merrifield.sh`, created)

Adapted from `repro-bar-bind.sh`'s piix3-ide branch (same
`${var#0x}`-strip `resource` parsing, `setsid` child-shell bind, 180 s
watchdog, `panic_on_oops=1`), specialised like `repro-plx.sh`
(single-driver parameter enforcement). No second phase: the fault is
probe's first BAR1 `readl`, so the bind is the whole trigger.

- Parameters (enforced, fail-loud otherwise): `kproof_driver=gpio-merrifield`,
  `kproof_bar=1` (decisive BAR; BAR0 is secondary), `kproof_off=0x00`
  (`0 * sizeof(u32)` at `:85`), `kproof_devhint=piix3-ide`.
- `SYS_DRIVER=gpio-merrifield` (literal `.name`, `:136`); defensive
  underscore fallback `gpio_merrifield` only if the literal dir is
  absent (mirrors the intel-ish resolution defensive pattern).
- Preflight built-in driver dir + `setsid`; scan
  `/sys/bus/pci/devices/*` for `IORESOURCE_IO` BAR1 (flag `0x100`,
  start != 0): tier 1 = `8086:7010` piix3-ide (BAR1 = primary IDE
  command port 0x1f0 in the pc machine), tier 2 = first candidate.
  **No INTx requirement** (`pci_alloc_irq_vectors` is after the fault).
- Marker: `KPROOF-REPRO: target=<bdf> bar1=0x<port>
  expected_cr2=0x<port+0x10000+0x0> driver=gpio-merrifield`.
- Unbind native driver, `driver_override=gpio-merrifield`, bind from a
  `setsid` child, log `bind attempt returned rc=`. Baseline: panic
  mid-bind (no `done`). Patched: rc != 0, then `done` + poweroff. A
  hypothetical no-fault bind-rc-0 baseline also prints `done` — and
  the crash checker then fails loudly (no signature), by design.

## 4. Packing, workflow, checker (edited; mechanisms reused)

- `ci/scripts/make-initramfs.sh`: comments only (plx pattern followed
  exactly) — the generic `REPRO_SCRIPT` mechanism already packs any
  guest script under its basename and `/init` runs it; no logic change,
  no `/proc/cmdline` dispatch in the generated init.
- `.github/workflows/kproof-verify.yml`: two `gpio-merrifield` legs
  appended to the matrix (all 10 existing legs untouched):
  `bar="1" offset="0x00" devhint="piix3-ide" rip_re="mrfld_gpio_probe"`;
  baseline `build_apply_patch="false" patch_files=""`, patched
  `build_apply_patch="true" patch_files="gpio-merrifield-bar-fix.patch"`.
  Initramfs step gains the `gpio-merrifield` branch
  (`REPRO_SCRIPT=repro-gpio-merrifield.sh`,
  `EXTRA_REQUIRED_APPLETS="setsid cat ls readlink basename"` — exactly
  the applets the guest invokes beyond the default set). Evaluate step
  gains the `gpio-merrifield` branch reusing `expect-crash`/
  `expect-clean` with `RIP_RE` as argv 3 (mirrors the plx_dma branch;
  must precede the sbitmap fallback). Boot step needs no change beyond
  comments (the matrix `bar`/`offset`/`devhint` keys already forward
  through `run-qemu.sh` generically). Checkpatch step untouched (it
  loops all top-level `patches/*.patch`; the gpio patch is already
  0-error per `findings4/fix-gpio-patch.md`).
- `ci/scripts/check-log.sh`: **no logic change** — BAR modes reused
  verbatim; header doc gained the `gpio-merrifield: mrfld_gpio_probe`
  entry (the `:85` `readl` is inline on x86 inside the probe callback,
  so there is no helper symbol to alternate with; probe is never
  inlined into a caller). Crash = BUG header + co-located (30-line)
  RIP + `CR2 == port+0x10000+0x00`; clean = no BUG/Oops/panic + target
  marker + bind rc != 0 + `done`.
- `ci/README.md`: two leg rows, pieces-table entries (workflow job
  count 10 → 12, build configs, initramfs/run-qemu/check-log mentions,
  new guest row), and a **gpio-merrifield BAR1 probe harness** section
  (decisive BAR1 vs secondary BAR0, configs, signatures, manual run,
  first-CI assumptions).

`rip_re` derivation: `mrfld_gpio_probe+0x…` — the faulting instruction
is the inline `readl` load at `:85`, attributed to the probe function
symbol by `%pS`.

## 5. Validation (all run locally; no kernel build, no QEMU)

MSYS2 bash syntax (note: a non-login MSYS2 bash inherits the Windows
PATH, where `bash` resolves to the WSL stub — the validator therefore
set `PATH=/usr/bin:/bin:$PATH` first; scratch validator + synthetic
logs lived under `artifacts/tmp-gpio-harness/` and were deleted after):

```
bash -n build-kernel.sh OK
bash -n check-log.sh OK
bash -n make-initramfs.sh OK
sh -n repro-gpio-merrifield.sh OK
bash -n repro-gpio-merrifield.sh OK
bash -n run-qemu.sh OK (untouched)
```

YAML parse (python `yaml.safe_load`): **12 legs** — the 10 existing
legs unchanged, plus

```
gpio-merrifield False 1 0x00 piix3-ide mrfld_gpio_probe 
gpio-merrifield True 1 0x00 piix3-ide mrfld_gpio_probe gpio-merrifield-bar-fix.patch
```

Synthetic checker logs (`check-log.sh`, `rip_re=mrfld_gpio_probe`;
port `0x1f0` ⇒ expected CR2 `0x101f0`):

```
CR2 check OK: 0x00000000000101f0 == BAR port + 0x10000 + fault offset
PASS: reproduced the I/O-port BAR page fault (BUG header + co-located RIP matching 'mrfld_gpio_probe' within 30 lines, CR2 arithmetic verified)
crash_rc=0 (expect 0)
PASS: no BUG/panic/oops, probe rejected the I/O-BAR device (bind rc=19), reproducer completed
clean_rc=0 (expect 0)
FAIL: CR2 mismatch: oops CR2=0x0000000000010220, expected 0x101f0 (BAR port + 0x10000 + fault offset)
wrongcr2_rc=1 (expect 1)
FAIL: patched kernel still page-faults (BUG header present; see log tail above)
clean_on_crash_rc=1 (expect 1)
```

Files changed (git: 5 modified, 1 created; `linux/`, `patches/`, other
guest scripts, top README untouched):

```
 M .github/workflows/kproof-verify.yml
 M ci/README.md
 M ci/scripts/build-kernel.sh
 M ci/scripts/check-log.sh        (header doc only)
 M ci/scripts/make-initramfs.sh   (header doc only)
?? ci/scripts/repro-gpio-merrifield.sh
```

## 6. Assumptions to validate on first CI run

1. The §2 config chain survives `olddefconfig` on the pinned x86_64
   defconfig (asserted exact `=y`; a failure is a harness bug — do
   not weaken to `=m`, the guest loads no modules).
2. piix3-ide BAR1 is an I/O BAR in the guest (`bar1=0x1f0` in the
   candidate/chosen lines; the pc machine integrates `8086:7010` by
   default — no `-device piix3-ide` added to `run-qemu.sh`).
3. The registered sysfs name is the literal `gpio-merrifield`
   (`.name` `:136`); the underscore fallback only fires if absent.
4. `panic_on_oops=1` + `oops=panic` turn the baseline oops into a
   guest panic before the `setsid` child returns (no `done` marker).
5. The patched-leg checkpatch loop covers the new top-level
   `gpio-merrifield-bar-fix.patch` (already 0-error locally,
   `findings4/fix-gpio-patch.md`) — it must stay 0-error or CI patched
   legs fail at checkpatch, not at the oracle.
