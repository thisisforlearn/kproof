# plx_dma fault-on-unbind harness — implementation record

Date: 2026-12-11. Design record: `findings4/plx-dma.md`. Fix patch
(referenced only, not touched here):
`patches/plx-dma-bar-fix.patch` (reject non-`IORESOURCE_MEM` BAR0 in
`plx_dma_probe()` before `pcim_iomap_regions()`, `-ENODEV`).
No kernel build, QEMU run, commit, or push was performed (harness-only
task); validation is syntax/YAML parse + synthetic checker logs (§5).

## 1. Source facts verified in-tree (kernel read-only)

Read directly from `linux/drivers/dma/plx_dma.c` and
`linux/drivers/dma/Kconfig` (pinned tree):

- `config PLX_DMA` (`drivers/dma/Kconfig:552-555`): `tristate`,
  `depends on PCI` only, `select DMA_ENGINE`. `CONFIG_DMA_ENGINE` is a
  promptless `bool` (`Kconfig:44-45`) pulled in by that select — no
  manual dependency chain, no arch gate.
- `#define PLX_REG_CTRL 0x238` (`plx_dma.c:29`) — the fault offset.
- `__plx_dma_stop()` (`plx_dma.c:198`) first access is
  `readl(plxdev->bar + PLX_REG_CTRL)` at `:203`; `plx_dma_stop()`
  (`:231-239`) is the RCU-guarded wrapper (`rcu_dereference(plxdev->pdev)`
  check, then `__plx_dma_stop` at `:239`).
- `plx_dma_remove()` (`:593-613`) calls `__plx_dma_stop(plxdev)`
  **unguarded** at `:606`, before `plxdev->bar = NULL` (`:609`) — the
  sysfs-unbind reachability of findings4/plx-dma.md §2a.
- `plx_dma_probe()` (`:555-591`) never dereferences the BAR:
  `pcim_enable_device` (`:560`), `pcim_iomap_regions(pdev, 1, ...)`
  (`:570`, BAR0 only), `pci_alloc_irq_vectors(..., PCI_IRQ_ALL_TYPES)`
  (`:574`, the one real gate — needs INTx/MSI), `pci_set_master`,
  `plx_dma_create()` (`:580`) stores
  `plxdev->bar = pcim_iomap_table(pdev)[0]` (`:511`), `request_irq`
  (`:513`), `dma_cap_set(DMA_MEMCPY)` (`:520`),
  `dma_async_device_register` (`:536`), then returns 0. So on the
  baseline a force-bind to an I/O-BAR0 INTx device **succeeds**; the
  fault is deferred to first raw use — here, unbind.

Consequence for the harness shape: unlike the generic BAR-bind legs
(fault inside probe, bind write itself faults), plx needs a **two-phase**
guest: bind (must succeed on baseline) → unbind trigger (faults).
The patched leg inverts the first phase: fixed probe returns
`-ENODEV` before iomap, bind write fails nonzero, nothing is bound.

## 2. Guest driver: `ci/scripts/repro-plx.sh` (new)

Adapted from `ci/scripts/repro-bar-bind.sh` (which is untouched): same
`${var#0x}` resource parsing and `ne2k` preference tiers (tier 1:
ne2k/8139-class bound driver or vendor/device `10ec:8029`/`10ec:8139`/
`8086:100f` with `irq != 0`; tier 2: first INTx I/O-BAR candidate; no
non-INTx fallback — a non-INTx target would fail
`pci_alloc_irq_vectors` in probe and masquerade as a clean reject),
same `setsid` child-shell pattern, same 180 s watchdog,
`panic_on_oops=1` in subshell form, `set -u` only.

Parameters from `/proc/cmdline`, all enforced loud:
`kproof_driver=plx_dma`, `kproof_bar=0` (probe maps BAR0 only),
`kproof_off=0x238` (== `PLX_REG_CTRL`; anything else is a harness bug),
`kproof_devhint=ne2k`. `SYS_DRIVER=plx_dma` is fixed (no name
resolution needed — `KBUILD_MODNAME`).

Flow: preflight `/sys/bus/pci/drivers/plx_dma` + `setsid` → scan for an
I/O BAR0 → log `KPROOF-REPRO: target=<bdf> bar0=0x<port>
expected_cr2=0x<port+0x10000+0x238> driver=plx_dma` (same marker format
as `repro-bar-bind.sh`, which the checker's CR2 gate parses) → unbind
native driver if bound → `driver_override=plx_dma` → bind via
`setsid /bin/sh -c`, log `bind attempt returned rc=`:

- **rc != 0 (patched):** log `patched-bind-rejected: ... skipping
  unbind trigger`, sleep, log `still alive...`, log `done`, poweroff.
  The unbind trigger is deliberately skipped: the device was never
  bound, so an unbind write would prove nothing about the fix.
- **rc == 0 (baseline):** log the bind-succeeded + `unbind attempt`
  lines, then write the BDF to
  `/sys/bus/pci/drivers/plx_dma/unbind` from a second `setsid` child
  and log `unbind attempt returned rc=`. On a correct baseline the
  `readl` at `plx_dma.c:203` faults there and the guest panics
  (`panic_on_oops=1` + `oops=panic`) before the child returns — `done`
  is never printed, by design. If the unbind ever returns without
  faulting (remove-path change), the guest logs a loud `WARN:` plus a
  `dmesg | tail -n 40` evidence dump (lines adjacent to the marker;
  kernel prints are already on the serial console) and falls through
  to `done` — the host crash-mode checker then fails for lack of the
  BUG/RIP/CR2 signature. A no-fault baseline must fail loud, not pass.

## 3. Checker decision: reuse BAR modes verbatim (no new modes)

`ci/scripts/check-log.sh` gains **no new modes and no logic change** —
the diff is comments only (header: plx_dma entry in the `rip_regex`
table + reuse rationale). Rationale, gate by gate:

- `expect-crash` (baseline): BUG header + co-located
  `RIP: 0010:(<rip_re>)` within 30 lines + `CR2 == expected_cr2` from
  the guest marker. For plx: `expected_cr2 = port + 0x10000 + 0x238`
  is exactly the `readl(cookie + PLX_REG_CTRL)` fault address. The
  deferred nature of the fault (bind succeeds, unbind faults) is
  guest-side; the checker only sees the resulting oops, so no
  checker change is needed.
- `expect-clean` (patched): no BUG/`Oops: [#1]`/`Kernel panic` +
  target marker + `bind attempt returned rc=` nonzero + `done`.
  The patched plx guest prints rc=19 (`-ENODEV`) + `done` on exactly
  this path; the unbind-trigger-absent case is already the expected
  patched shape, so no "accept absent unbind" tweak is needed either.
- `rip_re` (matrix): `plx_dma_remove|__plx_dma_stop|plx_dma_stop|plx_dma_probe`.
  `__plx_dma_stop` is static and called directly from
  `plx_dma_remove` — at some optimisation levels the RIP line names
  the caller, hence the alternation (same inlining rationale as the
  other BAR drivers, plus the guarded `plx_dma_stop` wrapper name).

Other modes' behavior is byte-compatible (comment-only diff, §5).

## 4. Build / initramfs / workflow wiring

- **`ci/scripts/build-kernel.sh`** — new `plx_dma` case in both the
  driver validation and the config switch: force `-e PLX_DMA`, assert
  `CONFIG_PLX_DMA=y` and `CONFIG_DMA_ENGINE=y` after `olddefconfig`
  (the latter proves the `select` survived; `PCI` is common-asserted).
  Header/Kconfig-chain comment documents `drivers/dma/Kconfig:552-555`.
- **`ci/scripts/make-initramfs.sh`** — no functional change needed and
  none made beyond documentation: verified that the current generator
  packs `$REPRO_SCRIPT` under its basename and `/init` simply runs
  `/<basename>` (per-leg initramfs; there is **no** `/proc/cmdline`
  dispatch in the generated init — cmdline parsing happens inside the
  guest scripts, as with `repro-bar-bind.sh`). So the plx leg packs
  `/repro-plx.sh` through the same generic mechanism; header comments
  now say so and name the leg's `EXTRA_REQUIRED_APPLETS`.
- **`.github/workflows/kproof-verify.yml`** — two new matrix legs
  (`driver=plx_dma` × {baseline, patched}; baseline:
  `build_apply_patch=false`, `patch_files=""`; patched:
  `build_apply_patch=true`, `patch_files=plx-dma-bar-fix.patch`),
  each carrying `bar: "0"`, `offset: "0x238"` (key named `offset`, not
  `off` — YAML 1.1 parses bare `off` as boolean False; caught by the
  historical harness, findings3/fix-bar-harness.md), `devhint: "ne2k"`,
  `rip_re: "plx_dma_remove|__plx_dma_stop|plx_dma_stop|plx_dma_probe"`.
  Plumbing added where the other drivers have theirs: initramfs step
  `elif plx_dma` branch (`REPRO_SCRIPT=repro-plx.sh`,
  `EXTRA_REQUIRED_APPLETS="setsid cat ls readlink basename dmesg tail"`
  — exactly the applets the guest invokes beyond the defaults);
  Boot step env `KPROOF_BAR=${{ matrix.bar }}`
  `KPROOF_OFF=${{ matrix.offset }}` `KPROOF_DEVHINT=${{ matrix.devhint }}`
  (empty on legs without those keys, and `run-qemu.sh` emits a
  `kproof_*=` token only for a non-empty env var — other legs
  unaffected); Evaluate step env `RIP_RE=${{ matrix.rip_re }}` + an
  `elif plx_dma` branch calling `expect-crash`/`expect-clean` with
  `"$RIP_RE"` as argv 3, placed before the sbitmap fallback.
  `QEMU_SMP` stays at the default 2 (only jffs2 overrides to 4).
  Header comments updated (10 jobs; the retired BAR matrix note now
  records that its checker modes are reused by plx_dma). All eight
  pre-existing legs are unchanged.
- **`ci/README.md`** — two `plx_dma` rows in the legs table, pieces-table
  updates (workflow 10 jobs, build case, `repro-plx.sh` row, checker
  row), and a new **PLX DMA fault-on-unbind harness** section: trigger
  chain, guest protocol (both paths), checker rules, config, manual
  local run, and the assumptions below. The History section now notes
  the checker modes are reused by plx_dma (guest driver remains
  unreferenced).

Untouched per permissions: `patches/` (the fix patch referenced
only), the kernel tree, `repro-bar-bind.sh`, `run-qemu.sh` (no change
needed — its guarded token forwarding already covers the plx cmdline
tokens).

## 5. Validation (local, no build/QEMU)

Tooling: MSYS2 `D:\MSYS2\usr\bin\bash.exe`; scratch under
`tmp-plx-scratch/` (deleted after validation, tree kept clean).

- **Syntax:** `bash -n` clean for `build-kernel.sh`, `check-log.sh`,
  `make-initramfs.sh`, `run-qemu.sh`; `sh -n` clean for `repro-plx.sh`
  (and untouched `repro-bar-bind.sh`). All 12 workflow `run:` blocks
  extracted from the parsed YAML and `bash -n` clean.
- **YAML:** PyYAML parse — exactly 10 matrix legs; the two `plx_dma`
  legs carry the expected `bar`/`offset`/`devhint`/`rip_re` values and
  patch shapes; no other leg gained BAR keys; Boot env
  `KPROOF_BAR/KPROOF_OFF/KPROOF_DEVHINT` wired from
  `matrix.bar/matrix.offset/matrix.devhint`; Evaluate env `RIP_RE`
  from `matrix.rip_re` with a `plx_dma` branch passing `"$RIP_RE"`;
  initramfs branch packs `repro-plx.sh`.
- **Synthetic checker logs** (port `0xc020`, expected CR2 `0x1c258`
  = `0xc020 + 0x10000 + 0x238`; rip_re as above), 6 cases:
  crash with `RIP: plx_dma_remove` → **PASS**;
  crash with `RIP: __plx_dma_stop` (inlined-helper form) → **PASS**;
  clean bind-reject (rc=19, `patched-bind-rejected`, `done`) → **PASS**;
  bind-ok-then-no-fault under `expect-crash` → **FAIL** (no BUG);
  same log under `expect-clean` → **FAIL** (bind rc=0 gate);
  crash with wrong CR2 (+8) → **FAIL** (CR2 gate). 6/6 as intended.
- **Checker scope:** `git diff ci/scripts/check-log.sh` is
  comment-only (21 added comment lines, 0 code lines) — other modes
  byte-compatible in behavior.

## 6. Assumptions / first-CI-run risks

1. **ne2k INTx routing with the cookie stored:** the QEMU
   `ne2k_pci` BAR0 is I/O + INTx (guest candidate/chosen lines), so
   probe's `pci_alloc_irq_vectors` (`plx_dma.c:574`) and `request_irq`
   (`:513`) pass on the baseline and the bind genuinely stores the
   PIO cookie. If INTx were not routed, the baseline bind would fail
   in probe and look like a clean reject — the INTx-only guest tiers
   exist to make that loud instead.
2. **Unbind fault reachability:** `plx_dma_remove` calls
   `__plx_dma_stop` unconditionally at `:606` (no `ring_active`/
   `client_count` check; `bar` nulled only at `:609`), and the first
   access faults — deterministic per findings4/plx-dma.md §2a, no
   timing or hardware response. If it ever did not fault, §2's WARN +
   done path makes the crash leg fail loud rather than pass.
3. **RIP naming/window:** the 30-line BUG→RIP window is the proven BAR
   construction; the alternation covers the static helper inlining
   into `plx_dma_remove` either way.
4. **Config survival:** `CONFIG_PLX_DMA=y` on the x86_64 defconfig base
   (depends on `PCI` only) and the selected `CONFIG_DMA_ENGINE=y` are
   asserted exact after `olddefconfig`; a defconfig drift fails the
   build loud, never silently in the guest.
