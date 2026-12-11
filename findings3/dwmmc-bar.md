# dw_mmc_pci BAR2 IORESOURCE_MEM verification — candidate #3

Date: 2026-12-11. Tree: `D:\bugs-in-linux\linux`, HEAD `36727e33dc6a` (per task; prior hunt `findings2/pci-bar-pattern.md:76-98`).
Scope of this check: static re-verification + duplicate search only. No build, run, or kernel modification was performed. Task constraint honoured: only this file written.

**Verdict: SHIP-CANDIDATE (conditional)** — no duplicate fix was found in any reachable source on 2026-12-11 and the probe path to the fault is verified hop-by-hop, with no preempting statement found. Two conditions: (1) lore/patchwork were Anubis-blocked, so re-run those queries from a normal browser before posting (any existing patch drops this candidate); (2) the CI build needs `CONFIG_COMPILE_TEST=y` on x86_64 because `MMC_DW` is arch-restricted (§3) — a fact the prior hunt's config note missed.

## 1. Duplicate check (decisive, done first) — no duplicate found, but lore/patchwork inconclusive

Attempts on 2026-12-11:

| Source | Query / URL | Result |
|---|---|---|
| websearch | `dw_mmc_pci BAR_2 IORESOURCE_MEM pcim_iomap_region patch`, `"dw_mmc_pci" OR "dw_mmc-pci" IORESOURCE_MEM site:lore.kernel.org`, `syzbot dw_mmc_pci fault mci_readl HCON` | HTTP 402 (tool unavailable), same as 2026-12-10 (`findings2/pci-bar-pattern.md:101`) |
| lore | `https://lore.kernel.org/all/?q=dw_mmc_pci+IORESOURCE_MEM` | Anubis bot-wall ("Making sure you're not a bot!", v1.28.2) |
| patchwork API | `https://patchwork.kernel.org/api/1.2/patches/?query=dw_mmc_pci` | Anubis bot-wall (domain-wide) |
| git.kernel.org | `…/torvalds/linux.git/log/drivers/mmc/host/dw_mmc-pci.c` | Anubis bot-wall |
| syzbot direct | `https://syzkaller.appspot.com/upstream/found_by?syzbot` | 404 (not a valid route) |
| MARC mirror | `marc.info/?l=linux-mmc&s=dw_mmc+IORESOURCE_MEM` | No dw_mmc IORESOURCE_MEM patch; top hits are unrelated sdhci/atmel/mtk work 2023–2026 |
| MARC mirror | `marc.info/?l=linux-mmc&s="dw_mmc-pci"+pcim_iomap` | Only dw_mmc-pci iomap hit is Shawn Lin's `[PATCH v2 16/18] mmc: dw_mmc-pci: Use BAR_2 and pcim_…` (2026-01-06; v1 2025-12-18) — the modernisation that introduced the current `BAR_2`/`pcim_iomap_region` code **without** a MEM check (it is the in-tree ancestor, not a fix). Older hits (2013 resource fix, 2016 unmap/error handling) predate it. |
| MARC mirror | `marc.info/?l=linux-mmc&s=dw_mmc_pci+driver_override`, `s=syzbot+dw_mmc` | No driver_override/BAR fault report for dw_mmc_pci; syzbot linux-mmc hits are other hosts (`__mmc_send_op_cond` hang, vub300, etc.), none a `dw_mmc_pci`/`mci_readl` probe fault |
| local tree | grep `IORESOURCE_MEM\|pci_resource_flags` in `drivers/mmc/host/dw_mmc-pci.c` | **No match** — fix absent at HEAD |

Conclusion: **no existing patch found in reachable sources; lore and patchwork themselves could not be searched** (Anubis), and syzbot was searched only via the MARC linux-mmc mirror, not its dashboard. Before posting, manually re-run from a browser and drop if any hit appears:

- `https://lore.kernel.org/all/?q=dw_mmc_pci+IORESOURCE_MEM`
- `https://lore.kernel.org/all/?q=%22dw_mmc-pci%22+BAR`
- `https://patchwork.kernel.org/api/1.2/patches/?query=dw_mmc_pci`
- cite the precedent `sdhci-pci` MEM check (§3) and the ioat pattern (`findings2/pci-bar-pattern.md:4`) in the commit message.

## 2. Call path re-verified in current code

### 2.1 PCI glue (`drivers/mmc/host/dw_mmc-pci.c`, read in full)

1. `dw_mci_pci_probe(struct pci_dev *pdev, const struct pci_device_id *entries)` at `dw_mmc-pci.c:32-33`. **`entries` is never used** (grep confirms no other reference): the `pci_device_id_any` dummy id supplied under `driver_override` (`findings2/pci-bar-pattern.md:6`) is harmless. The platform data comes from the file-local constant `pci_drv_data` (`dw_mmc-pci.c:28-30`: `{ .common_caps = DW_MCI_CAPABILITIES }` only), **not** from `id->driver_data` — so the dummy-id NULL-deref preemption class that clears `spi-dw-pci`/`i2c-designware-pci`/`pwm-lpss` (`findings2/pci-bar-pattern.md:113-116`) does not apply here.
2. `pcim_enable_device(pdev)` `:38-40`. Enabling a device whose BAR2 is an I/O port succeeds (PCI command IO enable); nothing probes the BAR type.
3. `dw_mci_alloc_host(&pdev->dev)` `:42` (`devm_mmc_alloc_host`, `dw_mmc.c:3173-3188`) — plain allocation, `IS_ERR` checked `:43-44`.
4. Field presets, all plain assignments, no allocation/access: `host->irq = pdev->irq` `:46` (**just copied — no IRQ allocation**; contrast m_can_pci's gate), `fifo_depth = 32` `:48`, `detect_delay_ms = 200` `:49`, `bus_hz = 33 MHz` `:50`, `host->drv_data = &pci_drv_data` `:51`.
5. `host->regs = pcim_iomap_region(pdev, BAR_2, pci_name(pdev))` `:53`, `IS_ERR` check `:54-55` only. **`BAR_2` is the fixed enum value 2** (`include/linux/pci-epf.h:26`, included at `dw_mmc-pci.c:13`). `pcim_iomap_region` (`drivers/pci/devres.c:604-639`) does `pci_request_region` (`:620`) then `pci_iomap` (`:624`), with **no BAR-type validation**; `pci_iomap_range` (`drivers/pci/iomap.c:51-54`) returns `__pci_ioport_map()` for `IORESOURCE_IO` BARs and `ioremap()` only for `IORESOURCE_MEM`. For an IO BAR the request succeeds and a PIO cookie (port + `PIO_OFFSET`, `lib/iomap.c:406-411`) is returned as if it were MMIO. This is the bug.
6. `pci_set_master(pdev)` `:57`, then `dw_mci_probe(host)` `:59`. Driver name `"dw_mmc_pci"` `:82`; id table is the single Synopsys `0x0700:0x1107` entry `:75-78` (bypassed by `driver_override`).

### 2.2 Shared probe (`drivers/mmc/host/dw_mmc.c:3191`), every early statement checked for preemption

| Step | Location | Preempts the fault? |
|---|---|---|
| `drv_data = host->drv_data` | `dw_mmc.c:3193` | No — points at `pci_drv_data` (constant), non-NULL |
| `dw_mci_parse_dt(host)` | `:3197` → `:3112` | **No, returns 0 for PCI.** `devm_reset_control_get_optional_exclusive(dev,"reset")` `:3120`: optional lookup returns `NULL` when no fwnode/property exists (`drivers/reset/core.c:1285`, `:1201-1203`), so `host->rstc = NULL` and no error. `fifo_depth`/`detect_delay_ms`/`bus_hz` are preset (`dw_mmc-pci.c:48-50`), so the `device_property_read_u32` branches at `:3124/:3128/:3138` short-circuit; the remaining property reads (`:3132`, `:3135`) fail silently on a PCI device and do not return errors. `mmc_of_parse_clk_phase` `:3141` is void and only reads (absent) DT properties (`drivers/mmc/core/host.c:229-253`). `drv_data->parse_dt` is NULL (`pci_drv_data` sets only `common_caps`, `dw_mmc-pci.c:28-30`; struct at `dw_mmc.h:529-545`), so `:3143` is skipped. Returns 0 at `:3149` |
| `host->biu_clk = devm_clk_get(dev,"biu")` | `:3201-3214` | **No on stock x86 QEMU.** For a PCI device with no clock lookup, this yields an error such as `-ENOENT`; the code tolerates any non-`-EPROBE_DEFER` error (`:3202-3207`: `dev_dbg` only) and continues. Caveat: if a `biu` clock somehow existed and `clk_prepare_enable` failed, it would return at `:3212` — not the case for a foreign PCI function in QEMU |
| `host->ciu_clk = devm_clk_get(dev,"ciu")` | `:3216-3237` | Same reasoning: non-defer error tolerated (`:3217-3221`); note even the failure path falls through to the `bus_hz` check, it does not `goto` unless `-EPROBE_DEFER` |
| `if (!host->bus_hz) → -ENODEV` | `:3239-3244` | No — `bus_hz` preset to 33 MHz (`dw_mmc-pci.c:50`) |
| `if (host->rstc) reset_control_assert…` | `:3246-3250` | No — `rstc` is NULL (§ above) |
| `if (drv_data && drv_data->init) drv_data->init(host)` | `:3252-3259` | **No — `pci_drv_data.init` is NULL** (only `common_caps` set), so the hook is skipped. Prior hunt's claim re-confirmed |
| `hrtimer_setup(&host->wd_timer,…)` | `:3261-3262` | No — pure in-memory timer init on the allocated host |
| `spin_lock_init(&host->lock / &host->irq_lock)` | `:3264-3265` | No |
| `dw_mci_init_fault(host)` | `:3267` → `:1865` | No — sets `FAULT_ATTR_INITIALIZER` + timer, or empty stub without `CONFIG_FAULT_INJECTION` (`:1872-1874`); no register access |
| **`i = SDMMC_GET_HDATA_WIDTH(mci_readl(host, HCON));`** | **`:3273`** | **First register access. Faults here.** `mci_readl` = `readl_relaxed((dev)->regs + SDMMC_##reg)` (`dw_mmc.h:494-495`), `SDMMC_HCON 0x070` (`dw_mmc.h:310`), `SDMMC_GET_HDATA_WIDTH(x) (((x)>>7)&0x7)` (`dw_mmc.h:424`) |

**IRQ never gates:** `host->irq = pdev->irq` is a bare copy (`dw_mmc-pci.c:46`) and `devm_request_irq` is not called until `dw_mmc.c:3355` — *after* the HCON read at `:3273` (and after the reset/FIFOTH/VERID accesses). Whether the foreign device (PIIX3 IDE, §2.3) has a usable IRQ is therefore irrelevant; the fault precedes any IRQ use. The prior claim "agent claimed none blocking" is re-confirmed statement-by-statement above, with the single conditional noted for the clock-enable lines (not reachable for a clock-less foreign PCI function).

### 2.3 Trigger device: QEMU `piix3-ide` BAR2 is an I/O port

- `ata_piix` binds `8086:7010` (PIIX3 IDE) at `drivers/ata/ata_piix.c:158` (`piix_pata_mwdma`); in QEMU this is function `00:01.1`.
- Native-mode SFF mapping in `ata_pci_sff_init_host` (`drivers/ata/libata-sff.c:2180-2237`): for channel `i`, `base = i*2` (`:2190`); channel 1 (secondary) therefore uses `iomap[2]` as `cmd_addr` and `iomap[3]` as `ctl_addr` (`:2218-2221`). **BAR2 = secondary IDE command block.**
- Those BARs are accessed as ports: command/status via `ioread8(ap->ioaddr.status_addr)` etc. (`libata-sff.c:65`, `:92`, `:396-410`), i.e. the guest kernel classifies them `IORESOURCE_IO` — the exact precondition for step 5 of §2.1. (Confirm in-guest with `lspci -vv`: `Region 2: I/O ports at …`, §4.)

## 3. Fix design

One hunk in `dw_mci_pci_probe`, inserted **after the field presets (`dw_mmc-pci.c:51`) and before `pcim_iomap_region(pdev, BAR_2, …)` (`:53`)** — no bogus PIO cookie is ever created, and devres from `pcim_enable_device` unwinds on failure:

```c
	if (!(pci_resource_flags(pdev, BAR_2) & IORESOURCE_MEM)) {
		dev_err(&pdev->dev, "BAR %d is not iomem. Aborting.\n", BAR_2);
		return -ENODEV;
	}
```

- Message/`-ENODEV` style copied verbatim from the same subsystem's precedent, `sdhci_pci` at `drivers/mmc/host/sdhci-pci-core.c:2132-2134` (`"BAR %d is not iomem. Aborting.\n"` → `ERR_PTR(-ENODEV)`; here a plain `-ENODEV` return because this probe returns `int`). File-local style in `dw_mmc-pci.c` is minimal (it has no `dev_err` today), but `dev_err(&pdev->dev, …)` is the idiom used throughout the sibling `sdhci-pci` glue and the shared `dw_mmc.c` (`:3240-3242`, `:3199`).
- No new includes: `<linux/pci.h>` is already included (`dw_mmc-pci.c:12`) and declares `pci_resource_flags`/`IORESOURCE_MEM`.
- Rejected alternative: `pci_select_bars(pdev, IORESOURCE_MEM)` would change which BAR is selected; the driver deliberately uses the hardware-defined BAR2, so a targeted type check is the minimal, precedent-shaped fix. Checking after iomap would also work but needlessly creates the bogus cookie.
- Suggested commit subject: `mmc: dw_mmc-pci: reject non-MMIO BAR2` — body: `pcim_iomap_region()` returns a raw PIO cookie for `IORESOURCE_IO` BARs, which `dw_mci_probe()`'s first raw `readl_relaxed(regs + HCON)` then dereferences; reachable by force-binding via `driver_override` to a foreign IO-BAR device; reject with `-ENODEV` before mapping, mirroring `sdhci-pci`.

**Build assert (config gotcha):** `MMC_DW_PCI` is `depends on MMC_DW && PCI` (`drivers/mmc/host/Kconfig:871-873`), but `MMC_DW` itself is `depends on ARC || ARM || ARM64 || MIPS || RISCV || CSKY || COMPILE_TEST` (`Kconfig:804-806`) — **x86_64 is not in the arch list**, so the module only builds there with `CONFIG_COMPILE_TEST=y`. CI must set that explicitly, or ` dw_mmc_pci` silently won't exist in the guest and any "no fault" result is meaningless. Assert `^CONFIG_MMC_DW_PCI=[my]$` (and `CONFIG_MMC_DW=[my]`, `CONFIG_COMPILE_TEST=y`) in the built `.config`.

## 4. CI guest steps (design only — not built/run here)

Kernel config fragment (x86_64 QEMU; `COMPILE_TEST` per §3):

```
CONFIG_COMPILE_TEST=y
CONFIG_PCI=y
CONFIG_MMC=y
CONFIG_MMC_DW=m
CONFIG_MMC_DW_PCI=m
CONFIG_ATA_PIIX=m        # native driver, only to occupy then release the device
CONFIG_DEVTMPFS=y
CONFIG_SYSFS=y
```

Assertions: `grep -E '^CONFIG_(COMPILE_TEST|MMC_DW(_PCI)?)=[my]$' .config`; `scripts/config --state MMC_DW_PCI` is `m|y`. Note `CONFIG_MMC_DW` is tristate with the arch dep at `Kconfig:806`, so without `COMPILE_TEST` the symbol is dropped before the root prompt ever sees it.

Guest boot: QEMU default PIIX3 IDE present at `00:01.1` (`-device piix3-ide` is part of the standard `pc` machine; the IDE controller exists even with no disk attached). No extra NIC/IRQ device needed — nothing before the fault touches IRQs (§2.2).

Guest script (pre-fix reproducer; run only in a disposable VM — probe `#PF` may panic):

```sh
modprobe ata_piix         # native driver binds 00:01.1 first (optional)
modprobe dw_mmc_pci
# discover BDF; do not hardcode
BDF=$(lspci -Dnn | awk '/8086:7010/{print $1; exit}')
lspci -vv -s $BDF | grep -E 'Region 2: I/O ports'   # assert BAR2 is I/O, note its port
echo $BDF > /sys/bus/pci/drivers/ata_piix/unbind
echo dw_mmc_pci > /sys/bus/pci/devices/$BDF/driver_override
echo $BDF > /sys/bus/pci/drivers/dw_mmc_pci/bind; echo "bind rc=$?"
dmesg | tail -n 100
```

Expected pre-fix signature: `BUG: unable to handle page fault`, supervisor read, RIP in `mci_readl` inlined in `dw_mci_probe` (`dw_mmc.c:3273`, `readl_relaxed(regs + SDMMC_HCON)`) called from `dw_mci_pci_probe` (`dw_mmc-pci.c:59`). **CR2 = cookie + 0x70 = (BAR2 I/O port from `lspci`) + 0x10000 + 0x70** (port + `PCI_IOBASE`/`PIO_OFFSET` + `SDMMC_HCON`): e.g. port `0x1702` → CR2 `0x11772`. Harness match rule: `(CR2 - 0x10000 - 0x70)` equals the Region-2 port and fault offset within the cookie is `0x70`, RIP symbol `dw_mci_probe`. No KASAN report expected (plain paging fault on an unmapped low address). Post-fix expectation: bind fails cleanly — log shows `dw_mmc_pci <BDF>: BAR 2 is not iomem. Aborting.`, probe returns `-ENODEV`, kernel alive, device left unbound (clear with `echo "" > …/driver_override`).

## 5. Benefit classification and mergeability score

**Classification: robustness (crash → clean reject).** Not a security boundary fix and not a real-hardware bug: exploitation requires root (module load + sysfs `driver_override`/bind) force-binding the driver to a foreign device, and genuine DesignWare PCI hardware (Synopsys `0700:1107`, `dw_mmc-pci.c:21-22,76`) has an MMIO BAR2 that is unaffected. Value is the same hardening class as the ioat/xillybus/sdhci fixes: a mis-bound probe must fail cleanly with `-ENODEV` instead of a kernel `#PF` in probe.

Mergeability: **4/5**

| Dimension | Score | Basis |
|---|---|---|
| Confidence (static) | 5/5 | Every hop verified by direct read with `file:line`; dummy-id safety, all early `dw_mci_probe` statements, and first-access-at-HCON confirmed (§2) |
| Fix size | 5/5 | 4-line hunk, one file, no new includes, verbatim `sdhci-pci` precedent in the same subsystem |
| Determinism | 4/5 | piix3-ide BAR2-IO proven statically via libata-sff; one conditional (clock-enable lines, §2.2) that is inert for a clock-less foreign function; guest run not performed in this task (BDF/port discovered at runtime, §4) and x86 build needs `COMPILE_TEST` (§3) |
| Duplicate risk | 3/5 | None found in reachable sources (MARC linux-mmc clean, fix absent at HEAD), but lore/patchwork were Anubis-blocked and syzbot was mirror-only — must re-check before posting (§1) |
| Maintainer activity | 5/5 | `SYNOPSYS DESIGNWARE MMC/SD/SDIO DRIVER` is `Maintained`, Jaehoon Chung + Shawn Lin, `linux-mmc@vger.kernel.org`, covering `drivers/mmc/host/dw_mmc*` (`MAINTAINERS:27271-27276`); demonstrably live — Lin's 18-patch dwmmc cleanup series landed 2025-12/2026-01 (incl. the BAR_2 modernisation, §1) with Hansson pulling MMC updates for v7.0/v7.1 in 2026-02/04 (MARC). An obvious, responsive reviewer exists |

Residual risks for the posting author: add no `Fixes:` tag without a verified originating commit (the BAR_2/pcim conversion series is the likely origin per §1, but its commit hash was not verified here — do not cite it unverified); expect possible reviewer preference for the exact `sdhci-pci` wording, which the hunk above already follows.
