# PCI BAR pattern hunt — raw MMIO accessors on `pcim_iomap` cookies without `IORESOURCE_MEM` check

Date: 2026-12-10. Tree: `D:\bugs-in-linux\linux` (single-commit snapshot, `git rev-list --count HEAD` = 1, HEAD `36727e33d myri10ge: fix arm64 build error`).
Pattern (reference bug, ioatdma): `drivers/dma/ioat/init.c:1358` `pcim_iomap_regions(pdev, 1<<IOAT_MMIO_BAR)` immediately followed by `readb(iomap[IOAT_MMIO_BAR] + IOAT_VER_OFFSET)` at `init.c:1365`, with no BAR-type validation. Force-binding via `driver_override` to a device whose BAR is an I/O port makes `pci_iomap()` return a port cookie (`drivers/pci/iomap.c:51-54`: `IORESOURCE_IO` → `__pci_ioport_map()`, `IORESOURCE_MEM` → `ioremap()`), and raw `readb/readl/...` dereferences that tiny cookie instead of issuing port I/O (only `ioread*/iowrite*` decode PIO cookies safely, `drivers/pci/iomap.c:21-24`, `lib/iomap.c:406-411`).

Method: grep for `pcim_iomap_regions` (95 matches) and `pcim_iomap_region(` (60 matches) in `drivers/**`, intersected with raw accessors (`readb/w/l/q`, `write*`, `readl_relaxed`, `memcpy_*io`) on the returned cookie and absence of a dominating `IORESOURCE_MEM`/`pci_select_bars(IORESOURCE_MEM)` check; then read each probe call-path. Key modifier: with `driver_override`, the probe receives the dummy id `&pci_device_id_any` (`drivers/pci/pci-driver.c:220-222`), i.e. `id->driver_data == 0` — drivers that dereference/index `driver_data` before touching the BAR are preempted (often by a NULL-deref or an early `-ENODEV`), which is recorded below as CLEARED/preempted.

## Ranked candidates

| # | Driver (module / drv name) | BAR | First raw access in probe | Preemptions before access | QEMU IO-BAR device | Verdict |
|---|---|---|---|---|---|---|
| 1 | `intel-qep` (`drivers/counter/intel-qep.c`) | 0 fixed | `readl(regs+0x00)` in `intel_qep_init()` called directly from probe | none (no IRQ alloc, no `driver_data` use) | ne2k_pci / rtl8139 / piix3-ide (BAR0 IO) | **VULNERABLE, cleanest** |
| 2 | `m_can_pci` (`drivers/net/can/m_can/m_can_pci.c`) | 0 fixed (`M_CAN_PCI_MMIO_BAR=0`, `:19`) | `readl(base+0x0)` (CREL) via `m_can_class_register()`; also explicit `writel(0x1, base+0x508)` | `pci_alloc_irq_vectors()` — needs INTx device | ne2k_pci / rtl8139 (BAR0 IO + INTx) | **VULNERABLE** |
| 3 | `dw_mmc_pci` (`drivers/mmc/host/dw_mmc-pci.c`) | 2 fixed (`BAR_2`, `:53`) | `readl_relaxed(regs+0x070)` (HCON) in `dw_mci_probe()` | none blocking (`parse_dt` returns 0 for PCI; `pci_drv_data.init` is NULL) | piix3-ide BAR2 IO (secondary IDE cmd port) | **VULNERABLE** |
| 4 | `intel-ish-ipc` (`drivers/hid/intel-ish-hid/ipc/pci-ish.c`) | 0 fixed | `readl(mem_addr+0x38)` (IPC_REG_HOST_COMM) in `ish_hw_start()`→`ish_set_host_rdy()` | `pci_alloc_irq_vectors()` — needs INTx; `ent->driver_data=0` indexes `[0]` (valid) | ne2k_pci / rtl8139 (BAR0 IO + INTx) | VULNERABLE (more setup) |
| 5 | `gpio-merrifield` (`drivers/gpio/gpio-merrifield.c`) | 1, then 0, fixed | `readl(base+0)` on BAR1 cookie, `gpio-merrifield.c:85`, immediately after iomap | config-only: `depends on X86_INTEL_MID` (buildable on x86_64, `arch/x86/Kconfig:634`) | piix3-ide BAR1 IO | VULNERABLE but config-heavy |
| 6 | `dw_dmac_pci` (`drivers/dma/dw/pci.c`) | 0 fixed | `dw->disable(dw)` writel / `dma_readl(DW_PARAMS)` in `do_dma_probe()` | likely preempted: dummy `driver_data=0` → `drv_data=NULL` → `devm_kmemdup(NULL,...)` at `pci.c:39` before register access | ne2k etc. | probably preempted — not top-3 |
| 7 | `plx_dma` (`drivers/dma/plx_dma.c`) | 0 fixed | `readl(bar+PLX_REG_CTRL)` in `__plx_dma_stop()` (`:203`) | probe itself never touches regs (`plx_dma_create()` only registers); first access on chan-resource alloc (`:429`) | ne2k etc. | fault-on-use, not probe — lower priority |
| 8 | `hsu_dma_pci` (`drivers/dma/hsu/pci.c`) | 0 fixed | none in probe (`hsu_dma_probe()` only computes `nr_channels` from length, `hsu.c:441`); first `readl` in IRQ handler `pci.c:36` | small IO BAR length underflows `(len-0x100)` → alloc failure likely | — | not probe-reachable — deprioritised |

QEMU device notes (in-tree evidence): `ne2k_pci` — its kernel driver takes BAR0 as a port (`drivers/net/ethernet/8390/ne2k-pci.c:234` `ioaddr = pci_resource_start(pdev, 0)`, then `inb/outb` `:248-265`); `piix3-ide` (8086:7010) — `ata_piix`/`libata-sff` map BAR0–3 as IDE cmd/ctl ports (`drivers/ata/libata-sff.c:2205-2226`, accessed via `ioread8` `:65`), BAR4 is BMIDE. `rtl8139` BAR0 is likewise an IO port in QEMU. Always confirm with `lspci -vv` in the guest (`Region 0: I/O ports at ...`).

## Top 3 — deep dives

### 1. `intel-qep` — BAR0, fault on the first instruction of probe init

Call path (all file:line verified):

- `drivers/counter/intel-qep.c:378` `intel_qep_probe(struct pci_dev *pci, const struct pci_device_id *id)` — `id` is never used, so the dummy override id is harmless.
- `:391-393` `pcim_enable_device(pci)`; `:397` `regs = pcim_iomap_region(pci, 0, pci_name(pci));`
- `:401-402` `qep->regs = regs;`
- `:407` `intel_qep_init(qep);` — unconditional, before any IRQ allocation or registration.
- `:87-91` (init) `reg = intel_qep_readl(qep, INTEL_QEPCON);` with `INTEL_QEPCON = 0x00` (`:18`).
- `:76-79` `intel_qep_readl` → `return readl(qep->regs + offset);`

No `IORESOURCE_MEM` check anywhere in the file. Config: `INTEL_QEP` depends only on `X86 && PCI` (`drivers/counter/Kconfig:60-62`). Driver name `"intel-qep"` (`intel-qep.c:494`).

Fix (same `-ENODEV` pattern as ioat/xillybus):

```c
if (!(pci_resource_flags(pci, 0) & IORESOURCE_MEM)) {
	dev_err(&pci->dev, "BAR 0 is not IORESOURCE_MEM\n");
	return -ENODEV;
}
```
placed before `pcim_iomap_region(pci, 0, ...)` at `:397`.

Guest trigger:

```sh
modprobe intel-qep
# QEMU: -device ne2k_pci (BAR0 I/O ports)  [or rtl8139 / piix3-ide]
echo 0000:00:03.0 > /sys/bus/pci/drivers/ne2k-pci/unbind   # native driver name in guest
echo intel-qep > /sys/bus/pci/devices/0000:00:03.0/driver_override
echo 0000:00:03.0 > /sys/bus/pci/drivers/intel-qep/bind
```

Expected signature: `#PF` supervisor read at `RIP intel_qep_readl/intel_qep_init`, fault address = IO port cookie base + `0x00` (tiny address, e.g. port `0xc040` → cookie `0x1c040`-form), no KASAN report — plain "BUG: unable to handle page fault".

### 2. `m_can_pci` — BAR0, fault inside `m_can_class_register()` (CREL read at offset 0)

Call path:

- `drivers/net/can/m_can/m_can_pci.c:101` `pcim_iomap_regions(pci, BIT(M_CAN_PCI_MMIO_BAR), ...)` with `M_CAN_PCI_MMIO_BAR 0` (`:19`); `:105` `base = pcim_iomap_table(pci)[0];` — only a NULL check (`:107-110`), no type check.
- `:121-123` `pci_alloc_irq_vectors(pci, 1, 1, PCI_IRQ_ALL_TYPES)` — gate: pick an INTx-capable IO-BAR device (ne2k_pci/rtl8139), not piix3-ide.
- `:131` `mcan_class->ops = &m_can_pci_ops;` where `iomap_read_reg` is `return readl(priv->base + reg);` (`:35-40`).
- `:135` `m_can_class_register(mcan_class)` → `drivers/net/can/m_can/m_can.c:2552` `m_can_dev_setup(cdev)` → `:1739` `m_can_check_core_release(cdev)` → `:1691` `crel_reg = m_can_read(cdev, M_CAN_CREL);` with `M_CAN_CREL = 0x0` (`m_can.c:32`) → `ops->read_reg` → `readl(base+0)`.
- Even if that returned, probe later does `writel(0x1, base + CTL_CSR_INT_CTL_OFFSET)` (`m_can_pci.c:140`, offset `0x508` `:22`) — same fault class.

Config: `CAN_M_CAN_PCI` depends only on `PCI` (`drivers/net/can/m_can/Kconfig:11-13`). Driver name `"m_can_pci"` (`m_can_pci.c:192-193`); probe ignores `id` (dummy-id safe).

Fix: MEM check on BAR0 before `pcim_iomap_regions` at `:101`, return `-ENODEV`.

Guest trigger: as #1 but bind `m_can_pci` to the ne2k_pci/rtl8139 function (after unbinding its native driver and setting `driver_override=m_can_pci`). Expected `#PF` in `iomap_read_reg`/`m_can_read` at cookie+0x0 during probe (before any netdev registration completes).

### 3. `dw_mmc_pci` — BAR2, fault on HCON read in shared `dw_mci_probe()`

Call path:

- `drivers/mmc/host/dw_mmc-pci.c:53` `host->regs = pcim_iomap_region(pdev, BAR_2, pci_name(pdev));` — no type check; probe ignores `entries` (dummy-id safe).
- `:59` `dw_mci_probe(host)` (`drivers/mmc/host/dw_mmc.c:3191`): `dw_mci_parse_dt()` (`:3112`) returns 0 for a PCI device (fifo_depth preset to 32 in `dw_mmc-pci.c:48`; `pci_drv_data` at `dw_mmc-pci.c:28-30` has no `init`/`parse_dt`, so `:3252` is skipped).
- `dw_mmc.c:3273` `i = SDMMC_GET_HDATA_WIDTH(mci_readl(host, HCON));` → `dw_mmc.h:494-495` `readl_relaxed((dev)->regs + SDMMC_HCON)`, `SDMMC_HCON 0x070` (`dw_mmc.h:310`).

Config: `MMC_DW_PCI` depends on `MMC_DW && PCI` (`drivers/mmc/host/Kconfig:871-873`). Driver name `"dw_mmc_pci"` (`dw_mmc-pci.c:81-83`).

Fix: MEM check on BAR2 before `pcim_iomap_region(pdev, BAR_2, ...)` at `dw_mmc-pci.c:53`, return `-ENODEV`.

Guest trigger: QEMU `piix3-ide` (BAR2 = secondary IDE command IO port; confirm `Region 2: I/O ports` via `lspci -vv -s <bdf>`):

```sh
modprobe dw_mmc_pci
echo 0000:00:01.1 > /sys/bus/pci/drivers/ata_piix/unbind
echo dw_mmc_pci > /sys/bus/pci/devices/0000:00:01.1/driver_override
echo 0000:00:01.1 > /sys/bus/pci/drivers/dw_mmc_pci/bind
```

Expected `#PF` at cookie+0x70 in `dw_mci_probe`/`mci_readl`.

## Duplicate check (top 3)

Attempted 2026-12-10: web search returned HTTP 402 (unavailable); `lore.kernel.org` and `patchwork.kernel.org` API both returned an Anubis bot-wall page; a direct syzbot dashboard query URL returned 404. Local history is unavailable (single-commit snapshot, see header). **Conclusion: no duplicate found, but not conclusively excluded.** Before submitting, search lore/patchwork/syzbot for: `m_can_pci IORESOURCE_MEM`, `intel-qep BAR`, `dw_mmc_pci BAR_2 IORESOURCE_MEM`, and the ioat fix thread (same pattern, `drivers/dma/ioat/init.c`) to cite as precedent. No `IORESOURCE_MEM` fix for these three drivers exists in this tree (grep-verified absence in each file).

## Cleared drivers (evidence)

- `xillybus_pcie` — explicit check `drivers/char/xillybus/xillybus_pcie.c:61-65` (`!(pci_resource_flags(pdev,0) & IORESOURCE_MEM)` → `-ENODEV`) before iomap at `:67`. Exemplary.
- `sdhci_pci` — MEM check `drivers/mmc/host/sdhci-pci-core.c:2132-2135` before `pcim_iomap_region` at `:2173`.
- `amd-sfh-hid` — MEM check `drivers/hid/amd-sfh-hid/amd_sfh_pcie.c:458-459` (BAR2) before iomap at `:468`.
- `firewire-ohci` — MEM check `drivers/firewire/ohci.c:3730` before `pcim_iomap_region` at `:3736`.
- `ccp` (`sp-pci`) — NULL `dev_vdata` → `-ENODEV` (`drivers/crypto/ccp/sp-pci.c:251-255`, dummy-id safe) and `pci_select_bars(pdev, IORESOURCE_MEM)` at `:263`.
- `r8169` — BAR selected from MEM resources: `ffs(pci_select_bars(pdev, IORESOURCE_MEM)) - 1` (`drivers/net/ethernet/realtek/r8169_main.c:6844`).
- `thunderbolt` — probe path uses `ioread32(nhi->iobase + REG_CAPS)` (`drivers/thunderbolt/nhi.c:1321`); all `nhi->iobase` accesses in `nhi.c` are `ioread32` (lines 85, 120, 984, 991, 1018, 1043, 1244, 1259) — PIO cookies decoded safely, no raw fault.
- `pch_udc` — all accesses via `ioread32`/`iowrite32` wrappers (`drivers/usb/gadget/udc/pch_udc.c:399-401`); BAR1 fixed by macro (`:363`, `:3061`).
- `spi-dw-pci` — dummy id gives `ent->driver_data == 0` → `desc == NULL` → `-ENODEV` at `drivers/spi/spi-dw-pci.c:125-127`, before `dw_spi_add_controller()` at `:129`. (Note: its MID setup also does a separate fixed `ioremap` at `:39-44`, unrelated.)
- `mei` (`pci-me`) — dummy idx 0 = `MEI_ME_UNDEF_CFG` → cfg NULL (`drivers/misc/mei/hw-me.c:1834`, `:1855-1863`) → `-ENODEV` at `pci-me.c:196-198`, before iomap at `:212`.
- `i2c-designware-pci` — dummy `driver_data=0` → medfield controller, whose `mfld_setup()` returns `-ENODEV` for any device not in its switch (`drivers/i2c/busses/i2c-designware-pcidrv.c:103-122`), invoked at `:249-253` before `i2c_dw_configure()` at `:259`. Incidentally safe against foreign-device override.
- `pwm-lpss` — dummy `driver_data=0` → `info == NULL` → NULL deref at `drivers/pwm/pwm-lpss.c:258` (`info->npwm`) preempts any BAR access. Different bug class (generic dummy-id NULL deref), not this pattern.
- `cb710` — config-space magic check returns `-ENODEV` at `drivers/misc/cb710/core.c:200-208` before iomap at `:227`; a foreign device's config 0x48 won't carry the magic bits.
- `vmw_vmci` — intentionally an IO-port device on BAR0 (BAR0 fallback at `drivers/misc/vmw_vmci/vmci_guest.c:616-621` with port-I/O accessors; optional MMIO BAR1 handled separately at `:602-609`). Not an MMIO-assuming driver.
- `intel_ips` — CPU gate `ips_detect_cpu()` → `-ENXIO` at `drivers/platform/x86/intel_ips.c:1441-1445` before iomap at `:1453`; only reachable on a supported host CPU model in the guest, so not a reliable QEMU trigger (would otherwise fault at `thm_readb` `:1462`).
- `dw_dmac_pci` (#6 above) — likely preempted by `devm_kmemdup(NULL)` from dummy `driver_data` (`drivers/dma/dw/pci.c:17,39`) before the register access in `do_dma_probe()` (`drivers/dma/dw/core.c:1164,1208`); verify in guest before claiming.
