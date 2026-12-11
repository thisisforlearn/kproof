# gpio-merrifield BAR1/BAR0 IORESOURCE_MEM verification — candidate #5

Date: 2026-12-11. Tree: `D:\bugs-in-linux\linux` (kernel read-only; prior hunt `findings2/pci-bar-pattern.md:16` row #5). Scope: static re-verification + duplicate search only. No build/run/kernel modification. Only this file written.

**Verdict: VULNERABLE, reachable on generic x86_64 QEMU with an explicit config fragment** — first raw access is `readl(base + 0)` at `drivers/gpio/gpio-merrifield.c:85` on the BAR1 cookie, with no preemption found before it. Condition: lore/patchwork were Anubis-blocked (§1), so re-run those queries from a normal browser before posting; any existing patch drops the candidate.

## 1. Duplicate check (done first) — no duplicate found in reachable sources

Attempts on 2026-12-11:

| Source | Query / URL | Result |
|---|---|---|
| websearch | `gpio-merrifield IORESOURCE_MEM BAR1 pcim_iomap_region patch`; `"gpio-merrifield" patch lore.kernel.org`; `syzbot gpio-merrifield fault` | HTTP 402 (tool unavailable), same as 2026-12-10 (`findings2/pci-bar-pattern.md:101`) |
| lore | `https://lore.kernel.org/all/?q=gpio-merrifield+IORESOURCE_MEM` | Anubis bot-wall (v1.28.2) |
| patchwork API | `https://patchwork.kernel.org/api/1.2/patches/?query=gpio-merrifield` | Anubis bot-wall (domain-wide) |
| MARC linux-gpio | `?s=gpio-merrifield+IORESOURCE_MEM` | "No hits found" |
| MARC linux-gpio | `?s=gpio-merrifield` | 17 hits, newest relevant is Raag Jadav "[PATCH v1 2/3] gpio: merrifield: Adapt to tangier driver" (2023-02-16) and the 2016 introduction series — no BAR-type/IORESOURCE_MEM fix |
| MARC linux-gpio | `?s="merrifield"+BAR`, `?s=merrifield+driver_override` | No BAR-type fix, no driver_override fault report |
| syzbot | `https://syzkaller.appspot.com/upstream/search?q=gpio-merrifield`; MARC `?l=syzbot&s=gpio-merrifield` | 404 / 404 — no route, no report found |
| local tree | grep `IORESOURCE_MEM\|pci_resource_flags` in `drivers/gpio/gpio-merrifield.c` | No match — fix absent at HEAD |

Conclusion: **no existing patch found in reachable sources; lore and patchwork themselves could not be searched** (Anubis). Before posting, manually re-run `lore.kernel.org/all/?q=gpio-merrifield+IORESOURCE_MEM` and `patchwork.kernel.org/api/1.2/patches/?query=gpio-merrifield` and drop on any hit.

## 2. Reachability / buildability on x86_64 QEMU — decisive: YES, with fragment, no COMPILE_TEST/EXPERT needed

Kconfig chain (all quoted from tree):

- `drivers/gpio/Kconfig:1922-1925`: `GPIO_MERRIFIELD` tristate, `depends on X86_INTEL_MID`, `select GPIO_TANGIER`. No `|| COMPILE_TEST` escape — and none needed (below).
- It sits inside `if GPIOLIB` (`drivers/gpio/Kconfig:21`), under `menuconfig GPIOLIB` bool with no `default y` (`:12-19`); stock `arch/x86/configs/x86_64_defconfig` sets neither `GPIOLIB` nor `X86_INTEL_MID`/`GPIO_MERRIFIELD` (grep: no match). A fragment must set them explicitly (§5) — a plain defconfig kernel silently lacks the module, but a generic x86_64 kernel with the fragment builds and loads it fine.
- `arch/x86/Kconfig:629-638`: `X86_INTEL_MID` bool, `depends on X86_EXTENDED_PLATFORM` (`:561-563`, `default y`), `depends on X86_PLATFORM_DEVICES` (`drivers/platform/x86/Kconfig:6-9`, `default y`, `depends on X86`), `depends on PCI`, **`depends on X86_64 || (EXPERT && PCI_GOANY)` (`:634`)**, `depends on X86_IO_APIC` (`arch/x86/Kconfig:1114-1116`, `def_bool y`). On x86_64 the first disjunct is true — **EXPERT is the 32-bit escape only and is not required**; nor is `COMPILE_TEST` (`init/Kconfig:46-48`, irrelevant here: no dep references it).
- Once built, it is an ordinary PCI driver: name `"gpio-merrifield"` (`gpio-merrifield.c:136`), `module_pci_driver` (`:140`), id table only `PCI_VDEVICE(INTEL, 0x1199)` (`:129-133`) — bypassed by `driver_override`, which supplies the dummy `&pci_device_id_any` id (`drivers/pci/pci-driver.c:220-222`).

## 3. Probe order — BAR1 first, fault at the first readl, no preemptions

`mrfld_gpio_probe` (`gpio-merrifield.c:69-127`), verified statement by statement:

| Step | Location | Effect |
|---|---|---|
| `pcim_enable_device(pdev)` | `:77-79` | Succeeds on an IO-BAR device (PCI IO enable); no BAR-type check |
| **`base = pcim_iomap_region(pdev, 1, pci_name(pdev))`** | **`:81`** | **BAR1 is iomapped FIRST** (BAR0 only at `:96`). `pcim_iomap_region` (`drivers/pci/devres.c:620-624`) does `pci_request_region` + `pci_iomap` with no type validation; `pci_iomap_range` (`drivers/pci/iomap.c:51-54`) returns `__pci_ioport_map()` for `IORESOURCE_IO` BARs, `ioremap()` only for `IORESOURCE_MEM`. IS_ERR check `:82-83` passes — a PIO cookie is non-ERR |
| **`irq_base = readl(base + 0 * sizeof(u32))`** | **`:85`** | **First raw access. Faults here** on a PIO cookie (unmapped low address `port + PIO_OFFSET`, `lib/iomap.c:406-410`). Second read `readl(base + 4)` `:86` never reached |
| `pcim_iounmap_region(pdev, 1)` | `:89` | After the fault point |
| `priv->reg_base = pcim_iomap_region(pdev, 0, …)` | `:96` | BAR0 second; also unchecked. It is raw-accessed later via `devm_tng_gpio_probe` (`:121`) → `readl(gpio_reg(…))` on `reg_base` (`drivers/gpio/gpio-tangier.c:476-483`), so BAR0 is a second fault path |
| ACPI pinctrl-name lookup | `:103` → helper `:52-67` | **After** the fault point. No DMI check anywhere in the file (grep: no `dmi` match) |
| `pci_alloc_irq_vectors(…, PCI_IRQ_ALL_TYPES)` | `:111` | **After** the fault point — IRQ capability of the foreign device is irrelevant, no INTx gate |
| `id` / `driver_data` | signature `:69` | `id` never used (grep: no `driver_data` reference) — dummy override id is harmless, no NULL-deref preemption |

Trigger device: QEMU `piix3-ide` (`8086:7010`, `drivers/ata/ata_piix.c:158`). Its BAR1 is the primary-channel control block, an I/O port: channel 0 uses `iomap[0]`/`iomap[1]` as cmd/ctl (`drivers/ata/libata-sff.c:2188-2221`, `base = i*2`). Confirm in-guest with `lspci -vv` (`Region 1: I/O ports at …`).

## 4. Fix — check BOTH BARs, each before its own iomap

Scope justification: BAR1 check alone stops the `:85` fault (the reachable crash), but leaves BAR0: a device with MEM BAR1 / IO BAR0 would then fault in the tangier probe's `readl(reg_base + …)` (`gpio-tangier.c:476ff`). Checking both upfront is also defensible, but per-BAR checks immediately before each `pcim_iomap_region` are the minimal change, preserve the existing flow (BAR1 read-then-unmap at `:85-89`, BAR0 at `:96`), and never create a bogus PIO cookie. Genuine Merrifield hardware (1199) has MEM BARs for both (the driver `readl`s both), so the checks are no-ops there. No new includes: `<linux/pci.h>` already at `:15`. Wording mirrors `sdhci-pci` (`drivers/mmc/host/sdhci-pci-core.c:2132-2135`).

```c
	/* before line 81: base = pcim_iomap_region(pdev, 1, pci_name(pdev)); */
	if (!(pci_resource_flags(pdev, 1) & IORESOURCE_MEM)) {
		dev_err(dev, "BAR 1 is not iomem. Aborting.\n");
		return -ENODEV;
	}

	/* before line 96: priv->reg_base = pcim_iomap_region(pdev, 0, …); */
	if (!(pci_resource_flags(pdev, 0) & IORESOURCE_MEM)) {
		dev_err(dev, "BAR 0 is not iomem. Aborting.\n");
		return -ENODEV;
	}
```

Suggested subject: `gpio: merrifield: Reject non-MMIO BARs` — body cites `driver_override` force-bind to an IO-BAR device making `readl(base + 0)` at `:85` dereference a PIO cookie.

## 5. Guest trigger (pre-fix reproducer; disposable VM only — probe #PF may panic)

Config fragment (x86_64; assertions are load-bearing — without `GPIOLIB`/`X86_INTEL_MID` the symbol is dropped before the prompt):

```
CONFIG_GPIOLIB=y
CONFIG_PCI=y
CONFIG_X86_EXTENDED_PLATFORM=y    # default y, assert anyway
CONFIG_X86_PLATFORM_DEVICES=y     # default y, assert anyway
CONFIG_X86_INTEL_MID=y            # no EXPERT, no COMPILE_TEST needed (§2)
CONFIG_GPIO_MERRIFIELD=m
CONFIG_GPIO_TANGIER=m             # auto-selected by GPIO_MERRIFIELD
CONFIG_ATA_PIIX=m                 # native occupant of piix3-ide, optional
```

Assert: `grep -E '^CONFIG_(GPIOLIB|X86_INTEL_MID|GPIO_MERRIFIELD|GPIO_TANGIER)=[my]$' .config`.

```sh
modprobe ata_piix                 # native driver binds 00:01.1 first (optional)
modprobe gpio_merrifield
BDF=$(lspci -Dnn | awk '/8086:7010/{print $1; exit}')   # do not hardcode
lspci -vv -s $BDF | grep -E 'Region 1: I/O ports'        # assert BAR1 is I/O, note port
echo $BDF > /sys/bus/pci/drivers/ata_piix/unbind
echo gpio-merrifield > /sys/bus/pci/devices/$BDF/driver_override
echo $BDF > /sys/bus/pci/drivers/gpio-merrifield/bind; echo "bind rc=$?"
dmesg | tail -n 100
```

Expected pre-fix signature: `BUG: unable to handle page fault`, supervisor read at RIP in `mrfld_gpio_probe` on the `readl(base + 0)` at `gpio-merrifield.c:85`; **CR2 = BAR1 I/O port + 0x10000 + 0x0** (offset 0, since `0 * sizeof(u32)`). Harness rule: `(CR2 - 0x10000)` equals the Region-1 port and fault offset within the cookie is `0x00`, RIP symbol `mrfld_gpio_probe`. No KASAN report expected. Post-fix: bind fails cleanly with `gpio-merrifield <BDF>: BAR 1 is not iomem. Aborting.`, `-ENODEV`, kernel alive.

Classification: robustness (crash → clean reject), same class as ioat/xillybus/sdhci; requires root sysfs override. Residual risk: guest run not performed under this task's read/write-only permissions — port/BDF discovered at runtime per §5; lore/patchwork re-check required before posting (§1).
