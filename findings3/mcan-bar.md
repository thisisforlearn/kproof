# m_can_pci BAR0 IORESOURCE_MEM verification — candidate #2

Date: 2026-12-11. Tree: `D:\bugs-in-linux\linux`, HEAD `36727e33dc6a` (per task; prior hunt `findings2/pci-bar-pattern.md:60-74`).
Scope of this check: static re-verification + duplicate search only. No build, run, or kernel modification was performed.

**Verdict: SHIP-CANDIDATE (conditional)** — no duplicate patch was found in any reachable source on 2026-12-11, and the call path/fix are fully verified statically. The condition is the Anubis block below: re-run the two lore/patchwork queries from a normal browser before actually posting; any existing patch, even unmerged, drops this candidate.

## 1. Duplicate check (decisive, done first) — no duplicate found, but lore/patchwork inconclusive

Attempts on 2026-12-11:

| Source | Query / URL | Result |
|---|---|---|
| websearch | `lore m_can_pci IORESOURCE_MEM BAR`, `patchwork m_can_pci BAR`, `syzbot m_can_pci` | HTTP 402 (tool unavailable), as on 2026-12-10 (`findings2/pci-bar-pattern.md:101`) |
| lore | `https://lore.kernel.org/all/?q=m_can_pci+IORESOURCE_MEM` | Anubis bot-wall ("Making sure you're not a bot!", v1.28.2) |
| lore | `https://lore.kernel.org/all/?q=%22m_can_pci%22` | Anubis bot-wall |
| lore | `https://lore.kernel.org/all/?q=m_can_pci+BAR+IORESOURCE` | Anubis bot-wall |
| patchwork API | `https://patchwork.kernel.org/api/patches/?search=m_can_pci` | Anubis bot-wall |
| patchwork API | `https://patchwork.kernel.org/api/patches/?search=%22m_can_pci%22%20IORESOURCE_MEM` | Anubis bot-wall |
| patchwork API | `https://patchwork.kernel.org/api/projects/` (API sanity check) | Anubis bot-wall — domain-wide, not query-specific |
| syzbot | `https://syzkaller.appspot.com/dashboard/search?m_can_pci` | 404 (not a valid route) |
| syzbot | `https://syzkaller.appspot.com/dashboard` | Reachable (manager/bug list, no text search applied) |
| syzbot | `https://syzkaller.appspot.com/upstream/s/can` | Reachable. CAN subsystem page (maintainer `mkl@pengutronix.de` per page) lists its open bugs — `__netif_receive_skb_core`, `j1939_netdev_start` leak, `rtnl_net_dev_lock` deadlock, `unregister_netdevice` hang, `can_can_gw_rcv` KCSAN race. **No `m_can_pci` / `iomap_read_reg` / `m_can_read` fault.** (Open-bugs subsystem page; fixed-bug history was not separately enumerated.) |
| local tree | grep `IORESOURCE_MEM\|IORESOURCE_IO\|pci_resource_flags` in `drivers/net/can/m_can/` | No check in `m_can_pci.c` (only hits: `pci_alloc_irq_vectors` at `m_can_pci.c:121`, and `IORESOURCE_MEM` for message RAM in the unrelated platform glue `m_can_platform.c:115`). Fix is absent at HEAD. |

Conclusion: **no existing/extant patch found in reachable sources; lore and patchwork themselves could not be searched** (Anubis). This matches the 2026-12-10 state (`findings2/pci-bar-pattern.md:101`). Before posting, manually re-run from a browser and drop the candidate if any hit appears:

- `https://lore.kernel.org/all/?q=m_can_pci+IORESOURCE_MEM`
- `https://lore.kernel.org/all/?q=%22m_can_pci%22+BAR`
- `https://patchwork.kernel.org/api/patches/?search=m_can_pci`
- cite the precedent thread for the same pattern (`ioatdma`, `drivers/dma/ioat/init.c`, per `findings2/pci-bar-pattern.md:4,101`) in the commit message.

## 2. Call path re-verified in current code

Probe order in `drivers/net/can/m_can/m_can_pci.c` (all lines read directly):

1. `m_can_pci_probe(pci, id)` at `m_can_pci.c:87`. **`id` is never used** — grep for `\bid\b`/`driver_data` in the file returns only the signature at `:87`. The `pci_device_id_any` dummy id supplied under `driver_override` (`findings2/pci-bar-pattern.md:6`) is therefore harmless; no preemption.
2. `pcim_enable_device(pci)` `:95-97`; `pci_set_master(pci)` `:99`.
3. `pcim_iomap_regions(pci, BIT(M_CAN_PCI_MMIO_BAR), pci_name(pci))` `:101`, with `M_CAN_PCI_MMIO_BAR 0` at `:19`. `base = pcim_iomap_table(pci)[0]` `:105`; only a NULL check (`dev_err(dev, "failed to map BARs\n")` → `-ENOMEM`) at `:107-110`. **No `IORESOURCE_MEM`/`IORESOURCE_IO` type validation anywhere in the file.**
4. `m_can_class_allocate_dev(...)` `:112-115`; `priv->base = base` `:119`. No register access yet.
5. **IRQ gate:** `pci_alloc_irq_vectors(pci, 1, 1, PCI_IRQ_ALL_TYPES)` `:121-123`, `goto err_free_dev` on `< 0`. `PCI_IRQ_ALL_TYPES` includes legacy INTx, so an INTx-capable device with no MSI/MSI-X passes; a device with no usable interrupt would fail here and preempt the fault.
6. `mcan_class->ops = &m_can_pci_ops` `:131`; ops table `:80-85` maps `.read_reg = iomap_read_reg`, where `iomap_read_reg` is `return readl(priv->base + reg);` at `:35-40` (read at `:39`). `.write_reg` likewise uses raw `writel` at `:56-63`.
7. `m_can_class_register(mcan_class)` `:135` → `m_can.c:2508`. Before any register read it only does tx-fifo sizing, optional reset (`:2523`, absent on PCI), clock start (`:2528`), reset deassert (`:2532`), and hrtimer setup (`:2543-2550`) — none touches the BAR. Then `m_can_dev_setup(cdev)` at `m_can.c:2552` → `m_can_dev_setup` `:1734` → `m_can_check_core_release(cdev)` at `:1739` → `crel_reg = m_can_read(cdev, M_CAN_CREL);` at `m_can.c:1691`, with `M_CAN_CREL = 0x0` (`m_can.c:32`) → `m_can_read` forwards to `cdev->ops->read_reg` (`m_can.c:331-334`) → **`readl(base + 0x0)`** in `iomap_read_reg` (`m_can_pci.c:39`). First fault is therefore at cookie+0x0 during probe, before netdev registration completes.
8. Secondary sink if that read ever returned: `writel(0x1, base + CTL_CSR_INT_CTL_OFFSET)` at `m_can_pci.c:140`, offset `0x508` (`:22`) — same fault class.

INTx/BAR0-IO device suitability (QEMU):

- `ne2k_pci` (driver name `"ne2k-pci"`, `drivers/net/ethernet/8390/ne2k-pci.c:27,717`): takes BAR0 as a port — `ioaddr = pci_resource_start(pdev, 0)` `:234`, requires `(pci_resource_flags(pdev, 0) & IORESOURCE_IO)` `:237`, then `inb/outb` `:248-265`. Uses legacy IRQ: `irq = pdev->irq` `:235`, `request_irq(dev->irq, ...)` `:438`. Satisfies both the BAR0-IO precondition and the INTx gate at `m_can_pci.c:121`.
- `rtl8139` (`8139too`): probe enumerates `{ IORESOURCE_IO, "PIO" }` / `{ IORESOURCE_MEM, "MMIO" }` masks (`drivers/net/ethernet/realtek/8139too.c:760-766`), validates the chosen BAR's flags with `-ENODEV` on mismatch (`:803-807`), maps via `pci_iomap` (`:816`), and accesses registers only through `ioread*/iowrite*` wrappers (`:663-675`) that decode PIO cookies safely — the exact contrast with `m_can_pci`'s raw `readl`. In QEMU its BAR0 is an I/O port (confirm in guest with `lspci -vv`, §4); it is a legacy INTx NIC using `pdev->irq` (`:1032`), so it passes `PCI_IRQ_ALL_TYPES`.

So: bind `m_can_pci` via `driver_override` to a QEMU `ne2k_pci`/`rtl8139` → probe reaches `readl(base+0)` deterministically (modulo the guest-assigned port number).

## 3. Fix design

One hunk in `m_can_pci_probe`, inserted **after `pci_set_master(pci)` (`m_can_pci.c:99`) and before `pcim_iomap_regions(...)` (`:101`)** — resource flags are known by then, no bogus PIO cookie is ever created, and no cleanup is needed (devres from `pcim_enable_device` unwinds on failure):

```c
	if (!(pci_resource_flags(pci, M_CAN_PCI_MMIO_BAR) & IORESOURCE_MEM)) {
		dev_err(dev, "BAR %u is not IORESOURCE_MEM\n",
			M_CAN_PCI_MMIO_BAR);
		return -ENODEV;
	}
```

- `-ENODEV`: matches the established pattern for this bug class (`xillybus_pcie` at `drivers/char/xillybus/xillybus_pcie.c:61-65`, `sdhci_pci`, `amd-sfh-hid`, `firewire-ohci` — `findings2/pci-bar-pattern.md:105-108`) and `8139too`'s own region-type rejection (`8139too.c:803-807`).
- Message style: plain `dev_err(dev, ...)` matches this file's existing error at `m_can_pci.c:108`; `dev` is already defined at `:89`. No new includes needed (`linux/pci.h` already included at `:14` declares `pci_resource_flags`/`IORESOURCE_MEM`).
- Rejected alternative: `pci_select_bars(pdev, IORESOURCE_MEM)` would change BAR-selection semantics; a targeted type check on the fixed BAR0 is the minimal, precedent-shaped fix. Checking after iomap but before any read would also work but needlessly creates the bogus mapping.
- Suggested commit subject: `can: m_can_pci: reject non-MMIO BAR0` — body: `pcim_iomap_regions()` returns a raw PIO cookie for `IORESOURCE_IO` BARs, which the driver's raw `readl`/`writel` (`iomap_read_reg`/`iomap_write_reg`) then dereferences; reachable by force-binding via `driver_override` to a foreign IO-BAR device; reject with `-ENODEV` before mapping, as in ioat/xillybus.

Config symbol for CI/BTF assertions: `CAN_M_CAN_PCI` — `tristate "Generic PCI Bus based M_CAN driver"`, `depends on PCI` (`drivers/net/can/m_can/Kconfig:11-13`), inside `if CAN_M_CAN` (`:9`; `menuconfig CAN_M_CAN` at `:2-4` selects `CAN_RX_OFFLOAD`). Assert `^CONFIG_CAN_M_CAN_PCI=[my]$` in the built `.config` and that `modprobe m_can_pci` loads (pulling `m_can`/`can`).

## 4. CI guest steps (design only — intel-qep-harness style, not built/run here)

Adapt the existing INTEL_QEP-configured harness pattern in `ci/` (f2fs-era config precedent) to this driver:

Kernel config fragment (x86_64 QEMU):

```
CONFIG_PCI=y
CONFIG_NET=y
CONFIG_CAN=m
CONFIG_CAN_M_CAN=m
CONFIG_CAN_M_CAN_PCI=m
CONFIG_NE2K_PCI=m        # native driver, only to occupy then release the device
CONFIG_8139TOO=m         # alternative native driver for -device rtl8139
CONFIG_DEVTMPFS=y
CONFIG_SYSFS=y
```

Assertions: `grep -E '^CONFIG_CAN_M_CAN(_PCI)?=(m|y)$' .config`; `scripts/config --state CAN_M_CAN_PCI` is `m|y` (it is `depends on PCI` only, `Kconfig:13`, so no arch surprise on x86_64).

Guest boot: add **one** IO-BAR + INTx NIC to the VM, e.g. `-device ne2k_pci,netdev=n0 -netdev user,id=n0` (or `-device rtl8139,netdev=n0 ...`). Do not use `piix3-ide` for this candidate (INTx/IRQ-vector path is the ne2k/rtl8139-proven one, §2).

Guest script (pre-fix reproducer; run only in a disposable VM — probe `#PF` may panic):

```sh
modprobe ne2k-pci            # or: modprobe 8139too   (native driver binds first)
modprobe m_can_pci
# discover BDF; do not hardcode
BDF=$(lspci -Dnn | awk '/10ec:8029|10ec:8139/{print $1; exit}')
lspci -vv -s $BDF | grep -E 'Region 0: I/O ports|Interrupt: pin'   # assert BAR0 I/O + INTx pin
echo $BDF > /sys/bus/pci/drivers/ne2k-pci/unbind   # or .../8139too/unbind
echo m_can_pci > /sys/bus/pci/devices/$BDF/driver_override
echo $BDF > /sys/bus/pci/drivers/m_can_pci/bind; echo "bind rc=$?"
dmesg | tail -n 100
```

Expected pre-fix signature: `BUG: unable to handle page fault`, supervisor read, RIP in `iomap_read_reg` (`m_can_pci.c:39`, `readl`) called from `m_can_read` (`m_can.c:331`) ← `m_can_check_core_release` (`m_can.c:1691`) ← `m_can_dev_setup` (`m_can.c:1739`) ← `m_can_class_register` (`m_can.c:2552`) ← `m_can_pci_probe` (`m_can_pci.c:135`). **CR2 = cookie+0x0 = (BAR0 I/O port from `lspci`) + 0x10000** (`PCI_IOBASE`): e.g. port `0xc040` → CR2 `0x1c040`. Harness match rule: `(CR2 - 0x10000)` equals the Region-0 port and fault offset is `0x0`, RIP symbol `iomap_read_reg`/`m_can_read`. No KASAN report expected (plain paging fault). Post-fix expectation: bind fails, log shows `m_can_pci <BDF>: BAR 0 is not IORESOURCE_MEM`, probe returns `-ENODEV`, kernel alive, device left unbound (clear with `echo "" > .../driver_override`).

## 5. Benefit classification and mergeability score

**Classification: robustness (crash → clean reject).** Not a security boundary fix and not a real-hardware bug: exploitation requires root (module load + sysfs `driver_override`/bind) force-binding the driver to a foreign device, and genuine `m_can_pci` hardware (Intel `0x4bc1`/`0x4bc2`, `m_can_pci.c:186-187`) has an MMIO BAR0 that is unaffected. Value is the same hardening class as the ioat/xillybus fixes: a mis-bound probe must fail cleanly with `-ENODEV` instead of a kernel `#PF` in probe.

Mergeability: **4/5**

| Dimension | Score | Basis |
|---|---|---|
| Confidence (static) | 5/5 | Every hop verified by direct read with `file:line`; no-`id`-use, IRQ gate, and first-read-at-offset-0 all confirmed in current code |
| Fix size | 5/5 | 4-line hunk, one file, no new includes, established `-ENODEV` precedent |
| Determinism | 4/5 | Ne2k/rtl8139 satisfy BAR0-IO + INTx statically; guest run not performed in this task (port/BDF must be discovered at runtime, §4) |
| Duplicate risk | 3/5 | None found in reachable sources (syzbot CAN page clean, fix absent at HEAD), but lore/patchwork were Anubis-blocked — must re-check before posting (§1) |
| Maintainer activity | 4/5 | `MCAN DEVICE DRIVER` is `Maintained`, Markus Schneider-Pargmann `<msp@baylibre.com>`, `linux-can@vger.kernel.org`, covering `drivers/net/can/m_can/` (`MAINTAINERS:16641-16646`) — a live, obvious reviewer; patch needs his ACK via linux-can |

Residual risks for the posting author: add no `Fixes:` tag without a verified originating commit (none identified here); expect possible reviewer preference for the exact ioat-style wording — the hunk above already follows it.
