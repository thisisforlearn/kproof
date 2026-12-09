# ioat_pci_probe: paging fault on an I/O-port BAR0

**Bug:** syzbot `BUG: unable to handle kernel paging request in ioat_pci_probe`
(extid `79a6b3f7a8df01f58774`, https://syzkaller.appspot.com/bug?extid=79a6b3f7a8df01f58774)
**Kernel in workspace:** mainline shallow clone `D:\bugs-in-linux\linux`
**Analyzed:** 2026-12-08

## Status

- **OPEN / unfixed** as of 2026-12-08. syzbot: reported with C repro 2026-08-22, first crash ~112 days ago, last crash ~2 days ago, label `prio:high`.
- **Root cause confirmed** from source + the syzbot oops register values + the C reproducer. The vulnerable code is still present in this mainline snapshot.
- Crash: page fault in `readb()` at `drivers/dma/ioat/init.c:1365`, `CR2=0x1c008`, `RAX=0x1c000`.

## Root cause

`ioat_pci_probe()` assumes BAR0 (`IOAT_MMIO_BAR == 0`) is a memory-mapped BAR. It requests/maps BAR0 and then dereferences the returned cookie with **raw** MMIO accessors (`readb`/`readl`/`writeb`...). For a PCI device whose BAR0 is an **I/O port** BAR, `pci_iomap()` returns a small "ioport cookie" (the port number plus `PIO_OFFSET`), not a valid memory address. The very first access, `readb(iomap[0] + IOAT_VER_OFFSET)`, dereferences that integer as a kernel pointer and faults.

Step by step:

1. `ioat_pci_probe()` (`drivers/dma/ioat/init.c:1345`) calls `pcim_iomap_regions(pdev, 1 << IOAT_MMIO_BAR, DRV_NAME)` (line 1358).
2. `pcim_iomap_regions()` -> `pcim_iomap_region()` (`drivers/pci/devres.c:676`, `:604`): `pci_request_region()` succeeds for any assigned BAR (I/O or memory), then `pci_iomap(pdev, bar, 0)` is called (`devres.c:620-628`). For an I/O BAR this returns a non-NULL cookie, so the probe sees success.
3. `pci_iomap_range()` (`drivers/pci/iomap.c:29-57`): for `IORESOURCE_IO` it returns `__pci_ioport_map(dev, start, len)` (line 51-52) instead of `ioremap()`.
4. On x86 (`CONFIG_GENERIC_IOMAP=y`, `arch/x86/Kconfig:174`), `__pci_ioport_map` is `ioport_map()` (`include/asm-generic/pci_iomap.h:31`), implemented in `lib/iomap.c:406-411` as:
   `return (void __iomem *)(unsigned long)(port + PIO_OFFSET);`
   with `PIO_OFFSET = 0x10000` (`lib/iomap.c:35`, x86 does not define `HAVE_ARCH_PIO_SIZE`).
5. The target device's I/O BAR0 is at port `0xc000`, so `iomap[0] = 0xc000 + 0x10000 = 0x1c000`.
6. `version = readb(iomap[IOAT_MMIO_BAR] + IOAT_VER_OFFSET);` (`init.c:1365`, `IOAT_VER_OFFSET = 0x08` in `registers.h:38`) compiles on x86 to a plain memory load `mov 0x8(%rax), %r12b` with `%rax = 0x1c000`. Address `0x1c008` is not mapped in kernel space -> `#PF`, exactly matching `RAX=0x1c000` and `CR2=0x1c008` in the oops.

Note: `ioread8()` would have decoded the same cookie as PIO via `IO_COND()` (`lib/iomap.c:52-61`) and issued `inb(0xc000)` instead of faulting. The driver deliberately uses raw MMIO accessors because ioat registers are MMIO, so an I/O BAR is simply not a valid ioat device and must be rejected at probe.

## Why a crafted PCI device reaches it

- The PCI bus has `driver_override` support (`drivers/pci/pci-driver.c:1792`). When `driver_override` is set to `ioatdma`, `pci_match_device()` short-circuits: `device_match_driver_override()` matches by driver name, and the driver is bound even though the device is not in `ioat_pci_tbl` ("driver_override will always match, send a dummy id", `drivers/pci/pci-driver.c:198-223`).
- The C reproducer (`ReproC`, bug page) does exactly this: it scans `/sys/bus/pci/devices/*/resource` for any device whose BAR0 has the `IORESOURCE_IO` flag and `start != 0` (preferring `0000:00:02.0`), unbinds the existing driver, writes `ioatdma` to `driver_override`, and writes the device name to `/sys/bus/pci/drivers/ioatdma/bind`. Requires root.
- No ioat code checks `pci_resource_flags(pdev, IOAT_MMIO_BAR) & IORESOURCE_MEM` anywhere (grep for `IORESOURCE` in `drivers/dma/ioat/` returns nothing).

## Evidence (file:line)

| Location | Fact |
|---|---|
| `drivers/dma/ioat/init.c:1358` | `pcim_iomap_regions(pdev, 1 << IOAT_MMIO_BAR, DRV_NAME)` - no BAR type/length validation |
| `drivers/dma/ioat/init.c:1365` | `version = readb(iomap[IOAT_MMIO_BAR] + IOAT_VER_OFFSET);` - crash site |
| `drivers/dma/ioat/hw.h:9` | `#define IOAT_MMIO_BAR 0` |
| `drivers/dma/ioat/registers.h:38` | `#define IOAT_VER_OFFSET 0x08` |
| `drivers/pci/devres.c:604-631` | `pcim_iomap_region()`: `pci_request_region()` + `pci_iomap()`; I/O BAR accepted |
| `drivers/pci/iomap.c:51-52` | `IORESOURCE_IO` -> `__pci_ioport_map()` |
| `include/asm-generic/pci_iomap.h:31` | `__pci_ioport_map(...) = ioport_map(...)` |
| `lib/iomap.c:35-36, 406-411` | `PIO_OFFSET 0x10000`; `ioport_map()` returns `port + PIO_OFFSET` |
| `arch/x86/Kconfig:174,188` | x86 selects `GENERIC_IOMAP` and `HAS_IOPORT` |
| `drivers/pci/pci-driver.c:198-223, 1792` | `driver_override` forces a match and bypasses the ID table |

Arithmetic check: `0xc000` (I/O BAR0) `+ 0x10000` (`PIO_OFFSET`) `+ 0x8` (`IOAT_VER_OFFSET`) `= 0x1c008 = CR2`; base `= 0x1c000 = RAX`.

## Same pattern elsewhere in the driver

Every register access goes through raw `readb/readw/readl/readq/writeb/...` on `reg_base` / `ioat_chan->reg_base`, so all share the same unvalidated-BAR assumption:

- `init.c`: 476, 481, 490 (interrupt control), 563, 570 (channel count/xfercap), 681, 691-694, 719-731, 745 (channel alloc), 1066-1070 (error masks), 1095 (capabilities), 1169 (DCA), 1198 (prefetch limit), 1256-1257 (resume).
- `dma.h`: 235 (`ioat_chansts`, readq), 245 (`ioat_chanerr`, readl), 252/260/269 (reset/suspend, readb/writeb), 342-344 (chain address, writel).
- `dma.c`: 99-116 (interrupt handler), 175, 451, 664, 681, 700-710, 791, 867, 917, 958, 1016-1017, 1043-1054 (MSI-X errata reads/writes).
- `dca.c`: 139-166, 220-225, 272, 291-311 (`iobase` accesses, reached only after a successful probe).

`ioat_remove()` -> `ioat_shutdown()` -> `ioat_reset_hw()` also touches `reg_base`, but `pci_set_drvdata()` happens only after the version read (`init.c:1373-1377`), so the remove/shutdown path cannot run for a device whose probe faulted here.

## Existing patches

- **None found in this mainline snapshot.** `init.c:1358-1365` is unchanged and still unguarded; the syzbot bug is still open.
- The lore.kernel.org search (`?q=ioat_pci_probe`) could not be completed from this environment: lore.kernel.org and git.kernel.org are behind an Anubis proof-of-work challenge, so the single reply in the syzbot discussion thread could not be read. The dmaengine archive index I fetched shows recent ioat work (DCA/selftest cleanups) but no probe BAR-validation patch.
- syzbot's AI cause bisection points at `e6c0b69a4315` ("ioat: convert ioat_probe to pcim/devm", 2009) - consistent with the PIO-cookie mechanism being introduced by the conversion to `pcim_iomap_regions()`, though the "no BAR type validation" gap is older than that.

## Fix sketch (NOT applied)

Reject non-memory BAR0 before mapping/dereferencing anything, e.g. at the top of `ioat_pci_probe()`:

```c
static int ioat_pci_probe(struct pci_dev *pdev, const struct pci_device_id *id)
{
	...
	/*
	 * ioat registers are MMIO.  pci_iomap() returns a tiny ioport
	 * cookie for an I/O port BAR, which readb()/writel() cannot
	 * dereference, so refuse anything that is not a memory BAR0.
	 */
	if (!(pci_resource_flags(pdev, IOAT_MMIO_BAR) & IORESOURCE_MEM))
		return -ENODEV;
	if (pci_resource_len(pdev, IOAT_MMIO_BAR) < IOAT_VER_OFFSET + 1)
		return -ENODEV;

	err = pcim_enable_device(pdev);
	...
}
```

Optional cleanups while touching it: replace the deprecated `pcim_iomap_regions()` with the single-BAR `pcim_iomap_region()` API. Do **not** "fix" it by converting the driver to `ioread8()/iowrite8()`: that would silently poke the I/O ports of an unrelated PCI device instead of faulting.

## Confidence

**High.** The fault address is fully explained by exact arithmetic (`port 0xc000 + PIO_OFFSET 0x10000 + 8 = 0x1c008`), the oops `RAX=0x1c000` equals the ioport cookie, and the C repro explicitly selects a device with an I/O-port BAR0. Residual unknowns: the discussion reply's content (lore blocked), and the exact upstream device chosen by syzbot's VM (only its port address `0xc000` is inferred, uniquely, from the arithmetic).

## QEMU repro next step

1. Build/boot an x86_64 kernel with `CONFIG_PCI=y`, `CONFIG_INTEL_IOATDMA=m` (KASAN optional).
2. Start QEMU (q35 or i440fx) with an emulated PCI device that exposes an I/O-port BAR0, e.g. `-device ne2k_pci` or `-device pci-serial` (any device listed by `cat /sys/bus/pci/devices/*/resource` whose line 0 has flag `0x100`/`IORESOURCE_IO` and non-zero start). The syzbot VM had such a device at `0000:00:02.0`, BAR0 port `0xc000`.
3. In the guest as root:
   ```
   modprobe ioatdma
   D=0000:00:03.0                      # the I/O-BAR0 device
   echo $D > /sys/bus/pci/devices/$D/driver/unbind   # if bound
   echo ioatdma > /sys/bus/pci/devices/$D/driver_override
   echo $D > /sys/bus/pci/drivers/ioatdma/bind
   ```
4. Expect the oops in `ioat_pci_probe` at `init.c:1365`, with `CR2 = BAR0 port + 0x10008` (e.g. `0x1c008` for port `0xc000`).

## Summary (5 lines)

- Binding `ioatdma` to any PCI device with an I/O-port BAR0 makes `ioat_pci_probe()` dereference the ioport cookie `port + 0x10000` as MMIO.
- `pcim_iomap_regions()` succeeds because `pci_iomap()` returns a non-NULL PIO cookie for `IORESOURCE_IO` BARs on x86.
- The first raw access, `readb(iomap[0] + 0x8)` at `init.c:1365`, faults at `0x1c008` for port `0xc000` - exactly the syzbot `CR2`/`RAX`.
- The trigger is `driver_override` force-binding a non-ioat device; no BAR-type check exists anywhere in the driver.
- Minimal fix: reject BAR0 unless `IORESOURCE_MEM` (and long enough) before mapping; no such patch exists in this snapshot.

## VERIFIED end-to-end (QEMU in GitHub Actions)

- CI run (both matrix jobs PASSED): https://github.com/thisisforlearn/kproof/actions/runs/48327644004
- **baseline** (unpatched 7.4.0-rc6 @ 36727e33dc6a, `-cpu max`, 2G RAM): the guest force-binds `ioatdma` to `0000:00:01.1` (I/O-port BAR0 at `0x1f0`), and the kernel oopses:
  - `BUG: unable to handle page fault for address: 00000000000101f8`
  - `RIP: 0010:ioat_pci_probe+0x89/0xbc0 [ioatdma]`
  - `CR2: 00000000000101f8` == `0x1f0 + 0x10000 + 0x8` (port + PIO_OFFSET + IOAT_VER_OFFSET)
- **patched** (same kernel + `patches/archive/ioat-probe-fix.patch`): the bind attempt returns an error (probe rejects with `-ENODEV`), no oops, guest stays alive.
- The fix patch is `git apply --check`-clean against this tree; the report email draft is `report/archive/ioat-pci-probe-email.txt`.
