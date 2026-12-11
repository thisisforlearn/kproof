# ish-bar — `intel-ish-ipc` BAR0 IO/MEM confusion (`pci-ish.c`)

Date: 2026-12-11. Tree: `D:\bugs-in-linux\linux` (read-only verification; no build/run).
Prior candidate: `findings2/pci-bar-pattern.md:15` (#4). **Verdict: VULNERABLE — not
preempted, no duplicate found. Score 4/5.**
Driver: `intel-ish-ipc`, `drivers/hid/intel-ish-hid/ipc/pci-ish.c`, BAR0 fixed.

## 1. Duplicate check (done first)

Attempted 2026-12-11, read-only web:

- `websearch` (lore "ish" BAR/`IORESOURCE_MEM` `pci-ish`, patchwork hid/intel-ish,
  syzbot ish faults): all returned **HTTP 402**.
- `webfetch` lore (`lore.kernel.org/all/?q="pci-ish"+"IORESOURCE_MEM"`,
  `lore.kernel.org/linux-input/?q="intel-ish-ipc"+BAR`), patchwork
  (`patchwork.kernel.org/api/patches/?name=intel-ish`), and
  `git.kernel.org/.../log/drivers/hid/intel-ish-hid/ipc/pci-ish.c`:
  all returned the **Anubis bot-wall** page — unmerged-patch status not conclusively
  excluded from these sources.
- syzbot (`syzkaller.appspot.com/upstream/fixed`): response exceeded fetch size
  limit; no ish-specific result retrieved.
- GitHub mirror of torvalds/linux (reachable substitute):
  - commit search `repo:torvalds/linux "intel-ish" IORESOURCE_MEM` → `total_count: 0`
  - commit search `repo:torvalds/linux "pci-ish" BAR` → `total_count: 0`
  - commit search `repo:torvalds/linux "ish" "IORESOURCE_MEM" pci` → `total_count: 0`
  - path history for `pci-ish.c` (last 20) shows only device-ID additions, PM fixes,
    tracepoints, and a redundant-`dev_err` cleanup — no BAR/`IORESOURCE_MEM` fix.
- Local tree: `grep IORESOURCE_MEM|pci_resource_flags|readl|writel` on
  `drivers/hid/intel-ish-hid/ipc/pci-ish.c` → **no matches** (no check present).

Conclusion: **no existing patch found; re-run lore/patchwork searches before posting**
(Anubis-blocked here). If that re-check finds a patch, this candidate drops to duplicate.

## 2. Probe path re-verification (precise order)

`ish_probe()` at `pci-ish.c:180`. Order of the four questions:

### (a) MEM check vs iomap — no check, IO cookie accepted

- `pci-ish.c:189-190`: `pci_dev_present(ish_invalid_pci_ids)` → `-ENODEV` only if a
  Mehlow-platform device (`0xA309`/`0xA30A`, table at `:148-153`) is present system-wide.
  A foreign ne2k/rtl8139 device passes this.
- `pci-ish.c:193`: `pcim_enable_device(pdev)`; `:200` `pci_set_master(pdev)`.
- `pci-ish.c:203`: `ret = pcim_iomap_regions(pdev, 1 << 0, KBUILD_MODNAME);`
  — BAR0 requested+iomapped with **no preceding `IORESOURCE_MEM`/`pci_resource_flags`
  check anywhere in the file** (grep-verified above).
- `pcim_iomap_regions` (`drivers/pci/devres.c:676,686`) → `pcim_iomap_region`
  (`devres.c:604,624`) → `pci_iomap(pdev, bar, 0)`. For an IO BAR,
  `pci_iomap_range` returns a PIO cookie, not NULL (`drivers/pci/iomap.c:51-54`:
  `IORESOURCE_IO` → `__pci_ioport_map()`, `IORESOURCE_MEM` → `ioremap()`), so the
  iomap "succeeds" (`ret == 0` at `pci-ish.c:204-207` gate passes).
- `pci-ish.c:220`: `hw->mem_addr = pcim_iomap_table(pdev)[0];` — PIO cookie stored as
  if it were MMIO.

### (b) `driver_data[0]` indexing with dummy override id — safe, does NOT preempt

- `driver_override` binding sends `&pci_device_id_any` (`drivers/pci/pci-driver.c:220-222`),
  defined at `:172-177` with no `driver_data` field set → `ent->driver_data == 0`.
- `pci-ish.c:217`: `ishtp->driver_data = &ishtp_driver_data[ent->driver_data];`
- `ISHTP_DRIVER_DATA_NONE == 0` (`pci-ish.c:27`); array `ishtp_driver_data[]`
  (`pci-ish.c:44-60`) uses designated initialisers starting at `[1]`
  (`ISHTP_DRIVER_DATA_LNL_M`), so element `[0]` is a valid zero-initialised
  `struct ishtp_driver_data { char *fw_generation; }` (`ishtp/ishtp-dev.h:141-143`),
  i.e. `{ .fw_generation = NULL }`. Taking its address cannot fault, and nothing
  dereferences `fw_generation` before the BAR access (later uses only read the
  field value: `pci-ish.c:458` `dev->driver_data->fw_generation ? ... : 0`;
  `ishtp/loader.c:277` — both after `ish_hw_start()`, see (d)).
- `ish_dev_init(pdev)` (`pci-ish.c:210` → `ipc/ipc.c:954-1007`) only allocates/
  initialises lists and workqueues; no BAR read, no dummy-id dependence.
  Returns NULL only on ENOMEM (`pci-ish.c:211-214`) — not preempted by override.

Contrast with the `spi-dw-pci` pattern (`findings2/pci-bar-pattern.md:113`): there
`driver_data == 0` produced a NULL descriptor and an early `-ENODEV` before any BAR
access. Here index 0 is an in-bounds object with no NULL/gate check — **no preemption**.

### (c) `pci_alloc_irq_vectors()` — the only real gate; needs an INTx device

- `pci-ish.c:224`: `ret = pci_alloc_irq_vectors(pdev, 1, 1, PCI_IRQ_ALL_TYPES);`
  gate at `:225-228` (`ret < 0` → return).
- `PCI_IRQ_ALL_TYPES` tries MSI-X, then MSI, then INTx
  (`drivers/pci/msi/api.c:220-222`); INTx fallback at `api.c:281-292` requires
  `min_vecs == 1` (true) and `dev->irq != 0`. ne2k_pci / rtl8139 have INTx
  (`Interrupt: pin A`) and no MSI, so allocation returns 1 and
  `devm_request_irq()` (`pci-ish.c:233-236`) succeeds with `IRQF_SHARED`.
- A device without INTx would return `-ENOSPC` here and preempt — hence the guest
  device choice in §3 matters; piix3-ide is **not** suitable for this driver.

### (d) First raw access — `readl(cookie + 0x38)`, reachable with no earlier fault

- `pci-ish.c:247`: `ret = ish_init(ishtp);` → `pci-ish.c:132` `ish_hw_start(dev)`
  → `drivers/hid/intel-ish-hid/ipc/ipc.c:858-860` → `ish_set_host_rdy(dev)`
  → `ipc.c:175-177`: `ish_reg_read(dev, IPC_REG_HOST_COMM)`
  → `ipc.c:30-35`: `return readl(hw->mem_addr + offset);`
- `IPC_REG_HOST_COMM = IPC_REG_BASE + 0x38` (`hw-ish-regs.h:28`, `IPC_REG_BASE 0x0000`
  at `:14`) → **offset `0x38`**, as in the prior row. This precedes `ishtp_start()`
  (`pci-ish.c:139`) and every `driver_data->fw_generation` dereference.

**No earlier `-ENODEV`, NULL-deref, or dummy-id gate intervenes.** Not a DROP.

## 3. Fix and CI guest verification

Fix — reject non-MEM BAR0 before iomapping, in `ish_probe()` before `pci-ish.c:203`
(same `-ENODEV` pattern as xillybus/ioat precedents):

```c
if (!(pci_resource_flags(pdev, 0) & IORESOURCE_MEM)) {
	dev_err(dev, "BAR 0 is not IORESOURCE_MEM\n");
	return -ENODEV;
}
```

Config: `CONFIG_INTEL_ISH_HID=m` — tristate, `depends on X86`, menu requires
`(X86_64 || COMPILE_TEST) && PCI` (`drivers/hid/intel-ish-hid/Kconfig:3,5-8`);
builds `intel-ish-ipc.o` from `ipc/ipc.o + ipc/pci-ish.o`
(`drivers/hid/intel-ish-hid/Makefile:16-18`). Driver name is `KBUILD_MODNAME`
(`pci-ish.c:470`) → `intel-ish-ipc`.

Guest steps (QEMU; ne2k_pci or rtl8139 — BAR0 I/O ports + INTx, no MSI):

```sh
# QEMU:  -device rtl8139   (or: -device ne2k_pci)
lspci -vv -s <BDF>        # confirm: Region 0: I/O ports at ... ; Interrupt: pin A
modprobe intel-ish-ipc
BDF=<BDF>                 # e.g. 0000:00:03.0 — taken from lspci above
DRV=$(basename "$(readlink /sys/bus/pci/devices/$BDF/driver)")
echo $BDF > /sys/bus/pci/drivers/$DRV/unbind
echo intel-ish-ipc > /sys/bus/pci/devices/$BDF/driver_override
echo $BDF > /sys/bus/pci/drivers/intel-ish-ipc/bind   # expect crash on unpatched kernel
dmesg | tail -30
```

Expected signature (unpatched): `#PF` supervisor read in
`ish_reg_read`/`ish_set_host_rdy`/`ish_hw_start`/`ish_init`/`ish_probe`,
fault address = PIO cookie base + `0x38` (tiny `PCI_IOBASE + port + 0x38` address),
plain "BUG: unable to handle page fault", no KASAN report.
Patched: probe fails cleanly with `-ENODEV` ("BAR 0 is not IORESOURCE_MEM"), no oops.

Caveat: this verification was static (read-only task, no build/run permitted here);
the guest run above is the required CI confirmation before posting.

## 4. Mergeability score: 4/5

- Minimal, precedent-shaped one-hunk fix; zero behaviour change for genuine
  MEM-BAR ISH hardware; path to first fault fully traced above.
- Docked one point: lore/patchwork duplicate exclusion is incomplete (Anubis/402
  above) and the crash is not yet guest-reproduced — both are mechanical
  pre-posting steps, not code risks. Maintainer may also ask for the guest log,
  which §3 produces.
