# plx_dma — PCI BAR0 fault-on-use via stored I/O-port cookie (candidate #7)

Date: 2026-12-11. Tree: `D:\bugs-in-linux\linux` (kernel read-only, HEAD
`36727e33d myri10ge: fix arm64 build error`). Prior row:
`findings2/pci-bar-pattern.md:18` (#7).

**Verdict: SHIPPABLE** (pending the standard pre-send duplicate re-check in
§5 and a guest run). Probe itself never touches the BAR, but after a
successful override-bind the stored cookie is dereferenced by two
guest-root-triggerable paths that need no PLX hardware and no custom
helper: (a) sysfs `unbind` → `plx_dma_remove()` → `__plx_dma_stop()`
`readl(bar+0x238)` at `drivers/dma/plx_dma.c:203` — unconditional; and
(b) any `DMA_MEMCPY` dmaengine client (in-tree `dmatest`) →
`plx_dma_alloc_chan_resources()` `writel(bar+0x238)` at `:429`.

Correction to the prior row / task phrasing: `:203` is **not** called from
the chan-alloc path. Alloc writes directly at `:429-437`.
`__plx_dma_stop()` (`:198`) is reached from `plx_dma_stop()` (`:231-239`,
RCU-guarded) via `plx_dma_free_chan_resources()` (`:463`), and directly —
unguarded — from `plx_dma_remove()` (`:606`).

## 1. Probe succeeds on a foreign I/O BAR and stores the poisoned cookie

- Config: `config PLX_DMA` `tristate`, `depends on PCI`, `select
  DMA_ENGINE` (`drivers/dma/Kconfig:552-555`). No arch restriction beyond
  PCI. Module/driver name `plx_dma` (`KBUILD_MODNAME`,
  `plx_dma.c:628-633`; `drivers/dma/Makefile:68`).
- `plx_dma_probe()` (`plx_dma.c:555-591`) never uses `id`, so the
  `driver_override` dummy id (`&pci_device_id_any`,
  `drivers/pci/pci-driver.c:220-222`, `driver_data == 0`) is harmless:
  1. `pcim_enable_device()` (`:560`);
  2. `dma_set_mask_and_coherent()` 48-bit, fallback 32-bit (`:564-568`);
  3. `pcim_iomap_regions(pdev, 1, KBUILD_MODNAME)` (`:570`) — mask `1` =
     BAR0 only. **No `IORESOURCE_MEM` / `pci_resource_flags` check
     anywhere in the file** (grep-verified). For an I/O BAR,
     `pci_iomap_range()` returns a PIO cookie, not an `ioremap()`
     (`drivers/pci/iomap.c:51-54`: `IORESOURCE_IO` →
     `__pci_ioport_map()`, `IORESOURCE_MEM` → `ioremap()`), and only
     `ioread*/iowrite*` decode PIO cookies safely;
  4. `pci_alloc_irq_vectors(pdev, 1, 1, PCI_IRQ_ALL_TYPES)` (`:574-576`)
     — the one real gate: the foreign device must offer INTx (or MSI).
     `ne2k_pci` / `rtl8139` (BAR0 = I/O ports + INTx) satisfy it; confirm
     `Region 0: I/O ports at ...` with `lspci -vv` in the guest;
  5. `pci_set_master()` (`:578`), then `plx_dma_create()` (`:580`, `:496-553`):
     - `plxdev->bar = pcim_iomap_table(pdev)[0]` (`:511`) — the PIO cookie
       is stored verbatim in `struct plx_dma_dev` (`:107`);
     - `request_irq(pci_irq_vector(pdev, 0), plx_dma_isr, ...)` (`:513`);
     - `dma_cap_set(DMA_MEMCPY, ...)` (`:520`), ops wired at `:524-529`
       (`device_alloc/free_chan_resources`, `prep_dma_memcpy`,
       `issue_pending`, `tx_status`, `device_release`);
     - channel added to `dma->channels` (`:531-534`) and
       `dma_async_device_register(dma)` (`:536`), `pci_set_drvdata` (`:542`).
     - No `readl/readw/write*` on `bar` occurs in probe/create. Probe
       returns 0 and logs `"PLX DMA Channel Registered"` (`:584`) — a
       fully registered dmaengine device sitting on a bogus cookie.

All later raw accesses trust `plxdev->bar`: alloc `writel`s
(`:429-437`), `plx_dma_issue_pending()` `writew` (`:353`),
`plx_dma_isr()` `readw`/`writew` (`:363`, `:371`), and
`__plx_dma_stop()` `readl`/`writel` (`:203-228`, `PLX_REG_CTRL = 0x238`
at `:29`).

## 2. Reachability — decisive trigger chains (guest root, no PLX hardware)

### 2a. Primary, simplest: sysfs unbind → `readl` in `__plx_dma_stop()` (:203)

No chardev, no ioctl, no extra kernel module, no `CONFIG_DMATEST`:

```
echo 0000:00:03.0 > /sys/bus/pci/drivers/plx_dma/unbind
  → unbind_store()                      drivers/base/bus.c:235-251 (attr 0200, root)
  → device_driver_detach()              drivers/base/dd.c:1414-1417
  → device_release_driver_internal()    drivers/base/dd.c:1373ff → __device_release_driver():1326,1357 device_remove()
  → plx_dma_remove(pdev)                plx_dma.c:593-613
      free_irq()                        :597
      rcu_assign_pointer(plxdev->pdev, NULL); synchronize_rcu()   :599-600
      ring_active = false               :602-604
      __plx_dma_stop(plxdev)            :606      <-- direct call, bypasses the RCU guard in plx_dma_stop():231-242
        val = readl(plxdev->bar + PLX_REG_CTRL)   :203   <-- #PF on PIO cookie + 0x238
```

Deterministic: `plx_dma_remove()` calls `__plx_dma_stop()` unconditionally
(it does not check `ring_active`/`client_count`), and `plxdev->bar` is
only nulled *after* the stop call (`:609`). The RCU-null `pdev` does not
save this path because remove uses the unguarded `__` variant. Expected
signature: supervisor-read `#PF` (`BUG: unable to handle page fault`) at
cookie+`0x238` in `__plx_dma_stop`/`plx_dma_remove`, faulting task =
the root shell writing `unbind`; plain fault, expected no KASAN report.

### 2b. Canonical dmaengine fault-on-use: channel alloc → `writel` at :429

There is **no `/dev/plx_dma` chardev and no UAPI header**: no
`file_operations`/`ioctl`/`misc_register`/`cdev` in `plx_dma.c`
(grep-verified), no `include/**/plx_dma.h` in tree (glob + grep of
`include/`). Userspace cannot open or ioctl this driver; the channel is
only reachable through an in-kernel dmaengine client. The in-tree one is
`dmatest` (`CONFIG_DMATEST`, `drivers/dma/Kconfig:792-795`), driven by
root-writable module params (`/sys/module/dmatest/parameters/{run,channel}`):

```
echo 1 > /sys/module/dmatest/parameters/run        (or set channel=…)
  → dmatest_run_set()                       dmatest.c:1196-1225  (dmatest_chan_set():1235ff likewise)
  → add_threaded_test(info)                 dmatest.c:1107,1128 request_channels(info, DMA_MEMCPY)
  → dma_request_channel(mask, filter, p)    dmatest.c:1093 (macro include/linux/dmaengine.h:2085)
  → __dma_request_channel()                 drivers/dma/dmaengine.c:768-797
  → find_candidate() → dma_chan_get()       dmaengine.c:669-684,455
  → chan->device->device_alloc_chan_resources(chan)   dmaengine.c:476-477
  → plx_dma_alloc_chan_resources()          plx_dma.c:406-449
      dma_alloc_coherent() + plx_dma_alloc_desc()     :413-420  (succeed; no BAR access)
      rcu_dereference(plxdev->pdev) != NULL           :422-427  (still bound → passes)
      writel(PLX_REG_CTRL_RESET_VAL, plxdev->bar + PLX_REG_CTRL)   :429  <-- #PF write, cookie+0x238
```

Empty `channel`/`device` params match any channel
(`dmatest_match_channel/device`, `dmatest.c:304-318`), and plx advertises
`DMA_MEMCPY` (`plx_dma.c:520`), so no name matching is needed.
Fallback if `CONFIG_DMATEST` is unavailable: a tiny GPL guest kernel
module doing `dma_cap_set(DMA_MEMCPY,&mask); chan = dma_request_channel(mask, NULL, NULL);`
(`__dma_request_channel` is `EXPORT_SYMBOL_GPL`,
`dmaengine.c:797`) — same chain from `dma_chan_get()`. Not needed for
2a. (If alloc somehow survived, `plx_dma_free_chan_resources()` →
`plx_dma_stop()` → `__plx_dma_stop()` `readl` at `:203` is the same fault
on channel release, `dma_chan_put()` `dmaengine.c:502-518`.)

### Full guest sequence (primary trigger)

```sh
modprobe plx_dma                      # CONFIG_PLX_DMA=m; needs INTx IO-BAR device in QEMU
lspci -vv -s 0000:00:03.0             # confirm: Region 0: I/O ports at ... (ne2k_pci example)
echo 0000:00:03.0 > /sys/bus/pci/drivers/ne2k-pci/unbind   # native driver name in guest
echo plx_dma > /sys/bus/pci/devices/0000:00:03.0/driver_override
echo 0000:00:03.0 > /sys/bus/pci/drivers/plx_dma/bind      # probe succeeds, "... Channel Registered"
echo 0000:00:03.0 > /sys/bus/pci/drivers/plx_dma/unbind    # <-- faults: readl(void) in __plx_dma_stop:203
```

Privilege note: `bind`/`unbind`/`driver_override` sysfs stores are
root-only (`0200`, `drivers/base/bus.c:251`) — the same privilege the
override-bind step itself already requires. This is the standard
kproof threat model for this pattern (cf. `findings2/pci-bar-pattern.md`
header), not an unprivileged-user claim.

## 3. Fix placement — probe-time MEM check, before iomap/store

```c
if (!(pci_resource_flags(pdev, 0) & IORESOURCE_MEM)) {
	dev_err(&pdev->dev, "BAR 0 is not IORESOURCE_MEM\n");
	return -ENODEV;
}
```

placed in `plx_dma_probe()` immediately before
`pcim_iomap_regions(pdev, 1, ...)` at `:570` (same `-ENODEV` pattern as
`drivers/char/xillybus/xillybus_pcie.c:61-67`).

Why probe-time is the only correct placement: the cookie is stored once
(`:511`) and then *published* to the whole dmaengine core
(`dma_async_device_register`, `:536`). Every consumer thereafter —
alloc (`:429`), issue-pending (`:353`), ISR (`:363`), free/remove stop
(`:203`) — dereferences it with inconsistent guarding (`plx_dma_stop()`
checks RCU `pdev`; `__plx_dma_stop()` as called from `remove()` and the
ISR do not). Patching each use site is fragile and would still miss the
remove/ISR paths. Rejecting a non-MEM BAR0 in probe means the poisoned
cookie is never stored and the device never registers, which closes
all fault-on-use sites at once, including the deferred unbind crash.

## 4. Determinism and config summary

- `CONFIG_PLX_DMA`: `depends on PCI` only, `select DMA_ENGINE`
  (`drivers/dma/Kconfig:552-555`); `=m` is fine, no arch gate. Optional
  secondary trigger needs `CONFIG_DMATEST` (`depends on DMA_ENGINE`,
  `drivers/dma/Kconfig:792-795`); primary unbind trigger needs neither.
- Gates before the fault: BAR0 present as I/O (`pcim_iomap_regions`,
  `:570`), ≥1 IRQ vector via `PCI_IRQ_ALL_TYPES` (`:574`, pick an INTx
  IO-BAR QEMU device), `request_irq` success (`:513`). Past those,
  the unbind fault is unconditional (no timing, no client state, no
  hardware response needed — the fault is the first load).

## 5. Duplicate check (attempted 2026-12-11)

- `websearch` for lore plx_dma BAR / patchwork dmaengine plx / syzbot
  plx_dma: all returned HTTP 402 (unavailable).
- `webfetch` of `lore.kernel.org/all/?q="plx_dma"+IORESOURCE_MEM` and
  `patchwork.kernel.org/api/patches/?name=plx_dma`: both Anubis
  bot-wall pages, no content retrieved.
- `webfetch` of the syzbot dashboard search for `plx_dma`: returned the
  generic upstream bug list (query parameter not honoured by the fetch);
  no `plx_dma` entry visible.
- Positive evidence from a reachable mirror: raw upstream `master`
  `drivers/dma/plx_dma.c` fetched 2026-12-11 is identical in the
  relevant paths — still `pcim_iomap_regions(pdev, 1, ...)` in probe
  with no `IORESOURCE_MEM` check, `plxdev->bar` stored at create, and
  unguarded `__plx_dma_stop()` in remove. No landed fix upstream.
- Local tree is a single-commit snapshot (`36727e33d`), so no local
  history either way; the in-tree file has no `IORESOURCE_MEM` check
  (grep-verified).

Conclusion: **no duplicate found, but not conclusively excluded**
(lore/patchwork were bot-walled). Before submitting, re-run lore /
patchwork / syzbot searches for `plx_dma IORESOURCE_MEM`, `plx_dma BAR`,
and `plx_dma pcim_iomap` and drop this if an existing patch/report
surfaces. On current evidence there is none.
