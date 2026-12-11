# NIC probe hunt — QEMU-emulatable drivers (kproof, 2026-12-11)

Tree: `D:\bugs-in-linux\linux` @ `36727e33d` (shallow, 1 commit). Scope read:
`e1000`, `e1000e` probe paths, `8139too.c`, `ne2k-pci.c` + 8390 core, `virtio_net.c`
probe. No code modified, nothing built/run.

## Finalists

### F1. 8139too: probe writes back the *old* Config1 value — PM-enable fixup is a no-op
- **Evidence:** `drivers/net/ethernet/realtek/8139too.c:857-868`. The driver computes
  `new_tmp8` (clears LWAKE if HasLWake, sets `Cfg1_PM_Enable`), compares it to `tmp8`,
  unlocks Cfg9346 — then writes `tmp8` (the unmodified value) at line 866:
  `RTL_W8 (Config1, tmp8);`. `new_tmp8` is otherwise dead except in the comparison.
  The adjacent Config4 fixup at `:869-876` correctly writes the modified value.
- **Trigger:** own-device probe on a real RTL8139B/C-class part
  (`tp->chipset >= CH_8139B`, `rtl_chip_info[]` HasLWake entries `:530-559`) where
  Config1 differs from the desired value (LWAKE set or PM_Enable clear). QEMU's
  rtl8139 TxConfig revision may land in the `else` (old-chip) branch, so this is
  code-evident rather than QEMU-reproducible; the branch is reached on real HW.
- **Signature:** no crash — silent functional bug: `Cfg1_PM_Enable` never set and
  LWAKE never cleared despite the unlock/write sequence; PCI PM wakeup broken.
- **Fix:** one line: `RTL_W8 (Config1, new_tmp8);`
- **Benefit:** restores intended PM behaviour; classic typo-class fix reviewers take.
- **Mergeability: 4/5** (trivial, obviously correct; only risk is untestable-on-QEMU path).

### F2. ne2k-pci: no BAR-length check before `request_region`/early I/O writes
- **Evidence:** `drivers/net/ethernet/8390/ne2k-pci.c:234-246` checks
  `pci_resource_flags & IORESOURCE_IO` and `request_region(ioaddr, NE_IO_EXTENT=0x20)`
  (`:169`), but never `pci_resource_len(pdev,0) >= NE_IO_EXTENT`. Probe then does
  `inb(ioaddr)` (`:248`), writes EN0/E8390 regs up to `+0x0d`/`+0x10` datapport and
  `+0x1f` reset (`:256-267,286-299,340-345`) — i.e. up to 32 bytes — *before* the
  8390 identity check at `:262` has verified anything.
- **Trigger:** `driver_override` = `ne2k-pci` on a foreign QEMU PCI device whose
  BAR0 is an I/O BAR shorter than 0x20 (e.g. PIIX IDE command BARs, 4–8 bytes).
  `pci_match_device` returns the dummy `pci_device_id_any`
  (`drivers/pci/pci-driver.c:220-222`, driver_data=0 → RealTek flags), so probe
  proceeds. If the neighbouring 0x20 window is unallocated, `request_region`
  succeeds spanning past the BAR; writes land in an I/O hole or the next device.
- **Signature:** spurious outb/inb beyond the BAR window; probe then either trips
  "Card failure (no reset ack)" (`:294-296`), prints a garbage MAC via SAPROM
  datapport reads, or corrupts the foreign device's registers. No clean `-ENODEV`.
- **Fix:** after the flags check (`:237-240`), add
  `if (pci_resource_len(pdev, 0) < NE_IO_EXTENT) goto err_out;`
- **Benefit:** clean probe failure instead of stray I/O writes; standard BAR-size
  guard consistent with the recent hardening series in other NIC drivers.
- **Mergeability: 3/5** (one-liner, but driver is ancient/orphaned and the trigger
  needs driver_override; maintainers may punt — still the correct guard).

### F3. 8139too: accepted BARs as small as 0x80, but WoL handlers access Config5 at 0xD8
- **Evidence:** `RTL_MIN_IO_SIZE 0x80` (`8139too.c:215`), enforced at `:809-814`;
  `Config5 = 0xD8` (`:327`); `rtl8139_get_wol` reads it at `:2300` and
  `rtl8139_set_wol` reads/writes it at `:2350-2360`, guarded only by the
  HasLWake chipset flag, not by BAR length (`tp->regs_len = io_len`, `:826`).
- **Trigger:** driver_override onto a foreign device with a 0x80–0xD8-byte BAR
  *and* a TxConfig (`:840`, offset 0x40 & `HW_REVID_MASK`) matching a HasLWake
  chip entry (`:530-559`) — then guest `ethtool --show-wol/set-wol` touches
  `base+0xD8`. Unknown-chip default (`:848`) has no HasLWake, so the version
  match is required and coincidence is unlikely; for MMIO, page rounding of
  `ioremap(0x80)` usually masks the fault on x86, while the PIO path writes a
  real I/O port past the BAR window.
- **Signature:** PIO: stray byte write to `ioport+0xD8`; MMIO: logically
  out-of-mapping read/write, practically benign on x86 QEMU. Weak/no crash.
- **Fix:** guard the Config5 accesses with `tp->regs_len > Config5` in
  get/set_wol (works for both MMIO and PIO since regs_len tracks BAR len), or
  raise the minimum to cover 0xD8. The guard is lower-risk (real BARs are 256 B).
- **Benefit:** driver never accesses beyond the BAR it accepted — principle fix.
- **Mergeability: 3/5** (small and safe, but reviewers may call the trigger
  contrived given the HW_REVID match requirement; stated honestly above).

### F4. Legacy e1000: no BAR0 size floor before ioremap (matching-ID devices only)
- **Evidence:** `drivers/net/ethernet/intel/e1000/e1000_main.c:970`
  `pci_ioremap_bar(pdev, BAR_0)` with no length check, unlike sibling e1000e
  (`e1000e/netdev.c:7461-7469`, rejects `mmio_len < SZ_64K`). Probe later reaches
  `e1000_clear_vfta` (`e1000_hw.c:547`, VFTA array at 0x5600,
  `e1000_hw.h:985`) and MTA zeroing (`e1000_hw.c:572-581`, MTA at 0x5200,
  `e1000_hw.h:983`; MANC at 0x5820 `:989`) via `e1000_reset` in probe
  (`e1000_main.c:1192`) — all far beyond a short BAR.
- **Trigger — caveat that kills the override angle:** on a *foreign* device this
  is **not** reachable: `e1000_init_hw_struct` calls `e1000_set_mac_type`
  (`e1000_main.c:870-873`), which returns `-E1000_ERR_MAC_TYPE` for any unknown
  `pdev->device` (`e1000_hw.c:301-303`) before any register access beyond PCI
  config. The bug needs a *matching-ID* e1000 device (e.g. 82540EM, 0x100E)
  whose BAR0 was truncated by firmware — not producible with QEMU's fixed
  128 KiB BAR0, and not via driver_override onto NVMe/virtio/etc.
- **Signature (hypothetical matching-ID short BAR):** paging fault on writel to
  `hw_addr+0x5600` in `e1000_clear_vfta` during probe.
- **Fix:** mirror e1000e before the ioremap at `:970`:
  `if (pci_resource_len(pdev, BAR_0) < SZ_64K) goto err_ioremap;`
  (label is safe there: adapter is allocated, nothing mapped yet).
- **Benefit:** parity with e1000e; converts a crash into clean `-EIO` probe fail.
- **Mergeability: 2/5** (correct hygiene, but trigger is firmware-only and the
  driver is in maintenance mode; a maintainer may defer).

### F5. Legacy e1000 ethtool EEPROM: uninitialised buffer copied on read error; no driver-side bounds
- **Evidence:** `e1000_get_eeprom` (`e1000_ethtool.c:438-461`) `kmalloc_objs` a
  buffer, and on `e1000_read_eeprom` failure still byte-swaps and
  `memcpy(bytes, …)` (`:456-460`) the uninitialised contents before returning
  `ret_val`. Sibling e1000e explicitly fixed this exact pattern
  (`e1000e/ethtool.c:532-535`, memset 0xff on error). `e1000_set_eeprom`
  (`:486-519`) likewise trusts the caller: `memcpy(ptr, bytes, eeprom->len)`
  into a `max_len = word_size*2` buffer with no offset+len check.
- **Trigger:** **not guest-reachable today** on the QEMU 82540EM: the ethtool
  core bounds `offset+len <= get_eeprom_len(dev)` and breaks before
  `copy_to_user` on error (`net/ethtool/ioctl.c:2002,2013-2015,2071`), and
  `e1000_read_eeprom` itself bounds-checks against `word_size`
  (`e1000_hw.c:3870-3874`). This is defence-in-depth only (future callers,
  KMSAN would flag the uninit memcpy if a read ever fails).
- **Fix:** in get_eeprom, bail to `kfree`+return on `ret_val` before the
  swap/memcpy loop (or memset 0xff like e1000e); in set_eeprom add
  `if (eeprom->offset + eeprom->len > max_len) return -EINVAL;` after the
  magic check.
- **Benefit:** removes a latent uninit-info-leak; driver no longer depends
  solely on ethtool-core validation.
- **Mergeability: 2/5** (reviewers will note the core already protects both
  paths; may be taken as drive-by cleanup alongside F4).

## Checked and rejected (evidence)
- **e1000e probe:** BAR0 `< SZ_64K` already rejected (`netdev.c:7466`); DMA
  64-bit-or-fail at `:7419-7424`; MSI-X allocates exactly 3 entries
  (`:2072-2084`) before `e1000_request_msix` indexes `[0..2]` (`:2129-2156`);
  NVM checksum/MAC failures unwind through `err_eeprom` cleanly. No finalist.
- **virtio_net probe (driver-specific only):** `max_virtqueue_pairs` clamped
  (`virtio_net.c:6825-6828`), `rss_key_size` clamped to `NETDEV_RSS_KEY_LEN`
  (`:6950-6956`), device MTU validated (`:7000-7009`), speed/duplex validated
  (`:3143-3151`). `rss_indir_table_size` is unchecked against the spec's
  power-of-two expectation but every use is bounded by the same field used for
  the `struct_size` allocation (`:531-534,5598,5626,3771`) — no OOB reachable
  with QEMU's fixed config values. Error labels are sound: `init_vqs`
  self-unwinds (`:6632-6635`), `virtnet_free_irq_moder` feature-guards
  (`:6290-6291`). No finalist.
- **8139too DMA mask:** never calls `dma_set_mask…`, but PCI devices default
  `coherent_dma_mask = 0xffffffff` (`drivers/pci/probe.c:2746`), i.e. 32-bit —
  correct for this 32-bit-DMA chip. Open/close DMA unwind is correct
  (`8139too.c:1315-1331,2272-2277`). The global `use_io` flip on MMIO-iomap
  retry (`:816-825`) cross-contaminates multi-device probes, but only yields
  wrong BAR choice / zero regs-len — functional annoyance, not memory safety;
  noted here, not a finalist.
- **8390 core:** `ei_status` is a per-device macro
  (`8390.h:118`, `netdev_priv(dev)`), so the suspected multi-device
  `ei_status` clobber does not exist. `ei_receive` bounds-checks
  `pkt_len` (60..1518) before alloc/block_input (`lib8390.c:719-739`); QEMU
  writes ring headers consistent with real frame lengths. No finalist.
- **Legacy e1000 probe unwind:** `err_*` ladder correctly handles
  alloc-fail (`adapter==NULL` → `pci_disable_device`, `:1239-1240`),
  ioremap-fail (skips iounmap), and ring frees; `flash_address` is never
  assigned anywhere, so its err-path iounmap is dead but harmless.

## Duplicate check
Attempted: `websearch` (failed, HTTP 402), lore.kernel.org and
git.kernel.org fetches (Anubis bot-block), syzkaller dashboard (too large to
fetch). Local git history is unavailable (shallow single-commit tree), so
upstream-duplicate status is **not verified via lore/syzbot** — verify before
posting. What is verified in-tree at HEAD: F1's wrong-variable write, F2/F4's
missing length checks, F3's size/access mismatch, and F5's missing error bail
are all present as described; F4/F5's patterns are already fixed in the
e1000e sibling, which supports them being real-but-unfixed-in-legacy gaps
rather than known/wontfix items.
