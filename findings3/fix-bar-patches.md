# Three PCI BAR patches — IMPLEMENTER A report

Date: 2026-12-11. Tree: `D:\bugs-in-linux\linux`, HEAD `36727e33dc6a7655d52370afb22696a0b418d70c`.
Status: three format-patch files created and validated (apply/checkpatch/send-email/LF). No kernel
file was modified, and no build/QEMU run was performed (per task permissions). Scratch copies are
under `D:\bugs-in-linux\artifacts\tmp-barfix\` (`build_patches.py`, per-driver `a/`/`b/` trees);
the three target paths are clean in `git status` (see §4).

Artifacts:

| Patch | Subject |
|---|---|
| `patches/m-can-bar-fix.patch` | `can: m_can: pci: reject non-memory BAR 0 in probe` |
| `patches/dw-mmc-bar-fix.patch` | `mmc: dw_mmc-pci: reject non-memory BAR 2 in probe` |
| `patches/intel-ish-bar-fix.patch` | `HID: intel-ish-hid: ipc: reject non-memory BAR 0 in probe` |

## 0. Subject-prefix verification (adjustments from the brief's expected values)

`websearch` returned HTTP 402 for all three lore queries on 2026-12-11, so conventions were taken
from GitHub API path history for each file (read-only):

- `m_can_pci.c` recent titles: `can: m_can: pci: Remove driver_data`,
  `can: m_can: pci: add missing m_can_class_free_dev() in probe/remove methods` →
  used `can: m_can: pci:` (brief expected `can: m_can_pci:`).
- `dw_mmc-pci.c` recent titles: `mmc: dw_mmc-pci: Use BAR_2 and pcim_iomap_region()`,
  `mmc: dw_mmc: Rename dw_mci_pltfm_pmops to dw_mci_pmops` → used `mmc: dw_mmc-pci:`
  (brief expected `mmc: dw_mmc_pci:`; file/sibling convention uses the hyphenated name).
- `pci-ish.c` recent titles: `HID: intel-ish-hid: ipc: Remove redundant dev_err()`,
  `HID: intel-ish-hid: ipc: Add Nova Lake-H/S PCI device IDs` → used `HID: intel-ish-hid: ipc:`
  (brief expected `HID: intel-ish:`).

## 1. Driver 1 — m_can_pci (`drivers/net/can/m_can/m_can_pci.c`)

Verified probe order (file read in full): `m_can_pci_probe` at `:87` (`id` parameter never used
anywhere in the file); `pcim_enable_device(pci)` at `:95-97`; `pci_set_master(pci)` at `:99`;
`pcim_iomap_regions(pci, BIT(M_CAN_PCI_MMIO_BAR), ...)` at `:101` with `M_CAN_PCI_MMIO_BAR 0`
at `:19`; `dev` local at `:89`; existing `dev_err(dev, "failed to map BARs\n")` at `:107-110`.
Downstream raw access: `readl(priv->base + reg)` in `iomap_read_reg` (`:39`), `writel` in
`iomap_write_reg` (`:60`) and at `:140`.

- Placement decision: immediately after the `pcim_enable_device()` block (`:95-97`) and before
  `pci_set_master(pci)` (`:99`) and the iomap at `:101`. This mirrors the intel-qep precedent
  exactly (`patches/intel-qep-bar-fix.patch:42-47`). It differs from `findings3/mcan-bar.md` §3,
  which suggested after `pci_set_master()`; both precede mapping, but the intel-qep placement
  also keeps a rejected device from being made bus-master, and resource flags are known at
  either point. Devres from `pcim_enable_device()` unwinds on the `-ENODEV` return.
- Message decision: `dev_err(dev, "BAR %u is not IORESOURCE_MEM\n", M_CAN_PCI_MMIO_BAR);`
  Plain `dev_err(dev, ...)` matches the file's own error at `:108`; the macro (value 0, `:19`)
  is used in both the condition and the message, matching the file's other two uses (`:101`,
  `:105`).
- Hunk (`@@ -96,6 +96,11 @@`): 5 insertions — condition, `dev_err`, `return -ENODEV;`, closing brace, blank line.

## 2. Driver 2 — dw_mmc_pci (`drivers/mmc/host/dw_mmc-pci.c`)

Verified probe order: `dw_mci_pci_probe` at `:32-33` (`entries` parameter never used);
`pcim_enable_device(pdev)` at `:38-40`; `dw_mci_alloc_host()` at `:42-44`; field presets
`:46-51`; `host->regs = pcim_iomap_region(pdev, BAR_2, ...)` at `:53` (`BAR_2` is enum value 2,
`include/linux/pci-epf.h:26`); `pci_set_master(pdev)` only at `:57`, after the mapping.
Downstream raw access: `mci_readl` = `readl_relaxed((dev)->regs + SDMMC_##reg)`
(`dw_mmc.h:494-495`), first read `SDMMC_HCON` in `dw_mci_probe` (`dw_mmc.c:3273`).

- Placement decision: immediately after the `pcim_enable_device()` block (`:38-40`), before
  `dw_mci_alloc_host()` and well before the mapping at `:53`. This differs from
  `findings3/dwmmc-bar.md` §3 (after the field presets); placing it before the host allocation
  is equivalent w.r.t. the BAR bug and avoids allocating a host that probe will immediately
  reject. There is no `pci_set_master()` in between to worry about in this file.
- Message decision: `dev_err(&pdev->dev, "BAR %d is not iomem. Aborting.\n", BAR_2);`
  `dw_mmc-pci.c` has no `dev_err` of its own and no `dev` local in probe, so the message copies
  the same-subsystem precedent verbatim: `sdhci-pci-core.c:2133`
  (`dev_err(&pdev->dev, "BAR %d is not iomem. Aborting.\n", bar);`). `-ENODEV` (not `ERR_PTR`)
  because this probe returns `int`.
- Hunk (`@@ -39,6 +39,11 @@`): 5 insertions — condition, `dev_err`, `return -ENODEV;`, closing brace, blank line.

## 3. Driver 3 — intel-ish (`drivers/hid/intel-ish-hid/ipc/pci-ish.c`)

Verified probe order: `ish_probe` at `:180`; invalid-platform check `:189-190`;
`pcim_enable_device(pdev)` at `:193-197`; `pci_set_master(pdev)` at `:200`;
`pcim_iomap_regions(pdev, 1 << 0, KBUILD_MODNAME)` at `:203`; `hw->mem_addr` from
`pcim_iomap_table(pdev)[0]` at `:220`; `pci_alloc_irq_vectors` at `:224`.
Downstream raw access: `readl(hw->mem_addr + offset)` in `ish_reg_read` (`ipc.c:35`),
`writel` at `ipc.c:52`; first probe-init access is `IPC_REG_HOST_COMM` via
`ish_hw_start` → `ish_set_host_rdy` (`ipc.c:175-177`).

Correction to the generic agent claim: this probe does **not** ignore its id — it uses
`ent->driver_data` at `:217`. Under `driver_override` the dummy id yields
`ent->driver_data == 0`, which selects the valid zeroed `ISHTP_DRIVER_DATA_NONE` entry
(`:27`, array `:44-60`) and does not stop probe (verified in `findings3/ish-bar.md` §2b), so the
patch body is worded accordingly rather than claiming the id is ignored.

- Placement decision: immediately after the `pcim_enable_device()` block (`:193-197`), before
  `pci_set_master(pdev)` (`:200`) and the iomap (`:203`), hence also well before
  `pci_alloc_irq_vectors` (`:224`) and any raw register access. Matches intel-qep placement.
- Message decision: `dev_err(dev, "ISH: BAR 0 is not IORESOURCE_MEM\n");`
  The `ISH: ` prefix matches this file's existing errors (`:195`, `:205`, `:226`); `dev` is the
  local at `:186`.
- Hunk (`@@ -196,6 +196,11 @@`): 5 insertions — condition, `dev_err`, `return -ENODEV;`, closing brace, blank line.

## 4. Common patch anatomy and validation (verbatim)

Each patch: mbox `From` line with zero hash, `From: Vaibhav Agarwal
<contectforbusiness@proton.me>`, `Date: Thu, 11 Dec 2026 12:0N:00 +0000` (12:00/12:01/12:02),
body ≤75 cols (asserted in the builder), problem → `driver_override` exposure → fix →
ioat/xillybus precedent sentence (`sdhci-pci` additionally cited for dw_mmc), then
`No Fixes tag: ... No syzbot report exists for this driver; this is a proactive fix ...`
No `Fixes:` tag and no `Reported-by:` anywhere; only trailer is `Signed-off-by:`.

### `git apply --check` (in `linux/`) — all exit 0

```
=== m-can-bar-fix.patch : git apply --check ===
exit=0
=== dw-mmc-bar-fix.patch : git apply --check ===
exit=0
=== intel-ish-bar-fix.patch : git apply --check ===
exit=0
```

### Diffstat (per patch, `git apply --stat` verbatim)

```
 drivers/net/can/m_can/m_can_pci.c |    5 +++++
 1 file changed, 5 insertions(+)

 drivers/mmc/host/dw_mmc-pci.c |    5 +++++
 1 file changed, 5 insertions(+)

 drivers/hid/intel-ish-hid/ipc/pci-ish.c |    5 +++++
 1 file changed, 5 insertions(+)
```

(The in-patch diffstat line uses git's unpadded `| 5 +++++` form from `git diff --stat`, matching
the accepted `patches/intel-qep-bar-fix.patch` diffstat style; counts are identical.)

### `checkpatch.pl --strict` (MSYS2 perl, cwd `linux/`) — ZERO ERROR lines

```
=== checkpatch --strict m-can-bar-fix.patch ===
total: 0 errors, 0 warnings, 0 checks, 11 lines checked

D:\bugs-in-linux\patches\m-can-bar-fix.patch has no obvious style problems and is ready for submission.
exit=0
=== checkpatch --strict dw-mmc-bar-fix.patch ===
total: 0 errors, 0 warnings, 0 checks, 11 lines checked

D:\bugs-in-linux\patches\dw-mmc-bar-fix.patch has no obvious style problems and is ready for submission.
exit=0
=== checkpatch --strict intel-ish-bar-fix.patch ===
total: 0 errors, 0 warnings, 0 checks, 11 lines checked

D:\bugs-in-linux\patches\intel-ish-bar-fix.patch has no obvious style problems and is ready for submission.
exit=0
```

Note: perl also prints two `Use of uninitialized value $maintained_status{...}` warnings from
`checkpatch.pl:1183` (MAINTAINERS parsing on this Windows/MSYS2 setup) — environment noise, not
checkpatch ERROR/WARNING lines about the patches; totals above are unaffected.

### `git send-email --dry-run` (cwd `linux/`) — all exit 0

```
D:\bugs-in-linux\patches\m-can-bar-fix.patch
...
Subject: [PATCH] can: m_can: pci: reject non-memory BAR 0 in probe
...
Result: OK
exit=0
D:\bugs-in-linux\patches\dw-mmc-bar-fix.patch
...
Subject: [PATCH] mmc: dw_mmc-pci: reject non-memory BAR 2 in probe
...
Result: OK
exit=0
D:\bugs-in-linux\patches\intel-ish-bar-fix.patch
...
Subject: [PATCH] HID: intel-ish-hid: ipc: reject non-memory BAR 0 in probe
...
Result: OK
exit=0
```

### LF / trailing-whitespace scan (MSYS2 python)

```
m-can-bar-fix.patch bytes= 2006 CR= 0 trailing-ws-lines(excl. diff context empty lines)= [] diff-context-empty-lines= [42, 49] endsLF= True
dw-mmc-bar-fix.patch bytes= 1985 CR= 0 trailing-ws-lines(excl. diff context empty lines)= [] diff-context-empty-lines= [43] endsLF= True
intel-ish-bar-fix.patch bytes= 2182 CR= 0 trailing-ws-lines(excl. diff context empty lines)= [] diff-context-empty-lines= [46, 54] endsLF= True
LF/no-trailing-ws scan OK (diff context empty lines are a single required space)
```

The lone-space lines are the unified-diff context marker for empty source lines (required by the
diff format; the intel-qep precedent patch has the same, at its lines 41 and 48).

### Kernel untouched check

`git -C linux status --porcelain -- <three driver paths>` printed nothing. (Other pre-existing
modifications elsewhere in the tree, e.g. netfilter headers, predate this task and were not
touched.) HEAD unchanged: `36727e33dc6a7655d52370afb22696a0b418d70c`.

## 5. Caveats

- Static validation only: no compile, boot, or QEMU bind test was run (task forbids it). The
  guest reproducer designs in `findings3/mcan-bar.md` §4, `findings3/dwmmc-bar.md` §4 and
  `findings3/ish-bar.md` §3 remain the pre-posting confirmation steps.
- Duplicate status inherits the findings' caveat: lore/patchwork were Anubis-blocked / websearch
  HTTP 402 during verification; re-run the lore/patchwork queries from a normal browser before
  posting any of the three.
- The dw_mmc hunk is placed before `dw_mci_alloc_host()` rather than after the field presets as
  suggested in `findings3/dwmmc-bar.md` §3 — see §2 above for rationale.
