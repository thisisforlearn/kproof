# intel-qep BAR fix patch — implementer report

Date: 2026-12-10. Patch: `patches/intel-qep-bar-fix.patch`.
Finding source: `findings2/pci-bar-pattern.md` §1 (intel-qep deep dive).

## Code change

File: `drivers/counter/intel-qep.c`, `intel_qep_probe()` only. Five lines
inserted after the successful `pcim_enable_device(pci)` block (orig.
`:391-393`) and before `pci_set_master(pci)` / `pcim_iomap_region(pci, 0, ...)`
(orig. `:395`/`:397`):

```c
	if (!(pci_resource_flags(pci, 0) & IORESOURCE_MEM)) {
		dev_err(dev, "BAR 0 is not IORESOURCE_MEM\n");
		return -ENODEV;
	}
```

Problem fixed: probe mapped BAR 0 and unconditionally called
`intel_qep_init()` (`:407` orig.), whose first access is `readl(regs+0x00)`
for QEPCON (`:87-91`, `:76-79`). With an I/O-port BAR 0,
`pcim_iomap_region()` returns a port cookie instead of an MMIO mapping and
`readl()` dereferences that cookie. Normal PCI ID matching does not bind
this driver to such a device, but `driver_override` can: probe never uses
its `id` parameter, so the dummy override id does not stop it. The check
returns `-ENODEV` before the iomap (and before `pci_set_master()` enables
bus mastering on a rejected device), mirroring the ioat precedent (after
`pcim_enable_device`, before iomap) and `xillybus_pcie`
(`drivers/char/xillybus/xillybus_pcie.c:61-67`).

Naming/style decisions, from reading the full file:

- The `pci_dev *` parameter is named `pci` (`intel-qep.c:378`); there is no
  BAR-index macro, probe and init use literal `0`, so the check uses
  literal `0` too.
- Probe already has `struct device *dev = &pci->dev;` (`:382`) and uses
  `dev` for `devm_counter_alloc`/`devm_mutex_init`/`pm_runtime_*`, so the
  message uses `dev_err(dev, ...)` rather than `&pci->dev`. The only
  error-logging call previously in the file is `dev_err_probe(&pci->dev,
  ret, "Failed to add counter\n")` at `:424` (grep-verified; no
  `IORESOURCE_MEM` anywhere in the file before this change).
- Message text `"BAR 0 is not IORESOURCE_MEM\n"` follows the structure of
  the xillybus check (`dev_err` + `-ENODEV` at `xillybus_pcie.c:61-65`)
  but is more specific than xillybus's generic `"Incorrect BAR
  configuration. Aborting.\n"`; it also matches the wording suggested in
  `findings2/pci-bar-pattern.md` §1. No new include is needed:
  `<linux/pci.h>` is already included (`:15`) and provides
  `pci_resource_flags()`/`IORESOURCE_MEM`.

Patch assembly: LF-normalised copies under
`artifacts/tmp-qep/{a,b}/drivers/counter/intel-qep.c` (kernel tree is
read-only; its working copy is CRLF, copies were normalised to LF), the
`b` copy edited, true diff produced with `git diff --no-index` and paths
rewritten to `a/drivers/counter/intel-qep.c` /
`b/drivers/counter/intel-qep.c`. Headers are exactly as specified
(zero-sha `From ` line, author, date, subject); body ≤75 cols (longest
body line 64; the generated `@@` hunk header is the only longer line);
trailers are `Signed-off-by` only — no Fixes tag (driver never validated
the BAR type; no introducing commit claimed) and no Reported-by (no
syzbot report exists for this driver; proactive pattern fix).

## Validation evidence (verbatim)

`git apply --check` in `linux/` (HEAD `36727e33dc6a`):

```
plain-apply-check-exit=0
drivers/counter/intel-qep.c |    5 +++++
1 file changed, 5 insertions(+)
stat-exit=0
```

Exit 0 with and without `--stat`; the `--stat` numbers (1 file, 5
insertions) match the diffstat embedded in the patch. `git diff` on the
kernel file itself is empty — the tree was not modified.

checkpatch, strict, from `linux/` cwd via MSYS2 perl
(`D:\MSYS2\usr\bin\perl.exe scripts/checkpatch.pl --strict
../patches/intel-qep-bar-fix.patch`), exit 0:

```
total: 0 errors, 0 warnings, 0 checks, 11 lines checked

../patches/intel-qep-bar-fix.patch has no obvious style problems and is ready for submission.
```

ERROR-prefixed lines in checkpatch stdout: **0**. (stderr carries one
MSYS2-perl runtime warning, `Use of uninitialized value
$maintained_status{...} at scripts/checkpatch.pl line 1183`; it is not a
checkpatch ERROR line and the run exits 0.)

`git send-email --dry-run patches/intel-qep-bar-fix.patch`, exit 0:

```
Dry-OK. Log says:
Subject: [PATCH] counter: intel-qep: reject non-memory BAR 0 in probe
Result: OK
send-email-exit=0
```

Python LF/trailing-whitespace scan of the patch file:

```
bytes 1926 CR 0 LF 49 endsLF True
trailing-ws violations (excluding single-space context): []
single-space context lines: [41, 48]
```

## Residuals

- No compile, QEMU, or runtime test was run (per task permissions: no
  build/QEMU). Behaviour is validated only by `git apply --check` +
  checkpatch as above; a build with `CONFIG_INTEL_QEP` and a guest
  `driver_override` bind to an IO-BAR device (ne2k_pci/rtl8139/piix3-ide)
  remain to be done before submission.
- The flags test also rejects an absent BAR 0 (`pci_resource_flags`
  returns 0 → not `IORESOURCE_MEM` → `-ENODEV` earlier than the iomap
  error); this only changes which error probe returns for a device the
  driver cannot use anyway.
- Duplicate search before submitting is still open (per
  `findings2/pci-bar-pattern.md` duplicate-check section: lore/patchwork/
  syzbot were bot-walled/unavailable). The ioat precedent is cited from
  the task/findings; in this snapshot tree `drivers/dma/ioat/` has no
  `IORESOURCE_MEM` check yet (grep-verified), so cite the upstream ioat
  thread, not this tree, when submitting.
