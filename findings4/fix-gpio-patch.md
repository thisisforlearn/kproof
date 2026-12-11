# gpio-merrifield BAR fix patch — implementation record

Date: 2026-12-11. Patch: `patches/gpio-merrifield-bar-fix.patch` (only patch file created).
Kernel tree `linux/` read-only — not modified. Scratch used only under
`artifacts/tmp-gpio/` (edited copy + `git diff --no-index` assembly) and removed after assembly.

## 1. Probe re-verification (`drivers/gpio/gpio-merrifield.c`, whole probe read)

`mrfld_gpio_probe()` at `:69-127`:

- `:77-79` `pcim_enable_device(pdev)` — first operation after locals; no BAR-type
  validation, no `pci_resource_flags`/`IORESOURCE_MEM` anywhere in the file
  (grep: no match), no DMI check, `id`/`driver_data` never used.
- `:81` `base = pcim_iomap_region(pdev, 1, pci_name(pdev))` — **BAR1 iomapped first**.
  IS_ERR check `:82-83` only; a PIO port cookie is non-ERR and passes.
- `:85-86` `irq_base = readl(base + 0 * sizeof(u32))`, `gpio_base = readl(base + 4)` —
  **first raw access, on the BAR1 cookie**; faults on a PIO BAR via `driver_override`.
- `:89` `pcim_iounmap_region(pdev, 1)` — after the fault point.
- `:96` `priv->reg_base = pcim_iomap_region(pdev, 0, pci_name(pdev))` — **BAR0 second**,
  also unchecked. It is raw-accessed later: `devm_tng_gpio_probe(dev, priv)` at `:121`
  → tangier helpers `readl`/`writel` through `gpio_reg()` on `reg_base`
  (`drivers/gpio/gpio-tangier.c:69,80` address formation; e.g. `:90` get,
  `:119-121` direction, `:476-483` suspend reads). So BAR0 is a second fault path
  (a MEM-BAR1/IO-BAR0 device would pass a BAR1-only check and fault there).
- `:103` ACPI pinctrl-name lookup and `:111` `pci_alloc_irq_vectors(..., PCI_IRQ_ALL_TYPES)`
  are both **after** both iomaps/first readl — no preemption/IRQ gate before the fault.
- Error style in file: `dev_err_probe(dev, PTR_ERR(...), "I/O memory mapping error\n")`
  (`:83,:98-99`) for mapping failures and `dev_err_probe(dev, retval, ...)` (`:123`);
  there is no plain `dev_err` in this file. The new validation uses plain
  `dev_err(dev, ...)` + `return -ENODEV`, mirroring the sdhci-pci precedent wording
  (`drivers/mmc/host/sdhci-pci-core.c:2132-2135`:
  `dev_err(&pdev->dev, "BAR %d is not iomem. Aborting.\n", bar)` / `ERR_PTR(-ENODEV)`);
  here `dev` is the existing local `&pdev->dev` (`:71`). No new includes:
  `<linux/pci.h>` already at `:15`.

## 2. Placement choice — per-BAR checks before respective iomaps

Both BAR indices are literal constants (`1` at `:81`, `0` at `:96`), so a single
upfront check of both before the first iomap was possible and equally short.
Per-BAR placement (chosen) was preferred because: (a) each check sits immediately
before the `pcim_iomap_region` that consumes that BAR — the faulting site — so the
validation cannot drift from its use if the BAR1 read-then-unmap flow (`:85-89`)
changes; (b) it preserves the existing probe flow/structure (BAR1 read+unmap,
then BAR0) rather than front-loading a BAR0 decision before BAR1 is even read,
per `findings4/gpio-merrifield.md` §4; (c) it matches the sdhci-pci per-BAR check
placed before that BAR is mapped. Both checks are after `pcim_enable_device()`
(`:77-79`) and before their first raw access: BAR1 before `:81`/`readl` `:85`,
BAR0 before `:96` (hence before any `reg_base` access in tangier).
Genuine Merrifield hardware (PCI `0x1199`, `:130`) has MEM BARs for both; no-op there.

Fix applied (10 insertions, 2 hunks):

```c
	if (!(pci_resource_flags(pdev, 1) & IORESOURCE_MEM)) {
		dev_err(dev, "BAR 1 is not iomem. Aborting.\n");
		return -ENODEV;
	}

	base = pcim_iomap_region(pdev, 1, pci_name(pdev));
	...
	priv->dev = dev;
	if (!(pci_resource_flags(pdev, 0) & IORESOURCE_MEM)) {
		dev_err(dev, "BAR 0 is not iomem. Aborting.\n");
		return -ENODEV;
	}

	priv->reg_base = pcim_iomap_region(pdev, 0, pci_name(pdev));
```

## 3. Patch assembly

Built from an edited copy via `git diff --no-index` (orig vs mod under
`artifacts/tmp-gpio/`), paths normalised to `a/drivers/gpio/gpio-merrifield.c`,
`index` line dropped (same convention as `patches/intel-qep-bar-fix.patch`).

- Headers: mbox `From 0000… Mon Sep 17 00:00:00 2001`;
  `From: Vaibhav Agarwal <contectforbusiness@proton.me>`;
  `Date: Fri, 11 Dec 2026 12:00:00 +0000`.
- Subject: `[PATCH] gpio: merrifield: reject non-memory BARs in probe`
  (task-mandated wording). Prefix verification attempted 2026-12-11:
  lore fetch returned the Anubis bot-wall (v1.28.2, same as
  `findings4/gpio-merrifield.md` §1) and websearch returned HTTP 402, so lore
  titles could not be fetched cheaply. The `subsystem: driver:` prefix follows
  the tree/Series convention for this driver (INTEL GPIO DRIVERS in
  `MAINTAINERS:13427-13435`, `linux-gpio@vger.kernel.org`) and the in-tree
  precedent patches' subjects (e.g. `counter: intel-qep:`, `HID: intel-ish-hid:`).
- Body: problem (raw `readl(base + 0)` at `:85` on BAR1 port cookie from a
  `driver_override`-forced PIO BAR → dereference fault as first probe access;
  BAR0 `reg_base` same class via tangier `gpio_reg()`), fix (-ENODEV unless
  `IORESOURCE_MEM`, per-BAR before respective iomap, mirroring sdhci-pci),
  scope note (no-op on genuine MEM-BAR hardware). **No `Fixes:` tag** (driver
  never validated BAR type; no introducing commit claimed) and **no
  `Reported-by:`** (proactive fix). Only trailer: `Signed-off-by:` (author above).

## 4. Validation (all in `linux/` cwd unless noted)

`git apply --check` — rc 0:

```
$ git apply --check -v ..\patches\gpio-merrifield-bar-fix.patch
Checking patch drivers/gpio/gpio-merrifield.c...
apply-check rc=0
```

checkpatch --strict (MSYS2 perl, cwd `linux/`) — ZERO errors/warnings/checks:

```
$ D:\MSYS2\usr\bin\perl.exe scripts/checkpatch.pl --strict ..\patches\gpio-merrifield-bar-fix.patch
Use of uninitialized value $maintained_status{"drivers/gpio/gpio-merrifield.c"} in pattern match (m//) at scripts/checkpatch.pl line 1183.
Use of uninitialized value $maintained_status{"drivers/gpio/gpio-merrifield.c"} in pattern match (m//) at scripts/checkpatch.pl line 1183.
total: 0 errors, 0 warnings, 0 checks, 22 lines checked

..\patches\gpio-merrifield-bar-fix.patch has no obvious style problems and is ready for submission.
checkpatch rc=0
```

(The two perl "uninitialized value" notices are checkpatch/MAINTAINERS lookup
noise on this tree, emitted before the total; the total itself is 0/0/0.)

Exact diffstat (`git apply --stat` / `--numstat`, rc 0) — matches the patch header:

```
 drivers/gpio/gpio-merrifield.c |   10 ++++++++++
 1 file changed, 10 insertions(+)
10	0	drivers/gpio/gpio-merrifield.c
```

`git send-email --dry-run` — rc 0, `Dry-OK` / `Result: OK`
(recipient is the INTEL GPIO DRIVERS list, `MAINTAINERS:13429`):

```
$ git send-email --dry-run --to=linux-gpio@vger.kernel.org ..\patches\gpio-merrifield-bar-fix.patch
..\patches\gpio-merrifield-bar-fix.patch
(mbox) Adding cc: Vaibhav Agarwal <contectforbusiness@proton.me> from line 'From: Vaibhav Agarwal <contectforbusiness@proton.me>'
(body) Adding cc: Vaibhav Agarwal <contectforbusiness@proton.me> from line 'Signed-off-by: Vaibhav Agarwal <contectforbusiness@proton.me>'
Dry-OK. Log says:
...
Subject: [PATCH] gpio: merrifield: reject non-memory BARs in probe
...
Result: OK
send-email dry-run rc=0
```

LF/whitespace scan of the patch file (python, scratch): 2658 bytes, CRLF 0,
LF 65, ends with newline; longest line 99 (hunk header); no trailing whitespace
on any content line — the only two "trailing ws" hits are unified-diff context
placeholder lines (a single space for a blank context line, patch lines 45/56),
which is normal diff format, and checkpatch reports 0. Added lines are
tab-indented code only.

Kernel tree untouched: `git status --short -- drivers/gpio/gpio-merrifield.c
drivers/gpio/gpio-tangier.c` empty. No build/run/commit was performed.
Pre-existing unrelated modifications elsewhere in `linux/` were already
present before this task and were not touched.
