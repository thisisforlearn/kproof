# plx_dma BAR fix — patch report

Date: 2026-12-11. Patch: `patches/plx-dma-bar-fix.patch`
(only file created under `patches/`; kernel tree untouched).
Source finding: `findings4/plx-dma.md`.

## 1. Re-verification (current `linux/drivers/dma/plx_dma.c`)

Probe order in `plx_dma_probe()` (`plx_dma.c:555-591`, pre-fix numbering):

1. `pcim_enable_device(pdev)` at `:560`
2. `dma_set_mask_and_coherent(...)` 48-bit then 32-bit at `:564-568`
3. **fix point** — immediately before `pcim_iomap_regions()` (see §2)
4. `pcim_iomap_regions(pdev, 1, KBUILD_MODNAME)` at `:570` (BAR0 only)
5. `plx_dma_create()` at `:580`, which stores the cookie
   `plxdev->bar = pcim_iomap_table(pdev)[0]` at `:511` and registers
   the device via `dma_async_device_register(dma)` at `:536`
   (probe then logs `PLX DMA Channel Registered` at `:584`)

- **No BAR-type validation anywhere in the file**: grep for
  `IORESOURCE` in `plx_dma.c` returned no matches (pre-fix).
- Deferred fault sites confirmed in current file: `readl` in
  `__plx_dma_stop()` at `:203` called unguarded from
  `plx_dma_remove()` at `:606`; `writel` in
  `plx_dma_alloc_chan_resources()` at `:429`; plus `writew` at
  `:353` and ISR `readw`/`writew` at `:363`/`:371` — all raw
  accessors on the stored `plxdev->bar` cookie (`:107`), after
  the device has been published to dmaengine.
- `dev_err` style example in this file (`plx_dma.c:219-220`):
  `dev_err(plxdev->dma_dev.dev, "Timeout waiting for graceful pause!\n")`.
  (The file also has one `pci_err(pdev, ...)` at `:538`.) The fix
  uses `dev_err(&pdev->dev, ...)` in probe, mirroring the `dev_err`
  form and the `dev_err` + `-ENODEV` pattern in
  `drivers/char/xillybus/xillybus_pcie.c:61-65`.

## 2. Fix (5 lines, no other changes)

Inserted in `plx_dma_probe()` after `pcim_enable_device()` (and
after the unchanged DMA-mask block), immediately before
`pcim_iomap_regions()`:

```c
	if (!(pci_resource_flags(pdev, 0) & IORESOURCE_MEM)) {
		dev_err(&pdev->dev, "BAR 0 is not IORESOURCE_MEM\n");
		return -ENODEV;
	}
```

Rejecting a non-MEM BAR0 in probe means the PIO cookie is never
stored at `:511` and the `DMA_MEMCPY` device never registers,
closing the stop (`:203`/`606`), alloc (`:429`), issue-pending
(`:353`) and ISR (`:363`/`:371`) fault-on-use sites at once.

## 3. Patch assembly

Built from an edited copy under `artifacts/tmp-plx/` (orig vs mod)
via `git diff --no-index`, with the mbox header
`From 0000000000000000000000000000000000000000 Mon Sep 17 00:00:00 2001`,
`From: Vaibhav Agarwal <contectforbusiness@proton.me>`,
`Date: Fri, 11 Dec 2026 12:00:00 +0000`.

Subject: `dmaengine: plx_dma: reject non-memory BAR 0 in probe`

Justification for the subject: lore titles could not be fetched —
`webfetch https://lore.kernel.org/all/?q=plx_dma` on 2026-12-11
returned only the Anubis bot-wall page ("Making sure you're not a
bot!"), same as in `findings4/plx-dma.md` §5. Per instructions the
fallback subject was used verbatim. It also follows the dmaengine
prefix convention seen in the project's archived ioat title
(`dmaengine: ioat: reject non-memory BAR0 in ioat_pci_probe()`,
`patches/archive/ioat-probe-fix.patch:1`).

Body (all lines ≤75 chars) covers: the stored-cookie
deferred-fault problem (probe registers the device with no MEM
check; first use in stop/alloc dereferences the port cookie with
raw accessors); `driver_override` binding a foreign I/O-BAR
device while normal ID matching (PLX 0x87D0, system-other, probe
ignores `id`) never binds it; fix and placement
(`-ENODEV`, before `pcim_iomap_regions()`, after
`pcim_enable_device()`); precedent sentence (xillybus_pcie
in-tree validation plus the analogous ioat and intel-qep fixes);
explicitly no `Fixes:` tag (driver never validated the BAR type —
no introducing commit claimed) and no `Reported-by:`;
`Signed-off-by: Vaibhav Agarwal <contectforbusiness@proton.me>` only.

Blob hashes in the diff index line verified against the copies:
orig `409898e92c320a2894938636b17978738a0e8ead`, edited
`1d9f43dfe5d23b5b4a809513dd77172775d96290` (patch: `409898e..1d9f43d`).

## 4. Validation (all run 2026-12-11, kernel read-only)

`git -C linux apply --check` — exit 0:

```
Checking patch drivers/dma/plx_dma.c...
apply_exit:0
```

checkpatch `--strict` from `linux/` with MSYS2 perl
(`D:\MSYS2\usr\bin\perl.exe scripts/checkpatch.pl --strict`) —
exit 0, verbatim total:

```
total: 0 errors, 0 warnings, 0 checks, 11 lines checked

../patches/plx-dma-bar-fix.patch has no obvious style problems and is ready for submission.
checkpatch_exit:0
```

(Two perl `uninitialized value $maintained_status` warnings from
checkpatch's maintainer lookup were printed on stderr; they do not
affect the total above.)

`git send-email --dry-run` — exit 0:

```
Dry-OK. Log says:
Subject: [PATCH] dmaengine: plx_dma: reject non-memory BAR 0 in probe
...
Result: OK
sendemail_exit:0
```

LF / whitespace scan (MSYS2 perl, raw read of the patch file):

```
bytes=2256
CRLF=0 loneCR=0 endsLF=1
trailing ws line 49
trailing_ws=1 long_gt75=0 ctrl=0 lines=58
tab_lines_added=4
body_scan_done
```

The single "trailing ws" hit at line 49 is the one-space context
marker for the blank source line preceding the hunk (canonical git
diff output, not added whitespace); the 4 added code lines use
tabs, line length >75 count is 0 everywhere (body included).

Diffstat `--stat` / `--numstat` — exact, matches the in-patch
diffstat (`1 file changed, 5 insertions(+)`):

```
 drivers/dma/plx_dma.c |    5 +++++
 1 file changed, 5 insertions(+)
5	0	drivers/dma/plx_dma.c
```

Kernel tree untouched: `git status --short -- drivers/dma/plx_dma.c`
empty and `git diff -- drivers/dma/plx_dma.c` empty (pre-existing
unrelated modifications elsewhere in the tree were not touched).
No build/run, no commit/push, no writes outside
`patches/plx-dma-bar-fix.patch`, this report, and
`artifacts/tmp-plx/` scratch.
