# kproof

Find a **real** Linux kernel bug, prove it end-to-end in a QEMU guest on
GitHub Actions (baseline kernel crashes, patched kernel does not), and ship
a maintainer-ready fix patch + plain-text report email.

**Author: Vaibhav (Vaibhav Agarwal)**

- GitHub: https://github.com/thisisforlearn
- GitLab: https://gitlab.com/neko-meow
- Hugging Face: https://huggingface.co/neko-i-am-a-cat

## Official places where the code is available

1. **GitHub** — https://github.com/thisisforlearn/kproof
   *(primary source; the most up-to-date version is always here)*
2. **GitLab** — https://gitlab.com/neko-meow/kproof
   *(mirror of the GitHub repository; if the two ever differ, GitHub wins)*
3. **By e-mail request**, in priority order:
   - a. nekomeowpurr@proton.me
   - b. nekosite@proton.me (backup)

## Contributing / committing code

Code can be committed by using the official project links in this README:

1. **GitHub** — https://github.com/thisisforlearn/kproof (open a pull request, or push to your fork and link it)
2. **By e-mail**, in priority order:
   - a. nekomeowpurr@proton.me
   - b. nekosite@proton.me (backup)

Suggestions for the project are also welcome by e-mail at the addresses above.

## How kproof works

1. **Hunt** — many parallel sub-agents scan disjoint kernel subsystems
   (read-only) and the syzbot dashboard for real, still-open bugs with
   reproducers and no fix posted yet. See `findings/`.
2. **Verify statically** — exact `file:line`, root cause from the call path,
   and a check that no patch already exists upstream.
3. **Reproduce end-to-end** — GitHub Actions builds the pinned mainline
   kernel, boots it in QEMU with a minimal initramfs, and runs a guest
   reproducer. The baseline job *must* crash with the bug's signature;
   the patched job *must* run clean (no BUG/panic, with the fix warning
   required). See `.github/workflows/` and `ci/`.
4. **Fix + report** — a minimal, checkpatch-clean kernel patch in
   `patches/` and a plain-text, maintainer-addressed report/patch email
   that will be added under `report/` once CI is green (created after
   green CI; currently only the archived previous candidate exists under
   `report/archive/`, and no current e-mail exists yet), ready to send
   with `git send-email` once it exists.
5. **Audit** — the patch, CI harness, guest reproducer and docs are attacked
   by independent auditor agents (brutal, unbiased prompts) for at least
   3 fix/audit loops before anything is called done. See `findings/AUDIT.md`.

## Repository layout

| Path | What it is |
|---|---|
| `patches/` | the kernel fix patch (format-patch style, with commit message) |
| `report/archive/` | archived previous-candidate e-mail (`ioat-pci-probe-email.txt`); the current f2fs report e-mail will be added under `report/` after a green CI run |
| `.github/workflows/` | GitHub Actions: build kernel + QEMU repro (baseline vs patched) |
| `ci/scripts/` | build, initramfs, QEMU runner, guest reproducer, log checker |
| `ci/README.md` | how the CI harness works and what pass/fail means |
| `findings/` | sub-agent reports: hunt results, root-cause analyses, audits |
| `linux/` | local mainline checkout used for reading code — **git-ignored, never committed** |

## Current status

Fresh hunt complete (2026-12-09). Two submission-ready fixes live in
this repo: (1) the `f2fs_evict_inode` BUG_ON fix
(`patches/f2fs-evict-fix.patch`, e-mail draft
`report/f2fs-evict-email.txt`) — patch-verified by three audit
rounds, sent by the author and awaiting maintainer review; our QEMU
harness builds/mounts/arms but does not reproduce that BUG in-guest
(see `findings/AUDIT.md` for the evidence/limitation). (2) The
`intel-qep` non-memory BAR 0 fix (`patches/intel-qep-bar-fix.patch`,
e-mail draft `report/intel-qep-email.txt`) — **verified end-to-end
in QEMU, both legs green**: baseline page-faults in
`intel_qep_probe` (CR2=0x101f0) when force-bound to an I/O-port-BAR
device, patched kernel rejects it with `-ENODEV`
(https://github.com/thisisforlearn/kproof/actions/runs/48394127917).
A third fix of the same BAR class, `intel-ish`
(`patches/intel-ish-bar-fix.patch`, draft
`report/intel-ish-email.txt`), is likewise **verified green
end-to-end** (run 48752598298: baseline `#PF` in
`ish_hw_start`, CR2=0x1c038; patched rejects `-ENODEV`).
The sibling m_can_pci/dw_mmc_pci fixes are archived in
`patches/archive/` — their probes exit before any BAR access
on a foreign bind, so no baseline fault is reachable there.
Three further fixes are likewise **verified green end-to-end**
(run 48776777043, all 8 legs pass): `sbitmap` batch/shallow
[KUnit series], `selinux` policydb leak, and `gfs2` lf_depth
validation, plus `jffs2` INO_STATE_CLEARING handling — patches in
`patches/`, e-mail drafts in `report/` (sbitmap-email.txt is a
series reference; send the two patch files). Two more BAR-class
fixes are likewise **verified green end-to-end** (run 48821571666,
12/12 legs incl. all regressions above): `plx_dma`
(`patches/plx-dma-bar-fix.patch`, draft `report/plx-dma-email.txt` —
baseline binds on an I/O-port BAR0 then faults on unbind in
`__plx_dma_stop`, CR2=0x1c238; patched rejects `-ENODEV` in probe)
and `gpio-merrifield`
(`patches/gpio-merrifield-bar-fix.patch`, draft
`report/gpio-merrifield-email.txt` — baseline faults in
`mrfld_gpio_probe` on an I/O-port BAR1, CR2=0x103f6; patched
rejects `-ENODEV` for both BARs). Duplicate checks on lore for
both were clean (2026-12-11). The 8139too Config1
one-line fix is patch-verified but has no guest proof (stock QEMU
rtl8139 rev 0x20 never reaches the buggy branch — see
`findings3/fix-8139too-harness.md`). Audit loops are recorded in
`findings/AUDIT.md`.

An earlier candidate (an `ioat_pci_probe` I/O-port BAR0 fault) was fully
verified in a previous run and is archived under `findings/ioat-probe.md`,
`patches/archive/ioat-probe-fix.patch` and
`report/archive/ioat-pci-probe-email.txt` (archived previous candidate)
for reference.

## License

Copyright © 2026 Vaibhav (kproof)

This project's own code, scripts and documentation are licensed under
**GPL-3.0-or-later** (GNU General Public License v3.0 or later) — see
`LICENSE` or https://www.gnu.org/licenses/gpl-3.0.en.html

One deliberate exception, with a valid reason: the kernel patch in
`patches/` modifies the Linux kernel and therefore **must** remain under
the kernel's own license (GPL-2.0). Re-licensing a kernel patch under
GPL-3.0 would make it unmergeable upstream, so the differentiation is
intentional and required by upstream rules.

Vendored material is likewise not claimed as original project code:
the syzbot-autogenerated reproducer in `ci/repro/` is carried as
downloaded (its header records provenance, the upstream file SHA-256,
and the local modifications) and its `puff` portions retain the zlib
notice in that file.

Kernel submissions from this project are signed:

    Signed-off-by: Vaibhav Agarwal <contectforbusiness@proton.me>
