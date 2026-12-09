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

Fresh hunt complete (2026-12-09). The chosen bug is the
`f2fs_evict_inode` BUG_ON (syzbot extid `5c81eb8c0a380fa578b5`); the fix
patch is at `patches/f2fs-evict-fix.patch` and the submission e-mail
draft is at `report/f2fs-evict-email.txt`. The patch itself is verified
(applies cleanly, `checkpatch --strict` 0 errors, `git send-email`
dry-run clean, three audit rounds in `findings/AUDIT.md`). Our QEMU
harness builds the pinned kernel, arms f2fs fault injection and boots
the syzbot image cleanly (latest run
https://github.com/thisisforlearn/kproof/actions/runs/48382701675),
but does **not** reproduce the BUG in-guest: on this corrupted image
every eviction path sync-heals or stop-checkpoints before a dirty
inode can strand (root creates fail E2BIG; see `findings/AUDIT.md`).
Reproduction evidence for the bug itself is syzbot's (still crashing
on master, 2026-12-09); the harness is a regression test, not yet a
reproducer. Audit loops are recorded in `findings/AUDIT.md`.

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
