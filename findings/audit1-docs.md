# AUDIT 1 — Docs, secrets, project-rule compliance (Auditor 4)

- Date: 2026-12-09. HEAD: `3d1f0a6` ("kproof: f2fs evict BUG fix, vendored repro, QEMU CI harness").
- Scope read: all tracked files (`git ls-files`, 44 files). `linux/` and `artifacts/` contents
  skipped per instructions (`artifacts/` exists and is git-ignored; `linux/` exists and is git-ignored).
  Separate dirs outside `D:\bugs-in-linux` were not read, written, or copied from; no tracked file
  references them.
- Methods: `git grep` pattern scans, `git log --format`, `git history -G` secret scan,
  `git check-ignore -v`, `git ls-files`, direct file reads. No file other than this report was written.

## Verdict: FIX-FIRST

No secrets found and the core identity/license-exception paperwork is mostly right — but the
README describes a state HEAD has already left behind, points at a non-existent audit file,
presents an archived ioat e-mail as "the exact e-mail to send", and the license version claimed
in the README does not match the license claimed in every script header. Docs that misidentify
the current submission are not shippable.

---

## BLOCKER

### B1. `report/` still presents the ARCHIVED ioat submission as the current deliverable; there is no f2fs report e-mail

- `README.md:46-47`: patch "and a plain-text, maintainer-addressed report/patch email in `report/`".
- `README.md:57`: "`report/` | the exact e-mail to send to the maintainers" (singular, present tense).
- The only tracked file in `report/` is `report/ioat-pci-probe-email.txt:27-31` — the archived ioat
  candidate, citing the OLD ioat CI run `.../actions/runs/48327644004`.
- The current submission per HEAD is `patches/f2fs-evict-fix.patch` + `ci/README.md:6-19`, and no
  f2fs report e-mail exists anywhere tracked (no `report/*f2fs*`).
- Credit where due: archiving the ioat *patch* is clean — it was moved to
  `patches/archive/ioat-probe-fix.patch` in `3d1f0a6`, and both consumers glob top-level only
  (`ci/scripts/build-kernel.sh:30` `"$PATCH_DIR"/*.patch`, `.github/workflows/kproof-verify.yml:75`
  `for p in patches/*.patch`), so the archive cannot pollute the patched CI job. The e-mail was
  simply forgotten in the same move.

**Demanded fix:** create the f2fs report e-mail (after the f2fs CI run actually passes — see B2),
or move `report/ioat-pci-probe-email.txt` under an archive location / banner it "ARCHIVED —
superseded, not the current submission", and rewrite `README.md:46-47,57` to state plainly which
e-mail (if any) is current. A reader following the README today sends the wrong patch e-mail.

### B2. README "Current status" is stale vs HEAD, and `findings/AUDIT.md` does not exist

- `README.md:50`: "See `findings/AUDIT.md`" — no such file (`git ls-files findings/` = 30 files,
  none named `AUDIT.md`; path test = absent). The unconditional process claim at `README.md:48-50`
  ("attacked … for at least 3 fix/audit loops before anything is called done") is evidenced nowhere
  in the tree.
- `README.md:64-69`: "Fresh hunt in progress (2026-12-09): 12 parallel agents are scanning… The
  verified bug … will be recorded here … as soon as the winning candidate passes end-to-end."
  Frozen pre-selection prose. HEAD (`3d1f0a6`, 22:17) post-dates the README commit (`10aca8a`,
  21:59) and already selects f2fs: `patches/f2fs-evict-fix.patch`, `ci/README.md:6-19`,
  `.github/workflows/kproof-verify.yml:1-14`. Yet the README status never mentions f2fs, and no
  f2fs CI run link exists anywhere tracked — `ci/README.md:58-63` honestly lists first-run
  assumptions still to validate. So "proof" for the current bug is, as of HEAD, asserted by the
  harness design, not evidenced by a run.

**Demanded fix:** rewrite `README.md:64-69` to name the actual current candidate (f2fs evict),
state explicitly whether a CI run has passed and link it (new run id, not the ioat one), or state
"not yet run". Create `findings/AUDIT.md` as the audit index the README promises, or delete the
`README.md:50` claim. Do not leave a status section describing a hunt HEAD already concluded.

---

## MAJOR

### M1. README inverts the author/legal-name rule

- `README.md:7`: "**Author: Vaibhav Agarwal** (legal name: Vaibhav)" — exactly backwards vs the
  project rule (Author: Vaibhav; legal name: Vaibhav Agarwal), and inconsistent with the same
  file's `README.md:77` "Copyright © 2026 Vaibhav (kproof)".

**Demanded fix:** `README.md:7` → "Author: Vaibhav (legal name: Vaibhav Agarwal)".
Everything else identity-wise checks out (see PASS section) — this line is the lone inversion.

### M2. License version claimed in README ("GPL-3.0") contradicts every SPDX header ("GPL-3.0-or-later")

- `README.md:79-81`: project code under "GNU General Public License v3.0", `LICENSE` = GPL-3.0 text.
- Headers say **or-later**: `.github/workflows/kproof-verify.yml:13`, `ci/README.md:3`,
  `ci/scripts/build-kernel.sh:2`, `ci/scripts/check-log.sh:2`, `ci/scripts/make-initramfs.sh:2,71`,
  `ci/scripts/repro-f2fs.sh:2`, `ci/scripts/run-qemu.sh:2` — all `GPL-3.0-or-later`.
"Or later" is a materially wider grant than the stated default. One of the two statements is wrong.

**Demanded fix:** pick one truth. Either change all headers to `GPL-3.0-only` to match the
README/LICENSE rule, or amend `README.md:75-81` to declare GPL-3.0-or-later as the project
license everywhere. Do not ship with both.

### M3. Vendored `ci/repro/f2fs-repro.c` has good provenance notes but no whole-file license, while README sweeps it into GPL-3

- Provenance present and adequate as far as it goes: `ci/repro/f2fs-repro.c:1-10` (extid
  `5c81eb8c0a380fa578b5`, syzkaller bug id, download date 2026-12-09, ReproC hash, "autogenerated
  by syzkaller"), and the derived-from-zlib `puff` chunk retains its required notice at
  `ci/repro/f2fs-repro.c:167-185` (Mark Adler copyright + 3-clause terms; the e-mail there is the
  upstream notice author's published address, retained as the notice requires — not a leaked secret).
- Missing: no SPDX line, no copyright/license statement for the syzkaller-autogenerated body as a
  whole, and no redistribution basis stated. Meanwhile `README.md:79` blanket-claims "This
  project's own code, scripts and documentation are licensed under GPL-3.0" — which either
  mis-licences vendored syzbot/zlib-derived code or is silently false for this 128,614-byte file
  (2,260 lines, the largest tracked file). The embedded crafted f2fs image (`\x..` escapes) is
  explained at `ci/repro/f2fs-repro.c:6` and is not a secret, but no checksum of the file/image
  is recorded anywhere.

**Demanded fix:** add a header block to `ci/repro/f2fs-repro.c` stating: vendored verbatim from
the cited syzbot URL (keep lines 1-10), the license terms under which syzkaller reproducers may
be redistributed (cite them), which parts are zlib-derived (already marked), and an explicit
carve-out from the project's GPL-3 claim in `README.md:79-87` (same mechanism already used for
the kernel patch). Record a SHA-256 of the vendored file / embedded image. Keep the puff notice.

### M4. `.gitignore` does not cover the artifacts `ci/README.md` tells you to create in-tree

- `.gitignore:1-6` covers only `/linux/`, `/artifacts/`, `*.log`.
  `*.log` **does** cover `qemu-debug.log` / `serial.log` anywhere (verified `git check-ignore -v`) — that part is fine.
- Verified NOT ignored: `vmlinux`, `bzImage`, `build/…`, `initramfs.cpio.gz`, `.config`,
  `f2fs-repro` (binary), `tmp-patch.patch` (`git check-ignore` exit 1, no match).
- `ci/README.md:47-49` instructs local runs with `BUILD_DIR=$PWD/build`,
  `INITRAMFS_DIR=$PWD/initramfs`, `INITRAMFS_IMAGE=$PWD/initramfs.cpio.gz`,
  `REPRO_BINARY=$PWD/f2fs-repro` — i.e. following the docs litters the repo root with multi-MB
  build outputs one `git add .` away from a polluted (or huge) commit.

**Demanded fix:** add to `.gitignore`: `/build/`, `/initramfs/`, `/initramfs.cpio.gz`, `/vmlinux`,
`/bzImage`, `/.config`, `/f2fs-repro`, `/tmp-patch*` (and consider `.env`, `*.key`, `*.pem` as
cheap secret-tripwires). Keep `*.log`, `/linux/`, `/artifacts/`.

### M5. Stale archived-patch paths in README and findings

- `README.md:73`: archived at "`patches/ioat-probe-fix.patch`" — actual path is
  `patches/archive/ioat-probe-fix.patch` (moved in `3d1f0a6`); the cited path does not exist.
- `findings/ioat-probe.md:129`: "same kernel + `patches/ioat-probe-fix.patch`" — same stale path.

**Demanded fix:** update both to `patches/archive/ioat-probe-fix.patch`
(`findings/ioat-probe.md:130`'s `report/ioat-pci-probe-email.txt` path is still correct).

---

## MINOR

### m1. Copyright line lives only in README, never in LICENSE or findings

`README.md:77` carries the exact required string "Copyright © 2026 Vaibhav (kproof)"; `LICENSE:4`
is solely the FSF's 2007 notice (correct — GPL text must stay verbatim, `LICENSE:5-6`, so do NOT
edit the license text). But none of the 30 `findings/*.md` files and not `README.md`'s own header
carry SPDX/copyright lines, despite `README.md:79` licensing "documentation" under GPL-3.0.
`findings/kernel-reporting-guidelines.md:1-10` is a condensation of kernel docs (sources cited —
good) with no license header at all, yet is swept into the same blanket claim.
**Fix:** rely on per-file headers for code (done except M3) and either header the findings/docs
or explicitly scope the `README.md:79` claim; leave `LICENSE` verbatim.

### m2. Host absolute paths `D:\bugs-in-linux\linux` baked into findings (19 lines)

Examples: `findings/f2fs-evict.md:7`, `findings/fresh-btrfs.md:4,6`, `findings/ioat-probe.md:5`,
`findings/fresh-erofs.md:3`. Not credentials (no `C:\Users\<name>` anywhere tracked — checked),
but non-portable host-layout leakage in otherwise public-facing reports.
**Fix:** replace with relative `linux/` + pinned SHA (several files already give the SHA).

### m3. `ci/README.md` drifts from the scripts/workflow it describes

- `ci/README.md:38-39` "Each job takes ~10–15 min" vs `kproof-verify.yml:31` job timeout 150 min
  and `:93` build-step timeout 120 min — an unverified, optimistic estimate with no badge/run link.
- `ci/README.md:27` lists only `F2FS_FS, F2FS_CHECK_FS, F2FS_FAULT_INJECTION, OVERLAY_FS,
  BLK_DEV_LOOP`; `ci/scripts/build-kernel.sh:51-66` also enables `MODULES, TMPFS, DEVTMPFS` and
  disables `DEBUG_INFO_BTF*, WERROR, MODULE_SIG*`.
**Fix:** sync the config list; replace the duration claim with the timeouts or a measured figure
tied to a run link. (Accurate parts, for the record: pinned ref `36727e33dc6a` at
`ci/README.md:33` matches `kproof-verify.yml:62`; `-cpu max`/512M/`-nic none`/`-d int,guest_errors,in_asm`
at `ci/README.md:30` match `ci/scripts/run-qemu.sh:33-45`; 3×30s + watchdog matches
`ci/scripts/repro-f2fs.sh:20-22`.)

### m4. Findings sprawl: 30 reports, no index, mixed eras/naming

`findings/` holds 30 files (`*-hunt.md`, `fresh-*.md`, one-off names) with no index — the promised
`findings/AUDIT.md` (B2) is presumably meant to be it. No tracked junk: working tree clean,
the only ignored paths are `linux/` and `artifacts/`, and no `*.log`/`vmlinux`/`tmp-patch` is tracked.
**Fix:** add the index (B2) tabling each file's status (current / superseded / archived), so the
ioat-era and fresh-hunt files stop reading as equally current.

### m5. Old project name survives only in git history (tracked tree is clean)

Zero tracked hits for `kernel-bug-hunt` (verified `git grep` exit 1). Rename commit `10aca8a`
correctly rewrote the two CI links (`findings/ioat-probe.md:124`, `report/ioat-pci-probe-email.txt:31`)
to `github.com/thisisforlearn/kproof/…`, and HEAD renamed `.github/workflows/kernel-qemu.yml` →
`kproof-verify.yml`. What remains is history: commit `21cad7f` subject "Kernel bug hunt: …" and the
pre-rename workflow name — unavoidable without history rewriting, and no tracked URL relies on a
GitHub rename redirect (all tracked repo URLs are `…/kproof`, matching both configured remotes).
Whether the old run URL `48327644004` still resolves under the new repo name was not fetch-verified
in this audit (no network use); treat the ioat "VERIFIED" claims at `findings/ioat-probe.md:122-124`
as plausible-but-unrechecked, not as broken.

---

## PASS — checked and compliant

- **Secrets: none found.** `git grep` (tracked tree) for `ghp_/gho_/ghu_/ghs_/ghr_/glpat-`,
  `BEGIN … PRIVATE KEY`, `AKIA…`, `xox[bpas]-`, `AIza`, `sk-…`, `gotify`, `Bearer …`,
  `password[:=]`, `api[_-]?key[:=]`, `secret[:=]` → zero hits. Same patterns over full history
  (`git log --all -p -G …`) → zero hits. Workflow uses no `secrets.*` and runs with
  `permissions: contents: read` (`kproof-verify.yml:24-25`). The only long-token strings in-tree
  are public identifiers — pinned kernel SHA (`kproof-verify.yml:62`), lore Message-IDs, syzbot
  extids/hashes — plus the explained `\x..` embedded fs image in the vendored repro (M3), which
  is payload data, not a credential. **Masked-hit list: empty — nothing to mask.** The three
  Proton addresses in-tree are the author's own published contacts required by project rules,
  intentionally printed (`README.md:20-21,29-30,91`); third-party addresses in findings are
  public lore Message-IDs, not author credentials.
- **Identity (except M1):** all 10 commits authored AND committed by
  `Vaibhav Agarwal <contectforbusiness@proton.me>` (`git log --format='%an <%ae> %cn <%ce>'`),
  consistently spelled across commits, patches and README — including the unusual `contect`
  spelling, which matches the mandated identity string exactly everywhere it appears, so it is
  not a docs typo. Profile links correct: GitHub `github.com/thisisforlearn` (`README.md:9`),
  GitLab `gitlab.com/neko-meow` (`README.md:10`), Hugging Face `huggingface.co/neko-i-am-a-cat`
  (`README.md:11`). Official-places list correct and in mandated order/priority
  (`README.md:15-21`: GitHub primary/most-up-to-date, GitLab mirror with "GitHub wins",
  e-mail a. `nekomeowpurr@proton.me` b. `nekosite@proton.me` backup); commit rules correct
  (`README.md:25-32`: GitHub PR/fork or e-mail at those addresses; suggestions by e-mail).
  Local remotes `origin` (GitHub `…/thisisforlearn/kproof`) and `gitlab` (`…/neko-meow/kproof`)
  both sit at HEAD `3d1f0a6` (`0 0` divergence) — mirror claim consistent with local state.
- **License exception (kernel patch): documented deliberately, not accidental.**
  `README.md:83-87` explicitly carves `patches/` out to GPL-2.0 with the unmergeability rationale.
  Neither kernel patch claims GPL-3 or carries SPDX: `patches/f2fs-evict-fix.patch:25` and
  `patches/archive/ioat-probe-fix.patch:21` both end `Signed-off-by: Vaibhav Agarwal
  <contectforbusiness@proton.me>` (correct name/e-mail format), with proper `Reported-by:`/
  `Closes:` trailers. `LICENSE` is a complete, verbatim GPL-3.0 text (674 lines, §§0–17).
- **CI script headers (except M2's version word):** every `ci/scripts/*.sh`, the workflow, and
  `ci/README.md` carry SPDX + "Copyright (C) 2026 Vaibhav (kproof)" (file:line list in M2);
  `ci/scripts/make-initramfs.sh:71-72` even headers the generated `/init`. Sole header-less
  code file is the vendored repro (M3).
- **Tree hygiene (tracked):** `git status` clean; ignored = only `linux/`, `artifacts/`;
  `.gitignore:2,5-6` correctly keeps the kernel snapshot and all `*.log` (incl. `qemu-debug.log`)
  out of commits. No tracked file should be untracked on secrets grounds. (Ignore-list gaps are M4.)

---

## Required fixes before SHIP (summary)

1. B1: give `report/` a current-submission e-mail or archive/banner the ioat one; fix README wording.
2. B2: rewrite README current-status to f2fs reality + real (or explicitly absent) CI evidence; create or un-promise `findings/AUDIT.md`.
3. M1: un-invert `README.md:7`. M2: unify GPL-3.0 vs GPL-3.0-or-later. M3: vendored-repro license carve-out + checksum.
4. M4: extend `.gitignore`. M5/m2/m3: fix stale paths, absolute host paths, ci/README drift.
5. Re-audit after fixes; do not call the f2fs bug "proven" in docs until a linked CI run passes both matrix jobs.
