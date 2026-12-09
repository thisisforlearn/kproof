# AUDIT 2 — Docs, secrets, compliance (Auditor 2-D, round 2)

- Date: 2026-12-09. HEAD: `c0ff207` ("kproof: patch v3 headers/alignment, checkpatch from kernel tree").
  Prior round: `findings/audit1-docs.md`; fix claims: `findings/fix-docs.md`, `findings/fix2-patch.md`,
  `findings/fix2-workflow.md`, `findings/fix-repro-opts.md`.
- Scope read: `README.md`, `ci/README.md`, `.gitignore`, `.gitattributes`, `LICENSE`,
  `.github/workflows/kproof-verify.yml`, all `ci/scripts/*`, `ci/repro/f2fs-repro.c` (header + fault-append
  + puff notice), `patches/f2fs-evict-fix.patch`, `patches/archive/ioat-probe-fix.patch`,
  `report/archive/ioat-pci-probe-email.txt`, `git log`/`git ls-files`/`git check-ignore`.
  `linux/` snapshot and `artifacts/` contents skipped per instructions. No network secret fetched;
  one public run page fetched (see B1). Only this file written.

## Verdict: FIX-FIRST (do not ship / do not call done)

Round-1 core fixes mostly landed (author line, GPL-3.0-or-later unification, checker/timeout/config
signatures in `ci/README.md`, archive moves, repo-relative current docs, exact `From:`/`Signed-off-by:`).
But the armed-repro wave (`86373a0`) inverted the fault-injection documentation: the docs still say
"no fault-injection option / not exercised / do not chase it" while the repro now arms it at mount.
`findings/AUDIT.md` is still absent while README claims audit state is "recorded" there, and the
"pending" CI status hides a real in-progress run on HEAD. No secrets found.

---

## BLOCKER

### B1. `findings/AUDIT.md` still absent; README status is stale against a real, linked-elsewhere run

- `README.md:51` "See `findings/AUDIT.md`"; `README.md:70-71` "pending — see `findings/AUDIT.md`.
  Audit loops are in progress/completed as recorded in `findings/AUDIT.md`."
- Path test: `findings/AUDIT.md` absent, not in `git ls-files` (49 tracked files, HEAD `c0ff207`).
  `findings/fix-docs.md:149-153` admits creation was deferred to the main agent at loop end.
- Meanwhile a real run exists at audit time: fetch of
  `https://github.com/thisisforlearn/kproof/actions/runs/48363231509` shows
  "kproof kernel verify #3", commit `c0ff207` (= HEAD), manually triggered 2026-12-09 17:34,
  **Status: In progress, 0/2 jobs completed**. No tracked file mentions `48363231509`
  (grep: zero hits; findings mention only older runs `48327644004`, `48353648512`, `48360762419`).

Classification: **Blocker for ship/done, expected-absent until loop end — but the present-tense
README claims are false today.** "Pending" is accurate only in the narrow sense "not yet green";
it is inaccurate as "no run / see AUDIT.md". LINK the run now, before green, with its live status:
that is strictly more truthful and costs nothing (a red/in-progress link cannot be mistaken for
green evidence if labelled). Do not wait for green to link it; do not link it as proof until
both matrix jobs pass.

**Demanded fix:** (a) create `findings/AUDIT.md` at loop end as the index README:51 promises
(round-1 B2 still open), recording loop count/outcomes, host-path disposition (`fix-docs.md:133-138`),
the stale-path erratum for `findings/ioat-probe.md:129-130` (see m1), and per-file status
(current/superseded/archived); (b) until then rewrite `README.md:67-71` to link run `48363231509`
with live status/date/commit and delete "as recorded in AUDIT.md" or mark AUDIT.md "to be created
at loop end". After the run finishes, update status to its actual conclusion — never leave
"pending" pointing at a finished run.

### B2. Fault-injection documentation inverted after the armed repro (`86373a0`) — docs say not exercised, code exercises it

Current code (truth):

- `ci/repro/f2fs-repro.c:608-617`: `syz_mount_image()` f2fs branch appends
  `,fault_injection=174,fault_type=3931788` (bounded append) before `mount()`.
- `ci/repro/f2fs-repro.c:8-11` header accurately describes this local modification
  (rate 174, type `0x3bfe8c`, truncated-at-NUL vendored blob).
- `findings/fix-repro-opts.md:314-330` documents the evidence and run gates.

Stale docs claiming the opposite:

- `ci/README.md:23-30`: "contains no textual overlayfs mount and no fault-injection mount option.
  `OVERLAY_FS` and `F2FS_FAULT_INJECTION` therefore stay built-in only as cheap insurance …
  not required for, and are not exercised by, this vendored repro — do not chase
  overlay/fault-injection interactions".
- `ci/README.md:43` (Pieces, repro row): "no overlayfs mount, no fault-injection mount option".
- `ci/README.md:44` (build row): "fault-injection/overlay kept built-in as cheap insurance only".
- `ci/README.md:119-121` (assumption 5): same insurance-only claim.
- `ci/README.md:97-101` (assumption 1): calls it "the exact 2026-08-07 crash repro" — no longer
  exact for mount opts after the armed append.
- `.github/workflows/kproof-verify.yml:13-17` header: "does not … pass a `fault_injection=`
  option today; those built-ins are cheap insurance".
- `ci/scripts/build-kernel.sh:56-63` comment: "the vendored repro text contains no …
  fault-injection mount option, so neither … is claimed load-bearing".

The overlayfs half of these sentences remains true (still no overlay mount in the vendored
minimal repro — cf. `fix-repro-opts.md:51-55`); the fault-injection half is now false. A debugger
following `ci/README.md:29-30` is actively told not to chase the mechanism the harness depends on.

**Demanded fix:** split every such sentence: FAULT INJECTION — now armed by the local repro
modification (`fault_injection=174,fault_type=3931788`, `f2fs-repro.c:608-617`), `F2FS_FAULT_INJECTION=y`
is load-bearing, expected serial evidence `build fault injection rate: 174` / `type: 0x3bfe8c`;
OVERLAYFS — still not mounted/exercised, `OVERLAY_FS=y` remains insurance only. Apply identically
to `ci/README.md:23-30,43,44,97-101,119-121`, workflow header `:13-17`, and `build-kernel.sh:56-63`.
Also state in `ci/README.md` that the repro is vendored-plus-local-modification, not verbatim
("exact" deleted).

---

## MAJOR

### M1. `.gitignore` still misses artifacts the local-run docs create in-tree (round-1 M4 partially unfixed)

- `.gitignore:2,5-12` covers `/linux/`, `/artifacts/`, `*.log`, `/build/`, `/vmlinux`,
  `/initramfs.cpio.gz`, `/f2fs-repro`. Verified via `git check-ignore -v`: `build/x`, `vmlinux`,
  `initramfs.cpio.gz`, `f2fs-repro`, `serial.log`, `qemu-debug.log` (`*.log` ✓ covers
  `qemu-debug.log`), `checkpatch.log`, `artifacts/x`, `build/arch/.../bzImage` — all ignored.
- Verified NOT ignored: `initramfs/x`, `initramfs/bin/busybox`, `ci/repro/f2fs-repro`,
  `tmp-patch.patch`, `.config` (repo root), `bzImage` (repo root), `.env`, `x.key`, `x.pem`.
- `ci/README.md:69` instructs `INITRAMFS_DIR=$PWD/initramfs` — the staging dir the docs create
  is precisely the one not ignored (round-1 demanded `/initramfs/`; `fix-docs.md:127-131` added
  only `/build/`, `/vmlinux`, `/initramfs.cpio.gz`, `/f2fs-repro`). One `git add .` after a local
  run commits a busybox copy + staged tree.

**Demanded fix:** add `/initramfs/`, `/tmp-patch*`, `/.config` (root; build-dir `.config` is
already under `/build/`), `/bzImage`, and unanchor or extend the repro rule (e.g. `f2fs-repro`
binary name, being careful not to ignore `ci/repro/f2fs-repro.c` — pattern `f2fs-repro` without
extension or explicit `ci/repro/f2fs-repro`). Add cheap secret tripwires `.env`, `*.key`, `*.pem`
(round-1 suggestion, still absent). Nothing tracked belongs in `.gitignore` instead: tracked tree
contains no logs/binaries/config (scan clean), `artifacts/`+`linux/` correctly ignored.

### M2. README step 4 still presents a current report e-mail that does not exist (round-1 B1 residue)

- `README.md:45-48`: "a plain-text, maintainer-addressed report/patch email in `report/`
  (the previous candidate's e-mail is archived under `report/archive/`), ready to send with
  `git send-email`."
- Reality: `report/` contains only `report/archive/ioat-pci-probe-email.txt`;
  no f2fs e-mail exists (by design until green CI — `fix-docs.md:142-145`).
  `README.md:58` (layout row) and `:73-77` state this correctly; step 4 contradicts them
  in present tense ("email in `report/` … ready to send" — there is none to send).

**Demanded fix:** rewrite step 4 to future/archive truth, e.g. "…under `report/` once CI is
green (currently only the archived previous candidate under `report/archive/`; no current
e-mail exists yet)". Keep layout row `:58` as is. Not a blocker while green CI is pending —
but the wording must not let a reader `git send-email` the archived ioat mail as the f2fs fix.

### M3. Vendored repro license: round-1 M3 fix was one prose line; carve-out, SPDX and checksum still missing

- Present and accurate: provenance `ci/repro/f2fs-repro.c:1-7` (extid, URL, date, hash),
  modification note `:8-11` (see B2), license prose `:12`
  ("License: GPL-3.0-or-later (project license; see LICENSE). Autogenerated … as downloaded"),
  and the retained puff/zlib notice `:172-190` (Mark Adler copyright + 3 clauses; the address
  there is the upstream notice author's published address, retained as required — not a leak).
- Missing vs round-1 M3 demands: no `SPDX-License-Identifier:` line and no project copyright
  line in the file; no redistribution-basis citation for syzkaller-autogenerated reproducers;
  no SHA-256 of the vendored file/embedded image recorded anywhere tracked (grep `sha256`:
  only `audit1-docs.md:106` demanding it and `fix-docs.md`); and `README.md:83-85` still
  blanket-claims "This project's own code, scripts and documentation are licensed under
  GPL-3.0-or-later" with no carve-out paragraph for vendored code (the carve-out mechanism
  exists for kernel patches at `README.md:87-91` but was not extended here). Applying
  GPL-3.0-or-later by prose to autogenerated syzbot code + zlib-derived `puff` code
  (`:172-192`) without stating the basis remains exactly the round-1 defect.

**Demanded fix:** add to `f2fs-repro.c` header: SPDX/project copyright as appropriate for
project-added parts, explicit "vendored + locally modified (see :8-11); puff portions retain
zlib notice below", cited redistribution basis, and the file SHA-256; add one README sentence
carving vendored repro code out of the blanket GPL-3.0-or-later claim (mirroring `:87-91`).
Keep `:1-11` provenance and `:172-190` puff notice. Kernel patches themselves: PASS — neither
`patches/f2fs-evict-fix.patch` nor the archive patch claims GPL-3/SPDX, so nothing in the
patch files contradicts the `README.md:87-91` GPL-2.0 exception.

### M4. `ci/README.md` Pieces/config list still drifts from `build-kernel.sh` (round-1 m3 residue)

- `ci/README.md:44` lists built-ins `F2FS_FS, F2FS_CHECK_FS, F2FS_FAULT_INJECTION, OVERLAY_FS,
  BLK_DEV_LOOP, TMPFS, DEVTMPFS`. Actual `ci/scripts/build-kernel.sh:64-80` also enables
  `F2FS_FS_XATTR, F2FS_FS_POSIX_ACL, DEBUG_INFO_NONE`, disables
  `DEBUG_INFO_BTF, DEBUG_INFO_BTF_MODULES, WERROR, MODULE_SIG, MODULE_SIG_ALL, MODULE_SIG_FORCE`,
  and `:85` sets `BLK_DEV_LOOP_MIN_COUNT=8` (asserted `=8` at `:102-105`; exact-`=y` assert
  list `:92-95` includes XATTR/POSIX_ACL/DEBUG_INFO_NONE). Round-1 m3 asked to sync this list;
  `fix-docs.md:86-90` claimed the row was synced, but XATTR/POSIX_ACL/DEBUG_INFO_NONE/MIN_COUNT
  are still absent.
- `ci/README.md:103` "(`BLK_DEV_LOOP_MIN_COUNT` at least 6)" — true (8 ≥ 6) but understates the
  enforced exact value; a mover to `=6` would still pass the docs and fail the script assert.

**Demanded fix:** sync `:44` to the full enable/disable/set-val list at `build-kernel.sh:64-85`
(or replace the enumeration with "see build-kernel.sh config block" + a faithful summary),
correct B2's insurance wording there, and state `MIN_COUNT=8` exactly at `:103`.

### M5. `ci/README.md` assumption 2 claims a `timeout` applet the driver deliberately does not use

- `ci/README.md:103-105`: "the guest busybox provides `setsid`/`timeout`/`kill` for bounded,
  group-killed iterations".
- Truth: `ci/scripts/repro-f2fs.sh:16-17` "BusyBox `timeout` is deliberately NOT used":
  bounded runs use `setsid` + background `kill -9` (`:186-188`);
  `ci/scripts/make-initramfs.sh:84-87,98` requires applets *without* `timeout`
  ("timeout is deliberately NOT used by the driver … not required"), symlinking it only as a
  harmless extra (`:127`). `ci/README.md:86-89` (setsid note) is correct; assumption 2 contradicts it.

**Demanded fix:** change `:104` to `setsid`/`kill` (group-kill), note `timeout` is symlinked
but unused/not required. Same fix in any restatement of the `fix-docs.md:114` list if quoted.

---

## MINOR

### m1. Archived ioat paths still stale inside the historical findings file

`findings/ioat-probe.md:129` cites `` `patches/ioat-probe-fix.patch` `` and `:130` cites
`` `report/ioat-pci-probe-email.txt` `` — both moved (README `:75-76` now correct:
`patches/archive/…`, `report/archive/…`). `fix-docs.md:151-153` deferred this to AUDIT.md.
Do not silently rewrite history: fix via the AUDIT.md errata/index (B1) or two-line erratum —
but it must be addressed somewhere tracked, or the file keeps pointing at non-existent paths.

### m2. Personal host paths persist in findings, including new round-2 fixer files

`D:\bugs-in-linux\…` absolute paths remain in ~19 findings lines (e.g.
`findings/f2fs-evict.md:7`, `findings/fresh-erofs.md:3`, `findings/ioat-probe.md:5`) and
recur in new files (`findings/fix2-patch.md:15,93,113`, `fix-repro-opts.md:87`).
No `C:\Users\<name>` personal path exists in any tracked file (only the
pattern-mention at `findings/audit1-docs.md:150`) — no credential exposure, just
non-portable host-layout leakage. Disposition was deferred to AUDIT.md (`fix-docs.md:133-138`);
AUDIT.md absent (B1) means no disposition is recorded anywhere discoverable.
Current docs (`README.md`, `ci/README.md`, workflow) are clean relative paths ✓.

### m3. Findings/docs carry no SPDX headers despite README licensing "documentation" under GPL-3.0-or-later

Round-1 m1 unresolved: `README.md:83-85` licenses documentation, but no `findings/*.md`
(49 tracked files include ~40 findings) carries SPDX/copyright lines, and `README.md` itself
has none (it has the `Copyright © 2026 Vaibhav (kproof)` line at `:81` instead — acceptable
for the README). Either scope the `:83-85` claim ("code and CI docs; findings are dated
working reports") in AUDIT.md, or header new findings. `LICENSE` itself is a complete verbatim
GPL-3.0 text (674 lines, `LICENSE:1-6` FSF notice only) — correctly unedited; the or-later
grant comes from the per-file notices, so `LICENSE` matches the claim ✓.

### m4. `.gitattributes` gaps + "submodule" misnomer

- Covered: `*.sh *.yml *.patch *.c *.md` LF (`:7-11`) — the load-bearing set (scripts, workflow,
  patches, repro C, docs) ✓.
- Not covered: `*.txt` (`report/archive/ioat-pci-probe-email.txt`), extensionless `LICENSE`,
  `.gitignore` itself — on an autocrlf Windows checkout these can acquire CRLF, which for a
  `git send-email` text file is tolerable but is one more reason the demanded LF list should
  add `*.txt text eol=lf` (and arguably `LICENSE`).
- `.gitattributes:6` calls `linux/` a "submodule" — it is not: no `.gitmodules` exists,
  `linux/` is a git-ignored independent clone (`README.md:63` says this correctly;
  `.gitignore:2`). Fix the comment word.

### m5. Small signature/comment imprecisions (checker itself is correct — see PASS)

- `README.md:43-44` patched job "must run clean" omits the mandatory fix-warning gate
  (`ci/README.md:17-18`, `check-log.sh:42,85`) — a silent clean run FAILs by design;
  summary wording should not imply otherwise.
- `ci/README.md:11-14` baseline omits the checker's `inode.c:877` wrong-assertion exclusion
  (`check-log.sh:51-55,75-78`); the stated co-location requirement still excludes most cases,
  but the explicit exclusion belongs in the signature description.
- `ci/scripts/run-qemu.sh:14-16` comment "workflow overrides this to 900 for the patched leg"
  — workflow sets `QEMU_TIMEOUT: "900"` (`kproof-verify.yml:137`) for **both** matrix legs.
  `ci/README.md:59,118` states it correctly generically.
- `ci/scripts/repro-f2fs.sh:8` pins the expected BUG to `inode.c:988`; checker
  (`check-log.sh:40,61-63`) accepts any non-877 `inode.c:` BUG with a co-located
  `f2fs_post_evict_inode+0x` frame within 30 lines. Comment over-specifies; drift hazard
  if line numbers move on `master` dispatch (`ci/README.md:50-51`).
- `ci/README.md:61-63` lists artifacts per job flattened; actual uploads split into
  required (`kproof-verify.yml:168-173`: serial, bzImage, .config, initramfs; error if
  missing) vs debug (`:181-185`: qemu-debug.log, vmlinux, checkpatch.log; warn if missing).
  "Artifacts per job" overstates the debug set's guarantee.
- `findings/fix2-workflow.md:104-107` ("possibly 1 alignment CHECK") is stale vs
  `fix2-patch.md:101,130` final verdict (0 checks) — cross-finding drift, harmless but
  exactly the kind of thing AUDIT.md index should freeze as superseded.

### m6. Discoverability of archives

`patches/archive/ioat-probe-fix.patch` (no `From:` header, unlike v3 `patches/…:1`) and
`report/archive/ioat-pci-probe-email.txt` are findable only via `README.md:58,73-77`.
`report/` and `patches/archive/` have no index/README. Acceptable if AUDIT.md (B1) tables
them as archived/superseded; until then a cold reader hitting `report/` first sees only an
`archive/` subdir whose contents look current (the ioat e-mail has no ARCHIVED banner —
its content is byte-identical to the pre-move original per `fix-docs.md:37-42`, so a banner
inside the e-mail would break that; banner belongs in an index, not the e-mail).

---

## PASS — checked and compliant this round

- **Secrets: none found.** Tracked-tree scan (git grep patterns for token formats, private-key
  headers, `AKIA…`, cloud/API keys, `password=`/`api_key=`/`secret=` assignments, `secrets.*`
  refs) plus `git log --all -p -G` equivalents over all 13 commits: the only hits are
  descriptive pattern-name literals inside `findings/audit1-docs.md:191-194` itself
  (short prefixes, not credentials) — **masked-hit list empty, nothing to mask**.
  Workflow uses no `secrets.*` and `permissions: contents: read`
  (`.github/workflows/kproof-verify.yml:30-31`). URLs quoted in findings are public run/issue
  links (e.g. archived ioat run `48327644004` at `report/archive/ioat-pci-probe-email.txt:31`,
  `findings/ioat-probe.md:124`) — identifiers, not credentials. No `C:\Users\…` path tracked
  (see m2). Long strings in-tree are public SHAs/extids and the repro's embedded fs image payload.
- **Checker signatures (spot-checked line-by-line vs `ci/README.md:11-21`):** BUG regex
  `kernel BUG at fs/f2fs/inode.c:` **with colon** (`check-log.sh:40`);
  co-located `f2fs_post_evict_inode+0x` within following 30 lines (`:41,61-63`);
  fix warning `inode is dirty, ino:` (`:42,85` — substring of patch string
  `f2fs_evict_inode: inode is dirty, ino:%llu`, `patches/f2fs-evict-fix.patch:68`);
  at least **2** `finished rc=137` lines (`:87-88`); `F2FS-REPRO: done` (`:86`);
  no BUG/panic on patched (`:81-84`). All exactly as `ci/README.md` states.
- **Timeouts (spot-checked):** guest watchdog 240 s (`repro-f2fs.sh:44`), runs 30 s × 3
  iterations (`:45-46`, budget 135 s < 240 s per `:32-36,132-136`), QEMU host 900 s workflow
  (`kproof-verify.yml:137`) / 600 s script default (`run-qemu.sh:33`), job 150 min
  (`kproof-verify.yml:37`), build step 120 min (`:124`) — `ci/README.md:58-61,90-91,117-119`
  accurate (except the run-qemu comment at m5).
- **Repro binary name/path:** guest `/f2fs-repro` (`repro-f2fs.sh:95,186`;
  `make-initramfs.sh:136`), workflow `$RUNNER_TEMP/f2fs-repro` + gcc line
  (`kproof-verify.yml:63,116`), local `$PWD/f2fs-repro` (`ci/README.md:71,74`) — consistent,
  and the local compile-before-initramfs requirement is correctly called out (`ci/README.md:72-74`).
  Workflow name/file: "kproof kernel verify" / `kproof-verify.yml` (`kproof-verify.yml:1`,
  `ci/README.md:42,55`) ✓. Pinned SHA `36727e33dc6a…` matches workflow `:68` ✓.
- **License version unified (round-1 M2 fixed):** every CI script
  (`build-kernel.sh:2, check-log.sh:2, make-initramfs.sh:2` + generated `/init` `:144`,
  `repro-f2fs.sh:2, run-qemu.sh:2`), workflow (`:19-20`), `ci/README.md:3-4`, and
  `README.md:83-85` all say **GPL-3.0-or-later** with "Copyright (C) 2026 Vaibhav (kproof)".
  `LICENSE` is verbatim GPL-3.0 (674 lines) ✓ — no remaining GPL-3.0-only claim anywhere.
  Kernel-patch exception `README.md:87-91` documented with rationale, and neither patch file
  contradicts it (no GPL-3/SPDX claim in either patch). Remaining gap is only the vendored
  repro (M3).
- **Identity (round-2):** `README.md:7` "**Author: Vaibhav (Vaibhav Agarwal)**" ✓;
  profiles `:9-11` GitHub `thisisforlearn`, GitLab `neko-meow`, Hugging Face
  `neko-i-am-a-cat` — all correct, remotes match (`origin` GitHub, `gitlab` GitLab);
  official places `:15-21` and commit rules `:27-30` both put
  `nekomeowpurr@proton.me` first, `nekosite@proton.me` backup — priority ordering correct
  everywhere e-mail priority appears (README is the only place it appears).
  All 13 commits authored+committed by `Vaibhav Agarwal <contectforbusiness@proton.me>`.
  Patch v3 `From:` (`patches/f2fs-evict-fix.patch:1`) matches `Signed-off-by:` (`:50`)
  and `README.md:95` **exactly** ✓ (round-1's lone ERROR, now gone per `fix2-patch.md:138-141`).
  The `contect` spelling is consistent verbatim in every occurrence (commits, patches,
  README) — treated as the mandated identity string, **not** flagged as a typo;
  only advice: confirm the mailbox is deliverable before any real `git send-email`.
- **Hygiene basics:** `*.log` covers `qemu-debug.log` ✓ (`git check-ignore -v` verified);
  no tracked logs/binaries/`vmlinux`/`.config`; working tree clean at `c0ff207`;
  `patches/archive/` cannot pollute CI (both consumers glob top-level `patches/*.patch`:
  `build-kernel.sh:33`, `kproof-verify.yml:88`) ✓.

---

## Required fixes before SHIP (summary)

1. **B1:** link live run `48363231509` in README now (labelled in-progress, not green);
   create `findings/AUDIT.md` at loop end and remove present-tense "recorded in AUDIT.md" until it exists.
2. **B2:** rewrite all fault-injection-is-insurance-only claims (`ci/README.md:23-30,43,44,97-101,119-121`,
   `kproof-verify.yml:13-17`, `build-kernel.sh:56-63`) to armed/load-bearing (rate 174, type 3931788);
   keep overlayfs as insurance-only; drop "exact repro" wording.
3. **M1:** extend `.gitignore` (`/initramfs/`, `/tmp-patch*`, `/.config`, `/bzImage`, repro binary
   beyond repo root, `.env`/`*.key`/`*.pem` tripwires).
4. **M2:** fix README step-4 present-tense e-mail claim to match archive-only reality.
5. **M3:** vendored-repro license completion (SPDX/copyright, redistribution basis, SHA-256,
   README carve-out sentence); keep provenance + puff notice.
6. **M4/M5/m1–m6:** sync config enumeration + `MIN_COUNT=8`; drop `timeout` from assumption 2;
   AUDIT.md errata for stale ioat paths and host-path disposition; `.gitattributes` `*.txt` + wording;
   minor signature/comment fixes.
7. Re-audit after fixes; docs must not call the f2fs bug "proven" until the linked run passes
   both matrix jobs and the f2fs report e-mail exists under `report/`.
