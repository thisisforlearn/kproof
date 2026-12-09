# AUDIT 3-C — CI/build + docs/compliance FINAL (brutal pass)

- Date: 2026-12-09 · Auditor: 3-C (final) · HEAD: `07ba47a`
  ("kproof: fix wave 3 - patch v4 format, guest producer, footer-only
  mask, checker v3"). Prior: `findings/audit2-ci.md` (PASS, m1–m6),
  `findings/audit2-docs.md` (B1/B2, M1–M5, m1–m6),
  `findings/fix3-build.md`, `findings/fix3-docs.md`,
  `findings/AUDIT.md`.
- Scope read in full: `.github/workflows/kproof-verify.yml`,
  `ci/scripts/build-kernel.sh`, `run-qemu.sh`, `make-initramfs.sh`
  (+`check-log.sh` signature cross-check), `README.md`, `ci/README.md`,
  `.gitignore`, `.gitattributes`, `LICENSE` head,
  `ci/repro/f2fs-repro.c` header + `syz_mount_image` (566–651),
  `patches/f2fs-evict-fix.patch`, `patches/archive/…`,
  `report/archive/…`. Kernel tree `linux/` read-only for Kconfig symbol
  checks only. Method: YAML re-parse OK (1 job, 12 steps);
  `bash -n` (MSYS2 `D:\MSYS2\usr\bin\bash.exe`) rc 0 on all 5
  `ci/scripts/*.sh`; CR count = 0 on workflow/scripts/README/ci-README/
  AUDIT/.gitignore/.gitattributes; Python `hashlib.sha256` recompute;
  `git log/status/ls-files/check-ignore/grep` rescans; two public run
  pages fetched (48363231509, 48365112526). No build/boot/commit/push.
  Only this file written.

## Verdict: FIX-FIRST (narrow) — no BLOCKER, 1 MAJOR (docs-only), rest MINOR

Wave-3 CI fixes m1–m6 are correctly landed and no silent-pass path was
found in the workflow. The one remaining falsehood that matters is
back in the repro's own header: it still describes the old full fault
mask while the code appends the footer-only mask. Everything else is
stale-label/config-list/license-completion residue — cheap comment and
close-out edits. Do not call this done, create the report e-mail, or
quote any run as green until M1 + m1/m2 close-outs land. The already
dispatched HEAD run (`48365112526`) need not be cancelled for a
comment-only header defect (it cannot change the binary or the
kernel verdict); record its result properly when it concludes.

---

## MAJOR

### M1. Repro top header still claims the full mask `0x3bfe8c`; code appends footer-only `2097152` (`ci/repro/f2fs-repro.c:8-11` vs `:612-624`)

Header (the file's provenance/modification record, first thing a
reader sees): "syz_mount_image() appends f2fs fault injection mount
options (rate 174, type `0x3bfe8c`) proven armed in syzbot's crashing
boot". Truth at `:612-624`: footer-only append
`,fault_injection=174,fault_type=2097152` (bit 21), with an accurate
comment explaining the full mask's other bits manufacture
stop-checkpoints that suppress the target BUG/warn. Fixer 3B changed
the literal and the in-code comment but not the header; Fixer 3D's
carve-out line (`:15`, "fault append above") now points at a wrong
description "above". This is audit2-docs B2 surviving in miniature in
the one file the other docs defer to ("value lives in the repro").
Concrete harm: a maintainer trusting the header could "restore" the
syzbot full mask believing it proven, re-arming exactly the
suppression manufacture the footer-only narrowing removed.
**Demanded:** rewrite `:8-11` footer-only (generic or correct values:
rate 174, type 2097152/bit 21, FAULT_INCONSISTENT_FOOTER; keep the
truncated-at-NUL vendored-blob note). Comment-only; no code change.

---

## MINOR (ranked)

### m1. README live-run link is the previous commit's run; HEAD run 48365112526 unlinked — acceptable pending, stale-by-supersession (`README.md:68-75`, `findings/AUDIT.md:42-50`)

Tracked grep: `48365112526` has zero hits anywhere; `README.md:73`
links only `48363231509`. Fetched live pages at audit time:
`48365112526` = "kproof kernel verify #4", manually triggered
2026-12-09 17:43 on commit `07ba47a` (= HEAD), **In progress, 0/2**;
`48363231509` = #3 on `c0ff207`, **In progress, 1/2** (baseline leg
finished exit 1; patched still running). Judgement: the absence of
`48365112526` from `AUDIT.md` is **acceptable pending, not an
authorship defect** — `AUDIT.md` was written in the wave-3 working
tree and committed in `07ba47a`, before the manual dispatch on that
commit existed to record. Its table is honestly temporal
("in progress at time of writing — not yet green; result pending, see
GitHub Actions", `:46`) and claims no green anywhere; README's
"(in progress — not yet green)" is still literally true of the linked
run. The defect is narrower: README presents the `c0ff207` run as
 simply "CI verification run" without naming its commit, so at HEAD
it reads as verification of the current tree when it is not.
**Demanded at run close-out (AUDIT.md's own rule `:48-50`):** when
`48365112526` concludes, update the AUDIT table + README link with
commit + actual conclusion in the same commit; also replace
`48360762419`'s baseline "pending at time of writing" (`:45`) with its
actual result. Never leave "pending/in progress" pointing at a
finished run. No green is currently claimed — that part PASSes.

### m2. AUDIT.md wave-3 row is stale inside the commit that lands wave 3 (`findings/AUDIT.md:6,21-22`)

At HEAD, `:6` still says "fix wave 3 in progress; Round 3 audit
pending" and `:21` evidence says "`findings/fix3-docs.md` (3D);
3A/3B/3C reports to be added by their fixers" — but `git ls-files` at
`07ba47a` contains `findings/fix3-build.md`, `fix3-guest.md`,
`fix3-patch.md` alongside `fix3-docs.md` (all four landed in the same
commit, `git show --stat HEAD` verified). The rounds evidence
pointers otherwise all resolve (round-1/2 audit + fix files for
rounds 1–2 present; round-2 verdicts as summarised match
`audit2-ci.md` PASS and `audit2-docs.md` FIX-FIRST B1/B2).
**Demanded at integration close-out:** mark fix wave 3 landed
(`07ba47a`), list all four fix3 reports, append Round-3 rows as the
auditors finish (this file + `audit3-patch.md`, already appearing
untracked during this audit). Living-document update rule (`:9-11`)
was not applied for the integration commit itself. Minor: nothing
verdict-bearing is misclaimed (`:7-8` forbids quoting green).

### m3. `run-qemu.sh` header still says 900 s is "for the patched leg" (`ci/scripts/run-qemu.sh:14-16`)

Workflow sets `QEMU_TIMEOUT: "900"` unconditionally
(`kproof-verify.yml:148`, both matrix legs). This is audit2-docs m5,
unfixed because Fixer 3C's m4 touched only the `-machine pc` comment.
One-word fix ("both legs"). `ci/README.md:79-81,147` states it
generically/correctly. Minor.

### m4. `ci/README.md` config enumeration omits the six disables; enables now complete (`ci/README.md:64` vs `build-kernel.sh:63-89`)

Line-by-line diff: all 15 `-e` enables in `build-kernel.sh:64-78`
(`F2FS_FS, F2FS_CHECK_FS, F2FS_FS_XATTR, F2FS_FS_POSIX_ACL,
F2FS_FAULT_INJECTION, OVERLAY_FS, BLK_DEV_LOOP, TMPFS, DEVTMPFS,
BLK_DEV_INITRD, RD_GZIP, SERIAL_8250, SERIAL_8250_CONSOLE,
BINFMT_SCRIPT, DEBUG_INFO_NONE`) plus `BLK_DEV_LOOP_MIN_COUNT=8`
appear in the Pieces build row (`ci/README.md:64`, `OVERLAY_FS`
correctly parenthesised as insurance); the exact-`=y` assert loop
(`build-kernel.sh:96-101`) matches. Assumption 3 (`ci/README.md:132-137`)
lists a subset under the word "including" — honest, non-exhaustive.
Missing everywhere in `ci/README.md` (grep: 0 hits): the `-d` list
`DEBUG_INFO_BTF, DEBUG_INFO_BTF_MODULES, WERROR, MODULE_SIG,
MODULE_SIG_ALL, MODULE_SIG_FORCE` (`build-kernel.sh:79-84`). Note
also that disables carry no assert (only enables are grep-asserted) —
safe here (bzImage-only; a stray `WERROR` re-enable fails loud, not
silent), hence doc-only. **Demanded:** add the disable list to the
Pieces row (or "see build-kernel.sh config block"). Minor — this
closes audit2-docs M4, whose enable half is now fixed.

### m5. Vendored-repro license completion is partial: SPDX/SHA/carve-out present, project copyright + redistribution basis still absent (`ci/repro/f2fs-repro.c:12-15`)

Verified present and correct: SPDX line (`:13`), upstream SHA-256
(`:14`) — recomputed with Python `hashlib.sha256` over
`artifacts/f2fs-repro.c` = `0eeb7c52…2521143`, **exact match** with
the header (labelled "as downloaded", i.e. the upstream original,
not the current vendored file whose SHA is `e7178c94…7aeb8` — honest
labelling, no mismatch defect); carve-out sentence (`:15`);
puff/zlib notice retained (`:175-195`, Mark Adler copyright `:178`);
provenance `:1-7` kept. Still missing vs audit2-docs M3: no project
`Copyright (C) 2026 Vaibhav (kproof)` line in the file (grep over
header text: False — only Adler's), and no cited redistribution
basis for syzkaller-autogenerated reproducers (carve-out asserts
"as downloaded" without terms). The blanket SPDX at `:12-13` also
nominally covers puff portions; `:15` mitigates by intent but does
not scope the SPDX. README carve-out (`README.md:97-101`) mirrors
correctly. **Demanded:** add the project copyright line scoped to
project-added parts + one-line basis citation. Minor: intent is
clear from README + retained notice; no kernel-patch contradiction
(see PASS).

### m6. "Value-free" fault docs restate rate 174 in `ci/README.md`; patched-signature bullet omits the arming requirement (`ci/README.md:19-33`)

Workflow header (`kproof-verify.yml:13-17`) and `build-kernel.sh:56-62`
PASS the value-free standard (generic "arms via mount options", no
numbers; footer-only wording accurate there). But `ci/README.md:20-22`
restates `(checker requires build fault injection rate: 174; mask
value lives in ci/repro/f2fs-repro.c)` — accurate vs `check-log.sh:63`
`ARMING_RE`, yet it breaks the same paragraph's own "value lives in
the repro" principle and Fixer 3D's "deliberately not restated"
claim. Separately the patched bullet (`:24-33`) never mentions that
expect-clean also requires ≥1 arming line (`check-log.sh:107`).
**Demanded:** drop the number from prose (point at `check-log.sh`) or
reword the principle; add arming to the patched bullet. Minor.

### m7. Required-artifact `error` remains collective — documented, accepted (`kproof-verify.yml:174-176`)

Audit2-ci m1 resolution is documentation-only (per Fixer 3C brief):
the 3-line comment now states the collective semantics honestly
(errors only at zero total matches; subset-missing warns; build/
evaluate gate). Re-attack confirms no verdict masking: Evaluate
(`:159-172`) runs before both uploads and fails on empty/absent
serial; a subset-missing upload can only add a warning on an
already-red job, never flip red→green. Keep as documented accepted
risk; per-file split remains optional future hardening. Minor/watch.

### m8. Pinned actions ride GitHub's Node-20→24 forced runtime (watch, not a defect)

Run page `48363231509` shows the deprecation annotation forcing
`actions/checkout@11d5960a…` and `upload-artifact@ea165f8d…` onto
Node 24. Pins themselves are correct (below); flag only so a future
runner breakage is recognised as runtime forcing, not a pin error.
Bump to Node-24-native majors when convenient. Minor/watch.

---

## Re-verification of audit2-ci m1–m6 (fix3-build claims)

- **m1 (collective upload `error`): DOCUMENTED.** Comment
  `kproof-verify.yml:174-176` is accurate; YAML still parses (12
  steps — comment indentation inside the steps block is valid).
  Residual = m7 above.
- **m2 (boot-path configs): FIXED, symbols verified in `linux/`.**
  `-e` block `build-kernel.sh:73-77` and exact-`=y` loop `:99-101`
  add `BLK_DEV_INITRD` (bool, `init/Kconfig:1324`), `RD_GZIP`
  (bool/default-y/selects DECOMPRESS_GZIP, inside `if
  BLK_DEV_INITRD`, `usr/Kconfig:55-58`), `SERIAL_8250` (tristate,
  `depends on !S390`, `drivers/tty/serial/8250/Kconfig:7`),
  `SERIAL_8250_CONSOLE` (bool, `depends on SERIAL_8250=y`,
  `:70-74` — satisfiable because the script `-e`s the parent in the
  same invocation), `BINFMT_SCRIPT` (tristate/default-y,
  `fs/Kconfig.binfmt:99`). All are `=y`-able on x86_64 and asserted
  after `olddefconfig` with named `::error::` + exit 1 — drift now
  fails at build time, not late at evaluate. `olddefconfig` survival
  on a runner remains to be proven by the dispatched run (asserted-
  by-construction until then, as Fixer 3C stated).
- **m3 (inverted fault docs + MODULES): FIXED in workflow/build/
  ci-README, EXCEPT the repro header (M1) and m6 above.** Workflow
  `:13-17` and build `:56-58` now say fault injection is armed and
  load-bearing, overlayfs insurance-only, value-free. MODULES comment
  `build-kernel.sh:50-54` now correctly says `CONFIG_MODULES` stays
  `=y` from defconfig but is unused. `ci/README.md:35-43,148-151`
  splits fault (armed/load-bearing, "options not supported"
  un-arming hazard named) from overlay (unmounted/insurance) —
  correct; "exact repro" wording deleted (`:123-124` says
  vendored-plus-local-modification, not verbatim).
- **m4 (`-machine pc`): FIXED.** `run-qemu.sh:61-64` now honestly
  says `pc` is the rolling alias, family pinned not version. (Header
  patched-leg wording is the separate unfixed m3 above.)
- **m5 (zero-patch checkpatch): FIXED.** `kproof-verify.yml:92-98`:
  `shopt -s nullglob`, array glob on the absolute
  `$GITHUB_WORKSPACE/patches/*.patch` (survives the `cd` at `:87`),
  `shopt -u`, explicit zero-count `::error::no patches to check …
  (patched leg with no patch is a harness bug)` + `exit 1`. No more
  perl rc=255 on the literal glob. Loop body unchanged and correct.
- **m6 (staging reuse): FIXED with honest scope.** Guard
  `make-initramfs.sh:60-65` runs after the self-packing check
  (`:27-52`, still present) and before any writes: warns
  `::warning::…reused…stale files may be packed` if
  `bin/busybox` exists or `lib/modules` is a dir (a previous pack
  always writes `bin/busybox` at `:89`, so the trigger is reliable),
  and `rm -rf`s only `lib/modules`, guarded against `INITRAMFS_DIR=/`.
  CI path unaffected: workflow uses fresh `$RUNNER_TEMP/initramfs`
  (`kproof-verify.yml:58`), guard is a no-op there. Other stale
  files can still pack — the warning, not silent cleaning, is the
  protection, and the comment says so. Accepted.

## Re-verification of audit2-docs B1/B2/majors (fix3-docs claims)

- **B1 (`AUDIT.md` absent + live run unlinked): FIXED as authored,
  close-out pending (m1/m2).** `findings/AUDIT.md` exists at HEAD
  (113 lines, tracked); README links run `48363231509` labelled
  in-progress/not-green (`README.md:72-74`) with no green claimed
  anywhere. Remaining staleness is post-authorship supersession
  (m1) and the un-updated wave-3 row (m2), not absence.
- **B2 (fault-injection docs inverted): FIXED except M1/m6.**
  All `ci/README.md` insurance-only/exact-repro claims rewritten;
  timeout-applet assumption removed (`:110-112,129-130` now
  "`timeout` NOT required", `setsid`/`kill` group-kill — grep
  verified; `make-initramfs.sh:97-100,111,140` consistent: timeout
  symlinked extra only, absent from the required set).
- **M1 (`.gitignore`): FIXED.** `/initramfs/`, `ci/repro/f2fs-repro`,
  `/tmp-patch*`, `/.config`, `/bzImage`, `.env`, `*.key`, `*.pem`
  all present (`.gitignore:12-22`); `git check-ignore -v` hits for
  every demanded pattern and `ci/repro/f2fs-repro.c` correctly
  absent from hits (not ignored).
- **M2 (README step-4 e-mail present tense): FIXED.** `README.md:47-51`
  now future-tense ("will be added under `report/` once CI is green…
  no current e-mail exists yet"); layout row `:61` and AUDIT note 5
  agree; `report/` on disk holds only `archive/` (verified). Honest.
- **M3 (repro license): PARTIAL → m5/M1 above.** SPDX+SHA+carve-out
  landed and SHA verifies; copyright line + redistribution basis
  still missing; header modification text stale (M1).
- **M4 (config list drift): MOSTLY FIXED → m4 above.** Enables +
  `MIN_COUNT=8` exact now synced; disables list still omitted from
  docs.
- **M5 (`timeout` assumption): FIXED** (see B2 bullet).
- **m4 (`.gitattributes`): FIXED.** `*.txt text eol=lf` added (`:14`);
  "submodule" misnomer replaced with "git-ignored linux/ clone"
  (`:7-8`); targeted-list wording honest (no blanket claim).
- **m1 (ioat stale paths): FIXED.** `findings/ioat-probe.md:129-130`
  now cite `patches/archive/…` / `report/archive/…`; AUDIT erratum
  note 3 (`:80-85`) records it.
- **m2 (host-path disposition): CLOSED by AUDIT note 2** (`:74-79`
  — dated snapshots deliberately retained; current docs relative).
  Current docs spot-clean; historical `D:\…` paths remain as
  dispositioned.
- **m5 (small signature/comment imprecisions):** README patched-job
  warning gate now stated (`README.md:44-45`); `run-qemu.sh`
  patched-leg wording remains (m3); artifacts split
  required-vs-debug now correct (`ci/README.md:81-83` vs workflow
  `:182-199`).

## Workflow final re-attack — no remaining silent-pass path found

- **Checkpatch (cd/rc/total/error):** `cd "$LINUX_DIR"` (`:87`) makes
  diff-parsing engage; perl invoked from the pinned tree's own
  `scripts/checkpatch.pl --strict` (`:103`) with stdout→file (no ANSI
  can defeat the greps); `set +e; rc=$?; set -e` captures rc
  immediately (`:102-105`); aggregate log appended before gates;
  rc ∉ {0,1} fails (`:107-111`); missing `^total:` fails (`:112-116`);
  `^ERROR` fails (`:117-120`); `exit "$fail"` (`:123`). Perl crash,
  missing perl, usage error, and zero-patch (new guard) all fail loud
  with the right step red. Step-local `cd` cannot leak (fresh shell
  per step; absolute glob/`$RUNNER_TEMP` paths). ✓
- **Evaluate `always()` with missing serial:** `! -s "$SERIAL_LOG"`
  → `::error::no serial log` + exit 1 before the checker (`:164-167`);
  checker double-gates existence/non-emptiness (`check-log.sh:36-37`).
  Empty `SERIAL_LOG` (Prepare-paths failure) also trips `! -s`. ✓
- **Required-upload masking:** uploads run after Evaluate; collective
  `error` (m7) can only redden an already-red job. Debug bucket
  `warn` tolerates baseline-missing `checkpatch.log` while still
  capturing `qemu-debug.log`/`vmlinux`. No scenario flips a verdict.
  ✓ (modulo m7 documentation, now present)
- **Compile-step ordering:** checkpatch (`:76`, patched leg, seconds)
  → compile repro with `file … statically linked` assert (`:125-132`,
  <1 min) → 120-min kernel build (`:134-138`). Static-link drift
  fails before the expensive build, in both legs. ✓ Optimal.
- **Action pins:** all three `uses:` are 40-hex SHAs + `# v4`
  comments (checkout `11d5960a…7262` len 40; upload-artifact
  `ea165f8d…7fa02` len 40 ×2 — length-verified by script).
  `permissions: contents: read` (`:30-31`). ✓ (Node-runtime watch =
  m8.)

## Secrets / identity / license final rescan — PASS (one partial, m5)

- **Secrets: none found, masked-hit list empty.** Tracked-tree grep
  for token formats/private-key headers/`password=`/`api_key=`/
  `secret=`/`secrets.*`: only descriptive pattern-name literals
  inside `findings/audit1-docs.md:191-194` and
  `findings/audit2-docs.md:268,272` (the auditors' own pattern lists,
  no values) plus `disk-…` substring false positives
  (`findings/f2fs-evict.md:232`). Nothing to mask. Workflow uses no
  `secrets.*`.
- **`C:\Users\<name>`:** only the pattern-mentions at
  `findings/audit1-docs.md:150`, `audit2-docs.md:202,275`; no actual
  personal path tracked. Current docs use repo-relative paths.
- **Identity:** patch `From:` (`patches/…:2`) == `Signed-off-by:`
  (`:63`) == `README.md:105`, all
  `Vaibhav Agarwal <contectforbusiness@proton.me>` — exact. All 14
  commits author==committer under that same string (`git log`
  verified). `contect` spelling is consistent verbatim in every
  occurrence (commits, patches incl. archive, README, AUDIT) and is
  treated as mandated identity, **not** a typo — sole advice remains
  verify-before-send, which is recorded (`AUDIT.md:68-73`, close-out
  `:113`). Deliverability itself is unproven and honestly flagged as
  to-check; README carries no such warning but the AUDIT record
  suffices at this stage.
- **GPL headers:** SPDX + `Copyright (C) 2026 Vaibhav (kproof)` /
  GPL-3.0-or-later on all five CI scripts (`:2-3` each, incl.
  generated `/init` at `make-initramfs.sh:157-158`), workflow
  (`:19-20`), `ci/README.md:3-4`, and README license section
  (`:85-89`). Sole exception is the repro project-copyright line
  (m5). `LICENSE` is verbatim GPL-3.0 (`:1-6`, FSF notice only;
  or-later grant from per-file notices) ✓.
- **Kernel exception:** documented with rationale (`README.md:91-95`);
  grep for `GPL-3|SPDX` over `patches/` = 0 hits in both the current
  v4 patch and the archived ioat patch — nothing contradicts the
  GPL-2.0-for-kernel-patches carve-out. Vendored carve-out at
  `README.md:97-101` mirrors it. Archive patch carrying no `From:`
  header is known/superseded and discoverable via README `:79-80` +
  AUDIT `:61-64` (audit2-docs m6, accepted).

## Hygiene

- **Git status:** tracked tree clean at `07ba47a`
  (`git status --porcelain` empty for tracked paths). Only untracked
  entry during this audit: `findings/audit3-patch.md` — the parallel
  Round-3 patch auditor's in-progress output, not junk and not part
  of HEAD (this file likewise untracked until integration commits
  it). Project root contains exactly the expected entries (`.github/`,
  `artifacts/`, `ci/`, `findings/`, `linux/`, `patches/`, `report/`,
  `.gitattributes`, `.gitignore`, `LICENSE`, `README.md`) — no
  untracked-but-not-ignored junk in the root.
- **AUDIT promises vs reality:** close-the-loop steps
  (`AUDIT.md:107-113`) are genuinely pending, not falsely claimed —
  dispatch happened (`48365112526`, in progress at fetch), results
  unrecorded (m1), Round 3 in progress (m2), e-mail only after green
  (none exists; README step 4 / layout / AUDIT note 5 all say so
  honestly). Ratelimit note 4 (`:86-94`) remains correctly scoped to
  patch v3 with supersession explicitly "not proven" pending
  Round-3 patch verification. No promise overstates reality except
  the stale wave-3 row (m2).

## Validation performed (all read-only)

YAML `safe_load` OK (12 steps); `bash -n` rc 0 ×5 scripts; CR=0 ×11
files; pin hex-lengths 40/40/40; SHA-256 recompute
`artifacts/f2fs-repro.c` = header value (match), current vendored
file SHA recorded for reference; Kconfig reads for the 5 new symbols
+ `LOOP_MIN_COUNT` in `linux/`; `git check-ignore -v` ×9 patterns;
secrets/`C:\Users`/identity greps over tracked tree; run pages
48363231509 + 48365112526 fetched live. Not run (brief): kernel
build, QEMU boot, checkpatch execution — the dispatched
`48365112526` remains the integration test for code; m2's new
asserts and the footer-only mask stand or fall there.

## Demanded fixes before SHIP (in order)

1. **M1:** rewrite `f2fs-repro.c:8-11` header to footer-only truth
   (comment-only).
2. **m1+m2 (at `48365112526` close-out):** update AUDIT runs table
   (both pending rows) + README live-run link/commit; mark wave 3
   landed with all four fix3 reports; append Round-3 rows.
3. **m3+m4+m6:** run-qemu "both legs" wording; add the six disables
   to `ci/README.md` Pieces row; drop the restated rate number /
   add arming to the patched bullet.
4. **m5:** repro header project-copyright line + redistribution
   basis (scope the SPDX to project parts vs puff zlib).
5. m7/m8: documented/watched — no action required to ship.

**Bottom line:** the harness itself is sound — every audit2-ci minor
is correctly fixed or honestly documented, and no silent-pass path
survives a full workflow re-read. What remains is one false header
paragraph (M1) plus link/list/wording close-outs (m1–m6). Fix those,
record the dispatched run's real conclusion, and this tree is
shippable; until then: FIX-FIRST.
