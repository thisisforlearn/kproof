# AUDIT — kproof audit/fix loop record (living document)

- Created: 2026-12-09 by Fixer 3D (docs sync), closing audit round-1/2
  item B1 (`findings/audit1-docs.md`, `findings/audit2-docs.md` B1: this
  file was referenced by `README.md` but did not exist).
- Status at creation: fix wave 3 in progress; **Round 3 audit pending**.
  Nothing in this file claims a CI run is green unless the linked run
  page says so — see "Current CI runs" below.
- **Close-out update (2026-12-10):** Round 3 complete, fix waves 3–5
  integrated, CI runs through `48382701675` recorded below. Verdict:
  the kernel patch is ship-ready (Round-3 patch audit: process-only
  FIX-FIRST, no further patch changes demanded); the QEMU harness
  mechanics are green but its producer cannot strand an inode on this
  image (see fix-wave-4/5 rows and `findings/fix4-*.md`,
  `findings/fix5-producer.md`), so no CI run is green and none is
  claimed. Submission e-mail draft exists at
  `report/f2fs-evict-email.txt` with honest testing wording.
  Later additions: intel-qep run `48394127917` GREEN (both legs);
  intel-ish run `48752598298` GREEN (both legs, CR2=0x1c038 in
  `ish_hw_start`); m_can/dw_mmc archived (probe preemptions, see
  fix-wave rows in findings3/). Wave-3 runs: `48759285163`
  (sbitmap checker KTAP-dash bug — tests themselves bit/passed),
  `48762400504` (SELinux baseline leak PASS with kmemleak polling,
  patched FAIL on exact-100 attempt count — serial interleave),
  `48771580909` (sbitmap+SELinux GREEN, GFS2 leaf-locate FAIL),
  `48776777043` (**8 legs ALL GREEN** incl. GFS2 UBSAN reproduction
  and jffs2 CLEARING BUG reproduction, first-iteration hit).
- Update rule: append each fix wave / audit round as it completes, with
  date and evidence paths. Do not rewrite earlier rounds; superseded
  verdicts stay visible and are marked superseded.

## Loop rounds

| Round / wave | Auditors / fixers | Verdict / outcome | Evidence |
|---|---|---|---|
| Round 1 audit | 4 auditors (patch, guest/checker, CI/build/workflow, docs) | **FIX-FIRST — all four** | `findings/audit1-patch.md`, `findings/audit1-guest.md`, `findings/audit1-ci.md`, `findings/audit1-docs.md` |
| Fix wave 1 | 5 fixers | Round-1 fixes landed: patch v2, guest teardown + setsid iterations, CI hardening (bzImage-only, timeouts, checker signatures), docs/hygiene (`report/archive/`, `patches/archive/`, GPL-3.0-or-later), armed f2fs fault injection in vendored repro (`86373a0`) | `findings/fix-patch.md`, `findings/fix-guest.md`, `findings/fix-build.md`, `findings/fix-workflow.md`, `findings/fix-docs.md`, `findings/fix-repro-opts.md` |
| Fix wave 2 | patch + workflow fixers | Checkpatch run from the kernel tree (cwd fix) and patch v3 headers/alignment (`c0ff207`); these were the tree state audited in Round 2 | `findings/fix2-patch.md`, `findings/fix2-workflow.md`, commit `c0ff207` |
| Round 2 audit | 4 auditors | Patch: **FIX-FIRST** (1 format blocker — `git send-email` rejects v3, no subject separator). Guest: **FIX-FIRST / NO-GO** — B1 producer does not reliably create dirty non-root inodes, B2 inlined-RIP acceptance, B3 warn text collides with baseline delete-path warn (shared ratelimit bucket). CI: **PASS** to dispatch on pinned SHA (0 blockers/majors; 6 minors m1–m6). Docs: **FIX-FIRST** — B1 this file absent + live run unlinked, B2 fault-injection docs inverted after arming | `findings/audit2-patch.md`, `findings/audit2-guest.md`, `findings/audit2-ci.md`, `findings/audit2-docs.md` |
| Fix wave 3 | Fixer 3A patch (v4 format/warn), Fixer 3B repro (footer-only mask + producer) + checker, Fixer 3C build/workflow minors, Fixer 3D docs sync (this file) | Landed (`07ba47a`): patch v4 format-patch (plain `f2fs_warn`, `__func__` string), footer-only mask, guest producer v3 + checker v3, build/workflow minors, docs sync | `findings/fix3-patch.md`, `findings/fix3-guest.md`, `findings/fix3-build.md`, `findings/fix3-docs.md` |
| Round 3 audit | 3 auditors (patch, guest, CI+docs) | Patch: **FIX-FIRST (process-only)** — all round-2 items verified fixed, send-email dry-run exit 0 re-run by auditor, real checkpatch 0 errors; remaining gates are the author's out-of-band `contect…` confirmation + a QEMU measurement. Guest: **FIX-FIRST / NO-GO** — checker/kill-session/teardown verified correct (10/10 synthetics), but producer mechanically inert (root-only dirty healed; new-nid ENOENT unreachable; footer rate unreachable per-mount). CI+docs: **FIX-FIRST (narrow)** — no blockers, PASS-to-dispatch stands; 1 docs major (stale full-mask header, since corrected) + minors | `findings/audit3-patch.md`, `findings/audit3-guest.md`, `findings/audit3-cicdocs.md` |
| Fix wave 4 (forensics + producer v4) | serial forensics, image dissection, atime trace, overlay producer implementer | Evidence: arming works (439 mounts), footer never fires at rate 174 on short mounts, guest creates fail E2BIG on corrupted root; image has **no** ENOENT-strandable inode (all NAT valid); atime route traced dead (~0%). Producer v4 (own-mount + overlay ladder + pressure) implemented (`62e0787`) | `findings/fix4-serial-forensics.md`, `findings/fix4-image.md`, `findings/fix4-atime-trace.md`, `findings/fix4-producer.md` |
| Fix wave 5 (producer v5) + close-out | producer fixer; main-agent checker alignment + docs | ash `: >` special-builtin death fixed; syzbot mount opts (`active_logs=4` etc.) added — root mkdirs still E2BIG, tmpfs fallback engages, footer fires (×6) but each iteration stop-checkpoints (suppresses BUG/warn). Harness mechanics green (runs 5–6: all steps pass except Evaluate). **Decision: stop producer iteration; ship honest package** (verified patch + syzbot canonical repro; harness as regression test, limitation documented in README/email) | `findings/fix5-producer.md`, runs `48378148174`, `48382701675` |

Notes on the table:

- Round-2 CI PASS is a verdict on the harness at `c0ff207` on the pinned
  kernel SHA, with minors tracked in `findings/audit2-ci.md` m1–m6
  (per-file artifact uploads, unasserted boot configs, inverted
  fault-injection docs, `-machine pc` comment, zero-patch checkpatch
  message, reused initramfs staging dir). It is not a claim that any CI
  run passed.
- Round-2 guest NO-GO items B1–B3 are the reason the repro/checker are
  being reworked in wave 3 (producer + prune-before-sync, inlined-RIP
  acceptance with `:877` rejection, distinct post-evict warn). Their
  closure must be proven by a green CI run, not by docs.

## Current CI runs

All runs: https://github.com/thisisforlearn/kproof/actions/runs/<id>
(confirm current status there; do not quote a conclusion from this file).

| Run | Commit / trigger (as recorded) | Outcome at time of writing |
|---|---|---|
| 48353648512 | earlier dispatch | **Fail** — checkpatch-cwd failure and no-trigger issue (see `findings/audit2-ci.md` Re-attack 1 for the 73→16-line checkpatch history) |
| 48360762419 | earlier dispatch | **Fail** on the patched leg — checkpatch-cwd false ERRORs (fixed in `c0ff207` by running checkpatch from the kernel tree); baseline-leg result **pending at time of writing — see GitHub Actions** |
| 48363231509 | `c0ff207`, manual dispatch 2026-12-09 | **Fail** — first CI run where checkpatch passed (cwd fix proven in CI); baseline Evaluate failed (no BUG; unarmed-teardown repro) |
| 48365112526 | `07ba47a`, producer v3 + footer-only + checker v3 | **Fail** — all steps green except Evaluate on both legs (no BUG / no warn: producer inert, see Round-3 guest audit) |
| 48378148174 | `62e0787`, producer v4 own-mount overlay | **Fail** — all steps green except Evaluate; guest died early (ash `: >` special-builtin exit, fixed in wave 5); baseline serial evidence in `findings/fix4-serial-forensics.md` |
| 48382701675 | `a897710`, producer v5 | **Fail** — all steps green except Evaluate; harness mechanics complete (arming ×9 lines, overlay OK on tmpfs fallback, footer ×6, iterations rc=0, done) but root mkdirs still E2BIG and each iteration stop-checkpoints, so no BUG/warn. **Not green — do not cite as proof** |
| 48394127917 | `ec207a9`, intel-qep BAR fix + harness pivot | **GREEN — both legs pass.** Baseline: `#PF` in `intel_qep_probe+0xaf`, `CR2=0x101f0` (= port 0x1f0 + PIO_OFFSET 0x10000 + QEPCON 0x0) on force-bind to piix3-ide `0000:00:01.1`; patched: probe rejects `-ENODEV`, no fault, checker PASS. First fully-green end-to-end proof in this repo |
| 48752598298 | intel-ish BAR fix | **GREEN — both legs.** Baseline `#PF` CR2=0x1c038 in `ish_hw_start`; patched rejects `-ENODEV` |
| 48776777043 | combined matrix | **GREEN — 8/8 legs** (sbitmap, SELinux, GFS2, jffs2 × baseline/patched) |
| 48817623131 | plx_dma first attempt (10 legs) | **Fail×3, rest green** — plx guest compared `kproof_off` against 570 instead of 568 (0x238); GFS2 patched `LS_RC=` serial line dropped by printk interleave (EIO evidence present). Both harness bugs fixed in `3c831fd`, checker tolerance re-validated against the real patched serial |
| 48821571666 | `3c831fd`, 12-leg matrix | **GREEN — 12/12 legs.** New: plx_dma (baseline binds OK on ne2k I/O BAR0 `0xc000`, unbind faults in `__plx_dma_stop+0xe`, CR2=0x1c238=port+0x10000+0x238; patched `-ENODEV`) and gpio-merrifield (baseline faults in `mrfld_gpio_probe+0x52` on piix3-ide I/O BAR1 `0x3f6`, CR2=0x103f6; patched `-ENODEV` both BARs). Regressions sbitmap/SELinux/GFS2/jffs2 all re-verified green (GFS2 baseline is the intentional spin leg, ends via guest watchdog) |

Rule (from `findings/audit2-docs.md` B1): link a run with its live
status as soon as it exists; never present it as proof until both
matrix jobs pass, and never leave "pending" pointing at a finished run.

## Where evidence lives

- Audits: `findings/audit1-*.md` (round 1), `findings/audit2-*.md`
  (round 2), Round 3 pending.
- Fixer reports: `findings/fix-*.md`, `findings/fix2-*.md`,
  `findings/fix3-docs.md` and the wave-3 sibling reports.
- Hunt/root-cause: `findings/fresh-*.md`, `findings/f2fs-evict.md`,
  `findings/syzbot-shortlist.md` (see `findings/f2fs-evict.md` for the
  chosen bug; `findings/ioat-probe.md` for the archived candidate).
- Archive index (per `findings/audit2-docs.md` m6): `patches/archive/`
  holds the superseded ioat patch, `report/archive/` the superseded
  ioat e-mail. Current submission: `patches/f2fs-evict-fix.patch`; no
  current f2fs report e-mail exists yet (created only after green CI).

## Standing notes

1. **`contect` spelling is verbatim identity, verify before send.**
   `contectforbusiness@proton.me` appears consistently in commits, the
   patch `From:`/`Signed-off-by:`, and `README.md`. It is treated as the
   mandated identity string, not a typo to "fix" — but confirm the
   mailbox is actually deliverable before any real `git send-email`
   (round-2 docs audit advice).
2. **Historical findings keep dated host paths.** `findings/*.md`
   written during the hunt retain `D:\bugs-in-linux\…` absolute paths as
   dated snapshots/evidence; they were deliberately not mass-edited
   (`findings/fix-docs.md` item 12). Current docs (`README.md`,
   `ci/README.md`, workflow) use repo-relative paths. This paragraph is
   the disposition record round 1 deferred here.
3. **Erratum — stale ioat paths in `findings/ioat-probe.md`.** Lines 129–130
   cited `patches/ioat-probe-fix.patch` and
   `report/ioat-pci-probe-email.txt` (pre-archive locations). Wave 3
   (Fixer 3D) corrected those two path lines only, to
   `patches/archive/…` and `report/archive/…`; the rest of that
   historical file is unchanged.
4. **Ratelimit-bucket / warn-collision note — CLOSED for patch v4.**
   Patch v4 (integrated `07ba47a`, verified by Round-3 patch audit)
   uses plain `f2fs_warn` with `__func__`, rendering
   `f2fs_post_evict_inode: inode is dirty, ino:N` — distinct from the
   baseline delete-path warn, so the checker anchor is unambiguous.
   The v3 ratelimited/shared-bucket concern no longer applies.
5. **F2fs report e-mail exists (draft, honest testing wording).**
   `report/f2fs-evict-email.txt` was created at close-out (no green
   CI run exists to cite; its Testing paragraph credits syzbot's
   reproduction and states local validation accurately). It is ready
   to send after the author (a) confirms the `contect…` mailbox
   spelling delivers and (b) re-checks lore for a duplicate patch
   (round-2/3 duplicate checks used mirrors; lore was bot-walled in
   this environment). `report/archive/` holds only the archived ioat
   candidate, which must not be sent as the f2fs fix.
6. **Docs findings are dated working reports.** The GPL-3.0-or-later
   claim in `README.md` covers project code/scripts; `findings/*.md`
   are dated audit/working reports without per-file SPDX headers
   (round-2 docs m3 disposition). `LICENSE` itself is verbatim
   GPL-3.0 text, correctly unedited.

## How to close the loop

1. Wave 3 landed (`07ba47a`); CI dispatched on the integrated tree
   (runs through `48382701675`, recorded above — none green, none
   claimed green).
2. Round 3 audit completed (patch process-only FIX-FIRST, CI PASS,
   docs narrow FIX-FIRST, guest NO-GO on the producer only).
3. Fix waves 4–5 landed (forensics, producer v4/v5, checker
   alignment); producer stopped after run 6 per the evidence above.
4. **Remaining (author actions, not agent work):** confirm the
   `contectforbusiness@proton.me` spelling delivers; re-check
   lore.kernel.org for any duplicate f2fs patch; then send
   `report/f2fs-evict-email.txt` (or equivalently
   `patches/f2fs-evict-fix.patch`) with `git send-email` to
   Jaegeuk Kim / Chao Yu, Cc linux-f2fs-devel + LKML.
