# AUDIT — kproof audit/fix loop record (living document)

- Created: 2026-12-09 by Fixer 3D (docs sync), closing audit round-1/2
  item B1 (`findings/audit1-docs.md`, `findings/audit2-docs.md` B1: this
  file was referenced by `README.md` but did not exist).
- Status at creation: fix wave 3 in progress; **Round 3 audit pending**.
  Nothing in this file claims a CI run is green unless the linked run
  page says so — see "Current CI runs" below.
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
| Fix wave 3 (this wave) | Fixer 3A patch (v4 format/warn), Fixer 3B repro (footer-only mask + producer) + checker, Fixer 3C build/workflow minors, Fixer 3D docs sync (this file) | In progress at time of writing; outcomes to be confirmed at integration and by Round 3 | `findings/fix3-docs.md` (3D); 3A/3B/3C reports to be added by their fixers |
| Round 3 audit | pending | **Pending** — re-attack waves 2–3 against the integrated tree | (to be created) |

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
| 48363231509 | `c0ff207`, manual dispatch 2026-12-09 | **In progress at time of writing — not yet green; result pending, see GitHub Actions** |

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
4. **Ratelimit-bucket / warn-collision note — applies to patch v3.**
   Patch v3 used `f2fs_warn_ratelimited` (shared bucket via
   `f2fs_printk`, text identical to the baseline delete-path warn —
   Round-2 guest B3 / patch audit). Fixer 3A's wave-3 patch v4 (plain
   `f2fs_warn`, distinct post-evict text, format-patch subject
   separator) was present in the working tree when this file was
   checked in wave 3, which would supersede this note. **Update /
   close this note at integration** once v4 is committed and verified
   by Round 3 — do not treat the supersession as already proven.
5. **No f2fs report e-mail yet.** `report/` will gain the current
   plain-text report/patch e-mail only after a green CI run; until
   then `report/archive/` holds only the archived ioat candidate, which
   must not be sent as the f2fs fix.
6. **Docs findings are dated working reports.** The GPL-3.0-or-later
   claim in `README.md` covers project code/scripts; `findings/*.md`
   are dated audit/working reports without per-file SPDX headers
   (round-2 docs m3 disposition). `LICENSE` itself is verbatim
   GPL-3.0 text, correctly unedited.

## How to close the loop

1. Wave 3 lands (patch v4, repro/checker, build/workflow minors, docs).
2. Dispatch CI on the integrated tree; record both leg results in the
   table above (replace "pending" with the actual conclusion).
3. Round 3 audit re-attacks the integrated tree; append its row here.
4. Only after a green run: create the f2fs report e-mail under
   `report/`, update `README.md` step 4 / status to present tense, and
   verify the `contect…` mailbox delivers before `git send-email`.
