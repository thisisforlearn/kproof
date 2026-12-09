# FIXER 5 — Docs, hygiene, report dir

- Date: 2026-12-09. Role: docs/hygiene/report-dir fixer (kproof).
- Read first: `findings/audit1-docs.md` (blocker B1/B2, majors M1–M5,
  minors) and `findings/audit1-ci.md` M7 (repro/overlay/fault-injection
  claims). Also read, read-only for reference only and not edited by
  this fixer: `ci/scripts/check-log.sh`, `ci/scripts/repro-f2fs.sh`,
  `ci/scripts/build-kernel.sh`, `ci/scripts/run-qemu.sh`,
  `ci/scripts/make-initramfs.sh`, `.github/workflows/kproof-verify.yml`,
  `patches/f2fs-evict-fix.patch`.
- Files edited/moved by this fixer only: `README.md`, `ci/README.md`,
  `.gitignore`, `ci/repro/f2fs-repro.c` (header comment only),
  `report/ioat-pci-probe-email.txt` → `report/archive/ioat-pci-probe-email.txt`
  (move only), and this file. No kernel-tree, script, workflow, or
  patch-content changes by this fixer. No commit/push.

## Per-item changes

### 1. `README.md` — author line (audit M1)

- `**Author: Vaibhav Agarwal** (legal name: Vaibhav)` →
  `**Author: Vaibhav (Vaibhav Agarwal)**`.
- Profile links (GitHub/GitLab/Hugging Face) kept exactly.

### 2. `README.md` — license section (audit M2)

- Project license claim changed from "GNU General Public License v3.0"
  to "**GPL-3.0-or-later** (GNU General Public License v3.0 or later)",
  matching every script/workflow SPDX header.
- `Copyright © 2026 Vaibhav (kproof)` kept; gnu.org link kept.
- Kernel-patch GPL-2.0 exception paragraph kept unchanged in substance.

### 3. `README.md` + `report/` — archived ioat candidate (audit B1/M5)

- Moved `report/ioat-pci-probe-email.txt` →
  `report/archive/ioat-pci-probe-email.txt` (created `report/archive/`
  via `Move-Item` inside the repo). Content not edited: verified
  byte-identical (`git hash-object` on the archived file equals
  `HEAD:report/ioat-pci-probe-email.txt`,
  `298e08e0503432a362771d98e73d7f3b5a786254`). The e-mail contains an
  inline diff and no `patches/…` path reference, so no path edit inside
  it was needed.
- README "How kproof works" step 4 now notes the previous candidate's
  e-mail is archived under `report/archive/`.
- Repository-layout row: `report/` ("the exact e-mail to send") →
  `report/archive/` (archived previous-candidate e-mail; current f2fs
  report e-mail to be added under `report/` after a green CI run).
- Stale patch path `patches/ioat-probe-fix.patch` →
  `patches/archive/ioat-probe-fix.patch`; status paragraph also cites
  `report/archive/ioat-pci-probe-email.txt` as the archived previous
  candidate.

### 4. `README.md` — Current status (audit B2)

- Replaced stale "Fresh hunt in progress" prose with current truth:
  fresh hunt complete 2026-12-09; chosen bug = `f2fs_evict_inode`
  BUG_ON (syzbot extid `5c81eb8c0a380fa578b5`); fix patch at
  `patches/f2fs-evict-fix.patch`; CI verification run link =
  "pending — see `findings/AUDIT.md`" (no run URL invented); audit
  loops noted as in progress/completed per `findings/AUDIT.md`.
- Official-places list, contributing/commit rules, and e-mail
  addresses (lines 13–32) verified unchanged in the diff — kept
  exactly as before (they passed audit).

### 5. `ci/README.md` — pass/fail signatures

- Baseline: `kernel BUG at fs/f2fs/inode.c:` co-located with a
  `f2fs_post_evict_inode+0x…` frame within the following 30 lines
  (mirrors the current checker).
- Patched: no BUG/panic; fix warning `inode is dirty, ino:` required;
  at least 2 `finished rc=137` iteration lines required; guest
  `F2FS-REPRO: done` marker required.

### 6. `ci/README.md` — overlay/fault-injection honesty + guest teardown (audit CI M7)

- New note: the vendored C repro mounts f2fs directly on loop devices;
  it has no textual overlayfs mount and no fault-injection mount
  option. `OVERLAY_FS`/`F2FS_FAULT_INJECTION` stay built-in only as
  cheap insurance because syzbot crash logs for this bug family show
  fault-injection activity in other variants; they are not exercised
  by this repro.
- New teardown paragraph: between bounded iterations the guest kills
  the reproducer process group/survivors, then syncs, `drop_caches`,
  and `umount`s leaked mounts to force dirty-inode eviction rather
  than relying on idle shrinker timing or shutdown.
- Pieces table synced: repro row (no overlay/fault-injection claims),
  `build-kernel.sh` row (bzImage-only, no `modules_install`,
  `TMPFS`/`DEVTMPFS` added, insurance wording), `repro-f2fs.sh` row
  (setsid-bounded iterations, `rc=137`, teardown), `make-initramfs.sh`
  row (no kernel modules), `run-qemu.sh` row (`-d int,guest_errors`).

### 7. `ci/README.md` — timing (audit docs m3 / CI M5)

- Removed "~10–15 min" claim. Now states typical wall time varies
  with runner load, and lists the bounding limits: job timeout
  150 min, build-step timeout 120 min, QEMU host timeout 900 s in
  the workflow (`QEMU_TIMEOUT` env) / 600 s script default, guest
  watchdog 240 s.

### 8. `ci/README.md` — local-run section

- `REPRO_BINARY` compile step (`gcc -static -O2 -pthread …`) called
  out as required before `make-initramfs.sh`.
- BzImage-only build stated (no `modules_install`; test path built-in).
- `setsid` requirement documented: guest busybox must provide
  `setsid` so the driver can launch `/f2fs-repro` in its own
  session/process group and kill the whole group between iterations;
  `make-initramfs.sh` asserts required applets. Also notes
  `QEMU_TIMEOUT=900` locally matches the workflow bound.

### 9. `ci/README.md` — assumptions list refreshed

- Superseded stale items replaced with the current design: static
  compile, loop/`BLK_DEV_LOOP_MIN_COUNT` ≥ 6 + `setsid`/`timeout`/`kill`
  applets + writable rootfs, exact built-in `=y` asserts including
  `TMPFS`/`DEVTMPFS`, teardown-forced eviction with warn +
  `finished rc=137` ×≥2 + `done` gate, and the 240 s / 900 s / 600 s
  bounds with overlay/fault-injection as insurance only.

### 10. `ci/repro/f2fs-repro.c` — header comment only (audit M3)

- Added one line inside the existing provenance comment block:
  `License: GPL-3.0-or-later (project license; see LICENSE). Autogenerated reproducer data/code as downloaded from syzbot.`
- `git diff` for this file is exactly that one comment line; no code
  lines altered; existing syzbot provenance lines kept.

### 11. `.gitignore` — local-run artifacts (audit M4)

- Kept all existing entries (`/linux/`, `/artifacts/`, `*.log`) and
  appended, under a "Local-run artifacts" comment:
  `/build/`, `/vmlinux`, `/initramfs.cpio.gz`, `/f2fs-repro`.

### 12. Host paths in historical findings — deliberately not mass-edited

- Historical `findings/*.md` files retain their `D:\…` host paths as
  dated snapshots/evidence; they were not mass-edited by this fixer.
- Current docs (`README.md`, `ci/README.md`) use repo-relative paths.
- Main agent to record this disposition in `findings/AUDIT.md`.

## Deliberately deferred (main agent)

- **f2fs report e-mail creation**: no current-submission e-mail exists
  under `report/` yet. Create it only after a green f2fs CI run
  (audit B1); until then `report/archive/` holds only the archived
  ioat previous candidate.
- **CI verification run link in `README.md`**: left as
  "pending — see `findings/AUDIT.md`". Main agent fills in the real
  run URL after green CI; no URL was invented here.
- **`findings/AUDIT.md` creation**: referenced by README but created
  by the main agent (outside this fixer's write scope); also the
  place to record the host-path disposition (item 12) and the stale
  ioat path still cited in historical `findings/ioat-probe.md`
  (audit M5, historical file — not edited here).
- Script/workflow/patch fixes proper (checker, guest teardown,
  bzImage-only build, QEMU timeouts): owned by the other fixers;
  this fixer only read their current state and mirrored it in docs.

## Verification

- `git diff` reviewed for `README.md`, `ci/README.md`, `.gitignore`,
  `ci/repro/f2fs-repro.c`: README official-places/commit-rules/e-mails
  unchanged; repro diff is the single added license comment line.
- Archive move is byte-identical (hash-object equality above).
- No other repo files written by this fixer besides the move and
  `findings/fix-docs.md`.
