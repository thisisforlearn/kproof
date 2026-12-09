# Fixer 3 — kernel build + QEMU runner fixes

Date: 2026-12-09 · Audit source: `findings/audit1-ci.md` (blocker B1,
majors M2/M3/M5, minors m3/m4/m6 in scope here) · Files edited (only):
`ci/scripts/build-kernel.sh`, `ci/scripts/run-qemu.sh` · Kernel tree at
`D:\bugs-in-linux\linux` treated read-only (Kconfig verified there, see
table). No build, run, commit, or push performed.

## Kconfig verification (read-only, in `linux/`)

| Symbol | Exists? | Evidence |
|---|---|---|
| `F2FS_FS_XATTR` | yes, `bool`, `depends on F2FS_FS`, `default y` | `linux/fs/f2fs/Kconfig:44-47` |
| `F2FS_FS_POSIX_ACL` | yes, `bool`, `depends on F2FS_FS_XATTR`, `select FS_POSIX_ACL`, `default y` | `linux/fs/f2fs/Kconfig:54-58` |
| `F2FS_FS` / `F2FS_CHECK_FS` / `F2FS_FAULT_INJECTION` | yes | `linux/fs/f2fs/Kconfig:2`, `:79`, `:87` |
| `BLK_DEV_LOOP` | yes, `tristate` | `linux/drivers/block/Kconfig:144` |
| `BLK_DEV_LOOP_MIN_COUNT` | yes, `int`, `depends on BLK_DEV_LOOP`, `default 8` | `linux/drivers/block/Kconfig:179-182` |
| `OVERLAY_FS` | yes, `tristate` | `linux/fs/overlayfs/Kconfig:2` |
| `TMPFS` | yes | `linux/fs/Kconfig:167` |
| `DEVTMPFS` | yes | `linux/drivers/base/Kconfig:31` |
| `DEBUG_INFO_NONE` | yes | `linux/lib/Kconfig.debug:275` |

All symbols named in the task brief exist, so all are enabled **and**
exact-`=y`-asserted (no symbol had to be dropped/note-only).

## Per-audit-item changes

### B1 — QEMU `in_asm` firehose (`run-qemu.sh`) — FIXED
- Removed `in_asm` from the default `-d` flags; default is now exactly
  `int,guest_errors`, built as `QEMU_DEBUG_FLAGS="int,guest_errors"`.
- Added opt-in `QEMU_EXTRA_D` (default empty): appended to
  `QEMU_DEBUG_FLAGS` only inside `if [ -n "$QEMU_EXTRA_D" ]` — the exact
  pattern the audit demanded. Header documents it as diagnostic-only and
  "never set this in the default workflow".
- The literal trace-flag token no longer appears anywhere in
  `run-qemu.sh` (comments say "instruction-trace flag"), so no stale
  default-path claim survives. Locations: `run-qemu.sh:21-26` (header),
  `:37`, `:51-57`, `:73` (`-d "$QEMU_DEBUG_FLAGS"`).

### M2 — packing every defconfig module into a guest that loads none (`build-kernel.sh`) — FIXED
- Build line is now bzImage only: `make O="$BUILD_DIR" -j"$JOBS" bzImage`
  (`build-kernel.sh:110`); `modules` target removed.
- Deleted the module-install step, the `depmod` step, and the
  build/source symlink cleanup (all three gone; the words no longer
  appear in the script).
- `INITRAMFS_DIR` is no longer required/consumed by this script (the
  `: "${INITRAMFS_DIR:?...}"` guard and its header entry were removed;
  one explanatory comment mention remains). It remains a
  `make-initramfs.sh` concern; a workflow that still exports it is
  harmless. This also removes the m6(a) "modules accumulate across
  `kernel_ref` changes in a reused staging dir" hazard from this script.
- Kept: patch application (`git apply --verbose`, unchanged),
  `defconfig`, all config tweaks, `O=` build, and the `kernelrelease`
  echo (`KVER=$(make -s O="$BUILD_DIR" kernelrelease)` retained purely
  for the final `echo`, `build-kernel.sh:112-114`).

### M3 — incomplete / `=m`-accepting survival check (`build-kernel.sh`) — FIXED
- Survival loop now asserts **exact `=y`** (pattern `^${sym}=y$`, no
  y-or-m tolerance) for all ten required symbols: `CONFIG_F2FS_FS`,
  `CONFIG_F2FS_CHECK_FS`, `CONFIG_F2FS_FAULT_INJECTION`,
  `CONFIG_OVERLAY_FS`, `CONFIG_BLK_DEV_LOOP`, `CONFIG_TMPFS`,
  `CONFIG_DEVTMPFS`, `CONFIG_F2FS_FS_XATTR`, `CONFIG_F2FS_FS_POSIX_ACL`,
  `CONFIG_DEBUG_INFO_NONE` (`build-kernel.sh:92-100`). This adds the
  previously-omitted `TMPFS`/`DEVTMPFS` (audit M3.1) and closes the
  `=m` hole (M3.2). `CONFIG_MODULES` is no longer asserted.
- `BLK_DEV_LOOP_MIN_COUNT` is now set explicitly to 8 via
  `scripts/config --file "$CONFIG" --set-val BLK_DEV_LOOP_MIN_COUNT 8`
  (`build-kernel.sh:85`, before `olddefconfig`) and asserted exact
  `^CONFIG_BLK_DEV_LOOP_MIN_COUNT=8$` (`build-kernel.sh:102-105`),
  instead of trusting the Kconfig default (M3.3).
- Fail-loud style preserved: every assert still emits `::error::…` and
  `exit 1` (message now says "missing or not =y").

### M5 — TCG time margin (`run-qemu.sh`) — PARTIALLY FIXED HERE (by design)
- This script keeps `QEMU_TIMEOUT` default **600** unchanged, per brief;
  the header now records that the workflow overrides it to 900 for the
  patched leg. Removing `in_asm` (B1) and the module bloat (M2) returns
  the TCG overhead the audit identified, which is the script-side half
  of M5.
- Kept as required: `-cpu max`, `QEMU_MEM` default `512M`, `-smp 2`,
  `-nic none`, `timeout --signal=TERM --kill-after=20`, and exact rc
  echo/propagation (`124`/`137` cases, `exit "$rc"`). The workflow-side
  `QEMU_TIMEOUT=900` override and any `-smp` tuning are outside the two
  files I may edit; nothing here assumes them.

### M7 — comments misdescribing overlay/fault-injection — FIXED (script side)
- Old comments claiming "the reproducer's mount options use it" /
  "stacks it over the f2fs mount" replaced with an honest note
  (`build-kernel.sh:56-63`): the vendored repro text contains no overlay
  mount and no fault-injection mount option, so neither
  `F2FS_FAULT_INJECTION` nor `OVERLAY_FS` is claimed load-bearing; both
  are kept built-in at ~zero cost because crash logs for this bug family
  show fault-injection mount activity (overlay stacking may have been
  lost in repro generation — a repro issue, not a harness one), and
  removing them later would be a safe optimisation, not a fix.
- Added the real mount-opt defaults the audit named:
  `-e F2FS_FS_XATTR` and `-e F2FS_FS_POSIX_ACL` (`build-kernel.sh:67-68`),
  both exact-`=y`-asserted. `README`/workflow wording is another
  fixer's file and was not touched.

### m3 — missing explicit `-machine` (`run-qemu.sh`) — FIXED
- Added `-machine pc` explicitly as the first QEMU arg
  (`run-qemu.sh:60-64`), with a comment pinning the boot environment
  against a future QEMU default change.

### m4-adjacent — stale serial log (`run-qemu.sh`) — STRENGTHENED
- The serial log is now truncated **at start** — `mkdir -p` of its
  dirname, then `: > "$SERIAL_LOG"` — immediately after defaults are
  resolved and **before** the QEMU-binary/image existence checks
  (`run-qemu.sh:39-44`, truncate at `:44` precedes the check at `:46`).
  A missing-QEMU / missing-image failure therefore leaves an empty log,
  never a previous run's passing one, for the evaluate step to judge.
- The QEMU rc masking decision itself (workflow `|| true`, evaluate
  step as gate) is workflow/check-log territory — not edited here.

### m6 — staging-dir reuse hazards — PARTIALLY FIXED HERE
- The `modules_install`-into-reused-`INITRAMFS_DIR` accumulation hazard
  is gone with M2 (this script no longer installs modules anywhere).
  The remaining m6 items (`INITRAMFS_IMAGE` inside `INITRAMFS_DIR`
  self-packing, kernelrelease-vs-staging match) live in
  `make-initramfs.sh` and are another fixer's scope.

### `-e MODULES` removal (brief decision, recorded)
- Dropped `-e MODULES` deliberately: the guest loads no modules and only
  the bzImage is built, so loadable-module support is unneeded; all
  required functionality is forced built-in and exact-`=y`-asserted.
  Comment at `build-kernel.sh:50-54` states this (without the literal
  flag token). Note defconfig may still set `CONFIG_MODULES=y` on its
  own — harmless, and nothing in the guest depends on it.

### Stale comments (modules/ioat)
- Removed the header claim that modules are installed into
  `INITRAMFS_DIR/lib/modules/<kernelrelease>`; no `ioat` (or similar
  stale) reference exists in either edited file (verified by scan).

### Audit items NOT addressed here (out of my two-file scope)
M1 (workflow checkpatch), M4 (workflow artifact upload), M6 (busybox
applets in `make-initramfs.sh`), m1 (`.gitattributes`), m2, m5, m7
(workflow hygiene), and the README half of M7. I did not modify those
files; other modified files visible in `git status` pre-date/are
outside this fix and were not touched by me.

## Validation (static only — limits stated plainly)

- **No bash was executed on this host** (per brief: no bash available/
  permitted here), and no kernel build or QEMU run was performed. So
  there is **no** `bash -n` syntax check, no `olddefconfig` survival
  proof, and no boot test behind this fix — those must happen on the
  first Linux/CI dispatch.
- A Python static scan (49 checks) over both edited files passed with
  0 failures, verifying presence/absence/order, including: no
  `modules_install`/`depmod`/`-e MODULES`/`CONFIG_MODULES`/y-or-m
  tokens in `build-kernel.sh`; bzImage-only make line; `kernelrelease`
  echo kept; all ten `-e` enables and exact-`=y` asserts;
  `--set-val BLK_DEV_LOOP_MIN_COUNT 8` plus exact `=8` assert; `-d`
  disables and `::error::` + `exit 1` style kept; no `in_asm` token in
  `run-qemu.sh`; `int,guest_errors` default with conditional
  `QEMU_EXTRA_D` append; `-machine pc`; serial-log truncation ordered
  before the QEMU check with `mkdir -p` of the dirname; `-cpu max`,
  `512M`, `-nic none`, `600` default, timeout handling and rc exit
  unchanged; LF-only line endings in both files.
- Kconfig symbol existence/defaults were verified directly against the
  read-only kernel tree (table above), not assumed.
- Residual risk to burn down on first dispatch: `scripts/config`
  accepting `--set-val` + the new `-e` symbols against a future
  `kernel_ref=master` (the exact-`=y`/`=8` asserts fail loud if not),
  and the assumption that no defconfig-`=m` driver is needed by the
  guest (consistent with the audit: the guest payload has no
  `modprobe`/`insmod` at all).
