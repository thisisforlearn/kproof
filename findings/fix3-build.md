# Fix 3C — build/workflow minors (audit2-ci m1–m6)

Date: 2026-12-09 · Fixer: 3C · Source: `findings/audit2-ci.md` (verdict
PASS; minors m1–m6), after `findings/fix-build.md`,
`findings/fix-workflow.md`, `findings/fix2-workflow.md`.
Files edited (only): `ci/scripts/build-kernel.sh`,
`.github/workflows/kproof-verify.yml`, `ci/scripts/run-qemu.sh`
(comments only), `ci/scripts/make-initramfs.sh` (m6 guard only).
Kernel tree `D:\bugs-in-linux\linux` read-only (Kconfig verified
there). No build, boot, commit, or push performed. Other modified
paths in `git status` are parallel fixers' work, not touched here.

## Kconfig verification (read-only, in `linux/`)

| Symbol | Exists? type / deps | Evidence |
|---|---|---|
| `BLK_DEV_INITRD` | yes, `bool`, no deps gate | `linux/init/Kconfig:1324` |
| `SERIAL_8250` | yes, `tristate`, `depends on !S390` (satisfied on x86_64) | `linux/drivers/tty/serial/8250/Kconfig:7` (note: brief said `drivers/tty/Kconfig`; actual file is the 8250 subdir Kconfig) |
| `SERIAL_8250_CONSOLE` | yes, `bool`, `depends on SERIAL_8250=y`, selects `SERIAL_CORE_CONSOLE`/`SERIAL_EARLYCON` | `linux/drivers/tty/serial/8250/Kconfig:70-74` |
| `BINFMT_SCRIPT` | yes, `tristate`, `default y`; help warns scripts cannot run as module before it loads | `linux/fs/Kconfig.binfmt:99-111` |
| `RD_GZIP` (companion, audit m2) | yes, `bool`, `default y`, inside `if BLK_DEV_INITRD`, selects `DECOMPRESS_GZIP` | `linux/usr/Kconfig:55-58` |

All named symbols exist exactly as named and are `=y`-able on
x86_64, so none was dropped/note-only. `SERIAL_8250` and `RD_GZIP`
were added alongside the three brief-named symbols because the
audit's m2 demanded list includes them and they are load-bearing
companions: `SERIAL_8250_CONSOLE` cannot survive `olddefconfig`
unless its parent is `=y` (`depends on SERIAL_8250=y`), and the
initramfs image is gzipped (`*.cpio.gz`).

## Per-item changes

### m2 — boot-path config asserts (`ci/scripts/build-kernel.sh`) — FIXED
- `scripts/config -e` block (`build-kernel.sh:73-77`): added
  `BLK_DEV_INITRD`, `RD_GZIP`, `SERIAL_8250`, `SERIAL_8250_CONSOLE`,
  `BINFMT_SCRIPT` — same forced-built-in pattern as TMPFS/DEVTMPFS.
- Exact-`=y` survival loop (`build-kernel.sh:99-100`): added
  `CONFIG_BLK_DEV_INITRD CONFIG_RD_GZIP CONFIG_SERIAL_8250
  CONFIG_SERIAL_8250_CONSOLE CONFIG_BINFMT_SCRIPT`. Pattern remains
  `^${sym}=y$` with `::error::` + `exit 1`, so `=m`/`n`/missing
  after `olddefconfig` fails loud at build time instead of late at
  evaluate ("empty serial log") on `kernel_ref=master` drift.
- Rationale in comment (`build-kernel.sh:59-62`): INITRD/RD_GZIP =
  gzipped initramfs unpack, 8250 console = `console=ttyS0`,
  BINFMT_SCRIPT = `#!` `/init`.

### m3 — stale docs (build-kernel.sh + workflow header) — FIXED
- MODULES comment (`build-kernel.sh:50-54`): false "deliberately not
  enabled" claim replaced with the accurate wording — `CONFIG_MODULES`
  stays `=y` from defconfig but is unused; "the guest loads no
  modules; needed paths are built-in".
- Fault-injection notes in `build-kernel.sh:56-58` and workflow
  header (`.github/workflows/kproof-verify.yml:13-17`): both now say
  the reproducer arms f2fs fault injection via mount options, so
  `F2FS_FAULT_INJECTION` is load-bearing and must stay built-in;
  overlayfs is not mounted by the reproducer and remains insurance
  only. Wording is generic/value-free — no fault mask value is
  hardcoded in either comment; the mask lives only in the repro
  (Fixer 3B's file, not touched here).
- Not touched (out of permission): `ci/README.md` m3 sites — another
  fixer's file. Flagged here for completeness.

### m5 — zero-patch glob in checkpatch step (workflow) — FIXED
- Checkpatch `run:` block (`kproof-verify.yml:88-99`): mirrors
  build-kernel.sh's own guard. `shopt -s nullglob` +
  `patches=("$GITHUB_WORKSPACE"/patches/*.patch)` +
  `shopt -u nullglob`, then an explicit count assert: zero patches
  in this patched-only step emits
  `::error::no patches to check in … (patched leg with no patch is a
  harness bug)` and exits 1, instead of the loop running once on the
  literal glob and perl dying rc=255 ("Can't open"). The absolute
  glob and the `cd "$LINUX_DIR"` fix from Fixer 2B are unchanged;
  the rest of the loop (per-patch logs, rc ∈ {0,1}, `^total:` and
  `^ERROR` gates) is verbatim.

### m6 — make-initramfs reuse guard (`ci/scripts/make-initramfs.sh`) — FIXED
- Verified round-1 self-packing guard still present
  (`make-initramfs.sh:27-52`: image-inside-dir `case` → `::error::`
  + exit 1; `/` dir edge remains as previously noted, not worsened).
- New guard at start of writes (`make-initramfs.sh:54-65`), right
  after that check: if `$INITRAMFS_DIR/bin/busybox` exists or
  `$INITRAMFS_DIR/lib/modules` is a directory, print
  `::warning::staging dir … reused (previous pack present…); stale
  files may be packed` to stderr, and `rm -rf` the known stale
  `lib/modules` subtree (guarded against `INITRAMFS_DIR=/`). CI uses
  a fresh `$RUNNER_TEMP/initramfs`, so CI is unaffected (guard never
  fires there).
- Scope kept minimal/host-side only: this script runs on the CI/local
  Linux host over a plain staging dir, never inside the guest; no
  broad `rm -rf` of the staging root, and no mounted guest dirs are
  touched. Warning (not silent clean) because arbitrary other stale
  files could still pack — the warning is the protection.

### m1 — required-artifact collective semantics (workflow comment) — DOCUMENTED
- Three-line comment above `Upload required artifacts`
  (`kproof-verify.yml:171-173`): `if-no-files-found: error` is
  collective upload-artifact semantics — errors only when the total
  match count is zero; a missing subset only warns; the
  build/evaluate steps remain the verdict gate. Documentation-only,
  per brief (no per-file step split, no behavior change).

### m4 — `-machine pc` pins family, not version (run-qemu.sh comment) — DOCUMENTED
- Comment at `-machine pc` (`run-qemu.sh:61-64`, comments only, no
  behavior change): `pc` is QEMU's rolling alias for the newest
  i440FX machine, so the revision follows the runner's QEMU version;
  the i440FX family is pinned (not pc vs q35), not an exact
  versioned `pc-i440fx-<ver>`. No version pin was churned blindly.

## Validation (executed, 2026-12-09)

- YAML: `yaml.safe_load` on `.github/workflows/kproof-verify.yml`
  OK (job `qemu-repro`, 12 steps listed).
- `bash -n` via `D:\MSYS2\usr\bin\bash.exe`: rc 0 for all 9 workflow
  `run:` blocks (extracted from the parsed YAML to a temp file) and
  for `build-kernel.sh`, `run-qemu.sh`, `make-initramfs.sh` —
  `ALL_OK`.
- `git diff` over the four permitted files re-read: changes are
  exactly the five `-e` lines + five asserts + comment rewrites
  (build-kernel), nullglob guard + two comments (workflow),
  local-reuse warning block (make-initramfs), comment-only
  (run-qemu). No fault-mask value appears in any edited comment.
- Not run (brief): kernel build (so `olddefconfig` survival of the
  five new symbols is asserted-by-construction and fail-loud, not
  yet proven on a runner), QEMU boot, or a real initramfs pack.
  First dispatch remains the integration test; the new asserts make
  any drift fail at build time with the symbol named.
