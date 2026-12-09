# Fix 4 — initramfs packer + GitHub workflow + .gitattributes (2026-12-09)

Scope honored: edited only `ci/scripts/make-initramfs.sh` and
`.github/workflows/kproof-verify.yml`, created `.gitattributes`, wrote
this file. No kernel-tree or other repo files modified by this fixer
(other modified paths visible in `git status` during the session are
parallel fixers' work, including the guest-driver rewrite noted
below, which landed mid-task and was re-read before finalizing
applet alignment). No commit/push.

## TASK 1 — `ci/scripts/make-initramfs.sh`

- **Applet verification (audit M6).** After copying busybox, the
  script runs `"$BUSYBOX" --list`, falling back to `--list-full` if
  `--list` fails (hard error if both fail). `--list-full` path
  entries (`/bin/sh`) are normalized to bare names via
  `sed 's|.*/||'`, then every required applet is checked with
  `grep -qx`; all missing names are collected and reported in one
  `::error::… missing required busybox applets:…` line and the
  script exits 1.
- **Required set / symlink alignment.** Required set =
  prescribed critical set
  (`sh mount sleep poweroff kill dd env setsid ps ls cat grep printf`)
  **plus** the external applets the current guest driver actually
  invokes and that were discovered on re-reading the rewritten
  `repro-f2fs.sh`: `mkdir rm awk sed sync umount` (grep already in
  the prescribed set). Rationale per applet, also commented in the
  script: `setsid` = process-group launch (audit1-guest B2);
  `grep` = `/proc/filesystems` f2fs check; `sed`/`awk` =
  `/proc/<pid>/stat` survivor scan and `/proc/mounts` parsing;
  `mkdir`/`rm` = `/tmp` writability probe; `sync`/`umount` =
  teardown eviction steps.
  - `timeout` is **not** required: the current driver deliberately
    does not use it (repro header: timeout would orphan workers;
    `setsid` + group `kill` replaced it). It remains in the symlink
    list as a harmless extra only, so any pre-setsid driver still
    finds it.
  - `ps ls cat dd env` are retained as required per the prescribed
    critical set even though the current driver scans `/proc`
    directly and does not invoke them (audit M7 listed `ps` as the
    alternate survivor scan). This is stricter than current usage;
    Ubuntu `busybox-static` ships all of them.
  - `seq` is deliberately absent from both lists: the driver uses
    shell arithmetic (`i=$((i + 1))`), never `seq` (checked).
- **Symlink list** = previous list unchanged, **plus** `setsid ps`
  (prescribed) **plus** `sync rm` (required by the current driver's
  actual calls; previously absent — a blind-symlink gap of exactly
  the M6 class). `mkdir awk sed umount` were already symlinked.
- **lib/modules warning removed.** The build no longer installs
  modules (confirmed in the concurrently updated
  `build-kernel.sh`: "Only the bzImage is built"), so the obsolete
  `::warning::no …/lib/modules` block was replaced with a single
  info line (`Packing initramfs from … (no kernel modules)`), the
  header comment/`INITRAMFS_DIR` doc were updated to drop the
  modules claim, and no `lib/modules` content is expected or packed.
- **Self-packing guard (audit m6).** Early, before any writes: both
  paths are made absolute (`$PWD` prefix if relative), trailing
  slash on the dir stripped, normalized with `realpath -m` when
  available (GNU coreutils on Ubuntu; logical path otherwise), then
  `case "$_image_abs" in "$_dir_abs" | "$_dir_abs"/*)` fails with
  `::error::INITRAMFS_IMAGE (…) resolves inside INITRAMFS_DIR (…)`.
  Tested the case pattern in isolation: `/tmp/stage/out` matches,
  `/tmp/stage2/out` and `/tmp/other` correctly do not.
- Kept unchanged: SPDX header, `ldd` dynamic-link check,
  `REPRO_BINARY` copy/warning, `/init` wrapper (its comment —
  mount pseudo-fs, run driver, power off — is still accurate).

## TASK 2 — `.github/workflows/kproof-verify.yml`

- **apt:** added `perl file` (audit M1/m2 — both were previously
  relied on from the runner image).
- **Checkpatch rewrite (audit M1):** per-patch log
  `"$RUNNER_TEMP/checkpatch-$(basename "$p" .patch).log"`;
  aggregate `"$RUNNER_TEMP/checkpatch.log"` is created first
  (`: >`), each patch header + per-patch log appended to it.
  Perl runs under `set +e` with `rc` captured (`set -e` restored
  immediately after). Hard-fail (aggregated `fail=1`) if
  rc ∉ {0,1}; hard-fail if the per-patch log lacks `^total:`
  (checkpatch summary — proves it actually ran; format verified at
  `linux/scripts/checkpatch.pl:7929` in the read-only kernel tree);
  fail if the per-patch log (not the cumulative aggregate — the old
  wrong-attribution bug) contains `^ERROR`. Aggregate is `cat`ed at
  the end and uploaded via the debug bucket; step exits with the
  aggregated fail flag. No `|| true` remains.
- **Static assert (audit m2):** compile step now asserts
  `file "$REPRO_BINARY" | grep -q 'statically linked'`, else
  `::error::… is not statically linked` + `exit 1` (in an `if !`
  guard so it is robust under the default `bash -eo pipefail`).
- **QEMU step (audit m4/m5-tail):** `env: QEMU_TIMEOUT: "900"`
  (confirmed: `run-qemu.sh` reads `QEMU_TIMEOUT`, default 600).
  Run block uses `set +e`, runs the script, then
  `echo "qemu rc=$?"` for triage visibility, with a comment stating
  the Evaluate step supersedes the QEMU rc by design (it gates on
  serial-log content). No `|| true`.
- **Evaluate step (audit m5):** `env: APPLY_PATCH: ${{ matrix.apply_patch }}`
  added; shell branches on `"$APPLY_PATCH"` — the single env idiom,
  same as the build step. No `${{ }}` interpolation in shell.
- **Uploads split (audit M4):**
  - A (always-required): `serial-${{ matrix.apply_patch && 'patched' || 'baseline' }}`
    with `serial.log`, `bzImage`, `.config`, `initramfs.cpio.gz`,
    `if-no-files-found: error`.
  - B (best-effort): `debug-…` with `qemu-debug.log`, `vmlinux`,
    `checkpatch.log`, `if-no-files-found: warn`.
  Both `if: always()`, `retention-days: 14`. This also fixes the
  old conflation where the baseline leg (no `checkpatch.log` by
  design) forced `warn` on the one bucket holding required files.
- **Action pinning (audit m7):** resolved via read-only API
  `gh api repos/actions/checkout/git/refs/tags/v4` →
  `11d5960a326750d5838078e36cf38b85af677262` (object type `commit`),
  and `gh api repos/actions/upload-artifact/git/refs/tags/v4` →
  `ea165f8d65b6e75b540449e92b4886f43607fa02` (object type
  `commit`). Both are pinned as
  `uses: actions/<repo>@<full-sha> # v4`. No SHA was invented;
  risk accepted: none beyond upstream tag mutability, now fixed —
  the `# v4` comment records the floating tag the SHA was taken
  from at pin time; bump deliberately when moving majors.
- Kept: pinned kernel SHA default
  (`36727e33dc6a7655d52370afb22696a0b418d70c`), matrix
  `[false, true]` with `fail-fast: false`, job/step timeouts, all
  `Prepare paths` env wiring. Header comment corrected honestly:
  F2FS fault-injection + overlayfs are enabled as built-ins but the
  vendored C repro does not textually use them — cheap insurance
  against mount-option drift, not a usage claim (audit M7).

## TASK 3 — `.gitattributes` (new, repo root)

Targeted LF list (chosen over `* text=auto eol=lf`):
`*.sh`, `*.yml`, `*.patch`, `*.c`, `*.md` each `text eol=lf`.
Justification: these are the file classes that break on Linux if a
Windows `autocrlf=true` checkout writes CRLF (patch context
matching, `#!` shebangs, YAML). A blanket `* text=auto` would also
subject future binary artifacts (images, cpio, firmware blobs) to
conversion heuristics and is unnecessary in a repo whose Linux
kernel copy is a submodule with its own attributes (superproject
attributes do not apply inside a submodule). Verified with
`git check-attr`: all five patterns report `text: set, eol: lf`.

## Validation (executed, 2026-12-09)

- `python -c` + `yaml.safe_load` on the workflow: **OK** (job
  `qemu-repro`, 12 steps listed).
- `bash -n ci/scripts/make-initramfs.sh` (Git Bash): **rc 0**.
- Every workflow `run:` block extracted from the parsed YAML and
  `bash -n`-checked: **all rc 0** (9 run blocks).
- Self-packing `case` pattern tested in isolation (see above):
  correct inside/outside discrimination.
- `git check-attr` on `.sh/.yml/.patch/.c/.md`: `eol=lf` applied.
- Not run: full CI dispatch, QEMU boot, or a real
  `make-initramfs.sh` execution (no busybox on this Windows host);
  applet-list logic is syntax-checked and pattern-tested only.
