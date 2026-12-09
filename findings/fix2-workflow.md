# Fix 2B — workflow checkpatch invocation (cwd)

Date: 2026-12-09 · Fixer 2B
File edited: `.github/workflows/kproof-verify.yml` only (Checkpatch step,
lines 76–112 after the edit). No kernel-tree or other repo files touched,
no commit/push.

## Root cause

The `Checkpatch (patched kernel only)` step ran

```sh
perl "$LINUX_DIR/scripts/checkpatch.pl" --strict "$p"
```

with the default GitHub Actions working directory, i.e. cwd =
`$GITHUB_WORKSPACE` (this repo's root), **not** the kernel top-level.
`checkpatch.pl` decides how to parse its input from its surroundings:
run from a kernel tree it treats the file as a patch/diff; run from an
unrelated directory it falls back to treating the input as a plain
text file.

Consequences on a unified diff checked as plain text:

- 73 lines checked instead of 16 (the whole patch file, including
  `diff`/`index`/`---`/`+++` headers and context).
- Legal single-space diff context blank lines (a line containing only
  the one leading space that marks a context line, e.g. an empty
  context line in `fs/f2fs/inode.c`) are read as lines with trailing
  whitespace → `ERROR: trailing whitespace`.

That is exactly what the CI annotations showed: runs 48353648512 and
48360762419, patched leg, "checkpatch reported ERRORs … trailing
whitespace #59/#71" — both are context blank lines, not defects in the
patch. The false ERRORs tripped the step's per-patch `^ERROR` gate and
killed the patched leg before the kernel was even built. Running the
same script from the kernel top-level (cwd = `$LINUX_DIR`) parses the
patch properly: 16 lines checked.

Note the M1 robustness fixes (per-patch logs, rc handling, `total:`
assert — see `findings/audit1-ci.md` M1) were *not* the bug here: they
correctly turned a real `^ERROR` in the log into a failure. The input
to the gate was wrong because the invocation context was wrong.

## Fix

In the Checkpatch step only (`.github/workflows/kproof-verify.yml:81-88`):

1. `cd "$LINUX_DIR"` before the loop — run checkpatch from the kernel
   top-level, matching documented kernel usage. Proved correct by the
   73→16 line-count change above.
2. Patch glob made absolute so the `cd` cannot break it:
   `for p in "$GITHUB_WORKSPACE"/patches/*.patch; do` (was the relative
   `patches/*.patch`).
3. Added a comment at the `cd` explaining why cwd matters, so a future
   editor does not "tidy" it back to the workspace.

Deliberately **not** done:

- No `--no-tree` (or any other flag) added. `--no-tree` from the wrong
  cwd would also suppress the text-mode misparse, but the correct fix
  is cwd = kernel tree; adding flags risks changing verdict semantics.
  The `--strict` flag and the `perl "$LINUX_DIR/scripts/checkpatch.pl"`
  path are unchanged (the path is absolute, so it resolves identically
  from the new cwd).
- All M1 robustness already present in the step is kept verbatim:
  per-patch log `$RUNNER_TEMP/checkpatch-<name>.log`, aggregate
  `$RUNNER_TEMP/checkpatch.log` (also uploaded by the debug-artifact
  step), hard-fail on rc ∉ {0,1}, `^total:` summary assert per patch,
  and per-patch `^ERROR` fail. Nothing else in the workflow was touched.

### Why the `cd` cannot affect later steps

- GitHub Actions runs each `run:` step in a fresh shell starting in
  `$GITHUB_WORKSPACE` by default; `cd` is step-local and does not
  persist. This workflow sets no `working-directory:` anywhere
  (verified by grep).
- Later steps indeed rely on that fresh workspace cwd and are
  unaffected: Compile guest reproducer (`ci/repro/f2fs-repro.c`),
  Build kernel (`bash ci/scripts/build-kernel.sh`), Build initramfs,
  Boot QEMU and Evaluate (`bash ci/scripts/...`) all use workspace-
  relative paths — they would break if the `cd` leaked, and it cannot.
- `$LINUX_DIR` itself is absolute (`$RUNNER_TEMP/linux`, set via
  `GITHUB_ENV` in Prepare paths), so the `cd` target and the perl
  script path are unambiguous.

## Validation (honest method)

- YAML: `python -c` with `yaml.safe_load` (Python 3.12.10) parses the
  edited workflow cleanly; the Checkpatch step's `run` block was
  extracted from the parsed YAML.
- Shell syntax: `D:\MSYS2\usr\bin\bash.exe -n` on that extracted block
  (written to a temp file): rc=0. This checks syntax only, on the
  step's text extracted manually via the YAML parse — it is not a
  GitHub-runner execution.
- No fresh local checkpatch run was made in this session: neither
  Windows nor this MSYS2 install provides `perl` (checked: `perl`
  not found on PATH; MSYS2 bash exists but no perl/coreutils). The
  73-vs-16-lines diagnosis and the run annotations cited above are
  the verified evidence supplied for this fix, not re-derived here.

## Why the remaining local verdict does not fail the gate

Run correctly (cwd = kernel tree), the local verdict on the current
patch is: 0 ERRORs, 1 WARNING (the `Fixes:`-heuristic warning), and
possibly 1 alignment CHECK, which Fixer 2A is addressing in parallel
in the patch itself.

The step's gate is, by design, ERROR-only:

```sh
if grep -q '^ERROR' "$log"; then … fail=1; fi
```

A `WARNING` or a `CHECK` therefore does not fail the step (`fail`
stays 0, `exit "$fail"` succeeds), while a genuine `ERROR:` — or a
checkpatch crash (rc ∉ {0,1}) or a missing `total:` summary — still
does. That ERROR-only threshold is the intended policy (strict style
gate on hard errors, advisory on warnings/checks for a proof
harness), so no gate change was made here: the fix is solely the
invocation cwd, which removes the *false* ERRORs without weakening
the gate against real ones.
