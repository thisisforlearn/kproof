# Audit 2-C — CI/build/workflow v2 (brutal re-attack)

Date: 2026-12-09 · Scope: `.github/workflows/kproof-verify.yml`,
`ci/scripts/build-kernel.sh`, `ci/scripts/run-qemu.sh`,
`ci/scripts/make-initramfs.sh` (+ `check-log.sh`/`repro-f2fs.sh`/
`ci/repro/f2fs-repro.c`/`ci/README.md` where CI wiring touches them),
against `findings/audit1-ci.md`, `findings/fix-build.md`,
`findings/fix-workflow.md`, `findings/fix2-workflow.md`, and the read-only
kernel tree (`linux/`, pinned SHA per workflow default). Method: full
re-reads, YAML re-parse (`yaml.safe_load` OK), `bash -n` (MSYS2) on all 9
workflow `run:` blocks and 4 scripts (all rc 0), `grep in_asm` = 0 hits in
all CI files, LF-only blobs re-verified (0 CRLF in workflow/scripts/patch),
kernel-source verification of every checkpatch/Kconfig claim below.
No build, boot, commit, or push performed (read-only brief).

## Verdict: PASS to dispatch on the pinned SHA — no BLOCKER, no MAJOR remains

The v2 fixes are correct where it matters: the 5.7 GB `in_asm` firehose
(run 48353648512) is gone, the checkpatch step's wrong-cwd false ERRORs
(run 48360762419) are structurally impossible now, bzImage-only loses
nothing the guest loads, and the 900 s timeout truly reaches QEMU.
What remains is a tail of MINOR defects — one overclaimed artifact
guarantee, three unasserted boot-critical configs (safe at the pin,
late-fail on `master` drift), stale docs that now invert reality on
fault injection, and a few wording/launcher nits. None can silently
pass a wrong kernel on the pinned tree; all are cheap. Fix them before
the next dispatch, but do not hold the pinned dispatch for them.

---

## MINOR (ranked, all demanded)

### m1. Required-artifact `if-no-files-found: error` is collective, not per-file (workflow:163-174)
`actions/upload-artifact@v4` evaluates `if-no-files-found` against the
**total** match count across all paths: zero files total ⇒ error;
a *subset* of paths missing ⇒ warning only, step succeeds. The
split into required/debug buckets (fix-workflow) is right, but the
required bucket does not deliver the per-file guarantee its name
claims. Concrete counterexample: build step times out at 120 min
(workflow:124) after `.config` exists but before `bzImage`,
`initramfs.cpio.gz`, and `serial.log` — upload-required then uploads
`.config` alone and **succeeds**, while a renamed/miswired path in
`Prepare paths` (workflow:53-64) for any single file is silently
tolerated the same way. Gate impact: none — the job is already red
from the build timeout and the `always()` evaluate step
(workflow:148-161) fails on the empty/absent serial log; the upload
step is diagnostics, not the verdict. But M4's intent ("wiring bugs
fail loud in the upload step") is only half-met.
**Demanded:** either one upload step per required file (4 steps, each
single-path so `error` is truly per-file), or a comment at
workflow:163 stating the collective semantics honestly. The current
triple-red annotation pile-up on early build failure (build fail +
evaluate "no serial log" + upload warning) is acceptable noise;
no root-cause masking of the *verdict* occurs.

### m2. Exact-`=y` assert list still omits three boot-path configs (build-kernel.sh:92-105)
Asserted: F2FS_FS, F2FS_CHECK_FS, F2FS_FAULT_INJECTION, OVERLAY_FS,
BLK_DEV_LOOP, TMPFS, DEVTMPFS, F2FS_FS_XATTR, F2FS_FS_POSIX_ACL,
DEBUG_INFO_NONE, LOOP_MIN_COUNT=8. Missing, all load-bearing and all
currently safe **only by defconfig/default at the pin**:
- `CONFIG_BLK_DEV_INITRD=y` (x86_64_defconfig:27) — without it QEMU's
  `-initrd` is ignored and the guest never runs `/init`. Script never sets it.
- `CONFIG_SERIAL_8250_CONSOLE=y` (+`SERIAL_8250=y`, defconfig:172-173)
  — without it `console=ttyS0` goes nowhere under `-nographic` and the
  serial log is empty.
- `CONFIG_BINFMT_SCRIPT=y` (fs/Kconfig.binfmt:99-101, tristate
  `default y`) — `/init` is a `#!` script; as `=m` it cannot load
  before modules exist (the Kconfig help says exactly this).
Failure mode on `kernel_ref=master` drift is *late-loud* (evaluate
fails "empty log" after a full build+boot attempt), not silent-pass —
hence Minor, not Major. **Demanded:** add all three to the
`scripts/config -e` block and the exact-`=y` loop, same pattern as
TMPFS/DEVTMPFS were added in round 1. Also assert (or explicitly
waive) `CONFIG_RD_GZIP=y` alongside INITRD; fine today by default.

### m3. Docs now lie in the opposite direction on fault injection; MODULES comment false (workflow:13-17, build-kernel.sh:50-63, ci/README.md:23-30,43,119-121)
Repro `f2fs-repro.c:608-618` (commit 86373a0) **does** append
`,fault_injection=174,fault_type=3931788` to every f2fs mount opts
string; `grep fault_injection` hits line 614. Three doc sites still
say the repro "contains no fault-injection mount option" and the
symbols are mere insurance. Overlayfs remains genuinely unused
(0 hits) — that half is true. Risk is concrete: with
`CONFIG_F2FS_FAULT_INJECTION=n` the mount does not fail —
`fs/f2fs/super.c:971-975` logs "options not supported" and continues,
*without injecting faults* — so a future cleanup guided by these
comments ("unused, remove it") silently un-arms the repro route and
the baseline stops BUGging (loud at evaluate, but a wasted cycle
hunting a kernel regression). The script's `-e`+assert protects
against config drift, not against a maintainer editing the script
per its own comment. Separately, build-kernel.sh:50-54 claims
module support is "deliberately not enabled" — false: defconfig:55
sets `CONFIG_MODULES=y` and the script never disables it (fix-build
itself noted this). **Demanded:** correct all sites — fault injection
is exercised and required-to-arm; overlay is insurance only; MODULES
stays `y` from defconfig and is simply unused by the guest.

### m4. `-machine pc` pins the family, not the machine (run-qemu.sh:60-64)
`pc` is QEMU's rolling alias for the newest i440FX machine of
whatever QEMU version is installed; `ubuntu-latest` floats that
version. The comment ("pin the boot environment against a future
QEMU default change") overclaims: pc→pc-i440fx-<newer> changes are
exactly what the alias tracks. Functionally cleared for QEMU 10.x:
the `pc` alias is a long-stable canonical alias, `-machine pc` +
`-cpu max` under TCG is a supported, proven-in-runs combination, and
nothing in loop/f2fs/serial/poweroff depends on i440FX revision
details. **Demanded (doc-level):** either correct the comment to
"pin the i440FX family; revision follows the runner's QEMU", or pin
a versioned `pc-i440fx-<ver>` once the runner QEMU version is known
(QEMU retains old machine types). Do not churn this blindly.

### m5. Checkpatch step: zero-patch case fails with a misleading rc (workflow:88-99)
No `nullglob`: with no `patches/*.patch`, the loop runs once on the
literal glob string, perl dies (rc 255), and the step fails with
"checkpatch.pl failed rc=255" — loud, correct verdict (a patched leg
with no patch *should* fail; build-kernel.sh:32-38 asserts the same),
but the message blames checkpatch for a missing patch. **Demanded:**
mirror build-kernel's nullglob+count assert at the top of the step
for a clear `::error::no patches to check`. Cosmetic-adjacent; the
gate itself cannot be bypassed this way (rc ∉ {0,1} hard-fails).

### m6. make-initramfs packs a reused staging dir blindly — stale modules return locally (make-initramfs.sh:157-164; CI immune)
The round-1 `lib/modules` warning was removed because CI builds no
modules; but the script still packs *whatever* is in `INITRAMFS_DIR`
(`find . | cpio`). On a reused local staging dir (README local flow)
a previous moduleful build's `lib/modules/**` is silently packed
again — dead weight in a 512 M guest, exactly the M2 harm, now
unwarned. CI always uses a fresh `$RUNNER_TEMP/initramfs`, so the
dispatched harness is unaffected. (Micro-edge, same file: the
self-packing guard's `INITRAMFS_DIR=/` case bypasses the pattern —
pathological, never in CI.) **Demanded:** fail or warn if
`$INITRAMFS_DIR/lib/modules` exists, or `rm -rf` the staging contents
at start; local-only robustness.

---

## Re-attack 1 — checkpatch step v2 (workflow:76-112): VERIFIED, no remaining bypass

End-to-end re-read against `linux/scripts/checkpatch.pl` at the pin:

- **cwd fix is correct and complete.** `cd "$LINUX_DIR"` (line 87)
  makes `top_of_kernel_tree('.')` succeed (checkpatch.pl:490,
  tree markers at :1417-1421), `$gitroot=".git"` (pl:51) resolve to
  the *kernel clone* instead of this repo's `.git`, and diff parsing
  engage — consistent with runs 48353648512/48360762419 (73→16 lines).
  The absolute glob `"$GITHUB_WORKSPACE"/patches/*.patch` (line 88)
  survives the `cd`; `$RUNNER_TEMP` log paths are absolute; GH runs
  each step in a fresh shell in `$GITHUB_WORKSPACE`, so the `cd`
  cannot leak into later relative-path steps (verified: no
  `working-directory:` anywhere in the workflow).
- **rc semantics with `--strict`, handled exactly right.**
  `WARN()` sets `$clean=0` (pl:2525-2530), `CHK()` likewise
  (2535-2538), `process()` returns `$clean` (8002), caller maps
  non-clean → `$exit=1` (1377-1378, 1412). So WARNING-only and
  CHECK-only patches exit **1 by design**; the step allows rc ∈
  {0,1} (line 96) and gates on `^ERROR` only — the current patch's
  0-error/1-warning verdict therefore passes for the intended
  reason, with no gate weakening. Usage errors exit 2 (pl:500),
  perl `die` exits 255, missing perl 127 — all caught by rc ∉ {0,1}.
  `rc=$?` is captured immediately after perl under `set +e`
  (lines 91-94); the aggregate append (line 95) happens *before*
  the rc gate, so even a crash leaves evidence in the uploaded log.
- **`^total:` assert matches the real format.** pl:7929-7931 prints
  `total: $cnt_error errors, $cnt_warn warnings, …` at line start,
  always (no `--quiet` passed), pluralisation is fixed-string.
  `^ERROR` matches pl:2395 (`$prefix.$level.':'`, prefix empty for
  patch input) and color is `auto` = `-t STDOUT` (pl:406-407) —
  stdout is redirected to a file, so no ANSI prefixes can defeat
  either grep. A perl-that-never-ran produces no `total:` and
  hard-fails (lines 101-105); round-1's silent-pass hole is closed
  (perl is also now apt-installed, workflow:51).
- **Per-patch logs / attribution.** Each patch gets its own
  `checkpatch-$(basename).log` (line 89), greps target that file
  only — the round-1 cumulative-grep misattribution is gone.
  Basename collisions are *impossible*: the glob is non-recursive,
  so two patches cannot share a basename; quoted expansions survive
  spaces in names. Aggregate log is created first (line 79), so it
  exists for the debug-artifact upload even if perl crashes.
- **Baseline skip + artifact bucket.** Step is `if: matrix.apply_patch`
  (line 77): skipped in baseline, no `checkpatch.log` created, and
  the debug bucket (workflow:176-186, `warn`) tolerates its absence
  while still capturing `qemu-debug.log`+`vmlinux`. In the patched
  leg a checkpatch failure correctly kills only that leg
  (later non-`always()` steps skip; evaluate+uploads still run and
  fail loud on facts, not on style). ✓
- **Runner-vs-local divergence: none load-bearing.** The script run
  is the pinned tree's own `$LINUX_DIR/scripts/checkpatch.pl` with
  cwd = that tree; minimum perl is 5.10 (pl:67, enforced pl:421-424)
  vs apt perl 5.38+ on the runner. No `.checkpatch.conf` exists at
  the kernel root (verified) and fresh runners have no
  `$HOME/.checkpatch.conf`, so no config-file divergence. Checkpatch
  does write a `.checkpatch-camelcase.*` cache dotfile into
  `$LINUX_DIR` (pl:1246-1253) — untracked, never on the patch's
  path, `git apply` and the `O=` build ignore it. Cleared.
- Ordering (checkpatch before compile/build) is fail-fast-optimal:
  a style ERROR costs ~0 beyond clone/apt. ✓

## Re-attack 2 — bzImage-only build: VERIFIED safe for this guest

- `make … bzImage` only (build-kernel.sh:110); `modules`,
  `modules_install`, `depmod` all gone. `vmlinux` still exists as
  the bzImage byproduct, so the debug bucket's `vmlinux` path is real.
- Guest payload contains **no** `modprobe`/`insmod` call (init +
  repro-f2fs.sh re-grepped); everything invoked is built-in.
  `CONFIG_MODULES=y` remains from defconfig:55 — the loader exists
  but nothing in the guest triggers a load on the test path; any
  stray `request_module` (e.g. a defconfig `=m` driver probing)
  fails fast against the absent `/lib/modules` (busybox `modprobe`
  symlink exists but is never invoked by guest scripts). Boot-critical
  drivers are `=y` in x86_64_defconfig itself: SERIAL_8250_CONSOLE
  (172-173), DEVTMPFS (129), BLK_DEV_LOOP (133), BLK_DEV_INITRD (27),
  PCI/ATA_PIIX/VIRTIO_BLK (124,143,134) — the guest needs none of the
  disk/NIC drivers anyway (initramfs-only root, `-nic none`).
- **Selects force `=y`, verified per symbol:** F2FS_FS=y selects
  BUFFER_HEAD, NLS, CRC32, FS_IOMAP (f2fs/Kconfig:5-10, unconditional
  → at least `y`); conditional selects (LZ4/LZO/ZSTD compressors,
  FS_ENCRYPTION_ALGS) fire only under their (off-by-default) guards,
  and when on, a `y` selector forces `y` bounded by deps — e.g.
  FS_ENCRYPTION_ALGS (tristate, fs/crypto/Kconfig:31-36) under
  F2FS_FS=y+FS_ENCRYPTION=y lands `=y`, its CRYPTO_* deps pulled to
  `y` by the bool FS_ENCRYPTION (fs/crypto/Kconfig:2-10).
  F2FS_FS_POSIX_ACL=y selects FS_POSIX_ACL (bool);
  OVERLAY_FS=y selects FS_STACK/EXPORTFS (overlayfs/Kconfig:4-5);
  TMPFS=y selects MEMFD_CREATE (fs/Kconfig:167-170). No selected
  symbol can land `=m` under a `=y` selector. ✓
- Initramfs is now busybox+static repro+script only (few MB unpacked)
  against 512 M guest RAM — the round-1 self-squeeze is gone, and
  the `lib/modules` warning removal is honest for CI (see m6 for
  the local-reuse residue).

## Re-attack 3 — config asserts: `--set-val` verified; list gaps are m2 above

- `scripts/config --set-val` exists at the pin (scripts/config:24-25)
  and writes the value verbatim, unquoted (scripts/config:194-196 →
  `CONFIG_BLK_DEV_LOOP_MIN_COUNT=8`). The symbol is `int`, no range
  clause (drivers/block/Kconfig:179-182), set before `olddefconfig`
  (build-kernel.sh:85 < 87) with `BLK_DEV_LOOP=y` already enabled,
  so the exact-`^CONFIG_BLK_DEV_LOOP_MIN_COUNT=8$` assert
  (build-kernel.sh:102) matches canonical `.config` output. Repro
  needs `/dev/loop0..5` (procid 0-5) — 8 ≥ 6 with margin. ✓
- Static-binary exec needs no extra config beyond BINFMT_SCRIPT
  (m2) — the `-static` assert (workflow:118-121) plus guest preflight
  cover the binary side. ✓

## Re-attack 4 — run-qemu.sh v2: VERIFIED (wording nit is m4)

- `-machine pc` + `-cpu max` + `-smp 2` + 512M on QEMU 10.x/TCG:
  supported combination, alias stable (family-pinning caveat = m4).
  Tiny initramfs makes 512 M ample; low RAM is the intended
  eviction provocation, unchanged.
- Log truncate (run-qemu.sh:43-44) precedes the QEMU-not-found check
  (46) and image checks (48-49): a missing-QEMU run leaves an
  **empty** serial log, evaluate fails `! -s` (workflow:153,
  check-log.sh:32) — never a stale pass. The workflow masks rc by
  design with the rc echoed for triage (workflow:139-146). ✓
- `QEMU_EXTRA_D` quoting (run-qemu.sh:55-58,74): appended into one
  string passed as a single quoted `-d` argument — no word
  splitting, no argv injection (a value can only choose debug flags;
  worst case re-enable the firehose, self-inflicted, and the
  workflow never sets it — grepped). A space-bearing value fails
  QEMU's flag parse loud. Cleared.
- Timeout wiring end-to-end: workflow `QEMU_TIMEOUT: "900"`
  (workflow:137) → env → `${QEMU_TIMEOUT:-600}` (run-qemu.sh:33) →
  `timeout --signal=TERM --kill-after=20` (run-qemu.sh:86). Both legs
  get 900 (run-qemu.sh:14-16 comment says "patched leg" — doc nit,
  harmless: the 240 s guest watchdog caps a hung baseline anyway).
- `in_asm`: 0 occurrences in run-qemu.sh, workflow, build, and
  initramfs scripts (grepped). Default `-d int,guest_errors` only;
  a pathological interrupt storm could still grow `qemu-debug.log`
  to MBs over 900 s — three orders below the 5.7 GB failure mode,
  and the bucket is best-effort `warn`. Cleared.

## Re-attack 5 — workflow overall: VERIFIED except m1 semantics

- **Action pins:** both `uses:` are full 40-hex SHAs
  (checkout `11d5960a…7262`, upload-artifact `ea165f8d…7fa02`,
  workflow:44,165,178) with `# v4` provenance comments. ✓
- **upload-artifact v4 immutability:** names `serial-<leg>` and
  `debug-<leg>` (workflow:167,180) — distinct per bucket, per leg,
  uploaded exactly once per job; matrix legs are separate jobs.
  No same-name collision path exists. ✓
- **Evaluate env:** `APPLY_PATCH: ${{ matrix.apply_patch }}`
  (workflow:151) renders `true`/`false`, branched on in shell
  (157-161) — same idiom as the build step (126); no raw `${{ }}`
  interpolation in shell. ✓
- **Early-failure artifact behaviour:** required bucket is
  `always()` (163) — on an early build failure it warns-or-errors
  per m1 but the job is already red from the failing step plus
  evaluate; root cause remains visible in the step list. No
  scenario found where upload behaviour flips a verdict. ✓ (modulo m1)
- **Timeouts arithmetic:** legs run in *parallel* matrix jobs
  (`fail-fast: false`, workflow:38-41), not sequentially. Per leg:
  apt+clone ~3 min, checkpatch seconds, repro compile <1 min,
  bzImage build ~10-20 min on 4 vCPU (step cap 120, workflow:124),
  initramfs <1 min, QEMU ≤15 min host cap (guest watchdog 4 min
  typical end), uploads minutes — total ≪ 150 min job cap
  (workflow:37) with the build-step cap leaving headroom for the
  `always()` tail. ✓
- **No cache:** accepted, and arguably correct for a proof harness —
  a depth-1 clone is minutes, and a ccache keyed on anything less
  than (tree SHA + patch set + config) is a silent-mis-test risk
  this harness exists to avoid. Revisit only with an exact key. ✓

## Re-attack 6 — anything round 1 missed

Found by this round, all folded above: collective-semantics artifact
error (m1), INITRD/SERIAL_8250_CONSOLE/BINFMT_SCRIPT assert gaps (m2),
inverted fault-injection docs + false MODULES comment (m3), `pc`
alias ≠ version pin (m4), checkpatch zero-patch message (m5), blind
packing of reused staging dirs (m6). Investigated and cleared:
checkpatch camelcase-cache tree pollution, `$HOME`/tree-root
`.checkpatch.conf` divergence (absent, verified), perl-version
divergence (pinned tree's script, floor 5.10 vs runner 5.38+),
busybox applet verification (make-initramfs.sh:98-116 — required set
covers every applet the current driver and `/init` actually invoke:
sh/mount/sleep/poweroff/kill/printf/setsid/grep/sed/awk/mkdir/rm/
sync/umount, plus retained ps/ls/cat/dd/env; `timeout` correctly
non-required since the setsid driver replaced it; symlinked extras
are harmless), self-packing guard case-pattern (correct for all
non-root staging dirs), and CRLF (`.gitattributes` present, blobs
LF-only, verified).

## Validation performed (all read-only)

YAML parse OK (1 job, 12 steps); `bash -n` rc 0 for all 9 workflow
`run:` blocks and all 4 `ci/scripts/*.sh`; grep `in_asm` = 0 hits;
SHA format check (3× 40-hex); CRLF counts = 0 on workflow, 3 scripts,
patch; kernel-source reads: checkpatch.pl (total format, rc paths,
color, tree detection), scripts/config (`--set-val`), f2fs/overlayfs/
crypto/nls-adjacent Kconfigs, drivers/block LOOP_MIN_COUNT,
fs/Kconfig.binfmt, x86_64_defconfig. Not run (brief): kernel build,
QEMU boot, live checkpatch execution — first dispatch remains the
integration test, now with materially fewer ways to waste it.

## Demanded fixes before next dispatch (all Minor, in priority order)

1. m1: per-file required uploads or honest collective-semantics comment.
2. m2: `-e`+assert `BLK_DEV_INITRD`, `SERIAL_8250`, `SERIAL_8250_CONSOLE`,
   `BINFMT_SCRIPT` (and RD_GZIP) in build-kernel.sh.
3. m3: correct fault-injection/MODULES docs (workflow header,
   build-kernel comments, README) — fault injection is armed by the
   repro and must stay enabled.
4. m4: correct or version-pin the `-machine pc` comment in run-qemu.sh.
5. m5: nullglob + explicit no-patch assert in the checkpatch step.
6. m6: refuse/warn on pre-existing `lib/modules` in the initramfs
   staging dir (local-flow guard; CI unaffected).

**Bottom line:** v2 does not flake the way v1 did. On the pinned SHA
the harness will either prove the fix or fail loud for kernel
reasons — the remaining defects waste triage time and comments,
not verdicts.
