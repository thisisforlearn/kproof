# Audit 1 — CI + build harness (Auditor 3)

Date: 2026-12-09 · Scope: `.github/workflows/kproof-verify.yml`,
`ci/scripts/build-kernel.sh`, `ci/scripts/make-initramfs.sh`,
`ci/scripts/run-qemu.sh`, `ci/README.md`, plus read-only checks of kernel
Kconfig at pinned SHA `36727e33dc6a7655d52370afb22696a0b418d70c`
(verified: local `linux/` HEAD is exactly that SHA, `fs/f2fs/inode.c:986-988`
matches the patch context verbatim).

## Verdict: FIX-FIRST

The core design is sound — pinned SHA, separate baseline/patched legs
(`fail-fast: false`, workflow:32-35), serial-log evaluation as the real gate
(workflow:107-118), fall-through to `always()` evaluation/upload. But the
harness as written will (a) silently pass a never-run checkpatch, (b) waste
most of its QEMU budget/log/disk on an `in_asm` firehose and on packing every
defconfig module into a guest that never loads a module, and (c) has a
config-survival check that both omits two symbols it sets and accepts `=m`
for filesystems the guest cannot autoload. None of these is a guaranteed
first-run failure on the pinned SHA (verified below: config symbols do
survive `olddefconfig` at this SHA; committed patch blob is LF-only), but
all of them are first-run-flake / silent-mis-test traps, especially under
`kernel_ref=master`. Do not burn a 150-minute-per-leg dispatch until the
Blocker/Major items below are fixed.

---

## BLOCKER

### B1. `run-qemu.sh:43` — `-d int,guest_errors,in_asm` can eat the timeout and the disk; leftover diagnostic from a solved boot problem
**Scenario:** `in_asm` logs every translated block. Under TCG emulation
(GH hosted `ubuntu-latest` has no usable `/dev/kvm` for nested virt in the
standard image; QEMU auto-falls back to TCG), a defconfig boot plus
~90 s of spinning repro children generates tens to hundreds of MB (and the
repro's infinite `loop()` children keep generating it until killed). The
log write also slows TCG materially, shrinking the margin against the
host `timeout` at `run-qemu.sh:55` (600 s). Consequences, in increasing
order of severity: multi-MB→GB artifact uploads for both legs (retained
14 days, workflow:134, both jobs upload it plus `vmlinux`), runner disk
pressure, and TCG slowdown converting a passing patched run into rc=124
before `F2FS-REPRO: done` is printed.
**Fix demanded:** Drop `in_asm` (keep `int,guest_errors`). If asm tracing
is ever needed again, add it behind an explicit opt-in env var
(e.g. `QEMU_EXTRA_D`) defaulting to empty, and never enable it in the
default workflow. This was a one-off diagnostic for a decompressor fault
long since worked around (`-cpu max`, `run-qemu.sh:36`); it must not ship
in the default path.

*No other item met the bar of "guaranteed to fail or silently mis-test on
the pinned SHA on first dispatch". The majors below are one kernel-ref
bump, one runner-image change, or one slow runner away from it.*

---

## MAJOR

### M1. Workflow checkpatch step (workflow:70-85) — cumulative-log grep + `|| true` = silent pass if perl/checkpatch dies, wrong attribution if it doesn't
Three stacked defects:
1. **Cumulative grep bug (workflow:78).** `grep -q '^ERROR' "$RUNNER_TEMP/checkpatch.log"`
   searches the *entire accumulated log* on every iteration, despite the
   comment at workflow:79 claiming per-patch scoping. With ≥2 patches,
   an `ERROR` from patch #1 makes every later (possibly clean) patch
   report `::error::… for $p` — wrong file blamed. Latent today (exactly
   one file matches `patches/*.patch`, `archive/` is correctly excluded
   by the non-recursive glob), live the moment a second patch lands.
2. **Exit code swallowed (workflow:77).** `perl … || true` collapses
   "checkpatch found issues" (rc 1), "perl/checkpatch.pl crashed, missing
   file, bad `--strict` usage" (rc 2/127) into the same path. The *only*
   remaining gate is the `^ERROR` grep — and a crash message
   (`Can't open…`, `perl: command not found`) does not match `^ERROR`.
   **Concrete silent-pass scenario:** runner image drops full perl (it is
   not in the `apt-get install` list at workflow:43-45; reliance is on
   whatever the mutable `ubuntu-latest` image happens to preinstall).
   `perl` exec fails, bash writes `perl: command not found` to the
   redirected log, grep finds no `^ERROR`, `fail` stays 0, patched leg
   proceeds green on style having run *nothing*. Same silent pass if
   `checkpatch.pl` dies on a future kernel whose script needs a module
   the image lacks.
3. **Also:** `perl` and `file` (workflow:90) are used but never installed
   explicitly; both currently arrive via the preinstalled runner image.
   `file` failing is loud (GH `bash -e`), perl failing is silent (M1.2).
**Fix demanded:**
- Install explicitly: add `perl file` to the apt line (workflow:43-45).
- Per-patch log: run checkpatch into `checkpatch-<n>.log` (or capture
  output in a variable), grep *that file only*, and treat rc ∉ {0,1} as
  hard failure. Keep `cat` of the aggregate log for humans.
- Assert checkpatch actually ran: e.g. require the log to contain
  `total:` summary line per patch.

### M2. `build-kernel.sh:82-85` + `make-initramfs.sh:45-92` — every defconfig module is packed into the initramfs, but the guest never loads any module
**Scenario:** `make … bzImage modules` (build-kernel.sh:80) +
`modules_install` into `INITRAMFS_DIR` (line 82) installs *all*
x86_64_defconfig `=m` drivers (hundreds of modules) into the staging
tree, which `make-initramfs.sh` then cpio+gzip-9s wholesale. Yet every
filesystem/device the repro-path needs is forced built-in, and the guest
payload (`make-initramfs.sh:69-81` `/init`, `repro-f2fs.sh`) contains
**no `modprobe`/`insmod` call at all** — the modules are dead weight.
Costs: minutes of `gzip -9`, a large `initramfs.cpio.gz` artifact upload,
and, worse, the unpacked cpio competing for the intentionally small
512 M guest RAM (`run-qemu.sh:25`) before the repro's fixed-address
mmaps and fault-injection mounts even start — i.e. the harness squeezes
its own memory budget with files it never opens, and muddies the
"low RAM provokes the icache shrinker" premise (README:69-71) with
unrelated unpack pressure. If the cpio grows past comfortable limits
under a future `kernel_ref=master` defconfig, boot slows or unpack
fails, and the failure mode (no BUG / no warn) looks exactly like a
kernel regression.
**Fix demanded:** Since F2FS/LOOP/OVERLAY/TMPFS/DEVTMPFS are all asserted
(or must be, see M3) built-in, either (preferred) drop `modules` from the
build line and delete `modules_install`/`depmod` entirely, or — if a
future leg genuinely needs a loadable module — install *only* the named
modules and add the corresponding `insmod` to `/init` before the repro.
At minimum, log `du -sh` of the initramfs in CI so bloat is visible.

### M3. `build-kernel.sh:71-78` — survival check is incomplete and accepts `=m` for built-in-only paths
**Defects:**
1. The check loop omits `CONFIG_TMPFS` and `CONFIG_DEVTMPFS`, both set at
   lines 58-59. DEVTMPFS is load-bearing: `/init` mounts it
   (make-initramfs.sh:77) and the repro opens `/dev/loop<procid>`
   directly (repro `f2fs-repro.c:573,755`) — there is no `mknod`
   fallback for loop nodes anywhere in the guest. If a future defconfig
   flips DEVTMPFS off and `olddefconfig` drops it, the script that
   just set it never notices; the guest then fails with a misleading
   "no such device" weeks of debugging away from the real cause
   (it does fail loud at the evaluate gate, but wastes a full
   clone+build+boot cycle to learn a one-line config fact).
2. The pattern `^${sym}=[ym]$` (line 74) accepts `=m` for `F2FS_FS`,
   `OVERLAY_FS`, `BLK_DEV_LOOP`. Combined with M2's guest (no module
   loading), a future Kconfig change that caps one of these tristates
   at `m` passes this check and produces a guest where
   `mount -t f2fs` returns "unknown filesystem" — again indistinguishable
   from a kernel bug at the serial-log gate.
3. `CONFIG_BLK_DEV_LOOP_MIN_COUNT` is never set or checked. The repro
   hard-codes `/dev/loop0..5` (six `procid`s, `f2fs-repro.c:2252`) and
   opens nodes directly without `/dev/loop-control`. Today
   `drivers/block/Kconfig` defaults it to 8, so it works; a master
   defconfig/default change to 0 silently requires loop-control
   allocation the repro does not do.
**Verified OK at the pinned SHA** (so this is fragility, not a current
break): `F2FS_FS` (depends `BLOCK`, fs/f2fs/Kconfig:4), `F2FS_CHECK_FS`
(depends `F2FS_FS`, :81), `F2FS_FAULT_INJECTION` (depends `F2FS_FS`, :89),
`OVERLAY_FS` (tristate, no extra deps, fs/overlayfs/Kconfig:2),
`BLK_DEV_LOOP` (tristate, defconfig already `y`),
`TMPFS` (depends `SHMEM`; `SHMEM` is `default y` under MMU in
init/Kconfig and x86_64_defconfig does not disable it), `DEVTMPFS`
(defconfig `y`, no deps). All survive `olddefconfig` as `=y` *today*.
**Fix demanded:** Check each required symbol for exact `=y`
(`CONFIG_F2FS_FS CONFIG_F2FS_CHECK_FS CONFIG_OVERLAY_FS CONFIG_BLK_DEV_LOOP
CONFIG_TMPFS CONFIG_DEVTMPFS CONFIG_DEBUG_INFO_NONE`), and additionally
`-s`/assert `BLK_DEV_LOOP_MIN_COUNT >= 6` (or set it to 8 explicitly in
the `scripts/config` call). Keep the `[ym]` tolerance, if any, only for
`CONFIG_MODULES`-class symbols that nothing in the guest depends on.

### M4. Workflow artifact upload (workflow:120-134) — `if-no-files-found: warn` hides missing-artifact wiring bugs, and conflates baseline/patched expectations
**Scenario:** One upload step lists 7 paths including `checkpatch.log`,
which *by design* does not exist in the baseline leg (step skipped,
workflow:71). `warn` is therefore load-bearing for the healthy baseline
case — which means it also silently tolerates the unhealthy cases:
wrong `RUNNER_TEMP` path in `Prepare paths` (workflow:49-58), a rename
of `KERNEL_IMAGE`/`BUILD_DIR`, `vmlinux` never produced because
`DEBUG_INFO_NONE` changed output layout, `qemu-debug.log` never created
because QEMU died before `-D` open. Today each path was cross-checked
against `Prepare paths` and matches; the danger is the *next* editor
who breaks one and gets a green-ish warning instead of a failure, then
debuggers chase a missing artifact that was never uploaded.
**Fix demanded:** Split into (a) an always-required upload
(`serial.log`, `bzImage`, `.config`, `initramfs.cpio.gz`) with
`if-no-files-found: error`, and (b) a best-effort upload
(`qemu-debug.log`, patched-only `checkpatch.log`, `vmlinux`) with
`warn` — or create an empty placeholder `checkpatch.log` in the
baseline leg and keep a single `error` upload. Also reconsider uploading
unstripped `vmlinux` (tens of MB even with `DEBUG_INFO_NONE`) for both
legs on every dispatch; keep it, but only in the best-effort bucket.

### M5. `run-qemu.sh:25,34-36` + TCG reality — 512 M / `-smp 2` / `-cpu max` under emulation leaves the patched leg's 600 s host timeout (run-qemu.sh:23,55) with thin margin
**Scenario:** `-cpu max` (needed: prior harness history shows the guest
decompressor faulting without it) under TCG exposes the maximal feature
set to a 7.4-rc kernel built by a current gcc; boot-to-init under TCG on
a 4-vCPU shared runner is commonly 30-120 s, plus the guest's own
3×30 s repro budget (`repro-f2fs.sh:20- vars RUN_SECS/ITERATIONS`) plus
watchdog `poweroff -f`, plus M2's cpio unpack, plus B1's `in_asm`
logging overhead. The patched leg must print *both* the fix warning
*and* `F2FS-REPRO: done` before the host `timeout --signal=TERM
--kill-after=20 600` fires; on a loaded runner the tail of that budget
is consumed by emulation slowdown, not kernel work. Baseline is safe
(it panics early). Flake mode: patched leg rc=124, serial log missing
`done` → correctly failed by the evaluate gate, but as a spurious red
that teaches everyone to re-run instead of trust the harness.
**Fix demanded:** After fixing B1/M2, either raise `QEMU_TIMEOUT` for
the workflow leg (e.g. env `QEMU_TIMEOUT=900` in the QEMU step) while
keeping the guest watchdog (240 s) as the real bound, or reduce TCG
cost: `-cpu max` is required, but `-smp 1` under TCG is usually faster
to first init for this workload (the repro's parallelism is inside the
guest's 6 forked children, which TCG serialises anyway). Whichever is
chosen, record actual boot-to-done wall time in the serial log header
so the margin is measured, not guessed (README:69-74 currently lists
this as an unvalidated assumption — acceptable for v1, not for a
gate people merge on).

### M6. `make-initramfs.sh:50-57` — busybox applets are symlinked blindly; nothing verifies the binary provides them
**Scenario:** The script creates `/bin/<applet> -> busybox` for 40
names including the load-bearing `timeout`, `kill`, `poweroff`, `dd`,
`env`, `modprobe`, `sleep`. A symlink to a busybox that lacks the applet
is created happily; failure only appears *inside the guest* as
`applet not found`, e.g. `timeout` missing → `repro-f2fs.sh:53` probe
falls back to background+kill (handled, good), but `poweroff` missing →
PID 1 exits after the repro → kernel panic "Attempted to kill init" →
with `panic=-1` that still ends the QEMU run (rc 0 via `-no-reboot`),
so a patched leg can pass *after* a panic line — the evaluate gate
greps `Kernel panic` (check-log.sh:50) and would then fail a kernel
that actually passed the repro. Failure attribution inverted by an
applet omission.
**Verified/likely OK today:** Ubuntu's `busybox-static` (installed at
workflow:45) does ship `timeout`, `kill`, `dd`, `env`, `modprobe`,
`insmod`, `lsmod`, `rmmod`, `poweroff/halt/reboot`, `mknod`, `dmesg`,
`sleep`, `printf` etc. — this is standard Debian/Ubuntu busybox config.
The defect is that the harness *assumes* rather than asserts it, on the
one machine class (fresh `ubuntu-latest`) where the assumption is
invisible until the guest boots.
**Fix demanded:** After copying busybox, run
`busybox --list` (or `--list-full`) on the host and fail the step naming
any required applet absent; keep the guest-side `timeout` probe as
defense in depth. Cheap, one line, converts a guest mystery into a
host-side red X in 10 seconds.

### M7. README + comments misdescribe the actual repro (ci/README.md:26-27, build-kernel.sh:47-50, workflow:3-8) — overlayfs and fault-injection are claimed load-bearing but the vendored repro contains neither
**Evidence:** `grep -i overlay ci/repro/f2fs-repro.c` → 0 hits;
`grep -i fault ci/repro/f2fs-repro.c` → 0 hits. The repro's three syscalls
are `syz_mount_image$f2fs` (case 0, mount opts are a mutated blob with
no `fault_injection=` token), `chmod ./file0`, and a bind-remount-ro
(case 2). There is no overlay mount, no fault-injection mount option.
Consequences: (a) `OVERLAY_FS` and `F2FS_FAULT_INJECTION` config enables
are dead weight (harmless, minor build time); (b) worse, a future
maintainer debugging a `kernel_ref=master` failure will hunt overlay /
fault-injection interactions that do not exist, while the *actual*
undeclared dependencies (loop device nodes, DEVTMPFS, `F2FS_FS_POSIX_ACL`/
XATTR defaults for the `noinline_xattr,noinline_data,…,user_xattr` mount
opts, `active_logs`) go unasserted. Docs that lie about the test are a
silent-mis-test enabler.
**Fix demanded:** Correct the comments/README (or, if overlay stacking
was in the original syzbot prog and got lost in C-repro generation,
say so explicitly and file it against the repro, not the harness).
Add the actually-needed defaults that the mount opts rely on
(`F2FS_FS_XATTR`, `F2FS_FS_POSIX_ACL`) to the M3 exact-`=y` assert list,
or drop the claim that the opts need them after verifying against
`fs/f2fs` option parsing.

---

## MINOR

### m1. CRLF: committed blobs are clean *today* — verified; no `.gitattributes` guard for tomorrow
Checked with read-only git plumbing: `git show HEAD:patches/f2fs-evict-fix.patch`
= 2117 bytes, **0 CRLF, 47 LF**; same LF-only result for all
`ci/scripts/*.sh`, the workflow, and `ci/repro/f2fs-repro.c` (128 614
bytes, 0 CRLF). `git ls-files --eol` reports `i/lf w/lf` for all of them.
So `git apply` in `build-kernel.sh:39` on a Linux checkout receives a
clean LF patch and applies against the pinned tree (context verified at
`linux/fs/f2fs/inode.c:986-988`). **Latent risk:** the committer's Windows
git is `core.autocrlf=true` (system config) and the repo has **no
`.gitattributes`**. `autocrlf=true` normalises CRLF→LF on commit, which
is why the blob is clean — but a future editor/toolchain that writes a
CRLF patch and commits with `autocrlf=input`/`false` (or edits a
`.sh` file with CRLF and commits it) produces a blob that breaks
`git apply` context matching and `#!/usr/bin/env bash\r` shebangs on
Linux with errors pointing at the kernel tree, not at line endings.
**Fix demanded:** Add `.gitattributes` with `* text=auto eol=lf` (at
minimum `*.patch`, `*.sh`, `*.yml`, `*.c` with `eol=lf`) so the
guarantee is in the repo, not in one committer's gitconfig.

### m2. Static repro compile (workflow:87-90): works on `ubuntu-latest`, but nothing asserts the result is actually static, and `file` is load-bearing-but-uninstalled
`gcc -static -O2 -pthread` with `build-essential` (→ `libc6-dev`)
provides `libc.a`/`libpthread.a` on Ubuntu, and glibc ≥2.34 has folded
pthread into libc, so `-pthread` static is fine; the syzkaller file
defines `_GNU_SOURCE` itself and uses raw `SYS_futex` syscalls plus
`pthread_create` with 128 KiB stacks (`thread_start`) — no NSS/dlopen
residents to trigger static-glibc warnings, and no `getpwnam`-class
calls were found. **Gaps:** (a) `file "$REPRO_BINARY"` output is printed
but never asserted to contain `statically linked` — if a future gcc/
glibc combination silently drops `-static` (specs change), the guest
fails with loader errors *after* a 15-minute kernel build instead of at
compile time (compile correctly runs *before* the kernel build,
workflow:87-96 — good ordering, wasted). (b) `file` is not in the apt
list (see M1); on the current image it exists, on a slimmed future
image the step dies for an unrelated reason.
**Fix demanded:** Add `file` to apt (M1) and assert:
`file "$REPRO_BINARY" | grep -q 'statically linked'`.

### m3. `run-qemu.sh` — missing explicit `-machine`; default `pc` is fine today, implicitness is the risk
No `-machine` → QEMU default `pc` (i440FX). Assessed impact: **none for
this repro.** Loop/f2fs/chmod/remount-ro do not touch machine topology;
`ttyS0` exists on both `pc` and `q35`; ACPI `poweroff -f` works on
`pc`'s PIIX4 PM block; `panic=-1`+`-no-reboot` exit path is
machine-independent. The residual risk is only that a future QEMU
changes its default machine type and subtly alters boot timing/device
enumeration (e.g. `pc` vs `q35` PCIe/ACPI differences) under a
timing-sensitive repro. **Fix demanded (minor):** pin `-machine pc`
explicitly (or `q35` if preferred) so the boot environment is a
reviewed constant, not a QEMU-version variable. Relatedly, `-cpu max`
is x86-host-specific in effect but portable enough on the GH x86
runners; no change demanded beyond M5's timing margin.

### m4. QEMU rc masking (`run-qemu.sh:67` → workflow:105 `|| true`) — SOUND, with one caveat to document
`run-qemu.sh` propagates timeout/QEMU rc (124/137/other), the workflow
masks it with `|| true`, and the `always()` evaluate step is the gate.
This is correct *because* the gate is content-based and strict:
baseline requires `kernel BUG at fs/f2fs/inode.c:` **and** an
`f2fs_(post_)evict_inode` frame (check-log.sh:34-41,45); patched
requires no BUG, no `Kernel panic`, the fix's `inode is dirty, ino=`
warning, **and** `F2FS-REPRO: done` (check-log.sh:49-55). Serial log is
truncated fresh per run (`>` at run-qemu.sh:56), so no stale-log false
pass. Timeout-kill after `done`+warning but before `poweroff` passes —
acceptable, the proof already happened in the guest. **Caveat:**
QEMU crashing (segfault) after `done` also passes; that is proof-
sufficient but should be a *documented* decision, not an accident of
`|| true`. **Fix demanded (minor):** add a comment at workflow:105
stating the evaluate step supersedes QEMU rc by design, and echo the
masked rc into the job log (`bash ci/scripts/run-qemu.sh; echo
"qemu rc=$?"` pattern) so a crash-after-done is visible in triage.

### m5. Matrix interpolation in shell (workflow:114,95,71,124) — correct today, brittle style
`${{ matrix.apply_patch }}` renders literal `true`/`false`: the
`if:` at line 71, `env:` at line 95 (→ `APPLY_PATCH=true|false`, matched
by `build-kernel.sh:28`), the string compare at line 114, and the
artifact name at line 124 are all consistent. No injection surface
(boolean). **Risk:** a future editor changing the matrix to strings
(`"true"/"false"` with different capitalisation, or `yes/no`) breaks
line 114's compare silently (baseline branch taken for patched builds →
patched leg evaluated as `expect-crash` → confusing red, but loud).
**Fix demanded (minor, style):** pass via `env:` (`APPLY_PATCH:
${{ matrix.apply_patch }}`) and branch on `$APPLY_PATCH` in shell, the
same pattern already used at line 95 — one idiom everywhere.

### m6. `build-kernel.sh:43-44,82` — `O=`/staging-dir reuse hazards are local-only but will bite the README's local workflow
CI is safe (fresh `RUNNER_TEMP` per leg). Locally (README:45-56):
`make O=$BUILD_DIR defconfig` re-runs over a previous build (fine,
config is regenerated then re-tweaked), but (a) `modules_install` into a
pre-existing `INITRAMFS_DIR` accumulates kernels' modules across
`kernel_ref` changes — `make-initramfs.sh:84-86` only *warns* if
`lib/modules` is absent, never checks the packed `kernelrelease`
matches the bzImage just built; (b) re-running with `APPLY_PATCH=true`
against an already-patched `$LINUX_DIR` fails at `git apply` (loud,
acceptable); (c) if a user sets `INITRAMFS_IMAGE` *inside*
`INITRAMFS_DIR`, the redirect at make-initramfs.sh:92 opens the output
before `find` runs and the archive packs itself growing. Workflow sets
it as a sibling (workflow:53) — safe.
**Fix demanded (minor):** in `make-initramfs.sh`, warn/fail if
`INITRAMFS_IMAGE` resolves inside `INITRAMFS_DIR`; optionally assert
`lib/modules/<kver>` matches `BUILD_DIR`'s kernelrelease when
`BUILD_DIR` is set. CI unaffected.

### m7. Workflow hygiene (workflow:16-45)
- `actions/checkout@v4` / `upload-artifact@v4` are floating major tags —
  mutable upstream; pin to full SHAs for a proof harness whose whole
  point is reproducibility. (Minor, supply-chain/reproducibility.)
- Clone step (workflow:64-67): `git fetch --depth 1 origin "$KERNEL_REF"`
  is verified-working for a full SHA against torvalds/linux (GitHub
  allows arbitrary-SHA fetch) and for the documented `master` shorthand;
  arbitrary refs (tags/short SHAs) should be sanity-checked by the
  existing `git log -1 --oneline` — adequate. `KERNEL_REF` is passed via
  env (line 62), not interpolated into the shell script — no injection
  issue. No change demanded.
- Timeouts: job 150 min (line 31) vs build step 120 min (line 93) vs
  QEMU 600 s: consistent headroom for a defconfig build on 4 vCPU
  (~10-20 min typical). If a leg's build step times out at 120, the
  `always()` evaluate+upload still run and fail loud on the missing
  serial log — correct. No change demanded.
- `fail-fast: false` (line 33): correct; one leg's panic-expectation
  failure must not cancel the other leg's proof.

### m8. Investigated and cleared (no fix demanded)
- **CRYPTO/SHA256 for f2fs:** not needed. `F2FS_FS` `select`s `CRC32`,
  `NLS`, `BUFFER_HEAD`, `FS_IOMAP` (fs/f2fs/Kconfig:5-10). `CRYPTO` /
  `CRYPTO_LIB_SHA256` are pulled only by `FS_ENCRYPTION`
  (fs/crypto/Kconfig:2-11), which x86_64_defconfig does not enable and
  the script does not enable. If a future `kernel_ref=master` defconfig
  turns `FS_ENCRYPTION=y` on, the build still succeeds (crypto libs
  built-in via select) — only size grows. The script *does* enable
  `F2FS_FS_XATTR` implicitly via default `y`; see M7 for asserting it.
- **`ldd` dynamic-busybox check** (make-initramfs.sh:40): logic is sound
  — static busybox prints `statically linked` (no `=>`), any dynamic
  binary prints `libc.so.6 => …` and trips it. Guarded by
  `command -v ldd`. No change demanded. (It does not check busybox
  *architecture*; CI installs the native-arch package, acceptable.)
- **cpio ownership/format** (make-initramfs.sh:91): `--format=newc -R 0:0`
  is correct; pipeline failure is caught because the script runs under
  `set -euo pipefail` (line 17) including the subshell at lines 89-92;
  `2>/dev/null` hides the reason but not the failure. `gzip -9`
  non-determinism (embedded timestamps) is irrelevant for a proof
  harness. No change demanded.
- **`REPRO_BINARY`/`BUSYBOX` env wiring:** names are consistent across
  workflow:57,89,101 and make-initramfs.sh:15,22,33,62 — the historical
  serial/env mismatch class of bug is *not* present here. The workflow's
  `dpkg -L busybox-static | grep -m1 '/busybox$'` (line 100) plus the
  script's `:-` fallback to `command -v busybox` (line 23) plus the
  `ldd` gate (line 40) are adequately layered; a mismatched arch/dynamic
  busybox fails loud. No change demanded.
- **`WERROR`/`MODULE_SIG` disabling** (build-kernel.sh:63-66): appropriate
  resilience for a proof harness tracking master; `DEBUG_INFO_NONE`
  (line 60) correctly makes the BTF disables (`-d DEBUG_INFO_BTF*`)
  redundant-but-harmless and removes any `pahole` dependency the apt
  list lacks. `olddefconfig` resolves the `DEBUG_INFO` choice to NONE;
  line 73 asserts it. No change demanded.
- **`-nic none`, `-nographic`, `panic=-1 oops=panic`** (run-qemu.sh:39-42):
  correct for a hermetic, serial-only proof; `oops=panic` plus guest
  `panic_on_oops=1` makes the baseline BUG terminate the run promptly
  instead of hanging a wedged thread in the job.

---

## Summary of demanded changes before first dispatch

1. **B1:** Remove `in_asm` from default QEMU debug flags.
2. **M1:** Install `perl file`; per-patch checkpatch logs; hard-fail on
   rc ∉ {0,1} and on missing `total:` summary.
3. **M2:** Stop packing all defconfig modules (drop `modules` +
   `modules_install`/`depmod`, or pack only named modules *and* load
   them in `/init`).
4. **M3:** Exact-`=y` asserts for TMPFS/DEVTMPFS (+ F2FS/CHECK/OVERLAY/
   LOOP), set/assert `BLK_DEV_LOOP_MIN_COUNT ≥ 6`.
5. **M4:** Split artifact upload into required (`error`) vs best-effort
   (`warn`) buckets.
6. **M5:** Measure/extend the patched leg's QEMU time margin (post-B1/M2).
7. **M6:** Assert required busybox applets via `busybox --list` at
   initramfs build time.
8. **M7:** Fix README/comments describing overlay/fault-injection;
   assert the mount-opts' real config defaults.
9. **m1:** Add `.gitattributes` (`eol=lf` for `.patch`/`.sh`/…). Minors
   m2-m7 as listed.
