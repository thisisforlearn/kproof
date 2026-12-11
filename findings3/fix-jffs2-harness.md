# fix-jffs2-harness — CI harness for the INO_STATE_CLEARING BUG (extid 40179a6b1f86287d2848)

Harness written 2026-12-11. Patch under test:
`patches/jffs2-clearing-fix.patch` (already generated/validated,
`findings3/fix-jffs2-patch.md`). Mechanism:
`findings2/jffs2-bug.md` — a failed `iget` leaves the shared
inocache in `INO_STATE_READING`, `iget_failed()` unhashes before
eviction, `jffs2_do_clear_inode` then sets `INO_STATE_CLEARING` (6)
on an unhashed inode so no concurrent `iget_locked()` waits in
`__wait_on_freeing_inode`; a racing `open_by_handle_at` iget (or GC
fetch) reaches `default: BUG()` at `fs/jffs2/readinode.c:1365`. The
fix groups CLEARING with CHECKING/GC (wait-and-retry) in
`jffs2_do_read_inode` and mirrors CLEARING beside READING in both
`gc.c` switches.

Files changed/created (this harness only; kernel and `patches/`
untouched, nothing committed/built/booted):

- CREATE `ci/repro/jffs2-repro.c` — vendored syzbot C reproducer.
- CREATE `ci/scripts/repro-jffs2.sh` — guest driver.
- EDIT `ci/scripts/build-kernel.sh` — `KPROOF_DRIVER=jffs2` case.
- EDIT `ci/scripts/check-log.sh` — `expect-jffs2-crash` /
  `expect-jffs2-clean` modes (additive only).
- EDIT `ci/scripts/make-initramfs.sh` — header comment documenting
  the jffs2 `REPRO_BINARY_DEST=jffs2-repro` packing (mechanism
  itself unchanged).
- EDIT `ci/scripts/run-qemu.sh` — `QEMU_SMP` env (`-smp ${QEMU_SMP:-2}`).
- EDIT `.github/workflows/kproof-verify.yml` — jffs2 matrix legs +
  compile step + initramfs/QEMU/evaluate wiring (6 → 8 legs).
- EDIT `ci/README.md` — jffs2 leg rows, pieces rows, harness section.

## 1. Vendored reproducer (Task 1)

Bug page `https://syzkaller.appspot.com/bug?extid=40179a6b1f86287d2848`
fetched 2026-12-11 (curl.exe, scratch under
`artifacts/jffs2-scratch/`). Its ReproC link is
`/text?tag=ReproC&x=16cb5e6d580000` — the same `x=` recorded in
`findings2/jffs2-bug.md` §2. Downloaded to
`artifacts/jffs2-scratch/jffs2-repro-raw.c` (25,144 bytes, SHA-256
`cafd089fe309675f47df3fc140a595016862aac5db884e2b010cdc7ca715d19a`)
and vendored unmodified (byte-identical tail) to
`ci/repro/jffs2-repro.c` (26,125 bytes including the prepended
provenance header mirroring `ci/repro/f2fs-repro.c`: source extid +
bug URL, ReproC x-id, download date 2026-12-11, "compiled static in
CI: gcc -static -O2 -pthread", project GPL-3.0-or-later license
line noting the upstream file's own Apache-2.0 header, upstream
SHA-256, "local modifications only: this header comment").

### Structure found by inspection (differs from the task brief in two places)

The reproducer is **self-contained; it creates and configures
everything itself** — no pre-existing `/dev/mtd0`, no host image,
no loop setup expected from the caller:

1. Builds a 384 KiB image in RAM (6×64 KiB erase blocks): clean
   marker, 32 `badlink_*` dirents to ino 2, **50 disjoint REG frags**
   ("to widen clear_inode window"), latest ino-2 node a **symlink
   with csize=500 > JFFS2_MAX_NAME_LEN(254)**, padding making blocks
   0–3 `very_dirty`, blocks 4–5 free. Writes it to `/tmp/jffs2.img`.
2. Loop: `LOOP_CTL_GET_FREE` on `/dev/loop-control` (fallback
   `/dev/loop0`, with `mknod(7, n)` if the node is missing),
   `LOOP_SET_FD` to the image file.
3. MTD instantiation: writes `"<loop_dev>,65536\n"` to
   **`/sys/module/block2mtd/parameters/block2mtd`** (single write,
   step 7 of `main()`), then discovers the MTD name by scanning
   `/proc/mtd` for the loop device name (last match wins), mounts
   jffs2 by that bare name at `/tmp/jffs2_mnt`, falling back to
   `/dev/mtdblock<N>` (self-`mknod(31, N)`) on failure.
4. Optional HW-breakpoint delay injector on `jffs2_kill_fragtree`
   (perf breakpoint + BPF delay loop, ~500 µs/hit; continues with
   pure concurrency if `kallsyms`/perf/BPF unavailable — looked up
   in `/proc/kallsyms`, needs `CONFIG_PERF_EVENTS` + HW breakpoints
   + BPF, all optional).
5. Threads (all pinned `PIN_TO_CPU(id % num_cpus)`): 10 dentry
   readers (`stat/lstat/open/readlink` on `badlink_*`), 10 handle
   readers (tight `open_by_handle_at(mount_fd, {ino=2,gen=0},
   O_RDONLY)`), 2 writers (create/write/unlink scratch), 1 kicker
   (`kill(jffs2_gcd_mtdN, SIGHUP)` every 100 µs, pid found via
   `/proc/*/comm`).
6. **Main does NOT sleep forever.** After a monotonic 20 s race
   timer (`TIMER_START`/`TIMER_NOT_EXPIRED`, with `sleep(1)+sync()`
   in main) it sets `stop_threads=1`, `pthread_join`s everything,
   closes the breakpoint fd, umounts, `LOOP_CLR_FD`, unlinks the
   image, `rmdir`s the mountpoint, prints
   `[+] Completed testing run cleanly.` and returns 0. Any setup
   failure (image/loop/block2mtd-param/mount/thread-create) exits 1
   immediately with a `[-]` line.

Deviations from the brief's assumptions, and how the harness
adapts (both documented here rather than silently):

- *"Parent sleeps forever by syz design"* — false for this
  reproducer (see 6). The guest driver still group-kills after
  `RUN_SECS=20` measured **from launch**; that lands a few seconds
  before the reproducer's own 20 s timer (started only after
  image/loop/mount setup) plus its join/umount teardown can let it
  exit 0, so a completed iteration normally logs `rc=137`. A
  natural `rc=0` is accepted as "completed" by the guest driver;
  the checker requires ≥2 `rc=137` lines for the clean verdict
  (see §5 risk note).
- *"Adapt the kill_session pattern from repro-f2fs.sh"* — the
  current `ci/scripts/repro-f2fs.sh` (v5 own-mount producer) has
  **no `kill_session` helper** (grep: only a `setsid` preflight
  entry; it never group-kills a child). The session handling in
  `repro-jffs2.sh` follows that script's preflight/watchdog/`set -u`
  discipline, but the TERM-free SIGKILL-group helper is written
  fresh: SIGKILL directly (a TERM death would report `rc=143`, not
  the contracted 137), group target `-pid` with pid-only fallback.

## 2. MTD setup decision: everything built-in (=y), no module route

Decision driven by §1: the reproducer configures block2mtd itself
via the sysfs parameter, and that write-after-init path exists for
**both** module and built-in builds. Verified in-tree
(`drivers/mtd/devices/block2mtd.c`):

- `module_param_call(block2mtd, block2mtd_setup, NULL, NULL, 0200)`
  (line 492) — creates the write-only
  `/sys/module/block2mtd/parameters/block2mtd` node either way.
- `#ifndef MODULE` arm of `block2mtd_setup()` (lines 470–488): once
  `block2mtd_init_called` is set by the `late_initcall`, a sysfs
  write calls `block2mtd_setup2()` immediately — exactly the
  reproducer's usage. Parameters are `block2mtd=<dev>[,<erasesize>[,<label>]]`
  (comma-split, `BLOCK2MTD_PARAM_MAX_COUNT 3`); the reproducer's
  `"<loop>,65536"` sets erase size 65536, which must divide the
  384 KiB device size (`add_device()` check, line 296) — 6 blocks.
- As a module the same write works via the `#ifdef MODULE` arm, but
  would force per-driver module handling in `build-kernel.sh`
  (`make M=drivers/mtd` + `.ko` packing + insmod with the loop
  device already bound) for zero functional gain, and would break
  the harness-wide "guest loads no modules" invariant every other
  leg relies on.

So `KPROOF_DRIVER=jffs2` in `build-kernel.sh` forces/asserts exact
`=y` (the common assert loop rejects `=m`):

| Symbol | Source | Why |
|---|---|---|
| `CONFIG_MTD` | `drivers/mtd/Kconfig:1` (tristate) | core; `JFFS2_FS` depends on it |
| `CONFIG_JFFS2_FS` | `fs/jffs2/Kconfig:2-6` (depends MTD, selects CRC32) | fs under test |
| `CONFIG_MTD_BLOCK2MTD` | `drivers/mtd/devices/Kconfig:166` (depends BLOCK) | file-backed MTD for the repro image |
| `CONFIG_MTD_BLOCK` | `drivers/mtd/Kconfig:38` | `/dev/mtdblockN` fallback mount path in the repro |
| `CONFIG_BLK_DEV_LOOP` | `drivers/block/Kconfig` | repro binds its image to a loop device |
| `CONFIG_FHANDLE` | `init/Kconfig:1597` (default y, selects EXPORTFS) | `open_by_handle_at` handle readers |

No `make modules`/`modules_install` step is added; the patched leg
applies `jffs2-clearing-fix.patch` through the existing ordered
`PATCH_FILES` mechanism unchanged. Guest preflight asserts the
sysfs parameter node exists, so a config regression fails loud in
the guest log instead of silently never racing.

## 3. Guest driver (`ci/scripts/repro-jffs2.sh`)

`set -u` only (busybox ash), `MARK=JFFS2-REPRO:`, watchdog subshell
480 s (`JFFS2_WATCHDOG_SECS`/`JFFS2_RUN_SECS`/`JFFS2_ITERATIONS`
overridable, numeric-sanitised before arming). Mounts proc/sysfs/
devtmpfs, sets `panic_on_oops=1` (subshell-guarded), preflights
applets (`setsid kill mount umount losetup mkdir rm sync cat grep
awk timeout sleep poweroff` — all in the workflow's
`EXTRA_REQUIRED_APPLETS` for this leg), `/jffs2-repro` executable,
block2mtd sysfs parameter, `jffs2` in `/proc/filesystems`, `/tmp`
writable (subshell `: >` probe, f2fs-v5 idiom). Budget logged and
asserted: `ITERATIONS × (RUN_SECS + 5 s teardown) = 8×25 = 200 s <
480 s` watchdog (host `QEMU_TIMEOUT=900` covers TCG inflation).

Per iteration (default `RUN_SECS=20`, `ITERATIONS=8`):

1. `cleanup_leftovers` — a group-killed reproducer cannot run its
   own umount/loop-detach, so: `timeout 5 umount /tmp/jffs2_mnt` if
   still in `/proc/mounts` (one sync+retry), `losetup -d
   /dev/loop0..7` (errors ignored), `rm -rf` mountpoint, `rm -f`
   image. Leftover mount after cleanup = fail flag.
2. `setsid /jffs2-repro &`, `sleep 20`, then either
   `kill_session` (SIGKILL process group, `wait` → normally 137)
   or `wait` for a natural exit (0 = completed clean run, 1 =
   setup failure inside the repro). The repro's own rc is saved to
   the global `iter_repro_rc` **before** cleanup (cleanup reuses
   `_rc`; reading the wrong one was caught in review).
3. Cleanup again; log `JFFS2-REPRO: iteration N finished
   rc=<repro rc>` verbatim (137 expected). rc other than 137/0, or
   a leftover mount, sets the fail flag and stops the loop.
4. `JFFS2-REPRO: done` only if `fail_flag` stayed clear through
   all 8 iterations; then `poweroff -f`.

Notes: block2mtd devices accumulate across iterations (mtd0, mtd1,
… — there is no sysfs remove), which is harmless because the
reproducer picks the **last** `/proc/mtd` line matching its loop
device. `setsid` fork behaviour: busybox `setsid` only forks when
already a process-group leader; a background child of
non-interactive ash stays in the shell's group, so `$!` is the
session leader and `-pid` targets the group (pid-only SIGKILL
fallback still kills the whole threaded process).

## 4. QEMU (`run-qemu.sh` + workflow)

`run-qemu.sh` gains `QEMU_SMP` (default `2`, numeric-validated,
`-smp "$QEMU_SMP"`); the workflow Boot step sets
`QEMU_SMP: ${{ matrix.driver == 'jffs2' && '4' || '2' }}` so only
jffs2 legs get 4 vCPUs (race is cross-CPU; ≥2 required by the
mechanism, 4 preferred under TCG). The explicit
`-device ne2k_pci,romfile=` device is unchanged (harmless on this
leg). Pinned-tree cmdline already carries `panic=-1 oops=panic`,
which is what turns the baseline BUG into immediate QEMU exit
mid-iteration.

## 5. Checker (`check-log.sh`: `expect-jffs2-crash` / `expect-jffs2-clean`)

Additive only; every existing mode's code path is byte-unchanged
(the new window scan runs only for the two new modes, mirroring
the BAR modes' 30-line co-location construction):

- `expect-jffs2-crash` (baseline): PASS iff a
  `kernel BUG at fs/jffs2/readinode.c:<n>` header has, within the
  following 30 lines, `RIP: 0010:jffs2_do_read_inode` (or the
  inlined-caller form `jffs2_iget`, accepted as the BAR modes
  accept inlined helpers). Done marker not required (BUG panics
  the guest mid-iteration — correct baseline termination).
- `expect-jffs2-clean` (patched): PASS iff no jffs2 BUG header, no
  `Kernel panic`, ≥2 `iteration <N> finished rc=137` lines, and
  `JFFS2-REPRO: done`.

## 6. Workflow (8 legs)

Matrix adds `jffs2` baseline (`apply_patch=false`,
`build_apply_patch="false"`, `patch_files=""` → applies nothing →
`expect-jffs2-crash`) and patched (`apply_patch=true`,
`build_apply_patch="true"`, `patch_files="jffs2-clearing-fix.patch"`
→ `expect-jffs2-clean`), following the selinux/gfs2 leg shape.
`sbitmap`/`selinux`/`gfs2` legs untouched. New step "Compile JFFS2
reproducer" (jffs2 legs only): `gcc -static -O2 -pthread -o
$RUNNER_TEMP/jffs2-repro ci/repro/jffs2-repro.c` + `ls -l` +
`file … | grep -qi 'statically linked'`; the binary is deliberately
not host-run (it mounts filesystems). `linux-libc-dev` added to the
common dependency install (provides the kernel UAPI headers the
repro includes: `linux/jffs2.h`, `linux/bpf.h`,
`linux/hw_breakpoint.h`, `linux/perf_event.h`). Initramfs step
packs via the existing mechanism:
`REPRO_SCRIPT=repro-jffs2.sh REPRO_BINARY=$RUNNER_TEMP/jffs2-repro
REPRO_BINARY_DEST=jffs2-repro EXTRA_REQUIRED_APPLETS="setsid kill
umount losetup mkdir rm sync cat grep awk timeout"`. Evaluate step
branches to the two jffs2 modes by `matrix.apply_patch`.

## 7. Determinism / budget — honest assessment

- **Classification: YES-MED, SMP≥2 required** (per mechanism:
  cross-CPU race, threads pinned per-CPU). Not `block2mtd` vs
  `mtdram` ambiguous: the repro is loop+block2mtd, exactly as
  built here.
- **HIGH only with KVM + ≥4 vCPU + the HW-breakpoint injector.**
  CI runs TCG (no KVM on GitHub runners) with 4 vCPUs; the
  injector needs perf breakpoints + BPF in the guest (config not
  forced here beyond defconfig — the repro degrades gracefully to
  pure concurrency, and its 50-frag `kill_fragtree` window × 10
  spinning handle readers make hits frequent even without it;
  syzbot's AI repro-c job reproduced it once on 2026-12-05).
  MED per single 20 s run under TCG without the injector is the
  honest rating; 8 repetitions per leg is the amplification.
- **Budget:** 8 × (20 s + ≤5 s teardown + 1 s gap) ≈ 208 s of
  racing/teardown, inside the 480 s guest watchdog; host
  `QEMU_TIMEOUT=900` covers TCG wall-clock inflation (TCG slows
  both guest timers and the host timeout equally — the guest
  watchdog is guest-time, so under heavy TCG stretch the watchdog
  could in principle fire first; the 2.3× headroom is the
  mitigation, and a watchdog firing presents as a missing done
  marker / panic-less truncated log, i.e. a loud failure, not a
  false pass).
- **Baseline no-BUG in 8×20 s is inconclusive, not a pass**
  (re-run; consider enabling the injector/`PERF_EVENTS` if the
  first CI runs show the race not firing). The patched leg's pass
  signal is no-BUG + panic-free + ≥2 rc=137 iterations + done.
- **`rc=137` timing risk (flagged in §1):** the guest kill at
  launch+20 s vs the reproducer's internal 20 s race timer
  (started after setup) plus join/umount teardown. Setup (format
  loop, loop bind, block2mtd write, mount) is well under a second
  on KVM and a few seconds under TCG, and teardown adds more
  margin, so rc=137 should dominate; an occasional natural rc=0
  iteration is accepted by the guest driver but does not count
  toward the checker's ≥2 rc=137 threshold. If first CI runs show
  patched-leg clean failures from rc=0-dominated logs, the fix is
  to shorten `JFFS2_RUN_SECS` (e.g. 15) — one env/constant change,
  no checker change needed.
- **First-run assumptions to validate:** (1) all six symbols
  survive `olddefconfig` as exact `=y` on x86_64 defconfig
  (`FHANDLE=y` has an `EXPERT`-gated prompt but `default y`, so it
  should hold; the assert fails loud otherwise). (2) Ubuntu's
  `linux-libc-dev` headers suffice for the vendored repro under
  `gcc -static -pthread` (it includes `<linux/bpf.h>` etc.).
  (3) busybox `kill -KILL -<pgid>` group signalling works in the
  guest (pid-only fallback covers failure, at the cost of possibly
  leaving the process group leader's threads — SIGKILL to the
  threaded process itself still kills all threads). (4) The
  reproducer's `/proc/mtd` last-match discovery picks the newest
  block2mtd across iterations. (5) `umount` of the killed
  reproducer's jffs2 mount completes within the 5 s timeout
  (GCD thread stops on umount; a timeout fails loud via the
  leftover-mount check, never false-passes).

## 8. Validation performed (2026-12-11, no build/boot)

- `bash -n` on `build-kernel.sh`, `check-log.sh`,
  `make-initramfs.sh`, `run-qemu.sh`, `repro-jffs2.sh` and
  `sh -n` on `repro-jffs2.sh` (MSYS2 bash, `PATH=/usr/bin:/bin`):
  all OK.
- Workflow YAML parses (python+yaml); matrix has 8 legs with the
  two jffs2 legs exactly as specified; compile/initramfs/
  QEMU_SMP/evaluate wiring confirmed present.
- Vendor integrity: vendored file ends with the byte-identical
  downloaded repro (lengths 26,125 = 981 header + 25,144 raw;
  raw SHA-256 matches the header comment).
- Synthetic checker logs: crash-with-`jffs2_do_read_inode`-RIP
  PASS; crash-with-`jffs2_iget`-RIP PASS; clean (3× rc=137 + done)
  PASS; clean-with-BUG FAIL (and correctly PASSes crash mode);
  crash mode on a clean log FAIL; clean with only 1× rc=137 FAIL;
  regression spot-check: synthetic sbitmap KUnit log still passes
  `expect-kunit-pass` and fails `expect-kunit-fail` as before.
- `gcc -fsyntax-only` with MSYS2 mingw gcc: **fails at line 32
  (`#include <linux/bpf.h>: No such file or directory`)** — mingw
  has no Linux UAPI headers; this is an environment limitation
  unrelated to the prepended comment header (lines 1–15), and the
  same compile runs on Ubuntu CI with `linux-libc-dev` installed.
  No local Linux gcc was available to do better; the vendored body
  is byte-identical to the syzbot-published file syzbot's own
  repro-c job compiled and ran.
