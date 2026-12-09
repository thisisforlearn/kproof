# kproof CI harness

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2026 Vaibhav (kproof)

End-to-end proof for the f2fs bug "kernel BUG in f2fs_evict_inode"
(syzbot extid `5c81eb8c0a380fa578b5`): GitHub Actions builds a pinned
mainline kernel, boots it in QEMU with a busybox initramfs, runs the
vendored-plus-locally-modified syzbot C reproducer, and checks the
serial console.

- **baseline** job (kernel as-is): must hit
  `kernel BUG at fs/f2fs/inode.c:<n>` (any line *except* `:877` — a lone
  `inode.c:877` BUG in `f2fs_pre_evict_inode` is the wrong assertion and
  is rejected) co-located with an eviction frame within the following
  30 lines: either `f2fs_post_evict_inode+0x…` or an inlined form
  (`f2fs_post_evict_inode … [inline]`, or a `RIP:` line naming
  `f2fs_post_evict_inode`) — inlined-RIP acceptance. The
  fault-injection arming line printed at mount must also appear
  (checker requires `build fault injection rate: 174`; mask value
  lives in `ci/repro/f2fs-repro.c`), proving the footer-only fault
  mask was actually armed. Job fails if the BUG, the eviction frame,
  or the arming line is absent.
- **patched** job (every top-level `patches/*.patch` applied first,
  checkpatch `--strict` must report no `ERROR`s): must *not* BUG or
  panic, must print the patch's distinct post-evict warn
  (`f2fs_post_evict_inode: inode is dirty, ino:`, distinct from the
  baseline delete-path `f2fs_evict_inode:` warn) at least once —
  proving the dirty-inode eviction path was really exercised — must
  log at least 2 `finished rc=137`
  iteration lines (expected timeout kill, 128+SIGKILL), and the guest
  reproducer must run to completion (`F2FS-REPRO: done`). Job fails on
  any of those missing.

Fault-injection / overlayfs note: fault injection **is armed** by the
repro — the vendored-plus-locally-modified `ci/repro/f2fs-repro.c`
appends a footer-only fault mask to its f2fs mount options (mask value
lives in the repro source; see `ci/repro/f2fs-repro.c`), and
`F2FS_FAULT_INJECTION=y` is load-bearing: without it the mount merely
logs "options not supported" and injects nothing, silently un-arming
the route. Overlayfs is the opposite: the repro still contains no
overlayfs mount, so `OVERLAY_FS=y` remains built-in only as cheap
insurance and is not exercised by this repro.

Guest teardown: between bounded iterations the guest driver kills
the reproducer's whole process group/survivors, then tears down
(sync, `drop_caches`, and `umount` of leaked mounts) to force
eviction of dirty inodes, rather than relying on idle shrinker
timing or on eviction happening only at shutdown.

Guest producer (wave 3): the guest driver additionally dirties
non-root inodes and prunes (shrinker/`drop_caches`) *before* sync, so
dirty inodes are eviction candidates while still dirty rather than
being written back clean first. Whether this reliably produces the
baseline BUG / patched warn is to be proven by a green run; it is not
yet proven by this text.

## Pieces

| File | Role |
|---|---|
| `.github/workflows/kproof-verify.yml` | orchestration: clone pinned kernel → checkpatch (patched only) → compile repro → build kernel → initramfs → QEMU → evaluate → upload logs |
| `ci/repro/f2fs-repro.c` | vendored-plus-locally-modified syzbot C reproducer (crafted f2fs image embedded; forks 6 workers onto `/dev/loop0..5`, mounts f2fs directly on the loop device with a footer-only fault mask appended locally — see `ci/repro/f2fs-repro.c` — and no overlayfs mount) |
| `ci/scripts/build-kernel.sh` | defconfig + built-in (asserted `=y` after `olddefconfig`): `F2FS_FS`, `F2FS_CHECK_FS`, `F2FS_FAULT_INJECTION` (load-bearing: arms the repro's fault mask), `F2FS_FS_XATTR`, `F2FS_FS_POSIX_ACL`, `DEBUG_INFO_NONE`, `BLK_DEV_LOOP` with `BLK_DEV_LOOP_MIN_COUNT=8`, `BLK_DEV_INITRD`, `RD_GZIP`, `SERIAL_8250`, `SERIAL_8250_CONSOLE`, `BINFMT_SCRIPT`, `TMPFS`, `DEVTMPFS` (`OVERLAY_FS` also built-in as cheap insurance only); builds `bzImage` only (no `modules_install`); applies `patches/*.patch` when `APPLY_PATCH=true` |
| `ci/scripts/repro-f2fs.sh` | guest driver `/init` runs: mounts pseudo-fs, sets `panic_on_oops=1`, runs `/f2fs-repro` in bounded iterations (expected `rc=137` each), kills process-group survivors between iterations, teardown (`drop_caches`/`umount`) to force eviction, watchdog poweroff |
| `ci/scripts/make-initramfs.sh` | packs busybox + repro binary/script into `initramfs.cpio.gz` (no kernel modules; the guest test path is built-in) |
| `ci/scripts/run-qemu.sh` | QEMU: `-cpu max`, 512M RAM (low RAM helps provoke the shrinker-eviction route), `-nic none`, serial → log, `-d int,guest_errors` debug log |
| `ci/scripts/check-log.sh` | the pass/fail signatures described above |

Kernel is pinned to the analyzed snapshot `36727e33dc6a` (7.4.0-rc6) by
default; dispatch with `kernel_ref=master` to test current mainline.

## Run it manually on GitHub

Actions → **kproof kernel verify** → Run workflow. Typical wall time
is dominated by the kernel build and QEMU boot under emulation and
varies with runner load, so no fixed duration is promised. The
bounds that cap a run are: workflow job timeout 150 min, kernel-build
step timeout 120 min, QEMU host timeout 900 s in the workflow
(`QEMU_TIMEOUT` env) / 600 s script default, and guest watchdog
240 s. Artifacts per job: required — `serial.log`, `bzImage`,
`initramfs.cpio.gz`, `.config`; best-effort debug — `qemu-debug.log`,
`vmlinux`, `checkpatch.log` (patched only).

## Run it locally (Linux host)

```sh
# from a Linux checkout of this repo, with qemu-system-x86 + busybox-static:
export LINUX_DIR=$PWD/linux BUILD_DIR=$PWD/build INITRAMFS_DIR=$PWD/initramfs
export SERIAL_LOG=$PWD/serial.log KERNEL_IMAGE=$BUILD_DIR/arch/x86/boot/bzImage
export INITRAMFS_IMAGE=$PWD/initramfs.cpio.gz REPRO_BINARY=$PWD/f2fs-repro
# compile the vendored guest reproducer first (required: REPRO_BINARY
# must exist and be executable before make-initramfs.sh packs it):
gcc -static -O2 -pthread -o "$REPRO_BINARY" ci/repro/f2fs-repro.c
# bzImage only — build-kernel.sh does no modules_install; the guest
# test path (f2fs/loop/tmpfs/devtmpfs) is built into the kernel:
APPLY_PATCH=false bash ci/scripts/build-kernel.sh
bash ci/scripts/make-initramfs.sh
bash ci/scripts/run-qemu.sh || true
bash ci/scripts/check-log.sh serial.log expect-crash   # baseline
# repeat with APPLY_PATCH=true and expect-clean for the patched kernel
```

Notes:

- The guest busybox must provide `setsid`: the guest driver launches
  `/f2fs-repro` in its own session/process group so it can kill the
  whole group (and prove no survivors remain) between iterations.
  `make-initramfs.sh` asserts the required applets are present.
  The busybox `timeout` applet is **not required** (it may be symlinked
  as a harmless extra): bounded iterations use the `setsid` +
  group-kill (`kill`) pattern, not `timeout`.
- `QEMU_TIMEOUT` defaults to 600 s in `run-qemu.sh`; set
  `QEMU_TIMEOUT=900` locally to match the workflow bound.

## Assumptions to validate on first CI run

Superseded by the current design; validate these on the first runs:

1. syzbot's C repro compiles static with plain
   `gcc -static -O2 -pthread` on ubuntu-latest and its embedded image
   reproduces the BUG on the pinned kernel (it is the vendored
   2026-08-07 crash repro plus a local modification arming fault
   injection — not verbatim; syzbot crashes recur on master through
   2026-12-09).
2. Built-in `loop` provides `/dev/loop0..5` via devtmpfs
   (`BLK_DEV_LOOP_MIN_COUNT=8`, exactly as asserted by the build
   script), the guest busybox provides `setsid`/`kill` for bounded,
   group-killed iterations (`timeout` applet NOT required — the
   driver uses the `setsid` pattern), and the guest rootfs
   (initramfs) is writable for the repro's temp dirs.
3. `CONFIG_F2FS_CHECK_FS=y` is what turns the state into a BUG
   (with `=n` the baseline would only warn — the build script asserts
   the boot/test-path symbols survived `olddefconfig` as built-in
   `=y`, including `F2FS_FS_XATTR`, `F2FS_FS_POSIX_ACL`,
   `DEBUG_INFO_NONE`, `BLK_DEV_INITRD`, `RD_GZIP`, `SERIAL_8250`,
   `SERIAL_8250_CONSOLE`, `BINFMT_SCRIPT`, `TMPFS`/`DEVTMPFS`).
4. The dirty-inode eviction fires within the bounded iterations at
   512M RAM, aided by the guest producer (dirtying non-root inodes,
   prune-before-sync) and guest teardown (`drop_caches`/`umount`)
   between iterations forcing eviction; the patched job requires
   the distinct post-evict warn, at least 2 `finished rc=137` lines,
   and the `done` marker, so a silent pass cannot occur. Producer
   effectiveness is to be proven by a green run.
5. `panic=-1` + `oops=panic` + QEMU `-no-reboot` ends the baseline
   guest right after the BUG; the guest watchdog (240 s) and the
   host QEMU timeout (900 s workflow / 600 s script default) bound
   every path. `F2FS_FAULT_INJECTION=y` is load-bearing (the repro
   arms its footer-only fault mask at mount); `OVERLAY_FS=y` alone
   stays built-in as cheap insurance only — the repro mounts f2fs
   directly and mounts no overlayfs.
