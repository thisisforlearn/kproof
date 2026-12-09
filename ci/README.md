# kproof CI harness

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2026 Vaibhav (kproof)

End-to-end proof for the f2fs bug "kernel BUG in f2fs_evict_inode"
(syzbot extid `5c81eb8c0a380fa578b5`): GitHub Actions builds a pinned
mainline kernel, boots it in QEMU with a busybox initramfs, runs the
vendored syzbot C reproducer, and checks the serial console.

- **baseline** job (kernel as-is): must hit
  `kernel BUG at fs/f2fs/inode.c:` co-located with a
  `f2fs_post_evict_inode+0x…` frame within the following 30 lines
  (same crash). Job fails if the BUG is absent.
- **patched** job (every top-level `patches/*.patch` applied first,
  checkpatch `--strict` must report no `ERROR`s): must *not* BUG or
  panic, must print the fix warning `inode is dirty, ino:` at least
  once (proving the dirty-inode eviction path was really exercised),
  must log at least 2 `finished rc=137` iteration lines (expected
  timeout kill, 128+SIGKILL), and the guest reproducer must run to
  completion (`F2FS-REPRO: done`). Job fails on any of those missing.

Overlayfs / fault-injection note: the vendored C reproducer mounts
f2fs directly (on loop devices); it contains no textual overlayfs
mount and no fault-injection mount option. `OVERLAY_FS` and
`F2FS_FAULT_INJECTION` therefore stay built-in only as cheap
insurance, because syzbot crash logs for this bug family show
fault-injection activity in other variants. They are not required
for, and are not exercised by, this vendored repro — do not chase
overlay/fault-injection interactions when debugging this harness.

Guest teardown: between bounded iterations the guest driver kills
the reproducer's whole process group/survivors, then tears down
(sync, `drop_caches`, and `umount` of leaked mounts) to force
eviction of dirty inodes, rather than relying on idle shrinker
timing or on eviction happening only at shutdown.

## Pieces

| File | Role |
|---|---|
| `.github/workflows/kproof-verify.yml` | orchestration: clone pinned kernel → checkpatch (patched only) → compile repro → build kernel → initramfs → QEMU → evaluate → upload logs |
| `ci/repro/f2fs-repro.c` | vendored syzbot C reproducer (crafted f2fs image embedded; forks 6 workers onto `/dev/loop0..5`, mounts f2fs directly on the loop device — no overlayfs mount, no fault-injection mount option) |
| `ci/scripts/build-kernel.sh` | defconfig + built-in `F2FS_FS`, `F2FS_CHECK_FS`, `F2FS_FAULT_INJECTION`, `OVERLAY_FS`, `BLK_DEV_LOOP`, `TMPFS`, `DEVTMPFS` (fault-injection/overlay kept built-in as cheap insurance only); builds `bzImage` only (no `modules_install`); applies `patches/*.patch` when `APPLY_PATCH=true` |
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
240 s. Artifacts per job: `serial.log`,
`qemu-debug.log`, `checkpatch.log` (patched), `bzImage`, `vmlinux`,
`initramfs.cpio.gz`, `.config`.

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
- `QEMU_TIMEOUT` defaults to 600 s in `run-qemu.sh`; set
  `QEMU_TIMEOUT=900` locally to match the workflow bound.

## Assumptions to validate on first CI run

Superseded by the current design; validate these on the first runs:

1. syzbot's C repro compiles static with plain
   `gcc -static -O2 -pthread` on ubuntu-latest and its embedded image
   reproduces the BUG on the pinned kernel (it is the exact
   2026-08-07 crash repro; syzbot crashes recur on master through
   2026-12-09).
2. Built-in `loop` provides `/dev/loop0..5` via devtmpfs
   (`BLK_DEV_LOOP_MIN_COUNT` at least 6), the guest busybox provides
   `setsid`/`timeout`/`kill` for bounded, group-killed iterations,
   and the guest rootfs (initramfs) is writable for the repro's
   temp dirs.
3. `CONFIG_F2FS_CHECK_FS=y` is what turns the state into a BUG
   (with `=n` the baseline would only warn — the build script asserts
   the required symbols survived `olddefconfig` as built-in `=y`,
   including `TMPFS`/`DEVTMPFS`).
4. The dirty-inode eviction fires within the bounded iterations at
   512M RAM, aided by guest teardown (`drop_caches`/`umount`)
   between iterations forcing eviction; the patched job requires
   the fix warning, at least 2 `finished rc=137` lines, and the
   `done` marker, so a silent pass cannot occur.
5. `panic=-1` + `oops=panic` + QEMU `-no-reboot` ends the baseline
   guest right after the BUG; the guest watchdog (240 s) and the
   host QEMU timeout (900 s workflow / 600 s script default) bound
   every path. `OVERLAY_FS`/`F2FS_FAULT_INJECTION` stay built-in as
   cheap insurance only — the vendored repro mounts f2fs directly
   and exercises neither.
