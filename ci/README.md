# kproof CI harness

SPDX-License-Identifier: GPL-3.0-or-later
Copyright (C) 2026 Vaibhav (kproof)

End-to-end proof for the f2fs bug "kernel BUG in f2fs_evict_inode"
(syzbot extid `5c81eb8c0a380fa578b5`): GitHub Actions builds a pinned
mainline kernel, boots it in QEMU with a busybox initramfs, runs the
vendored syzbot C reproducer, and checks the serial console.

- **baseline** job (kernel as-is): must hit
  `kernel BUG at fs/f2fs/inode.c:` in `f2fs_evict_inode` /
  `f2fs_post_evict_inode`. Job fails if the BUG is absent.
- **patched** job (every top-level `patches/*.patch` applied first,
  checkpatch `--strict` must report no `ERROR`s): must *not* BUG or
  panic, must print the fix warning `inode is dirty, ino=` at least
  once (proving the dirty-inode eviction path was really exercised),
  and the guest reproducer must run to completion
  (`F2FS-REPRO: done`). Job fails on any of those missing.

## Pieces

| File | Role |
|---|---|
| `.github/workflows/kproof-verify.yml` | orchestration: clone pinned kernel → checkpatch (patched only) → compile repro → build kernel → initramfs → QEMU → evaluate → upload logs |
| `ci/repro/f2fs-repro.c` | vendored syzbot C reproducer (crafted f2fs image embedded; forks 6 workers onto `/dev/loop0..5`, mounts with fault-injection options, stacks overlayfs) |
| `ci/scripts/build-kernel.sh` | defconfig + built-in `F2FS_FS`, `F2FS_CHECK_FS`, `F2FS_FAULT_INJECTION`, `OVERLAY_FS`, `BLK_DEV_LOOP`; applies `patches/*.patch` when `APPLY_PATCH=true` |
| `ci/scripts/repro-f2fs.sh` | guest driver `/init` runs: mounts pseudo-fs, sets `panic_on_oops=1`, runs `/f2fs-repro` 3×30 s (bounded), watchdog poweroff |
| `ci/scripts/make-initramfs.sh` | packs busybox + modules + repro binary/script into `initramfs.cpio.gz` |
| `ci/scripts/run-qemu.sh` | QEMU: `-cpu max`, 512M RAM (low RAM provokes the shrinker-eviction route), `-nic none`, serial → log, `-d int,guest_errors,in_asm` debug log |
| `ci/scripts/check-log.sh` | the pass/fail signatures described above |

Kernel is pinned to the analyzed snapshot `36727e33dc6a` (7.4.0-rc6) by
default; dispatch with `kernel_ref=master` to test current mainline.

## Run it manually on GitHub

Actions → **kproof kernel verify** → Run workflow. Each job takes
~10–15 min (kernel build dominates). Artifacts per job: `serial.log`,
`qemu-debug.log`, `checkpatch.log` (patched), `bzImage`, `vmlinux`,
`initramfs.cpio.gz`, `.config`.

## Run it locally (Linux host)

```sh
# from a Linux checkout of this repo, with qemu-system-x86 + busybox-static:
export LINUX_DIR=$PWD/linux BUILD_DIR=$PWD/build INITRAMFS_DIR=$PWD/initramfs
export SERIAL_LOG=$PWD/serial.log KERNEL_IMAGE=$BUILD_DIR/arch/x86/boot/bzImage
export INITRAMFS_IMAGE=$PWD/initramfs.cpio.gz REPRO_BINARY=$PWD/f2fs-repro
gcc -static -O2 -pthread -o "$REPRO_BINARY" ci/repro/f2fs-repro.c
APPLY_PATCH=false bash ci/scripts/build-kernel.sh
bash ci/scripts/make-initramfs.sh
bash ci/scripts/run-qemu.sh || true
bash ci/scripts/check-log.sh serial.log expect-crash   # baseline
# repeat with APPLY_PATCH=true and expect-clean for the patched kernel
```

## Assumptions to validate on first CI run

1. syzbot's C repro compiles static with plain `gcc -static -pthread`
   on ubuntu-latest and its embedded image reproduces the BUG on the
   pinned kernel (it is the exact 2026-08-07 crash repro; syzbot
   crashes recur on master through 2026-12-09).
2. Built-in `loop` provides `/dev/loop0..5` via devtmpfs, and the
   guest rootfs (initramfs) is writable for the repro's temp dirs.
3. `CONFIG_F2FS_CHECK_FS=y` is what turns the state into a BUG
   (with `=n` the baseline would only warn — the build script asserts
   the symbol survived `olddefconfig`).
4. The dirty-inode eviction (umount or kswapd icache prune) fires
   within 3×30 s of repro runs at 512M RAM; the patched job requires
   the fix warning to have fired, so a silent pass cannot occur.
5. `panic=-1` + `oops=panic` + QEMU `-no-reboot` ends the baseline
   guest right after the BUG; 180 s+ guest watchdog and the 600 s host
   QEMU timeout bound every path.
