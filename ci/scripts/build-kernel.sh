#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Build an x86_64 kernel for the f2fs evict_inode QEMU reproducer.
#
# Required environment:
#   LINUX_DIR     - Linux source tree (already cloned at the ref under test)
#   BUILD_DIR     - out-of-tree build directory (passed as O=)
#
# Only the bzImage is built. The guest loads no modules (everything the
# repro path needs is built-in, see below), so no module-install or
# module-dependency step runs here and INITRAMFS_DIR is not consumed by
# this script (audit M2); the initramfs staging dir remains a
# make-initramfs.sh concern.
#
# Optional environment:
#   PATCH_DIR     - directory holding *.patch (default: $GITHUB_WORKSPACE/patches)
#   APPLY_PATCH   - "true" to apply every patch in PATCH_DIR (default: false)
#   JOBS          - parallel build jobs (default: nproc)
set -euo pipefail

: "${LINUX_DIR:?LINUX_DIR must point at the Linux source tree}"
: "${BUILD_DIR:?BUILD_DIR must be set}"

PATCH_DIR="${PATCH_DIR:-${GITHUB_WORKSPACE:-$PWD}/patches}"
APPLY_PATCH="${APPLY_PATCH:-false}"
JOBS="${JOBS:-$(nproc)}"

cd "$LINUX_DIR"

if [ "$APPLY_PATCH" = "true" ]; then
    shopt -s nullglob
    patches=("$PATCH_DIR"/*.patch)
    shopt -u nullglob
    if [ "${#patches[@]}" -eq 0 ]; then
        echo "::error::APPLY_PATCH=true but no *.patch files found in $PATCH_DIR"
        exit 1
    fi
    for patch in "${patches[@]}"; do
        echo "Applying $patch"
        # Kernel patches are expected in git format-patch / git diff format.
        git apply --verbose "$patch"
    done
fi

mkdir -p "$BUILD_DIR"
make O="$BUILD_DIR" defconfig

CONFIG="$BUILD_DIR/.config"
# Built-in config so the guest needs no module loading for the test path
# (audit M2/M3). Loadable-module support is deliberately not enabled:
# the guest loads no modules and only the bzImage is built, so it is
# unneeded; every symbol below is forced/kept built-in and asserted
# `=y` after olddefconfig.
#
# Honest notes on two symbols (audit M7): the vendored repro text contains
# no overlay mount and no fault-injection mount option, so neither
# F2FS_FAULT_INJECTION nor OVERLAY_FS is claimed load-bearing for the
# repro as written. Both are kept built-in anyway at ~zero cost: crash
# logs for this bug family show fault-injection mount activity (and any
# overlay stacking may have been lost in repro generation, which is a
# repro issue, not a harness one). Removing them later would be a safe
# optimisation, not a correctness fix.
scripts/config --file "$CONFIG" \
    -e F2FS_FS \
    -e F2FS_CHECK_FS \
    -e F2FS_FS_XATTR \
    -e F2FS_FS_POSIX_ACL \
    -e F2FS_FAULT_INJECTION \
    -e OVERLAY_FS \
    -e BLK_DEV_LOOP \
    -e TMPFS \
    -e DEVTMPFS \
    -e DEBUG_INFO_NONE \
    -d DEBUG_INFO_BTF \
    -d DEBUG_INFO_BTF_MODULES \
    -d WERROR \
    -d MODULE_SIG \
    -d MODULE_SIG_ALL \
    -d MODULE_SIG_FORCE

# The repro opens /dev/loop0..5 directly and never allocates via
# /dev/loop-control, so pre-create enough loop devices explicitly
# instead of trusting the Kconfig default (audit M3).
scripts/config --file "$CONFIG" --set-val BLK_DEV_LOOP_MIN_COUNT 8

make O="$BUILD_DIR" olddefconfig

# The tweaks above must survive olddefconfig. Exact `=y` only (never
# y-or-m): the guest loads no modules, so `=m` for any of these would
# silently produce an unbootable-for-this-repro kernel (audit M3).
for sym in CONFIG_F2FS_FS CONFIG_F2FS_CHECK_FS CONFIG_F2FS_FAULT_INJECTION \
           CONFIG_OVERLAY_FS CONFIG_BLK_DEV_LOOP CONFIG_TMPFS \
           CONFIG_DEVTMPFS CONFIG_F2FS_FS_XATTR CONFIG_F2FS_FS_POSIX_ACL \
           CONFIG_DEBUG_INFO_NONE; do
    if ! grep -q "^${sym}=y$" "$CONFIG"; then
        echo "::error::$sym missing or not =y in $CONFIG after olddefconfig"
        exit 1
    fi
done

if ! grep -q "^CONFIG_BLK_DEV_LOOP_MIN_COUNT=8$" "$CONFIG"; then
    echo "::error::CONFIG_BLK_DEV_LOOP_MIN_COUNT is not =8 in $CONFIG after olddefconfig"
    exit 1
fi

# bzImage only (audit M2): no module target and no module installation --
# packing every defconfig module into an initramfs whose guest never
# loads one only wastes build time, artifact size, and guest RAM.
make O="$BUILD_DIR" -j"$JOBS" bzImage

KVER=$(make -s O="$BUILD_DIR" kernelrelease)

echo "Built $BUILD_DIR/arch/x86/boot/bzImage (kernelrelease $KVER)"
