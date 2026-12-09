#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Build an x86_64 kernel for the f2fs evict_inode QEMU reproducer.
#
# Required environment:
#   LINUX_DIR     - Linux source tree (already cloned at the ref under test)
#   BUILD_DIR     - out-of-tree build directory (passed as O=)
#   INITRAMFS_DIR - staging directory for the initramfs; modules are
#                   installed into $INITRAMFS_DIR/lib/modules/<kernelrelease>
#
# Optional environment:
#   PATCH_DIR     - directory holding *.patch (default: $GITHUB_WORKSPACE/patches)
#   APPLY_PATCH   - "true" to apply every patch in PATCH_DIR (default: false)
#   JOBS          - parallel build jobs (default: nproc)
set -euo pipefail

: "${LINUX_DIR:?LINUX_DIR must point at the Linux source tree}"
: "${BUILD_DIR:?BUILD_DIR must be set}"
: "${INITRAMFS_DIR:?INITRAMFS_DIR must be set}"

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
# Built-in config so the guest needs no module loading for the test path:
# f2fs with consistency checking (turns the bug into a BUG()), f2fs fault
# injection (the reproducer's mount options use it), loop for the image,
# overlayfs (the reproducer stacks it over the f2fs mount).
scripts/config --file "$CONFIG" \
    -e MODULES \
    -e F2FS_FS \
    -e F2FS_CHECK_FS \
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

make O="$BUILD_DIR" olddefconfig

# The tweaks above must survive olddefconfig.
for sym in CONFIG_MODULES CONFIG_F2FS_FS CONFIG_F2FS_CHECK_FS \
           CONFIG_F2FS_FAULT_INJECTION CONFIG_OVERLAY_FS \
           CONFIG_BLK_DEV_LOOP CONFIG_DEBUG_INFO_NONE; do
    if ! grep -q "^${sym}=[ym]$" "$CONFIG"; then
        echo "::error::$sym missing from $CONFIG after olddefconfig"
        exit 1
    fi
done

make O="$BUILD_DIR" -j"$JOBS" bzImage modules

make O="$BUILD_DIR" INSTALL_MOD_PATH="$INITRAMFS_DIR" modules_install

KVER=$(make -s O="$BUILD_DIR" kernelrelease)
depmod -b "$INITRAMFS_DIR" "$KVER"
# Drop the symlinks pointing back into the build tree; they are useless in the
# guest and would leak host paths into the initramfs.
rm -f "$INITRAMFS_DIR/lib/modules/$KVER/build" "$INITRAMFS_DIR/lib/modules/$KVER/source"

echo "Built $BUILD_DIR/arch/x86/boot/bzImage (kernelrelease $KVER)"
