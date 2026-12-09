#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Build an x86_64 kernel for the intel-qep I/O-port BAR0 QEMU reproducer
# (findings2/pci-bar-pattern.md §1).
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
# (audit M2/M3). CONFIG_MODULES stays `=y` from defconfig but is unused
# here: the guest loads no modules; needed paths are built-in. Every
# symbol below is forced/kept built-in and asserted `=y` after
# olddefconfig.
#
# intel-qep must be BUILT IN (=y, never =m): the guest loads no
# modules, and the driver must be registered at boot so the guest can
# force-bind it via driver_override (a module would need modprobe +
# module packing, neither of which this harness does). Kconfig:
# drivers/counter/Kconfig puts INTEL_QEP inside `if COUNTER`
# (menuconfig COUNTER, tristate) and INTEL_QEP itself `depends on X86
# && PCI`; so COUNTER=y is required for INTEL_QEP=y to survive
# olddefconfig (with COUNTER=m, INTEL_QEP could only be =m). Both are
# forced and asserted =y below. CONFIG_PCI is asserted =y too (it is
# =y in x86_64 defconfig; the assert makes a defconfig change that
# dropped it fail loudly here instead of silently in the guest).
# Boot-path configs (BLK_DEV_INITRD/RD_GZIP for the gzipped initramfs,
# SERIAL_8250/SERIAL_8250_CONSOLE for console=ttyS0, BINFMT_SCRIPT for
# the #! /init, DEVTMPFS for /dev) are likewise forced and asserted =y.
scripts/config --file "$CONFIG" \
    -e COUNTER \
    -e INTEL_QEP \
    -e PCI \
    -e DEVTMPFS \
    -e BLK_DEV_INITRD \
    -e RD_GZIP \
    -e SERIAL_8250 \
    -e SERIAL_8250_CONSOLE \
    -e BINFMT_SCRIPT \
    -e DEBUG_INFO_NONE \
    -d DEBUG_INFO_BTF \
    -d DEBUG_INFO_BTF_MODULES \
    -d WERROR \
    -d MODULE_SIG \
    -d MODULE_SIG_ALL \
    -d MODULE_SIG_FORCE

make O="$BUILD_DIR" olddefconfig

# The tweaks above must survive olddefconfig. Exact `=y` only (never
# y-or-m): the guest loads no modules, so `=m` for any of these would
# silently produce an unbootable-for-this-repro kernel (audit M3).
for sym in CONFIG_INTEL_QEP CONFIG_COUNTER CONFIG_PCI \
           CONFIG_DEVTMPFS \
           CONFIG_BLK_DEV_INITRD CONFIG_RD_GZIP CONFIG_SERIAL_8250 \
           CONFIG_SERIAL_8250_CONSOLE CONFIG_BINFMT_SCRIPT \
           CONFIG_DEBUG_INFO_NONE; do
    if ! grep -q "^${sym}=y$" "$CONFIG"; then
        echo "::error::$sym missing or not =y in $CONFIG after olddefconfig"
        exit 1
    fi
done

# bzImage only (audit M2): no module target and no module installation --
# packing every defconfig module into an initramfs whose guest never
# loads one only wastes build time, artifact size, and guest RAM.
make O="$BUILD_DIR" -j"$JOBS" bzImage

KVER=$(make -s O="$BUILD_DIR" kernelrelease)

echo "Built $BUILD_DIR/arch/x86/boot/bzImage (kernelrelease $KVER)"
