#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Build an x86_64 kernel for the generic PCI BAR-bind QEMU reproducer
# (matrix drivers: m_can_pci, intel-ish, dw_mmc_pci; see ci/README.md).
#
# Required environment:
#   LINUX_DIR       - Linux source tree (already cloned at the ref under test)
#   BUILD_DIR       - out-of-tree build directory (passed as O=)
#   KPROOF_DRIVER   - m_can_pci | intel-ish | dw_mmc_pci (selects the
#                     config symbols forced =y below; fail-loud otherwise)
#
# Only the bzImage is built. The guest loads no modules (everything the
# repro path needs is built-in, see below), so no module-install or
# module-dependency step runs here and INITRAMFS_DIR is not consumed by
# this script (audit M2); the initramfs staging dir remains a
# make-initramfs.sh concern. CONFIG_MODULES is left as defconfig leaves
# it (untouched, as before): it is unused on the repro path, where every
# needed symbol is forced/asserted =y.
#
# Optional environment:
#   PATCH_DIR     - directory holding *.patch (default: $GITHUB_WORKSPACE/patches)
#   APPLY_PATCH   - "true" to apply the single patch named by PATCH_FILE
#                   (default: false)
#   PATCH_FILE    - exactly one patch to apply when APPLY_PATCH=true:
#                   a path relative to PATCH_DIR (e.g.
#                   m-can-bar-fix.patch) or absolute. There is no
#                   glob-all fallback: a patched job must apply ONLY its
#                   matrix driver's patch (patches/ holds several patches
#                   for different drivers), and APPLY_PATCH=true without
#                   a resolvable PATCH_FILE is a harness bug (zero-patch
#                   guard retained).
#   JOBS          - parallel build jobs (default: nproc)
set -euo pipefail

: "${LINUX_DIR:?LINUX_DIR must point at the Linux source tree}"
: "${BUILD_DIR:?BUILD_DIR must be set}"
: "${KPROOF_DRIVER:?KPROOF_DRIVER must be set (m_can_pci|intel-ish|dw_mmc_pci)}"

case "$KPROOF_DRIVER" in
    m_can_pci|intel-ish|dw_mmc_pci) ;;
    *)
        echo "::error::unknown KPROOF_DRIVER='$KPROOF_DRIVER' (expected m_can_pci|intel-ish|dw_mmc_pci)" >&2
        exit 1
        ;;
esac

PATCH_DIR="${PATCH_DIR:-${GITHUB_WORKSPACE:-$PWD}/patches}"
APPLY_PATCH="${APPLY_PATCH:-false}"
PATCH_FILE="${PATCH_FILE:-}"
JOBS="${JOBS:-$(nproc)}"

cd "$LINUX_DIR"

if [ "$APPLY_PATCH" = "true" ]; then
    if [ -z "$PATCH_FILE" ]; then
        echo "::error::APPLY_PATCH=true but PATCH_FILE is not set (patched jobs apply exactly the matrix driver's single patch; no glob-all fallback)" >&2
        exit 1
    fi
    case "$PATCH_FILE" in
        /*) patch="$PATCH_FILE" ;;
        *)  patch="$PATCH_DIR/$PATCH_FILE" ;;
    esac
    if [ ! -f "$patch" ]; then
        echo "::error::PATCH_FILE=$PATCH_FILE not found at $patch (patched leg with no patch is a harness bug)" >&2
        exit 1
    fi
    echo "Applying $patch"
    # Kernel patches are expected in git format-patch / git diff format.
    git apply --verbose "$patch"
fi

mkdir -p "$BUILD_DIR"
make O="$BUILD_DIR" defconfig

CONFIG="$BUILD_DIR/.config"
# Built-in config so the guest needs no module loading for the test path
# (audit M2/M3). Every symbol below is forced/kept built-in and asserted
# `=y` after olddefconfig.
#
# The matrix driver must be BUILT IN (=y, never =m): the guest loads no
# modules, and the driver must be registered at boot so the guest can
# force-bind it via driver_override (a module would need modprobe +
# module packing, neither of which this harness does).
#
# Per-driver Kconfig chains (verified in-tree, see findings3/fix-bar-harness.md):
#   m_can_pci: CAN_M_CAN_PCI depends on PCI only
#     (drivers/net/can/m_can/Kconfig:11-13), inside `if CAN_M_CAN`
#     (menuconfig CAN_M_CAN selects CAN_RX_OFFLOAD, :2-4), itself inside
#     `if CAN_DEV` (drivers/net/can/Kconfig:23; CAN_DEV depends on CAN,
#     net/can/Kconfig menuconfig CAN). Force CAN/CAN_DEV/CAN_M_CAN too.
#   intel-ish: INTEL_ISH_HID depends on X86
#     (drivers/hid/intel-ish-hid/Kconfig:5-8); its menu requires
#     (X86_64 || COMPILE_TEST) && PCI (:3), so no COMPILE_TEST is needed
#     on x86_64. The menu is sourced inside `if HID`
#     (drivers/hid/Kconfig:1556) and HID/HID_SUPPORT depend on INPUT
#     (:5-18). Force INPUT/HID_SUPPORT/HID too. Driver .name is
#     KBUILD_MODNAME = intel-ish-ipc (ipc/pci-ish.c:469-472).
#   dw_mmc_pci: MMC_DW_PCI depends on MMC_DW && PCI
#     (drivers/mmc/host/Kconfig:871-873), but MMC_DW depends on
#     ARC||ARM||ARM64||MIPS||RISCV||CSKY||COMPILE_TEST (:804-806) --
#     x86_64 is not in the arch list, so COMPILE_TEST=y is REQUIRED here
#     (asserted only in this case), plus MMC (menuconfig, depends on
#     HAS_IOMEM, drivers/mmc/Kconfig:6-8).
# CONFIG_PCI is asserted =y too (it is =y in x86_64 defconfig; the assert
# makes a defconfig change that dropped it fail loudly here instead of
# silently in the guest). Boot-path configs (BLK_DEV_INITRD/RD_GZIP for
# the gzipped initramfs, SERIAL_8250/SERIAL_8250_CONSOLE for
# console=ttyS0, BINFMT_SCRIPT for the #! /init, DEVTMPFS for /dev) are
# likewise forced and asserted =y.
scripts/config --file "$CONFIG" \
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

ASSERT_SYMBOLS=""
case "$KPROOF_DRIVER" in
    m_can_pci)
        scripts/config --file "$CONFIG" \
            -e CAN \
            -e CAN_DEV \
            -e CAN_M_CAN \
            -e CAN_M_CAN_PCI
        ASSERT_SYMBOLS="CONFIG_CAN CONFIG_CAN_DEV CONFIG_CAN_M_CAN CONFIG_CAN_M_CAN_PCI"
        ;;
    intel-ish)
        scripts/config --file "$CONFIG" \
            -e INPUT \
            -e HID_SUPPORT \
            -e HID \
            -e INTEL_ISH_HID
        ASSERT_SYMBOLS="CONFIG_INPUT CONFIG_HID_SUPPORT CONFIG_HID CONFIG_INTEL_ISH_HID"
        ;;
    dw_mmc_pci)
        scripts/config --file "$CONFIG" \
            -e COMPILE_TEST \
            -e MMC \
            -e MMC_DW \
            -e MMC_DW_PCI
        ASSERT_SYMBOLS="CONFIG_COMPILE_TEST CONFIG_MMC CONFIG_MMC_DW CONFIG_MMC_DW_PCI"
        ;;
esac

make O="$BUILD_DIR" olddefconfig

# The tweaks above must survive olddefconfig. Exact `=y` only (never
# y-or-m): the guest loads no modules, so `=m` for any of these would
# silently produce an unbootable-for-this-repro kernel (audit M3).
# COMPILE_TEST=y is asserted only in the dw_mmc_pci case above.
COMMON_ASSERT="CONFIG_PCI CONFIG_DEVTMPFS CONFIG_BLK_DEV_INITRD CONFIG_RD_GZIP CONFIG_SERIAL_8250 CONFIG_SERIAL_8250_CONSOLE CONFIG_BINFMT_SCRIPT CONFIG_DEBUG_INFO_NONE"
for sym in $COMMON_ASSERT $ASSERT_SYMBOLS; do
    if ! grep -q "^${sym}=y$" "$CONFIG"; then
        echo "::error::$sym missing or not =y in $CONFIG after olddefconfig (KPROOF_DRIVER=$KPROOF_DRIVER)"
        exit 1
    fi
done

# bzImage only (audit M2): no module target and no module installation --
# packing every defconfig module into an initramfs whose guest never
# loads one only wastes build time, artifact size, and guest RAM.
make O="$BUILD_DIR" -j"$JOBS" bzImage

KVER=$(make -s O="$BUILD_DIR" kernelrelease)

echo "Built $BUILD_DIR/arch/x86/boot/bzImage (kernelrelease $KVER) for KPROOF_DRIVER=$KPROOF_DRIVER"
