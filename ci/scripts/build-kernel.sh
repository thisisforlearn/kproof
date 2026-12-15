#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Build an x86_64 kernel for the kproof QEMU harnesses (matrix drivers:
# m_can_pci, sbitmap, dw_mmc_pci, selinux, gfs2, jffs2, plx_dma,
# gpio-merrifield, bitmap, rslib, ehci, clk, led, ipc, acpi; see
# ci/README.md). The
# current workflow matrix is sbitmap (KUnit, two-leg), selinux (kmemleak/
# slabinfo, two-leg), gfs2 (UBSAN lf_depth, two-leg), jffs2
# (INO_STATE_CLEARING BUG race, two-leg), plx_dma (fault-on-unbind
# BAR cookie, two-leg), gpio-merrifield (BAR1 probe readl, two-leg),
# bitmap (oversized shift_right wild memset, KUnit two-leg),
# rslib (non-coprime prim hang, KUnit two-leg),
# ehci (companion_store INT_MIN negation UB, UBSAN two-leg) and
# clk (rate-range rollback, KUnit two-leg),
# led (NULL-parent led_classdev_get deref, KUnit two-leg);
# the earlier generic BAR-bind
# cases are kept for history and are not referenced by the workflow.
#
# Required environment:
#   LINUX_DIR       - Linux source tree (already cloned at the ref under test)
#   BUILD_DIR       - out-of-tree build directory (passed as O=)
#   KPROOF_DRIVER   - m_can_pci | sbitmap | dw_mmc_pci | selinux | gfs2 | jffs2 | plx_dma | gpio-merrifield | bitmap | rslib | ehci | clk | led | ipc | acpi
#                     (selects the config symbols forced =y below;
#                     fail-loud otherwise)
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
#   PATCH_FILES   - space-separated patch basenames under PATCH_DIR,
#                   applied in the given order (an absolute path token
#                   is also accepted). Order matters for multi-patch
#                   legs, e.g. the sbitmap patched leg is
#                   "sbitmap-batch-fix.patch sbitmap-kunit-test.patch"
#                   (fix [1/2] first, tests [2/2] second). There is no
#                   glob-all fallback: a job must apply ONLY its matrix
#                   leg's patches (patches/ holds several patches for
#                   different drivers). A non-empty PATCH_FILES is
#                   always applied in order.
#   APPLY_PATCH   - "true" requires a non-empty PATCH_FILES (zero-patch
#                   guard retained: APPLY_PATCH=true with an empty list
#                   fails loud, as does any listed file that is missing
#                   -- the error names the missing file). The workflow
#                   sets APPLY_PATCH=true on BOTH sbitmap legs (the
#                   baseline leg applies the test patch alone) and on
#                   the selinux PATCHED leg; the selinux BASELINE leg
#                   sets APPLY_PATCH=false with an empty PATCH_FILES,
#                   which applies nothing and does not trip the guard
#                   (the guard only fires when APPLY_PATCH=true). The
#                   matrix `apply_patch` flag is a separate, workflow-
#                   local discriminator for patched-vs-baseline naming,
#                   checkpatch, and checker-mode selection.
#   JOBS          - parallel build jobs (default: nproc)
set -euo pipefail

: "${LINUX_DIR:?LINUX_DIR must point at the Linux source tree}"
: "${BUILD_DIR:?BUILD_DIR must be set}"
: "${KPROOF_DRIVER:?KPROOF_DRIVER must be set (m_can_pci|sbitmap|dw_mmc_pci|selinux|gfs2|jffs2|plx_dma|gpio-merrifield|bitmap|rslib|ehci|clk|led|ipc|acpi)}"

case "$KPROOF_DRIVER" in
    m_can_pci|sbitmap|dw_mmc_pci|selinux|gfs2|jffs2|plx_dma|gpio-merrifield|bitmap|rslib|ehci|clk|led|ipc|acpi) ;;
    *)
        echo "::error::unknown KPROOF_DRIVER='$KPROOF_DRIVER' (expected m_can_pci|sbitmap|dw_mmc_pci|selinux|gfs2|jffs2|plx_dma|gpio-merrifield|bitmap|rslib|ehci|clk|led|ipc|acpi)" >&2
        exit 1
        ;;
esac

PATCH_DIR="${PATCH_DIR:-${GITHUB_WORKSPACE:-$PWD}/patches}"
APPLY_PATCH="${APPLY_PATCH:-false}"
PATCH_FILES="${PATCH_FILES:-}"
JOBS="${JOBS:-$(nproc)}"

cd "$LINUX_DIR"

# Zero-patch guard (retained from the single-PATCH_FILE form): a job
# that expects patches (APPLY_PATCH=true) must name at least one, and
# every named file must exist -- the error names the missing file. No
# glob-all fallback: patches/ holds patches for several drivers, and
# each leg must apply only its own, in the given order.
if [ "$APPLY_PATCH" = "true" ] && [ -z "${PATCH_FILES//[[:space:]]/}" ]; then
    echo "::error::APPLY_PATCH=true but PATCH_FILES is empty (jobs that expect patches must list them explicitly, in order; no glob-all fallback)" >&2
    exit 1
fi
if [ -n "${PATCH_FILES//[[:space:]]/}" ]; then
    for patch_file in $PATCH_FILES; do
        case "$patch_file" in
            /*) patch="$patch_file" ;;
            *)  patch="$PATCH_DIR/$patch_file" ;;
        esac
        if [ ! -f "$patch" ]; then
            echo "::error::PATCH_FILES entry '$patch_file' not found at $patch (missing patch file; leg with a named-but-absent patch is a harness bug)" >&2
            exit 1
        fi
        echo "Applying $patch"
        # Kernel patches are expected in git format-patch / git diff format.
        git apply --verbose "$patch"
    done
    unset patch_file patch
fi

LLVM_ARGS=""
mkdir -p "$BUILD_DIR"
make $LLVM_ARGS O="$BUILD_DIR" defconfig

CONFIG="$BUILD_DIR/.config"
# Built-in config so the guest needs no module loading for the test path
# (audit M2/M3). Every symbol below is forced/kept built-in and asserted
# `=y` after olddefconfig.
#
# The matrix driver/test must be BUILT IN (=y, never =m): the guest
# loads no modules. For the BAR-bind drivers the driver must be
# registered at boot so the guest can force-bind it via
# driver_override; for sbitmap the built-in KUnit cases must run
# during boot initcalls so KTAP reaches the serial log before /init
# (a module would need modprobe + module packing, neither of which
# this harness does).
#
# Per-driver Kconfig chains (verified in-tree, see findings3/fix-bar-harness.md
# and findings3/fix-sbitmap-patch.md):
#   m_can_pci: CAN_M_CAN_PCI depends on PCI only
#     (drivers/net/can/m_can/Kconfig:11-13), inside `if CAN_M_CAN`
#     (menuconfig CAN_M_CAN selects CAN_RX_OFFLOAD, :2-4), itself inside
#     `if CAN_DEV` (drivers/net/can/Kconfig:23; CAN_DEV depends on CAN,
#     net/can/Kconfig menuconfig CAN). Force CAN/CAN_DEV/CAN_M_CAN too.
#   sbitmap: SBITMAP_KUNIT_TEST (lib/Kconfig.debug hunk of
#     patches/sbitmap-kunit-test.patch) is a tristate depending on KUNIT
#     and selecting SBITMAP. Force KUNIT + SBITMAP_KUNIT_TEST (+ SBITMAP
#     explicitly, as in the patch's CI fragment). Both must be built-in
#     (=y, never =m): built-in KUnit cases run during boot initcalls
#     before /init (that is what puts KTAP in the serial log), and
#     __sbitmap_queue_get_batch() is not exported, so a modular test
#     could not even link to it.
#   dw_mmc_pci: MMC_DW_PCI depends on MMC_DW && PCI
#     (drivers/mmc/host/Kconfig:871-873), but MMC_DW depends on
#     ARC||ARM||ARM64||MIPS||RISCV||CSKY||COMPILE_TEST (:804-806) --
#     x86_64 is not in the arch list, so COMPILE_TEST=y is REQUIRED here
#     (asserted only in this case), plus MMC (menuconfig, depends on
#     HAS_IOMEM, drivers/mmc/Kconfig:6-8).
#   selinux: SECURITY_SELINUX depends on SECURITY_NETWORK && AUDIT &&
#     NET && INET (security/selinux/Kconfig:2-4, =y never =m -- the
#     load node lives in selinuxfs and must exist policy-less at boot);
#     SECURITY_NETWORK depends on SECURITY (security/Kconfig:99-102),
#     SECURITY on SYSFS && MULTIUSER (:73-76). x86_64 defconfig already
#     ships SECURITY/SECURITY_NETWORK/SECURITY_SELINUX/AUDIT/NET/
#     DEBUG_KERNEL =y (arch/x86/configs/x86_64_defconfig), so forcing
#     them here is belt-and-braces and the =y asserts below catch any
#     defconfig drift. SECURITY_SELINUX_DEVELOP (selinux/Kconfig:26-29,
#     default y) is required for the enforcing=0 boot parameter;
#     SECURITY_SELINUX_BOOTPARAM is DISABLED here (defconfig enables
#     it) so no selinux=0-style kill switch exists on this kernel --
#     run-qemu.sh passes enforcing=0 and never selinux=0.
#     DEBUG_KMEMLEAK depends on DEBUG_KERNEL && HAVE_DEBUG_KMEMLEAK
#     and selects DEBUG_FS (mm/Kconfig.debug:201-209); DEBUG_FS is
#     forced explicitly too. SLUB_DEBUG depends on SYSFS && !SLUB_TINY
#     (:48-52; SLUB_TINY disabled here) -- its poisoning aids kmemleak.
#     DEBUG_KMEMLEAK_MEM_POOL_SIZE is raised to 100000 (default 16000,
#     :226-230) and AUTO_SCAN kept =y (:246-249); the guest still
#     drives manual clear/scan rounds. SECURITYFS (security/Kconfig:
#     91-97) is forced as in the report's fragment (the load node
#     itself is selinuxfs, not securityfs). PROC_FS gives slabinfo.
#   gfs2: GFS2_FS (fs/gfs2/Kconfig:2-8, tristate) forced =y. There is
#     NO CONFIG_GFS2_FS_LOCKING_NOLOCK symbol in this tree: the
#     "nolock" lock module is built into GFS2 by default
#     (fs/gfs2/Kconfig:24-25) and fs/gfs2/ops_fstype.c:969-971 selects
#     nolock_ops unconditionally for proto "lock_nolock"; the only
#     optional locking symbol is GFS2_FS_LOCKING_DLM (bool, :27-30),
#     disabled here so lock_dlm/DLM is never selected. Mount-time
#     protocol is the `lockproto=` mount option
#     (fsparam_string "lockproto", ops_fstype.c:1411,1452-1453),
#     falling back to the on-disk sb_lockproto written by
#     `mkfs.gfs2 -p lock_nolock` (init_names(), ops_fstype.c:338-346).
#     BLK_DEV_LOOP (drivers/block/Kconfig:144-145, tristate) forced =y
#     so the guest loop-mounts the packed filesystem image file.
#     UBSAN + UBSAN_SHIFT (lib/Kconfig.ubsan:5,89-91; SHIFT depends on
#     cc-option -fsanitize=shift) forced =y and asserted: the
#     baseline signature is the `shift-out-of-bounds` report at
#     fs/gfs2/dir.c:1569. UBSAN_TRAP is disabled so the report is the
#     verbose runtime-error form the checker greps.
#   jffs2: JFFS2_FS (fs/jffs2/Kconfig:2-6, tristate, depends on MTD,
#     selects CRC32) forced =y. MTD (drivers/mtd/Kconfig:1-3,
#     tristate) forced =y so the core is built-in. MTD_BLOCK2MTD
#     (drivers/mtd/devices/Kconfig:166-168, tristate, depends on
#     BLOCK) forced =y -- NOT =m: the vendored syzbot reproducer
#     creates/configures its file-backed MTD itself by writing
#     "<loop>,65536" to /sys/module/block2mtd/parameters/block2mtd,
#     and for a built-in block2mtd that write-after-init path is
#     exactly what block2mtd_setup() handles (drivers/mtd/devices/
#     block2mtd.c, module_param_call mode 0200; #ifndef MODULE arm
#     calls block2mtd_setup2() once block2mtd_init_called). A module
#     would need insmod + .ko packing for zero benefit here, so this
#     case keeps the harness-wide "no modules" invariant.
#     BLK_DEV_LOOP forced =y (the reproducer binds its image to a
#     loop device; same symbol as the gfs2 case). MTD_BLOCK forced
#     =y (drivers/mtd/Kconfig:38-41): provides /dev/mtdblockN, the
#     reproducer's mount() fallback when mounting by bare "mtdN"
#     name fails. FHANDLE forced =y (init/Kconfig:1597-1600, default
#     y, selects EXPORTFS): required for open_by_handle_at, the
#     handle-reader half of the race. All asserted exact =y below.
#   plx_dma: PLX_DMA (drivers/dma/Kconfig:552-555, tristate "PLX
#     ExpressLane PEX Switch DMA Engine Support") depends on PCI only
#     and selects DMA_ENGINE (bool, drivers/dma/Kconfig:44-45), so the
#     dmaengine core is pulled in automatically by olddefconfig --
#     neither symbol needs a manual dependency chain, and PLX_DMA is
#     forced/asserted =y exactly (the guest force-binds it via
#     driver_override, so it must be registered at boot; =m would need
#     module loading this harness never does). DMA_ENGINE is asserted
#     =y too, proving the select survived olddefconfig. No other
#     config is needed for the primary unbind trigger (the secondary
#     dmatest path in findings4/plx-dma.md is not used).
#   gpio-merrifield: GPIO_MERRIFIELD (drivers/gpio/Kconfig:1922-1925,
#     tristate "Intel Merrifield GPIO support") depends on
#     X86_INTEL_MID and selects GPIO_TANGIER (tristate,
#     drivers/gpio/Kconfig:780-782, selects GPIOLIB_IRQCHIP); it sits
#     inside `if GPIOLIB` (:21; menuconfig GPIOLIB, bool, :12-19, no
#     default y), so GPIOLIB must be forced too. X86_INTEL_MID
#     (arch/x86/Kconfig:629-638, bool) depends on
#     X86_EXTENDED_PLATFORM (bool default y, :561-563), on
#     X86_PLATFORM_DEVICES (menuconfig default y, depends on X86,
#     drivers/platform/x86/Kconfig:6-9), on PCI (=y in x86_64
#     defconfig, and in the common assert below), on
#     `X86_64 || (EXPERT && PCI_GOANY)` (:634 -- the first disjunct
#     holds on the x86_64 defconfig base, so neither EXPERT nor
#     COMPILE_TEST is needed), and on X86_IO_APIC (def_bool y,
#     arch/x86/Kconfig:1114-1116, via X86_LOCAL_APIC on x86_64). All
#     are satisfiable on the x86_64 defconfig base; the =y asserts
#     below prove the whole chain survived olddefconfig (X86_INTEL_MID
#     =y transitively proves X86_IO_APIC=y). If the asserts ever fail
#     on a future defconfig, that is a harness bug -- do not weaken
#     to =m: the guest loads no modules and must force-bind the
#     built-in driver by driver_override. X86_INTEL_MID also selects
#     I2C/DW_APB_TIMER/INTEL_SCU_PCI (:636-638); those are pulled in
#     automatically and are not asserted (not on the repro path).
#   bitmap: BITMAP_SHIFT_KUNIT_TEST (lib/Kconfig.debug hunk of
#     patches/lib-bitmap-shift-test.patch) is a tristate depending on
#     KUNIT; lib/bitmap.o is obj-y unconditionally (lib/Makefile:56),
#     so no select is needed. Force KUNIT + the test =y: built-in
#     KUnit runs at boot before /init. lib/test_bitmap.c is NOT
#     KUnit in this tree (kselftest module, CONFIG_TEST_BITMAP), so
#     it is deliberately not enabled.
#   rslib: REED_SOLOMON_PRIM_KUNIT_TEST (lib/Kconfig.debug hunk of
#     patches/lib-rslib-prim-test.patch) is a tristate depending on
#     KUNIT and selecting REED_SOLOMON (lib/Kconfig:255; reached via
#     lib/Makefile:161 into lib/reed_solomon/). Force KUNIT + the
#     test (+ REED_SOLOMON explicitly) =y. The legacy
#     CONFIG_REED_SOLOMON_TEST / test_rslib.c boot selftest is
#     deliberately NOT enabled: its module_init runs heavy random
#     trials and cannot report a hang per-case.
#   ehci: USB (drivers/usb/Kconfig:44-45, tristate, depends on
#     USB_ARCH_HAS_HCD def_bool y inside USB_SUPPORT :29-42) forced =y;
#     USB_PCI (bool, :82-85, depends on PCI, default y) forced =y;
#     USB_EHCI_HCD (drivers/usb/host/Kconfig:153-155, tristate, depends
#     on HAS_DMA && HAS_IOMEM) forced =y; USB_EHCI_PCI (tristate,
#     :209-212, inside `if USB_EHCI_HCD`, depends on USB_PCI, default y)
#     forced =y -- all four already =y in x86_64_defconfig (:215,219
#     for USB/USB_EHCI_HCD; USB_PCI/USB_EHCI_PCI via their defaults),
#     forced anyway so a defconfig drift fails loud here. The PCI glue
#     (ehci-pci.c) binds any PCI_CLASS_SERIAL_USB_EHCI device, which
#     is what QEMU's usb-ehci / ich9-usb-ehci1 present (see
#     run-qemu.sh). USB_EHCI_ROOT_HUB_TT (bool, :175-176, no default)
#     is DISABLED: with it off, ehci_is_TDI(e) is the constant 0
#     (ehci.h:687), so create_sysfs_files() always creates the
#     companion attribute (see findings5/fix-ehci-harness.md for the
#     has_tt analysis that makes this belt-and-braces, not load-bearing).
#     UBSAN sub-options MIRROR the gfs2 case (UBSAN + UBSAN_SHIFT,
#     UBSAN_TRAP disabled = recover mode, verbose report not trap)
#     and ADD UBSAN_INTEGER_WRAP, forced together with its BROKEN
#     dependency gate (lib/Kconfig.ubsan:119-125): in this tree the
#     INT_MIN negation is instrumented ONLY by
#     -fsanitize=signed-integer-overflow, which scripts/Makefile.ubsan
#     adds solely under CONFIG_UBSAN_INTEGER_WRAP (:20-27);
#     -fsanitize=shift (UBSAN_SHIFT) does not instrument a negation,
#     and there is no CONFIG_UBSAN_SIGNED_OVERFLOW symbol in this
#     tree (see findings5/fix-ehci-harness.md). CONFIG_BROKEN=y is
#     asserted only to prove the INTEGER_WRAP gate survived
#     olddefconfig; no BROKEN-gated driver is enabled by that alone.
#   clk: COMMON_CLK (menuconfig bool, drivers/clk/Kconfig:21-34;
#     depends on !HAVE_LEGACY_CLK, selects HAVE_CLK_PREPARE/
#     HAVE_CLK/RATIONAL) forced =y -- x86_64 defconfig does not
#     enable it, so it must be forced explicitly. CLK_KUNIT_TEST
#     (tristate, drivers/clk/Kconfig:560-566, inside
#     `if COMMON_CLK`) depends on KUNIT and selects DTC; force
#     KUNIT + CLK_KUNIT_TEST =y too. Built-in is mandatory: the
#     clk-range-test cases run at boot before /init so their KTAP
#     reaches the serial log (the OF-dependent cases in the same
#     clk_test binary skip without CONFIG_OF; clk-range-test does
#     not need OF). drivers/clk/.kunitconfig likewise sets
#     CONFIG_COMMON_CLK=y + CONFIG_CLK_KUNIT_TEST=y.
#   led: NEW_LEDS (menuconfig bool, drivers/leds/Kconfig:15-19;
#     gates the whole leds menu via `if NEW_LEDS` :21) forced =y --
#     LEDS_CLASS (tristate, :23-27, inside `if NEW_LEDS`) is not
#     enabled by x86_64 defconfig, so both must be forced explicitly.
#     LEDS_KUNIT_TEST (tristate, :58-61, inside `if NEW_LEDS`)
#     depends on KUNIT && LEDS_CLASS; force KUNIT + LEDS_KUNIT_TEST
#     =y too (drivers/leds/.kunitconfig sets exactly NEW_LEDS=y +
#     LEDS_CLASS=y + LEDS_KUNIT_TEST=y). Built-in is mandatory: the
#     led suite cases (including the NULL-parent case added by
#     patches/led-null-parent-test.patch) run at boot before /init
#     so their KTAP (patched) or the NULL-deref oops (baseline)
#     reaches the serial log first.
#   ipc: SYSVIPC (init/Kconfig:275, bool, no deps; already =y in
#     x86_64_defconfig:2) forced =y anyway. IPC_NS (init/Kconfig:1235,
#     depends on SYSVIPC || POSIX_MQUEUE, default y) forced =y: without
#     it the (ns, semid) keying is a no-op and unshare(CLONE_NEWIPC)
#     fails. There is NO CONFIG_COMMON_IPC symbol in this tree (grep
#     init/Kconfig: no match -- the name is a confusion with
#     COMMON_CLK). USER_NS (init/Kconfig:1243, default n) forced =y:
#     the actor's unshare(CLONE_NEWUSER) + parent-written maps are
#     the report's SS4 pattern. KASAN + KASAN_GENERIC forced =y for
#     variant B (lib/Kconfig.kasan:46,89; menuconfig depends on
#     HAVE_ARCH_KASAN -- arch/x86/Kconfig:197 selects it on X86_64 --
#     && SYSFS && !SLUB_TINY, so SYSFS is forced and SLUB_TINY
#     disabled; KASAN_GENERIC selects SLUB_DEBUG). All asserted =y.
#   acpi: ACPI (menuconfig bool, drivers/acpi/Kconfig:9-17; depends on
#     ARCH_SUPPORTS_ACPI, default y if X86) forced =y. x86_64 defconfig
#     already ships it =y, forced anyway so a defconfig drift fails
#     loud here. scan.o (acpi_bus_get_ejd, the _EJD evaluation site)
#     is unconditional inside the ACPI core (drivers/acpi/Makefile:43,
#     acpi-y), so no sub-option is needed: the crafted SSDT attached
#     by QEMU (-acpitable, run-qemu.sh) is enough -- _EJD is evaluated
#     for every device by acpi_bus_attach() during boot scan, with no
#     guest trigger. Asserted exact =y below.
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
    sbitmap)
        scripts/config --file "$CONFIG" \
            -e KUNIT \
            -e SBITMAP \
            -e SBITMAP_KUNIT_TEST
        ASSERT_SYMBOLS="CONFIG_KUNIT CONFIG_SBITMAP CONFIG_SBITMAP_KUNIT_TEST"
        ;;
    dw_mmc_pci)
        scripts/config --file "$CONFIG" \
            -e COMPILE_TEST \
            -e MMC \
            -e MMC_DW \
            -e MMC_DW_PCI
        ASSERT_SYMBOLS="CONFIG_COMPILE_TEST CONFIG_MMC CONFIG_MMC_DW CONFIG_MMC_DW_PCI"
        ;;
    selinux)
        # Built-in only (=y, never =m): the guest loads no modules and
        # the policy-load path + kmemleak must exist policy-less at
        # boot. Dependencies (SECURITY_NETWORK, AUDIT, NET, INET,
        # DEBUG_KERNEL, SYSFS, PROC_FS, SLUB) are forced too so the
        # asserted symbols below cannot silently drop at olddefconfig;
        # SECURITY_SELINUX=y then transitively proves the chain.
        scripts/config --file "$CONFIG" \
            -e SECURITY \
            -e SECURITY_NETWORK \
            -e AUDIT \
            -e NET \
            -e INET \
            -e SECURITY_SELINUX \
            -e SECURITY_SELINUX_DEVELOP \
            -e SECURITYFS \
            -e DEBUG_KERNEL \
            -e DEBUG_KMEMLEAK \
            -e DEBUG_FS \
            -e DEBUG_KMEMLEAK_AUTO_SCAN \
            -e SLUB \
            -e SLUB_DEBUG \
            -e SYSFS \
            -e PROC_FS \
            -d SLUB_TINY \
            -d SECURITY_SELINUX_BOOTPARAM \
            --set-val DEBUG_KMEMLEAK_MEM_POOL_SIZE 100000
        ASSERT_SYMBOLS="CONFIG_SECURITY CONFIG_SECURITY_NETWORK CONFIG_SECURITY_SELINUX CONFIG_SECURITY_SELINUX_DEVELOP CONFIG_SECURITYFS CONFIG_DEBUG_KERNEL CONFIG_DEBUG_KMEMLEAK CONFIG_DEBUG_FS CONFIG_SLUB_DEBUG"
        ;;
    gfs2)
        # Built-in only (=y, never =m): the guest loads no modules and
        # loop-mounts a plain image file. lock_nolock needs no separate
        # symbol (see the chain comment above); GFS2_FS_LOCKING_DLM is
        # explicitly disabled so the DLM protocol can never be picked.
        scripts/config --file "$CONFIG" \
            -e GFS2_FS \
            -e BLK_DEV_LOOP \
            -e UBSAN \
            -e UBSAN_SHIFT \
            -d UBSAN_TRAP \
            -d GFS2_FS_LOCKING_DLM
        ASSERT_SYMBOLS="CONFIG_GFS2_FS CONFIG_BLK_DEV_LOOP CONFIG_UBSAN CONFIG_UBSAN_SHIFT"
        ;;
    jffs2)
        # Built-in only (=y, never =m): the guest loads no modules,
        # and the reproducer configures block2mtd live through its
        # sysfs parameter (see the chain comment above). MTD core
        # =y means block2mtd has no module dependencies to pack.
        scripts/config --file "$CONFIG" \
            -e MTD \
            -e JFFS2_FS \
            -e MTD_BLOCK2MTD \
            -e MTD_BLOCK \
            -e BLK_DEV_LOOP \
            -e FHANDLE
        ASSERT_SYMBOLS="CONFIG_MTD CONFIG_JFFS2_FS CONFIG_MTD_BLOCK2MTD CONFIG_MTD_BLOCK CONFIG_BLK_DEV_LOOP CONFIG_FHANDLE"
        ;;
    plx_dma)
        # Built-in only (=y, never =m): the guest force-binds plx_dma
        # via driver_override + sysfs bind/unbind and loads no modules.
        # PLX_DMA depends on PCI (common-asserted below) and selects
        # DMA_ENGINE, so forcing PLX_DMA alone is sufficient; the
        # DMA_ENGINE assert below proves the select took effect.
        scripts/config --file "$CONFIG" \
            -e PLX_DMA
        ASSERT_SYMBOLS="CONFIG_PLX_DMA CONFIG_DMA_ENGINE"
        ;;
    gpio-merrifield)
        # Built-in only (=y, never =m): the guest force-binds
        # gpio-merrifield via driver_override (sysfs name is the
        # literal .name "gpio-merrifield", gpio-merrifield.c:136) and
        # loads no modules. GPIOLIB gates the whole gpio menu
        # (drivers/gpio/Kconfig:21); X86_EXTENDED_PLATFORM and
        # X86_PLATFORM_DEVICES are default-y deps of X86_INTEL_MID
        # forced explicitly so the asserted chain cannot silently
        # drop at olddefconfig. GPIO_TANGIER is auto-selected by
        # GPIO_MERRIFIELD; its assert proves the select took effect.
        # See the chain comment above.
        scripts/config --file "$CONFIG" \
            -e GPIOLIB \
            -e X86_EXTENDED_PLATFORM \
            -e X86_PLATFORM_DEVICES \
            -e X86_INTEL_MID \
            -e GPIO_MERRIFIELD
        ASSERT_SYMBOLS="CONFIG_GPIOLIB CONFIG_X86_EXTENDED_PLATFORM CONFIG_X86_PLATFORM_DEVICES CONFIG_X86_INTEL_MID CONFIG_GPIO_MERRIFIELD CONFIG_GPIO_TANGIER"
        ;;
    bitmap)
        # Built-in only (=y, never =m): the KUnit oversized-shift
        # case must run during boot initcalls so KTAP (patched) or
        # the wild-memset BUG (baseline) reaches the serial log
        # before /init. bitmap.o is obj-y unconditionally.
        scripts/config --file "$CONFIG" \
            -e KUNIT \
            -e BITMAP_SHIFT_KUNIT_TEST
        ASSERT_SYMBOLS="CONFIG_KUNIT CONFIG_BITMAP_SHIFT_KUNIT_TEST"
        ;;
    rslib)
        # Built-in only (=y, never =m): the KUnit prim cases must
        # run during boot initcalls so the hang FAIL (baseline) or
        # full pass (patched) is in KTAP before /init; the guest
        # finisher then powers off even with a kthread leaked on
        # the other vCPU. REED_SOLOMON is also selected by the
        # test symbol; forcing it here proves the chain.
        scripts/config --file "$CONFIG" \
            -e KUNIT \
            -e REED_SOLOMON \
            -e REED_SOLOMON_PRIM_KUNIT_TEST
        ASSERT_SYMBOLS="CONFIG_KUNIT CONFIG_REED_SOLOMON CONFIG_REED_SOLOMON_PRIM_KUNIT_TEST"
        ;;
    ehci)
        # Built-in only (=y, never =m): the guest loads no modules and
        # must find the companion attribute on the already-probed PCI
        # EHCI controller at /sys/bus/pci/devices/<bdf>/companion.
        # UBSAN mirrors gfs2 (UBSAN + UBSAN_SHIFT, TRAP off) plus
        # UBSAN_INTEGER_WRAP for -fsanitize=signed-integer-overflow
        # (the INT_MIN negation; see the chain comment above). BROKEN
        # is the INTEGER_WRAP dependency gate in this tree, forced
        # and asserted only as proof the gate survived olddefconfig.
        # LLVM=1 (clang): UBSAN_INTEGER_WRAP's cc-option deps include
        # -fsanitize=implicit-{signed,unsigned}-integer-truncation
        # and -fsanitize-undefined-ignore-overflow-pattern=all, which
        # GCC does not accept; with GCC olddefconfig silently drops
        # UBSAN_INTEGER_WRAP (run 49246629841 assert failure). Clang
        # satisfies them. Applied to every make below (defconfig is
        # already done; olddefconfig evaluates cc-option).
        # Newer clang (21 in run 49250068936) still drops the symbol:
        # at least one of its cc-option probes fails there (suspect:
        # -fsanitize-undefined-ignore-overflow-pattern, deprecated
        # in recent clang -- Kconfig cc-probe compiles with -Werror,
        # so a mere deprecation warning fails it; run 49253105160
        # confirmed a no--Werror probe passes while Kconfig drops
        # the symbol). Probe each flag exactly like cc-probe
        # (clang -Werror) and delete the
        # failing dep/flag lines from THIS CI tree clone only (never
        # the repo kernel tree; not part of the submission patch) so
        # the remaining sanitizers -- incl. signed-integer-overflow,
        # the one this repro needs -- can survive olddefconfig. If
        # signed-integer-overflow itself probed bad, the assert below
        # still fails loud.
        # BROKEN (run 49256281678): every flag passes even the
        # -Werror probe, yet the symbol still drops -- because
        # CONFIG_BROKEN is promptless in this tree (init/Kconfig:26,
        # bare bool): Kconfig ignores user =y for promptless symbols,
        # so the BROKEN dep can never be satisfied by configuration
        # (upstream's "keep integer-overflow out of CI" gate). Delete
        # the dep line in this CI clone only; the sanitizer flags
        # themselves are probed above and asserted below.
        for flag in \
            "-fsanitize-undefined-ignore-overflow-pattern=all" \
            "-fsanitize=signed-integer-overflow" \
            "-fsanitize=unsigned-integer-overflow" \
            "-fsanitize=implicit-signed-integer-truncation" \
            "-fsanitize=implicit-unsigned-integer-truncation" \
            "-fsanitize-ignorelist=/dev/null"; do
            if ! clang -Werror "$flag" -c -x c /dev/null -o /dev/null 2>/dev/null; then
                echo "::warning::ehci: clang rejects $flag; dropping its Kconfig/Makefile.ubsan lines in CI tree"
                key="${flag%%=*}"
                sed -i "\|$key|d" lib/Kconfig.ubsan scripts/Makefile.ubsan
            fi
        done
        sed -i '/depends on BROKEN/d' lib/Kconfig.ubsan
        # ignore-overflow-pattern (run 49291741845): baseline reached
        # companion_store (rc=1, no patched reject) yet printed no
        # negation report -- clang's ignore-overflow-pattern=all
        # suppresses the `-portnum` negation idiom. Drop the flag
        # line in this CI clone only so signed-integer-overflow
        # reports it; other INTEGER_WRAP reports are boot noise the
        # checker scopes out by file:line.
        sed -i '/ignore-overflow-pattern/d' scripts/Makefile.ubsan
        # -O0 experiment reverted (runs 49298503845/49304417291): even
        # with the pattern flag gone, clang folds `-portnum` into the
        # range checks and drops the negation sanitizer check, and
        # -O0 for ehci-hcd.o does not compile (inline asm constraint
        # 'i' errors in ehci-q.c). The reliable oracle is the errno
        # the store returns (guest captures write stderr): baseline
        # wraps INT_MIN and returns -ENOENT, patched rejects with
        # -EINVAL before the negation (see repro-ehci.sh).
        scripts/config --file "$CONFIG" \
            -e USB \
            -e USB_PCI \
            -e USB_EHCI_HCD \
            -e USB_EHCI_PCI \
            -e UBSAN \
            -e UBSAN_SHIFT \
            -e BROKEN \
            -e UBSAN_INTEGER_WRAP \
            -d UBSAN_TRAP \
            -d USB_EHCI_ROOT_HUB_TT
        LLVM_ARGS="LLVM=1"
        ASSERT_SYMBOLS="CONFIG_USB CONFIG_USB_PCI CONFIG_USB_EHCI_HCD CONFIG_USB_EHCI_PCI CONFIG_UBSAN CONFIG_UBSAN_SHIFT CONFIG_UBSAN_INTEGER_WRAP"
        ;;
    clk)
        # Built-in only (=y, never =m): the clk-range-test KUnit
        # cases must run during boot initcalls so KTAP reaches the
        # serial log before /init (default finisher). COMMON_CLK
        # gates the whole clk menu (drivers/clk/Kconfig:21-34) and
        # is not in x86_64 defconfig, so it is forced explicitly;
        # CLK_KUNIT_TEST (inside `if COMMON_CLK`, :560-566)
        # depends on KUNIT and selects DTC. See the chain comment
        # above. OF-dependent cases in clk_test skip without
        # CONFIG_OF; clk-range-test does not need OF.
        scripts/config --file "$CONFIG" \
            -e COMMON_CLK \
            -e KUNIT \
            -e CLK_KUNIT_TEST
        ASSERT_SYMBOLS="CONFIG_COMMON_CLK CONFIG_KUNIT CONFIG_CLK_KUNIT_TEST"
        ;;
    led)
        # Built-in only (=y, never =m): the led-suite KUnit cases
        # must run during boot initcalls so KTAP (patched) or the
        # NULL-parent deref oops (baseline) reaches the serial log
        # before /init (default finisher). NEW_LEDS gates the leds
        # menu and LEDS_CLASS is not in x86_64 defconfig (see the
        # chain comment above); LEDS_KUNIT_TEST depends on
        # KUNIT && LEDS_CLASS (drivers/leds/Kconfig:58-61).
        scripts/config --file "$CONFIG" \
            -e NEW_LEDS \
            -e LEDS_CLASS \
            -e KUNIT \
            -e LEDS_KUNIT_TEST
        ASSERT_SYMBOLS="CONFIG_NEW_LEDS CONFIG_LEDS_CLASS CONFIG_KUNIT CONFIG_LEDS_KUNIT_TEST"
        ;;
    ipc)
        # Built-in only (=y, never =m): the guest loads no modules and
        # the static trigger needs SysV IPC + IPC namespaces + user
        # namespaces at runtime. KASAN_GENERIC (the choice default,
        # selected SLUB_DEBUG) instruments variant B's out-of-bounds
        # semadj[249] access; SYSFS + SLUB_TINY-off are its menuconfig
        # deps (lib/Kconfig.kasan:52). See the chain comment above.
        scripts/config --file "$CONFIG" \
            -e SYSVIPC \
            -e IPC_NS \
            -e USER_NS \
            -e SYSFS \
            -e KASAN \
            -e KASAN_GENERIC \
            -d SLUB_TINY
        ASSERT_SYMBOLS="CONFIG_SYSVIPC CONFIG_IPC_NS CONFIG_USER_NS CONFIG_KASAN CONFIG_KASAN_GENERIC"
        ;;
    acpi)
        # Built-in only (=y; ACPI is a bool menuconfig, never =m):
        # the guest loads no modules and needs the ACPI core (scan.o
        # included) registered at boot so the crafted SSDT's _EJD is
        # evaluated during acpi_bus_scan. Already =y in x86_64
        # defconfig; forced anyway so a defconfig drift (or ACPI=n by
        # a future default change) fails loud here instead of
        # silently booting a kernel that never scans the device.
        # See the chain comment above.
        scripts/config --file "$CONFIG" \
            -e ACPI
        ASSERT_SYMBOLS="CONFIG_ACPI"
        ;;
esac

make $LLVM_ARGS O="$BUILD_DIR" olddefconfig

# The tweaks above must survive olddefconfig. Exact `=y` only (never
# y-or-m): the guest loads no modules, so `=m` for any of these would
# silently produce an unbootable-for-this-repro kernel (audit M3).
# COMPILE_TEST=y is asserted only in the dw_mmc_pci case above; the
# selinux case asserts its SECURITY/SELINUX/KMEMLEAK/SLUB_DEBUG set
# (see that case). If a selinux symbol cannot be =y on the x86_64
# defconfig base, this assert fails loud in CI -- that is intended:
# do not weaken it to =m.
COMMON_ASSERT="CONFIG_PCI CONFIG_DEVTMPFS CONFIG_BLK_DEV_INITRD CONFIG_RD_GZIP CONFIG_SERIAL_8250 CONFIG_SERIAL_8250_CONSOLE CONFIG_BINFMT_SCRIPT CONFIG_DEBUG_INFO_NONE"
if [ "$KPROOF_DRIVER" = ehci ]; then
    echo "EHCI_DEBUG post-olddefconfig UBSAN lines:"
    grep -E "UBSAN" "$CONFIG" || true
fi
for sym in $COMMON_ASSERT $ASSERT_SYMBOLS; do
    if ! grep -q "^${sym}=y$" "$CONFIG"; then
        echo "::error::$sym missing or not =y in $CONFIG after olddefconfig (KPROOF_DRIVER=$KPROOF_DRIVER)"
        exit 1
    fi
done

# bzImage only (audit M2): no module target and no module installation --
# packing every defconfig module into an initramfs whose guest never
# loads one only wastes build time, artifact size, and guest RAM.
make $LLVM_ARGS O="$BUILD_DIR" -j"$JOBS" bzImage

KVER=$(make $LLVM_ARGS -s O="$BUILD_DIR" kernelrelease)

echo "Built $BUILD_DIR/arch/x86/boot/bzImage (kernelrelease $KVER) for KPROOF_DRIVER=$KPROOF_DRIVER"
