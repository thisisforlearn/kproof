#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Boot the built kernel + initramfs in QEMU and capture the serial
# console. QEMU supplies BOTH kinds of PCI device the generic BAR-bind
# harness needs, on every job:
#   - an explicit `-device ne2k_pci,romfile=` (BAR0 = I/O ports, INTx):
#     the m_can_pci / intel-ish target device.
#   - the PIIX3 IDE function integrated in the `pc` (i440FX) machine
#     itself (8086:7010 at 00:01.1; BAR2 = secondary IDE command I/O
#     port): the dw_mmc_pci target device. No `-device piix3-ide` is
#     needed or wanted -- the pc machine includes the PIIX3 IDE
#     function by default, even with no disk attached (verify in the
#     guest log: the guest driver logs the chosen device's
#     vendor/device/irq, e.g. candidate/chosen lines with
#     vendor=0x8086 device=0x7010 for the dw_mmc_pci leg).
# The guest (repro-bar-bind.sh) picks between them via the
# kproof_devhint= kernel parameter below.
#
# Required environment:
#   KERNEL_IMAGE    - path to arch/x86/boot/bzImage
#   INITRAMFS_IMAGE - path to the initramfs cpio.gz
#
# Optional environment:
#   KPROOF_DRIVER   - matrix driver key (m_can_pci|sbitmap|dw_mmc_pci|ehci|...);
#                     forwarded as kproof_driver= on the kernel cmdline
#                     when set (the sbitmap guest finisher needs no
#                     cmdline parameters and ignores the token). The
#                     ehci legs additionally get an explicit EHCI PCI
#                     device, and the acpi legs an extra crafted SSDT
#                     via -acpitable (see the qemu_args blocks below);
#                     every other leg's device list is unchanged.
#   KPROOF_BAR      - decimal BAR index (0|2 in the BAR matrix); forwarded
#                     as kproof_bar=
#   KPROOF_OFF      - fault offset within the BAR cookie, hex with 0x
#                     prefix (0x00|0x38|0x70 in the BAR matrix); forwarded
#                     as kproof_off=
#   KPROOF_DEVHINT  - ne2k|piix3-ide; forwarded as kproof_devhint=
#   KPROOF_APPEND_EXTRA - extra whitespace-separated key=value kernel
#                     cmdline tokens appended verbatim after
#                     validation (selinux leg: "enforcing=0
#                     kmemleak=on" -- enforcing=0 needs
#                     CONFIG_SECURITY_SELINUX_DEVELOP=y; kmemleak=on
#                     is the early_param in mm/kmemleak.c. NEVER add
#                     selinux=0 here: it disables SELinux and the
#                     /sys/fs/selinux/load node the trigger needs).
#                     Each token must match [A-Za-z0-9_]+=[A-Za-z0-9_.,-]*
#                     or the script fails loud. Unset/empty (the
#                     sbitmap legs) emits nothing.
#                     Each KPROOF_* token is appended to -append only
#                     when its env var is set AND non-empty (validated:
#                     driver/devhint are [a-z0-9_-], bar is decimal, off
#                     is hex -- anything else is a harness bug and
#                     fails loudly here rather than reaching the guest
#                     cmdline unquoted). The sbitmap matrix legs omit
#                     KPROOF_BAR/KPROOF_OFF/KPROOF_DEVHINT entirely, so
#                     no (empty) kproof_bar=/kproof_off=/kproof_devhint=
#                     tokens are ever emitted for them.
#   SERIAL_LOG      - serial console log (default: ./serial.log; truncated
#                     to empty at startup so a stale log from an earlier
#                     run can never be evaluated)
#   QEMU_TIMEOUT    - host-side wall-clock limit in seconds (default: 600;
#                     the workflow overrides this to 900 for the patched
#                     leg under TCG -- audit M5)
#   QEMU            - qemu binary (default: qemu-system-x86_64)
#   QEMU_MEM        - guest RAM (default: 512M)
#   QEMU_SMP        - vCPU count for -smp (default: 2; the jffs2 legs
#                     set 4 in the workflow -- the CLEARING race is
#                     cross-CPU and the reproducer pins threads to
#                     online CPUs)
#   QEMU_PCI_DEVICE - extra explicit PCI device with an I/O-port BAR0
#                     (default: ne2k_pci; the dw_mmc_pci leg relies on
#                     the machine-integrated piix3-ide, NOT on this)
#   QEMU_DEBUG_LOG  - QEMU -d log file (default: qemu-debug.log)
#   ACPI_SSDT       - crafted SSDT AML binary (ci/guest/make_acpi_ssdt.py
#                     output) attached as `-acpitable file=...` ONLY
#                     when KPROOF_DRIVER=acpi (required and existence-
#                     checked on those legs; ignored otherwise, so all
#                     other legs' QEMU argv stays byte-identical)
#   QEMU_EXTRA_D    - extra comma-separated QEMU -d flags appended to the
#                     default `int,guest_errors` (default: empty). Opt-in
#                     diagnostic only: instruction-trace flags log every
#                     translated block and can eat the timeout, the disk,
#                     and artifact budget (audit B1) -- never set this in
#                     the default workflow.
set -euo pipefail

: "${KERNEL_IMAGE:?KERNEL_IMAGE must point at the built bzImage}"
: "${INITRAMFS_IMAGE:?INITRAMFS_IMAGE must point at the initramfs image}"

SERIAL_LOG="${SERIAL_LOG:-serial.log}"
QEMU_TIMEOUT="${QEMU_TIMEOUT:-600}"
QEMU="${QEMU:-qemu-system-x86_64}"
QEMU_MEM="${QEMU_MEM:-512M}"
QEMU_SMP="${QEMU_SMP:-2}"
case "$QEMU_SMP" in
    ''|*[!0-9]*)
        echo "::error::QEMU_SMP='$QEMU_SMP' is not a non-negative integer" >&2
        exit 1 ;;
esac
QEMU_PCI_DEVICE="${QEMU_PCI_DEVICE:-ne2k_pci}"
QEMU_DEBUG_LOG="${QEMU_DEBUG_LOG:-qemu-debug.log}"
QEMU_EXTRA_D="${QEMU_EXTRA_D:-}"

# Guest parameters: build the kproof_* cmdline tokens from the
# environment. Values are validated character-by-character before being
# interpolated into the single -append string, so no quoting/escaping
# hazard reaches QEMU (the workflow matrix supplies fixed simple tokens).
# Each addition below is guarded on its env var being non-empty, so an
# unset/empty matrix value emits no token at all (never an empty
# `kproof_bar=` etc.); see the header for the sbitmap case.
KPROOF_APPEND=""
if [ -n "${KPROOF_DRIVER:-}" ]; then
    case "$KPROOF_DRIVER" in
        *[!a-z0-9_-]*|'')
            echo "::error::KPROOF_DRIVER='$KPROOF_DRIVER' has invalid characters (expected [a-z0-9_-])" >&2
            exit 1 ;;
    esac
    KPROOF_APPEND="$KPROOF_APPEND kproof_driver=$KPROOF_DRIVER"
fi
if [ -n "${KPROOF_BAR:-}" ]; then
    case "$KPROOF_BAR" in
        *[!0-9]*|'')
            echo "::error::KPROOF_BAR='$KPROOF_BAR' is not decimal" >&2
            exit 1 ;;
    esac
    KPROOF_APPEND="$KPROOF_APPEND kproof_bar=$KPROOF_BAR"
fi
if [ -n "${KPROOF_OFF:-}" ]; then
    _offhex="$KPROOF_OFF"
    case "$_offhex" in
        0x*|0X*) _offhex=${_offhex#??} ;;
    esac
    case "$_offhex" in
        *[!0-9a-fA-F]*|'')
            echo "::error::KPROOF_OFF='$KPROOF_OFF' is not hex" >&2
            exit 1 ;;
    esac
    KPROOF_APPEND="$KPROOF_APPEND kproof_off=$KPROOF_OFF"
fi
if [ -n "${KPROOF_DEVHINT:-}" ]; then
    case "$KPROOF_DEVHINT" in
        *[!a-z0-9_-]*|'')
            echo "::error::KPROOF_DEVHINT='$KPROOF_DEVHINT' has invalid characters (expected [a-z0-9_-])" >&2
            exit 1 ;;
    esac
    KPROOF_APPEND="$KPROOF_APPEND kproof_devhint=$KPROOF_DEVHINT"
fi
if [ -n "${KPROOF_APPEND_EXTRA:-}" ]; then
    for _token in $KPROOF_APPEND_EXTRA; do
        case "$_token" in
            *=*) ;;
            *)
                echo "::error::KPROOF_APPEND_EXTRA token '$_token' is not key=value" >&2
                exit 1 ;;
        esac
        case "${_token%%=*}" in
            *[!A-Za-z0-9_]*|'')
                echo "::error::KPROOF_APPEND_EXTRA token '$_token' has an invalid key (expected [A-Za-z0-9_]+)" >&2
                exit 1 ;;
        esac
        case "${_token#*=}" in
            *[!A-Za-z0-9_.,-]*)
                echo "::error::KPROOF_APPEND_EXTRA token '$_token' has invalid value characters (expected [A-Za-z0-9_.,-])" >&2
                exit 1 ;;
        esac
        KPROOF_APPEND="$KPROOF_APPEND $_token"
    done
    unset _token
fi
unset _offhex

# Truncate the serial log before any check that can fail, so a stale log
# from a previous run can never survive into evaluation (audit m4-class
# stale-log hazard): if QEMU is missing or the images are absent, the
# evaluate step sees an empty log, not last run's passing one.
mkdir -p "$(dirname "$SERIAL_LOG")"
: > "$SERIAL_LOG"

command -v "$QEMU" >/dev/null 2>&1 || { echo "::error::$QEMU not found" >&2; exit 127; }
"$QEMU" --version | head -n 1
[ -f "$KERNEL_IMAGE" ] || { echo "::error::$KERNEL_IMAGE not found" >&2; exit 1; }
[ -f "$INITRAMFS_IMAGE" ] || { echo "::error::$INITRAMFS_IMAGE not found" >&2; exit 1; }

# Default debug flags are deliberately minimal (audit B1): the
# instruction-trace flag logs every translated block and can eat the TCG
# timeout/disk. Extra flags are appended only when QEMU_EXTRA_D is
# explicitly set (see header).
QEMU_DEBUG_FLAGS="int,guest_errors"
if [ -n "$QEMU_EXTRA_D" ]; then
    QEMU_DEBUG_FLAGS="$QEMU_DEBUG_FLAGS,$QEMU_EXTRA_D"
fi

if [ -n "$KPROOF_APPEND" ]; then
    echo "Guest kernel parameters:$KPROOF_APPEND"
fi

qemu_args=(
    # Pin the i440FX machine family explicitly: `pc` is QEMU's rolling
    # alias for the newest i440FX machine, so the revision follows the
    # runner's QEMU version -- the family is pinned (not pc vs q35),
    # not an exact versioned pc-i440fx-<ver> (audit2 m4). The pc machine
    # integrates the PIIX3 IDE function (8086:7010) by default.
    -machine pc
    -m "$QEMU_MEM"
    -smp "$QEMU_SMP"
    -cpu max
    -kernel "$KERNEL_IMAGE"
    -initrd "$INITRAMFS_IMAGE"
    -append "console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 panic=-1 oops=panic loglevel=7$KPROOF_APPEND"
    # PCI device with an I/O-port BAR0 (IORESOURCE_IO, start != 0): the
    # m_can_pci / intel-ish target. romfile= disables the option ROM
    # (ioat-era proven args). -nic none stays so no default NIC is added
    # on top of this device. The piix3-ide target for dw_mmc_pci comes
    # from the pc machine itself (see header); do not add it here.
    -device "${QEMU_PCI_DEVICE},romfile="
    -nic none
    -nographic
    -no-reboot
    -d "$QEMU_DEBUG_FLAGS"
    -D "$QEMU_DEBUG_LOG"
)

# EHCI legs only (KPROOF_DRIVER=ehci): add an explicit EHCI PCI
# controller. The pc machine's integrated PIIX3 function is UHCI-only
# (no EHCI), so without this the guest would find no EHCI controller
# and no companion attribute. `usb-ehci` is QEMU's standalone EHCI PCI
# device (Intel 82801D -- hw/usb/hcd-ehci-pci.c); `ich9-usb-ehci1`
# (Intel 82801I) would serve identically for the kernel, which binds
# ehci-pci by PCI EHCI class. Neither ID sets the kernel's has_tt
# (only Intel CE4100 0x2e70 / a TDI-vendor EHCI do, ehci-pci.c), and
# the ehci harness kernel disables CONFIG_USB_EHCI_ROOT_HUB_TT, so
# ehci_is_TDI is 0 and the companion attribute is created either way
# (findings5/fix-ehci-harness.md). Appended only on this leg, so all
# other legs' QEMU argv stays byte-identical.
if [ "${KPROOF_DRIVER:-}" = "ehci" ]; then
    qemu_args+=(-device usb-ehci)
fi

# ACPI legs only (KPROOF_DRIVER=acpi): attach the crafted SSDT whose
# \_SB.DEV0 _EJD method returns an Integer instead of a pathname
# string (ci/guest/make_acpi_ssdt.py; findings8/fix-acpi.md). The
# file is a complete SSDT (36-byte header incl. revision 2 and a
# valid checksum) so `-acpitable file=...` alone is enough -- QEMU
# installs it alongside the machine's DSDT. The baseline kernel
# faults on it during boot-time ACPI scan, before /init; the
# patched kernel ignores the bogus _EJD and DEV0 enumerates.
# ACPI_SSDT is required on these legs (fail loud if unset/missing,
# after the serial log was truncated above); ignored on every other
# leg, so their QEMU argv stays byte-identical.
if [ "${KPROOF_DRIVER:-}" = "acpi" ]; then
    [ -n "${ACPI_SSDT:-}" ] || { echo "::error::KPROOF_DRIVER=acpi but ACPI_SSDT is unset/empty (generate the crafted SSDT with ci/guest/make_acpi_ssdt.py first)" >&2; exit 1; }
    [ -f "$ACPI_SSDT" ] || { echo "::error::ACPI_SSDT='$ACPI_SSDT' not found (generate the crafted SSDT with ci/guest/make_acpi_ssdt.py first)" >&2; exit 1; }
    qemu_args+=(-acpitable "file=$ACPI_SSDT")
fi

echo "Running: $QEMU ${qemu_args[*]}"
echo "Serial console -> $SERIAL_LOG"
echo "QEMU debug log -> $QEMU_DEBUG_LOG"

# -nographic multiplexes the serial console onto stdio. The guest is
# expected to power off (patched) or panic+reboot (baseline); -no-reboot
# makes QEMU exit instead of rebooting. timeout is the last-resort guard.
set +e
timeout --signal=TERM --kill-after=20 "$QEMU_TIMEOUT" \
    "$QEMU" "${qemu_args[@]}" >"$SERIAL_LOG" 2>&1
rc=$?
set -e

case "$rc" in
    0)   echo "QEMU exited normally" ;;
    124) echo "QEMU was killed after the ${QEMU_TIMEOUT}s timeout" ;;
    137) echo "QEMU was force-killed after the ${QEMU_TIMEOUT}s timeout" ;;
    *)   echo "QEMU exited with status $rc" ;;
esac

exit "$rc"
