#!/bin/sh
# Guest-side reproducer for the ioat_pci_probe() I/O-port BAR0 fault.
#
# Runs as root inside the initramfs (invoked by /init).  It:
#   1. loads the ioatdma module,
#   2. finds a PCI device whose BAR0 is an IORESOURCE_IO BAR with start != 0,
#   3. force-binds ioatdma to it via driver_override,
#   4. expects the kernel to oops in ioat_pci_probe().
#
# A watchdog powers the VM off after IOAT_WATCHDOG_SECS so a failed
# reproducer can never hang the CI job.
#
# NOTE: this runs under busybox ash, whose pipefail support is not
# guaranteed, so it uses `set -eu` instead of `set -euo pipefail`.  Every
# command that is allowed to fail is guarded explicitly.
set -eu

export PATH=/bin
WATCHDOG_SECS="${IOAT_WATCHDOG_SECS:-180}"
MARK="IOAT-REPRO:"

log() { printf '%s %s\n' "$MARK" "$*"; }

# --- watchdog --------------------------------------------------------------
(
    sleep "$WATCHDOG_SECS"
    log "watchdog fired after ${WATCHDOG_SECS}s"
    poweroff -f
) &
WATCHDOG_PID=$!
log "watchdog armed (${WATCHDOG_SECS}s, pid $WATCHDOG_PID)"

# --- pseudo filesystems ----------------------------------------------------
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true

# End the VM deterministically once the oops happens: panic with panic=-1
# reboots immediately, and QEMU runs with -no-reboot so it just exits.
echo 1 > /proc/sys/kernel/panic_on_oops 2>/dev/null || true

# --- load the driver -------------------------------------------------------
log "loading ioatdma"
if ! modprobe ioatdma; then
    log "ERROR: modprobe ioatdma failed"
    poweroff -f
    exit 1
fi
if [ ! -d /sys/bus/pci/drivers/ioatdma ]; then
    log "ERROR: /sys/bus/pci/drivers/ioatdma does not exist"
    poweroff -f
    exit 1
fi
log "ioatdma loaded"

# --- find a PCI device with an I/O-port BAR0 --------------------------------
# /sys/bus/pci/devices/<bdf>/resource line 0 is "start end flags" in hex.
# IORESOURCE_IO is 0x100.  Prints the BAR0 start on success.
bar0_io_start() {
    res="$1/resource"
    [ -r "$res" ] || return 1
    read -r start end flags rest < "$res" || return 1
    [ -n "${start:-}" ] || return 1
    [ -n "${flags:-}" ] || return 1
    # The kernel prints "0x%016llx" values; strip the prefix for $((...)).
    start=${start#0x}
    flags=${flags#0x}
    case "$start" in ''|*[!0-9a-fA-F]*) return 1 ;; esac
    case "$flags" in ''|*[!0-9a-fA-F]*) return 1 ;; esac
    start=$((0x$start))
    flags=$((0x$flags))
    [ "$start" -ne 0 ] || return 1
    [ $((flags & 0x100)) -ne 0 ] || return 1
    printf '%d\n' "$start"
}

TARGET=""
BAR0=0
for dev in /sys/bus/pci/devices/*; do
    if start=$(bar0_io_start "$dev"); then
        TARGET="$dev"
        BAR0="$start"
        break
    fi
done

if [ -z "$TARGET" ]; then
    log "ERROR: no PCI device with an I/O-port BAR0 (start != 0) found"
    ls -l /sys/bus/pci/devices 2>/dev/null || true
    poweroff -f
    exit 1
fi

DEVNAME=${TARGET##*/}
# readb(iomap[0] + IOAT_VER_OFFSET) where iomap[0] = port + PIO_OFFSET:
EXPECTED_CR2=$((BAR0 + 0x10000 + 0x8))
log "target=$DEVNAME bar0=0x$(printf '%x' "$BAR0") expected_cr2=0x$(printf '%x' "$EXPECTED_CR2")"

# --- steal the device and force-bind ioatdma --------------------------------
if [ -e "$TARGET/driver/unbind" ]; then
    CURRENT_DRIVER=$(basename "$(readlink "$TARGET/driver")")
    log "unbinding $CURRENT_DRIVER"
    printf '%s\n' "$DEVNAME" > "$TARGET/driver/unbind" || log "WARN: unbind failed (continuing)"
fi

log "setting driver_override=ioatdma"
printf '%s\n' ioatdma > "$TARGET/driver_override"

# Run the bind from a child process: an oops in the write() path kills the
# faulting task, and we do not want that to be PID 1.
log "binding ioatdma to $DEVNAME (an oops is expected)"
set +e
/bin/sh -c "printf '%s\\n' '$DEVNAME' > /sys/bus/pci/drivers/ioatdma/bind"
BIND_RC=$?
set -e
log "bind attempt returned rc=$BIND_RC"

sleep 2
log "still alive after the bind attempt"
log "done"
poweroff -f
