#!/usr/bin/env bash
# Pack a minimal busybox initramfs around the modules installed by
# build-kernel.sh.
#
# Required environment:
#   INITRAMFS_DIR   - staging directory (already contains lib/modules/<kver>)
#
# Optional environment:
#   INITRAMFS_IMAGE - output image (default: <INITRAMFS_DIR>.cpio.gz)
#   BUSYBOX         - static busybox binary (default: first busybox in PATH)
#   REPRO_SCRIPT    - guest reproducer (default: repro-ioat.sh next to this file)
set -euo pipefail

: "${INITRAMFS_DIR:?INITRAMFS_DIR must be set}"
INITRAMFS_IMAGE="${INITRAMFS_IMAGE:-${INITRAMFS_DIR%/}.cpio.gz}"
REPRO_SCRIPT="${REPRO_SCRIPT:-$(cd "$(dirname "$0")" && pwd)/repro-ioat.sh}"
BUSYBOX="${BUSYBOX:-$(command -v busybox || true)}"

if [ -z "$BUSYBOX" ] || [ ! -x "$BUSYBOX" ]; then
    echo "::error::busybox not found; install busybox-static or set BUSYBOX" >&2
    exit 1
fi
if [ ! -f "$REPRO_SCRIPT" ]; then
    echo "::error::$REPRO_SCRIPT not found" >&2
    exit 1
fi

# A dynamically linked busybox cannot run in the guest: the initramfs only
# carries busybox itself.
if command -v ldd >/dev/null 2>&1 && ldd "$BUSYBOX" 2>/dev/null | grep '=>' >/dev/null; then
    echo "::error::$BUSYBOX is dynamically linked; the guest has no libc. Install busybox-static." >&2
    exit 1
fi

mkdir -p "$INITRAMFS_DIR"/bin "$INITRAMFS_DIR"/proc "$INITRAMFS_DIR"/sys \
         "$INITRAMFS_DIR"/dev "$INITRAMFS_DIR"/tmp
cp "$BUSYBOX" "$INITRAMFS_DIR/bin/busybox"
chmod 0755 "$INITRAMFS_DIR/bin/busybox"

for applet in \
    sh mount umount mkdir mknod cat grep sed sleep poweroff reboot halt \
    modprobe insmod rmmod lsmod dmesg ls printf cut head tail sort uniq wc \
    expr test true false date chmod uname readlink basename dirname awk tr \
    find xargs
do
    ln -sf busybox "$INITRAMFS_DIR/bin/$applet"
done

cp "$REPRO_SCRIPT" "$INITRAMFS_DIR/repro-ioat.sh"
chmod 0755 "$INITRAMFS_DIR/repro-ioat.sh"

cat > "$INITRAMFS_DIR/init" <<'EOF'
#!/bin/sh
# PID 1: mount the pseudo filesystems, run the reproducer, then power off.
export PATH=/bin
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
/bin/sh /repro-ioat.sh
echo "IOAT-REPRO: init wrapper: reproducer returned, powering off"
poweroff -f
EOF
chmod 0755 "$INITRAMFS_DIR/init"

if [ ! -d "$INITRAMFS_DIR/lib/modules" ]; then
    echo "::warning::no $INITRAMFS_DIR/lib/modules - did build-kernel.sh run first?" >&2
fi

rm -f "$INITRAMFS_IMAGE"
(
    cd "$INITRAMFS_DIR"
    find . -print0 | cpio --null -o --format=newc -R 0:0 2>/dev/null | gzip -9
) > "$INITRAMFS_IMAGE"

echo "Wrote $INITRAMFS_IMAGE ($(du -h "$INITRAMFS_IMAGE" | cut -f1))"
