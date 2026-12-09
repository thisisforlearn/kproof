#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Pack a minimal busybox initramfs plus the guest reproducer driver
# (v4 own-mount producer; no syz C binary is used any more) and the
# embedded f2fs image (ci/repro/f2fs-image.gz -> /f2fs-image.gz).
# No kernel modules are packed: the build installs no
# modules into the staging tree and every filesystem/device on the
# repro path is built into the kernel (see build-kernel.sh).
#
# Required environment:
#   INITRAMFS_DIR   - staging directory for the initramfs contents
#
# Optional environment:
#   INITRAMFS_IMAGE - output image (default: <INITRAMFS_DIR>.cpio.gz)
#   BUSYBOX         - static busybox binary (default: first busybox in PATH)
#   REPRO_SCRIPT    - guest reproducer driver
#                     (default: repro-f2fs.sh next to this file)
#   REPRO_BINARY    - legacy compiled guest reproducer binary, copied to
#                     /f2fs-repro if set (default: none). The v4 driver
#                     does not invoke it; kept only for manual debugging.
#   F2FS_IMAGE_GZ   - gzipped embedded f2fs image, copied to
#                     /f2fs-image.gz (default: ../repro/f2fs-image.gz
#                     relative to this script; missing = hard error)
set -euo pipefail

: "${INITRAMFS_DIR:?INITRAMFS_DIR must be set}"
INITRAMFS_IMAGE="${INITRAMFS_IMAGE:-${INITRAMFS_DIR%/}.cpio.gz}"
REPRO_SCRIPT="${REPRO_SCRIPT:-$(cd "$(dirname "$0")" && pwd)/repro-f2fs.sh}"
REPRO_BINARY="${REPRO_BINARY:-}"
F2FS_IMAGE_GZ="${F2FS_IMAGE_GZ:-$(cd "$(dirname "$0")/../repro" && pwd)/f2fs-image.gz}"
BUSYBOX="${BUSYBOX:-$(command -v busybox || true)}"

# Fail if the output image resolves inside the staging directory: the
# archive would pack itself while find/cpio is running (audit m6).
_image_abs="$INITRAMFS_IMAGE"
_dir_abs="$INITRAMFS_DIR"
case "$_image_abs" in
    /*) ;;
    *) _image_abs="$PWD/$_image_abs" ;;
esac
case "$_dir_abs" in
    /*) ;;
    *) _dir_abs="$PWD/$_dir_abs" ;;
esac
if [ "$_dir_abs" != "/" ]; then
    _dir_abs="${_dir_abs%/}"
fi
if command -v realpath >/dev/null 2>&1; then
    _image_abs="$(realpath -m "$_image_abs")"
    _dir_abs="$(realpath -m "$_dir_abs")"
fi
case "$_image_abs" in
    "$_dir_abs" | "$_dir_abs"/*)
        echo "::error::INITRAMFS_IMAGE ($INITRAMFS_IMAGE) resolves inside INITRAMFS_DIR ($INITRAMFS_DIR); the archive would pack itself" >&2
        exit 1
        ;;
esac
unset _image_abs _dir_abs

# Reuse guard (audit2 m6): CI always uses a fresh staging dir, but a
# reused local staging dir may still hold a previous pack's files and
# `find .` below would pack them blindly. This runs host-side only on
# a plain staging dir (never on a mounted guest fs). Warn loudly and
# drop the known stale lib/modules subtree; other stale files may
# still pack, which is what the warning is for.
if [ -e "$INITRAMFS_DIR/bin/busybox" ] || [ -d "$INITRAMFS_DIR/lib/modules" ]; then
    echo "::warning::staging dir $INITRAMFS_DIR reused (previous pack present: bin/busybox or lib/modules); stale files may be packed" >&2
    if [ "$INITRAMFS_DIR" != "/" ] && [ -d "$INITRAMFS_DIR/lib/modules" ]; then
        rm -rf "$INITRAMFS_DIR/lib/modules"
    fi
fi

if [ -z "$BUSYBOX" ] || [ ! -x "$BUSYBOX" ]; then
    echo "::error::busybox not found; install busybox-static or set BUSYBOX" >&2
    exit 1
fi
if [ ! -f "$REPRO_SCRIPT" ]; then
    echo "::error::$REPRO_SCRIPT not found" >&2
    exit 1
fi
if [ -n "$REPRO_BINARY" ] && [ ! -x "$REPRO_BINARY" ]; then
    echo "::error::REPRO_BINARY $REPRO_BINARY not executable" >&2
    exit 1
fi
if [ ! -f "$F2FS_IMAGE_GZ" ]; then
    echo "::error::F2FS_IMAGE_GZ $F2FS_IMAGE_GZ not found (expected ci/repro/f2fs-image.gz)" >&2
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

# Verify the critical applets the guest actually uses exist in this
# busybox; a blind symlink to a missing applet only fails inside the
# guest (audit M6). Alignment, checked against the current
# repro-f2fs.sh (v4 own-mount producer) + /init wrapper -- grep the
# driver for every external command (mount/umount/mkdir/rmdir/cp/rm/
# gunzip/losetup/chmod/stat/touch/cat/dd/timeout/grep/awk/sed/ls/sync/
# sleep/poweroff; setsid is preflight-checked only in v4):
#   timeout - caps the pressure dd in v4 (no workers to orphan now,
#     so the old v3 timeout ban no longer applies).
#   grep - /proc/filesystems checks;  awk - /proc/mounts parsing
#     (leaked-mount survivor check in teardown); sed retained in the
#     required set from v3 though v4 does not invoke it
#   mkdir/rm - /tmp probe;  sync/umount - teardown eviction steps
#   ps/ls/cat/dd/env - prescribed critical set (audit M7 survivor
#     scan alternate + guest tooling); retained as required even
#     though the current driver scans /proc directly and does not
#     invoke them -- stricter than current usage, all shipped by
#     Ubuntu busybox-static.
# seq is deliberately absent: repro-f2fs.sh uses shell arithmetic
# (i=$((i + 1))), not seq.
required_applets="sh mount sleep poweroff kill dd env setsid ps ls cat grep printf mkdir rm awk sed sync umount gunzip losetup cp chmod stat timeout touch rmdir"
if ! applet_list="$("$BUSYBOX" --list 2>/dev/null)"; then
    applet_list="$("$BUSYBOX" --list-full 2>/dev/null)" || {
        echo "::error::could not list applets from $BUSYBOX (--list and --list-full both failed)" >&2
        exit 1
    }
fi
# Normalize "--list-full" path entries (/bin/sh) to bare names.
applet_names="$(printf '%s\n' "$applet_list" | sed 's|.*/||')"
missing_applets=""
for applet in $required_applets; do
    if ! printf '%s\n' "$applet_names" | grep -qx "$applet"; then
        missing_applets="$missing_applets $applet"
    fi
done
if [ -n "$missing_applets" ]; then
    echo "::error::$BUSYBOX is missing required busybox applets:$missing_applets" >&2
    exit 1
fi
unset applet_list applet_names

# Symlink list: the critical set above plus the previous extras.
# setsid/ps added for the B2 process-group pattern, sync/rm for the
# current driver's teardown//tmp-probe calls; timeout retained as an
# extra only (see note above).
for applet in \
    sh mount umount mkdir mknod cat grep sed sleep poweroff reboot halt \
    modprobe insmod rmmod lsmod dmesg ls printf cut head tail sort uniq wc \
    expr test true false date chmod uname readlink basename dirname awk tr \
    find xargs timeout kill dd env setsid ps sync rm \
    gunzip losetup cp stat touch rmdir
do
    ln -sf busybox "$INITRAMFS_DIR/bin/$applet"
done

cp "$REPRO_SCRIPT" "$INITRAMFS_DIR/repro-f2fs.sh"
chmod 0755 "$INITRAMFS_DIR/repro-f2fs.sh"

cp "$F2FS_IMAGE_GZ" "$INITRAMFS_DIR/f2fs-image.gz"
chmod 0644 "$INITRAMFS_DIR/f2fs-image.gz"
echo "Packed embedded f2fs image $F2FS_IMAGE_GZ -> /f2fs-image.gz"

# Legacy only: the v4 driver never invokes /f2fs-repro. Packed unused
# when REPRO_BINARY is set (manual debugging), otherwise omitted.
if [ -n "$REPRO_BINARY" ]; then
    cp "$REPRO_BINARY" "$INITRAMFS_DIR/f2fs-repro"
    chmod 0755 "$INITRAMFS_DIR/f2fs-repro"
    echo "::notice::REPRO_BINARY packed to /f2fs-repro (unused by the v4 driver)" >&2
fi

cat > "$INITRAMFS_DIR/init" <<'EOF'
#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# PID 1: mount the pseudo filesystems, run the reproducer, then power off.
export PATH=/bin
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
/bin/sh /repro-f2fs.sh
echo "F2FS-REPRO: init wrapper: reproducer returned, powering off"
poweroff -f
EOF
chmod 0755 "$INITRAMFS_DIR/init"

# No modules are packed (see header): nothing to warn about here.
echo "Packing initramfs from $INITRAMFS_DIR (no kernel modules)"

rm -f "$INITRAMFS_IMAGE"
(
    cd "$INITRAMFS_DIR"
    find . -print0 | cpio --null -o --format=newc -R 0:0 2>/dev/null | gzip -9
) > "$INITRAMFS_IMAGE"

echo "Wrote $INITRAMFS_IMAGE ($(du -h "$INITRAMFS_IMAGE" | cut -f1))"
