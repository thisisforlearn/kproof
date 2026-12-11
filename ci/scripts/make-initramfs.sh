#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Pack a minimal busybox initramfs plus the sbitmap KUnit guest
# finisher (repro-sbitmap-kunit.sh -> /repro-sbitmap-kunit.sh; /init
# runs it). The finisher does no triggering: the built-in KUnit cases
# already ran during boot initcalls, before /init, so this script only
# proves the guest reached /init and powers off.
# No kernel modules are packed: the build installs no
# modules into the staging tree and everything is built into the
# kernel (see build-kernel.sh; the KUnit test CONFIG_SBITMAP_KUNIT_TEST
# is built-in =y, so there is no module to pack or load).
#
# Required environment:
#   INITRAMFS_DIR   - staging directory for the initramfs contents
#
# Optional environment:
#   INITRAMFS_IMAGE - output image (default: <INITRAMFS_DIR>.cpio.gz)
#   BUSYBOX         - static busybox binary (default: first busybox in PATH)
#   REPRO_SCRIPT    - guest finisher script
#                     (default: repro-sbitmap-kunit.sh next to this
#                     file; packed as /repro-sbitmap-kunit.sh)
set -euo pipefail

: "${INITRAMFS_DIR:?INITRAMFS_DIR must be set}"
INITRAMFS_IMAGE="${INITRAMFS_IMAGE:-${INITRAMFS_DIR%/}.cpio.gz}"
REPRO_SCRIPT="${REPRO_SCRIPT:-$(cd "$(dirname "$0")" && pwd)/repro-sbitmap-kunit.sh}"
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
# guest (audit M6). The required set below is exactly the set of
# external commands repro-sbitmap-kunit.sh + the /init wrapper invoke
# (grep the guest script): mount (pseudo-fs), sleep (watchdog),
# poweroff (watchdog/exit), printf (marker logging; also a shell
# builtin), sh (the #!/bin/sh interpreter for /init and the finisher).
# The finisher needs no setsid/child shell (nothing in the guest can
# oops -- the KUnit cases already ran before /init), no cat/ls/basename
# (no cmdline/sysfs parsing), and no other tools.
required_applets="sh mount sleep poweroff printf"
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

# Symlink list: the required set above plus harmless extras for
# manual guest debugging (a superset is fine; only the required set
# is asserted against the busybox applet list).
for applet in \
    sh mount umount mkdir mknod cat grep sed sleep poweroff reboot halt \
    modprobe insmod rmmod lsmod dmesg ls printf cut head tail sort uniq wc \
    expr test true false date chmod uname readlink basename dirname awk tr \
    find xargs timeout kill dd env setsid ps sync rm \
    gunzip losetup cp stat touch rmdir
do
    ln -sf busybox "$INITRAMFS_DIR/bin/$applet"
done

cp "$REPRO_SCRIPT" "$INITRAMFS_DIR/repro-sbitmap-kunit.sh"
chmod 0755 "$INITRAMFS_DIR/repro-sbitmap-kunit.sh"

cat > "$INITRAMFS_DIR/init" <<'EOF'
#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# PID 1: mount the pseudo filesystems, run the guest finisher, then
# power off. (The sbitmap KUnit KTAP output was already emitted during
# boot initcalls, before this /init started.)
export PATH=/bin
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
/bin/sh /repro-sbitmap-kunit.sh
echo "KPROOF-REPRO: init wrapper: guest finisher returned, powering off"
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
