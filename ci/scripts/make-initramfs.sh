#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# Pack a minimal busybox initramfs plus the guest driver selected by
# REPRO_SCRIPT (default: the sbitmap KUnit finisher
# repro-sbitmap-kunit.sh -> /repro-sbitmap-kunit.sh; /init runs it).
# The sbitmap finisher does no triggering: the built-in KUnit cases
# already ran during boot initcalls, before /init, so it only proves
# the guest reached /init and powers off. The selinux guest driver
# (REPRO_SCRIPT=repro-selinux-leak.sh) instead runs the static C
# trigger packed from REPRO_BINARY (below) and drives the
# kmemleak/slabinfo protocol itself. The gfs2 guest driver
# (REPRO_SCRIPT=repro-gfs2.sh) instead unpacks the filesystem image
# packed from IMAGE_GZ (below), runs the static C leaf-patch helper
# packed from GFS2_HELPER_BINARY (below) to locate/patch the leaf,
# and triggers the readdir path with a plain ls. The plx_dma guest
# driver (REPRO_SCRIPT=repro-plx.sh, packed as /repro-plx.sh) needs
# no binary or image: it is the fault-on-unbind variant of the
# generic BAR-bind guest (reads its kproof_* parameters from
# /proc/cmdline at run time, force-binds plx_dma, then triggers the
# fault via sysfs unbind -- all in-guest, nothing to compile or pack
# host-side). The gpio-merrifield guest driver
# (REPRO_SCRIPT=repro-gpio-merrifield.sh, packed as
# /repro-gpio-merrifield.sh) likewise needs no binary or image: it is
# the BAR1-probe-readl variant of the generic BAR-bind guest (reads
# its kproof_* parameters from /proc/cmdline at run time and
# force-binds gpio-merrifield -- all in-guest). The per-leg
# initramfs means /init simply runs $REPRO_SCRIPT's basename -- there
# is no /proc/cmdline dispatch in the generated init -- so the plx
# and gpio-merrifield legs work through this same generic
# REPRO_SCRIPT mechanism with no extra packing. The ehci guest
# driver (REPRO_SCRIPT=repro-ehci.sh, packed as /repro-ehci.sh)
# likewise needs no binary or image: it locates the EHCI companion
# attribute in-guest and writes INT_MIN to it (all in-guest).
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
#   REPRO_SCRIPT    - guest driver script
#                     (default: repro-sbitmap-kunit.sh next to this
#                     file; packed under its own basename and run by
#                     /init -- the historical default name is
#                     unchanged for the sbitmap leg)
#   REPRO_BINARY    - optional static guest helper binary to pack as
#                     /$REPRO_BINARY_DEST (selinux leg: the compiled
#                     ci/guest/selinux_trigger.c as /selinux_trigger;
#                     jffs2 leg: the compiled ci/repro/jffs2-repro.c
#                     as /jffs2-repro via REPRO_BINARY_DEST=jffs2-repro).
#                     Must be statically linked (the guest has no
#                     libc -- built like the busybox check below).
#   REPRO_BINARY_DEST - guest name for REPRO_BINARY
#                     (default: selinux_trigger)
#   EXTRA_REQUIRED_APPLETS - extra busybox applets the selected
#                     guest driver uses, asserted against the
#                     busybox applet list in addition to the default
#                     set (selinux leg: "mkdir grep cat wc sync";
#                     plx_dma leg: "setsid cat ls readlink basename
#                     dmesg tail"; gpio-merrifield leg: "setsid cat ls
#                     readlink basename"; ehci leg: "setsid cat ls
#                     basename")
#   IMAGE_GZ          - optional gzipped filesystem image to pack
#                     verbatim as /gfs2-image.gz (gfs2 leg: a
#                     `mkfs.gfs2 -p lock_nolock` image, gzipped in the
#                     workflow; the guest gunzips it to /tmp). Pure
#                     data: no ldd/static check (unlike REPRO_BINARY).
#                     Unset/empty packs nothing (existing behavior).
#   GFS2_HELPER_BINARY - optional static guest helper binary to pack
#                     as /gfs2_patch_leaf (gfs2 leg: the compiled
#                     ci/guest/gfs2_patch_leaf.c; mirrors REPRO_BINARY
#                     but with a fixed guest name, since the gfs2
#                     guest driver hard-codes that path). Must be
#                     statically linked (same ldd check as
#                     REPRO_BINARY). Unset/empty packs nothing
#                     (existing behavior for non-gfs2 legs).
set -euo pipefail

: "${INITRAMFS_DIR:?INITRAMFS_DIR must be set}"
INITRAMFS_IMAGE="${INITRAMFS_IMAGE:-${INITRAMFS_DIR%/}.cpio.gz}"
REPRO_SCRIPT="${REPRO_SCRIPT:-$(cd "$(dirname "$0")" && pwd)/repro-sbitmap-kunit.sh}"
REPRO_BINARY="${REPRO_BINARY:-}"
REPRO_BINARY_DEST="${REPRO_BINARY_DEST:-selinux_trigger}"
IMAGE_GZ="${IMAGE_GZ:-}"
GFS2_HELPER_BINARY="${GFS2_HELPER_BINARY:-}"
EXTRA_REQUIRED_APPLETS="${EXTRA_REQUIRED_APPLETS:-}"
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
if [ -n "$REPRO_BINARY" ]; then
    if [ ! -f "$REPRO_BINARY" ]; then
        echo "::error::$REPRO_BINARY not found (compile ci/guest/selinux_trigger.c with gcc -static first)" >&2
        exit 1
    fi
    # Guest name only: REPRO_BINARY_DEST must be a bare basename.
    case "$REPRO_BINARY_DEST" in
        */*|*..*|'')
            echo "::error::REPRO_BINARY_DEST '$REPRO_BINARY_DEST' must be a bare file name" >&2
            exit 1
            ;;
    esac
    # Same libc rule as busybox below: a dynamically linked helper
    # cannot run in the guest. The workflow compiles it `-static`.
    if command -v ldd >/dev/null 2>&1 && ldd "$REPRO_BINARY" 2>/dev/null | grep '=>' >/dev/null; then
        echo "::error::$REPRO_BINARY is dynamically linked; the guest has no libc. Rebuild with gcc -static." >&2
        exit 1
    fi
fi
if [ -n "$GFS2_HELPER_BINARY" ]; then
    if [ ! -f "$GFS2_HELPER_BINARY" ]; then
        echo "::error::$GFS2_HELPER_BINARY not found (compile ci/guest/gfs2_patch_leaf.c with gcc -static first)" >&2
        exit 1
    fi
    # Same libc rule as REPRO_BINARY above: a dynamically linked
    # helper cannot run in the guest. The workflow compiles it
    # `-static`. Guest name is fixed (/gfs2_patch_leaf), so no dest
    # validation is needed.
    if command -v ldd >/dev/null 2>&1 && ldd "$GFS2_HELPER_BINARY" 2>/dev/null | grep '=>' >/dev/null; then
        echo "::error::$GFS2_HELPER_BINARY is dynamically linked; the guest has no libc. Rebuild with gcc -static." >&2
        exit 1
    fi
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
# EXTRA_REQUIRED_APPLETS extends the set for guest drivers that use
# more (repro-selinux-leak.sh: mkdir for the mountpoints, grep/cat
# for the slabinfo/kmemleak dumps, wc for the report line count,
# sync before the scans -- all already in the symlink superset
# below, but now asserted for this leg instead of assumed).
required_applets="sh mount sleep poweroff printf $EXTRA_REQUIRED_APPLETS"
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
    gunzip losetup cp stat touch rmdir od
do
    ln -sf busybox "$INITRAMFS_DIR/bin/$applet"
done

# Pack the guest driver under its own basename and run that from
# /init (default sbitmap name unchanged). The heredoc below is
# unquoted only so $guest_script_name expands; the body contains no
# other $ references.
guest_script_name="$(basename "$REPRO_SCRIPT")"
cp "$REPRO_SCRIPT" "$INITRAMFS_DIR/$guest_script_name"
chmod 0755 "$INITRAMFS_DIR/$guest_script_name"

if [ -n "$REPRO_BINARY" ]; then
    cp "$REPRO_BINARY" "$INITRAMFS_DIR/$REPRO_BINARY_DEST"
    chmod 0755 "$INITRAMFS_DIR/$REPRO_BINARY_DEST"
    echo "Packed guest helper $REPRO_BINARY as /$REPRO_BINARY_DEST"
fi

if [ -n "$GFS2_HELPER_BINARY" ]; then
    cp "$GFS2_HELPER_BINARY" "$INITRAMFS_DIR/gfs2_patch_leaf"
    chmod 0755 "$INITRAMFS_DIR/gfs2_patch_leaf"
    echo "Packed guest helper $GFS2_HELPER_BINARY as /gfs2_patch_leaf"
fi

if [ -n "$IMAGE_GZ" ]; then
    if [ ! -f "$IMAGE_GZ" ]; then
        echo "::error::$IMAGE_GZ not found (create the gfs2 image with mkfs.gfs2 and gzip -9 it first; see the workflow gfs2 image step)" >&2
        exit 1
    fi
    cp "$IMAGE_GZ" "$INITRAMFS_DIR/gfs2-image.gz"
    chmod 0644 "$INITRAMFS_DIR/gfs2-image.gz"
    echo "Packed filesystem image $IMAGE_GZ as /gfs2-image.gz"
fi

cat > "$INITRAMFS_DIR/init" <<EOF
#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Vaibhav (kproof)
# PID 1: mount the pseudo filesystems, run the guest driver, then
# power off. (On the sbitmap leg the KUnit KTAP output was already
# emitted during boot initcalls, before this /init started; the
# selinux guest driver does its own mounts/trigger/scans.)
export PATH=/bin
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
/bin/sh /$guest_script_name
echo "KPROOF-REPRO: init wrapper: guest driver returned, powering off"
poweroff -f
EOF
chmod 0755 "$INITRAMFS_DIR/init"
unset guest_script_name

# No modules are packed (see header): nothing to warn about here.
echo "Packing initramfs from $INITRAMFS_DIR (no kernel modules)"

rm -f "$INITRAMFS_IMAGE"
(
    cd "$INITRAMFS_DIR"
    find . -print0 | cpio --null -o --format=newc -R 0:0 2>/dev/null | gzip -9
) > "$INITRAMFS_IMAGE"

echo "Wrote $INITRAMFS_IMAGE ($(du -h "$INITRAMFS_IMAGE" | cut -f1))"
