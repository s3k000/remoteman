#!/bin/sh
# The whole-computer install's layout, laid out under a folder (RM_DESTDIR): no root, nothing
# else touched. The payload's lib/ is made 700 with a folder inside it, as an AppImage
# extracted with --appimage-extract leaves it. Passes if the agent, which runs as the session's
# user, could read every library and folder that was copied, if the AppImage's version and
# the AppImage itself are kept beside the programs (and none is left behind by an install
# without them), and if remotemand.service hardening and /dev/uhid modules-load.d setup are
# installed and removed cleanly without adding any udev rule weakening /dev/uhid permissions.
set -eu
root=$(dirname "$(dirname "$(readlink -f "$0")")")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
file_mode() {
    stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"
}
mkdir -p "$tmp/payload/lib/dri" "$tmp/dest"
printf '#!/bin/sh\n' >"$tmp/payload/remotemand"
printf '#!/bin/sh\n' >"$tmp/payload/remoteman-agent"
chmod 755 "$tmp/payload/remotemand" "$tmp/payload/remoteman-agent"
echo 0.9.1 >"$tmp/payload/version"
echo library >"$tmp/payload/lib/libavcodec.so.62"
echo library >"$tmp/payload/lib/dri/inside.so"
chmod 600 "$tmp/payload/lib/libavcodec.so.62"
chmod 644 "$tmp/payload/lib/dri/inside.so"
chmod 700 "$tmp/payload/lib/dri" "$tmp/payload/lib"
RM_PAYLOAD="$tmp/payload" RM_UNITS="$root/packaging/systemd" RM_DESTDIR="$tmp/dest" sh "$root/scripts/install-daemon.sh" install >/dev/null
lib="$tmp/dest/usr/local/lib/remoteman/lib"
bad=$(find "$lib" \( -type d ! -perm -o=rx \) -o \( -type f ! -perm -o=r \))
[ -f "$lib/dri/inside.so" ] || { echo "FAIL: lib/ was not copied"; exit 1; }
if [ -n "$bad" ]; then
    echo "FAIL: others can't read:"
    echo "$bad" | sed "s|^$tmp/dest||"
    exit 1
fi
[ "$(cat "$tmp/dest/usr/local/lib/remoteman/version")" = 0.9.1 ] || { echo "FAIL: the version was not kept"; exit 1; }
[ ! -e "$tmp/dest/usr/local/lib/remoteman/remoteman-host.AppImage" ] || { echo "FAIL: an AppImage was put in place without one"; exit 1; }

# remotemand.service sandboxing and ExecStart flags.
unit="$tmp/dest/etc/systemd/system/remotemand.service"
[ -f "$unit" ] || { echo "FAIL: remotemand.service was not installed"; exit 1; }
grep -qx 'DevicePolicy=closed' "$unit" || { echo "FAIL: remotemand.service missing DevicePolicy=closed"; exit 1; }
grep -qx 'DeviceAllow=/dev/uhid rw' "$unit" || { echo "FAIL: remotemand.service missing DeviceAllow=/dev/uhid rw"; exit 1; }
grep -qx 'CapabilityBoundingSet=~CAP_MKNOD CAP_SYS_RAWIO' "$unit" || { echo "FAIL: remotemand.service missing CapabilityBoundingSet=~CAP_MKNOD CAP_SYS_RAWIO"; exit 1; }
grep -qx 'SystemCallFilter=~@raw-io' "$unit" || { echo "FAIL: remotemand.service missing SystemCallFilter=~@raw-io"; exit 1; }
! grep -Eq '^[[:space:]]*PrivateDevices[[:space:]]*=' "$unit" || { echo "FAIL: remotemand.service must not set PrivateDevices"; exit 1; }
for directive in \
    'NoNewPrivileges=yes' \
    'ProtectSystem=strict' \
    'ProtectHome=yes' \
    'PrivateTmp=yes' \
    'ProtectKernelTunables=yes' \
    'ProtectKernelModules=yes' \
    'ProtectControlGroups=yes' \
    'RestrictNamespaces=yes' \
    'LockPersonality=yes' \
    'MemoryDenyWriteExecute=yes' \
    'SystemCallArchitectures=native'
do
    grep -qx "$directive" "$unit" || { echo "FAIL: remotemand.service missing $directive"; exit 1; }
done
[ "$(grep -c '^ExecStart=' "$unit")" -eq 1 ] || { echo "FAIL: remotemand.service must have a single ExecStart line"; exit 1; }
grep -Eq '^ExecStart=/usr/local/lib/remoteman/remotemand --user [^[:space:]]+ --login (screen|key)$' "$unit" || {
    echo "FAIL: remotemand.service ExecStart has unexpected flags:"
    grep '^ExecStart=' "$unit"
    exit 1
}

# modules-load.d entry for uhid, and no udev rule weakening /dev/uhid.
uhid_conf="$tmp/dest/etc/modules-load.d/remoteman-uhid.conf"
[ -f "$uhid_conf" ] || { echo "FAIL: modules-load.d/remoteman-uhid.conf was not installed"; exit 1; }
[ "$(file_mode "$uhid_conf")" = 644 ] || { echo "FAIL: modules-load.d/remoteman-uhid.conf mode is $(file_mode "$uhid_conf"), expected 644"; exit 1; }
grep -qx 'uhid' "$uhid_conf" || { echo "FAIL: modules-load.d/remoteman-uhid.conf does not list uhid"; exit 1; }
cmp -s "$root/packaging/modules-load.d/remoteman-uhid.conf" "$uhid_conf" || { echo "FAIL: installed remoteman-uhid.conf differs from packaging/modules-load.d/remoteman-uhid.conf"; exit 1; }
udev_installed=$(find "$tmp/dest" \( -path '*udev*' -o -name '*.rules' \))
[ -z "$udev_installed" ] || { echo "FAIL: unexpected udev rule installed: $udev_installed"; exit 1; }
uhid_rules=$(find "$root/packaging" -name '*.rules' -exec grep -l 'uhid' {} + 2>/dev/null || true)
[ -z "$uhid_rules" ] || { echo "FAIL: packaging contains a udev rule for uhid: $uhid_rules"; exit 1; }

# status reports modules-load.d/remoteman-uhid.conf and /dev/uhid availability.
status_installed=$(RM_DESTDIR="$tmp/dest" sh "$root/scripts/install-daemon.sh" status)
printf '%s\n' "$status_installed" | grep -q 'modules-load.d/remoteman-uhid.conf installed' || {
    echo "FAIL: status did not report installed remoteman-uhid.conf: $status_installed"
    exit 1
}
if [ ! -c /dev/uhid ]; then
    printf '%s\n' "$status_installed" | grep -q 'modprobe uhid' || {
        echo "FAIL: status did not print modprobe uhid hint when /dev/uhid is missing: $status_installed"
        exit 1
    }
fi

# Fallback when RM_UNITS has no sibling modules-load.d directory.
mkdir -p "$tmp/units-only" "$tmp/dest-fallback"
cp -r "$root/packaging/systemd" "$tmp/units-only/systemd"
RM_PAYLOAD="$tmp/payload" RM_UNITS="$tmp/units-only/systemd" RM_DESTDIR="$tmp/dest-fallback" sh "$root/scripts/install-daemon.sh" install >/dev/null
uhid_fallback="$tmp/dest-fallback/etc/modules-load.d/remoteman-uhid.conf"
[ -f "$uhid_fallback" ] && [ "$(file_mode "$uhid_fallback")" = 644 ] && grep -qx 'uhid' "$uhid_fallback" || {
    echo "FAIL: fallback modules-load.d/remoteman-uhid.conf was not created cleanly"
    exit 1
}

# From an AppImage: it goes beside the programs, runnable by everyone.
printf 'appimage 0.9.2\n' >"$tmp/host.AppImage"
echo 0.9.2 >"$tmp/payload/version"
RM_APPIMAGE="$tmp/host.AppImage" RM_PAYLOAD="$tmp/payload" RM_UNITS="$root/packaging/systemd" RM_DESTDIR="$tmp/dest" sh "$root/scripts/install-daemon.sh" install >/dev/null
copy="$tmp/dest/usr/local/lib/remoteman/remoteman-host.AppImage"
cmp -s "$tmp/host.AppImage" "$copy" && [ -x "$copy" ] && [ "$(file_mode "$copy")" = 755 ] || { echo "FAIL: the AppImage was not put beside the programs"; exit 1; }
[ "$(cat "$tmp/dest/usr/local/lib/remoteman/version")" = 0.9.2 ] || { echo "FAIL: the version was not updated"; exit 1; }
# A build of the source has neither: none is left behind.
rm "$tmp/payload/version"
RM_PAYLOAD="$tmp/payload" RM_UNITS="$root/packaging/systemd" RM_DESTDIR="$tmp/dest" sh "$root/scripts/install-daemon.sh" install >/dev/null
[ ! -e "$tmp/dest/usr/local/lib/remoteman/version" ] || { echo "FAIL: an install without a version kept the one before it"; exit 1; }
[ ! -e "$copy" ] || { echo "FAIL: an install without an AppImage kept the one before it"; exit 1; }

# remove cleans up the unit, programs, greetd/plasma wants symlinks, and modules-load.d/remoteman-uhid.conf.
greetd_want="$tmp/dest/etc/systemd/user/graphical-session.target.wants/remoteman-agent.service"
mkdir -p "$(dirname "$greetd_want")"
ln -sf /etc/systemd/user/remoteman-agent.service "$greetd_want"
RM_DESTDIR="$tmp/dest" sh "$root/scripts/install-daemon.sh" remove >/dev/null
[ ! -e "$greetd_want" ] && [ ! -L "$greetd_want" ] || { echo "FAIL: remove left greetd graphical-session.target.wants symlink behind"; exit 1; }
[ ! -e "$uhid_conf" ] || { echo "FAIL: remove left modules-load.d/remoteman-uhid.conf behind"; exit 1; }
[ ! -e "$unit" ] || { echo "FAIL: remove left remotemand.service behind"; exit 1; }
[ ! -e "$tmp/dest/usr/local/lib/remoteman" ] || { echo "FAIL: remove left /usr/local/lib/remoteman behind"; exit 1; }
status_removed=$(RM_DESTDIR="$tmp/dest" sh "$root/scripts/install-daemon.sh" status)
printf '%s\n' "$status_removed" | grep -q 'modules-load.d/remoteman-uhid.conf not installed' || {
    echo "FAIL: status did not report remoteman-uhid.conf as not installed after remove: $status_removed"
    exit 1
}

echo "PASS: lib/ permissions, AppImage/version layout, remotemand.service hardening, and uhid modules-load.d install/remove verified"
