#!/bin/sh
# Make remotemand this computer's host: a system service that owns the port and the paired
# devices, with an agent in every graphical session (the login screen's included), so that a
# paired device reaches the desktop whether its owner is logged in or not: logged in, it gets
# their session; not logged in (after a restart, say), it is shown the login screen and lands
# in the session once someone has logged in on it.
#
# It needs root, and changes how this computer is shared:
# - the host that ran as a user service (remoteman-host.service) is switched off for the user
#   who runs this (the one sudo was called by); its key and its paired devices are copied to
#   /var/lib/remoteman, so every device stays paired and sees the same computer;
# - remotemand starts at boot, before anyone has logged in, and listens on the same port;
# - an agent starts in every session from now on. It runs as that session's user.
#
#   sudo scripts/install-daemon.sh install          the login screen for a device when nobody is logged in
#   sudo scripts/install-daemon.sh install key      no login screen: a paired device is logged in
#                                                   straight away, with no password (the login keyring
#                                                   stays locked)
#   sudo scripts/install-daemon.sh status
#   sudo scripts/install-daemon.sh remove           back to the user service; /var/lib/remoteman is kept
#
# Build first, as yourself: cargo build --release -p remoteman-daemon -p remoteman-agent
#
# The host's AppImage runs this too (packaging/appimage/AppRun-host), with RM_PAYLOAD naming
# the folder that holds the two programs and the libraries that travel with them (in lib/),
# RM_UNITS the folder of the unit files, and RM_APPIMAGE the AppImage itself, which is copied
# beside the programs (remoteman-host.AppImage): Remoteman Host runs from that copy when it is
# newer than itself, so that the daemon's updates (crates/remoteman-daemon/src/updater.rs,
# which run this from the new AppImage) bring the app up to date too. RM_DESTDIR, for checking
# the layout: put the files under that folder and touch nothing else (no root, no services).
set -eu
root=$(dirname "$(dirname "$(readlink -f "$0")")")
PAYLOAD=${RM_PAYLOAD:-$root/target/release}
UNITS=${RM_UNITS:-$root/packaging/systemd}
DEST=${RM_DESTDIR:-}
LIB=/usr/local/lib/remoteman
STATE=/var/lib/remoteman
UNIT=$DEST/etc/systemd/system/remotemand.service
UHID_CONF=$DEST/etc/modules-load.d/remoteman-uhid.conf
AGENT=/etc/systemd/user/remoteman-agent.service
WANTS=/etc/systemd/user/gnome-session.target.wants
# Plasma Login (KDE): the agent starts on its login screen (plasma-login-wayland.target, as the
# user plasmalogin) and in every Plasma session (graphical-session.target).
PLASMA_WANTS="/etc/systemd/user/plasma-login-wayland.target.wants /etc/systemd/user/graphical-session.target.wants"
# greetd (with a Hyprland login screen): the daemon starts the login screen's agent itself
# (crates/remoteman-daemon/src/greetd.rs); the agent starts in every session that reaches
# graphical-session.target, Hyprland's included.
GREETD_WANTS=/etc/systemd/user/graphical-session.target.wants
# The portal lets a program in as dev.remoteman.Host only if that app is installed where the
# login screen's user can see it, with an Exec that exists.
DESKTOP_FILE=/usr/local/share/applications/dev.remoteman.Host.desktop
dm=$(basename "$(readlink -f /etc/systemd/system/display-manager.service 2>/dev/null)" .service 2>/dev/null)
# The programs, the libraries that travel with them if there are any, the two unit files,
# and the modules-load.d entry for /dev/uhid.
place() {
    how=$1
    install -d -m 755 "$DEST$LIB" "$DEST$WANTS" "$(dirname "$UNIT")" "$(dirname "$UHID_CONF")"
    install -m 755 "$PAYLOAD/remotemand" "$PAYLOAD/remoteman-agent" "$DEST$LIB/"
    # Which version this is, where the AppImage says it: Remoteman Host offers to update only a
    # host older than itself. A build of the source says none.
    if [ -f "$PAYLOAD/version" ]; then install -m 644 "$PAYLOAD/version" "$DEST$LIB/version"; else rm -f "$DEST$LIB/version"; fi
    # The AppImage, for Remoteman Host (put in place whole: a copy that runs keeps the old one).
    if [ -n "${RM_APPIMAGE:-}" ] && [ -f "$RM_APPIMAGE" ]; then
        install -m 755 "$RM_APPIMAGE" "$DEST$LIB/.remoteman-host.AppImage.new"
        mv -f "$DEST$LIB/.remoteman-host.AppImage.new" "$DEST$LIB/remoteman-host.AppImage"
    else
        rm -f "$DEST$LIB/remoteman-host.AppImage"
    fi
    if [ -d "$PAYLOAD/lib" ]; then
        rm -rf "$DEST$LIB/lib"
        cp -r "$PAYLOAD/lib" "$DEST$LIB/lib"
        # The agent runs as the session's user and loads these. A copy keeps the modes it was
        # given, and an AppImage extracted with --appimage-extract makes its folders 700.
        chmod -R a+rX "$DEST$LIB/lib"
    fi
    sed -e "s|^ExecStart=/usr/lib/remoteman/remotemand.*|ExecStart=$LIB/remotemand --user $U --login $how|" "$UNITS/system/remotemand.service" > "$UNIT"
    sed -e "s|=/usr/lib/remoteman/remoteman-agent|=$LIB/remoteman-agent|" "$UNITS/user/remoteman-agent.service" > "$DEST$AGENT"
    ln -sf "$AGENT" "$DEST$WANTS/remoteman-agent.service"
    if [ -f "$UNITS/../modules-load.d/remoteman-uhid.conf" ]; then
        install -m 644 "$UNITS/../modules-load.d/remoteman-uhid.conf" "$UHID_CONF"
    else
        printf 'uhid\n' > "$UHID_CONF"
        chmod 644 "$UHID_CONF"
    fi
    if [ "$dm" = plasmalogin ]; then
        for w in $PLASMA_WANTS; do
            install -d -m 755 "$DEST$w"
            ln -sf "$AGENT" "$DEST$w/remoteman-agent.service"
        done
        install -d -m 755 "$DEST$(dirname "$DESKTOP_FILE")"
        printf '[Desktop Entry]\nType=Application\nName=Remoteman Host\nExec=%s/remoteman-agent --daemon\nIcon=dev.remoteman.Host\nNoDisplay=true\n' "$LIB" > "$DEST$DESKTOP_FILE"
    fi
    if [ "$dm" = greetd ]; then
        install -d -m 755 "$DEST$GREETD_WANTS"
        ln -sf "$AGENT" "$DEST$GREETD_WANTS/remoteman-agent.service"
    fi
}

unplace() {
    rm -f "$DEST$WANTS/remoteman-agent.service" "$DEST$AGENT" "$UNIT" "$DEST$DESKTOP_FILE" "$UHID_CONF"
    rmdir "$DEST$WANTS" 2>/dev/null || true
    for w in $PLASMA_WANTS $GREETD_WANTS; do
        rm -f "$DEST$w/remoteman-agent.service"
        rmdir "$DEST$w" 2>/dev/null || true
    done
    rm -rf "$DEST$LIB"
}

show_uhid() {
    if [ -c /dev/uhid ]; then
        dev_state=present
    else
        dev_state=missing
    fi
    if [ -f "$UHID_CONF" ]; then
        conf_state=installed
    else
        conf_state="not installed"
    fi
    echo "kernel uhid: /dev/uhid $dev_state, modules-load.d/remoteman-uhid.conf $conf_state"
    if [ "$dev_state" = missing ]; then
        echo "  hint: run 'sudo modprobe uhid' to enable /dev/uhid now (agent will fall back to EIS/desktop automatically)"
    fi
}

if [ -n "$DEST" ]; then
    case "${1:-}" in
    install)
        how=${2:-screen}
        case "$how" in screen|key) ;; *) echo "install [screen|key]"; exit 1 ;; esac
        U=${SUDO_USER:-$(id -un)}
        place "$how"
        echo "laid out under $DEST; nothing else was touched"
        ;;
    status)
        show_uhid
        ;;
    remove)
        unplace
        echo "removed from under $DEST; nothing else was touched"
        ;;
    *)
        echo "RM_DESTDIR is for install, status, or remove only"; exit 1
        ;;
    esac
    exit 0
fi
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
# Whose desktop: who called sudo, or who was asked for the password by pkexec.
U=${SUDO_USER:-}
[ -n "$U" ] || [ -z "${PKEXEC_UID:-}" ] || U=$(id -un "$PKEXEC_UID")
[ -n "$U" ] && [ "$U" != root ] || { echo "run with sudo from the account whose desktop is to be shared"; exit 1; }
UID_=$(id -u "$U")
HOME_=$(getent passwd "$U" | cut -d: -f6)
# A command in that user's own systemd, if they are logged in.
as_user() { if [ -d "/run/user/$UID_" ]; then runuser -u "$U" -- env XDG_RUNTIME_DIR="/run/user/$UID_" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$UID_/bus" "$@"; else return 0; fi; }

# The host's port in this computer's firewall: `firewall allow` lets devices on the network
# reach it, `firewall deny` takes that back. ufw and firewalld are the two that distributions
# switch on; with neither running there is nothing to do. A failure is said and not fatal: the
# host still works for whoever opens the port themselves.
PORT=7791
firewall() {
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "^Status: active"; then
        if [ "$1" = allow ]; then
            ufw allow "$PORT/udp" comment "remoteman host" >/dev/null && echo "the firewall (ufw) lets UDP $PORT in" || echo "couldn't open UDP $PORT in ufw: devices on the network may not reach this computer"
        else
            ufw delete allow "$PORT/udp" >/dev/null 2>&1 || true
        fi
    fi
    if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
        if [ "$1" = allow ]; then
            firewall-cmd --quiet --permanent --add-port="$PORT/udp" && firewall-cmd --quiet --reload && echo "the firewall (firewalld) lets UDP $PORT in" || echo "couldn't open UDP $PORT in firewalld: devices on the network may not reach this computer"
        else
            firewall-cmd --quiet --permanent --remove-port="$PORT/udp" 2>/dev/null && firewall-cmd --quiet --reload || true
        fi
    fi
}

show() {
    echo "the service: $(systemctl is-active remotemand.service 2>/dev/null || true), $(systemctl is-enabled remotemand.service 2>/dev/null || true)"
    [ -x "$LIB/remotemand" ] && "$LIB/remotemand" ctl status 2>&1 | sed 's/^/  /'
    echo "$U's agent: $(as_user systemctl --user is-active remoteman-agent.service 2>/dev/null || true); the old user service: $(as_user systemctl --user is-active remoteman-host.service 2>/dev/null || true)"
    show_uhid
    journalctl -u remotemand.service -n 6 --no-pager -o cat 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g; s/^/  /'
}

case "${1:-}" in
install)
    how=${2:-screen}
    case "$how" in screen|key) ;; *) echo "install [screen|key]"; exit 1 ;; esac
    for b in remotemand remoteman-agent; do [ -x "$PAYLOAD/$b" ] || { echo "build first, as yourself: cargo build --release -p remoteman-daemon -p remoteman-agent"; exit 1; }; done
    [ -e /run/remoteman/password ] && { echo "the remote-login test is still installed: sudo scripts/remote-login-test.sh stop first"; exit 1; }
    # A device logs in through GDM (a login screen of its own), or Plasma Login or greetd (the
    # computer's own login screen). Elsewhere (SDDM, say) no agent would start on the login
    # screen, and the user's own host would be off.
    case "$dm" in
    gdm) ;;
    plasmalogin)
        [ "$how" = key ] && { echo "Plasma Login can't let a device in without the password: install screen"; exit 1; } ;;
    greetd)
        [ "$how" = key ] && { echo "greetd can't let a device in without the password: install screen"; exit 1; }
        grep -qs Hyprland /etc/greetd/config.toml || echo "note: a device is shown greetd's login screen only when it runs in Hyprland (its default_session command); otherwise it can reach only sessions already logged in" ;;
    *)
        echo "The whole-computer host needs GDM, Plasma Login or greetd as the login screen, and this computer's is ${dm:-none that systemd starts}."
        [ "$dm" = sddm ] && echo "To switch to Plasma Login, install it (on Arch, the package plasma-login-manager), then run sudo systemctl disable sddm and sudo systemctl enable plasmalogin, and restart the computer."
        echo "Share it as your own user instead: open Remoteman Host and turn sharing on. A locked session can still be unlocked from a device."
        exit 1 ;;
    esac
    place "$how"
    if [ -z "$DEST" ] && command -v modprobe >/dev/null 2>&1; then
        modprobe uhid 2>/dev/null || true
    fi
    # The key and the paired devices of the host that ran as the user, the first time only.
    install -d -m 700 "$STATE"
    if [ ! -e "$STATE/host" ] && [ -d "$HOME_/.local/state/remoteman/host" ]; then
        cp -a "$HOME_/.local/state/remoteman/host" "$STATE/host"
        chown -R root:root "$STATE/host"
        echo "copied $U's host key and paired devices to $STATE (the originals stay where they are)"
    fi
    # The two can't both hold the port: the user service goes first.
    as_user systemctl --user disable --now remoteman-host.service 2>/dev/null || true
    systemctl daemon-reload
    # Devices on the network must reach the port, and nobody should have to open a terminal
    # for it afterwards: let it through whichever firewall is switched on here.
    firewall allow
    # Restarted, not just started: installing over a running daemon is how it is updated.
    systemctl enable remotemand.service
    systemctl restart remotemand.service
    as_user systemctl --user daemon-reload
    as_user systemctl --user restart remoteman-agent.service || true
    # Every other session's agent, the login screen's among them, runs the programs just put
    # in place too: installing over a running daemon is how it is updated.
    for run in /run/user/*; do
        uid=${run##*/}
        [ "$uid" != "$UID_" ] || continue
        who=$(id -un "$uid" 2>/dev/null) || continue
        runuser -u "$who" -- env XDG_RUNTIME_DIR="$run" DBUS_SESSION_BUS_ADDRESS="unix:path=$run/bus" systemctl --user try-restart remoteman-agent.service 2>/dev/null || true
    done
    # KDE asks on the computer's screen before a program may control the desktop, and nobody
    # may be there: sharing the whole computer is the owner's answer, for their own desktop.
    # (The login screen's agent answers for the login screen itself.)
    if [ "$dm" = plasmalogin ]; then
        as_user busctl --user call org.freedesktop.impl.portal.PermissionStore /org/freedesktop/impl/portal/PermissionStore org.freedesktop.impl.portal.PermissionStore \
            SetPermission sbssas kde-authorized true remote-desktop dev.remoteman.Host 1 yes >/dev/null 2>&1 && echo "$U's desktop lets the host in without asking"
    fi
    sleep 2
    show
    echo "installed ($how). Remoteman Host in the top bar goes on working; restart it if it shows nothing."
    ;;
status)
    show
    ;;
remove)
    as_user systemctl --user stop remoteman-agent.service 2>/dev/null || true
    systemctl disable --now remotemand.service 2>/dev/null || true
    firewall deny
    # The login screen's agent under greetd, if one runs (the daemon started it).
    systemctl stop remoteman-login-screen.service 2>/dev/null || true
    unplace
    systemctl daemon-reload
    as_user systemctl --user daemon-reload
    # Back to the host that runs as the user, if it is installed.
    if [ -e "$HOME_/.config/systemd/user/remoteman-host.service" ]; then
        as_user systemctl --user enable --now remoteman-host.service || true
        echo "$U's own host: $(as_user systemctl --user is-active remoteman-host.service 2>/dev/null || true)"
    fi
    echo "removed. $STATE (the daemon's copy of the key and paired devices) is kept; devices paired while the daemon ran are not known to $U's own host."
    ;;
*)
    sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'
    ;;
esac
