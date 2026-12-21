//! KDE Plasma: a virtual monitor and input through the desktop portals
//! (`org.freedesktop.portal.RemoteDesktop` with a `ScreenCast` source of the virtual kind),
//! and the monitor's place, refresh rate and scale through KScreen (`kscreen-doctor`).
//! Checked against Plasma 6.8.3 (xdg-desktop-portal-kde and KWin 6.8.3, xdg-desktop-portal 1.22).
//!
//! What KDE does, as read in its sources and seen on 6.8.3:
//! - The portal's virtual monitor starts at 1920 by 1080, 60 Hz, scale 1, whatever is asked:
//!   the portal has no option for its size. KWin then resizes it to the size the PipeWire
//!   stream's consumer fixes, as Mutter does; refresh rate and scale are set afterwards
//!   through KScreen, as for any monitor.
//! - The monitor is called `Virtual-virtual-xdp-kde-<app id>` (with `-1`, `-2` added while
//!   one of that name exists); the stream's `mapping_id` says which.
//! - Without a dialog only if the app is "mega-authorised": the permission store's table
//!   `kde-authorized`, id `remote-desktop`, maps the app id (empty for programs that aren't
//!   sandboxed and haven't registered one; we register `dev.remoteman.Host`) to `["yes"]`. Otherwise the portal asks on the
//!   computer's screen, which nobody may be at.
//! - Pointer positions given with the stream are in the desktop's units (pixels divided by
//!   the scale) from the monitor's corner; touch positions are in the whole desktop's.
//! - The vertical wheel is turned around on its way to KWin: a positive `dy` scrolls up.
//! - The session, and the monitor with it, goes when our bus connection does, even if this
//!   program dies.
//! - KWin 6.8.3 offers no adaptive sync (VRR) on a virtual monitor; with the patches in
//!   `packaging/linux/kwin-vrr/` it does, and KScreen then lists the monitor's `vrrPolicy`.
//!   We turn it to "automatic" where it is offered: a full-screen game's frames then reach
//!   the stream when the game makes them, not on the next tick of the monitor's refresh rate.

use std::collections::HashMap;
use std::future::Future;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use futures_util::StreamExt;
use remoteman_proto::control::{Placement, Side};
use remoteman_proto::input::{Button, Event, TouchPhase};
use remoteman_proto::keys::hid_to_linux;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};
use zbus::{Connection, Proxy};

use crate::mutter::Mirrored;

pub(crate) const PORTAL: &str = "org.freedesktop.portal.Desktop";
pub(crate) const PORTAL_PATH: &str = "/org/freedesktop/portal/desktop";
pub(crate) const REMOTE: &str = "org.freedesktop.portal.RemoteDesktop";
const SCREENCAST: &str = "org.freedesktop.portal.ScreenCast";
pub(crate) const CLIPBOARD: &str = "org.freedesktop.portal.Clipboard";
/// Who the host is to the portal, and so whom the owner allows: the host app's id.
pub const APP_ID: &str = "dev.remoteman.Host";

/// Whether this session says it is KDE's, by its environment: for where asking the bus
/// can't wait. [`present`] is the one to trust.
pub fn likely() -> bool {
    std::env::var("XDG_CURRENT_DESKTOP").is_ok_and(|d| d.split(':').any(|d| d.eq_ignore_ascii_case("KDE")))
}

/// Make the portals serve this session as KDE's, where it doesn't say it is (Plasma Login's
/// login screen sets no `XDG_CURRENT_DESKTOP`): KDE's portal offers remote desktop, screen
/// casts and the clipboard only when that says KDE, and the portal frontend picks KDE's portal
/// by it too. Both are started on demand, so the setting goes into what this session's bus and
/// its systemd user manager start things with; portals already running without it are
/// restarted. Everything goes through this session's own bus, so it reaches only this user's
/// services.
async fn portals_for_kde(conn: &Connection) {
    let env = HashMap::from([("XDG_CURRENT_DESKTOP", "KDE")]);
    let _ = conn.call_method(Some("org.freedesktop.DBus"), "/org/freedesktop/DBus", Some("org.freedesktop.DBus"), "UpdateActivationEnvironment", &(env,)).await;
    let manager = |m: &'static str| (Some("org.freedesktop.systemd1"), "/org/freedesktop/systemd1", Some("org.freedesktop.systemd1.Manager"), m);
    let (d, p, i, m) = manager("SetEnvironment");
    let _ = conn.call_method(d, p, i, m, &(vec!["XDG_CURRENT_DESKTOP=KDE"],)).await;
    // Already running without it? Then it has no remote desktop.
    // (A connection of its own for each look: zbus keeps what a proxy read the first time.)
    async fn has_remote() -> bool {
        let Ok(c) = Connection::session().await else { return false };
        let Ok(p) = Proxy::new(&c, PORTAL, PORTAL_PATH, REMOTE).await else { return false };
        p.get_property::<u32>("version").await.is_ok()
    }
    if has_remote().await {
        return;
    }
    for unit in ["plasma-xdg-desktop-portal-kde.service", "xdg-desktop-portal.service"] {
        let (d, p, i, m) = manager("TryRestartUnit");
        let _ = conn.call_method(d, p, i, m, &(unit, "replace")).await;
    }
    // Until the restarted portal offers remote desktop (5 s at most).
    for _ in 0..25 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        if has_remote().await {
            return;
        }
    }
    tracing::warn!("the portal still offers no remote desktop for this session");
}

/// Let this host control this session's desktop without KDE asking: the permission store's
/// `kde-authorized` table, `remote-desktop` row, `["yes"]` for [`APP_ID`]. For the login
/// screen only (see the agent); on the owner's desktop it is the owner's to grant, through
/// Remoteman Host.
pub async fn allow_without_asking() -> Result<()> {
    let conn = Connection::session().await.context("session bus")?;
    let store = Proxy::new(&conn, "org.freedesktop.impl.portal.PermissionStore", "/org/freedesktop/impl/portal/PermissionStore", "org.freedesktop.impl.portal.PermissionStore").await?;
    store.call::<_, _, ()>("SetPermission", &("kde-authorized", true, "remote-desktop", APP_ID, vec!["yes"])).await.context("the permission store")?;
    Ok(())
}

/// Whether this session's desktop is KDE's: KWin is on the bus.
pub async fn present() -> bool {
    let Ok(conn) = Connection::session().await else { return false };
    let Ok(dbus) = zbus::fdo::DBusProxy::new(&conn).await else { return false };
    let Ok(name) = "org.kde.KWin".try_into() else { return false };
    dbus.name_has_owner(name).await.unwrap_or(false)
}

/// Where the client's monitor is now, in the desktop's units, and the scale it is drawn at.
#[derive(Clone, Copy, Debug, Default)]
struct Geometry {
    x: f64,
    y: f64,
}

/// A virtual monitor that lives as long as this does, and the session that takes input for it.
pub struct VirtualDisplay {
    conn: Connection,
    session: OwnedObjectPath,
    /// The remote-desktop portal, for fallback input and text keysyms.
    portal: Proxy<'static>,
    /// Direct EIS connection to KWin's input server, when available.
    eis: Option<crate::eis::Eis>,
    /// KScreen's name for the monitor.
    output: String,
    /// The computer's own screens as they were before the monitor was made.
    before: Arc<Vec<Output>>,
    geometry: Arc<Mutex<Geometry>>,
    /// Whether this monitor is currently the only enabled output and positioned at `(0, 0)`.
    single_output_at_origin: Arc<AtomicBool>,
    /// The scale the client asked for, set once the monitor is there.
    want_scale: Arc<Mutex<f64>>,
    /// The PipeWire node carrying the monitor's picture.
    pub node: u32,
    /// Not a monitor of the client's own but the computer's main one, as it is.
    pub mirrored: Option<Mirrored>,
    /// Whether the portal let the clipboard in for this session.
    pub(crate) clipboard: bool,
}

/// Linux input event button code (`BTN_LEFT`, `BTN_RIGHT`, `BTN_MIDDLE`, `BTN_SIDE`, `BTN_EXTRA`).
pub(crate) fn linux_button(button: Button) -> u32 {
    match button {
        Button::Left => 0x110,
        Button::Right => 0x111,
        Button::Middle => 0x112,
        Button::Back => 0x113,
        Button::Forward => 0x114,
    }
}

static TOKENS: AtomicU32 = AtomicU32::new(0);

pub(crate) fn token() -> String {
    format!("remoteman{}_{}", std::process::id(), TOKENS.fetch_add(1, Ordering::Relaxed))
}

/// Call a portal method that answers through a Request object, and wait for its answer.
/// `options` gets the handle token added.
pub(crate) async fn request<B>(conn: &Connection, iface: &str, method: &str, body: impl FnOnce(HashMap<&'static str, Value<'static>>) -> B) -> Result<HashMap<String, OwnedValue>>
where
    B: serde::Serialize + zbus::zvariant::DynamicType,
{
    let token = token();
    let sender = conn.unique_name().context("no bus name")?.trim_start_matches(':').replace('.', "_");
    let path = format!("/org/freedesktop/portal/desktop/request/{sender}/{token}");
    let req = Proxy::new(conn, PORTAL, path, "org.freedesktop.portal.Request").await?;
    let mut answers = req.receive_signal("Response").await?;
    let mut options = HashMap::new();
    options.insert("handle_token", Value::from(token));
    let portal = Proxy::new(conn, PORTAL, PORTAL_PATH, iface).await?;
    let _: OwnedObjectPath = portal.call(method, &body(options)).await.with_context(|| format!("{iface}.{method}"))?;
    // A dialog may be up on the computer's screen: give whoever is there time to answer.
    let msg = tokio::time::timeout(Duration::from_secs(60), answers.next()).await.with_context(|| format!("{method}: the portal didn't answer"))?.context("request ended")?;
    let (response, results): (u32, HashMap<String, OwnedValue>) = msg.body().deserialize()?;
    match response {
        0 => Ok(results),
        1 => bail!("{method}: refused on this computer (KDE asks on its own screen before a program may control the desktop; turning sharing on in Remoteman Host allows it without asking)"),
        _ => bail!("{method}: the portal failed"),
    }
}

impl VirtualDisplay {
    /// Make a virtual monitor. Its size comes from the PipeWire stream format the caller then
    /// asks for on `node`. With `cursor_apart` the cursor is left out of the picture and comes
    /// as metadata on the stream; otherwise it is drawn into the picture.
    /// With `mirror` no monitor is made: the computer's main monitor is recorded as it is
    /// (`mirrored` says what it is), and the client's input lands on it.
    pub async fn create(cursor_apart: bool, mirror: bool) -> Result<Self> {
        Self::make(cursor_apart, false, mirror).await
    }

    /// A second virtual monitor for the same client.
    pub async fn create_beside(cursor_apart: bool) -> Result<Self> {
        Self::make(cursor_apart, true, false).await
    }

    /// `beside`: a second display for a client, whose first is among the screens to sit beside.
    async fn make(cursor_apart: bool, beside: bool, mirror: bool) -> Result<Self> {
        // Portals that would serve this session as something other than KDE's are put right
        // first, on a connection of their own: putting them right may restart the portal, and
        // a restarted portal no longer knows who we said we were (KDE then asks on the
        // computer's screen for "an unidentifiable application", seen on Plasma Login's login
        // screen). Nor may this connection have spoken to the portal before saying who we are.
        if !likely() {
            let first = Connection::session().await.context("session bus")?;
            portals_for_kde(&first).await;
        }
        let conn = Connection::session().await.context("session bus")?;
        // Say who we are before anything else on this connection: otherwise the portal names
        // us after our systemd unit, which for a service is nobody.
        // (A plain call: a proxy would read the portal's properties first, and the portal
        // would name us on that.)
        if let Err(e) = conn.call_method(Some(PORTAL), PORTAL_PATH, Some("org.freedesktop.host.portal.Registry"), "Register", &(APP_ID, HashMap::<&str, Value>::new())).await {
            tracing::warn!("couldn't register as {APP_ID} with the portal (is the host app installed?): {e}");
        }
        // The computer's own screens, before ours: KWin keeps a layout for each set of
        // screens, and ours always has the same name, so a session that turned them off would
        // otherwise leave them off for the next one. Every placement puts them back as they are now.
        let before: Vec<Output> = outputs().await.unwrap_or_default().into_iter().filter(|o| o.enabled && (beside || !o.name.starts_with("Virtual-virtual-xdp-kde-"))).collect();
        // Mirroring: the main monitor, as it is.
        let main = if mirror { Some(main_monitor(&before).context("this computer has no monitor to mirror")?.clone()) } else { None };
        let session_token = token();
        let created = request(&conn, REMOTE, "CreateSession", |mut o| {
            o.insert("session_handle_token", Value::from(session_token));
            (o,)
        })
        .await?;
        let session: String = created.get("session_handle").and_then(|v| String::try_from(v.try_clone().ok()?).ok()).context("no session handle")?;
        let session = OwnedObjectPath::try_from(session)?;
        let s = session.clone();
        // Keyboard, pointer and touchscreen.
        request(&conn, REMOTE, "SelectDevices", move |mut o| {
            o.insert("types", Value::from(7u32));
            (s, o)
        })
        .await?;
        let s = session.clone();
        // Virtual (4), or for mirroring the monitors (1): every one of them, since without a
        // dialog KDE's portal gives either each monitor or the whole desktop as one picture,
        // and the main one's is then picked out. The cursor drawn in (2) or as metadata (4).
        request(&conn, SCREENCAST, "SelectSources", move |mut o| {
            o.insert("types", Value::from(if mirror { 1u32 } else { 4u32 }));
            o.insert("cursor_mode", Value::from(if cursor_apart { 4u32 } else { 2u32 }));
            o.insert("multiple", Value::from(mirror));
            (s, o)
        })
        .await?;
        // The clipboard can only be asked for before the session starts; whether anything
        // goes through it is decided later, as on GNOME.
        let clip = Proxy::new(&conn, PORTAL, PORTAL_PATH, CLIPBOARD).await?;
        let clipboard_asked = clip.call::<_, _, ()>("RequestClipboard", &(&session, HashMap::<&str, Value>::new())).await.is_ok();
        let s = session.clone();
        let started = request(&conn, REMOTE, "Start", move |o| (s, "", o)).await.context("start the remote-desktop session")?;
        let clipboard = clipboard_asked && started.get("clipboard_enabled").and_then(|v| bool::try_from(v).ok()).unwrap_or(false);
        let streams: Vec<(u32, HashMap<String, OwnedValue>)> =
            started.get("streams").and_then(|v| v.try_clone().ok()).and_then(|v| Vec::try_from(v).ok()).context("the portal gave no stream (was the screen left out?)")?;
        let name_of = |props: &HashMap<String, OwnedValue>| props.get("mapping_id").and_then(|v| String::try_from(v.try_clone().ok()?).ok());
        let (node, output) = match &main {
            Some(m) => streams.iter().find(|(_, p)| name_of(p).as_deref() == Some(m.name.as_str())).map(|(n, _)| (*n, m.name.clone())).context("the portal gave no picture of the main monitor")?,
            None => {
                let (node, props) = streams.first().context("the portal gave no stream")?;
                (*node, name_of(props).context("the stream doesn't say which monitor it is")?)
            }
        };
        let mirrored = main.as_ref().map(Output::mirrored);
        let eis = match crate::eis::Eis::open(&conn).await {
            Ok(e) => Some(e),
            Err(e) => {
                tracing::warn!("no touch, and the pointer only on the monitor's first 1920 by 1080 (KWin's input server: {e:#})");
                None
            }
        };
        let portal = Proxy::new(&conn, PORTAL, PORTAL_PATH, REMOTE).await?;
        let initial_scale = mirrored.map_or(1.0, |m| m.scale as f64);
        Ok(Self {
            conn,
            session,
            portal,
            eis,
            output,
            before: Arc::new(before),
            geometry: Arc::default(),
            single_output_at_origin: Arc::new(AtomicBool::new(false)),
            want_scale: Arc::new(Mutex::new(initial_scale)),
            node,
            mirrored,
            clipboard,
        })
    }

    /// Put this display where the client wants it among the computer's own: beside them, as
    /// the main display, or as the only one, with the others off. Also gives it the refresh
    /// rate and scale the client asked for. Call it once the stream is running.
    ///
    /// KWin remembers each set of monitors' layout, so when this one goes the computer's own
    /// screens return to how they were for themselves, even if this program has died.
    pub fn place(&self, placement: Placement) -> impl Future<Output = Result<()>> + Send + 'static {
        self.place_at(placement, Side::Right)
    }

    /// The same for a display that sits beside the others, on the side the client names.
    pub fn place_on(&self, side: Side) -> impl Future<Output = Result<()>> + Send + 'static {
        self.place_at(Placement::Extend, side)
    }

    /// Give the monitor the client's size, refresh rate and scale. Call it before the stream
    /// is connected: KWin offers the stream no faster than the monitor's refresh rate at the
    /// moment it is negotiated, and its virtual monitors start at 60 Hz. The mode is one of
    /// our own (KScreen's custom modes), added once for each size and rate.
    pub async fn prepare(&self, width: u32, height: u32, scale: f32, refresh: u32) -> Result<()> {
        // A mirrored monitor is the computer's own, and stays as it is.
        if self.mirrored.is_some() {
            return Ok(());
        }
        let scale = scale.clamp(1.0, 4.0) as f64;
        *self.want_scale.lock().unwrap() = scale;
        let ours = wait_for(&self.output).await?;
        let mut args = vec![format!("output.{}.scale.{scale}", ours.id)];
        args.extend(adaptive_sync(&ours));
        let wanted = (width as i32, height as i32);
        // A mode is set for another size or a rate above the 60 Hz the monitor starts at.
        let set_mode = refresh > 60 || ours.pixels != wanted;
        if set_mode {
            if find_mode(&self.output, width, height, refresh).await?.is_none() {
                kscreen(&[format!("output.{}.addCustomMode.{width}.{height}.{}.full", ours.id, refresh * 1000)]).await?;
            }
            let mode = find_mode(&self.output, width, height, refresh).await?.context("KScreen didn't add the mode")?;
            args.push(format!("output.{}.mode.{mode}", ours.id));
        }
        kscreen(&args).await?;
        // Read back what the monitor is now: KScreen says nothing when a change doesn't take,
        // and a monitor left at another size would give a picture of the wrong size (as the
        // Windows host found with its own monitors, 2026-11-28). KWin applies the change a
        // moment after kscreen-doctor returns.
        let mut now = ours;
        for _ in 0..20 {
            now = wait_for(&self.output).await?;
            // (A mode made for 120 Hz runs at 119.95, as in `find_mode`.)
            let rate_right = !set_mode || (now.refresh - refresh as f64).abs() < 1.0;
            if now.pixels == wanted && rate_right && (now.scale - scale).abs() < 0.01 {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        bail!("the virtual monitor is {}x{} at {:.2} Hz and scale {}, not {width}x{height} at {refresh} Hz and scale {scale} as set", now.pixels.0, now.pixels.1, now.refresh, now.scale)
    }

    fn place_at(&self, placement: Placement, side: Side) -> impl Future<Output = Result<()>> + Send + 'static {
        let (output, geometry, single_output_at_origin, want_scale, scale, before, mirrored) = (
            self.output.clone(),
            self.geometry.clone(),
            self.single_output_at_origin.clone(),
            self.want_scale.clone(),
            *self.want_scale.lock().unwrap(),
            self.before.clone(),
            self.mirrored.is_some(),
        );
        async move {
            let result = if mirrored { Ok(()) } else { place_once(&output, &before, placement, side, scale).await };
            let result = match result {
                Ok(()) => Ok(()),
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    place_once(&output, &before, placement, side, scale).await
                }
            };
            // Wherever it ended up, input goes there.
            if let Ok(outputs) = outputs().await {
                if let Some(o) = outputs.iter().find(|o| o.name == output) {
                    *geometry.lock().unwrap() = Geometry { x: o.x as f64, y: o.y as f64 };
                    if mirrored {
                        *want_scale.lock().unwrap() = o.scale;
                    }
                }
                single_output_at_origin.store(is_single_output_at_origin(&outputs, &output), Ordering::Relaxed);
            }
            result
        }
    }

    /// Whether this session is connected to KWin's EIS input server.
    pub fn has_eis(&self) -> bool {
        self.eis.is_some()
    }

    /// Current display layout metadata used by the input router.
    pub fn layout_info(&self) -> crate::LayoutInfo {
        crate::LayoutInfo {
            backend_name: kde_backend_name(self.has_eis()),
            single_output_at_origin: self.single_output_at_origin.load(Ordering::Relaxed),
            output_name: Some(self.output.clone()),
            scale: *self.want_scale.lock().unwrap() as f32,
        }
    }

    /// Bind a UHID input device (matched by its sysfs `device/uniq` attribute) to this display's
    /// KWin output via `org.kde.KWin.InputDevice.outputName`.
    /// Returns `Ok(true)` when KWin accepts the property update, or `Ok(false)` gracefully if the
    /// device is not enumerated in sysfs or KWin does not support setting `outputName`.
    pub fn bind_input_device_output(&self, uniq: String) -> impl Future<Output = Result<bool>> + Send + 'static {
        let (conn, output) = (self.conn.clone(), self.output.clone());
        async move {
            let uniq = uniq.trim().to_owned();
            if uniq.is_empty() {
                tracing::debug!(%output, "empty UHID uniq; skipping KWin output binding");
                return Ok(false);
            }
            const MAX_RETRIES: usize = 10;
            const RETRY_DELAY: Duration = Duration::from_millis(50);
            let mut last_sysname: Option<String> = None;
            let mut last_err: Option<zbus::Error> = None;
            for attempt in 0..=MAX_RETRIES {
                let sysname = match last_sysname.clone() {
                    Some(s) => Some(s),
                    None => find_input_sysname_by_uniq_in(Path::new("/sys/class/input"), &uniq),
                };
                if let Some(sysname) = sysname {
                    last_sysname = Some(sysname.clone());
                    let path = format!("/org/kde/KWin/InputDevice/{sysname}");
                    match conn
                        .call_method(
                            Some("org.kde.KWin"),
                            path.as_str(),
                            Some("org.freedesktop.DBus.Properties"),
                            "Set",
                            &("org.kde.KWin.InputDevice", "outputName", Value::from(output.as_str())),
                        )
                        .await
                    {
                        Ok(_) => {
                            tracing::debug!(%sysname, %uniq, %output, "bound KWin input device to output");
                            return Ok(true);
                        }
                        Err(e) => {
                            let unknown_object = matches!(
                                &e,
                                zbus::Error::MethodError(name, _, _) if name.as_str() == "org.freedesktop.DBus.Error.UnknownObject"
                            );
                            if unknown_object && attempt < MAX_RETRIES {
                                last_err = Some(e);
                                tokio::time::sleep(RETRY_DELAY).await;
                                continue;
                            }
                            tracing::warn!(%sysname, %uniq, %output, error = %e, "KWin did not accept outputName binding for UHID input device");
                            return Ok(false);
                        }
                    }
                }
                if attempt < MAX_RETRIES {
                    tokio::time::sleep(RETRY_DELAY).await;
                }
            }
            if let Some(sysname) = last_sysname {
                tracing::warn!(%sysname, %uniq, %output, error = ?last_err, "KWin did not expose UHID input device on D-Bus in time");
            } else {
                tracing::warn!(%uniq, %output, "UHID input device not found under /sys/class/input");
            }
            Ok(false)
        }
    }

    /// Request KWin's flat (unaccelerated) pointer acceleration profile for a UHID relative
    /// mouse device matched by its sysfs `device/uniq` attribute via
    /// `org.kde.KWin.InputDevice.pointerAccelerationProfileFlat`.
    /// Returns `Ok(true)` only when KWin confirms the property reads back as `true`, or
    /// `Ok(false)` gracefully if the device is not enumerated or KWin does not support flat
    /// acceleration on it.
    pub fn set_input_device_flat_accel(&self, uniq: String) -> impl Future<Output = Result<bool>> + Send + 'static {
        let conn = self.conn.clone();
        async move {
            let uniq = uniq.trim().to_owned();
            if uniq.is_empty() {
                tracing::debug!("empty UHID uniq; skipping KWin flat pointer acceleration profile");
                return Ok(false);
            }
            const MAX_RETRIES: usize = 10;
            const RETRY_DELAY: Duration = Duration::from_millis(50);
            let mut last_sysname: Option<String> = None;
            let mut last_err: Option<zbus::Error> = None;
            for attempt in 0..=MAX_RETRIES {
                let sysname = match last_sysname.clone() {
                    Some(s) => Some(s),
                    None => find_input_sysname_by_uniq_in(Path::new("/sys/class/input"), &uniq),
                };
                if let Some(sysname) = sysname {
                    last_sysname = Some(sysname.clone());
                    let path = format!("/org/kde/KWin/InputDevice/{sysname}");
                    match conn
                        .call_method(
                            Some("org.kde.KWin"),
                            path.as_str(),
                            Some("org.freedesktop.DBus.Properties"),
                            "Set",
                            &("org.kde.KWin.InputDevice", "pointerAccelerationProfileFlat", Value::from(true)),
                        )
                        .await
                    {
                        Ok(_) => {
                            match conn
                                .call_method(
                                    Some("org.kde.KWin"),
                                    path.as_str(),
                                    Some("org.freedesktop.DBus.Properties"),
                                    "Get",
                                    &("org.kde.KWin.InputDevice", "pointerAccelerationProfileFlat"),
                                )
                                .await
                            {
                                Ok(reply) => match reply.body().deserialize::<OwnedValue>().ok().and_then(|v| dbus_bool_variant(&v)) {
                                    Some(true) => {
                                        // Also ensure pointerAcceleration is 0.0 so KWin flat
                                        // profile delivers true 1.0 linear gain without any
                                        // persisted per-device speed offset.
                                        if let Err(e) = conn
                                            .call_method(
                                                Some("org.kde.KWin"),
                                                path.as_str(),
                                                Some("org.freedesktop.DBus.Properties"),
                                                "Set",
                                                &("org.kde.KWin.InputDevice", "pointerAcceleration", Value::from(0.0f64)),
                                            )
                                            .await
                                        {
                                            tracing::warn!(%sysname, %uniq, error = %e, "KWin did not accept pointerAcceleration=0.0 for UHID mouse");
                                            return Ok(false);
                                        }
                                        match conn
                                            .call_method(
                                                Some("org.kde.KWin"),
                                                path.as_str(),
                                                Some("org.freedesktop.DBus.Properties"),
                                                "Get",
                                                &("org.kde.KWin.InputDevice", "pointerAcceleration"),
                                            )
                                            .await
                                        {
                                            Ok(accel_reply) => match accel_reply.body().deserialize::<OwnedValue>().ok().and_then(|v| dbus_f64_variant(&v)) {
                                                Some(v) if v.is_finite() && v.abs() < 1e-4 => {
                                                    tracing::debug!(%sysname, %uniq, "enabled flat pointer acceleration (0.0) on KWin UHID mouse");
                                                    return Ok(true);
                                                }
                                                other => {
                                                    tracing::warn!(%sysname, %uniq, value = ?other, "KWin kept non-zero pointerAcceleration for UHID mouse");
                                                    return Ok(false);
                                                }
                                            },
                                            Err(e) => {
                                                tracing::warn!(%sysname, %uniq, error = %e, "could not read back KWin pointerAcceleration for UHID mouse");
                                                return Ok(false);
                                            }
                                        }
                                    }
                                    Some(false) => {
                                        tracing::warn!(%sysname, %uniq, "KWin kept pointerAccelerationProfileFlat=false for UHID mouse");
                                        return Ok(false);
                                    }
                                    None => {
                                        tracing::warn!(%sysname, %uniq, "KWin returned unexpected pointerAccelerationProfileFlat value");
                                        return Ok(false);
                                    }
                                },
                                Err(e) => {
                                    tracing::warn!(%sysname, %uniq, error = %e, "could not read back KWin pointerAccelerationProfileFlat for UHID mouse");
                                    return Ok(false);
                                }
                            }
                        }
                        Err(e) => {
                            let unknown_object = matches!(
                                &e,
                                zbus::Error::MethodError(name, _, _) if name.as_str() == "org.freedesktop.DBus.Error.UnknownObject"
                            );
                            if unknown_object && attempt < MAX_RETRIES {
                                last_err = Some(e);
                                tokio::time::sleep(RETRY_DELAY).await;
                                continue;
                            }
                            tracing::warn!(%sysname, %uniq, error = %e, "KWin did not accept pointerAccelerationProfileFlat for UHID mouse");
                            return Ok(false);
                        }
                    }
                }
                if attempt < MAX_RETRIES {
                    tokio::time::sleep(RETRY_DELAY).await;
                }
            }
            if let Some(sysname) = last_sysname {
                tracing::warn!(%sysname, %uniq, error = ?last_err, "KWin did not expose UHID mouse on D-Bus in time");
            } else {
                tracing::warn!(%uniq, "UHID mouse not found under /sys/class/input");
            }
            Ok(false)
        }
    }

    /// Put one input event into KWin synchronously over EIS (or drop ignored events) with zero
    /// Tokio overhead. Returns `None` for `Event::Text` or when EIS cannot handle that event
    /// and the caller must fall back to async portal D-Bus in [`Self::inject`].
    pub fn try_inject_sync(&self, event: &Event, size: (u32, u32), scale: f32) -> Option<Result<()>> {
        self.try_inject_sync_inner(event, size, scale, true)
    }

    /// Like [`Self::try_inject_sync`], queuing the EIS frame without flushing the socket so a
    /// burst of buffered events can be flushed once via [`Self::flush_sync`].
    pub fn try_inject_sync_no_flush(&self, event: &Event, size: (u32, u32), scale: f32) -> Option<Result<()>> {
        self.try_inject_sync_inner(event, size, scale, false)
    }

    /// Flush any EIS frames queued with [`Self::try_inject_sync_no_flush`].
    pub fn flush_sync(&self) -> Result<()> {
        if let Some(e) = &self.eis {
            e.flush();
        }
        Ok(())
    }

    fn try_inject_sync_inner(&self, event: &Event, size: (u32, u32), scale: f32, flush: bool) -> Option<Result<()>> {
        let scale = if scale > 0.0 { scale as f64 } else { 1.0 };
        let logical = (size.0 as f64 / scale, size.1 as f64 / scale);
        let fallback = || {
            let g = *self.geometry.lock().unwrap();
            (g.x, g.y, logical.0, logical.1)
        };
        match event {
            Event::Display(_) | Event::Pen { .. } | Event::Gamepad { .. } => Some(Ok(())),
            Event::PointerTo { x, y } => self
                .eis
                .as_ref()
                .is_some_and(|e| {
                    if flush {
                        e.pointer_to(&self.output, fallback(), *x, *y)
                    } else {
                        e.pointer_to_no_flush(&self.output, fallback(), *x, *y)
                    }
                })
                .then_some(Ok(())),
            Event::PointerBy { dx, dy } => {
                if *dx == 0.0 && *dy == 0.0 {
                    return Some(Ok(()));
                }
                self.eis
                    .as_ref()
                    .is_some_and(|e| if flush { e.pointer_by(*dx, *dy) } else { e.pointer_by_no_flush(*dx, *dy) })
                    .then_some(Ok(()))
            }
            Event::Button { button, down } => self
                .eis
                .as_ref()
                .is_some_and(|e| {
                    if flush {
                        e.button(linux_button(*button), *down)
                    } else {
                        e.button_no_flush(linux_button(*button), *down)
                    }
                })
                .then_some(Ok(())),
            Event::ButtonAt { x, y, button, down } => self
                .eis
                .as_ref()
                .is_some_and(|e| {
                    if flush {
                        e.button_at(&self.output, fallback(), *x, *y, linux_button(*button), *down)
                    } else {
                        e.button_at_no_flush(&self.output, fallback(), *x, *y, linux_button(*button), *down)
                    }
                })
                .then_some(Ok(())),
            Event::Scroll { dx, dy } => {
                if *dx == 0.0 && *dy == 0.0 {
                    return Some(Ok(()));
                }
                // Event::Scroll is in display pixels; libei scroll takes logical pixels.
                let (sdx, sdy) = ((*dx as f64 / scale) as f32, (*dy as f64 / scale) as f32);
                self.eis
                    .as_ref()
                    .is_some_and(|e| if flush { e.scroll(sdx, sdy) } else { e.scroll_no_flush(sdx, sdy) })
                    .then_some(Ok(()))
            }
            Event::Key { usage, down } => match hid_to_linux(*usage) {
                Some(code) => self
                    .eis
                    .as_ref()
                    .is_some_and(|e| {
                        if flush {
                            e.key(code as u32, *down)
                        } else {
                            e.key_no_flush(code as u32, *down)
                        }
                    })
                    .then_some(Ok(())),
                None => Some(Ok(())),
            },
            Event::Touch { phase, slot, x, y } => {
                let place = (*phase != TouchPhase::Up).then_some((*x, *y));
                self.eis
                    .as_ref()
                    .is_some_and(|e| {
                        if flush {
                            e.touch(&self.output, fallback(), *slot as u32, *phase == TouchPhase::Down, place)
                        } else {
                            e.touch_no_flush(&self.output, fallback(), *slot as u32, *phase == TouchPhase::Down, place)
                        }
                    })
                    .then_some(Ok(()))
            }
            Event::Text(_) => None,
        }
    }

    /// Put one input event into the desktop. `size` is the virtual monitor's size in pixels and
    /// `scale` the scale it is drawn at.
    pub async fn inject(&self, event: &Event, size: (u32, u32), scale: f32) -> Result<()> {
        if let Some(res) = self.try_inject_sync(event, size, scale) {
            return res;
        }
        let portal = &self.portal;
        let s = &self.session;
        let none = HashMap::<&str, Value>::new;
        let scale = if scale > 0.0 { scale as f64 } else { 1.0 };
        let logical = (size.0 as f64 / scale, size.1 as f64 / scale);
        let at = |x: f32, y: f32| (x.clamp(0.0, 1.0) as f64 * logical.0, y.clamp(0.0, 1.0) as f64 * logical.1);
        let g = *self.geometry.lock().unwrap();
        match event {
            Event::PointerTo { x, y } => {
                let (x, y) = at(*x, *y);
                portal.call::<_, _, ()>("NotifyPointerMotionAbsolute", &(s, none(), self.node, x, y)).await?
            }
            Event::PointerBy { dx, dy } => portal.call::<_, _, ()>("NotifyPointerMotion", &(s, none(), *dx as f64, *dy as f64)).await?,
            Event::Display(_) | Event::Pen { .. } | Event::Gamepad { .. } => {}
            Event::Button { button, down } => {
                let code = linux_button(*button) as i32;
                portal.call::<_, _, ()>("NotifyPointerButton", &(s, none(), code, *down as u32)).await?
            }
            Event::ButtonAt { x, y, button, down } => {
                let (x, y) = at(*x, *y);
                portal.call::<_, _, ()>("NotifyPointerMotionAbsolute", &(s, none(), self.node, x, y)).await?;
                let code = linux_button(*button) as i32;
                portal.call::<_, _, ()>("NotifyPointerButton", &(s, none(), code, *down as u32)).await?
            }
            // KDE's portal D-Bus backend turns the vertical axis around (see above).
            Event::Scroll { dx, dy } => portal.call::<_, _, ()>("NotifyPointerAxis", &(s, none(), *dx as f64, -(*dy as f64))).await?,
            Event::Key { usage, down } => {
                if let Some(code) = hid_to_linux(*usage) {
                    portal.call::<_, _, ()>("NotifyKeyboardKeycode", &(s, none(), code as i32, *down as u32)).await?
                }
            }
            Event::Touch { phase, slot, x, y } => {
                // Touches are placed in the whole desktop, not the monitor (and the portal
                // refuses them past 1920 by 1080).
                let (x, y) = at(*x, *y);
                let (x, y) = (x + g.x, y + g.y);
                match phase {
                    TouchPhase::Down => portal.call::<_, _, ()>("NotifyTouchDown", &(s, none(), self.node, *slot as u32, x, y)).await?,
                    TouchPhase::Move => portal.call::<_, _, ()>("NotifyTouchMotion", &(s, none(), self.node, *slot as u32, x, y)).await?,
                    TouchPhase::Up => portal.call::<_, _, ()>("NotifyTouchUp", &(s, none(), *slot as u32)).await?,
                }
            }
            Event::Text(text) => {
                for c in text.chars() {
                    let sym = crate::mutter::keysym(c) as i32;
                    portal.call::<_, _, ()>("NotifyKeyboardKeysym", &(s, none(), sym, 1u32)).await?;
                    portal.call::<_, _, ()>("NotifyKeyboardKeysym", &(s, none(), sym, 0u32)).await?;
                }
            }
        }
        Ok(())
    }

    /// The bus connection and the session, for the clipboard.
    pub(crate) fn session(&self) -> (&Connection, &OwnedObjectPath) {
        (&self.conn, &self.session)
    }

    /// End the session; the virtual monitor goes with it.
    pub async fn close(self) {
        if let Some(e) = self.eis {
            e.close().await;
        }
        if let Ok(s) = Proxy::new(&self.conn, PORTAL, self.session.as_str(), "org.freedesktop.portal.Session").await {
            let _ = s.call::<_, _, ()>("Close", &()).await;
        }
        // The virtual monitor gone before anything else is made: the next session's monitor
        // has the same name, and `wait_for` would take this one, still listed, for it. (A
        // mirrored monitor is the computer's own, and stays.)
        if self.mirrored.is_none() {
            for _ in 0..30 {
                match outputs().await {
                    Ok(list) if list.iter().any(|o| o.name == self.output) => tokio::time::sleep(Duration::from_millis(100)).await,
                    _ => return,
                }
            }
            tracing::warn!(output = %self.output, "the virtual monitor was still listed 3 s after its session was closed");
        }
    }
}

fn kde_backend_name(has_eis: bool) -> &'static str {
    if has_eis { "eis" } else { "kde-portal" }
}

fn dbus_bool_variant(value: &OwnedValue) -> Option<bool> {
    bool::try_from(value).ok()
}

fn dbus_f64_variant(value: &OwnedValue) -> Option<f64> {
    f64::try_from(value).ok()
}

/// Whether `output_name` is the only enabled output in `outputs` and sits at `(0, 0)`.
fn is_single_output_at_origin(outputs: &[Output], output_name: &str) -> bool {
    let enabled_count = outputs.iter().filter(|o| o.enabled).count();
    outputs.iter().find(|o| o.name == output_name).is_some_and(|o| o.enabled && enabled_count == 1 && o.x == 0 && o.y == 0)
}

/// Scan `dir` (normally `/sys/class/input`) for an `event*` node whose `device/uniq` attribute
/// matches `uniq` (trimmed), returning its sysname (e.g. `"event7"`).
pub fn find_input_sysname_by_uniq_in(dir: &Path, uniq: &str) -> Option<String> {
    let uniq = uniq.trim();
    if uniq.is_empty() {
        return None;
    }
    let entries = std::fs::read_dir(dir).ok()?;
    let mut matches: Vec<(u32, String)> = Vec::new();
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else { continue };
        let Some(num) = name
            .strip_prefix("event")
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let uniq_path = entry.path().join("device").join("uniq");
        let Ok(contents) = std::fs::read_to_string(uniq_path) else {
            continue;
        };
        if contents.trim() == uniq {
            matches.push((num, name));
        }
    }
    matches.sort_by_key(|(num, _)| *num);
    matches.into_iter().next().map(|(_, name)| name)
}

/// One monitor as KScreen lists it.
#[derive(Clone, Debug)]
struct Output {
    id: u64,
    name: String,
    enabled: bool,
    x: i32,
    y: i32,
    /// Its size in the desktop's units, turned as it is.
    width: i32,
    height: i32,
    scale: f64,
    priority: u32,
    /// Its mode's size in pixels, not turned.
    pixels: (i32, i32),
    /// Its mode's refresh rate. (KScreen's ids for modes change from one layout to the
    /// next, so a mode is kept as its size and rate.)
    refresh: f64,
    /// Every mode it has: KScreen's id, size in pixels, refresh rate.
    modes: Vec<(String, (i32, i32), f64)>,
    /// Its adaptive sync policy (0 never, 1 always, 2 automatic), if it can have adaptive sync.
    vrr_policy: Option<u64>,
}

impl Output {
    /// What a client mirroring this monitor is told: its size in pixels as turned, its rate
    /// and scale.
    fn mirrored(&self) -> Mirrored {
        let (w, h) = self.pixels;
        let turned = (self.width > self.height) != (w > h) && w != h;
        let (w, h) = if turned { (h, w) } else { (w, h) };
        Mirrored { width: w as u32, height: h as u32, refresh: self.refresh.round().max(1.0) as u32, scale: self.scale as f32 }
    }

    /// The id its mode of this size and rate has now.
    fn mode_id(&self, pixels: (i32, i32), refresh: f64) -> Option<&str> {
        self.modes.iter().filter(|m| m.1 == pixels).min_by(|a, b| (a.2 - refresh).abs().total_cmp(&(b.2 - refresh).abs())).map(|m| m.0.as_str())
    }
}

async fn kscreen(args: &[String]) -> Result<Vec<u8>> {
    let out = tokio::process::Command::new("kscreen-doctor").args(args).output().await.context("run kscreen-doctor (is KScreen installed?)")?;
    // It says what it couldn't do but still exits with success (6.8.3), and says nothing
    // when a change works.
    let said = format!("{}{}", String::from_utf8_lossy(&out.stderr), if args.first().is_some_and(|a| a.starts_with('-')) { String::new() } else { String::from_utf8_lossy(&out.stdout).into_owned() });
    if !out.status.success() || said.lines().any(|l| { let l = l.to_lowercase(); l.contains("not found") || l.contains("failed") || l.contains("error") || l.contains("invalid") || l.contains("unknown") }) {
        bail!("kscreen-doctor {}: {}", args.join(" "), said.trim());
    }
    Ok(out.stdout)
}

async fn outputs() -> Result<Vec<Output>> {
    let json: serde_json::Value = serde_json::from_slice(&kscreen(&["-j".into()]).await?).context("kscreen-doctor's list")?;
    Ok(parse_outputs(&json))
}

/// The monitors in `kscreen-doctor -j`'s list.
fn parse_outputs(json: &serde_json::Value) -> Vec<Output> {
    let mut list = Vec::new();
    for o in json["outputs"].as_array().into_iter().flatten() {
        let mode = o["modes"].as_array().into_iter().flatten().find(|m| m["id"] == o["currentModeId"]);
        let (w, h) = mode.map_or((0, 0), |m| (m["size"]["width"].as_i64().unwrap_or(0), m["size"]["height"].as_i64().unwrap_or(0)));
        let pixels = (w as i32, h as i32);
        let scale = o["scale"].as_f64().unwrap_or(1.0).max(0.1);
        // 2 and 8: turned a quarter (left, right); KScreen's rotation is a bit set.
        let turned = matches!(o["rotation"].as_u64(), Some(2 | 8));
        let (w, h) = if turned { (h, w) } else { (w, h) };
        list.push(Output {
            id: o["id"].as_u64().unwrap_or(0),
            name: o["name"].as_str().unwrap_or_default().to_owned(),
            // (KScreen leaves `enabled` out for virtual screens that are on, 6.8.3.)
            enabled: o["enabled"].as_bool().unwrap_or(true),
            x: o["pos"]["x"].as_i64().unwrap_or(0) as i32,
            y: o["pos"]["y"].as_i64().unwrap_or(0) as i32,
            width: (w as f64 / scale).round() as i32,
            height: (h as f64 / scale).round() as i32,
            scale,
            priority: o["priority"].as_u64().unwrap_or(0) as u32,
            pixels,
            refresh: mode.and_then(|m| m["refreshRate"].as_f64()).unwrap_or(0.0),
            modes: o["modes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|m| Some((m["id"].as_str()?.to_owned(), (m["size"]["width"].as_i64()? as i32, m["size"]["height"].as_i64()? as i32), m["refreshRate"].as_f64()?)))
                .collect(),
            vrr_policy: o["vrrPolicy"].as_u64(),
        });
    }
    list
}

/// What turns adaptive sync on for `output`, where KWin offers it on its virtual monitors (not
/// in 6.8.3 as KDE ships it): KScreen lists a `vrrPolicy` only then, so nothing is asked of a
/// KWin without it. 2 is "automatic".
fn adaptive_sync(output: &Output) -> Option<String> {
    output.vrr_policy.filter(|&p| p != 2).map(|_| format!("output.{}.vrrpolicy.automatic", output.id))
}

/// The computer's main monitor among `list`: the first in KScreen's order (priority 1 is the
/// main one).
fn main_monitor(list: &[Output]) -> Option<&Output> {
    list.iter().filter(|o| o.enabled && !o.name.starts_with("Virtual-virtual-xdp-kde-")).min_by_key(|o| o.priority)
}

/// What a client that asks to mirror would be shown now: the computer's main monitor.
pub async fn mirror_target() -> Result<Mirrored> {
    let list = outputs().await?;
    main_monitor(&list).map(Output::mirrored).context("this computer has no monitor to mirror")
}

/// The monitor called `name`, once KScreen lists it (a moment after the portal made it).
async fn wait_for(name: &str) -> Result<Output> {
    for _ in 0..50 {
        if let Some(o) = outputs().await?.into_iter().find(|o| o.name == name) {
            return Ok(o);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    bail!("the virtual monitor never appeared")
}

/// The id of the monitor's mode of this size whose rate is nearest `refresh` and within 1 Hz
/// of it (a mode made for 120 Hz runs at 119.95).
async fn find_mode(name: &str, width: u32, height: u32, refresh: u32) -> Result<Option<String>> {
    let json: serde_json::Value = serde_json::from_slice(&kscreen(&["-j".into()]).await?).context("kscreen-doctor's list")?;
    let output = json["outputs"].as_array().into_iter().flatten().find(|o| o["name"] == name).context("the virtual monitor went")?;
    let best = output["modes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|m| m["size"]["width"].as_u64() == Some(width as u64) && m["size"]["height"].as_u64() == Some(height as u64))
        .filter_map(|m| Some((m["id"].as_str()?.to_owned(), (m["refreshRate"].as_f64()? - refresh as f64).abs())))
        .filter(|(_, off)| *off < 1.0)
        .min_by(|a, b| a.1.total_cmp(&b.1));
    Ok(best.map(|(id, _)| id))
}

/// One go at [`VirtualDisplay::place`]. `before` is the computer's own screens as they were
/// before ours: they are put back as they were (on, mode, scale, place, order), with ours added,
/// or turned off for [`Placement::Only`].
async fn place_once(name: &str, before: &[Output], placement: Placement, side: Side, scale: f64) -> Result<()> {
    let ours = wait_for(name).await?;
    let list = outputs().await?;
    // Unplugged since? Then they aren't ours to place. (Ids can change; names don't.)
    let rest: Vec<(&Output, &Output)> = before.iter().filter_map(|b| Some((list.iter().find(|o| o.name == b.name)?, b))).collect();
    let (w, h) = ((ours.pixels.0 as f64 / scale).round() as i32, (ours.pixels.1 as f64 / scale).round() as i32);
    let mut args = vec![format!("output.{}.scale.{scale}", ours.id), format!("output.{}.enable", ours.id)];
    if placement == Placement::Only {
        // Every other screen off, whatever turned it on since.
        args.extend(list.iter().filter(|o| o.id != ours.id && o.enabled).map(|o| format!("output.{}.disable", o.id)));
        args.push(format!("output.{}.position.0,0", ours.id));
        args.push(format!("output.{}.priority.1", ours.id));
        return kscreen(&args).await.map(|_| ());
    }
    let (x, y) = match rest.first() {
        None => (0, 0),
        Some((_, first)) => {
            // Beside the rest, level with the outermost one on that side.
            let others = || rest.iter().map(|(_, o)| *o);
            let right = others().max_by_key(|o| o.x + o.width).unwrap_or(first);
            let left = others().min_by_key(|o| o.x).unwrap_or(first);
            let top = others().min_by_key(|o| o.y).unwrap_or(first);
            let bottom = others().max_by_key(|o| o.y + o.height).unwrap_or(first);
            match side {
                Side::Right => (right.x + right.width, right.y),
                Side::Left => (left.x - w, left.y),
                Side::Above => (top.x, top.y - h),
                Side::Below => (bottom.x, bottom.y + bottom.height),
            }
        }
    };
    // KWin refuses a screen at a negative place: with ours to the left or above, everything
    // moves over by its size.
    let (dx, dy) = (rest.iter().map(|(_, o)| o.x).chain([x]).min().unwrap_or(0).min(0), rest.iter().map(|(_, o)| o.y).chain([y]).min().unwrap_or(0).min(0));
    args.push(format!("output.{}.position.{},{}", ours.id, x - dx, y - dy));
    for (now, o) in &rest {
        let id = now.id;
        args.push(format!("output.{id}.enable"));
        if let Some(mode) = now.mode_id(o.pixels, o.refresh) {
            args.push(format!("output.{id}.mode.{mode}"));
        }
        args.push(format!("output.{id}.scale.{}", o.scale));
        args.push(format!("output.{id}.position.{},{}", o.x - dx, o.y - dy));
    }
    // Priority 1 is the main display; the others keep their order behind it, or ahead of
    // ours when ours only sits beside them.
    let mut others = rest.clone();
    others.sort_by_key(|(_, o)| o.priority);
    let ours_first = placement == Placement::Main;
    for (i, (now, _)) in others.iter().enumerate() {
        args.push(format!("output.{}.priority.{}", now.id, i + 1 + ours_first as usize));
    }
    args.push(format!("output.{}.priority.{}", ours.id, if ours_first { 1 } else { others.len() + 1 }));
    kscreen(&args).await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_sync_only_where_kscreen_offers_it() {
        // Trimmed from `kscreen-doctor -j` (6.8.3): KScreen lists `vrrPolicy` only for a
        // monitor that can have adaptive sync.
        let json = serde_json::json!({ "outputs": [
            { "id": 1, "name": "HDMI-A-1", "scale": 1, "currentModeId": "1", "modes": [] },
            { "id": 2, "name": "Virtual-virtual-xdp-kde-dev.remoteman.Host", "scale": 1, "currentModeId": "3", "vrrPolicy": 0,
              "modes": [{ "id": "3", "refreshRate": 239.91, "size": { "width": 3440, "height": 1440 } }] },
            { "id": 3, "name": "DP-1", "scale": 1, "currentModeId": "1", "vrrPolicy": 2, "modes": [] },
        ]});
        let list = parse_outputs(&json);
        assert_eq!(list.iter().map(|o| o.vrr_policy).collect::<Vec<_>>(), [None, Some(0), Some(2)]);
        assert_eq!(list[1].pixels, (3440, 1440));
        assert_eq!(adaptive_sync(&list[0]), None);
        assert_eq!(adaptive_sync(&list[1]).as_deref(), Some("output.2.vrrpolicy.automatic"));
        // Already automatic: nothing to change.
        assert_eq!(adaptive_sync(&list[2]), None);
    }

    #[test]
    fn linux_button_maps_all_buttons() {
        assert_eq!(linux_button(Button::Left), 0x110);
        assert_eq!(linux_button(Button::Right), 0x111);
        assert_eq!(linux_button(Button::Middle), 0x112);
        assert_eq!(linux_button(Button::Back), 0x113);
        assert_eq!(linux_button(Button::Forward), 0x114);
    }

    #[test]
    fn kde_backend_name_matches_eis_availability() {
        assert_eq!(kde_backend_name(true), "eis");
        assert_eq!(kde_backend_name(false), "kde-portal");
    }

    #[test]
    fn single_output_at_origin_checks_enabled_count_and_origin() {
        let virt = "Virtual-virtual-xdp-kde-dev.remoteman.Host";

        // Sole enabled output at (0, 0) while physical monitor is disabled: true.
        let only_at_origin = parse_outputs(&serde_json::json!({ "outputs": [
            { "id": 1, "name": "HDMI-A-1", "enabled": false, "pos": { "x": 0, "y": 0 }, "scale": 1, "currentModeId": "1", "modes": [] },
            { "id": 2, "name": virt, "enabled": true, "pos": { "x": 0, "y": 0 }, "scale": 1.5, "currentModeId": "1", "modes": [] },
        ]}));
        assert!(is_single_output_at_origin(&only_at_origin, virt));

        // Two enabled outputs even when ours is at (0, 0): false.
        let two_enabled = parse_outputs(&serde_json::json!({ "outputs": [
            { "id": 1, "name": "HDMI-A-1", "enabled": true, "pos": { "x": 1920, "y": 0 }, "scale": 1, "currentModeId": "1", "modes": [] },
            { "id": 2, "name": virt, "enabled": true, "pos": { "x": 0, "y": 0 }, "scale": 1, "currentModeId": "1", "modes": [] },
        ]}));
        assert!(!is_single_output_at_origin(&two_enabled, virt));

        // Single enabled output shifted off origin: false.
        let shifted_x = parse_outputs(&serde_json::json!({ "outputs": [
            { "id": 2, "name": virt, "enabled": true, "pos": { "x": 1920, "y": 0 }, "scale": 1, "currentModeId": "1", "modes": [] },
        ]}));
        assert!(!is_single_output_at_origin(&shifted_x, virt));

        let shifted_y = parse_outputs(&serde_json::json!({ "outputs": [
            { "id": 2, "name": virt, "enabled": true, "pos": { "x": 0, "y": 1080 }, "scale": 1, "currentModeId": "1", "modes": [] },
        ]}));
        assert!(!is_single_output_at_origin(&shifted_y, virt));

        // Target disabled while another monitor is enabled: false.
        let target_disabled = parse_outputs(&serde_json::json!({ "outputs": [
            { "id": 1, "name": "HDMI-A-1", "enabled": true, "pos": { "x": 0, "y": 0 }, "scale": 1, "currentModeId": "1", "modes": [] },
            { "id": 2, "name": virt, "enabled": false, "pos": { "x": 0, "y": 0 }, "scale": 1, "currentModeId": "1", "modes": [] },
        ]}));
        assert!(!is_single_output_at_origin(&target_disabled, virt));

        // Missing target or empty list: false.
        assert!(!is_single_output_at_origin(&only_at_origin, "DP-99"));
        assert!(!is_single_output_at_origin(&[], virt));
    }

    #[test]
    fn dbus_bool_variant_extracts_only_booleans() {
        assert_eq!(dbus_bool_variant(&OwnedValue::from(true)), Some(true));
        assert_eq!(dbus_bool_variant(&OwnedValue::from(false)), Some(false));
        assert_eq!(dbus_bool_variant(&OwnedValue::from(1u32)), None);
        assert_eq!(dbus_bool_variant(&OwnedValue::try_from(Value::from("true")).unwrap()), None);
        assert_eq!(dbus_f64_variant(&OwnedValue::from(0.0f64)), Some(0.0));
        assert_eq!(dbus_f64_variant(&OwnedValue::from(-0.25f64)), Some(-0.25));
        assert_eq!(dbus_f64_variant(&OwnedValue::from(true)), None);
    }

    #[test]
    fn find_input_sysname_by_uniq_scans_temp_sysfs_dir() {
        let base = std::env::temp_dir().join(format!("remoteman-kde-sysfs-test-{}-{}", std::process::id(), token()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let write_node = |node: &str, uniq: Option<&str>| {
            let dev = base.join(node).join("device");
            std::fs::create_dir_all(&dev).unwrap();
            if let Some(u) = uniq {
                std::fs::write(dev.join("uniq"), u).unwrap();
            }
        };

        // Non-event nodes and malformed names must be ignored even if their uniq matches.
        write_node("input0", Some("rm-uhid-s1-abs-pointer\n"));
        write_node("mouse0", Some("rm-uhid-s1-abs-pointer\n"));
        write_node("event", Some("rm-uhid-s1-abs-pointer\n"));
        write_node("event+1", Some("rm-uhid-s1-abs-pointer\n"));
        write_node("eventfoo", Some("rm-uhid-s1-abs-pointer\n"));
        // Event nodes with missing, empty, or different uniq.
        write_node("event0", None);
        write_node("event1", Some("\n"));
        write_node("event3", Some("rm-uhid-s1-mouse\n"));
        // Matching nodes (verify numeric sorting picks event2 before event12).
        write_node("event12", Some("rm-uhid-s1-abs-pointer\n"));
        write_node("event2", Some("  rm-uhid-s1-abs-pointer \n"));

        assert_eq!(find_input_sysname_by_uniq_in(&base, "rm-uhid-s1-abs-pointer").as_deref(), Some("event2"));
        assert_eq!(find_input_sysname_by_uniq_in(&base, "rm-uhid-s1-mouse").as_deref(), Some("event3"));
        assert_eq!(find_input_sysname_by_uniq_in(&base, "rm-uhid-missing"), None);
        // Empty or whitespace uniq never matches empty sysfs uniq files.
        assert_eq!(find_input_sysname_by_uniq_in(&base, ""), None);
        assert_eq!(find_input_sysname_by_uniq_in(&base, "   "), None);
        // Non-existent directory returns None cleanly.
        assert_eq!(find_input_sysname_by_uniq_in(&base.join("missing"), "rm-uhid-s1-mouse"), None);

        let _ = std::fs::remove_dir_all(&base);
    }
}
