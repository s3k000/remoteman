//! What kind of desktop session this process serves, from logind, and ending it. A login
//! screen's session is treated differently from a user's: it shares no clipboard, takes no
//! files, and a headless one is logged out when its client has gone (GDM leaves that to
//! whoever asked for it).

use std::collections::HashMap;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use futures_util::StreamExt;
use zbus::proxy::{Builder as ProxyBuilder, CacheProperties};
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};
use zbus::{Connection, Proxy};

const LOGIND: &str = "org.freedesktop.login1";
const SESSION_IFACE: &str = "org.freedesktop.login1.Session";
const PROPERTIES_IFACE: &str = "org.freedesktop.DBus.Properties";
const WATCH_SAFETY_POLL_INTERVAL: Duration = Duration::from_secs(2);
const PROPERTY_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// The graphical session of the user this process runs as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionKind {
    /// `greeter` for a login screen, `user` for someone's session.
    pub class: String,
    /// Made for a remote client (GDM's headless displays are), not for a seat's own screens.
    pub remote: bool,
}

impl SessionKind {
    pub fn is_login_screen(&self) -> bool {
        self.class == "greeter"
    }
}

/// Ask logind about this user's main session. A program started by the user's systemd, as the
/// agent is, belongs to no session of its own, so it is the user's "display" session that is
/// asked about.
pub async fn session_kind() -> Result<SessionKind> {
    let system = Connection::system().await.context("the system bus")?;
    let session = own_session(&system).await?;
    Ok(SessionKind { class: session.get_property("Class").await?, remote: session.get_property("Remote").await? })
}

/// This user's graphical session, as logind knows it. The user is found by number, not as
/// `user/self`: logind knows "self" by the caller's place in the user's slice, and an agent
/// that a system unit runs for greetd's login screen has none (greetd.rs in remoteman-daemon).
async fn own_session(system: &Connection) -> Result<Proxy<'static>> {
    let manager = Proxy::new(system, LOGIND, "/org/freedesktop/login1", "org.freedesktop.login1.Manager").await?;
    // SAFETY: no arguments, can't fail.
    let uid = unsafe { libc::geteuid() };
    let user: OwnedObjectPath = manager.call("GetUser", &(uid,)).await.context("this user isn't logged in")?;
    let user = Proxy::new(system, LOGIND, user, "org.freedesktop.login1.User").await?;
    let (_id, path): (String, OwnedObjectPath) = user.get_property("Display").await.context("this user has no graphical session")?;
    Ok(Proxy::new(system, LOGIND, path, "org.freedesktop.login1.Session").await?)
}

/// Whether this user's session is locked (as its desktop last told logind).
pub async fn locked() -> Result<bool> {
    let system = Connection::system().await.context("the system bus")?;
    Ok(own_session(&system).await?.get_property("LockedHint").await?)
}

/// Pure check whether a logind session snapshot represents an unavailable session (locked,
/// inactive/VT-switched, closing, or otherwise not `"active"`).
pub fn is_session_unavailable(locked_hint: bool, active: bool, state: &str) -> bool {
    locked_hint || !active || state != "active"
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SessionState {
    locked_hint: bool,
    active: bool,
    state: String,
}

impl SessionState {
    fn is_unavailable(&self) -> bool {
        is_session_unavailable(self.locked_hint, self.active, &self.state)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PropUpdate {
    Ignored,
    Updated,
    NeedRefresh,
}

fn apply_properties_changed(
    session: &mut SessionState,
    iface: &str,
    changed: &HashMap<String, OwnedValue>,
    invalidated: &[String],
) -> PropUpdate {
    if iface != SESSION_IFACE {
        return PropUpdate::Ignored;
    }
    let mut saw_relevant = false;
    let mut need_refresh = false;

    if let Some(val) = changed.get("LockedHint") {
        saw_relevant = true;
        match &**val {
            Value::Bool(locked) => session.locked_hint = *locked,
            _ => need_refresh = true,
        }
    } else if invalidated.iter().any(|name| name == "LockedHint") {
        saw_relevant = true;
        need_refresh = true;
    }

    if let Some(val) = changed.get("Active") {
        saw_relevant = true;
        match &**val {
            Value::Bool(active) => session.active = *active,
            _ => need_refresh = true,
        }
    } else if invalidated.iter().any(|name| name == "Active") {
        saw_relevant = true;
        need_refresh = true;
    }

    if let Some(val) = changed.get("State") {
        saw_relevant = true;
        match &**val {
            Value::Str(state) => session.state = state.as_str().to_owned(),
            _ => need_refresh = true,
        }
    } else if invalidated.iter().any(|name| name == "State") {
        saw_relevant = true;
        need_refresh = true;
    }

    if !saw_relevant {
        PropUpdate::Ignored
    } else if need_refresh {
        PropUpdate::NeedRefresh
    } else {
        PropUpdate::Updated
    }
}

async fn uncached_proxy(system: &Connection, path: OwnedObjectPath, interface: &'static str) -> Result<Proxy<'static>> {
    Ok(ProxyBuilder::<Proxy<'static>>::new(system)
        .destination(LOGIND)?
        .path(path)?
        .interface(interface)?
        .cache_properties(CacheProperties::No)
        .build()
        .await?)
}

async fn resolve_session_path(system: &Connection) -> Result<OwnedObjectPath> {
    let manager = uncached_proxy(system, OwnedObjectPath::try_from("/org/freedesktop/login1")?, "org.freedesktop.login1.Manager").await?;

    if let Ok(path) = manager.call::<_, _, OwnedObjectPath>("GetSessionByPID", &(std::process::id(),)).await
        && path.as_str() != "/"
    {
        return Ok(path);
    }

    if let Ok(id) = std::env::var("XDG_SESSION_ID") {
        let id = id.trim();
        if !id.is_empty()
            && let Ok(path) = manager.call::<_, _, OwnedObjectPath>("GetSession", &(id,)).await
            && path.as_str() != "/"
        {
            return Ok(path);
        }
    }

    // Fallback for agents started by `systemd --user` (outside a session scope and without
    // XDG_SESSION_ID): ask logind for this user's graphical display session.
    // SAFETY: no arguments, can't fail.
    let uid = unsafe { libc::geteuid() };
    let user_path: OwnedObjectPath = manager.call("GetUser", &(uid,)).await.context("this user isn't logged in")?;
    let user = uncached_proxy(system, user_path, "org.freedesktop.login1.User").await?;
    let (id, path): (String, OwnedObjectPath) = user.get_property("Display").await.context("this user has no graphical session")?;
    if id.is_empty() || path.as_str() == "/" {
        bail!("this user has no graphical session");
    }
    Ok(path)
}

async fn read_session_state(session: &Proxy<'_>) -> Result<SessionState> {
    tokio::time::timeout(PROPERTY_READ_TIMEOUT, async {
        let locked_hint: bool = session.get_property("LockedHint").await.context("read logind LockedHint")?;
        let active: bool = session.get_property("Active").await.context("read logind Active")?;
        let state: String = session.get_property("State").await.context("read logind State")?;
        Ok(SessionState { locked_hint, active, state })
    })
    .await
    .context("timed out reading logind session state")?
}

/// Whether this desktop session is unavailable for input (locked, VT-switched away, closing,
/// or otherwise not `"active"`).
///
/// Any D-Bus error returns `Err` so callers can fail closed (treating the session as
/// unavailable).
pub async fn session_unavailable() -> Result<bool> {
    let system = Connection::system().await.context("the system bus")?;
    let path = resolve_session_path(&system).await?;
    let session = uncached_proxy(&system, path, SESSION_IFACE).await?;
    Ok(read_session_state(&session).await?.is_unavailable())
}

/// Watch the current logind session on one persistent system D-Bus connection, calling
/// `on_change(true)` whenever the session is unavailable (locked, VT-switched away, closing,
/// or not `"active"`) and `on_change(false)` when it is active and unlocked.
///
/// Calls `on_change` immediately with the initial state, then reacts to
/// `org.freedesktop.DBus.Properties::PropertiesChanged` signals alongside a 2 s safety poll on
/// the same connection. If the bus disconnects or the session disappears (`UnknownObject`),
/// calls `on_change(true)` (fail-closed) and returns `Err` so the caller can retry cleanly.
pub async fn watch_session_unavailable(on_change: impl Fn(bool) + Send + Sync + 'static) -> Result<()> {
    let result = watch_session_unavailable_inner(&on_change).await;
    if result.is_err() {
        on_change(true);
    }
    result
}

async fn watch_session_unavailable_inner(on_change: &(impl Fn(bool) + Send + Sync)) -> Result<()> {
    let system = Connection::system().await.context("the system bus")?;
    let path = resolve_session_path(&system).await?;
    let session = uncached_proxy(&system, path.clone(), SESSION_IFACE).await?;
    let props = uncached_proxy(&system, path, PROPERTIES_IFACE).await?;
    let mut signals = props.receive_signal("PropertiesChanged").await.context("subscribe to logind PropertiesChanged")?;

    let mut state = read_session_state(&session).await?;
    let mut last_unavailable = state.is_unavailable();
    on_change(last_unavailable);

    let mut poll = tokio::time::interval_at(
        tokio::time::Instant::now() + WATCH_SAFETY_POLL_INTERVAL,
        WATCH_SAFETY_POLL_INTERVAL,
    );
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            maybe_msg = signals.next() => {
                let Some(msg) = maybe_msg else {
                    bail!("system D-Bus connection closed while watching logind session");
                };
                let (iface, changed, invalidated): (String, HashMap<String, OwnedValue>, Vec<String>) =
                    msg.body().deserialize().context("decode logind PropertiesChanged signal")?;
                match apply_properties_changed(&mut state, &iface, &changed, &invalidated) {
                    PropUpdate::Ignored => continue,
                    PropUpdate::Updated => {}
                    PropUpdate::NeedRefresh => {
                        state = read_session_state(&session).await?;
                    }
                }
                let unavailable = state.is_unavailable();
                if unavailable != last_unavailable {
                    last_unavailable = unavailable;
                    on_change(unavailable);
                }
            }
            _ = poll.tick() => {
                state = read_session_state(&session).await?;
                let unavailable = state.is_unavailable();
                if unavailable != last_unavailable {
                    last_unavailable = unavailable;
                    on_change(unavailable);
                }
            }
        }
    }
}

/// Lock this user's session, or unlock it: logind passes the request to the desktop, which
/// does it (a user may ask this of their own session; nobody else's). Unlocking waits, for a
/// few seconds at most, until the desktop says it is unlocked, and fails if it doesn't.
pub async fn set_locked(lock: bool) -> Result<()> {
    let system = Connection::system().await.context("the system bus")?;
    let session = own_session(&system).await?;
    session.call::<_, _, ()>(if lock { "Lock" } else { "Unlock" }, &()).await.context(if lock { "ask for the session to be locked" } else { "ask for the session to be unlocked" })?;
    if !lock {
        for _ in 0..40 {
            if !session.get_property::<bool>("LockedHint").await.unwrap_or(true) {
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        anyhow::bail!("the desktop stayed locked");
    }
    Ok(())
}

/// End this desktop session, with no questions asked on screen.
pub async fn log_out() -> Result<()> {
    let bus = Connection::session().await.context("session bus")?;
    let manager = Proxy::new(&bus, "org.gnome.SessionManager", "/org/gnome/SessionManager", "org.gnome.SessionManager").await?;
    // 1: no confirmation.
    manager.call::<_, _, ()>("Logout", &(1u32,)).await.context("ask the session to end")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_unavailable_covers_lock_vt_switch_closing_online_and_active() {
        // Active and unlocked session is available.
        assert!(!is_session_unavailable(false, true, "active"));

        // Locked session is unavailable.
        assert!(is_session_unavailable(true, true, "active"));

        // VT-switched away (active=false) is unavailable even when unlocked.
        assert!(is_session_unavailable(false, false, "active"));

        // Closing session is unavailable.
        assert!(is_session_unavailable(false, true, "closing"));

        // Online/inactive session is unavailable.
        assert!(is_session_unavailable(false, true, "online"));
        assert!(is_session_unavailable(false, false, "online"));

        // Unknown/empty states fail closed.
        assert!(is_session_unavailable(false, true, ""));
        assert!(is_session_unavailable(false, true, "opening"));
        assert!(is_session_unavailable(true, false, "closing"));
    }

    #[test]
    fn apply_properties_changed_tracks_relevant_changes_and_invalidations() {
        let mut s = SessionState {
            locked_hint: false,
            active: true,
            state: "active".into(),
        };

        // Unrelated interface is ignored.
        let mut changed = HashMap::new();
        changed.insert("LockedHint".into(), OwnedValue::from(true));
        assert_eq!(apply_properties_changed(&mut s, "org.freedesktop.login1.User", &changed, &[]), PropUpdate::Ignored);
        assert!(!s.is_unavailable());

        // Unrelated property on the Session interface is ignored.
        let mut idle = HashMap::new();
        idle.insert("IdleHint".into(), OwnedValue::from(true));
        assert_eq!(apply_properties_changed(&mut s, SESSION_IFACE, &idle, &[]), PropUpdate::Ignored);
        assert!(!s.is_unavailable());

        // LockedHint toggled to true -> unavailable immediately.
        assert_eq!(apply_properties_changed(&mut s, SESSION_IFACE, &changed, &[]), PropUpdate::Updated);
        assert!(s.locked_hint);
        assert!(s.is_unavailable());

        // Unlocked again -> available.
        changed.insert("LockedHint".into(), OwnedValue::from(false));
        assert_eq!(apply_properties_changed(&mut s, SESSION_IFACE, &changed, &[]), PropUpdate::Updated);
        assert!(!s.is_unavailable());

        // VT switch (Active=false) -> unavailable.
        let mut vt = HashMap::new();
        vt.insert("Active".into(), OwnedValue::from(false));
        assert_eq!(apply_properties_changed(&mut s, SESSION_IFACE, &vt, &[]), PropUpdate::Updated);
        assert!(s.is_unavailable());

        // Return to VT (Active=true) -> available.
        vt.insert("Active".into(), OwnedValue::from(true));
        assert_eq!(apply_properties_changed(&mut s, SESSION_IFACE, &vt, &[]), PropUpdate::Updated);
        assert!(!s.is_unavailable());

        // State=closing and State=online -> unavailable.
        let mut closing = HashMap::new();
        closing.insert("State".into(), OwnedValue::try_from(Value::from("closing")).unwrap());
        assert_eq!(apply_properties_changed(&mut s, SESSION_IFACE, &closing, &[]), PropUpdate::Updated);
        assert!(s.is_unavailable());

        closing.insert("State".into(), OwnedValue::try_from(Value::from("online")).unwrap());
        assert_eq!(apply_properties_changed(&mut s, SESSION_IFACE, &closing, &[]), PropUpdate::Updated);
        assert!(s.is_unavailable());

        closing.insert("State".into(), OwnedValue::try_from(Value::from("active")).unwrap());
        assert_eq!(apply_properties_changed(&mut s, SESSION_IFACE, &closing, &[]), PropUpdate::Updated);
        assert!(!s.is_unavailable());

        // Invalidated properties trigger a refresh on the persistent connection.
        let empty = HashMap::new();
        assert_eq!(apply_properties_changed(&mut s, SESSION_IFACE, &empty, &["Active".into()]), PropUpdate::NeedRefresh);
        assert_eq!(apply_properties_changed(&mut s, SESSION_IFACE, &empty, &["State".into()]), PropUpdate::NeedRefresh);
        assert_eq!(apply_properties_changed(&mut s, SESSION_IFACE, &empty, &["LockedHint".into()]), PropUpdate::NeedRefresh);
        assert_eq!(apply_properties_changed(&mut s, SESSION_IFACE, &empty, &["IdleHint".into()]), PropUpdate::Ignored);

        // Unexpected value type falls back to refreshing cleanly.
        let mut wrong_type = HashMap::new();
        wrong_type.insert("LockedHint".into(), OwnedValue::from(1u32));
        assert_eq!(apply_properties_changed(&mut s, SESSION_IFACE, &wrong_type, &[]), PropUpdate::NeedRefresh);
    }

    #[test]
    fn watch_session_unavailable_future_is_send_static() {
        fn assert_send_static<F: std::future::Future<Output = Result<()>> + Send + 'static>(_: F) {}
        let _ = || assert_send_static(watch_session_unavailable(|_| {}));
    }
}
