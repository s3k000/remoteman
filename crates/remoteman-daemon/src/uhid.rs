//! Privilege-separated `/dev/uhid` file descriptor brokerage policy and opener.
//!
//! `/dev/uhid` remains `0600 root:root` so unauthorized local users, greeter accounts, and
//! background services cannot open it directly. Only `remotemand` opens `/dev/uhid`, and only
//! after verifying that the requesting agent is an explicitly authorized (`--user` owner, daemon
//! `euid`, or `--users`-listed) active, unlocked `seat0` graphical session agent whose connected
//! client holds `"input"` permission (never a greeter, idle/waiting agent, foreign user, or
//! view-only client).
//!
//! Trust model: once authorized, the session agent receives raw `/dev/uhid` file descriptors
//! (equivalent in privilege to per-owner `uaccess` on `/dev/uhid`). Lock, greeter, and input
//! permission gates are enforced daemon-side at grant time, while mid-session revocation
//! (`ToAgent::RevokeInput`) and lock-screen teardown are cooperative with the trusted user agent.
//! Each requested [`DeviceRole`] gets a fresh independent `/dev/uhid` open file description
//! (never `dup`'d), delivered over the main Unix socket via `SCM_RIGHTS` and immediately closed
//! in the daemon.

use std::collections::VecDeque;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use remoteman_core::relay::MAX_UHID_FDS;
use remoteman_uhid::DeviceRole;

use crate::users::may_serve;

/// Rolling time window over which `/dev/uhid` FD grants are counted.
pub const GRANT_WINDOW: Duration = Duration::from_secs(600);

/// Maximum number of `/dev/uhid` FD grants allowed within any rolling [`GRANT_WINDOW`].
///
/// Supports long-lived remote sessions across repeated lock/unlock or suspend/resume cycles while
/// bounding descriptor churn from a misbehaving agent.
pub const MAX_GRANTS_PER_WINDOW: usize = 16;

/// Prune grant timestamps that have aged out of [`GRANT_WINDOW`] relative to `now`.
pub fn prune_grant_times(times: &mut VecDeque<Instant>, now: Instant) {
    while let Some(&oldest) = times.front() {
        if now.saturating_duration_since(oldest) >= GRANT_WINDOW {
            times.pop_front();
        } else {
            break;
        }
    }
}

/// Denial reason returned when `logind` does not confirm an active, unlocked local graphical
/// user session on `seat0` for the requesting agent's UID.
pub const ERR_NO_ACTIVE_UNLOCKED_SEAT0: &str = "no active unlocked graphical session on seat0";

/// Inputs evaluated by [`check_policy`] before `remotemand` opens `/dev/uhid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantCheck {
    /// Whether the requesting agent advertised `relay::UHID_IPC` (`relay_uhid_v1`) in `Hello`.
    pub has_uhid_ipc: bool,
    /// Whether the requesting agent is currently serving the connected client (`st.current == Some(id)`).
    pub is_current_agent: bool,
    /// Whether a client is currently connected.
    pub has_client: bool,
    /// Whether the connected client is currently on a login screen (GDM, Plasma Login, or greetd).
    pub on_login_screen: bool,
    /// Owner UID of the connected client's paired device (`None` when daemon runs without `--user`).
    pub client_user: Option<u32>,
    /// Kernel-authenticated UID (`SO_PEERCRED`) of the requesting agent.
    pub agent_uid: u32,
    /// Configured Plasma Login / greetd greeter UID, if any.
    pub greeter_uid: Option<u32>,
    /// Whether `agent_uid` is explicitly authorized for UHID brokerage (`owner`, `euid`, or `--users`).
    pub is_authorized_uhid_user: bool,
    /// Whether `logind` confirms `agent_uid` owns an active, unlocked local graphical session on `seat0`.
    pub active_unlocked_seat0_session: bool,
    /// Whether the connected client currently holds `"input"` permission.
    pub input_permitted: bool,
    /// Requested `DeviceRole` bitmask.
    pub roles: u8,
    /// Number of UHID grants already issued within the active [`GRANT_WINDOW`].
    pub grants_in_window: usize,
}

/// Whether `agent_uid` is explicitly authorized for `/dev/uhid` brokerage.
///
/// Never uses `users::is_person` so arbitrary local shell accounts on the `0o666` agent socket
/// cannot obtain privileged `/dev/uhid` descriptors. When the daemon has no configured `--user`
/// owner and the connected device has no `client_user` binding, only the daemon's own `euid` is
/// authorized (rejecting arbitrary local UIDs in unowned root mode).
pub fn is_authorized_uhid_user(
    agent_uid: u32,
    owner: Option<u32>,
    client_user: Option<u32>,
    euid: u32,
    people: &[u32],
) -> bool {
    if owner.is_none() && client_user.is_none() {
        return agent_uid == euid;
    }
    owner == Some(agent_uid) || agent_uid == euid || people.contains(&agent_uid)
}

/// Snapshot of `org.freedesktop.login1.Session` properties checked for `/dev/uhid` eligibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogindSessionInfo {
    pub uid: u32,
    pub seat: String,
    pub class: String,
    pub session_type: String,
    pub state: String,
    pub active: bool,
    pub remote: bool,
    pub locked_hint: bool,
}

/// Pure check whether `session` is an active, unlocked, non-remote graphical user session on
/// `seat0` belonging to `uid`.
pub fn is_active_unlocked_seat0_session(uid: u32, session: &LogindSessionInfo) -> bool {
    session.uid == uid
        && session.seat == "seat0"
        && session.class == "user"
        && matches!(session.session_type.as_str(), "wayland" | "x11")
        && session.state == "active"
        && session.active
        && !session.remote
        && !session.locked_hint
}

#[cfg(target_os = "linux")]
static SYSTEM_BUS: std::sync::OnceLock<tokio::sync::Mutex<Option<(u64, zbus::Connection)>>> =
    std::sync::OnceLock::new();

#[cfg(target_os = "linux")]
async fn cached_system_bus() -> zbus::Result<(u64, zbus::Connection, bool)> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT_EPOCH: AtomicU64 = AtomicU64::new(1);

    let slot = SYSTEM_BUS.get_or_init(|| tokio::sync::Mutex::new(None));
    let mut guard = slot.lock().await;
    if let Some((epoch, conn)) = guard.as_ref() {
        return Ok((*epoch, conn.clone(), true));
    }
    let conn = zbus::Connection::system().await?;
    let epoch = NEXT_EPOCH.fetch_add(1, Ordering::Relaxed);
    *guard = Some((epoch, conn.clone()));
    Ok((epoch, conn, false))
}

#[cfg(target_os = "linux")]
async fn invalidate_system_bus(failed_epoch: u64) {
    if let Some(slot) = SYSTEM_BUS.get() {
        let mut guard = slot.lock().await;
        if guard.as_ref().is_some_and(|(epoch, _)| *epoch == failed_epoch) {
            *guard = None;
        }
    }
}

/// Verify daemon-side via `org.freedesktop.login1` that `uid` currently owns an active,
/// unlocked, non-remote graphical user session (`wayland` or `x11`) on `seat0`.
///
/// Reuses a cached system D-Bus connection across grant requests and reconnects once on D-Bus
/// transport/call errors.
#[cfg(target_os = "linux")]
pub async fn verify_active_unlocked_seat0_session(uid: u32) -> Result<(), &'static str> {
    use std::sync::atomic::{AtomicU64, Ordering};
    use zbus::zvariant::OwnedObjectPath;
    use zbus::Proxy;

    const LOGIND: &str = "org.freedesktop.login1";
    const QUERY_TIMEOUT: Duration = Duration::from_secs(2);

    async fn query_once(system: &zbus::Connection, uid: u32) -> Result<bool, zbus::Error> {
        let manager = Proxy::new(
            system,
            LOGIND,
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
        )
        .await?;
        let list: Vec<(String, u32, String, String, OwnedObjectPath)> =
            manager.call("ListSessions", &()).await?;
        for (_id, session_uid, _user, seat, path) in list {
            if session_uid != uid || seat != "seat0" {
                continue;
            }
            let Ok(session) = Proxy::new(system, LOGIND, path, "org.freedesktop.login1.Session").await else {
                continue;
            };
            let info = LogindSessionInfo {
                uid: session_uid,
                seat,
                class: session.get_property("Class").await.unwrap_or_default(),
                session_type: session.get_property("Type").await.unwrap_or_default(),
                state: session.get_property("State").await.unwrap_or_default(),
                active: session.get_property("Active").await.unwrap_or(false),
                remote: session.get_property("Remote").await.unwrap_or(true),
                locked_hint: session.get_property("LockedHint").await.unwrap_or(true),
            };
            if is_active_unlocked_seat0_session(uid, &info) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    let used_epoch = AtomicU64::new(0);
    let query = async {
        for attempt in 0..2 {
            let (epoch, system, was_cached) = match cached_system_bus().await {
                Ok(conn) => conn,
                Err(err) => {
                    tracing::warn!(uid, "failed to connect to system D-Bus for logind seat0 check: {err}");
                    return Err(ERR_NO_ACTIVE_UNLOCKED_SEAT0);
                }
            };
            used_epoch.store(epoch, Ordering::Relaxed);
            match query_once(&system, uid).await {
                Ok(true) => return Ok(()),
                Ok(false) => return Err(ERR_NO_ACTIVE_UNLOCKED_SEAT0),
                Err(err) => {
                    invalidate_system_bus(epoch).await;
                    if attempt == 0 && was_cached {
                        tracing::debug!(uid, "cached system D-Bus connection failed ({err}); reconnecting");
                        continue;
                    }
                    tracing::warn!(uid, "logind seat0 verification failed: {err}");
                    return Err(ERR_NO_ACTIVE_UNLOCKED_SEAT0);
                }
            }
        }
        Err(ERR_NO_ACTIVE_UNLOCKED_SEAT0)
    };

    match tokio::time::timeout(QUERY_TIMEOUT, query).await {
        Ok(res) => res,
        Err(_) => {
            let epoch = used_epoch.load(Ordering::Relaxed);
            if epoch != 0 {
                invalidate_system_bus(epoch).await;
            }
            tracing::warn!(uid, "timed out waiting for logind seat0 session verification");
            Err(ERR_NO_ACTIVE_UNLOCKED_SEAT0)
        }
    }
}

/// Non-Linux stub (always fails closed).
#[cfg(not(target_os = "linux"))]
pub async fn verify_active_unlocked_seat0_session(_uid: u32) -> Result<(), &'static str> {
    Err(ERR_NO_ACTIVE_UNLOCKED_SEAT0)
}

/// Pure security policy check for a `ToDaemon::RequestUhid` request.
///
/// Returns the number of `/dev/uhid` file descriptors to open (`1..=MAX_UHID_FDS`) when all
/// gates pass, or a static denial reason string when any gate rejects the request.
pub fn check_policy(check: &GrantCheck) -> Result<usize, &'static str> {
    if !check.has_uhid_ipc {
        return Err("agent did not advertise relay_uhid_v1");
    }
    if !check.is_current_agent {
        return Err("agent is not currently serving the client");
    }
    if !check.has_client {
        return Err("no client is connected");
    }
    if check.on_login_screen {
        return Err("uhid is disabled on the login screen");
    }
    if !may_serve(check.client_user, check.agent_uid, false) {
        return Err("agent user does not match the connected device's user");
    }
    if check.greeter_uid == Some(check.agent_uid) {
        return Err("uhid is disabled for the login screen greeter");
    }
    if !check.is_authorized_uhid_user {
        return Err("agent user is not authorized for uhid brokerage");
    }
    if !check.input_permitted {
        return Err("client does not have input permission");
    }
    if !DeviceRole::valid_mask(check.roles) {
        return Err("invalid uhid role mask");
    }
    if check.grants_in_window >= MAX_GRANTS_PER_WINDOW {
        return Err("session uhid grant limit reached");
    }
    if !check.active_unlocked_seat0_session {
        return Err(ERR_NO_ACTIVE_UNLOCKED_SEAT0);
    }
    let count = DeviceRole::roles_in_mask(check.roles).len();
    if count == 0 || count > MAX_UHID_FDS {
        return Err("invalid uhid role count");
    }
    Ok(count)
}

/// Open one fresh, independent `/dev/uhid` file description per requested role bit.
///
/// Each descriptor is opened directly with `O_RDWR | O_NONBLOCK | O_CLOEXEC` (never `dup`'d,
/// because the Linux `uhid` char driver binds one virtual HID device per open file description).
/// If any subsequent `open(2)` fails, earlier FDs are dropped immediately before returning `Err`.
pub fn open_fds(roles: u8) -> Result<Vec<OwnedFd>, String> {
    if !DeviceRole::valid_mask(roles) {
        return Err(format!("invalid uhid role mask 0x{roles:02x}"));
    }
    let count = DeviceRole::roles_in_mask(roles).len();
    if count == 0 || count > MAX_UHID_FDS {
        return Err(format!("invalid uhid role count {count}"));
    }
    open_uhid_nodes(count)
}

#[cfg(target_os = "linux")]
fn open_uhid_nodes(count: usize) -> Result<Vec<OwnedFd>, String> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;

    let mut fds = Vec::with_capacity(count);
    for idx in 0..count {
        match OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/dev/uhid")
        {
            Ok(file) => fds.push(OwnedFd::from(file)),
            Err(err) => {
                drop(fds);
                return Err(format_open_error(idx, count, &err));
            }
        }
    }
    Ok(fds)
}

#[cfg(not(target_os = "linux"))]
fn open_uhid_nodes(_count: usize) -> Result<Vec<OwnedFd>, String> {
    Err("uhid is only supported on Linux".into())
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn format_open_error(index: usize, count: usize, err: &std::io::Error) -> String {
    let ordinal = index + 1;
    match err.raw_os_error() {
        Some(libc::ENOENT) => format!(
            "failed to open /dev/uhid ({ordinal}/{count}): {err} (ENOENT; is the uhid kernel module loaded?)"
        ),
        Some(code @ (libc::EACCES | libc::EPERM)) => {
            let name = if code == libc::EACCES { "EACCES" } else { "EPERM" };
            format!(
                "failed to open /dev/uhid ({ordinal}/{count}): {err} ({name}; check /dev/uhid permissions or daemon DeviceAllow)"
            )
        }
        Some(code) => format!("failed to open /dev/uhid ({ordinal}/{count}): {err} (errno {code})"),
        None => format!("failed to open /dev/uhid ({ordinal}/{count}): {err}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use remoteman_uhid::{ROLE_ABS_POINTER, ROLE_KEYBOARD, ROLE_MOUSE, ROLES_FULL, ROLES_HYBRID};

    fn valid_check() -> GrantCheck {
        GrantCheck {
            has_uhid_ipc: true,
            is_current_agent: true,
            has_client: true,
            on_login_screen: false,
            client_user: Some(1000),
            agent_uid: 1000,
            greeter_uid: Some(975),
            is_authorized_uhid_user: true,
            active_unlocked_seat0_session: true,
            input_permitted: true,
            roles: ROLES_HYBRID,
            grants_in_window: 0,
        }
    }

    #[test]
    fn policy_allows_valid_session_and_counts_roles() {
        let mut check = valid_check();
        assert_eq!(check_policy(&check), Ok(2));

        check.roles = ROLE_MOUSE;
        assert_eq!(check_policy(&check), Ok(1));

        check.roles = ROLE_KEYBOARD;
        assert_eq!(check_policy(&check), Ok(1));

        check.roles = ROLE_ABS_POINTER;
        assert_eq!(check_policy(&check), Ok(1));

        check.roles = ROLES_FULL;
        assert_eq!(check_policy(&check), Ok(3));

        // Legacy mode without --user (`client_user == None`) still allows a real session user.
        check.client_user = None;
        assert_eq!(check_policy(&check), Ok(3));

        // Up to MAX_GRANTS_PER_WINDOW - 1 used is still within budget.
        check.grants_in_window = MAX_GRANTS_PER_WINDOW - 1;
        assert_eq!(check_policy(&check), Ok(3));
    }

    #[test]
    fn policy_rejects_missing_uhid_ipc_feature() {
        let mut check = valid_check();
        check.has_uhid_ipc = false;
        assert!(check_policy(&check).unwrap_err().contains("relay_uhid_v1"));
    }

    #[test]
    fn policy_rejects_non_current_or_absent_client() {
        let mut check = valid_check();
        check.is_current_agent = false;
        assert!(check_policy(&check).is_err());

        let mut check = valid_check();
        check.has_client = false;
        assert!(check_policy(&check).is_err());
    }

    #[test]
    fn policy_rejects_login_screen_and_greeter_and_unauthorized_and_locked_sessions() {
        let mut check = valid_check();
        check.on_login_screen = true;
        assert!(check_policy(&check).unwrap_err().contains("login screen"));

        let mut check = valid_check();
        check.greeter_uid = Some(1000);
        assert!(check_policy(&check).unwrap_err().contains("greeter"));

        let mut check = valid_check();
        check.is_authorized_uhid_user = false;
        assert!(check_policy(&check).unwrap_err().contains("not authorized"));

        let mut check = valid_check();
        check.active_unlocked_seat0_session = false;
        assert_eq!(check_policy(&check).unwrap_err(), ERR_NO_ACTIVE_UNLOCKED_SEAT0);
    }

    #[test]
    fn policy_rejects_foreign_uid() {
        let mut check = valid_check();
        check.client_user = Some(1000);
        check.agent_uid = 1001;
        assert!(check_policy(&check).unwrap_err().contains("user"));
    }

    #[test]
    fn policy_rejects_without_input_permission() {
        let mut check = valid_check();
        check.input_permitted = false;
        assert!(check_policy(&check).unwrap_err().contains("input permission"));
    }

    #[test]
    fn policy_rejects_invalid_role_masks() {
        for bad in [0u8, 0x08, 0x10, 0x80, 0xFF, ROLES_FULL | 0x08] {
            let mut check = valid_check();
            check.roles = bad;
            assert!(check_policy(&check).unwrap_err().contains("role mask"), "mask 0x{bad:02x}");
        }
    }

    #[test]
    fn policy_rejects_at_window_grant_budget_limit_and_recovers_as_entries_age_out() {
        let mut check = valid_check();
        check.grants_in_window = MAX_GRANTS_PER_WINDOW;
        assert!(check_policy(&check).unwrap_err().contains("limit"));

        check.grants_in_window = usize::MAX;
        assert!(check_policy(&check).unwrap_err().contains("limit"));

        // Verify rolling-window pruning: entries younger than GRANT_WINDOW stay counted,
        // while entries at or older than GRANT_WINDOW age out and restore budget.
        let t0 = Instant::now();
        let half = GRANT_WINDOW / 2;
        let mut times = VecDeque::new();
        for _ in 0..(MAX_GRANTS_PER_WINDOW / 2) {
            times.push_back(t0);
        }
        for _ in 0..(MAX_GRANTS_PER_WINDOW - MAX_GRANTS_PER_WINDOW / 2) {
            times.push_back(t0 + half);
        }
        assert_eq!(times.len(), MAX_GRANTS_PER_WINDOW);

        // 1 second before GRANT_WINDOW: all entries still active -> rejected.
        prune_grant_times(&mut times, t0 + GRANT_WINDOW - Duration::from_secs(1));
        assert_eq!(times.len(), MAX_GRANTS_PER_WINDOW);
        check.grants_in_window = times.len();
        assert!(check_policy(&check).unwrap_err().contains("limit"));

        // Exactly at GRANT_WINDOW: first half ages out -> allowed again.
        prune_grant_times(&mut times, t0 + GRANT_WINDOW);
        assert_eq!(times.len(), MAX_GRANTS_PER_WINDOW - MAX_GRANTS_PER_WINDOW / 2);
        check.grants_in_window = times.len();
        assert_eq!(check_policy(&check), Ok(2));

        // At GRANT_WINDOW + half: all entries aged out.
        prune_grant_times(&mut times, t0 + GRANT_WINDOW + half);
        assert!(times.is_empty());
    }

    #[test]
    fn authorized_uhid_user_rejects_arbitrary_local_shell_users_and_unowned_root_mode() {
        // Explicit owner, euid, and --users people are allowed when owned or device-bound.
        assert!(is_authorized_uhid_user(2001, Some(2001), Some(2001), 0, &[]));
        assert!(is_authorized_uhid_user(2002, None, Some(2002), 2002, &[]));
        assert!(is_authorized_uhid_user(2003, Some(2001), Some(2003), 0, &[2003]));
        assert!(is_authorized_uhid_user(2003, None, Some(2003), 0, &[2003]));

        // Unowned mode (owner == None && client_user == None): ONLY agent_uid == euid allowed.
        assert!(is_authorized_uhid_user(2002, None, None, 2002, &[]));
        assert!(!is_authorized_uhid_user(2003, None, None, 0, &[2003]));
        assert!(!is_authorized_uhid_user(1000, None, None, 0, &[]));

        // Even a real local shell user (`users::is_person(me) == true`) is DENIED when not
        // owner, not euid, and not in people.
        // SAFETY: plain syscall with no arguments.
        let me = unsafe { libc::getuid() };
        let other_euid = me.wrapping_add(1);
        let other_owner = me.wrapping_add(2);
        assert!(!is_authorized_uhid_user(me, Some(other_owner), Some(me), other_euid, &[]));
        assert!(!is_authorized_uhid_user(me, None, None, other_euid, &[me]));
        assert!(!is_authorized_uhid_user(65534, Some(2001), Some(65534), 0, &[]));
    }

    #[test]
    fn logind_seat0_session_verification_enforces_all_properties() {
        let valid = || LogindSessionInfo {
            uid: 1000,
            seat: "seat0".into(),
            class: "user".into(),
            session_type: "wayland".into(),
            state: "active".into(),
            active: true,
            remote: false,
            locked_hint: false,
        };
        assert!(is_active_unlocked_seat0_session(1000, &valid()));

        let mut x11 = valid();
        x11.session_type = "x11".into();
        assert!(is_active_unlocked_seat0_session(1000, &x11));

        // Wrong UID
        assert!(!is_active_unlocked_seat0_session(1001, &valid()));

        // Wrong or missing seat
        for seat in ["", "seat1", "seat-headless"] {
            let mut s = valid();
            s.seat = seat.into();
            assert!(!is_active_unlocked_seat0_session(1000, &s), "seat {seat}");
        }

        // Wrong class
        for class in ["greeter", "lock-screen", "background", "manager", ""] {
            let mut s = valid();
            s.class = class.into();
            assert!(!is_active_unlocked_seat0_session(1000, &s), "class {class}");
        }

        // Non-graphical session type
        for ty in ["tty", "unspecified", "web", ""] {
            let mut s = valid();
            s.session_type = ty.into();
            assert!(!is_active_unlocked_seat0_session(1000, &s), "type {ty}");
        }

        // Non-active state
        for state in ["online", "closing", ""] {
            let mut s = valid();
            s.state = state.into();
            assert!(!is_active_unlocked_seat0_session(1000, &s), "state {state}");
        }

        // Active == false, Remote == true, LockedHint == true
        let mut inactive = valid();
        inactive.active = false;
        assert!(!is_active_unlocked_seat0_session(1000, &inactive));

        let mut remote = valid();
        remote.remote = true;
        assert!(!is_active_unlocked_seat0_session(1000, &remote));

        let mut locked = valid();
        locked.locked_hint = true;
        assert!(!is_active_unlocked_seat0_session(1000, &locked));
    }

    #[test]
    fn open_fds_validates_role_mask_and_non_linux_error() {
        assert!(open_fds(0).unwrap_err().contains("role mask"));
        assert!(open_fds(0x08).unwrap_err().contains("role mask"));
        #[cfg(not(target_os = "linux"))]
        assert_eq!(open_fds(ROLES_HYBRID).unwrap_err(), "uhid is only supported on Linux");
    }

    #[test]
    fn format_open_error_includes_actionable_errno_hints() {
        let enoent = format_open_error(0, 2, &std::io::Error::from_raw_os_error(libc::ENOENT));
        assert!(enoent.contains("1/2") && enoent.contains("ENOENT") && enoent.contains("uhid"));

        let eacces = format_open_error(1, 3, &std::io::Error::from_raw_os_error(libc::EACCES));
        assert!(eacces.contains("2/3") && eacces.contains("EACCES"));

        let eperm = format_open_error(2, 3, &std::io::Error::from_raw_os_error(libc::EPERM));
        assert!(eperm.contains("3/3") && eperm.contains("EPERM"));

        let emfile = format_open_error(1, 2, &std::io::Error::from_raw_os_error(libc::EMFILE));
        assert!(emfile.contains("2/2") && emfile.contains(&libc::EMFILE.to_string()));
    }
}
