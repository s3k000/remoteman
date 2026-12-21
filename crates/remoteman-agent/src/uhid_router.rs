//! Session-scoped Linux `/dev/uhid` router, daemon FD handoff inbox, lock/greeter
//! suspension, flat-accel confirmation, and fallback held-input protection.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use remoteman_core::Event;
use remoteman_core::relay::UhidRequester;
use remoteman_desktop::{LayoutInfo, VirtualDisplay};
use remoteman_uhid::guard::button_bit;
use remoteman_uhid::{InputBackendMode, RouteOutcome, RouteState, StatusTracker, UhidDeviceSet};

/// Minimum interval between lock/session-availability probes from periodic maintenance.
pub const LOCK_RECHECK_INTERVAL: Duration = Duration::from_millis(500);

/// Maximum time to wait for `UHID_OPEN` after constructing virtual `/dev/uhid` devices
/// before tearing them down off-thread and falling back to the desktop backend.
pub const OPEN_WAIT_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum number of automatic re-requests after a transient runtime `Failed` outcome.
pub const MAX_FAILED_RETRIES: u8 = 1;

/// Backoff delay before retrying UHID activation after a transient runtime failure.
pub const RETRY_BACKOFF: Duration = Duration::from_secs(1);

type InboxItem = Result<UhidDeviceSet, String>;
type FlatAccelCallback = Arc<dyn Fn() + Send + Sync>;

/// Synchronously emits neutral release reports for all held UHID inputs (<1 ms),
/// then moves blocking `UHID_DESTROY` and control-thread joins (~86 ms) onto a
/// short-lived background thread so `AgentWorker` never blocks or trips its 250 ms fence.
pub(crate) fn retire_set_async(mut set: UhidDeviceSet) {
    set.release_all();
    if let Err(err) = std::thread::Builder::new()
        .name("uhid-drop".into())
        .spawn(move || drop(set))
    {
        tracing::warn!("failed to spawn uhid-drop thread ({err}); dropping inline");
    }
}

/// State shared between `Agent` (handler thread receiving daemon UHID replies and
/// constructing `UhidDeviceSet` off-worker) and `UhidRouter` (input worker thread
/// consuming ready device sets and issuing requests).
pub struct UhidShared {
    requester: Mutex<Option<UhidRequester>>,
    inbox: Mutex<Option<InboxItem>>,
    has_inbox: AtomicBool,
    in_flight: AtomicBool,
    generation: AtomicU64,
}

impl Default for UhidShared {
    fn default() -> Self {
        Self::new()
    }
}

impl UhidShared {
    pub fn new() -> Self {
        Self {
            requester: Mutex::new(None),
            inbox: Mutex::new(None),
            has_inbox: AtomicBool::new(false),
            in_flight: AtomicBool::new(false),
            generation: AtomicU64::new(0),
        }
    }

    pub fn set_requester(&self, req: UhidRequester) {
        *self.requester.lock().unwrap_or_else(|e| e.into_inner()) = Some(req);
    }

    /// Returns `true` when attached to a daemon that advertised `relay_uhid_v1`
    /// support via bit 7 of `ClientV2`'s flags byte for the active session.
    pub fn daemon_supports_uhid(&self) -> bool {
        self.requester
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(UhidRequester::is_supported)
    }

    /// Delivers a newly constructed `UhidDeviceSet` only if no teardown/suspend has
    /// advanced the shared generation since the FDs were received. Returns `true` if
    /// queued into the inbox, or `false` if stale (in which case `set` is retired
    /// cleanly off-thread).
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    pub fn deliver_set_if_generation(&self, set: UhidDeviceSet, expected_gen: u64) -> bool {
        let replaced = {
            let mut inbox = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
            if self.generation.load(Ordering::Acquire) != expected_gen {
                drop(inbox);
                retire_set_async(set);
                return false;
            }
            let prev = inbox.replace(Ok(set));
            self.has_inbox.store(true, Ordering::Release);
            self.in_flight.store(false, Ordering::Release);
            prev
        };
        if let Some(Ok(old)) = replaced {
            retire_set_async(old);
        }
        true
    }

    #[cfg(test)]
    pub fn deliver_mock_set(&self, set: UhidDeviceSet) {
        let replaced = {
            let mut inbox = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
            let prev = inbox.replace(Ok(set));
            self.has_inbox.store(true, Ordering::Release);
            self.in_flight.store(false, Ordering::Release);
            prev
        };
        if let Some(Ok(old)) = replaced {
            retire_set_async(old);
        }
    }

    pub fn deliver_denied(&self, reason: String) {
        let replaced = {
            let mut inbox = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
            let prev = inbox.replace(Err(reason));
            self.has_inbox.store(true, Ordering::Release);
            self.in_flight.store(false, Ordering::Release);
            prev
        };
        if let Some(Ok(old)) = replaced {
            retire_set_async(old);
        }
    }

    /// Delivers a local request-failure or init-failure denial only if no teardown/suspend
    /// has advanced the shared generation since the request was queued.
    pub fn deliver_denied_if_generation(&self, reason: String, expected_gen: u64) {
        let replaced = {
            let mut inbox = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
            if self.generation.load(Ordering::Acquire) != expected_gen {
                return;
            }
            let prev = inbox.replace(Err(reason));
            self.has_inbox.store(true, Ordering::Release);
            self.in_flight.store(false, Ordering::Release);
            prev
        };
        if let Some(Ok(old)) = replaced {
            retire_set_async(old);
        }
    }

    /// Retires any unconsumed `UhidDeviceSet` off-thread on session stop, suspend, or
    /// revocation, and advances the request generation so stale background work is ignored.
    pub fn clear_inbox(&self) {
        let old = {
            let mut inbox = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
            let old = inbox.take();
            self.has_inbox.store(false, Ordering::Release);
            self.in_flight.store(false, Ordering::Release);
            self.generation.fetch_add(1, Ordering::AcqRel);
            old
        };
        if let Some(Ok(set)) = old {
            retire_set_async(set);
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn has_requester(&self) -> bool {
        self.requester
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    /// Requests privileged `/dev/uhid` FDs from `remotemand`.
    ///
    /// Must be called **outside** the `UhidRouter` mutex. Returns `Ok(true)` if a new
    /// request was sent, `Ok(false)` if one is already in flight or no daemon requester
    /// is attached (standalone mode).
    pub fn request_fds(&self, roles: u8) -> Result<bool, String> {
        self.request_fds_inner(roles, None)
    }

    /// Generation-checked variant of [`Self::request_fds`] for background dispatch from
    /// the real-time input worker thread. Returns `Ok(false)` without touching the IPC
    /// socket if a teardown or suspend advanced [`Self::generation`] before dispatch.
    pub fn request_fds_if_generation(&self, roles: u8, expected_gen: u64) -> Result<bool, String> {
        self.request_fds_inner(roles, Some(expected_gen))
    }

    fn request_fds_inner(&self, roles: u8, expected_gen: Option<u64>) -> Result<bool, String> {
        if let Some(expected) = expected_gen
            && self.generation.load(Ordering::Acquire) != expected
        {
            return Ok(false);
        }
        let requester = {
            let guard = self.requester.lock().unwrap_or_else(|e| e.into_inner());
            guard.clone()
        };
        let Some(requester) = requester else {
            return Ok(false);
        };
        if !requester.is_supported() {
            return Err("daemon-unsupported".into());
        }
        if self.in_flight.swap(true, Ordering::AcqRel) {
            return Ok(false);
        }
        if let Some(expected) = expected_gen
            && self.generation.load(Ordering::Acquire) != expected
        {
            self.in_flight.store(false, Ordering::Release);
            return Ok(false);
        }
        if !requester.is_supported() {
            self.in_flight.store(false, Ordering::Release);
            return Err("daemon-unsupported".into());
        }
        if let Err(err) = requester.request(roles) {
            if expected_gen.is_none_or(|g| self.generation.load(Ordering::Acquire) == g) {
                self.in_flight.store(false, Ordering::Release);
            }
            return Err(format!("uhid-request-failed: {err}"));
        }
        Ok(true)
    }

    fn has_inbox(&self) -> bool {
        self.has_inbox.load(Ordering::Acquire)
    }

    fn take_inbox(&self) -> Option<InboxItem> {
        if !self.has_inbox.load(Ordering::Acquire) {
            return None;
        }
        let mut inbox = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
        let item = inbox.take();
        self.has_inbox.store(false, Ordering::Release);
        item
    }

    #[cfg(test)]
    fn is_in_flight(&self) -> bool {
        self.in_flight.load(Ordering::Acquire)
    }
}

/// Tracks mouse buttons and keyboard usages currently held on the desktop fallback
/// backend so UHID never activates or resumes mid-hold and splits press/release
/// transitions across backends.
#[derive(Debug, Default)]
pub struct FallbackHeld {
    buttons: u8,
    keys: HashSet<u16>,
}

impl FallbackHeld {
    pub fn observe(&mut self, event: &Event) {
        match *event {
            Event::Button { button, down } | Event::ButtonAt { button, down, .. } => {
                let bit = button_bit(button);
                if down {
                    self.buttons |= bit;
                } else {
                    self.buttons &= !bit;
                }
            }
            Event::Key { usage, down } => {
                if down {
                    self.keys.insert(usage);
                } else {
                    self.keys.remove(&usage);
                }
            }
            _ => {}
        }
    }

    pub fn any(&self) -> bool {
        self.buttons != 0 || !self.keys.is_empty()
    }

    pub fn clear(&mut self) {
        self.buttons = 0;
        self.keys.clear();
    }
}

/// Owns the active `UhidDeviceSet` for one remote session, coordinating daemon FD
/// activation, `UHID_OPEN` readiness gating, lock/greeter suspension, KWin flat
/// pointer acceleration, bounded transient-failure retry, and fallback routing.
pub struct UhidRouter {
    mode: InputBackendMode,
    status: Arc<StatusTracker>,
    shared: Arc<UhidShared>,
    set: Option<UhidDeviceSet>,
    armed: Option<(UhidDeviceSet, Instant)>,
    state: RouteState,
    is_greeter: bool,
    fallback_name: &'static str,
    cached_layout: Option<LayoutInfo>,
    fallback_held: FallbackHeld,
    session_tag: String,
    last_lock_check: Option<Instant>,
    cached_locked: bool,
    awaiting_accept: bool,
    standalone_tried: bool,
    failed_retries: u8,
    retry_after: Option<Instant>,
    flat_accel_confirmed: Arc<AtomicBool>,
    flat_accel_newly_confirmed: Arc<AtomicBool>,
    flat_accel_epoch: Arc<AtomicU64>,
    flat_accel_task: Option<tokio::task::JoinHandle<()>>,
    on_flat_accel_confirmed: Option<FlatAccelCallback>,
    fallback_curve_pending: bool,
}

impl UhidRouter {
    pub fn new(
        mode: InputBackendMode,
        status: Arc<StatusTracker>,
        shared: Arc<UhidShared>,
        is_greeter: bool,
        fallback_name: &'static str,
        session_tag: String,
    ) -> Self {
        Self {
            mode,
            status,
            shared,
            set: None,
            armed: None,
            state: RouteState::Idle,
            is_greeter,
            fallback_name,
            cached_layout: None,
            fallback_held: FallbackHeld::default(),
            session_tag,
            last_lock_check: None,
            cached_locked: false,
            awaiting_accept: false,
            standalone_tried: false,
            failed_retries: 0,
            retry_after: None,
            flat_accel_confirmed: Arc::new(AtomicBool::new(false)),
            flat_accel_newly_confirmed: Arc::new(AtomicBool::new(false)),
            flat_accel_epoch: Arc::new(AtomicU64::new(0)),
            flat_accel_task: None,
            on_flat_accel_confirmed: None,
            fallback_curve_pending: false,
        }
    }

    #[cfg(test)]
    pub fn with_mock_set(
        mode: InputBackendMode,
        status: Arc<StatusTracker>,
        shared: Arc<UhidShared>,
        is_greeter: bool,
        fallback_name: &'static str,
        session_tag: String,
        set: UhidDeviceSet,
    ) -> Self {
        let active_label = Self::active_label(&set);
        let mult = set.wheel_multiplier();
        status.reset();
        status.set_requested(mode);
        status.set_route(Some(active_label), RouteState::Active, None);
        status.set_multiplier(mult);
        Self {
            mode,
            status,
            shared,
            set: Some(set),
            armed: None,
            state: RouteState::Active,
            is_greeter,
            fallback_name,
            cached_layout: None,
            fallback_held: FallbackHeld::default(),
            session_tag,
            last_lock_check: None,
            cached_locked: false,
            awaiting_accept: false,
            standalone_tried: false,
            failed_retries: 0,
            retry_after: None,
            flat_accel_confirmed: Arc::new(AtomicBool::new(false)),
            flat_accel_newly_confirmed: Arc::new(AtomicBool::new(false)),
            flat_accel_epoch: Arc::new(AtomicU64::new(0)),
            flat_accel_task: None,
            on_flat_accel_confirmed: None,
            fallback_curve_pending: false,
        }
    }

    pub fn session_tag(&self) -> &str {
        &self.session_tag
    }

    pub fn set_on_flat_accel_confirmed(&mut self, cb: impl Fn() + Send + Sync + 'static) {
        self.on_flat_accel_confirmed = Some(Arc::new(cb));
    }

    pub fn flat_accel_confirmed(&self) -> bool {
        self.flat_accel_confirmed.load(Ordering::Acquire)
    }

    #[allow(dead_code)]
    pub fn take_flat_accel_newly_confirmed(&self) -> bool {
        self.flat_accel_newly_confirmed
            .swap(false, Ordering::AcqRel)
    }

    pub fn take_fallback_curve_pending(&mut self) -> bool {
        std::mem::take(&mut self.fallback_curve_pending)
    }

    pub fn is_permanent_fallback(&self) -> bool {
        matches!(
            self.state,
            RouteState::Fallback | RouteState::Revoked | RouteState::Error
        ) && self.retry_after.is_none()
    }

    fn active_label(set: &UhidDeviceSet) -> &'static str {
        if set.has_abs_pointer() {
            "uhid-full"
        } else {
            "uhid-hybrid"
        }
    }

    /// Initializes the UHID route for a session.
    ///
    /// - In **standalone mode** (`!shared.has_requester()`), attempts direct `/dev/uhid`
    ///   opening immediately and returns `None`.
    /// - In **daemon mode** (`shared.has_requester()`):
    ///   - Never writes `ToDaemon::RequestUhid` directly.
    ///   - When `!shared.daemon_supports_uhid()`, transitions cleanly to
    ///     `RouteState::Fallback` with reason `"daemon-unsupported"` and returns `None`.
    ///   - When `defer_daemon_request` is `true` (inside `HostHandler::connected()`),
    ///     enters `Pending` / `Suspended` / `Fallback` and returns `None`; the caller
    ///     must invoke [`Self::on_accepted`] from `HostHandler::accepted()` strictly
    ///     AFTER `Accepted` / `AcceptedFast` has been written to `remotemand`.
    ///   - When `defer_daemon_request` is `false` (already accepted), returns
    ///     `Some(roles)` when ready so the caller issues `UhidShared::request_fds(roles)`
    ///     outside the `UhidRouter` mutex.
    pub fn start(
        &mut self,
        initially_locked: bool,
        defer_daemon_request: bool,
        initial_layout: Option<LayoutInfo>,
    ) -> Option<u8> {
        self.status.reset();
        self.status.set_requested(self.mode);
        self.cached_locked = initially_locked;
        self.last_lock_check = None;
        self.failed_retries = 0;
        self.retry_after = None;
        self.fallback_curve_pending = false;
        self.clear_flat_accel();
        if let Some(layout) = initial_layout {
            self.fallback_name = layout.backend_name;
            self.cached_layout = Some(layout);
        }
        self.awaiting_accept = defer_daemon_request && self.shared.has_requester();

        if !self.mode.uses_uhid() {
            self.awaiting_accept = false;
            self.enter_permanent_fallback("configured-eis");
            return None;
        }
        if self.is_greeter {
            self.awaiting_accept = false;
            self.state = RouteState::Suspended;
            self.status.set_route(
                Some(self.fallback_name),
                RouteState::Suspended,
                Some("greeter"),
            );
            return None;
        }
        if self.shared.has_requester() && !self.shared.daemon_supports_uhid() {
            self.awaiting_accept = false;
            self.enter_permanent_fallback("daemon-unsupported");
            return None;
        }
        if initially_locked {
            self.state = RouteState::Suspended;
            self.status.set_route(
                Some(self.fallback_name),
                RouteState::Suspended,
                Some("locked"),
            );
            return None;
        }
        self.prepare_request_or_open()
    }

    /// Called from `HostHandler::accepted()` strictly AFTER `Accepted` / `AcceptedFast`
    /// has been written to `remotemand`. Returns `Some(roles)` when the caller should
    /// invoke `UhidShared::request_fds(roles)` outside the `UhidRouter` mutex.
    pub fn on_accepted(&mut self) -> Option<u8> {
        let was_awaiting = std::mem::replace(&mut self.awaiting_accept, false);
        if !was_awaiting
            || !self.mode.uses_uhid()
            || self.is_greeter
            || !self.shared.has_requester()
        {
            return None;
        }
        if !self.shared.daemon_supports_uhid() {
            if matches!(self.state, RouteState::Pending | RouteState::Suspended) {
                self.enter_permanent_fallback("daemon-unsupported");
            }
            return None;
        }
        if self.cached_locked {
            return None;
        }
        match self.state {
            RouteState::Pending => Some(self.mode.requested_roles()),
            RouteState::Suspended if !self.fallback_held.any() => {
                self.state = RouteState::Pending;
                self.status.set_route(
                    Some(self.fallback_name),
                    RouteState::Pending,
                    Some("awaiting-fds"),
                );
                Some(self.mode.requested_roles())
            }
            _ => None,
        }
    }

    /// Records a local write error after `UhidShared::request_fds` failed outside the
    /// `UhidRouter` mutex.
    pub fn on_request_failed(&mut self, reason: &str) {
        if self.state == RouteState::Pending {
            self.enter_permanent_fallback(reason);
        }
    }

    pub fn shared_generation(&self) -> u64 {
        self.shared.generation()
    }

    fn prepare_request_or_open(&mut self) -> Option<u8> {
        if self.shared.has_requester() {
            if !self.shared.daemon_supports_uhid() {
                self.awaiting_accept = false;
                self.enter_permanent_fallback("daemon-unsupported");
                return None;
            }
            let roles = self.mode.requested_roles();
            self.state = RouteState::Pending;
            self.status.set_route(
                Some(self.fallback_name),
                RouteState::Pending,
                Some("awaiting-fds"),
            );
            if self.awaiting_accept {
                return None;
            }
            return Some(roles);
        }

        if self.standalone_tried {
            self.enter_permanent_fallback("open-failed");
            return None;
        }

        #[cfg(target_os = "linux")]
        {
            match UhidDeviceSet::open_direct(self.mode.requested_roles(), &self.session_tag) {
                Ok(set) => {
                    if let Some((old, _)) = self.armed.replace((set, Instant::now())) {
                        retire_set_async(old);
                    }
                    self.state = RouteState::Pending;
                    self.status.set_route(
                        Some(self.fallback_name),
                        RouteState::Pending,
                        Some("awaiting-open"),
                    );
                    tracing::info!("opened /dev/uhid directly; waiting for UHID_OPEN");
                }
                Err(err) => {
                    self.standalone_tried = true;
                    tracing::info!(
                        %err,
                        fallback = self.fallback_name,
                        "direct /dev/uhid open unavailable; using fallback"
                    );
                    self.enter_permanent_fallback("open-failed");
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.standalone_tried = true;
            self.enter_permanent_fallback("open-failed");
        }
        None
    }

    fn clear_flat_accel(&mut self) {
        if let Some(handle) = self.flat_accel_task.take() {
            handle.abort();
        }
        self.flat_accel_epoch.fetch_add(1, Ordering::AcqRel);
        self.flat_accel_confirmed.store(false, Ordering::Release);
        self.flat_accel_newly_confirmed
            .store(false, Ordering::Release);
    }

    fn try_set_mouse_flat_accel(
        &mut self,
        desktop: Option<&VirtualDisplay>,
        runtime: &tokio::runtime::Handle,
    ) {
        self.clear_flat_accel();
        let Some(uniq) = self
            .set
            .as_ref()
            .and_then(UhidDeviceSet::mouse_uniq)
            .map(str::to_owned)
        else {
            return;
        };
        let Some(desktop) = desktop else {
            return;
        };
        let Some(fut) = desktop.set_uhid_mouse_flat_accel(&uniq) else {
            return;
        };
        self.spawn_flat_accel_task(uniq, fut, runtime);
    }

    fn spawn_flat_accel_task(
        &mut self,
        uniq: String,
        fut: Pin<Box<dyn Future<Output = anyhow::Result<bool>> + Send + 'static>>,
        runtime: &tokio::runtime::Handle,
    ) {
        let epoch = self.flat_accel_epoch.load(Ordering::Acquire);
        let epoch_ref = self.flat_accel_epoch.clone();
        let confirmed = self.flat_accel_confirmed.clone();
        let newly_confirmed = self.flat_accel_newly_confirmed.clone();
        let on_confirmed = self.on_flat_accel_confirmed.clone();
        self.flat_accel_task = Some(runtime.spawn(async move {
            match fut.await {
                Ok(true) => {
                    if epoch_ref.load(Ordering::Acquire) == epoch {
                        confirmed.store(true, Ordering::Release);
                        newly_confirmed.store(true, Ordering::Release);
                        tracing::info!(
                            uniq,
                            "configured flat pointer acceleration on UHID mouse"
                        );
                        if let Some(cb) = on_confirmed {
                            cb();
                        }
                    }
                }
                Ok(false) => {
                    tracing::debug!(
                        uniq,
                        "compositor did not confirm flat pointer acceleration on UHID mouse"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        uniq,
                        "failed to configure flat pointer acceleration on UHID mouse: {err:#}"
                    );
                }
            }
        }));
    }

    fn enter_permanent_fallback(&mut self, reason: &str) {
        if let Some(set) = self.set.take() {
            retire_set_async(set);
        }
        if let Some((set, _)) = self.armed.take() {
            retire_set_async(set);
        }
        self.clear_flat_accel();
        self.retry_after = None;
        self.state = RouteState::Fallback;
        self.fallback_curve_pending = true;
        self.status.set_route(
            Some(self.fallback_name),
            RouteState::Fallback,
            Some(reason),
        );
    }

    fn handle_transient_failure(&mut self, now: Instant) {
        self.handle_transient_failure_with_reason(now, "io-or-lease-error");
    }

    fn handle_transient_failure_with_reason(&mut self, now: Instant, reason: &'static str) {
        if let Some(set) = self.set.take() {
            retire_set_async(set);
        }
        if let Some((set, _)) = self.armed.take() {
            retire_set_async(set);
        }
        self.clear_flat_accel();
        self.state = RouteState::Fallback;
        self.status.set_route(
            Some(self.fallback_name),
            RouteState::Fallback,
            Some(reason),
        );
        if self.failed_retries < MAX_FAILED_RETRIES
            && !self.is_greeter
            && self.mode.uses_uhid()
            && (!self.shared.has_requester() || self.shared.daemon_supports_uhid())
        {
            self.failed_retries = self.failed_retries.saturating_add(1);
            self.retry_after = Some(now + RETRY_BACKOFF);
        } else {
            self.retry_after = None;
            self.fallback_curve_pending = true;
        }
    }

    fn activate_set(
        &mut self,
        set: UhidDeviceSet,
        desktop: Option<&VirtualDisplay>,
        runtime: &tokio::runtime::Handle,
    ) {
        let active_label = Self::active_label(&set);
        let mult = set.wheel_multiplier();
        if let Some(old) = self.set.replace(set) {
            retire_set_async(old);
        }
        self.failed_retries = 0;
        self.retry_after = None;
        self.fallback_curve_pending = false;
        self.state = RouteState::Active;
        self.status
            .set_route(Some(active_label), RouteState::Active, None);
        self.status.set_multiplier(mult);
        self.try_set_mouse_flat_accel(desktop, runtime);
        tracing::info!(
            active = active_label,
            wheel_mult = mult,
            flat_accel_async = self.flat_accel_task.is_some(),
            "UHID input route active"
        );
    }

    #[allow(dead_code)]
    pub fn poll_inbox(
        &mut self,
        desktop: Option<&VirtualDisplay>,
        runtime: &tokio::runtime::Handle,
    ) {
        self.poll_inbox_at(Instant::now(), desktop, runtime);
    }

    pub fn poll_inbox_at(
        &mut self,
        now: Instant,
        desktop: Option<&VirtualDisplay>,
        runtime: &tokio::runtime::Handle,
    ) {
        if self.shared.has_inbox() {
            if self.state != RouteState::Pending {
                if let Some(Ok(set)) = self.shared.take_inbox() {
                    retire_set_async(set);
                }
                if let Some((set, _)) = self.armed.take() {
                    retire_set_async(set);
                }
                return;
            }
            if let Some(item) = self.shared.take_inbox() {
                match item {
                    Ok(set) => {
                        if let Some((old, _)) = self.armed.replace((set, now)) {
                            retire_set_async(old);
                        }
                        self.status.set_route(
                            Some(self.fallback_name),
                            RouteState::Pending,
                            Some("awaiting-open"),
                        );
                    }
                    Err(reason) => {
                        tracing::info!(
                            reason = %reason,
                            fallback = self.fallback_name,
                            "UHID FD request denied; using fallback"
                        );
                        self.enter_permanent_fallback(&reason);
                        return;
                    }
                }
            }
        }

        if self.state != RouteState::Pending {
            if let Some((set, _)) = self.armed.take() {
                retire_set_async(set);
            }
            return;
        }

        let Some((set, armed_at)) = self.armed.as_ref() else {
            return;
        };
        if !set.is_alive() {
            tracing::warn!(
                fallback = self.fallback_name,
                "armed UHID device set died before opening; using fallback"
            );
            self.enter_permanent_fallback("channel-dead");
            return;
        }
        if set.is_opened() {
            if !self.fallback_held.any() {
                let (set, _) = self.armed.take().unwrap();
                self.activate_set(set, desktop, runtime);
            }
            return;
        }
        if now.saturating_duration_since(*armed_at) >= OPEN_WAIT_TIMEOUT {
            tracing::warn!(
                timeout_ms = OPEN_WAIT_TIMEOUT.as_millis() as u64,
                fallback = self.fallback_name,
                "UHID devices did not receive UHID_OPEN before timeout; tearing down and using fallback"
            );
            self.handle_transient_failure_with_reason(now, "open-timeout");
        }
    }

    fn allow_uhid_abs(&self, use_second_display: bool) -> bool {
        !use_second_display
            && self.mode == InputBackendMode::UhidFull
            && self
                .cached_layout
                .as_ref()
                .is_some_and(|l| l.single_output_at_origin)
    }

    /// Returns `true` when `inject()` may write `event` to a UHID device (or promote a
    /// pending/armed set first), signaling the caller to flush any buffered EIS/wlroots
    /// events beforehand to preserve strict FIFO causal ordering across backends.
    pub fn may_route_event_to_uhid(&self, event: &Event, use_second_display: bool) -> bool {
        if self.state == RouteState::Pending && (self.armed.is_some() || self.shared.has_inbox()) {
            return true;
        }
        if self.state != RouteState::Active || self.set.is_none() {
            return false;
        }
        match event {
            Event::PointerBy { .. }
            | Event::Scroll { .. }
            | Event::Key { .. }
            | Event::Button { .. }
            | Event::ButtonAt { down: false, .. } => true,
            Event::PointerTo { .. } | Event::ButtonAt { down: true, .. } => {
                self.allow_uhid_abs(use_second_display)
            }
            Event::Text(_)
            | Event::Touch { .. }
            | Event::Pen { .. }
            | Event::Gamepad { .. }
            | Event::Display(_) => false,
        }
    }

    /// Immediately suspends an active or pending UHID route when the background
    /// logind watcher signals that the session is locked or VT-switched away.
    pub fn suspend_if_locked(&mut self) {
        self.cached_locked = true;
        if self.set.is_some()
            || self.armed.is_some()
            || matches!(self.state, RouteState::Active | RouteState::Pending)
        {
            self.suspend("locked");
        } else if self.shared.has_inbox() {
            self.shared.clear_inbox();
        }
    }

    /// Notifies the active UHID device set of an `Event::Display(index)` target switch
    /// so accumulated sub-pixel relative motion remainder is reset without counting the
    /// control event as a desktop fallback.
    pub fn on_display_switch(&mut self, index: u8) {
        if self.state == RouteState::Active
            && let Some(set) = self.set.as_mut()
            && set.inject(&Event::Display(index), false, &self.status) == RouteOutcome::Failed
        {
            self.handle_transient_failure(Instant::now());
        }
    }

    pub fn inject(
        &mut self,
        event: &Event,
        use_second_display: bool,
        desktop: Option<&VirtualDisplay>,
        runtime: &tokio::runtime::Handle,
    ) -> (RouteOutcome, &'static str) {
        self.inject_at(Instant::now(), event, use_second_display, desktop, runtime)
    }

    pub fn inject_at(
        &mut self,
        now: Instant,
        event: &Event,
        use_second_display: bool,
        desktop: Option<&VirtualDisplay>,
        runtime: &tokio::runtime::Handle,
    ) -> (RouteOutcome, &'static str) {
        self.poll_inbox_at(now, desktop, runtime);

        if self.state == RouteState::Active && self.set.is_some() {
            let allow_uhid_abs = self.allow_uhid_abs(use_second_display);
            let outcome = self
                .set
                .as_mut()
                .unwrap()
                .inject_at(event, allow_uhid_abs, now, &self.status);
            match outcome {
                RouteOutcome::Handled => {
                    let label = if matches!(event, Event::PointerTo { .. } | Event::ButtonAt { .. })
                    {
                        "uhid-abs"
                    } else {
                        "uhid"
                    };
                    return (RouteOutcome::Handled, label);
                }
                RouteOutcome::Refused => {
                    return (RouteOutcome::Refused, "refused");
                }
                RouteOutcome::Failed => {
                    self.handle_transient_failure(now);
                    return (RouteOutcome::Failed, "failed");
                }
                RouteOutcome::Fallback => {
                    self.fallback_held.observe(event);
                    self.status.inc_fallback();
                    return (RouteOutcome::Fallback, self.fallback_name);
                }
            }
        }

        self.fallback_held.observe(event);
        self.status.inc_fallback();
        (RouteOutcome::Fallback, self.fallback_name)
    }

    /// Periodic lock/lease/inbox/retry maintenance. Returns `Some(roles)` when the caller
    /// must dispatch `UhidShared::request_fds(roles)` **after** releasing the
    /// `UhidRouter` mutex.
    pub fn maintain(
        &mut self,
        lock_probe: impl FnOnce() -> bool,
        desktop: Option<&VirtualDisplay>,
        layout: Option<&LayoutInfo>,
        runtime: &tokio::runtime::Handle,
    ) -> Option<u8> {
        self.maintain_at(Instant::now(), lock_probe, desktop, layout, runtime)
    }

    pub fn maintain_at(
        &mut self,
        now: Instant,
        lock_probe: impl FnOnce() -> bool,
        desktop: Option<&VirtualDisplay>,
        layout: Option<&LayoutInfo>,
        runtime: &tokio::runtime::Handle,
    ) -> Option<u8> {
        if let Some(l) = layout {
            self.fallback_name = l.backend_name;
            self.cached_layout = Some(l.clone());
        }

        let retry_pending = self.state == RouteState::Fallback && self.retry_after.is_some();
        if !self.mode.uses_uhid()
            || self.is_greeter
            || (!retry_pending
                && matches!(
                    self.state,
                    RouteState::Idle | RouteState::Revoked | RouteState::Fallback | RouteState::Error
                ))
        {
            if self.shared.has_inbox() {
                self.shared.clear_inbox();
            }
            if let Some((set, _)) = self.armed.take() {
                retire_set_async(set);
            }
            return None;
        }

        if self.shared.has_requester() && !self.shared.daemon_supports_uhid() {
            self.awaiting_accept = false;
            self.shared.clear_inbox();
            self.enter_permanent_fallback("daemon-unsupported");
            return None;
        }

        let should_probe = self
            .last_lock_check
            .is_none_or(|last| now.saturating_duration_since(last) >= LOCK_RECHECK_INTERVAL);
        if should_probe {
            self.cached_locked = lock_probe();
            self.last_lock_check = Some(now);
        }

        if self.cached_locked {
            if self.set.is_some()
                || self.armed.is_some()
                || matches!(self.state, RouteState::Active | RouteState::Pending)
            {
                self.suspend("locked");
            } else if self.shared.has_inbox() {
                self.shared.clear_inbox();
            }
            return None;
        }

        let mut roles_to_request = None;
        if self.state == RouteState::Suspended {
            if self.shared.has_inbox() {
                self.shared.clear_inbox();
            }
            if !self.is_greeter && !self.awaiting_accept && !self.fallback_held.any() {
                roles_to_request = self.prepare_request_or_open();
            }
        } else if self.state == RouteState::Fallback
            && let Some(retry_at) = self.retry_after
            && now >= retry_at
            && !self.awaiting_accept
            && !self.fallback_held.any()
        {
            self.retry_after = None;
            if self.shared.has_inbox() {
                self.shared.clear_inbox();
            }
            roles_to_request = self.prepare_request_or_open();
        }

        let alive = self
            .set
            .as_mut()
            .is_none_or(|set| set.maintain(now, true, &self.status));
        if !alive {
            self.handle_transient_failure(now);
        }

        if roles_to_request.is_none() {
            self.poll_inbox_at(now, desktop, runtime);
        }
        roles_to_request
    }

    fn suspend(&mut self, reason: &'static str) {
        if let Some(set) = self.set.take() {
            retire_set_async(set);
        }
        if let Some((set, _)) = self.armed.take() {
            retire_set_async(set);
        }
        self.clear_flat_accel();
        self.retry_after = None;
        self.shared.clear_inbox();
        self.state = RouteState::Suspended;
        self.status
            .set_route(Some(self.fallback_name), RouteState::Suspended, Some(reason));
    }

    /// Called when `Agent::configure()` replaces `VirtualDisplay`. Keeps the live
    /// `UhidDeviceSet` and its `/dev/uhid` FDs intact while refreshing cached layout
    /// metadata (and requesting flat accel if active and not yet confirmed).
    pub fn on_display_reconfigured(
        &mut self,
        desktop: Option<&VirtualDisplay>,
        layout: Option<&LayoutInfo>,
        runtime: &tokio::runtime::Handle,
    ) {
        if let Some(l) = layout {
            self.fallback_name = l.backend_name;
            self.cached_layout = Some(l.clone());
        }
        if self.state == RouteState::Active
            && self.set.is_some()
            && !self.flat_accel_confirmed()
            && self.flat_accel_task.is_none()
        {
            self.try_set_mouse_flat_accel(desktop, runtime);
        }
    }

    pub fn release_all(&mut self) {
        if let Some(set) = &mut self.set {
            set.release_all();
        }
        self.fallback_held.clear();
    }

    pub fn teardown(&mut self, state: RouteState, reason: Option<&str>) {
        self.awaiting_accept = false;
        self.retry_after = None;
        self.clear_flat_accel();
        if let Some(set) = self.set.take() {
            retire_set_async(set);
        }
        if let Some((set, _)) = self.armed.take() {
            retire_set_async(set);
        }
        self.shared.clear_inbox();
        self.fallback_held.clear();
        self.state = state;
        let active = match state {
            RouteState::Fallback | RouteState::Suspended => Some(self.fallback_name),
            _ => None,
        };
        if state == RouteState::Fallback {
            self.fallback_curve_pending = true;
        }
        self.status.set_route(active, state, reason);
    }

    pub fn is_active(&self) -> bool {
        self.state == RouteState::Active && self.set.is_some()
    }

    #[allow(dead_code)]
    pub fn is_pending(&self) -> bool {
        self.state == RouteState::Pending
    }

    #[allow(dead_code)]
    pub fn state(&self) -> RouteState {
        self.state
    }
}

impl Drop for UhidRouter {
    fn drop(&mut self) {
        self.clear_flat_accel();
        if let Some(set) = self.set.take() {
            retire_set_async(set);
        }
        if let Some((set, _)) = self.armed.take() {
            retire_set_async(set);
        }
        self.shared.clear_inbox();
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::AtomicUsize;

    use remoteman_core::Button;
    use remoteman_core::relay::ToDaemon;
    use remoteman_uhid::descriptor::{
        ABS_POINTER_REPORT_ID, KEYBOARD_REPORT_ID, MOUSE_REPORT_ID, device_spec,
    };
    use remoteman_uhid::io::MockUhidChannel;
    use remoteman_uhid::{DeviceRole, Error, ROLES_HYBRID, UhidChannel};

    use super::*;

    struct SharedMockChannel(Arc<MockUhidChannel>);

    impl UhidChannel for SharedMockChannel {
        fn send_input(&self, report: &[u8]) -> Result<(), Error> {
            self.0.send_input(report)
        }
        fn destroy(&self) -> Result<(), Error> {
            self.0.destroy()
        }
        fn resolution_multiplier(&self) -> u8 {
            self.0.resolution_multiplier()
        }
        fn led_state(&self) -> u8 {
            self.0.led_state()
        }
        fn is_started(&self) -> bool {
            self.0.is_started()
        }
        fn is_opened(&self) -> bool {
            self.0.is_opened()
        }
        fn is_alive(&self) -> bool {
            self.0.is_alive()
        }
        fn uniq(&self) -> &str {
            self.0.uniq()
        }
    }

    struct SlowDestroyChannel {
        inner: Arc<MockUhidChannel>,
        destroy_delay: Duration,
    }

    impl UhidChannel for SlowDestroyChannel {
        fn send_input(&self, report: &[u8]) -> Result<(), Error> {
            self.inner.send_input(report)
        }
        fn destroy(&self) -> Result<(), Error> {
            std::thread::sleep(self.destroy_delay);
            self.inner.destroy()
        }
        fn resolution_multiplier(&self) -> u8 {
            self.inner.resolution_multiplier()
        }
        fn led_state(&self) -> u8 {
            self.inner.led_state()
        }
        fn is_started(&self) -> bool {
            self.inner.is_started()
        }
        fn is_opened(&self) -> bool {
            self.inner.is_opened()
        }
        fn is_alive(&self) -> bool {
            self.inner.is_alive()
        }
        fn uniq(&self) -> &str {
            self.inner.uniq()
        }
    }

    fn test_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    fn make_requester(sock: UnixStream, supported: bool) -> UhidRequester {
        let req = UhidRequester::new(Arc::new(Mutex::new(sock)));
        req.set_supported(supported);
        req
    }

    fn wait_until(pred: impl Fn() -> bool, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while !pred() {
            assert!(Instant::now() < deadline, "timed out waiting for condition");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn make_hybrid_mocks(
        tag: &str,
    ) -> (UhidDeviceSet, Arc<MockUhidChannel>, Arc<MockUhidChannel>) {
        let mouse = Arc::new(MockUhidChannel::new(&device_spec(DeviceRole::Mouse, tag)));
        let kb = Arc::new(MockUhidChannel::new(&device_spec(DeviceRole::Keyboard, tag)));
        let set = UhidDeviceSet::from_channels(
            Some(Box::new(SharedMockChannel(mouse.clone()))),
            Some(Box::new(SharedMockChannel(kb.clone()))),
            None,
        );
        (set, mouse, kb)
    }

    fn make_full_mocks(
        tag: &str,
    ) -> (
        UhidDeviceSet,
        Arc<MockUhidChannel>,
        Arc<MockUhidChannel>,
        Arc<MockUhidChannel>,
    ) {
        let mouse = Arc::new(MockUhidChannel::new(&device_spec(DeviceRole::Mouse, tag)));
        let kb = Arc::new(MockUhidChannel::new(&device_spec(DeviceRole::Keyboard, tag)));
        let abs = Arc::new(MockUhidChannel::new(&device_spec(
            DeviceRole::AbsPointer,
            tag,
        )));
        let set = UhidDeviceSet::from_channels(
            Some(Box::new(SharedMockChannel(mouse.clone()))),
            Some(Box::new(SharedMockChannel(kb.clone()))),
            Some(Box::new(SharedMockChannel(abs.clone()))),
        );
        (set, mouse, kb, abs)
    }

    #[test]
    fn hybrid_routing_splits_uhid_and_fallback_events() {
        let rt = test_runtime();
        let status = Arc::new(StatusTracker::new(InputBackendMode::Uhid));
        let shared = Arc::new(UhidShared::new());
        let (set, mouse, kb) = make_hybrid_mocks("hybrid");
        mouse.set_resolution_multiplier(120);

        let mut router = UhidRouter::with_mock_set(
            InputBackendMode::Uhid,
            status.clone(),
            shared,
            false,
            "eis",
            "hybrid".into(),
            set,
        );

        assert!(router.is_active());
        assert_eq!(status.snapshot().active.as_deref(), Some("uhid-hybrid"));

        // Relative motion, scroll, and keys route to UHID.
        assert_eq!(
            router.inject(&Event::PointerBy { dx: 12.0, dy: -4.0 }, false, None, rt.handle()),
            (RouteOutcome::Handled, "uhid")
        );
        assert_eq!(
            router.inject(&Event::Scroll { dx: 0.0, dy: 40.0 }, false, None, rt.handle()),
            (RouteOutcome::Handled, "uhid")
        );
        assert_eq!(
            router.inject(&Event::Key { usage: 0x04, down: true }, false, None, rt.handle()),
            (RouteOutcome::Handled, "uhid")
        );
        assert_eq!(
            router.inject(&Event::Key { usage: 0x04, down: false }, false, None, rt.handle()),
            (RouteOutcome::Handled, "uhid")
        );

        assert_eq!(mouse.reports().len(), 2);
        assert_eq!(mouse.reports()[0][0], MOUSE_REPORT_ID);
        assert_eq!(kb.reports().len(), 2);
        assert_eq!(kb.reports()[0][0], KEYBOARD_REPORT_ID);

        // Absolute pointer, ButtonAt, and Text route to desktop fallback.
        assert_eq!(
            router.inject(&Event::PointerTo { x: 0.5, y: 0.5 }, false, None, rt.handle()),
            (RouteOutcome::Fallback, "eis")
        );
        assert_eq!(
            router.inject(
                &Event::ButtonAt {
                    x: 0.5,
                    y: 0.5,
                    button: Button::Left,
                    down: true,
                },
                false,
                None,
                rt.handle()
            ),
            (RouteOutcome::Fallback, "eis")
        );
        assert_eq!(
            router.inject(&Event::Text("hello".into()), false, None, rt.handle()),
            (RouteOutcome::Fallback, "eis")
        );

        let snap = status.snapshot();
        assert_eq!(snap.uhid_relative, 1);
        assert_eq!(snap.uhid_mouse, 2);
        assert_eq!(snap.uhid_keyboard, 2);
        assert_eq!(snap.uhid_abs, 0);
        assert_eq!(snap.fallback_routed, 3);
        assert_eq!(snap.wheel_hi_res_multiplier, 120);
    }

    #[test]
    fn button_at_transition_never_splits_press_and_release_across_backends() {
        let rt = test_runtime();
        let status = Arc::new(StatusTracker::new(InputBackendMode::Uhid));
        let shared = Arc::new(UhidShared::new());
        let (set, mouse, _kb) = make_hybrid_mocks("chord");

        let mut router = UhidRouter::with_mock_set(
            InputBackendMode::Uhid,
            status,
            shared,
            false,
            "eis",
            "chord".into(),
            set,
        );

        // Press Left via ButtonAt -> handled by Fallback (hybrid mode).
        assert_eq!(
            router.inject(
                &Event::ButtonAt {
                    x: 0.4,
                    y: 0.4,
                    button: Button::Left,
                    down: true,
                },
                false,
                None,
                rt.handle()
            ),
            (RouteOutcome::Fallback, "eis")
        );
        assert!(mouse.reports().is_empty());
        assert!(router.fallback_held.any());

        // Relative motion while Left is held goes to UHID mouse with buttons == 0.
        assert_eq!(
            router.inject(&Event::PointerBy { dx: 6.0, dy: 2.0 }, false, None, rt.handle()),
            (RouteOutcome::Handled, "uhid")
        );
        assert_eq!(mouse.reports().len(), 1);
        assert_eq!(mouse.reports()[0][1], 0x00);

        // Plain Button release MUST still route to Fallback (matching the ButtonAt press).
        assert_eq!(
            router.inject(
                &Event::Button {
                    button: Button::Left,
                    down: false,
                },
                false,
                None,
                rt.handle()
            ),
            (RouteOutcome::Fallback, "eis")
        );
        assert_eq!(mouse.reports().len(), 1);
        assert!(!router.fallback_held.any());

        // Next Button press cleanly claims UHID Relative mouse.
        assert_eq!(
            router.inject(
                &Event::Button {
                    button: Button::Left,
                    down: true,
                },
                false,
                None,
                rt.handle()
            ),
            (RouteOutcome::Handled, "uhid")
        );
        assert_eq!(mouse.reports().len(), 2);
        assert_eq!(mouse.reports()[1][1], 0x01);

        // Releasing via ButtonAt while UHID Relative owns the chord MUST release on UHID.
        assert_eq!(
            router.inject(
                &Event::ButtonAt {
                    x: 0.6,
                    y: 0.6,
                    button: Button::Left,
                    down: false,
                },
                false,
                None,
                rt.handle()
            ),
            (RouteOutcome::Handled, "uhid-abs")
        );
        assert_eq!(mouse.reports().len(), 3);
        assert_eq!(mouse.reports()[2][1], 0x00);
    }

    #[test]
    fn on_display_reconfigured_preserves_live_uhid_devices_and_updates_cached_layout() {
        let rt = test_runtime();
        let status = Arc::new(StatusTracker::new(InputBackendMode::UhidFull));
        let shared = Arc::new(UhidShared::new());
        let (set, mouse, kb, abs) = make_full_mocks("reconf");

        let mut router = UhidRouter::with_mock_set(
            InputBackendMode::UhidFull,
            status.clone(),
            shared,
            false,
            "eis",
            "reconf".into(),
            set,
        );

        let single_layout = LayoutInfo {
            backend_name: "eis",
            single_output_at_origin: true,
            output_name: Some("Virtual-1".into()),
            scale: 1.0,
        };
        router.on_display_reconfigured(None, Some(&single_layout), rt.handle());

        assert_eq!(
            router.inject(&Event::PointerBy { dx: 5.0, dy: 0.0 }, false, None, rt.handle()),
            (RouteOutcome::Handled, "uhid")
        );
        assert_eq!(
            router.inject(&Event::PointerTo { x: 0.25, y: 0.75 }, false, None, rt.handle()),
            (RouteOutcome::Handled, "uhid-abs")
        );
        assert_eq!(mouse.reports().len(), 1);
        assert_eq!(abs.reports().len(), 1);
        assert_eq!(abs.reports()[0][0], ABS_POINTER_REPORT_ID);

        // Simulate Agent::configure() replacing the display: UHID set MUST stay alive!
        let new_layout = LayoutInfo {
            backend_name: "wlroots",
            single_output_at_origin: false,
            output_name: Some("Virtual-2".into()),
            scale: 2.0,
        };
        router.on_display_reconfigured(None, Some(&new_layout), rt.handle());

        assert!(router.is_active());
        assert!(!mouse.is_destroyed());
        assert!(!kb.is_destroyed());
        assert!(!abs.is_destroyed());
        // Multi-output falls back safely (even with output_name set).
        assert_eq!(
            router.inject(&Event::PointerTo { x: 0.5, y: 0.5 }, false, None, rt.handle()),
            (RouteOutcome::Fallback, "wlroots")
        );
        // Same UHID mouse channel continues serving relative moves with zero FD churn.
        assert_eq!(
            router.inject(&Event::PointerBy { dx: 3.0, dy: 1.0 }, false, None, rt.handle()),
            (RouteOutcome::Handled, "uhid")
        );
        assert_eq!(mouse.reports().len(), 2);
        assert_eq!(status.snapshot().state, RouteState::Active);
    }

    #[test]
    fn lock_suspend_waits_for_fallback_release_before_resuming_with_fresh_fds() {
        let rt = test_runtime();
        let status = Arc::new(StatusTracker::new(InputBackendMode::Uhid));
        let shared = Arc::new(UhidShared::new());
        let (agent_sock, mut daemon_sock) = UnixStream::pair().unwrap();
        daemon_sock
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        shared.set_requester(make_requester(agent_sock, true));

        let (set1, mouse1, kb1) = make_hybrid_mocks("lock-1");
        let mut router = UhidRouter::with_mock_set(
            InputBackendMode::Uhid,
            status.clone(),
            shared.clone(),
            false,
            "eis",
            "lock".into(),
            set1,
        );

        // Hold a key on UHID before locking so we verify neutral release on suspend.
        assert_eq!(
            router.inject(&Event::Key { usage: 0x04, down: true }, false, None, rt.handle()),
            (RouteOutcome::Handled, "uhid")
        );
        assert_eq!(kb1.reports().len(), 1);

        let t0 = Instant::now();
        let probes = Arc::new(AtomicUsize::new(0));

        // 1. Lock triggers suspend: synchronously releases UHID held key, destroys channels off-thread.
        let p = probes.clone();
        router.maintain_at(
            t0,
            || {
                p.fetch_add(1, Ordering::Relaxed);
                true
            },
            None,
            None,
            rt.handle(),
        );
        assert_eq!(probes.load(Ordering::Relaxed), 1);
        assert!(!router.is_active());
        assert_eq!(router.state(), RouteState::Suspended);
        assert_eq!(kb1.reports().len(), 2); // press + synchronous neutral release
        wait_until(|| mouse1.is_destroyed() && kb1.is_destroyed(), Duration::from_millis(500));
        assert_eq!(status.snapshot().state, RouteState::Suspended);
        assert_eq!(status.snapshot().reason.as_deref(), Some("locked"));
        assert_eq!(status.snapshot().active.as_deref(), Some("eis"));

        // Lock probe is rate-limited within 500 ms.
        let p = probes.clone();
        router.maintain_at(
            t0 + Duration::from_millis(200),
            || {
                p.fetch_add(1, Ordering::Relaxed);
                false
            },
            None,
            None,
            rt.handle(),
        );
        assert_eq!(probes.load(Ordering::Relaxed), 1);
        assert_eq!(router.state(), RouteState::Suspended);

        // 2. While locked, user presses a button routed to desktop fallback.
        assert_eq!(
            router.inject(
                &Event::Button {
                    button: Button::Left,
                    down: true,
                },
                false,
                None,
                rt.handle()
            ),
            (RouteOutcome::Fallback, "eis")
        );
        assert!(router.fallback_held.any());

        // 3. Session unlocks after 500 ms while fallback button is STILL held -> MUST stay Suspended!
        let p = probes.clone();
        router.maintain_at(
            t0 + Duration::from_millis(600),
            || {
                p.fetch_add(1, Ordering::Relaxed);
                false
            },
            None,
            None,
            rt.handle(),
        );
        assert_eq!(probes.load(Ordering::Relaxed), 2);
        assert_eq!(router.state(), RouteState::Suspended);
        assert!(!shared.is_in_flight());

        // 4. Release fallback button -> goes to fallback, clears fallback_held.
        assert_eq!(
            router.inject(
                &Event::Button {
                    button: Button::Left,
                    down: false,
                },
                false,
                None,
                rt.handle()
            ),
            (RouteOutcome::Fallback, "eis")
        );
        assert!(!router.fallback_held.any());

        // 5. Next maintain sees !cached_locked && !fallback_held.any() -> returns Some(roles).
        let req = router.maintain_at(
            t0 + Duration::from_millis(700),
            || false,
            None,
            None,
            rt.handle(),
        );
        assert_eq!(req, Some(ROLES_HYBRID));
        assert_eq!(router.state(), RouteState::Pending);
        assert!(!shared.is_in_flight());
        assert_eq!(shared.request_fds(ROLES_HYBRID), Ok(true));
        assert!(shared.is_in_flight());
        assert!(matches!(
            ToDaemon::read(&mut daemon_sock).unwrap(),
            Some(ToDaemon::RequestUhid { roles }) if roles == ROLES_HYBRID
        ));

        // 6. Verify Pending refuses to activate mid-hold if a key is pressed before grant arrives.
        assert_eq!(
            router.inject(&Event::Key { usage: 0x05, down: true }, false, None, rt.handle()),
            (RouteOutcome::Fallback, "eis")
        );
        let (set2, mouse2, _kb2) = make_hybrid_mocks("lock-2");
        shared.deliver_mock_set(set2);
        router.poll_inbox(None, rt.handle());
        assert_eq!(router.state(), RouteState::Pending); // still held on fallback!

        // Release fallback key; next inject activates fresh UHID set!
        assert_eq!(
            router.inject(&Event::Key { usage: 0x05, down: false }, false, None, rt.handle()),
            (RouteOutcome::Fallback, "eis")
        );
        assert_eq!(
            router.inject(&Event::PointerBy { dx: 9.0, dy: -3.0 }, false, None, rt.handle()),
            (RouteOutcome::Handled, "uhid")
        );
        assert!(router.is_active());
        assert_eq!(status.snapshot().state, RouteState::Active);
        assert_eq!(status.snapshot().active.as_deref(), Some("uhid-hybrid"));
        assert_eq!(mouse2.reports().len(), 1);
    }

    #[test]
    fn uhid_write_error_returns_failed_without_replay_and_subsequent_events_fall_back() {
        let rt = test_runtime();
        let status = Arc::new(StatusTracker::new(InputBackendMode::Uhid));
        let shared = Arc::new(UhidShared::new());
        let (set, mouse, kb) = make_hybrid_mocks("err");

        let mut router = UhidRouter::with_mock_set(
            InputBackendMode::Uhid,
            status.clone(),
            shared,
            false,
            "eis",
            "err".into(),
            set,
        );

        assert_eq!(
            router.inject(&Event::Key { usage: 0x04, down: true }, false, None, rt.handle()),
            (RouteOutcome::Handled, "uhid")
        );

        mouse.set_fail_next(Some(Error::Io {
            code: libc::EIO,
            context: "simulated write error",
        }));
        assert_eq!(
            router.inject(&Event::PointerBy { dx: 7.0, dy: 0.0 }, false, None, rt.handle()),
            (RouteOutcome::Failed, "failed")
        );
        assert!(!router.is_active());
        assert_eq!(router.state(), RouteState::Fallback);
        assert_eq!(kb.reports().len(), 2); // key press + neutral release
        wait_until(|| mouse.is_destroyed() && kb.is_destroyed(), Duration::from_millis(500));

        let snap = status.snapshot();
        assert_eq!(snap.state, RouteState::Fallback);
        assert_eq!(snap.active.as_deref(), Some("eis"));
        assert_eq!(snap.reason.as_deref(), Some("io-or-lease-error"));
        assert_eq!(snap.fallback_routed, 0);

        // Subsequent events automatically fall back to desktop backend.
        assert_eq!(
            router.inject(&Event::PointerBy { dx: 3.0, dy: 1.0 }, false, None, rt.handle()),
            (RouteOutcome::Fallback, "eis")
        );
        assert_eq!(status.snapshot().fallback_routed, 1);
    }

    #[test]
    fn greeter_mode_stays_suspended_and_never_requests_fds() {
        let rt = test_runtime();
        let status = Arc::new(StatusTracker::new(InputBackendMode::Uhid));
        let shared = Arc::new(UhidShared::new());
        let (agent_sock, mut daemon_sock) = UnixStream::pair().unwrap();
        daemon_sock
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        shared.set_requester(make_requester(agent_sock, true));

        let mut router = UhidRouter::new(
            InputBackendMode::Uhid,
            status.clone(),
            shared.clone(),
            true,
            "mutter",
            "greeter".into(),
        );
        assert_eq!(router.start(false, true, None), None);
        assert_eq!(router.on_accepted(), None);

        assert!(!router.is_active());
        assert_eq!(router.state(), RouteState::Suspended);
        assert!(!shared.is_in_flight());
        let snap = status.snapshot();
        assert_eq!(snap.state, RouteState::Suspended);
        assert_eq!(snap.active.as_deref(), Some("mutter"));
        assert_eq!(snap.reason.as_deref(), Some("greeter"));

        // Maintenance must neither probe logind nor request FDs in greeter mode.
        let mut probed = false;
        assert_eq!(
            router.maintain(
                || {
                    probed = true;
                    false
                },
                None,
                None,
                rt.handle(),
            ),
            None
        );
        assert!(!probed);
        assert_eq!(router.state(), RouteState::Suspended);
        assert!(!shared.is_in_flight());

        // Events fall back cleanly and daemon socket sees zero requests.
        assert_eq!(
            router.inject(&Event::PointerBy { dx: 4.0, dy: 2.0 }, false, None, rt.handle()),
            (RouteOutcome::Fallback, "mutter")
        );
        let Err(err) = ToDaemon::read(&mut daemon_sock) else {
            panic!("expected read timeout with zero requests");
        };
        assert!(
            matches!(
                err.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ),
            "expected read timeout with zero requests, got {err:?}"
        );
    }

    #[test]
    fn legacy_daemon_without_uhid_support_never_requests_fds_and_falls_back() {
        let rt = test_runtime();
        let status = Arc::new(StatusTracker::new(InputBackendMode::Auto));
        let shared = Arc::new(UhidShared::new());
        let (agent_sock, mut daemon_sock) = UnixStream::pair().unwrap();
        daemon_sock
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        // Default UhidRequester has supported == false (legacy daemon without ClientV2 bit 7).
        shared.set_requester(make_requester(agent_sock, false));
        assert!(shared.has_requester());
        assert!(!shared.daemon_supports_uhid());

        let mut router = UhidRouter::new(
            InputBackendMode::Auto,
            status.clone(),
            shared.clone(),
            false,
            "eis",
            "legacy".into(),
        );
        assert_eq!(router.start(false, true, None), None);
        assert_eq!(router.state(), RouteState::Fallback);
        assert!(router.is_permanent_fallback());
        assert_eq!(status.snapshot().reason.as_deref(), Some("daemon-unsupported"));
        assert!(router.take_fallback_curve_pending());

        // on_accepted() and maintain() also never send RequestUhid.
        assert_eq!(router.on_accepted(), None);
        assert_eq!(router.maintain(|| false, None, None, rt.handle()), None);
        assert!(!shared.is_in_flight());

        // Even if initially_locked during start(), on_accepted() / maintain() when daemon
        // flips to unsupported transitions cleanly to Fallback("daemon-unsupported").
        let status2 = Arc::new(StatusTracker::new(InputBackendMode::Uhid));
        let shared2 = Arc::new(UhidShared::new());
        let (agent_sock2, mut daemon_sock2) = UnixStream::pair().unwrap();
        daemon_sock2
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let req2 = make_requester(agent_sock2, true);
        shared2.set_requester(req2.clone());
        let mut router2 = UhidRouter::new(
            InputBackendMode::Uhid,
            status2.clone(),
            shared2.clone(),
            false,
            "eis",
            "legacy-2".into(),
        );
        assert_eq!(router2.start(false, true, None), None);
        assert_eq!(router2.state(), RouteState::Pending);
        req2.set_supported(false);
        assert_eq!(router2.on_accepted(), None);
        assert_eq!(router2.state(), RouteState::Fallback);
        assert_eq!(status2.snapshot().reason.as_deref(), Some("daemon-unsupported"));

        // Direct request_fds on unsupported daemon refuses without writing to socket.
        assert_eq!(shared.request_fds(ROLES_HYBRID), Err("daemon-unsupported".into()));
        assert!(!shared.is_in_flight());
        for sock in [&mut daemon_sock, &mut daemon_sock2] {
            let Err(err) = ToDaemon::read(sock) else {
                panic!("legacy daemon socket must receive zero RequestUhid frames");
            };
            assert!(matches!(
                err.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ));
        }
    }

    #[test]
    fn uhid_full_abs_gating_strictly_requires_single_output_at_origin() {
        let rt = test_runtime();

        // 1. UhidFull absolute pointer gating: second display always falls back;
        //    primary uses UHID abs ONLY when single_output_at_origin == true.
        let status = Arc::new(StatusTracker::new(InputBackendMode::UhidFull));
        let shared = Arc::new(UhidShared::new());
        let (set, _mouse, _kb, _abs) = make_full_mocks("full-gate");
        let mut router = UhidRouter::with_mock_set(
            InputBackendMode::UhidFull,
            status,
            shared,
            false,
            "eis",
            "full-gate".into(),
            set,
        );

        let single = LayoutInfo {
            backend_name: "eis",
            single_output_at_origin: true,
            output_name: Some("Virtual-1".into()),
            scale: 1.0,
        };
        let multi = LayoutInfo {
            backend_name: "eis",
            single_output_at_origin: false,
            output_name: Some("Virtual-1".into()),
            scale: 1.0,
        };

        // Without cached layout, absolute pointer falls back safely.
        assert_eq!(
            router.inject(&Event::PointerTo { x: 0.5, y: 0.5 }, false, None, rt.handle()),
            (RouteOutcome::Fallback, "eis")
        );

        // Single output at origin enables UHID abs on primary, never on second display.
        router.on_display_reconfigured(None, Some(&single), rt.handle());
        assert_eq!(
            router.inject(&Event::PointerTo { x: 0.5, y: 0.5 }, true, None, rt.handle()),
            (RouteOutcome::Fallback, "eis")
        );
        assert_eq!(
            router.inject(&Event::PointerTo { x: 0.5, y: 0.5 }, false, None, rt.handle()),
            (RouteOutcome::Handled, "uhid-abs")
        );

        // Multi-output ALWAYS falls back even when output_name is present (RL3).
        router.maintain(|| false, None, Some(&multi), rt.handle());
        assert_eq!(
            router.inject(&Event::PointerTo { x: 0.5, y: 0.5 }, false, None, rt.handle()),
            (RouteOutcome::Fallback, "eis")
        );

        // Revocation tears down immediately and updates status.
        router.teardown(RouteState::Revoked, Some("permission-revoked"));
        assert!(!router.is_active());
        assert_eq!(router.state(), RouteState::Revoked);

        // 2. Eis mode stays on fallback and never requests FDs.
        let eis_status = Arc::new(StatusTracker::new(InputBackendMode::Eis));
        let eis_shared = Arc::new(UhidShared::new());
        let (agent_sock, _daemon_sock) = UnixStream::pair().unwrap();
        eis_shared.set_requester(make_requester(agent_sock, true));
        let mut eis_router = UhidRouter::new(
            InputBackendMode::Eis,
            eis_status.clone(),
            eis_shared.clone(),
            false,
            "eis",
            "eis".into(),
        );
        assert_eq!(eis_router.start(false, true, None), None);
        assert_eq!(eis_router.on_accepted(), None);
        assert_eq!(eis_router.state(), RouteState::Fallback);
        assert_eq!(eis_status.snapshot().reason.as_deref(), Some("configured-eis"));
        assert!(!eis_shared.is_in_flight());

        // 3. Daemon denial transitions Pending -> permanent Fallback with denial reason.
        let deny_status = Arc::new(StatusTracker::new(InputBackendMode::Auto));
        let deny_shared = Arc::new(UhidShared::new());
        let (agent_sock2, _daemon_sock2) = UnixStream::pair().unwrap();
        deny_shared.set_requester(make_requester(agent_sock2, true));
        let mut deny_router = UhidRouter::new(
            InputBackendMode::Auto,
            deny_status.clone(),
            deny_shared.clone(),
            false,
            "eis",
            "deny".into(),
        );
        assert_eq!(deny_router.start(false, true, None), None);
        assert_eq!(deny_router.state(), RouteState::Pending);
        assert_eq!(deny_router.on_accepted(), Some(ROLES_HYBRID));
        assert_eq!(deny_shared.request_fds(ROLES_HYBRID), Ok(true));
        deny_shared.deliver_denied("policy-denied".into());
        deny_router.poll_inbox(None, rt.handle());
        assert_eq!(deny_router.state(), RouteState::Fallback);
        assert!(deny_router.is_permanent_fallback());
        assert_eq!(deny_status.snapshot().reason.as_deref(), Some("policy-denied"));
    }

    #[test]
    fn deferred_daemon_request_waits_for_on_accepted_before_sending_request_uhid() {
        let rt = test_runtime();
        let status = Arc::new(StatusTracker::new(InputBackendMode::Uhid));
        let shared = Arc::new(UhidShared::new());
        let (agent_sock, mut daemon_sock) = UnixStream::pair().unwrap();
        daemon_sock
            .set_read_timeout(Some(Duration::from_millis(40)))
            .unwrap();
        shared.set_requester(make_requester(agent_sock, true));

        let mut router = UhidRouter::new(
            InputBackendMode::Uhid,
            status.clone(),
            shared.clone(),
            false,
            "eis",
            "defer".into(),
        );

        assert_eq!(router.start(false, true, None), None);
        assert_eq!(router.state(), RouteState::Pending);
        assert!(router.is_pending());
        assert!(!shared.is_in_flight());
        assert!(matches!(
            ToDaemon::read(&mut daemon_sock),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
        ));

        assert_eq!(router.maintain(|| false, None, None, rt.handle()), None);
        assert!(!shared.is_in_flight());

        assert_eq!(router.on_accepted(), Some(ROLES_HYBRID));
        assert_eq!(router.on_accepted(), None);
        assert!(!shared.is_in_flight());

        assert_eq!(shared.request_fds(ROLES_HYBRID), Ok(true));
        assert!(shared.is_in_flight());
        assert!(matches!(
            ToDaemon::read(&mut daemon_sock).unwrap(),
            Some(ToDaemon::RequestUhid { roles }) if roles == ROLES_HYBRID
        ));

        // Initially locked + deferred: unlocking before on_accepted() stays Suspended until on_accepted().
        let locked_shared = Arc::new(UhidShared::new());
        let (agent_sock2, mut daemon_sock2) = UnixStream::pair().unwrap();
        daemon_sock2
            .set_read_timeout(Some(Duration::from_millis(40)))
            .unwrap();
        locked_shared.set_requester(make_requester(agent_sock2, true));
        let mut locked_router = UhidRouter::new(
            InputBackendMode::Uhid,
            Arc::new(StatusTracker::new(InputBackendMode::Uhid)),
            locked_shared.clone(),
            false,
            "eis",
            "defer-lock".into(),
        );
        assert_eq!(locked_router.start(true, true, None), None);
        assert_eq!(locked_router.state(), RouteState::Suspended);
        assert_eq!(locked_router.maintain(|| false, None, None, rt.handle()), None);
        assert_eq!(locked_router.state(), RouteState::Suspended);
        assert!(matches!(
            ToDaemon::read(&mut daemon_sock2),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
        ));
        assert_eq!(locked_router.on_accepted(), Some(ROLES_HYBRID));
        assert_eq!(locked_router.state(), RouteState::Pending);

        // Non-deferred start returns Some(roles) immediately.
        let mut post_accept = UhidRouter::new(
            InputBackendMode::Uhid,
            Arc::new(StatusTracker::new(InputBackendMode::Uhid)),
            locked_shared,
            false,
            "eis",
            "post-accept".into(),
        );
        assert_eq!(post_accept.start(false, false, None), Some(ROLES_HYBRID));
        assert_eq!(post_accept.on_accepted(), None);
    }

    #[test]
    fn armed_device_set_waits_for_uhid_open_and_times_out_cleanly() {
        let rt = test_runtime();
        let status = Arc::new(StatusTracker::new(InputBackendMode::Uhid));
        let shared = Arc::new(UhidShared::new());
        let (agent_sock, _daemon_sock) = UnixStream::pair().unwrap();
        shared.set_requester(make_requester(agent_sock, true));

        let mut router = UhidRouter::new(
            InputBackendMode::Uhid,
            status.clone(),
            shared.clone(),
            false,
            "eis",
            "rm1-open".into(),
        );
        assert_eq!(router.start(false, false, None), Some(ROLES_HYBRID));

        // 1. Deliver a newly created set whose channels have NOT received UHID_OPEN yet.
        let (set1, mouse1, kb1) = make_hybrid_mocks("rm1-1");
        mouse1.set_opened(false);
        kb1.set_opened(false);
        let t0 = Instant::now();
        shared.deliver_mock_set(set1);

        // Events keep routing to Fallback while awaiting UHID_OPEN.
        assert_eq!(
            router.inject_at(t0, &Event::PointerBy { dx: 5.0, dy: 0.0 }, false, None, rt.handle()),
            (RouteOutcome::Fallback, "eis")
        );
        assert_eq!(router.state(), RouteState::Pending);
        assert!(!router.is_active());
        assert!(mouse1.reports().is_empty());
        assert_eq!(status.snapshot().reason.as_deref(), Some("awaiting-open"));

        // Even with only mouse opened (kb still closed), stay on Fallback.
        mouse1.set_opened(true);
        assert_eq!(
            router.inject_at(
                t0 + Duration::from_millis(500),
                &Event::PointerBy { dx: 3.0, dy: 1.0 },
                false,
                None,
                rt.handle()
            ),
            (RouteOutcome::Fallback, "eis")
        );
        assert_eq!(router.state(), RouteState::Pending);

        // Once all channels report UHID_OPEN (and no fallback input is held), activates cleanly!
        kb1.set_opened(true);
        assert_eq!(
            router.inject_at(
                t0 + Duration::from_millis(700),
                &Event::PointerBy { dx: 4.0, dy: -2.0 },
                false,
                None,
                rt.handle()
            ),
            (RouteOutcome::Handled, "uhid")
        );
        assert!(router.is_active());
        assert_eq!(mouse1.reports().len(), 1);

        // 2. If UHID_OPEN never arrives within OPEN_WAIT_TIMEOUT (2 s), tear down off-thread
        //    and fall back with reason "open-timeout".
        let status2 = Arc::new(StatusTracker::new(InputBackendMode::Uhid));
        let shared2 = Arc::new(UhidShared::new());
        let (agent_sock2, _daemon_sock2) = UnixStream::pair().unwrap();
        shared2.set_requester(make_requester(agent_sock2, true));
        let mut router2 = UhidRouter::new(
            InputBackendMode::Uhid,
            status2.clone(),
            shared2.clone(),
            false,
            "eis",
            "rm1-timeout".into(),
        );
        assert_eq!(router2.start(false, false, None), Some(ROLES_HYBRID));
        let (set2, mouse2, kb2) = make_hybrid_mocks("rm1-2");
        mouse2.set_opened(false);
        kb2.set_opened(false);
        shared2.deliver_mock_set(set2);

        router2.poll_inbox_at(t0, None, rt.handle());
        assert_eq!(router2.state(), RouteState::Pending);
        router2.poll_inbox_at(t0 + OPEN_WAIT_TIMEOUT - Duration::from_millis(10), None, rt.handle());
        assert_eq!(router2.state(), RouteState::Pending);
        assert!(!mouse2.is_destroyed());

        router2.poll_inbox_at(t0 + OPEN_WAIT_TIMEOUT, None, rt.handle());
        assert_eq!(router2.state(), RouteState::Fallback);
        assert!(!router2.is_permanent_fallback(), "first open-timeout schedules one bounded retry");
        assert_eq!(status2.snapshot().reason.as_deref(), Some("open-timeout"));
        wait_until(|| mouse2.is_destroyed() && kb2.is_destroyed(), Duration::from_millis(500));

        // Retry after backoff; a second open-timeout transitions to permanent fallback.
        let t_retry = t0 + OPEN_WAIT_TIMEOUT + RETRY_BACKOFF;
        assert_eq!(
            router2.maintain_at(t_retry, || false, None, None, rt.handle()),
            Some(ROLES_HYBRID)
        );
        let (set3, mouse3, kb3) = make_hybrid_mocks("rm1-3");
        mouse3.set_opened(false);
        kb3.set_opened(false);
        shared2.deliver_mock_set(set3);
        router2.poll_inbox_at(t_retry, None, rt.handle());
        router2.poll_inbox_at(t_retry + OPEN_WAIT_TIMEOUT, None, rt.handle());
        assert_eq!(router2.state(), RouteState::Fallback);
        assert!(router2.is_permanent_fallback());
        assert_eq!(status2.snapshot().reason.as_deref(), Some("open-timeout"));
        assert!(router2.take_fallback_curve_pending());
        wait_until(|| mouse3.is_destroyed() && kb3.is_destroyed(), Duration::from_millis(500));
    }

    #[test]
    fn retire_set_async_releases_synchronously_and_destroys_off_thread() {
        let mouse_inner = Arc::new(MockUhidChannel::new(&device_spec(DeviceRole::Mouse, "rm2")));
        let kb_inner = Arc::new(MockUhidChannel::new(&device_spec(DeviceRole::Keyboard, "rm2")));
        let slow_mouse = SlowDestroyChannel {
            inner: mouse_inner.clone(),
            destroy_delay: Duration::from_millis(120),
        };
        let slow_kb = SlowDestroyChannel {
            inner: kb_inner.clone(),
            destroy_delay: Duration::from_millis(120),
        };
        let mut set = UhidDeviceSet::from_channels(
            Some(Box::new(slow_mouse)),
            Some(Box::new(slow_kb)),
            None,
        );
        let status = StatusTracker::new(InputBackendMode::Uhid);
        assert_eq!(
            set.inject(&Event::Key { usage: 0x04, down: true }, false, &status),
            RouteOutcome::Handled
        );
        assert_eq!(kb_inner.reports().len(), 1);

        let started = Instant::now();
        retire_set_async(set);
        let elapsed = started.elapsed();

        // Neutral release MUST have been written synchronously before returning.
        assert_eq!(kb_inner.reports().len(), 2);
        // Must return well before the 240 ms combined destroy delay.
        assert!(
            elapsed < Duration::from_millis(80),
            "retire_set_async blocked caller for {elapsed:?}"
        );
        // Background uhid-drop thread completes destruction asynchronously.
        wait_until(
            || mouse_inner.is_destroyed() && kb_inner.is_destroyed(),
            Duration::from_secs(1),
        );
    }

    #[test]
    fn bounded_transient_failure_retry_respects_backoff_lock_hold_and_retry_limit() {
        let rt = test_runtime();
        let status = Arc::new(StatusTracker::new(InputBackendMode::Uhid));
        let shared = Arc::new(UhidShared::new());
        let (agent_sock, _daemon_sock) = UnixStream::pair().unwrap();
        shared.set_requester(make_requester(agent_sock, true));
        let (set1, mouse1, _kb1) = make_hybrid_mocks("rm7-1");

        let mut router = UhidRouter::with_mock_set(
            InputBackendMode::Uhid,
            status.clone(),
            shared.clone(),
            false,
            "eis",
            "rm7".into(),
            set1,
        );

        let t0 = Instant::now();
        mouse1.set_fail_next(Some(Error::Io {
            code: libc::EIO,
            context: "transient io error",
        }));
        assert_eq!(
            router.inject_at(t0, &Event::PointerBy { dx: 2.0, dy: 0.0 }, false, None, rt.handle()),
            (RouteOutcome::Failed, "failed")
        );
        assert_eq!(router.state(), RouteState::Fallback);
        assert!(!router.is_permanent_fallback());

        // Before 1 s backoff elapses: no retry yet.
        assert_eq!(
            router.maintain_at(
                t0 + RETRY_BACKOFF - Duration::from_millis(100),
                || false,
                None,
                None,
                rt.handle()
            ),
            None
        );
        assert_eq!(router.state(), RouteState::Fallback);

        // After 1 s backoff while locked: MUST NOT retry.
        assert_eq!(
            router.maintain_at(t0 + RETRY_BACKOFF + Duration::from_millis(500), || true, None, None, rt.handle()),
            None
        );
        assert_eq!(router.state(), RouteState::Fallback);

        // Unlocked, but user is holding a fallback key: MUST NOT retry mid-hold.
        assert_eq!(
            router.inject_at(
                t0 + RETRY_BACKOFF + Duration::from_millis(600),
                &Event::Key { usage: 0x04, down: true },
                false,
                None,
                rt.handle()
            ),
            (RouteOutcome::Fallback, "eis")
        );
        assert_eq!(
            router.maintain_at(
                t0 + RETRY_BACKOFF + Duration::from_millis(1100),
                || false,
                None,
                None,
                rt.handle()
            ),
            None
        );
        assert_eq!(router.state(), RouteState::Fallback);

        // Release fallback key -> next maintain triggers the 1 bounded retry!
        assert_eq!(
            router.inject_at(
                t0 + RETRY_BACKOFF + Duration::from_millis(1150),
                &Event::Key { usage: 0x04, down: false },
                false,
                None,
                rt.handle()
            ),
            (RouteOutcome::Fallback, "eis")
        );
        assert_eq!(
            router.maintain_at(
                t0 + RETRY_BACKOFF + Duration::from_millis(1200),
                || false,
                None,
                None,
                rt.handle()
            ),
            Some(ROLES_HYBRID)
        );
        assert_eq!(router.state(), RouteState::Pending);

        // Successful activation resets failed_retries = 0 so a future transient failure can retry again.
        let (set2, mouse2, _kb2) = make_hybrid_mocks("rm7-2");
        shared.deliver_mock_set(set2);
        router.poll_inbox_at(t0 + Duration::from_secs(3), None, rt.handle());
        assert!(router.is_active());
        assert_eq!(router.failed_retries, 0);

        // Second transient failure schedules retry; if the retry is denied, it stays permanently
        // in Fallback and NEVER retries again.
        let t_fail2 = t0 + Duration::from_secs(4);
        mouse2.set_fail_next(Some(Error::Io {
            code: libc::EIO,
            context: "second transient error",
        }));
        assert_eq!(
            router.inject_at(
                t_fail2,
                &Event::PointerBy { dx: 1.0, dy: 0.0 },
                false,
                None,
                rt.handle()
            ),
            (RouteOutcome::Failed, "failed")
        );
        assert_eq!(
            router.maintain_at(t_fail2 + RETRY_BACKOFF, || false, None, None, rt.handle()),
            Some(ROLES_HYBRID)
        );
        shared.deliver_denied("policy-denied".into());
        router.poll_inbox_at(t_fail2 + RETRY_BACKOFF + Duration::from_millis(10), None, rt.handle());
        assert_eq!(router.state(), RouteState::Fallback);
        assert!(router.is_permanent_fallback());
        assert_eq!(
            router.maintain_at(t_fail2 + Duration::from_secs(10), || false, None, None, rt.handle()),
            None
        );
    }

    #[test]
    fn flat_accel_confirmation_callback_and_epoch_cancellation_on_teardown() {
        let rt = test_runtime();
        let status = Arc::new(StatusTracker::new(InputBackendMode::Uhid));
        let shared = Arc::new(UhidShared::new());
        let (set, _mouse, _kb) = make_hybrid_mocks("flat");

        let mut router = UhidRouter::with_mock_set(
            InputBackendMode::Uhid,
            status,
            shared,
            false,
            "eis",
            "flat".into(),
            set,
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_c = calls.clone();
        router.set_on_flat_accel_confirmed(move || {
            calls_c.fetch_add(1, Ordering::Relaxed);
        });

        assert!(!router.flat_accel_confirmed());
        assert!(!router.take_flat_accel_newly_confirmed());

        // Confirming Ok(true) updates atomic flags and fires callback once.
        router.spawn_flat_accel_task(
            "rm-mouse-flat".into(),
            Box::pin(async { Ok(true) }),
            rt.handle(),
        );
        rt.block_on(async {
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        });
        assert!(router.flat_accel_confirmed());
        assert!(router.take_flat_accel_newly_confirmed());
        assert!(!router.take_flat_accel_newly_confirmed());
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        // Stale task resolving after teardown MUST NOT re-confirm flat accel or fire callback.
        let (tx, rx) = tokio::sync::oneshot::channel::<anyhow::Result<bool>>();
        router.spawn_flat_accel_task(
            "rm-mouse-stale".into(),
            Box::pin(async move { rx.await.unwrap_or(Ok(false)) }),
            rt.handle(),
        );
        router.teardown(RouteState::Idle, None);
        assert!(!router.flat_accel_confirmed());
        let _ = tx.send(Ok(true));
        rt.block_on(async {
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        });
        assert!(!router.flat_accel_confirmed());
        assert!(!router.take_flat_accel_newly_confirmed());
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn display_switch_forwarding_resets_relative_remainder() {
        let rt = test_runtime();
        let status = Arc::new(StatusTracker::new(InputBackendMode::Uhid));
        let shared = Arc::new(UhidShared::new());
        let (set, mouse, _kb) = make_hybrid_mocks("disp");

        let mut router = UhidRouter::with_mock_set(
            InputBackendMode::Uhid,
            status.clone(),
            shared,
            false,
            "eis",
            "disp".into(),
            set,
        );

        assert_eq!(
            router.inject(&Event::PointerBy { dx: 0.6, dy: 0.6 }, false, None, rt.handle()),
            (RouteOutcome::Handled, "uhid")
        );
        assert!(mouse.reports().is_empty());

        router.on_display_switch(1);
        assert_eq!(status.snapshot().fallback_routed, 0);

        assert_eq!(
            router.inject(&Event::PointerBy { dx: 0.6, dy: 0.6 }, false, None, rt.handle()),
            (RouteOutcome::Handled, "uhid")
        );
        assert!(mouse.reports().is_empty());

        assert_eq!(
            router.inject(&Event::PointerBy { dx: 0.6, dy: 0.6 }, false, None, rt.handle()),
            (RouteOutcome::Handled, "uhid")
        );
        assert_eq!(mouse.reports().len(), 1);
        let rep = &mouse.reports()[0];
        assert_eq!(i16::from_le_bytes([rep[2], rep[3]]), 1);
        assert_eq!(i16::from_le_bytes([rep[4], rep[5]]), 1);

        assert_eq!(
            router.inject(&Event::PointerBy { dx: 0.7, dy: 0.7 }, false, None, rt.handle()),
            (RouteOutcome::Handled, "uhid")
        );
        assert_eq!(mouse.reports().len(), 1);
        assert_eq!(
            router.inject(&Event::Display(0), false, None, rt.handle()),
            (RouteOutcome::Fallback, "eis")
        );
        assert_eq!(
            router.inject(&Event::PointerBy { dx: 0.5, dy: 0.5 }, false, None, rt.handle()),
            (RouteOutcome::Handled, "uhid")
        );
        assert_eq!(mouse.reports().len(), 1);
    }

    #[test]
    fn three_owner_abs_toggle_mid_chord_never_wedges_fallback_held() {
        let rt = test_runtime();
        let status = Arc::new(StatusTracker::new(InputBackendMode::UhidFull));
        let shared = Arc::new(UhidShared::new());
        let (set, _mouse, _kb, abs) = make_full_mocks("3owner");
        let mut router = UhidRouter::with_mock_set(
            InputBackendMode::UhidFull,
            status,
            shared,
            false,
            "eis",
            "3owner".into(),
            set,
        );

        let multi = LayoutInfo {
            backend_name: "eis",
            single_output_at_origin: false,
            output_name: Some("Virtual-1".into()),
            scale: 1.0,
        };
        let single = LayoutInfo {
            backend_name: "eis",
            single_output_at_origin: true,
            output_name: Some("Virtual-1".into()),
            scale: 1.0,
        };
        router.on_display_reconfigured(None, Some(&multi), rt.handle());

        // Press ButtonAt while multi-output -> routed to Fallback, recorded in FallbackHeld.
        assert_eq!(
            router.inject(
                &Event::ButtonAt {
                    x: 0.3,
                    y: 0.3,
                    button: Button::Left,
                    down: true,
                },
                false,
                None,
                rt.handle()
            ),
            (RouteOutcome::Fallback, "eis")
        );
        assert!(router.fallback_held.any());
        assert!(abs.reports().is_empty());

        // Layout switches to single_output_at_origin mid-drag!
        router.on_display_reconfigured(None, Some(&single), rt.handle());

        // Release MUST still route to Fallback so FallbackHeld clears cleanly and never wedges.
        assert_eq!(
            router.inject(
                &Event::ButtonAt {
                    x: 0.5,
                    y: 0.5,
                    button: Button::Left,
                    down: false,
                },
                false,
                None,
                rt.handle()
            ),
            (RouteOutcome::Fallback, "eis")
        );
        assert!(!router.fallback_held.any());
        assert!(abs.reports().is_empty());

        // Next ButtonAt claims AbsUhid; even if layout reverts to multi-output mid-drag, release stays on AbsUhid.
        assert_eq!(
            router.inject(
                &Event::ButtonAt {
                    x: 0.4,
                    y: 0.4,
                    button: Button::Left,
                    down: true,
                },
                false,
                None,
                rt.handle()
            ),
            (RouteOutcome::Handled, "uhid-abs")
        );
        assert!(!router.fallback_held.any());
        assert_eq!(abs.reports().len(), 1);

        router.on_display_reconfigured(None, Some(&multi), rt.handle());
        assert_eq!(
            router.inject(
                &Event::Button {
                    button: Button::Left,
                    down: false,
                },
                false,
                None,
                rt.handle()
            ),
            (RouteOutcome::Handled, "uhid")
        );
        assert!(!router.fallback_held.any());
        assert_eq!(abs.reports().len(), 2);
    }

    #[test]
    fn revoke_teardown_destroys_active_devices_and_blocks_resume_or_late_accept() {
        let rt = test_runtime();
        let status = Arc::new(StatusTracker::new(InputBackendMode::Uhid));
        let shared = Arc::new(UhidShared::new());
        let (agent_sock, _daemon_sock) = UnixStream::pair().unwrap();
        shared.set_requester(make_requester(agent_sock, true));
        let (set, mouse, kb) = make_hybrid_mocks("revoke");

        let mut router = UhidRouter::with_mock_set(
            InputBackendMode::Uhid,
            status.clone(),
            shared.clone(),
            false,
            "eis",
            "revoke".into(),
            set,
        );

        assert_eq!(
            router.inject(&Event::Key { usage: 0x04, down: true }, false, None, rt.handle()),
            (RouteOutcome::Handled, "uhid")
        );
        assert_eq!(
            router.inject(&Event::PointerBy { dx: 1.0, dy: 0.0 }, false, None, rt.handle()),
            (RouteOutcome::Handled, "uhid")
        );
        assert_eq!(
            router.inject(
                &Event::Button {
                    button: Button::Left,
                    down: true,
                },
                false,
                None,
                rt.handle()
            ),
            (RouteOutcome::Handled, "uhid")
        );

        router.teardown(RouteState::Revoked, Some("permission-revoked"));

        assert!(!router.is_active());
        assert_eq!(router.state(), RouteState::Revoked);
        assert_eq!(kb.reports().len(), 2); // press + neutral release
        assert_eq!(mouse.reports().len(), 3); // move + press + neutral release
        wait_until(|| mouse.is_destroyed() && kb.is_destroyed(), Duration::from_millis(500));
        let snap = status.snapshot();
        assert_eq!(snap.state, RouteState::Revoked);
        assert_eq!(snap.active, None);
        assert_eq!(snap.reason.as_deref(), Some("permission-revoked"));

        // Revoked router never resumes on maintain and retires any late-delivered set.
        let (late_set, late_mouse, late_kb) = make_hybrid_mocks("late");
        shared.deliver_mock_set(late_set);
        assert_eq!(router.maintain(|| false, None, None, rt.handle()), None);
        assert!(!shared.has_inbox());
        assert_eq!(router.state(), RouteState::Revoked);
        wait_until(
            || late_mouse.is_destroyed() && late_kb.is_destroyed(),
            Duration::from_millis(500),
        );

        // Revoking while awaiting_accept cancels any deferred request on on_accepted().
        let mut pending = UhidRouter::new(
            InputBackendMode::Uhid,
            Arc::new(StatusTracker::new(InputBackendMode::Uhid)),
            shared,
            false,
            "eis",
            "revoke-pending".into(),
        );
        assert_eq!(pending.start(false, true, None), None);
        pending.teardown(RouteState::Revoked, Some("permission-revoked"));
        assert_eq!(pending.on_accepted(), None);
        assert_eq!(pending.state(), RouteState::Revoked);
    }

    #[test]
    fn release_all_neutralizes_held_inputs_and_prevents_configure_lease_expiry() {
        let rt = test_runtime();
        let status = Arc::new(StatusTracker::new(InputBackendMode::Uhid));
        let shared = Arc::new(UhidShared::new());
        let (set, mouse, kb) = make_hybrid_mocks("relall");

        let mut router = UhidRouter::with_mock_set(
            InputBackendMode::Uhid,
            status.clone(),
            shared,
            false,
            "eis",
            "relall".into(),
            set,
        );

        assert_eq!(
            router.inject(&Event::Key { usage: 0x04, down: true }, false, None, rt.handle()),
            (RouteOutcome::Handled, "uhid")
        );
        assert_eq!(kb.reports().len(), 1);

        router.release_all();
        assert_eq!(kb.reports().len(), 2);
        assert!(router.is_active());
        assert!(!mouse.is_destroyed());
        assert!(!kb.is_destroyed());

        let later = Instant::now() + Duration::from_secs(3);
        assert_eq!(router.maintain_at(later, || false, None, None, rt.handle()), None);
        assert!(router.is_active());
        assert_eq!(status.snapshot().state, RouteState::Active);
    }

    #[test]
    fn uhid_shared_atomic_ordering_and_generation_gating() {
        let shared = Arc::new(UhidShared::new());
        let (agent_sock, mut daemon_sock) = UnixStream::pair().unwrap();
        daemon_sock
            .set_read_timeout(Some(Duration::from_millis(40)))
            .unwrap();
        shared.set_requester(make_requester(agent_sock, true));

        // Generation-checked dispatch skips stale requests and retires stale sets after clear_inbox().
        let g0 = shared.generation();
        shared.clear_inbox();
        assert_eq!(shared.generation(), g0 + 1);
        assert_eq!(shared.request_fds_if_generation(ROLES_HYBRID, g0), Ok(false));
        assert!(!shared.is_in_flight());
        assert!(matches!(
            ToDaemon::read(&mut daemon_sock),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
        ));
        shared.deliver_denied_if_generation("stale-err".into(), g0);
        assert!(!shared.has_inbox());

        let (stale_set, stale_mouse, stale_kb) = make_hybrid_mocks("stale-gen");
        assert!(!shared.deliver_set_if_generation(stale_set, g0));
        assert!(!shared.has_inbox());
        wait_until(
            || stale_mouse.is_destroyed() && stale_kb.is_destroyed(),
            Duration::from_millis(500),
        );

        // Matching generation succeeds and writes RequestUhid.
        let g1 = shared.generation();
        assert_eq!(shared.request_fds_if_generation(ROLES_HYBRID, g1), Ok(true));
        assert!(shared.is_in_flight());
        assert!(matches!(
            ToDaemon::read(&mut daemon_sock).unwrap(),
            Some(ToDaemon::RequestUhid { roles }) if roles == ROLES_HYBRID
        ));
        assert_eq!(shared.request_fds(ROLES_HYBRID), Ok(false));

        // Deliver denied atomically publishes inbox before clearing in_flight.
        shared.deliver_denied("denied".into());
        assert!(!shared.is_in_flight());
        assert!(shared.has_inbox());
        assert!(matches!(shared.take_inbox(), Some(Err(ref r)) if r == "denied"));
        assert!(!shared.has_inbox());

        // Multi-threaded atomic ordering stress: observing in_flight == false after
        // deliver_mock_set / deliver_denied MUST already observe has_inbox == true.
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let s_reader = shared.clone();
        let b_reader = barrier.clone();
        let reader = std::thread::spawn(move || {
            for _ in 0..200 {
                b_reader.wait();
                while s_reader.is_in_flight() {
                    std::hint::spin_loop();
                }
                assert!(
                    s_reader.has_inbox(),
                    "in_flight cleared before has_inbox was published!"
                );
                assert!(s_reader.take_inbox().is_some());
                b_reader.wait();
            }
        });
        for i in 0..200 {
            shared.in_flight.store(true, Ordering::Release);
            barrier.wait();
            if i % 2 == 0 {
                let (set, _, _) = make_hybrid_mocks("stress");
                shared.deliver_mock_set(set);
            } else {
                shared.deliver_denied(format!("denied-{i}"));
            }
            barrier.wait();
        }
        reader.join().unwrap();
    }

    #[test]
    fn on_request_failed_transitions_pending_to_fallback() {
        let status = Arc::new(StatusTracker::new(InputBackendMode::Uhid));
        let shared = Arc::new(UhidShared::new());
        let (agent_sock, _daemon_sock) = UnixStream::pair().unwrap();
        shared.set_requester(make_requester(agent_sock, true));

        let mut router = UhidRouter::new(
            InputBackendMode::Uhid,
            status.clone(),
            shared,
            false,
            "eis",
            "reqfail".into(),
        );
        assert_eq!(router.start(false, true, None), None);
        assert_eq!(router.on_accepted(), Some(ROLES_HYBRID));
        router.on_request_failed("uhid-request-failed: broken pipe");
        assert_eq!(router.state(), RouteState::Fallback);
        assert!(router.is_permanent_fallback());
        assert!(router.take_fallback_curve_pending());
        assert_eq!(
            status.snapshot().reason.as_deref(),
            Some("uhid-request-failed: broken pipe")
        );
    }

    #[test]
    fn may_route_event_to_uhid_preserves_eis_coalescing_when_inactive_and_flushes_before_uhid() {
        let rt = test_runtime();
        let status = Arc::new(StatusTracker::new(InputBackendMode::Uhid));
        let shared = Arc::new(UhidShared::new());
        let (set, _, _) = make_hybrid_mocks("flush-gate");
        let mut router = UhidRouter::with_mock_set(
            InputBackendMode::Uhid,
            status,
            shared,
            false,
            "eis",
            "flush-gate".into(),
            set,
        );

        // Hybrid active: relative/key/scroll/button flush EIS before UHID; PointerTo/ButtonAt(down) stay EIS.
        assert!(router.may_route_event_to_uhid(&Event::Key { usage: 0x04, down: true }, false));
        assert!(router.may_route_event_to_uhid(&Event::PointerBy { dx: 1.0, dy: 0.0 }, false));
        assert!(router.may_route_event_to_uhid(&Event::Scroll { dx: 0.0, dy: 10.0 }, false));
        assert!(router.may_route_event_to_uhid(&Event::Button { button: Button::Left, down: true }, false));
        assert!(router.may_route_event_to_uhid(
            &Event::ButtonAt { x: 0.5, y: 0.5, button: Button::Left, down: false },
            false
        ));
        assert!(!router.may_route_event_to_uhid(&Event::PointerTo { x: 0.5, y: 0.5 }, false));
        assert!(!router.may_route_event_to_uhid(
            &Event::ButtonAt { x: 0.5, y: 0.5, button: Button::Left, down: true },
            false
        ));

        // When suspended/fallback, nothing routes to UHID so EIS burst coalescing stays intact.
        router.suspend_if_locked();
        assert_eq!(router.state(), RouteState::Suspended);
        assert!(!router.may_route_event_to_uhid(&Event::Key { usage: 0x04, down: true }, false));
        assert!(!router.may_route_event_to_uhid(&Event::PointerBy { dx: 1.0, dy: 0.0 }, false));
        let _ = rt;
    }
}
