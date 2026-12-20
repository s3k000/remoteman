//! Session-scoped Linux `/dev/uhid` router, daemon FD handoff inbox, lock/greeter
//! suspension, and fallback held-input protection.

use std::collections::HashSet;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use remoteman_core::Event;
use remoteman_core::relay::UhidRequester;
use remoteman_desktop::{LayoutInfo, VirtualDisplay};
use remoteman_uhid::guard::button_bit;
use remoteman_uhid::{InputBackendMode, RouteOutcome, RouteState, StatusTracker, UhidDeviceSet};

/// Minimum interval between `logind::locked()` probes from periodic maintenance.
pub const LOCK_RECHECK_INTERVAL: Duration = Duration::from_millis(500);

type InboxItem = Result<(u8, Vec<OwnedFd>), String>;

/// State shared between `Agent` (handler thread receiving daemon UHID replies) and
/// `UhidRouter` (input worker thread consuming granted FDs and issuing requests).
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

    pub fn deliver_granted(&self, roles: u8, fds: Vec<OwnedFd>) {
        let mut inbox = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
        *inbox = Some(Ok((roles, fds)));
        self.has_inbox.store(true, Ordering::Release);
        self.in_flight.store(false, Ordering::Release);
    }

    pub fn deliver_denied(&self, reason: String) {
        let mut inbox = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
        *inbox = Some(Err(reason));
        self.has_inbox.store(true, Ordering::Release);
        self.in_flight.store(false, Ordering::Release);
    }

    /// Delivers a local request-failure denial only if no teardown/suspend has
    /// advanced the shared generation since the request was queued.
    pub fn deliver_denied_if_generation(&self, reason: String, expected_gen: u64) {
        let mut inbox = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
        if self.generation.load(Ordering::Acquire) != expected_gen {
            return;
        }
        *inbox = Some(Err(reason));
        self.has_inbox.store(true, Ordering::Release);
        self.in_flight.store(false, Ordering::Release);
    }

    /// Drops any unconsumed FDs cleanly on session stop, suspend, or revocation,
    /// and advances the request generation so stale background requests are ignored.
    pub fn clear_inbox(&self) {
        let mut inbox = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
        let _ = inbox.take();
        self.has_inbox.store(false, Ordering::Release);
        self.in_flight.store(false, Ordering::Release);
        self.generation.fetch_add(1, Ordering::AcqRel);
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
        if self.in_flight.swap(true, Ordering::AcqRel) {
            return Ok(false);
        }
        if let Some(expected) = expected_gen
            && self.generation.load(Ordering::Acquire) != expected
        {
            self.in_flight.store(false, Ordering::Release);
            return Ok(false);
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

    fn take_inbox_if(&self, allow_granted: bool) -> Option<InboxItem> {
        if !self.has_inbox.load(Ordering::Acquire) {
            return None;
        }
        let mut inbox = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
        match inbox.as_ref() {
            None => {
                self.has_inbox.store(false, Ordering::Release);
                None
            }
            Some(Ok(_)) if !allow_granted => None,
            Some(_) => {
                let item = inbox.take();
                self.has_inbox.store(false, Ordering::Release);
                item
            }
        }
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

#[cfg(test)]
type MockFactory = Box<dyn FnMut(u8) -> Result<UhidDeviceSet, remoteman_uhid::Error> + Send>;

/// Owns the active `UhidDeviceSet` for one remote session, coordinating daemon FD
/// activation, lock/greeter suspension, compositor absolute-output binding, and
/// fallback routing.
pub struct UhidRouter {
    mode: InputBackendMode,
    status: Arc<StatusTracker>,
    shared: Arc<UhidShared>,
    set: Option<UhidDeviceSet>,
    state: RouteState,
    is_greeter: bool,
    fallback_name: &'static str,
    fallback_held: FallbackHeld,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    session_tag: String,
    last_lock_check: Option<Instant>,
    cached_locked: bool,
    awaiting_accept: bool,
    abs_bound_output: Arc<Mutex<Option<String>>>,
    abs_bind_epoch: Arc<AtomicU64>,
    abs_bind_task: Option<tokio::task::JoinHandle<()>>,
    standalone_tried: bool,
    #[cfg(test)]
    mock_factory: Option<MockFactory>,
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
            state: RouteState::Idle,
            is_greeter,
            fallback_name,
            fallback_held: FallbackHeld::default(),
            session_tag,
            last_lock_check: None,
            cached_locked: false,
            awaiting_accept: false,
            abs_bound_output: Arc::new(Mutex::new(None)),
            abs_bind_epoch: Arc::new(AtomicU64::new(0)),
            abs_bind_task: None,
            standalone_tried: false,
            #[cfg(test)]
            mock_factory: None,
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
            state: RouteState::Active,
            is_greeter,
            fallback_name,
            fallback_held: FallbackHeld::default(),
            session_tag,
            last_lock_check: None,
            cached_locked: false,
            awaiting_accept: false,
            abs_bound_output: Arc::new(Mutex::new(None)),
            abs_bind_epoch: Arc::new(AtomicU64::new(0)),
            abs_bind_task: None,
            standalone_tried: false,
            mock_factory: None,
        }
    }

    #[cfg(test)]
    fn set_mock_factory(&mut self, factory: MockFactory) {
        self.mock_factory = Some(factory);
    }

    #[cfg(test)]
    fn set_abs_bound_output(&mut self, output: Option<String>) {
        *self
            .abs_bound_output
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = output;
    }

    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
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
    ///   - When `defer_daemon_request` is `true` (inside `HostHandler::connected()`),
    ///     enters `Pending` / `Suspended` / `Fallback` and returns `None`; the caller
    ///     must invoke [`Self::on_accepted`] from `HostHandler::accepted()` strictly
    ///     AFTER `Accepted` / `AcceptedFast` has been written to `remotemand`.
    ///   - When `defer_daemon_request` is `false` (already accepted), returns
    ///     `Some(roles)` when ready so the caller issues `UhidShared::request_fds(roles)`
    ///     outside the `UhidRouter` mutex.
    pub fn start(&mut self, initially_locked: bool, defer_daemon_request: bool) -> Option<u8> {
        self.status.reset();
        self.status.set_requested(self.mode);
        self.cached_locked = initially_locked;
        self.last_lock_check = None;
        self.awaiting_accept = defer_daemon_request && self.shared.has_requester();

        if !self.mode.uses_uhid() {
            self.awaiting_accept = false;
            self.state = RouteState::Fallback;
            self.status.set_route(
                Some(self.fallback_name),
                RouteState::Fallback,
                Some("configured-eis"),
            );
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
            || self.cached_locked
            || !self.shared.has_requester()
        {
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
            self.state = RouteState::Fallback;
            self.status.set_route(
                Some(self.fallback_name),
                RouteState::Fallback,
                Some(reason),
            );
        }
    }

    pub fn shared_generation(&self) -> u64 {
        self.shared.generation()
    }

    fn prepare_request_or_open(&mut self) -> Option<u8> {
        if self.shared.has_requester() {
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
            self.state = RouteState::Fallback;
            self.status.set_route(
                Some(self.fallback_name),
                RouteState::Fallback,
                Some("open-failed"),
            );
            return None;
        }

        #[cfg(target_os = "linux")]
        {
            match UhidDeviceSet::open_direct(self.mode.requested_roles(), &self.session_tag) {
                Ok(set) => {
                    let active_label = Self::active_label(&set);
                    let mult = set.wheel_multiplier();
                    self.set = Some(set);
                    self.state = RouteState::Active;
                    self.status
                        .set_route(Some(active_label), RouteState::Active, None);
                    self.status.set_multiplier(mult);
                    tracing::info!(
                        active = active_label,
                        wheel_mult = mult,
                        "opened /dev/uhid directly"
                    );
                }
                Err(err) => {
                    self.standalone_tried = true;
                    tracing::info!(
                        %err,
                        fallback = self.fallback_name,
                        "direct /dev/uhid open unavailable; using fallback"
                    );
                    self.state = RouteState::Fallback;
                    self.status.set_route(
                        Some(self.fallback_name),
                        RouteState::Fallback,
                        Some("open-failed"),
                    );
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.standalone_tried = true;
            self.state = RouteState::Fallback;
            self.status.set_route(
                Some(self.fallback_name),
                RouteState::Fallback,
                Some("open-failed"),
            );
        }
        None
    }

    fn clear_abs_binding(&mut self) {
        if let Some(handle) = self.abs_bind_task.take() {
            handle.abort();
        }
        let mut guard = self
            .abs_bound_output
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.abs_bind_epoch.fetch_add(1, Ordering::AcqRel);
        *guard = None;
    }

    fn try_bind_abs_output(
        &mut self,
        desktop: Option<&VirtualDisplay>,
        layout: Option<&LayoutInfo>,
        runtime: &tokio::runtime::Handle,
    ) {
        self.clear_abs_binding();
        if self.mode != InputBackendMode::UhidFull {
            return;
        }
        let Some(uniq) = self
            .set
            .as_ref()
            .and_then(UhidDeviceSet::abs_uniq)
            .map(str::to_owned)
        else {
            return;
        };
        let Some(desktop) = desktop else {
            return;
        };
        let Some(fut) = desktop.bind_uhid_abs_output(&uniq) else {
            return;
        };
        let output_name = layout
            .and_then(|l| l.output_name.clone())
            .or_else(|| desktop.layout_info().output_name);
        let epoch = self.abs_bind_epoch.load(Ordering::Acquire);
        let bound_slot = self.abs_bound_output.clone();
        let epoch_ref = self.abs_bind_epoch.clone();
        self.abs_bind_task = Some(runtime.spawn(async move {
            match fut.await {
                Ok(true) => {
                    let mut guard = bound_slot.lock().unwrap_or_else(|e| e.into_inner());
                    if epoch_ref.load(Ordering::Acquire) == epoch {
                        tracing::info!(
                            uniq,
                            output = ?output_name,
                            "bound UHID absolute pointer to virtual output"
                        );
                        *guard = output_name;
                    }
                }
                Ok(false) => {
                    tracing::debug!(uniq, "compositor did not bind UHID absolute pointer output");
                }
                Err(err) => {
                    tracing::warn!(uniq, "failed to bind UHID absolute pointer output: {err:#}");
                }
            }
        }));
    }

    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    fn activate_set(
        &mut self,
        set: UhidDeviceSet,
        desktop: Option<&VirtualDisplay>,
        layout: Option<&LayoutInfo>,
        runtime: &tokio::runtime::Handle,
    ) {
        let active_label = Self::active_label(&set);
        let mult = set.wheel_multiplier();
        self.set = Some(set);
        self.state = RouteState::Active;
        self.status
            .set_route(Some(active_label), RouteState::Active, None);
        self.status.set_multiplier(mult);
        self.try_bind_abs_output(desktop, layout, runtime);
        tracing::info!(
            active = active_label,
            wheel_mult = mult,
            abs_binding_async = self.abs_bind_task.is_some(),
            "UHID input route active"
        );
    }

    pub fn poll_inbox(
        &mut self,
        desktop: Option<&VirtualDisplay>,
        layout: Option<&LayoutInfo>,
        runtime: &tokio::runtime::Handle,
    ) {
        if !self.shared.has_inbox() {
            return;
        }
        if self.state != RouteState::Pending {
            let _ = self.shared.take_inbox_if(true);
            return;
        }
        let allow_granted = !self.fallback_held.any();
        let Some(item) = self.shared.take_inbox_if(allow_granted) else {
            return;
        };
        match item {
            Ok((roles, fds)) => {
                #[cfg(test)]
                if self.mock_factory.is_some() {
                    let expected = remoteman_uhid::DeviceRole::roles_in_mask(roles).len();
                    if fds.len() != expected {
                        self.state = RouteState::Fallback;
                        self.status.set_route(
                            Some(self.fallback_name),
                            RouteState::Fallback,
                            Some("uhid-fd-count-mismatch"),
                        );
                        return;
                    }
                    drop(fds);
                    let created = self.mock_factory.as_mut().unwrap()(roles);
                    match created {
                        Ok(set) => self.activate_set(set, desktop, layout, runtime),
                        Err(_) => {
                            self.state = RouteState::Fallback;
                            self.status.set_route(
                                Some(self.fallback_name),
                                RouteState::Fallback,
                                Some("uhid-init-failed"),
                            );
                        }
                    }
                    return;
                }

                #[cfg(target_os = "linux")]
                {
                    match UhidDeviceSet::from_fds(roles, fds, &self.session_tag) {
                        Ok(set) => self.activate_set(set, desktop, layout, runtime),
                        Err(err) => {
                            tracing::warn!(
                                %err,
                                fallback = self.fallback_name,
                                "failed to create UHID devices from granted FDs; using fallback"
                            );
                            self.state = RouteState::Fallback;
                            self.status.set_route(
                                Some(self.fallback_name),
                                RouteState::Fallback,
                                Some("uhid-init-failed"),
                            );
                        }
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (roles, fds, desktop, layout, runtime);
                    self.state = RouteState::Fallback;
                    self.status.set_route(
                        Some(self.fallback_name),
                        RouteState::Fallback,
                        Some("unsupported-platform"),
                    );
                }
            }
            Err(reason) => {
                tracing::info!(
                    reason = %reason,
                    fallback = self.fallback_name,
                    "UHID FD request denied; using fallback"
                );
                self.state = RouteState::Fallback;
                self.status.set_route(
                    Some(self.fallback_name),
                    RouteState::Fallback,
                    Some(&reason),
                );
            }
        }
    }

    /// Returns `true` when `inject()` needs a `LayoutInfo` snapshot (either pending
    /// inbox activation or `UhidFull` absolute pointer eligibility checks).
    pub fn needs_layout(&self, event: &Event, use_second_display: bool) -> bool {
        if self.shared.has_inbox() {
            return true;
        }
        self.state == RouteState::Active
            && !use_second_display
            && self.mode == InputBackendMode::UhidFull
            && matches!(
                event,
                Event::PointerTo { .. } | Event::ButtonAt { .. } | Event::Button { .. }
            )
    }

    /// Notifies the active UHID device set of an `Event::Display(index)` target switch
    /// so accumulated sub-pixel relative motion remainder is reset without counting the
    /// control event as a desktop fallback.
    pub fn on_display_switch(&mut self, index: u8) {
        if self.state == RouteState::Active
            && let Some(set) = self.set.as_mut()
            && set.inject(&Event::Display(index), false, &self.status) == RouteOutcome::Failed
        {
            self.set = None;
            self.clear_abs_binding();
            self.state = RouteState::Fallback;
            self.status.set_route(
                Some(self.fallback_name),
                RouteState::Fallback,
                Some("io-or-lease-error"),
            );
        }
    }

    pub fn inject(
        &mut self,
        event: &Event,
        use_second_display: bool,
        desktop: Option<&VirtualDisplay>,
        layout: Option<&LayoutInfo>,
        runtime: &tokio::runtime::Handle,
    ) -> (RouteOutcome, &'static str) {
        self.poll_inbox(desktop, layout, runtime);

        if self.state == RouteState::Active && self.set.is_some() {
            let allow_uhid_abs = !use_second_display
                && self.mode == InputBackendMode::UhidFull
                && layout.is_some_and(|l| {
                    l.single_output_at_origin || {
                        let bound = self
                            .abs_bound_output
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        bound.is_some() && *bound == l.output_name
                    }
                });
            let outcome = self
                .set
                .as_mut()
                .unwrap()
                .inject(event, allow_uhid_abs, &self.status);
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
                    self.set = None;
                    self.clear_abs_binding();
                    self.state = RouteState::Fallback;
                    self.status.set_route(
                        Some(self.fallback_name),
                        RouteState::Fallback,
                        Some("io-or-lease-error"),
                    );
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

    /// Periodic lock/lease/inbox maintenance. Returns `Some(roles)` when the caller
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
        if !self.mode.uses_uhid()
            || self.is_greeter
            || matches!(
                self.state,
                RouteState::Idle | RouteState::Revoked | RouteState::Fallback | RouteState::Error
            )
        {
            if self.shared.has_inbox() {
                self.shared.clear_inbox();
            }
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
                if self.state == RouteState::Active {
                    self.try_bind_abs_output(desktop, layout, runtime);
                }
            }
        }

        let alive = self
            .set
            .as_mut()
            .is_none_or(|set| set.maintain(now, true, &self.status));
        if !alive {
            self.set = None;
            self.clear_abs_binding();
            self.state = RouteState::Fallback;
            self.status.set_route(
                Some(self.fallback_name),
                RouteState::Fallback,
                Some("io-or-lease-error"),
            );
        }

        if roles_to_request.is_none() {
            self.poll_inbox(desktop, layout, runtime);
        }
        roles_to_request
    }

    fn suspend(&mut self, reason: &'static str) {
        if let Some(mut set) = self.set.take() {
            set.release_all_and_destroy();
        }
        self.clear_abs_binding();
        self.shared.clear_inbox();
        self.state = RouteState::Suspended;
        self.status
            .set_route(Some(self.fallback_name), RouteState::Suspended, Some(reason));
    }

    /// Called when `Agent::configure()` replaces `VirtualDisplay`. Keeps the live
    /// `UhidDeviceSet` and its `/dev/uhid` FDs intact, only refreshing compositor
    /// absolute-output binding when `UhidFull` is active.
    pub fn on_display_reconfigured(
        &mut self,
        desktop: Option<&VirtualDisplay>,
        layout: Option<&LayoutInfo>,
        runtime: &tokio::runtime::Handle,
    ) {
        if let Some(l) = layout {
            self.fallback_name = l.backend_name;
        }
        if self.state == RouteState::Active && self.set.is_some() {
            self.try_bind_abs_output(desktop, layout, runtime);
        } else {
            self.clear_abs_binding();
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
        self.clear_abs_binding();
        if let Some(mut set) = self.set.take() {
            set.release_all_and_destroy();
        }
        self.shared.clear_inbox();
        self.fallback_held.clear();
        self.state = state;
        let active = match state {
            RouteState::Fallback | RouteState::Suspended => Some(self.fallback_name),
            _ => None,
        };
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
        self.clear_abs_binding();
        if let Some(mut set) = self.set.take() {
            set.release_all_and_destroy();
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
        fn is_alive(&self) -> bool {
            self.0.is_alive()
        }
        fn uniq(&self) -> &str {
            self.0.uniq()
        }
    }

    fn test_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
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

    fn open_dev_null() -> OwnedFd {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")
            .unwrap()
            .into()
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
            router.inject(
                &Event::PointerBy { dx: 12.0, dy: -4.0 },
                false,
                None,
                None,
                rt.handle()
            ),
            (RouteOutcome::Handled, "uhid")
        );
        assert_eq!(
            router.inject(
                &Event::Scroll { dx: 0.0, dy: 40.0 },
                false,
                None,
                None,
                rt.handle()
            ),
            (RouteOutcome::Handled, "uhid")
        );
        assert_eq!(
            router.inject(
                &Event::Key {
                    usage: 0x04,
                    down: true,
                },
                false,
                None,
                None,
                rt.handle()
            ),
            (RouteOutcome::Handled, "uhid")
        );
        assert_eq!(
            router.inject(
                &Event::Key {
                    usage: 0x04,
                    down: false,
                },
                false,
                None,
                None,
                rt.handle()
            ),
            (RouteOutcome::Handled, "uhid")
        );

        assert_eq!(mouse.reports().len(), 2);
        assert_eq!(mouse.reports()[0][0], MOUSE_REPORT_ID);
        assert_eq!(kb.reports().len(), 2);
        assert_eq!(kb.reports()[0][0], KEYBOARD_REPORT_ID);

        // Absolute pointer, ButtonAt, and Text route to desktop fallback.
        assert_eq!(
            router.inject(
                &Event::PointerTo { x: 0.5, y: 0.5 },
                false,
                None,
                None,
                rt.handle()
            ),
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
                None,
                rt.handle()
            ),
            (RouteOutcome::Fallback, "eis")
        );
        assert_eq!(
            router.inject(
                &Event::Text("hello".into()),
                false,
                None,
                None,
                rt.handle()
            ),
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
                None,
                rt.handle()
            ),
            (RouteOutcome::Fallback, "eis")
        );
        assert!(mouse.reports().is_empty());
        assert!(router.fallback_held.any());

        // Relative motion while Left is held goes to UHID mouse with buttons == 0.
        assert_eq!(
            router.inject(
                &Event::PointerBy { dx: 6.0, dy: 2.0 },
                false,
                None,
                None,
                rt.handle()
            ),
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
                None,
                rt.handle()
            ),
            (RouteOutcome::Handled, "uhid-abs")
        );
        assert_eq!(mouse.reports().len(), 3);
        assert_eq!(mouse.reports()[2][1], 0x00);
    }

    #[test]
    fn on_display_reconfigured_preserves_live_uhid_devices_across_configure() {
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
        router.set_abs_bound_output(Some("Virtual-1".into()));

        let single_layout = LayoutInfo {
            backend_name: "eis",
            single_output_at_origin: true,
            output_name: Some("Virtual-1".into()),
            scale: 1.0,
        };
        assert_eq!(
            router.inject(
                &Event::PointerBy { dx: 5.0, dy: 0.0 },
                false,
                None,
                Some(&single_layout),
                rt.handle()
            ),
            (RouteOutcome::Handled, "uhid")
        );
        assert_eq!(
            router.inject(
                &Event::PointerTo { x: 0.25, y: 0.75 },
                false,
                None,
                Some(&single_layout),
                rt.handle()
            ),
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
        // Old abs_bound_output was cleared on reconfigure so multi-output falls back safely.
        assert_eq!(
            router.inject(
                &Event::PointerTo { x: 0.5, y: 0.5 },
                false,
                None,
                Some(&new_layout),
                rt.handle()
            ),
            (RouteOutcome::Fallback, "wlroots")
        );
        // Same UHID mouse channel continues serving relative moves with zero FD churn.
        assert_eq!(
            router.inject(
                &Event::PointerBy { dx: 3.0, dy: 1.0 },
                false,
                None,
                Some(&new_layout),
                rt.handle()
            ),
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
        shared.set_requester(UhidRequester::new(Arc::new(Mutex::new(agent_sock))));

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

        let resumed_mouse_slot: Arc<Mutex<Option<Arc<MockUhidChannel>>>> = Arc::default();
        let slot_clone = resumed_mouse_slot.clone();
        router.set_mock_factory(Box::new(move |roles| {
            assert_eq!(roles, ROLES_HYBRID);
            let (set2, mouse2, _kb2) = make_hybrid_mocks("lock-2");
            *slot_clone.lock().unwrap() = Some(mouse2);
            Ok(set2)
        }));

        // Hold a key on UHID before locking so we verify neutral release on suspend.
        assert_eq!(
            router.inject(
                &Event::Key {
                    usage: 0x04,
                    down: true,
                },
                false,
                None,
                None,
                rt.handle()
            ),
            (RouteOutcome::Handled, "uhid")
        );
        assert_eq!(kb1.reports().len(), 1);

        let t0 = Instant::now();
        let probes = Arc::new(AtomicUsize::new(0));

        // 1. Lock triggers suspend: releases UHID held key, destroys channels, switches to fallback.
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
        assert!(mouse1.is_destroyed());
        assert!(kb1.is_destroyed());
        assert_eq!(kb1.reports().len(), 2); // press + neutral release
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
                None,
                rt.handle()
            ),
            (RouteOutcome::Fallback, "eis")
        );
        assert!(!router.fallback_held.any());

        // 5. Next maintain sees !cached_locked && !fallback_held.any() -> returns Some(roles)
        //    without writing on the socket while UhidRouter is locked.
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
        // Caller sends RequestUhid outside the router mutex.
        assert_eq!(shared.request_fds(ROLES_HYBRID), Ok(true));
        assert!(shared.is_in_flight());
        assert!(matches!(
            ToDaemon::read(&mut daemon_sock).unwrap(),
            Some(ToDaemon::RequestUhid { roles }) if roles == ROLES_HYBRID
        ));

        // 6. Verify Pending also refuses to activate mid-hold if a key is pressed before grant arrives.
        assert_eq!(
            router.inject(
                &Event::Key {
                    usage: 0x05,
                    down: true,
                },
                false,
                None,
                None,
                rt.handle()
            ),
            (RouteOutcome::Fallback, "eis")
        );
        shared.deliver_granted(ROLES_HYBRID, vec![open_dev_null(), open_dev_null()]);
        router.poll_inbox(None, None, rt.handle());
        assert_eq!(router.state(), RouteState::Pending); // still held on fallback!

        // Release fallback key; next poll/inject activates fresh UHID set!
        assert_eq!(
            router.inject(
                &Event::Key {
                    usage: 0x05,
                    down: false,
                },
                false,
                None,
                None,
                rt.handle()
            ),
            (RouteOutcome::Fallback, "eis")
        );
        assert_eq!(
            router.inject(
                &Event::PointerBy { dx: 9.0, dy: -3.0 },
                false,
                None,
                None,
                rt.handle()
            ),
            (RouteOutcome::Handled, "uhid")
        );
        assert!(router.is_active());
        assert_eq!(status.snapshot().state, RouteState::Active);
        assert_eq!(status.snapshot().active.as_deref(), Some("uhid-hybrid"));
        let mouse2 = resumed_mouse_slot.lock().unwrap().clone().unwrap();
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

        // Hold a key so we verify teardown releases it before destroying.
        assert_eq!(
            router.inject(
                &Event::Key {
                    usage: 0x04,
                    down: true,
                },
                false,
                None,
                None,
                rt.handle()
            ),
            (RouteOutcome::Handled, "uhid")
        );

        mouse.set_fail_next(Some(Error::Io {
            code: libc::EIO,
            context: "simulated write error",
        }));
        assert_eq!(
            router.inject(
                &Event::PointerBy { dx: 7.0, dy: 0.0 },
                false,
                None,
                None,
                rt.handle()
            ),
            (RouteOutcome::Failed, "failed")
        );
        assert!(!router.is_active());
        assert_eq!(router.state(), RouteState::Fallback);
        assert!(mouse.is_destroyed());
        assert!(kb.is_destroyed());
        assert_eq!(kb.reports().len(), 2); // key press + neutral release

        let snap = status.snapshot();
        assert_eq!(snap.state, RouteState::Fallback);
        assert_eq!(snap.active.as_deref(), Some("eis"));
        assert_eq!(snap.reason.as_deref(), Some("io-or-lease-error"));
        assert_eq!(snap.fallback_routed, 0);

        // Subsequent events automatically fall back to desktop backend.
        assert_eq!(
            router.inject(
                &Event::PointerBy { dx: 3.0, dy: 1.0 },
                false,
                None,
                None,
                rt.handle()
            ),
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
        shared.set_requester(UhidRequester::new(Arc::new(Mutex::new(agent_sock))));

        let mut router = UhidRouter::new(
            InputBackendMode::Uhid,
            status.clone(),
            shared.clone(),
            true,
            "mutter",
            "greeter".into(),
        );
        assert_eq!(router.start(false, true), None);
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
            router.inject(
                &Event::PointerBy { dx: 4.0, dy: 2.0 },
                false,
                None,
                None,
                rt.handle()
            ),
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
    fn uhid_full_abs_gating_eis_mode_denial_and_revocation() {
        let rt = test_runtime();

        // 1. UhidFull absolute pointer gating: second display always falls back;
        //    primary uses UHID abs only for single_output_at_origin or matching bound output.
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
        let multi_match = LayoutInfo {
            backend_name: "eis",
            single_output_at_origin: false,
            output_name: Some("Virtual-1".into()),
            scale: 1.0,
        };
        let multi_other = LayoutInfo {
            backend_name: "eis",
            single_output_at_origin: false,
            output_name: Some("Virtual-2".into()),
            scale: 1.0,
        };

        // Second display must NEVER route absolute events through UHID abs.
        assert_eq!(
            router.inject(
                &Event::PointerTo { x: 0.5, y: 0.5 },
                true,
                None,
                Some(&single),
                rt.handle()
            ),
            (RouteOutcome::Fallback, "eis")
        );
        // Multi-output without bound output falls back.
        assert_eq!(
            router.inject(
                &Event::PointerTo { x: 0.5, y: 0.5 },
                false,
                None,
                Some(&multi_match),
                rt.handle()
            ),
            (RouteOutcome::Fallback, "eis")
        );
        // Once bound to Virtual-1, matching output uses UHID abs while mismatched falls back.
        router.set_abs_bound_output(Some("Virtual-1".into()));
        assert_eq!(
            router.inject(
                &Event::PointerTo { x: 0.5, y: 0.5 },
                false,
                None,
                Some(&multi_match),
                rt.handle()
            ),
            (RouteOutcome::Handled, "uhid-abs")
        );
        assert_eq!(
            router.inject(
                &Event::PointerTo { x: 0.5, y: 0.5 },
                false,
                None,
                Some(&multi_other),
                rt.handle()
            ),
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
        eis_shared.set_requester(UhidRequester::new(Arc::new(Mutex::new(agent_sock))));
        let mut eis_router = UhidRouter::new(
            InputBackendMode::Eis,
            eis_status.clone(),
            eis_shared.clone(),
            false,
            "eis",
            "eis".into(),
        );
        assert_eq!(eis_router.start(false, true), None);
        assert_eq!(eis_router.on_accepted(), None);
        assert_eq!(eis_router.state(), RouteState::Fallback);
        assert_eq!(eis_status.snapshot().reason.as_deref(), Some("configured-eis"));
        assert!(!eis_shared.is_in_flight());

        // 3. Daemon denial transitions Pending -> Fallback with denial reason.
        let deny_status = Arc::new(StatusTracker::new(InputBackendMode::Auto));
        let deny_shared = Arc::new(UhidShared::new());
        let (agent_sock2, _daemon_sock2) = UnixStream::pair().unwrap();
        deny_shared.set_requester(UhidRequester::new(Arc::new(Mutex::new(agent_sock2))));
        let mut deny_router = UhidRouter::new(
            InputBackendMode::Auto,
            deny_status.clone(),
            deny_shared.clone(),
            false,
            "eis",
            "deny".into(),
        );
        assert_eq!(deny_router.start(false, true), None);
        assert_eq!(deny_router.state(), RouteState::Pending);
        assert_eq!(deny_router.on_accepted(), Some(ROLES_HYBRID));
        assert_eq!(deny_shared.request_fds(ROLES_HYBRID), Ok(true));
        deny_shared.deliver_denied("policy-denied".into());
        deny_router.poll_inbox(None, None, rt.handle());
        assert_eq!(deny_router.state(), RouteState::Fallback);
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
        shared.set_requester(UhidRequester::new(Arc::new(Mutex::new(agent_sock))));

        let mut router = UhidRouter::new(
            InputBackendMode::Uhid,
            status.clone(),
            shared.clone(),
            false,
            "eis",
            "defer".into(),
        );

        // Inside connected(): start(..., defer_daemon_request = true) MUST NOT send RequestUhid!
        assert_eq!(router.start(false, true), None);
        assert_eq!(router.state(), RouteState::Pending);
        assert!(router.is_pending());
        assert!(!shared.is_in_flight());
        assert!(matches!(
            ToDaemon::read(&mut daemon_sock),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
        ));

        // Maintain ticks prior to Accepted MUST NOT send RequestUhid either.
        assert_eq!(router.maintain(|| false, None, None, rt.handle()), None);
        assert!(!shared.is_in_flight());

        // Strictly AFTER AcceptedFast, on_accepted() yields Some(roles) once.
        assert_eq!(router.on_accepted(), Some(ROLES_HYBRID));
        assert_eq!(router.on_accepted(), None);
        assert!(!shared.is_in_flight());

        // Caller sends RequestUhid outside UhidRouter mutex.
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
        locked_shared.set_requester(UhidRequester::new(Arc::new(Mutex::new(agent_sock2))));
        let mut locked_router = UhidRouter::new(
            InputBackendMode::Uhid,
            Arc::new(StatusTracker::new(InputBackendMode::Uhid)),
            locked_shared.clone(),
            false,
            "eis",
            "defer-lock".into(),
        );
        assert_eq!(locked_router.start(true, true), None);
        assert_eq!(locked_router.state(), RouteState::Suspended);
        assert_eq!(
            locked_router.maintain(|| false, None, None, rt.handle()),
            None
        );
        assert_eq!(locked_router.state(), RouteState::Suspended);
        assert!(matches!(
            ToDaemon::read(&mut daemon_sock2),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
        ));
        assert_eq!(locked_router.on_accepted(), Some(ROLES_HYBRID));
        assert_eq!(locked_router.state(), RouteState::Pending);

        // Non-deferred start (already accepted, e.g. reconfigure recovery) returns Some(roles) immediately.
        let mut post_accept = UhidRouter::new(
            InputBackendMode::Uhid,
            Arc::new(StatusTracker::new(InputBackendMode::Uhid)),
            locked_shared,
            false,
            "eis",
            "post-accept".into(),
        );
        assert_eq!(post_accept.start(false, false), Some(ROLES_HYBRID));
        assert_eq!(post_accept.on_accepted(), None);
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

        // Accumulate sub-pixel remainder (0.6, 0.6) -> no report yet.
        assert_eq!(
            router.inject(
                &Event::PointerBy { dx: 0.6, dy: 0.6 },
                false,
                None,
                None,
                rt.handle()
            ),
            (RouteOutcome::Handled, "uhid")
        );
        assert!(mouse.reports().is_empty());

        // Switching display via on_display_switch resets remainder without inflating fallback_routed.
        router.on_display_switch(1);
        assert_eq!(status.snapshot().fallback_routed, 0);

        // Another (0.6, 0.6) would cross 1.0 if remainder were NOT reset; with reset it stays at 0 reports.
        assert_eq!(
            router.inject(
                &Event::PointerBy { dx: 0.6, dy: 0.6 },
                false,
                None,
                None,
                rt.handle()
            ),
            (RouteOutcome::Handled, "uhid")
        );
        assert!(mouse.reports().is_empty());

        // Second (0.6, 0.6) on the same display accumulates to 1.2 and emits (+1, +1).
        assert_eq!(
            router.inject(
                &Event::PointerBy { dx: 0.6, dy: 0.6 },
                false,
                None,
                None,
                rt.handle()
            ),
            (RouteOutcome::Handled, "uhid")
        );
        assert_eq!(mouse.reports().len(), 1);
        let rep = &mouse.reports()[0];
        assert_eq!(i16::from_le_bytes([rep[2], rep[3]]), 1);
        assert_eq!(i16::from_le_bytes([rep[4], rep[5]]), 1);

        // Routing Event::Display directly through inject() also resets remainder.
        assert_eq!(
            router.inject(
                &Event::PointerBy { dx: 0.7, dy: 0.7 },
                false,
                None,
                None,
                rt.handle()
            ),
            (RouteOutcome::Handled, "uhid")
        );
        assert_eq!(mouse.reports().len(), 1);
        assert_eq!(
            router.inject(&Event::Display(0), false, None, None, rt.handle()),
            (RouteOutcome::Fallback, "eis")
        );
        assert_eq!(
            router.inject(
                &Event::PointerBy { dx: 0.5, dy: 0.5 },
                false,
                None,
                None,
                rt.handle()
            ),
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

        // Press ButtonAt while abs output is NOT yet bound -> routed to Fallback, recorded in FallbackHeld.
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
                Some(&multi),
                rt.handle()
            ),
            (RouteOutcome::Fallback, "eis")
        );
        assert!(router.fallback_held.any());
        assert!(abs.reports().is_empty());

        // Async bind completes mid-drag!
        router.set_abs_bound_output(Some("Virtual-1".into()));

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
                Some(&multi),
                rt.handle()
            ),
            (RouteOutcome::Fallback, "eis")
        );
        assert!(!router.fallback_held.any());
        assert!(abs.reports().is_empty());

        // Next ButtonAt claims AbsUhid; even if output unbinds mid-drag, release stays on AbsUhid.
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
                Some(&multi),
                rt.handle()
            ),
            (RouteOutcome::Handled, "uhid-abs")
        );
        assert!(!router.fallback_held.any());
        assert_eq!(abs.reports().len(), 1);

        router.set_abs_bound_output(None);
        assert_eq!(
            router.inject(
                &Event::Button {
                    button: Button::Left,
                    down: false,
                },
                false,
                None,
                Some(&multi),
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
        shared.set_requester(UhidRequester::new(Arc::new(Mutex::new(agent_sock))));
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

        // Hold both a key and a button so we verify neutral release on revoke.
        assert_eq!(
            router.inject(
                &Event::Key {
                    usage: 0x04,
                    down: true,
                },
                false,
                None,
                None,
                rt.handle()
            ),
            (RouteOutcome::Handled, "uhid")
        );
        assert_eq!(
            router.inject(
                &Event::PointerBy { dx: 1.0, dy: 0.0 },
                false,
                None,
                None,
                rt.handle()
            ),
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
                None,
                rt.handle()
            ),
            (RouteOutcome::Handled, "uhid")
        );

        router.teardown(RouteState::Revoked, Some("permission-revoked"));

        assert!(!router.is_active());
        assert_eq!(router.state(), RouteState::Revoked);
        assert!(mouse.is_destroyed());
        assert!(kb.is_destroyed());
        assert_eq!(kb.reports().len(), 2); // press + neutral release
        assert_eq!(mouse.reports().len(), 3); // move + press + neutral release
        let snap = status.snapshot();
        assert_eq!(snap.state, RouteState::Revoked);
        assert_eq!(snap.active, None);
        assert_eq!(snap.reason.as_deref(), Some("permission-revoked"));

        // Revoked router never resumes on maintain and drops any late-delivered FDs.
        shared.deliver_granted(ROLES_HYBRID, vec![open_dev_null(), open_dev_null()]);
        assert_eq!(router.maintain(|| false, None, None, rt.handle()), None);
        assert!(!shared.has_inbox());
        assert_eq!(router.state(), RouteState::Revoked);

        // Revoking while awaiting_accept cancels any deferred request on on_accepted().
        let mut pending = UhidRouter::new(
            InputBackendMode::Uhid,
            Arc::new(StatusTracker::new(InputBackendMode::Uhid)),
            shared,
            false,
            "eis",
            "revoke-pending".into(),
        );
        assert_eq!(pending.start(false, true), None);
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
            router.inject(
                &Event::Key {
                    usage: 0x04,
                    down: true,
                },
                false,
                None,
                None,
                rt.handle()
            ),
            (RouteOutcome::Handled, "uhid")
        );
        assert_eq!(kb.reports().len(), 1);

        // Simulate Agent::configure() releasing held inputs before >2s display recreation.
        router.release_all();
        assert_eq!(kb.reports().len(), 2); // neutral release emitted
        assert!(router.is_active());
        assert!(!mouse.is_destroyed());
        assert!(!kb.is_destroyed());

        // Even 3 seconds later (>2s LEASE_TIMEOUT), maintain keeps UHID active!
        let later = Instant::now() + Duration::from_secs(3);
        assert_eq!(
            router.maintain_at(later, || false, None, None, rt.handle()),
            None
        );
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
        shared.set_requester(UhidRequester::new(Arc::new(Mutex::new(agent_sock))));

        // Generation-checked dispatch skips stale requests after clear_inbox().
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

        // Matching generation succeeds and writes RequestUhid.
        let g1 = shared.generation();
        assert_eq!(shared.request_fds_if_generation(ROLES_HYBRID, g1), Ok(true));
        assert!(shared.is_in_flight());
        assert!(matches!(
            ToDaemon::read(&mut daemon_sock).unwrap(),
            Some(ToDaemon::RequestUhid { roles }) if roles == ROLES_HYBRID
        ));
        // Duplicate while in flight is suppressed.
        assert_eq!(shared.request_fds(ROLES_HYBRID), Ok(false));

        // Deliver denied atomically publishes inbox before clearing in_flight.
        shared.deliver_denied("denied".into());
        assert!(!shared.is_in_flight());
        assert!(shared.has_inbox());
        assert!(matches!(shared.take_inbox_if(false), Some(Err(ref r)) if r == "denied"));
        assert!(!shared.has_inbox());

        // Multi-threaded atomic ordering stress: observing in_flight == false after
        // deliver_granted / deliver_denied MUST already observe has_inbox == true.
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let s_reader = shared.clone();
        let b_reader = barrier.clone();
        let reader = std::thread::spawn(move || {
            for _ in 0..300 {
                b_reader.wait();
                while s_reader.is_in_flight() {
                    std::hint::spin_loop();
                }
                assert!(
                    s_reader.has_inbox(),
                    "in_flight cleared before has_inbox was published!"
                );
                assert!(s_reader.take_inbox_if(true).is_some());
                b_reader.wait();
            }
        });
        for i in 0..300 {
            shared.in_flight.store(true, Ordering::Release);
            barrier.wait();
            if i % 2 == 0 {
                shared.deliver_granted(ROLES_HYBRID, vec![open_dev_null(), open_dev_null()]);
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
        shared.set_requester(UhidRequester::new(Arc::new(Mutex::new(agent_sock))));

        let mut router = UhidRouter::new(
            InputBackendMode::Uhid,
            status.clone(),
            shared,
            false,
            "eis",
            "reqfail".into(),
        );
        assert_eq!(router.start(false, true), None);
        assert_eq!(router.on_accepted(), Some(ROLES_HYBRID));
        router.on_request_failed("uhid-request-failed: broken pipe");
        assert_eq!(router.state(), RouteState::Fallback);
        assert_eq!(
            status.snapshot().reason.as_deref(),
            Some("uhid-request-failed: broken pipe")
        );
    }
}
