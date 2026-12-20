//! Virtual UHID device set state machine, routing, deadman enforcement, and
//! deterministic teardown.

use std::time::Instant;

use remoteman_proto::input::{Button, Event};

use crate::guard::{HoldGuard, PointerButtonDecision, PointerChordGuard};
use crate::report::{AbsPointerState, KeyUpdate, KeyboardState, MouseState};
use crate::status::{RouteState, StatusTracker};
use crate::types::{PointerOwner, UhidChannel};

#[cfg(target_os = "linux")]
use crate::descriptor::device_spec;
#[cfg(target_os = "linux")]
use crate::io::LinuxUhidChannel;
#[cfg(target_os = "linux")]
use crate::types::{DeviceRole, Error};

/// Outcome of routing one input event through [`UhidDeviceSet::inject`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteOutcome {
    /// Event was submitted to UHID or cleanly absorbed (for example, a
    /// sub-pixel motion remainder or redundant key repeat).
    Handled,
    /// Event is intentionally delegated to the desktop fallback backend
    /// (for example, `Text`, `Touch`, `Pen`, `Gamepad`, `Display`, unsupported
    /// key usages, or absolute pointer events in hybrid mode).
    Fallback,
    /// Event was refused for safety (for example, `Ctrl+Alt+Del`, `Alt+SysRq`,
    /// non-finite coordinates or out-of-range deltas, or a new press while in
    /// `release_only` mode). Must NOT be replayed or forwarded.
    Refused,
    /// A UHID I/O, channel-liveness, or deadman lease failure occurred. The
    /// device set has been torn down immediately. The caller MUST NOT replay
    /// this event to the fallback backend (matching the Windows HID no-replay
    /// invariant); subsequent events should route to fallback.
    Failed,
}

/// Set of single-function virtual `/dev/uhid` devices owned by one active
/// remote input session.
pub struct UhidDeviceSet {
    mouse: Option<Box<dyn UhidChannel>>,
    keyboard: Option<Box<dyn UhidChannel>>,
    abs_pointer: Option<Box<dyn UhidChannel>>,
    mouse_state: MouseState,
    keyboard_state: KeyboardState,
    abs_state: AbsPointerState,
    guard: HoldGuard,
    chord: PointerChordGuard,
    last_pointer: PointerOwner,
    destroyed: bool,
}

impl UhidDeviceSet {
    /// Wraps pre-constructed channels (real or mock) into a device set.
    pub fn from_channels(
        mouse: Option<Box<dyn UhidChannel>>,
        keyboard: Option<Box<dyn UhidChannel>>,
        abs_pointer: Option<Box<dyn UhidChannel>>,
    ) -> Self {
        Self {
            mouse,
            keyboard,
            abs_pointer,
            mouse_state: MouseState::default(),
            keyboard_state: KeyboardState::default(),
            abs_state: AbsPointerState::default(),
            guard: HoldGuard::new(),
            chord: PointerChordGuard::new(),
            last_pointer: PointerOwner::Fallback,
            destroyed: false,
        }
    }

    /// Creates a Linux UHID device set from pre-opened `/dev/uhid` file
    /// descriptors handed off in canonical role order (`Mouse`, `Keyboard`,
    /// `AbsPointer`).
    ///
    /// On partial failure, already-initialized channels are destroyed cleanly.
    #[cfg(target_os = "linux")]
    pub fn from_fds(
        roles: u8,
        fds: Vec<std::os::fd::OwnedFd>,
        session_tag: &str,
    ) -> Result<Self, Error> {
        if !DeviceRole::valid_mask(roles) {
            return Err(Error::OutOfRange);
        }
        let role_list = DeviceRole::roles_in_mask(roles);
        if fds.len() != role_list.len() {
            return Err(Error::OutOfRange);
        }

        let mut set = Self::from_channels(None, None, None);
        for (role, fd) in role_list.into_iter().zip(fds) {
            let spec = device_spec(role, session_tag);
            let channel = LinuxUhidChannel::from_fd(fd, &spec)?;
            set.insert_role(role, Box::new(channel));
        }
        Ok(set)
    }

    /// Opens `/dev/uhid` directly for each role in `roles` (canonical order).
    ///
    /// On partial failure, already-initialized channels are destroyed cleanly.
    #[cfg(target_os = "linux")]
    pub fn open_direct(roles: u8, session_tag: &str) -> Result<Self, Error> {
        if !DeviceRole::valid_mask(roles) {
            return Err(Error::OutOfRange);
        }
        let mut set = Self::from_channels(None, None, None);
        for role in DeviceRole::roles_in_mask(roles) {
            let spec = device_spec(role, session_tag);
            let channel = LinuxUhidChannel::open_direct(&spec)?;
            set.insert_role(role, Box::new(channel));
        }
        Ok(set)
    }

    #[cfg(target_os = "linux")]
    fn insert_role(&mut self, role: DeviceRole, channel: Box<dyn UhidChannel>) {
        match role {
            DeviceRole::Mouse => self.mouse = Some(channel),
            DeviceRole::Keyboard => self.keyboard = Some(channel),
            DeviceRole::AbsPointer => self.abs_pointer = Some(channel),
        }
    }

    pub fn has_mouse(&self) -> bool {
        self.mouse.is_some()
    }

    pub fn has_keyboard(&self) -> bool {
        self.keyboard.is_some()
    }

    pub fn has_abs_pointer(&self) -> bool {
        self.abs_pointer.is_some()
    }

    /// Returns the `uniq` string of the relative mouse device, used for
    /// compositor per-device settings (e.g., KWin flat pointer acceleration).
    pub fn mouse_uniq(&self) -> Option<&str> {
        self.mouse.as_deref().map(UhidChannel::uniq)
    }

    /// Returns the `uniq` string of the dedicated absolute pointer device,
    /// used for compositor output binding (e.g., KWin D-Bus `outputName`).
    pub fn abs_uniq(&self) -> Option<&str> {
        self.abs_pointer.as_deref().map(UhidChannel::uniq)
    }

    /// Reads the negotiated vertical wheel resolution multiplier from the mouse
    /// channel (`1` if no mouse channel is attached or before kernel negotiation).
    pub fn wheel_multiplier(&self) -> u8 {
        self.mouse
            .as_deref()
            .map_or(1, UhidChannel::resolution_multiplier)
    }

    /// Reads the negotiated horizontal AC Pan resolution multiplier from the
    /// mouse channel (`1` if no mouse channel is attached or before kernel negotiation).
    pub fn horizontal_wheel_multiplier(&self) -> u8 {
        self.mouse
            .as_deref()
            .map_or(1, UhidChannel::horizontal_resolution_multiplier)
    }

    fn desired_abs_owner(&self, allow_uhid_abs: bool) -> PointerOwner {
        if allow_uhid_abs && self.abs_pointer.is_some() {
            PointerOwner::AbsUhid
        } else {
            PointerOwner::Fallback
        }
    }

    /// Returns `true` if any key, consumer control, or mouse button is held on
    /// any UHID device in this set.
    pub fn any_held(&self) -> bool {
        self.mouse_state.any_held() || self.keyboard_state.any_held() || self.abs_state.any_held()
    }

    /// Returns `true` iff this set has not been destroyed and every attached
    /// channel reports `is_alive() == true`.
    pub fn is_alive(&self) -> bool {
        if self.destroyed {
            return false;
        }
        self.mouse.as_deref().is_none_or(UhidChannel::is_alive)
            && self.keyboard.as_deref().is_none_or(UhidChannel::is_alive)
            && self
                .abs_pointer
                .as_deref()
                .is_none_or(UhidChannel::is_alive)
    }

    /// Returns `true` iff this set has not been destroyed, at least one channel
    /// is attached, and every attached channel reports `is_opened() == true`.
    pub fn is_opened(&self) -> bool {
        if self.destroyed {
            return false;
        }
        let any_present =
            self.mouse.is_some() || self.keyboard.is_some() || self.abs_pointer.is_some();
        if !any_present {
            return false;
        }
        self.mouse.as_deref().is_none_or(UhidChannel::is_opened)
            && self.keyboard.as_deref().is_none_or(UhidChannel::is_opened)
            && self
                .abs_pointer
                .as_deref()
                .is_none_or(UhidChannel::is_opened)
    }

    /// Routes one protocol input event through the UHID device set using the
    /// current monotonic time.
    pub fn inject(
        &mut self,
        event: &Event,
        allow_uhid_abs: bool,
        status: &StatusTracker,
    ) -> RouteOutcome {
        self.inject_at(event, allow_uhid_abs, Instant::now(), status)
    }

    /// Deterministic variant of [`Self::inject`] accepting an explicit
    /// monotonic timestamp for deadman lease evaluation.
    pub fn inject_at(
        &mut self,
        event: &Event,
        allow_uhid_abs: bool,
        now: Instant,
        status: &StatusTracker,
    ) -> RouteOutcome {
        if self.destroyed || !self.is_alive() {
            self.teardown_on_error(status, "channel-dead");
            return RouteOutcome::Failed;
        }
        if self.guard.check_expired(now, self.any_held()) {
            self.teardown_on_error(status, "lease-expired");
            return RouteOutcome::Failed;
        }

        match event {
            Event::PointerBy { dx, dy } => self.handle_pointer_by(*dx, *dy, now, status),
            Event::Scroll { dx, dy } => self.handle_scroll(*dx, *dy, now, status),
            Event::Key { usage, down } => self.handle_key(*usage, *down, now, status),
            Event::PointerTo { x, y } => {
                self.handle_pointer_to(*x, *y, allow_uhid_abs, now, status)
            }
            Event::ButtonAt {
                x,
                y,
                button,
                down,
            } => self.handle_button_at(*x, *y, *button, *down, allow_uhid_abs, now, status),
            Event::Button { button, down } => {
                self.handle_button(*button, *down, allow_uhid_abs, now, status)
            }
            Event::Display(_) => {
                self.mouse_state.reset_relative_remainder();
                RouteOutcome::Fallback
            }
            Event::Text(_)
            | Event::Touch { .. }
            | Event::Pen { .. }
            | Event::Gamepad { .. } => RouteOutcome::Fallback,
        }
    }

    /// Periodic liveness and deadman lease maintenance tick.
    ///
    /// Pass `keepalive = true` only when the input worker is healthy and still
    /// authorized to hold inputs; passing `keepalive = false` (or stalling
    /// beyond [`crate::guard::LEASE_TIMEOUT`]) expires any active hold and
    /// tears down all devices immediately.
    pub fn maintain(&mut self, now: Instant, keepalive: bool, status: &StatusTracker) -> bool {
        if self.destroyed || !self.is_alive() {
            self.teardown_on_error(status, "channel-dead");
            return false;
        }
        let held = self.any_held();
        if self.guard.check_expired(now, held) {
            self.teardown_on_error(status, "lease-expired");
            return false;
        }
        if keepalive {
            self.guard.renew_keepalive(now, held);
        }
        status.set_multiplier(self.wheel_multiplier());
        true
    }

    /// Emits neutral all-zero release reports for every held device in strict
    /// order (relative mouse -> NKRO keyboard -> consumer control -> absolute
    /// pointer) and resets the lease and chord guards.
    ///
    /// Every device release is attempted even if an earlier write returns an
    /// error.
    pub fn release_all(&mut self) {
        if let Some(report) = self.mouse_state.release_all()
            && let Some(mouse) = &self.mouse
            && let Err(err) = mouse.send_input(&report)
        {
            tracing::warn!(%err, "failed to send mouse neutral release report");
        }
        if let Some(report) = self.keyboard_state.release_keyboard()
            && let Some(keyboard) = &self.keyboard
            && let Err(err) = keyboard.send_input(&report)
        {
            tracing::warn!(%err, "failed to send keyboard neutral release report");
        }
        if let Some(report) = self.keyboard_state.release_consumer()
            && let Some(keyboard) = &self.keyboard
            && let Err(err) = keyboard.send_input(&report)
        {
            tracing::warn!(%err, "failed to send consumer neutral release report");
        }
        if let Some(report) = self.abs_state.release_all()
            && let Some(abs_pointer) = &self.abs_pointer
            && let Err(err) = abs_pointer.send_input(&report)
        {
            tracing::warn!(%err, "failed to send abs pointer neutral release report");
        }
        self.guard.reset();
        self.chord.reset();
    }

    /// Releases all held inputs in strict order and destroys every attached
    /// UHID channel. Idempotent.
    pub fn release_all_and_destroy(&mut self) {
        if self.destroyed {
            return;
        }
        self.release_all();
        for channel in [&self.mouse, &self.keyboard, &self.abs_pointer]
            .into_iter()
            .flatten()
        {
            if let Err(err) = channel.destroy() {
                tracing::warn!(%err, "failed to destroy UHID channel");
            }
        }
        self.destroyed = true;
    }

    fn handle_pointer_by(
        &mut self,
        dx: f32,
        dy: f32,
        now: Instant,
        status: &StatusTracker,
    ) -> RouteOutcome {
        if self.mouse.is_none() {
            return RouteOutcome::Fallback;
        }
        if self.guard.is_release_only() {
            return RouteOutcome::Refused;
        }
        let report = match self.mouse_state.move_relative(dx, dy) {
            Ok(report) => report,
            Err(_) => {
                self.guard.on_rejected_while_held(self.any_held());
                return RouteOutcome::Refused;
            }
        };
        self.last_pointer = PointerOwner::Relative;
        let Some(report) = report else {
            return RouteOutcome::Handled;
        };
        let mult = self.wheel_multiplier();
        if let Some(mouse) = &self.mouse
            && mouse.send_input(&report).is_err()
        {
            self.teardown_on_error(status, "write-error");
            return RouteOutcome::Failed;
        }
        status.inc_relative();
        status.inc_mouse();
        status.set_multiplier(mult);
        self.guard.on_activity(now, self.any_held());
        RouteOutcome::Handled
    }

    fn handle_scroll(
        &mut self,
        dx: f32,
        dy: f32,
        now: Instant,
        status: &StatusTracker,
    ) -> RouteOutcome {
        if self.mouse.is_none() {
            return RouteOutcome::Fallback;
        }
        if self.guard.is_release_only() {
            return RouteOutcome::Refused;
        }
        let v_mult = self.wheel_multiplier();
        let h_mult = self.horizontal_wheel_multiplier();
        let report = match self.mouse_state.scroll_axes(dx, dy, v_mult, h_mult) {
            Ok(report) => report,
            Err(_) => {
                self.guard.on_rejected_while_held(self.any_held());
                return RouteOutcome::Refused;
            }
        };
        status.set_multiplier(v_mult);
        let Some(report) = report else {
            return RouteOutcome::Handled;
        };
        if let Some(mouse) = &self.mouse
            && mouse.send_input(&report).is_err()
        {
            self.teardown_on_error(status, "write-error");
            return RouteOutcome::Failed;
        }
        status.inc_mouse();
        self.guard.on_activity(now, self.any_held());
        RouteOutcome::Handled
    }

    fn handle_key(
        &mut self,
        usage: u16,
        down: bool,
        now: Instant,
        status: &StatusTracker,
    ) -> RouteOutcome {
        if self.keyboard.is_none() {
            return RouteOutcome::Fallback;
        }
        if self.guard.is_release_only() && down {
            return RouteOutcome::Refused;
        }
        let update = match self.keyboard_state.apply_key(usage, down) {
            Ok(update) => update,
            Err(crate::types::Error::UnsupportedUsage(_)) => return RouteOutcome::Fallback,
            Err(crate::types::Error::CtrlAltDelRefused | crate::types::Error::SysRqRefused) => {
                self.guard.on_rejected_while_held(self.any_held());
                return RouteOutcome::Refused;
            }
            Err(_) => {
                self.guard.on_rejected_while_held(self.any_held());
                return RouteOutcome::Refused;
            }
        };
        let send_res = match update {
            KeyUpdate::Unchanged => return RouteOutcome::Handled,
            KeyUpdate::Keyboard(report) => self
                .keyboard
                .as_deref()
                .map_or(Ok(()), |kb| kb.send_input(&report)),
            KeyUpdate::Consumer(report) => self
                .keyboard
                .as_deref()
                .map_or(Ok(()), |kb| kb.send_input(&report)),
        };
        if send_res.is_err() {
            self.teardown_on_error(status, "write-error");
            return RouteOutcome::Failed;
        }
        status.inc_keyboard();
        self.guard.on_activity(now, self.any_held());
        RouteOutcome::Handled
    }

    fn handle_pointer_to(
        &mut self,
        x: f32,
        y: f32,
        allow_uhid_abs: bool,
        now: Instant,
        status: &StatusTracker,
    ) -> RouteOutcome {
        if !x.is_finite() || !y.is_finite() {
            self.guard.on_rejected_while_held(self.any_held());
            return RouteOutcome::Refused;
        }
        if self.guard.is_release_only() {
            return RouteOutcome::Refused;
        }
        let target = self.desired_abs_owner(allow_uhid_abs);
        self.last_pointer = target;
        self.mouse_state.reset_relative_remainder();

        if target != PointerOwner::AbsUhid {
            return RouteOutcome::Fallback;
        }
        let report = match self.abs_state.move_to(x, y) {
            Ok(report) => report,
            Err(_) => {
                self.guard.on_rejected_while_held(self.any_held());
                return RouteOutcome::Refused;
            }
        };
        if let Some(abs) = &self.abs_pointer
            && abs.send_input(&report).is_err()
        {
            self.teardown_on_error(status, "write-error");
            return RouteOutcome::Failed;
        }
        status.inc_abs();
        self.guard.on_activity(now, self.any_held());
        RouteOutcome::Handled
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_button_at(
        &mut self,
        x: f32,
        y: f32,
        button: Button,
        down: bool,
        allow_uhid_abs: bool,
        now: Instant,
        status: &StatusTracker,
    ) -> RouteOutcome {
        if !x.is_finite() || !y.is_finite() {
            self.guard.on_rejected_while_held(self.any_held());
            return RouteOutcome::Refused;
        }
        if self.guard.is_release_only() && down {
            return RouteOutcome::Refused;
        }
        let x = x.clamp(0.0, 1.0);
        let y = y.clamp(0.0, 1.0);
        let target = self.desired_abs_owner(allow_uhid_abs);
        self.last_pointer = target;
        self.mouse_state.reset_relative_remainder();

        match self.chord.begin_button(target, button, down) {
            PointerButtonDecision::Ignore => RouteOutcome::Handled,
            PointerButtonDecision::Route(PointerOwner::Relative) => {
                self.send_relative_button(button, down, now, status)
            }
            PointerButtonDecision::Route(PointerOwner::Fallback) => RouteOutcome::Fallback,
            PointerButtonDecision::Route(PointerOwner::AbsUhid) => {
                if self.abs_pointer.is_none() {
                    return RouteOutcome::Fallback;
                }
                let report = match self.abs_state.button_at(x, y, button, down) {
                    Ok(report) => report,
                    Err(_) => {
                        self.guard.on_rejected_while_held(self.any_held());
                        return RouteOutcome::Refused;
                    }
                };
                if let Some(abs) = &self.abs_pointer
                    && abs.send_input(&report).is_err()
                {
                    self.teardown_on_error(status, "write-error");
                    return RouteOutcome::Failed;
                }
                status.inc_abs();
                self.guard.on_activity(now, self.any_held());
                RouteOutcome::Handled
            }
        }
    }

    fn handle_button(
        &mut self,
        button: Button,
        down: bool,
        allow_uhid_abs: bool,
        now: Instant,
        status: &StatusTracker,
    ) -> RouteOutcome {
        if self.guard.is_release_only() && down {
            return RouteOutcome::Refused;
        }
        let target = match self.last_pointer {
            PointerOwner::Relative => PointerOwner::Relative,
            PointerOwner::AbsUhid | PointerOwner::Fallback => {
                self.desired_abs_owner(allow_uhid_abs)
            }
        };
        match self.chord.begin_button(target, button, down) {
            PointerButtonDecision::Ignore => RouteOutcome::Handled,
            PointerButtonDecision::Route(PointerOwner::Relative) => {
                self.send_relative_button(button, down, now, status)
            }
            PointerButtonDecision::Route(PointerOwner::Fallback) => RouteOutcome::Fallback,
            PointerButtonDecision::Route(PointerOwner::AbsUhid) => {
                if self.abs_pointer.is_none() {
                    return RouteOutcome::Fallback;
                }
                let Some(report) = self.abs_state.set_button(button, down) else {
                    return RouteOutcome::Handled;
                };
                if let Some(abs) = &self.abs_pointer
                    && abs.send_input(&report).is_err()
                {
                    self.teardown_on_error(status, "write-error");
                    return RouteOutcome::Failed;
                }
                status.inc_abs();
                self.guard.on_activity(now, self.any_held());
                RouteOutcome::Handled
            }
        }
    }

    fn send_relative_button(
        &mut self,
        button: Button,
        down: bool,
        now: Instant,
        status: &StatusTracker,
    ) -> RouteOutcome {
        if self.mouse.is_none() {
            return RouteOutcome::Fallback;
        }
        let before = self.mouse_state.buttons();
        let report = self.mouse_state.set_button(button, down);
        if self.mouse_state.buttons() == before {
            return RouteOutcome::Handled;
        }
        if let Some(mouse) = &self.mouse
            && mouse.send_input(&report).is_err()
        {
            self.teardown_on_error(status, "write-error");
            return RouteOutcome::Failed;
        }
        status.inc_mouse();
        self.guard.on_activity(now, self.any_held());
        RouteOutcome::Handled
    }

    fn teardown_on_error(&mut self, status: &StatusTracker, reason: &'static str) {
        let was_destroyed = self.destroyed;
        self.release_all_and_destroy();
        if !was_destroyed || status.snapshot().state != RouteState::Error {
            status.set_route(None, RouteState::Error, Some(reason));
        }
    }
}

impl Drop for UhidDeviceSet {
    fn drop(&mut self) {
        self.release_all_and_destroy();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use remoteman_proto::input::{PenPhase, TouchPhase};

    use super::*;
    use crate::descriptor::{
        ABS_POINTER_REPORT_ID, CONSUMER_REPORT_ID, KEYBOARD_REPORT_ID, MOUSE_REPORT_ID, device_spec,
    };
    use crate::guard::LEASE_TIMEOUT;
    use crate::io::MockUhidChannel;
    use crate::types::{DeviceRole, Error, InputBackendMode};

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum ChannelOp {
        Input(DeviceRole, Vec<u8>),
        Destroy(DeviceRole),
    }

    struct RecordingChannel {
        role: DeviceRole,
        mock: Arc<MockUhidChannel>,
        ops: Arc<Mutex<Vec<ChannelOp>>>,
    }

    impl RecordingChannel {
        fn new(
            role: DeviceRole,
            session: &str,
            ops: Arc<Mutex<Vec<ChannelOp>>>,
        ) -> (Self, Arc<MockUhidChannel>) {
            let spec = device_spec(role, session);
            let mock = Arc::new(MockUhidChannel::new(&spec));
            let ch = Self {
                role,
                mock: Arc::clone(&mock),
                ops,
            };
            (ch, mock)
        }
    }

    impl UhidChannel for RecordingChannel {
        fn send_input(&self, report: &[u8]) -> Result<(), Error> {
            let res = self.mock.send_input(report);
            if res.is_ok() {
                self.ops
                    .lock()
                    .unwrap()
                    .push(ChannelOp::Input(self.role, report.to_vec()));
            }
            res
        }

        fn destroy(&self) -> Result<(), Error> {
            let res = self.mock.destroy();
            self.ops
                .lock()
                .unwrap()
                .push(ChannelOp::Destroy(self.role));
            res
        }

        fn resolution_multiplier(&self) -> u8 {
            self.mock.resolution_multiplier()
        }

        fn horizontal_resolution_multiplier(&self) -> u8 {
            self.mock.horizontal_resolution_multiplier()
        }

        fn led_state(&self) -> u8 {
            self.mock.led_state()
        }

        fn is_started(&self) -> bool {
            self.mock.is_started()
        }

        fn is_opened(&self) -> bool {
            self.mock.is_opened()
        }

        fn is_alive(&self) -> bool {
            self.mock.is_alive()
        }

        fn uniq(&self) -> &str {
            self.mock.uniq()
        }
    }

    type OpLog = Arc<Mutex<Vec<ChannelOp>>>;
    type FullTestSet = (
        UhidDeviceSet,
        Arc<MockUhidChannel>,
        Arc<MockUhidChannel>,
        Arc<MockUhidChannel>,
        OpLog,
    );
    type HybridTestSet = (UhidDeviceSet, Arc<MockUhidChannel>, Arc<MockUhidChannel>, OpLog);

    fn make_full_set() -> FullTestSet {
        let ops = Arc::new(Mutex::new(Vec::new()));
        let (mouse_ch, mouse_mock) =
            RecordingChannel::new(DeviceRole::Mouse, "test-sess", Arc::clone(&ops));
        let (kb_ch, kb_mock) =
            RecordingChannel::new(DeviceRole::Keyboard, "test-sess", Arc::clone(&ops));
        let (abs_ch, abs_mock) =
            RecordingChannel::new(DeviceRole::AbsPointer, "test-sess", Arc::clone(&ops));
        let set = UhidDeviceSet::from_channels(
            Some(Box::new(mouse_ch)),
            Some(Box::new(kb_ch)),
            Some(Box::new(abs_ch)),
        );
        (set, mouse_mock, kb_mock, abs_mock, ops)
    }

    fn make_hybrid_set() -> HybridTestSet {
        let ops = Arc::new(Mutex::new(Vec::new()));
        let (mouse_ch, mouse_mock) =
            RecordingChannel::new(DeviceRole::Mouse, "hybrid-sess", Arc::clone(&ops));
        let (kb_ch, kb_mock) =
            RecordingChannel::new(DeviceRole::Keyboard, "hybrid-sess", Arc::clone(&ops));
        let set = UhidDeviceSet::from_channels(
            Some(Box::new(mouse_ch)),
            Some(Box::new(kb_ch)),
            None,
        );
        (set, mouse_mock, kb_mock, ops)
    }

    #[test]
    fn hybrid_routing_separates_relative_keyboard_and_fallback_events() {
        let (mut set, mouse, kb, _ops) = make_hybrid_set();
        let status = StatusTracker::new(InputBackendMode::Uhid);
        status.set_route(Some("uhid-hybrid"), RouteState::Active, None);

        assert!(set.has_mouse());
        assert!(set.has_keyboard());
        assert!(!set.has_abs_pointer());
        assert_eq!(set.abs_uniq(), None);
        assert!(set.is_alive());

        // Absolute pointer events fall back in hybrid mode.
        assert_eq!(
            set.inject(&Event::PointerTo { x: 0.5, y: 0.5 }, false, &status),
            RouteOutcome::Fallback
        );
        assert_eq!(
            set.inject(
                &Event::ButtonAt {
                    x: 0.5,
                    y: 0.5,
                    button: Button::Left,
                    down: true,
                },
                false,
                &status
            ),
            RouteOutcome::Fallback
        );
        assert!(mouse.reports().is_empty());

        // Relative motion goes to UHID mouse, while Left release still routes to
        // Absolute (Fallback) because Absolute owns the held button chord.
        assert_eq!(
            set.inject(&Event::PointerBy { dx: 12.0, dy: -4.0 }, false, &status),
            RouteOutcome::Handled
        );
        assert_eq!(mouse.reports().len(), 1);
        assert_eq!(mouse.reports()[0][0], MOUSE_REPORT_ID);
        assert_eq!(mouse.reports()[0][1], 0); // Must not inherit Absolute button.

        assert_eq!(
            set.inject(
                &Event::Button {
                    button: Button::Left,
                    down: false,
                },
                false,
                &status
            ),
            RouteOutcome::Fallback
        );
        assert_eq!(mouse.reports().len(), 1);

        // Next button press claims Relative now that chord cleared.
        assert_eq!(
            set.inject(
                &Event::Button {
                    button: Button::Left,
                    down: true,
                },
                false,
                &status
            ),
            RouteOutcome::Handled
        );
        assert_eq!(mouse.reports().len(), 2);
        assert_eq!(mouse.reports()[1][1], 0x01);

        // High-res scroll reports wheel multiplier to status.
        mouse.set_resolution_multiplier(120);
        assert_eq!(
            set.inject(&Event::Scroll { dx: 0.0, dy: 40.0 }, false, &status),
            RouteOutcome::Handled
        );
        assert_eq!(status.snapshot().wheel_hi_res_multiplier, 120);

        // Keyboard press/release goes to UHID keyboard.
        assert_eq!(
            set.inject(&Event::Key { usage: 0x04, down: true }, false, &status),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject(&Event::Key { usage: 0x04, down: false }, false, &status),
            RouteOutcome::Handled
        );
        assert_eq!(kb.reports().len(), 2);
        assert_eq!(kb.reports()[0][0], KEYBOARD_REPORT_ID);

        // Desktop-only event families fall back cleanly.
        assert_eq!(
            set.inject(&Event::Text("hi".into()), false, &status),
            RouteOutcome::Fallback
        );
        assert_eq!(
            set.inject(
                &Event::Touch {
                    phase: TouchPhase::Down,
                    slot: 0,
                    x: 0.1,
                    y: 0.2,
                },
                false,
                &status
            ),
            RouteOutcome::Fallback
        );
        assert_eq!(
            set.inject(
                &Event::Pen {
                    phase: PenPhase::Hover,
                    buttons: 0,
                    x: 0.1,
                    y: 0.2,
                    pressure: 0.0,
                    tilt_x: 0.0,
                    tilt_y: 0.0,
                    twist: 0.0,
                },
                false,
                &status
            ),
            RouteOutcome::Fallback
        );
        assert_eq!(
            set.inject(
                &Event::Gamepad {
                    pad: 0,
                    flags: 1,
                    buttons: 0,
                    left_trigger: 0.0,
                    right_trigger: 0.0,
                    left_x: 0.0,
                    left_y: 0.0,
                    right_x: 0.0,
                    right_y: 0.0,
                },
                false,
                &status
            ),
            RouteOutcome::Fallback
        );
        assert_eq!(set.inject(&Event::Display(1), false, &status), RouteOutcome::Fallback);

        let snap = status.snapshot();
        assert_eq!(snap.uhid_relative, 1);
        assert_eq!(snap.uhid_mouse, 3); // PointerBy + Button(Left down) + Scroll
        assert_eq!(snap.uhid_keyboard, 2);
        assert_eq!(snap.uhid_abs, 0);
    }

    #[test]
    fn uhid_full_routes_atomic_button_at_and_exposes_abs_uniq() {
        let (mut set, _mouse, _kb, abs, _ops) = make_full_set();
        let status = StatusTracker::new(InputBackendMode::UhidFull);

        assert!(set.has_abs_pointer());
        assert!(set.abs_uniq().is_some());

        // Atomic ButtonAt emits one single abs pointer report with coordinates + button.
        assert_eq!(
            set.inject(
                &Event::ButtonAt {
                    x: 0.5,
                    y: 0.25,
                    button: Button::Left,
                    down: true,
                },
                true,
                &status
            ),
            RouteOutcome::Handled
        );
        assert_eq!(abs.reports().len(), 1);
        assert_eq!(abs.reports()[0][0], ABS_POINTER_REPORT_ID);
        assert_eq!(abs.reports()[0][1], 0x01);
        assert_eq!(status.snapshot().uhid_abs, 1);

        // Plain release finishes the chord on abs_pointer.
        assert_eq!(
            set.inject(
                &Event::Button {
                    button: Button::Left,
                    down: false,
                },
                true,
                &status
            ),
            RouteOutcome::Handled
        );
        assert_eq!(abs.reports().len(), 2);
        assert_eq!(abs.reports()[1][1], 0x00);
        assert_eq!(status.snapshot().uhid_abs, 2);
    }

    #[test]
    fn ctrl_alt_del_is_refused_and_enters_release_only_until_released() {
        let (mut set, _mouse, kb, _ops) = make_hybrid_set();
        let status = StatusTracker::new(InputBackendMode::Uhid);

        // Hold Left Ctrl (0xE0) and Left Alt (0xE2).
        assert_eq!(
            set.inject(&Event::Key { usage: 0xE0, down: true }, false, &status),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject(&Event::Key { usage: 0xE2, down: true }, false, &status),
            RouteOutcome::Handled
        );
        let reports_before = kb.reports().len();

        // Delete (0x4C) while Ctrl+Alt held MUST be refused with no report sent.
        assert_eq!(
            set.inject(&Event::Key { usage: 0x4C, down: true }, false, &status),
            RouteOutcome::Refused
        );
        assert_eq!(kb.reports().len(), reports_before);

        // While still in release_only, new presses are refused.
        assert_eq!(
            set.inject(&Event::Key { usage: 0x04, down: true }, false, &status),
            RouteOutcome::Refused
        );

        // Releasing Ctrl and Alt clears release_only so normal keys resume.
        assert_eq!(
            set.inject(&Event::Key { usage: 0xE0, down: false }, false, &status),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject(&Event::Key { usage: 0xE2, down: false }, false, &status),
            RouteOutcome::Handled
        );
        assert!(!set.any_held());
        assert_eq!(
            set.inject(&Event::Key { usage: 0x04, down: true }, false, &status),
            RouteOutcome::Handled
        );
    }

    #[test]
    fn write_error_triggers_failed_immediate_teardown_and_neutral_release() {
        let (mut set, mouse, kb, abs, _ops) = make_full_set();
        let status = StatusTracker::new(InputBackendMode::UhidFull);
        status.set_route(Some("uhid-full"), RouteState::Active, None);

        // Switch to Relative and hold a key so both mouse and keyboard have state.
        assert_eq!(
            set.inject(&Event::PointerBy { dx: 1.0, dy: 0.0 }, true, &status),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject(&Event::Key { usage: 0x04, down: true }, true, &status),
            RouteOutcome::Handled
        );
        mouse.clear_reports();
        kb.clear_reports();

        // Inject write failure on next mouse input (button press).
        mouse.set_fail_next(Some(Error::Io {
            code: 5,
            context: "write",
        }));
        assert_eq!(
            set.inject(
                &Event::Button {
                    button: Button::Left,
                    down: true,
                },
                true,
                &status
            ),
            RouteOutcome::Failed
        );

        // Device set is destroyed immediately, status marks Error, and neutral
        // releases were attempted on mouse + keyboard.
        assert!(!set.is_alive());
        assert!(mouse.is_destroyed());
        assert!(kb.is_destroyed());
        assert!(abs.is_destroyed());

        let snap = status.snapshot();
        assert_eq!(snap.state, RouteState::Error);
        assert_eq!(snap.reason.as_deref(), Some("write-error"));

        // Neutral mouse release (buttons = 0) and neutral keyboard release (all 0)
        // were attempted during teardown.
        assert_eq!(mouse.reports().len(), 1);
        assert_eq!(mouse.reports()[0][0], MOUSE_REPORT_ID);
        assert_eq!(mouse.reports()[0][1], 0);
        assert_eq!(kb.reports().len(), 1);
        assert_eq!(kb.reports()[0][0], KEYBOARD_REPORT_ID);
        assert!(kb.reports()[0][1..].iter().all(|&b| b == 0));
    }

    #[test]
    fn maintain_expires_held_input_without_keepalive_and_keeps_alive_with_keepalive() {
        let (mut set, mouse, kb, _ops) = make_hybrid_set();
        let status = StatusTracker::new(InputBackendMode::Uhid);
        let t0 = Instant::now();

        assert_eq!(
            set.inject_at(&Event::Key { usage: 0x04, down: true }, false, t0, &status),
            RouteOutcome::Handled
        );
        assert!(set.any_held());

        // Healthy keepalive before timeout renews the lease.
        let t1 = t0 + Duration::from_secs(1);
        assert!(set.maintain(t1, true, &status));
        assert!(set.is_alive());

        // Still alive 1.5s after t1 (< 2s timeout).
        let t2 = t1 + Duration::from_millis(1500);
        assert!(set.maintain(t2, false, &status));
        assert!(set.is_alive());

        // Without keepalive, 2.0s after t1 expires and tears down.
        let t3 = t1 + LEASE_TIMEOUT;
        assert!(!set.maintain(t3, false, &status));
        assert!(!set.is_alive());
        assert!(mouse.is_destroyed());
        assert!(kb.is_destroyed());
        assert_eq!(status.snapshot().state, RouteState::Error);
        assert_eq!(status.snapshot().reason.as_deref(), Some("lease-expired"));
    }

    #[test]
    fn drop_releases_in_strict_mouse_keyboard_consumer_abs_order_then_destroys() {
        let (mut set, mouse, kb, abs, ops) = make_full_set();
        let status = StatusTracker::new(InputBackendMode::UhidFull);

        // Hold something on all four logical surfaces:
        // 1. Relative mouse button (via PointerBy + Button)
        assert_eq!(
            set.inject(&Event::PointerBy { dx: 2.0, dy: 0.0 }, true, &status),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject(
                &Event::Button {
                    button: Button::Left,
                    down: true,
                },
                true,
                &status
            ),
            RouteOutcome::Handled
        );
        // 2. NKRO keyboard key ('A', 0x04)
        assert_eq!(
            set.inject(&Event::Key { usage: 0x04, down: true }, true, &status),
            RouteOutcome::Handled
        );
        // 3. Consumer key (Mute, 0x7F)
        assert_eq!(
            set.inject(&Event::Key { usage: 0x7F, down: true }, true, &status),
            RouteOutcome::Handled
        );
        // 4. Abs pointer button (reset chord only in test via direct abs_state
        //    so we can verify all four surfaces held simultaneously on Drop).
        let abs_down = set
            .abs_state
            .button_at(0.5, 0.5, Button::Right, true)
            .expect("valid abs button_at");
        abs.send_input(&abs_down).unwrap();

        // Clear recorded ops before dropping so we assert exact teardown sequence.
        ops.lock().unwrap().clear();
        drop(set);

        assert!(mouse.is_destroyed());
        assert!(kb.is_destroyed());
        assert!(abs.is_destroyed());

        let log = ops.lock().unwrap().clone();
        assert_eq!(log.len(), 7, "expected 4 releases + 3 destroys, got {log:?}");

        // 1. Relative Mouse neutral report
        match &log[0] {
            ChannelOp::Input(DeviceRole::Mouse, bytes) => {
                assert_eq!(bytes[0], MOUSE_REPORT_ID);
                assert!(bytes[1..].iter().all(|&b| b == 0));
            }
            other => panic!("expected mouse release first, got {other:?}"),
        }
        // 2. NKRO Keyboard neutral report
        match &log[1] {
            ChannelOp::Input(DeviceRole::Keyboard, bytes) => {
                assert_eq!(bytes[0], KEYBOARD_REPORT_ID);
                assert!(bytes[1..].iter().all(|&b| b == 0));
            }
            other => panic!("expected keyboard release second, got {other:?}"),
        }
        // 3. Consumer Control neutral report
        match &log[2] {
            ChannelOp::Input(DeviceRole::Keyboard, bytes) => {
                assert_eq!(bytes[0], CONSUMER_REPORT_ID);
                assert!(bytes[1..].iter().all(|&b| b == 0));
            }
            other => panic!("expected consumer release third, got {other:?}"),
        }
        // 4. Abs Pointer neutral report (buttons = 0)
        match &log[3] {
            ChannelOp::Input(DeviceRole::AbsPointer, bytes) => {
                assert_eq!(bytes[0], ABS_POINTER_REPORT_ID);
                assert_eq!(bytes[1], 0);
            }
            other => panic!("expected abs pointer release fourth, got {other:?}"),
        }
        // 5-7. Destroy calls after all releases.
        assert_eq!(log[4], ChannelOp::Destroy(DeviceRole::Mouse));
        assert_eq!(log[5], ChannelOp::Destroy(DeviceRole::Keyboard));
        assert_eq!(log[6], ChannelOp::Destroy(DeviceRole::AbsPointer));
    }

    #[test]
    fn unsupported_key_falls_back_and_dead_channel_tears_down() {
        let (mut set, mouse, kb, _ops) = make_hybrid_set();
        let status = StatusTracker::new(InputBackendMode::Uhid);
        status.set_route(Some("uhid-hybrid"), RouteState::Active, None);

        // Unsupported HID usage routes cleanly to Fallback without entering release_only.
        assert_eq!(
            set.inject(&Event::Key { usage: 0x01FF, down: true }, false, &status),
            RouteOutcome::Fallback
        );
        assert!(kb.reports().is_empty());

        // Relative button press followed by ButtonAt release after switching to Absolute
        // MUST route the release back to the relative UHID mouse so it never sticks.
        assert_eq!(
            set.inject(&Event::PointerBy { dx: 3.0, dy: 0.0 }, false, &status),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject(
                &Event::Button {
                    button: Button::Left,
                    down: true,
                },
                false,
                &status
            ),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject(
                &Event::ButtonAt {
                    x: 0.5,
                    y: 0.5,
                    button: Button::Left,
                    down: false,
                },
                false,
                &status
            ),
            RouteOutcome::Handled
        );
        assert!(!set.any_held());
        assert_eq!(mouse.reports().last().unwrap()[1], 0);

        // If any channel dies externally, inject tears down immediately with Failed.
        kb.set_alive(false);
        assert!(!set.is_alive());
        assert_eq!(
            set.inject(&Event::PointerBy { dx: 1.0, dy: 0.0 }, false, &status),
            RouteOutcome::Failed
        );
        assert!(mouse.is_destroyed());
        assert!(kb.is_destroyed());
        assert_eq!(status.snapshot().state, RouteState::Error);
        assert_eq!(status.snapshot().reason.as_deref(), Some("channel-dead"));
    }

    #[test]
    fn allow_uhid_abs_flip_mid_chord_never_sticks_buttons() {
        let (mut set, _mouse, _kb, abs, _ops) = make_full_set();
        let status = StatusTracker::new(InputBackendMode::UhidFull);

        // 1. Press on AbsUhid (allow_uhid_abs = true), then flip allow_uhid_abs = false.
        assert_eq!(
            set.inject(
                &Event::ButtonAt {
                    x: 0.4,
                    y: 0.6,
                    button: Button::Left,
                    down: true,
                },
                true,
                &status
            ),
            RouteOutcome::Handled
        );
        assert_eq!(abs.reports().len(), 1);
        assert_eq!(abs.reports()[0][1], 0x01);
        assert!(set.any_held());

        // PointerTo while allow_uhid_abs = false falls back, but ButtonAt release MUST still
        // release the held button on AbsUhid (never sticking on /dev/uhid).
        assert_eq!(
            set.inject(&Event::PointerTo { x: 0.5, y: 0.5 }, false, &status),
            RouteOutcome::Fallback
        );
        assert_eq!(
            set.inject(
                &Event::ButtonAt {
                    x: 0.5,
                    y: 0.5,
                    button: Button::Left,
                    down: false,
                },
                false,
                &status
            ),
            RouteOutcome::Handled
        );
        assert_eq!(abs.reports().len(), 2);
        assert_eq!(abs.reports()[1][1], 0x00);
        assert!(!set.any_held());

        // 2. Press on AbsUhid (allow_uhid_abs = true), flip allow_uhid_abs = false,
        //    release via positionless Event::Button.
        assert_eq!(
            set.inject(
                &Event::ButtonAt {
                    x: 0.2,
                    y: 0.2,
                    button: Button::Right,
                    down: true,
                },
                true,
                &status
            ),
            RouteOutcome::Handled
        );
        assert_eq!(abs.reports().len(), 3);
        assert_eq!(abs.reports()[2][1], 0x02);

        assert_eq!(
            set.inject(
                &Event::Button {
                    button: Button::Right,
                    down: false,
                },
                false,
                &status
            ),
            RouteOutcome::Handled
        );
        assert_eq!(abs.reports().len(), 4);
        assert_eq!(abs.reports()[3][1], 0x00);
        assert!(!set.any_held());

        // 3. Press on Fallback (allow_uhid_abs = false), then flip allow_uhid_abs = true.
        //    Release MUST still return Fallback so the desktop backend releases it and
        //    abs_pointer never receives a bogus release.
        let abs_count = abs.reports().len();
        assert_eq!(
            set.inject(
                &Event::ButtonAt {
                    x: 0.3,
                    y: 0.3,
                    button: Button::Left,
                    down: true,
                },
                false,
                &status
            ),
            RouteOutcome::Fallback
        );
        assert_eq!(abs.reports().len(), abs_count);

        assert_eq!(
            set.inject(
                &Event::ButtonAt {
                    x: 0.4,
                    y: 0.4,
                    button: Button::Left,
                    down: false,
                },
                true,
                &status
            ),
            RouteOutcome::Fallback
        );
        assert_eq!(abs.reports().len(), abs_count);

        // Next press now that chord cleared cleanly claims AbsUhid.
        assert_eq!(
            set.inject(
                &Event::ButtonAt {
                    x: 0.4,
                    y: 0.4,
                    button: Button::Left,
                    down: true,
                },
                true,
                &status
            ),
            RouteOutcome::Handled
        );
        assert_eq!(abs.reports().len(), abs_count + 1);
        assert_eq!(abs.reports().last().unwrap()[1], 0x01);
    }

    #[test]
    fn button_at_clamps_finite_overshoot_and_display_resets_rel_remainder() {
        let (mut set, mouse, _kb, abs, _ops) = make_full_set();
        let status = StatusTracker::new(InputBackendMode::UhidFull);

        // Sub-pixel relative remainder is discarded on Event::Display(_).
        assert_eq!(
            set.inject(&Event::PointerBy { dx: 0.7, dy: 0.7 }, true, &status),
            RouteOutcome::Handled
        );
        assert!(mouse.reports().is_empty());
        assert_eq!(
            set.inject(&Event::Display(1), true, &status),
            RouteOutcome::Fallback
        );
        assert_eq!(
            set.inject(&Event::PointerBy { dx: 0.7, dy: 0.7 }, true, &status),
            RouteOutcome::Handled
        );
        assert!(mouse.reports().is_empty());

        // ButtonAt press and release with slight overshoot clamp cleanly instead of dropping.
        assert_eq!(
            set.inject(
                &Event::ButtonAt {
                    x: 0.5,
                    y: 0.5,
                    button: Button::Left,
                    down: true,
                },
                true,
                &status
            ),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject(
                &Event::ButtonAt {
                    x: 1.001,
                    y: -0.001,
                    button: Button::Left,
                    down: false,
                },
                true,
                &status
            ),
            RouteOutcome::Handled
        );
        assert!(!set.any_held());
        let last = abs.reports().pop().unwrap();
        assert_eq!(last[0], ABS_POINTER_REPORT_ID);
        assert_eq!(last[1], 0x00);
        assert_eq!(u16::from_le_bytes([last[2], last[3]]), 32767);
        assert_eq!(u16::from_le_bytes([last[4], last[5]]), 0);
    }

    #[test]
    fn sysrq_is_refused_while_alt_prtsc_succeeds_and_release_only_survives_keepalive() {
        let (mut set, _mouse, kb, _ops) = make_hybrid_set();
        let status = StatusTracker::new(InputBackendMode::Uhid);
        let t0 = Instant::now();

        // Alt + PrintScreen alone succeeds (active-window screenshot).
        assert_eq!(
            set.inject_at(&Event::Key { usage: 0xE2, down: true }, false, t0, &status),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject_at(&Event::Key { usage: 0x46, down: true }, false, t0, &status),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject_at(&Event::Key { usage: 0x46, down: false }, false, t0, &status),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject_at(&Event::Key { usage: 0xE2, down: false }, false, t0, &status),
            RouteOutcome::Handled
        );
        assert!(!set.any_held());

        // Alt + PrintScreen + H/B, Alt + H + PrintScreen, PrintScreen + H + Alt all refuse.
        for [k1, k2, k3] in [
            [0xE2u16, 0x46, 0x0B],
            [0xE2, 0x46, 0x05],
            [0xE2, 0x0B, 0x46],
            [0x46, 0x0B, 0xE2],
        ] {
            let t_case = t0 + Duration::from_millis(10);
            assert_eq!(
                set.inject_at(&Event::Key { usage: k1, down: true }, false, t_case, &status),
                RouteOutcome::Handled
            );
            assert_eq!(
                set.inject_at(&Event::Key { usage: k2, down: true }, false, t_case, &status),
                RouteOutcome::Handled
            );
            let before = kb.reports().len();
            assert_eq!(
                set.inject_at(&Event::Key { usage: k3, down: true }, false, t_case, &status),
                RouteOutcome::Refused
            );
            assert_eq!(kb.reports().len(), before);

            // Healthy keepalive keeps UHID alive past 2s during release_only.
            assert!(set.maintain(t_case + Duration::from_secs(1), true, &status));
            assert!(set.maintain(t_case + Duration::from_secs(2), true, &status));
            assert!(set.maintain(t_case + Duration::from_millis(2500), true, &status));
            assert!(set.is_alive());

            // Still in release_only: new key presses remain refused until held keys release.
            assert_eq!(
                set.inject_at(
                    &Event::Key { usage: 0x04, down: true },
                    false,
                    t_case + Duration::from_millis(2600),
                    &status
                ),
                RouteOutcome::Refused
            );

            assert_eq!(
                set.inject_at(
                    &Event::Key { usage: k2, down: false },
                    false,
                    t_case + Duration::from_millis(2700),
                    &status
                ),
                RouteOutcome::Handled
            );
            assert_eq!(
                set.inject_at(
                    &Event::Key { usage: k1, down: false },
                    false,
                    t_case + Duration::from_millis(2800),
                    &status
                ),
                RouteOutcome::Handled
            );
            assert!(!set.any_held());
            assert_eq!(
                set.inject_at(
                    &Event::Key { usage: 0x04, down: true },
                    false,
                    t_case + Duration::from_millis(2900),
                    &status
                ),
                RouteOutcome::Handled
            );
            assert_eq!(
                set.inject_at(
                    &Event::Key { usage: 0x04, down: false },
                    false,
                    t_case + Duration::from_millis(2950),
                    &status
                ),
                RouteOutcome::Handled
            );
        }

        // Without keepalive, release_only still expires at LEASE_TIMEOUT.
        let t_exp = t0 + Duration::from_secs(10);
        assert_eq!(
            set.inject_at(&Event::Key { usage: 0xE2, down: true }, false, t_exp, &status),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject_at(&Event::Key { usage: 0x46, down: true }, false, t_exp, &status),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject_at(&Event::Key { usage: 0x0B, down: true }, false, t_exp, &status),
            RouteOutcome::Refused
        );
        assert!(set.maintain(t_exp + Duration::from_secs(1), false, &status));
        assert!(!set.maintain(t_exp + LEASE_TIMEOUT, false, &status));
        assert!(!set.is_alive());
        assert_eq!(status.snapshot().reason.as_deref(), Some("lease-expired"));
    }

    #[test]
    fn is_opened_and_mouse_uniq_reflect_attached_channels() {
        use crate::uapi::{UHID_CLOSE, UHID_OPEN};

        let empty = UhidDeviceSet::from_channels(None, None, None);
        assert!(!empty.is_opened());
        assert_eq!(empty.mouse_uniq(), None);
        assert_eq!(empty.abs_uniq(), None);

        let (mut set, mouse, kb, abs, _ops) = make_full_set();
        assert!(set.is_opened());
        assert_eq!(set.mouse_uniq(), Some(mouse.uniq()));
        assert_eq!(set.abs_uniq(), Some(abs.uniq()));
        assert_ne!(set.mouse_uniq(), set.abs_uniq());

        mouse.set_opened(false);
        assert!(!set.is_opened());
        mouse.set_opened(true);
        assert!(set.is_opened());

        kb.set_opened(false);
        assert!(!set.is_opened());
        assert!(kb.simulate_kernel_event(&UHID_OPEN.to_ne_bytes()).is_none());
        assert!(set.is_opened());

        assert!(abs.simulate_kernel_event(&UHID_CLOSE.to_ne_bytes()).is_none());
        assert!(!set.is_opened());
        assert!(abs.simulate_kernel_event(&UHID_OPEN.to_ne_bytes()).is_none());
        assert!(set.is_opened());

        set.release_all_and_destroy();
        assert!(!set.is_opened());
    }
}
