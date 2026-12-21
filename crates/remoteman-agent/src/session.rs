//! What the agent does for a client: a virtual monitor made for its display, the picture out,
//! its input in. The connection itself is the shared core's.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use remoteman_core::host::{Accept, ClickSample, ClientInfo, HostHandler, InputBackend, InputStamp, Link};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use remoteman_core::media::{BLOB_CLIPBOARD, BLOB_FILE, CLIPBOARD_LIMIT, ClipboardHeader, FileHeader, VsyncDatagram, safe_file_name};
use remoteman_desktop::clipboard::{self, Clipboard};
use remoteman_audio::{DefaultSink, MicSource, SpeakerSink};
use remoteman_core::{BlobEvent, Button, Display, Event, Message, Mode, Packet, Side};
use remoteman_desktop::VirtualDisplay;
use remoteman_uhid::{RouteOutcome, RouteState};

use crate::input_timing::{Timing, monotonic_ns};
use crate::pipeline::{Pipeline, Settings};
use crate::uhid_router::{UhidRouter, UhidShared};

/// What this host encodes: depends on the GPU (`crate::gpu`).
fn modes() -> Vec<Mode> {
    crate::gpu::modes()
}

/// The modes in `host_modes` that the client also decodes, in the client's preferred order
/// without duplicates.
fn common_modes(decoders: &[Mode], host_modes: &[Mode]) -> Vec<Mode> {
    let mut out = Vec::with_capacity(decoders.len().min(host_modes.len()));
    for &m in decoders {
        if host_modes.contains(&m) && !out.contains(&m) {
            out.push(m);
        }
    }
    out
}

/// The modes this host encodes among those the client decodes, the client's favourite first.
fn common(decoders: &[Mode]) -> Vec<Mode> {
    common_modes(decoders, &modes())
}

/// The first of `modes` that `open` succeeds with, and what it made. A card's encoder can lack
/// a mode the list has (NVENC before Ada has no AV1), so a refusal goes on to the next mode,
/// as the Windows host does; only when every one is refused is that the answer, with each reason.
fn first_opened<T>(modes: &[Mode], mut open: impl FnMut(Mode) -> anyhow::Result<T>) -> Result<(Mode, T), String> {
    let mut refused = Vec::new();
    for &mode in modes {
        match open(mode) {
            Ok(made) => return Ok((mode, made)),
            Err(e) => {
                tracing::warn!(?mode, "{e:#}");
                refused.push(format!("{mode:?}: {e:#}"));
            }
        }
    }
    Err(format!("no encoder opened: {}", refused.join("; ")))
}

/// Pack normalized cursor coordinates in `[0, 1)` into a single `u64` (`u64::MAX` means unset/hidden).
pub(crate) fn pack_cursor(x: f32, y: f32) -> u64 {
    (x.to_bits() as u64) | ((y.to_bits() as u64) << 32)
}

fn unpack_cursor(packed: u64) -> Option<[f32; 2]> {
    if packed == u64::MAX {
        return None;
    }
    let x = f32::from_bits(packed as u32);
    let y = f32::from_bits((packed >> 32) as u32);
    ((0.0..1.0).contains(&x) && (0.0..1.0).contains(&y)).then_some([x, y])
}

/// Official Windows `SPI_GETMOUSESPEED` (1..=20) linear sensitivity table shared with the viewer's
/// `PointerCurve` model. When a Linux compositor applies unaccelerated 1:1 logical deltas, the
/// stream-pixel gain equals `display_scale`, so any matching scale sends an exact linear curve.
const LINEAR_SPEED_TABLE: [(u8, f32); 20] = [
    (1, 0.03125),
    (2, 0.0625),
    (3, 0.125),
    (4, 0.25),
    (5, 0.375),
    (6, 0.5),
    (7, 0.625),
    (8, 0.75),
    (9, 0.875),
    (10, 1.0),
    (11, 1.25),
    (12, 1.5),
    (13, 1.75),
    (14, 2.0),
    (15, 2.25),
    (16, 2.5),
    (17, 2.75),
    (18, 3.0),
    (19, 3.25),
    (20, 3.5),
];

/// Build a linear `Message::PointerCurve` when `linear_scale` matches an exact table entry.
/// Unusual fractional scales return `None` so the viewer's online gain learner measures them.
pub(crate) fn pointer_curve_message(linear_scale: f32, display_scale: f32, refresh: u32) -> Option<Message> {
    let (speed, _) = LINEAR_SPEED_TABLE.iter().copied().find(|&(_, mult)| (mult - linear_scale).abs() < 0.01)?;
    let dpi = (96.0 * display_scale.clamp(1.0, 4.0)).round().max(96.0) as u32;
    Some(Message::PointerCurve {
        speed,
        threshold1: 0,
        threshold2: 0,
        accel: 0,
        dpi,
        refresh: refresh.max(30),
        smooth_x: None,
        smooth_y: None,
    })
}

fn close_desktop(runtime: &tokio::runtime::Runtime, desktop: Arc<VirtualDisplay>) {
    match Arc::try_unwrap(desktop) {
        Ok(desktop) => runtime.block_on(desktop.close()),
        Err(_) => tracing::warn!("virtual display still referenced during close"),
    }
}

struct DisplayInput {
    desktop: Arc<VirtualDisplay>,
    size: (u32, u32),
    scale: Arc<AtomicU32>,
    refresh: u32,
    linear_pointer_curve: Arc<AtomicBool>,
    backend_name: &'static str,
}

struct InputState {
    primary: Option<DisplayInput>,
    second: Option<DisplayInput>,
    target: u8,
    pointed: Option<std::time::Instant>,
    gamepad: Option<crate::gamepad::HostGamepad>,
    last_cursor: Arc<AtomicU64>,
    link: Option<Link>,
    /// Held by the background flush worker while it holds a temporary `Arc<VirtualDisplay>`
    /// clone so `close_desktop`'s `Arc::try_unwrap` never races a live flush.
    flush_gate: Arc<Mutex<()>>,
}

impl Default for InputState {
    fn default() -> Self {
        Self {
            primary: None,
            second: None,
            target: 0,
            pointed: None,
            gamepad: None,
            last_cursor: Arc::new(AtomicU64::new(u64::MAX)),
            link: None,
            flush_gate: Arc::new(Mutex::new(())),
        }
    }
}

/// Whether UHID must be treated as disallowed (greeter / login screen or non-user desktop
/// session outside the user's own `seat0` bus).
fn is_uhid_disallowed_session(login_screen: Option<bool>, is_own_desktop: bool) -> bool {
    login_screen.is_some() || !is_own_desktop
}

/// Whether `start_picture()` should withhold an optimistic linear `PointerCurve` until
/// either KWin confirms flat acceleration on the UHID mouse or UHID falls back permanently
/// to EIS/wlroots.
fn should_gate_linear_pointer_curve(
    mode: remoteman_uhid::InputBackendMode,
    is_greeter_or_non_own_desktop: bool,
    daemon_has_requester: bool,
    daemon_supports_uhid: bool,
    existing_permanent_fallback: bool,
    flat_accel_confirmed: bool,
) -> bool {
    if !mode.uses_uhid() || is_greeter_or_non_own_desktop {
        return false;
    }
    if daemon_has_requester && !daemon_supports_uhid {
        return false;
    }
    if existing_permanent_fallback {
        return false;
    }
    !flat_accel_confirmed
}

/// Sends a linear `Message::PointerCurve` on the active session link when appropriate.
///
/// - `from_uhid_flat_accel == true`: KWin confirmed the flat acceleration profile on the
///   UHID relative mouse, so logical deltas are 1:1 (`gain == display_scale`).
/// - `from_uhid_flat_accel == false`: UHID fell back permanently; advertise a linear curve
///   only when the fallback desktop backend (`EIS` / `wlroots`) is itself linear.
fn maybe_send_linear_pointer_curve(state: &Mutex<InputState>, from_uhid_flat_accel: bool) {
    let payload = {
        let st = state.lock().unwrap();
        let (Some(primary), Some(link)) = (st.primary.as_ref(), st.link.as_ref()) else {
            return;
        };
        if !link.wants_pointer_curve() {
            return;
        }
        let scale = f32::from_bits(primary.scale.load(Ordering::Relaxed)).clamp(1.0, 4.0);
        let linear = if from_uhid_flat_accel {
            Some(scale.max(0.25))
        } else {
            primary.desktop.pointer_curve_linear_scale(scale)
        };
        let Some(linear) = linear else {
            return;
        };
        if primary.linear_pointer_curve.swap(true, Ordering::AcqRel) {
            return;
        }
        pointer_curve_message(linear, scale, primary.refresh).map(|msg| (link.clone(), msg))
    };
    if let Some((link, msg)) = payload {
        link.send_message(msg);
    }
}

#[derive(Default)]
struct FlushPending {
    primary: bool,
    second: bool,
    flushing_primary: bool,
    flushing_second: bool,
    stop: bool,
}

/// Coalescing flush worker for `AgentInputBackend`.
///
/// Consecutive buffered events are written synchronously into the EIS / Wayland userspace socket
/// buffer via `try_inject_sync_no_flush`, then flushed together in one syscall + one compositor
/// wakeup per burst.
struct InputFlusher {
    pending: Arc<(Mutex<FlushPending>, Condvar)>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl InputFlusher {
    fn start(state: Arc<Mutex<InputState>>, flush_gate: Arc<Mutex<()>>) -> Self {
        let pending = Arc::new((Mutex::new(FlushPending::default()), Condvar::new()));
        let p = pending.clone();
        let thread = std::thread::Builder::new()
            .name("input-flush".into())
            .spawn(move || {
                crate::pipeline::boost_thread_priority();
                let (lock, cvar) = &*p;
                loop {
                    let (flush_primary, flush_second, stop) = {
                        let mut g = lock.lock().unwrap();
                        while !g.primary && !g.second && !g.stop {
                            g = cvar.wait(g).unwrap();
                        }
                        let fp = std::mem::take(&mut g.primary);
                        let fs = std::mem::take(&mut g.second);
                        g.flushing_primary = fp;
                        g.flushing_second = fs;
                        (fp, fs, g.stop)
                    };
                    if flush_primary || flush_second {
                        let _gate = flush_gate.lock().unwrap();
                        let (primary, second) = {
                            let st = state.lock().unwrap();
                            (
                                flush_primary.then(|| st.primary.as_ref().map(|d| d.desktop.clone())).flatten(),
                                flush_second.then(|| st.second.as_ref().map(|d| d.desktop.clone())).flatten(),
                            )
                        };
                        if let Some(d) = primary
                            && let Err(e) = d.flush_sync()
                        {
                            tracing::warn!("input flush: {e:#}");
                        }
                        if let Some(d) = second
                            && let Err(e) = d.flush_sync()
                        {
                            tracing::warn!("input flush (second): {e:#}");
                        }
                        let mut g = lock.lock().unwrap();
                        g.flushing_primary = false;
                        g.flushing_second = false;
                    }
                    if stop {
                        break;
                    }
                }
            })
            .ok();
        Self { pending, thread }
    }

    #[cfg(test)]
    fn new_unstarted() -> Self {
        Self {
            pending: Arc::new((Mutex::new(FlushPending::default()), Condvar::new())),
            thread: None,
        }
    }

    fn mark_dirty(&self, primary: bool) {
        let (lock, cvar) = &*self.pending;
        let mut g = lock.lock().unwrap();
        let was_dirty = g.primary || g.second;
        if primary {
            g.primary = true;
        } else {
            g.second = true;
        }
        if !was_dirty {
            cvar.notify_one();
        }
    }

    /// Atomically checks and clears the dirty flag for `primary`, returning `true` if
    /// buffered EIS/wlroots events must be flushed before injecting on UHID (including
    /// when the background flusher has popped dirty and is mid-flush).
    pub fn take_dirty(&self, primary: bool) -> bool {
        let (lock, _) = &*self.pending;
        let mut g = lock.lock().unwrap();
        if primary {
            std::mem::take(&mut g.primary) || g.flushing_primary
        } else {
            std::mem::take(&mut g.second) || g.flushing_second
        }
    }

    fn clear_dirty(&self, primary: bool) {
        let (lock, _) = &*self.pending;
        let mut g = lock.lock().unwrap();
        if primary {
            g.primary = false;
        } else {
            g.second = false;
        }
    }

    fn stop(&mut self) {
        {
            let (lock, cvar) = &*self.pending;
            let mut g = lock.lock().unwrap();
            g.stop = true;
            cvar.notify_one();
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for InputFlusher {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Dispatches a daemon `/dev/uhid` FD request on the Tokio blocking pool so the
/// real-time `AgentWorker` thread never blocks behind video frames on the main IPC writer.
fn dispatch_uhid_request_async(
    runtime: &tokio::runtime::Handle,
    shared: Arc<UhidShared>,
    roles: u8,
    expected_gen: u64,
) {
    runtime.spawn_blocking(move || {
        if let Err(reason) = shared.request_fds_if_generation(roles, expected_gen) {
            tracing::warn!(%reason, "UHID FD request failed; using fallback");
            shared.deliver_denied_if_generation(reason, expected_gen);
        }
    });
}

/// Dedicated serial input backend for the Linux agent. Routes relative mouse, high-res
/// scroll, keyboard, and eligible absolute pointer events through `UhidRouter` first, then
/// falls back synchronously to EIS / wlroots (batching consecutive buffered events into one
/// socket flush per burst) or async D-Bus calls.
struct AgentInputBackend {
    state: Arc<Mutex<InputState>>,
    uhid: Arc<Mutex<Option<UhidRouter>>>,
    uhid_shared: Arc<UhidShared>,
    locked_hint: Arc<AtomicBool>,
    timing: Arc<Mutex<Timing>>,
    timing_enabled: Arc<AtomicBool>,
    runtime: tokio::runtime::Handle,
    flusher: Option<InputFlusher>,
    prioritized: bool,
}

impl AgentInputBackend {
    fn ensure_priority(&mut self) {
        if !self.prioritized {
            self.prioritized = true;
            crate::pipeline::boost_thread_priority();
        }
    }

    fn inject_event(&mut self, event: Event, release: bool, flush_now: bool) -> (bool, bool, Option<Link>) {
        // The desktop takes a moment to notice where a new display's pointer has first been
        // put on GNOME Shell 51; KDE EIS and wlroots do not need this settle sleep.
        const SETTLE: std::time::Duration = std::time::Duration::from_millis(200);
        let (use_second, primary_desktop, second_desktop, link) = {
            let mut st = self.state.lock().unwrap();
            if matches!(event, Event::Gamepad { .. }) {
                if let Some(gamepad) = st.gamepad.as_mut() {
                    gamepad.inject(&event);
                }
                return (true, true, None);
            }
            if let Event::Display(index) = event {
                let prev = st.target;
                st.target = index;
                let prev_flush = if prev != index {
                    let prev_primary = prev != 1 || st.second.is_none();
                    let prev_desktop = if prev_primary {
                        st.primary.as_ref().map(|d| d.desktop.clone())
                    } else {
                        st.second.as_ref().map(|d| d.desktop.clone())
                    };
                    Some((prev_primary, prev_desktop))
                } else {
                    None
                };
                drop(st);
                if let Some((prev_primary, prev_desktop)) = prev_flush {
                    if let Some(flusher) = &self.flusher {
                        flusher.clear_dirty(prev_primary);
                    }
                    if let Some(d) = prev_desktop {
                        let _ = d.flush_sync();
                    }
                }
                if let Some(router) = self.uhid.lock().unwrap().as_mut() {
                    router.on_display_switch(index);
                }
                return (true, true, None);
            }
            let pointing = matches!(
                event,
                Event::PointerTo { .. }
                    | Event::PointerBy { .. }
                    | Event::Button { .. }
                    | Event::ButtonAt { .. }
                    | Event::Scroll { .. }
                    | Event::Touch { .. }
            );
            let use_second = st.target == 1 && pointing && st.second.is_some();
            if !use_second && st.primary.is_none() {
                return (false, true, None);
            }
            (
                use_second,
                st.primary.as_ref().map(|d| d.desktop.clone()),
                st.second.as_ref().map(|d| d.desktop.clone()),
                st.link.clone(),
            )
        };
        let primary_target = !use_second;
        let timing_on = self.timing_enabled.load(Ordering::Relaxed);
        let send_start = if timing_on { monotonic_ns() } else { 0 };
        let mut fallback_backend: Option<&'static str> = None;
        let mut fallback_curve_needed = false;

        {
            let mut uhid = self.uhid.lock().unwrap();
            if let Some(router) = uhid.as_mut() {
                if self.locked_hint.load(Ordering::Acquire) {
                    router.suspend_if_locked();
                }
                // Flush any queued EIS/wlroots fallback events before UHID writes so
                // hybrid sequences (`click -> key`, `Ctrl+click`) stay strictly FIFO.
                if router.may_route_event_to_uhid(&event, use_second)
                    && let Some(flusher) = &self.flusher
                {
                    if primary_target {
                        if flusher.take_dirty(true)
                            && let Some(d) = primary_desktop.as_deref()
                        {
                            let _ = d.flush_sync();
                        }
                        if matches!(event, Event::Key { .. })
                            && flusher.take_dirty(false)
                            && let Some(d) = second_desktop.as_deref()
                        {
                            let _ = d.flush_sync();
                        }
                    } else if flusher.take_dirty(false)
                        && let Some(d) = second_desktop.as_deref()
                    {
                        let _ = d.flush_sync();
                    }
                }
                let (outcome, backend) = router.inject(
                    &event,
                    use_second,
                    primary_desktop.as_deref(),
                    &self.runtime,
                );
                fallback_curve_needed = router.take_fallback_curve_pending();
                match outcome {
                    RouteOutcome::Handled => {
                        drop(uhid);
                        if timing_on {
                            let send_end = monotonic_ns();
                            self.timing
                                .lock()
                                .unwrap()
                                .record_send(backend, send_start, send_end, true);
                        }
                        return (true, primary_target, link);
                    }
                    RouteOutcome::Refused => {
                        drop(uhid);
                        if timing_on {
                            let send_end = monotonic_ns();
                            self.timing
                                .lock()
                                .unwrap()
                                .record_send(backend, send_start, send_end, false);
                        }
                        return (false, primary_target, link);
                    }
                    RouteOutcome::Failed => {
                        drop(uhid);
                        if fallback_curve_needed {
                            maybe_send_linear_pointer_curve(&self.state, false);
                        }
                        if timing_on {
                            let send_end = monotonic_ns();
                            self.timing
                                .lock()
                                .unwrap()
                                .record_send(backend, send_start, send_end, false);
                        }
                        return (false, primary_target, link);
                    }
                    RouteOutcome::Fallback => {
                        fallback_backend = Some(backend);
                    }
                }
            }
        }
        if fallback_curve_needed {
            maybe_send_linear_pointer_curve(&self.state, false);
        }

        let (desktop, size, scale, backend_name, wait, link) = {
            let mut st = self.state.lock().unwrap();
            let (desktop, size, scale, backend_name, needs_settle) = {
                let display = if use_second { st.second.as_ref() } else { st.primary.as_ref() };
                let Some(display) = display else {
                    drop(st);
                    if timing_on {
                        let send_end = monotonic_ns();
                        self.timing.lock().unwrap().record_send(
                            fallback_backend.unwrap_or("none"),
                            send_start,
                            send_end,
                            false,
                        );
                    }
                    return (false, primary_target, None);
                };
                (
                    display.desktop.clone(),
                    display.size,
                    f32::from_bits(display.scale.load(Ordering::Relaxed)),
                    display.backend_name,
                    display.desktop.needs_first_click_settle(),
                )
            };
            let wait = if !release && needs_settle {
                match &event {
                    Event::PointerTo { .. } | Event::PointerBy { .. } if st.pointed.is_none() => {
                        st.pointed = Some(std::time::Instant::now());
                        None
                    }
                    Event::Button { down: true, .. } | Event::ButtonAt { down: true, .. } => {
                        st.pointed.and_then(|at| SETTLE.checked_sub(at.elapsed()))
                    }
                    _ => None,
                }
            } else {
                None
            };
            (desktop, size, scale, backend_name, wait, st.link.clone())
        };
        if let Some(wait) = wait {
            std::thread::sleep(wait);
        }
        let result = if !flush_now && let Some(flusher) = &self.flusher {
            match desktop.try_inject_sync_no_flush(&event, size, scale) {
                Some(Ok(())) => {
                    flusher.mark_dirty(primary_target);
                    Ok(())
                }
                Some(Err(e)) => Err(e),
                None => {
                    // Preserve strict FIFO order before falling back to async D-Bus injection.
                    flusher.clear_dirty(primary_target);
                    let _ = desktop.flush_sync();
                    self.runtime.block_on(desktop.inject(&event, size, scale))
                }
            }
        } else {
            if let Some(flusher) = &self.flusher {
                flusher.clear_dirty(primary_target);
            }
            match desktop.try_inject_sync(&event, size, scale) {
                Some(r) => r,
                None => {
                    let _ = desktop.flush_sync();
                    self.runtime.block_on(desktop.inject(&event, size, scale))
                }
            }
        };
        if timing_on {
            let send_end = monotonic_ns();
            let backend = fallback_backend.unwrap_or(backend_name);
            self.timing
                .lock()
                .unwrap()
                .record_send(backend, send_start, send_end, result.is_ok());
        }
        if let Err(e) = result {
            tracing::warn!("input: {e:#}");
            return (false, primary_target, link);
        }
        (true, primary_target, link)
    }

    fn current_cursor(&self) -> Option<[f32; 2]> {
        let cursor = self.state.lock().unwrap().last_cursor.clone();
        unpack_cursor(cursor.load(Ordering::Acquire))
    }
}

impl InputBackend for AgentInputBackend {
    fn input(&mut self, event: Event) {
        self.ensure_priority();
        let is_motion = matches!(event, Event::PointerTo { .. } | Event::PointerBy { .. });
        let (ok, primary, link) = self.inject_event(event, false, false);
        if !ok && is_motion && primary
            && let Some(link) = link
        {
            link.motion_refused();
        }
    }

    fn maintenance_interval(&self) -> Option<std::time::Duration> {
        Some(remoteman_uhid::guard::MAINTAIN_INTERVAL)
    }

    fn maintain_input(&mut self, _held: bool) {
        let desktop = {
            let st = self.state.lock().unwrap();
            st.primary.as_ref().map(|d| d.desktop.clone())
        };
        let (req, fallback_curve_needed) = {
            let mut uhid = self.uhid.lock().unwrap();
            let Some(router) = uhid.as_mut() else {
                return;
            };
            let layout = desktop.as_deref().map(VirtualDisplay::layout_info);
            let locked = self.locked_hint.load(Ordering::Acquire);
            if locked {
                router.suspend_if_locked();
            }
            let req = router
                .maintain(|| locked, desktop.as_deref(), layout.as_ref(), &self.runtime)
                .map(|roles| (roles, router.shared_generation()));
            let fallback_curve = router.take_fallback_curve_pending();
            (req, fallback_curve)
        };
        if fallback_curve_needed {
            maybe_send_linear_pointer_curve(&self.state, false);
        }
        if let Some((roles, generation)) = req {
            dispatch_uhid_request_async(
                &self.runtime,
                self.uhid_shared.clone(),
                roles,
                generation,
            );
        }
    }

    fn release_on_disconnect(&self) -> bool {
        true
    }

    fn revoke_input(&mut self) {
        if let Some(router) = self.uhid.lock().unwrap().as_mut() {
            router.teardown(RouteState::Revoked, Some("permission-revoked"));
        } else {
            self.uhid_shared.clear_inbox();
        }
    }

    fn release_input(&mut self, up: Event) {
        self.ensure_priority();
        let _ = self.inject_event(up, true, true);
    }

    fn click(&mut self, button: Button, probe: bool) -> Option<ClickSample> {
        self.ensure_priority();
        let before = probe.then(|| self.current_cursor()).flatten();
        let (ok, primary, _) = self.inject_event(Event::Button { button, down: true }, false, true);
        if !ok || !primary {
            return None;
        }
        self.current_cursor().map(|after| ClickSample { before, after })
    }

    fn button_at(&mut self, x: f32, y: f32, button: Button, down: bool, receipt: Option<bool>) -> Option<ClickSample> {
        self.ensure_priority();
        let before = (receipt == Some(true)).then(|| self.current_cursor()).flatten();
        let (ok, primary, link) = self.inject_event(Event::ButtonAt { x, y, button, down }, false, receipt.is_some());
        if !ok {
            if primary
                && let Some(link) = link
            {
                link.motion_refused();
            }
            return None;
        }
        if down && receipt.is_some() && primary && (0.0..1.0).contains(&x) && (0.0..1.0).contains(&y) {
            return Some(ClickSample { before, after: [x, y] });
        }
        None
    }

    fn begin_input(&mut self, stamp: InputStamp) {
        if self.timing_enabled.load(Ordering::Relaxed) {
            self.timing.lock().unwrap().begin(stamp);
        }
    }

    fn end_input(&mut self) {
        if self.timing_enabled.load(Ordering::Relaxed) {
            self.timing.lock().unwrap().end();
        }
    }

    fn finish_input(&mut self) {
        if let Some(mut router) = self.uhid.lock().unwrap().take() {
            router.teardown(RouteState::Idle, None);
        }
        if let Some(mut flusher) = self.flusher.take() {
            flusher.stop();
        }
        self.timing_enabled.store(false, Ordering::Release);
        self.timing.lock().unwrap().finish();
    }
}

/// Higher virtual-monitor refresh rate for KDE KWin in gaming mode so `CapturePacer` can
/// phase-lock capture onto the viewer's Vsync grid without beat skips (60 -> 180 Hz,
/// 90 -> 180 Hz, 120 -> 240 Hz). Falls back safely to the requested refresh rate if KWin
/// declines the custom mode.
fn fast_kde_refresh(asked: u32) -> u32 {
    let asked = asked.clamp(1, 240);
    if asked <= 60 {
        asked * 3
    } else if asked <= 120 {
        asked * 2
    } else {
        asked
    }
}

/// A client being served.
/// A second display in the same session: a monitor and a picture of its own.
struct Second {
    desktop: Arc<VirtualDisplay>,
    pipeline: Pipeline,
    placing: tokio::task::JoinHandle<()>,
}

struct Live {
    mixer: remoteman_core::host::OutputMixer,
    /// The client's second display, while it has one.
    second: Option<Second>,
    desktop: Arc<VirtualDisplay>,
    pipeline: Pipeline,
    /// Actual refresh rate the virtual display runs at (`refresh` or `fast_kde_refresh`).
    source_fps: u32,
    /// Avoid repeating display restarts if KDE could not activate a faster refresh rate.
    fast_attempted: bool,
    /// Putting the display where the client asked for it, which waits for the monitor to exist.
    placing: tokio::task::JoinHandle<()>,
    /// The client's name, for what is shown on the desktop (its speaker, its microphone).
    name: String,
    /// What the client asked for, to start the picture afresh from when it changes its mind.
    link: Link,
    screen: Display,
    decoders: Vec<Mode>,
    cursor: bool,
    mode: Mode,
    /// The most the picture may use, as the client last said (0: this host's own figure).
    ceiling: u32,
    /// Files being received: where each is being written, and where it will end up.
    files: BTreeMap<u32, Incoming>,
    /// The clipboard shared with the client, while it is: the desktop's side of it, and the
    /// task sending the client what is copied here.
    clipboard: Option<(Arc<Clipboard>, tokio::task::JoinHandle<()>)>,
    /// What the client copied, on its way in: its type and the content so far.
    copied: BTreeMap<u32, (String, Vec<u8>)>,
}

/// A file on its way in.
struct Incoming {
    /// The sender's number for it, to answer with.
    id: u32,
    file: std::fs::File,
    /// Written under this name first, so a half-arrived file is never taken for a whole one.
    part: PathBuf,
    done: PathBuf,
    size: u64,
    got: u64,
}

/// What a device may do besides see and control the desktop. Off unless the computer's owner
/// said otherwise (`--allow`), because any paired device could otherwise write files here.
#[derive(Clone)]
pub struct Allowed {
    pub files: Arc<std::sync::atomic::AtomicBool>,
    /// Sharing the clipboard both ways: a device could otherwise read whatever is copied here.
    pub clipboard: Arc<std::sync::atomic::AtomicBool>,
    /// What a paired device needs to get in while this computer is locked: nothing gets it
    /// in (`UNLOCK_OFF`), its user's password, or being paired alone. The session is unlocked
    /// for it and locked again when it leaves.
    pub unlock: Arc<std::sync::atomic::AtomicU8>,
    /// Requested Linux input backend mode (`0=Auto, 1=Uhid, 2=UhidFull, 3=Eis`).
    pub input_backend: Arc<std::sync::atomic::AtomicU8>,
    /// Live UHID input route and counter telemetry.
    pub input_status: Arc<remoteman_uhid::StatusTracker>,
    /// The client being served, for whoever asks how things stand (the control socket).
    pub now: Arc<std::sync::Mutex<Option<Now>>>,
    /// The way to the device being served, for sending it something from outside the
    /// session's own thread (a file, from the control socket).
    pub link: Arc<std::sync::Mutex<Option<Link>>>,
    /// What the device said became of the last file sent to it: how many have been answered,
    /// whether that one arrived, and where it put it or why not.
    pub sent: Arc<std::sync::Mutex<(u32, bool, String)>>,
}

impl Default for Allowed {
    fn default() -> Self {
        Self {
            files: Default::default(),
            clipboard: Default::default(),
            unlock: Default::default(),
            input_backend: Default::default(),
            input_status: Arc::new(remoteman_uhid::StatusTracker::new(remoteman_uhid::InputBackendMode::Auto)),
            now: Default::default(),
            link: Default::default(),
            sent: Default::default(),
        }
    }
}

impl Allowed {
    pub fn input_backend_mode(&self) -> remoteman_uhid::InputBackendMode {
        match self.input_backend.load(Ordering::Relaxed) {
            1 => remoteman_uhid::InputBackendMode::Uhid,
            2 => remoteman_uhid::InputBackendMode::UhidFull,
            3 => remoteman_uhid::InputBackendMode::Eis,
            _ => remoteman_uhid::InputBackendMode::Auto,
        }
    }

    pub fn set_input_backend_mode(&self, mode: remoteman_uhid::InputBackendMode) {
        let code = match mode {
            remoteman_uhid::InputBackendMode::Auto => 0,
            remoteman_uhid::InputBackendMode::Uhid => 1,
            remoteman_uhid::InputBackendMode::UhidFull => 2,
            remoteman_uhid::InputBackendMode::Eis => 3,
        };
        self.input_backend.store(code, Ordering::Relaxed);
    }
}

/// The client being served, as the host's owner is shown it.
#[derive(Clone, serde::Serialize)]
pub struct Now {
    pub name: String,
    /// When it connected, in seconds since 1970.
    pub since: u64,
    pub width: u32,
    pub height: u32,
    pub refresh: u32,
    /// `extend`, `main` or `only`.
    pub placement: &'static str,
    /// What its picture is encoded as, e.g. "AV1 10-bit".
    pub picture: String,
    pub sound: bool,
}

pub struct Agent {
    /// For talking to Mutter over D-Bus.
    runtime: tokio::runtime::Runtime,
    bitrate: u32,
    refs: Option<(u32, u32)>,
    allowed: Allowed,
    /// A login screen's session, and whether it is one made for a remote client.
    login_screen: Option<bool>,
    /// The client wants the clipboard shared (kept across a restart of the picture).
    clipboard_wanted: bool,
    /// The desktop's sound going to the client: the output it has been made (put back when
    /// this goes; first, so that it goes before the speaker does) and the speaker itself.
    sound: Option<(Option<DefaultSink>, SpeakerSink)>,
    /// The client's microphone, as one the desktop's programs can pick.
    microphone: Option<MicSource>,
    /// The microphone's packets so far: how many came, how many were missing in between, and
    /// the last one's number.
    mic_count: (u32, u32, Option<u32>),
    /// The client's camera, as one the desktop's programs can pick, and when it last had to
    /// ask the client for a keyframe.
    camera: Option<mpsc::SyncSender<remoteman_core::Frame>>,
    /// Camera frames that came before the message saying the camera is on (they travel
    /// apart, so the first frame can overtake it), with when each came.
    early: Vec<(std::time::Instant, remoteman_core::Frame)>,
    /// A mark of the last copy sent from the desktop to the client, to tell a repeat.
    last_copy: Arc<std::sync::Mutex<Option<(u64, std::time::Instant)>>>,
    /// Make the client's speaker the desktop's output while it is on (`--keep-output`: don't).
    take_output: bool,
    /// Counts what was copied here and sent, for the client to tell new from stale.
    copies: Arc<AtomicU32>,
    live: Option<Live>,
    /// Shared state for the dedicated serial input worker thread.
    input: Arc<Mutex<InputState>>,
    /// Session-scoped UHID router kept in its own mutex so desktop fallback calls never
    /// hold `input` or block UHID status updates, and preserved across `configure()`.
    uhid: Arc<Mutex<Option<UhidRouter>>>,
    /// Shared inbox and daemon FD requester between `Agent` and `UhidRouter`.
    uhid_shared: Arc<UhidShared>,
    /// Latest logind session-unavailable state (`LockedHint || !Active || State != "active"`)
    /// updated by the persistent system-bus watcher task so `AgentInputBackend` never blocks on D-Bus.
    locked_hint: Arc<AtomicBool>,
    /// Background Tokio task watching logind `PropertiesChanged` while a session is active.
    lock_monitor: Option<(Arc<AtomicBool>, tokio::task::JoinHandle<()>)>,
    /// True once `HostHandler::accepted()` has run for the current client session
    /// (cleared in `left()`), so `configure()` never re-enters deferred UHID wait.
    already_accepted: bool,
    /// Opt-in host input latency capture (`RM_INPUT_TIMING`).
    timing: Arc<Mutex<Timing>>,
    /// Fast atomic flag guarding `timing` so disabled runs have zero hot-path overhead.
    timing_enabled: Arc<AtomicBool>,
    /// The session was locked when this client came and was unlocked for it: this
    /// computer's own screens stay off while it is here, and the session is locked again
    /// when it goes.
    unlocked_for_client: bool,
    /// Wrong passwords for unlocking in a row, and until when no more are taken.
    wrong: (u32, Option<std::time::Instant>),
    /// A login screen whose client has gone, on its way to being ended.
    ending: Option<tokio::task::JoinHandle<()>>,
    /// For tests: how many clients have been told this computer is logging in.
    told_logging_in: u32,
    /// Client interactive gaming hint, preserved across display/codec restarts.
    gaming: bool,
    /// Last smoothed path RTT in microseconds, preserved across display/codec restarts.
    rtt_us: u64,
}

/// How long a login screen's session is kept after its client has gone.
const LOGIN_SCREEN_LINGERS: std::time::Duration = std::time::Duration::from_secs(45);

pub const UNLOCK_OFF: u8 = 0;
pub const UNLOCK_WITH_PASSWORD: u8 = 1;
pub const UNLOCK_WITH_KEY: u8 = 2;
/// How many wrong passwords in a row before none are taken for a while. (The system's own
/// limit on wrong tries counts them too.)
const WRONG_TRIES: u32 = 5;
const WRONG_WAIT: std::time::Duration = std::time::Duration::from_secs(300);

/// Whether the desktop this host serves is this user's own session, the one logind can lock
/// and unlock: it is if the session bus is the user's own. A host in a desktop made for a
/// test (a bus of its own) has nothing to do with that session's lock, and never touches it.
fn own_desktop() -> bool {
    let (Some(bus), Some(runtime)) = (std::env::var_os("DBUS_SESSION_BUS_ADDRESS"), std::env::var_os("XDG_RUNTIME_DIR")) else { return false };
    bus.to_string_lossy().split(',').next().is_some_and(|first| first == format!("unix:path={}/bus", runtime.to_string_lossy()))
}

fn session_locked(runtime: &tokio::runtime::Handle) -> bool {
    !own_desktop()
        || runtime
            .block_on(remoteman_desktop::logind::session_unavailable())
            .unwrap_or(true)
}

/// For tests of what a locked computer does, with nothing locked or unlocked: with
/// `REMOTEMAN_TEST_LOCKED_PASSWORD` set, the host behaves as if its session were locked and
/// this were its user's password, and leaves the real session and PAM alone.
fn pretend_locked() -> Option<String> {
    std::env::var("REMOTEMAN_TEST_LOCKED_PASSWORD").ok()
}

/// A note, in this user's runtime folder, that the session is unlocked for a device and
/// has to be locked again.
pub fn unlocked_note() -> PathBuf {
    std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(std::env::temp_dir).join("remoteman-unlocked-for-a-device")
}

/// Lock the session if a host that unlocked it for a device went without locking it again
/// (it was killed, or it crashed). Run when the host's service stops, however it stops.
pub fn lock_if_left_unlocked() {
    if !unlocked_note().exists() {
        return;
    }
    let locked = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(anyhow::Error::from).and_then(|rt| rt.block_on(remoteman_desktop::logind::set_locked(true)));
    match locked {
        Ok(()) => {
            let _ = std::fs::remove_file(unlocked_note());
            eprintln!("remoteman: the host went while this computer was unlocked for a device: it is locked again");
        }
        Err(e) => eprintln!("remoteman: THIS COMPUTER WAS LEFT UNLOCKED FOR A DEVICE AND COULD NOT BE LOCKED: {e:#}"),
    }
}

impl Drop for Agent {
    /// The host is stopping with a device still here.
    fn drop(&mut self) {
        self.stop_lock_monitor();
        if let Some((l, mut gamepad)) = self.stop_picture(false) {
            if let Some(gamepad) = gamepad.as_mut() {
                gamepad.release();
            }
            drop(l.pipeline);
            close_desktop(&self.runtime, l.desktop);
        }
        if !std::thread::panicking() {
            self.timing_enabled.store(false, Ordering::Release);
            self.timing.lock().unwrap().finish();
        }
        self.relock();
    }
}

/// The lowest and highest bitrate a client may ask for, in bits a second.
const BITRATE: std::ops::RangeInclusive<u32> = 1_000_000..=500_000_000;

impl Agent {
    pub fn new(bitrate: u32, refs: Option<(u32, u32)>, allowed: Allowed, take_output: bool) -> anyhow::Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).thread_name("desktop").enable_all().build()?;
        // What kind of session this is doesn't change while it lasts.
        let login_screen = match runtime.block_on(remoteman_desktop::logind::session_kind()) {
            Ok(kind) => kind.is_login_screen().then_some(kind.remote),
            Err(e) => {
                tracing::debug!("couldn't ask logind about this session: {e:#}");
                None
            }
        };
        if login_screen.is_some() {
            tracing::info!("this is a login screen's session: no files, no clipboard, and it ends when its client goes");
        }

        let timing = Timing::from_env();
        let timing_enabled = Arc::new(AtomicBool::new(timing.enabled()));
        Ok(Self {
            runtime,
            bitrate,
            refs,
            allowed,
            login_screen,
            clipboard_wanted: false,
            sound: None,
            microphone: None,
            mic_count: (0, 0, None),
            camera: None,
            early: Vec::new(),
            last_copy: Arc::default(),
            take_output,
            copies: Arc::default(),
            live: None,
            input: Arc::default(),
            uhid: Arc::new(Mutex::new(None)),
            uhid_shared: Arc::new(UhidShared::new()),
            locked_hint: Arc::new(AtomicBool::new(false)),
            lock_monitor: None,
            already_accepted: false,
            timing: Arc::new(Mutex::new(timing)),
            timing_enabled,
            unlocked_for_client: false,
            wrong: (0, None),
            ending: None,
            told_logging_in: 0,
            gaming: false,
            rtt_us: 0,
        })
    }

    fn teardown_uhid(&self, state: RouteState, reason: Option<&str>) {
        if let Some(mut router) = self.uhid.lock().unwrap().take() {
            router.teardown(state, reason);
        }
        self.uhid_shared.clear_inbox();
    }

    fn start_lock_monitor(&mut self, initially_locked: bool) {
        self.stop_lock_monitor();
        self.locked_hint.store(initially_locked, Ordering::Release);
        if is_uhid_disallowed_session(self.login_screen, own_desktop())
            || !self.allowed.input_backend_mode().uses_uhid()
        {
            return;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let hint = self.locked_hint.clone();
        let handle = self.runtime.spawn(async move {
            const INITIAL_BACKOFF: std::time::Duration = std::time::Duration::from_millis(250);
            const MAX_BACKOFF: std::time::Duration = std::time::Duration::from_secs(5);
            let mut backoff = INITIAL_BACKOFF;
            while !stop_flag.load(Ordering::Acquire) {
                let started = std::time::Instant::now();
                let h = hint.clone();
                let res = remoteman_desktop::logind::watch_session_unavailable(move |unavailable| {
                    h.store(unavailable, Ordering::Release);
                })
                .await;
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                // Fail-closed whenever the watcher errors or disconnects.
                hint.store(true, Ordering::Release);
                match res {
                    Ok(()) => tracing::warn!(
                        "logind session watcher ended unexpectedly; suspending UHID fail-closed and retrying"
                    ),
                    Err(err) => tracing::warn!(
                        "logind session watcher failed (suspending UHID fail-closed): {err:#}"
                    ),
                }
                if started.elapsed() >= MAX_BACKOFF {
                    backoff = INITIAL_BACKOFF;
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
        });
        self.lock_monitor = Some((stop, handle));
    }

    fn stop_lock_monitor(&mut self) {
        if let Some((stop, handle)) = self.lock_monitor.take() {
            stop.store(true, Ordering::Release);
            handle.abort();
        }
        self.locked_hint.store(false, Ordering::Release);
    }

    fn send_uhid_request_sync(&self, roles: u8) {
        if let Err(reason) = self.uhid_shared.request_fds(roles) {
            tracing::warn!(%reason, "UHID FD request failed; using fallback");
            let fallback_curve = {
                let mut uhid = self.uhid.lock().unwrap();
                if let Some(router) = uhid.as_mut() {
                    router.on_request_failed(&reason);
                    router.take_fallback_curve_pending()
                } else {
                    false
                }
            };
            if fallback_curve {
                maybe_send_linear_pointer_curve(&self.input, false);
            }
        }
    }

    fn set_gaming(&mut self, on: bool) {
        self.gaming = on;
        if let Some(l) = &self.live {
            l.pipeline.set_gaming(on);
            if let Some(second) = &l.second {
                second.pipeline.set_gaming(on);
            }
        }
    }

    /// What the picture is encoded at when the client's ceiling is `ceiling`.
    fn rate(&self, ceiling: u32) -> u32 {
        if ceiling == 0 { self.bitrate } else { ceiling.clamp(*BITRATE.start(), *BITRATE.end()) }
    }

    /// Make the client's display and start its picture. `tell`: the client already has a
    /// picture, and is told of the new one before its first frame (see [`Self::start_picture`]).
    #[allow(clippy::too_many_arguments)]
    fn start(&mut self, name: String, screen: Display, decoders: Vec<Mode>, cursor: bool, ceiling: u32, link: Link, tell: bool) -> Result<Accept, String> {
        let started = self.start_picture(name, screen, decoders, cursor, ceiling, link, tell, false);
        // Unlocked for a device that then got no picture: not left unlocked for nobody.
        if started.is_err() && self.live.is_none() {
            self.stop_lock_monitor();
            self.teardown_uhid(RouteState::Idle, None);
            self.relock();
        }
        started
    }

    /// `tell`: the client is told of each mode tried just before its pipeline starts, so the
    /// first frame follows the news of the picture it belongs to (a new client hears of it in
    /// the `Accept` returned).
    ///
    /// `strict`: a display that can't be given the size, rate and scale asked for fails the
    /// picture (for a configure, which then goes back to the picture before) rather than going
    /// on with what the monitor is.
    #[allow(clippy::too_many_arguments)]
    fn start_picture(&mut self, name: String, screen: Display, decoders: Vec<Mode>, cursor: bool, ceiling: u32, link: Link, tell: bool, strict: bool) -> Result<Accept, String> {
        // The client's order of preference decides, among the modes the encoder opens for.
        let modes = common(&decoders);
        if modes.is_empty() {
            return Err("no video mode in common".into());
        }
        if screen.width % 2 != 0 || screen.height % 2 != 0 || screen.width < 64 || screen.height < 64 || screen.width > 8192 || screen.height > 8192 {
            return Err("display sizes must be even, from 64 to 8192".into());
        }
        let mut screen = screen;
        let mut refresh = screen.refresh.clamp(1, 240);
        // Unlocked for this device, in a room that may be empty: nothing of the desktop is
        // shown on the computer's own screens, so the device's display is the only one. The
        // exception is a device that asked to mirror: showing the computer's own screen is
        // what it asked for, and that screen has to be on for it.
        if self.unlocked_for_client && screen.placement != remoteman_core::Placement::Mirror {
            screen.placement = remoteman_core::Placement::Only;
            tracing::info!("unlocked for this device: this computer's own screens stay off while it is here");
        }
        let mirror = screen.placement == remoteman_core::Placement::Mirror;
        // (Just unlocked: the desktop takes a moment to let remote access back in.)
        let mut tries = if self.unlocked_for_client { 15 } else { 1 };
        let desktop = loop {
            tries -= 1;
            match self.runtime.block_on(VirtualDisplay::create(cursor, mirror)) {
                Ok(desktop) => break desktop,
                Err(e) if tries == 0 => return Err(format!("{e:#}")),
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(200)),
            }
        };
        // Mirroring: the picture is the monitor's, at its size and scale, and no faster
        // than the client asked for.
        if let Some(m) = desktop.mirrored() {
            if m.width % 2 != 0 || m.height % 2 != 0 {
                self.runtime.block_on(desktop.close());
                return Err(format!("this computer's monitor is {} by {}: an odd size can't be sent", m.width, m.height));
            }
            (screen.width, screen.height, screen.scale) = (m.width, m.height, m.scale);
            refresh = refresh.min(m.refresh.clamp(1, 240));
            tracing::info!(width = m.width, height = m.height, refresh, "mirroring this computer's main monitor");
        }
        // (KDE: before the stream connects, or it is held to the monitor's first 60 Hz.)
        // In gaming mode on KDE virtual displays (non-mirrored), try a fast integer multiple
        // refresh (e.g. 180 Hz for 60 Hz) so CapturePacer can slew onto the viewer's Vsync phase,
        // falling back cleanly to `refresh` if KScreen/KWin rejects the faster mode.
        let is_kde = matches!(desktop, VirtualDisplay::Kde(_));
        let want_fast = if self.gaming && !mirror && is_kde {
            fast_kde_refresh(refresh)
        } else {
            refresh
        };
        let mut source_fps = refresh;
        let fast_attempted = want_fast > refresh;
        if want_fast > refresh {
            match self.runtime.block_on(desktop.prepare(screen.width, screen.height, screen.scale, want_fast)) {
                Ok(()) => {
                    source_fps = want_fast;
                    tracing::info!(refresh, source_fps, "KDE virtual display running at fast gaming refresh");
                }
                Err(e) => {
                    tracing::warn!(refresh, want_fast, "KDE fast gaming refresh unavailable ({e:#}); falling back to {refresh} Hz");
                    if let Err(e2) = self.runtime.block_on(desktop.prepare(screen.width, screen.height, screen.scale, refresh)) {
                        if strict {
                            self.runtime.block_on(desktop.close());
                            return Err(format!("the display couldn't be given its size, refresh rate and scale: {e2:#}"));
                        }
                        tracing::warn!("couldn't give the display its refresh rate and scale: {e2:#}");
                    }
                }
            }
        } else if let Err(e) = self.runtime.block_on(desktop.prepare(screen.width, screen.height, screen.scale, refresh)) {
            if strict {
                self.runtime.block_on(desktop.close());
                return Err(format!("the display couldn't be given its size, refresh rate and scale: {e:#}"));
            }
            tracing::warn!("couldn't give the display its refresh rate and scale: {e:#}");
        }
        let (picture, bitrate, refs, gaming, rtt_us) = (desktop.picture(), self.rate(ceiling), self.refs, self.gaming, self.rtt_us);
        let clamped_scale = screen.scale.clamp(1.0, 4.0);
        let layout = desktop.layout_info();
        let input_mode = self.allowed.input_backend_mode();
        let is_greeter = is_uhid_disallowed_session(self.login_screen, own_desktop());
        let daemon_has_requester = self.uhid_shared.has_requester();
        let daemon_supports_uhid =
            self.uhid_shared.daemon_supports_uhid() || link.input_config().uhid_ipc;
        let (existing_permanent_fallback, existing_flat_confirmed) = {
            let uhid = self.uhid.lock().unwrap();
            match uhid.as_ref() {
                Some(router) => (router.is_permanent_fallback(), router.flat_accel_confirmed()),
                None => (false, false),
            }
        };
        let gate_linear_curve = should_gate_linear_pointer_curve(
            input_mode,
            is_greeter,
            daemon_has_requester,
            daemon_supports_uhid,
            existing_permanent_fallback,
            existing_flat_confirmed,
        );
        let linear_scale = if gate_linear_curve {
            None
        } else if existing_flat_confirmed {
            Some(clamped_scale.max(0.25))
        } else {
            desktop.pointer_curve_linear_scale(clamped_scale)
        };
        let linear_pointer_curve = Arc::new(AtomicBool::new(linear_scale.is_some()));
        let last_cursor = Arc::new(AtomicU64::new(u64::MAX));
        let opened = first_opened(&modes, |mode| {
            if tell {
                link.restart(Accept { mode, width: screen.width, height: screen.height, refresh, colour: "bt709".into(), sdr_white: 0, peak: 0 });
            }
            let settings = Settings {
                picture: picture.clone(),
                width: screen.width,
                height: screen.height,
                fps: refresh,
                capture_fps: source_fps,
                scale: clamped_scale,
                mode,
                bitrate,
                cursor,
                refs,
                last_cursor: Some(last_cursor.clone()),
                linear_pointer_curve: linear_pointer_curve.clone(),
                gaming,
                rtt_us,
            };
            Pipeline::start(settings, link.clone())
        });
        let (mode, pipeline) = match opened {
            Ok(opened) => opened,
            Err(e) => {
                self.runtime.block_on(desktop.close());
                return Err(e);
            }
        };
        if link.wants_pointer_curve()
            && let Some(linear) = linear_scale
            && let Some(msg) = pointer_curve_message(linear, clamped_scale, refresh)
        {
            link.send_message(msg);
        }
        // Not waited for: the client must hear about its stream before the first frame reaches it.
        let place = desktop.place(screen.placement);
        let placing = self.runtime.spawn(async move {
            if let Err(e) = place.await {
                // The client still gets its display, just beside the others.
                tracing::warn!("couldn't make the display {:?}: {e:#}", screen.placement);
            }
        });
        let desktop = Arc::new(desktop);
        let rumble_link = link.clone();
        let gamepad = crate::gamepad::HostGamepad::with_rumble(Some(Arc::new(move |pad, large, small| {
            let _ = rumble_link.rumble(pad, large, small);
        })));
        {
            let mut input = self.input.lock().unwrap();
            input.primary = Some(DisplayInput {
                desktop: desktop.clone(),
                size: (screen.width, screen.height),
                scale: pipeline.scale.clone(),
                refresh,
                linear_pointer_curve,
                backend_name: layout.backend_name,
            });
            input.second = None;
            input.target = 0;
            input.pointed = None;
            input.gamepad = Some(gamepad);
            input.last_cursor = last_cursor;
            input.link = Some(link.clone());
        }
        let mut start_lock_monitor_initial: Option<bool> = None;
        let mut roles_to_request: Option<u8> = None;
        let fallback_curve_needed = {
            let mut uhid = self.uhid.lock().unwrap();
            match uhid.as_mut() {
                Some(router) => {
                    router.on_display_reconfigured(Some(desktop.as_ref()), Some(&layout), self.runtime.handle());
                    router.take_fallback_curve_pending()
                }
                None => {
                    static UHID_SESSION_SEQ: AtomicU64 = AtomicU64::new(1);
                    let seq = UHID_SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
                    let session_tag = format!("p{}-s{seq}", std::process::id());
                    let mut router = UhidRouter::new(
                        input_mode,
                        self.allowed.input_status.clone(),
                        self.uhid_shared.clone(),
                        is_greeter,
                        layout.backend_name,
                        session_tag,
                    );
                    let input_for_curve = self.input.clone();
                    router.set_on_flat_accel_confirmed(move || {
                        maybe_send_linear_pointer_curve(&input_for_curve, true);
                    });
                    let initially_locked = if is_greeter {
                        true
                    } else {
                        session_locked(self.runtime.handle())
                    };
                    let defer_daemon_request = !self.already_accepted;
                    roles_to_request = router.start(initially_locked, defer_daemon_request, Some(layout.clone()));
                    let fallback_curve = router.take_fallback_curve_pending();
                    if router.is_active() {
                        router.on_display_reconfigured(Some(desktop.as_ref()), Some(&layout), self.runtime.handle());
                    }
                    *uhid = Some(router);
                    start_lock_monitor_initial = Some(initially_locked);
                    fallback_curve
                }
            }
        };
        if fallback_curve_needed {
            maybe_send_linear_pointer_curve(&self.input, false);
        }
        if let Some(initially_locked) = start_lock_monitor_initial {
            self.start_lock_monitor(initially_locked);
        }
        if let Some(roles) = roles_to_request {
            self.send_uhid_request_sync(roles);
        }
        self.live = Some(Live { mixer: Default::default(), second: None, desktop, pipeline, source_fps, fast_attempted, placing, name, link, screen, decoders, cursor, mode, ceiling, files: BTreeMap::new(), clipboard: None, copied: BTreeMap::new() });
        // The clipboard belongs to the display's session, so a new display shares it anew.
        self.share_clipboard(self.clipboard_wanted);
        *self.allowed.link.lock().unwrap() = self.live.as_ref().map(|l| l.link.clone());
        if let Some(l) = &self.live {
            let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
            let mut now = self.allowed.now.lock().unwrap();
            // A new picture for the same client keeps the time it came.
            let since = now.as_ref().filter(|n| n.name == l.name).map_or(since, |n| n.since);
            let placement = match screen.placement {
                remoteman_core::Placement::Extend => "extend",
                remoteman_core::Placement::Main => "main",
                remoteman_core::Placement::Only => "only",
                remoteman_core::Placement::Mirror => "mirror",
            };
            let picture = format!("{} {}-bit{}", if mode.codec == remoteman_core::Codec::Av1 { "AV1" } else { "HEVC" }, mode.depth, if mode.chroma == remoteman_core::Chroma::C444 { " 4:4:4" } else { "" });
            *now = Some(Now { name: l.name.clone(), since, width: screen.width, height: screen.height, refresh, placement, picture, sound: self.sound.is_some() });
        }
        Ok(Accept { mode, width: screen.width, height: screen.height, refresh, colour: "bt709".into(), sdr_white: 0, peak: 0 })
    }

    /// A device has come to a locked computer (GNOME lets nothing in from outside while it
    /// is locked): unlock it, if its owner allows that and the device has shown what the
    /// owner asks for. `Err` is what the device is told; one that starts "locked: " invites
    /// it to try again with the password.
    fn unlock_for(&mut self, client: &ClientInfo) -> Result<(), String> {
        // (For tests: a desktop that only says it is locked, with a password of the test's.)
        let pretend = pretend_locked();
        let locked = pretend.is_some() || (own_desktop() && self.runtime.block_on(remoteman_desktop::logind::locked()).unwrap_or(false));
        if self.login_screen.is_some() || !locked || self.unlocked_for_client {
            return Ok(());
        }
        match self.allowed.unlock.load(Ordering::Relaxed) {
            UNLOCK_WITH_PASSWORD => {
                let user = crate::pam::user().ok_or("this computer is locked, and its user couldn't be named")?;
                // A device that keeps guessing is kept waiting.
                if let Some(until) = self.wrong.1.filter(|until| *until > std::time::Instant::now()) {
                    let minutes = (until - std::time::Instant::now()).as_secs() / 60 + 1;
                    return Err(format!("this computer is locked, and after too many wrong passwords it takes no more for {minutes} min"));
                }
                let Some(password) = client.unlock.as_deref().filter(|p| !p.is_empty()) else {
                    return Err(format!("locked: This computer is locked. Enter the password of {user} on it."));
                };
                let checked = match &pretend {
                    Some(right) => Ok(password == right),
                    None => crate::pam::check(&user, password),
                };
                match checked {
                    Ok(true) => self.wrong = (0, None),
                    Ok(false) => {
                        self.wrong.0 += 1;
                        tracing::warn!(device = client.name, tries = self.wrong.0, "a wrong password for unlocking this computer");
                        if self.wrong.0 >= WRONG_TRIES {
                            self.wrong = (0, Some(std::time::Instant::now() + WRONG_WAIT));
                        }
                        return Err("locked: That password is not right.".into());
                    }
                    Err(e) => return Err(format!("this computer is locked, and the password couldn't be checked: {e}")),
                }
            }
            UNLOCK_WITH_KEY => {}
            _ => return Err("this computer is locked, and it is set not to be unlocked by devices".into()),
        }
        if pretend.is_none() {
            self.runtime.block_on(remoteman_desktop::logind::set_locked(false)).map_err(|e| format!("this computer is locked and couldn't be unlocked: {e:#}"))?;
        }
        tracing::info!(device = client.name, "this computer was locked: unlocked for a paired device; it locks again when the device leaves");
        self.unlocked_for_client = true;
        // Should this program die before it has locked the session again, what stops it
        // finds this note and locks it (`--lock-if-left-unlocked`, run by the service).
        if pretend.is_none() {
            let _ = std::fs::write(unlocked_note(), "");
        }
        Ok(())
    }

    /// The client has gone. `left` does the rest; this, last of all, locks a session that was
    /// unlocked for it.
    fn relock(&mut self) {
        if std::mem::take(&mut self.unlocked_for_client) {
            if pretend_locked().is_some() {
                tracing::info!("the device has left: this computer is locked again");
                return;
            }
            match self.runtime.block_on(remoteman_desktop::logind::set_locked(true)) {
                Ok(()) => {
                    let _ = std::fs::remove_file(unlocked_note());
                    tracing::info!("the device has left: this computer is locked again");
                }
                Err(e) => tracing::error!("THIS COMPUTER WAS UNLOCKED FOR A DEVICE AND COULD NOT BE LOCKED AGAIN: {e:#}"),
            }
        }
    }

    /// Give the client a second display beside its first, or take it away. It gets a monitor
    /// of its own on the side the client names (the right, unless it says) and a picture of its own, in the codec of
    /// the first; its pointer is drawn into the picture.
    fn second_display(&mut self, on: bool, display: Option<Display>, side: Side) {
        let Some(l) = self.live.as_mut() else { return };
        if let Some(old) = l.second.take() {
            let flush_gate = {
                let mut input = self.input.lock().unwrap();
                input.second = None;
                input.target = 0;
                input.flush_gate.clone()
            };
            drop(flush_gate.lock().unwrap());
            old.placing.abort();
            drop(old.pipeline);
            close_desktop(&self.runtime, old.desktop);
            tracing::info!("the device's second display is gone");
        }
        let (true, Some(screen)) = (on, display) else { return };
        let link = l.link.clone();
        let gone = |why: String| link.send_message(Message::Display { index: 1, on: false, display: None, side: Default::default(), message: why });
        if self.login_screen.is_some() {
            return gone("a login screen has one display".into());
        }
        if screen.width % 2 != 0 || screen.height % 2 != 0 || screen.width < 64 || screen.height < 64 || screen.width > 8192 || screen.height > 8192 {
            return gone("display sizes must be even, from 64 to 8192".into());
        }
        let refresh = screen.refresh.clamp(1, 240);
        // The first display must be in its place before the second is made: asked for in the
        // session's first moments, the second would be taken for the first by whichever of
        // the two is placed, and neither would end up where it belongs.
        if !l.placing.is_finished() {
            let _ = self.runtime.block_on(async { tokio::time::timeout(std::time::Duration::from_secs(6), &mut l.placing).await });
        }
        let desktop = match self.runtime.block_on(VirtualDisplay::create_beside(false)) {
            Ok(d) => d,
            Err(e) => return gone(format!("{e:#}")),
        };
        let second = l.link.second();
        // Said before its first frame can be sent.
        second.restart(Accept { mode: l.mode, width: screen.width, height: screen.height, refresh, colour: "bt709".into(), sdr_white: 0, peak: 0 });
        if let Err(e) = self.runtime.block_on(desktop.prepare(screen.width, screen.height, screen.scale, refresh)) {
            tracing::warn!("couldn't give the second display its refresh rate and scale: {e:#}");
        }
        let second_backend = desktop.layout_info().backend_name;
        let settings = Settings {
            picture: desktop.picture(),
            width: screen.width,
            height: screen.height,
            fps: refresh,
            capture_fps: refresh,
            scale: screen.scale.clamp(1.0, 4.0),
            mode: l.mode,
            bitrate: self.bitrate.min(40_000_000),
            cursor: false,
            refs: self.refs,
            last_cursor: None,
            linear_pointer_curve: Arc::new(AtomicBool::new(false)),
            gaming: self.gaming,
            rtt_us: self.rtt_us,
        };
        let pipeline = match Pipeline::start(settings, second) {
            Ok(p) => p,
            Err(e) => {
                self.runtime.block_on(desktop.close());
                return gone(format!("{e:#}"));
            }
        };
        let place = desktop.place_on(side);
        let placing = self.runtime.spawn(async move {
            if let Err(e) = place.await {
                tracing::warn!("couldn't place the second display: {e:#}");
            }
        });
        let desktop = Arc::new(desktop);
        self.input.lock().unwrap().second = Some(DisplayInput {
            desktop: desktop.clone(),
            size: (screen.width, screen.height),
            scale: pipeline.scale.clone(),
            refresh,
            linear_pointer_curve: Arc::new(AtomicBool::new(false)),
            backend_name: second_backend,
        });
        tracing::info!(width = screen.width, height = screen.height, refresh, ?side, "the device has a second display");
        l.second = Some(Second { desktop, pipeline, placing });
    }

    /// Stop the picture and take the display away. Files half received are thrown away.
    /// When `keep_uhid` is `true` (display reconfiguration in `configure()`), the live
    /// `UhidRouter` and its `/dev/uhid` descriptors are preserved across the restart.
    fn stop_picture(&mut self, keep_uhid: bool) -> Option<(Live, Option<crate::gamepad::HostGamepad>)> {
        if !keep_uhid {
            self.stop_lock_monitor();
            self.teardown_uhid(RouteState::Idle, None);
        }
        let mut l = self.live.take()?;
        let (gamepad, flush_gate) = {
            let mut input = self.input.lock().unwrap();
            input.primary = None;
            input.second = None;
            input.target = 0;
            input.pointed = None;
            input.link = None;
            input.last_cursor.store(u64::MAX, Ordering::Release);
            (input.gamepad.take(), input.flush_gate.clone())
        };
        drop(flush_gate.lock().unwrap());
        *self.allowed.link.lock().unwrap() = None;
        // The second display goes with the first.
        if let Some(second) = l.second.take() {
            second.placing.abort();
            drop(second.pipeline);
            close_desktop(&self.runtime, second.desktop);
        }
        tracing::info!(skipped = l.pipeline.skipped.load(std::sync::atomic::Ordering::Relaxed), "session over");
        l.placing.abort();
        for (_, f) in std::mem::take(&mut l.files) {
            let _ = std::fs::remove_file(&f.part);
        }
        if let Some((clipboard, watching)) = l.clipboard.take() {
            watching.abort();
            let _ = self.runtime.block_on(clipboard.disable());
        }
        Some((l, gamepad))
    }

    /// Send the desktop's sound to the client, or stop. The client gets a speaker of its own
    /// on the desktop, which (unless told to keep its hands off) becomes the output while it
    /// is on, so that what plays here is heard there; the output chosen before comes back
    /// when it goes.
    fn send_sound(&mut self, on: bool) {
        self.sound = None;
        let (Some(l), true, None) = (self.live.as_ref(), on, self.login_screen) else { return };
        let (link, clock) = (l.link.clone(), l.link.clone());
        link.send_message(Message::SoundFormat { codec: "opus".into(), rate: remoteman_audio::SAMPLE_RATE, channels: 2, frame_us: remoteman_audio::FRAME_US as u32 });
        // The speaker says nothing while nothing plays. Its packets count on without a hole
        // across such a pause, so the pause shows in their times: mark the first one after.
        let mut last = None::<u64>;
        let speaker = SpeakerSink::open("remoteman-speaker", &format!("{} (remoteman)", l.name), move || clock.now_us(), move |p| {
            let start = last.is_none_or(|t| p.capture_us.saturating_sub(t) > 3 * remoteman_audio::FRAME_US);
            last = Some(p.capture_us);
            link.send_sound(start, p.seq, p.capture_us, &p.data);
        });
        match speaker {
            Ok(speaker) => {
                let output = if self.take_output {
                    DefaultSink::set(speaker.node().name()).inspect_err(|e| tracing::warn!("couldn't make the device's speaker the output: {e:#}")).ok()
                } else {
                    None
                };
                tracing::info!(taken_over = output.is_some(), "the desktop's sound goes to the device");
                self.sound = Some((output, speaker));
            }
            Err(e) => tracing::warn!("couldn't make a speaker for the device: {e:#}"),
        }
    }

    /// Present the client's microphone as one the desktop's programs can pick, or take it away.
    fn take_microphone(&mut self, on: bool) {
        self.drop_microphone();
        let (Some(l), true, None) = (self.live.as_ref(), on, self.login_screen) else { return };
        match MicSource::open("remoteman-microphone", &format!("{} microphone (remoteman)", l.name)) {
            Ok(microphone) => {
                tracing::info!("the device's microphone is on the desktop");
                self.microphone = Some(microphone);
            }
            Err(e) => tracing::warn!("couldn't make a microphone for the device: {e:#}"),
        }
    }

    /// Present the client's camera as one the desktop's programs can pick, or take it away.
    /// The device says what it sends; what isn't said is the usual 1280x720 at 30 a second.
    fn take_camera(&mut self, on: bool, codec: &str, width: u32, height: u32, fps: u32) {
        // The frames that overtook this message are kept for the camera it switches on.
        self.camera = None;
        if !on {
            self.early.clear();
        }
        let (Some(l), true, None) = (self.live.as_ref(), on, self.login_screen) else { return };
        if !codec.is_empty() && codec != "h264" {
            tracing::warn!(codec, "the device's camera is sent in a codec this host doesn't take; only h264 is");
            return;
        }
        let usual = remoteman_camera::Options::default();
        let or = |said: u32, usual: u32| if said == 0 { usual } else { said };
        let options = remoteman_camera::Options { width: or(width, usual.width), height: or(height, usual.height), fps: or(fps, usual.fps), ..usual };
        let (name, link) = (format!("{} camera (remoteman)", l.name), l.link.clone());
        // Decoding takes a few milliseconds a frame: on a thread of its own, so that it never
        // holds up the client's input, which comes through here too. A second of frames may
        // wait while the camera starts.
        let (tx, rx) = mpsc::sync_channel::<remoteman_core::Frame>(30);
        let started = std::thread::Builder::new().name("camera".into()).spawn(move || {
            let mut camera = match remoteman_camera::Camera::start_with(&name, options) {
                Ok(camera) => camera,
                Err(e) => return tracing::warn!("couldn't make a camera for the device: {e:#}"),
            };
            tracing::info!(node = camera.node_name(), loopback = ?camera.loopback_device(), "the device's camera is on the desktop");
            let mut t = CameraTally::default();
            while let Ok(frame) = rx.recv() {
                let began = std::time::Instant::now();
                if let Some(last) = t.last.replace(began) {
                    t.gap = t.gap.max(began - last);
                }
                t.frames += 1;
                t.keys += frame.key as u32;
                let pushed = camera.push(&frame.data, frame.key, frame.capture_us);
                t.decode = t.decode.max(began.elapsed());
                match pushed {
                    remoteman_camera::Pushed::Shown => t.shown += 1,
                    remoteman_camera::Pushed::Waiting => t.waiting += 1,
                    // A frame the decoder can't use: nothing is shown until the device sends
                    // a keyframe.
                    remoteman_camera::Pushed::Lost => {
                        t.lost += 1;
                        if t.asked_at.is_none_or(|at| at.elapsed() > std::time::Duration::from_millis(250)) {
                            t.asked_at = Some(std::time::Instant::now());
                            t.asked += 1;
                            link.send_message(Message::CameraKeyframe);
                        }
                    }
                }
            }
            // Switched off, or the client went: the camera leaves the desktop here.
            tracing::info!(
                frames = t.frames,
                keyframes = t.keys,
                shown = t.shown,
                undecodable = t.lost,
                skipped = t.waiting,
                asked_for_keyframe = t.asked,
                longest_gap_ms = t.gap.as_millis() as u64,
                longest_decode_us = t.decode.as_micros() as u64,
                "the device's camera is off the desktop"
            );
        });
        match started {
            Ok(_) => {
                // The frames that overtook the message, unless they are a camera's last ones
                // from before.
                for (came, frame) in self.early.drain(..) {
                    if came.elapsed() < std::time::Duration::from_millis(500) {
                        let _ = tx.try_send(frame);
                    }
                }
                self.camera = Some(tx);
            }
            Err(e) => tracing::warn!("couldn't start the camera's thread: {e}"),
        }
    }

    /// Take the device's microphone off the desktop, saying how it went.
    fn drop_microphone(&mut self) {
        if self.microphone.take().is_some() {
            let (packets, missing, _) = std::mem::replace(&mut self.mic_count, (0, 0, None));
            tracing::info!(packets, missing, "the device's microphone is off the desktop");
        }
    }

    /// Take the device's camera off the desktop (its thread says how it went and ends).
    fn drop_camera(&mut self) {
        self.camera = None;
        self.early.clear();
    }

    /// Share the clipboard with the client, both ways, or stop. Only where the computer's
    /// owner allowed it, and never at a login screen.
    fn share_clipboard(&mut self, on: bool) {
        let allowed = self.allowed.clipboard.load(Ordering::Relaxed) && self.login_screen.is_none();
        let Some(l) = self.live.as_mut() else { return };
        if let Some((clipboard, watching)) = l.clipboard.take() {
            watching.abort();
            let _ = self.runtime.block_on(clipboard.disable());
            tracing::info!("the clipboard is no longer shared with the device");
        }
        if on && !allowed {
            tracing::info!("the device asked to share the clipboard, which isn't allowed here");
        }
        if !on || !allowed {
            return;
        }
        let (clipboard, mut changes) = match self.runtime.block_on(Clipboard::new(&l.desktop, clipboard::DEFAULT_CAP)) {
            Ok(c) => c,
            Err(e) => return tracing::warn!("couldn't share the clipboard: {e:#}"),
        };
        let clipboard = Arc::new(clipboard);
        let (desktop, link, copies) = (clipboard.clone(), l.link.clone(), self.copies.clone());
        *self.last_copy.lock().unwrap() = None;
        let last_copy = self.last_copy.clone();
        let still_allowed = self.allowed.clipboard.clone();
        // Whatever is copied on the desktop goes to the client: text if there is any, else a
        // picture.
        let watching = self.runtime.spawn(async move {
            while let Some(types) = changes.next().await {
                // Switched off by the computer's owner since: nothing more leaves, from this
                // very copy on (the sharing itself is taken down at the device's next sign
                // of life, see `clipboard_switched_off`).
                if !still_allowed.load(Ordering::Relaxed) {
                    continue;
                }
                let (read_as, send_as) = match clipboard::text_type(&types) {
                    Some(text) => (text.to_owned(), "text/plain;charset=utf-8"),
                    None if types.iter().any(|t| t == "image/png") => ("image/png".to_owned(), "image/png"),
                    None => continue,
                };
                match desktop.read(&read_as).await {
                    Ok(bytes) if !bytes.is_empty() => {
                        // The desktop announces one copy more than once (twice, as a rule):
                        // the same thing again within two seconds is not sent again.
                        let mark = {
                            use std::hash::{Hash, Hasher};
                            let mut h = std::collections::hash_map::DefaultHasher::new();
                            (send_as, &bytes).hash(&mut h);
                            h.finish()
                        };
                        let now = std::time::Instant::now();
                        let before = last_copy.lock().unwrap().replace((mark, now));
                        if before.is_some_and(|(m, at)| m == mark && now - at < std::time::Duration::from_secs(2)) {
                            continue;
                        }
                        // What was copied is never logged, only what kind of thing and how much.
                        tracing::info!(kind = send_as, bytes = bytes.len(), "a copy on the desktop goes to the device");
                        let header = ClipboardHeader { seq: copies.fetch_add(1, Ordering::Relaxed) + 1, mime: send_as.into(), size: bytes.len() as u64 };
                        let blob = link.open_blob(BLOB_CLIPBOARD, serde_json::to_string(&header).unwrap_or_default());
                        // Writing waits while the network is behind, which this task mustn't.
                        let _ = tokio::task::spawn_blocking(move || blob.write(&bytes) && blob.finish()).await;
                    }
                    Ok(_) => {}
                    Err(e) => tracing::warn!("couldn't read the desktop's clipboard: {e:#}"),
                }
            }
        });
        l.clipboard = Some((clipboard, watching));
        tracing::info!("the clipboard is shared with the device");
    }

    /// The computer's owner switched the clipboard off while it was being shared: stop, as if
    /// the device had. The standalone host is told so the moment it happens; the agent of a
    /// daemon has nobody to tell it, so it looks whenever the device does something (and
    /// until then the watcher above lets nothing out).
    fn clipboard_switched_off(&mut self) {
        if self.live.as_ref().is_some_and(|l| l.clipboard.is_some()) && !self.allowed.clipboard.load(Ordering::Relaxed) {
            self.clipboard_wanted = false;
            self.share_clipboard(false);
        }
    }

    /// A clipboard blob from the client: what was copied on the device becomes what the
    /// desktop pastes.
    fn copied(&mut self, event: &BlobEvent) {
        self.clipboard_switched_off();
        let Some(l) = self.live.as_mut() else { return };
        match event {
            BlobEvent::Open { id, header, .. } => {
                let Ok(h) = serde_json::from_str::<ClipboardHeader>(header) else { return };
                if l.clipboard.is_some() && h.size <= CLIPBOARD_LIMIT {
                    l.copied.insert(*id, (h.mime, Vec::with_capacity(h.size as usize)));
                }
            }
            BlobEvent::Data { id, bytes } => {
                let over = l.copied.get_mut(id).is_some_and(|c| {
                    c.1.extend_from_slice(bytes);
                    c.1.len() as u64 > CLIPBOARD_LIMIT
                });
                if over {
                    l.copied.remove(id);
                }
            }
            BlobEvent::Close { id, complete } => {
                let (Some((mime, bytes)), Some((clipboard, _)), true) = (l.copied.remove(id), l.clipboard.as_ref(), *complete) else { return };
                let clipboard = clipboard.clone();
                // The desktop's clipboard is the device's copy now: the next copy on the
                // desktop is news even if it is what was sent before.
                *self.last_copy.lock().unwrap() = None;
                self.runtime.spawn(async move {
                    let (kind, size) = (mime.clone(), bytes.len());
                    match clipboard.offer(vec![(mime, bytes)]).await {
                        Ok(_) => tracing::info!(kind, bytes = size, "a copy on the device is on the desktop's clipboard"),
                        Err(e) => tracing::warn!("couldn't put the device's copy on the clipboard: {e:#}"),
                    }
                });
            }
        }
    }

    /// The client changed what it wants: a new ceiling for the bitrate or gaming hint takes effect
    /// in the running picture without tearing down the display; another display or other decoders
    /// start the picture afresh.
    fn configure(&mut self, display: Option<Display>, bitrate: Option<u32>, decoders: Option<Vec<Mode>>, gaming: Option<bool>) {
        if let Some(on) = gaming {
            self.set_gaming(on);
        }
        let Some(l) = self.live.as_mut() else { return };
        if let Some(b) = bitrate {
            l.ceiling = b;
            let rate = if b == 0 { self.bitrate } else { b.clamp(*BITRATE.start(), *BITRATE.end()) };
            l.pipeline.set_bitrate(rate);
        }
        let screen = display.unwrap_or(l.screen);
        let decoders = decoders.unwrap_or_else(|| l.decoders.clone());
        let need_fast_upgrade = self.gaming
            && !l.fast_attempted
            && matches!(*l.desktop, VirtualDisplay::Kde(_))
            && screen.placement != remoteman_core::Placement::Mirror
            && l.second.is_none()
            && fast_kde_refresh(screen.refresh.clamp(1, 240)) > l.source_fps;
        // The same modes in common give the same picture, and so does a client whose favourite
        // is the one it has. (Not merely the first in common: the encoder may have refused it.)
        let wanted = common(&decoders);
        if screen == l.screen && (wanted.first() == Some(&l.mode) || wanted == common(&l.decoders)) && !need_fast_upgrade {
            l.decoders = decoders;
            return;
        }
        tracing::info!(?screen, ?decoders, need_fast_upgrade, "the client asked for another picture");
        // Release held UHID inputs before display teardown (>2s) so keys/buttons cannot stay
        // stuck or trigger a false HoldGuard lease expiry while the input worker is fenced.
        if let Some(router) = self.uhid.lock().unwrap().as_mut() {
            router.release_all();
        }
        // The old picture goes first, display and all; then the new one starts, and the client
        // is told of it before its first frame. UHID devices persist across reconfiguration.
        let Some((old, mut gamepad)) = self.stop_picture(true) else { return };
        if let Some(gamepad) = gamepad.as_mut() {
            gamepad.release();
        }
        let (link, cursor, ceiling, name) = (old.link.clone(), old.cursor, old.ceiling, old.name.clone());
        let (was_screen, was_decoders) = (old.screen, old.decoders.clone());
        drop(old.pipeline);
        close_desktop(&self.runtime, old.desktop);
        // (Not `start`, which locks a computer that was unlocked for a device left with no
        // picture: this device is still here, and gets the picture it had back.)
        if let Err(e) = self.start_picture(name.clone(), screen, decoders, cursor, ceiling, link.clone(), true, true) {
            // Back to what worked, rather than leave the client with nothing.
            tracing::warn!("couldn't start that picture ({e}); going back to the one before");
            if let Err(e) = self.start(name, was_screen, was_decoders, cursor, ceiling, link, true) {
                tracing::error!("couldn't restore the picture: {e}");
            }
        }
    }

    /// A file blob from the client: written into the user's Downloads folder under a name of
    /// this host's choosing, and answered with where it went.
    fn file(&mut self, event: &BlobEvent) {
        let allowed = self.allowed.files.load(Ordering::Relaxed) && self.login_screen.is_none();
        let Some(l) = self.live.as_mut() else { return };
        match event {
            BlobEvent::Open { id, header, .. } => {
                let Ok(h) = serde_json::from_str::<FileHeader>(header) else { return };
                let refuse = |why: &str| l.link.send_message(Message::FileResult { id: h.id, ok: false, message: why.into() });
                if !allowed {
                    return refuse("this computer doesn't take files from this device");
                }
                let folder = downloads();
                if let Err(e) = std::fs::create_dir_all(&folder) {
                    return refuse(&format!("{}: {e}", folder.display()));
                }
                // Never over a file that is there: "name (2).ext" and so on.
                let name = safe_file_name(&h.name);
                let (stem, ext) = match name.rsplit_once('.') {
                    Some((s, e)) if !s.is_empty() => (s.to_owned(), format!(".{e}")),
                    _ => (name.clone(), String::new()),
                };
                let done = (1..1000)
                    .map(|n| folder.join(if n == 1 { name.clone() } else { format!("{stem} ({n}){ext}") }))
                    .find(|p| !p.exists() && !part_of(p).exists());
                let Some(done) = done else { return refuse("too many files of that name") };
                let part = part_of(&done);
                match std::fs::OpenOptions::new().write(true).create_new(true).open(&part) {
                    Ok(file) => {
                        l.files.insert(*id, Incoming { id: h.id, file, part, done, size: h.size, got: 0 });
                    }
                    Err(e) => refuse(&format!("{}: {e}", part.display())),
                }
            }
            BlobEvent::Data { id, bytes } => {
                let Some(f) = l.files.get_mut(id) else { return };
                f.got += bytes.len() as u64;
                // More than it said it would be, or a disk that won't take it: give it up.
                let failed = if f.got > f.size { Some("it was longer than it said".to_owned()) } else { std::io::Write::write_all(&mut f.file, bytes).err().map(|e| e.to_string()) };
                if let Some(why) = failed {
                    let f = l.files.remove(id).unwrap();
                    let _ = std::fs::remove_file(&f.part);
                    l.link.send_message(Message::FileResult { id: f.id, ok: false, message: why });
                }
            }
            BlobEvent::Close { id, complete } => {
                let Some(f) = l.files.remove(id) else { return };
                let whole = *complete && f.got == f.size;
                let result = if whole { f.file.sync_all().and_then(|()| remoteman_core::receive::settle(&f.part, &f.done)).map_err(|e| e.to_string()) } else { Err("it didn't arrive whole".to_owned()) };
                match result {
                    Ok(()) => {
                        tracing::info!(file = %f.done.display(), bytes = f.got, "a file from the device");
                        l.link.send_message(Message::FileResult { id: f.id, ok: true, message: f.done.display().to_string() });
                    }
                    Err(why) => {
                        let _ = std::fs::remove_file(&f.part);
                        l.link.send_message(Message::FileResult { id: f.id, ok: false, message: why });
                    }
                }
            }
        }
    }
}

/// The name a file is written under until it is whole.
fn part_of(done: &Path) -> PathBuf {
    let mut name = done.file_name().unwrap_or_default().to_os_string();
    name.push(".part");
    done.with_file_name(name)
}

/// The user's Downloads folder, as the desktop names it.
fn downloads() -> PathBuf {
    let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
    // ~/.config/user-dirs.dirs: XDG_DOWNLOAD_DIR="$HOME/Downloads"
    let config = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".config")).join("user-dirs.dirs");
    std::fs::read_to_string(config)
        .ok()
        .and_then(|all| all.lines().find_map(|l| l.trim().strip_prefix("XDG_DOWNLOAD_DIR=").map(|v| v.trim_matches('"').replace("$HOME", &home.to_string_lossy()))))
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join("Downloads"))
}

impl HostHandler for Agent {
    fn connected(&mut self, client: &ClientInfo, link: Link) -> Result<Accept, String> {
        self.left();
        // (For tests of what a client does with a computer that is still logging its user in:
        // with `REMOTEMAN_TEST_LOGGING_IN=N` the first N clients are told so and turned away.)
        if let Some(n) = std::env::var("REMOTEMAN_TEST_LOGGING_IN").ok().and_then(|n| n.parse::<u32>().ok()) {
            self.told_logging_in += 1;
            if self.told_logging_in <= n {
                return Err("logging in: this computer is logging in for you".into());
            }
        }
        // A login screen that was about to be ended has a client again.
        if let Some(ending) = self.ending.take() {
            ending.abort();
        }
        if let Err(why) = self.unlock_for(client) {
            // (Said here too: the device is told, but its owner looking at this log is not.)
            tracing::info!(device = client.name, "turned away: {}", why.strip_prefix("locked: ").unwrap_or(&why));
            return Err(why);
        }
        // Logged in on the computer's own login screen (the daemon says so, never the device):
        // the session opened on the monitors, unlocked, in a room that may be empty. As if it
        // had been unlocked for the device: the monitors are off while it is here, and the
        // session is locked when it leaves.
        if client.logged_in_here && self.login_screen.is_none() && !self.unlocked_for_client {
            tracing::info!(device = client.name, "this session was logged into from the device on this computer's login screen: it locks when the device leaves");
            self.unlocked_for_client = true;
            let _ = std::fs::write(unlocked_note(), "");
        }
        // Plasma Login's login screen: KDE's portal must let the host in without asking, and
        // the login screen's user has its own permission store, which exists only while the
        // login screen runs. Its agent writes the grant there itself, and only there; when a
        // device comes, since KWin may not have been up yet when the agent started.
        if self.login_screen == Some(false) && self.runtime.block_on(remoteman_desktop::kde::present()) {
            match self.runtime.block_on(remoteman_desktop::kde::allow_without_asking()) {
                Ok(()) => tracing::info!("the login screen lets this host in without asking"),
                Err(e) => tracing::warn!("couldn't let this host into the login screen without asking: {e:#}"),
            }
        }
        let mut screen = client.display;
        // The computer's own login screen (not one made for the device): it is shown as it is,
        // so that nothing about the monitors is changed by the login screen's user.
        if self.login_screen == Some(false) {
            screen.placement = remoteman_core::Placement::Mirror;
        }
        tracing::info!(name = %client.name, ?screen, decoders = ?client.decoders, cursor_apart = client.cursor, "client");
        let accept = self.start(client.name.clone(), screen, client.decoders.clone(), client.cursor, 0, link, false)?;
        {
            let mut timing = self.timing.lock().unwrap();
            timing.connected();
            self.timing_enabled.store(timing.enabled(), Ordering::Release);
        }
        Ok(accept)
    }

    fn mic(&mut self, packet: &Packet) {
        if let Some(microphone) = &self.microphone {
            // A hole in the numbers is packets lost on the way (a pause leaves none).
            let (packets, missing, last) = &mut self.mic_count;
            *packets += 1;
            if let (Some(last), false) = (*last, packet.start) {
                let gap = packet.seq.wrapping_sub(last).wrapping_sub(1);
                if gap < 1000 {
                    *missing += gap;
                }
            }
            *last = Some(packet.seq);
            if let Some(l) = &self.live {
                microphone.push_packet(packet.seq, packet.start, &packet.data, false, l.link.now_us());
            } else {
                microphone.push(remoteman_audio::Packet { seq: packet.seq, capture_us: packet.time_us, data: packet.data.clone() });
            }
        }
    }

    fn camera(&mut self, frame: &remoteman_core::Frame) {
        // If the camera's thread is a second behind, this frame is left out; what follows it
        // can't be decoded then, and the thread asks the device for a keyframe.
        match &self.camera {
            Some(camera) => {
                let _ = camera.try_send(frame.clone());
            }
            // Not on yet, as far as this side has heard: kept for half a second.
            None => {
                self.early.retain(|(came, _)| came.elapsed() < std::time::Duration::from_millis(500));
                if self.early.len() < 30 {
                    self.early.push((std::time::Instant::now(), frame.clone()));
                }
            }
        }
    }

    fn message(&mut self, message: &Message) {
        match message {
            Message::Configure { display, bitrate, decoders, gaming, .. } => self.configure(*display, *bitrate, decoders.clone(), *gaming),
            Message::Clipboard { on } => {
                self.clipboard_wanted = *on;
                self.share_clipboard(*on);
            }
            Message::OutputVolume { id, level, muted } => {
                if let Some(live) = self.live.as_mut() {
                    live.mixer.request(&live.link, *id, *level, *muted, crate::volume::output_volume);
                }
            }
            Message::Sound { on, .. } => {
                self.send_sound(*on);
                if let Some(now) = self.allowed.now.lock().unwrap().as_mut() {
                    now.sound = self.sound.is_some();
                }
            }
            Message::Mic { on, .. } => self.take_microphone(*on),
            Message::Display { index: 1, on, display, side, .. } => self.second_display(*on, *display, *side),
            Message::DisplayKeyframe { index: 1 } => {
                if let Some(second) = self.live.as_ref().and_then(|l| l.second.as_ref()) {
                    second.pipeline.request_keyframe();
                }
            }
            // The device's word on a file this computer sent it.
            Message::FileResult { ok, message, .. } => {
                tracing::info!(ok, said = message, "the device answered for a file sent to it");
                let mut sent = self.allowed.sent.lock().unwrap();
                *sent = (sent.0 + 1, *ok, message.clone());
            }
            Message::Camera { on, codec, width, height, fps } => self.take_camera(*on, codec, *width, *height, *fps),
            _ => {}
        }
    }

    fn blob(&mut self, event: &BlobEvent) {
        // A blob of a kind that isn't taken never gets an entry, so its content and its end
        // fall through.
        let (is_file, is_copy) = match event {
            BlobEvent::Open { kind, .. } => (*kind == BLOB_FILE, *kind == BLOB_CLIPBOARD),
            other => self.live.as_ref().map_or((false, false), |l| (l.files.contains_key(&other.id()), l.copied.contains_key(&other.id()))),
        };
        if is_file {
            self.file(event);
        } else if is_copy {
            self.copied(event);
        }
    }

    fn default_bitrate(&mut self) -> u32 {
        self.bitrate
    }

    fn bitrate(&mut self, bits_per_second: u32) {
        if let Some(l) = &self.live {
            l.pipeline.set_bitrate(bits_per_second.clamp(*BITRATE.start(), *BITRATE.end()));
        }
    }

    fn gaming(&mut self, on: bool) {
        if self.gaming != on {
            self.configure(None, None, None, Some(on));
        } else {
            self.set_gaming(on);
        }
    }

    fn rtt_us(&mut self, rtt_us: u64) {
        self.rtt_us = rtt_us;
        if let Some(l) = &self.live {
            l.pipeline.set_rtt_us(rtt_us);
            if let Some(second) = &l.second {
                second.pipeline.set_rtt_us(rtt_us);
            }
        }
    }

    fn vsync_phase(&mut self, phase: VsyncDatagram) {
        if let Some(l) = &self.live {
            l.pipeline.set_vsync_phase(phase);
        }
    }

    fn keyframe(&mut self) {
        if let Some(l) = &self.live {
            l.pipeline.request_keyframe();
        }
    }

    fn lost(&mut self, first: u32, last: u32) {
        if let Some(l) = &self.live {
            l.pipeline.report_lost(first, last);
        }
    }

    fn input_clock(&self) -> Option<fn() -> i64> {
        self.timing.lock().unwrap().clock()
    }

    fn begin_input(&mut self, stamp: InputStamp) {
        if self.timing_enabled.load(Ordering::Relaxed) {
            self.timing.lock().unwrap().begin(stamp);
        }
    }

    fn end_input(&mut self) {
        if self.timing_enabled.load(Ordering::Relaxed) {
            self.timing.lock().unwrap().end();
        }
    }

    #[cfg(unix)]
    fn accepted(&mut self) {
        self.already_accepted = true;
        let (roles, fallback_curve) = {
            let mut uhid = self.uhid.lock().unwrap();
            match uhid.as_mut() {
                Some(router) => (router.on_accepted(), router.take_fallback_curve_pending()),
                None => (None, false),
            }
        };
        if fallback_curve {
            maybe_send_linear_pointer_curve(&self.input, false);
        }
        if let Some(roles) = roles {
            self.send_uhid_request_sync(roles);
        }
    }

    #[cfg(unix)]
    fn revoke_uhid(&mut self) {
        if let Some(router) = self.uhid.lock().unwrap().as_mut() {
            router.teardown(RouteState::Revoked, Some("permission-revoked"));
        } else {
            self.uhid_shared.clear_inbox();
        }
    }

    #[cfg(unix)]
    fn attach_uhid_requester(&mut self, requester: remoteman_core::relay::UhidRequester) {
        self.uhid_shared.set_requester(requester);
    }

    #[cfg(unix)]
    fn uhid_granted(&mut self, roles: u8, fds: Vec<std::os::fd::OwnedFd>) {
        let (session_tag, expected_gen) = {
            let uhid = self.uhid.lock().unwrap();
            let Some(router) = uhid.as_ref() else {
                drop(fds);
                return;
            };
            if router.state() != RouteState::Pending {
                drop(fds);
                return;
            }
            (router.session_tag().to_owned(), self.uhid_shared.generation())
        };
        let shared = self.uhid_shared.clone();
        self.runtime.spawn_blocking(move || {
            if shared.generation() != expected_gen {
                drop(fds);
                return;
            }
            #[cfg(target_os = "linux")]
            {
                match remoteman_uhid::UhidDeviceSet::from_fds(roles, fds, &session_tag) {
                    Ok(set) => {
                        let _ = shared.deliver_set_if_generation(set, expected_gen);
                    }
                    Err(err) => {
                        tracing::warn!(%err, "failed to create UHID devices from granted FDs; using fallback");
                        shared.deliver_denied_if_generation("uhid-init-failed".into(), expected_gen);
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (roles, fds, session_tag);
                shared.deliver_denied_if_generation("unsupported-platform".into(), expected_gen);
            }
        });
    }

    #[cfg(unix)]
    fn uhid_denied(&mut self, reason: String) {
        self.uhid_shared.deliver_denied(reason);
    }

    fn input_backend(&mut self) -> Option<Box<dyn InputBackend>> {
        let flush_gate = self.input.lock().unwrap().flush_gate.clone();
        let flusher = InputFlusher::start(self.input.clone(), flush_gate);
        Some(Box::new(AgentInputBackend {
            state: self.input.clone(),
            uhid: self.uhid.clone(),
            uhid_shared: self.uhid_shared.clone(),
            locked_hint: self.locked_hint.clone(),
            timing: self.timing.clone(),
            timing_enabled: self.timing_enabled.clone(),
            runtime: self.runtime.handle().clone(),
            flusher: Some(flusher),
            prioritized: false,
        }))
    }

    fn input(&mut self, event: Event) {
        self.clipboard_switched_off();
        let mut backend = AgentInputBackend {
            state: self.input.clone(),
            uhid: self.uhid.clone(),
            uhid_shared: self.uhid_shared.clone(),
            locked_hint: self.locked_hint.clone(),
            timing: self.timing.clone(),
            timing_enabled: self.timing_enabled.clone(),
            runtime: self.runtime.handle().clone(),
            flusher: None,
            prioritized: true,
        };
        backend.input(event);
    }

    fn release_input(&mut self, up: Event) {
        let mut backend = AgentInputBackend {
            state: self.input.clone(),
            uhid: self.uhid.clone(),
            uhid_shared: self.uhid_shared.clone(),
            locked_hint: self.locked_hint.clone(),
            timing: self.timing.clone(),
            timing_enabled: self.timing_enabled.clone(),
            runtime: self.runtime.handle().clone(),
            flusher: None,
            prioritized: true,
        };
        backend.release_input(up);
    }

    fn click(&mut self, button: Button, probe: bool) -> Option<ClickSample> {
        let mut backend = AgentInputBackend {
            state: self.input.clone(),
            uhid: self.uhid.clone(),
            uhid_shared: self.uhid_shared.clone(),
            locked_hint: self.locked_hint.clone(),
            timing: self.timing.clone(),
            timing_enabled: self.timing_enabled.clone(),
            runtime: self.runtime.handle().clone(),
            flusher: None,
            prioritized: true,
        };
        backend.click(button, probe)
    }

    fn button_at(&mut self, x: f32, y: f32, button: Button, down: bool, receipt: Option<bool>) -> Option<ClickSample> {
        let mut backend = AgentInputBackend {
            state: self.input.clone(),
            uhid: self.uhid.clone(),
            uhid_shared: self.uhid_shared.clone(),
            locked_hint: self.locked_hint.clone(),
            timing: self.timing.clone(),
            timing_enabled: self.timing_enabled.clone(),
            runtime: self.runtime.handle().clone(),
            flusher: None,
            prioritized: true,
        };
        backend.button_at(x, y, button, down, receipt)
    }

    fn left(&mut self) {
        self.already_accepted = false;
        self.stop_lock_monitor();
        *self.allowed.now.lock().unwrap() = None;
        self.clipboard_wanted = false;
        self.gaming = false;
        self.rtt_us = 0;
        self.drop_camera();
        self.drop_microphone();
        self.sound = None;
        self.timing_enabled.store(false, Ordering::Release);
        self.timing.lock().unwrap().finish();
        if let Some((l, mut gamepad)) = self.stop_picture(false) {
            if let Some(gamepad) = gamepad.as_mut() {
                gamepad.release();
            }
            drop(l.pipeline);
            close_desktop(&self.runtime, l.desktop);
            // A headless login screen exists for one client; when that client has logged in
            // (and been moved to its session) or gone, nobody else will ever see it, and GDM
            // leaves ending it to us.
            // Not at once: a password typed a moment before the client went is still being
            // checked, and GDM drops the session it was about to start if the login screen
            // goes first (seen: a session opened 11 s after the password and lost when the
            // device left 7 s later). A client that comes back meanwhile keeps the screen.
            if self.login_screen == Some(true) {
                tracing::info!("the client has left this login screen: its session ends in {} s unless a client comes back", LOGIN_SCREEN_LINGERS.as_secs());
                self.ending = Some(self.runtime.spawn(async {
                    tokio::time::sleep(LOGIN_SCREEN_LINGERS).await;
                    tracing::info!("ending the login screen's session");
                    if let Err(e) = remoteman_desktop::logind::log_out().await {
                        tracing::warn!("couldn't end the login screen's session: {e:#}");
                    }
                }));
            }
        }
        self.relock();
    }
}

/// How a device's camera went, for the log when it is switched off.
#[derive(Default)]
struct CameraTally {
    frames: u32,
    keys: u32,
    shown: u32,
    /// Frames the decoder couldn't use, and frames skipped while waiting for a keyframe.
    lost: u32,
    waiting: u32,
    /// Times the device was asked for a keyframe, and when it last was.
    asked: u32,
    asked_at: Option<std::time::Instant>,
    last: Option<std::time::Instant>,
    /// The longest wait between two frames, and the longest a frame took to decode and show.
    gap: std::time::Duration,
    decode: std::time::Duration,
}

#[cfg(test)]
mod tests {
    use super::*;
    use remoteman_core::{Chroma, Codec};

    /// What the Mac viewer offers with sharp text off: AV1 first.
    fn offered() -> Vec<Mode> {
        let m = |codec, chroma| Mode { codec, chroma, depth: 10 };
        vec![m(Codec::Av1, Chroma::C420), m(Codec::Hevc, Chroma::C444), m(Codec::Hevc, Chroma::C420)]
    }

    #[test]
    fn a_mode_the_encoder_refuses_gives_way_to_the_next() {
        let mut tried = Vec::new();
        let opened = first_opened(&offered(), |mode| {
            tried.push(mode);
            if mode.codec == Codec::Av1 { anyhow::bail!("no 10-bit encode for this codec") } else { Ok(()) }
        });
        assert_eq!(opened.map(|(mode, _)| mode), Ok(offered()[1]));
        assert_eq!(tried, offered()[..2]);
    }

    #[test]
    fn the_favourite_is_taken_when_it_opens() {
        let mut tried = 0;
        let opened = first_opened(&offered(), |_| {
            tried += 1;
            Ok(())
        });
        assert_eq!(opened.map(|(mode, _)| mode), Ok(offered()[0]));
        assert_eq!(tried, 1);
    }

    #[test]
    fn when_every_mode_is_refused_each_reason_is_said() {
        let opened = first_opened(&offered(), |mode| -> anyhow::Result<()> { anyhow::bail!("refused {:?}", mode.codec) });
        let e = opened.unwrap_err();
        assert!(e.starts_with("no encoder opened: "), "{e}");
        assert_eq!(e.matches("refused Av1").count(), 1, "{e}");
        assert_eq!(e.matches("refused Hevc").count(), 2, "{e}");
    }

    #[test]
    fn nothing_to_try_is_an_error() {
        assert!(first_opened(&[], |_| Ok(())).is_err());
    }

    #[test]
    fn cursor_packing_round_trips_and_rejects_out_of_bounds() {
        assert_eq!(unpack_cursor(u64::MAX), None);
        let packed = pack_cursor(0.25, 0.75);
        assert_eq!(unpack_cursor(packed), Some([0.25, 0.75]));
        assert_eq!(unpack_cursor(pack_cursor(1.0, 0.5)), None);
        assert_eq!(unpack_cursor(pack_cursor(-0.1, 0.5)), None);
    }

    #[test]
    fn pointer_curve_maps_exact_linear_scales_and_omits_irregular_scales() {
        assert!(matches!(
            pointer_curve_message(1.0, 1.0, 120),
            Some(Message::PointerCurve { speed: 10, accel: 0, dpi: 96, refresh: 120, smooth_x: None, smooth_y: None, .. })
        ));
        assert!(matches!(
            pointer_curve_message(1.5, 1.5, 60),
            Some(Message::PointerCurve { speed: 12, accel: 0, dpi: 144, refresh: 60, .. })
        ));
        assert!(matches!(
            pointer_curve_message(2.0, 2.0, 144),
            Some(Message::PointerCurve { speed: 14, accel: 0, dpi: 192, refresh: 144, .. })
        ));
        assert!(pointer_curve_message(1.333, 1.333, 60).is_none());
    }

    #[test]
    fn agent_exposes_default_bitrate_and_tracks_wan_hints_across_configure() {
        let mut agent = Agent::new(150_000_000, None, Allowed::default(), false).unwrap();
        assert_eq!(agent.default_bitrate(), 150_000_000);
        agent.gaming(true);
        assert!(agent.gaming);
        agent.rtt_us(34_000);
        assert_eq!(agent.rtt_us, 34_000);
        // Configure with gaming=Some(false) updates state cleanly without live display.
        agent.message(&Message::Configure { display: None, bitrate: Some(40_000_000), decoders: None, adapt: None, gaming: Some(false) });
        assert!(!agent.gaming);
        agent.left();
        assert!(!agent.gaming);
        assert_eq!(agent.rtt_us, 0);

        // InputFlusher coalesces burst marks and joins cleanly on drop/stop.
        let state = Arc::new(Mutex::new(InputState::default()));
        let gate = state.lock().unwrap().flush_gate.clone();
        let mut flusher = InputFlusher::start(state, gate);
        for _ in 0..32 {
            flusher.mark_dirty(true);
        }
        flusher.clear_dirty(false);
        flusher.stop();
    }

    #[test]
    fn negotiates_8bit_sdr_vs_10bit_by_client_preference_order() {
        let m = |codec, chroma, depth| Mode { codec, chroma, depth };
        let av1_10 = m(Codec::Av1, Chroma::C420, 10);
        let hevc_444_10 = m(Codec::Hevc, Chroma::C444, 10);
        let hevc_10 = m(Codec::Hevc, Chroma::C420, 10);
        let av1_8 = m(Codec::Av1, Chroma::C420, 8);
        let hevc_8 = m(Codec::Hevc, Chroma::C420, 8);
        let hevc_444_8 = m(Codec::Hevc, Chroma::C444, 8);

        let nvenc_host = [av1_10, hevc_444_10, hevc_10, av1_8, hevc_8];
        let vaapi_hevc_only = [hevc_10, hevc_8];

        // SDR Gaming Mode client (via GamingModePolicy::prioritize_decoders) puts 8-bit first.
        let client_hw = [av1_10, hevc_444_10, hevc_10];
        let sdr_gaming_offer = remoteman_core::wan_input::GamingModePolicy::prioritize_decoders(&client_hw, false, true);
        assert_eq!(sdr_gaming_offer, vec![av1_8, av1_10, hevc_8, hevc_10]);

        // On Ada/Blackwell NVENC (supports AV1): picks 8-bit AV1 NV12 first.
        let negotiated = common_modes(&sdr_gaming_offer, &nvenc_host);
        assert_eq!(negotiated, vec![av1_8, av1_10, hevc_8, hevc_10]);
        assert_eq!(first_opened(&negotiated, |_| Ok(())).map(|(mode, _)| mode), Ok(av1_8));

        // On pre-Ada NVENC (refuses AV1): falls cleanly through to 8-bit HEVC NV12.
        let pre_ada = first_opened(&negotiated, |mode| {
            if mode.codec == Codec::Av1 { anyhow::bail!("no AV1 on pre-Ada") } else { Ok(()) }
        });
        assert_eq!(pre_ada.map(|(mode, _)| mode), Ok(hevc_8));

        // On HEVC-only VA-API host: skips unsupported AV1 and picks 8-bit HEVC NV12 directly.
        let vaapi_neg = common_modes(&sdr_gaming_offer, &vaapi_hevc_only);
        assert_eq!(vaapi_neg, vec![hevc_8, hevc_10]);
        assert_eq!(first_opened(&vaapi_neg, |_| Ok(())).map(|(mode, _)| mode), Ok(hevc_8));

        // Desktop / HDR / legacy 10-bit client keeps 10-bit P010 / 4:4:4 ahead of 8-bit.
        let hdr_offer = remoteman_core::wan_input::GamingModePolicy::prioritize_decoders(&client_hw, true, true);
        assert_eq!(common_modes(&hdr_offer, &nvenc_host), vec![av1_10, hevc_10]);
        assert_eq!(common_modes(&[av1_10, hevc_444_10, hevc_10, av1_8, hevc_8], &nvenc_host).first(), Some(&av1_10));
        assert_eq!(common_modes(&[av1_10, hevc_10, hevc_8], &vaapi_hevc_only).first(), Some(&hevc_10));

        // 8-bit 4:4:4 is never offered by the host, and duplicate client entries are deduplicated.
        assert_eq!(common_modes(&[hevc_444_8, hevc_444_10, hevc_444_10], &nvenc_host), vec![hevc_444_10]);
    }

    #[test]
    fn fast_kde_refresh_picks_safe_integer_multiples_capped_at_240hz() {
        assert_eq!(fast_kde_refresh(60), 180);
        assert_eq!(fast_kde_refresh(50), 150);
        assert_eq!(fast_kde_refresh(90), 180);
        assert_eq!(fast_kde_refresh(120), 240);
        assert_eq!(fast_kde_refresh(144), 144);
        assert_eq!(fast_kde_refresh(240), 240);
    }

    #[test]
    fn agent_accepted_sends_deferred_uhid_request_and_revoke_uhid_tears_down() {
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        use remoteman_core::relay::{ToDaemon, UhidRequester};
        use remoteman_uhid::{InputBackendMode, ROLES_HYBRID};

        let mut agent = Agent::new(150_000_000, None, Allowed::default(), false).unwrap();
        let (agent_sock, mut daemon_sock) = UnixStream::pair().unwrap();
        daemon_sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let req = UhidRequester::new(Arc::new(Mutex::new(agent_sock)));
        req.set_supported(true);
        agent.attach_uhid_requester(req);

        let mut router = UhidRouter::new(
            InputBackendMode::Uhid,
            agent.allowed.input_status.clone(),
            agent.uhid_shared.clone(),
            false,
            "eis",
            "agent-c1-h3".into(),
        );
        assert_eq!(router.start(false, !agent.already_accepted, None), None);
        *agent.uhid.lock().unwrap() = Some(router);

        // Before accepted(): nothing written on the daemon socket.
        assert!(!agent.already_accepted);
        assert!(matches!(
            ToDaemon::read(&mut daemon_sock),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
        ));

        // Strictly after AcceptedFast: HostHandler::accepted() sends RequestUhid outside uhid lock.
        agent.accepted();
        assert!(agent.already_accepted);
        assert!(matches!(
            ToDaemon::read(&mut daemon_sock).unwrap(),
            Some(ToDaemon::RequestUhid { roles }) if roles == ROLES_HYBRID
        ));

        // Mid-session input revocation immediately tears down UHID to Revoked.
        agent.revoke_uhid();
        assert_eq!(
            agent.uhid.lock().unwrap().as_ref().map(UhidRouter::state),
            Some(RouteState::Revoked)
        );
        assert_eq!(
            agent.allowed.input_status.snapshot().reason.as_deref(),
            Some("permission-revoked")
        );

        // left() clears already_accepted so the next session defers again.
        agent.left();
        assert!(!agent.already_accepted);
    }

    #[test]
    fn agent_input_backend_display_switch_and_locked_hint_maintain_are_nonblocking() {
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        use remoteman_core::relay::{ToDaemon, UhidRequester};
        use remoteman_uhid::descriptor::device_spec;
        use remoteman_uhid::io::MockUhidChannel;
        use remoteman_uhid::{DeviceRole, InputBackendMode, ROLES_HYBRID, UhidDeviceSet};

        let mut agent = Agent::new(150_000_000, None, Allowed::default(), false).unwrap();
        let (agent_sock, mut daemon_sock) = UnixStream::pair().unwrap();
        daemon_sock.set_read_timeout(Some(Duration::from_millis(250))).unwrap();
        let req = UhidRequester::new(Arc::new(Mutex::new(agent_sock)));
        req.set_supported(true);
        agent.attach_uhid_requester(req);

        let mouse = MockUhidChannel::new(&device_spec(DeviceRole::Mouse, "sess-h1-h2"));
        let kb = MockUhidChannel::new(&device_spec(DeviceRole::Keyboard, "sess-h1-h2"));
        let set = UhidDeviceSet::from_channels(Some(Box::new(mouse)), Some(Box::new(kb)), None);
        let router = UhidRouter::with_mock_set(
            InputBackendMode::Uhid,
            agent.allowed.input_status.clone(),
            agent.uhid_shared.clone(),
            false,
            "eis",
            "sess-h1-h2".into(),
            set,
        );
        *agent.uhid.lock().unwrap() = Some(router);

        let mut backend = AgentInputBackend {
            state: agent.input.clone(),
            uhid: agent.uhid.clone(),
            uhid_shared: agent.uhid_shared.clone(),
            locked_hint: agent.locked_hint.clone(),
            timing: agent.timing.clone(),
            timing_enabled: agent.timing_enabled.clone(),
            runtime: agent.runtime.handle().clone(),
            flusher: None,
            prioritized: true,
        };

        // Event::Display forwards to UhidRouter::on_display_switch without inflating fallback_routed.
        let (ok, primary, link) = backend.inject_event(Event::Display(1), false, false);
        assert!(ok && primary && link.is_none());
        assert_eq!(agent.allowed.input_status.snapshot().fallback_routed, 0);

        // locked_hint == true suspends UHID via maintain_input without any D-Bus call.
        agent.locked_hint.store(true, Ordering::Release);
        backend.maintain_input(true);
        assert_eq!(
            agent.uhid.lock().unwrap().as_ref().map(UhidRouter::state),
            Some(RouteState::Suspended)
        );

        // Unlocking after LOCK_RECHECK_INTERVAL dispatches RequestUhid asynchronously off-thread.
        agent.locked_hint.store(false, Ordering::Release);
        std::thread::sleep(crate::uhid_router::LOCK_RECHECK_INTERVAL + Duration::from_millis(20));
        backend.maintain_input(true);
        assert_eq!(
            agent.uhid.lock().unwrap().as_ref().map(UhidRouter::state),
            Some(RouteState::Pending)
        );
        assert!(matches!(
            ToDaemon::read(&mut daemon_sock).unwrap(),
            Some(ToDaemon::RequestUhid { roles }) if roles == ROLES_HYBRID
        ));
    }

    #[test]
    fn input_flusher_take_dirty_clears_atomically_and_handles_in_progress_flush() {
        let flusher = InputFlusher::new_unstarted();

        // Initially clean on both displays.
        assert!(!flusher.take_dirty(true));
        assert!(!flusher.take_dirty(false));

        // Marking primary dirty returns true once and clears immediately without touching second.
        flusher.mark_dirty(true);
        assert!(!flusher.take_dirty(false));
        assert!(flusher.take_dirty(true));
        assert!(!flusher.take_dirty(true));

        // Marking both dirty clears each display independently.
        flusher.mark_dirty(true);
        flusher.mark_dirty(false);
        assert!(flusher.take_dirty(false));
        assert!(!flusher.take_dirty(false));
        assert!(flusher.take_dirty(true));
        assert!(!flusher.take_dirty(true));

        // While the background flusher is mid-flush (flushing_primary == true), take_dirty
        // still returns true so UHID injection serializes with flush_sync().
        {
            let mut g = flusher.pending.0.lock().unwrap();
            g.flushing_primary = true;
        }
        assert!(flusher.take_dirty(true));
        assert!(!flusher.take_dirty(false));
        {
            let mut g = flusher.pending.0.lock().unwrap();
            g.flushing_primary = false;
        }
        assert!(!flusher.take_dirty(true));
    }

    #[test]
    fn non_own_desktop_and_greeter_disable_uhid_and_pointer_curve_gating_matrix() {
        use remoteman_uhid::InputBackendMode;

        // RH3/RM8: both greeter and !own_desktop() disallow UHID identically.
        assert!(!is_uhid_disallowed_session(None, true));
        assert!(is_uhid_disallowed_session(None, false));
        assert!(is_uhid_disallowed_session(Some(false), true));
        assert!(is_uhid_disallowed_session(Some(true), true));
        assert!(is_uhid_disallowed_session(Some(true), false));

        // RH3: session_locked fails closed when not on own_desktop (or when D-Bus unavailable).
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        if !own_desktop() {
            assert!(session_locked(rt.handle()));
        }

        // RH4: linear PointerCurve gating matrix.
        // 1. EIS mode never gates (uses existing desktop.pointer_curve_linear_scale).
        assert!(!should_gate_linear_pointer_curve(
            InputBackendMode::Eis, false, true, true, false, false
        ));
        // 2. Greeter / !own_desktop never gates.
        assert!(!should_gate_linear_pointer_curve(
            InputBackendMode::Auto, true, true, true, false, false
        ));
        // 3. Legacy daemon without ClientV2 bit 7 never gates.
        assert!(!should_gate_linear_pointer_curve(
            InputBackendMode::Auto, false, true, false, false, false
        ));
        // 4. Permanent fallback never gates.
        assert!(!should_gate_linear_pointer_curve(
            InputBackendMode::Uhid, false, true, true, true, false
        ));
        // 5. Already-confirmed KWin flat accel never gates (e.g. across configure()).
        assert!(!should_gate_linear_pointer_curve(
            InputBackendMode::Uhid, false, true, true, false, true
        ));
        // 6. Expected UHID (Auto/Uhid/UhidFull) on own desktop without flat accel confirmed GATES!
        assert!(should_gate_linear_pointer_curve(
            InputBackendMode::Auto, false, true, true, false, false
        ));
        assert!(should_gate_linear_pointer_curve(
            InputBackendMode::Uhid, false, false, false, false, false
        ));
        assert!(should_gate_linear_pointer_curve(
            InputBackendMode::UhidFull, false, true, true, false, false
        ));
    }

    #[test]
    fn agent_input_backend_suspends_immediately_when_locked_hint_flips_on_inject() {
        use remoteman_uhid::descriptor::device_spec;
        use remoteman_uhid::io::MockUhidChannel;
        use remoteman_uhid::{DeviceRole, InputBackendMode, UhidDeviceSet};

        let mut agent = Agent::new(150_000_000, None, Allowed::default(), false).unwrap();
        let mouse = MockUhidChannel::new(&device_spec(DeviceRole::Mouse, "sess-lock-imm"));
        let kb = MockUhidChannel::new(&device_spec(DeviceRole::Keyboard, "sess-lock-imm"));
        let set = UhidDeviceSet::from_channels(Some(Box::new(mouse)), Some(Box::new(kb)), None);
        let router = UhidRouter::with_mock_set(
            InputBackendMode::Uhid,
            agent.allowed.input_status.clone(),
            agent.uhid_shared.clone(),
            false,
            "eis",
            "sess-lock-imm".into(),
            set,
        );
        *agent.uhid.lock().unwrap() = Some(router);

        // With locked_hint == true (from logind PropertiesChanged), suspend_if_locked()
        // immediately suspends UHID (fail-closed), and uhid_granted() drops FDs cleanly
        // when the router is not Pending.
        agent.locked_hint.store(true, Ordering::Release);
        {
            let mut uhid = agent.uhid.lock().unwrap();
            uhid.as_mut().unwrap().suspend_if_locked();
        }
        assert_eq!(
            agent.uhid.lock().unwrap().as_ref().map(UhidRouter::state),
            Some(RouteState::Suspended)
        );
        let null_fd: std::os::fd::OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
        agent.uhid_granted(remoteman_uhid::ROLES_HYBRID, vec![null_fd]);
        assert_eq!(
            agent.uhid.lock().unwrap().as_ref().map(UhidRouter::state),
            Some(RouteState::Suspended)
        );
    }
}
