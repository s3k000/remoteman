//! One admission point per lead session, shared with its controlling devices.
//! Only the handler thread owns the worker and waits for it.

use super::{
    Button, Call, ClickSample, ClickSink, Connection, CursorMsg, Event, Gate, HostHandler, InputStamp, Message, State,
};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

/// Optional input side of one accepted session. Calls run serially on their
/// own thread, concurrently with ordinary HostHandler callbacks. Configure
/// and Display are exclusive with input. The backend is dropped before left.
pub trait InputBackend: Send + 'static {
    fn input(&mut self, event: Event);
    /// Ordered motion. A broker forwards the stream position to the desktop
    /// that actually injects the event and samples the cursor.
    fn input_motion(&mut self, event: Event, _id: u64) {
        self.input(event);
    }
    /// Once at supervised worker startup. Check between individual operations
    /// in a long input call. False is permanent for this lead, even on a quick
    /// re-grant. Cleanup and release must always remain possible.
    fn bind_permission(&mut self, _live: Arc<dyn Fn() -> bool + Send + Sync>) {}
    /// Read once when the worker starts. None leaves the worker asleep between inputs.
    /// Shorter intervals are rounded up to one millisecond.
    fn maintenance_interval(&self) -> Option<Duration> {
        None
    }
    /// Runs on the input thread, outside input stamps and display fences.
    /// True only while a live, authorized device holds a key or button.
    /// Called with false while idle. Teardown has a distinct callback so
    /// it cannot consume a new, locally granted input trial.
    fn maintain_input(&mut self, _live: bool) {}
    /// Supervised lease maintenance during Configure or Display. Never inject
    /// input or access the layout here. Holds remain tracked even after the
    /// lead loses authorization, until cleanup can run outside the fence.
    fn maintain_fenced(&mut self, _authorized: bool, _held: bool) {}
    fn finish_input(&mut self) {}
    /// Also drain held keys and buttons at shutdown for a backend that
    /// otherwise sleeps indefinitely between input calls.
    fn release_on_disconnect(&self) -> bool { false }
    /// An explicit withdrawal of the lead's grant also applies while idle (for supervised hosts
    /// and backends with `release_on_disconnect`).
    fn revoke_input(&mut self) {}
    /// Host-initiated cleanup after revocation or disconnect, with no client input stamp.
    fn release_input(&mut self, _up: Event) {}
    fn click(&mut self, button: Button, _probe: bool) -> Option<ClickSample> {
        self.input(Event::Button { button, down: true });
        None
    }
    /// One move and transition. Some(probe) requests a sample on a down.
    fn button_at(&mut self, x: f32, y: f32, button: Button, down: bool, receipt: Option<bool>) -> Option<ClickSample> {
        let _ = receipt;
        self.input(Event::ButtonAt { x, y, button, down });
        None
    }
    fn button_at_motion(&mut self, x: f32, y: f32, button: Button, down: bool, _id: u64, receipt: Option<bool>) -> Option<ClickSample> {
        self.button_at(x, y, button, down, receipt)
    }
    fn pointer_moved(&mut self) {}
    fn begin_input(&mut self, _stamp: InputStamp) {}
    fn end_input(&mut self) {}
}

// Keep the existing handler API and run exactly the same dispatch on both paths.
impl InputBackend for dyn HostHandler {
    fn release_input(&mut self, up: Event) {
        HostHandler::release_input(self, up);
    }
    fn input(&mut self, event: Event) {
        HostHandler::input(self, event)
    }
    fn click(&mut self, button: Button, probe: bool) -> Option<ClickSample> {
        HostHandler::click(self, button, probe)
    }
    fn button_at(&mut self, x: f32, y: f32, button: Button, down: bool, receipt: Option<bool>) -> Option<ClickSample> {
        HostHandler::button_at(self, x, y, button, down, receipt)
    }
    fn pointer_moved(&mut self) {
        HostHandler::pointer_moved(self)
    }
    fn begin_input(&mut self, stamp: InputStamp) {
        HostHandler::begin_input(self, stamp)
    }
    fn end_input(&mut self) {
        HostHandler::end_input(self)
    }
}

pub(super) enum Delivery {
    Plain(Event),
    Motion(Event, u64, Arc<AtomicU64>),
    Click(Button, u64, Arc<ClickSink>),
    ButtonAt {
        x: f32,
        y: f32,
        button: Button,
        down: bool,
        id: u64,
        progress: Arc<AtomicU64>,
        receipt: Option<Arc<ClickSink>>,
    },
}

pub(crate) struct Input {
    gate: Arc<Gate>,
    delivery: Delivery,
    stamp: Option<InputStamp>,
}

// Only the consumer touches these. A shared desktop has one state per
// key/button, but revoking one controller must not release another's drag.
#[derive(Default)]
pub(super) struct Held {
    keys: std::collections::BTreeMap<u16, Arc<Gate>>,
    buttons: [Option<Arc<Gate>>; 5],
}

impl Held {
    fn any(&self) -> bool {
        !self.keys.is_empty() || self.buttons.iter().any(Option::is_some)
    }

    pub(super) fn release_all(&mut self, handler: &mut (impl InputBackend + ?Sized)) {
        self.release_if(handler, |_| true);
    }

    pub(super) fn release(&mut self, owner: &str, handler: &mut (impl InputBackend + ?Sized)) {
        self.release_if(handler, |gate| gate.fingerprint == owner);
    }

    pub(super) fn end_device(&mut self, owner: &Arc<Gate>, handler: &mut (impl InputBackend + ?Sized)) {
        self.release_if(handler, |gate| Arc::ptr_eq(gate, owner));
    }

    fn release_if(&mut self, handler: &mut (impl InputBackend + ?Sized), release: impl Fn(&Arc<Gate>) -> bool) {
        self.keys.retain(|&usage, gate| {
            if !release(gate) { return true; }
            handler.release_input(Event::Key { usage, down: false });
            false
        });
        for button in [Button::Left, Button::Right, Button::Middle, Button::Back, Button::Forward] {
            let slot = &mut self.buttons[button as usize];
            if let Some(gate) = slot && release(gate) {
                handler.release_input(Event::Button { button, down: false });
                gate.button_dequeued(button, false, true);
                *slot = None;
            }
        }
    }

    fn maintain(&mut self, lead: &Gate, backend: &mut dyn InputBackend) {
        // Release a departed controller's whole gesture together, even if it
        // disconnected halfway through the scan. Recheck after each cleanup
        // since a backend call can block while another controller leaves.
        while let Some(owner) = self.buttons.iter().flatten().chain(self.keys.values())
            .find(|gate| !gate.allows_input()).cloned()
        {
            let ended = !lead.live();
            self.release_if(backend, |gate| ended || Arc::ptr_eq(gate, &owner));
        }
        if lead.live() && !lead.input_revoked.load(Ordering::Acquire) {
            backend.maintain_input(self.any());
        }
    }
}

impl Input {
    pub(super) fn dequeued(&mut self) {
        if let (Some(s), Some(tick)) = (&mut self.stamp, self.gate.state.input_clock) {
            s.dequeued = tick();
        }
    }

    pub(super) fn deliver(self, handler: &mut (impl InputBackend + ?Sized), held: &mut Held) {
        let allowed = self.gate.allows_input();
        let button = self.delivery.button();
        if let Some((button, down)) = button {
            self.gate.button_dequeued(button, down, allowed);
        }
        if !allowed { return; }
        let key = match &self.delivery {
            Delivery::Plain(Event::Key { usage, down }) => Some((*usage, *down)),
            _ => None,
        };
        // A discarded up must leave its down tracked for host-initiated release.
        let supervised = self.gate.state.supervised_input.then_some(self.gate.as_ref());
        if self.delivery.dispatch(handler, self.stamp, supervised).is_none() { return; }
        if let Some((button, down)) = button {
            held.buttons[button as usize] = down.then(|| self.gate.clone());
        }
        if let Some((usage, down)) = key {
            if down {
                held.keys.insert(usage, self.gate);
            } else {
                held.keys.remove(&usage);
            }
        }
    }
}

impl ClickSink {
    fn send(&self, epoch: u16, click: u64, motion: u64, sample: ClickSample) {
        let ClickSample { before, after: [x, y] } = sample;
        if (0.0..1.0).contains(&x) && (0.0..1.0).contains(&y)
            && let Some(tx) = self.cursor.upgrade()
        {
            let before = before.filter(|_| self.probe);
            let _ = tx.send(CursorMsg::Message(Message::CursorClick { epoch, click, motion, x, y, before }));
        }
    }
}

impl Delivery {
    fn button(&self) -> Option<(Button, bool)> {
        match *self {
            Self::Plain(Event::Button { button, down }) | Self::ButtonAt { button, down, .. } => Some((button, down)),
            Self::Click(button, ..) => Some((button, true)),
            _ => None,
        }
    }

    pub(super) fn dispatch(
        self,
        handler: &mut (impl InputBackend + ?Sized),
        stamp: Option<InputStamp>,
        supervised: Option<&Gate>,
    ) -> Option<()> {
        match self {
            Delivery::Plain(event) => {
                let moved = matches!(event, Event::PointerTo { .. } | Event::PointerBy { .. });
                with_input(handler, stamp, supervised, |h| h.input(event))?;
                if moved {
                    handler.pointer_moved();
                }
            }
            Delivery::Motion(event, id, progress) => {
                progress.store(u64::MAX, Ordering::SeqCst);
                with_input(handler, stamp, supervised, |h| h.input_motion(event, id))?;
                progress.store(id, Ordering::SeqCst);
                handler.pointer_moved();
            }
            Delivery::Click(button, click, sink) => {
                let epoch = sink.epoch.load(Ordering::Acquire) as u16;
                let sample = with_input(handler, stamp, supervised, |h| h.click(button, sink.probe))?;
                if let Some(sample) = sample {
                    let motion = sink.motion.load(Ordering::SeqCst);
                    if motion < click {
                        sink.send(epoch, click, motion, sample);
                    }
                }
            }
            Delivery::ButtonAt { x, y, button, down, id, progress, receipt } => {
                let receipt = receipt.as_ref().map(|sink| (sink, sink.epoch.load(Ordering::Acquire) as u16));
                progress.store(u64::MAX, Ordering::SeqCst);
                let sample = with_input(handler, stamp, supervised, |h| {
                    h.button_at_motion(x, y, button, down, id, receipt.map(|(sink, _)| sink.probe))
                })?;
                progress.store(id, Ordering::SeqCst);
                if let (Some((sink, epoch)), Some(sample)) = (receipt, sample) {
                    sink.send(epoch, id, id, sample);
                }
                handler.pointer_moved();
            }
        }
        Some(())
    }
}

fn with_input<H: InputBackend + ?Sized, T>(
    handler: &mut H,
    stamp: Option<InputStamp>,
    supervised: Option<&Gate>,
    deliver: impl FnOnce(&mut H) -> T,
) -> Option<T> {
    if let Some(stamp) = stamp { handler.begin_input(stamp); }
    // Both the hover lock and begin_input can block after the dequeue check.
    let result = supervised.is_none_or(Gate::allows_input).then(|| deliver(handler));
    if stamp.is_some() { handler.end_input(); }
    result
}

// At most 1024 records, including configuration fences. Even an all-text
// backlog is bounded (u16 byte count on the wire).
const CAPACITY: usize = 1024;

pub(crate) enum Work {
    Input(Input),
    ReleaseInput(String, bool),
    EndJoinedInput(Arc<Gate>),
    Hover(Arc<Mutex<Option<Input>>>),
    Fence(mpsc::Sender<()>, mpsc::Receiver<()>),
}

impl Work {
    fn run(
        self,
        backend: &mut dyn InputBackend,
        held: &mut Held,
        supervised: bool,
        fenced: Option<(&Gate, Duration)>,
    ) {
        let mut input = match self {
            Self::Input(input) => input,
            Self::ReleaseInput(owner, lead_revoked) => {
                if lead_revoked && (supervised || backend.release_on_disconnect()) {
                    backend.revoke_input();
                }
                return held.release(&owner, backend);
            }
            Self::EndJoinedInput(owner) => return held.end_device(&owner, backend),
            Self::Hover(slot) => slot.lock().unwrap().take().unwrap(),
            Self::Fence(ready, wait) => {
                let _ = ready.send(());
                if let Some((lead, interval)) = fenced {
                    while let Err(mpsc::RecvTimeoutError::Timeout) = wait.recv_timeout(interval) {
                        backend.maintain_fenced(lead.allows_input(), held.any());
                    }
                } else {
                    let _ = wait.recv();
                }
                return;
            }
        };
        input.dequeued();
        input.deliver(backend, held);
    }
}

// Only the last waiting hover may change. The worker takes it under the
// slot lock before timestamping or calling the backend. A barrier drops the
// sender's handle, leaving the queued record in its original FIFO position.
#[derive(Default)]
struct Hover {
    tail: Option<Arc<Mutex<Option<Input>>>>,
    pending_downs: usize,
    pressed: u8,
}

impl Hover {
    fn dequeued(&mut self, button: Button, down: bool, allowed: bool) {
        // A release from a controller can be discarded after disconnect or
        // revocation. Keep protecting drags until an allowed up reaches us.
        if down {
            self.pending_downs -= 1;
        }
        if allowed {
            let bit = 1 << (button as u8);
            if down {
                self.pressed |= bit;
            } else {
                self.pressed &= !bit;
            }
        }
    }

    fn admit(&mut self, input: Input) -> Option<Work> {
        if matches!(input.delivery.button(), Some((_, true))) {
            self.pending_downs += 1;
        }
        // Coalesce consecutive queued relative moves (Plain or contiguous Motion),
        // whether buttons are pressed or not, preserving 100% of displacement.
        // Zero-delta capture boundaries `(0.0, 0.0)` and non-finite deltas act as barriers.
        let relative = match &input.delivery {
            Delivery::Plain(Event::PointerBy { dx, dy })
            | Delivery::Motion(Event::PointerBy { dx, dy }, _, _) => {
                dx.is_finite() && dy.is_finite() && (*dx != 0.0 || *dy != 0.0)
            }
            _ => false,
        };
        if relative && input.gate.get().input {
            if let Some(slot) = &self.tail {
                let mut waiting = slot.lock().unwrap();
                match &mut *waiting {
                    Some(previous) if Arc::ptr_eq(&previous.gate, &input.gate) => {
                        let merged = match (&mut previous.delivery, &input.delivery) {
                            (
                                Delivery::Plain(Event::PointerBy { dx: pdx, dy: pdy }),
                                Delivery::Plain(Event::PointerBy { dx, dy }),
                            ) => {
                                let (nx, ny) = (*pdx + *dx, *pdy + *dy);
                                if nx.is_finite() && ny.is_finite() && (nx != 0.0 || ny != 0.0) {
                                    *pdx = nx;
                                    *pdy = ny;
                                    true
                                } else {
                                    false
                                }
                            }
                            (
                                Delivery::Motion(Event::PointerBy { dx: pdx, dy: pdy }, last_id, last_progress),
                                Delivery::Motion(Event::PointerBy { dx, dy }, id, progress),
                            ) if Arc::ptr_eq(last_progress, progress) && last_id.checked_add(1) == Some(*id) => {
                                let (nx, ny) = (*pdx + *dx, *pdy + *dy);
                                if nx.is_finite() && ny.is_finite() && (nx != 0.0 || ny != 0.0) {
                                    *pdx = nx;
                                    *pdy = ny;
                                    *last_id = *id;
                                    true
                                } else {
                                    false
                                }
                            }
                            _ => false,
                        };
                        if merged {
                            previous.stamp = input.stamp;
                            return None;
                        }
                    }
                    Some(_) => {}
                    None => {
                        *waiting = Some(input);
                        return Some(Work::Hover(slot.clone()));
                    }
                }
            }
            let slot = Arc::new(Mutex::new(Some(input)));
            self.tail = Some(slot.clone());
            return Some(Work::Hover(slot));
        }
        // Only negotiated, ordered absolute motion has both a position
        // and a progress counter. Plain positions and relative deltas fence it.
        if self.pending_downs == 0 && self.pressed == 0
            && let Delivery::Motion(Event::PointerTo { x, y }, id, progress) = &input.delivery
            && (0.0..1.0).contains(x) && (0.0..1.0).contains(y)
            && input.gate.get().input
        {
            if let Some(slot) = &self.tail {
                let mut waiting = slot.lock().unwrap();
                if let Some(previous) = &*waiting {
                    if Arc::ptr_eq(&previous.gate, &input.gate)
                        && let Delivery::Motion(Event::PointerTo { .. }, last, counter) = &previous.delivery
                        && Arc::ptr_eq(counter, progress)
                        && last.checked_add(1) == Some(*id)
                    {
                        *waiting = Some(input);
                        return None;
                    }
                } else {
                    *waiting = Some(input);
                    return Some(Work::Hover(slot.clone()));
                }
            }
            let slot = Arc::new(Mutex::new(Some(input)));
            self.tail = Some(slot.clone());
            return Some(Work::Hover(slot));
        }
        self.tail = None;
        Some(Work::Input(input))
    }
}

pub(crate) struct Fence {
    arrived: mpsc::Receiver<()>,
    resume: mpsc::Sender<()>,
}

impl Fence {
    pub(super) fn wait(self) -> mpsc::Sender<()> {
        let _ = self.arrived.recv();
        self.resume
    }
}

pub(super) struct Route {
    lead: Arc<Gate>,
    worker: Option<mpsc::SyncSender<Work>>,
    hover: Option<Hover>,
}

impl Route {
    fn enqueue(&self, tx: &mpsc::SyncSender<Work>, work: Work) -> bool {
        if let Err(e) = tx.try_send(work) {
            let reason: &[u8] = match e {
                mpsc::TrySendError::Full(_) => b"input queue full",
                mpsc::TrySendError::Disconnected(_) => b"input worker stopped",
            };
            self.lead.conn.close(1u32.into(), reason);
            return false;
        }
        true
    }
}

pub(super) struct EndDevice<'a>(pub(super) &'a Arc<Gate>, pub(super) Option<&'a mpsc::Sender<Call>>);

impl Drop for EndDevice<'_> {
    fn drop(&mut self) {
        let gate = self.0;
        gate.ended.store(true, Ordering::Release);
        // The session continues when a joined controller leaves. Order its
        // cleanup with the remaining controllers, even without maintenance.
        let Some(calls) = self.1 else { return };
        let mut slot = gate.state.input.lock().unwrap();
        let Some(route) = slot.as_mut().filter(|r| gate.belongs_to(r)) else { return };
        if let Some(hover) = &mut route.hover { hover.tail = None; }
        if let Some(tx) = &route.worker {
            route.enqueue(tx, Work::EndJoinedInput(gate.clone()));
        } else {
            let _ = calls.send(Call::EndJoinedInput(gate.clone()));
        }
    }
}

impl Gate {
    fn button_dequeued(&self, button: Button, down: bool, allowed: bool) {
        if let Some(route) = self.state.input.lock().unwrap().as_mut()
            && self.belongs_to(route)
            && let Some(hover) = &mut route.hover
        {
            hover.dequeued(button, down, allowed);
        }
    }

    fn live(&self) -> bool {
        !self.ended.load(Ordering::Acquire)
            && self.conn.close_reason().is_none()
            && self.lead.as_ref().is_none_or(|lead| lead.live())
    }

    fn allows_input(&self) -> bool {
        // The supervised grant was checked at registration and is only
        // withdrawn. A backend polling it must never wait for disk I/O.
        self.live() && if self.state.supervised_input {
            !self.input_revoked.load(Ordering::Acquire)
        } else {
            self.get().input
        }
    }

    fn belongs_to(&self, route: &Route) -> bool {
        let lead = self.lead.as_deref().unwrap_or(self);
        lead.conn.stable_id() == route.lead.conn.stable_id()
    }

    pub(super) fn reader_failed(&self) {
        let slot = self.state.input.lock().unwrap();
        if let Some(route) = &*slot
            && route.worker.is_some()
            && self.belongs_to(route)
            && self.live()
        {
            self.conn.close(1u32.into(), b"input stream failed");
        }
    }

    pub(super) fn enqueue(
        self: &Arc<Self>,
        calls: &mpsc::Sender<Call>,
        delivery: Delivery,
        stamp: Option<InputStamp>,
    ) -> bool {
        let mut slot = self.state.input.lock().unwrap();
        let Some(route) = slot.as_mut() else { return false };
        // A cancelled reader can still be finishing a chunk, even after a
        // new lead with the same fingerprint has connected.
        if !self.belongs_to(route) || !self.live() {
            return false;
        }
        // The reader may already have parsed a whole chunk when input was
        // withdrawn. Discard its tail without treating it as a stream error.
        if self.state.supervised_input && self.input_revoked.load(Ordering::Acquire) {
            return true;
        }
        let input = Input { gate: self.clone(), delivery, stamp };
        match &route.worker {
            Some(tx) => {
                let work = match &mut route.hover {
                    Some(hover) => hover.admit(input),
                    None => Some(Work::Input(input)),
                };
                work.is_none_or(|work| route.enqueue(tx, work))
            }
            None => calls.send(Call::Input(input)).is_ok(),
        }
    }
}

impl State {
    pub(super) fn input_barrier(&self, calls: &mpsc::Sender<Call>, revoke: Option<&str>) {
        let mut slot = self.input.lock().unwrap();
        let Some(route) = slot.as_mut() else { return };
        if let Some(hover) = &mut route.hover {
            hover.tail = None;
        }
        let Some(owner) = revoke else { return };
        // The client's own up will be filtered. Run cleanup at this FIFO
        // position even if input is enabled again before the worker resumes.
        if let Some(tx) = &route.worker {
            let lead_revoked = owner == route.lead.fingerprint;
            route.enqueue(tx, Work::ReleaseInput(owner.to_owned(), lead_revoked));
        } else {
            let _ = calls.send(Call::ReleaseInput(owner.to_owned()));
        }
    }

    // Publish both halves under the same lock as input admission. The handler
    // waits for all preceding input, then drops the resume sender after the
    // callback. No lock is held during either wait or any backend callback.
    pub(super) fn message(&self, calls: &mpsc::Sender<Call>, message: Message) {
        let mut slot = self.input.lock().unwrap();
        if let Some(hover) = slot.as_mut().and_then(|route| route.hover.as_mut()) {
            hover.tail = None;
        }
        if matches!(message, Message::Configure { .. } | Message::Display { .. })
            && let Some(route) = &*slot
            && let Some(tx) = &route.worker
        {
            let (ready, arrived) = mpsc::channel();
            let (resume, wait) = mpsc::channel();
            if route.enqueue(tx, Work::Fence(ready, wait)) {
                let _ = calls.send(Call::Message(message, Some(Fence { arrived, resume })));
            }
        } else {
            let _ = calls.send(Call::Message(message, None));
        }
    }
}

// Install the route atomically with Connected so even local tell_handler
// calls during setup are ordered. Readers only start after its reply.
pub(super) struct Session<'a>(&'a State);

impl<'a> Session<'a> {
    pub(super) fn open(
        state: &'a State,
        lead: &Arc<Gate>,
        connect: impl FnOnce(mpsc::Receiver<Work>) -> bool,
    ) -> Option<Self> {
        let mut slot = state.input.lock().unwrap();
        let (tx, rx) = mpsc::sync_channel(CAPACITY);
        if !connect(rx) {
            return None;
        }
        *slot = Some(Route { lead: lead.clone(), worker: Some(tx), hover: None });
        Some(Self(state))
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        if let Some(route) = self.0.input.lock().unwrap().take() {
            route.lead.ended.store(true, Ordering::Release);
        }
    }
}

pub(super) struct Worker {
    thread: Option<thread::JoinHandle<()>>,
    state: Arc<State>,
    lead: Connection,
}

impl Worker {
    pub(super) fn start(
        state: &Arc<State>,
        backend: Option<Box<dyn InputBackend>>,
        rx: mpsc::Receiver<Work>,
    ) -> std::io::Result<Option<Self>> {
        let (lead, backend) = {
            let mut slot = state.input.lock().unwrap();
            let Some(route) = slot.as_mut() else { return Ok(None) };
            let Some(backend) = backend else {
                route.worker = None;
                return Ok(None);
            };
            if std::env::var("RM_INPUT_COALESCE").as_deref() != Ok("0") {
                route.hover = Some(Hover::default());
            }
            (route.lead.clone(), backend)
        };
        let conn = lead.conn.clone();
        let session = conn.clone();
        let thread = thread::Builder::new().name("remoteman input".into()).spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                Self::run(&lead, backend, rx);
            }));
            if outcome.is_err() {
                conn.close(1u32.into(), b"input worker failed");
            }
        })?;
        Ok(Some(Self { thread: Some(thread), state: state.clone(), lead: session }))
    }

    fn run(lead: &Arc<Gate>, mut backend: Box<dyn InputBackend>, rx: mpsc::Receiver<Work>) {
        if lead.state.supervised_input {
            let weak = Arc::downgrade(lead);
            backend.bind_permission(Arc::new(move || weak.upgrade().is_some_and(|gate| gate.allows_input())));
        }
        let mut held = Held::default();
        let Some(interval) = backend.maintenance_interval() else {
            while let Ok(work) = rx.recv() {
                work.run(&mut *backend, &mut held, lead.state.supervised_input, None);
            }
            if lead.state.supervised_input || backend.release_on_disconnect() {
                held.release_all(&mut *backend);
                backend.finish_input();
            }
            return;
        };

        // Check the deadline even with a full queue. After a slow call or
        // a fence, do one check and start a fresh interval without catch-up.
        let interval = interval.max(Duration::from_millis(1));
        let fenced = lead.state.supervised_input.then_some((lead.as_ref(), interval));
        let mut last = Instant::now();
        loop {
            let wait = interval.saturating_sub(last.elapsed());
            if wait.is_zero() {
                held.maintain(lead, &mut *backend);
                last = Instant::now();
                continue;
            }
            match rx.recv_timeout(wait) {
                Ok(work) => work.run(&mut *backend, &mut held, lead.state.supervised_input, fenced),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        held.release_all(&mut *backend);
        backend.finish_input();
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        // On unwind the session may still be open. Never disconnect a
        // replacement whose Connected is already waiting in the host FIFO.
        {
            let mut slot = self.state.input.lock().unwrap();
            if slot.as_ref().is_some_and(|r| r.lead.conn.stable_id() == self.lead.stable_id()) {
                slot.take();
                self.lead.close(1u32.into(), b"host handler stopped");
            }
        }
        let _ = self.thread.take().unwrap().join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::permissions::{ConnectionLog, PermissionStore};
    use crate::second_factor::SecondFactorStore;
    use remoteman_transport::{Expect, Identity, Trust, connect, listen};

    fn loopback_gate() -> (tokio::runtime::Runtime, Arc<Gate>, Connection, remoteman_transport::Endpoint, remoteman_transport::Endpoint) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let (server_ep, client_ep, server_conn, client_conn) = rt.block_on(async {
            let id = Identity::generate().unwrap();
            let trust = Arc::new(Trust::in_memory());
            trust.set_pairing(true);
            let server_ep = listen("127.0.0.1:0".parse().unwrap(), &id, trust).unwrap();
            let addr = server_ep.local_addr().unwrap();
            let client_id = Identity::generate().unwrap();
            let (accepted, connected) = tokio::join!(
                async { server_ep.accept().await.unwrap().await.unwrap() },
                async { connect(addr, &client_id, Expect::Anyone).await.unwrap() },
            );
            let (client_ep, client_conn, _) = connected;
            (server_ep, client_ep, accepted, client_conn)
        });
        let state = Arc::new(State {
            input: Mutex::default(),
            input_clock: None,
            supervised_input: false,
            perms: PermissionStore::in_memory(),
            log: ConnectionLog::in_memory(),
            notice: Mutex::default(),
            factor: SecondFactorStore::in_memory(),
            factor_wait: 60_000.into(),
            name: "test".into(),
            second: 0.into(),
            second_path: std::path::PathBuf::new(),
        });
        let gate = Gate::new(&state, &server_conn, "fp".into(), None);
        (rt, gate, client_conn, server_ep, client_ep)
    }

    fn take_work(work: Work) -> (Event, Option<u64>) {
        let input = match work {
            Work::Input(i) => i,
            Work::Hover(slot) => slot.lock().unwrap().take().unwrap(),
            _ => panic!("expected input or hover work"),
        };
        match input.delivery {
            Delivery::Plain(e) => (e, None),
            Delivery::Motion(e, id, _) => (e, Some(id)),
            other => panic!("unexpected delivery variant: {}", match other {
                Delivery::Click(..) => "Click",
                Delivery::ButtonAt { .. } => "ButtonAt",
                _ => "other",
            }),
        }
    }

    #[test]
    fn pointer_by_coalesces_plain_and_motion_while_preserving_boundaries_and_bursts() {
        assert_eq!(CAPACITY, 1024);
        let (_rt, gate, _client_conn, _sep, _cep) = loopback_gate();
        let mut hover = Hover::default();
        let progress = Arc::new(AtomicU64::new(0));

        // 1. 600-event Plain PointerBy burst collapses into a single queue item with exact sum.
        let (tx, rx) = mpsc::sync_channel(CAPACITY);
        let route = Route { lead: gate.clone(), worker: Some(tx.clone()), hover: None };
        for _ in 0..600 {
            let input = Input {
                gate: gate.clone(),
                delivery: Delivery::Plain(Event::PointerBy { dx: 1.5, dy: -0.25 }),
                stamp: None,
            };
            if let Some(work) = hover.admit(input) {
                assert!(route.enqueue(&tx, work), "burst must never fill the queue");
            }
        }
        assert!(gate.conn.close_reason().is_none());
        let first = rx.try_recv().expect("one coalesced entry");
        assert!(rx.try_recv().is_err(), "expected exactly 1 slot used for 600 PointerBy events");
        assert_eq!(take_work(first), (Event::PointerBy { dx: 900.0, dy: -150.0 }, None));

        // 2. Zero-delta capture boundary (0.0, 0.0) breaks coalescing and is preserved intact.
        let mut queued = Vec::new();
        for ev in [
            Event::PointerBy { dx: 3.0, dy: 4.0 },
            Event::PointerBy { dx: 2.0, dy: 1.0 },
            Event::PointerBy { dx: 0.0, dy: 0.0 },
            Event::PointerBy { dx: -1.0, dy: 5.0 },
            Event::PointerBy { dx: -2.0, dy: 2.0 },
        ] {
            if let Some(w) = hover.admit(Input { gate: gate.clone(), delivery: Delivery::Plain(ev), stamp: None }) {
                queued.push(w);
            }
        }
        let drained: Vec<_> = queued.into_iter().map(take_work).collect();
        assert_eq!(drained, vec![
            (Event::PointerBy { dx: 5.0, dy: 5.0 }, None),
            (Event::PointerBy { dx: 0.0, dy: 0.0 }, None),
            (Event::PointerBy { dx: -3.0, dy: 7.0 }, None),
        ]);

        // 3. Motion PointerBy coalesces even while a button is held (ADS/fire drag) and keeps latest ID,
        //    breaking on Key / Button / Scroll / Display barriers.
        let mut queued = Vec::new();
        let mut push = |delivery: Delivery| {
            if let Some(w) = hover.admit(Input { gate: gate.clone(), delivery, stamp: None }) {
                queued.push(w);
            }
        };
        push(Delivery::Plain(Event::Button { button: Button::Left, down: true }));
        push(Delivery::Motion(Event::PointerBy { dx: 4.0, dy: -1.0 }, 10, progress.clone()));
        push(Delivery::Motion(Event::PointerBy { dx: 6.0, dy: -2.0 }, 11, progress.clone()));
        push(Delivery::Motion(Event::PointerBy { dx: 2.0, dy: 0.5 }, 12, progress.clone()));
        push(Delivery::Plain(Event::Scroll { dx: 0.0, dy: 1.0 }));
        push(Delivery::Motion(Event::PointerBy { dx: 1.0, dy: 1.0 }, 14, progress.clone()));
        push(Delivery::Plain(Event::Key { usage: 4, down: true }));
        push(Delivery::Motion(Event::PointerBy { dx: 2.0, dy: 3.0 }, 16, progress.clone()));
        push(Delivery::Plain(Event::Display(0)));
        push(Delivery::Motion(Event::PointerBy { dx: 5.0, dy: 0.0 }, 18, progress.clone()));
        push(Delivery::Motion(Event::PointerBy { dx: -5.0, dy: 0.0 }, 19, progress.clone()));

        let drained: Vec<_> = queued.into_iter().map(take_work).collect();
        assert_eq!(drained, vec![
            (Event::Button { button: Button::Left, down: true }, None),
            (Event::PointerBy { dx: 12.0, dy: -2.5 }, Some(12)),
            (Event::Scroll { dx: 0.0, dy: 1.0 }, None),
            (Event::PointerBy { dx: 1.0, dy: 1.0 }, Some(14)),
            (Event::Key { usage: 4, down: true }, None),
            (Event::PointerBy { dx: 2.0, dy: 3.0 }, Some(16)),
            (Event::Display(0), None),
            // Exact cancellation (+5, 0) + (-5, 0) stays split so it never fabricates a (0, 0) capture boundary.
            (Event::PointerBy { dx: 5.0, dy: 0.0 }, Some(18)),
            (Event::PointerBy { dx: -5.0, dy: 0.0 }, Some(19)),
        ]);
    }
}
