//! wlroots-style compositors: a virtual monitor the compositor makes on request, its picture
//! captured by `ext-image-copy-capture` (remoteman-capture's `wayland.rs`), and input put in
//! through the compositor's virtual pointer (`zwlr_virtual_pointer_v1`) and virtual keyboard
//! (`zwp_virtual_keyboard_v1`). None of it asks on the screen: these compositors have no remote
//! desktop portal, and their screen-cast portals ask before every capture.
//!
//! Making and placing the monitor has no standard protocol, so each compositor has its own: for
//! now Hyprland's (`hyprland.rs`). The rest only needs the protocols.
//!
//! Input:
//! - The pointer is tied to the client's monitor, so positions are fractions of it.
//! - The keyboard sends this computer's own layout (Hyprland's main keyboard's), and keeps the
//!   modifiers itself: the protocol leaves them to the client.
//! - Text is typed a character at a time with a keymap made for that character, then the layout
//!   is put back, as `wtype` does.
//! - There is no virtual touchscreen: the first finger is the pointer's left button.

use std::os::fd::{AsFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use remoteman_proto::control::{Placement, Side};
use remoteman_proto::input::{Button, Event, TouchPhase};
use remoteman_proto::keys::hid_to_linux;
use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::wl_output::{self, WlOutput};
use wayland_client::protocol::wl_pointer;
use wayland_client::protocol::wl_registry::{self, WlRegistry};
use wayland_client::protocol::wl_seat::WlSeat;
use wayland_client::{Connection, Dispatch, QueueHandle, delegate_noop};
use wayland_protocols_misc::zwp_virtual_keyboard_v1::client::zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1;
use wayland_protocols_misc::zwp_virtual_keyboard_v1::client::zwp_virtual_keyboard_v1::ZwpVirtualKeyboardV1;
use wayland_protocols_wlr::virtual_pointer::v1::client::zwlr_virtual_pointer_manager_v1::ZwlrVirtualPointerManagerV1;
use wayland_protocols_wlr::virtual_pointer::v1::client::zwlr_virtual_pointer_v1::ZwlrVirtualPointerV1;
use xkbcommon::xkb;

use crate::hyprland::{self, Monitor, Rule};
use crate::mutter::Mirrored;

/// Ours are called this, then the process id and a number.
const PREFIX: &str = "remoteman-";

/// Whether this session's compositor is one this backend can make monitors on.
pub fn present() -> bool {
    hyprland::present()
}

/// The client's monitor and the devices that put its input in.
pub struct VirtualDisplay {
    /// The monitor's name, which is also what the capture is pointed at.
    pub output: String,
    input: Mutex<Input>,
    /// The computer's own monitors as they were before this one was made.
    before: Arc<Vec<Monitor>>,
    /// Whether this monitor is currently the only enabled output and positioned at `(0, 0)`.
    single_output_at_origin: Arc<AtomicBool>,
    /// The scale the client asked for.
    want_scale: Arc<Mutex<f64>>,
    /// Not a monitor of the client's own but the computer's main one, as it is.
    pub mirrored: Option<Mirrored>,
    /// Made by us, so ours to take away.
    made: bool,
    /// The computer's own monitors were turned off for this one, and are to be put back.
    others_off: Arc<Mutex<bool>>,
}

/// The computer's main monitor: the one at the desktop's origin, or the first.
fn main_monitor(list: &[Monitor]) -> Option<&Monitor> {
    let own = || list.iter().filter(|m| !m.disabled && !m.name.starts_with(PREFIX));
    own().find(|m| m.x == 0 && m.y == 0).or_else(|| own().min_by_key(|m| (m.y, m.x)))
}

fn mirrored(m: &Monitor) -> Mirrored {
    let (w, h) = m.turned();
    Mirrored { width: w as u32, height: h as u32, refresh: m.refresh.round().max(1.0) as u32, scale: m.scale as f32 }
}

/// What a client that asks to mirror would be shown now: the computer's main monitor.
pub async fn mirror_target() -> Result<Mirrored> {
    let list = hyprland::monitors().await?;
    main_monitor(&list).map(mirrored).context("this computer has no monitor to mirror")
}

/// Take away monitors a host that is no longer running left behind.
async fn tidy(list: &[Monitor]) {
    for m in list.iter().filter(|m| m.name.starts_with(PREFIX)) {
        let pid = m.name[PREFIX.len()..].split('-').next().and_then(|p| p.parse::<i32>().ok());
        // SAFETY: signal 0 only asks whether the process is there.
        if pid.is_some_and(|p| p != std::process::id() as i32 && unsafe { libc::kill(p, 0) } != 0) {
            tracing::info!(monitor = %m.name, "taking away a monitor an earlier host left behind");
            let _ = hyprland::remove(&m.name).await;
        }
    }
}

impl VirtualDisplay {
    /// Make a virtual monitor; its size, rate and scale come with [`Self::prepare`]. With
    /// `mirror` none is made: the computer's main monitor is captured as it is.
    /// (`cursor_apart` is the capture's business here.)
    pub async fn create(_cursor_apart: bool, mirror: bool) -> Result<Self> {
        Self::make(false, mirror).await
    }

    /// A second virtual monitor for the same client.
    pub async fn create_beside(_cursor_apart: bool) -> Result<Self> {
        Self::make(true, false).await
    }

    async fn make(beside: bool, mirror: bool) -> Result<Self> {
        let list = hyprland::monitors().await?;
        tidy(&list).await;
        let before: Vec<Monitor> = list.into_iter().filter(|m| !m.disabled && (beside || !m.name.starts_with(PREFIX))).collect();
        let (output, made, mirrored) = if mirror {
            let main = main_monitor(&before).context("this computer has no monitor to mirror")?;
            (main.name.clone(), false, Some(self::mirrored(main)))
        } else {
            let taken: Vec<String> = hyprland::monitors().await?.into_iter().map(|m| m.name).collect();
            let name = (1..).map(|n| format!("{PREFIX}{}-{n}", std::process::id())).find(|n| !taken.contains(n)).unwrap();
            hyprland::create(&name).await?;
            hyprland::wait_for(&name).await?;
            (name, true, None)
        };
        let input = match Input::open(&output).await {
            Ok(i) => i,
            Err(e) => {
                if made {
                    let _ = hyprland::remove(&output).await;
                }
                return Err(e);
            }
        };
        let initial_scale = mirrored.map_or(1.0, |m| m.scale as f64);
        Ok(Self {
            output,
            input: Mutex::new(input),
            before: Arc::new(before),
            single_output_at_origin: Arc::new(AtomicBool::new(false)),
            want_scale: Arc::new(Mutex::new(initial_scale)),
            mirrored,
            made,
            others_off: Arc::default(),
        })
    }

    /// Current display layout metadata used by the input router.
    pub fn layout_info(&self) -> crate::LayoutInfo {
        crate::LayoutInfo {
            backend_name: "wlroots",
            single_output_at_origin: self.single_output_at_origin.load(Ordering::Relaxed),
            output_name: Some(self.output.clone()),
            scale: *self.want_scale.lock().unwrap() as f32,
        }
    }

    /// Give the monitor the client's size, refresh rate and scale, before capture starts.
    pub async fn prepare(&self, width: u32, height: u32, scale: f32, refresh: u32) -> Result<()> {
        if self.mirrored.is_some() {
            if let Ok(list) = hyprland::monitors().await {
                self.single_output_at_origin.store(is_single_output_at_origin(&list, &self.output), Ordering::Relaxed);
                if let Some(m) = list.iter().find(|m| m.name == self.output) {
                    *self.want_scale.lock().unwrap() = m.scale;
                }
            }
            return Ok(());
        }
        let wanted = (width as i32, height as i32);
        let asked = scale.clamp(1.0, 4.0) as f64;
        // Hyprland takes only scales that divide the monitor into whole units; asked another, it
        // picks the nearest such one itself and puts an error on the screen. So ask for that one.
        let scale = hyprland::clean_scale(wanted, asked);
        if scale != asked {
            tracing::info!(asked, scale, width, height, "the client's scale doesn't divide its display: using the nearest that does");
        }
        *self.want_scale.lock().unwrap() = scale;
        let now = hyprland::wait_for(&self.output).await?;
        hyprland::set(&self.output, &Rule::On { mode: (wanted.0, wanted.1, refresh as f64), at: (now.x, now.y), scale }).await?;
        let mut now = now;
        for _ in 0..20 {
            now = hyprland::wait_for(&self.output).await?;
            if now.pixels == wanted && (now.refresh - refresh as f64).abs() < 1.0 {
                // Should be the one asked for now; kept for a Hyprland that rules differently.
                if (now.scale - scale).abs() > 0.01 {
                    tracing::warn!(asked = scale, got = now.scale, "Hyprland chose another scale for the display");
                    *self.want_scale.lock().unwrap() = now.scale;
                }
                if let Ok(list) = hyprland::monitors().await {
                    self.single_output_at_origin.store(is_single_output_at_origin(&list, &self.output), Ordering::Relaxed);
                }
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        bail!("the virtual monitor is {}x{} at {:.2} Hz, not {width}x{height} at {refresh} Hz as set", now.pixels.0, now.pixels.1, now.refresh)
    }

    /// Put this display where the client wants it among the computer's own.
    pub fn place(&self, placement: Placement) -> impl std::future::Future<Output = Result<()>> + Send + 'static {
        self.place_at(placement, Side::Right)
    }

    /// The same for a display that sits beside the others, on the side the client names.
    pub fn place_on(&self, side: Side) -> impl std::future::Future<Output = Result<()>> + Send + 'static {
        self.place_at(Placement::Extend, side)
    }

    fn place_at(&self, placement: Placement, side: Side) -> impl std::future::Future<Output = Result<()>> + Send + 'static {
        let (output, before, mirrored, others_off, single_output_at_origin, want_scale) = (
            self.output.clone(),
            self.before.clone(),
            self.mirrored.is_some(),
            self.others_off.clone(),
            self.single_output_at_origin.clone(),
            self.want_scale.clone(),
        );
        async move {
            let result: Result<()> = async {
                if mirrored {
                    return Ok(());
                }
                let ours = hyprland::wait_for(&output).await?;
                let rule = |at| Rule::On { mode: (ours.pixels.0, ours.pixels.1, ours.refresh), at, scale: ours.scale };
                let list = hyprland::monitors().await?;
                // Still there, and not ours.
                let rest: Vec<&Monitor> = before.iter().filter(|b| b.name != output && list.iter().any(|m| m.name == b.name)).collect();
                // Two monitors on the same place, even for a moment, is a layout Hyprland puts an
                // error up on the screen for. So the others go off before ours takes the origin, and
                // ours moves beside them before they come back.
                if placement == Placement::Only {
                    for m in &rest {
                        hyprland::set(&m.name, &Rule::Off).await?;
                    }
                    *others_off.lock().unwrap() = true;
                    hyprland::set(&output, &rule((0, 0))).await?;
                    return hyprland::focus(&output).await;
                }
                hyprland::set(&output, &rule(beside(&rest, side, ours.logical()))).await?;
                if std::mem::take(&mut *others_off.lock().unwrap()) {
                    put_back(&before, &output).await;
                }
                // Hyprland has no main monitor; the client's gets the focus, so what opens next
                // opens there.
                if placement == Placement::Main {
                    hyprland::focus(&output).await?;
                }
                Ok(())
            }
            .await;
            if let Ok(list) = hyprland::monitors().await {
                single_output_at_origin.store(is_single_output_at_origin(&list, &output), Ordering::Relaxed);
                if mirrored
                    && let Some(m) = list.iter().find(|m| m.name == output)
                {
                    *want_scale.lock().unwrap() = m.scale;
                }
            }
            result
        }
    }

    /// Put one input event into the desktop synchronously without going through Tokio.
    /// Returns `None` for `Event::Text`, which sleeps briefly per character.
    pub fn try_inject_sync(&self, event: &Event, size: (u32, u32), scale: f32) -> Option<Result<()>> {
        if matches!(event, Event::Text(_)) {
            return None;
        }
        let mut input = self.input.lock().unwrap();
        Some(input.inject(event, size, scale, true))
    }

    /// Like [`Self::try_inject_sync`], queuing the Wayland request without flushing the socket
    /// so a burst of buffered events can be flushed once via [`Self::flush_sync`].
    pub fn try_inject_sync_no_flush(&self, event: &Event, size: (u32, u32), scale: f32) -> Option<Result<()>> {
        if matches!(event, Event::Text(_)) {
            return None;
        }
        let mut input = self.input.lock().unwrap();
        Some(input.inject(event, size, scale, false))
    }

    /// Flush any Wayland input events queued with [`Self::try_inject_sync_no_flush`].
    pub fn flush_sync(&self) -> Result<()> {
        let mut input = self.input.lock().unwrap();
        input.flush()
    }

    /// Put one input event into the desktop. `size` is the monitor's size in pixels and
    /// `scale` the scale it is drawn at.
    pub async fn inject(&self, event: &Event, size: (u32, u32), scale: f32) -> Result<()> {
        if let Some(res) = self.try_inject_sync(event, size, scale) {
            return res;
        }
        let mut input = self.input.lock().unwrap();
        input.inject(event, size, scale, true)
    }

    /// End the session: the monitor goes, and the computer's own come back if they were off.
    pub async fn close(self) {
        self.input.into_inner().unwrap().close();
        if *self.others_off.lock().unwrap() {
            // Ours holds the origin, where the main one comes back: out of its way first.
            if self.made
                && let Ok(ours) = hyprland::wait_for(&self.output).await
            {
                let rest: Vec<&Monitor> = self.before.iter().filter(|m| m.name != self.output).collect();
                let rule = Rule::On { mode: (ours.pixels.0, ours.pixels.1, ours.refresh), at: beside(&rest, Side::Right, ours.logical()), scale: ours.scale };
                if let Err(e) = hyprland::set(&self.output, &rule).await {
                    tracing::warn!("couldn't move the virtual monitor aside: {e:#}");
                }
            }
            put_back(&self.before, &self.output).await;
        }
        if self.made {
            if let Err(e) = hyprland::remove(&self.output).await {
                tracing::warn!("couldn't take away the virtual monitor: {e:#}");
            }
        }
    }
}

/// Whether `output_name` is the only enabled monitor in `monitors` and sits at `(0, 0)`.
fn is_single_output_at_origin(monitors: &[Monitor], output_name: &str) -> bool {
    let enabled_count = monitors.iter().filter(|m| !m.disabled).count();
    monitors.iter().find(|m| m.name == output_name).is_some_and(|m| !m.disabled && enabled_count == 1 && m.x == 0 && m.y == 0)
}

/// Where a monitor of logical size `(w, h)` goes on `side` of `rest` (the computer's own, where
/// they are or were), touching them and overlapping none; the origin when there are none.
fn beside(rest: &[&Monitor], side: Side, (w, h): (i32, i32)) -> (i32, i32) {
    let Some(first) = rest.first() else { return (0, 0) };
    let right = rest.iter().max_by_key(|o| o.x + o.logical().0).unwrap_or(first);
    let left = rest.iter().min_by_key(|o| o.x).unwrap_or(first);
    let top = rest.iter().min_by_key(|o| o.y).unwrap_or(first);
    let bottom = rest.iter().max_by_key(|o| o.y + o.logical().1).unwrap_or(first);
    match side {
        Side::Right => (right.x + right.logical().0, right.y),
        Side::Left => (left.x - w, left.y),
        Side::Above => (top.x, top.y - h),
        Side::Below => (bottom.x, bottom.y + bottom.logical().1),
    }
}

/// Turn the computer's own monitors back on as they were.
async fn put_back(before: &[Monitor], ours: &str) {
    for m in before.iter().filter(|m| m.name != ours) {
        if let Err(e) = hyprland::set(&m.name, &Rule::On { mode: (m.pixels.0, m.pixels.1, m.refresh), at: (m.x, m.y), scale: m.scale }).await {
            tracing::warn!(monitor = %m.name, "couldn't turn a monitor back on: {e:#}");
        }
    }
}

/// The virtual pointer and keyboard, on a Wayland connection of their own.
struct Input {
    conn: Connection,
    pointer: ZwlrVirtualPointerV1,
    keyboard: ZwpVirtualKeyboardV1,
    /// The computer's layout, as sent to the compositor, and the modifiers pressed in it.
    keymap: String,
    state: KeyState,
    start: Instant,
    /// Whether the left button is down for a touch.
    touching: bool,
    /// Mouse buttons down now (`BTN_LEFT`..=`BTN_EXTRA`), to let go when the session ends.
    held_buttons: [bool; 5],
    /// Keys down now, to let go when the session ends.
    held: Vec<u32>,
}

/// XKB's state of the keyboard. libxkbcommon's objects may move between threads but not be used
/// from two at once; this one lives inside `VirtualDisplay::input`'s mutex.
struct KeyState(xkb::State);

// SAFETY: see above: only reached through the mutex, so one thread at a time.
unsafe impl Send for KeyState {}

struct Find {
    names: Vec<(WlOutput, Option<String>)>,
}

impl Dispatch<WlOutput, ()> for Find {
    fn event(st: &mut Self, output: &WlOutput, event: wl_output::Event, _: &(), _: &Connection, _: &QueueHandle<Self>) {
        if let wl_output::Event::Name { name } = event
            && let Some(e) = st.names.iter_mut().find(|(o, _)| o == output)
        {
            e.1 = Some(name);
        }
    }
}

impl Dispatch<WlRegistry, GlobalListContents> for Find {
    fn event(_: &mut Self, _: &WlRegistry, _: wl_registry::Event, _: &GlobalListContents, _: &Connection, _: &QueueHandle<Self>) {}
}

delegate_noop!(Find: ignore WlSeat);
delegate_noop!(Find: ignore ZwlrVirtualPointerManagerV1);
delegate_noop!(Find: ignore ZwlrVirtualPointerV1);
delegate_noop!(Find: ignore ZwpVirtualKeyboardManagerV1);
delegate_noop!(Find: ignore ZwpVirtualKeyboardV1);

/// A keymap's text in a memfd, as the virtual keyboard takes it.
fn keymap_fd(text: &str) -> Result<(OwnedFd, u32)> {
    let bytes = [text.as_bytes(), b"\0"].concat();
    // SAFETY: a new memfd, written and checked here.
    let fd = unsafe {
        let fd = libc::memfd_create(c"remoteman-keymap".as_ptr(), libc::MFD_CLOEXEC);
        if fd < 0 {
            bail!("memfd_create: {}", std::io::Error::last_os_error());
        }
        OwnedFd::from_raw_fd(fd)
    };
    let mut file = std::fs::File::from(fd.try_clone()?);
    std::io::Write::write_all(&mut file, &bytes)?;
    Ok((fd, bytes.len() as u32))
}

/// A keymap with one key, keycode 9 (evdev 1), that types `keysym`.
fn one_key_keymap(keysym: u32) -> String {
    format!(
        "xkb_keymap {{\n xkb_keycodes \"(unnamed)\" {{ minimum = 8; maximum = 255; <I9> = 9; }};\n xkb_types \"(unnamed)\" {{ include \"complete\" }};\n xkb_compatibility \"(unnamed)\" {{ include \"complete\" }};\n xkb_symbols \"(unnamed)\" {{ key <I9> {{ [ 0x{keysym:08x} ] }}; }};\n}};\n"
    )
}

fn button_index(button: Button) -> usize {
    match button {
        Button::Left => 0,
        Button::Right => 1,
        Button::Middle => 2,
        Button::Back => 3,
        Button::Forward => 4,
    }
}

/// Convert normalized display coordinates in `[0, 1]` into `(px, py, extent_w, extent_h)` for
/// `zwlr_virtual_pointer_v1::motion_absolute`, clamped strictly inside `0..extent`.
fn abs_coords(size: (u32, u32), x: f32, y: f32) -> (u32, u32, u32, u32) {
    let (w, h) = (size.0.max(1), size.1.max(1));
    let px = (x.clamp(0.0, 1.0) * (w - 1) as f32).round() as u32;
    let py = (y.clamp(0.0, 1.0) * (h - 1) as f32).round() as u32;
    (px.min(w - 1), py.min(h - 1), w, h)
}

impl Input {
    async fn open(output: &str) -> Result<Self> {
        // The computer's layout, or the default one.
        let names = hyprland::keyboard_layout().await.unwrap_or_default();
        let ctx = xkb::Context::new(xkb::CONTEXT_NO_FLAGS);
        let options = (!names[4].is_empty()).then(|| names[4].clone());
        let keymap = xkb::Keymap::new_from_names(&ctx, &names[0], &names[1], &names[2], &names[3], options, xkb::KEYMAP_COMPILE_NO_FLAGS)
            .or_else(|| xkb::Keymap::new_from_names(&ctx, "", "", "", "", None, xkb::KEYMAP_COMPILE_NO_FLAGS))
            .context("no keyboard layout could be made")?;
        let state = KeyState(xkb::State::new(&keymap));
        let keymap = keymap.get_as_string(xkb::KEYMAP_FORMAT_TEXT_V1);

        let conn = Connection::connect_to_env().context("connect to the Wayland compositor")?;
        let (globals, mut queue) = registry_queue_init::<Find>(&conn).context("the compositor's globals")?;
        let qh = queue.handle();
        let seat: WlSeat = globals.bind(&qh, 1..=1, ()).context("the compositor offers no seat")?;
        let pointers: ZwlrVirtualPointerManagerV1 = globals.bind(&qh, 2..=2, ()).context("the compositor offers no virtual pointer (zwlr_virtual_pointer_manager_v1 2)")?;
        let keyboards: ZwpVirtualKeyboardManagerV1 = globals.bind(&qh, 1..=1, ()).context("the compositor offers no virtual keyboard")?;
        let outputs: Vec<WlOutput> = globals.contents().with_list(|l| l.iter().filter(|g| g.interface == "wl_output" && g.version >= 4).map(|g| globals.registry().bind::<WlOutput, _, _>(g.name, 4, &qh, ())).collect());
        let mut find = Find { names: outputs.into_iter().map(|o| (o, None)).collect() };
        queue.roundtrip(&mut find).context("the outputs' names")?;
        let ours = find.names.iter().find(|(_, n)| n.as_deref() == Some(output)).map(|(o, _)| o.clone()).with_context(|| format!("the compositor lists no output called {output}"))?;
        let pointer = pointers.create_virtual_pointer_with_output(Some(&seat), Some(&ours), &qh, ());
        let keyboard = keyboards.create_virtual_keyboard(&seat, &qh, ());
        let (fd, size) = keymap_fd(&keymap)?;
        keyboard.keymap(1, fd.as_fd(), size);
        conn.flush()?;
        Ok(Self { conn, pointer, keyboard, keymap, state, start: Instant::now(), touching: false, held_buttons: [false; 5], held: Vec::new() })
    }

    fn now(&self) -> u32 {
        self.start.elapsed().as_millis() as u32
    }

    fn modifiers(&self) {
        let s = &self.state.0;
        self.keyboard.modifiers(s.serialize_mods(xkb::STATE_MODS_DEPRESSED), s.serialize_mods(xkb::STATE_MODS_LATCHED), s.serialize_mods(xkb::STATE_MODS_LOCKED), s.serialize_layout(xkb::STATE_LAYOUT_EFFECTIVE));
    }

    fn key(&mut self, code: u32, down: bool) {
        let t = self.now();
        self.keyboard.key(t, code, down as u32);
        self.held.retain(|&c| c != code);
        if down {
            self.held.push(code);
        }
        self.state.0.update_key(xkb::Keycode::new(code + 8), if down { xkb::KeyDirection::Down } else { xkb::KeyDirection::Up });
        self.modifiers();
    }

    fn flush(&mut self) -> Result<()> {
        self.conn.flush().context("talk to the compositor")
    }

    fn inject(&mut self, event: &Event, size: (u32, u32), scale: f32, flush: bool) -> Result<()> {
        let t = self.now();
        let p = &self.pointer;
        let scale = if scale > 0.0 { scale as f64 } else { 1.0 };
        match event {
            Event::PointerTo { x, y } => {
                let (px, py, w, h) = abs_coords(size, *x, *y);
                p.motion_absolute(t, px, py, w, h);
                p.frame();
            }
            Event::PointerBy { dx, dy } => {
                if *dx == 0.0 && *dy == 0.0 {
                    return Ok(());
                }
                p.motion(t, *dx as f64, *dy as f64);
                p.frame();
            }
            Event::Button { button, down } => {
                let code = crate::kde::linux_button(*button);
                p.button(t, code, if *down { wl_pointer::ButtonState::Pressed } else { wl_pointer::ButtonState::Released });
                self.held_buttons[button_index(*button)] = *down;
                p.frame();
            }
            Event::ButtonAt { x, y, button, down } => {
                let (px, py, w, h) = abs_coords(size, *x, *y);
                let code = crate::kde::linux_button(*button);
                p.motion_absolute(t, px, py, w, h);
                p.button(t, code, if *down { wl_pointer::ButtonState::Pressed } else { wl_pointer::ButtonState::Released });
                self.held_buttons[button_index(*button)] = *down;
                p.frame();
            }
            // In display pixels, positive towards the end of a document, as Wayland's axes are;
            // the compositor wants the desktop's units.
            Event::Scroll { dx, dy } => {
                if *dx == 0.0 && *dy == 0.0 {
                    return Ok(());
                }
                p.axis_source(wl_pointer::AxisSource::Continuous);
                if *dy != 0.0 {
                    p.axis(t, wl_pointer::Axis::VerticalScroll, *dy as f64 / scale);
                }
                if *dx != 0.0 {
                    p.axis(t, wl_pointer::Axis::HorizontalScroll, *dx as f64 / scale);
                }
                p.frame();
            }
            Event::Key { usage, down } => {
                if let Some(code) = hid_to_linux(*usage) {
                    self.key(code as u32, *down);
                } else {
                    return Ok(());
                }
            }
            // The first finger as the pointer; the rest are let go.
            Event::Touch { phase, slot, x, y } => {
                if *slot == 0 {
                    let (px, py, w, h) = abs_coords(size, *x, *y);
                    if *phase != TouchPhase::Up {
                        p.motion_absolute(t, px, py, w, h);
                    }
                    let down = *phase != TouchPhase::Up;
                    if down != self.touching {
                        p.button(t, 0x110, if down { wl_pointer::ButtonState::Pressed } else { wl_pointer::ButtonState::Released });
                        self.touching = down;
                    }
                    p.frame();
                } else {
                    return Ok(());
                }
            }
            Event::Text(text) => self.type_text(text)?,
            Event::Display(_) | Event::Pen { .. } | Event::Gamepad { .. } => return Ok(()),
        }
        if flush {
            self.conn.flush().context("talk to the compositor")?;
        }
        Ok(())
    }

    /// Type text a character at a time, each with a keymap of its own; then the computer's
    /// layout comes back, with the modifiers as they were.
    fn type_text(&mut self, text: &str) -> Result<()> {
        if text.is_empty() {
            return Ok(());
        }
        self.keyboard.modifiers(0, 0, 0, 0);
        for c in text.chars() {
            let (fd, size) = keymap_fd(&one_key_keymap(crate::mutter::keysym(c)))?;
            self.keyboard.keymap(1, fd.as_fd(), size);
            let t = self.now();
            self.keyboard.key(t, 1, 1);
            self.keyboard.key(t, 1, 0);
            // A moment for the client to take the key before the keymap changes under it.
            self.conn.flush()?;
            std::thread::sleep(Duration::from_millis(2));
        }
        let (fd, size) = keymap_fd(&self.keymap)?;
        self.keyboard.keymap(1, fd.as_fd(), size);
        self.modifiers();
        Ok(())
    }

    fn close(mut self) {
        // Nothing left held down on the computer.
        for code in std::mem::take(&mut self.held) {
            self.key(code, false);
        }
        let mut released_left = false;
        let mut any_button = false;
        let t = self.now();
        for (i, held) in self.held_buttons.iter_mut().enumerate() {
            if *held {
                *held = false;
                if i == 0 {
                    released_left = true;
                }
                self.pointer.button(t, 0x110 + i as u32, wl_pointer::ButtonState::Released);
                any_button = true;
            }
        }
        if self.touching {
            self.touching = false;
            if !released_left {
                self.pointer.button(t, 0x110, wl_pointer::ButtonState::Released);
                any_button = true;
            }
        }
        if any_button {
            self.pointer.frame();
        }
        self.pointer.destroy();
        self.keyboard.destroy();
        let _ = self.conn.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn monitor(name: &str, pixels: (i32, i32), at: (i32, i32), scale: f64) -> Monitor {
        Monitor { name: name.into(), pixels, refresh: 60.0, x: at.0, y: at.1, scale, transform: 0, disabled: false }
    }

    /// Does a monitor of logical size `size` at `at` share any area with `m`?
    fn overlaps(m: &Monitor, at: (i32, i32), size: (i32, i32)) -> bool {
        let (w, h) = m.logical();
        at.0 < m.x + w && m.x < at.0 + size.0 && at.1 < m.y + h && m.y < at.1 + size.1
    }

    #[test]
    fn beside_touches_and_never_overlaps() {
        // A VM's own screen at the origin, as Hyper-V's Virtual-1 is, and a 4K one to its right.
        let own = [monitor("Virtual-1", (1920, 1080), (0, 0), 1.0), monitor("DP-1", (3840, 2160), (1920, 0), 1.25)];
        let rest: Vec<&Monitor> = own.iter().collect();
        let ours = (1573, 1179); // 2752x2064 at 1.75
        let want = [(Side::Right, (4992, 0)), (Side::Left, (-1573, 0)), (Side::Above, (0, -1179)), (Side::Below, (1920, 1728))];
        for (side, at) in want {
            assert_eq!(beside(&rest, side, ours), at, "{side:?}");
            assert!(rest.iter().all(|m| !overlaps(m, at, ours)), "{side:?} overlaps");
        }
        assert_eq!(beside(&[], Side::Right, ours), (0, 0));
    }

    #[test]
    fn button_at_abs_coords_stay_within_bounds() {
        assert_eq!(abs_coords((2560, 1440), 0.0, 0.0), (0, 0, 2560, 1440));
        assert_eq!(abs_coords((2560, 1440), 1.0, 1.0), (2559, 1439, 2560, 1440));
        let near_one = f32::from_bits(1.0f32.to_bits() - 1);
        let (px, py, w, h) = abs_coords((3840, 2160), near_one, near_one);
        assert_eq!((px, py, w, h), (3839, 2159, 3840, 2160));
        // Out-of-range and degenerate sizes clamp safely.
        assert_eq!(abs_coords((1920, 1080), -0.25, 2.0), (0, 1079, 1920, 1080));
        assert_eq!(abs_coords((0, 0), 0.5, 0.5), (0, 0, 1, 1));
    }

    #[test]
    fn held_button_indices_match_linux_codes() {
        for button in [Button::Left, Button::Right, Button::Middle, Button::Back, Button::Forward] {
            assert_eq!(0x110 + button_index(button) as u32, crate::kde::linux_button(button));
        }
    }

    #[test]
    fn single_output_at_origin_checks_enabled_monitors_and_origin() {
        let mut disabled_phys = monitor("DP-1", (1920, 1080), (0, 0), 1.0);
        disabled_phys.disabled = true;
        let ours_origin = monitor("remoteman-1-1", (2560, 1440), (0, 0), 1.25);
        let mut ours_disabled = ours_origin.clone();
        ours_disabled.disabled = true;
        let ours_shifted = monitor("remoteman-1-1", (2560, 1440), (1920, 0), 1.25);
        let phys_enabled = monitor("DP-1", (1920, 1080), (1920, 0), 1.0);

        assert!(is_single_output_at_origin(std::slice::from_ref(&ours_origin), "remoteman-1-1"));
        assert!(is_single_output_at_origin(&[disabled_phys, ours_origin.clone()], "remoteman-1-1"));
        assert!(!is_single_output_at_origin(&[ours_origin.clone(), phys_enabled.clone()], "remoteman-1-1"));
        assert!(!is_single_output_at_origin(&[ours_shifted], "remoteman-1-1"));
        assert!(!is_single_output_at_origin(&[ours_disabled, phys_enabled], "remoteman-1-1"));
        assert!(!is_single_output_at_origin(&[ours_origin], "other"));
    }
}
