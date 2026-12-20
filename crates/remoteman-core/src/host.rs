//! The host role of the remoteman core. It owns the listening port and the connection: trust
//! and pairing, the hello, cutting video into datagrams, the cursor channel, the clock, and
//! reading input. The host program around it (the Linux agent, the Mac host) makes the display,
//! captures and encodes, and puts input into its desktop.
//!
//! One client at a time: a new one takes the place of the old.

mod input;
pub use input::InputBackend;
use input::{Delivery, Fence, Input, Work, Worker};

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, mpsc};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use remoteman_proto::control::{
    CAP_FEC_INTERLEAVED, CAP_FRAG_NACK, CAP_GAMING_HINT, CAP_LOST_DGRAM, CAP_SOUND_RED,
    CAP_VSYNC_PHASE, CAP_WAN_FEEDBACK, Message, encode_bytes,
};
use remoteman_proto::input::{Button, Event};
use remoteman_proto::media::{self, FeedbackDatagram, LostDatagram, NackDatagram, Packet, VsyncDatagram};
use remoteman_proto::video::{CursorAt, FrameTiming, Reassembler, fragment, fragment_with_interleaved_parity};
use remoteman_transport::{
    Connection, Identity, RecvStream, TransportTelemetry, Trust, WanRelay, is_tailnet_or_vpn_ip,
    listen_with_options, peer_fingerprint, read_message, safe_max_datagram_payload,
    server_config_with_options, transport_config_for_direct_wan, write_message,
};

use crate::blob::{self, BlobEvent, BlobSender, Chunk};
use crate::host_wan::{HostFragmentRing, MAX_CACHED_BYTES};
pub use crate::permissions::{ConnectionEvent, Permissions};
pub use crate::join::SecondDevice;
use crate::join::{self, Lead, LeadEnd, LeadSlot};
use crate::pacer::{DatagramPacer, PaceAction, recommend_fec};
use crate::permissions::{ConnectionLog, PermissionStore};
use crate::second_factor::{self, Check, SecondFactorStore};
use crate::rate::{NetworkSignal, RateController, WAN_AUTO_DETECT_RTT_US};
use crate::{CursorShape, Display, InputMode, Mode, input_preview};

/// Optional host features for combined motion/button injection and relative capture.
pub const BUTTON_AT: &str = input_preview::BUTTON_AT;
pub const RELATIVE_START: &str = input_preview::RELATIVE_START;

/// Input extensions agreed with this particular client, including when a
/// session is handed to another desktop without a new network handshake.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InputConfig {
    pub input_mode: InputMode,
    pub absolute_motion: bool,
    pub button_at: bool,
    pub pointer_curve: bool,
    pub click_feedback: bool,
    /// Daemon->agent IPC flag (bit 6 of `ClientV2`'s flags byte): true only when the daemon
    /// understands `FastToDaemon::{Sound, Rumble}` over the fast socket. Defaults to `false`
    /// when talking to an older daemon.
    pub fast_media: bool,
    /// Daemon->agent IPC flag (bit 7 of `ClientV2`'s flags byte): true only when the daemon
    /// understands `ToDaemon::RequestUhid` and `ToAgent::{UhidGranted, UhidDenied, RevokeInput}`.
    /// Defaults to `false` when talking to an older daemon.
    pub uhid_ipc: bool,
}

pub struct HostOptions {
    /// Highest input extension supported by the host handler.
    pub input_mode: InputMode,
    /// Where to listen, e.g. `0.0.0.0:7791`.
    pub listen: SocketAddr,
    /// Where this host's identity and its list of trusted devices are kept.
    pub state: PathBuf,
    /// This computer's name, shown on clients.
    pub name: String,
    /// `linux`, `macos`, ...
    pub os: String,
    /// What this host can do, for clients to offer: `video`, `input`, `cursor`, ...
    pub features: Vec<String>,
    /// Let the next unknown device in, and remember it.
    pub pair: bool,
    /// For tests: throw away one video datagram in this many before sending, as a lossy
    /// network would.
    pub test_drop_one_in: Option<u32>,
    /// Optional blind WAN relay (`remoteman-relay`) to register with alongside direct listening.
    pub wan_relay: Option<WanRelay>,
}

/// A client that has said hello.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ClientInfo {
    pub name: String,
    /// The fingerprint of its certificate.
    pub fingerprint: String,
    pub display: Display,
    /// What it decodes in hardware, most preferred first.
    pub decoders: Vec<Mode>,
    /// It draws the cursor itself: leave the cursor out of the picture and report it through
    /// [`Link::cursor_shape`] and [`Link::cursor_at`].
    pub cursor: bool,
    /// The password it sent to unlock a locked host with, if it sent one. Never logged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlock: Option<String>,
    /// It asked to be let in only into a session that is already running.
    #[serde(default)]
    pub attach_only: bool,
    /// Set by the daemon, never by the device: it logged in on this computer's own login
    /// screen (Plasma Login's), so the session it is handed opened on the computer's
    /// monitors, unlocked. It is treated as unlocked for the device: the monitors go off
    /// while it is here and the session is locked when it leaves.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub logged_in_here: bool,
    /// Linux daemon to agent only. Also signals support for timed frames over IPC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_clock_us: Option<u64>,
}

/// What [`Host::second_factor`] says when it is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecondFactorStatus {
    /// Devices told "don't ask again" and not yet expired.
    pub remembered: usize,
}

/// What the owner needs to put the second factor into an authenticator app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecondFactorSetup {
    /// Base32.
    pub secret: String,
    /// The secret in groups of four, for typing in.
    pub grouped: String,
    /// `otpauth://totp/remoteman:<name>?secret=...&issuer=remoteman`, for a QR code or a link.
    pub uri: String,
}

/// What the host will send, in answer to a client's hello.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Accept {
    pub mode: Mode,
    pub width: u32,
    pub height: u32,
    pub refresh: u32,
    /// `bt709` or `bt2020-pq`.
    pub colour: String,
    /// With `bt2020-pq`: where SDR white sits in the signal and the brightest this display
    /// may go, in nits (0: left out, which a client reads as 203 and 1000).
    pub sdr_white: u32,
    pub peak: u32,
}

/// Cursor position sampled around an accepted button down, as primary display fractions.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ClickSample {
    pub before: Option<[f32; 2]>,
    pub after: [f32; 2],
}

/// Host-local timestamps for one delivered mouse or physical key event. All three
/// are ticks of the handler's clock. No client time, input values or key codes.
#[derive(Clone, Copy, Debug)]
pub struct InputStamp {
    pub kind: &'static str,
    pub route: &'static str,
    /// Ordered stream position, or zero on a legacy transport.
    pub seq: u64,
    /// Return from the QUIC read that completed the event (shared by a batch).
    pub recv: i64,
    /// After parsing, permission and order checks, just before sending the call.
    pub queued: i64,
    /// Return from the consuming thread's receive, before dispatch.
    pub dequeued: i64,
}

/// The host program's side. After querying input policy and clock at startup, all calls come from
/// one thread, one at a time, and may block.
pub trait HostHandler: Send + 'static {
    /// A trusted client said hello. Make its display and start the picture, sending frames
    /// through `link`; say what they are, or refuse with a reason the client is shown.
    fn connected(&mut self, client: &ClientInfo, link: Link) -> Result<Accept, String>;
    /// Called once after each successful connected(). Return a session-local
    /// backend to take over all input callbacks on a dedicated thread.
    /// None keeps input on this handler's thread.
    fn input_backend(&mut self) -> Option<Box<dyn InputBackend>> { None }
    /// Supervised input belongs to the lead alone. Withdrawing it requires
    /// a new connection to resume. Its asynchronous device cannot supply
    /// synchronous cursor click samples.
    fn supervised_input(&self) -> bool { false }
    /// The client lost a frame: make the next one a keyframe.
    fn keyframe(&mut self);
    /// The client missed frames from `first` on (counting the frames sent to it from 0). A host
    /// whose encoder can drop its references to them answers with a frame that leans on none
    /// of them, sent with [`Link::send_recovery_frame`]; the others send a keyframe, which is
    /// what this does unless overridden.
    fn lost(&mut self, first: u32, last: u32) {
        let _ = (first, last);
        self.keyframe();
    }
    /// What the host encodes at when the client has set no ceiling, in bits a second. A host that
    /// follows the network (see [`Self::bitrate`]) says it here; 0 (the default) means it
    /// doesn't, and nothing below is ever called.
    fn default_bitrate(&mut self) -> u32 {
        0
    }
    /// The picture should be encoded at this many bits a second from now on: the core lowers it
    /// when the client reports loss and raises it again after a clean stretch, never above the
    /// ceiling (what the client set with `configure`, or [`Self::default_bitrate`]); see
    /// docs/PROTOCOL.md, "Settings". Change the encoder's rate live, with no keyframe. A ceiling
    /// the client sets is applied by the host itself through [`Self::message`], as before; this
    /// is called only for the steps below it. The core tells the client with `status`.
    fn bitrate(&mut self, bits_per_second: u32) {
        let _ = bits_per_second;
    }
    /// The client's input, in order.
    fn input(&mut self, event: Event);
    /// Permission was withdrawn. Release this key or button if still held.
    fn release_input(&mut self, _up: Event) {}
    /// Optional diagnostic clock, queried once at host startup. The returned function
    /// must be cheap and comparable across the readers and the handler thread.
    fn input_clock(&self) -> Option<fn() -> i64> { None }
    /// Bracket one measured input callback, excluding feedback and cursor wake.
    fn begin_input(&mut self, _stamp: InputStamp) {}
    fn end_input(&mut self) {}
    /// Dispatch one button down and sample the cursor before the next input.
    /// Only probe before injection if the host explicitly requested it.
    fn click(&mut self, button: Button, _probe: bool) -> Option<ClickSample> {
        self.input(Event::Button { button, down: true });
        None
    }
    /// Dispatch the move and button transition together. Only a down requesting
    /// a receipt gets Some(probe), where probe also asks for the prior position.
    fn button_at(&mut self, x: f32, y: f32, button: Button, down: bool, receipt: Option<bool>) -> Option<ClickSample> {
        let _ = receipt;
        self.input(Event::ButtonAt { x, y, button, down });
        None
    }
    /// Wake the OS cursor sampler after input and publication of any motion number.
    fn pointer_moved(&mut self) {}
    /// One of the feature messages from the client (`sound`, `mic`, `camera`, `configure`,
    /// `clipboard`, `file_result`): see docs/PROTOCOL.md, "Features". A host that lists a
    /// feature in its hello acts on that feature's messages; the rest it leaves alone.
    fn message(&mut self, _message: &Message) {}
    /// One packet of the client's microphone, as it arrives (after `Message::Mic { on: true }`).
    fn mic(&mut self, _packet: &Packet) {}
    /// One whole frame of the client's camera, in order (after `Message::Camera { on: true }`).
    /// After a loss the core asks the client for a keyframe and holds frames back until it
    /// comes, so every frame handed over is decodable.
    fn camera(&mut self, _frame: &remoteman_proto::video::Frame) {}
    /// A blob from the client (what was copied on it, a file): opened, its content, closed.
    /// Blobs still open when the client goes are over, with no `Close`.
    fn blob(&mut self, _event: &BlobEvent) {}
    /// The client is gone (or was replaced): stop the picture and take the display away.
    fn left(&mut self);
    /// Something the host's owner may want to be told of: a device `paired`, `connected` or
    /// was `refused` (see [`Host::connections`]). Called on the handler's thread, in turn with
    /// everything else, so the core never waits for it; keep it short anyway.
    fn notice(&mut self, _event: &ConnectionEvent) {}
    /// Whether `joining_fingerprint` may join an active session owned by `lead_fingerprint`
    /// when `second_device` is `watch` or `control`. Single-user hosts allow all trusted devices;
    /// multi-user daemons override this to prevent cross-user session peeking or control.
    fn may_join(&mut self, _lead_fingerprint: &str, _joining_fingerprint: &str) -> bool {
        true
    }
    /// The client toggled interactive gaming mode (`Message::Configure { gaming }`).
    fn gaming(&mut self, _on: bool) {}
    /// Live path RTT update in microseconds (throttled), for RTT-adaptive recovery and encoding.
    fn rtt_us(&mut self, _rtt_us: u64) {}
    /// Client display Vsync-phase feedback (`VsyncDatagram`) for capture-phase locking.
    fn vsync_phase(&mut self, _phase: VsyncDatagram) {}
    /// Provides a non-blocking handle to request privileged `/dev/uhid` FDs from `remotemand`.
    #[cfg(unix)]
    fn attach_uhid_requester(&mut self, _requester: crate::relay::UhidRequester) {}
    /// Called immediately after `Accepted` / `AcceptedFast` has been written to `remotemand`
    /// (so the daemon now considers this agent `st.current`). Safe place to trigger `RequestUhid`.
    #[cfg(unix)]
    fn accepted(&mut self) {}
    /// Delivers `/dev/uhid` FDs granted by `remotemand` for `roles` (ordered canonically).
    #[cfg(unix)]
    fn uhid_granted(&mut self, _roles: u8, _fds: Vec<std::os::fd::OwnedFd>) {}
    /// Reports that `remotemand` denied or failed a `/dev/uhid` request.
    #[cfg(unix)]
    fn uhid_denied(&mut self, _reason: String) {}
    /// Called when `remotemand` revokes input permission mid-session (`ToAgent::RevokeInput`).
    #[cfg(unix)]
    fn revoke_uhid(&mut self) {}
}

/// One encoded frame on its way to the client.
pub struct Frame {
    pub data: Vec<u8>,
    pub key: bool,
    pub recovery: bool,
    pub capture_us: u64,
    /// The encoder call on the same clock as capture, if measured.
    pub encode_us: Option<Range<u64>>,
}

/// What a [`Link`] carries besides the cursor.
pub enum Out {
    Frame(Frame),
    /// The picture starts afresh as this (see [`Link::restart`]).
    Restart(Accept),
    /// The same, of the session's second display (see [`Link::second`]).
    Second(Box<Out>),
}

/// What a [`Link`] carries that isn't the picture.
pub enum CursorMsg {
    Shape(CursorShape),
    At { x: f32, y: f32, visible: bool, motion: Option<u64>, sampled_epoch: Option<u16> },
    MotionRefused,
    /// A feature message for the client.
    Message(Message),
    /// One packet of the desktop's sound.
    Sound(Packet),
    /// Virtual controller vibration back to the client (pad, large motor, small motor).
    Rumble(u8, u8, u8),
    /// A blob for the client: its kind, its header, and where its content comes from.
    Blob { kind: u8, header: String, content: tokio::sync::mpsc::Receiver<Chunk> },
}

/// The far end of a [`Link`] made with [`Link::pipe`]: what the host program sent, to be
/// carried on to wherever the client really is. Each half is read from a thread of its own.
pub struct LinkEnd {
    pub frames: tokio::sync::mpsc::Receiver<Out>,
    pub cursor: tokio::sync::mpsc::UnboundedReceiver<CursorMsg>,
}

/// Serializes desktop mixer operations away from the session's input and video callbacks.
/// A viewer waits for the readback before sending another edit. Never queue a drag's history.
#[derive(Default)]
pub struct OutputMixer {
    requests: Option<mpsc::SyncSender<(Link, u32, Option<u16>, Option<bool>)>>,
}

impl OutputMixer {
    pub fn request(&mut self, link: &Link, id: u32, level: Option<u16>, muted: Option<bool>,
                   mix: fn(Option<u16>, Option<bool>) -> Result<(u16, bool)>) {
        if self.requests.is_none() {
            let (tx, rx) = mpsc::sync_channel::<(Link, u32, Option<u16>, Option<bool>)>(1);
            if std::thread::Builder::new().name("output-mixer".into()).spawn(move || {
                while let Ok((client, id, level, muted)) = rx.recv() {
                    let state = mix(level, muted).ok();
                    client.send_message(Message::OutputVolumeState {
                        id, level: state.map(|s| s.0), muted: state.is_some_and(|s| s.1),
                    });
                }
            }).is_ok() {
                self.requests = Some(tx);
            }
        }
        if !self.requests.as_ref().is_some_and(|tx| tx.try_send((link.clone(), id, level, muted)).is_ok()) {
            link.send_message(Message::OutputVolumeState { id, level: None, muted: false });
        }
    }
}

/// Current kernel `CLOCK_MONOTONIC` timestamp in microseconds.
#[cfg(unix)]
pub fn monotonic_now_us() -> u64 {
    use rustix::time::{ClockId, clock_gettime};
    let t = clock_gettime(ClockId::Monotonic);
    (t.tv_sec.max(0) as u64)
        .saturating_mul(1_000_000)
        .saturating_add(t.tv_nsec.max(0) as u64 / 1_000)
}

/// The way to one connected client. Cheap to clone; usable from any thread.
#[derive(Clone)]
pub struct Link {
    input: InputConfig,
    motion: Option<Arc<AtomicU64>>,
    cursor_epoch: Option<Arc<AtomicU32>>,
    target_bps: Arc<AtomicU32>,
    pacer_spread_us: Arc<AtomicU64>,
    vsync_phase: Arc<Mutex<Option<VsyncDatagram>>>,
    // Keep samples, refusals and click replies in order, separate from media.
    #[cfg(unix)]
    pub(crate) feedback: Option<mpsc::Sender<crate::relay::FastToDaemon>>,
    /// Route sound and rumble over `feedback` (fast socket) only when negotiated via `ClientV2`.
    #[cfg_attr(not(unix), allow(dead_code))]
    fast_media: bool,
    frames: tokio::sync::mpsc::Sender<Out>,
    cursor: tokio::sync::mpsc::UnboundedSender<CursorMsg>,
    clock: Instant,
    /// Shared kernel `CLOCK_MONOTONIC` session epoch in microseconds (`0` = unset, fall back to
    /// local `Instant::now()`).
    clock_origin_us: Arc<AtomicU64>,
    frame_timing: bool,
    /// What is sent through this copy is the second display's picture.
    second: bool,
}

impl Link {
    /// The way to the same client for the picture of a second display in its session: frames
    /// sent through it are that display's, with their own count and their own fresh starts.
    /// Call [`Self::restart`] on it first, to say what the picture is. Its cursor is drawn
    /// into the picture (the cursor calls do nothing here).
    pub fn second(&self) -> Link {
        Link { second: true, ..self.clone() }
    }

    fn out(&self, out: Out) -> Out {
        if self.second { Out::Second(Box::new(out)) } else { out }
    }

    /// A link that leads to `LinkEnd` and not to a client: for a host program that reaches its
    /// client through another process (the Linux agent behind the system daemon). `elapsed_us`
    /// is what the client's session clock reads now, so both processes stamp alike.
    pub fn pipe(elapsed_us: u64) -> (Link, LinkEnd) {
        Self::agent_pipe(elapsed_us, None, InputConfig::default())
    }

    pub(crate) fn agent_pipe(elapsed_us: u64, origin: Option<u64>, input: InputConfig) -> (Link, LinkEnd) {
        let (frames, frame_rx) = tokio::sync::mpsc::channel::<Out>(1);
        let (cursor, cursor_rx) = tokio::sync::mpsc::unbounded_channel::<CursorMsg>();
        let initial_origin = origin.unwrap_or(0);
        // Account for time spent handing off the desktop between processes.
        #[cfg(unix)]
        let elapsed_us = if initial_origin != 0 {
            monotonic_now_us().saturating_sub(initial_origin)
        } else {
            elapsed_us
        };
        let now = Instant::now();
        let clock = now.checked_sub(Duration::from_micros(elapsed_us)).unwrap_or(now);
        let motion = (input.input_mode >= InputMode::Motion).then(|| Arc::new(AtomicU64::new(0)));
        let cursor_epoch = motion.as_ref().map(|_| Arc::new(AtomicU32::new(1)));
        let link = Link {
            frames, cursor, clock,
            clock_origin_us: Arc::new(AtomicU64::new(initial_origin)),
            frame_timing: origin.is_some(), second: false, input, motion, cursor_epoch,
            target_bps: Arc::new(AtomicU32::new(0)),
            pacer_spread_us: Arc::new(AtomicU64::new(u64::MAX)),
            vsync_phase: Arc::new(Mutex::new(None)),
            fast_media: input.fast_media,
            #[cfg(unix)]
            feedback: None,
        };
        (link, LinkEnd { frames: frame_rx, cursor: cursor_rx })
    }

    /// Kernel `CLOCK_MONOTONIC` session epoch in microseconds, if set on Unix hosts.
    pub fn clock_origin_monotonic_us(&self) -> Option<u64> {
        #[cfg(unix)]
        {
            let origin = self.clock_origin_us.load(Ordering::Acquire);
            (origin != 0).then_some(origin)
        }
        #[cfg(not(unix))]
        {
            None
        }
    }

    /// Synchronize this link's session clock epoch to a kernel `CLOCK_MONOTONIC` timestamp
    /// (microseconds) from the owning daemon so cross-process timestamps share one epoch.
    /// Passing `0` clears the origin and falls back to the local `Instant` clock.
    pub fn set_clock_origin_monotonic_us(&self, origin_us: u64) {
        self.clock_origin_us.store(origin_us, Ordering::Release);
    }

    /// Latest display Vsync-phase feedback received from the client, if any.
    pub fn vsync_phase(&self) -> Option<VsyncDatagram> {
        *self.vsync_phase.lock().unwrap()
    }

    /// Active sub-frame datagram pacing spread in microseconds when directly backed by this
    /// process's [`DatagramPacer`], or `None` when forwarding over an out-of-process pipe.
    pub fn pacer_spread_us(&self) -> Option<u64> {
        let v = self.pacer_spread_us.load(Ordering::Relaxed);
        (v != u64::MAX).then_some(v)
    }

    pub(crate) fn set_target_bps(&self, bps: u32) {
        self.target_bps.store(bps, Ordering::Relaxed);
    }

    pub fn input_config(&self) -> InputConfig {
        self.input
    }

    #[cfg(unix)]
    pub(crate) fn motion_progress(&self) -> Option<Arc<AtomicU64>> {
        self.motion.clone()
    }

    pub fn measure_frames(&self) -> bool {
        self.frame_timing && !self.second
    }

    pub fn wants_pointer_curve(&self) -> bool {
        self.input.pointer_curve && !self.second
    }

    /// Start the picture afresh as something else: another size or codec, or another desktop
    /// altogether (the login screen giving way to the session). The client is told, drops what
    /// it has and waits for a keyframe, so the next frame sent must be one; frames count from
    /// 0 again. Returns false once the client is gone.
    pub fn restart(&self, accept: Accept) -> bool {
        // Stamp input on the handler thread before the next click can run.
        // Video may still be draining frames from the previous stream.
        if !self.second && let Some(epoch) = &self.cursor_epoch {
            epoch.fetch_add(1, Ordering::AcqRel);
        }
        self.frames.blocking_send(self.out(Out::Restart(accept))).is_ok()
    }

    /// This session's clock in microseconds: stamp each frame with it when it is captured.
    pub fn now_us(&self) -> u64 {
        #[cfg(unix)]
        {
            let origin = self.clock_origin_us.load(Ordering::Acquire);
            if origin != 0 {
                return monotonic_now_us().saturating_sub(origin);
            }
        }
        self.clock.elapsed().as_micros() as u64
    }

    /// Send one encoded frame (HEVC Annex-B, or AV1 OBUs). Waits while the network is behind,
    /// so an encoder calling this is held back and frames get skipped before encoding, never
    /// after. Returns false once the client is gone.
    pub fn send_frame(&self, data: &[u8], key: bool, capture_us: u64) -> bool {
        self.send_frame_with_timing(data, key, false, capture_us, None)
    }

    /// As [`Self::send_frame`], for the first frame after a reported loss that leans on nothing
    /// the client missed: the client picks the picture up again at it.
    pub fn send_recovery_frame(&self, data: &[u8], capture_us: u64) -> bool {
        self.send_frame_with_timing(data, false, true, capture_us, None)
    }

    /// As [`Self::send_frame`] or [`Self::send_recovery_frame`], with optional readings of
    /// [`Self::now_us`] immediately before and after the encoder call.
    pub fn send_frame_with_timing(&self, data: &[u8], key: bool, recovery: bool, capture_us: u64, encode_us: Option<Range<u64>>) -> bool {
        let frame = Frame { data: data.to_vec(), key, recovery, capture_us, encode_us };
        self.frames.blocking_send(self.out(Out::Frame(frame))).is_ok()
    }

    /// The cursor's image changed (for clients that draw it themselves). Zero size: no cursor.
    pub fn cursor_shape(&self, shape: CursorShape) {
        if self.second {
            return;
        }
        let _ = self.cursor.send(CursorMsg::Shape(shape));
    }

    /// Where the cursor is, as fractions of the display; `visible` false when it isn't on it.
    pub fn cursor_at(&self, x: f32, y: f32, visible: bool) {
        self.cursor_at_motion(x, y, visible, None);
    }

    /// Sample before and after the OS cursor query. An input callback in
    /// progress has no stable motion number to attach to that position.
    pub fn cursor_motion(&self) -> Option<u64> {
        let id = self.motion.as_ref()?.load(Ordering::SeqCst);
        (id != u64::MAX).then_some(id)
    }

    /// The primary picture's epoch at the time of a cursor sample.
    pub fn cursor_epoch(&self) -> Option<u16> {
        self.cursor_epoch.as_ref().map(|epoch| epoch.load(Ordering::Acquire) as u16)
    }

    pub fn cursor_at_motion(&self, x: f32, y: f32, visible: bool, motion: Option<u64>) {
        // A poll overlapping injection cannot anchor a visible pointer. The
        // post-publication wake requests a fresh sample. Always pass hides.
        if self.second || (visible && self.motion.is_some() && motion.is_none()) {
            return;
        }
        let sampled_epoch = self.cursor_epoch();
        #[cfg(unix)]
        if let Some(tx) = &self.feedback {
            let _ = tx.send(crate::relay::FastToDaemon::CursorAt { x, y, visible, motion, epoch: sampled_epoch });
            return;
        }
        self.relay_cursor_at(x, y, visible, motion, sampled_epoch);
    }

    /// The desktop already checked the sample against its injection progress.
    /// Its epoch must survive any restart queued while the sample was in transit.
    pub fn relay_cursor_at(&self, x: f32, y: f32, visible: bool, motion: Option<u64>, sampled_epoch: Option<u16>) {
        if self.second { return; }
        let _ = self.cursor.send(CursorMsg::At { x, y, visible, motion, sampled_epoch });
    }

    /// Call inside the input callback, before the next motion ID is visible.
    pub fn motion_refused(&self) {
        if self.motion.as_ref().is_some_and(|id| id.load(Ordering::SeqCst) == u64::MAX) {
            #[cfg(unix)]
            if let Some(tx) = &self.feedback {
                let _ = tx.send(crate::relay::FastToDaemon::MotionRefused);
                return;
            }
            self.relay_motion_refused();
        }
    }

    /// A refusal validated inside the agent's callback can arrive after the
    /// broker has finished writing the motion and published its own progress.
    pub fn relay_motion_refused(&self) {
        let _ = self.cursor.send(CursorMsg::MotionRefused);
    }

    /// Send one of the feature messages (`sound_format`, `camera_keyframe`, `status`,
    /// `file_result`): see docs/PROTOCOL.md, "Features". Never blocks.
    pub fn send_message(&self, message: Message) {
        let _ = self.cursor.send(CursorMsg::Message(message));
    }

    /// Send one packet of the desktop's sound (after the client's `Message::Sound { on: true }`
    /// and this host's `Message::SoundFormat`). `seq` counts up by one per packet; `start`
    /// marks the first after a pause. Never blocks: a packet the network can't take is dropped.
    pub fn send_sound(&self, start: bool, seq: u32, time_us: u64, data: &[u8]) {
        let packet = Packet { kind: media::KIND_SOUND, start, seq, time_us, data: data.to_vec() };
        #[cfg(unix)]
        if self.fast_media && let Some(tx) = &self.feedback {
            let _ = tx.send(crate::relay::FastToDaemon::Sound(packet));
            return;
        }
        let _ = self.cursor.send(CursorMsg::Sound(packet));
    }

    /// Send virtual game controller vibration (large low-frequency / small high-frequency motor,
    /// 0–255) back to the client on `pad` (0–3). Never blocks.
    pub fn rumble(&self, pad: u8, large: u8, small: u8) {
        if self.second {
            return;
        }
        #[cfg(unix)]
        if self.fast_media && let Some(tx) = &self.feedback {
            let _ = tx.send(crate::relay::FastToDaemon::Rumble { pad, large, small });
            return;
        }
        let _ = self.cursor.send(CursorMsg::Rumble(pad, large, small));
    }

    /// Start sending a blob (`media::BLOB_CLIPBOARD` or `media::BLOB_FILE`) with this JSON
    /// header; write its content to what comes back.
    pub fn open_blob(&self, kind: u8, header: String) -> BlobSender {
        let (sender, content) = BlobSender::pair();
        let _ = self.cursor.send(CursorMsg::Blob { kind, header, content });
        sender
    }
}

pub(crate) enum Call {
    Connected(ClientInfo, Link, tokio::sync::oneshot::Sender<Result<Accept, String>>, mpsc::Receiver<Work>),
    Keyframe,
    Lost(u32, u32),
    Input(Input),
    ReleaseInput(String),
    EndJoinedInput(Arc<Gate>),
    Message(Message, Option<Fence>),
    Mic(Packet),
    Camera(remoteman_proto::video::Frame),
    /// With what holds the sender back until the handler has dealt with it.
    Blob(BlobEvent, Option<tokio::sync::OwnedSemaphorePermit>),
    Left,
    Notice(ConnectionEvent),
    MayJoin(String, String, tokio::sync::oneshot::Sender<bool>),
    Network(NetworkSignal),
    RttUs(u64),
    VsyncPhase(VsyncDatagram),
}

/// Optional host-side WAN event hooks for FFI callers (`rm_host_set_wan_callbacks`), invoked
/// on the core's handler thread right alongside [`HostHandler`].
#[derive(Default)]
struct WanHooks {
    gaming: Option<Box<dyn FnMut(bool) + Send>>,
    rtt_us: Option<Box<dyn FnMut(u64) + Send>>,
    vsync: Option<Box<dyn FnMut(VsyncDatagram) + Send>>,
}

/// The permissions and the log, shared by the host's tasks. A [`Gate`] asks them about one
/// device.
pub(crate) struct State {
    input: Mutex<Option<input::Route>>,
    input_clock: Option<fn() -> i64>,
    supervised_input: bool,
    perms: PermissionStore,
    log: ConnectionLog,
    /// Called, on the handler's thread, with each notice (see [`Host::set_notice_hook`]).
    notice: Mutex<Option<Box<dyn FnMut(&ConnectionEvent) + Send>>>,
    /// The second factor (docs/PROTOCOL.md, "Second factor"): the secret, the devices that need
    /// not be asked, the count of wrong codes.
    factor: SecondFactorStore,
    /// How long a device has to answer the host's ask for a code (60 s; [`Host::set_second_factor_wait`]).
    factor_wait: std::sync::atomic::AtomicU64,
    /// This computer's name, for the authenticator app's list.
    name: String,
    /// What a device that connects while another is using the computer does
    /// ([`SecondDevice`], as 0, 1, 2), kept in `host/second_device`.
    second: std::sync::atomic::AtomicU8,
    second_path: PathBuf,
}

impl State {
    fn second_device(&self) -> SecondDevice {
        SecondDevice::from_u8(self.second.load(std::sync::atomic::Ordering::Relaxed)).unwrap_or_default()
    }
}

/// What the device being served may do, asked again at each use so a change applies at once.
pub(crate) struct Gate {
    conn: Connection,
    lead: Option<Arc<Gate>>,
    ended: AtomicBool,
    // A supervised grant can only be obtained at connection time. Readers,
    // queued work and the backend all observe the same one-way withdrawal.
    input_revoked: AtomicBool,
    pub(crate) state: Arc<State>,
    pub(crate) fingerprint: String,
}

impl Gate {
    fn new(state: &Arc<State>, conn: &Connection, fingerprint: String, lead: Option<Arc<Gate>>) -> Arc<Self> {
        let denied = state.supervised_input && (lead.is_some() || !state.perms.get(&fingerprint).input);
        Arc::new(Self {
            state: state.clone(), conn: conn.clone(), fingerprint, lead,
            ended: AtomicBool::new(false), input_revoked: AtomicBool::new(denied),
        })
    }

    pub(crate) fn get(&self) -> Permissions {
        let mut permissions = self.state.perms.get(&self.fingerprint);
        if self.state.supervised_input {
            permissions.input &= !self.input_revoked.load(Ordering::Acquire);
        }
        permissions
    }
}

/// Whether a message from the client is one its permissions let through. Asking for a thing
/// to start is what is refused; saying it stopped always goes through.
fn message_allowed(m: &Message, p: &Permissions) -> bool {
    match m {
        Message::OutputVolume { .. } => p.input && p.sound,
        Message::Sound { on, .. } => !on || p.sound,
        Message::Mic { on, .. } => !on || p.mic,
        Message::Camera { on, .. } => !on || p.camera,
        Message::Clipboard { on } => !on || p.clipboard,
        Message::FileResult { .. } => p.files,
        _ => true,
    }
}

/// What a host program that isn't a [`HostHandler`] with its own `bitrate` gives the core to
/// follow the network with instead (see [`Host::set_bitrate_hook`]): its default rate, and what
/// to call with each new target.
struct BitrateHook {
    default: u32,
    apply: Box<dyn FnMut(u32) + Send>,
}

/// Every host the core runs lists `parity` (docs/PROTOCOL.md, "Parity"), and every host that
/// accepts `input` also lists `input_datagram` (unreliable QUIC datagrams for cumulative relative
/// pointer moves and analog gamepad updates): the core handles both transparently.
fn with_parity(mut features: Vec<String>) -> Vec<String> {
    if !features.iter().any(|f| f == "parity") {
        features.push("parity".into());
    }
    if features.iter().any(|f| f == "input") && !features.iter().any(|f| f == "input_datagram") {
        features.push("input_datagram".into());
    }
    // These are per-session capabilities, never static host features.
    features.retain(|f| !matches!(f.as_str(), input_preview::FEATURE | input_preview::CURSOR_MOTION | input_preview::CURSOR_ABSOLUTE | input_preview::CURSOR_CLICK | input_preview::POINTER_CURVE));
    features
}

// Only hosts implementing the combined injection may offer it. Each connection
// must also negotiate numbered absolute motion before using this record.
fn negotiate_button_at(features: &mut Vec<String>, options: &HostOptions, absolute: bool) -> bool {
    let enabled = absolute
        && options.features.iter().any(|f| f == input_preview::BUTTON_AT)
        && features.iter().any(|f| f == input_preview::BUTTON_AT);
    if !enabled {
        features.retain(|f| f != input_preview::BUTTON_AT);
    }
    enabled
}

/// Build the advertised feature list from the host's base features, current permissions,
/// negotiated session extensions, and lead WAN capabilities. Shared by both `admit()` and
/// `Host::send_features()` so mid-session `set_features()` / `set_permissions()` updates never
/// strip negotiated capabilities (`CAP_*`, `CURSOR_ABSOLUTE`, `POINTER_CURVE`).
fn advertised_features(
    base: &[String],
    perms: &Permissions,
    input_mode: InputMode,
    cursor_absolute: bool,
    pointer_curve: bool,
    lead_wan_caps: bool,
) -> Vec<String> {
    let mut features = perms.filter(base);
    input_mode.advertise(&mut features);
    let has_cursor_motion = features.iter().any(|f| f == input_preview::CURSOR_MOTION);
    if cursor_absolute
        && has_cursor_motion
        && !features.iter().any(|f| f == input_preview::CURSOR_ABSOLUTE)
    {
        features.push(input_preview::CURSOR_ABSOLUTE.into());
    }
    if pointer_curve
        && has_cursor_motion
        && !features.iter().any(|f| f == input_preview::POINTER_CURVE)
    {
        features.push(input_preview::POINTER_CURVE.into());
    }
    if lead_wan_caps {
        for cap in [
            CAP_FEC_INTERLEAVED,
            CAP_LOST_DGRAM,
            CAP_VSYNC_PHASE,
            CAP_WAN_FEEDBACK,
            CAP_GAMING_HINT,
            CAP_FRAG_NACK,
        ] {
            if !features.iter().any(|f| f == cap) {
                features.push(cap.into());
            }
        }
        if perms.sound && !features.iter().any(|f| f == CAP_SOUND_RED) {
            features.push(CAP_SOUND_RED.into());
        }
    }
    features
}

/// The bitrate following the network, for the connected client, on the handler's thread.
#[derive(Default)]
struct Follow {
    /// Whether anything takes the new targets.
    follows: bool,
    /// What the host encodes at when the client set no ceiling.
    default: u32,
    /// The ceiling the client set (0: none).
    asked: u32,
    /// Set once periodic `observe_network` telemetry is driving the controller.
    has_network_observations: bool,
    /// Last measured min RTT (us), preserved across `Configure` rebuilds.
    last_min_rtt_us: u64,
    control: Option<RateController>,
}

impl Follow {
    fn start(handler: &mut dyn HostHandler, hook: &Mutex<Option<BitrateHook>>) -> Self {
        let own = handler.default_bitrate();
        let hooked = hook.lock().unwrap().as_ref().map(|h| h.default);
        let default = if own > 0 { own } else { hooked.unwrap_or(0) };
        let mut f = Self {
            follows: own > 0 || hooked.is_some(),
            default,
            asked: 0,
            has_network_observations: false,
            last_min_rtt_us: 0,
            control: None,
        };
        f.rebuild();
        f
    }

    fn rebuild(&mut self) {
        let ceiling = if self.asked > 0 { self.asked } else { self.default };
        self.control = (self.follows && ceiling > 0).then(|| {
            let mut c = RateController::new(ceiling);
            if self.last_min_rtt_us >= WAN_AUTO_DETECT_RTT_US {
                c.set_wan_mode(true);
            }
            c
        });
    }

    fn current_target(&self) -> u32 {
        if let Some(c) = &self.control {
            c.target()
        } else if self.asked > 0 {
            self.asked
        } else {
            self.default
        }
    }

    /// The client's `configure`: the host applied its ceiling itself, and the picture may have
    /// started afresh at it, so the target starts again from there. Gaming-only updates leave
    /// the adapted rate controller intact.
    fn configured(&mut self, bitrate: Option<u32>, reset: bool) {
        if let Some(b) = bitrate {
            self.asked = b;
            self.rebuild();
        } else if reset {
            self.rebuild();
        }
    }

    /// Put a new target into effect: the host's encoder, and the client's `status`.
    fn apply(&self, step: Option<u32>, handler: &mut dyn HostHandler, hook: &Mutex<Option<BitrateHook>>, link: &Mutex<Option<Link>>) {
        let Some(target) = step else { return };
        match hook.lock().unwrap().as_mut() {
            Some(h) if handler.default_bitrate() == 0 => (h.apply)(target),
            _ => handler.bitrate(target),
        }
        if let Some(link) = link.lock().unwrap().as_ref() {
            link.set_target_bps(target);
            link.send_message(Message::Status { bitrate: Some(target), host_us: None });
        }
    }
}

/// A device this host trusts.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Device {
    /// The fingerprint of its certificate: what it is trusted by.
    pub fingerprint: String,
    /// The name it gave in its last hello, or the address it paired from until it has said one.
    pub name: String,
    /// It is a client connected right now (the one being served, or one that joined it).
    pub connected: bool,
    /// It is connected as a second device that joined the session of another.
    pub joined: bool,
}

/// The current lead, including the interval before the input worker starts.
type Who = Arc<Mutex<Option<Arc<Gate>>>>;

/// A device that connected while pairing was open and waits for the host's owner.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PendingDevice {
    pub name: String,
    pub fingerprint: String,
    /// What the device shows too, if it is the device its owner thinks it is.
    pub code: String,
    /// How long the owner has left to answer.
    pub seconds: u32,
}

/// How long the owner has to confirm a new device.
const CONFIRM_SECONDS: u32 = 60;

/// Pairing that waits for its owner's word.
#[derive(Default)]
struct Confirm {
    /// This host's own fingerprint: half of what the code is made from.
    own: String,
    /// A new device is held until the owner says yes ([`Host::decide`]); otherwise it is
    /// trusted as soon as it connects while pairing is open.
    wanted: std::sync::atomic::AtomicBool,
    waiting: Mutex<Option<(PendingDevice, Instant, tokio::sync::oneshot::Sender<bool>)>>,
    /// When [`Host::pending`] was last asked: the sign that somebody (the owner's app) is there to
    /// answer. With `approver_wait` (ms, 0: off) a device that waits that long with nobody having
    /// asked is turned away at once instead of after the full minute.
    last_look: Mutex<Option<Instant>>,
    approver_wait: std::sync::atomic::AtomicU64,
}

pub struct Host {
    /// The session joiners join, while one is up.
    lead: LeadSlot,
    confirm: Arc<Confirm>,
    runtime: Option<tokio::runtime::Runtime>,
    endpoint: remoteman_transport::Endpoint,
    trust: Arc<Trust>,
    link: Arc<Mutex<Option<Link>>>,
    hook: Arc<Mutex<Option<BitrateHook>>>,
    wan_hooks: Arc<Mutex<WanHooks>>,
    who: Who,
    /// What this host can do, as the next hello will say it.
    features: Arc<Mutex<Vec<String>>>,
    pub(crate) state: Arc<State>,
    calls: Mutex<mpsc::Sender<Call>>,
    /// Told once the handler thread has ended and let go of everything it held.
    handler_done: Mutex<mpsc::Receiver<()>>,
    /// This host's certificate fingerprint, for pairing by hand.
    pub fingerprint: String,
    /// The address actually listened on.
    pub address: SocketAddr,
}

/// The fingerprint of the host whose state is in `state` (its identity is in `state/host`, as
/// [`Host::start`] keeps it), the identity made first if there is none: what a viewer checks
/// this host against, without starting it.
pub fn fingerprint(state: &std::path::Path) -> Result<String> {
    Ok(Identity::load_or_create(&state.join("host"))?.fingerprint)
}

impl Host {
    /// Start listening. `handler` is called on a thread of its own from here on.
    pub fn start(options: HostOptions, handler: impl HostHandler) -> Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_name("remoteman").enable_all().build()?;
        let identity = Arc::new(Identity::load_or_create(&options.state.join("host"))?);
        let trust = Arc::new(Trust::load(&options.state.join("host/trusted")));
        trust.set_pairing(options.pair);
        let default_telemetry = Arc::new(TransportTelemetry::new());
        let endpoint = {
            let _in_runtime = runtime.enter();
            let (ep, _magic) = listen_with_options(
                options.listen,
                &identity,
                trust.clone(),
                options.wan_relay.clone(),
                is_tailnet_or_vpn_ip(options.listen.ip()),
                Some(default_telemetry),
            )?;
            ep
        };
        let address = endpoint.local_addr()?;

        // The handler lives on its own thread, so its calls come one at a time and may block.
        let (calls, call_rx) = mpsc::channel::<Call>();
        let mut handler: Box<dyn HostHandler> = Box::new(handler);
        let (done, handler_done) = mpsc::channel::<()>();
        let link: Arc<Mutex<Option<Link>>> = Arc::default();
        let hook: Arc<Mutex<Option<BitrateHook>>> = Arc::default();
        let wan_hooks: Arc<Mutex<WanHooks>> = Arc::default();
        let state = Arc::new(State { input: Mutex::default(), input_clock: handler.input_clock(), supervised_input: handler.supervised_input(), perms: PermissionStore::load(&options.state.join("host/permissions.json")), log: ConnectionLog::open(&options.state.join("connections.log")), notice: Mutex::default(), factor: SecondFactorStore::load(&options.state.join("host/second_factor.json")), factor_wait: 60_000.into(), name: options.name.clone(), second: (std::fs::read_to_string(options.state.join("host/second_device")).ok().and_then(|s| SecondDevice::parse(&s)).unwrap_or_default() as u8).into(), second_path: options.state.join("host/second_device") });
        let (thread_link, thread_hook, thread_wan_hooks, thread_state) = (link.clone(), hook.clone(), wan_hooks.clone(), state.clone());
        std::thread::Builder::new().name("remoteman host".into()).spawn(move || {
            let (link, hook, wan_hooks, state) = (thread_link, thread_hook, thread_wan_hooks, thread_state);
            let clock = Instant::now();
            let mut follow = Follow::default();
            let mut worker = None;
            let mut held = input::Held::default();
            // Drop pending configuration fences before joining on unwind.
            let inbox = call_rx;
            loop {
                let mut call = match inbox.recv_timeout(Duration::from_millis(250)) {
                    Ok(call) => Some(call),
                    Err(mpsc::RecvTimeoutError::Timeout) => None,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                };
                if let Some(Call::Input(input)) = &mut call {
                    input.dequeued();
                }
                let now = clock.elapsed().as_millis() as u64;
                // Legacy bitrate climb fallback before periodic transport telemetry takes over.
                let mut step = if follow.has_network_observations {
                    None
                } else {
                    follow.control.as_mut().and_then(|c| c.tick(now))
                };
                let Some(call) = call else {
                    follow.apply(step, &mut *handler, &hook, &link);
                    continue;
                };
                match call {
                    Call::Connected(client, link_to_client, reply, rx) => {
                        drop(worker.take());
                        held = input::Held::default();
                        let answer = handler.connected(&client, link_to_client).and_then(|accept| {
                            match Worker::start(&state, handler.input_backend(), rx) {
                                Ok(started) => {
                                    worker = started;
                                    Ok(accept)
                                }
                                Err(e) => {
                                    handler.left();
                                    Err(format!("cannot start input worker: {e}"))
                                }
                            }
                        });
                        follow = if answer.is_ok() { Follow::start(&mut *handler, &hook) } else { Follow::default() };
                        if answer.is_ok()
                            && let Some(active_link) = link.lock().unwrap().as_ref()
                        {
                            active_link.set_target_bps(follow.current_target());
                        }
                        step = None;
                        let _ = reply.send(answer);
                    }
                    Call::Keyframe => handler.keyframe(),
                    Call::Lost(first, last) => {
                        handler.lost(first, last);
                        step = follow.control.as_mut().and_then(|c| c.loss(now)).or(step);
                    }
                    Call::Network(sig) => {
                        follow.has_network_observations = true;
                        if sig.min_rtt_us > 0 {
                            follow.last_min_rtt_us = sig.min_rtt_us;
                        }
                        if let Some(c) = follow.control.as_mut() {
                            let gentle = c.apply_wan_gentle_start(sig.min_rtt_us);
                            let obs = c.observe_network(sig, Instant::now());
                            step = obs.or(gentle).or(step);
                        }
                    }
                    Call::RttUs(rtt_us) => {
                        handler.rtt_us(rtt_us);
                        if let Some(f) = wan_hooks.lock().unwrap().rtt_us.as_mut() {
                            f(rtt_us);
                        }
                    }
                    Call::VsyncPhase(phase) => {
                        handler.vsync_phase(phase);
                        if let Some(f) = wan_hooks.lock().unwrap().vsync.as_mut() {
                            f(phase);
                        }
                    }
                    Call::Input(input) => input.deliver(&mut *handler, &mut held),
                    Call::ReleaseInput(owner) => held.release(&owner, &mut *handler),
                    Call::EndJoinedInput(owner) => held.end_device(&owner, &mut *handler),
                    Call::Message(message, fence) => {
                        let _resume = fence.map(Fence::wait);
                        handler.message(&message);
                        if let Message::Configure { display, bitrate, decoders, gaming, .. } = &message {
                            follow.configured(*bitrate, display.is_some() || decoders.is_some());
                            if let Some(active_link) = link.lock().unwrap().as_ref() {
                                active_link.set_target_bps(follow.current_target());
                            }
                            if let Some(on) = *gaming {
                                handler.gaming(on);
                                if let Some(f) = wan_hooks.lock().unwrap().gaming.as_mut() {
                                    f(on);
                                }
                            }
                        }
                    }
                    Call::Mic(packet) => handler.mic(&packet),
                    Call::Camera(frame) => handler.camera(&frame),
                    Call::Blob(event, held) => {
                        handler.blob(&event);
                        drop(held);
                    }
                    Call::Notice(event) => {
                        handler.notice(&event);
                        if let Some(f) = state.notice.lock().unwrap().as_mut() {
                            f(&event);
                        }
                    }
                    Call::Left => {
                        drop(worker.take());
                        if state.supervised_input {
                            held.release_all(&mut *handler);
                        }
                        held = input::Held::default();
                        handler.left();
                        follow = Follow::default();
                        step = None;
                    }
                    Call::MayJoin(lead_fp, join_fp, reply) => {
                        let _ = reply.send(handler.may_join(&lead_fp, &join_fp));
                    }
                }
                follow.apply(step, &mut *handler, &hook, &link);
            }
            // Nothing more will come: whatever the handler still holds is let go of here,
            // and whoever is stopping the host is told when that is done.
            drop(worker);
            if state.supervised_input {
                held.release_all(&mut *handler);
            }
            drop(handler);
            let _ = done.send(());
        })?;

        let who = Who::default();
        let features = Arc::new(Mutex::new(with_parity(options.features.clone())));
        let confirm = Arc::new(Confirm { own: identity.fingerprint.clone(), ..Confirm::default() });
        let lead = LeadSlot::default();
        let fingerprint = identity.fingerprint.clone();
        runtime.spawn(accept_loop(endpoint.clone(), identity, trust.clone(), options, calls.clone(), link.clone(), who.clone(), features.clone(), confirm.clone(), state.clone(), lead.clone()));
        Ok(Self { lead, confirm, runtime: Some(runtime), endpoint, trust, link, hook, wan_hooks, who, features, state, calls: Mutex::new(calls), handler_done: Mutex::new(handler_done), fingerprint, address })
    }

    /// Let the next unknown device in (it is remembered and pairing turns itself off), or stop
    /// doing so.
    pub fn set_pairing(&self, on: bool) {
        self.trust.set_pairing(on);
    }

    pub fn pairing(&self) -> bool {
        self.trust.pairing()
    }

    /// Whether a new device waits for [`Host::decide`] before it is trusted (off to begin
    /// with: it is trusted as soon as it connects while pairing is open).
    pub fn set_confirm(&self, on: bool) {
        self.confirm.wanted.store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// For a host that runs where nobody may be there to answer (a Windows service at the sign-in
    /// screen): a new device that has waited this long without anybody having called [`Host::pending`]
    /// since it came is refused, with "Nobody is signed in on this PC to accept the device", rather
    /// than left waiting out the minute. The owner's app asks about once a second, so it is "there".
    pub fn set_approver_wait(&self, wait: Option<Duration>) {
        self.confirm.approver_wait.store(wait.map_or(0, |w| w.as_millis() as u64), std::sync::atomic::Ordering::Relaxed);
    }

    /// The device waiting to be confirmed, if there is one.
    pub fn pending(&self) -> Option<PendingDevice> {
        *self.confirm.last_look.lock().unwrap() = Some(Instant::now());
        let waiting = self.confirm.waiting.lock().unwrap();
        let (device, since, _) = waiting.as_ref()?;
        Some(PendingDevice { seconds: CONFIRM_SECONDS.saturating_sub(since.elapsed().as_secs() as u32), ..device.clone() })
    }

    /// Trust the waiting device from now on, or turn it away. `false`: none was waiting.
    pub fn decide(&self, accept: bool) -> bool {
        match self.confirm.waiting.lock().unwrap().take() {
            Some((_, _, answer)) => answer.send(accept).is_ok(),
            None => false,
        }
    }

    /// Change what this host can do while it runs (its owner switched a feature on or off).
    /// The next client's hello says so, and the connected one is told with a `features`
    /// message; nothing is restarted. Messages for a feature that is off are the handler's
    /// to ignore.
    pub fn set_features(&self, features: Vec<String>) {
        let features = with_parity(features);
        *self.features.lock().unwrap() = features;
        self.send_features();
    }

    /// Tell the connected client (and any joined devices) what they may use now: the host's
    /// features less what their permissions take away.
    fn send_features(&self) {
        let host_features = self.features.lock().unwrap().clone();
        let lead = self.who.lock().unwrap().clone();
        if let (Some(link), Some(lead)) = (self.link(), lead) {
            let perms = lead.get();
            let mut features = advertised_features(
                &host_features,
                &perms,
                link.input.input_mode,
                link.input.absolute_motion,
                link.input.pointer_curve,
                true,
            );
            // Negotiated input extensions are established only in HostHello.
            features.retain(|f| f != input_preview::BUTTON_AT);
            link.send_message(Message::Features { features });
        }
        if let Some(lead) = self.lead.lock().unwrap().as_ref() {
            lead.update_features(&host_features, &self.state.perms, None);
        }
    }

    /// What a device may do (everything, for one nobody has restricted).
    pub fn permissions(&self, fingerprint: &str) -> Permissions {
        self.state.perms.get(fingerprint)
    }

    /// Change what a device may do. Kept across restarts. If it is the connected one it is
    /// told at once with a `features` message, and the handler is told to switch off what was
    /// taken away (sound, microphone, camera and clipboard sharing, as if the client had
    /// stopped them); input, files and the rest are dropped by the core from this moment.
    pub fn set_permissions(&self, fingerprint: &str, permissions: Permissions) -> Result<()> {
        // Serialize with lead registration and with a concurrent re-grant.
        // Publish withdrawal before persistence or waiting for the worker FIFO.
        let (before, connected, saved) = {
            let who = self.who.lock().unwrap();
            let lead = who.as_ref().filter(|gate| gate.fingerprint == fingerprint);
            let before = self.state.perms.get(fingerprint);
            if self.state.supervised_input && !permissions.input && let Some(gate) = lead {
                gate.input_revoked.store(true, Ordering::Release);
            }
            // set changes the in-memory map even if writing the file fails.
            let saved = self.state.perms.set(fingerprint, permissions);
            if before != permissions {
                let revoke = (before.input && !permissions.input).then_some(fingerprint);
                self.state.input_barrier(&self.calls.lock().unwrap(), revoke);
            }
            (before, lead.is_some(), saved)
        };
        if connected {
            self.send_features();
            if before.sound && !permissions.sound {
                self.tell_handler(Message::Sound { on: false, channels: 0 });
            }
            if before.mic && !permissions.mic {
                self.tell_handler(Message::Mic { on: false, codec: String::new(), rate: 0, channels: 0, frame_us: 0 });
            }
            if before.camera && !permissions.camera {
                self.tell_handler(Message::Camera { on: false, codec: String::new(), width: 0, height: 0, fps: 0 });
            }
            if before.clipboard && !permissions.clipboard {
                self.tell_handler(Message::Clipboard { on: false });
            }
        } else if let Some(lead) = self.lead.lock().unwrap().as_ref() {
            let host_features = self.features.lock().unwrap().clone();
            lead.update_features(&host_features, &self.state.perms, Some(fingerprint));
        }
        saved
    }

    /// Whether devices must give a code from an authenticator app (`Some`, with how many are
    /// remembered so as not to be asked), or not (`None`).
    pub fn second_factor(&self) -> Option<SecondFactorStatus> {
        self.state.factor.enabled().then(|| SecondFactorStatus { remembered: self.state.factor.remembered(second_factor::now()) })
    }

    /// Start turning the second factor on: a new secret, which the owner puts into an authenticator
    /// app. It is asked for only after [`Host::confirm_second_factor`] has had a right code. Fails
    /// if it is on already.
    pub fn enable_second_factor(&self) -> Result<SecondFactorSetup> {
        let secret = self.state.factor.enable()?;
        Ok(SecondFactorSetup { uri: second_factor::otpauth_uri(&self.state.name, &secret), grouped: second_factor::grouped(&secret), secret })
    }

    /// The code the app shows for the secret of [`Host::enable_second_factor`]: if it is right the
    /// second factor is on from now.
    pub fn confirm_second_factor(&self, code: &str) -> bool {
        self.state.factor.confirm(code, second_factor::now()).unwrap_or(false)
    }

    /// Turn the second factor off and throw the secret and the remembered devices away.
    pub fn disable_second_factor(&self) -> Result<()> {
        self.state.factor.disable()
    }

    /// Ask every device for a code again, even those told "don't ask again".
    pub fn forget_remembered(&self) -> Result<()> {
        self.state.factor.forget_remembered()
    }

    /// For tests: how long a device has to answer the ask for a code.
    pub fn set_second_factor_wait(&self, wait: Duration) {
        self.state.factor_wait.store(wait.as_millis() as u64, std::sync::atomic::Ordering::Relaxed);
    }

    /// For a host program whose handler doesn't implement [`HostHandler::notice`] (the C
    /// interface): `notice` is called, on the handler's thread, with each event the handler's
    /// own `notice` would get.
    pub fn set_notice_hook(&self, notice: impl FnMut(&ConnectionEvent) + Send + 'static) {
        *self.state.notice.lock().unwrap() = Some(Box::new(notice));
    }

    /// Take the hook of [`Self::set_notice_hook`] away.
    pub fn clear_notice_hook(&self) {
        *self.state.notice.lock().unwrap() = None;
    }

    /// The last `n` lines of the connection log, oldest first.
    pub fn connections(&self, n: usize) -> Vec<ConnectionEvent> {
        self.state.log.last(n)
    }

    /// Make the core lower and raise the picture's bitrate with the network for a host program
    /// whose handler doesn't implement [`HostHandler::bitrate`] (the C interface): `apply` is
    /// called, on the handler's thread, with each new target in bits a second, never above the
    /// client's ceiling or `default` (what the host encodes at when the client set none; 0:
    /// nothing is followed until the client sets one). Takes effect for the next client.
    pub fn set_bitrate_hook(&self, default: u32, apply: impl FnMut(u32) + Send + 'static) {
        *self.hook.lock().unwrap() = Some(BitrateHook { default, apply: Box::new(apply) });
    }

    /// Register or clear WAN event callbacks (gaming mode hint, live RTT updates, and viewer
    /// Vsync-phase feedback) for host programs using the C interface. Invoked on the handler's
    /// thread in turn with all other callbacks; takes effect immediately.
    pub fn set_wan_hooks(
        &self,
        gaming: Option<Box<dyn FnMut(bool) + Send>>,
        rtt_us: Option<Box<dyn FnMut(u64) + Send>>,
        vsync: Option<Box<dyn FnMut(VsyncDatagram) + Send>>,
    ) {
        let mut hooks = self.wan_hooks.lock().unwrap();
        hooks.gaming = gaming;
        hooks.rtt_us = rtt_us;
        hooks.vsync = vsync;
    }

    /// Hand the handler a message as if the client had sent it, on the handler's own thread
    /// and in turn with everything else: how the host program itself switches something off
    /// for the connected client (`Message::Clipboard { on: false }` when its owner stops
    /// allowing the clipboard, say).
    pub fn tell_handler(&self, message: Message) {
        self.state.message(&self.calls.lock().unwrap(), message);
    }

    /// What a device that connects while another is using this computer does. Takes effect for
    /// the next connection; kept with the host's state.
    pub fn set_second_device(&self, mode: SecondDevice) {
        self.state.second.store(mode as u8, std::sync::atomic::Ordering::Relaxed);
        let _ = std::fs::write(&self.state.second_path, mode.as_str());
    }

    pub fn second_device(&self) -> SecondDevice {
        self.state.second_device()
    }

    /// Every device this host trusts, in the order they were paired.
    pub fn devices(&self) -> Vec<Device> {
        let connected = self.who.lock().unwrap().as_ref().map(|gate| gate.fingerprint.clone());
        let joined = self.lead.lock().unwrap().as_ref().map(|l| l.joined()).unwrap_or_default();
        self.trust.list().into_iter().map(|(fingerprint, name)| Device { connected: connected.as_deref() == Some(&fingerprint) || joined.contains(&fingerprint), joined: joined.contains(&fingerprint), fingerprint, name }).collect()
    }

    /// Stop trusting a device. It is dropped if it is the one connected, and refused from now
    /// on until it is paired again. Says whether it was trusted.
    pub fn revoke(&self, fingerprint: &str) -> Result<bool> {
        let was = self.trust.remove(fingerprint)?;
        let _ = self.state.perms.forget(fingerprint);
        let _ = self.state.factor.forget_device(fingerprint);
        if let Some(lead) = self.lead.lock().unwrap().as_ref() {
            lead.close_device(fingerprint, CLOSE_REVOKED, b"this device is no longer trusted here");
        }
        let who = self.who.lock().unwrap();
        if let Some(gate) = who.as_ref() {
            if gate.fingerprint == fingerprint {
                gate.conn.close(CLOSE_REVOKED.into(), b"this device is no longer trusted here");
            }
        }
        Ok(was)
    }

    /// Drop the connected client and keep listening. It stays trusted, so it may come back.
    /// Says whether there was one.
    pub fn drop_client(&self) -> bool {
        match self.who.lock().unwrap().as_ref() {
            Some(gate) => {
                gate.conn.close(CLOSE_DROPPED.into(), b"the host ended the connection");
                true
            }
            None => false,
        }
    }

    /// Drop the connected client with these words as the closing reason (one that begins
    /// `locked: ` asks the client for its user's password, as an `error` with that code does;
    /// docs/PROTOCOL.md, "A locked host"). It stays trusted. Says whether there was one.
    pub fn close_client(&self, reason: &str) -> bool {
        match self.who.lock().unwrap().as_ref() {
            Some(gate) => {
                gate.conn.close(CLOSE_DROPPED.into(), reason.as_bytes());
                true
            }
            None => false,
        }
    }

    /// The connected client, if there is one.
    pub fn link(&self) -> Option<Link> {
        self.link.lock().unwrap().clone()
    }

    /// Stop listening and drop the client.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.endpoint.close(0u32.into(), b"bye");
        if let Some(rt) = self.runtime.take() {
            let endpoint = self.endpoint.clone();
            let _ = rt.block_on(async { tokio::time::timeout(Duration::from_millis(500), endpoint.wait_idle()).await });
            rt.shutdown_timeout(Duration::from_secs(1));
            // The handler is still taking down what the client had (its display, the encoder
            // and its GPU context). A program that exits in the middle of that can hang in
            // the GPU driver's own exit code, so wait for it: the handler's thread ends once
            // nothing can call it any more.
            let (closed, _) = mpsc::channel::<Call>();
            *self.calls.lock().unwrap() = closed;
            let _ = self.handler_done.lock().unwrap().recv_timeout(Duration::from_secs(5));
        }
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Why the host closed a connection, as the code of the close: 0 it stopped or another device
/// took over, 1 something failed, 2 the host's owner ended it, 3 the device's trust was taken away.
pub const CLOSE_DROPPED: u32 = 2;
pub const CLOSE_REVOKED: u32 = 3;

/// A client that has passed pairing confirmation, protocol version check, and second-factor
/// verification and is ready to take over or start its session.
struct Admitted {
    conn: Connection,
    telemetry: Arc<TransportTelemetry>,
    fingerprint: String,
    send: remoteman_transport::SendStream,
    recv: RecvStream,
    name: String,
    display: remoteman_proto::control::Display,
    decoders: Vec<remoteman_proto::control::Mode>,
    cursor: bool,
    unlock: Option<String>,
    way_in: Option<String>,
    parity: bool,
    frame_timing: bool,
    input_mode: InputMode,
    absolute_motion: bool,
    button_at: bool,
    pointer_curve: bool,
    click_feedback: bool,
}

#[allow(clippy::too_many_arguments)]
async fn admit(
    conn: &Connection,
    telemetry: Arc<TransportTelemetry>,
    fingerprint: &str,
    options: &HostOptions,
    calls: &mpsc::Sender<Call>,
    trust: &Trust,
    state: &Arc<State>,
    offered: Vec<String>,
    held: Option<Arc<Confirm>>,
    fresh: bool,
    join_control: Option<bool>,
) -> Result<Admitted> {
    let address = conn.remote_address().to_string();
    let record = |event: ConnectionEvent| {
        state.log.append(&event);
        if event.event != "left" {
            let _ = calls.send(Call::Notice(event));
        }
    };
    let (mut send, mut recv, hello) = greet(conn).await?;
    let Message::ClientHello { proto, name, display, decoders, cursor, unlock, way_in, parity, frame_timing, input_preview, cursor_motion, cursor_absolute, cursor_click, pointer_curve } = hello else {
        bail!("the first message wasn't client_hello");
    };
    if let Some(confirm) = held {
        confirm_held(conn, &confirm, fingerprint, name.trim(), &mut send, trust, &record).await?;
    }
    if fresh {
        record(ConnectionEvent::new("paired", name.trim(), fingerprint, &address));
    }
    let factor = state.factor.required_for(fingerprint, second_factor::now());
    if factor && state.factor.is_refused(fingerprint, second_factor::now()) {
        let message = "Too many wrong codes. Try again in 10 minutes.";
        let mut event = ConnectionEvent::new("refused", name.trim(), fingerprint, &address);
        event.reason = message.into();
        record(event);
        let _ = write_message(&mut send, &Message::Error { code: "second_factor".into(), message: message.into() }).await;
        let _ = send.finish();
        tokio::time::sleep(Duration::from_millis(200)).await;
        bail!("the device is refused for wrong second-factor codes");
    }
    let perms = state.perms.get(fingerprint);
    let mut base_filtered = perms.filter(&offered);
    if let Some(control) = join_control {
        base_filtered = join::features(base_filtered, control);
    }
    let parity = parity && base_filtered.iter().any(|f| f == "parity");
    let mut input_mode = if join_control.is_some() {
        InputMode::Legacy
    } else {
        options.input_mode.negotiate(&base_filtered, input_preview, cursor && cursor_motion, cursor && cursor_click)
    };
    if state.supervised_input && input_mode == InputMode::Clicks {
        input_mode = InputMode::Motion;
    }
    let absolute_motion = join_control.is_none() && input_mode >= InputMode::Motion && cursor_absolute;
    let button_at = join_control.is_none() && negotiate_button_at(&mut base_filtered, options, absolute_motion);
    let send_pointer_curve = join_control.is_none() && input_mode >= InputMode::Motion && pointer_curve;
    let click_feedback = join_control.is_none() && input_mode == InputMode::Clicks && !state.supervised_input;
    let features = advertised_features(
        &base_filtered,
        &perms,
        input_mode,
        absolute_motion,
        send_pointer_curve,
        join_control.is_none(),
    );
    write_message(&mut send, &Message::HostHello { proto: remoteman_proto::PROTO, name: options.name.clone(), os: options.os.clone(), features, second_factor: factor.then(|| "totp".to_owned()) }).await?;
    if !name.trim().is_empty() {
        let _ = trust.rename(fingerprint, name.trim());
    }
    if proto != remoteman_proto::PROTO {
        let message = format!("this host speaks protocol {}", remoteman_proto::PROTO);
        let _ = write_message(&mut send, &Message::Error { code: "unsupported".into(), message }).await;
        bail!("the client speaks protocol {proto}");
    }
    if factor {
        ask_second_factor(&mut send, &mut recv, state, fingerprint, name.trim(), &address, &record).await?;
    }
    Ok(Admitted { conn: conn.clone(), telemetry, fingerprint: fingerprint.to_owned(), send, recv, name, display, decoders, cursor, unlock, way_in, parity, frame_timing, input_mode, absolute_motion, button_at, pointer_curve: send_pointer_curve, click_feedback })
}

#[allow(clippy::too_many_arguments)]
async fn accept_loop(endpoint: remoteman_transport::Endpoint, identity: Arc<Identity>, trust: Arc<Trust>, options: HostOptions, calls: mpsc::Sender<Call>, current_link: Arc<Mutex<Option<Link>>>, who: Who, features: Arc<Mutex<Vec<String>>>, confirm: Arc<Confirm>, state: Arc<State>, lead_slot: LeadSlot) {
    let options = Arc::new(options);
    let mut current: Option<(tokio::task::JoinHandle<()>, Connection)> = None;
    // Bound concurrent unauthenticated handshakes so slow/stalled peers cannot DoS accept_loop.
    let handshake_slots = Arc::new(tokio::sync::Semaphore::new(32));
    // Devices that have finished handshake + pairing confirmation + 2FA and are ready to take over.
    let (admitted_tx, mut admitted_rx) = tokio::sync::mpsc::unbounded_channel::<Admitted>();
    loop {
        tokio::select! {
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                let Ok(permit) = handshake_slots.clone().try_acquire_owned() else {
                    drop(incoming);
                    continue;
                };
                let (identity, trust, options, calls, features, confirm, state, lead_slot, admitted_tx) = (
                    identity.clone(),
                    trust.clone(),
                    options.clone(),
                    calls.clone(),
                    features.clone(),
                    confirm.clone(),
                    state.clone(),
                    lead_slot.clone(),
                    admitted_tx.clone(),
                );
                tokio::spawn(async move {
                    let _permit = permit;
                    let remote_addr = incoming.remote_address();
                    let remote_ip = remote_addr.ip();
                    let peer_relayed = is_relayed_peer_addr(remote_addr, options.wan_relay.is_some());
                    let tailnet = !peer_relayed && is_tailnet_or_vpn_ip(remote_ip);
                    let telemetry = Arc::new(TransportTelemetry::new());
                    let server_cfg = if peer_relayed || tailnet {
                        server_config_with_options(
                            &identity,
                            trust.clone(),
                            peer_relayed,
                            true,
                            Some(telemetry.clone()),
                        )
                    } else {
                        server_config_with_options(&identity, trust.clone(), false, false, None).map(
                            |mut cfg| {
                                cfg.transport_config(Arc::new(transport_config_for_direct_wan(Some(
                                    telemetry.clone(),
                                ))));
                                cfg
                            },
                        )
                    };
                    // A stranger is refused inside the handshake; this only fails for them.
                    let conn = match server_cfg {
                        Ok(cfg) => match incoming.accept_with(Arc::new(cfg)) {
                            Ok(connecting) => match connecting.await {
                                Ok(conn) => conn,
                                Err(_) => return,
                            },
                            Err(_) => return,
                        },
                        Err(_) => match incoming.await {
                            Ok(conn) => conn,
                            Err(_) => return,
                        },
                    };
                    let Some(fingerprint) = peer_fingerprint(&conn) else { return };
                    // Only reachable while pairing: a device nobody knows. Atomically consume
                    // pairing mode so only the first unknown device is admitted.
                    let mut held = None;
                    let mut fresh = false;
                    if !trust.contains(&fingerprint) {
                        if !trust.take_pairing() {
                            conn.close(CLOSE_REVOKED.into(), b"pairing is no longer open");
                            return;
                        }
                        if confirm.wanted.load(std::sync::atomic::Ordering::Relaxed) {
                            held = Some(confirm.clone());
                        } else {
                            let _ = trust.add(&fingerprint, &conn.remote_address().ip().to_string());
                            fresh = true;
                        }
                    }
                    let second = state.second_device();
                    let lead = if second == SecondDevice::TakeOver {
                        None
                    } else {
                        lead_slot.lock().unwrap().clone().filter(|l| l.is_open() && l.fingerprint != fingerprint)
                    };
                    if let Some(lead) = lead {
                        // Ask the handler whether this device is allowed to join the lead's
                        // session (enforces multi-user isolation in system daemons).
                        let (tx, rx) = tokio::sync::oneshot::channel();
                        let allowed = calls.send(Call::MayJoin(lead.fingerprint.clone(), fingerprint.clone(), tx)).is_ok()
                            && rx.await.unwrap_or(false);
                        if !allowed {
                            conn.close(1u32.into(), b"this device cannot join another user's session");
                            return;
                        }
                        let offered = features.lock().unwrap().clone();
                        let control = second == SecondDevice::Control && !state.supervised_input;
                        match admit(&conn, telemetry, &fingerprint, &options, &calls, &trust, &state, offered, held, fresh, Some(control)).await {
                            Ok(adm) => {
                                let gate = Gate::new(&state, &conn, adm.fingerprint.clone(), Some(lead.gate.clone()));
                                let _end_input = input::EndDevice(&gate, Some(&calls));
                                let address = conn.remote_address().to_string();
                                let record = |event: ConnectionEvent| {
                                    state.log.append(&event);
                                    if event.event != "left" {
                                        let _ = calls.send(Call::Notice(event));
                                    }
                                };
                                if let Err((_, e)) = join::serve(&conn, adm.send, adm.recv, &lead, control, adm.name.trim().to_owned(), &adm.decoders, adm.parity, &calls, gate.clone(), address, &record).await {
                                    if conn.close_reason().is_none() {
                                        conn.close(1u32.into(), format!("{e:#}").as_bytes());
                                    }
                                }
                            }
                            Err(e) => {
                                if conn.close_reason().is_none() {
                                    conn.close(1u32.into(), format!("{e:#}").as_bytes());
                                }
                            }
                        }
                        return;
                    }
                    // Complete greeting, pairing confirmation, protocol check, and 2FA *before*
                    // displacing the active session so an unauthenticated or locked-out device
                    // can never terminate the active owner's session.
                    let offered = features.lock().unwrap().clone();
                    match admit(&conn, telemetry, &fingerprint, &options, &calls, &trust, &state, offered, held, fresh, None).await {
                        Ok(adm) => {
                            let _ = admitted_tx.send(adm);
                        }
                        Err(e) => {
                            if conn.close_reason().is_none() {
                                conn.close(1u32.into(), format!("{e:#}").as_bytes());
                            }
                        }
                    }
                });
            }
            Some(adm) = admitted_rx.recv() => {
                // Revoked while authenticating: do not displace the active session.
                if !trust.contains(&adm.fingerprint) {
                    adm.conn.close(CLOSE_REVOKED.into(), b"this device is no longer trusted here");
                    continue;
                }
                // The newest authenticated client takes over. The old session is closed and left
                // to finish by itself, so the handler hears `left` for it exactly once, and
                // before the new `connected`.
                if let Some((old, old_conn)) = current.take() {
                    old_conn.close(0u32.into(), b"another device took over");
                    let _ = old.await;
                }
                let (options, calls, current_link, lead_slot, who, state) = (options.clone(), calls.clone(), current_link.clone(), lead_slot.clone(), who.clone(), state.clone());
                let session_conn = adm.conn.clone();
                let gate = Gate::new(&state, &adm.conn, adm.fingerprint.clone(), None);
                *who.lock().unwrap() = Some(gate.clone());
                current = Some((tokio::spawn(async move {
                    let conn = adm.conn.clone();
                    let started = serve_admitted(adm, gate, &options, &calls, &current_link, &lead_slot, &state).await;
                    {
                        let mut who = who.lock().unwrap();
                        if who.as_ref().is_some_and(|g| g.conn.stable_id() == conn.stable_id()) {
                            who.take();
                        }
                    }
                    match started {
                        // The handler was told about this client, so it is told when it goes.
                        Ok(true) | Err((true, _)) => {
                            let _ = calls.send(Call::Left);
                            current_link.lock().unwrap().take();
                        }
                        _ => {}
                    }
                    if let Err((_, e)) = started {
                        if conn.close_reason().is_none() {
                            conn.close(1u32.into(), format!("{e:#}").as_bytes());
                        }
                    }
                }), session_conn));
            }
        }
    }
}

/// Ends when a device that began waiting at `since` has waited the host's `approver_wait` with
/// nobody having asked [`Host::pending`] since; never, when that is off or somebody did.
async fn nobody_asks(confirm: &Confirm, since: Instant) {
    let wait = Duration::from_millis(confirm.approver_wait.load(std::sync::atomic::Ordering::Relaxed));
    if wait.is_zero() {
        return std::future::pending().await;
    }
    loop {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let looked = confirm.last_look.lock().unwrap().is_some_and(|l| l >= since);
        if looked {
            return std::future::pending().await;
        }
        if since.elapsed() >= wait {
            return;
        }
    }
}

/// The second factor's turn at admission: wait for `second_factor` messages from the client until
/// one is right (and then go on), or too many are wrong (error `second_factor`, the device refused
/// for 10 minutes), or the time is up (a client that doesn't know the message never answers).
async fn ask_second_factor(send: &mut remoteman_transport::SendStream, recv: &mut RecvStream, state: &State, fingerprint: &str, name: &str, address: &str, record: &(dyn Fn(ConnectionEvent) + Sync)) -> Result<()> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(state.factor_wait.load(std::sync::atomic::Ordering::Relaxed));
    let fail = |code: &str, message: &str, event: &str| {
        let mut e = ConnectionEvent::new(event, name, fingerprint, address);
        e.reason = message.into();
        record(e);
        Message::Error { code: code.into(), message: message.into() }
    };
    loop {
        let message = match tokio::time::timeout_at(deadline, read_message(recv)).await {
            Err(_) => {
                let error = fail("second_factor", "This computer asks for a code from an authenticator app; update remoteman", "refused");
                let _ = write_message(send, &error).await;
                let _ = send.finish();
                tokio::time::sleep(Duration::from_millis(200)).await;
                bail!("no second-factor code came in time");
            }
            Ok(m) => m?.context("the client left before giving a code")?,
        };
        let Message::SecondFactor { code, remember } = message else { continue };
        match state.factor.check(fingerprint, &code, remember, second_factor::now()) {
            Check::Right => {
                record(ConnectionEvent::new("second_factor_ok", name, fingerprint, address));
                return Ok(());
            }
            Check::Wrong(left) => {
                record(ConnectionEvent::new("second_factor_wrong", name, fingerprint, address));
                write_message(send, &Message::SecondFactorWrong { left }).await?;
            }
            Check::Refused => {
                let error = fail("second_factor", "Too many wrong codes. Try again in 10 minutes.", "second_factor_wrong");
                let _ = write_message(send, &error).await;
                let _ = send.finish();
                tokio::time::sleep(Duration::from_millis(200)).await;
                bail!("too many wrong second-factor codes");
            }
        }
    }
}

/// Writes the `left` line of the connection log when a session ends, however it ends.
pub(crate) struct LeftLog {
    state: Arc<State>,
    conn: Connection,
    name: String,
    fingerprint: String,
    address: String,
    since: Instant,
    joined: bool,
}

impl LeftLog {
    pub(crate) fn new(state: Arc<State>, conn: Connection, name: String, fingerprint: String, address: String, joined: bool) -> Self {
        Self { state, conn, name, fingerprint, address, since: Instant::now(), joined }
    }
}

impl Drop for LeftLog {
    fn drop(&mut self) {
        let mut event = ConnectionEvent::new("left", &self.name, &self.fingerprint, &self.address);
        event.duration = Some(self.since.elapsed().as_secs());
        event.joined = self.joined;
        if let Some(reason) = self.conn.close_reason() {
            event.reason = reason.to_string();
        }
        self.state.log.append(&event);
    }
}

/// Waits until no more than `behind` bytes of datagrams are queued for the client and not yet
/// sent. The video is handed over a frame at a time, each once the queue is down to about the
/// frame before it, so what waits in the queue is a frame or two, however slow the link. While
/// this waits the frames wait in the channel, and the encoder is held back and skips frames
/// before encoding. Without it the queue (32 MiB) could hold seconds of picture on a link
/// slower than the bitrate, and once full, sound and the cursor (sent with `send_datagram`)
/// pushed out queued pieces of frames.
pub(crate) async fn wait_to_send(conn: &Connection, behind: usize) -> Result<()> {
    // quinn counts some bookkeeping with each datagram queued, and some more always.
    const SLACK: usize = 16 << 10;
    let queued = || remoteman_transport::DATAGRAM_SEND_BUFFER.saturating_sub(conn.datagram_send_buffer_space());
    while queued() > behind + SLACK {
        if let Some(reason) = conn.close_reason() {
            bail!("{reason}");
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    Ok(())
}

/// A frame that nothing has followed for this long is sent once more. On a desktop where
/// nothing moves no later frame comes, and a later frame is the only way a client notices that
/// one went missing: without this, whatever the network lost of the last frame before the
/// picture went still was never shown. A client that has the frame drops the copy unseen.
const REPEAT_AFTER: Duration = Duration::from_millis(100);

/// One client's session. The flag in the result says whether the handler's `connected` ran (and
/// so whether `left` is owed).
/// A device's control stream and its first message.
type Greeted = (remoteman_transport::SendStream, RecvStream, Message);

/// Take the device's control stream and read its first message.
async fn greet(conn: &Connection) -> Result<Greeted> {
    let (send, mut recv) = conn.accept_bi().await.context("control stream")?;
    // Prioritize control stream above bulk blob transfers.
    let _ = send.set_priority(20);
    let hello = read_message(&mut recv).await?.context("the first message wasn't client_hello")?;
    Ok((send, recv, hello))
}

/// Hold a new device for the owner's word: it is told to wait (and can show the code), and is
/// trusted only after a yes. Anything else is said to it, written down, and its connection closed.
async fn confirm_held(conn: &Connection, confirm: &Confirm, fingerprint: &str, name: &str, send: &mut remoteman_transport::SendStream, trust: &Trust, record: &(dyn Fn(ConnectionEvent) + Sync)) -> Result<()> {
    let address = conn.remote_address().to_string();
    let device = PendingDevice { name: name.to_owned(), fingerprint: fingerprint.to_owned(), code: remoteman_transport::pair_code(&confirm.own, fingerprint), seconds: CONFIRM_SECONDS };
    let (answer, answered) = tokio::sync::oneshot::channel::<bool>();
    *confirm.waiting.lock().unwrap() = Some((device, Instant::now(), answer));
    write_message(send, &Message::Pairing { seconds: CONFIRM_SECONDS }).await?;
    // What came of it: the owner's word, or why there was none.
    enum Outcome {
        Said(bool),
        Late,
        Nobody,
        Gone,
    }
    let outcome = tokio::select! {
        said = tokio::time::timeout(Duration::from_secs(CONFIRM_SECONDS as u64), answered) => match said { Ok(Ok(yes)) => Outcome::Said(yes), Ok(Err(_)) => Outcome::Said(false), Err(_) => Outcome::Late },
        _ = conn.closed() => Outcome::Gone,
        _ = nobody_asks(confirm, Instant::now()) => Outcome::Nobody,
    };
    // Whatever came of it, nobody is waiting any more (unless a newer device already is).
    {
        let mut waiting = confirm.waiting.lock().unwrap();
        if waiting.as_ref().is_some_and(|(d, _, _)| d.fingerprint == fingerprint) {
            waiting.take();
        }
    }
    let message = match outcome {
        Outcome::Said(true) => {
            trust.add(fingerprint, name)?;
            record(ConnectionEvent::new("paired", name, fingerprint, &address));
            return Ok(());
        }
        Outcome::Said(false) => "pairing was declined on the computer",
        Outcome::Nobody => "Nobody is signed in on this PC to accept the device",
        Outcome::Late => "nobody confirmed the pairing on the computer in time",
        // Nobody said no: the device left (or its connection went) while it waited.
        Outcome::Gone => "the device went away before the pairing was confirmed",
    };
    let mut event = ConnectionEvent::new("refused", name, fingerprint, &address);
    event.reason = message.into();
    record(event);
    let _ = write_message(send, &Message::Error { code: "not_paired".into(), message: message.into() }).await;
    let _ = send.finish();
    // (Time for the reason to arrive before the connection goes.)
    tokio::time::sleep(Duration::from_millis(200)).await;
    conn.close(CLOSE_REVOKED.into(), message.as_bytes());
    bail!("a new device was not confirmed")
}

/// Returns `true` when `addr` is a `MagicSocket` synthetic relay peer address
/// (`[fd00:726d::slot]:7791`), distinguishing relayed peers from direct UDP peers sharing the
/// same `MagicSocket` host endpoint.
fn is_relayed_peer_addr(addr: SocketAddr, has_relay: bool) -> bool {
    if !has_relay {
        return false;
    }
    let SocketAddr::V6(v6) = addr else {
        return false;
    };
    let s = v6.ip().segments();
    v6.port() == 7791
        && s[0] == 0xfd00
        && s[1] == 0x726d
        && s[2] == 0
        && s[3] == 0
        && s[4] == 0
        && s[5] == 0
        && (s[6] != 0 || s[7] != 0)
}

/// Per-session WAN client capabilities negotiated without breaking legacy peers.
#[derive(Default)]
struct ClientWanCaps {
    explicit: bool,
    fec_interleaved: bool,
    sound_red: bool,
    frag_nack: bool,
}

impl ClientWanCaps {
    fn set_explicit(&mut self, features: &[String], parity: bool) {
        self.explicit = true;
        self.fec_interleaved = parity && features.iter().any(|f| f == CAP_FEC_INTERLEAVED);
        self.sound_red = features.iter().any(|f| f == CAP_SOUND_RED);
        self.frag_nack = features.iter().any(|f| f == CAP_FRAG_NACK);
    }

    fn mark_wan_client(&mut self, parity: bool) {
        if !self.explicit {
            self.fec_interleaved = parity;
        }
    }

    fn mark_frag_nack(&mut self, parity: bool) {
        self.frag_nack = true;
        self.mark_wan_client(parity);
    }
}

#[derive(Default)]
struct FeedbackAccumulator {
    repaired_delta: u32,
    lost_delta: u32,
    reorder_saved_delta: u32,
    owd_jitter_us: u32,
}

impl FeedbackAccumulator {
    fn add(&mut self, fb: FeedbackDatagram) {
        self.repaired_delta = self.repaired_delta.saturating_add(fb.repaired_delta);
        self.lost_delta = self.lost_delta.saturating_add(fb.lost_delta);
        self.reorder_saved_delta = self.reorder_saved_delta.saturating_add(fb.reorder_saved_delta);
        self.owd_jitter_us = self.owd_jitter_us.max(fb.owd_jitter_us);
    }

    fn take(&mut self) -> Self {
        std::mem::take(self)
    }
}

/// Sliding 8-tick (~1.6 s) window computing loss and FEC repair rates in parts per million.
#[derive(Default)]
struct FecWindow {
    buckets: [(u64, u64, u64); 8],
    head: usize,
    len: usize,
}

impl FecWindow {
    fn push(&mut self, sent: u64, lost: u64, repaired: u64) -> (u32, u32) {
        self.buckets[self.head] = (sent, lost, repaired);
        self.head = (self.head + 1) % self.buckets.len();
        if self.len < self.buckets.len() {
            self.len += 1;
        }
        let (mut s, mut l, mut r) = (0u64, 0u64, 0u64);
        for &(bs, bl, br) in &self.buckets[..self.len] {
            s = s.saturating_add(bs);
            l = l.saturating_add(bl);
            r = r.saturating_add(br);
        }
        let denom = s.max(1);
        let loss_ppm = (l.saturating_mul(1_000_000) / denom).min(1_000_000) as u32;
        let repair_ppm = (r.saturating_mul(1_000_000) / denom).min(1_000_000) as u32;
        (loss_ppm, repair_ppm)
    }
}

enum PacerUrgent {
    Cursor(Vec<u8>),
    Sound(Packet),
    Rumble(u8, u8, u8),
    NackResend(Vec<Vec<u8>>),
}

async fn sleep_until_opt(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d).await,
        None => std::future::pending().await,
    }
}

fn cursor_interrupt_duration(rtt_us: u64) -> Duration {
    (Duration::from_micros(rtt_us.saturating_mul(3)) + Duration::from_millis(60))
        .clamp(Duration::from_millis(100), Duration::from_millis(500))
}

fn should_repeat_frame(gaming: bool, frame_bytes: usize, target_bps: u32, refresh_hz: u32) -> bool {
    if gaming {
        return false;
    }
    let target_frame_bytes = (target_bps as u64 / (8 * refresh_hz.max(1) as u64)) as usize;
    let max_repeat_bytes = 64_000usize.max(target_frame_bytes.saturating_mul(2));
    frame_bytes <= max_repeat_bytes
}

/// Build `(plain_wire, client_wire)` for an outgoing audio packet, packing `FLAG_RED` redundant
/// previous Opus data when negotiated and active on WAN or under loss/repairs.
fn encode_sound_datagram(
    packet: Packet,
    prev_sound: &mut Option<(u32, Vec<u8>)>,
    sound_red_enabled: bool,
    min_rtt_us: u64,
    loss_ppm: u32,
    repair_ppm: u32,
    max_datagram: usize,
) -> (Vec<u8>, Vec<u8>) {
    let plain_wire = packet.write();
    if packet.start {
        *prev_sound = None;
    }
    let use_red = sound_red_enabled && (min_rtt_us >= 6_000 || loss_ppm > 0 || repair_ppm > 0);
    let max_payload = 1100usize.min(max_datagram.saturating_sub(Packet::HEADER));
    let client_wire = if use_red
        && let Some((prev_seq, prev_data)) = prev_sound.as_ref()
        && packet.seq == prev_seq.wrapping_add(1)
        && 2usize.saturating_add(packet.data.len()).saturating_add(prev_data.len()) <= max_payload
        && let Some(red_payload) = Packet::pack_red(prev_data, &packet.data)
    {
        let red_pkt = Packet {
            kind: packet.kind,
            start: packet.start,
            seq: packet.seq,
            time_us: packet.time_us,
            data: red_payload,
        };
        red_pkt.write_with_flags(media::FLAG_RED)
    } else {
        plain_wire.clone()
    };
    *prev_sound = Some((packet.seq, packet.data));
    (plain_wire, client_wire)
}

async fn serve_admitted(adm: Admitted, gate: Arc<Gate>, options: &HostOptions, calls: &mpsc::Sender<Call>, current_link: &Mutex<Option<Link>>, lead_slot: &LeadSlot, state: &Arc<State>) -> Result<bool, (bool, anyhow::Error)> {
    let Admitted { conn, telemetry, fingerprint, mut send, mut recv, name, display, decoders, cursor, unlock, way_in, parity, frame_timing, input_mode, absolute_motion, button_at, pointer_curve, click_feedback } = adm;
    let conn = &conn;
    let no = |e: anyhow::Error| (false, e);
    let address = conn.remote_address().to_string();
    // Writes the event to the log and tells the handler (which may show a notice).
    let record = |event: ConnectionEvent| {
        state.log.append(&event);
        if event.event != "left" {
            let _ = calls.send(Call::Notice(event));
        }
    };
    let clock = Instant::now();
    #[cfg(unix)]
    let clock_origin_us = Arc::new(AtomicU64::new(monotonic_now_us().max(1)));
    #[cfg(not(unix))]
    let clock_origin_us = Arc::new(AtomicU64::new(0));
    let session_now_us = || -> u64 {
        #[cfg(unix)]
        {
            let origin = clock_origin_us.load(Ordering::Acquire);
            if origin != 0 {
                return monotonic_now_us().saturating_sub(origin);
            }
        }
        clock.elapsed().as_micros() as u64
    };
    // A completed or cancelled serve may still have a stream reader in a
    // synchronous parse, even when QUIC hasn't signalled closure yet.
    let _end_input = input::EndDevice(&gate, None);
    let motion = (input_mode >= InputMode::Motion).then(|| Arc::new(AtomicU64::new(0)));

    // Keep post-encode primary queue at 1 frame (full 2-frame double-buffering with the pacer).
    let (frame_tx, mut frame_rx) = tokio::sync::mpsc::channel::<Out>(1);
    let (cursor_tx, mut cursor_rx) = tokio::sync::mpsc::unbounded_channel::<CursorMsg>();
    let cursor_epoch = motion.as_ref().map(|_| Arc::new(AtomicU32::new(1)));
    let target_bps = Arc::new(AtomicU32::new(0));
    let pacer_spread_us = Arc::new(AtomicU64::new(0));
    let latest_vsync: Arc<Mutex<Option<VsyncDatagram>>> = Arc::new(Mutex::new(None));
    let preview = (input_mode >= InputMode::Ordered).then(|| Arc::new(OrderedInput {
        receiver: Mutex::default(),
        motion: motion.clone(),
        absolute: absolute_motion,
        button_at,
        clicks: motion.as_ref().zip(cursor_epoch.as_ref()).filter(|_| click_feedback).map(|(progress, epoch)| Arc::new(ClickSink {
            cursor: cursor_tx.downgrade(), motion: progress.clone(), epoch: epoch.clone(),
            probe: std::env::var("RM_CURSOR_PROBE").as_deref() == Ok("1"),
        })),
    }));
    let input = InputConfig { input_mode, absolute_motion, button_at, pointer_curve, click_feedback, fast_media: false, uhid_ipc: false };
    let link = Link {
        frames: frame_tx, cursor: cursor_tx, clock,
        clock_origin_us: clock_origin_us.clone(),
        frame_timing, second: false, input, motion, cursor_epoch: cursor_epoch.clone(),
        target_bps: target_bps.clone(),
        pacer_spread_us: pacer_spread_us.clone(),
        vsync_phase: latest_vsync.clone(),
        fast_media: false,
        #[cfg(unix)]
        feedback: None,
    };
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    let client_name = name.trim().to_owned();
    #[cfg(target_os = "linux")]
    let frame_clock_us = frame_timing.then(|| clock_origin_us.load(Ordering::Acquire));
    #[cfg(not(target_os = "linux"))]
    let frame_clock_us = None;
    let info = ClientInfo { name, fingerprint, display, decoders, cursor, unlock, attach_only: way_in.as_deref() == Some("attach"), logged_in_here: false, frame_clock_us };
    // Reachable through `Host::link` before the handler hears of the client, so nothing it
    // sends from the start is lost.
    *current_link.lock().unwrap() = Some(link.clone());
    let _input = input::Session::open(state, &gate, |rx| {
        calls.send(Call::Connected(info, link, reply_tx, rx)).is_ok()
    }).context("the host is shutting down").map_err(no)?;
    let accept = match reply_rx.await {
        Ok(Ok(a)) => a,
        Ok(Err(message)) => {
            current_link.lock().unwrap().take();
            // A handler that says "locked: ..." means the client may try again with its
            // user's password in the hello; one that says "logging in: ..." means the
            // computer is getting its user's session ready and the client should simply try
            // again in a few seconds; anything else is a plain failure.
            let (code, said) = if let Some(said) = message.strip_prefix("locked: ") {
                ("locked", said)
            } else if let Some(said) = message.strip_prefix("logging in: ") {
                ("logging_in", said)
            } else {
                ("failed", message.as_str())
            };
            let _ = write_message(&mut send, &Message::Error { code: code.into(), message: said.to_owned() }).await;
            let mut event = ConnectionEvent::new("refused", &client_name, &gate.fingerprint, &address);
            event.reason = message.clone();
            record(event);
            // The handler refused, so it holds nothing for this client.
            return Err(no(anyhow::anyhow!(message)));
        }
        Err(_) => return Err(no(anyhow::anyhow!("the host is shutting down"))),
    };
    record(ConnectionEvent::new("connected", &client_name, &gate.fingerprint, &address));
    // However this session ends, it is logged once as having left.
    let _left = LeftLog::new(state.clone(), conn.clone(), client_name, gate.fingerprint.clone(), address.clone(), false);
    let yes = |e: anyhow::Error| (true, e);
    // Counts up each time the picture starts afresh.
    let (announced, mut streams_sent) = tokio::sync::watch::channel(1u16);
    let now = || *announced.borrow();
    let first_stream = Message::Stream { epoch: now(), mode: accept.mode, width: accept.width, height: accept.height, refresh: accept.refresh, colour: accept.colour, index: 0, sdr_white: accept.sdr_white, peak: accept.peak };
    write_message(&mut send, &first_stream).await.map_err(yes)?;
    // From here devices may join this session; it ends for them when it ends.
    let lead = Arc::new(Lead::new(gate.clone(), first_stream, clock));
    *lead_slot.lock().unwrap() = Some(lead.clone());
    let _lead_end = LeadEnd { lead: lead.clone(), slot: lead_slot.clone() };
    // Three things write to the control stream: answers to the client, cursor shapes, and a
    // new stream description when the picture starts afresh.
    let send = tokio::sync::Mutex::new(send);

    let drop_one_in = options.test_drop_one_in.filter(|n| *n > 1);
    let peer_relayed = is_relayed_peer_addr(conn.remote_address(), options.wan_relay.is_some());
    let tailnet = !peer_relayed && is_tailnet_or_vpn_ip(conn.remote_address().ip());
    let safe_max = safe_max_datagram_payload(peer_relayed, tailnet);

    // Shared WAN session state across pacer, control, cursor, media_in, and telemetry tasks.
    let wan_caps = Arc::new(Mutex::new(ClientWanCaps::default()));
    let frag_ring = Arc::new(Mutex::new(HostFragmentRing::new()));
    let gaming_mode = Arc::new(AtomicBool::new(false));
    let pacer_dwell_us = Arc::new(AtomicU64::new(0));
    let packets_sent = Arc::new(AtomicU64::new(0));
    let bytes_sent = Arc::new(AtomicU64::new(0));
    let queuing_delay_us = Arc::new(AtomicU64::new(0));
    let loss_ppm = Arc::new(AtomicU32::new(0));
    let repair_ppm = Arc::new(AtomicU32::new(0));
    let feedback_acc = Arc::new(Mutex::new(FeedbackAccumulator::default()));
    let input_dgram = Arc::new(Mutex::new(InputDatagramReceiver::default()));
    let (urgent_tx, mut urgent_rx) = tokio::sync::mpsc::unbounded_channel::<PacerUrgent>();

    // The number of the last frame sent that the client can restart from, plus one.
    let answer = AtomicU32::new(0);
    let pacer_task = async {
        let mut pacer = DatagramPacer::new(accept.refresh);
        let mut refresh_hz = accept.refresh.max(1);
        let init_snap = telemetry.snapshot();
        if init_snap.min_rtt_us > 0 {
            pacer.set_min_rtt_us(init_snap.min_rtt_us);
        } else {
            let rtt_us = conn.rtt().as_micros() as u64;
            if rtt_us > 0 && rtt_us < 300_000 {
                pacer.set_min_rtt_us(rtt_us);
            }
        }
        queuing_delay_us.store(init_snap.queuing_delay_us, Ordering::Relaxed);
        pacer.set_link_health(
            init_snap.queuing_delay_us,
            loss_ppm.load(Ordering::Relaxed),
            repair_ppm.load(Ordering::Relaxed),
        );
        pacer_spread_us.store(pacer.estimated_frame_spread_us(), Ordering::Relaxed);
        let mut number = 0u32;
        let mut sent = 0u32;
        // The second display's picture: how often it has started afresh, and its frame count.
        let (mut epoch2, mut number2) = (0u16, 0u32);
        // The last frame sent of each picture, and when it goes out once more if nothing has
        // followed it (see `REPEAT_AFTER`).
        let mut last: [Option<(remoteman_proto::video::Frame, tokio::time::Instant, usize)>; 2] = [None, None];
        let mut prev_sound: Option<(u32, Vec<u8>)> = None;
        let mut rumble_stop_due: [Option<tokio::time::Instant>; 4] = [None; 4];
        let mut pending_primary_capture: Option<u64> = None;
        // How long each frame of the last second took here, from its capture to its last piece
        // handed to the network; the client is told the median once a second (`Status`).
        let mut took: Vec<u32> = Vec::new();
        let mut took_said = tokio::time::Instant::now();
        let mut frames_open = true;
        let mut urgent_open = true;

        let handle_urgent = |item: PacerUrgent,
                             pacer: &mut DatagramPacer,
                             prev_sound: &mut Option<(u32, Vec<u8>)>,
                             rumble_stop_due: &mut [Option<tokio::time::Instant>; 4]| {
            match item {
                PacerUrgent::Cursor(w) => pacer.enqueue_urgent(w),
                PacerUrgent::Sound(packet) => {
                    let sound_red = wan_caps.lock().unwrap().sound_red;
                    let min_rtt = telemetry.snapshot().min_rtt_us;
                    let max_dg = conn.max_datagram_size().map_or(safe_max, |m| m.min(safe_max));
                    let (plain_wire, client_wire) = encode_sound_datagram(
                        packet,
                        prev_sound,
                        sound_red,
                        min_rtt,
                        loss_ppm.load(Ordering::Relaxed),
                        repair_ppm.load(Ordering::Relaxed),
                        max_dg,
                    );
                    lead.sound(&plain_wire);
                    pacer.enqueue_urgent(client_wire);
                }
                PacerUrgent::Rumble(pad, large, small) => {
                    let w = media::Rumble { pad, large, small }.write().to_vec();
                    pacer.enqueue_urgent(w);
                    if let Some(slot) = rumble_stop_due.get_mut(pad as usize) {
                        if large == 0 && small == 0 {
                            *slot = Some(tokio::time::Instant::now() + Duration::from_millis(20));
                        } else {
                            *slot = None;
                        }
                    }
                }
                PacerUrgent::NackResend(pkts) => {
                    for pkt in pkts {
                        pacer.enqueue_urgent(pkt);
                    }
                }
            }
        };

        let fire_rumble_repeats = |pacer: &mut DatagramPacer,
                                   rumble_stop_due: &mut [Option<tokio::time::Instant>; 4]| {
            let now_t = tokio::time::Instant::now();
            for (pad, slot) in rumble_stop_due.iter_mut().enumerate() {
                if slot.is_some_and(|due| due <= now_t) {
                    *slot = None;
                    pacer.enqueue_urgent(media::Rumble { pad: pad as u8, large: 0, small: 0 }.write().to_vec());
                }
            }
        };

        let fire_frame_repeats = |pacer: &mut DatagramPacer,
                                  last: &mut [Option<(remoteman_proto::video::Frame, tokio::time::Instant, usize)>; 2],
                                  refresh_hz: u32| -> Result<()> {
            let max = conn.max_datagram_size().context("the client doesn't take datagrams")?.min(safe_max);
            let now_t = tokio::time::Instant::now();
            for (index, slot) in last.iter_mut().enumerate() {
                if slot.as_ref().is_some_and(|l| l.1 <= now_t) {
                    let (f, _, cut) = slot.take().unwrap();
                    if cut > max {
                        continue;
                    }
                    if index == 0
                        && !should_repeat_frame(
                            gaming_mode.load(Ordering::Relaxed),
                            f.data.len(),
                            target_bps.load(Ordering::Relaxed),
                            refresh_hz,
                        )
                    {
                        continue;
                    }
                    let kind = if index == 0 {
                        remoteman_proto::video::KIND_VIDEO
                    } else {
                        remoteman_proto::video::KIND_VIDEO2
                    };
                    let dgrams = remoteman_proto::video::fragment_as(
                        kind,
                        &f.data,
                        f.key,
                        f.recovery,
                        f.epoch,
                        f.number,
                        f.capture_us,
                        cut,
                    );
                    pacer.enqueue_video_frame(dgrams, Instant::now());
                }
            }
            Ok(())
        };

        loop {
            while urgent_open {
                match urgent_rx.try_recv() {
                    Ok(item) => handle_urgent(item, &mut pacer, &mut prev_sound, &mut rumble_stop_due),
                    Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                    Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => urgent_open = false,
                }
            }
            fire_rumble_repeats(&mut pacer, &mut rumble_stop_due);

            let quinn_queued = remoteman_transport::DATAGRAM_SEND_BUFFER
                .saturating_sub(conn.datagram_send_buffer_space());
            let video_pkts_before = pacer.video_packets_queued();
            let video_frames_before = pacer.video_frames_queued();
            let action = pacer.poll_next(Instant::now(), quinn_queued);
            let incoming_out = match action {
                PaceAction::Send(pkt) => {
                    let pkt_len = pkt.len() as u64;
                    if let Err(e) = conn.send_datagram(pkt.into()) {
                        if let Some(reason) = conn.close_reason() {
                            bail!("{reason}");
                        }
                        if !e.to_string().contains("too large") {
                            return Err(e.into());
                        }
                    }
                    if pacer.video_packets_queued() < video_pkts_before {
                        packets_sent.fetch_add(1, Ordering::Relaxed);
                        bytes_sent.fetch_add(pkt_len, Ordering::Relaxed);
                    }
                    if video_frames_before > 0 && pacer.video_frames_queued() == 0 {
                        pacer_dwell_us.store(pacer.avg_dwell_us(), Ordering::Relaxed);
                        if let Some(capture_us) = pending_primary_capture.take() {
                            took.push(
                                session_now_us()
                                    .saturating_sub(capture_us)
                                    .min(u32::MAX as u64) as u32,
                            );
                            if took_said.elapsed() >= Duration::from_secs(1) && !took.is_empty() {
                                took_said = tokio::time::Instant::now();
                                let middle = took.len() / 2;
                                let (_, median, _) = took.select_nth_unstable(middle);
                                write_message(&mut *send.lock().await, &Message::Status { bitrate: None, host_us: Some(*median) }).await?;
                                took.clear();
                            }
                        }
                    }
                    continue;
                }
                PaceAction::Wait(wait) => {
                    let now_std = Instant::now();
                    let live_dwell = pacer.avg_dwell_us().max(pacer.current_dwell_us(now_std));
                    pacer_dwell_us.store(live_dwell, Ordering::Relaxed);
                    let pace_deadline = tokio::time::Instant::now() + wait;
                    let next_rumble = rumble_stop_due.iter().flatten().copied().min();
                    let mut incoming_out = None;
                    tokio::select! {
                        biased;
                        u = urgent_rx.recv(), if urgent_open => match u {
                            Some(item) => handle_urgent(item, &mut pacer, &mut prev_sound, &mut rumble_stop_due),
                            None => urgent_open = false,
                        },
                        _ = sleep_until_opt(next_rumble), if next_rumble.is_some() => {
                            fire_rumble_repeats(&mut pacer, &mut rumble_stop_due);
                        }
                        out = frame_rx.recv(), if frames_open && pacer.video_frames_queued() == 0 => match out {
                            Some(o) => incoming_out = Some(o),
                            None => frames_open = false,
                        },
                        _ = tokio::time::sleep_until(pace_deadline) => {}
                    }
                    incoming_out
                }
                PaceAction::Idle => {
                    pacer_dwell_us.store(0, Ordering::Relaxed);
                    let next_rumble = rumble_stop_due.iter().flatten().copied().min();
                    let next_repeat = last.iter().flatten().map(|l| l.1).min();
                    if !frames_open && !urgent_open && next_rumble.is_none() && next_repeat.is_none() {
                        std::future::pending::<()>().await;
                    }
                    let mut incoming_out = None;
                    tokio::select! {
                        biased;
                        u = urgent_rx.recv(), if urgent_open => match u {
                            Some(item) => handle_urgent(item, &mut pacer, &mut prev_sound, &mut rumble_stop_due),
                            None => urgent_open = false,
                        },
                        _ = sleep_until_opt(next_rumble), if next_rumble.is_some() => {
                            fire_rumble_repeats(&mut pacer, &mut rumble_stop_due);
                        }
                        out = frame_rx.recv(), if frames_open => match out {
                            Some(o) => incoming_out = Some(o),
                            None => frames_open = false,
                        },
                        _ = sleep_until_opt(next_repeat), if next_repeat.is_some() => {
                            fire_frame_repeats(&mut pacer, &mut last, refresh_hz)?;
                        }
                    }
                    incoming_out
                }
            };
            let Some(out) = incoming_out else { continue };
            match out {
                Out::Second(second) => {
                    match *second {
                        Out::Restart(a) => {
                            epoch2 = epoch2.wrapping_add(1);
                            number2 = 0;
                            last[1] = None;
                            let m = Message::Stream { epoch: epoch2, mode: a.mode, width: a.width, height: a.height, refresh: a.refresh, colour: a.colour, index: 1, sdr_white: a.sdr_white, peak: a.peak };
                            write_message(&mut *send.lock().await, &m).await?;
                        }
                        Out::Frame(f) => {
                            let max = conn.max_datagram_size().context("the client doesn't take datagrams")?.min(safe_max);
                            let dgrams = remoteman_proto::video::fragment_as(remoteman_proto::video::KIND_VIDEO2, &f.data, f.key, f.recovery, epoch2, number2, f.capture_us, max);
                            pacer.enqueue_video_frame(dgrams, Instant::now());
                            last[1] = Some((remoteman_proto::video::Frame { key: f.key, recovery: f.recovery, epoch: epoch2, number: number2, capture_us: f.capture_us, data: f.data }, tokio::time::Instant::now() + REPEAT_AFTER, max));
                            number2 = number2.wrapping_add(1);
                        }
                        Out::Second(_) => {}
                    }
                }
                Out::Restart(a) => {
                    let next = now().wrapping_add(1);
                    pacer.clear_video();
                    frag_ring.lock().unwrap().clear();
                    pacer.set_refresh_hz(a.refresh);
                    pacer_spread_us.store(pacer.estimated_frame_spread_us(), Ordering::Relaxed);
                    refresh_hz = a.refresh.max(1);
                    pending_primary_capture = None;
                    number = 0;
                    answer.store(0, Ordering::Relaxed);
                    last[0] = None;
                    let m = Message::Stream { epoch: next, mode: a.mode, width: a.width, height: a.height, refresh: a.refresh, colour: a.colour, index: 0, sdr_white: a.sdr_white, peak: a.peak };
                    lead.restart(&m);
                    write_message(&mut *send.lock().await, &m).await?;
                    announced.send_replace(next);
                }
                Out::Frame(f) => {
                    let snap = telemetry.snapshot();
                    if snap.min_rtt_us > 0 {
                        pacer.set_min_rtt_us(snap.min_rtt_us);
                    }
                    let qdelay = snap.queuing_delay_us.max(queuing_delay_us.load(Ordering::Relaxed));
                    pacer.set_link_health(
                        qdelay,
                        loss_ppm.load(Ordering::Relaxed),
                        repair_ppm.load(Ordering::Relaxed),
                    );
                    pacer_spread_us.store(pacer.estimated_frame_spread_us(), Ordering::Relaxed);
                    pacer.set_target_bps(target_bps.load(Ordering::Relaxed));
                    let frame_epoch = now();
                    let encode_us = f.encode_us;
                    let proto_frame = remoteman_proto::video::Frame {
                        key: f.key,
                        recovery: f.recovery,
                        epoch: frame_epoch,
                        number,
                        capture_us: f.capture_us,
                        data: f.data,
                    };
                    lead.frame(&proto_frame.data, proto_frame.key, proto_frame.capture_us, frame_epoch, number);
                    let max = conn.max_datagram_size().context("the client doesn't take datagrams")?.min(safe_max);
                    let fec_interleaved = wan_caps.lock().unwrap().fec_interleaved;
                    let (datagrams, cut) = if fec_interleaved {
                        let policy = recommend_fec(
                            snap.min_rtt_us,
                            loss_ppm.load(Ordering::Relaxed),
                            repair_ppm.load(Ordering::Relaxed),
                            gaming_mode.load(Ordering::Relaxed),
                        );
                        (
                            fragment_with_interleaved_parity(max, &proto_frame, policy.stride, policy.group_size),
                            remoteman_proto::video::parity_cut(max),
                        )
                    } else if parity {
                        (
                            remoteman_proto::video::fragment_with_parity(&proto_frame.data, proto_frame.key, proto_frame.recovery, frame_epoch, number, proto_frame.capture_us, max, remoteman_proto::video::PARITY_GROUP),
                            remoteman_proto::video::parity_cut(max),
                        )
                    } else {
                        (fragment(&proto_frame.data, proto_frame.key, proto_frame.recovery, frame_epoch, number, proto_frame.capture_us, max), max)
                    };
                    let now_store = Instant::now();
                    let data_bytes: usize = datagrams
                        .iter()
                        .filter(|d| d.first() == Some(&remoteman_proto::video::KIND_VIDEO))
                        .map(Vec::len)
                        .sum();
                    if data_bytes > 0 && data_bytes <= MAX_CACHED_BYTES {
                        let data_frags: Vec<Vec<u8>> = datagrams
                            .iter()
                            .filter(|d| d.first() == Some(&remoteman_proto::video::KIND_VIDEO))
                            .cloned()
                            .collect();
                        frag_ring
                            .lock()
                            .unwrap()
                            .store_frame(frame_epoch, number, data_frags, now_store);
                    } else {
                        frag_ring.lock().unwrap().expire(now_store);
                    }
                    let mut to_send = Vec::with_capacity(datagrams.len() + 1);
                    if frame_timing && let Some(encode) = &encode_us {
                        let send_us = session_now_us();
                        if proto_frame.capture_us <= encode.start && encode.start <= encode.end && encode.end <= send_us {
                            let timing = FrameTiming {
                                epoch: frame_epoch,
                                number,
                                capture_us: proto_frame.capture_us,
                                encode_start_us: encode.start,
                                encode_end_us: encode.end,
                                send_us,
                            };
                            to_send.push(timing.write());
                        }
                    }
                    for d in datagrams {
                        sent = sent.wrapping_add(1);
                        if drop_one_in.is_some_and(|n| sent.is_multiple_of(n)) {
                            continue;
                        }
                        to_send.push(d);
                    }
                    if proto_frame.key || proto_frame.recovery {
                        answer.store(number.wrapping_add(1), Ordering::Relaxed);
                    }
                    if to_send.is_empty() {
                        took.push(session_now_us().saturating_sub(proto_frame.capture_us).min(u32::MAX as u64) as u32);
                    } else {
                        pending_primary_capture = Some(proto_frame.capture_us);
                        pacer.enqueue_video_frame(to_send, Instant::now());
                    }
                    last[0] = Some((proto_frame, tokio::time::Instant::now() + REPEAT_AFTER, cut));
                    number = number.wrapping_add(1);
                }
            }
        }
        #[allow(unreachable_code)]
        anyhow::Ok(())
    };
    let control = async {
        while let Some(m) = read_message(&mut recv).await? {
            match m {
                Message::Keyframe => {
                    let _ = calls.send(Call::Keyframe);
                }
                Message::Lost { first, last, epoch: of } => {
                    // About a picture that has since been replaced: its frame numbers mean
                    // nothing now.
                    if of.is_some_and(|e| e != now()) {
                        continue;
                    }
                    // Said before the last keyframe or recovery point could have reached the
                    // client: that frame is the answer, and a second one would only add a burst.
                    let answered = answer.load(std::sync::atomic::Ordering::Relaxed);
                    if answered == 0 || last >= answered - 1 {
                        let _ = calls.send(Call::Lost(first, last));
                    }
                }
                Message::Features { features } => {
                    wan_caps.lock().unwrap().set_explicit(&features, parity);
                }
                Message::Ping { id, client_us } => write_message(&mut *send.lock().await, &Message::Pong { id, client_us, host_us: session_now_us() }).await?,
                m @ (Message::OutputVolume { .. } | Message::Sound { .. } | Message::Mic { .. } | Message::Camera { .. } | Message::Configure { .. } | Message::Clipboard { .. } | Message::FileResult { .. } | Message::Display { .. } | Message::DisplayKeyframe { .. }) => {
                    // What the device isn't allowed is dropped here, whatever it was told.
                    if message_allowed(&m, &gate.get()) {
                        if let Message::Configure { gaming: Some(on), .. } = &m {
                            gaming_mode.store(*on, Ordering::Relaxed);
                            wan_caps.lock().unwrap().mark_wan_client(parity);
                        }
                        gate.state.message(calls, m);
                    }
                }
                _ => {}
            }
        }
        anyhow::Ok(())
    };
    let cursor = async {
        // The shape goes on the control stream (it must arrive); cursor position, sound, and
        // rumble go through the unified datagram pacer's urgent lane.
        let mut positions = crate::cursor_feedback::Sender::new(cursor_epoch.is_some());
        let mut open = true;
        loop {
            let repeat_due = positions.next_repeat_at().map(tokio::time::Instant::from_std);
            if !open && repeat_due.is_none() {
                std::future::pending::<()>().await;
            }
            tokio::select! {
                biased;
                c = cursor_rx.recv(), if open => match c {
                    Some(CursorMsg::Shape(s)) => {
                        let m = Message::Cursor { width: s.width, height: s.height, hot_x: s.hot_x, hot_y: s.hot_y, rgba: encode_bytes(&s.rgba) };
                        lead.cursor_shape(&m);
                        write_message(&mut *send.lock().await, &m).await?;
                    }
                    Some(CursorMsg::MotionRefused) => {
                        let snap = telemetry.snapshot();
                        let rtt_us = if snap.smoothed_rtt_us > 0 { snap.smoothed_rtt_us } else { snap.min_rtt_us };
                        positions.interrupt_for(Instant::now(), cursor_interrupt_duration(rtt_us));
                    }
                    Some(CursorMsg::At { x, y, visible, motion, sampled_epoch }) => {
                        let epoch = now();
                        // Windows polls again at rest. Discard a queued position
                        // from the previous desktop instead of relabelling it.
                        if sampled_epoch.is_some_and(|sampled| sampled != epoch) { continue; }
                        let at = CursorAt { epoch, visible, x, y };
                        if let Some(w) = positions.sample(at, Instant::now(), motion) {
                            lead.cursor_at(at);
                            let _ = urgent_tx.send(PacerUrgent::Cursor(w));
                        }
                    }
                    Some(CursorMsg::Message(m)) => {
                        if let Message::CursorClick { epoch, .. } = &m {
                            if !click_feedback || !positions.motion_valid(Instant::now())
                                || !gate.get().input || cursor_epoch.as_ref().is_none_or(|e| e.load(Ordering::Acquire) as u16 != *epoch) {
                                continue;
                            }
                            // A receipt must follow its reliable stream announcement.
                            // A subsequent restart can supersede it while it waits.
                            streams_sent.wait_for(|sent| sent.wrapping_sub(*epoch) < 0x8000).await?;
                            if now() != *epoch { continue; }
                        }
                        if matches!(m, Message::SoundFormat { .. }) {
                            lead.sound_format(&m);
                        }
                        write_message(&mut *send.lock().await, &m).await?
                    }
                    Some(CursorMsg::Sound(packet)) => {
                        let _ = urgent_tx.send(PacerUrgent::Sound(packet));
                    }
                    Some(CursorMsg::Rumble(pad, large, small)) => {
                        let _ = urgent_tx.send(PacerUrgent::Rumble(pad, large, small));
                    }
                    Some(CursorMsg::Blob { kind, header, content }) => {
                        tokio::spawn(blob::send(conn.clone(), kind, header, content));
                    }
                    None => open = false,
                },
                _ = sleep_until_opt(repeat_due), if repeat_due.is_some() => {
                    if let Some(w) = positions.poll_repeat(Instant::now()) {
                        let _ = urgent_tx.send(PacerUrgent::Cursor(w));
                    }
                }
            }
        }
        #[allow(unreachable_code)]
        anyhow::Ok(())
    };
    let telemetry_task = async {
        let mut interval = tokio::time::interval(Duration::from_millis(200));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip the immediate zero-delay first tick so handshake/first frames populate metrics.
        interval.tick().await;
        let mut prev_ecn_ce = 0u64;
        let mut prev_loss_events = 0u64;
        let mut prev_packets_sent = 0u64;
        let mut prev_bytes_sent = 0u64;
        let mut last_tick = Instant::now();
        let mut fec_window = FecWindow::default();
        let mut last_rtt_report: Option<(u64, Instant)> = None;
        loop {
            interval.tick().await;
            let elapsed_us = last_tick.elapsed().as_micros().max(1) as u64;
            last_tick = Instant::now();
            let snap = telemetry.snapshot();
            let ecn_ce_delta = snap.ecn_ce_events.saturating_sub(prev_ecn_ce);
            prev_ecn_ce = snap.ecn_ce_events;
            let loss_events_delta = snap.loss_events.saturating_sub(prev_loss_events);
            prev_loss_events = snap.loss_events;
            let sent_now = packets_sent.load(Ordering::Relaxed);
            let packets_sent_delta = sent_now.saturating_sub(prev_packets_sent).min(u32::MAX as u64) as u32;
            prev_packets_sent = sent_now;
            let bytes_now = bytes_sent.load(Ordering::Relaxed);
            let bytes_sent_delta = bytes_now.saturating_sub(prev_bytes_sent);
            prev_bytes_sent = bytes_now;
            let actual_bps = ((u128::from(bytes_sent_delta).saturating_mul(8_000_000))
                / u128::from(elapsed_us))
                .min(u128::from(u64::MAX)) as u64;
            let fb = feedback_acc.lock().unwrap().take();
            let dwell_us = if packets_sent_delta == 0 {
                pacer_dwell_us.store(0, Ordering::Relaxed);
                0
            } else {
                pacer_dwell_us.swap(0, Ordering::Relaxed)
            };

            let (l_ppm, r_ppm) = fec_window.push(
                packets_sent_delta as u64,
                loss_events_delta.saturating_add(fb.lost_delta as u64),
                fb.repaired_delta as u64,
            );
            queuing_delay_us.store(snap.queuing_delay_us, Ordering::Relaxed);
            loss_ppm.store(l_ppm, Ordering::Relaxed);
            repair_ppm.store(r_ppm, Ordering::Relaxed);

            if snap.min_rtt_us > 0 || fb.repaired_delta > 0 || ecn_ce_delta > 0 || dwell_us > 0 {
                let sig = NetworkSignal {
                    min_rtt_us: snap.min_rtt_us,
                    smoothed_rtt_us: snap.smoothed_rtt_us,
                    queuing_delay_us: snap.queuing_delay_us,
                    estimated_bps: snap.estimated_bps,
                    ecn_ce_delta,
                    pacer_dwell_us: dwell_us,
                    fec_repaired_delta: fb.repaired_delta,
                    packets_sent_delta,
                    actual_bps,
                    app_limited: snap.app_limited,
                };
                let _ = calls.send(Call::Network(sig));
            }

            let rtt_us = if snap.smoothed_rtt_us > 0 { snap.smoothed_rtt_us } else { snap.min_rtt_us };
            if rtt_us > 0 {
                let now_inst = Instant::now();
                let should_send = match last_rtt_report {
                    None => true,
                    Some((prev, at)) => {
                        at.elapsed() >= Duration::from_millis(500)
                            || rtt_us.abs_diff(prev).saturating_mul(5) >= prev
                    }
                };
                if should_send {
                    last_rtt_report = Some((rtt_us, now_inst));
                    let _ = calls.send(Call::RttUs(rtt_us));
                }
            }
        }
        #[allow(unreachable_code)]
        anyhow::Ok(())
    };
    // Streams the client opens: its input (the first, which begins with an input event's
    // type) and blobs (which begin with a kind of 0x40 or more). Ended with this session.
    let streams = async {
        let mut readers = tokio::task::JoinSet::new();
        // At most this many pieces of blob content wait for the handler at once.
        let room = Arc::new(tokio::sync::Semaphore::new(32));
        let mut blob_id = 0u32;
        loop {
            while readers.try_join_next().is_some() {}
            let mut stream = conn.accept_uni().await?;
            blob_id = blob_id.wrapping_add(1);
            let (calls, room, id, gate) = (calls.clone(), room.clone(), blob_id, gate.clone());
            let preview = preview.clone();
            let input_dgram = input_dgram.clone();
            // Each stream is read by a task of its own from its very first byte: a stream is
            // announced as soon as a later one carries data, so the input stream can turn up
            // here long before the client has typed anything.
            readers.spawn(async move {
                let mut first = [0u8; 1];
                if stream.read_exact(&mut first).await.is_err() {
                    return;
                }
                if first[0] >= media::BLOB_FIRST {
                    // Only known blob kinds (clipboard, file) are allowed, and only when permitted.
                    let p = gate.get();
                    let allowed = match first[0] {
                        media::BLOB_CLIPBOARD => p.clipboard,
                        media::BLOB_FILE => p.files,
                        _ => false,
                    };
                    if !allowed {
                        let _ = stream.stop(2u32.into());
                        return;
                    }
                    blob::receive(stream, first[0], id, move |event| {
                        let (calls, room) = (calls.clone(), room.clone());
                        async move {
                            let held = room.acquire_owned().await.ok();
                            calls.send(Call::Blob(event, held)).is_ok()
                        }
                    })
                    .await;
                } else {
                    read_input_with_dgram(stream, first[0], &calls, &gate, preview.as_deref(), Some(&input_dgram)).await;
                }
            });
        }
        #[allow(unreachable_code)]
        anyhow::Ok(())
    };
    // Datagrams the client sends: its microphone, camera, low-latency gaming input,
    // and WAN loss/vsync/telemetry feedback.
    let media_in = async {
        let mut camera = Reassembler::of(media::KIND_CAMERA);
        // After a loss, nothing of the camera is handed on until a keyframe.
        let (mut need_key, mut asked) = (true, None::<Instant>);
        let mut last_lost_seq: Option<(u16, u32)> = None;
        loop {
            let d = conn.read_datagram().await?;
            let recv = if d.first() == Some(&media::KIND_INPUT) { gate.state.input_clock.map(|tick| tick()) } else { None };
            match d.first() {
                Some(&media::KIND_MIC) if !gate.get().mic => {}
                Some(&media::KIND_CAMERA) if !gate.get().camera => {}
                Some(&media::KIND_INPUT) if !gate.get().input => {}
                Some(&media::KIND_MIC) => {
                    if let Ok(packet) = Packet::parse(&d) {
                        let _ = calls.send(Call::Mic(packet));
                    }
                }
                Some(&media::KIND_INPUT) => {
                    if d.get(1) == Some(&media::INPUT_SUB_PREVIEW) {
                        if let Some(order) = &preview {
                            let mut rx = order.receiver.lock().unwrap();
                            if gate.get().input {
                                rx.datagram(&d, order.absolute, order.button_at, |event, id| {
                                    let stamp = gate.state.stamp(&event, "preview", id, recv);
                                    if let Some(delivery) = order.delivery(event, id) {
                                        gate.enqueue(calls, delivery, stamp);
                                    }
                                });
                            }
                        }
                    } else if let Ok(dg) = media::InputDatagram::parse(&d) {
                        // Hold `input_dgram` across `gate.enqueue` so a concurrent stream
                        // reader cannot interleave a newer gamepad release ahead of an earlier
                        // datagram in the worker queue.
                        let mut guard = input_dgram.lock().unwrap();
                        let events = guard.apply(dg);
                        for event in events {
                            let stamp = gate.state.stamp(&event, "datagram", 0, recv);
                            gate.enqueue(calls, Delivery::Plain(event), stamp);
                        }
                    }
                }
                Some(&media::KIND_LOST) => {
                    if let Some(lost) = LostDatagram::parse(&d) {
                        wan_caps.lock().unwrap().mark_wan_client(parity);
                        if lost.epoch == now() {
                            let prev_seq = last_lost_seq.filter(|(e, _)| *e == lost.epoch).map(|(_, s)| s);
                            if media::seq_is_newer(lost.seq, prev_seq) {
                                last_lost_seq = Some((lost.epoch, lost.seq));
                                let answered = answer.load(Ordering::Relaxed);
                                if answered == 0 || lost.last >= answered - 1 {
                                    let _ = calls.send(Call::Lost(lost.first, lost.last));
                                }
                            }
                        }
                    }
                }
                Some(&media::KIND_VSYNC) => {
                    if let Some(phase) = VsyncDatagram::parse(&d) {
                        wan_caps.lock().unwrap().mark_wan_client(parity);
                        *latest_vsync.lock().unwrap() = Some(phase);
                        let _ = calls.send(Call::VsyncPhase(phase));
                    }
                }
                Some(&media::KIND_FEEDBACK) => {
                    if let Some(fb) = FeedbackDatagram::parse(&d) {
                        wan_caps.lock().unwrap().mark_wan_client(parity);
                        feedback_acc.lock().unwrap().add(fb);
                    }
                }
                Some(&media::KIND_NACK) => {
                    if let Some(nack) = NackDatagram::parse(&d) {
                        wan_caps.lock().unwrap().mark_frag_nack(parity);
                        if nack.epoch == now() {
                            let resent = frag_ring.lock().unwrap().answer_nack(
                                nack.epoch,
                                nack.frame,
                                nack.base_index,
                                nack.missing_mask,
                                Instant::now(),
                            );
                            if !resent.is_empty() {
                                let _ = urgent_tx.send(PacerUrgent::NackResend(resent));
                            }
                        }
                    }
                }
                Some(&media::KIND_CAMERA) => {
                    // The camera switched on again counts as a new epoch, from frame 0.
                    if let Ok((f, _)) = remoteman_proto::video::Fragment::parse_as(media::KIND_CAMERA, &d) {
                        if f.epoch != camera.epoch() {
                            camera.reset(f.epoch);
                            need_key = true;
                        }
                    }
                    let Ok(Some(frame)) = camera.push(&d) else { continue };
                    if camera.take_lost().is_some() {
                        need_key = true;
                    }
                    if need_key && !frame.key {
                        if asked.is_none_or(|t| t.elapsed() > Duration::from_millis(250)) {
                            asked = Some(Instant::now());
                            write_message(&mut *send.lock().await, &Message::CameraKeyframe).await?;
                        }
                        continue;
                    }
                    need_key = false;
                    let _ = calls.send(Call::Camera(frame));
                }
                _ => {}
            }
        }
        #[allow(unreachable_code)]
        anyhow::Ok(())
    };
    let result = tokio::select! {
        r = pacer_task => r.context("video"),
        r = control => r.context("control"),
        r = cursor => r.context("cursor"),
        r = telemetry_task => r.context("telemetry"),
        r = streams => r.context("streams"),
        r = media_in => r.context("microphone and camera"),
        _ = conn.closed() => Ok(()),
    };
    // The client leaving ends whichever part was waiting on it; that isn't a failure.
    if conn.close_reason().is_some() { Ok(true) } else { result.map(|()| true).map_err(yes) }
}

/// Hand on every whole event at the front of `buf` and take them out of it. An event that is
/// whole but can't be read (a button this version doesn't know, text that isn't UTF-8) is
/// stepped over: ending here would leave the client with a picture and no input for the rest
/// of its session, and nothing to tell it so. Only a type this version doesn't know at all
/// ends the input, since there is no telling where its event stops (docs/PROTOCOL.md, "Input").
fn take_events(buf: &mut Vec<u8>, mut sink: impl FnMut(Option<Event>)) -> Result<()> {
    let mut at = 0;
    let result = loop {
        match Event::parse(&buf[at..]) {
            Ok(Some((event, used))) => {
                at += used;
                sink(Some(event));
            }
            Ok(None) => break Ok(()),
            Err(e) => match Event::length(&buf[at..]) {
                Some(n) if buf.len() - at >= n => {
                    at += n;
                    sink(None);
                }
                _ => break Err(e.into()),
            },
        }
    };
    buf.drain(..at);
    result
}

const GAMEPAD_GUARD_WINDOW: Duration = Duration::from_millis(250);
const MAX_GAMEPAD_EDGE_HISTORY: usize = 32;

/// Reconstructs ordered `Event`s from unreliable client-to-host `InputDatagram`s, and coordinates
/// with the reliable input stream so stale retransmitted `Event::Gamepad` records can never
/// overwrite newer gamepad state already delivered over low-latency datagrams.
#[derive(Default)]
struct InputDatagramReceiver {
    pointer: [Option<(u32, i64, i64)>; 2],
    last_display: Option<u8>,
    gamepad_seq: [Option<u32>; 4],
    /// FIFO of discrete `(clean_flags, buttons, delivered_at)` edges applied from datagrams
    /// carrying `FLAG_BUTTON_EDGE`, used to deduplicate matching reliable-stream fallbacks and
    /// suppress stale retransmitted stream records.
    gamepad_edges: [VecDeque<(u8, u16, Instant)>; 4],
    /// FIFO of discrete `(clean_flags, buttons, delivered_at)` edges already delivered via the
    /// reliable stream ahead of their button-edge datagram, preventing late datagrams from
    /// polluting `gamepad_edges` or reverting newer rescued stream transitions.
    gamepad_stream_recent: [VecDeque<(u8, u16, Instant)>; 4],
    /// Most recent `(clean_flags, buttons, delivered_at)` delivered via any gamepad datagram.
    gamepad_last_dgram: [Option<(u8, u16, Instant)>; 4],
}

impl InputDatagramReceiver {
    fn expire_gamepad_queue(q: &mut VecDeque<(u8, u16, Instant)>, now: Instant) {
        while q.front().is_some_and(|(_, _, at)| now.saturating_duration_since(*at) > GAMEPAD_GUARD_WINDOW) {
            q.pop_front();
        }
    }

    fn apply(&mut self, dg: media::InputDatagram) -> Vec<Event> {
        self.apply_at(dg, Instant::now())
    }

    fn apply_at(&mut self, dg: media::InputDatagram, now: Instant) -> Vec<Event> {
        let mut out = Vec::new();
        match dg {
            media::InputDatagram::PointerBy { display, seq, cum_dx_q8, cum_dy_q8 } => {
                let Some(slot) = self.pointer.get_mut(display as usize) else { return out };
                let (dx_q8, dy_q8) = match *slot {
                    None => {
                        *slot = Some((seq, cum_dx_q8, cum_dy_q8));
                        (cum_dx_q8, cum_dy_q8)
                    }
                    Some((last_seq, last_dx, last_dy)) => {
                        if !media::seq_is_newer(seq, Some(last_seq)) {
                            return out;
                        }
                        *slot = Some((seq, cum_dx_q8, cum_dy_q8));
                        (cum_dx_q8.wrapping_sub(last_dx), cum_dy_q8.wrapping_sub(last_dy))
                    }
                };
                if dx_q8 != 0 || dy_q8 != 0 {
                    if self.last_display != Some(display) && (display != 0 || self.last_display.is_some()) {
                        out.push(Event::Display(display));
                    }
                    self.last_display = Some(display);
                    out.push(Event::PointerBy { dx: dx_q8 as f32 / 256.0, dy: dy_q8 as f32 / 256.0 });
                }
            }
            media::InputDatagram::Gamepad { pad, flags, seq, buttons, .. } => {
                let idx = pad as usize;
                let Some(slot) = self.gamepad_seq.get_mut(idx) else { return out };
                if !media::seq_is_newer(seq, *slot) {
                    return out;
                }
                *slot = Some(seq);
                let clean_flags = flags & !media::FLAG_BUTTON_EDGE;
                let edges = &mut self.gamepad_edges[idx];
                let recent = &mut self.gamepad_stream_recent[idx];
                Self::expire_gamepad_queue(edges, now);
                Self::expire_gamepad_queue(recent, now);

                if flags & media::FLAG_BUTTON_EDGE != 0 {
                    if let Some(pos) = recent.iter().position(|&(f, b, _)| f == clean_flags && b == buttons) {
                        // The reliable stream beat this button-edge datagram: consume through
                        // the matching entry without polluting `gamepad_edges` or reverting
                        // any newer stream edge already delivered after it.
                        recent.drain(..=pos);
                        if recent.is_empty() {
                            self.gamepad_last_dgram[idx] = Some((clean_flags, buttons, now));
                        }
                        return out;
                    }
                    recent.clear();
                    self.gamepad_last_dgram[idx] = Some((clean_flags, buttons, now));
                    if edges.len() >= MAX_GAMEPAD_EDGE_HISTORY {
                        edges.pop_front();
                    }
                    edges.push_back((clean_flags, buttons, now));
                } else {
                    // Analog-only update: do not let an older in-flight analog datagram revert
                    // a newer discrete button edge rescued on the reliable stream.
                    if let Some(&(rf, rb, _)) = recent.back() {
                        if rf != clean_flags || rb != buttons {
                            return out;
                        }
                        recent.clear();
                    }
                    self.gamepad_last_dgram[idx] = Some((clean_flags, buttons, now));
                }
                if let Some(ev) = dg.to_gamepad_event() {
                    out.push(ev);
                }
            }
        }
        out
    }

    /// Returns `true` if a reliable-stream `Event::Gamepad` should be forwarded to the host,
    /// or `false` if a newer or matching datagram state already superseded it within the guard
    /// window. Non-gamepad events always return `true`.
    fn allow_stream_gamepad(&mut self, event: &Event, now: Instant) -> bool {
        let Event::Gamepad { pad, flags, buttons, .. } = *event else {
            return true;
        };
        let idx = pad as usize;
        if idx >= self.gamepad_edges.len() {
            return true;
        }
        let clean_flags = flags & !media::FLAG_BUTTON_EDGE;
        let edges = &mut self.gamepad_edges[idx];
        let recent = &mut self.gamepad_stream_recent[idx];
        Self::expire_gamepad_queue(edges, now);
        Self::expire_gamepad_queue(recent, now);

        if !edges.is_empty() {
            // Strict FIFO head match: this stream record is the reliable fallback for the
            // oldest already-applied button-edge datagram. Consume it and suppress replay.
            if edges.front().is_some_and(|&(f, b, _)| f == clean_flags && b == buttons) {
                edges.pop_front();
                return false;
            }
            // If the live pad is still connected and this reliable-stream record is a disconnect
            // (`GAMEPAD_FLAG_CONNECTED == 0`), its unplug datagram was dropped: let it through so
            // unplugs are never lost even when earlier button-edge datagrams had no stream copy.
            let live_connected = self.gamepad_last_dgram[idx]
                .is_some_and(|(df, _, _)| df & media::GAMEPAD_FLAG_CONNECTED != 0);
            if live_connected && (clean_flags & media::GAMEPAD_FLAG_CONNECTED == 0) {
                edges.clear();
                self.gamepad_last_dgram[idx] = None;
                if recent.len() >= MAX_GAMEPAD_EDGE_HISTORY {
                    recent.pop_front();
                }
                recent.push_back((clean_flags, buttons, now));
                return true;
            }
            // Otherwise a newer button-edge datagram already advanced this pad past an earlier
            // dropped datagram's stream record — suppress the superseded pre-edge state without
            // consuming the newer datagram edge(s) still waiting in `edges`.
            return false;
        }
        // No pending button-edge datagrams: suppress only if an analog datagram already delivered
        // this exact `(flags, buttons)` state within the guard window (prevents a delayed stream
        // copy from snapping live analog sticks back to an older value, while letting rescued
        // dropped button presses/releases and legacy discrete edges through immediately).
        if let Some((df, db, at)) = self.gamepad_last_dgram[idx] {
            if now.saturating_duration_since(at) <= GAMEPAD_GUARD_WINDOW {
                if df == clean_flags && db == buttons {
                    return false;
                }
                self.gamepad_last_dgram[idx] = None;
            } else {
                self.gamepad_last_dgram[idx] = None;
            }
        }
        if recent.len() >= MAX_GAMEPAD_EDGE_HISTORY {
            recent.pop_front();
        }
        recent.push_back((clean_flags, buttons, now));
        true
    }
}

pub(crate) struct ClickSink {
    probe: bool,
    cursor: tokio::sync::mpsc::WeakUnboundedSender<CursorMsg>,
    motion: Arc<AtomicU64>,
    epoch: Arc<AtomicU32>,
}

pub(crate) struct OrderedInput {
    receiver: Mutex<input_preview::Receiver>,
    motion: Option<Arc<AtomicU64>>,
    absolute: bool,
    button_at: bool,
    clicks: Option<Arc<ClickSink>>,
}

// Do not identify keys or buttons, or sample text, touch or game controller input.
// Only the winning transport copy reaches this point.
impl State {
    fn stamp(&self, event: &Event, route: &'static str, seq: u64, recv: Option<i64>) -> Option<InputStamp> {
        let recv = recv?;
        let kind = match event {
            Event::PointerBy { .. } => "rel",
            Event::PointerTo { .. } => "abs",
            Event::Button { down: true, .. } | Event::ButtonAt { down: true, .. } => "button_down",
            Event::Button { down: false, .. } | Event::ButtonAt { down: false, .. } => "button_up",
            Event::Key { down: true, .. } => "key_down",
            Event::Key { down: false, .. } => "key_up",
            // Preserve the usual timing CSV. A supervised input window also
            // needs to reject wheel deltas queued before local consent.
            Event::Scroll { .. } if self.supervised_input => "scroll",
            _ => return None,
        };
        Some(InputStamp { kind, route, seq, recv, queued: (self.input_clock?)(), dequeued: 0 })
    }
}

impl OrderedInput {
    fn delivery(&self, event: Event, id: u64) -> Option<Delivery> {
        if let Event::ButtonAt { x, y, button, down } = event {
            if !self.button_at || !self.absolute {
                return None;
            }
            return Some(Delivery::ButtonAt {
                x, y, button, down, id, progress: self.motion.clone()?,
                receipt: if down { self.clicks.clone() } else { None },
            });
        }
        let moved = matches!(event, Event::PointerBy { .. }) || (self.absolute && matches!(event, Event::PointerTo { .. }));
        Some(if moved && let Some(progress) = &self.motion {
            Delivery::Motion(event, id, progress.clone())
        } else if let Event::Button { button, down: true } = event && let Some(sink) = &self.clicks {
            Delivery::Click(button, id, sink.clone())
        } else {
            Delivery::Plain(event)
        })
    }
}

pub(crate) async fn read_input(stream: RecvStream, first: u8, calls: &mpsc::Sender<Call>, gate: &Arc<Gate>, preview: Option<&OrderedInput>) {
    read_input_with_dgram(stream, first, calls, gate, preview, None).await;
}

async fn read_input_with_dgram(
    stream: RecvStream,
    first: u8,
    calls: &mpsc::Sender<Call>,
    gate: &Arc<Gate>,
    preview: Option<&OrderedInput>,
    input_dgram: Option<&Mutex<InputDatagramReceiver>>,
) {
    if read_events(stream, first, calls, gate, preview, input_dgram).await.is_err() {
        gate.reader_failed();
    }
}

async fn read_events(
    mut stream: RecvStream,
    first: u8,
    calls: &mpsc::Sender<Call>,
    gate: &Arc<Gate>,
    preview: Option<&OrderedInput>,
    input_dgram: Option<&Mutex<InputDatagramReceiver>>,
) -> Result<()> {
    // `first` was read off the stream to see what it was.
    let mut buf = vec![first];
    let mut chunk = [0u8; 4096];
    while let Some(n) = stream.read(&mut chunk).await? {
        let recv = gate.state.input_clock.map(|tick| tick());
        buf.extend_from_slice(&chunk[..n]);
        let mut gone = false;
        // A view-only device's events (of every kind) are read and thrown away.
        let mut rx = preview.map(|p| (p, p.receiver.lock().unwrap()));
        let input = gate.get().input;
        take_events(&mut buf, |event| {
            if rx.as_mut().is_some_and(|(_, rx)| !rx.stream()) || !input { return; }
            let Some(event) = event else { return };
            let mut dgram_guard = if matches!(event, Event::Gamepad { .. }) {
                let g = input_dgram.map(|lock| lock.lock().unwrap());
                if let Some(mut guard) = g {
                    if !guard.allow_stream_gamepad(&event, Instant::now()) {
                        return;
                    }
                    Some(guard)
                } else {
                    None
                }
            } else {
                None
            };
            let id = rx.as_ref().map_or(0, |(_, rx)| rx.position());
            let stamp = gate.state.stamp(&event, "stream", id, recv);
            let delivery = match &rx {
                Some((order, _)) => order.delivery(event, id),
                None if matches!(event, Event::ButtonAt { .. }) => return,
                None => Some(Delivery::Plain(event)),
            };
            if let Some(delivery) = delivery {
                gone |= !gate.enqueue(calls, delivery, stamp);
            }
            drop(dgram_guard.take());
        })?;
        if gone {
            bail!("the host is shutting down");
        }
    }
    // A supervised device must stop renewing holds as soon as the reliable
    // input stream ends, even if the QUIC connection stays open.
    if gate.state.supervised_input {
        bail!("input stream ended");
    }
    // The input stream closing isn't the session ending: wait for the connection to say so.
    std::future::pending::<()>().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use remoteman_proto::input::Button;

    #[test]
    fn button_at_needs_an_explicit_offer_and_negotiated_absolute_motion() {
        let mut options = HostOptions {
            input_mode: InputMode::Clicks,
            listen: "127.0.0.1:0".parse().unwrap(), state: PathBuf::new(), name: String::new(),
            os: "windows".into(), features: vec!["input".into(), "cursor".into()],
            pair: false, test_drop_one_in: None, wan_relay: None,
        };
        let mut offered = with_parity(options.features.clone());
        offered.push(input_preview::BUTTON_AT.into());
        let check = |options: &HostOptions, absolute, expected| {
            let mut hello = offered.clone();
            assert_eq!(negotiate_button_at(&mut hello, options, absolute), expected);
            assert_eq!(hello.iter().any(|f| f == input_preview::BUTTON_AT), expected);
            assert!(hello.iter().any(|f| f == "input_datagram"));
        };
        check(&options, true, false);
        options.features.push(input_preview::BUTTON_AT.into());
        check(&options, false, false);
        check(&options, true, true);
        options.os = "linux".into();
        check(&options, true, true);
        check(&options, false, false);
    }

    #[test]
    fn skipped_button_at_records_still_take_one_stream_id_each() {
        let mut order = OrderedInput {
            receiver: Mutex::default(), motion: Some(Arc::new(AtomicU64::new(0))),
            absolute: true, button_at: false, clicks: None,
        };
        let press = Event::ButtonAt { x: 0.25, y: 0.5, button: Button::Left, down: true };
        let mut buf = vec![];
        press.write(&mut buf);
        buf[10] = 2;
        press.write(&mut buf);
        Event::PointerTo { x: 0.5, y: 0.25 }.write(&mut buf);
        let mut rx = order.receiver.lock().unwrap();
        let mut deliveries = vec![];
        take_events(&mut buf, |event| {
            assert!(rx.stream());
            deliveries.extend(event.and_then(|e| order.delivery(e, rx.position())));
        }).unwrap();
        assert!(matches!(deliveries.as_slice(), [Delivery::Motion(_, 3, _)]));
        drop(rx);
        order.button_at = true;
        order.absolute = false;
        assert!(order.delivery(press, 4).is_none());
    }

    #[test]
    fn button_at_publishes_one_motion_and_only_acknowledges_a_requested_down() {
        struct Desk {
            link: Link,
            calls: Vec<(bool, Option<bool>)>,
            wakes: Vec<u64>,
        }
        impl HostHandler for Desk {
            fn connected(&mut self, _: &ClientInfo, _: Link) -> Result<Accept, String> { unreachable!() }
            fn keyframe(&mut self) {}
            fn left(&mut self) {}
            fn input(&mut self, _: Event) { panic!("split button delivery") }
            fn button_at(&mut self, x: f32, y: f32, button: Button, down: bool, receipt: Option<bool>) -> Option<ClickSample> {
                assert_eq!((x, y, button), (0.25, 0.5, Button::Right));
                assert_eq!(self.link.cursor_motion(), None);
                self.calls.push((down, receipt));
                Some(ClickSample { before: Some([0.75, 0.5]), after: [x, y] })
            }
            fn pointer_moved(&mut self) {
                self.wakes.push(self.link.cursor_motion().unwrap());
            }
        }
        let (mut link, mut end) = Link::pipe(0);
        let progress = Arc::new(AtomicU64::new(0));
        link.motion = Some(progress.clone());
        let mut order = OrderedInput {
            receiver: Mutex::default(), motion: Some(progress.clone()), absolute: true, button_at: true,
            clicks: Some(Arc::new(ClickSink {
                probe: true, cursor: link.cursor.downgrade(), motion: progress, epoch: Arc::new(AtomicU32::new(7)),
            })),
        };
        let mut desk = Desk { link, calls: vec![], wakes: vec![] };
        for (id, down) in [(1, true), (2, false), (3, true)] {
            if id == 3 { order.clicks = None; }
            let event = Event::ButtonAt { x: 0.25, y: 0.5, button: Button::Right, down };
            order.delivery(event, id).unwrap().dispatch(&mut desk as &mut dyn HostHandler, None, None).unwrap();
        }
        assert_eq!(desk.calls, [(true, Some(true)), (false, None), (true, None)]);
        assert_eq!(desk.wakes, [1, 2, 3]);
        assert!(matches!(end.cursor.try_recv(), Ok(CursorMsg::Message(Message::CursorClick {
            epoch: 7, click: 1, motion: 1, x: 0.25, y: 0.5, before: Some([0.75, 0.5]),
        }))));
        assert!(end.cursor.try_recv().is_err());
    }

    #[test]
    fn absolute_motion_refusal_only_interrupts_numbered_input() {
        let (mut link, mut end) = Link::pipe(0);
        let progress = Arc::new(AtomicU64::new(1));
        link.motion = Some(progress.clone());
        link.motion_refused();
        assert!(end.cursor.try_recv().is_err());
        progress.store(u64::MAX, Ordering::SeqCst);
        link.motion_refused();
        assert!(matches!(end.cursor.try_recv(), Ok(CursorMsg::MotionRefused)));
    }

    #[test]
    fn absolute_motion_requires_opt_in_and_shares_relative_progress() {
        let progress = Arc::new(AtomicU64::new(0));
        let mut order = OrderedInput {
            receiver: Mutex::default(), motion: Some(progress.clone()), absolute: false, button_at: false, clicks: None,
        };
        let absolute = Event::PointerTo { x: 0.25, y: 0.5 };
        assert!(matches!(order.delivery(absolute.clone(), 1), Some(Delivery::Plain(_))));
        assert!(matches!(order.delivery(Event::PointerBy { dx: 1., dy: 0. }, 2),
            Some(Delivery::Motion(_, 2, id)) if Arc::ptr_eq(&id, &progress)));
        order.absolute = true;
        assert!(matches!(order.delivery(absolute.clone(), 3),
            Some(Delivery::Motion(_, 3, id)) if Arc::ptr_eq(&id, &progress)));
        order.motion = None;
        assert!(matches!(order.delivery(absolute, 4), Some(Delivery::Plain(_))));
    }

    #[test]
    fn frame_timing_is_optional_and_matches_the_primary_frame() -> Result<()> {
        use remoteman_proto::video::Fragment;
        use remoteman_transport::{Expect, connect};

        const MODE: Mode = Mode { codec: crate::Codec::Hevc, chroma: crate::Chroma::C420, depth: 8 };
        const FLAGS: [(bool, bool); 3] = [(true, false), (false, true), (false, false)];
        struct Desk;
        impl HostHandler for Desk {
            fn connected(&mut self, _: &ClientInfo, link: Link) -> Result<Accept, String> {
                // Spawn sender thread since Link's primary frame queue holds 1 frame for minimal latency.
                std::thread::spawn(move || {
                    for (i, (key, recovery)) in FLAGS.into_iter().enumerate() {
                        let start = link.now_us();
                        link.send_frame_with_timing(&[i as u8], key, recovery, i as u64, Some(start..link.now_us()));
                    }
                    link.send_frame(b"untimed", false, link.now_us());
                });
                Ok(Accept { mode: MODE, width: 640, height: 480, refresh: 60, colour: "bt709".into(), sdr_white: 0, peak: 0 })
            }
            fn keyframe(&mut self) {}
            fn input(&mut self, _: Event) {}
            fn left(&mut self) {}
        }

        for frame_timing in [false, true] {
            let dir = tempfile::tempdir()?;
            let host = Host::start(HostOptions {
                listen: "127.0.0.1:0".parse()?, state: dir.path().into(), name: "test".into(), os: "test".into(),
                features: vec!["video".into()], pair: true, input_mode: InputMode::Legacy, test_drop_one_in: None, wan_relay: None,
            }, Desk)?;
            host.runtime.as_ref().unwrap().block_on(async {
                let (_endpoint, conn, _) = connect(host.address, &Identity::generate()?, Expect::Anyone).await?;
                let (mut send, _recv) = conn.open_bi().await?;
                write_message(&mut send, &Message::ClientHello {
                    proto: crate::PROTO, name: "viewer".into(), decoders: vec![MODE], cursor: false,
                    display: Display { width: 640, height: 480, scale: 1.0, refresh: 60, placement: Default::default(), hdr: false, headroom: 0.0 },
                    unlock: None, way_in: None, parity: false, frame_timing,
                    input_preview: false, cursor_motion: false, cursor_absolute: false, cursor_click: false, pointer_curve: false,
                }).await?;
                let next = || tokio::time::timeout(Duration::from_secs(2), conn.read_datagram());
                for (i, flags) in FLAGS.into_iter().enumerate() {
                    if frame_timing {
                        let t = FrameTiming::parse(&next().await??)?;
                        assert_eq!((t.epoch, t.number, t.capture_us), (1, i as u32, i as u64));
                    }
                    let (f, _) = Fragment::parse(&next().await??)?;
                    assert_eq!((f.epoch, f.frame, f.capture_us), (1, i as u32, i as u64));
                    assert_eq!((f.key, f.recovery), flags);
                }
                let d = next().await??;
                assert_eq!(Fragment::parse(&d)?.1, b"untimed");
                anyhow::Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn input_datagram_recovers_dropped_pointer_by_and_ignores_stale() {
        let mut rx = InputDatagramReceiver::default();
        // First datagram: +10.5 px
        let e1 = rx.apply(media::InputDatagram::PointerBy { display: 0, seq: 1, cum_dx_q8: 10 * 256 + 128, cum_dy_q8: -256 });
        assert_eq!(e1, vec![Event::PointerBy { dx: 10.5, dy: -1.0 }]);
        // seq 2 was dropped on Wi-Fi (+5.0 px); seq 3 arrives with cumulative +20.5 px (+10.0 from seq 1)
        let e3 = rx.apply(media::InputDatagram::PointerBy { display: 0, seq: 3, cum_dx_q8: 20 * 256 + 128, cum_dy_q8: 0 });
        assert_eq!(e3, vec![Event::PointerBy { dx: 10.0, dy: 1.0 }]);
        // Late/out-of-order seq 2 is ignored without disturbing total distance
        let e2 = rx.apply(media::InputDatagram::PointerBy { display: 0, seq: 2, cum_dx_q8: 15 * 256 + 128, cum_dy_q8: -128 });
        assert!(e2.is_empty());
        // Gamepad stale datagram is ignored; newer is delivered
        let g2 = rx.apply(media::InputDatagram::Gamepad { pad: 0, flags: 1, seq: 2, buttons: 0, left_trigger: 0.0, right_trigger: 0.5, left_x: 0.25, left_y: 0.0, right_x: 0.0, right_y: 0.0 });
        assert_eq!(g2.len(), 1);
        let g1 = rx.apply(media::InputDatagram::Gamepad { pad: 0, flags: 1, seq: 1, buttons: 0, left_trigger: 0.0, right_trigger: 0.1, left_x: 0.1, left_y: 0.0, right_x: 0.0, right_y: 0.0 });
        assert!(g1.is_empty());
    }

    #[test]
    fn input_goes_on_after_an_event_that_cannot_be_read() {
        let mut buf = Vec::new();
        Event::Key { usage: 4, down: true }.write(&mut buf);
        buf.extend_from_slice(&[3, 9, 1]); // a button this version doesn't know
        buf.extend_from_slice(&[7, 2, 0, 0xff, 0xfe]); // text that isn't UTF-8
        buf.extend_from_slice(&[6, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0]); // a touch phase it doesn't know
        Event::Button { button: Button::Left, down: true }.write(&mut buf);
        buf.extend_from_slice(&[5, 4]); // half a key
        let mut got = Vec::new();
        take_events(&mut buf, |e| got.extend(e)).expect("input ended at an event that could have been stepped over");
        assert_eq!(got, [Event::Key { usage: 4, down: true }, Event::Button { button: Button::Left, down: true }]);
        assert_eq!(buf, [5, 4]);
        // A type nobody knows still ends it: its length can't be known.
        let mut buf = vec![99, 1, 2];
        assert!(take_events(&mut buf, |_| ()).is_err());
    }

    /// The fingerprint is made once and then read back: the same however often it is asked,
    /// and the SHA-256 of the certificate kept where the host keeps it.
    #[test]
    fn fingerprint_is_made_once_and_kept() {
        let state = std::env::temp_dir().join(format!("rm-host-fingerprint-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        let first = fingerprint(&state).unwrap();
        let again = fingerprint(&state).unwrap();
        assert_eq!(first, again);
        assert_eq!(first.len(), 64);
        assert!(first.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        let cert = std::fs::read(state.join("host").join("cert.der")).unwrap();
        assert_eq!(first, remoteman_transport::fingerprint(&cert));
        std::fs::remove_dir_all(&state).unwrap();
    }

    #[test]
    fn gamepad_stream_datagram_race_dedups_and_blocks_stale_reverts() {
        let mut rx = InputDatagramReceiver::default();
        let t0 = Instant::now();
        let pad_ev = |buttons: u16, lx: f32| Event::Gamepad {
            pad: 0,
            flags: media::GAMEPAD_FLAG_CONNECTED,
            buttons,
            left_trigger: 0.0,
            right_trigger: 0.0,
            left_x: lx,
            left_y: 0.0,
            right_x: 0.0,
            right_y: 0.0,
        };

        // 1. Button-edge press datagram arrives with FLAG_BUTTON_EDGE: applied with flag stripped.
        let dg_press = media::InputDatagram::from_gamepad_event(&pad_ev(0x1000, 0.25), 10, true).unwrap();
        let out = rx.apply_at(dg_press, t0);
        assert_eq!(out, vec![pad_ev(0x1000, 0.25)]);
        // Duplicate seq ignored.
        assert!(rx.apply_at(dg_press, t0 + Duration::from_millis(2)).is_empty());

        // 2. Button-edge release datagram arrives before delayed stream press fallback.
        let dg_release = media::InputDatagram::from_gamepad_event(&pad_ev(0x0000, 0.8), 11, true).unwrap();
        assert_eq!(rx.apply_at(dg_release, t0 + Duration::from_millis(30)), vec![pad_ev(0x0000, 0.8)]);

        // Stale delayed stream press and matching stream release are both suppressed.
        assert!(!rx.allow_stream_gamepad(&pad_ev(0x1000, 0.25), t0 + Duration::from_millis(50)));
        assert!(!rx.allow_stream_gamepad(&pad_ev(0x0000, 0.8), t0 + Duration::from_millis(55)));

        // 3. Dropped button-edge datagram (seq 12 lost): stream fallback arrives with empty edge queue -> delivered!
        assert!(rx.allow_stream_gamepad(&pad_ev(0x2000, 0.0), t0 + Duration::from_millis(70)));

        // 4. Legacy analog-only datagram (no FLAG_BUTTON_EDGE) followed by stale stream with same buttons is suppressed,
        //    while a genuinely new discrete button release on the stream is delivered!
        let dg_analog = media::InputDatagram::from_gamepad_event(&pad_ev(0x2000, 0.9), 13, false).unwrap();
        assert_eq!(rx.apply_at(dg_analog, t0 + Duration::from_millis(80)), vec![pad_ev(0x2000, 0.9)]);
        assert!(!rx.allow_stream_gamepad(&pad_ev(0x2000, 0.0), t0 + Duration::from_millis(90)));
        assert!(rx.allow_stream_gamepad(&pad_ev(0x0000, 0.0), t0 + Duration::from_millis(95)));

        // 5. Button-edge datagram (no stream copy) followed by dropped unplug datagram: reliable
        //    stream unplug still gets through immediately, and a stale plug after a separate
        //    unplug datagram is dropped.
        let dg_btn = media::InputDatagram::from_gamepad_event(&pad_ev(0x4000, 0.0), 14, true).unwrap();
        assert_eq!(rx.apply_at(dg_btn, t0 + Duration::from_millis(100)), vec![pad_ev(0x4000, 0.0)]);
        let unplug = Event::Gamepad { pad: 0, flags: 0, buttons: 0, left_trigger: 0.0, right_trigger: 0.0, left_x: 0.0, left_y: 0.0, right_x: 0.0, right_y: 0.0 };
        assert!(rx.allow_stream_gamepad(&unplug, t0 + Duration::from_millis(110)));

        let mut rx2 = InputDatagramReceiver::default();
        let dg_unplug = media::InputDatagram::from_gamepad_event(&unplug, 15, true).unwrap();
        assert_eq!(rx2.apply_at(dg_unplug, t0 + Duration::from_millis(120)), vec![unplug.clone()]);
        assert!(!rx2.allow_stream_gamepad(&pad_ev(0x0000, 0.0), t0 + Duration::from_millis(125)));
        assert!(!rx2.allow_stream_gamepad(&unplug, t0 + Duration::from_millis(130)));

        // 6. Dropped datagram button release rescued cleanly by reliable stream (no stuck button),
        //    including when stream press beat datagram press, and double-tap without flutter!
        let mut rx3 = InputDatagramReceiver::default();
        // (a) Press DG arrives -> Release DG drops -> Stream Press deduped -> Stream Release rescued!
        let p_a = pad_ev(0x1000, 0.0);
        let r_0 = pad_ev(0x0000, 0.0);
        let dg_p_a = media::InputDatagram::from_gamepad_event(&p_a, 1, true).unwrap();
        assert_eq!(rx3.apply_at(dg_p_a, t0), vec![p_a.clone()]);
        assert!(!rx3.allow_stream_gamepad(&p_a, t0 + Duration::from_millis(20)));
        assert!(rx3.allow_stream_gamepad(&r_0, t0 + Duration::from_millis(25)));

        // (b) Stream Press beats Press DG -> late Press DG deduped (does NOT pollute edges) ->
        //     Release DG drops -> Stream Release rescued!
        let mut rx4 = InputDatagramReceiver::default();
        assert!(rx4.allow_stream_gamepad(&p_a, t0));
        assert!(rx4.apply_at(dg_p_a, t0 + Duration::from_millis(2)).is_empty());
        assert!(rx4.allow_stream_gamepad(&r_0, t0 + Duration::from_millis(30)));

        // (c) Delayed old stream press whose DG dropped does NOT overwrite a newer DG release;
        //     double-tap A->0->A->0 with DG(E1=A) and DG(E4=0) dropped rescues E4=0 with no flutter!
        let mut rx5 = InputDatagramReceiver::default();
        let dg_e2_0 = media::InputDatagram::from_gamepad_event(&r_0, 2, true).unwrap();
        let dg_e3_a = media::InputDatagram::from_gamepad_event(&p_a, 3, true).unwrap();
        assert_eq!(rx5.apply_at(dg_e2_0, t0), vec![r_0.clone()]);
        assert_eq!(rx5.apply_at(dg_e3_a, t0 + Duration::from_millis(10)), vec![p_a.clone()]);
        assert!(!rx5.allow_stream_gamepad(&p_a, t0 + Duration::from_millis(20))); // E1 suppressed!
        assert!(!rx5.allow_stream_gamepad(&r_0, t0 + Duration::from_millis(21))); // E2 matches head
        assert!(!rx5.allow_stream_gamepad(&p_a, t0 + Duration::from_millis(22))); // E3 matches head
        assert!(rx5.allow_stream_gamepad(&r_0, t0 + Duration::from_millis(23)));  // E4 rescued!
    }

    #[test]
    fn client_wan_caps_never_enables_sound_red_implicitly() {
        let mut caps = ClientWanCaps::default();
        caps.mark_wan_client(true);
        assert!(caps.fec_interleaved);
        assert!(!caps.sound_red, "mark_wan_client must never implicitly enable CAP_SOUND_RED");

        caps.set_explicit(&[CAP_FEC_INTERLEAVED.into(), CAP_LOST_DGRAM.into()], true);
        assert!(caps.fec_interleaved);
        assert!(!caps.sound_red);

        caps.set_explicit(&[CAP_FEC_INTERLEAVED.into(), CAP_SOUND_RED.into(), CAP_FRAG_NACK.into()], true);
        assert!(caps.sound_red);
        assert!(caps.frag_nack);

        let mut implicit = ClientWanCaps::default();
        assert!(!implicit.frag_nack);
        implicit.mark_frag_nack(true);
        assert!(implicit.frag_nack);
        assert!(implicit.fec_interleaved);
        assert!(!implicit.sound_red);
    }

    #[test]
    fn relayed_peer_addr_distinguishes_synthetic_relay_from_direct_peers() {
        let synthetic: SocketAddr = "[fd00:726d::1]:7791".parse().unwrap();
        let synthetic_zero: SocketAddr = "[fd00:726d::]:7791".parse().unwrap();
        let synthetic_wrong_port: SocketAddr = "[fd00:726d::1]:7792".parse().unwrap();
        let direct_lan: SocketAddr = "192.168.1.50:54321".parse().unwrap();
        let direct_wan: SocketAddr = "203.0.113.10:41234".parse().unwrap();
        let tailnet_v4: SocketAddr = "100.80.1.2:41234".parse().unwrap();
        let tailnet_v6: SocketAddr = "[fd7a:115c:a1e0::1]:41234".parse().unwrap();

        assert!(is_relayed_peer_addr(synthetic, true));
        assert!(!is_relayed_peer_addr(synthetic, false));
        assert!(!is_relayed_peer_addr(synthetic_zero, true));
        assert!(!is_relayed_peer_addr(synthetic_wrong_port, true));
        assert!(!is_relayed_peer_addr(direct_lan, true));
        assert!(!is_relayed_peer_addr(direct_wan, true));
        assert!(!is_relayed_peer_addr(tailnet_v4, true));
        assert!(!is_relayed_peer_addr(tailnet_v6, true));
    }

    #[test]
    fn send_features_preserves_wan_caps_cursor_absolute_and_pointer_curve() -> Result<()> {
        use remoteman_transport::{Expect, connect};

        const MODE: Mode = Mode { codec: crate::Codec::Hevc, chroma: crate::Chroma::C420, depth: 8 };
        struct Desk;
        impl HostHandler for Desk {
            fn connected(&mut self, _: &ClientInfo, _: Link) -> Result<Accept, String> {
                Ok(Accept { mode: MODE, width: 640, height: 480, refresh: 60, colour: "bt709".into(), sdr_white: 0, peak: 0 })
            }
            fn keyframe(&mut self) {}
            fn input(&mut self, _: Event) {}
            fn left(&mut self) {}
        }

        let dir = tempfile::tempdir()?;
        let host = Host::start(
            HostOptions {
                listen: "127.0.0.1:0".parse()?,
                state: dir.path().into(),
                name: "caps-host".into(),
                os: "linux".into(),
                features: vec!["video".into(), "input".into(), "cursor".into(), "sound".into(), "clipboard".into()],
                pair: true,
                input_mode: InputMode::Clicks,
                test_drop_one_in: None,
                wan_relay: None,
            },
            Desk,
        )?;

        host.runtime.as_ref().unwrap().block_on(async {
            let client_id = Identity::generate()?;
            let client_fp = client_id.fingerprint.clone();
            let (_ep, conn, _) = connect(host.address, &client_id, Expect::Anyone).await?;
            let (mut send, mut recv) = conn.open_bi().await?;
            write_message(&mut send, &Message::ClientHello {
                proto: crate::PROTO,
                name: "viewer".into(),
                decoders: vec![MODE],
                cursor: true,
                display: Display { width: 640, height: 480, scale: 1.0, refresh: 60, placement: Default::default(), hdr: false, headroom: 0.0 },
                unlock: None,
                way_in: None,
                parity: true,
                frame_timing: false,
                input_preview: true,
                cursor_motion: true,
                cursor_absolute: true,
                cursor_click: true,
                pointer_curve: true,
            }).await?;
            let Message::HostHello { .. } = read_message(&mut recv).await?.context("HostHello")? else {
                bail!("expected HostHello");
            };
            let _stream = read_message(&mut recv).await?.context("Stream")?;

            // Mid-session set_features() must preserve CAP_*, CURSOR_ABSOLUTE, POINTER_CURVE!
            host.set_features(vec!["video".into(), "input".into(), "cursor".into(), "sound".into()]);
            let Message::Features { features } = read_message(&mut recv).await?.context("Features 1")? else {
                bail!("expected Message::Features after set_features");
            };
            for expected in [
                CAP_FEC_INTERLEAVED,
                CAP_LOST_DGRAM,
                CAP_VSYNC_PHASE,
                CAP_WAN_FEEDBACK,
                CAP_GAMING_HINT,
                CAP_FRAG_NACK,
                CAP_SOUND_RED,
                input_preview::CURSOR_ABSOLUTE,
                input_preview::POINTER_CURVE,
            ] {
                assert!(features.iter().any(|f| f == expected), "set_features wiped {expected}: {features:?}");
            }

            // Revoking sound permission mid-session must strip CAP_SOUND_RED while keeping the rest!
            host.set_permissions(&client_fp, Permissions { sound: false, ..Permissions::default() })?;
            let Message::Features { features } = read_message(&mut recv).await?.context("Features 2")? else {
                bail!("expected Message::Features after set_permissions");
            };
            assert!(!features.iter().any(|f| f == CAP_SOUND_RED), "CAP_SOUND_RED must be gated on perms.sound: {features:?}");
            for expected in [
                CAP_FEC_INTERLEAVED,
                CAP_LOST_DGRAM,
                CAP_VSYNC_PHASE,
                CAP_WAN_FEEDBACK,
                CAP_GAMING_HINT,
                CAP_FRAG_NACK,
                input_preview::CURSOR_ABSOLUTE,
                input_preview::POINTER_CURVE,
            ] {
                assert!(features.iter().any(|f| f == expected), "set_permissions wiped {expected}: {features:?}");
            }
            anyhow::Ok(())
        })?;
        host.stop();
        Ok(())
    }

    #[test]
    fn sound_red_and_repeat_gate_and_cursor_interrupt_scaling() {
        let mut prev = None;
        let p0 = Packet { kind: media::KIND_SOUND, start: true, seq: 1, time_us: 1000, data: vec![1, 2, 3, 4] };
        let p1 = Packet { kind: media::KIND_SOUND, start: false, seq: 2, time_us: 21_000, data: vec![5, 6, 7] };
        let p2_start = Packet { kind: media::KIND_SOUND, start: true, seq: 3, time_us: 41_000, data: vec![8, 9] };

        // Clean LAN: no RED even when capability is negotiated.
        let (plain0, cli0) = encode_sound_datagram(p0.clone(), &mut prev, true, 1_000, 0, 0, 1156);
        assert_eq!(plain0, cli0);
        let (_, cli1_lan) = encode_sound_datagram(p1.clone(), &mut prev, true, 1_000, 0, 0, 1156);
        assert_eq!(Packet::parse_with_flags(&cli1_lan).unwrap().1 & media::FLAG_RED, 0);

        // WAN (min_rtt >= 6 ms): packs previous Opus packet into FLAG_RED, resets on start=true.
        prev = None;
        let (_, first_wan) = encode_sound_datagram(p0, &mut prev, true, 25_000, 0, 0, 1156);
        assert_eq!(Packet::parse_with_flags(&first_wan).unwrap().1, media::FLAG_START);
        let (plain1, red1) = encode_sound_datagram(p1, &mut prev, true, 25_000, 0, 0, 1156);
        let (parsed, flags) = Packet::parse_with_flags(&red1).unwrap();
        assert_eq!(flags & media::FLAG_RED, media::FLAG_RED);
        assert_eq!(Packet::unpack_red(&parsed.data), Some((&[1u8, 2, 3, 4][..], &[5u8, 6, 7][..])));
        assert_eq!(Packet::parse_with_flags(&plain1).unwrap().1 & media::FLAG_RED, 0);
        // start == true clears predecessor so stale pre-silence packet is not attached.
        let (_, after_silence) = encode_sound_datagram(p2_start, &mut prev, true, 25_000, 0, 0, 1156);
        let (p_sil, f_sil) = Packet::parse_with_flags(&after_silence).unwrap();
        assert_eq!(f_sil, media::FLAG_START);
        assert_eq!(p_sil.data, vec![8, 9]);

        // Oversized packet exceeds min(1100, max - 16) cap -> falls back to plain.
        let huge = Packet { kind: media::KIND_SOUND, start: false, seq: 4, time_us: 61_000, data: vec![0xAB; 1099] };
        let (_, huge_wire) = encode_sound_datagram(huge, &mut prev, true, 25_000, 0, 0, 1156);
        assert_eq!(Packet::parse_with_flags(&huge_wire).unwrap().1 & media::FLAG_RED, 0);

        // REPEAT_AFTER gate.
        assert!(!should_repeat_frame(true, 100, 20_000_000, 60));
        assert!(should_repeat_frame(false, 64_000, 0, 60));
        assert!(!should_repeat_frame(false, 64_001, 0, 60));
        assert!(should_repeat_frame(false, 80_000, 20_000_000, 60)); // target_frame=41666, 2x=83332
        assert!(!should_repeat_frame(false, 100_000, 20_000_000, 60));

        // Cursor interrupt RTT scaling: clamp(3 * rtt + 60ms, 100ms, 500ms).
        assert_eq!(cursor_interrupt_duration(1_000), Duration::from_millis(100));
        assert_eq!(cursor_interrupt_duration(30_000), Duration::from_millis(150));
        assert_eq!(cursor_interrupt_duration(100_000), Duration::from_millis(360));
        assert_eq!(cursor_interrupt_duration(250_000), Duration::from_millis(500));
    }

    #[test]
    fn host_advertises_wan_caps_and_handles_lost_vsync_feedback_gaming_and_rumble_stop() -> Result<()> {
        use remoteman_transport::{Expect, connect};

        const MODE: Mode = Mode { codec: crate::Codec::Hevc, chroma: crate::Chroma::C420, depth: 8 };
        #[derive(Debug, PartialEq)]
        enum Ev {
            Lost(u32, u32),
            Gaming(bool),
            Vsync(VsyncDatagram),
        }
        struct Desk {
            tx: mpsc::Sender<Ev>,
            links: mpsc::Sender<Link>,
        }
        impl HostHandler for Desk {
            fn connected(&mut self, _: &ClientInfo, link: Link) -> Result<Accept, String> {
                let _ = self.links.send(link);
                Ok(Accept { mode: MODE, width: 640, height: 480, refresh: 60, colour: "bt709".into(), sdr_white: 0, peak: 0 })
            }
            fn keyframe(&mut self) {}
            fn lost(&mut self, first: u32, last: u32) {
                let _ = self.tx.send(Ev::Lost(first, last));
            }
            fn gaming(&mut self, on: bool) {
                let _ = self.tx.send(Ev::Gaming(on));
            }
            fn vsync_phase(&mut self, phase: VsyncDatagram) {
                let _ = self.tx.send(Ev::Vsync(phase));
            }
            fn input(&mut self, _: Event) {}
            fn left(&mut self) {}
        }

        let dir = tempfile::tempdir()?;
        let (ev_tx, ev_rx) = mpsc::channel();
        let (link_tx, link_rx) = mpsc::channel();
        let host = Host::start(
            HostOptions {
                listen: "127.0.0.1:0".parse()?,
                state: dir.path().into(),
                name: "wan-host".into(),
                os: "linux".into(),
                features: vec!["video".into(), "input".into(), "sound".into(), "configure".into()],
                pair: true,
                input_mode: InputMode::Legacy,
                test_drop_one_in: None,
                wan_relay: None,
            },
            Desk { tx: ev_tx, links: link_tx },
        )?;

        host.runtime.as_ref().unwrap().block_on(async {
            let (_ep, conn, _) = connect(host.address, &Identity::generate()?, Expect::Anyone).await?;
            let (mut send, mut recv) = conn.open_bi().await?;
            write_message(&mut send, &Message::ClientHello {
                proto: crate::PROTO,
                name: "viewer".into(),
                decoders: vec![MODE],
                cursor: false,
                display: Display { width: 640, height: 480, scale: 1.0, refresh: 60, placement: Default::default(), hdr: false, headroom: 0.0 },
                unlock: None,
                way_in: None,
                parity: true,
                frame_timing: false,
                input_preview: false,
                cursor_motion: false,
                cursor_absolute: false,
                cursor_click: false,
                pointer_curve: false,
            }).await?;
            let Message::HostHello { features, .. } = read_message(&mut recv).await?.context("missing HostHello")? else {
                bail!("expected HostHello");
            };
            for cap in [
                CAP_FEC_INTERLEAVED,
                CAP_LOST_DGRAM,
                CAP_VSYNC_PHASE,
                CAP_SOUND_RED,
                CAP_WAN_FEEDBACK,
                CAP_GAMING_HINT,
                CAP_FRAG_NACK,
            ] {
                assert!(features.iter().any(|f| f == cap), "HostHello missing {cap}: {features:?}");
            }
            let _stream = read_message(&mut recv).await?.context("missing Stream")?;
            let link = link_rx.recv_timeout(Duration::from_secs(2))?;

            // Negotiate CAP_FEC_INTERLEAVED via Message::Features and verify KIND_PARITY_INTERLEAVED is emitted.
            write_message(&mut send, &Message::Features { features: vec![CAP_FEC_INTERLEAVED.into(), CAP_SOUND_RED.into()] }).await?;
            // Send Configure { gaming: Some(true) }.
            write_message(&mut send, &Message::Configure { display: None, bitrate: None, decoders: None, adapt: None, gaming: Some(true) }).await?;
            assert_eq!(ev_rx.recv_timeout(Duration::from_secs(2))?, Ev::Gaming(true));

            // Send KIND_LOST (with duplicate seq deduplication), KIND_VSYNC, and KIND_FEEDBACK datagrams.
            let lost = LostDatagram { epoch: 1, first: 4, last: 7, seq: 1 };
            conn.send_datagram(lost.write().to_vec().into())?;
            conn.send_datagram(lost.write().to_vec().into())?; // duplicate seq ignored
            assert_eq!(ev_rx.recv_timeout(Duration::from_secs(2))?, Ev::Lost(4, 7));

            let vsync = VsyncDatagram { next_vsync_host_us: 123_456, period_us: 8_333, margin_us: 1_500 };
            conn.send_datagram(vsync.write().to_vec().into())?;
            assert_eq!(ev_rx.recv_timeout(Duration::from_secs(2))?, Ev::Vsync(vsync));
            assert_eq!(link.vsync_phase(), Some(vsync));

            let fb = FeedbackDatagram { repaired_delta: 3, lost_delta: 0, reorder_saved_delta: 1, owd_jitter_us: 900 };
            conn.send_datagram(fb.write().to_vec().into())?;
            assert!(ev_rx.recv_timeout(Duration::from_millis(50)).is_err(), "duplicate KIND_LOST should be deduped");

            // Send a multi-fragment frame and verify interleaved parity (KIND_PARITY_INTERLEAVED) arrives!
            let payload = vec![0x5Au8; 4096];
            let link_send = link.clone();
            std::thread::spawn(move || {
                link_send.send_frame(&payload, true, 10);
            });
            let mut saw_interleaved = false;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while tokio::time::Instant::now() < deadline {
                let d = tokio::time::timeout(Duration::from_millis(500), conn.read_datagram()).await??;
                if d.first() == Some(&remoteman_proto::video::KIND_PARITY_INTERLEAVED) {
                    saw_interleaved = true;
                    break;
                }
            }
            assert!(saw_interleaved, "expected KIND_PARITY_INTERLEAVED datagram");

            // Rumble stop (0, 0) sends immediately AND repeats once ~20 ms later.
            link.rumble(0, 0, 0);
            let mut stop_rumbles = 0usize;
            let deadline = tokio::time::Instant::now() + Duration::from_millis(150);
            while tokio::time::Instant::now() < deadline && stop_rumbles < 2 {
                if let Ok(Ok(d)) = tokio::time::timeout(Duration::from_millis(60), conn.read_datagram()).await
                    && let Ok(r) = media::Rumble::parse(&d)
                    && r == (media::Rumble { pad: 0, large: 0, small: 0 })
                {
                    stop_rumbles += 1;
                }
            }
            assert_eq!(stop_rumbles, 2, "expected initial rumble stop plus one 20 ms repeat");
            anyhow::Ok(())
        })?;
        host.stop();
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn agent_pipe_clock_origin_sync_matches_daemon_link_across_20ms_delay() -> Result<()> {
        use remoteman_transport::{Expect, connect};

        const MODE: Mode = Mode { codec: crate::Codec::Hevc, chroma: crate::Chroma::C420, depth: 8 };
        struct Desk(mpsc::Sender<Link>);
        impl HostHandler for Desk {
            fn connected(&mut self, _: &ClientInfo, link: Link) -> Result<Accept, String> {
                let _ = self.0.send(link);
                Ok(Accept { mode: MODE, width: 640, height: 480, refresh: 60, colour: "bt709".into(), sdr_white: 0, peak: 0 })
            }
            fn keyframe(&mut self) {}
            fn input(&mut self, _: Event) {}
            fn left(&mut self) {}
        }

        let dir = tempfile::tempdir()?;
        let (link_tx, link_rx) = mpsc::channel();
        let host = Host::start(
            HostOptions {
                listen: "127.0.0.1:0".parse()?,
                state: dir.path().into(),
                name: "clock-host".into(),
                os: "linux".into(),
                features: vec!["video".into()],
                pair: true,
                input_mode: InputMode::Legacy,
                test_drop_one_in: None,
                wan_relay: None,
            },
            Desk(link_tx),
        )?;

        host.runtime.as_ref().unwrap().block_on(async {
            let (_ep, conn, _) = connect(host.address, &Identity::generate()?, Expect::Anyone).await?;
            let (mut send, mut recv) = conn.open_bi().await?;
            write_message(&mut send, &Message::ClientHello {
                proto: crate::PROTO,
                name: "viewer".into(),
                decoders: vec![MODE],
                cursor: false,
                display: Display { width: 640, height: 480, scale: 1.0, refresh: 60, placement: Default::default(), hdr: false, headroom: 0.0 },
                unlock: None,
                way_in: None,
                parity: false,
                frame_timing: false,
                input_preview: false,
                cursor_motion: false,
                cursor_absolute: false,
                cursor_click: false,
                pointer_curve: false,
            }).await?;
            let _hello = read_message(&mut recv).await?.context("missing HostHello")?;
            let _stream = read_message(&mut recv).await?.context("missing Stream")?;
            let daemon_link = link_rx.recv_timeout(Duration::from_secs(2))?;

            let origin = daemon_link
                .clock_origin_monotonic_us()
                .expect("daemon session link must expose CLOCK_MONOTONIC origin");
            assert!(origin > 0);

            // Simulate a 20 ms handoff delay before the agent creates its pipe link.
            std::thread::sleep(Duration::from_millis(20));
            let (agent_link, _end) = Link::agent_pipe(0, None, InputConfig::default());
            assert_eq!(agent_link.clock_origin_monotonic_us(), None);
            assert!(
                daemon_link.now_us().saturating_sub(agent_link.now_us()) >= 15_000,
                "unsynchronized agent pipe should lag daemon clock by ~20 ms"
            );

            // Synchronize to the daemon's CLOCK_MONOTONIC origin; primary and second display share it.
            let agent_second = agent_link.second();
            agent_link.set_clock_origin_monotonic_us(origin);
            assert_eq!(agent_link.clock_origin_monotonic_us(), Some(origin));
            assert_eq!(agent_second.clock_origin_monotonic_us(), Some(origin));

            let d_now = daemon_link.now_us();
            let a_now = agent_link.now_us();
            let s_now = agent_second.now_us();
            assert!(
                d_now.abs_diff(a_now) < 1_000,
                "synchronized agent clock drifted from daemon: daemon={d_now} us, agent={a_now} us"
            );
            assert!(
                d_now.abs_diff(s_now) < 1_000,
                "synchronized second display clock drifted from daemon: daemon={d_now} us, second={s_now} us"
            );

            // Verify Ping/Pong host_us shares the exact same epoch.
            write_message(&mut send, &Message::Ping { id: 1, client_us: 100 }).await?;
            let Message::Pong { host_us, .. } = read_message(&mut recv).await?.context("missing Pong")? else {
                bail!("expected Pong");
            };
            let after_pong = agent_link.now_us();
            assert!(
                after_pong >= host_us.saturating_sub(1_000) && after_pong.saturating_sub(host_us) < 20_000,
                "Pong host_us ({host_us}) and agent now_us ({after_pong}) diverged"
            );

            // Clearing to 0 falls back cleanly to local Instant.
            agent_link.set_clock_origin_monotonic_us(0);
            assert_eq!(agent_link.clock_origin_monotonic_us(), None);
            assert!(daemon_link.now_us().saturating_sub(agent_link.now_us()) >= 15_000);
            anyhow::Ok(())
        })?;
        host.stop();
        Ok(())
    }
}
