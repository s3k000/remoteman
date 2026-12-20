//! The host role split over two processes. A system daemon owns the port and the client's
//! connection ([`crate::host::Host`], with a handler that passes everything on), and the host
//! program proper, the agent inside a desktop session, makes the picture. They talk over a Unix
//! socket in the messages here. The daemon can move a connected client from one agent to
//! another (the login screen's to the session's) without the client reconnecting.
//!
//! Every message is a `u32` length (little-endian, of what follows), a `u8` kind, and a body:
//! JSON for the rare ones, raw bytes for frames, cursor and input.

use std::io::{self, BufRead, BufReader, IoSlice, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::net::Shutdown;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use remoteman_proto::control::Message;
use remoteman_proto::input::{Button, Event};
use remoteman_proto::media::Packet;
use remoteman_proto::video::Frame;

use rustix::net::{self, RecvAncillaryBuffer, RecvAncillaryMessage, SendAncillaryBuffer, SendAncillaryMessage};

use crate::{CursorShape, InputMode};
use crate::blob::{BlobEvent, Chunk};
use crate::host::{Accept, ClickSample, ClientInfo, CursorMsg, HostHandler, InputBackend, InputConfig, InputStamp, Link, Out};

/// Where the daemon listens for agents: `/run/remoteman/agent.sock` for the system service,
/// and under the user's runtime folder for one run by hand.
pub fn socket_path(system: bool) -> std::path::PathBuf {
    match std::env::var_os("XDG_RUNTIME_DIR") {
        Some(dir) if !system => std::path::PathBuf::from(dir).join("remoteman/agent.sock"),
        _ => "/run/remoteman/agent.sock".into(),
    }
}

/// The largest message taken: a keyframe of a large display fits many times over.
const LIMIT: usize = 64 << 20;

/// An agent offering this in Hello understands ClientV2. Only a ClientV2
/// can be answered with AcceptedFast. A fresh socket per acceptance keeps
/// queued input and cursor samples from crossing a desktop handoff.
pub const DIRECTWIRE: &str = "relay_directwire_v1";

/// An agent offering this in Hello understands WAN IPC extensions (`ToAgent::{Bitrate, Gaming,
/// RttUs, VsyncPhase, ClockOrigin}` and `FastToDaemon::{Sound, Rumble}` on the fast channel when
/// bit 6 of `ClientV2`'s flags byte is set by the daemon).
pub const WAN_IPC: &str = "relay_wan_v1";

/// An agent offering this in Hello understands daemon-to-agent `/dev/uhid` FD handoff
/// (`ToDaemon::RequestUhid`, `ToAgent::UhidGranted` + `SCM_RIGHTS`, `ToAgent::UhidDenied`,
/// `ToAgent::RevokeInput`), enabled per session when bit 7 of `ClientV2`'s flags byte is set by
/// the daemon.
pub const UHID_IPC: &str = "relay_uhid_v1";

/// Maximum number of `/dev/uhid` descriptors passed in a single handoff.
pub const MAX_UHID_FDS: usize = 3;

/// Bound waits for `SCM_RIGHTS` `/dev/uhid` descriptor handoffs after `ToAgent::UhidGranted`.
const UHID_RECV_TIMEOUT: Duration = Duration::from_secs(2);

/// Non-blocking handle for an agent handler to request privileged `/dev/uhid` FDs from the daemon.
#[derive(Clone, Debug)]
pub struct UhidRequester {
    writer: Arc<Mutex<UnixStream>>,
    supported: Arc<AtomicBool>,
}

impl UhidRequester {
    pub fn new(writer: Arc<Mutex<UnixStream>>) -> Self {
        Self {
            writer,
            supported: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn set_supported(&self, yes: bool) {
        self.supported.store(yes, Ordering::Release);
    }

    pub fn is_supported(&self) -> bool {
        self.supported.load(Ordering::Acquire)
    }

    pub fn request(&self, roles: u8) -> io::Result<()> {
        if !self.is_supported() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "daemon does not support relay_uhid_v1",
            ));
        }
        ToDaemon::RequestUhid { roles }.write(&mut *self.writer.lock().unwrap())
    }
}

/// Bound writes as well as waits for click receipts and layout barriers.
pub const INPUT_TIMEOUT: Duration = Duration::from_millis(250);

// Darwin's XNU `unp_gc` can mark an in-flight `SCM_RIGHTS` Unix stream as `SS_CANTRCVMORE`
// if the sender closes its descriptor before the receiver calls `recvmsg` while concurrent
// `SCM_RIGHTS` traffic triggers GC. Hold a duplicate alive across the handoff until
// `recv_fast_channel` receives it, matched by unique kernel `st_ino`.
#[cfg(target_vendor = "apple")]
mod apple_scm_guard {
    use std::collections::VecDeque;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixStream;
    use std::sync::{Mutex, OnceLock};

    fn table() -> &'static Mutex<VecDeque<(u64, OwnedFd)>> {
        static TABLE: OnceLock<Mutex<VecDeque<(u64, OwnedFd)>>> = OnceLock::new();
        TABLE.get_or_init(|| Mutex::new(VecDeque::new()))
    }

    pub fn hold(peer: &UnixStream) -> Option<u64> {
        let file = std::fs::File::from(OwnedFd::from(peer.try_clone().ok()?));
        let ino = file.metadata().ok()?.ino();
        let kept = OwnedFd::from(file);
        let mut guard = table().lock().unwrap();
        if guard.len() >= 64 {
            guard.pop_front();
        }
        guard.push_back((ino, kept));
        Some(ino)
    }

    pub fn release_ino(ino: u64) {
        let mut guard = table().lock().unwrap();
        if let Some(pos) = guard.iter().position(|(k, _)| *k == ino) {
            guard.remove(pos);
        }
    }

    pub fn release_stream(stream: &UnixStream) {
        if let Ok(dup) = stream.try_clone() {
            let file = std::fs::File::from(OwnedFd::from(dup));
            if let Ok(meta) = file.metadata() {
                release_ino(meta.ino());
            }
        }
    }
}

/// The byte immediately following AcceptedFast carries exactly one socket.
/// Hold the main writer across both writes. The main reader never reads ahead.
pub fn send_fast_channel(main: &UnixStream, peer: &UnixStream) -> io::Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let rights = [peer.as_fd()];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !control.push(SendAncillaryMessage::ScmRights(&rights)) {
        return Err(bad("no space for input socket"));
    }
    #[cfg(target_os = "linux")]
    let flags = net::SendFlags::NOSIGNAL;
    #[cfg(not(target_os = "linux"))]
    let flags = net::SendFlags::empty();
    #[cfg(target_vendor = "apple")]
    let held = apple_scm_guard::hold(peer);
    let sent = rustix::io::retry_on_intr(|| net::sendmsg(main, &[IoSlice::new(b"F")], &mut control, flags));
    match sent {
        Ok(1) => Ok(()),
        Ok(_) => {
            #[cfg(target_vendor = "apple")]
            if let Some(ino) = held { apple_scm_guard::release_ino(ino); }
            Err(bad("missing input socket marker"))
        }
        Err(e) => {
            #[cfg(target_vendor = "apple")]
            if let Some(ino) = held { apple_scm_guard::release_ino(ino); }
            Err(e.into())
        }
    }
}

pub fn recv_fast_channel(main: &UnixStream) -> io::Result<UnixStream> {
    let mut marker = [0];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    #[cfg(target_os = "linux")]
    let flags = net::RecvFlags::CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = net::RecvFlags::empty();
    let msg = rustix::io::retry_on_intr(|| net::recvmsg(main, &mut [IoSliceMut::new(&mut marker)], &mut control, flags))?;
    if msg.bytes != 1 || marker != *b"F" || msg.flags.contains(net::ReturnFlags::CTRUNC) {
        return Err(bad("invalid input socket marker"));
    }
    let mut fd = None;
    for msg in control.drain() {
        if let RecvAncillaryMessage::ScmRights(rights) = msg {
            for received in rights {
                if fd.replace(received).is_some() { return Err(bad("extra input socket")); }
            }
        }
    }
    let fd = fd.ok_or_else(|| bad("missing input socket"))?;
    #[cfg(not(target_os = "linux"))]
    rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
    // Darwin reports no address at all for a connected, unnamed socketpair.
    // getpeername still fails for an unconnected stream.
    if net::sockopt::socket_type(&fd)? != net::SocketType::STREAM
        || net::getpeername(&fd)?.is_some_and(|a| a.address_family() != net::AddressFamily::UNIX)
    {
        return Err(bad("expected a connected Unix stream"));
    }
    #[cfg(target_os = "linux")]
    if net::sockopt::socket_domain(&fd)? != net::AddressFamily::UNIX {
        return Err(bad("expected a Unix socket"));
    }
    let stream = UnixStream::from(fd);
    #[cfg(target_vendor = "apple")]
    apple_scm_guard::release_stream(&stream);
    stream.set_write_timeout(Some(INPUT_TIMEOUT))?;
    Ok(stream)
}

/// The byte immediately following `ToAgent::UhidGranted` carries `fds.len()` `/dev/uhid`
/// descriptors via `SCM_RIGHTS`. Hold the main writer across both writes.
pub fn send_uhid_fds(main: &UnixStream, fds: &[OwnedFd]) -> io::Result<()> {
    if fds.is_empty() || fds.len() > MAX_UHID_FDS {
        return Err(bad("invalid uhid fd count"));
    }
    let rights: Vec<_> = fds.iter().map(AsFd::as_fd).collect();
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_UHID_FDS))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !control.push(SendAncillaryMessage::ScmRights(&rights)) {
        return Err(bad("no space for uhid fds"));
    }
    #[cfg(target_os = "linux")]
    let flags = net::SendFlags::NOSIGNAL;
    #[cfg(not(target_os = "linux"))]
    let flags = net::SendFlags::empty();
    if rustix::io::retry_on_intr(|| net::sendmsg(main, &[IoSlice::new(b"U")], &mut control, flags))? != 1 {
        return Err(bad("missing uhid fd marker"));
    }
    Ok(())
}

/// Receives `expected` character-device descriptors sent by [`send_uhid_fds`].
pub fn recv_uhid_fds(main: &UnixStream, expected: usize) -> io::Result<Vec<OwnedFd>> {
    if expected == 0 || expected > MAX_UHID_FDS {
        return Err(bad("invalid uhid fd count"));
    }
    let mut marker = [0u8; 1];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_UHID_FDS))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    #[cfg(target_os = "linux")]
    let flags = net::RecvFlags::CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = net::RecvFlags::empty();
    let msg = rustix::io::retry_on_intr(|| {
        net::recvmsg(main, &mut [IoSliceMut::new(&mut marker)], &mut control, flags)
    })?;
    // Drain all received descriptors before validating so every error path closes them.
    let mut received = Vec::with_capacity(expected);
    for cmsg in control.drain() {
        if let RecvAncillaryMessage::ScmRights(rights) = cmsg {
            received.extend(rights);
        }
    }
    if msg.bytes != 1 || marker != *b"U" || msg.flags.contains(net::ReturnFlags::CTRUNC) {
        return Err(bad("invalid uhid fd marker"));
    }
    if received.len() != expected {
        return Err(bad("uhid fd count mismatch"));
    }
    let mut validated = Vec::with_capacity(received.len());
    for fd in received {
        #[cfg(not(target_os = "linux"))]
        rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
        let file = std::fs::File::from(fd);
        if !file.metadata()?.file_type().is_char_device() {
            return Err(bad("expected a character device"));
        }
        let fd = OwnedFd::from(file);
        #[cfg(target_os = "linux")]
        rustix::io::ioctl_fionbio(&fd, true)?;
        validated.push(fd);
    }
    Ok(validated)
}

/// Daemon to agent.
#[derive(Debug)]
pub enum ToAgent {
    /// A client is yours: make its display and answer with `Accepted` or `Refused`, then send
    /// frames. `elapsed_us` is the client's session clock at the moment of sending.
    Client { info: ClientInfo, elapsed_us: u64 },
    ClientV2 { info: ClientInfo, elapsed_us: u64, input: InputConfig },
    Keyframe,
    Lost { first: u32, last: u32 },
    Input(Event),
    /// DirectWire over the main socket if no separate backend was available.
    Direct(FastToAgent),
    /// The client is gone, or was given to another agent: stop and take the display away.
    Left,
    /// One of the client's feature messages.
    Message(Message),
    /// One packet of the client's microphone.
    Mic(Packet),
    /// One whole frame of the client's camera.
    Camera(Frame),
    /// A blob from the client.
    Blob(BlobEvent),
    /// Live encoder target bitrate from the daemon's rate controller (bits/sec).
    Bitrate(u32),
    /// Interactive gaming mode hint from the client.
    Gaming(bool),
    /// Live path RTT update in microseconds.
    RttUs(u64),
    /// Client display Vsync phase feedback for capture-phase locking.
    VsyncPhase { next_vsync_host_us: u64, period_us: u32, margin_us: u32 },
    /// Daemon's `CLOCK_MONOTONIC` session epoch in microseconds, for cross-process clock sync.
    ClockOrigin(u64),
    /// Immediately followed by `count` `/dev/uhid` descriptors read by [`recv_uhid_fds`].
    UhidGranted { count: u8, roles: u8 },
    /// The daemon denied or failed a `/dev/uhid` request.
    UhidDenied { reason: String },
    /// The connected client's `"input"` permission was revoked mid-session.
    RevokeInput,
}

/// Agent to daemon.
pub enum ToDaemon {
    /// The first message: what this agent can do (`video`, `input`, ...).
    Hello { features: Vec<String> },
    Accepted(Accept),
    /// Immediately followed by the single byte read by recv_fast_channel.
    AcceptedFast(Accept),
    Refused(String),
    Frame { key: bool, recovery: bool, capture_us: u64, encode_us: Option<std::ops::Range<u64>>, data: Vec<u8> },
    CursorShape(CursorShape),
    CursorAt { x: f32, y: f32, visible: bool, motion: Option<u64>, epoch: Option<u16> },
    MotionRefused,
    ClickReply { seq: u64, sample: Option<ClickSample> },
    /// For the daemon's own command (`remotemand ctl ...`), not from agents.
    Control(String),
    /// A feature message for the client.
    Message(Message),
    /// One packet of the desktop's sound.
    Sound(Packet),
    /// A blob for the client; its `id` is this agent's own number for it.
    Blob(BlobEvent),
    /// The picture starts afresh as this (another size, another codec): the frames that
    /// follow count from 0 again and begin with a keyframe.
    Restart(Accept),
    /// A frame of the session's second display, and its picture starting (afresh).
    Frame2 { key: bool, recovery: bool, capture_us: u64, data: Vec<u8> },
    Restart2(Accept),
    /// Controller rumble for `pad` (`large` low-frequency, `small` high-frequency, 0..=255).
    Rumble { pad: u8, large: u8, small: u8 },
    /// Request privileged `/dev/uhid` descriptors from the daemon for the given role mask.
    RequestUhid { roles: u8 },
}

fn put_blob(w: &mut impl Write, kind: u8, event: &BlobEvent) -> io::Result<()> {
    match event {
        BlobEvent::Open { id, kind: what, header } => put(w, kind, &[&[0], &id.to_le_bytes(), &[*what], header.as_bytes()]),
        BlobEvent::Data { id, bytes } => put(w, kind, &[&[1], &id.to_le_bytes(), bytes]),
        BlobEvent::Close { id, complete } => put(w, kind, &[&[2], &id.to_le_bytes(), &[*complete as u8]]),
    }
}

fn get_blob(b: &[u8]) -> io::Result<BlobEvent> {
    if b.len() < 5 {
        return Err(bad("short blob message"));
    }
    let id = u32::from_le_bytes(b[1..5].try_into().unwrap());
    Ok(match (b[0], b.len()) {
        (0, 6..) => BlobEvent::Open { id, kind: b[5], header: String::from_utf8(b[6..].to_vec()).map_err(|_| bad("blob header"))? },
        (1, _) => BlobEvent::Data { id, bytes: b[5..].to_vec() },
        (2, 6..) => BlobEvent::Close { id, complete: b[5] != 0 },
        _ => return Err(bad("unknown blob message")),
    })
}

fn put(w: &mut impl Write, kind: u8, parts: &[&[u8]]) -> io::Result<()> {
    let len: usize = 1 + parts.iter().map(|p| p.len()).sum::<usize>();
    let mut head = [0u8; 5];
    head[..4].copy_from_slice(&(len as u32).to_le_bytes());
    head[4] = kind;
    w.write_all(&head)?;
    for p in parts {
        w.write_all(p)?;
    }
    w.flush()
}

/// The next message's kind and body; `None` when the other side has closed.
fn get(r: &mut impl Read) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len) as usize;
    if len == 0 || len > LIMIT {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad message length"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    let kind = body.remove(0);
    Ok(Some((kind, body)))
}

fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_owned())
}

// On both sockets these tags use the same length and event encoding. Build
// the whole record before writing so a move costs one write, with no flush
// timer. A buffered reader can consume a burst with a single read.
#[derive(Debug, PartialEq)]
pub enum FastToAgent {
    Input { event: Event, motion_id: Option<u64> },
    ButtonAt { x: f32, y: f32, button: Button, down: bool, motion_id: u64, receipt: Option<bool>, seq: u64 },
    Click { button: Button, probe: bool, seq: u64 },
    ReleaseInput(Event),
    Fence { seq: u64 },
}

#[derive(Debug, PartialEq)]
pub enum FastToDaemon {
    CursorAt { x: f32, y: f32, visible: bool, motion: Option<u64>, epoch: Option<u16> },
    MotionRefused,
    ClickReply { seq: u64, sample: Option<ClickSample> },
    FenceAck { seq: u64 },
    /// Desktop audio packet routed over the fast socket so video backpressure never stalls sound.
    Sound(Packet),
    /// Virtual controller rumble routed over the fast socket.
    Rumble { pad: u8, large: u8, small: u8 },
}

fn read_fast<T>(r: &mut impl Read, max: usize, parse: fn(u8, &[u8]) -> io::Result<T>) -> io::Result<Option<T>> {
    let mut head = [0; 5];
    match r.read_exact(&mut head) {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        result => result?,
    }
    let len = u32::from_le_bytes(head[..4].try_into().unwrap()) as usize;
    if len == 0 || len > max + 1 { return Err(bad("bad input channel length")); }
    // All but long text fit on the stack.
    let mut small = [0; 48];
    let mut text;
    let body = if len - 1 <= small.len() {
        &mut small[..len - 1]
    } else {
        text = vec![0; len - 1];
        &mut text[..]
    };
    r.read_exact(body)?;
    parse(head[4], body).map(Some)
}

fn number(b: &[u8]) -> u64 {
    u64::from_le_bytes(b[..8].try_into().unwrap())
}

fn event(b: &[u8]) -> io::Result<Event> {
    match Event::parse(b) {
        Ok(Some((event, n))) if n == b.len() => Ok(event),
        _ => Err(bad("bad input event")),
    }
}

impl FastToAgent {
    pub fn write(&self, w: &mut impl Write) -> io::Result<()> {
        self.write_reusing(w, &mut Vec::with_capacity(48))
    }

    /// Keep a packet buffer on the broker's input worker. Ordinary motion
    /// needs neither a heap allocation nor a reply channel after startup.
    pub fn write_reusing(&self, w: &mut impl Write, b: &mut Vec<u8>) -> io::Result<()> {
        b.clear();
        b.resize(5, 0);
        b[4] = match *self {
            Self::Input { ref event, motion_id } => {
                if let Some(id) = motion_id { b.extend_from_slice(&id.to_le_bytes()); }
                event.write(b);
                if motion_id.is_some() { 0x31 } else { 0x30 }
            }
            Self::ButtonAt { x, y, button, down, motion_id, receipt, seq } => {
                b.extend_from_slice(&motion_id.to_le_bytes());
                b.extend_from_slice(&seq.to_le_bytes());
                b.push(receipt.map_or(0, |probe| 1 + probe as u8));
                Event::ButtonAt { x, y, button, down }.write(b);
                0x32
            }
            Self::Click { button, probe, seq } => {
                b.extend_from_slice(&seq.to_le_bytes());
                b.push(probe as u8);
                Event::Button { button, down: true }.write(b);
                0x33
            }
            Self::ReleaseInput(ref up) => { up.write(b); 0x34 }
            Self::Fence { seq } => { b.extend_from_slice(&seq.to_le_bytes()); 0x35 }
        };
        let len = (b.len() - 4) as u32;
        b[..4].copy_from_slice(&len.to_le_bytes());
        w.write_all(b)
    }

    pub fn read(r: &mut impl Read) -> io::Result<Option<Self>> {
        read_fast(r, u16::MAX as usize + 11, Self::parse)
    }

    fn parse(kind: u8, b: &[u8]) -> io::Result<Self> {
        Ok(match kind {
            0x30 => Self::Input { event: event(b)?, motion_id: None },
            0x31 if b.len() > 8 => Self::Input { event: event(&b[8..])?, motion_id: Some(number(b)) },
            0x32 if b.len() == 28 && b[16] <= 2 => {
                let Event::ButtonAt { x, y, button, down } = event(&b[17..])? else { return Err(bad("expected button at")) };
                Self::ButtonAt { x, y, button, down, motion_id: number(b), receipt: (b[16] != 0).then_some(b[16] == 2), seq: number(&b[8..]) }
            }
            0x33 if b.len() == 12 && b[8] <= 1 => {
                let Event::Button { button, down: true } = event(&b[9..])? else { return Err(bad("expected click")) };
                Self::Click { button, probe: b[8] != 0, seq: number(b) }
            }
            0x34 => Self::ReleaseInput(event(b)?),
            0x35 if b.len() == 8 => Self::Fence { seq: number(b) },
            _ => return Err(bad("bad input channel request")),
        })
    }
}

impl FastToDaemon {
    pub fn write(&self, w: &mut impl Write) -> io::Result<()> {
        if let Self::Sound(packet) = self {
            let payload = packet.write();
            let mut buf = Vec::with_capacity(5 + payload.len());
            buf.extend_from_slice(&((1 + payload.len()) as u32).to_le_bytes());
            buf.push(0x08);
            buf.extend_from_slice(&payload);
            return w.write_all(&buf);
        }
        // Largest fixed reply: a sequence number and two pairs of coordinates.
        let mut b = [0u8; 5 + 24];
        let mut n = 5;
        let mut append = |bytes: &[u8]| {
            b[n..n + bytes.len()].copy_from_slice(bytes);
            n += bytes.len();
        };
        let kind = match *self {
            Self::CursorAt { x, y, visible, motion, epoch } => {
                append(&x.to_le_bytes());
                append(&y.to_le_bytes());
                append(&[visible as u8 | (motion.is_some() as u8) << 1 | (epoch.is_some() as u8) << 2]);
                if let Some(id) = motion { append(&id.to_le_bytes()); }
                if let Some(epoch) = epoch { append(&epoch.to_le_bytes()); }
                0x06
            }
            Self::MotionRefused => 0x21,
            Self::ClickReply { seq, sample } => {
                append(&seq.to_le_bytes());
                if let Some(ClickSample { after, before }) = sample {
                    for v in after.into_iter().chain(before.into_iter().flatten()) {
                        append(&v.to_le_bytes());
                    }
                }
                0x22
            }
            Self::FenceAck { seq } => { append(&seq.to_le_bytes()); 0x23 }
            Self::Rumble { pad, large, small } => { append(&[pad, large, small]); 0x0D }
            Self::Sound(_) => unreachable!(),
        };
        b[..4].copy_from_slice(&((n - 4) as u32).to_le_bytes());
        b[4] = kind;
        w.write_all(&b[..n])
    }

    pub fn read(r: &mut impl Read) -> io::Result<Option<Self>> {
        read_fast(r, 16 * 1024, Self::parse)
    }

    fn parse(kind: u8, b: &[u8]) -> io::Result<Self> {
        let f = |i| f32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        Ok(match kind {
            0x06 if b.len() >= 9 && b[8] <= 7 => {
                let (motion, epoch) = (b[8] & 2 != 0, b[8] & 4 != 0);
                let at = 9 + 8 * motion as usize;
                if b.len() != at + 2 * epoch as usize { return Err(bad("bad cursor position")); }
                Self::CursorAt {
                    x: f(0), y: f(4), visible: b[8] & 1 != 0,
                    motion: motion.then(|| number(&b[9..])),
                    epoch: epoch.then(|| u16::from_le_bytes(b[at..].try_into().unwrap())),
                }
            }
            0x08 => Self::Sound(Packet::parse(b).map_err(|_| bad("sound packet"))?),
            0x0D if b.len() == 3 => Self::Rumble { pad: b[0], large: b[1], small: b[2] },
            0x21 if b.is_empty() => Self::MotionRefused,
            0x22 if matches!(b.len(), 8 | 16 | 24) => Self::ClickReply {
                seq: number(b),
                sample: (b.len() >= 16).then(|| ClickSample {
                    after: [f(8), f(12)], before: (b.len() == 24).then(|| [f(16), f(20)]),
                }),
            },
            0x23 if b.len() == 8 => Self::FenceAck { seq: number(b) },
            _ => return Err(bad("bad input channel reply")),
        })
    }
}

impl ToAgent {
    pub fn write(&self, w: &mut impl Write) -> io::Result<()> {
        match self {
            ToAgent::Client { info, elapsed_us } => {
                let json = serde_json::to_vec(info)?;
                put(w, 0x11, &[&elapsed_us.to_le_bytes(), &json])
            }
            ToAgent::ClientV2 { info, elapsed_us, input } => {
                let mode = match input.input_mode {
                    InputMode::Legacy => 0, InputMode::Ordered => 1, InputMode::Motion => 2, InputMode::Clicks => 3,
                };
                let flags = mode | (input.absolute_motion as u8) << 2 | (input.button_at as u8) << 3
                    | (input.pointer_curve as u8) << 4 | (input.click_feedback as u8) << 5
                    | (input.fast_media as u8) << 6 | (input.uhid_ipc as u8) << 7;
                put(w, 0x1A, &[&elapsed_us.to_le_bytes(), &[flags], &serde_json::to_vec(info)?])
            }
            ToAgent::Direct(input) => input.write(w),
            ToAgent::Keyframe => put(w, 0x12, &[]),
            ToAgent::Lost { first, last } => put(w, 0x13, &[&first.to_le_bytes(), &last.to_le_bytes()]),
            ToAgent::Input(event) => {
                let mut bytes = Vec::new();
                event.write(&mut bytes);
                put(w, 0x14, &[&bytes])
            }
            ToAgent::Left => put(w, 0x15, &[]),
            ToAgent::Message(m) => put(w, 0x16, &[&serde_json::to_vec(m)?]),
            ToAgent::Mic(p) => put(w, 0x17, &[&p.write()]),
            ToAgent::Camera(f) => put(w, 0x18, &[&[f.key as u8], &f.epoch.to_le_bytes(), &f.number.to_le_bytes(), &f.capture_us.to_le_bytes(), &f.data]),
            ToAgent::Blob(event) => put_blob(w, 0x19, event),
            ToAgent::Bitrate(bps) => put(w, 0x1B, &[&bps.to_le_bytes()]),
            ToAgent::Gaming(on) => put(w, 0x1C, &[&[*on as u8]]),
            ToAgent::RttUs(rtt_us) => put(w, 0x1D, &[&rtt_us.to_le_bytes()]),
            ToAgent::VsyncPhase { next_vsync_host_us, period_us, margin_us } => {
                put(w, 0x1E, &[&next_vsync_host_us.to_le_bytes(), &period_us.to_le_bytes(), &margin_us.to_le_bytes()])
            }
            ToAgent::ClockOrigin(origin_us) => put(w, 0x1F, &[&origin_us.to_le_bytes()]),
            ToAgent::UhidGranted { count, roles } => put(w, 0x24, &[&[*count, *roles]]),
            ToAgent::UhidDenied { reason } => put(w, 0x25, &[reason.as_bytes()]),
            ToAgent::RevokeInput => put(w, 0x26, &[]),
        }
    }

    pub fn read(r: &mut impl Read) -> io::Result<Option<Self>> {
        let Some((kind, b)) = get(r)? else { return Ok(None) };
        Ok(Some(match kind {
            0x11 if b.len() > 8 => ToAgent::Client { elapsed_us: u64::from_le_bytes(b[..8].try_into().unwrap()), info: serde_json::from_slice(&b[8..])? },
            0x1A if b.len() > 9 => {
                let flags = b[8];
                let input_mode = match flags & 3 {
                    0 => InputMode::Legacy, 1 => InputMode::Ordered, 2 => InputMode::Motion, _ => InputMode::Clicks,
                };
                let input = InputConfig {
                    input_mode, absolute_motion: flags & 4 != 0, button_at: flags & 8 != 0,
                    pointer_curve: flags & 16 != 0, click_feedback: flags & 32 != 0,
                    fast_media: flags & 64 != 0,
                    uhid_ipc: flags & 128 != 0,
                };
                ToAgent::ClientV2 { info: serde_json::from_slice(&b[9..])?, elapsed_us: number(&b), input }
            }
            0x30..=0x34 => ToAgent::Direct(FastToAgent::parse(kind, &b)?),
            0x12 => ToAgent::Keyframe,
            0x13 if b.len() == 8 => ToAgent::Lost { first: u32::from_le_bytes(b[..4].try_into().unwrap()), last: u32::from_le_bytes(b[4..].try_into().unwrap()) },
            0x14 => match Event::parse(&b) {
                Ok(Some((event, _))) => ToAgent::Input(event),
                _ => return Err(bad("bad input event")),
            },
            0x15 => ToAgent::Left,
            0x16 => ToAgent::Message(serde_json::from_slice(&b)?),
            0x17 => ToAgent::Mic(Packet::parse(&b).map_err(|_| bad("microphone packet"))?),
            0x18 if b.len() >= 15 => ToAgent::Camera(Frame {
                key: b[0] & 1 != 0,
                recovery: false,
                epoch: u16::from_le_bytes(b[1..3].try_into().unwrap()),
                number: u32::from_le_bytes(b[3..7].try_into().unwrap()),
                capture_us: u64::from_le_bytes(b[7..15].try_into().unwrap()),
                data: b[15..].to_vec(),
            }),
            0x19 => ToAgent::Blob(get_blob(&b)?),
            0x1B if b.len() == 4 => ToAgent::Bitrate(u32::from_le_bytes(b[..4].try_into().unwrap())),
            0x1C if b.len() == 1 && b[0] <= 1 => ToAgent::Gaming(b[0] != 0),
            0x1D if b.len() == 8 => ToAgent::RttUs(number(&b)),
            0x1E if b.len() == 16 => ToAgent::VsyncPhase {
                next_vsync_host_us: number(&b),
                period_us: u32::from_le_bytes(b[8..12].try_into().unwrap()),
                margin_us: u32::from_le_bytes(b[12..16].try_into().unwrap()),
            },
            0x1F if b.len() == 8 => ToAgent::ClockOrigin(number(&b)),
            0x24 if b.len() == 2 => ToAgent::UhidGranted { count: b[0], roles: b[1] },
            0x25 => ToAgent::UhidDenied { reason: String::from_utf8(b).map_err(|_| bad("not text"))? },
            0x26 if b.is_empty() => ToAgent::RevokeInput,
            _ => return Err(bad("unknown message for an agent")),
        }))
    }
}

impl ToDaemon {
    pub fn write(&self, w: &mut impl Write) -> io::Result<()> {
        match self {
            ToDaemon::Hello { features } => put(w, 0x01, &[&serde_json::to_vec(features)?]),
            ToDaemon::Accepted(accept) => put(w, 0x02, &[&serde_json::to_vec(accept)?]),
            ToDaemon::AcceptedFast(accept) => put(w, 0x0F, &[&serde_json::to_vec(accept)?]),
            ToDaemon::Refused(why) => put(w, 0x03, &[why.as_bytes()]),
            ToDaemon::Frame { key, recovery, capture_us, encode_us: Some(t), data } => {
                let flags = *key as u8 | (*recovery as u8) << 1;
                put(w, 0x0E, &[&[flags], &capture_us.to_le_bytes(), &t.start.to_le_bytes(), &t.end.to_le_bytes(), data])
            }
            ToDaemon::Frame { key, recovery, capture_us, encode_us: None, data } => put(w, 0x04, &[&[*key as u8 | (*recovery as u8) << 1], &capture_us.to_le_bytes(), data]),
            ToDaemon::CursorShape(s) => put(w, 0x05, &[&s.width.to_le_bytes(), &s.height.to_le_bytes(), &s.hot_x.to_le_bytes(), &s.hot_y.to_le_bytes(), &s.rgba]),
            &ToDaemon::CursorAt { x, y, visible, motion, epoch } => FastToDaemon::CursorAt { x, y, visible, motion, epoch }.write(w),
            ToDaemon::MotionRefused => FastToDaemon::MotionRefused.write(w),
            &ToDaemon::ClickReply { seq, sample } => FastToDaemon::ClickReply { seq, sample }.write(w),
            ToDaemon::Control(text) => put(w, 0x20, &[text.as_bytes()]),
            ToDaemon::Message(m) => put(w, 0x07, &[&serde_json::to_vec(m)?]),
            ToDaemon::Sound(p) => put(w, 0x08, &[&p.write()]),
            ToDaemon::Blob(event) => put_blob(w, 0x09, event),
            ToDaemon::Restart(accept) => put(w, 0x0A, &[&serde_json::to_vec(accept)?]),
            ToDaemon::Frame2 { key, recovery, capture_us, data } => put(w, 0x0B, &[&[*key as u8 | (*recovery as u8) << 1], &capture_us.to_le_bytes(), data]),
            ToDaemon::Restart2(accept) => put(w, 0x0C, &[&serde_json::to_vec(accept)?]),
            ToDaemon::Rumble { pad, large, small } => put(w, 0x0D, &[&[*pad, *large, *small]]),
            ToDaemon::RequestUhid { roles } => put(w, 0x23, &[&[*roles]]),
        }
    }

    pub fn read(r: &mut impl Read) -> io::Result<Option<Self>> {
        let Some((kind, b)) = get(r)? else { return Ok(None) };
        let text = |b: Vec<u8>| String::from_utf8(b).map_err(|_| bad("not text"));
        Ok(Some(match kind {
            0x01 => ToDaemon::Hello { features: serde_json::from_slice(&b)? },
            0x02 => ToDaemon::Accepted(serde_json::from_slice(&b)?),
            0x0F => ToDaemon::AcceptedFast(serde_json::from_slice(&b)?),
            0x03 => ToDaemon::Refused(text(b)?),
            0x0E if b.len() >= 25 => {
                let us = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
                ToDaemon::Frame { key: b[0] & 1 != 0, recovery: b[0] & 2 != 0, capture_us: us(1), encode_us: Some(us(9)..us(17)), data: b[25..].to_vec() }
            }
            0x04 if b.len() >= 9 => ToDaemon::Frame { key: b[0] & 1 != 0, recovery: b[0] & 2 != 0, capture_us: u64::from_le_bytes(b[1..9].try_into().unwrap()), encode_us: None, data: b[9..].to_vec() },
            0x05 if b.len() >= 16 => {
                let n = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
                ToDaemon::CursorShape(CursorShape { width: n(0), height: n(4), hot_x: n(8) as i32, hot_y: n(12) as i32, rgba: b[16..].to_vec() })
            }
            0x06 | 0x21 | 0x22 => match FastToDaemon::parse(kind, &b)? {
                FastToDaemon::CursorAt { x, y, visible, motion, epoch } => ToDaemon::CursorAt { x, y, visible, motion, epoch },
                FastToDaemon::MotionRefused => ToDaemon::MotionRefused,
                FastToDaemon::ClickReply { seq, sample } => ToDaemon::ClickReply { seq, sample },
                FastToDaemon::FenceAck { .. } | FastToDaemon::Sound(_) | FastToDaemon::Rumble { .. } => unreachable!(),
            },
            0x20 => ToDaemon::Control(text(b)?),
            0x07 => ToDaemon::Message(serde_json::from_slice(&b)?),
            0x08 => ToDaemon::Sound(Packet::parse(&b).map_err(|_| bad("sound packet"))?),
            0x09 => ToDaemon::Blob(get_blob(&b)?),
            0x0A => ToDaemon::Restart(serde_json::from_slice(&b)?),
            0x0B if b.len() >= 9 => ToDaemon::Frame2 { key: b[0] & 1 != 0, recovery: b[0] & 2 != 0, capture_us: u64::from_le_bytes(b[1..9].try_into().unwrap()), data: b[9..].to_vec() },
            0x0C => ToDaemon::Restart2(serde_json::from_slice(&b)?),
            0x0D if b.len() == 3 => ToDaemon::Rumble { pad: b[0], large: b[1], small: b[2] },
            0x23 if b.len() == 1 => ToDaemon::RequestUhid { roles: b[0] },
            _ => return Err(bad("unknown message for the daemon")),
        }))
    }
}

#[derive(Clone)]
struct AgentInput {
    progress: Option<Arc<AtomicU64>>,
    feedback: Option<mpsc::Sender<FastToDaemon>>,
    clock: Option<fn() -> i64>,
}

impl AgentInput {
    fn reply(&self, message: FastToDaemon) {
        if let Some(tx) = &self.feedback { let _ = tx.send(message); }
    }

    fn event_kind(event: &Event) -> Option<&'static str> {
        match event {
            Event::PointerBy { .. } => Some("rel"),
            Event::PointerTo { .. } => Some("abs"),
            Event::Button { down: true, .. } | Event::ButtonAt { down: true, .. } => Some("button_down"),
            Event::Button { down: false, .. } | Event::ButtonAt { down: false, .. } => Some("button_up"),
            Event::Key { down: true, .. } => Some("key_down"),
            Event::Key { down: false, .. } => Some("key_up"),
            Event::Scroll { .. } => Some("scroll"),
            _ => None,
        }
    }

    fn stamp(&self, kind: &'static str, seq: u64) -> Option<InputStamp> {
        let now = self.clock?;
        let t = now();
        Some(InputStamp { kind, route: "relay", seq, recv: t, queued: t, dequeued: t })
    }

    fn dispatch(&self, backend: &mut (impl InputBackend + ?Sized), input: FastToAgent) {
        let progress = |id| {
            if let Some(p) = &self.progress { p.store(id, Ordering::SeqCst); }
        };
        match input {
            FastToAgent::Input { event, motion_id } => {
                let moved = matches!(event, Event::PointerTo { .. } | Event::PointerBy { .. });
                let stamp = self.clock.and_then(|_| Self::event_kind(&event))
                    .and_then(|kind| self.stamp(kind, motion_id.unwrap_or(0)));
                if let Some(id) = motion_id {
                    progress(u64::MAX);
                    if let Some(s) = stamp { backend.begin_input(s); }
                    backend.input_motion(event, id);
                    if stamp.is_some() { backend.end_input(); }
                    progress(id);
                } else {
                    if let Some(s) = stamp { backend.begin_input(s); }
                    backend.input(event);
                    if stamp.is_some() { backend.end_input(); }
                }
                if moved { backend.pointer_moved(); }
            }
            FastToAgent::ButtonAt { x, y, button, down, motion_id, receipt, seq } => {
                let stamp = self.stamp("button_at", motion_id);
                progress(u64::MAX);
                if let Some(s) = stamp { backend.begin_input(s); }
                let sample = backend.button_at_motion(x, y, button, down, motion_id, receipt);
                if stamp.is_some() { backend.end_input(); }
                progress(motion_id);
                if receipt.is_some() {
                    self.reply(FastToDaemon::ClickReply { seq, sample });
                }
                backend.pointer_moved();
            }
            FastToAgent::Click { button, probe, seq } => {
                let stamp = self.stamp("click", 0);
                if let Some(s) = stamp { backend.begin_input(s); }
                let sample = backend.click(button, probe);
                if stamp.is_some() { backend.end_input(); }
                self.reply(FastToDaemon::ClickReply { seq, sample });
            }
            FastToAgent::ReleaseInput(up) => backend.release_input(up),
            FastToAgent::Fence { .. } => unreachable!("only the input worker receives fences"),
        }
    }
}

enum InputChannel {
    Fast(UnixStream),
    Main(mpsc::SyncSender<FastToAgent>),
}

enum InputSource {
    Fast {
        reader: BufReader<UnixStream>,
        current_timeout: Option<Duration>,
    },
    Main(mpsc::Receiver<FastToAgent>),
}

enum PollInput {
    Message(FastToAgent),
    Timeout,
    Retry,
    Closed,
}

fn has_complete_fast_record(buf: &[u8]) -> bool {
    if buf.len() < 4 {
        return false;
    }
    let len = u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize;
    len > 0 && buf.len() >= 4usize.saturating_add(len)
}

fn quantize_fast_timeout(wait: Duration) -> Duration {
    let ms = ((wait.as_nanos() + 999_999) / 1_000_000).max(1) as u64;
    Duration::from_millis(ms)
}

fn set_fast_timeout(
    reader: &BufReader<UnixStream>,
    current: &mut Option<Duration>,
    want: Option<Duration>,
) -> bool {
    if *current == want {
        return true;
    }
    if reader.get_ref().set_read_timeout(want).is_err() {
        return false;
    }
    *current = want;
    true
}

impl InputSource {
    fn next(&mut self) -> Option<FastToAgent> {
        match self {
            Self::Fast { reader, .. } => FastToAgent::read(reader).ok().flatten(),
            Self::Main(rx) => rx.recv().ok(),
        }
    }

    fn next_timeout(&mut self, wait: Duration) -> PollInput {
        match self {
            Self::Main(rx) => match rx.recv_timeout(wait) {
                Ok(msg) => PollInput::Message(msg),
                Err(mpsc::RecvTimeoutError::Timeout) => PollInput::Timeout,
                Err(mpsc::RecvTimeoutError::Disconnected) => PollInput::Closed,
            },
            Self::Fast { reader, current_timeout } => {
                if reader.buffer().is_empty() {
                    let want = Some(quantize_fast_timeout(wait));
                    if !set_fast_timeout(reader, current_timeout, want) {
                        return PollInput::Closed;
                    }
                    match reader.fill_buf() {
                        Ok(&[]) => return PollInput::Closed,
                        Ok(_) => {}
                        Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                            return PollInput::Timeout;
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => return PollInput::Retry,
                        Err(_) => return PollInput::Closed,
                    }
                }
                // Only clear SO_RCVTIMEO when the remaining record is incomplete in memory so
                // FastToAgent::read never times out mid-record while complete frames skip setsockopt.
                if !has_complete_fast_record(reader.buffer())
                    && !set_fast_timeout(reader, current_timeout, None)
                {
                    return PollInput::Closed;
                }
                match FastToAgent::read(reader) {
                    Ok(Some(msg)) => PollInput::Message(msg),
                    Ok(None) | Err(_) => PollInput::Closed,
                }
            }
        }
    }
}

impl Drop for InputSource {
    fn drop(&mut self) {
        // A failed reader (including a backend panic) must wake the broker
        // even while the cursor writer still holds a copy of the socket.
        if let Self::Fast { reader, .. } = self {
            let _ = reader.get_ref().shutdown(Shutdown::Both);
        }
    }
}

struct AgentWorker {
    channel: InputChannel,
    paused: mpsc::Receiver<mpsc::Sender<()>>,
    thread: thread::JoinHandle<()>,
}

impl AgentWorker {
    fn start(mut backend: Box<dyn InputBackend>, input: AgentInput, fast: Option<&UnixStream>) -> io::Result<Self> {
        let (ready, paused) = mpsc::channel();
        let (channel, mut source) = match fast {
            Some(s) => (
                InputChannel::Fast(s.try_clone()?),
                InputSource::Fast {
                    reader: BufReader::new(s.try_clone()?),
                    current_timeout: None,
                },
            ),
            None => {
                let (tx, rx) = mpsc::sync_channel(256);
                (InputChannel::Main(tx), InputSource::Main(rx))
            }
        };
        let thread = thread::Builder::new().name("agent input".into()).spawn(move || {
            let interval = backend.maintenance_interval().map(|d| d.max(Duration::from_millis(1)));
            let mut last_maintain = Instant::now();
            loop {
                let message = if let Some(interval) = interval {
                    let wait = interval.saturating_sub(last_maintain.elapsed());
                    if wait.is_zero() {
                        backend.maintain_input(true);
                        last_maintain = Instant::now();
                        continue;
                    }
                    match source.next_timeout(wait) {
                        PollInput::Message(msg) => msg,
                        PollInput::Timeout => {
                            backend.maintain_input(true);
                            last_maintain = Instant::now();
                            continue;
                        }
                        PollInput::Retry => continue,
                        PollInput::Closed => break,
                    }
                } else {
                    let Some(msg) = source.next() else { break };
                    msg
                };
                if let FastToAgent::Fence { seq } = message {
                    // The daemon may resume its own worker as soon as it has
                    // written Configure. Keep this worker parked until the
                    // desktop has actually finished applying it.
                    let (resume, wait) = mpsc::channel();
                    if ready.send(resume).is_err() { break; }
                    if matches!(source, InputSource::Fast { .. }) { input.reply(FastToDaemon::FenceAck { seq }); }
                    if wait.recv().is_err() { break; }
                } else {
                    input.dispatch(&mut *backend, message);
                }
            }
            backend.finish_input();
        })?;
        Ok(Self { channel, paused, thread })
    }

    fn enqueue(&self, event: FastToAgent) -> Result<()> {
        match &self.channel {
            InputChannel::Main(tx) => tx.send(event).map_err(|_| anyhow::anyhow!("input worker stopped")),
            InputChannel::Fast(_) => bail!("input on two sockets"),
        }
    }

    fn fence(&self) -> Result<mpsc::Sender<()>> {
        if matches!(self.channel, InputChannel::Main(_)) {
            self.enqueue(FastToAgent::Fence { seq: 0 })?;
        }
        self.paused.recv_timeout(INPUT_TIMEOUT).context("desktop input fence")
    }

    fn stop(self) {
        // Wake a reader blocked either in read or at a layout barrier.
        drop(self.paused);
        match self.channel {
            InputChannel::Fast(socket) => { let _ = socket.shutdown(Shutdown::Read); }
            InputChannel::Main(tx) => drop(tx),
        }
        let _ = self.thread.join();
    }
}

struct Session {
    writer: Arc<Mutex<UnixStream>>,
    uhid_requester: UhidRequester,
    // Blob IDs survive client changes. A file can still be draining after Left.
    blobs: Arc<std::sync::atomic::AtomicU32>,
    input: Option<AgentInput>,
    link: Option<Link>,
    worker: Option<AgentWorker>,
    carrying: Vec<thread::JoinHandle<()>>,
}

impl Session {
    fn stop(&mut self, handler: &mut dyn HostHandler) {
        self.uhid_requester.set_supported(false);
        self.link = None;
        if self.input.take().is_none() { return; }
        if let Some(worker) = self.worker.take() { worker.stop(); }
        handler.left();
        for t in self.carrying.drain(..) { let _ = t.join(); }
    }

    fn deliver(&self, handler: &mut dyn HostHandler, message: FastToAgent) -> Result<()> {
        if let Some(worker) = &self.worker {
            worker.enqueue(message)?;
        } else if let Some(input) = &self.input {
            input.dispatch(handler, message);
        }
        Ok(())
    }

    fn start(&mut self, handler: &mut dyn HostHandler, info: ClientInfo, elapsed_us: u64, config: Option<InputConfig>) -> Result<()> {
        self.stop(handler);
        self.uhid_requester.set_supported(config.is_some_and(|c| c.uhid_ipc));
        let (mut link, end) = Link::agent_pipe(elapsed_us, info.frame_clock_us, config.unwrap_or_default());
        let feedback = config.map(|_| {
            let (tx, rx) = mpsc::channel();
            link.feedback = Some(tx);
            rx
        });
        let progress = link.motion_progress();
        let link_feedback = link.feedback.clone();
        let session_link = link.clone();
        let accept = match handler.connected(&info, link) {
            Ok(accept) => accept,
            Err(why) => {
                self.uhid_requester.set_supported(false);
                ToDaemon::Refused(why).write(&mut *self.writer.lock().unwrap())?;
                return Ok(());
            }
        };
        self.link = Some(session_link);
        let input = AgentInput {
            progress,
            feedback: link_feedback,
            clock: handler.input_clock(),
        };
        self.input = Some(input.clone());
        let backend = handler.input_backend();
        // The daemon only starts writing after it has consumed
        // the complete acceptance, including the descriptor.
        let pair = if backend.is_some() && config.is_some() { UnixStream::pair().ok() } else { None };
        let (fast, peer) = pair.unzip();
        if let Some(s) = &fast { s.set_write_timeout(Some(INPUT_TIMEOUT))?; }
        // Write Accepted / AcceptedFast (+ SCM_RIGHTS) BEFORE spawning AgentWorker or calling
        // handler.accepted(), so no RequestUhid can ever reach remotemand ahead of acceptance.
        {
            let mut w = self.writer.lock().unwrap();
            if let Some(peer) = peer {
                ToDaemon::AcceptedFast(accept).write(&mut *w)?;
                send_fast_channel(&w, &peer)?;
            } else {
                ToDaemon::Accepted(accept).write(&mut *w)?;
            }
        }
        if let Some(backend) = backend {
            self.worker = Some(AgentWorker::start(backend, input, fast.as_ref())?);
        }
        handler.accepted();
        if let Some(rx) = feedback {
            let w = self.writer.clone();
            self.carrying.push(thread::Builder::new().name("to daemon: cursor".into()).spawn(move || {
                let mut fast = fast;
                while let Ok(message) = rx.recv() {
                    let result = match &mut fast {
                        Some(s) => message.write(s),
                        None => message.write(&mut *w.lock().unwrap()),
                    };
                    if result.is_err() {
                        if let Some(s) = &fast { let _ = s.shutdown(Shutdown::Both); }
                        break;
                    }
                }
            })?);
        }
        self.carry(end)?;
        Ok(())
    }

    fn carry(&mut self, mut end: crate::host::LinkEnd) -> io::Result<()> {
        let w = self.writer.clone();
        self.carrying.push(thread::Builder::new().name("to daemon: frames".into()).spawn(move || {
            while let Some(out) = end.frames.blocking_recv() {
                let m = match out {
                    Out::Frame(f) => ToDaemon::Frame { key: f.key, recovery: f.recovery, capture_us: f.capture_us, encode_us: f.encode_us, data: f.data },
                    Out::Restart(accept) => ToDaemon::Restart(accept),
                    Out::Second(second) => match *second {
                        Out::Frame(f) => ToDaemon::Frame2 { key: f.key, recovery: f.recovery, capture_us: f.capture_us, data: f.data },
                        Out::Restart(accept) => ToDaemon::Restart2(accept),
                        Out::Second(_) => continue,
                    },
                };
                if m.write(&mut *w.lock().unwrap()).is_err() {
                    break;
                }
            }
        })?);
        let (w, blobs) = (self.writer.clone(), self.blobs.clone());
        self.carrying.push(thread::Builder::new().name("to daemon: the rest".into()).spawn(move || {
            while let Some(c) = end.cursor.blocking_recv() {
                let m = match c {
                    CursorMsg::Shape(s) => ToDaemon::CursorShape(s),
                    CursorMsg::MotionRefused => ToDaemon::MotionRefused,
                    CursorMsg::At { x, y, visible, motion, sampled_epoch: epoch } => ToDaemon::CursorAt { x, y, visible, motion, epoch },
                    CursorMsg::Message(m) => ToDaemon::Message(m),
                    CursorMsg::Sound(p) => ToDaemon::Sound(p),
                    CursorMsg::Rumble(pad, large, small) => ToDaemon::Rumble { pad, large, small },
                    CursorMsg::Blob { kind, header, mut content } => {
                        // Carried by a thread of its own, so a long file
                        // doesn't hold up the cursor or the sound.
                        let id = blobs.fetch_add(1, std::sync::atomic::Ordering::Relaxed).wrapping_add(1);
                        let w = w.clone();
                        let _ = thread::Builder::new().name("to daemon: blob".into()).spawn(move || {
                            let say = |event: BlobEvent| ToDaemon::Blob(event).write(&mut *w.lock().unwrap()).is_ok();
                            if !say(BlobEvent::Open { id, kind, header }) {
                                return;
                            }
                            loop {
                                match content.blocking_recv() {
                                    Some(Chunk::Data(bytes)) => {
                                        if !say(BlobEvent::Data { id, bytes }) {
                                            return;
                                        }
                                    }
                                    Some(Chunk::End) => {
                                        say(BlobEvent::Close { id, complete: true });
                                        return;
                                    }
                                    None => {
                                        say(BlobEvent::Close { id, complete: false });
                                        return;
                                    }
                                }
                            }
                        });
                        continue;
                    }
                };
                if m.write(&mut *w.lock().unwrap()).is_err() {
                    break;
                }
            }
        })?);
        Ok(())
    }

    fn serve(&mut self, reader: &mut UnixStream, handler: &mut dyn HostHandler) -> Result<()> {
        while let Some(message) = ToAgent::read(reader).context("the daemon's socket")? {
            let serving = self.input.is_some();
            match message {
                ToAgent::Client { info, elapsed_us } => self.start(handler, info, elapsed_us, None)?,
                ToAgent::ClientV2 { info, elapsed_us, input } => self.start(handler, info, elapsed_us, Some(input))?,
                ToAgent::Keyframe if serving => handler.keyframe(),
                ToAgent::Lost { first, last } if serving => handler.lost(first, last),
                ToAgent::Input(event) if serving => self.deliver(handler, FastToAgent::Input { event, motion_id: None })?,
                ToAgent::Direct(input) if serving => self.deliver(handler, input)?,
                ToAgent::Message(message) if serving => {
                    let resume = if matches!(message, Message::Configure { .. } | Message::Display { .. }) {
                        self.worker.as_ref().map(AgentWorker::fence).transpose()?
                    } else { None };
                    handler.message(&message);
                    if let Some(resume) = resume { let _ = resume.send(()); }
                }
                ToAgent::Mic(packet) if serving => handler.mic(&packet),
                ToAgent::Camera(frame) if serving => handler.camera(&frame),
                ToAgent::Blob(event) if serving => handler.blob(&event),
                ToAgent::Bitrate(bps) if serving => handler.bitrate(bps),
                ToAgent::Gaming(on) if serving => handler.gaming(on),
                ToAgent::RttUs(rtt_us) if serving => handler.rtt_us(rtt_us),
                ToAgent::VsyncPhase { next_vsync_host_us, period_us, margin_us } if serving => {
                    handler.vsync_phase(remoteman_proto::media::VsyncDatagram { next_vsync_host_us, period_us, margin_us });
                }
                ToAgent::ClockOrigin(origin_us) if serving => {
                    if origin_us != 0 && let Some(link) = &self.link {
                        link.set_clock_origin_monotonic_us(origin_us);
                    }
                }
                ToAgent::UhidGranted { count, roles } => {
                    let prev_timeout = reader.read_timeout().ok().flatten();
                    reader.set_read_timeout(Some(UHID_RECV_TIMEOUT)).context("set uhid fd timeout")?;
                    let fds = recv_uhid_fds(reader, count as usize);
                    let restore = reader.set_read_timeout(prev_timeout);
                    let fds = fds.context("receive uhid fds")?;
                    restore.context("restore read timeout")?;
                    if serving {
                        handler.uhid_granted(roles, fds);
                    }
                }
                ToAgent::UhidDenied { reason } if serving => handler.uhid_denied(reason),
                ToAgent::RevokeInput if serving => handler.revoke_uhid(),
                ToAgent::Left => self.stop(handler),
                _ => {}
            }
        }
        Ok(())
    }
}

/// The agent's side: serve whatever clients the daemon at the other end of `socket` hands
/// over, with the same handler a standalone host would use. Returns when the daemon goes away.
pub fn run_agent(socket: UnixStream, mut features: Vec<String>, mut handler: impl HostHandler) -> Result<()> {
    let mut reader = socket.try_clone().context("the daemon's socket")?;
    let writer = Arc::new(Mutex::new(socket));
    if features.iter().any(|f| f == "input") && !features.iter().any(|f| f == DIRECTWIRE) {
        features.push(DIRECTWIRE.into());
    }
    if features.iter().any(|f| f == "input") && !features.iter().any(|f| f == UHID_IPC) {
        features.push(UHID_IPC.into());
    }
    if !features.iter().any(|f| f == WAN_IPC) {
        features.push(WAN_IPC.into());
    }
    ToDaemon::Hello { features }.write(&mut *writer.lock().unwrap()).context("say hello to the daemon")?;
    let uhid_requester = UhidRequester::new(writer.clone());
    handler.attach_uhid_requester(uhid_requester.clone());
    let mut session = Session { writer, uhid_requester, blobs: Arc::default(), input: None, link: None, worker: None, carrying: Vec::new() };
    let result = session.serve(&mut reader, &mut handler);
    // Also end any writes still in progress when the daemon went away.
    let _ = reader.shutdown(Shutdown::Both);
    session.stop(&mut handler);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Chroma, Codec, Display, Mode};

    #[test]
    fn primary_frame_timing_survives_ipc_and_legacy_frames_keep_their_layout() {
        for timing in [None, Some(11..19)] {
            let frame = ToDaemon::Frame { key: false, recovery: true, capture_us: 7, encode_us: timing.clone(), data: vec![8, 9] };
            let mut wire = Vec::new();
            frame.write(&mut wire).unwrap();
            assert_eq!(wire[4], if timing.is_some() { 0x0E } else { 0x04 });
            let Some(ToDaemon::Frame { key, recovery, capture_us, encode_us, data }) = ToDaemon::read(&mut &wire[..]).unwrap() else { panic!("missing frame") };
            assert!(!key && recovery);
            assert_eq!((capture_us, encode_us, data), (7, timing, vec![8, 9]));
        }
        assert!(!Link::pipe(0).0.measure_frames());
        let link = Link::agent_pipe(0, Some(1), InputConfig::default()).0;
        assert!(link.measure_frames());
        assert!(!link.second().measure_frames());
    }

    /// Sends numbered frames as fast as the link takes them, from inside `connected` on.
    struct Counting {
        stop: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
        inputs: Arc<Mutex<Vec<Event>>>,
    }

    impl HostHandler for Counting {
        fn connected(&mut self, client: &ClientInfo, link: Link) -> Result<Accept, String> {
            if client.name == "unwelcome" {
                return Err("no".into());
            }
            self.stop = Arc::new(AtomicBool::new(false));
            let stop = self.stop.clone();
            self.thread = Some(std::thread::spawn(move || {
                let mut n = 0u32;
                while !stop.load(Ordering::Relaxed) && link.send_frame(&n.to_le_bytes(), n == 0, 7) {
                    n += 1;
                }
            }));
            // Frames are already waiting in the link by the time this returns.
            std::thread::sleep(std::time::Duration::from_millis(30));
            Ok(Accept { mode: Mode { codec: Codec::Av1, chroma: Chroma::C420, depth: 10 }, width: client.display.width, height: 2, refresh: 120, colour: "bt709".into(), sdr_white: 0, peak: 0 })
        }
        fn keyframe(&mut self) {}
        fn input(&mut self, event: Event) {
            self.inputs.lock().unwrap().push(event);
        }
        fn left(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    /// Opens a blob for each client and never finishes it, as a file still being read when
    /// the client goes.
    struct Sending(Vec<crate::BlobSender>);

    impl HostHandler for Sending {
        fn connected(&mut self, client: &ClientInfo, link: Link) -> Result<Accept, String> {
            self.0.push(link.open_blob(remoteman_proto::media::BLOB_FILE, format!("for {}", client.name)));
            Ok(Accept { mode: Mode { codec: Codec::Av1, chroma: Chroma::C420, depth: 10 }, width: 2, height: 2, refresh: 60, colour: "bt709".into(), sdr_white: 0, peak: 0 })
        }
        fn keyframe(&mut self) {}
        fn input(&mut self, _event: Event) {}
        fn left(&mut self) {}
    }

    #[test]
    fn a_blob_of_the_next_client_never_shares_a_number_with_one_still_in_flight() {
        let (agent, mut daemon) = UnixStream::pair().unwrap();
        let running = std::thread::spawn(move || run_agent(agent, vec![], Sending(Vec::new())));
        let mut opened = Vec::new();
        for name in ["one", "two"] {
            client(name, 2).write(&mut daemon).unwrap();
            while opened.iter().filter(|(_, h)| *h == format!("for {name}")).count() == 0 {
                if let Some(ToDaemon::Blob(BlobEvent::Open { id, header, .. })) = ToDaemon::read(&mut daemon).unwrap() {
                    opened.push((id, header));
                }
            }
        }
        assert_ne!(opened[0].0, opened[1].0, "the first client's unfinished blob and the second client's have one number: {opened:?}");
        daemon.shutdown(std::net::Shutdown::Write).unwrap();
        while let Ok(Some(_)) = ToDaemon::read(&mut daemon) {}
        running.join().unwrap().unwrap();
    }

    fn client(name: &str, width: u32) -> ToAgent {
        let display = Display { width, height: 2, scale: 1.0, refresh: 120, placement: Default::default(), hdr: false, headroom: 0.0 };
        ToAgent::Client { info: ClientInfo { name: name.into(), fingerprint: "f".into(), display, decoders: vec![], cursor: false, unlock: None, attach_only: false, logged_in_here: false, frame_clock_us: None }, elapsed_us: 5 }
    }

    /// The next `count` frames' numbers, having skipped nothing else.
    fn frames(daemon: &mut UnixStream, count: u32) -> Vec<u32> {
        (0..count)
            .map(|_| match ToDaemon::read(daemon).unwrap() {
                Some(ToDaemon::Frame { data, capture_us: 7, .. }) => u32::from_le_bytes(data[..4].try_into().unwrap()),
                _ => panic!("expected a frame"),
            })
            .collect()
    }

    #[test]
    fn an_agent_serves_clients_in_order() {
        let (agent, mut daemon) = UnixStream::pair().unwrap();
        let inputs = Arc::new(Mutex::new(Vec::new()));
        let handler = Counting { stop: Arc::default(), thread: None, inputs: inputs.clone() };
        let running = std::thread::spawn(move || run_agent(agent, vec!["video".into()], handler));
        assert!(matches!(ToDaemon::read(&mut daemon).unwrap(), Some(ToDaemon::Hello { features }) if features == ["video", WAN_IPC]));

        // A refusal comes back as one, and nothing else.
        client("unwelcome", 2).write(&mut daemon).unwrap();
        assert!(matches!(ToDaemon::read(&mut daemon).unwrap(), Some(ToDaemon::Refused(why)) if why == "no"));

        // Accepted first, then frames from 0 with none missing, though they were made before
        // the acceptance was written.
        client("one", 64).write(&mut daemon).unwrap();
        assert!(matches!(ToDaemon::read(&mut daemon).unwrap(), Some(ToDaemon::Accepted(a)) if a.width == 64));
        assert_eq!(frames(&mut daemon, 50), (0..50).collect::<Vec<_>>());
        ToAgent::Input(Event::Key { usage: 4, down: true }).write(&mut daemon).unwrap();

        // A second client takes the first one's place: after its acceptance, only its frames,
        // from 0 again. (Whatever the first still had in flight comes before the acceptance.)
        client("two", 128).write(&mut daemon).unwrap();
        loop {
            match ToDaemon::read(&mut daemon).unwrap() {
                Some(ToDaemon::Frame { .. }) => {}
                Some(ToDaemon::Accepted(a)) => {
                    assert_eq!(a.width, 128);
                    break;
                }
                _ => panic!("expected frames, then an acceptance"),
            }
        }
        assert_eq!(frames(&mut daemon, 50), (0..50).collect::<Vec<_>>());
        assert_eq!(*inputs.lock().unwrap(), [Event::Key { usage: 4, down: true }]);

        // The daemon going away ends it cleanly. Keep reading meanwhile, as the daemon would,
        // so the agent isn't stuck writing a frame nobody takes.
        ToAgent::Left.write(&mut daemon).unwrap();
        daemon.shutdown(std::net::Shutdown::Write).unwrap();
        while let Ok(Some(_)) = ToDaemon::read(&mut daemon) {}
        running.join().unwrap().unwrap();
    }

    #[test]
    fn wan_to_agent_and_fast_media_variants_roundtrip() {
        let mut wire = Vec::new();
        ToAgent::Bitrate(24_500_000).write(&mut wire).unwrap();
        ToAgent::Gaming(true).write(&mut wire).unwrap();
        ToAgent::Gaming(false).write(&mut wire).unwrap();
        ToAgent::RttUs(31_250).write(&mut wire).unwrap();
        ToAgent::VsyncPhase { next_vsync_host_us: 987_654_321, period_us: 8333, margin_us: 1500 }
            .write(&mut wire)
            .unwrap();
        ToAgent::ClockOrigin(123_456_789_012).write(&mut wire).unwrap();
        let mut r = &wire[..];
        assert!(matches!(ToAgent::read(&mut r).unwrap(), Some(ToAgent::Bitrate(24_500_000))));
        assert!(matches!(ToAgent::read(&mut r).unwrap(), Some(ToAgent::Gaming(true))));
        assert!(matches!(ToAgent::read(&mut r).unwrap(), Some(ToAgent::Gaming(false))));
        assert!(matches!(ToAgent::read(&mut r).unwrap(), Some(ToAgent::RttUs(31_250))));
        assert!(matches!(
            ToAgent::read(&mut r).unwrap(),
            Some(ToAgent::VsyncPhase { next_vsync_host_us: 987_654_321, period_us: 8333, margin_us: 1500 })
        ));
        assert!(matches!(ToAgent::read(&mut r).unwrap(), Some(ToAgent::ClockOrigin(123_456_789_012))));
        assert!(ToAgent::read(&mut r).unwrap().is_none());

        // Malformed Gaming value (> 1) and truncated ClockOrigin are rejected.
        let bad_gaming = [2u8, 0, 0, 0, 0x1C, 2];
        assert!(ToAgent::read(&mut &bad_gaming[..]).is_err());
        let bad_origin = [5u8, 0, 0, 0, 0x1F, 1, 2, 3, 4];
        assert!(ToAgent::read(&mut &bad_origin[..]).is_err());

        // FastToDaemon::Sound and FastToDaemon::Rumble roundtrip over both FastToDaemon and legacy ToDaemon readers.
        let pkt = Packet { kind: remoteman_proto::media::KIND_SOUND, start: true, seq: 77, time_us: 55_000, data: vec![0xAA; 180] };
        let mut fast_wire = Vec::new();
        FastToDaemon::Sound(pkt.clone()).write(&mut fast_wire).unwrap();
        FastToDaemon::Rumble { pad: 1, large: 220, small: 45 }.write(&mut fast_wire).unwrap();

        let mut rf = &fast_wire[..];
        assert_eq!(FastToDaemon::read(&mut rf).unwrap(), Some(FastToDaemon::Sound(pkt.clone())));
        assert_eq!(FastToDaemon::read(&mut rf).unwrap(), Some(FastToDaemon::Rumble { pad: 1, large: 220, small: 45 }));
        assert_eq!(FastToDaemon::read(&mut rf).unwrap(), None);

        let mut rd = &fast_wire[..];
        assert!(matches!(ToDaemon::read(&mut rd).unwrap(), Some(ToDaemon::Sound(got)) if got == pkt));
        assert!(matches!(ToDaemon::read(&mut rd).unwrap(), Some(ToDaemon::Rumble { pad: 1, large: 220, small: 45 })));
        assert!(ToDaemon::read(&mut rd).unwrap().is_none());
    }

    #[test]
    fn fast_socket_routes_sound_and_rumble_past_blocked_video_and_delivers_wan_callbacks() {
        struct WanAgent {
            link: Option<Link>,
            events: mpsc::Sender<String>,
        }
        struct NoopBackend;
        impl InputBackend for NoopBackend {
            fn input(&mut self, _: Event) {}
        }
        impl HostHandler for WanAgent {
            fn connected(&mut self, _: &ClientInfo, link: Link) -> Result<Accept, String> {
                self.link = Some(link);
                Ok(Accept { mode: Mode { codec: Codec::Hevc, chroma: Chroma::C420, depth: 8 }, width: 640, height: 480, refresh: 60, colour: "bt709".into(), sdr_white: 0, peak: 0 })
            }
            fn input_backend(&mut self) -> Option<Box<dyn InputBackend>> { Some(Box::new(NoopBackend)) }
            fn keyframe(&mut self) {
                self.link.as_ref().unwrap().send_frame(&vec![7u8; 2 << 20], true, 1);
            }
            fn bitrate(&mut self, bps: u32) { let _ = self.events.send(format!("bitrate:{bps}")); }
            fn gaming(&mut self, on: bool) {
                let _ = self.events.send(format!("gaming:{on}"));
                let link = self.link.as_ref().unwrap();
                link.send_sound(true, 1, 100, &[1, 2, 3, 4]);
                link.rumble(0, 128, 64);
            }
            fn rtt_us(&mut self, rtt: u64) { let _ = self.events.send(format!("rtt:{rtt}")); }
            fn vsync_phase(&mut self, p: remoteman_proto::media::VsyncDatagram) {
                let _ = self.events.send(format!("vsync:{}:{}:{}", p.next_vsync_host_us, p.period_us, p.margin_us));
            }
            fn input(&mut self, _: Event) {}
            fn left(&mut self) { self.link = None; }
        }

        let (agent_sock, mut daemon) = UnixStream::pair().unwrap();
        daemon.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || run_agent(agent_sock, vec!["input".into()], WanAgent { link: None, events: tx }));
        assert!(matches!(ToDaemon::read(&mut daemon).unwrap(), Some(ToDaemon::Hello { features }) if features.iter().any(|f| f == DIRECTWIRE) && features.iter().any(|f| f == WAN_IPC)));

        let display = Display { width: 640, height: 480, scale: 1.0, refresh: 60, placement: Default::default(), hdr: false, headroom: 0.0 };
        let info = ClientInfo { name: "v".into(), fingerprint: "f".into(), display, decoders: vec![], cursor: false, unlock: None, attach_only: false, logged_in_here: false, frame_clock_us: None };
        ToAgent::ClientV2 { info, elapsed_us: 0, input: InputConfig { fast_media: true, ..InputConfig::default() } }.write(&mut daemon).unwrap();
        assert!(matches!(ToDaemon::read(&mut daemon).unwrap(), Some(ToDaemon::AcceptedFast(_))));
        let mut fast = recv_fast_channel(&daemon).unwrap();
        fast.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

        // Trigger a large keyframe on main and read only its 5-byte header so main writer stays blocked.
        ToAgent::Keyframe.write(&mut daemon).unwrap();
        let mut head = [0u8; 5];
        daemon.read_exact(&mut head).unwrap();
        assert_eq!(head[4], 0x04);

        // Send all 4 new ToAgent commands; Gaming also emits Sound + Rumble which MUST bypass blocked main via fast socket!
        ToAgent::Bitrate(18_000_000).write(&mut daemon).unwrap();
        ToAgent::RttUs(25_000).write(&mut daemon).unwrap();
        ToAgent::VsyncPhase { next_vsync_host_us: 1000, period_us: 16666, margin_us: 2000 }.write(&mut daemon).unwrap();
        ToAgent::Gaming(true).write(&mut daemon).unwrap();

        assert_eq!(rx.recv_timeout(Duration::from_secs(3)).unwrap(), "bitrate:18000000");
        assert_eq!(rx.recv_timeout(Duration::from_secs(3)).unwrap(), "rtt:25000");
        assert_eq!(rx.recv_timeout(Duration::from_secs(3)).unwrap(), "vsync:1000:16666:2000");
        assert_eq!(rx.recv_timeout(Duration::from_secs(3)).unwrap(), "gaming:true");

        assert!(matches!(FastToDaemon::read(&mut fast).unwrap(), Some(FastToDaemon::Sound(p)) if p.seq == 1 && p.data == [1, 2, 3, 4]));
        assert_eq!(FastToDaemon::read(&mut fast).unwrap(), Some(FastToDaemon::Rumble { pad: 0, large: 128, small: 64 }));

        let _ = daemon.shutdown(Shutdown::Write);
        let mut sink = [0u8; 65536];
        while let Ok(n) = daemon.read(&mut sink) {
            if n == 0 { break; }
        }
        handle.join().unwrap().unwrap();
    }

    #[test]
    fn legacy_daemon_without_fast_media_receives_sound_and_rumble_on_main_socket() {
        struct LegacyCompatAgent {
            link: Option<Link>,
        }
        struct NoopBackend;
        impl InputBackend for NoopBackend {
            fn input(&mut self, _: Event) {}
        }
        impl HostHandler for LegacyCompatAgent {
            fn connected(&mut self, _: &ClientInfo, link: Link) -> Result<Accept, String> {
                assert!(!link.input_config().fast_media);
                self.link = Some(link);
                Ok(Accept { mode: Mode { codec: Codec::Hevc, chroma: Chroma::C420, depth: 8 }, width: 640, height: 480, refresh: 60, colour: "bt709".into(), sdr_white: 0, peak: 0 })
            }
            fn input_backend(&mut self) -> Option<Box<dyn InputBackend>> { Some(Box::new(NoopBackend)) }
            fn keyframe(&mut self) {
                let link = self.link.as_ref().unwrap();
                link.send_sound(true, 9, 200, &[9, 8, 7]);
                link.rumble(1, 200, 100);
            }
            fn input(&mut self, _: Event) {}
            fn left(&mut self) { self.link = None; }
        }

        let (agent_sock, mut daemon) = UnixStream::pair().unwrap();
        daemon.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let handle = thread::spawn(move || run_agent(agent_sock, vec!["input".into()], LegacyCompatAgent { link: None }));
        assert!(matches!(ToDaemon::read(&mut daemon).unwrap(), Some(ToDaemon::Hello { .. })));

        // Older daemon sends ClientV2 with bit 6 == 0 (`fast_media: false`).
        let display = Display { width: 640, height: 480, scale: 1.0, refresh: 60, placement: Default::default(), hdr: false, headroom: 0.0 };
        let info = ClientInfo { name: "old".into(), fingerprint: "f".into(), display, decoders: vec![], cursor: false, unlock: None, attach_only: false, logged_in_here: false, frame_clock_us: None };
        ToAgent::ClientV2 { info, elapsed_us: 0, input: InputConfig::default() }.write(&mut daemon).unwrap();
        assert!(matches!(ToDaemon::read(&mut daemon).unwrap(), Some(ToDaemon::AcceptedFast(_))));
        let mut fast = recv_fast_channel(&daemon).unwrap();
        fast.set_read_timeout(Some(Duration::from_millis(80))).unwrap();

        ToAgent::Keyframe.write(&mut daemon).unwrap();
        // Both Sound and Rumble must arrive on `main`, NOT on `fast` (where an older daemon would fail!).
        assert!(matches!(ToDaemon::read(&mut daemon).unwrap(), Some(ToDaemon::Sound(p)) if p.seq == 9 && p.data == [9, 8, 7]));
        assert!(matches!(ToDaemon::read(&mut daemon).unwrap(), Some(ToDaemon::Rumble { pad: 1, large: 200, small: 100 })));
        let mut probe = [0u8; 1];
        assert!(fast.read(&mut probe).is_err(), "legacy daemon fast socket must not receive Sound/Rumble");

        let _ = daemon.shutdown(Shutdown::Write);
        while let Ok(Some(_)) = ToDaemon::read(&mut daemon) {}
        handle.join().unwrap().unwrap();
    }

    #[test]
    fn clock_origin_ipc_synchronizes_agent_link_across_20ms_delay() {
        struct ClockAgent {
            link: Option<Link>,
            tx: mpsc::Sender<(Option<u64>, u64)>,
        }
        impl HostHandler for ClockAgent {
            fn connected(&mut self, _: &ClientInfo, link: Link) -> Result<Accept, String> {
                self.link = Some(link);
                Ok(Accept { mode: Mode { codec: Codec::Hevc, chroma: Chroma::C420, depth: 8 }, width: 640, height: 480, refresh: 60, colour: "bt709".into(), sdr_white: 0, peak: 0 })
            }
            fn keyframe(&mut self) {
                let link = self.link.as_ref().unwrap();
                let _ = self.tx.send((link.clock_origin_monotonic_us(), link.now_us()));
            }
            fn input(&mut self, _: Event) {}
            fn left(&mut self) { self.link = None; }
        }

        let (agent_sock, mut daemon) = UnixStream::pair().unwrap();
        daemon.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || run_agent(agent_sock, vec!["video".into()], ClockAgent { link: None, tx }));
        assert!(matches!(ToDaemon::read(&mut daemon).unwrap(), Some(ToDaemon::Hello { features }) if features.iter().any(|f| f == WAN_IPC)));

        // Daemon establishes its session clock origin, then 20 ms pass before handing off to agent.
        let daemon_origin = crate::host::monotonic_now_us().max(1);
        let (daemon_link, _daemon_end) = Link::pipe(0);
        daemon_link.set_clock_origin_monotonic_us(daemon_origin);
        thread::sleep(Duration::from_millis(20));

        let display = Display { width: 640, height: 480, scale: 1.0, refresh: 60, placement: Default::default(), hdr: false, headroom: 0.0 };
        let info = ClientInfo { name: "v".into(), fingerprint: "f".into(), display, decoders: vec![], cursor: false, unlock: None, attach_only: false, logged_in_here: false, frame_clock_us: None };
        ToAgent::ClientV2 { info: info.clone(), elapsed_us: 0, input: InputConfig::default() }.write(&mut daemon).unwrap();
        assert!(matches!(ToDaemon::read(&mut daemon).unwrap(), Some(ToDaemon::Accepted(_))));

        // Without ToAgent::ClockOrigin (old daemon), agent keeps origin unset and uses local Instant.
        ToAgent::Keyframe.write(&mut daemon).unwrap();
        let (origin_before, now_before) = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(origin_before, None);
        assert!(daemon_link.now_us().saturating_sub(now_before) >= 15_000);

        // Sending ToAgent::ClockOrigin aligns the agent's Link::now_us() within < 1 ms of daemon.
        ToAgent::ClockOrigin(daemon_origin).write(&mut daemon).unwrap();
        ToAgent::Keyframe.write(&mut daemon).unwrap();
        let (origin_after, now_after) = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        let daemon_now = daemon_link.now_us();
        assert_eq!(origin_after, Some(daemon_origin));
        assert!(
            daemon_now.abs_diff(now_after) < 1_000,
            "agent clock after ToAgent::ClockOrigin drifted from daemon: daemon={daemon_now} us, agent={now_after} us"
        );

        let _ = daemon.shutdown(Shutdown::Write);
        while let Ok(Some(_)) = ToDaemon::read(&mut daemon) {}
        handle.join().unwrap().unwrap();
    }

    fn open_dev_null() -> OwnedFd {
        std::fs::OpenOptions::new().read(true).write(true).open("/dev/null").unwrap().into()
    }

    #[test]
    fn uhid_wire_messages_roundtrip_and_reject_malformed() {
        let mut to_daemon_wire = Vec::new();
        ToDaemon::RequestUhid { roles: 0b0000_0111 }.write(&mut to_daemon_wire).unwrap();
        assert_eq!(to_daemon_wire[4], 0x23);
        let mut rd = &to_daemon_wire[..];
        assert!(matches!(ToDaemon::read(&mut rd).unwrap(), Some(ToDaemon::RequestUhid { roles: 0b0000_0111 })));
        assert!(ToDaemon::read(&mut rd).unwrap().is_none());

        // Malformed RequestUhid lengths (0 and 2 bytes) are rejected.
        let bad_req_empty = [1u8, 0, 0, 0, 0x23];
        let bad_req_long = [3u8, 0, 0, 0, 0x23, 1, 2];
        assert!(ToDaemon::read(&mut &bad_req_empty[..]).is_err());
        assert!(ToDaemon::read(&mut &bad_req_long[..]).is_err());

        let mut to_agent_wire = Vec::new();
        ToAgent::UhidGranted { count: 3, roles: 0b111 }.write(&mut to_agent_wire).unwrap();
        assert_eq!(to_agent_wire[4], 0x24);
        ToAgent::UhidDenied { reason: "permission denied".into() }.write(&mut to_agent_wire).unwrap();
        ToAgent::RevokeInput.write(&mut to_agent_wire).unwrap();
        let mut ra = &to_agent_wire[..];
        assert!(matches!(ToAgent::read(&mut ra).unwrap(), Some(ToAgent::UhidGranted { count: 3, roles: 0b111 })));
        assert!(matches!(ToAgent::read(&mut ra).unwrap(), Some(ToAgent::UhidDenied { reason }) if reason == "permission denied"));
        assert!(matches!(ToAgent::read(&mut ra).unwrap(), Some(ToAgent::RevokeInput)));
        assert!(ToAgent::read(&mut ra).unwrap().is_none());

        // Malformed UhidGranted length, invalid UTF-8 UhidDenied, and non-empty RevokeInput are rejected.
        let bad_granted = [2u8, 0, 0, 0, 0x24, 1];
        let bad_denied_utf8 = [3u8, 0, 0, 0, 0x25, 0xFF, 0xFE];
        let bad_revoke_non_empty = [2u8, 0, 0, 0, 0x26, 1];
        assert!(ToAgent::read(&mut &bad_granted[..]).is_err());
        assert!(ToAgent::read(&mut &bad_denied_utf8[..]).is_err());
        assert!(ToAgent::read(&mut &bad_revoke_non_empty[..]).is_err());
    }

    #[test]
    fn uhid_scm_rights_passes_two_and_three_fds_with_cloexec() {
        let (tx, rx) = UnixStream::pair().unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

        for count in [2usize, 3usize] {
            let fds: Vec<OwnedFd> = (0..count).map(|_| open_dev_null()).collect();
            send_uhid_fds(&tx, &fds).unwrap();
            let got = recv_uhid_fds(&rx, count).unwrap();
            assert_eq!(got.len(), count);
            for fd in &got {
                let flags = rustix::io::fcntl_getfd(fd).unwrap();
                assert!(flags.contains(rustix::io::FdFlags::CLOEXEC), "received uhid fd must have CLOEXEC");
            }
        }
    }

    #[test]
    fn uhid_scm_rights_rejects_bad_counts_marker_and_non_char_device() {
        let (tx, rx) = UnixStream::pair().unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

        // 0 FDs and > MAX_UHID_FDS rejected on both sides.
        assert!(send_uhid_fds(&tx, &[]).is_err());
        let four: Vec<OwnedFd> = (0..4).map(|_| open_dev_null()).collect();
        assert!(send_uhid_fds(&tx, &four).is_err());
        assert!(recv_uhid_fds(&rx, 0).is_err());
        assert!(recv_uhid_fds(&rx, MAX_UHID_FDS + 1).is_err());

        // Count mismatch: sent 2, expected 3.
        let two: Vec<OwnedFd> = (0..2).map(|_| open_dev_null()).collect();
        send_uhid_fds(&tx, &two).unwrap();
        assert!(recv_uhid_fds(&rx, 3).is_err());

        // Count mismatch: sent 3, expected 2.
        let three: Vec<OwnedFd> = (0..3).map(|_| open_dev_null()).collect();
        send_uhid_fds(&tx, &three).unwrap();
        assert!(recv_uhid_fds(&rx, 2).is_err());

        // Bad marker byte ('X') with a valid FD is rejected cleanly.
        {
            let fd = open_dev_null();
            let rights = [fd.as_fd()];
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut control = SendAncillaryBuffer::new(&mut space);
            assert!(control.push(SendAncillaryMessage::ScmRights(&rights)));
            net::sendmsg(&tx, &[IoSlice::new(b"X")], &mut control, net::SendFlags::empty()).unwrap();
            assert!(recv_uhid_fds(&rx, 1).is_err());
        }

        // Sending 4 FDs (> MAX_UHID_FDS) directly is rejected cleanly.
        {
            let rights: Vec<_> = four.iter().map(AsFd::as_fd).collect();
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
            let mut control = SendAncillaryBuffer::new(&mut space);
            assert!(control.push(SendAncillaryMessage::ScmRights(&rights)));
            net::sendmsg(&tx, &[IoSlice::new(b"U")], &mut control, net::SendFlags::empty()).unwrap();
            assert!(recv_uhid_fds(&rx, 3).is_err());
        }

        // Plain marker with 0 FDs attached is rejected.
        {
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut control = SendAncillaryBuffer::new(&mut space);
            net::sendmsg(&tx, &[IoSlice::new(b"U")], &mut control, net::SendFlags::empty()).unwrap();
            assert!(recv_uhid_fds(&rx, 1).is_err());
        }

        // Non-character-device FD (Unix socket) is rejected.
        {
            let (sock_a, _sock_b) = UnixStream::pair().unwrap();
            let sock_fd: OwnedFd = sock_a.into();
            send_uhid_fds(&tx, &[sock_fd]).unwrap();
            assert!(recv_uhid_fds(&rx, 1).is_err());
        }
    }

    #[test]
    fn session_drains_uhid_granted_when_not_serving_and_delivers_when_serving() {
        struct UhidAgent {
            requester: Option<UhidRequester>,
            events: mpsc::Sender<String>,
        }
        impl HostHandler for UhidAgent {
            fn connected(&mut self, client: &ClientInfo, _link: Link) -> Result<Accept, String> {
                Ok(Accept {
                    mode: Mode { codec: Codec::Hevc, chroma: Chroma::C420, depth: 8 },
                    width: client.display.width,
                    height: 2,
                    refresh: 60,
                    colour: "bt709".into(),
                    sdr_white: 0,
                    peak: 0,
                })
            }
            fn accepted(&mut self) {
                if let Some(req) = &self.requester {
                    req.request(0b111).unwrap();
                }
            }
            fn keyframe(&mut self) {
                let _ = self.events.send("keyframe".into());
            }
            fn input(&mut self, _: Event) {}
            fn left(&mut self) {
                let _ = self.events.send("left".into());
            }
            fn attach_uhid_requester(&mut self, requester: UhidRequester) {
                self.requester = Some(requester);
                let _ = self.events.send("attached".into());
            }
            fn uhid_granted(&mut self, roles: u8, fds: Vec<OwnedFd>) {
                let _ = self.events.send(format!("granted:{roles}:{}", fds.len()));
            }
            fn uhid_denied(&mut self, reason: String) {
                let _ = self.events.send(format!("denied:{reason}"));
            }
            fn revoke_uhid(&mut self) {
                let _ = self.events.send("revoke_uhid".into());
            }
        }

        let (agent_sock, mut daemon) = UnixStream::pair().unwrap();
        daemon.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            run_agent(agent_sock, vec!["input".into()], UhidAgent { requester: None, events: tx })
        });

        let Some(ToDaemon::Hello { features }) = ToDaemon::read(&mut daemon).unwrap() else {
            panic!("expected hello");
        };
        assert!(features.iter().any(|f| f == UHID_IPC), "expected UHID_IPC in {features:?}");
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), "attached");

        // Send UhidGranted + SCM_RIGHTS and RevokeInput BEFORE any client is serving: must be
        // drained/ignored without invoking handler callbacks and without desyncing the stream!
        let stale_fds = [open_dev_null(), open_dev_null()];
        ToAgent::UhidGranted { count: 2, roles: 0b011 }.write(&mut daemon).unwrap();
        send_uhid_fds(&daemon, &stale_fds).unwrap();
        ToAgent::UhidDenied { reason: "ignored while idle".into() }.write(&mut daemon).unwrap();
        ToAgent::RevokeInput.write(&mut daemon).unwrap();

        // Now connect a UHID-capable client: Accepted MUST arrive strictly BEFORE RequestUhid!
        let client_uhid = |name: &str, width: u32| {
            let display = Display { width, height: 2, scale: 1.0, refresh: 120, placement: Default::default(), hdr: false, headroom: 0.0 };
            ToAgent::ClientV2 {
                info: ClientInfo { name: name.into(), fingerprint: "f".into(), display, decoders: vec![], cursor: false, unlock: None, attach_only: false, logged_in_here: false, frame_clock_us: None },
                elapsed_us: 5,
                input: InputConfig { uhid_ipc: true, ..InputConfig::default() },
            }
        };
        client_uhid("first", 320).write(&mut daemon).unwrap();
        assert!(matches!(ToDaemon::read(&mut daemon).unwrap(), Some(ToDaemon::Accepted(a)) if a.width == 320));
        assert!(matches!(ToDaemon::read(&mut daemon).unwrap(), Some(ToDaemon::RequestUhid { roles: 0b111 })));

        // While serving, UhidGranted, UhidDenied, and RevokeInput reach the handler in order.
        let live_fds = [open_dev_null(), open_dev_null(), open_dev_null()];
        ToAgent::UhidGranted { count: 3, roles: 0b111 }.write(&mut daemon).unwrap();
        send_uhid_fds(&daemon, &live_fds).unwrap();
        ToAgent::UhidDenied { reason: "busy".into() }.write(&mut daemon).unwrap();
        ToAgent::RevokeInput.write(&mut daemon).unwrap();
        ToAgent::Keyframe.write(&mut daemon).unwrap();

        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), "granted:7:3");
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), "denied:busy");
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), "revoke_uhid");
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), "keyframe");

        // After Left (!serving again), another in-flight UhidGranted + SCM_RIGHTS is drained
        // cleanly and a second Client still receives Accepted strictly BEFORE RequestUhid.
        ToAgent::Left.write(&mut daemon).unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), "left");

        let late_fds = [open_dev_null()];
        ToAgent::UhidGranted { count: 1, roles: 0b001 }.write(&mut daemon).unwrap();
        send_uhid_fds(&daemon, &late_fds).unwrap();
        ToAgent::RevokeInput.write(&mut daemon).unwrap();

        client_uhid("second", 640).write(&mut daemon).unwrap();
        assert!(matches!(ToDaemon::read(&mut daemon).unwrap(), Some(ToDaemon::Accepted(a)) if a.width == 640));
        assert!(matches!(ToDaemon::read(&mut daemon).unwrap(), Some(ToDaemon::RequestUhid { roles: 0b111 })));

        // Confirm no stray callbacks arrived from the drained !serving messages.
        assert!(rx.try_recv().is_err());

        daemon.shutdown(Shutdown::Write).unwrap();
        while let Ok(Some(_)) = ToDaemon::read(&mut daemon) {}
        handle.join().unwrap().unwrap();
    }

    #[test]
    fn accepted_fast_arrives_strictly_before_request_uhid_even_with_immediate_maintenance() {
        struct ImmediateUhidBackend {
            req: UhidRequester,
            sent: bool,
        }
        impl InputBackend for ImmediateUhidBackend {
            fn input(&mut self, _: Event) {}
            fn maintenance_interval(&self) -> Option<Duration> {
                Some(Duration::from_millis(1))
            }
            fn maintain_input(&mut self, _live: bool) {
                if !self.sent {
                    self.sent = true;
                    let _ = self.req.request(0b011);
                }
            }
        }
        struct FastUhidAgent {
            req: Option<UhidRequester>,
        }
        impl HostHandler for FastUhidAgent {
            fn connected(&mut self, _: &ClientInfo, _: Link) -> Result<Accept, String> {
                Ok(Accept {
                    mode: Mode { codec: Codec::Hevc, chroma: Chroma::C420, depth: 8 },
                    width: 640,
                    height: 480,
                    refresh: 60,
                    colour: "bt709".into(),
                    sdr_white: 0,
                    peak: 0,
                })
            }
            fn input_backend(&mut self) -> Option<Box<dyn InputBackend>> {
                Some(Box::new(ImmediateUhidBackend { req: self.req.clone().unwrap(), sent: false }))
            }
            fn attach_uhid_requester(&mut self, requester: UhidRequester) {
                self.req = Some(requester);
            }
            fn accepted(&mut self) {
                self.req.as_ref().unwrap().request(0b111).unwrap();
            }
            fn keyframe(&mut self) {}
            fn input(&mut self, _: Event) {}
            fn left(&mut self) {}
        }

        let (agent_sock, mut daemon) = UnixStream::pair().unwrap();
        daemon.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let handle = thread::spawn(move || {
            run_agent(agent_sock, vec!["input".into()], FastUhidAgent { req: None })
        });
        assert!(matches!(ToDaemon::read(&mut daemon).unwrap(), Some(ToDaemon::Hello { .. })));

        let display = Display { width: 640, height: 480, scale: 1.0, refresh: 60, placement: Default::default(), hdr: false, headroom: 0.0 };
        let info = ClientInfo { name: "fast".into(), fingerprint: "fp".into(), display, decoders: vec![], cursor: false, unlock: None, attach_only: false, logged_in_here: false, frame_clock_us: None };
        ToAgent::ClientV2 { info, elapsed_us: 0, input: InputConfig { uhid_ipc: true, ..InputConfig::default() } }.write(&mut daemon).unwrap();

        // AcceptedFast + fast-channel SCM_RIGHTS MUST arrive BEFORE any RequestUhid!
        assert!(matches!(ToDaemon::read(&mut daemon).unwrap(), Some(ToDaemon::AcceptedFast(a)) if a.width == 640));
        let _fast = recv_fast_channel(&daemon).unwrap();

        let mut roles = Vec::new();
        for _ in 0..2 {
            match ToDaemon::read(&mut daemon).unwrap() {
                Some(ToDaemon::RequestUhid { roles: r }) => roles.push(r),
                _ => panic!("expected RequestUhid after AcceptedFast"),
            }
        }
        roles.sort();
        assert_eq!(roles, vec![0b011, 0b111]);

        daemon.shutdown(Shutdown::Write).unwrap();
        while let Ok(Some(_)) = ToDaemon::read(&mut daemon) {}
        handle.join().unwrap().unwrap();
    }

    #[test]
    fn agent_input_dispatch_brackets_measured_events_when_input_clock_is_some() {
        use std::sync::atomic::AtomicI64;

        static TICK: AtomicI64 = AtomicI64::new(100);
        fn test_clock() -> i64 {
            TICK.fetch_add(10, Ordering::SeqCst)
        }

        #[derive(Default)]
        struct TimingBackend {
            active: Option<InputStamp>,
            recorded: Vec<(&'static str, &'static str, u64, i64, i64, i64)>,
            untimed_calls: usize,
        }
        impl InputBackend for TimingBackend {
            fn begin_input(&mut self, stamp: InputStamp) {
                assert!(self.active.replace(stamp).is_none(), "nested begin_input");
            }
            fn end_input(&mut self) {
                let s = self.active.take().expect("end_input without begin_input");
                self.recorded.push((s.kind, s.route, s.seq, s.recv, s.queued, s.dequeued));
            }
            fn input(&mut self, _: Event) {
                if self.active.is_none() { self.untimed_calls += 1; }
            }
            fn input_motion(&mut self, _: Event, _: u64) {
                if self.active.is_none() { self.untimed_calls += 1; }
            }
            fn button_at_motion(&mut self, _: f32, _: f32, _: Button, _: bool, _: u64, _: Option<bool>) -> Option<ClickSample> {
                if self.active.is_none() { self.untimed_calls += 1; }
                None
            }
            fn click(&mut self, _: Button, _: bool) -> Option<ClickSample> {
                if self.active.is_none() { self.untimed_calls += 1; }
                None
            }
            fn release_input(&mut self, _: Event) {
                assert!(self.active.is_none(), "release_input must not be stamped");
                self.untimed_calls += 1;
            }
            fn pointer_moved(&mut self) {
                assert!(self.active.is_none(), "pointer_moved must run outside begin_input/end_input");
            }
        }

        // 1. With clock = Some(test_clock), every measured variant is bracketed with route = "relay".
        let timed = AgentInput { progress: None, feedback: None, clock: Some(test_clock) };
        let mut backend = TimingBackend::default();
        let cases = [
            FastToAgent::Input { event: Event::PointerBy { dx: 1.0, dy: -2.0 }, motion_id: Some(11) },
            FastToAgent::Input { event: Event::PointerTo { x: 0.5, y: 0.5 }, motion_id: Some(12) },
            FastToAgent::Input { event: Event::Button { button: Button::Left, down: true }, motion_id: None },
            FastToAgent::Input { event: Event::Button { button: Button::Left, down: false }, motion_id: None },
            FastToAgent::Input { event: Event::Key { usage: 4, down: true }, motion_id: None },
            FastToAgent::Input { event: Event::Key { usage: 4, down: false }, motion_id: None },
            FastToAgent::Input { event: Event::Scroll { dx: 0.0, dy: 1.0 }, motion_id: None },
            FastToAgent::ButtonAt { x: 0.25, y: 0.75, button: Button::Right, down: true, motion_id: 21, receipt: None, seq: 0 },
            FastToAgent::Click { button: Button::Middle, probe: false, seq: 99 },
            FastToAgent::Input { event: Event::Text("hi".into()), motion_id: None },
            FastToAgent::ReleaseInput(Event::Key { usage: 4, down: false }),
        ];
        for msg in cases {
            timed.dispatch(&mut backend, msg);
        }
        assert!(backend.active.is_none());
        assert_eq!(backend.untimed_calls, 2); // Text + ReleaseInput
        let summary: Vec<_> = backend.recorded.iter().map(|&(k, r, s, ..)| (k, r, s)).collect();
        assert_eq!(
            summary,
            vec![
                ("rel", "relay", 11),
                ("abs", "relay", 12),
                ("button_down", "relay", 0),
                ("button_up", "relay", 0),
                ("key_down", "relay", 0),
                ("key_up", "relay", 0),
                ("scroll", "relay", 0),
                ("button_at", "relay", 21),
                ("click", "relay", 0),
            ]
        );
        for &(_, _, _, recv, queued, dequeued) in &backend.recorded {
            assert_eq!(recv, queued);
            assert_eq!(queued, dequeued);
            assert!(recv >= 100);
        }

        // 2. With clock = None, zero begin_input/end_input calls occur.
        let untimed = AgentInput { progress: None, feedback: None, clock: None };
        let mut plain_backend = TimingBackend::default();
        untimed.dispatch(&mut plain_backend, FastToAgent::Input { event: Event::PointerBy { dx: 3.0, dy: 4.0 }, motion_id: Some(7) });
        untimed.dispatch(&mut plain_backend, FastToAgent::Click { button: Button::Left, probe: false, seq: 1 });
        assert!(plain_backend.recorded.is_empty());
        assert_eq!(plain_backend.untimed_calls, 2);

        // 3. End-to-end via Session::start / run_agent querying handler.input_clock().
        struct TimedHandler {
            stamps: mpsc::Sender<(&'static str, &'static str, u64)>,
        }
        struct ForwardingBackend(mpsc::Sender<(&'static str, &'static str, u64)>, Option<InputStamp>);
        impl InputBackend for ForwardingBackend {
            fn begin_input(&mut self, stamp: InputStamp) { self.1 = Some(stamp); }
            fn end_input(&mut self) {
                let s = self.1.take().unwrap();
                let _ = self.0.send((s.kind, s.route, s.seq));
            }
            fn input(&mut self, _: Event) {}
        }
        impl HostHandler for TimedHandler {
            fn connected(&mut self, _: &ClientInfo, _: Link) -> Result<Accept, String> {
                Ok(Accept { mode: Mode { codec: Codec::Hevc, chroma: Chroma::C420, depth: 8 }, width: 640, height: 480, refresh: 60, colour: "bt709".into(), sdr_white: 0, peak: 0 })
            }
            fn input_clock(&self) -> Option<fn() -> i64> { Some(test_clock) }
            fn input_backend(&mut self) -> Option<Box<dyn InputBackend>> {
                Some(Box::new(ForwardingBackend(self.stamps.clone(), None)))
            }
            fn keyframe(&mut self) {}
            fn input(&mut self, _: Event) {}
            fn left(&mut self) {}
        }

        let (agent_sock, mut daemon) = UnixStream::pair().unwrap();
        daemon.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let (st_tx, st_rx) = mpsc::channel();
        let handle = thread::spawn(move || run_agent(agent_sock, vec!["input".into()], TimedHandler { stamps: st_tx }));
        assert!(matches!(ToDaemon::read(&mut daemon).unwrap(), Some(ToDaemon::Hello { .. })));

        let display = Display { width: 640, height: 480, scale: 1.0, refresh: 60, placement: Default::default(), hdr: false, headroom: 0.0 };
        let info = ClientInfo { name: "timed".into(), fingerprint: "fp".into(), display, decoders: vec![], cursor: false, unlock: None, attach_only: false, logged_in_here: false, frame_clock_us: None };
        ToAgent::ClientV2 { info, elapsed_us: 0, input: InputConfig::default() }.write(&mut daemon).unwrap();
        assert!(matches!(ToDaemon::read(&mut daemon).unwrap(), Some(ToDaemon::AcceptedFast(_))));
        let mut fast = recv_fast_channel(&daemon).unwrap();

        FastToAgent::Input { event: Event::PointerBy { dx: 5.0, dy: 0.0 }, motion_id: Some(42) }.write(&mut fast).unwrap();
        assert_eq!(st_rx.recv_timeout(Duration::from_secs(2)).unwrap(), ("rel", "relay", 42));

        daemon.shutdown(Shutdown::Write).unwrap();
        while let Ok(Some(_)) = ToDaemon::read(&mut daemon) {}
        handle.join().unwrap().unwrap();
    }

    #[test]
    fn agent_worker_runs_maintenance_when_idle_and_under_bursts() {
        use std::sync::atomic::AtomicUsize;

        struct MaintainBackend {
            interval: Duration,
            input_delay: Duration,
            maintains: Arc<AtomicUsize>,
            inputs: Arc<AtomicUsize>,
            saw_false: Arc<AtomicBool>,
        }
        impl InputBackend for MaintainBackend {
            fn input(&mut self, _: Event) {
                self.inputs.fetch_add(1, Ordering::Relaxed);
                if !self.input_delay.is_zero() {
                    thread::sleep(self.input_delay);
                }
            }
            fn maintenance_interval(&self) -> Option<Duration> {
                Some(self.interval)
            }
            fn maintain_input(&mut self, live: bool) {
                if !live {
                    self.saw_false.store(true, Ordering::Relaxed);
                }
                self.maintains.fetch_add(1, Ordering::Relaxed);
            }
        }

        let wait_until = |counter: &AtomicUsize, target: usize| {
            let deadline = Instant::now() + Duration::from_secs(3);
            while counter.load(Ordering::Relaxed) < target {
                assert!(Instant::now() < deadline, "timed out waiting for count {target}, got {}", counter.load(Ordering::Relaxed));
                thread::sleep(Duration::from_millis(2));
            }
        };

        // 1. InputSource::Main: idle ticks + non-starvation under continuous burst.
        {
            let maintains = Arc::new(AtomicUsize::new(0));
            let inputs = Arc::new(AtomicUsize::new(0));
            let saw_false = Arc::new(AtomicBool::new(false));
            let backend = MaintainBackend {
                interval: Duration::from_millis(12),
                input_delay: Duration::from_millis(2),
                maintains: maintains.clone(),
                inputs: inputs.clone(),
                saw_false: saw_false.clone(),
            };
            let worker = AgentWorker::start(Box::new(backend), AgentInput { progress: None, feedback: None, clock: None }, None).unwrap();

            // Idle maintenance ticks fire.
            wait_until(&maintains, 3);
            let before_burst = maintains.load(Ordering::Relaxed);

            // Continuous burst of 35 inputs (35 * 2 ms = 70 ms > 12 ms interval) must still tick maintenance.
            for _ in 0..35 {
                worker.enqueue(FastToAgent::Input { event: Event::PointerBy { dx: 1.0, dy: 0.0 }, motion_id: None }).unwrap();
            }
            wait_until(&inputs, 35);
            assert!(
                maintains.load(Ordering::Relaxed) >= before_burst + 2,
                "main worker maintenance starved during burst: before={before_burst}, after={}",
                maintains.load(Ordering::Relaxed),
            );
            assert!(!saw_false.load(Ordering::Relaxed));
            worker.stop();
        }

        // 2. InputSource::Fast: idle ticks, buffered burst non-starvation, and partial-frame safety.
        {
            let (agent_fast, mut daemon_fast) = UnixStream::pair().unwrap();
            let maintains = Arc::new(AtomicUsize::new(0));
            let inputs = Arc::new(AtomicUsize::new(0));
            let saw_false = Arc::new(AtomicBool::new(false));
            let backend = MaintainBackend {
                interval: Duration::from_millis(12),
                input_delay: Duration::from_millis(2),
                maintains: maintains.clone(),
                inputs: inputs.clone(),
                saw_false: saw_false.clone(),
            };
            let worker = AgentWorker::start(Box::new(backend), AgentInput { progress: None, feedback: None, clock: None }, Some(&agent_fast)).unwrap();

            // Idle maintenance ticks fire on fast UnixStream socket.
            wait_until(&maintains, 3);
            let before_burst = maintains.load(Ordering::Relaxed);

            // Write a contiguous burst of 35 frames at once so BufReader buffers multiple records
            // in memory; maintenance must still fire while draining the in-memory buffer.
            let mut burst = Vec::new();
            let pkt = FastToAgent::Input { event: Event::PointerBy { dx: 2.0, dy: -1.0 }, motion_id: None };
            for _ in 0..35 {
                pkt.write(&mut burst).unwrap();
            }
            daemon_fast.write_all(&burst).unwrap();
            wait_until(&inputs, 35);
            assert!(
                maintains.load(Ordering::Relaxed) >= before_burst + 2,
                "fast worker maintenance starved during buffered burst: before={before_burst}, after={}",
                maintains.load(Ordering::Relaxed),
            );

            // Split a single frame across a delay longer than the maintenance interval to verify
            // fill_buf() clears SO_RCVTIMEO before FastToAgent::read (zero mid-record timeout).
            let mut split_wire = Vec::new();
            FastToAgent::Input { event: Event::Key { usage: 4, down: true }, motion_id: None }
                .write(&mut split_wire)
                .unwrap();
            daemon_fast.write_all(&split_wire[..3]).unwrap();
            thread::sleep(Duration::from_millis(40));
            daemon_fast.write_all(&split_wire[3..]).unwrap();
            wait_until(&inputs, 36);

            // Maintenance ticks continue normally after the split frame.
            let after_split = maintains.load(Ordering::Relaxed);
            wait_until(&maintains, after_split + 2);
            assert!(!saw_false.load(Ordering::Relaxed));
            worker.stop();
        }
    }

    #[test]
    fn legacy_daemon_without_uhid_ipc_flag_never_receives_request_uhid() {
        // Verify bit 7 round-trips cleanly alongside all other ClientV2 flags.
        let display = Display { width: 640, height: 480, scale: 1.0, refresh: 60, placement: Default::default(), hdr: false, headroom: 0.0 };
        let base_info = ClientInfo { name: "legacy".into(), fingerprint: "fp".into(), display, decoders: vec![], cursor: false, unlock: None, attach_only: false, logged_in_here: false, frame_clock_us: None };
        for (fast_media, uhid_ipc) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut wire = Vec::new();
            let input = InputConfig {
                input_mode: InputMode::Clicks,
                absolute_motion: true,
                button_at: true,
                pointer_curve: true,
                click_feedback: true,
                fast_media,
                uhid_ipc,
            };
            ToAgent::ClientV2 { info: base_info.clone(), elapsed_us: 42, input }.write(&mut wire).unwrap();
            let flags = wire[13];
            assert_eq!(flags & 64 != 0, fast_media);
            assert_eq!(flags & 128 != 0, uhid_ipc);
            let Some(ToAgent::ClientV2 { input: decoded, .. }) = ToAgent::read(&mut &wire[..]).unwrap() else {
                panic!("expected ClientV2");
            };
            assert_eq!(decoded, input);
        }

        struct UpgradeCompatAgent {
            req: Option<UhidRequester>,
            events: mpsc::Sender<String>,
        }
        impl HostHandler for UpgradeCompatAgent {
            fn attach_uhid_requester(&mut self, requester: UhidRequester) {
                assert!(!requester.is_supported(), "requester must default to unsupported");
                self.req = Some(requester);
            }
            fn connected(&mut self, _: &ClientInfo, link: Link) -> Result<Accept, String> {
                let req = self.req.as_ref().unwrap();
                assert_eq!(req.is_supported(), link.input_config().uhid_ipc);
                let _ = self.events.send(format!("connected:{}", req.is_supported()));
                Ok(Accept { mode: Mode { codec: Codec::Hevc, chroma: Chroma::C420, depth: 8 }, width: 640, height: 480, refresh: 60, colour: "bt709".into(), sdr_white: 0, peak: 0 })
            }
            fn accepted(&mut self) {
                let req = self.req.as_ref().unwrap();
                let res = req.request(0b111);
                let label = match res {
                    Ok(()) => "sent".to_owned(),
                    Err(e) => format!("err:{:?}", e.kind()),
                };
                let _ = self.events.send(format!("accepted:{}:{label}", req.is_supported()));
            }
            fn keyframe(&mut self) {}
            fn input(&mut self, _: Event) {}
            fn left(&mut self) {
                let req = self.req.as_ref().unwrap();
                let _ = self.events.send(format!("left:{}", req.is_supported()));
            }
        }

        let (agent_sock, mut daemon) = UnixStream::pair().unwrap();
        daemon.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            run_agent(agent_sock, vec!["input".into()], UpgradeCompatAgent { req: None, events: tx })
        });
        assert!(matches!(ToDaemon::read(&mut daemon).unwrap(), Some(ToDaemon::Hello { .. })));

        // Legacy daemon sends ClientV2 with bit 7 = 0 (`uhid_ipc: false`): agent sees
        // `is_supported() == false`, `request()` returns `Unsupported`, and NEVER writes 0x23.
        ToAgent::ClientV2 { info: base_info.clone(), elapsed_us: 0, input: InputConfig::default() }
            .write(&mut daemon)
            .unwrap();
        assert!(matches!(ToDaemon::read(&mut daemon).unwrap(), Some(ToDaemon::Accepted(_))));
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), "connected:false");
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), "accepted:false:err:Unsupported");

        daemon.set_read_timeout(Some(Duration::from_millis(80))).unwrap();
        assert!(
            matches!(ToDaemon::read(&mut daemon), Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)),
            "agent must never write 0x23 RequestUhid to a legacy daemon"
        );
        daemon.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

        // Upgraded daemon sending ClientV2 with bit 7 = 1 (`uhid_ipc: true`) enables RequestUhid,
        // and Left resets `is_supported()` back to false.
        ToAgent::Left.write(&mut daemon).unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), "left:false");

        ToAgent::ClientV2 {
            info: base_info,
            elapsed_us: 0,
            input: InputConfig { uhid_ipc: true, ..InputConfig::default() },
        }
        .write(&mut daemon)
        .unwrap();
        assert!(matches!(ToDaemon::read(&mut daemon).unwrap(), Some(ToDaemon::Accepted(_))));
        assert!(matches!(ToDaemon::read(&mut daemon).unwrap(), Some(ToDaemon::RequestUhid { roles: 0b111 })));
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), "connected:true");
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), "accepted:true:sent");

        ToAgent::Left.write(&mut daemon).unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), "left:false");

        let _ = daemon.shutdown(Shutdown::Write);
        while let Ok(Some(_)) = ToDaemon::read(&mut daemon) {}
        handle.join().unwrap().unwrap();
    }

    #[test]
    fn fast_input_source_caches_timeout_across_complete_frames_and_clears_on_partial() {
        let (agent_fast, mut daemon_fast) = UnixStream::pair().unwrap();
        let mut source = InputSource::Fast {
            reader: BufReader::new(agent_fast),
            current_timeout: None,
        };
        let pkt = FastToAgent::Input { event: Event::PointerBy { dx: 1.0, dy: -1.0 }, motion_id: None };
        let mut wire = Vec::new();
        pkt.write(&mut wire).unwrap();

        // Complete record in memory: timeout is set once and stays cached without clearing to None.
        daemon_fast.write_all(&wire).unwrap();
        assert!(matches!(source.next_timeout(Duration::from_millis(12)), PollInput::Message(_)));
        let InputSource::Fast { current_timeout, .. } = &source else { unreachable!() };
        assert_eq!(*current_timeout, Some(Duration::from_millis(12)));

        // Second complete frame with same quantized wait keeps the exact cached timeout.
        daemon_fast.write_all(&wire).unwrap();
        assert!(matches!(source.next_timeout(Duration::from_micros(11_500)), PollInput::Message(_)));
        let InputSource::Fast { current_timeout, .. } = &source else { unreachable!() };
        assert_eq!(*current_timeout, Some(Duration::from_millis(12)));

        // Partial record clears SO_RCVTIMEO to None before completing FastToAgent::read.
        daemon_fast.write_all(&wire[..3]).unwrap();
        let writer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(25));
            daemon_fast.write_all(&wire[3..]).unwrap();
        });
        assert!(matches!(source.next_timeout(Duration::from_millis(10)), PollInput::Message(_)));
        let InputSource::Fast { current_timeout, .. } = &source else { unreachable!() };
        assert_eq!(*current_timeout, None);
        writer.join().unwrap();
    }
}
