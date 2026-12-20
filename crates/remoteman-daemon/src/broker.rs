//! Which agent a client's picture comes from, and carrying everything between the two.
//!
//! Frame numbers are the thread that must not break: the client's loss reports, and what the
//! agent's encoder does about them, both count frames from 0 per picture. So an agent's frames
//! reach the client from the moment its `Accepted` is read, in order, with none left out and
//! none from another agent in between. `sending` is held around each of those steps.

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, BufReader};
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use remoteman_core::host::{Accept, ClickSample, ClientInfo, HostHandler, InputBackend, Link};
use remoteman_core::media::VsyncDatagram;
use remoteman_core::{BlobEvent, BlobSender, Button, Event, Frame, Message, Packet};
use remoteman_core::relay::{self, FastToAgent, FastToDaemon, INPUT_TIMEOUT, ToAgent, ToDaemon};

/// Default bitrate ceiling (bits/sec) advertised to `remoteman-core`'s rate controller when the
/// viewer has not set an explicit ceiling (matches `remoteman-agent`'s 150 Mbit/s default).
pub const DEFAULT_BITRATE: u32 = 150_000_000;

/// Best-effort priority boost for latency-critical Linux threads (input worker and fast-channel
/// cursor/sound/rumble reader). Silently ignores `EPERM` when unprivileged.
#[cfg(target_os = "linux")]
fn boost_thread_priority() {
    // SAFETY: plain Linux syscall with no pointer arguments; errors (such as EPERM) are ignored.
    let _ = unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, -5) };
}

#[cfg(not(target_os = "linux"))]
fn boost_thread_priority() {}

use crate::gdm::{self, Gdm};
use crate::users::{self, LoggedIn, Users, may_serve};

/// How long an agent has to answer for a client that is arriving.
const ANSWER: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 20 });
/// How long one write to an agent may make no headway before the agent is given up on: an
/// agent that has stopped reading (stopped, or stuck) must not hold up the thread every
/// client's messages pass through.
const TELL: Duration = Duration::from_millis(if cfg!(test) { 300 } else { 10_000 });
/// How long whoever connects to the socket has to say what it is.
const HELLO: Duration = Duration::from_millis(if cfg!(test) { 300 } else { 10_000 });
/// How long a client whose session's agent went away is kept, for another agent of its user
/// to attach (the agent restarting; a login screen giving way to a session), before it is
/// dropped rather than left looking at a picture that will never move.
const ORPHAN: Duration = Duration::from_millis(if cfg!(test) { 2_000 } else { 40_000 });

type Writer = Arc<Mutex<UnixStream>>;

struct Agent {
    writer: Writer,
    /// Fresh for each accepted client, including switches back to this agent.
    input: Option<Arc<InputPeer>>,
    /// Who it runs as and its process, from the kernel.
    uid: u32,
    pid: i32,
    features: Vec<String>,
    /// Whether this agent advertised `relay::WAN_IPC` (understands `0x1B..=0x1F` and fast-socket media).
    has_wan_ipc: bool,
    /// Whether this agent advertised `relay::UHID_IPC` (understands `RequestUhid`/`UhidGranted`/`UhidDenied`).
    has_uhid_ipc: bool,
    /// Answers still to come from it for clients that have gone since it was asked. An agent
    /// answers every `Client` it is sent, in order, so that many answers are nobody's.
    owed: u32,
}

impl Agent {
    fn direct(&self) -> bool {
        self.features.iter().any(|f| f == relay::DIRECTWIRE)
    }

    fn client(&self, info: ClientInfo, link: &Link) -> ToAgent {
        let elapsed_us = link.now_us();
        if self.direct() {
            let mut input = link.input_config();
            input.fast_media = self.has_wan_ipc;
            input.uhid_ipc = self.has_uhid_ipc;
            ToAgent::ClientV2 { info, elapsed_us, input }
        } else {
            ToAgent::Client { info, elapsed_us }
        }
    }
}

struct Pending {
    seq: u64,
    fence: bool,
    reply: mpsc::Sender<FastToDaemon>,
}

struct InputPeer {
    fast: Option<UnixStream>,
    writer: Writer,
    direct: bool,
    click_feedback: AtomicBool,
    pending: Mutex<Option<Pending>>,
    link: Link,
    // Agent epochs always start at 1. This client may have seen several
    // restarts already, including the switch that activated this desktop.
    epoch_offset: u16,
}

impl InputPeer {
    fn start(agent: &Agent, fast: Option<UnixStream>, main: &UnixStream, link: Link, switching: bool) -> io::Result<Arc<Self>> {
        let epoch_offset = link.cursor_epoch().unwrap_or(1).wrapping_sub(1).wrapping_add(switching as u16);
        let click_feedback = AtomicBool::new(link.input_config().click_feedback);
        let peer = Arc::new(Self {
            fast, writer: agent.writer.clone(), direct: agent.direct(),
            click_feedback,
            pending: Mutex::default(), link, epoch_offset,
        });
        if let Some(socket) = &peer.fast {
            let mut reader = BufReader::new(socket.try_clone()?);
            let main = main.try_clone()?;
            let weak = Arc::downgrade(&peer);
            std::thread::Builder::new().name("agent cursor".into()).spawn(move || {
                boost_thread_priority();
                while let Ok(Some(message)) = FastToDaemon::read(&mut reader) {
                    let Some(peer) = weak.upgrade() else { return };
                    peer.feedback(message);
                }
                // A failed fast stream may have a partial record. Never replay
                // it on the main socket or leave an unanswered click waiting.
                if let Some(peer) = weak.upgrade() {
                    peer.pending.lock().unwrap().take();
                    let _ = main.shutdown(Shutdown::Both);
                }
            })?;
        }
        Ok(peer)
    }

    fn feedback(&self, message: FastToDaemon) {
        match message {
            FastToDaemon::CursorAt { x, y, visible, motion, epoch } => {
                let epoch = epoch.map(|e| e.wrapping_add(self.epoch_offset));
                self.link.relay_cursor_at(x, y, visible, motion, epoch);
            }
            FastToDaemon::MotionRefused => self.link.relay_motion_refused(),
            FastToDaemon::ClickReply { seq, .. } | FastToDaemon::FenceAck { seq } => {
                let mut pending = self.pending.lock().unwrap();
                let fence = matches!(message, FastToDaemon::FenceAck { .. });
                if pending.as_ref().is_some_and(|p| p.seq == seq && p.fence == fence) {
                    let _ = pending.take().unwrap().reply.send(message);
                }
            }
            FastToDaemon::Sound(p) => {
                self.link.send_sound(p.start, p.seq, p.time_us, &p.data);
            }
            FastToDaemon::Rumble { pad, large, small } => {
                self.link.rumble(pad, large, small);
            }
        }
    }

    // The core serializes input. Only clicks (when click_feedback is negotiated) and layout
    // changes need a round trip. A late reply cannot satisfy the next request, even after
    // reconnecting to the same agent on the legacy socket.
    fn send(&self, mut message: FastToAgent, packet: &mut Vec<u8>) -> Option<FastToDaemon> {
        if !self.direct {
            match message {
                FastToAgent::Input { event, .. } | FastToAgent::ReleaseInput(event) => tell(&self.writer, ToAgent::Input(event)),
                FastToAgent::Click { button, .. } => tell(&self.writer, ToAgent::Input(Event::Button { button, down: true })),
                FastToAgent::ButtonAt { x, y, button, down, .. } => {
                    tell(&self.writer, ToAgent::Input(Event::PointerTo { x, y }));
                    tell(&self.writer, ToAgent::Input(Event::Button { button, down }));
                }
                FastToAgent::Fence { .. } => {}
            }
            return None;
        }
        // Avoid synchronously blocking the input worker on ClickReply when click_feedback is
        // disabled, and tell the agent not to produce unused ClickReply records.
        if !self.click_feedback.load(Ordering::Relaxed) {
            match &mut message {
                FastToAgent::Click { button, .. } => {
                    message = FastToAgent::Input { event: Event::Button { button: *button, down: true }, motion_id: None };
                }
                FastToAgent::ButtonAt { receipt, .. } => {
                    *receipt = None;
                }
                _ => {}
            }
        }
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let fence = matches!(message, FastToAgent::Fence { .. });
        let wait = match &mut message {
            FastToAgent::ButtonAt { seq, receipt: Some(_), .. } | FastToAgent::Click { seq, .. } | FastToAgent::Fence { seq } => {
                *seq = NEXT.fetch_add(1, Ordering::Relaxed);
                let (reply, rx) = mpsc::channel();
                *self.pending.lock().unwrap() = Some(Pending { seq: *seq, fence, reply });
                Some(rx)
            }
            _ => None,
        };
        if let Some(socket) = &self.fast {
            if message.write_reusing(&mut &*socket, packet).is_err() {
                self.pending.lock().unwrap().take();
                let _ = socket.shutdown(Shutdown::Both);
                return None;
            }
        } else {
            tell(&self.writer, ToAgent::Direct(message));
        }
        let result = wait?.recv_timeout(INPUT_TIMEOUT).ok();
        if result.is_none() { self.pending.lock().unwrap().take(); }
        result
    }

    fn fence(&self) -> bool {
        let Some(socket) = &self.fast else { return true };
        if self.send(FastToAgent::Fence { seq: 0 }, &mut Vec::with_capacity(13)).is_some() { return true; }
        // Without an ack the position of input relative to Configure is
        // unknown. End this attachment instead of racing the desktop.
        let _ = socket.shutdown(Shutdown::Both);
        false
    }

    fn message(&self, message: Message) {
        if matches!(message, Message::Configure { .. } | Message::Display { .. }) && !self.fence() { return; }
        tell(&self.writer, ToAgent::Message(message));
    }
}

impl Drop for InputPeer {
    fn drop(&mut self) {
        if let Some(socket) = &self.fast { let _ = socket.shutdown(Shutdown::Both); }
    }
}

/// An agent that was handed the client and hasn't answered yet.
struct Waiting {
    agent: u32,
    /// Where the answer goes when this is the client arriving; `None` when it is a client
    /// already connected being moved over.
    reply: Option<mpsc::Sender<Result<Accept, String>>>,
}

#[derive(Default)]
struct State {
    last_id: u32,
    agents: BTreeMap<u32, Agent>,
    /// The agent whose frames go to the client.
    current: Option<u32>,
    waiting: Option<Waiting>,
    link: Option<Link>,
    client: Option<ClientInfo>,
    /// Whose that client's device is (see `users.rs`).
    client_user: Option<u32>,
    /// Whether the connected client is currently on a login screen (GDM, Plasma Login, or greetd).
    on_login_screen: bool,
    /// Timestamps of `/dev/uhid` FD grants issued within the rolling grant window.
    uhid_grant_times: VecDeque<Instant>,
    /// Test-only override for Plasma/greetd greeter UID when no login manager is connected.
    #[cfg(test)]
    test_greeter_uid: Option<u32>,
    /// The agent the next client goes to, if it was said.
    preferred: Option<u32>,
    /// The client's last word on each feature (sound on, microphone on, ...), for telling an
    /// agent that takes the client over.
    said: Vec<Message>,
    /// The bitrate ceiling the client last asked for, if it asked: the next agent is told it.
    ceiling: Option<u32>,
    /// The interactive gaming hint the client last set: replayed to the next agent on handoff.
    gaming: Option<bool>,
    /// Last smoothed path RTT in microseconds: replayed to the next agent on handoff.
    last_rtt_us: u64,
    /// Counts clients, so that work started for one stops when it has gone.
    generation: u64,
    /// Clients dropped for want of a session when nothing is listening (tests of the broker).
    orphans_dropped: u32,
}

impl State {
    /// Stop waiting for an agent's answer. The answer still comes, and is then nobody's.
    fn abandon(&mut self) -> Option<Writer> {
        let agent = self.agents.get_mut(&self.waiting.take()?.agent)?;
        agent.owed += 1;
        Some(agent.writer.clone())
    }
}

/// Pairing as it was last opened over the socket.
struct Pairing {
    /// Who opened it: the pending device is theirs to see, accept and decline.
    opener: u32,
    /// Whose the device that comes will be: the opener, or for root and the daemon's own user
    /// the `--user` user (none).
    by: Option<u32>,
    /// The devices trusted when it was opened: one that isn't among them came through it.
    known: Vec<String>,
}

/// Getting a device into a session it isn't in yet, through the login manager.
pub struct Login {
    pub runtime: tokio::runtime::Runtime,
    pub way: Way,
    /// Straight into the owner's session by the device's key alone, with no login screen.
    pub by_key: bool,
}

/// The login manager a device logs in through.
pub enum Way {
    /// GDM: a headless login screen of the device's own.
    Gdm(Gdm),
    /// Plasma Login: the computer's own login screen (see plasma.rs).
    Plasma(crate::plasma::Plasma),
}

/// What a client that came in through the login manager is followed by.
enum Follow {
    /// GDM's display of this id, for this user.
    Gdm(String, u32),
    /// The computer's graphical sessions, for this user.
    Plasma(u32),
}

#[cfg(test)]
type UhidOpener = Arc<dyn Fn(u8) -> Result<Vec<std::os::fd::OwnedFd>, String> + Send + Sync>;

#[cfg(test)]
type Seat0Verifier = Arc<dyn Fn(u32) -> Result<(), &'static str> + Send + Sync>;

pub struct Shared {
    /// Held while a frame goes to the client and while the agent in charge changes.
    sending: Mutex<()>,
    /// A handoff must finish replaying display settings before input goes
    /// to the new desktop. Frames and cursor replies never take this lock.
    routing: Mutex<()>,
    state: Mutex<State>,
    /// Whose the paired devices are that have no user of their own: name and uid.
    owner: Option<(String, u32)>,
    /// Whose each of the others is, and whose sharing is off.
    users: Users,
    /// Held for the length of every `pair` request, and while a new device is given its user.
    pairing: Mutex<Option<Pairing>>,
    /// Who the daemon runs as: with root, the one who may see and change every user's devices.
    euid: u32,
    /// Users who may have devices of their own though the user database doesn't make them
    /// out to be people (`--users`).
    people: Vec<u32>,
    login: Option<Login>,
    /// Fallback lightweight tokio runtime for `logind` seat0 verification when `login` is `None`.
    uhid_runtime: std::sync::OnceLock<Option<tokio::runtime::Runtime>>,
    /// Default bitrate ceiling (bits/sec) reported to `remoteman-core`'s rate controller.
    default_bitrate: AtomicU32,
    /// The listening side, once it is up: the trust list and the client's connection.
    /// Not held: the daemon's main thread is the one that stops it.
    host: std::sync::OnceLock<std::sync::Weak<remoteman_core::host::Host>>,
    /// Test-only hook replacing `/dev/uhid` opening in unit tests.
    #[cfg(test)]
    uhid_opener: Mutex<Option<UhidOpener>>,
    /// Test-only hook replacing `logind` seat0 session verification in unit tests.
    #[cfg(test)]
    seat0_verifier: Mutex<Option<Seat0Verifier>>,
    /// Test-only monotonic clock offset for exercising rolling-window grant expiry.
    #[cfg(test)]
    uhid_clock_offset: Mutex<Duration>,
}

impl Shared {
    /// `state`: the daemon's state folder, where a pause of sharing is remembered.
    pub fn new(owner: Option<(String, u32)>, login: Option<Login>, state: Option<&std::path::Path>, people: Vec<u32>) -> Arc<Self> {
        let users = Users::load(state, owner.as_ref().map(|o| o.1));
        // SAFETY: no arguments, no state.
        let euid = unsafe { libc::geteuid() };
        Arc::new(Self {
            sending: Mutex::new(()),
            routing: Mutex::new(()),
            state: Mutex::default(),
            owner,
            users,
            pairing: Mutex::default(),
            euid,
            people,
            login,
            uhid_runtime: std::sync::OnceLock::new(),
            default_bitrate: AtomicU32::new(DEFAULT_BITRATE),
            host: Default::default(),
            #[cfg(test)]
            uhid_opener: Mutex::default(),
            #[cfg(test)]
            seat0_verifier: Mutex::default(),
            #[cfg(test)]
            uhid_clock_offset: Mutex::new(Duration::ZERO),
        })
    }

    pub fn set_default_bitrate(&self, bitrate: u32) {
        self.default_bitrate.store(bitrate.max(1_000_000), Ordering::Relaxed);
    }

    fn host(&self) -> Option<Arc<remoteman_core::host::Host>> {
        self.host.get().and_then(|h| h.upgrade())
    }

    fn greeter_uid(&self, st: &State) -> Option<u32> {
        let _ = st;
        #[cfg(test)]
        if let Some(uid) = st.test_greeter_uid {
            return Some(uid);
        }
        match &self.login {
            Some(Login { way: Way::Plasma(plasma), .. }) => Some(plasma.greeter_uid),
            _ => None,
        }
    }

    /// Whether the connected client identified by `fingerprint` currently holds `"input"` permission.
    ///
    /// Fails closed if `Host` is absent in production or has already been dropped; headless broker
    /// unit tests that do not attach a `Host` inherit the default (`input = true`).
    fn input_permitted(&self, fingerprint: &str) -> bool {
        match self.host.get() {
            Some(weak) => weak.upgrade().is_some_and(|host| host.permissions(fingerprint).input),
            None => cfg!(test),
        }
    }

    fn open_uhid_fds(&self, roles: u8) -> Result<Vec<std::os::fd::OwnedFd>, String> {
        #[cfg(test)]
        if let Some(opener) = self.uhid_opener.lock().unwrap().clone() {
            return opener(roles);
        }
        crate::uhid::open_fds(roles)
    }

    fn uhid_now(&self) -> Instant {
        #[cfg(test)]
        {
            Instant::now() + *self.uhid_clock_offset.lock().unwrap()
        }
        #[cfg(not(test))]
        {
            Instant::now()
        }
    }

    #[cfg_attr(test, allow(dead_code))]
    fn run_seat0_verify(&self, uid: u32) -> Result<(), &'static str> {
        if let Some(login) = &self.login {
            return login.runtime.block_on(crate::uhid::verify_active_unlocked_seat0_session(uid));
        }
        let Some(rt) = self.uhid_runtime.get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .thread_name("uhid-logind")
                .enable_all()
                .build()
                .ok()
        }) else {
            return Err(crate::uhid::ERR_NO_ACTIVE_UNLOCKED_SEAT0);
        };
        rt.block_on(crate::uhid::verify_active_unlocked_seat0_session(uid))
    }

    fn verify_seat0_session(&self, uid: u32) -> Result<(), &'static str> {
        #[cfg(test)]
        {
            if let Some(verifier) = self.seat0_verifier.lock().unwrap().clone() {
                return verifier(uid);
            }
            let _ = uid;
            return Ok(());
        }
        #[cfg(not(test))]
        {
            self.run_seat0_verify(uid)
        }
    }

    fn input(&self) -> Option<Arc<InputPeer>> {
        let st = self.state.lock().unwrap();
        st.agents.get(&st.current?)?.input.clone()
    }

    /// Whose a device is: the user it was paired by, else the `--user` user, else nobody's.
    fn user_of(&self, fingerprint: &str) -> Option<u32> {
        self.users.get(fingerprint).or(self.owner.as_ref().map(|o| o.1))
    }

    /// Give every device that came through the pairing last opened to whoever opened it. (A
    /// device let in without being asked about is trusted by the core before anything here
    /// hears of it; one that was asked about got its user when it was accepted.)
    fn settle(&self, host: &remoteman_core::host::Host, pairing: &mut Option<Pairing>) {
        let Some(pairing) = pairing else { return };
        for device in host.devices() {
            if !pairing.known.contains(&device.fingerprint) {
                tracing::info!(name = %device.name, user = ?pairing.by, "a new device, and whose it is");
                self.users.set(&device.fingerprint, pairing.by);
                pairing.known.push(device.fingerprint);
            }
        }
    }

    pub fn listening(&self, host: &Arc<remoteman_core::host::Host>) {
        let _ = self.host.set(Arc::downgrade(host));
    }

    /// The newest agent running as `uid`.
    fn agent_of(&self, uid: u32) -> Option<u32> {
        let st = self.state.lock().unwrap();
        st.agents.iter().rev().find(|(_, a)| a.uid == uid).map(|(id, _)| *id)
    }

    /// Ask GDM for a display for this client and wait for the agent of the session behind it:
    /// the login screen's, or with `by_key` the session of `user`, whose device it is.
    /// Returns `(agent_id, on_login_screen)`.
    fn open_login(&self, login: &Login, gdm: &Gdm, remote_id: &str, client: &ClientInfo, user: u32) -> Result<(u32, bool), String> {
        let name = match login.by_key {
            true => Some(users::name_of(user).ok_or_else(|| format!("this device belongs to user {user}, who is not a user of this computer any more"))?),
            false => None,
        };
        login.runtime.block_on(gdm.create_display(remote_id, &client.name, name.as_deref()));
        let start = std::time::Instant::now();
        let mut seen = None;
        while start.elapsed() < Duration::from_secs(30) {
            if let Ok(sessions) = login.runtime.block_on(gdm.sessions(remote_id)) {
                // Its user's session if there is one already, else the login screen's; never
                // a session of somebody else's.
                if let Some(s) = users::session_for(&sessions, user) {
                    seen = Some(s.clone());
                    if let Some(id) = self.agent_of(s.uid) {
                        tracing::info!(session = %s.id, class = %s.class, uid = s.uid, agent = id, "GDM made a session for the client");
                        return Ok((id, s.class != "user"));
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        Err(match seen {
            Some(s) => format!("GDM made a session ({}, {}), but no remoteman agent started in it: is remoteman-agent.service enabled for every user?", s.id, s.class),
            None => "GDM made no session for this device within 30 s".into(),
        })
    }
}

impl Shared {
    /// The agent of Plasma Login's login screen, for a device whose owner isn't logged in. It
    /// is the login manager's user's newest agent whose process logind puts in a `greeter`
    /// session; it starts with the login screen, so it is waited for a little.
    fn login_screen_agent(&self, login: &Login, plasma: &crate::plasma::Plasma) -> Result<u32, String> {
        let start = std::time::Instant::now();
        while start.elapsed() < Duration::from_secs(10) {
            let found = {
                let st = self.state.lock().unwrap();
                st.agents.iter().rev().find(|(_, a)| a.uid == plasma.greeter_uid).map(|(id, _)| *id)
            };
            let up = login.runtime.block_on(plasma.login_screen_up());
            if let (Some(id), true) = (found, up) {
                tracing::info!(agent = id, "the client is shown the login screen");
                return Ok(id);
            }
            // No login screen at all (a text console, say): nothing is coming; turned away at
            // once rather than after the wait, which is for an agent still starting with one.
            if !up {
                return Err("nobody is logged in at this computer, and its login screen isn't showing".into());
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        Err("nobody is logged in at this computer, and no remoteman agent is running on its login screen: is remoteman installed for the whole computer?".into())
    }
}

/// Follow a client that is on Plasma Login's login screen: when its owner's graphical session
/// turns up (they logged in there), mark the client as having logged in here and hand it to
/// that session's agent (or let the agent take it up when it attaches, after the login
/// screen's agent has gone). Somebody else logging in doesn't take the device with them.
async fn follow_plasma(shared: Arc<Shared>, generation: u64, owner: u32) {
    let Some(Login { way: Way::Plasma(plasma), .. }) = shared.login.as_ref() else { return };
    loop {
        tokio::time::sleep(Duration::from_millis(300)).await;
        {
            let st = shared.state.lock().unwrap();
            if st.generation != generation || st.client.is_none() {
                return;
            }
        }
        let Ok(sessions) = plasma.graphical().await else { continue };
        let user = match users::logged_in(&sessions, owner) {
            LoggedIn::Nobody => continue,
            LoggedIn::Owner(session) => session.clone(),
            LoggedIn::Stranger(uid) => {
                tracing::warn!(uid, owner, "somebody else logged in on the login screen this device was on: the device is dropped, not taken into their session");
                if let Some(host) = shared.host() {
                    host.drop_client();
                }
                return;
            }
        };
        {
            let mut st = shared.state.lock().unwrap();
            if st.generation != generation {
                return;
            }
            if let Some(c) = st.client.as_mut() {
                c.logged_in_here = true;
            }
        }
        let Some(target) = shared.agent_of(user.uid) else { continue };
        if shared.state.lock().unwrap().current == Some(target) {
            return;
        }
        match begin_switch(&shared, target) {
            Ok(()) => {
                tracing::info!(session = %user.id, agent = target, "the device's owner logged in on the login screen: moving the client to their session");
                return;
            }
            Err(_) => continue,
        }
    }
}

/// Follow a client that came in through GDM: when its user's session turns up behind its
/// display (they logged in on the login screen), move the client to that session's agent.
/// Somebody else logging in there doesn't take the device with them: it is dropped.
async fn follow(shared: Arc<Shared>, remote_id: String, generation: u64, owner: u32) {
    let Some(Login { way: Way::Gdm(gdm), .. }) = shared.login.as_ref() else { return };
    loop {
        tokio::time::sleep(Duration::from_millis(300)).await;
        {
            let st = shared.state.lock().unwrap();
            if st.generation != generation || st.client.is_none() {
                return;
            }
        }
        let Ok(sessions) = gdm.sessions(&remote_id).await else { continue };
        let user = match users::logged_in(&sessions, owner) {
            LoggedIn::Nobody => continue,
            LoggedIn::Owner(session) => session,
            LoggedIn::Stranger(uid) => {
                tracing::warn!(uid, owner, "somebody else logged in on this device's login screen: the device is dropped, not taken into their session");
                if let Some(host) = shared.host() {
                    host.drop_client();
                }
                return;
            }
        };
        // Its agent attaches a moment after the session starts.
        let Some(target) = shared.agent_of(user.uid) else { continue };
        if shared.state.lock().unwrap().current == Some(target) {
            return;
        }
        match begin_switch(&shared, target) {
            Ok(()) => tracing::info!(session = %user.id, agent = target, "someone logged in: moving the client to their session"),
            // A change is under way; look again.
            Err(_) => continue,
        }
    }
}

/// Hand the connected client to another agent. It takes over once it has answered.
fn begin_switch(shared: &Shared, id: u32) -> Result<(), &'static str> {
    let mut st = shared.state.lock().unwrap();
    let (Some(client), Some(link)) = (st.client.clone(), st.link.clone()) else { return Err("no client is connected") };
    let Some(agent) = st.agents.get(&id) else { return Err("no such agent") };
    // The one rule, whoever asks: a device goes to its own user's session only. (A login
    // screen is reached when the device arrives, never by a move.)
    if !may_serve(st.client_user, agent.uid, false) {
        return Err("that session is another user's than the connected device's");
    }
    if st.current == Some(id) {
        return Err("that agent is serving the client already");
    }
    if st.waiting.is_some() {
        return Err("a change is under way already");
    }
    let (writer, request, clock_origin) = (
        agent.writer.clone(),
        agent.client(client, &link),
        agent.has_wan_ipc.then(|| link.clock_origin_monotonic_us()).flatten(),
    );
    st.waiting = Some(Waiting { agent: id, reply: None });
    drop(st);
    tell_client(&writer, request, clock_origin);
    Ok(())
}

fn tell_client(writer: &Writer, request: ToAgent, clock_origin_us: Option<u64>) {
    let mut stream = writer.lock().unwrap();
    if request.write(&mut *stream).is_err() {
        let _ = stream.shutdown(std::net::Shutdown::Both);
        return;
    }
    if let Some(origin_us) = clock_origin_us
        && ToAgent::ClockOrigin(origin_us).write(&mut *stream).is_err()
    {
        let _ = stream.shutdown(std::net::Shutdown::Both);
    }
}

fn tell(writer: &Writer, message: ToAgent) {
    let mut stream = writer.lock().unwrap();
    // An agent that has gone is noticed by its own thread. One that doesn't take what it is
    // sent (the write gave up after `TELL`, perhaps part way through a message) can't be
    // talked to any more: closing its socket ends its thread here, which detaches it.
    if message.write(&mut *stream).is_err() {
        let _ = stream.shutdown(std::net::Shutdown::Both);
    }
}

pub struct Broker(pub Arc<Shared>);

struct BrokerInputBackend {
    shared: Arc<Shared>,
    packet: Vec<u8>,
    prioritized: bool,
}

impl BrokerInputBackend {
    fn new(shared: &Arc<Shared>) -> Self {
        Self { shared: shared.clone(), packet: Vec::with_capacity(48), prioritized: false }
    }

    fn send(&mut self, message: FastToAgent) -> Option<ClickSample> {
        if !self.prioritized {
            self.prioritized = true;
            boost_thread_priority();
        }
        let _routing = self.shared.routing.lock().unwrap();
        match self.shared.input()?.send(message, &mut self.packet) {
            Some(FastToDaemon::ClickReply { sample, .. }) => sample,
            _ => None,
        }
    }
}

impl InputBackend for BrokerInputBackend {
    fn input(&mut self, event: Event) {
        self.send(FastToAgent::Input { event, motion_id: None });
    }
    fn input_motion(&mut self, event: Event, id: u64) {
        self.send(FastToAgent::Input { event, motion_id: Some(id) });
    }
    fn click(&mut self, button: Button, probe: bool) -> Option<ClickSample> {
        self.send(FastToAgent::Click { button, probe, seq: 0 })
    }
    fn button_at_motion(&mut self, x: f32, y: f32, button: Button, down: bool, motion_id: u64, receipt: Option<bool>) -> Option<ClickSample> {
        self.send(FastToAgent::ButtonAt { x, y, button, down, motion_id, receipt, seq: 0 })
    }
    fn release_input(&mut self, up: Event) {
        self.send(FastToAgent::ReleaseInput(up));
    }
    fn revoke_input(&mut self) {
        let _routing = self.shared.routing.lock().unwrap();
        let writer = {
            let st = self.shared.state.lock().unwrap();
            st.current
                .and_then(|id| st.agents.get(&id))
                .filter(|a| a.has_uhid_ipc)
                .map(|a| a.writer.clone())
        };
        if let Some(w) = writer {
            tell(&w, ToAgent::RevokeInput);
        }
    }
    fn release_on_disconnect(&self) -> bool { true }
}

impl Broker {
    fn to_current(&self, message: ToAgent) {
        let writer = {
            let st = self.0.state.lock().unwrap();
            st.current.and_then(|id| st.agents.get(&id)).map(|a| a.writer.clone())
        };
        if let Some(w) = writer {
            tell(&w, message);
        }
    }

    /// Forward WAN IPC tags (`0x1B..=0x1F`) only to agents that advertised `relay::WAN_IPC`,
    /// preserving rolling-upgrade compatibility with older agents.
    fn to_current_wan(&self, message: ToAgent) {
        let writer = {
            let st = self.0.state.lock().unwrap();
            st.current
                .and_then(|id| st.agents.get(&id))
                .filter(|a| a.has_wan_ipc)
                .map(|a| a.writer.clone())
        };
        if let Some(w) = writer {
            tell(&w, message);
        }
    }
}

impl Broker {
    fn connect(&mut self, client: &ClientInfo, link: Link) -> Result<Accept, String> {
        // A device that has just been paired is given its user before anything is decided.
        if let Some(host) = self.0.host() {
            self.0.settle(&host, &mut self.0.pairing.lock().unwrap());
        }
        let user = self.0.user_of(&client.fingerprint);
        if self.0.users.off(user) {
            return Err("sharing is switched off on this computer".into());
        }
        let (tx, rx) = mpsc::channel();
        let generation = {
            let mut st = self.0.state.lock().unwrap();
            st.generation += 1;
            st.generation
        };
        // Where the client goes: an agent that was asked for (tests) if it is its user's, else
        // the session its user already has; with no user at all, the newest agent.
        let found = {
            let st = self.0.state.lock().unwrap();
            st.preferred.filter(|id| st.agents.get(id).is_some_and(|a| may_serve(user, a.uid, false)))
        };
        let found = found.or_else(|| match user {
            Some(uid) => self.0.agent_of(uid),
            None => self.0.state.lock().unwrap().agents.keys().next_back().copied(),
        });
        // With Plasma Login, an agent whose user has no graphical session left (or only one
        // closing: they have just logged out) is on its way out and would never answer; the
        // device goes to the login screen instead.
        let found = match (found, &self.0.login, user) {
            (Some(id), Some(Login { way: Way::Plasma(plasma), runtime, .. }), Some(uid)) => {
                let alive = runtime.block_on(plasma.graphical()).map_or(true, |sessions| sessions.iter().any(|s| s.uid == uid && s.class == "user"));
                if alive {
                    Some(id)
                } else {
                    tracing::info!(agent = id, uid, "the device's owner has no session left (logging out): to the login screen");
                    None
                }
            }
            (found, _, _) => found,
        };
        // A device set to come only into a session that is already running is not shown a
        // login screen, nor logged in by its key.
        if found.is_none() && client.attach_only {
            return Err("nobody is logged in at this computer, and this device is set not to use its login screen".into());
        }
        // Not logged in: to the login screen, and remember to follow the client to wherever
        // it logs in.
        let mut following = None;
        let mut login_screen = false;
        let id = match (found, &self.0.login, user) {
            (Some(id), _, _) => id,
            (None, Some(login), Some(uid)) => match &login.way {
                Way::Gdm(gdm) => {
                    let remote_id = gdm::new_remote_id();
                    let (id, is_greeter) = self.0.open_login(login, gdm, &remote_id, client, uid)?;
                    login_screen = is_greeter;
                    following = Some(Follow::Gdm(remote_id, uid));
                    id
                }
                Way::Plasma(plasma) => {
                    let id = self.0.login_screen_agent(login, plasma)?;
                    login_screen = true;
                    following = Some(Follow::Plasma(uid));
                    id
                }
            },
            (None, _, Some(uid)) => {
                let name = users::name_of(uid).unwrap_or_else(|| format!("user {uid}"));
                return Err(format!("{name} isn't logged in on this computer, and it isn't set up to log in from a device"));
            }
            (None, _, None) => return Err("nobody is logged in on this computer".into()),
        };
        let (writer, request, clock_origin) = {
            let mut st = self.0.state.lock().unwrap();
            let Some(agent) = st.agents.get(&id) else { return Err("the desktop session ended".into()) };
            let agent_uid = agent.uid;
            let writer = agent.writer.clone();
            let request = agent.client(client.clone(), &link);
            let clock_origin = agent.has_wan_ipc.then(|| link.clock_origin_monotonic_us()).flatten();
            let is_login_screen = login_screen || self.0.greeter_uid(&st) == Some(agent_uid);
            match (following, &self.0.login) {
                (Some(Follow::Gdm(remote_id, uid)), Some(login)) => drop(login.runtime.spawn(follow(self.0.clone(), remote_id, generation, uid))),
                (Some(Follow::Plasma(uid)), Some(login)) => drop(login.runtime.spawn(follow_plasma(self.0.clone(), generation, uid))),
                _ => {}
            }
            st.link = Some(link.clone());
            st.client = Some(client.clone());
            st.client_user = user;
            st.on_login_screen = is_login_screen;
            st.uhid_grant_times.clear();
            st.waiting = Some(Waiting { agent: id, reply: Some(tx) });
            (writer, request, clock_origin)
        };
        tracing::info!(name = %client.name, agent = id, user = ?user, "client");
        tell_client(&writer, request, clock_origin);
        let answer = match rx.recv_timeout(ANSWER) {
            Ok(answer) => answer,
            Err(_) => {
                let mut st = self.0.state.lock().unwrap();
                match st.waiting.as_ref().is_some_and(|w| w.agent == id) {
                    // Its answer, when it comes, is nobody's.
                    true => {
                        st.abandon();
                        drop(st);
                        tell(&writer, ToAgent::Left);
                        Err("the desktop session didn't answer".into())
                    }
                    // It answered just as the wait ran out: the answer is there to take.
                    false => rx.try_recv().unwrap_or_else(|_| Err("the desktop session didn't answer".into())),
                }
            }
        };
        if answer.is_err() {
            let mut st = self.0.state.lock().unwrap();
            (st.link, st.client, st.client_user, st.waiting) = (None, None, None, None);
            st.on_login_screen = false;
            st.uhid_grant_times.clear();
        }
        answer
    }

}

impl HostHandler for Broker {
    fn connected(&mut self, client: &ClientInfo, link: Link) -> Result<Accept, String> {
        let answer = self.connect(client, link);
        // Said here, as the device is told: a refusal is otherwise in no log.
        if let Err(why) = &answer {
            tracing::info!(name = %client.name, "turned away: {why}");
        }
        answer
    }

    fn default_bitrate(&mut self) -> u32 {
        self.0.default_bitrate.load(Ordering::Relaxed)
    }

    fn bitrate(&mut self, bits_per_second: u32) {
        self.to_current_wan(ToAgent::Bitrate(bits_per_second));
    }

    fn gaming(&mut self, on: bool) {
        self.0.state.lock().unwrap().gaming = Some(on);
        self.to_current_wan(ToAgent::Gaming(on));
    }

    fn rtt_us(&mut self, rtt_us: u64) {
        self.0.state.lock().unwrap().last_rtt_us = rtt_us;
        self.to_current_wan(ToAgent::RttUs(rtt_us));
    }

    fn vsync_phase(&mut self, phase: VsyncDatagram) {
        self.to_current_wan(ToAgent::VsyncPhase {
            next_vsync_host_us: phase.next_vsync_host_us,
            period_us: phase.period_us,
            margin_us: phase.margin_us,
        });
    }

    fn keyframe(&mut self) {
        self.to_current(ToAgent::Keyframe);
    }

    fn lost(&mut self, first: u32, last: u32) {
        self.to_current(ToAgent::Lost { first, last });
    }

    fn input(&mut self, event: Event) {
        BrokerInputBackend::new(&self.0).input(event);
    }

    fn input_backend(&mut self) -> Option<Box<dyn InputBackend>> {
        Some(Box::new(BrokerInputBackend::new(&self.0)))
    }

    fn message(&mut self, message: &Message) {
        // A mixer write belongs only to the current desktop. Never replay it after login or
        // send a new protocol variant over IPC to an older agent.
        if let Message::OutputVolume { id, .. } = message {
            let st = self.0.state.lock().unwrap();
            let writer = st.current.and_then(|id| st.agents.get(&id))
                .filter(|a| a.features.iter().any(|f| f == "output_volume")).map(|a| a.writer.clone());
            let link = st.link.clone();
            drop(st);
            if let Some(writer) = writer {
                tell(&writer, ToAgent::Message(message.clone()));
            } else if let Some(link) = link {
                link.send_message(Message::OutputVolumeState { id: *id, level: None, muted: false });
            }
            return;
        }
        {
            let mut st = self.0.state.lock().unwrap();
            // What the client wants holds across a move to another agent: remember it, and
            // have the next agent make the display, with the decoders, as last asked for, and
            // keep to the ceiling last asked for. (Only the last `Configure` stays in `said`,
            // and it needn't carry all three.)
            if let Message::Configure { display, bitrate, decoders, gaming, .. } = message {
                if let Some(client) = st.client.as_mut() {
                    if let Some(display) = display {
                        client.display = *display;
                    }
                    if let Some(decoders) = decoders {
                        client.decoders = decoders.clone();
                    }
                }
                if let Some(bitrate) = bitrate {
                    st.ceiling = Some(*bitrate);
                }
                if let Some(on) = gaming {
                    st.gaming = Some(*on);
                }
            }
            if !matches!(message, Message::FileResult { .. } | Message::DisplayKeyframe { .. }) {
                st.said.retain(|m| std::mem::discriminant(m) != std::mem::discriminant(message));
                st.said.push(message.clone());
            }
        }
        if matches!(message, Message::Configure { .. } | Message::Display { .. }) {
            let _routing = self.0.routing.lock().unwrap();
            if let Some(peer) = self.0.input() { peer.message(message.clone()); }
        } else {
            self.to_current(ToAgent::Message(message.clone()));
        }
    }

    fn mic(&mut self, packet: &Packet) {
        self.to_current(ToAgent::Mic(packet.clone()));
    }

    fn camera(&mut self, frame: &Frame) {
        self.to_current(ToAgent::Camera(frame.clone()));
    }

    fn blob(&mut self, event: &BlobEvent) {
        tracing::debug!(id = event.id(), "a blob event from the client");
        self.to_current(ToAgent::Blob(event.clone()));
    }

    fn left(&mut self) {
        let _sending = self.0.sending.lock().unwrap();
        let _routing = self.0.routing.lock().unwrap();
        // Drain the worker's final ReleaseInput records before Left can
        // overtake them on the main socket.
        if let Some(peer) = self.0.input() { peer.fence(); }
        let writers: Vec<Writer> = {
            let mut st = self.0.state.lock().unwrap();
            // An agent the client was being moved to still owes its answer.
            let waiting = st.abandon();
            let current = st.current.take().and_then(|id| st.agents.get_mut(&id)).map(|agent| {
                agent.input.take();
                agent.writer.clone()
            });
            (st.link, st.client, st.client_user, st.ceiling, st.gaming, st.last_rtt_us) = (None, None, None, None, None, 0);
            st.on_login_screen = false;
            st.uhid_grant_times.clear();
            st.said.clear();
            st.generation += 1;
            [current, waiting].into_iter().flatten().collect()
        };
        for w in writers {
            tell(&w, ToAgent::Left);
        }
        tracing::info!("client gone");
    }

    fn may_join(&mut self, lead_fingerprint: &str, joining_fingerprint: &str) -> bool {
        if let Some(host) = self.0.host() {
            self.0.settle(&host, &mut self.0.pairing.lock().unwrap());
        }
        let lead_user = self.0.user_of(lead_fingerprint);
        let join_user = self.0.user_of(joining_fingerprint);
        if self.0.users.off(join_user) {
            return false;
        }
        lead_user == join_user
    }
}

/// Take agents (and `remotemand ctl`) as they connect.
pub fn accept(listener: UnixListener, shared: Arc<Shared>) {
    for stream in listener.incoming().flatten() {
        let shared = shared.clone();
        let _ = std::thread::Builder::new().name("agent".into()).spawn(move || attached(shared, stream));
    }
}

/// Who is at the other end, as the kernel has it. Nobody, if the kernel won't say: who an
/// agent is decides whose devices it is given, so it is never guessed (a struct left at zero
/// would read as root).
fn peer(stream: &UnixStream) -> Option<(u32, i32)> {
    // SAFETY: a plain struct filled in by the kernel, with its size passed along.
    unsafe {
        let mut cred: libc::ucred = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let said = libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut cred).cast(), &mut len);
        (said == 0 && len as usize == std::mem::size_of::<libc::ucred>()).then_some((cred.uid, cred.pid))
    }
}

fn attached(shared: Arc<Shared>, stream: UnixStream) {
    match peer(&stream) {
        Some((uid, pid)) => serve(shared, stream, uid, pid),
        None => tracing::warn!("the kernel wouldn't say who connected to the socket: turned away"),
    }
}

/// One connection to the socket, from an agent or from `remotemand ctl`, made by `uid`.
fn serve(shared: Arc<Shared>, stream: UnixStream, uid: u32, pid: i32) {
    // Whoever connects says at once what it is; one that says nothing doesn't keep a thread.
    let _ = stream.set_read_timeout(Some(HELLO));
    let _ = stream.set_write_timeout(Some(TELL));
    let Ok(mut reader) = stream.try_clone() else { return };
    let writer: Writer = Arc::new(Mutex::new(stream));
    let features = match ToDaemon::read(&mut reader) {
        Ok(Some(ToDaemon::Hello { features })) => features,
        Ok(Some(ToDaemon::Control(words))) => {
            use std::io::Write;
            let answer = control(&shared, &words, uid);
            let _ = writer.lock().unwrap().write_all(answer.as_bytes());
            return;
        }
        _ => return,
    };
    let direct = features.iter().any(|f| f == relay::DIRECTWIRE);
    let has_wan_ipc = features.iter().any(|f| f == relay::WAN_IPC);
    let has_uhid_ipc = features.iter().any(|f| f == relay::UHID_IPC);
    let _ = reader.set_read_timeout(None);
    let (id, orphan) = {
        let mut st = shared.state.lock().unwrap();
        st.last_id += 1;
        let id = st.last_id;
        st.agents.insert(id, Agent { writer: writer.clone(), input: None, uid, pid, features, has_wan_ipc, has_uhid_ipc, owed: 0 });
        // A client whose session's agent went away, and this is its user's: it is taken up.
        (id, st.client.is_some() && st.current.is_none() && st.waiting.is_none() && may_serve(st.client_user, uid, false))
    };
    tracing::info!(agent = id, uid, pid, "an agent attached");
    if orphan && begin_switch(&shared, id).is_ok() {
        tracing::info!(agent = id, "the client that was left without a session is given to this agent");
    }
    // Blobs this agent is sending to the client, by the agent's number for each.
    let mut sending: BTreeMap<u32, BlobSender> = BTreeMap::new();
    // Bounds spawned UHID grant workers to at most one in-flight request per agent connection.
    let uhid_in_flight = Arc::new(AtomicBool::new(false));

    while let Ok(Some(message)) = ToDaemon::read(&mut reader) {
        // Consume the descriptor even for an abandoned acceptance. It is
        // part of this answer, never the first byte of the next record.
        let (message, fast) = match message {
            ToDaemon::AcceptedFast(accept) if direct => {
                if reader.set_read_timeout(Some(HELLO)).is_err() { break; }
                let Ok(socket) = relay::recv_fast_channel(&reader) else { break };
                if reader.set_read_timeout(None).is_err() { break; }
                (ToDaemon::Accepted(accept), Some(socket))
            }
            other => (other, None),
        };
        match message {
            ToDaemon::AcceptedFast(_) => break,
            ToDaemon::Accepted(accept) => {
                let _sending = shared.sending.lock().unwrap();
                let _routing = shared.routing.lock().unwrap();
                let mut st = shared.state.lock().unwrap();
                // The answer for a client that has gone since: it was told so already.
                if let Some(agent) = st.agents.get_mut(&id).filter(|a| a.owed > 0) {
                    agent.owed -= 1;
                    continue;
                }
                if !st.waiting.as_ref().is_some_and(|w| w.agent == id) {
                    // Nobody is waiting for it any more.
                    drop(st);
                    tell(&writer, ToAgent::Left);
                    continue;
                }
                let switching = st.waiting.as_ref().unwrap().reply.is_none();
                let Some(link) = st.link.clone() else { break };
                let agent = st.agents.get_mut(&id).unwrap();
                let Ok(input) = InputPeer::start(agent, fast, &reader, link.clone(), switching) else { break };
                agent.input = Some(input.clone());
                match st.waiting.take().and_then(|w| w.reply) {
                    // The client arriving: the core tells it about its stream.
                    Some(reply) => {
                        st.current = Some(id);
                        let _ = reply.send(Ok(accept));
                    }
                    // A client moving over: this agent's picture replaces the other's, from
                    // exactly here.
                    None => {
                        let old = st.current.replace(id).and_then(|o| st.agents.get_mut(&o)).map(|a| (a.writer.clone(), a.input.take()));
                        if shared.greeter_uid(&st) != Some(uid) {
                            st.on_login_screen = false;
                        }
                        let (said, ceiling, gaming, last_rtt_us) = (st.said.clone(), st.ceiling, st.gaming, st.last_rtt_us);
                        drop(st);
                        // Drain the old desktop's input and refusals before
                        // advancing the epoch. No input can enter during replay.
                        let old = old.map(|(writer, peer)| {
                            if let Some(peer) = peer { peer.fence(); }
                            writer
                        });
                        link.restart(accept);
                        // What the client had switched on carries over, and its ceiling / gaming
                        // hint / RTT. (Its display and decoders came with the client.)
                        for message in said {
                            if !matches!(message, Message::Configure { .. }) {
                                input.message(message);
                            }
                        }
                        let replay_gaming = if has_wan_ipc { gaming } else { None };
                        if ceiling.is_some() || replay_gaming.is_some() {
                            input.message(Message::Configure { display: None, bitrate: ceiling, decoders: None, adapt: None, gaming: replay_gaming });
                        }
                        if has_wan_ipc && last_rtt_us > 0 {
                            tell(&writer, ToAgent::RttUs(last_rtt_us));
                        }
                        if let Some(old) = old { tell(&old, ToAgent::Left); }
                        tracing::info!(agent = id, "the client's picture now comes from this agent");
                    }
                }
            }
            ToDaemon::Refused(why) => {
                tracing::info!(agent = id, "the agent turned the client away: {}", why.strip_prefix("locked: ").unwrap_or(&why));
                let mut st = shared.state.lock().unwrap();
                if let Some(agent) = st.agents.get_mut(&id).filter(|a| a.owed > 0) {
                    agent.owed -= 1;
                    continue;
                }
                if st.waiting.as_ref().is_some_and(|w| w.agent == id) {
                    match st.waiting.take().and_then(|w| w.reply) {
                        Some(reply) => {
                            let _ = reply.send(Err(why));
                        }
                        None => tracing::warn!(agent = id, "the agent wouldn't take the client: {why}"),
                    }
                }
            }
            ToDaemon::Frame { key, recovery, capture_us, encode_us, data } => {
                let _sending = shared.sending.lock().unwrap();
                let link = {
                    let st = shared.state.lock().unwrap();
                    if st.current == Some(id) { st.link.clone() } else { None }
                };
                // Waits while the network is behind, which holds this agent's encoder back.
                if let Some(link) = link {
                    link.send_frame_with_timing(&data, key, recovery, capture_us, encode_us);
                }
            }
            // The second display's picture, the same way.
            ToDaemon::Frame2 { key, recovery, capture_us, data } => {
                let _sending = shared.sending.lock().unwrap();
                if let Some(link) = current_link(&shared, id) {
                    let link = link.second();
                    if recovery {
                        link.send_recovery_frame(&data, capture_us);
                    } else {
                        link.send_frame(&data, key, capture_us);
                    }
                }
            }
            ToDaemon::Restart2(accept) => {
                let _sending = shared.sending.lock().unwrap();
                if let Some(link) = current_link(&shared, id) {
                    link.second().restart(accept);
                }
            }
            // In order with this agent's frames, like them.
            ToDaemon::Restart(accept) => {
                let _sending = shared.sending.lock().unwrap();
                if let Some(link) = current_link(&shared, id) {
                    link.restart(accept);
                }
            }
            ToDaemon::CursorShape(shape) => {
                if let Some(link) = current_link(&shared, id) {
                    link.cursor_shape(shape);
                }
            }
            ToDaemon::CursorAt { x, y, visible, motion, epoch } => {
                if let Some(input) = main_input(&shared, id) {
                    input.feedback(FastToDaemon::CursorAt { x, y, visible, motion, epoch });
                }
            }
            ToDaemon::MotionRefused => {
                if let Some(input) = main_input(&shared, id) { input.feedback(FastToDaemon::MotionRefused); }
            }
            ToDaemon::ClickReply { seq, sample } => {
                if let Some(input) = main_input(&shared, id) { input.feedback(FastToDaemon::ClickReply { seq, sample }); }
            }
            ToDaemon::Message(message) => {
                if let Some(link) = current_link(&shared, id) {
                    link.send_message(message);
                }
            }
            ToDaemon::Sound(p) => {
                if let Some(link) = current_link(&shared, id) {
                    link.send_sound(p.start, p.seq, p.time_us, &p.data);
                }
            }
            ToDaemon::Rumble { pad, large, small } => {
                if let Some(link) = current_link(&shared, id) {
                    link.rumble(pad, large, small);
                }
            }
            // A blob for the client. Its content waits here while the network is behind,
            // which holds the agent back.
            ToDaemon::Blob(BlobEvent::Open { id: blob, kind, header }) => {
                tracing::debug!(agent = id, blob, kind, "a blob from the agent");
                if let Some(link) = current_link(&shared, id) {
                    sending.insert(blob, link.open_blob(kind, header));
                }
            }
            ToDaemon::Blob(BlobEvent::Data { id: blob, bytes }) => {
                if sending.get(&blob).is_some_and(|s| !s.write(&bytes)) {
                    sending.remove(&blob);
                }
            }
            ToDaemon::Blob(BlobEvent::Close { id: blob, complete }) => {
                if let (Some(sender), true) = (sending.remove(&blob), complete) {
                    sender.finish();
                }
            }
            ToDaemon::RequestUhid { roles } => {
                handle_uhid_request(&shared, id, uid, &writer, &uhid_in_flight, roles);
            }
            ToDaemon::Hello { .. } | ToDaemon::Control(_) => {}
        }
    }

    let _sending = shared.sending.lock().unwrap();
    let mut st = shared.state.lock().unwrap();
    st.agents.remove(&id);
    if st.preferred == Some(id) {
        st.preferred = None;
    }
    if st.waiting.as_ref().is_some_and(|w| w.agent == id) {
        if let Some(reply) = st.waiting.take().and_then(|w| w.reply) {
            let _ = reply.send(Err("the desktop session ended".into()));
        }
    }
    if st.current == Some(id) {
        st.current = None;
        tracing::warn!(agent = id, "the agent serving the client went away");
        // The client is kept a while for another agent of its user's (see `serve`), and
        // dropped if none has taken it by then.
        if st.client.is_some() {
            let (shared, generation) = (shared.clone(), st.generation);
            let _ = std::thread::Builder::new().name("orphan".into()).spawn(move || {
                std::thread::sleep(ORPHAN);
                let st = shared.state.lock().unwrap();
                if st.generation == generation && st.client.is_some() && st.current.is_none() && st.waiting.is_none() {
                    drop(st);
                    tracing::warn!("no session took the client up after its agent went away: the client is dropped");
                    match shared.host() {
                        Some(host) => drop(host.drop_client()),
                        None => shared.state.lock().unwrap().orphans_dropped += 1,
                    }
                }
            });
        }
    }
    tracing::info!(agent = id, "an agent detached");
}

fn current_link(shared: &Shared, id: u32) -> Option<Link> {
    let st = shared.state.lock().unwrap();
    if st.current == Some(id) { st.link.clone() } else { None }
}

fn main_input(shared: &Shared, id: u32) -> Option<Arc<InputPeer>> {
    let st = shared.state.lock().unwrap();
    if st.current != Some(id) { return None; }
    st.agents.get(&id)?.input.clone().filter(|input| input.fast.is_none())
}

struct InFlightGuard {
    flag: Arc<AtomicBool>,
    armed: bool,
}

impl InFlightGuard {
    fn try_acquire(flag: &Arc<AtomicBool>) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self { flag: flag.clone(), armed: true })
    }

    fn release(&mut self) {
        if self.armed {
            self.armed = false;
            self.flag.store(false, Ordering::Release);
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.release();
    }
}

fn make_uhid_check(
    shared: &Shared,
    st: &State,
    id: u32,
    uid: u32,
    roles: u8,
    active_unlocked_seat0_session: bool,
) -> crate::uhid::GrantCheck {
    let has_uhid_ipc = st.agents.get(&id).is_some_and(|a| a.has_uhid_ipc);
    let input_permitted = st
        .client
        .as_ref()
        .is_some_and(|c| shared.input_permitted(&c.fingerprint));
    let authorized_user = crate::uhid::is_authorized_uhid_user(
        uid,
        shared.owner.as_ref().map(|o| o.1),
        st.client_user,
        shared.euid,
        &shared.people,
    );
    crate::uhid::GrantCheck {
        has_uhid_ipc,
        is_current_agent: st.current == Some(id),
        has_client: st.client.is_some(),
        on_login_screen: st.on_login_screen,
        client_user: st.client_user,
        agent_uid: uid,
        greeter_uid: shared.greeter_uid(st),
        is_authorized_uhid_user: authorized_user,
        active_unlocked_seat0_session,
        input_permitted,
        roles,
        grants_in_window: st.uhid_grant_times.len(),
    }
}

fn send_uhid_denied_and_release(writer: &Writer, guard: &mut InFlightGuard, reason: String) {
    let mut w = writer.lock().unwrap();
    // Release the per-agent in-flight guard before writing the reply so a sequential agent
    // reacting immediately to UhidDenied can never race with the guard.
    guard.release();
    if (ToAgent::UhidDenied { reason }).write(&mut *w).is_err() {
        let _ = w.shutdown(Shutdown::Both);
    }
}

/// Handle a privilege-separated `/dev/uhid` descriptor request from agent `id` (kernel UID `uid`).
///
/// Fast policy checks and per-agent in-flight gating run inline; slow `logind` verification,
/// `/dev/uhid` opening, and `SCM_RIGHTS` delivery are offloaded onto a short spawned thread so
/// `serve()` immediately resumes forwarding `ToDaemon::Frame` video frames with zero stall.
fn handle_uhid_request(
    shared: &Arc<Shared>,
    id: u32,
    uid: u32,
    writer: &Writer,
    uhid_in_flight: &Arc<AtomicBool>,
    roles: u8,
) {
    let Some(mut guard) = InFlightGuard::try_acquire(uhid_in_flight) else {
        let reason = "uhid request already in progress";
        tracing::info!(agent = id, uid, roles, reason, "denied concurrent UHID descriptor request");
        tell(writer, ToAgent::UhidDenied { reason: reason.into() });
        return;
    };

    // Fast in-memory policy check before spawning a worker or issuing a D-Bus `logind` round-trip.
    let initial_generation = {
        let mut st = shared.state.lock().unwrap();
        crate::uhid::prune_grant_times(&mut st.uhid_grant_times, shared.uhid_now());
        if let Err(reason) = crate::uhid::check_policy(&make_uhid_check(shared, &st, id, uid, roles, true)) {
            drop(st);
            tracing::info!(agent = id, uid, roles, reason, "denied UHID descriptor request");
            send_uhid_denied_and_release(writer, &mut guard, reason.into());
            return;
        }
        st.generation
    };

    let shared_w = shared.clone();
    let writer_w = writer.clone();
    if let Err(err) = std::thread::Builder::new()
        .name("uhid-grant".into())
        .spawn(move || {
            run_uhid_grant_worker(shared_w, id, uid, writer_w, roles, initial_generation, guard);
        })
    {
        let reason = format!("failed to start uhid grant worker: {err}");
        tracing::warn!(agent = id, uid, roles, %reason);
        tell(writer, ToAgent::UhidDenied { reason });
    }
}

fn run_uhid_grant_worker(
    shared: Arc<Shared>,
    id: u32,
    uid: u32,
    writer: Writer,
    roles: u8,
    initial_generation: u64,
    mut guard: InFlightGuard,
) {
    // Verify daemon-side via `logind` that `uid` owns an active, unlocked local graphical
    // session on `seat0` (never while holding `shared.state`).
    let seat0_ok = shared.verify_seat0_session(uid).is_ok();

    let decision = {
        let mut st = shared.state.lock().unwrap();
        if st.generation != initial_generation {
            drop(st);
            tracing::info!(agent = id, uid, roles, "dropping stale UHID request after session changed");
            return;
        }
        let now = shared.uhid_now();
        crate::uhid::prune_grant_times(&mut st.uhid_grant_times, now);
        match crate::uhid::check_policy(&make_uhid_check(&shared, &st, id, uid, roles, seat0_ok)) {
            Ok(expected_count) => {
                st.uhid_grant_times.push_back(now);
                Ok((expected_count, st.generation))
            }
            Err(reason) => Err(reason),
        }
    };

    let (expected_count, req_generation) = match decision {
        Ok(ok) => ok,
        Err(reason) => {
            tracing::info!(agent = id, uid, roles, reason, "denied UHID descriptor request");
            send_uhid_denied_and_release(&writer, &mut guard, reason.into());
            return;
        }
    };

    let fds = match shared.open_uhid_fds(roles) {
        Ok(fds) if fds.len() == expected_count => fds,
        Ok(fds) => {
            let got = fds.len();
            drop(fds);
            let reason = format!("opened {got} /dev/uhid descriptors, expected {expected_count}");
            tracing::warn!(agent = id, uid, roles, %reason);
            send_uhid_denied_and_release(&writer, &mut guard, reason);
            return;
        }
        Err(reason) => {
            tracing::warn!(agent = id, uid, roles, %reason, "failed to open /dev/uhid for agent");
            send_uhid_denied_and_release(&writer, &mut guard, reason);
            return;
        }
    };

    // Acquire `writer` FIRST, then briefly check `shared.state` so `Broker::left()` or
    // `BrokerInputBackend::revoke_input()` cannot interleave `Left`/`RevokeInput` ahead of
    // `UhidGranted` + `SCM_RIGHTS` (closing the TOCTOU window completely).
    let count = fds.len() as u8;
    let send_result = {
        let mut w = writer.lock().unwrap();
        let (still_valid, still_same_session) = {
            let st = shared.state.lock().unwrap();
            let same_session = st.generation == req_generation && st.current == Some(id);
            let input_ok = st
                .client
                .as_ref()
                .is_some_and(|c| shared.input_permitted(&c.fingerprint));
            let valid = same_session
                && st.client.is_some()
                && !st.on_login_screen
                && may_serve(st.client_user, uid, false)
                && shared.greeter_uid(&st) != Some(uid)
                && crate::uhid::is_authorized_uhid_user(
                    uid,
                    shared.owner.as_ref().map(|o| o.1),
                    st.client_user,
                    shared.euid,
                    &shared.people,
                )
                && input_ok;
            (valid, same_session)
        };
        // Release the per-agent in-flight guard before transmitting the reply.
        guard.release();
        if !still_valid {
            drop(fds);
            if still_same_session {
                let reason = "client session changed before UHID grant completed".to_owned();
                tracing::info!(agent = id, uid, roles, %reason);
                let denied = ToAgent::UhidDenied { reason };
                if denied.write(&mut *w).is_err() {
                    let _ = w.shutdown(Shutdown::Both);
                }
            } else {
                tracing::info!(agent = id, uid, roles, "dropping stale UHID grant after session ended");
            }
            return;
        }
        let res = ToAgent::UhidGranted { count, roles }
            .write(&mut *w)
            .and_then(|()| relay::send_uhid_fds(&*w, &fds));
        // Drop the daemon's FD copies immediately so remotemand never retains a /dev/uhid dup.
        drop(fds);
        if res.is_err() {
            let _ = w.shutdown(Shutdown::Both);
        }
        res
    };
    match send_result {
        Ok(()) => {
            tracing::info!(agent = id, uid, roles, count, "granted /dev/uhid descriptors to agent");
        }
        Err(err) => {
            tracing::warn!(agent = id, uid, roles, "failed to deliver /dev/uhid descriptors to agent: {err}");
        }
    }
}

/// `remotemand ctl ...`, asked by `uid`. Root and the user the daemon runs as see and change
/// everything. The `--user` user, and any other person with a desktop session here, sees and
/// changes what is theirs: their devices, their pairing, their sharing. "A person with a
/// session": an agent of theirs is attached, and the user database gives them a shell to log
/// in with (or `--users` names them). An agent alone is not enough: the socket is open to
/// every local account, and the accounts of services and of the login screen are not to pair
/// devices for themselves.
fn control(shared: &Shared, words: &str, uid: u32) -> String {
    let admin = uid == 0 || uid == shared.euid;
    let owner = shared.owner.as_ref().map(|o| o.1);
    let mut words = words.split_whitespace();
    let number = |w: Option<&str>| w.and_then(|w| w.parse::<u32>().ok());
    let word = words.next().unwrap_or("status");
    // Looking at the agents is for any local user; the rest is not.
    let person = || shared.agent_of(uid).is_some() && (shared.people.contains(&uid) || users::is_person(uid));
    if word != "status" && !(admin || owner == Some(uid) || person()) {
        return "only root, the daemon's own user and people with a desktop session on this computer may do that\n".into();
    }
    let mine = |fingerprint: &str| admin || shared.user_of(fingerprint) == Some(uid);
    // The pairing last opened is the asker's to see and answer if they opened it.
    let theirs = |pairing: &Option<Pairing>| admin || pairing.as_ref().map_or(owner == Some(uid), |p| p.opener == uid);
    match word {
        "status" => {
            let st = shared.state.lock().unwrap();
            let mut out = match &st.client {
                // A device's name is its user's business.
                Some(_) if !(admin || st.client_user.is_none_or(|u| u == uid)) => "client: another user's device\n".to_owned(),
                Some(c) => format!("client: {} ({}x{} at {} Hz)\n", c.name, c.display.width, c.display.height, c.display.refresh),
                None => "client: none\n".to_owned(),
            };
            for (id, a) in &st.agents {
                let mark = if st.current == Some(*id) { "serving the client" } else if st.preferred == Some(*id) { "gets the next client" } else { "" };
                out += &format!("agent {id}: uid {} pid {} [{}] {mark}\n", a.uid, a.pid, a.features.join(","));
            }
            if st.agents.is_empty() {
                out += "no agents attached\n";
            }
            out
        }
        "prefer" => {
            let mut st = shared.state.lock().unwrap();
            match number(words.next()).filter(|id| st.agents.get(id).is_some_and(|a| admin || a.uid == uid)) {
                Some(id) => {
                    st.preferred = Some(id);
                    format!("the next client goes to agent {id}\n")
                }
                None => "prefer N: no such agent\n".into(),
            }
        }
        "switch" => {
            let Some(id) = number(words.next()) else { return "switch N: which agent?\n".into() };
            if !admin && shared.state.lock().unwrap().client_user != Some(uid) {
                return "no client is connected\n".into();
            }
            match begin_switch(shared, id) {
                Ok(()) => format!("moving the client to agent {id}\n"),
                Err(why) => format!("{why}\n"),
            }
        }
        // For the owner's programs (the agent in their session, which Remoteman Host asks): how
        // things stand for the asker, as one line of JSON.
        "owner" => {
            let Some(host) = shared.host() else { return "the daemon isn't listening\n".into() };
            let mut pairing = shared.pairing.lock().unwrap();
            shared.settle(&host, &mut pairing);
            let theirs = theirs(&pairing);
            let devices: Vec<_> = host.devices().into_iter().filter(|d| mine(&d.fingerprint)).map(|d| serde_json::json!({ "fingerprint": d.fingerprint, "name": d.name, "connected": d.connected, "user": shared.user_of(&d.fingerprint) })).collect();
            let status = serde_json::json!({
                "address": host.address.to_string(),
                "fingerprint": host.fingerprint,
                "pairing": theirs && host.pairing(),
                "pending": if theirs { host.pending() } else { None },
                "devices": devices,
                "paused": shared.users.off(if admin { None } else { Some(uid) }),
                "version": env!("CARGO_PKG_VERSION"),
                "update": crate::updater::status(),
            });
            format!("{status}\n")
        }
        // Switched off, the asker's devices are turned away (the connected one is dropped);
        // for root, every user's. The daemon keeps running, and it stays so across restarts
        // until switched on again.
        "sharing" => {
            let on = match words.next() {
                Some("on") => true,
                Some("off") => false,
                _ => return "sharing on|off\n".into(),
            };
            let whose = if admin { None } else { Some(uid) };
            shared.users.set_off(whose, !on, owner);
            if !on && (admin || shared.state.lock().unwrap().client_user == Some(uid)) {
                if let Some(host) = shared.host() {
                    host.drop_client();
                }
            }
            if on && shared.users.off(whose) {
                return "sharing is switched off for every user of this computer, which only root can undo\n".into();
            }
            "ok\n".into()
        }
        // Updates are the computer's: anybody with a session may look; only root and the
        // `--user` user, whose desktop it is, may install one or change how.
        "update" => {
            let (what, more) = (words.next(), words.next());
            if !matches!(what, None | Some("status" | "check")) && !(admin || owner == Some(uid)) {
                return "only root and the computer's owner may install updates\n".into();
            }
            let Some(host) = shared.host() else { return "the daemon isn't listening\n".into() };
            crate::updater::answer(&host, what, more)
        }
        "set" => match (words.next(), words.next()) {
            (Some("updates"), Some(how)) if admin || owner == Some(uid) => crate::updater::set(how),
            (Some("updates"), _) => "only root and the computer's owner may change how updates are installed\n".into(),
            _ => "set updates off|check|install\n".into(),
        },
        "devices" | "revoke" | "drop" | "pair" => {
            let Some(host) = shared.host() else { return "the daemon isn't listening\n".into() };
            // One `pair` request at a time, and none while a new device is given its user.
            let mut pairing = shared.pairing.lock().unwrap();
            shared.settle(&host, &mut pairing);
            let theirs = theirs(&pairing);
            let devices: Vec<_> = host.devices().into_iter().filter(|d| mine(&d.fingerprint)).collect();
            match word {
                "devices" => {
                    let mut out: String = devices.iter().map(|d| format!("{}  {}{}\n", &d.fingerprint[..16.min(d.fingerprint.len())], d.name, if d.connected { "  (connected)" } else { "" })).collect();
                    if devices.is_empty() {
                        out += "no device is trusted\n";
                    }
                    out + if theirs && host.pairing() { "pairing is on: the next unknown device is let in\n" } else { "" }
                }
                "revoke" => {
                    // A fingerprint, or enough of its start to mean one device.
                    let start = words.next().unwrap_or_default();
                    let found: Vec<_> = devices.into_iter().filter(|d| start.len() >= 6 && d.fingerprint.starts_with(start)).collect();
                    match found.as_slice() {
                        [d] => match host.revoke(&d.fingerprint) {
                            Ok(_) => {
                                // Paired again, it is whoever's pairs it then.
                                shared.users.set(&d.fingerprint, None);
                                if let Some(pairing) = pairing.as_mut() {
                                    pairing.known.retain(|known| *known != d.fingerprint);
                                }
                                format!("{} is no longer trusted{}\n", d.name, if d.connected { " and was dropped" } else { "" })
                            }
                            Err(e) => format!("the list couldn't be saved: {e:#}\n"),
                        },
                        [] => "revoke FINGERPRINT: no trusted device starts with that (six characters or more; see devices)\n".into(),
                        _ => "revoke FINGERPRINT: more than one device starts with that\n".into(),
                    }
                }
                "drop" => {
                    let may = admin || shared.state.lock().unwrap().client_user == Some(uid);
                    if may && host.drop_client() { "the client was dropped\n".into() } else { "no client is connected\n".into() }
                }
                _ => match words.next() {
                    // The device that comes is its opener's; root's and the daemon's own
                    // user's get no user of their own, which makes them the `--user` user's.
                    Some(how @ ("on" | "ask")) => {
                        if !theirs && (host.pairing() || host.pending().is_some()) {
                            return "another user is pairing a device with this computer right now\n".into();
                        }
                        *pairing = Some(Pairing { opener: uid, by: (!admin).then_some(uid), known: host.devices().into_iter().map(|d| d.fingerprint).collect() });
                        // `ask`: the device that comes is held until its owner has said yes
                        // (`pair accept`); who it is and its code are in `owner`.
                        host.set_confirm(how == "ask");
                        host.set_pairing(true);
                        if how == "ask" { "ok\n".into() } else { "pairing is on: the next unknown device is let in and remembered\n".into() }
                    }
                    Some("off") => {
                        if theirs {
                            host.set_pairing(false);
                            host.decide(false);
                        }
                        "pairing is off\n".into()
                    }
                    Some(answer @ ("accept" | "decline")) => {
                        let Some(device) = host.pending().filter(|_| theirs) else { return "no device is waiting\n".into() };
                        if answer == "decline" {
                            return if host.decide(false) { "ok\n".into() } else { "no device is waiting\n".into() };
                        }
                        // Whose it is is written down before it is trusted, so there is no
                        // moment at which it is trusted and anybody else's.
                        let by = pairing.as_ref().and_then(|p| p.by);
                        let was = shared.users.set(&device.fingerprint, by);
                        if host.decide(true) {
                            "ok\n".into()
                        } else {
                            shared.users.set(&device.fingerprint, was);
                            "no device is waiting\n".into()
                        }
                    }
                    _ => "pair on|ask|off|accept|decline\n".into(),
                },
            }
        }
        other => format!("unknown command {other}: status, owner, sharing on|off, switch N, prefer N, devices, revoke FINGERPRINT, drop, pair on|ask|off|accept|decline, update [check | install [anyway]], set updates off|check|install\n"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use remoteman_core::host::{Host, HostOptions};
    use remoteman_core::{Chroma, Codec, Mode};

    const ALICE: u32 = 2001;
    const BOB: u32 = 2002;

    fn fp(c: char) -> String {
        c.to_string().repeat(64)
    }

    fn device(c: char) -> ClientInfo {
        serde_json::from_value(serde_json::json!({ "name": format!("device {c}"), "fingerprint": fp(c), "display": { "width": 1280, "height": 720, "scale": 1.0, "refresh": 60 }, "decoders": [], "cursor": false })).unwrap()
    }

    fn accept(width: u32) -> Accept {
        Accept { mode: Mode { codec: Codec::Av1, chroma: Chroma::C420, depth: 10 }, width, height: 720, refresh: 60, colour: "bt709".into(), sdr_white: 0, peak: 0 }
    }

    /// An agent's end of the socket, attached as `uid` (which only the kernel can say for a
    /// real one). Reads from it give up after two seconds.
    fn attach(shared: &Arc<Shared>, uid: u32) -> UnixStream {
        attach_with(shared, uid, vec![])
    }

    fn attach_with(shared: &Arc<Shared>, uid: u32, features: Vec<String>) -> UnixStream {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let before = shared.state.lock().unwrap().last_id;
        let s = shared.clone();
        std::thread::spawn(move || serve(s, ours, uid, 1));
        ToDaemon::Hello { features }.write(&mut &theirs).unwrap();
        until(|| shared.state.lock().unwrap().last_id > before);
        theirs.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        theirs
    }

    fn until(mut what: impl FnMut() -> bool) {
        let start = Instant::now();
        while !what() {
            assert!(start.elapsed() < Duration::from_secs(5), "it never happened");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A device arriving, on a thread as the core's handler thread would be.
    fn arrive(shared: &Arc<Shared>, c: char) -> std::thread::JoinHandle<Result<Accept, String>> {
        let shared = shared.clone();
        std::thread::spawn(move || Broker(shared).connected(&device(c), Link::pipe(0).0))
    }

    /// The device an agent is asked to serve next; `None` if it is asked nothing for 300 ms.
    fn asked(agent: &UnixStream) -> Option<String> {
        agent.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
        let got = match ToAgent::read(&mut &*agent) {
            Ok(Some(ToAgent::Client { info, .. })) => Some(info.name),
            Ok(Some(other)) => panic!("an agent was told {other:?}"),
            _ => None,
        };
        agent.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        got
    }

    fn told_left(agent: &UnixStream) {
        assert!(matches!(ToAgent::read(&mut &*agent), Ok(Some(ToAgent::Left))));
    }

    /// The device arrives and the agent that should get it serves it.
    fn served(shared: &Arc<Shared>, c: char, agent: &UnixStream) {
        let arriving = arrive(shared, c);
        assert_eq!(asked(agent), Some(format!("device {c}")));
        ToDaemon::Accepted(accept(1280)).write(&mut &*agent).unwrap();
        assert_eq!(arriving.join().unwrap().unwrap().width, 1280);
    }

    #[test]
    fn a_positioned_click_returns_to_the_viewer_and_releases_before_the_desktop_leaves() {
        use remoteman_core::host::{BUTTON_AT, RELATIVE_START};
        use remoteman_core::{Client, Handler, InputMode, Options, StreamInfo};
        const WAIT: Duration = Duration::from_secs(3);

        #[derive(Clone)]
        struct Desktop(mpsc::Sender<&'static str>, Option<Link>);
        impl HostHandler for Desktop {
            fn connected(&mut self, _: &ClientInfo, link: Link) -> Result<Accept, String> {
                assert!(link.wants_pointer_curve() && link.input_config().button_at);
                self.1 = Some(link);
                Ok(accept(1280))
            }
            fn input_backend(&mut self) -> Option<Box<dyn InputBackend>> { Some(Box::new(self.clone())) }
            fn keyframe(&mut self) {}
            fn input(&mut self, _: Event) { panic!("missed the input worker"); }
            fn left(&mut self) {
                self.1 = None;
                let _ = self.0.send("left");
            }
        }
        impl InputBackend for Desktop {
            fn input(&mut self, _: Event) { panic!("lost the positioned edge"); }
            fn button_at(&mut self, x: f32, y: f32, button: Button, down: bool, receipt: Option<bool>) -> Option<ClickSample> {
                assert_eq!((button, down, receipt.is_some()), (Button::Left, true, true));
                assert_eq!(self.1.as_ref().unwrap().cursor_motion(), None);
                Some(ClickSample { before: None, after: [x, y] })
            }
            fn pointer_moved(&mut self) {
                let link = self.1.as_ref().unwrap();
                link.cursor_at_motion(0.25, 0.5, true, link.cursor_motion());
            }
            fn release_input(&mut self, event: Event) {
                assert_eq!(event, Event::Button { button: Button::Left, down: false });
                self.0.send("up").unwrap();
            }
        }
        struct Viewer(mpsc::Sender<&'static str>);
        impl Handler for Viewer {
            fn stream(&mut self, _: &StreamInfo) {}
            fn frame(&mut self, _: &Frame, _: Option<i64>) {}
            fn closed(&mut self, _: &str) {}
            fn cursor_at_motion(&mut self, _: f32, _: f32, visible: bool, motion: Option<u64>) {
                assert_eq!((visible, motion), (true, Some(1)));
                self.0.send("cursor").unwrap();
            }
            fn message(&mut self, message: &Message) {
                if matches!(message, Message::CursorClick { epoch: 1, click: 1, motion: 1, .. }) {
                    self.0.send("click").unwrap();
                }
            }
        }

        let shared = Shared::new(None, None, None, vec![]);
        let (ours, theirs) = UnixStream::pair().unwrap();
        let stop = ours.try_clone().unwrap();
        let s = shared.clone();
        let broker = std::thread::spawn(move || serve(s, ours, ALICE, 1));
        let (tx, seen) = mpsc::channel();
        let agent = std::thread::spawn(move || relay::run_agent(theirs, vec!["input".into()], Desktop(tx, None)));
        until(|| shared.agent_of(ALICE).is_some());
        let state = std::env::temp_dir().join(format!("remotemand-click-{}", std::process::id()));
        let host = Host::start(HostOptions {
            listen: "127.0.0.1:0".parse().unwrap(), state: state.join("server"), name: "test".into(), os: "linux".into(),
            features: ["video", "input", "cursor", BUTTON_AT, RELATIVE_START].map(String::from).to_vec(),
            pair: true, input_mode: InputMode::Clicks, test_drop_one_in: None, wan_relay: None,
        }, Broker(shared.clone())).unwrap();
        let (tx, replies) = mpsc::channel();
        let client = Client::connect(Options {
            input_mode: InputMode::Clicks, host: host.address.to_string(), state: state.join("viewer"),
            name: "test".into(), pair: true, display: device('a').display, decoders: vec![accept(1280).mode],
            cursor: true, unlock: None, attach_only: false, wan_relay: None, test_drop_one_in: None, test_delay_lost_ms: None,
        }, Viewer(tx)).unwrap();
        assert!(shared.input().unwrap().fast.is_some());
        assert_eq!(client.button_at(0.25, 0.5, Button::Left, true), (1, 1));
        let mut got = [replies.recv_timeout(WAIT).unwrap(), replies.recv_timeout(WAIT).unwrap()];
        got.sort();
        assert_eq!(got, ["click", "cursor"]);
        client.close();
        assert_eq!(seen.recv_timeout(WAIT).unwrap(), "up");
        assert_eq!(seen.recv_timeout(WAIT).unwrap(), "left");
        host.stop();
        stop.shutdown(Shutdown::Both).unwrap();
        agent.join().unwrap().unwrap();
        broker.join().unwrap();
        let _ = std::fs::remove_dir_all(state);
    }

    #[test]
    fn input_for_an_old_agent_uses_ordinary_events_and_releases() {
        let shared = Shared::new(None, None, None, vec![]);
        let mut agent = attach(&shared, ALICE);
        served(&shared, 'a', &agent);
        let mut input = Broker(shared).input_backend().unwrap();
        assert_eq!(input.button_at_motion(0.25, 0.5, Button::Right, true, 4, Some(false)), None);
        input.release_input(Event::Button { button: Button::Right, down: false });
        for expected in [
            Event::PointerTo { x: 0.25, y: 0.5 },
            Event::Button { button: Button::Right, down: true },
            Event::Button { button: Button::Right, down: false },
        ] {
            assert!(matches!(ToAgent::read(&mut agent).unwrap(), Some(ToAgent::Input(event)) if event == expected));
        }
    }

    #[test]
    fn late_click_replies_cannot_answer_a_new_click_or_a_layout_fence() {
        let shared = Shared::new(None, None, None, vec![]);
        let mut main = attach_with(&shared, ALICE, vec![relay::DIRECTWIRE.into()]);
        let arriving = arrive(&shared, 'a');
        assert!(matches!(ToAgent::read(&mut main).unwrap(), Some(ToAgent::ClientV2 { .. })));
        let (mut fast, peer) = UnixStream::pair().unwrap();
        fast.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        ToDaemon::AcceptedFast(accept(640)).write(&mut main).unwrap();
        relay::send_fast_channel(&main, &peer).unwrap();
        drop(peer);
        arriving.join().unwrap().unwrap();
        // `Link::pipe` leaves `click_feedback` off; turn it on here to exercise ClickReply matching.
        shared.input().unwrap().click_feedback.store(true, Ordering::Relaxed);

        let sample = ClickSample { before: None, after: [0.25, 0.5] };
        let worker = std::thread::spawn(move || {
            let mut broker = Broker(shared);
            let mut input = broker.input_backend().unwrap();
            input.input_motion(Event::PointerBy { dx: 1., dy: 2. }, 8);
            // Deliberately leave this click unanswered until the next one.
            assert_eq!(input.click(Button::Left, false), None);
            assert_eq!(input.button_at_motion(0.25, 0.5, Button::Right, true, 13, Some(false)), Some(sample));
            input.release_input(Event::Button { button: Button::Right, down: false });
            broker.message(&Message::Configure { display: None, bitrate: Some(17), decoders: None, adapt: None, gaming: None });
            broker.left();
        });
        let next = |fast: &mut UnixStream| FastToAgent::read(fast).unwrap().unwrap();
        assert!(matches!(next(&mut fast), FastToAgent::Input { motion_id: Some(8), .. }));
        let FastToAgent::Click { seq: first, .. } = next(&mut fast) else { panic!("no click") };
        let FastToAgent::ButtonAt { seq, motion_id: 13, receipt: Some(false), .. } = next(&mut fast) else { panic!("no positioned click") };
        assert_ne!(seq, first);
        FastToDaemon::ClickReply { seq: first, sample: None }.write(&mut fast).unwrap();
        FastToDaemon::FenceAck { seq }.write(&mut fast).unwrap();
        FastToDaemon::ClickReply { seq, sample: Some(sample) }.write(&mut fast).unwrap();
        assert!(matches!(next(&mut fast), FastToAgent::ReleaseInput(Event::Button { down: false, .. })));
        let FastToAgent::Fence { seq } = next(&mut fast) else { panic!("no layout fence") };
        FastToDaemon::ClickReply { seq, sample: None }.write(&mut fast).unwrap();
        main.set_read_timeout(Some(Duration::from_millis(25))).unwrap();
        assert!(matches!(ToAgent::read(&mut main), Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)));
        main.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        FastToDaemon::FenceAck { seq }.write(&mut fast).unwrap();
        assert!(matches!(ToAgent::read(&mut main).unwrap(), Some(ToAgent::Message(Message::Configure { bitrate: Some(17), .. }))));
        let FastToAgent::Fence { seq } = next(&mut fast) else { panic!("no teardown fence") };
        FastToDaemon::FenceAck { seq }.write(&mut fast).unwrap();
        told_left(&main);
        worker.join().unwrap();
    }

    #[test]
    fn a_device_is_handed_only_to_its_own_users_session() {
        // The `--user` user is alice: a device with no user kept is hers.
        let shared = Shared::new(Some(("alice".into(), ALICE)), None, None, vec![]);
        shared.users.set(&fp('b'), Some(BOB));
        let alice = attach(&shared, ALICE);
        let bob = attach(&shared, BOB);

        served(&shared, 'a', &alice);
        // Moving it to bob's session is refused, whoever asks; so is preferring bob's.
        assert_eq!(begin_switch(&shared, 2), Err("that session is another user's than the connected device's"));
        Broker(shared.clone()).left();
        told_left(&alice);
        assert!(control(&shared, "prefer 2", shared.euid).starts_with("the next client goes to agent 2"));
        served(&shared, 'a', &alice);
        Broker(shared.clone()).left();
        told_left(&alice);
        // Bob's device goes to bob, though alice's agent is there too.
        served(&shared, 'b', &bob);
        Broker(shared.clone()).left();
        told_left(&bob);
        assert_eq!(asked(&bob), None);

        // Bob logs out. His device is turned away; alice's session never hears of it.
        drop(bob);
        until(|| shared.agent_of(BOB).is_none());
        let refused = arrive(&shared, 'b').join().unwrap().unwrap_err();
        assert!(refused.contains("isn't logged in on this computer"), "{refused}");
        assert_eq!(asked(&alice), None);
    }

    #[test]
    fn an_answer_for_a_device_that_left_is_not_taken_for_the_next_devices() {
        let shared = Shared::new(None, None, None, vec![]);
        let first = attach(&shared, ALICE);
        served(&shared, 'a', &first);
        // The device is being moved to a second session of its user's when it goes.
        let second = attach(&shared, ALICE);
        begin_switch(&shared, 2).unwrap();
        assert_eq!(asked(&second), Some("device a".into()));
        Broker(shared.clone()).left();
        told_left(&second);
        // The next device arrives before that session has answered for the first. Its
        // answers come in the order it was asked.
        let arriving = arrive(&shared, 'b');
        assert_eq!(asked(&second), Some("device b".into()));
        ToDaemon::Accepted(accept(111)).write(&mut &second).unwrap();
        ToDaemon::Accepted(accept(222)).write(&mut &second).unwrap();
        assert_eq!(arriving.join().unwrap().unwrap().width, 222);
        // And the session serving it was not told that it had gone.
        assert_eq!(asked(&second), None);
        assert_eq!(shared.state.lock().unwrap().current, Some(2));
    }

    #[test]
    fn an_agent_that_answers_too_late_is_not_left_marked_as_serving() {
        let shared = Shared::new(None, None, None, vec![]);
        let agent = attach(&shared, ALICE);
        let arriving = arrive(&shared, 'a');
        assert_eq!(asked(&agent), Some("device a".into()));
        assert!(arriving.join().unwrap().unwrap_err().contains("didn't answer"));
        told_left(&agent);
        ToDaemon::Accepted(accept(111)).write(&mut &agent).unwrap();
        // The next device gets the answer meant for it.
        let arriving = arrive(&shared, 'b');
        assert_eq!(asked(&agent), Some("device b".into()));
        ToDaemon::Accepted(accept(222)).write(&mut &agent).unwrap();
        assert_eq!(arriving.join().unwrap().unwrap().width, 222);
    }

    #[test]
    fn an_agent_that_stops_reading_is_given_up_on() {
        let shared = Shared::new(None, None, None, vec![]);
        let agent = attach(&shared, ALICE);
        served(&shared, 'a', &agent);
        // Far more than its socket holds, on the thread everything of the client's passes
        // through; the agent reads none of it.
        let (done, finished) = mpsc::channel();
        let s = shared.clone();
        std::thread::spawn(move || {
            let mut broker = Broker(s);
            for _ in 0..200 {
                broker.blob(&BlobEvent::Data { id: 1, bytes: vec![0; 100_000] });
            }
            let _ = done.send(());
        });
        assert!(finished.recv_timeout(Duration::from_secs(5)).is_ok(), "the client's thread is stuck behind an agent that doesn't read");
        until(|| shared.state.lock().unwrap().agents.is_empty());
        drop(agent);
    }

    #[test]
    fn a_connection_that_says_nothing_does_not_keep_its_thread() {
        let shared = Shared::new(None, None, None, vec![]);
        let (ours, theirs) = UnixStream::pair().unwrap();
        let (done, finished) = mpsc::channel();
        std::thread::spawn(move || {
            serve(shared, ours, ALICE, 1);
            let _ = done.send(());
        });
        assert!(finished.recv_timeout(Duration::from_secs(3)).is_ok());
        drop(theirs);
    }

    #[test]
    fn a_client_whose_agent_went_is_taken_up_by_its_users_next_agent_or_dropped() {
        let shared = Shared::new(None, None, None, vec![]);
        shared.users.set(&fp('a'), Some(ALICE));
        let agent = attach(&shared, ALICE);
        served(&shared, 'a', &agent);
        drop(agent);
        until(|| shared.state.lock().unwrap().agents.is_empty());
        // Somebody else's agent attaching is not given it; alice's next one is.
        let bob = attach(&shared, BOB);
        assert_eq!(asked(&bob), None);
        let again = attach(&shared, ALICE);
        assert_eq!(asked(&again), Some("device a".into()));
        ToDaemon::Accepted(accept(1280)).write(&mut &again).unwrap();
        until(|| shared.state.lock().unwrap().current == Some(3));
        std::thread::sleep(ORPHAN + Duration::from_millis(500));
        assert_eq!(shared.state.lock().unwrap().orphans_dropped, 0);
        // With nobody to take it up, it is dropped after a while.
        drop(again);
        until(|| shared.state.lock().unwrap().orphans_dropped == 1);
    }

    #[test]
    fn a_client_moved_to_another_agent_keeps_its_ceiling_and_decoders() {
        let shared = Shared::new(None, None, None, vec![]);
        shared.users.set(&fp('a'), Some(ALICE));
        let first = attach(&shared, ALICE);
        served(&shared, 'a', &first);
        let hevc = Mode { codec: Codec::Hevc, chroma: Chroma::C420, depth: 10 };
        // A ceiling, then other decoders by themselves: both hold.
        let mut broker = Broker(shared.clone());
        broker.message(&Message::Configure { display: None, bitrate: Some(20_000_000), decoders: None, adapt: None, gaming: None });
        broker.message(&Message::Configure { display: None, bitrate: None, decoders: Some(vec![hevc]), adapt: None, gaming: None });
        for _ in 0..2 {
            assert!(matches!(ToAgent::read(&mut &first), Ok(Some(ToAgent::Message(Message::Configure { .. })))));
        }
        let second = attach(&shared, ALICE);
        begin_switch(&shared, 2).unwrap();
        match ToAgent::read(&mut &second) {
            Ok(Some(ToAgent::Client { info, .. })) => assert_eq!(info.decoders, vec![hevc]),
            other => panic!("the next agent was told {other:?}"),
        }
        ToDaemon::Accepted(accept(1280)).write(&mut &second).unwrap();
        match ToAgent::read(&mut &second) {
            Ok(Some(ToAgent::Message(Message::Configure { display: None, bitrate: Some(20_000_000), decoders: None, adapt: None, gaming: None }))) => {}
            other => panic!("the next agent was told {other:?}"),
        }
        told_left(&first);
    }

    #[test]
    fn wan_callbacks_fast_sound_rumble_and_nonblocking_clicks_when_feedback_disabled() {
        use remoteman_core::host::CursorMsg;
        use remoteman_core::media::{KIND_SOUND, VsyncDatagram};

        let shared = Shared::new(None, None, None, vec![]);
        let mut main = attach_with(&shared, ALICE, vec![relay::DIRECTWIRE.into(), relay::WAN_IPC.into()]);
        let (link, mut end) = Link::pipe(0);
        let s = shared.clone();
        let arriving = std::thread::spawn(move || Broker(s).connected(&device('a'), link));
        assert!(matches!(ToAgent::read(&mut main).unwrap(), Some(ToAgent::ClientV2 { input, .. }) if input.fast_media));
        let (mut fast, peer) = UnixStream::pair().unwrap();
        fast.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        ToDaemon::AcceptedFast(accept(1920)).write(&mut main).unwrap();
        relay::send_fast_channel(&main, &peer).unwrap();
        drop(peer);
        arriving.join().unwrap().unwrap();

        let mut broker = Broker(shared.clone());
        assert_eq!(broker.default_bitrate(), DEFAULT_BITRATE);
        broker.bitrate(22_000_000);
        broker.gaming(true);
        broker.rtt_us(28_500);
        broker.vsync_phase(VsyncDatagram { next_vsync_host_us: 999_000, period_us: 8_333, margin_us: 1_500 });

        assert!(matches!(ToAgent::read(&mut main).unwrap(), Some(ToAgent::Bitrate(22_000_000))));
        assert!(matches!(ToAgent::read(&mut main).unwrap(), Some(ToAgent::Gaming(true))));
        assert!(matches!(ToAgent::read(&mut main).unwrap(), Some(ToAgent::RttUs(28_500))));
        assert!(matches!(
            ToAgent::read(&mut main).unwrap(),
            Some(ToAgent::VsyncPhase { next_vsync_host_us: 999_000, period_us: 8_333, margin_us: 1_500 })
        ));

        // Fast-socket Sound and Rumble reach the client link immediately without touching main.
        let pkt = Packet { kind: KIND_SOUND, start: true, seq: 9, time_us: 12_345, data: vec![1, 2, 3, 4] };
        FastToDaemon::Sound(pkt.clone()).write(&mut fast).unwrap();
        FastToDaemon::Rumble { pad: 0, large: 200, small: 80 }.write(&mut fast).unwrap();
        assert!(matches!(end.cursor.blocking_recv(), Some(CursorMsg::Sound(got)) if got == pkt));
        assert!(matches!(end.cursor.blocking_recv(), Some(CursorMsg::Rumble(0, 200, 80))));

        // With click_feedback disabled (default on `Link::pipe`), clicks never block 250 ms
        // waiting on `ClickReply` even when the agent sends no reply.
        let mut input = broker.input_backend().unwrap();
        let started = Instant::now();
        assert_eq!(input.click(Button::Left, false), None);
        assert_eq!(input.button_at_motion(0.5, 0.5, Button::Right, true, 5, Some(false)), None);
        assert!(started.elapsed() < Duration::from_millis(50), "click blocked despite click_feedback=false: {:?}", started.elapsed());
        assert!(matches!(
            FastToAgent::read(&mut fast).unwrap(),
            Some(FastToAgent::Input { event: Event::Button { button: Button::Left, down: true }, motion_id: None })
        ));
        assert!(matches!(
            FastToAgent::read(&mut fast).unwrap(),
            Some(FastToAgent::ButtonAt { button: Button::Right, down: true, motion_id: 5, receipt: None, .. })
        ));
    }

    #[test]
    fn legacy_agent_without_wan_ipc_receives_no_fast_media_and_zero_wan_ipc_tags() {
        let shared = Shared::new(None, None, None, vec![]);
        // Older DirectWire agent that does NOT advertise `relay::WAN_IPC`.
        let mut main1 = attach_with(&shared, ALICE, vec![relay::DIRECTWIRE.into()]);
        let arriving = arrive(&shared, 'a');
        assert!(matches!(ToAgent::read(&mut main1).unwrap(), Some(ToAgent::ClientV2 { input, .. }) if !input.fast_media));
        let (mut fast1, peer1) = UnixStream::pair().unwrap();
        fast1.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        ToDaemon::AcceptedFast(accept(1920)).write(&mut main1).unwrap();
        relay::send_fast_channel(&main1, &peer1).unwrap();
        drop(peer1);
        arriving.join().unwrap().unwrap();

        // Live WAN callbacks must never emit 0x1B..=0x1E to an older agent.
        let mut broker = Broker(shared.clone());
        broker.bitrate(22_000_000);
        broker.gaming(true);
        broker.rtt_us(28_500);
        broker.vsync_phase(VsyncDatagram { next_vsync_host_us: 999_000, period_us: 8_333, margin_us: 1_500 });
        broker.keyframe();
        assert!(matches!(ToAgent::read(&mut main1).unwrap(), Some(ToAgent::Keyframe)));

        // Desktop handoff to another older agent (without `WAN_IPC`) also receives `fast_media=false`
        // and zero `0x1B..=0x1E` replay tags even though gaming and RTT are recorded in broker state.
        let mut main2 = attach_with(&shared, ALICE, vec![relay::DIRECTWIRE.into()]);
        begin_switch(&shared, 2).unwrap();
        assert!(matches!(ToAgent::read(&mut main2).unwrap(), Some(ToAgent::ClientV2 { input, .. }) if !input.fast_media));
        let (mut fast2, peer2) = UnixStream::pair().unwrap();
        fast2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        ToDaemon::AcceptedFast(accept(1920)).write(&mut main2).unwrap();
        relay::send_fast_channel(&main2, &peer2).unwrap();
        drop(peer2);
        let FastToAgent::Fence { seq } = FastToAgent::read(&mut fast1).unwrap().unwrap() else { panic!("expected handoff fence on old agent") };
        FastToDaemon::FenceAck { seq }.write(&mut fast1).unwrap();
        told_left(&main1);
        broker.keyframe();
        assert!(matches!(ToAgent::read(&mut main2).unwrap(), Some(ToAgent::Keyframe)));

        // Desktop handoff to a WAN-capable agent receives `fast_media=true` plus replayed gaming and RTT.
        let mut main3 = attach_with(&shared, ALICE, vec![relay::DIRECTWIRE.into(), relay::WAN_IPC.into()]);
        begin_switch(&shared, 3).unwrap();
        assert!(matches!(ToAgent::read(&mut main3).unwrap(), Some(ToAgent::ClientV2 { input, .. }) if input.fast_media));
        let (mut fast3, peer3) = UnixStream::pair().unwrap();
        fast3.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        ToDaemon::AcceptedFast(accept(1920)).write(&mut main3).unwrap();
        relay::send_fast_channel(&main3, &peer3).unwrap();
        drop(peer3);
        let FastToAgent::Fence { seq } = FastToAgent::read(&mut fast2).unwrap().unwrap() else { panic!("expected handoff fence on legacy agent") };
        FastToDaemon::FenceAck { seq }.write(&mut fast2).unwrap();
        let FastToAgent::Fence { seq } = FastToAgent::read(&mut fast3).unwrap().unwrap() else { panic!("expected configure fence on new agent") };
        FastToDaemon::FenceAck { seq }.write(&mut fast3).unwrap();
        assert!(matches!(
            ToAgent::read(&mut main3).unwrap(),
            Some(ToAgent::Message(Message::Configure { display: None, bitrate: None, decoders: None, adapt: None, gaming: Some(true) }))
        ));
        assert!(matches!(ToAgent::read(&mut main3).unwrap(), Some(ToAgent::RttUs(28_500))));
        told_left(&main2);
    }

    #[test]
    fn clock_origin_is_sent_to_wan_ipc_agents_and_omitted_for_legacy_agents() {
        let shared = Shared::new(None, None, None, vec![]);
        let mut wan_agent = attach_with(&shared, ALICE, vec![relay::DIRECTWIRE.into(), relay::WAN_IPC.into()]);
        let link = Link::pipe(0).0;
        let origin_us = 42_123_456_789u64;
        link.set_clock_origin_monotonic_us(origin_us);
        let s = shared.clone();
        let arriving = std::thread::spawn(move || Broker(s).connected(&device('a'), link));
        assert!(matches!(ToAgent::read(&mut wan_agent).unwrap(), Some(ToAgent::ClientV2 { input, .. }) if input.fast_media));
        assert!(matches!(ToAgent::read(&mut wan_agent).unwrap(), Some(ToAgent::ClockOrigin(o)) if o == origin_us));
        ToDaemon::Accepted(accept(1920)).write(&mut wan_agent).unwrap();
        arriving.join().unwrap().unwrap();

        // Handoff to a legacy agent (no WAN_IPC) must NOT emit ClockOrigin.
        let mut legacy_agent = attach_with(&shared, ALICE, vec![relay::DIRECTWIRE.into()]);
        begin_switch(&shared, 2).unwrap();
        assert!(matches!(ToAgent::read(&mut legacy_agent).unwrap(), Some(ToAgent::ClientV2 { input, .. }) if !input.fast_media));
        ToDaemon::Accepted(accept(1920)).write(&mut legacy_agent).unwrap();
        told_left(&wan_agent);
        Broker(shared.clone()).keyframe();
        assert!(matches!(ToAgent::read(&mut legacy_agent).unwrap(), Some(ToAgent::Keyframe)));

        // Handoff back to a WAN_IPC agent DOES emit ClockOrigin right after ClientV2.
        let mut wan_agent2 = attach_with(&shared, ALICE, vec![relay::DIRECTWIRE.into(), relay::WAN_IPC.into()]);
        begin_switch(&shared, 3).unwrap();
        assert!(matches!(ToAgent::read(&mut wan_agent2).unwrap(), Some(ToAgent::ClientV2 { input, .. }) if input.fast_media));
        assert!(matches!(ToAgent::read(&mut wan_agent2).unwrap(), Some(ToAgent::ClockOrigin(o)) if o == origin_us));
        ToDaemon::Accepted(accept(1920)).write(&mut wan_agent2).unwrap();
        told_left(&legacy_agent);
    }

    #[test]
    fn each_user_sees_and_changes_only_their_own_devices() {
        let state = std::env::temp_dir().join(format!("remotemand-ctl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        std::fs::create_dir_all(state.join("host")).unwrap();
        // Three paired devices; `c` from before users were kept.
        std::fs::write(state.join("host/trusted"), format!("{} one\n{} two\n{} three\n", fp('a'), fp('b'), fp('c'))).unwrap();
        std::fs::write(state.join("device-users"), format!("{} {ALICE}\n{} {BOB}\n", fp('a'), fp('b'))).unwrap();
        let shared = Shared::new(Some(("carol".into(), 2003)), None, Some(&state), vec![ALICE, BOB]);
        let options = HostOptions { listen: "127.0.0.1:0".parse().unwrap(), state: state.clone(), name: "test".into(), os: "linux".into(), features: vec![], pair: false, input_mode: Default::default(), test_drop_one_in: None, wan_relay: None };
        let host = Arc::new(Host::start(options, Broker(shared.clone())).unwrap());
        shared.listening(&host);
        let _alice = attach(&shared, ALICE);
        let _bob = attach(&shared, BOB);
        let names = |uid: u32| -> Vec<String> {
            let said: serde_json::Value = serde_json::from_str(&control(&shared, "owner", uid)).unwrap();
            said["devices"].as_array().unwrap().iter().map(|d| d["name"].as_str().unwrap().to_owned()).collect()
        };
        assert_eq!(names(ALICE), ["one"]);
        assert_eq!(names(BOB), ["two"]);
        // The `--user` user has the devices nobody else has; root has them all.
        assert_eq!(names(2003), ["three"]);
        assert_eq!(names(shared.euid), ["one", "two", "three"]);
        assert_eq!(control(&shared, "devices", ALICE), format!("{}  one\n", &fp('a')[..16]));
        // Somebody with no session here is told nothing; nor is an account that has an agent
        // attached (anything may connect and call itself one) but is no person.
        assert!(control(&shared, "owner", 2009).starts_with("only root"));
        assert!(control(&shared, "devices", 2009).starts_with("only root"));
        let _service = attach(&shared, 2009);
        assert!(control(&shared, "owner", 2009).starts_with("only root"));
        assert!(control(&shared, "pair on", 2009).starts_with("only root"));
        assert!(!host.pairing());

        // Alice can't revoke bob's device, and can her own.
        assert!(control(&shared, &format!("revoke {}", fp('b')), ALICE).starts_with("revoke FINGERPRINT: no trusted device"));
        assert_eq!(names(BOB), ["two"]);
        assert_eq!(control(&shared, &format!("revoke {}", fp('a')), ALICE), "one is no longer trusted\n");
        assert_eq!(names(ALICE), [""; 0]);
        assert_eq!(shared.users.get(&fp('a')), None);

        // Sharing is each user's own.
        assert_eq!(control(&shared, "sharing off", BOB), "ok\n");
        assert!(shared.users.off(Some(BOB)) && !shared.users.off(Some(ALICE)) && !shared.users.off(Some(2003)));
        assert!(control(&shared, "owner", BOB).contains("\"paused\":true"));
        assert!(control(&shared, "owner", ALICE).contains("\"paused\":false"));
        let refused = Broker(shared.clone()).connected(&device('b'), Link::pipe(0).0).unwrap_err();
        assert!(refused.contains("sharing is switched off"), "{refused}");
        assert_eq!(control(&shared, "sharing on", BOB), "ok\n");

        // Pairing that alice opened is hers: bob sees none, can't answer it, open his own
        // over it or close it.
        assert_eq!(control(&shared, "pair ask", ALICE), "ok\n");
        assert!(control(&shared, "owner", ALICE).contains("\"pairing\":true"));
        assert!(control(&shared, "owner", BOB).contains("\"pairing\":false"));
        assert!(control(&shared, "pair on", BOB).starts_with("another user is pairing"));
        assert_eq!(control(&shared, "pair accept", BOB), "no device is waiting\n");
        assert_eq!(control(&shared, "pair off", BOB), "pairing is off\n");
        assert!(host.pairing());
        assert_eq!(control(&shared, "pair off", ALICE), "pairing is off\n");
        assert!(!host.pairing());
        drop(host);
        let _ = std::fs::remove_dir_all(&state);
    }

    fn install_devnull_uhid_opener(shared: &Shared) -> Arc<std::sync::atomic::AtomicUsize> {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c = calls.clone();
        *shared.uhid_opener.lock().unwrap() = Some(Arc::new(move |roles| {
            c.fetch_add(1, Ordering::SeqCst);
            let n = remoteman_uhid::DeviceRole::roles_in_mask(roles).len();
            let mut fds = Vec::with_capacity(n);
            for _ in 0..n {
                let file = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open("/dev/null")
                    .map_err(|e| e.to_string())?;
                fds.push(std::os::fd::OwnedFd::from(file));
            }
            Ok(fds)
        }));
        calls
    }

    fn pty_slave_path(master_raw: libc::c_int) -> io::Result<String> {
        #[cfg(target_os = "linux")]
        {
            let mut buf = [0u8; 256];
            // SAFETY: `ptsname_r` writes a NUL-terminated path into caller-owned `buf`.
            let rc = unsafe { libc::ptsname_r(master_raw, buf.as_mut_ptr().cast(), buf.len()) };
            if rc != 0 {
                return Err(if rc > 0 {
                    io::Error::from_raw_os_error(rc)
                } else {
                    io::Error::last_os_error()
                });
            }
            let path = std::ffi::CStr::from_bytes_until_nul(&buf)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                .to_str()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            Ok(path.to_owned())
        }
        #[cfg(not(target_os = "linux"))]
        {
            static PTSNAME_LOCK: Mutex<()> = Mutex::new(());
            let _guard = PTSNAME_LOCK.lock().unwrap();
            // SAFETY: serialized via `PTSNAME_LOCK` and copied into an owned `String` before unlock.
            let name_ptr = unsafe { libc::ptsname(master_raw) };
            if name_ptr.is_null() {
                return Err(io::Error::last_os_error());
            }
            let path = unsafe { std::ffi::CStr::from_ptr(name_ptr) }
                .to_str()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            Ok(path.to_owned())
        }
    }

    fn make_pty_char_dev_pair() -> io::Result<(std::os::fd::OwnedFd, std::fs::File)> {
        use std::os::fd::FromRawFd;
        // SAFETY: standard POSIX PTY allocation with owned descriptors and valid buffers.
        unsafe {
            let master_raw = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
            if master_raw < 0 {
                return Err(io::Error::last_os_error());
            }
            let master = std::os::fd::OwnedFd::from_raw_fd(master_raw);
            let _ = libc::fcntl(master_raw, libc::F_SETFD, libc::FD_CLOEXEC);
            if libc::grantpt(master_raw) != 0 || libc::unlockpt(master_raw) != 0 {
                return Err(io::Error::last_os_error());
            }
            let slave_path = pty_slave_path(master_raw)?;
            let slave = std::fs::OpenOptions::new().read(true).write(true).open(&slave_path)?;
            let mut termios: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(slave.as_raw_fd(), &mut termios) == 0 {
                libc::cfmakeraw(&mut termios);
                let _ = libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &termios);
            }
            Ok((master, slave))
        }
    }

    fn expect_uhid_denied(agent: &UnixStream) -> String {
        match ToAgent::read(&mut &*agent).unwrap() {
            Some(ToAgent::UhidDenied { reason }) => reason,
            other => panic!("expected UhidDenied, got {other:?}"),
        }
    }

    fn expect_uhid_granted(
        agent: &UnixStream,
        expected_roles: u8,
        expected_count: u8,
    ) -> Vec<std::os::fd::OwnedFd> {
        match ToAgent::read(&mut &*agent).unwrap() {
            Some(ToAgent::UhidGranted { count, roles }) => {
                assert_eq!(count, expected_count);
                assert_eq!(roles, expected_roles);
                relay::recv_uhid_fds(agent, count as usize).unwrap()
            }
            other => panic!("expected UhidGranted, got {other:?}"),
        }
    }

    #[test]
    fn uhid_denied_when_agent_lacks_uhid_ipc_feature() {
        let shared = Shared::new(Some(("alice".into(), ALICE)), None, None, vec![]);
        let calls = install_devnull_uhid_opener(&shared);
        let agent = attach(&shared, ALICE);
        served(&shared, 'a', &agent);

        ToDaemon::RequestUhid { roles: remoteman_uhid::ROLES_HYBRID }.write(&mut &agent).unwrap();
        assert!(expect_uhid_denied(&agent).contains("relay_uhid_v1"));
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // Denial must not drop the agent connection.
        Broker(shared.clone()).keyframe();
        assert!(matches!(ToAgent::read(&mut &agent).unwrap(), Some(ToAgent::Keyframe)));
    }

    #[test]
    fn uhid_denied_for_unassigned_idle_or_waiting_agent() {
        let shared = Shared::new(Some(("alice".into(), ALICE)), None, None, vec![]);
        let calls = install_devnull_uhid_opener(&shared);

        // Idle agent with no client connected.
        let first = attach_with(&shared, ALICE, vec![relay::UHID_IPC.into()]);
        ToDaemon::RequestUhid { roles: remoteman_uhid::ROLES_HYBRID }.write(&mut &first).unwrap();
        assert!(expect_uhid_denied(&first).contains("not currently serving"));

        // Waiting agent (received Client, has not yet sent Accepted).
        let arriving = arrive(&shared, 'a');
        assert_eq!(asked(&first), Some("device a".into()));
        ToDaemon::RequestUhid { roles: remoteman_uhid::ROLES_HYBRID }.write(&mut &first).unwrap();
        assert!(expect_uhid_denied(&first).contains("not currently serving"));
        ToDaemon::Accepted(accept(1280)).write(&mut &first).unwrap();
        arriving.join().unwrap().unwrap();

        // Second unassigned agent while `first` is `current`.
        let second = attach_with(&shared, ALICE, vec![relay::UHID_IPC.into()]);
        ToDaemon::RequestUhid { roles: remoteman_uhid::ROLES_HYBRID }.write(&mut &second).unwrap();
        assert!(expect_uhid_denied(&second).contains("not currently serving"));

        // Second agent while waiting during `begin_switch` (before sending Accepted).
        begin_switch(&shared, 2).unwrap();
        assert_eq!(asked(&second), Some("device a".into()));
        ToDaemon::RequestUhid { roles: remoteman_uhid::ROLES_HYBRID }.write(&mut &second).unwrap();
        assert!(expect_uhid_denied(&second).contains("not currently serving"));
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // Connection remained intact and completes the handoff cleanly.
        ToDaemon::Accepted(accept(1280)).write(&mut &second).unwrap();
        told_left(&first);
        until(|| shared.state.lock().unwrap().current == Some(2));
    }

    #[test]
    fn uhid_denied_on_login_screen_and_for_greeter_uid_and_service_uid() {
        use remoteman_uhid::ROLES_HYBRID;

        // Login-screen flag blocks UHID until handoff to a non-greeter user session completes.
        let shared = Shared::new(Some(("alice".into(), ALICE)), None, None, vec![]);
        let calls = install_devnull_uhid_opener(&shared);
        let first = attach_with(&shared, ALICE, vec![relay::UHID_IPC.into()]);
        served(&shared, 'a', &first);
        shared.state.lock().unwrap().on_login_screen = true;

        ToDaemon::RequestUhid { roles: ROLES_HYBRID }.write(&mut &first).unwrap();
        assert!(expect_uhid_denied(&first).contains("login screen"));
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // Handoff via `begin_switch` + `Accepted` to a user session clears `on_login_screen`.
        let second = attach_with(&shared, ALICE, vec![relay::UHID_IPC.into()]);
        begin_switch(&shared, 2).unwrap();
        assert_eq!(asked(&second), Some("device a".into()));
        ToDaemon::Accepted(accept(1280)).write(&mut &second).unwrap();
        told_left(&first);
        until(|| shared.state.lock().unwrap().current == Some(2));
        assert!(!shared.state.lock().unwrap().on_login_screen);

        ToDaemon::RequestUhid { roles: ROLES_HYBRID }.write(&mut &second).unwrap();
        let fds = expect_uhid_granted(&second, ROLES_HYBRID, 2);
        drop(fds);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Greeter UID is explicitly rejected even if `on_login_screen` were false.
        let shared_greeter = Shared::new(None, None, None, vec![ALICE]);
        shared_greeter.state.lock().unwrap().test_greeter_uid = Some(ALICE);
        let greeter_calls = install_devnull_uhid_opener(&shared_greeter);
        let greeter = attach_with(&shared_greeter, ALICE, vec![relay::UHID_IPC.into()]);
        served(&shared_greeter, 'a', &greeter);
        assert!(shared_greeter.state.lock().unwrap().on_login_screen);
        shared_greeter.state.lock().unwrap().on_login_screen = false;
        ToDaemon::RequestUhid { roles: ROLES_HYBRID }.write(&mut &greeter).unwrap();
        assert!(expect_uhid_denied(&greeter).contains("greeter"));
        assert_eq!(greeter_calls.load(Ordering::SeqCst), 0);

        // Unauthorized service account (not owner, not euid, not in people) is rejected.
        let shared_svc = Shared::new(None, None, None, vec![]);
        let svc_calls = install_devnull_uhid_opener(&shared_svc);
        let svc = attach_with(&shared_svc, 2009, vec![relay::UHID_IPC.into()]);
        served(&shared_svc, 'a', &svc);
        ToDaemon::RequestUhid { roles: ROLES_HYBRID }.write(&mut &svc).unwrap();
        assert!(expect_uhid_denied(&svc).contains("not authorized"));
        assert_eq!(svc_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn uhid_denied_for_foreign_uid() {
        let shared = Shared::new(Some(("alice".into(), ALICE)), None, None, vec![BOB]);
        shared.users.set(&fp('b'), Some(BOB));
        let calls = install_devnull_uhid_opener(&shared);
        let bob = attach_with(&shared, BOB, vec![relay::UHID_IPC.into()]);
        served(&shared, 'b', &bob);

        // Even if state somehow attributed the connected client to another user, `!may_serve` rejects.
        shared.state.lock().unwrap().client_user = Some(ALICE);
        ToDaemon::RequestUhid { roles: remoteman_uhid::ROLES_HYBRID }.write(&mut &bob).unwrap();
        assert!(expect_uhid_denied(&bob).contains("user"));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn uhid_denied_when_client_lacks_input_permission() {
        use remoteman_core::host::Permissions;
        use remoteman_uhid::ROLES_HYBRID;

        let state = std::env::temp_dir().join(format!("remotemand-uhid-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        std::fs::create_dir_all(state.join("host")).unwrap();

        let shared = Shared::new(Some(("alice".into(), ALICE)), None, Some(&state), vec![]);
        let calls = install_devnull_uhid_opener(&shared);
        let options = HostOptions {
            listen: "127.0.0.1:0".parse().unwrap(),
            state: state.clone(),
            name: "test".into(),
            os: "linux".into(),
            features: vec!["video".into(), "input".into()],
            pair: false,
            input_mode: Default::default(),
            test_drop_one_in: None,
            wan_relay: None,
        };
        let host = Arc::new(Host::start(options, Broker(shared.clone())).unwrap());
        shared.listening(&host);

        host.set_permissions(&fp('a'), Permissions { input: false, ..Permissions::default() }).unwrap();
        let alice = attach_with(&shared, ALICE, vec![relay::UHID_IPC.into()]);
        served(&shared, 'a', &alice);

        ToDaemon::RequestUhid { roles: ROLES_HYBRID }.write(&mut &alice).unwrap();
        assert!(expect_uhid_denied(&alice).contains("input permission"));
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // Restoring `"input"` permission allows subsequent UHID grant on the same connection.
        host.set_permissions(&fp('a'), Permissions::default()).unwrap();
        ToDaemon::RequestUhid { roles: ROLES_HYBRID }.write(&mut &alice).unwrap();
        let fds = expect_uhid_granted(&alice, ROLES_HYBRID, 2);
        drop(fds);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        Broker(shared.clone()).left();
        told_left(&alice);
        drop(alice);
        if let Ok(h) = Arc::try_unwrap(host) {
            h.stop();
        }
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn uhid_denied_for_invalid_role_masks() {
        let shared = Shared::new(Some(("alice".into(), ALICE)), None, None, vec![]);
        let calls = install_devnull_uhid_opener(&shared);
        let alice = attach_with(&shared, ALICE, vec![relay::UHID_IPC.into()]);
        served(&shared, 'a', &alice);

        for bad in [0u8, 0x08, 0x10, 0x80, 0xFF, remoteman_uhid::ROLES_FULL | 0x08] {
            ToDaemon::RequestUhid { roles: bad }.write(&mut &alice).unwrap();
            assert!(expect_uhid_denied(&alice).contains("role mask"), "mask 0x{bad:02x}");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(shared.state.lock().unwrap().uhid_grant_times.len(), 0);

        // Connection stays alive and valid role masks still succeed.
        ToDaemon::RequestUhid { roles: remoteman_uhid::ROLE_MOUSE }.write(&mut &alice).unwrap();
        let fds = expect_uhid_granted(&alice, remoteman_uhid::ROLE_MOUSE, 1);
        drop(fds);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn uhid_denied_after_max_grants_in_window_recovers_after_window_and_resets_for_next_client() {
        use remoteman_uhid::{ROLE_MOUSE, ROLES_HYBRID};

        let shared = Shared::new(Some(("alice".into(), ALICE)), None, None, vec![]);
        let calls = install_devnull_uhid_opener(&shared);
        let alice = attach_with(&shared, ALICE, vec![relay::UHID_IPC.into()]);
        served(&shared, 'a', &alice);

        for _ in 0..crate::uhid::MAX_GRANTS_PER_WINDOW {
            ToDaemon::RequestUhid { roles: ROLES_HYBRID }.write(&mut &alice).unwrap();
            let fds = expect_uhid_granted(&alice, ROLES_HYBRID, 2);
            drop(fds);
        }
        assert_eq!(calls.load(Ordering::SeqCst), crate::uhid::MAX_GRANTS_PER_WINDOW);

        // Grant #17 within the 10-minute window is rejected without opening `/dev/uhid`.
        ToDaemon::RequestUhid { roles: ROLES_HYBRID }.write(&mut &alice).unwrap();
        assert!(expect_uhid_denied(&alice).contains("limit"));
        assert_eq!(calls.load(Ordering::SeqCst), crate::uhid::MAX_GRANTS_PER_WINDOW);

        // Advancing past `GRANT_WINDOW` ages out earlier timestamps on the same long session.
        *shared.uhid_clock_offset.lock().unwrap() += crate::uhid::GRANT_WINDOW;
        ToDaemon::RequestUhid { roles: ROLE_MOUSE }.write(&mut &alice).unwrap();
        let fds = expect_uhid_granted(&alice, ROLE_MOUSE, 1);
        drop(fds);
        assert_eq!(calls.load(Ordering::SeqCst), crate::uhid::MAX_GRANTS_PER_WINDOW + 1);
        assert_eq!(shared.state.lock().unwrap().uhid_grant_times.len(), 1);

        // Client disconnect clears the rolling window; the next client starts fresh.
        Broker(shared.clone()).left();
        told_left(&alice);
        assert!(shared.state.lock().unwrap().uhid_grant_times.is_empty());

        served(&shared, 'a', &alice);
        ToDaemon::RequestUhid { roles: ROLE_MOUSE }.write(&mut &alice).unwrap();
        let fds = expect_uhid_granted(&alice, ROLE_MOUSE, 1);
        drop(fds);
        assert_eq!(calls.load(Ordering::SeqCst), crate::uhid::MAX_GRANTS_PER_WINDOW + 2);
    }

    #[test]
    fn uhid_granted_delivers_fds_atomically_and_daemon_drops_its_copy_immediately() {
        use std::io::{Read, Write};
        use remoteman_uhid::{ROLES_FULL, ROLES_HYBRID};

        let shared = Shared::new(Some(("alice".into(), ALICE)), None, None, vec![]);
        let slaves: Arc<Mutex<Vec<std::fs::File>>> = Arc::new(Mutex::new(Vec::new()));
        let s_out = slaves.clone();
        *shared.uhid_opener.lock().unwrap() = Some(Arc::new(move |roles| {
            let n = remoteman_uhid::DeviceRole::roles_in_mask(roles).len();
            let mut masters = Vec::with_capacity(n);
            let mut peer_slaves = Vec::with_capacity(n);
            for _ in 0..n {
                let (master, slave) = make_pty_char_dev_pair().map_err(|e| e.to_string())?;
                masters.push(master);
                peer_slaves.push(slave);
            }
            s_out.lock().unwrap().extend(peer_slaves);
            Ok(masters)
        }));

        let alice = attach_with(&shared, ALICE, vec![relay::UHID_IPC.into()]);
        served(&shared, 'a', &alice);

        ToDaemon::RequestUhid { roles: ROLES_FULL }.write(&mut &alice).unwrap();
        let fds = expect_uhid_granted(&alice, ROLES_FULL, 3);
        assert_eq!(fds.len(), 3);

        let mut peer_slaves = std::mem::take(&mut *slaves.lock().unwrap());
        let mut agent_masters: Vec<std::fs::File> = fds.into_iter().map(std::fs::File::from).collect();
        for (idx, (slave, master)) in peer_slaves.iter_mut().zip(agent_masters.iter_mut()).enumerate() {
            let marker = [0x41u8 + idx as u8];
            slave.write_all(&marker).unwrap();
            let mut pfd = libc::pollfd { fd: master.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: valid pollfd pointer for 1 element.
            let ready = unsafe { libc::poll(&mut pfd, 1, 500) };
            assert_eq!(ready, 1, "FD {idx} did not become readable");
            let mut got = [0u8; 1];
            master.read_exact(&mut got).unwrap();
            assert_eq!(got, marker, "FD {idx} did not preserve canonical role order");
        }

        // Dropping the agent's copies must cause immediate hangup/EOF on every slave PTY end,
        // proving the daemon closed its own FD copies immediately after `send_uhid_fds`.
        drop(agent_masters);
        for (idx, slave) in peer_slaves.iter_mut().enumerate() {
            let mut pfd = libc::pollfd { fd: slave.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: valid pollfd pointer for 1 element.
            let ready = unsafe { libc::poll(&mut pfd, 1, 500) };
            assert!(ready > 0, "daemon still holds FD {idx} (poll timed out)");
            let mut buf = [0u8; 1];
            match slave.read(&mut buf) {
                Ok(0) => {}
                Err(e) if e.raw_os_error() == Some(libc::EIO) => {}
                other => panic!("expected EOF/EIO after closing FD {idx}, got {other:?}"),
            }
        }

        // Switch opener to `/dev/null` and verify concurrent daemon writes never interleave
        // between `UhidGranted` and its `SCM_RIGHTS` payload.
        let _ = install_devnull_uhid_opener(&shared);
        let s = shared.clone();
        let keyframes = std::thread::spawn(move || {
            let broker = Broker(s);
            for _ in 0..50 {
                broker.to_current(ToAgent::Keyframe);
                std::thread::yield_now();
            }
        });
        let mut granted = 0usize;
        let mut seen_keyframes = 0usize;
        ToDaemon::RequestUhid { roles: ROLES_HYBRID }.write(&mut &alice).unwrap();
        while granted < 5 || seen_keyframes < 50 {
            match ToAgent::read(&mut &alice).unwrap() {
                Some(ToAgent::Keyframe) => seen_keyframes += 1,
                Some(ToAgent::UhidGranted { count, roles }) => {
                    assert_eq!((count, roles), (2, ROLES_HYBRID));
                    let fds = relay::recv_uhid_fds(&alice, count as usize).unwrap();
                    assert_eq!(fds.len(), 2);
                    drop(fds);
                    granted += 1;
                    if granted < 5 {
                        ToDaemon::RequestUhid { roles: ROLES_HYBRID }.write(&mut &alice).unwrap();
                    }
                }
                other => panic!("unexpected message during concurrent UHID grant: {other:?}"),
            }
        }
        keyframes.join().unwrap();
    }

    #[test]
    fn uhid_opener_failure_sends_denied_without_dropping_agent() {
        let shared = Shared::new(Some(("alice".into(), ALICE)), None, None, vec![]);
        *shared.uhid_opener.lock().unwrap() = Some(Arc::new(|_| {
            Err("failed to open /dev/uhid (1/2): No such file or directory (ENOENT)".into())
        }));
        let alice = attach_with(&shared, ALICE, vec![relay::UHID_IPC.into()]);
        served(&shared, 'a', &alice);

        ToDaemon::RequestUhid { roles: remoteman_uhid::ROLES_HYBRID }.write(&mut &alice).unwrap();
        let reason = expect_uhid_denied(&alice);
        assert!(reason.contains("ENOENT"), "{reason}");

        // Agent connection remains alive for EIS fallback.
        Broker(shared.clone()).keyframe();
        assert!(matches!(ToAgent::read(&mut &alice).unwrap(), Some(ToAgent::Keyframe)));
    }

    #[test]
    fn uhid_denied_for_non_owner_local_shell_user_and_unowned_root_mode() {
        use remoteman_uhid::ROLES_HYBRID;

        // Pick a non-root UID that is genuinely a local shell user (`users::is_person == true`)
        // while simulating a root daemon (`euid = 0`). When the test runs as root (e.g. inside
        // a build container), pick a non-zero shell account from `/etc/passwd` (such as uid 1000)
        // so `local_user != euid`.
        // SAFETY: plain syscall with no arguments.
        let current_uid = unsafe { libc::getuid() };
        let local_user = if current_uid != 0 {
            current_uid
        } else {
            std::fs::read_to_string("/etc/passwd")
                .ok()
                .and_then(|passwd| {
                    passwd.lines().find_map(|line| {
                        let uid = line.split(':').nth(2)?.parse::<u32>().ok()?;
                        (uid != 0 && users::is_person(uid)).then_some(uid)
                    })
                })
                .unwrap_or(1000)
        };
        assert_ne!(local_user, 0, "local_user must be distinct from root daemon euid");
        let other_owner = local_user.wrapping_add(1000).max(1000);

        // 1. Owned system daemon (`--user other_owner`, `euid = 0`): a non-owner local shell user
        //    who paired their own device is STILL denied `/dev/uhid` unless listed in `--users`.
        let mut shared_owned = Shared::new(Some(("owner".into(), other_owner)), None, None, vec![]);
        Arc::get_mut(&mut shared_owned).unwrap().euid = 0;
        shared_owned.users.set(&fp('m'), Some(local_user));
        let calls_owned = install_devnull_uhid_opener(&shared_owned);
        let local_agent = attach_with(&shared_owned, local_user, vec![relay::UHID_IPC.into()]);
        served(&shared_owned, 'm', &local_agent);

        ToDaemon::RequestUhid { roles: ROLES_HYBRID }.write(&mut &local_agent).unwrap();
        assert!(expect_uhid_denied(&local_agent).contains("not authorized"));
        assert_eq!(calls_owned.load(Ordering::SeqCst), 0);

        // 2. Unowned root mode (`owner == None`, `client_user == None`, `euid = 0`): arbitrary
        //    local shell users (even if listed in `--users`) are DENIED `/dev/uhid`!
        let mut shared_root = Shared::new(None, None, None, vec![local_user]);
        Arc::get_mut(&mut shared_root).unwrap().euid = 0;
        let calls_root = install_devnull_uhid_opener(&shared_root);
        let root_agent = attach_with(&shared_root, local_user, vec![relay::UHID_IPC.into()]);
        served(&shared_root, 'a', &root_agent);

        ToDaemon::RequestUhid { roles: ROLES_HYBRID }.write(&mut &root_agent).unwrap();
        assert!(expect_uhid_denied(&root_agent).contains("not authorized"));
        assert_eq!(calls_root.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn uhid_denied_when_seat0_session_locked_or_missing_and_granted_when_unlocked() {
        use remoteman_uhid::ROLES_HYBRID;

        let shared = Shared::new(Some(("alice".into(), ALICE)), None, None, vec![]);
        let calls = install_devnull_uhid_opener(&shared);
        let unlocked = Arc::new(AtomicBool::new(false));
        let u = unlocked.clone();
        *shared.seat0_verifier.lock().unwrap() = Some(Arc::new(move |uid| {
            if uid == ALICE && u.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err(crate::uhid::ERR_NO_ACTIVE_UNLOCKED_SEAT0)
            }
        }));

        let alice = attach_with(&shared, ALICE, vec![relay::UHID_IPC.into()]);
        served(&shared, 'a', &alice);

        // Locked or non-seat0 session -> denied server-side without opening `/dev/uhid` or consuming budget.
        ToDaemon::RequestUhid { roles: ROLES_HYBRID }.write(&mut &alice).unwrap();
        assert_eq!(expect_uhid_denied(&alice), crate::uhid::ERR_NO_ACTIVE_UNLOCKED_SEAT0);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(shared.state.lock().unwrap().uhid_grant_times.len(), 0);

        // Session unlocks on seat0 -> granted cleanly on the same connection.
        unlocked.store(true, Ordering::SeqCst);
        ToDaemon::RequestUhid { roles: ROLES_HYBRID }.write(&mut &alice).unwrap();
        let fds = expect_uhid_granted(&alice, ROLES_HYBRID, 2);
        drop(fds);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(shared.state.lock().unwrap().uhid_grant_times.len(), 1);
    }

    #[test]
    fn uhid_toctou_session_left_during_open_never_sends_granted_after_left() {
        use remoteman_uhid::ROLES_HYBRID;

        let shared = Shared::new(Some(("alice".into(), ALICE)), None, None, vec![]);
        let (entered_tx, entered_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let resume_rx = Arc::new(Mutex::new(resume_rx));
        let opened_slaves: Arc<Mutex<Vec<std::fs::File>>> = Arc::new(Mutex::new(Vec::new()));
        let slaves_out = opened_slaves.clone();
        *shared.uhid_opener.lock().unwrap() = Some(Arc::new(move |roles| {
            let n = remoteman_uhid::DeviceRole::roles_in_mask(roles).len();
            let mut masters = Vec::with_capacity(n);
            let mut slaves = Vec::with_capacity(n);
            for _ in 0..n {
                let (m, s) = make_pty_char_dev_pair().map_err(|e| e.to_string())?;
                masters.push(m);
                slaves.push(s);
            }
            slaves_out.lock().unwrap().extend(slaves);
            let _ = entered_tx.send(());
            let _ = resume_rx.lock().unwrap().recv_timeout(Duration::from_secs(3));
            Ok(masters)
        }));

        let alice = attach_with(&shared, ALICE, vec![relay::UHID_IPC.into()]);
        served(&shared, 'a', &alice);

        ToDaemon::RequestUhid { roles: ROLES_HYBRID }.write(&mut &alice).unwrap();
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // Client disconnects while `/dev/uhid` is being opened.
        Broker(shared.clone()).left();
        told_left(&alice);

        // Now let `open_uhid_fds` return: the daemon MUST drop the FDs and MUST NOT write
        // `UhidGranted` after `ToAgent::Left`!
        resume_tx.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(60));
        alice.set_read_timeout(Some(Duration::from_millis(80))).unwrap();
        assert!(
            matches!(ToAgent::read(&mut &alice), Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)),
            "daemon must not send UhidGranted after Left"
        );

        // Verify all opened FDs were dropped immediately on the TOCTOU abort path.
        use std::io::Read;
        for (idx, slave) in opened_slaves.lock().unwrap().iter_mut().enumerate() {
            let mut buf = [0u8; 1];
            match slave.read(&mut buf) {
                Ok(0) => {}
                Err(e) if e.raw_os_error() == Some(libc::EIO) => {}
                other => panic!("TOCTOU abort leaked FD {idx}: {other:?}"),
            }
        }
    }

    #[test]
    fn uhid_e2e_accepted_before_request_grants_and_mid_session_revoke_calls_revoke_uhid() {
        use remoteman_core::host::Permissions;
        use remoteman_core::{Client, Handler, InputMode, Options, StreamInfo};
        use remoteman_uhid::ROLES_HYBRID;
        const WAIT: Duration = Duration::from_secs(3);

        struct UhidDesktop {
            req: Option<relay::UhidRequester>,
            events: mpsc::Sender<String>,
        }
        struct NoopBackend;
        impl InputBackend for NoopBackend {
            fn input(&mut self, _: Event) {}
        }
        impl HostHandler for UhidDesktop {
            fn connected(&mut self, _: &ClientInfo, _: Link) -> Result<Accept, String> {
                Ok(accept(1280))
            }
            fn input_backend(&mut self) -> Option<Box<dyn InputBackend>> {
                Some(Box::new(NoopBackend))
            }
            fn attach_uhid_requester(&mut self, requester: relay::UhidRequester) {
                self.req = Some(requester);
            }
            fn accepted(&mut self) {
                self.req.as_ref().unwrap().request(ROLES_HYBRID).unwrap();
            }
            fn uhid_granted(&mut self, roles: u8, fds: Vec<std::os::fd::OwnedFd>) {
                let _ = self.events.send(format!("granted:{roles}:{}", fds.len()));
            }
            fn uhid_denied(&mut self, reason: String) {
                let _ = self.events.send(format!("denied:{reason}"));
            }
            fn revoke_uhid(&mut self) {
                let _ = self.events.send("revoke_uhid".into());
            }
            fn keyframe(&mut self) {}
            fn input(&mut self, _: Event) {}
            fn left(&mut self) {
                let _ = self.events.send("left".into());
            }
        }
        struct NoopViewer;
        impl Handler for NoopViewer {
            fn stream(&mut self, _: &StreamInfo) {}
            fn frame(&mut self, _: &Frame, _: Option<i64>) {}
            fn closed(&mut self, _: &str) {}
        }

        let state = std::env::temp_dir().join(format!("remotemand-uhid-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        let shared = Shared::new(Some(("alice".into(), ALICE)), None, Some(&state), vec![]);
        let calls = install_devnull_uhid_opener(&shared);
        *shared.seat0_verifier.lock().unwrap() = Some(Arc::new(|uid| {
            if uid == ALICE { Ok(()) } else { Err(crate::uhid::ERR_NO_ACTIVE_UNLOCKED_SEAT0) }
        }));

        let (ours, theirs) = UnixStream::pair().unwrap();
        let stop = ours.try_clone().unwrap();
        let s = shared.clone();
        let broker_thread = std::thread::spawn(move || serve(s, ours, ALICE, 1));
        let (ev_tx, ev_rx) = mpsc::channel();
        let agent_thread = std::thread::spawn(move || {
            relay::run_agent(theirs, vec!["input".into()], UhidDesktop { req: None, events: ev_tx })
        });
        until(|| shared.agent_of(ALICE).is_some());

        let host = Arc::new(
            Host::start(
                HostOptions {
                    listen: "127.0.0.1:0".parse().unwrap(),
                    state: state.join("server"),
                    name: "test".into(),
                    os: "linux".into(),
                    features: vec!["video".into(), "input".into()],
                    pair: true,
                    input_mode: InputMode::Clicks,
                    test_drop_one_in: None,
                    wan_relay: None,
                },
                Broker(shared.clone()),
            )
            .unwrap(),
        );
        shared.listening(&host);

        let client = Client::connect(
            Options {
                input_mode: InputMode::Clicks,
                host: host.address.to_string(),
                state: state.join("viewer"),
                name: "viewer".into(),
                pair: true,
                display: device('a').display,
                decoders: vec![accept(1280).mode],
                cursor: false,
                unlock: None,
                attach_only: false,
                wan_relay: None,
                test_drop_one_in: None,
                test_delay_lost_ms: None,
            },
            NoopViewer,
        )
        .unwrap();

        // Because `AcceptedFast` arrived strictly BEFORE `RequestUhid` (issued in `accepted()`),
        // the broker has already promoted the agent to `st.current` and grants FDs cleanly!
        assert_eq!(ev_rx.recv_timeout(WAIT).unwrap(), format!("granted:{ROLES_HYBRID}:2"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Mid-session `"input"` permission revocation sends `ToAgent::RevokeInput` -> `revoke_uhid()`!
        let client_fp = host.devices()[0].fingerprint.clone();
        host.set_permissions(&client_fp, Permissions { input: false, ..Permissions::default() }).unwrap();
        assert_eq!(ev_rx.recv_timeout(WAIT).unwrap(), "revoke_uhid");

        client.close();
        assert_eq!(ev_rx.recv_timeout(WAIT).unwrap(), "left");
        if let Ok(h) = Arc::try_unwrap(host) {
            h.stop();
        }
        stop.shutdown(Shutdown::Both).unwrap();
        agent_thread.join().unwrap().unwrap();
        broker_thread.join().unwrap();
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn uhid_client_v2_flag_negotiates_bit_7_per_agent_capability() {
        let shared = Shared::new(Some(("alice".into(), ALICE)), None, None, vec![]);

        // DirectWire agent WITH relay_uhid_v1 receives ClientV2 with uhid_ipc = true.
        let mut uhid_agent = attach_with(&shared, ALICE, vec![relay::DIRECTWIRE.into(), relay::UHID_IPC.into()]);
        let arriving = arrive(&shared, 'a');
        assert!(matches!(ToAgent::read(&mut uhid_agent).unwrap(), Some(ToAgent::ClientV2 { input, .. }) if input.uhid_ipc && !input.fast_media));
        ToDaemon::Accepted(accept(1280)).write(&mut uhid_agent).unwrap();
        arriving.join().unwrap().unwrap();

        // DirectWire agent WITHOUT relay_uhid_v1 receives ClientV2 with uhid_ipc = false.
        let mut plain_agent = attach_with(&shared, ALICE, vec![relay::DIRECTWIRE.into(), relay::WAN_IPC.into()]);
        begin_switch(&shared, 2).unwrap();
        assert!(matches!(ToAgent::read(&mut plain_agent).unwrap(), Some(ToAgent::ClientV2 { input, .. }) if !input.uhid_ipc && input.fast_media));
        ToDaemon::Accepted(accept(1280)).write(&mut plain_agent).unwrap();
        told_left(&uhid_agent);
    }

    #[test]
    fn uhid_offloads_slow_logind_without_stalling_video_frames_and_bounds_in_flight() {
        use remoteman_core::host::Out;
        use remoteman_uhid::ROLES_HYBRID;

        let shared = Shared::new(Some(("alice".into(), ALICE)), None, None, vec![]);
        let calls = install_devnull_uhid_opener(&shared);
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = Arc::new(Mutex::new(release_rx));
        *shared.seat0_verifier.lock().unwrap() = Some(Arc::new(move |uid| {
            assert_eq!(uid, ALICE);
            let _ = entered_tx.send(());
            let _ = release_rx.lock().unwrap().recv_timeout(Duration::from_secs(3));
            Ok(())
        }));

        let alice = attach_with(&shared, ALICE, vec![relay::UHID_IPC.into()]);
        let (link, mut end) = Link::pipe(0);
        let s = shared.clone();
        let arriving = std::thread::spawn(move || Broker(s).connected(&device('a'), link));
        assert_eq!(asked(&alice), Some("device a".into()));
        ToDaemon::Accepted(accept(1280)).write(&mut &alice).unwrap();
        arriving.join().unwrap().unwrap();

        // Kick off a slow UHID request that blocks inside `seat0_verifier`.
        ToDaemon::RequestUhid { roles: ROLES_HYBRID }.write(&mut &alice).unwrap();
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // While logind verification is still blocked, video frames MUST flow through `serve()`
        // immediately with zero stall.
        let started = Instant::now();
        for n in 0u32..4 {
            ToDaemon::Frame {
                key: n == 0,
                recovery: false,
                capture_us: n as u64 * 16_666,
                encode_us: None,
                data: n.to_le_bytes().to_vec(),
            }
            .write(&mut &alice)
            .unwrap();
            match end.frames.blocking_recv() {
                Some(Out::Frame(f)) => assert_eq!(f.data, n.to_le_bytes()),
                _ => panic!("expected video frame {n} while UHID request in flight"),
            }
        }
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "video frame forwarding stalled behind UHID request: {:?}",
            started.elapsed()
        );

        // A second concurrent RequestUhid while the first is in flight is immediately denied
        // without spawning another worker.
        ToDaemon::RequestUhid { roles: ROLES_HYBRID }.write(&mut &alice).unwrap();
        assert_eq!(expect_uhid_denied(&alice), "uhid request already in progress");

        // Now release the blocked logind check and verify the first grant completes cleanly.
        release_tx.send(()).unwrap();
        let fds = expect_uhid_granted(&alice, ROLES_HYBRID, 2);
        drop(fds);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn uhid_worker_write_failure_shuts_down_socket_so_serve_exits_cleanly() {
        use remoteman_uhid::ROLES_HYBRID;

        let shared = Shared::new(Some(("alice".into(), ALICE)), None, None, vec![]);
        let _calls = install_devnull_uhid_opener(&shared);
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = Arc::new(Mutex::new(release_rx));
        *shared.seat0_verifier.lock().unwrap() = Some(Arc::new(move |_| {
            let _ = entered_tx.send(());
            let _ = release_rx.lock().unwrap().recv_timeout(Duration::from_secs(3));
            Ok(())
        }));

        let alice = attach_with(&shared, ALICE, vec![relay::UHID_IPC.into()]);
        served(&shared, 'a', &alice);

        ToDaemon::RequestUhid { roles: ROLES_HYBRID }.write(&mut &alice).unwrap();
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // Shut down ONLY the agent's read half so `serve()` remains blocked reading while the
        // spawned `uhid-grant` worker hits EPIPE writing `UhidGranted`.
        alice.shutdown(Shutdown::Read).unwrap();
        release_tx.send(()).unwrap();

        // The worker must call `shutdown(Shutdown::Both)` on the daemon side, waking `serve()`
        // so the agent detaches cleanly even while `alice` still holds its write half open.
        until(|| shared.state.lock().unwrap().agents.is_empty());
        drop(alice);
    }
}
