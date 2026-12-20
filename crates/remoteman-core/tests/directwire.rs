//! Linux host negotiation and daemon/agent IPC, with no desktop or input device.
#![cfg(unix)]

use std::io::{BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use remoteman_core::host::{
    Accept, BUTTON_AT, ClickSample, ClientInfo, Host, HostHandler, HostOptions, InputBackend, InputConfig, Link,
    RELATIVE_START,
};
use remoteman_core::relay::{self, FastToAgent, FastToDaemon, ToAgent, ToDaemon};
use remoteman_core::{Button, Chroma, Client, Codec, Display, Event, Frame, Handler, InputMode, Message, Mode, Options, StreamInfo};

const WAIT: Duration = Duration::from_secs(3);
const MODE: Mode = Mode { codec: Codec::Hevc, chroma: Chroma::C420, depth: 8 };
const CONFIG: InputConfig = InputConfig {
    input_mode: InputMode::Clicks, absolute_motion: true, button_at: true, pointer_curve: true, click_feedback: true,
    fast_media: false, uhid_ipc: false,
};
const MOVE: Event = Event::PointerTo { x: 0.25, y: 0.5 };
const UP: Event = Event::Key { usage: 4, down: false };
const SAMPLE: ClickSample = ClickSample { before: Some([0.125, 0.75]), after: [0.25, 0.5] };

fn accept() -> Accept {
    Accept { mode: MODE, width: 640, height: 480, refresh: 60, colour: "bt709".into(), sdr_white: 0, peak: 0 }
}

fn info() -> ClientInfo {
    ClientInfo {
        name: "test".into(), fingerprint: "test".into(), cursor: true, unlock: None, attach_only: false,
        logged_in_here: false, frame_clock_us: None, decoders: vec![MODE],
        display: Display { width: 640, height: 480, refresh: 60, scale: 1., placement: Default::default(), hdr: false, headroom: 0. },
    }
}

#[derive(Debug)]
enum Seen {
    Connected(InputConfig),
    Event(Event, Option<u64>),
    Release(Event),
    Paused(mpsc::Sender<()>),
    Dropped,
    Left,
}

struct Desk {
    tx: mpsc::Sender<Seen>,
    link: Option<Link>,
    worker: bool,
}

impl HostHandler for Desk {
    fn connected(&mut self, _: &ClientInfo, link: Link) -> Result<Accept, String> {
        let config = link.input_config();
        assert_eq!(link.wants_pointer_curve(), config.pointer_curve);
        assert!(!link.second().wants_pointer_curve());
        assert_eq!(link.cursor_epoch(), (config.input_mode >= InputMode::Motion).then_some(1));
        self.tx.send(Seen::Connected(config)).unwrap();
        self.link = Some(link);
        Ok(accept())
    }

    fn input_backend(&mut self) -> Option<Box<dyn InputBackend>> {
        if !self.worker { return None; }
        Some(Box::new(Backend(self.link.clone().unwrap(), self.tx.clone())))
    }

    fn keyframe(&mut self) {
        self.link.as_ref().unwrap().send_frame(&vec![42; 4 << 20], true, 12);
    }

    fn input(&mut self, event: Event) {
        assert!(!self.worker);
        self.tx.send(Seen::Event(event, None)).unwrap();
    }

    fn pointer_moved(&mut self) {
        let link = self.link.as_ref().unwrap();
        link.cursor_at_motion(0.25, 0.5, true, link.cursor_motion());
    }

    fn message(&mut self, message: &Message) {
        assert!(matches!(message, Message::Configure { .. } | Message::Display { .. }));
        let (resume, wait) = mpsc::channel();
        self.tx.send(Seen::Paused(resume)).unwrap();
        wait.recv_timeout(WAIT).unwrap();
        self.link.as_ref().unwrap().restart(accept());
    }

    fn left(&mut self) {
        self.link = None;
        let _ = self.tx.send(Seen::Left);
    }
}

struct Backend(Link, mpsc::Sender<Seen>);

impl InputBackend for Backend {
    fn input(&mut self, event: Event) {
        self.1.send(Seen::Event(event, None)).unwrap();
    }
    fn input_motion(&mut self, event: Event, id: u64) {
        assert_eq!(self.0.cursor_motion(), None, "published before injection");
        // An overlapping sample must not anchor the visible pointer.
        self.0.cursor_at_motion(0., 0., true, self.0.cursor_motion());
        if matches!(event, Event::PointerBy { .. }) { self.0.motion_refused(); }
        self.1.send(Seen::Event(event, Some(id))).unwrap();
    }
    fn button_at_motion(&mut self, x: f32, y: f32, button: Button, down: bool, id: u64, receipt: Option<bool>) -> Option<ClickSample> {
        assert_eq!(self.0.cursor_motion(), None);
        self.1.send(Seen::Event(Event::ButtonAt { x, y, button, down }, Some(id))).unwrap();
        receipt.map(|_| SAMPLE)
    }
    fn click(&mut self, button: Button, probe: bool) -> Option<ClickSample> {
        assert_eq!(button, Button::Right);
        Some(ClickSample { before: probe.then_some([0.125, 0.75]), ..SAMPLE })
    }
    fn pointer_moved(&mut self) {
        self.0.cursor_at_motion(0.25, 0.5, true, self.0.cursor_motion());
    }
    fn release_input(&mut self, up: Event) {
        self.1.send(Seen::Release(up)).unwrap();
    }
}

impl Drop for Backend {
    fn drop(&mut self) { let _ = self.1.send(Seen::Dropped); }
}

struct Viewer(mpsc::Sender<Message>);
impl Handler for Viewer {
    fn stream(&mut self, _: &StreamInfo) {}
    fn frame(&mut self, _: &Frame, _: Option<i64>) {}
    fn closed(&mut self, _: &str) {}
    fn message(&mut self, message: &Message) {
        if matches!(message, Message::CursorClick { .. }) { let _ = self.0.send(message.clone()); }
    }
}

#[test]
fn linux_negotiates_directwire_and_preserves_ordered_ids_through_the_worker() {
    let dir = tempfile::tempdir().unwrap();
    let (tx, seen) = mpsc::channel();
    let host = Host::start(HostOptions {
        input_mode: InputMode::Clicks, listen: "127.0.0.1:0".parse().unwrap(), state: dir.path().join("host"),
        name: "host".into(), os: "linux".into(), pair: true, test_drop_one_in: None, wan_relay: None,
        features: ["video", "input", "cursor", BUTTON_AT, RELATIVE_START].map(String::from).to_vec(),
    }, Desk { tx, link: None, worker: true }).unwrap();
    let (clicks, replies) = mpsc::channel();
    let client = Client::connect(Options {
        input_mode: InputMode::Clicks, host: host.address.to_string(), state: dir.path().join("client"),
        pair: true, name: "viewer".into(), display: info().display, decoders: vec![MODE], cursor: true,
        unlock: None, attach_only: false, wan_relay: None, test_drop_one_in: None, test_delay_lost_ms: None,
    }, Viewer(clicks)).unwrap();
    assert!(matches!(seen.recv_timeout(WAIT).unwrap(), Seen::Connected(CONFIG)));
    for feature in ["input_preview_v1", "cursor_motion_v1", "cursor_absolute_v1", "input_button_at_v1",
                    "input_relative_start_v1", "cursor_click_v1", "pointer_curve_v1"] {
        assert!(client.host_features.iter().any(|f| f == feature), "missing {feature}");
    }
    assert_eq!(client.pointer_to_tracked(0.25, 0.5), 1);
    assert_eq!(client.button_at(0.25, 0.5, Button::Left, true), (2, 2));
    assert!(matches!(seen.recv_timeout(WAIT).unwrap(), Seen::Event(MOVE, Some(1))));
    assert!(matches!(seen.recv_timeout(WAIT).unwrap(), Seen::Event(Event::ButtonAt { down: true, .. }, Some(2))));
    assert!(matches!(replies.recv_timeout(WAIT).unwrap(), Message::CursorClick { epoch: 1, click: 2, motion: 2, .. }));
    client.close();
    host.stop();
}

struct Agent {
    main: UnixStream,
    seen: mpsc::Receiver<Seen>,
    done: mpsc::Receiver<anyhow::Result<()>>,
}

impl Agent {
    fn new(worker: bool) -> Self {
        let (socket, mut main) = UnixStream::pair().unwrap();
        main.set_read_timeout(Some(WAIT)).unwrap();
        let (tx, seen) = mpsc::channel();
        let (end, done) = mpsc::channel();
        thread::spawn(move || {
            let _ = end.send(relay::run_agent(socket, vec!["input".into()], Desk { tx, link: None, worker }));
        });
        assert!(matches!(ToDaemon::read(&mut main).unwrap(), Some(ToDaemon::Hello { features }) if features.iter().any(|f| f == relay::DIRECTWIRE)));
        Self { main, seen, done }
    }
    fn connect(&mut self) -> UnixStream {
        ToAgent::ClientV2 { info: info(), elapsed_us: 1, input: CONFIG }.write(&mut self.main).unwrap();
        assert!(matches!(ToDaemon::read(&mut self.main).unwrap(), Some(ToDaemon::AcceptedFast(_))));
        let fast = relay::recv_fast_channel(&self.main).unwrap();
        fast.set_read_timeout(Some(WAIT)).unwrap();
        assert!(matches!(self.next(), Seen::Connected(CONFIG)));
        fast
    }
    fn next(&self) -> Seen { self.seen.recv_timeout(WAIT).unwrap() }
    fn stop(mut self) {
        let _ = self.main.shutdown(Shutdown::Write);
        let mut sink = [0u8; 65536];
        while let Ok(n) = std::io::Read::read(&mut self.main, &mut sink) {
            if n == 0 { break; }
        }
        drop(self.main);
        self.done.recv_timeout(WAIT).unwrap_or_else(|e| panic!("shutdown {e:?}, saw {:?}", self.seen.try_iter().collect::<Vec<_>>())).unwrap();
    }
}

fn cursor(id: u64, epoch: u16) -> FastToDaemon {
    FastToDaemon::CursorAt { x: 0.25, y: 0.5, visible: true, motion: Some(id), epoch: Some(epoch) }
}

fn expect(fast: &mut UnixStream, message: FastToDaemon) {
    assert_eq!(FastToDaemon::read(fast).unwrap(), Some(message));
}

#[test]
fn descriptor_consumes_one_marker_and_keeps_adjacent_records_intact() {
    let (mut main, mut reader) = UnixStream::pair().unwrap();
    let (mut fast, peer) = UnixStream::pair().unwrap();
    reader.set_read_timeout(Some(WAIT)).unwrap();
    ToDaemon::AcceptedFast(accept()).write(&mut main).unwrap();
    relay::send_fast_channel(&main, &peer).unwrap();
    drop(peer);
    ToDaemon::Rumble { pad: 1, large: 2, small: 3 }.write(&mut main).unwrap();
    assert!(matches!(ToDaemon::read(&mut reader).unwrap(), Some(ToDaemon::AcceptedFast(_))));
    let socket = relay::recv_fast_channel(&reader).unwrap();
    assert!(matches!(ToDaemon::read(&mut reader).unwrap(), Some(ToDaemon::Rumble { pad: 1, large: 2, small: 3 })));
    socket.set_read_timeout(Some(WAIT)).unwrap();
    let mut socket = BufReader::new(socket);
    let batch = [
        FastToAgent::Input { event: Event::Text("é".repeat(256)), motion_id: None },
        FastToAgent::Input { event: UP, motion_id: None },
        FastToAgent::ButtonAt { x: 0.25, y: 0.5, button: Button::Left, down: false, motion_id: 3, receipt: None, seq: 0 },
    ];
    let mut packet = Vec::new();
    for event in &batch { event.write_reusing(&mut fast, &mut packet).unwrap(); }
    for event in batch { assert_eq!(FastToAgent::read(&mut socket).unwrap(), Some(event)); }

    // A marker without SCM_RIGHTS must never be treated as an acceptance.
    main.write_all(b"F").unwrap();
    assert_eq!(relay::recv_fast_channel(&reader).unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    let mut legacy = Vec::new();
    ToDaemon::CursorAt { x: 0., y: 0., visible: true, motion: None, epoch: None }.write(&mut legacy).unwrap();
    assert_eq!(legacy, [10, 0, 0, 0, 0x06, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
}

#[test]
fn fast_input_cursor_clicks_and_releases_bypass_a_blocked_keyframe() {
    let mut agent = Agent::new(true);
    let mut fast = agent.connect();
    ToAgent::Keyframe.write(&mut agent.main).unwrap();
    let mut head = [0; 5];
    agent.main.read_exact(&mut head).unwrap();
    assert_eq!(head[4], 0x04);
    // Deliberately leave the frame writer holding the main socket mutex.
    FastToAgent::Input { event: MOVE, motion_id: Some(19) }.write(&mut fast).unwrap();
    assert!(matches!(agent.next(), Seen::Event(MOVE, Some(19))));
    expect(&mut fast, cursor(19, 1));
    FastToAgent::ButtonAt {
        x: 0.25, y: 0.5, button: Button::Left, down: true, motion_id: 23, receipt: Some(true), seq: 55,
    }.write(&mut fast).unwrap();
    assert!(matches!(agent.next(), Seen::Event(Event::ButtonAt { down: true, .. }, Some(23))));
    expect(&mut fast, FastToDaemon::ClickReply { seq: 55, sample: Some(SAMPLE) });
    expect(&mut fast, cursor(23, 1));
    FastToAgent::Click { button: Button::Right, probe: false, seq: 56 }.write(&mut fast).unwrap();
    expect(&mut fast, FastToDaemon::ClickReply { seq: 56, sample: Some(ClickSample { before: None, ..SAMPLE }) });
    FastToAgent::Input { event: Event::PointerBy { dx: -1., dy: 0. }, motion_id: Some(29) }.write(&mut fast).unwrap();
    assert!(matches!(agent.next(), Seen::Event(Event::PointerBy { .. }, Some(29))));
    expect(&mut fast, FastToDaemon::MotionRefused);
    expect(&mut fast, cursor(29, 1));
    FastToAgent::ReleaseInput(UP).write(&mut fast).unwrap();
    assert!(matches!(agent.next(), Seen::Release(UP)));
    agent.stop();
}

#[test]
fn fences_hold_later_input_until_the_new_layout_and_epoch_are_live() {
    let mut agent = Agent::new(true);
    let mut fast = agent.connect();
    for (i, message) in [
        Message::Configure { display: None, bitrate: Some(42), decoders: None, adapt: None, gaming: None },
        Message::Display { index: 1, on: false, display: None, side: Default::default(), message: String::new() },
    ].into_iter().enumerate() {
        let seq = 100 + i as u64;
        FastToAgent::Fence { seq }.write(&mut fast).unwrap();
        expect(&mut fast, FastToDaemon::FenceAck { seq });
        ToAgent::Message(message).write(&mut agent.main).unwrap();
        let Seen::Paused(resume) = agent.next() else { panic!("no exclusive callback") };
        FastToAgent::Input { event: MOVE, motion_id: Some(seq) }.write(&mut fast).unwrap();
        assert!(matches!(agent.seen.recv_timeout(Duration::from_millis(30)), Err(mpsc::RecvTimeoutError::Timeout)));
        resume.send(()).unwrap();
        assert!(matches!(agent.next(), Seen::Event(MOVE, Some(id)) if id == seq));
        expect(&mut fast, cursor(seq, 2 + i as u16));
        assert!(matches!(ToDaemon::read(&mut agent.main).unwrap(), Some(ToDaemon::Restart(_))));
    }
    // A replacement while parked must drop the backend before left, then
    // accept a fresh socket whose motion and cursor epoch start over.
    FastToAgent::Fence { seq: 102 }.write(&mut fast).unwrap();
    expect(&mut fast, FastToDaemon::FenceAck { seq: 102 });
    ToAgent::ClientV2 { info: info(), elapsed_us: 2, input: CONFIG }.write(&mut agent.main).unwrap();
    assert!(matches!(agent.next(), Seen::Dropped));
    assert!(matches!(agent.next(), Seen::Left));
    assert!(matches!(agent.next(), Seen::Connected(CONFIG)));
    assert!(matches!(ToDaemon::read(&mut agent.main).unwrap(), Some(ToDaemon::AcceptedFast(_))));
    let mut fresh = relay::recv_fast_channel(&agent.main).unwrap();
    fresh.set_read_timeout(Some(WAIT)).unwrap();
    FastToAgent::Input { event: MOVE, motion_id: Some(1) }.write(&mut fresh).unwrap();
    assert!(matches!(agent.next(), Seen::Event(MOVE, Some(1))));
    expect(&mut fresh, cursor(1, 1));
    ToAgent::Left.write(&mut agent.main).unwrap();
    assert!(matches!(agent.next(), Seen::Dropped));
    assert!(matches!(agent.next(), Seen::Left));
    agent.stop();
}

#[test]
fn legacy_client_uses_main_socket_and_a_backend_still_stops_before_left() {
    let mut agent = Agent::new(true);
    ToAgent::Client { info: info(), elapsed_us: 1 }.write(&mut agent.main).unwrap();
    assert!(matches!(agent.next(), Seen::Connected(config) if config == InputConfig::default()));
    assert!(matches!(ToDaemon::read(&mut agent.main).unwrap(), Some(ToDaemon::Accepted(_))));
    ToAgent::Input(UP).write(&mut agent.main).unwrap();
    ToAgent::Left.write(&mut agent.main).unwrap();
    assert!(matches!(agent.next(), Seen::Event(UP, None)));
    assert!(matches!(agent.next(), Seen::Dropped));
    assert!(matches!(agent.next(), Seen::Left));
    agent.stop();
}

#[test]
fn directwire_without_a_worker_keeps_motion_epoch_and_receipts_on_the_main_socket() {
    let mut agent = Agent::new(false);
    ToAgent::ClientV2 { info: info(), elapsed_us: 1, input: CONFIG }.write(&mut agent.main).unwrap();
    assert!(matches!(agent.next(), Seen::Connected(CONFIG)));
    assert!(matches!(ToDaemon::read(&mut agent.main).unwrap(), Some(ToDaemon::Accepted(_))));
    ToAgent::Direct(FastToAgent::Input { event: MOVE, motion_id: Some(8) }).write(&mut agent.main).unwrap();
    assert!(matches!(agent.next(), Seen::Event(MOVE, None)));
    assert!(matches!(ToDaemon::read(&mut agent.main).unwrap(), Some(ToDaemon::CursorAt { motion: Some(8), epoch: Some(1), .. })));
    ToAgent::Direct(FastToAgent::Click { button: Button::Left, probe: false, seq: 81 }).write(&mut agent.main).unwrap();
    assert!(matches!(ToDaemon::read(&mut agent.main).unwrap(), Some(ToDaemon::ClickReply { seq: 81, sample: None })));
    agent.stop();
}
