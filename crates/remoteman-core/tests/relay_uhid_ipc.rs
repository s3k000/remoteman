//! Unix-socket `SCM_RIGHTS` FD-leak, framing-corruption, and concurrent
//! `UhidRequester` integration tests for `remoteman_core::relay`.
#![cfg(unix)]

use std::io::IoSlice;
use std::mem::MaybeUninit;
use std::net::Shutdown;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Barrier, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use remoteman_core::host::{Accept, ClientInfo, HostHandler, Link};
use remoteman_core::relay::{
    MAX_UHID_FDS, ToAgent, ToDaemon, UHID_IPC, UhidRequester, recv_uhid_fds, run_agent,
    send_uhid_fds,
};
use remoteman_core::{Chroma, Codec, Display, Event, Mode};
use rustix::net::{self, SendAncillaryBuffer, SendAncillaryMessage};

/// Serialize FD-counting tests within this binary so sibling tests do not open
/// or close unrelated descriptors while `/dev/fd` or `/proc/self/fd` is sampled.
static FD_TEST_LOCK: Mutex<()> = Mutex::new(());

fn count_open_fds() -> usize {
    #[cfg(target_os = "linux")]
    const FD_DIR: &str = "/proc/self/fd";
    #[cfg(not(target_os = "linux"))]
    const FD_DIR: &str = "/dev/fd";

    std::fs::read_dir(FD_DIR)
        .expect("read process fd directory")
        .count()
}

fn open_dev_null() -> OwnedFd {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
        .expect("open /dev/null")
        .into()
}

fn send_raw_scm_rights(sock: &UnixStream, marker: &[u8], fds: &[OwnedFd]) {
    let rights: Vec<_> = fds.iter().map(AsFd::as_fd).collect();
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !rights.is_empty() {
        assert!(
            control.push(SendAncillaryMessage::ScmRights(&rights)),
            "cmsg buffer must fit {} FDs",
            rights.len()
        );
    }
    let n = rustix::io::retry_on_intr(|| {
        net::sendmsg(sock, &[IoSlice::new(marker)], &mut control, net::SendFlags::empty())
    })
    .expect("raw sendmsg");
    assert_eq!(n, marker.len());
}

#[test]
fn stress_200_uhid_scm_rights_transfers_without_fd_leak() {
    let _guard = FD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let (tx, rx) = UnixStream::pair().expect("unix stream pair");
    rx.set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set read timeout");

    // Warm up one transfer so any one-time lazy allocations/FDs are excluded from baseline.
    {
        let warmup: Vec<OwnedFd> = (0..MAX_UHID_FDS).map(|_| open_dev_null()).collect();
        send_uhid_fds(&tx, &warmup).expect("warmup send_uhid_fds");
        let got = recv_uhid_fds(&rx, MAX_UHID_FDS).expect("warmup recv_uhid_fds");
        assert_eq!(got.len(), MAX_UHID_FDS);
    }

    let baseline_fds = count_open_fds();

    for iter in 0..200usize {
        let fds: Vec<OwnedFd> = (0..MAX_UHID_FDS).map(|_| open_dev_null()).collect();
        send_uhid_fds(&tx, &fds)
            .unwrap_or_else(|e| panic!("iter {iter}: send_uhid_fds failed: {e}"));
        drop(fds);

        let received = recv_uhid_fds(&rx, MAX_UHID_FDS)
            .unwrap_or_else(|e| panic!("iter {iter}: recv_uhid_fds failed: {e}"));
        assert_eq!(received.len(), MAX_UHID_FDS);

        for fd in &received {
            let flags = rustix::io::fcntl_getfd(fd).expect("fcntl_getfd");
            assert!(
                flags.contains(rustix::io::FdFlags::CLOEXEC),
                "iter {iter}: received FD must have FD_CLOEXEC set"
            );
        }
        drop(received);
    }

    let after_fds = count_open_fds();
    let delta = after_fds.abs_diff(baseline_fds);
    assert!(
        delta <= 2,
        "FD leak detected after 200 3-FD SCM_RIGHTS transfers: baseline={baseline_fds}, after={after_fds}, delta={delta}"
    );
}

#[test]
fn scm_rights_framing_corruption_resistance() {
    let _guard = FD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let (mut tx, mut rx) = UnixStream::pair().expect("unix stream pair");
    rx.set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set read timeout");

    let baseline_fds = count_open_fds();

    // Repeat every corruption path multiple times to prove zero FD leaks on error paths.
    for _ in 0..10 {
        // 1. Wrong marker byte ('X' instead of 'U') with valid char-device FDs.
        {
            let fds = [open_dev_null(), open_dev_null()];
            send_raw_scm_rights(&tx, b"X", &fds);
            assert!(
                recv_uhid_fds(&rx, 2).is_err(),
                "wrong marker byte must be rejected"
            );
        }

        // 2. Wrong FD counts:
        //    - sent 2, expected 3
        {
            let two = [open_dev_null(), open_dev_null()];
            send_uhid_fds(&tx, &two).expect("send 2");
            assert!(
                recv_uhid_fds(&rx, 3).is_err(),
                "sent 2 expected 3 must be rejected"
            );
        }
        //    - sent 3, expected 2
        {
            let three = [open_dev_null(), open_dev_null(), open_dev_null()];
            send_uhid_fds(&tx, &three).expect("send 3");
            assert!(
                recv_uhid_fds(&rx, 2).is_err(),
                "sent 3 expected 2 must be rejected"
            );
        }
        //    - sent 0 FDs with marker 'U', expected 1
        {
            send_raw_scm_rights(&tx, b"U", &[]);
            assert!(
                recv_uhid_fds(&rx, 1).is_err(),
                "sent 0 FDs must be rejected"
            );
        }
        //    - expected 0 and expected 4 rejected on both sides
        assert!(send_uhid_fds(&tx, &[]).is_err());
        assert!(recv_uhid_fds(&rx, 0).is_err());
        assert!(recv_uhid_fds(&rx, 4).is_err());
        {
            let four = [
                open_dev_null(),
                open_dev_null(),
                open_dev_null(),
                open_dev_null(),
            ];
            assert!(send_uhid_fds(&tx, &four).is_err());
            // Raw sendmsg with 4 FDs exceeds MAX_UHID_FDS cmsg buffer (CTRUNC).
            send_raw_scm_rights(&tx, b"U", &four);
            assert!(
                recv_uhid_fds(&rx, 3).is_err(),
                "raw 4-FD SCM_RIGHTS must be rejected without leaking"
            );
        }

        // 3. Non-char-device FDs rejected:
        //    - Regular pipe end
        {
            let (pipe_r, _pipe_w) = std::io::pipe().expect("os pipe");
            let pipe_fd: OwnedFd = pipe_r.into();
            send_uhid_fds(&tx, &[pipe_fd]).expect("send pipe fd");
            assert!(
                recv_uhid_fds(&rx, 1).is_err(),
                "pipe FD must be rejected by recv_uhid_fds"
            );
        }
        //    - Unix socketpair end
        {
            let (sock_a, _sock_b) = UnixStream::pair().expect("socketpair");
            let sock_fd: OwnedFd = sock_a.into();
            send_uhid_fds(&tx, &[sock_fd]).expect("send socket fd");
            assert!(
                recv_uhid_fds(&rx, 1).is_err(),
                "Unix socket FD must be rejected by recv_uhid_fds"
            );
        }
        //    - Regular file mixed with valid char-device FDs (earlier validated FDs must also close!)
        {
            let tmp_fd: OwnedFd = tempfile::tempfile().expect("tempfile").into();
            let mixed = [open_dev_null(), tmp_fd, open_dev_null()];
            send_uhid_fds(&tx, &mixed).expect("send mixed fds");
            assert!(
                recv_uhid_fds(&rx, 3).is_err(),
                "mixed batch with regular file FD must be rejected"
            );
        }
    }

    let after_err_fds = count_open_fds();
    let err_delta = after_err_fds.abs_diff(baseline_fds);
    assert!(
        err_delta <= 2,
        "FD leak on SCM_RIGHTS rejection paths: baseline={baseline_fds}, after={after_err_fds}, delta={err_delta}"
    );

    // 4a. Direct wire interleaving: UhidGranted + SCM_RIGHTS pipelined immediately before
    //     Keyframe, Gaming(true), UhidDenied, Left decodes cleanly with zero framing desync.
    {
        let grant_fds = [open_dev_null(), open_dev_null(), open_dev_null()];
        ToAgent::UhidGranted {
            count: 3,
            roles: 0b111,
        }
        .write(&mut tx)
        .expect("write UhidGranted");
        send_uhid_fds(&tx, &grant_fds).expect("send grant_fds");
        drop(grant_fds);
        ToAgent::Keyframe.write(&mut tx).expect("write Keyframe");
        ToAgent::Gaming(true)
            .write(&mut tx)
            .expect("write Gaming(true)");
        ToAgent::UhidDenied {
            reason: "rate-limited".into(),
        }
        .write(&mut tx)
        .expect("write UhidDenied");
        ToAgent::Left.write(&mut tx).expect("write Left");

        assert!(matches!(
            ToAgent::read(&mut rx).expect("read UhidGranted"),
            Some(ToAgent::UhidGranted {
                count: 3,
                roles: 0b111
            })
        ));
        let got_fds = recv_uhid_fds(&rx, 3).expect("recv 3 fds");
        assert_eq!(got_fds.len(), 3);
        drop(got_fds);

        assert!(matches!(
            ToAgent::read(&mut rx).expect("read Keyframe"),
            Some(ToAgent::Keyframe)
        ));
        assert!(matches!(
            ToAgent::read(&mut rx).expect("read Gaming"),
            Some(ToAgent::Gaming(true))
        ));
        assert!(matches!(
            ToAgent::read(&mut rx).expect("read UhidDenied"),
            Some(ToAgent::UhidDenied { reason }) if reason == "rate-limited"
        ));
        assert!(matches!(
            ToAgent::read(&mut rx).expect("read Left"),
            Some(ToAgent::Left)
        ));
    }

    // 4b. End-to-end through `run_agent`: interleaved UhidGranted + SCM_RIGHTS followed
    //     immediately by Keyframe, Gaming(true), UhidDenied, Left reaches HostHandler in order.
    {
        struct InterleaveAgent {
            events: mpsc::Sender<String>,
        }
        impl HostHandler for InterleaveAgent {
            fn connected(&mut self, client: &ClientInfo, _link: Link) -> Result<Accept, String> {
                Ok(Accept {
                    mode: Mode {
                        codec: Codec::Hevc,
                        chroma: Chroma::C420,
                        depth: 8,
                    },
                    width: client.display.width,
                    height: client.display.height,
                    refresh: 60,
                    colour: "bt709".into(),
                    sdr_white: 0,
                    peak: 0,
                })
            }
            fn keyframe(&mut self) {
                let _ = self.events.send("keyframe".into());
            }
            fn gaming(&mut self, on: bool) {
                let _ = self.events.send(format!("gaming:{on}"));
            }
            fn input(&mut self, _: Event) {}
            fn left(&mut self) {
                let _ = self.events.send("left".into());
            }
            fn uhid_granted(&mut self, roles: u8, fds: Vec<OwnedFd>) {
                let _ = self.events.send(format!("granted:{roles}:{}", fds.len()));
            }
            fn uhid_denied(&mut self, reason: String) {
                let _ = self.events.send(format!("denied:{reason}"));
            }
        }

        let (agent_sock, mut daemon) = UnixStream::pair().expect("agent/daemon pair");
        daemon
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("daemon read timeout");
        let (ev_tx, ev_rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            run_agent(
                agent_sock,
                vec!["input".into()],
                InterleaveAgent { events: ev_tx },
            )
        });

        let hello = ToDaemon::read(&mut daemon).expect("read Hello");
        assert!(matches!(
            hello,
            Some(ToDaemon::Hello { ref features }) if features.iter().any(|f| f == UHID_IPC)
        ));

        let display = Display {
            width: 640,
            height: 480,
            scale: 1.0,
            refresh: 60,
            placement: Default::default(),
            hdr: false,
            headroom: 0.0,
        };
        let info = ClientInfo {
            name: "interleave".into(),
            fingerprint: "fp".into(),
            display,
            decoders: vec![],
            cursor: false,
            unlock: None,
            attach_only: false,
            logged_in_here: false,
            frame_clock_us: None,
        };
        ToAgent::Client {
            info,
            elapsed_us: 0,
        }
        .write(&mut daemon)
        .expect("write Client");
        assert!(matches!(
            ToDaemon::read(&mut daemon).expect("read Accepted"),
            Some(ToDaemon::Accepted(_))
        ));

        let fds = [open_dev_null(), open_dev_null(), open_dev_null()];
        ToAgent::UhidGranted {
            count: 3,
            roles: 0b111,
        }
        .write(&mut daemon)
        .expect("write UhidGranted");
        send_uhid_fds(&daemon, &fds).expect("send fds");
        drop(fds);
        ToAgent::Keyframe
            .write(&mut daemon)
            .expect("write Keyframe");
        ToAgent::Gaming(true)
            .write(&mut daemon)
            .expect("write Gaming(true)");
        ToAgent::UhidDenied {
            reason: "denied-after-grant".into(),
        }
        .write(&mut daemon)
        .expect("write UhidDenied");
        ToAgent::Left.write(&mut daemon).expect("write Left");

        let wait = Duration::from_secs(3);
        assert_eq!(ev_rx.recv_timeout(wait).unwrap(), "granted:7:3");
        assert_eq!(ev_rx.recv_timeout(wait).unwrap(), "keyframe");
        assert_eq!(ev_rx.recv_timeout(wait).unwrap(), "gaming:true");
        assert_eq!(ev_rx.recv_timeout(wait).unwrap(), "denied:denied-after-grant");
        assert_eq!(ev_rx.recv_timeout(wait).unwrap(), "left");

        daemon.shutdown(Shutdown::Write).expect("shutdown write");
        while let Ok(Some(_)) = ToDaemon::read(&mut daemon) {}
        handle.join().expect("agent thread").expect("run_agent ok");
    }
}

#[test]
fn uhid_requester_concurrent_requests_stay_framed() {
    let _guard = FD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    const THREADS: usize = 8;
    const REQS_PER_THREAD: usize = 100;
    const CONTROL_MSGS: usize = 50;

    let (tx, mut rx) = UnixStream::pair().expect("unix stream pair");
    rx.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");

    let shared_writer = Arc::new(Mutex::new(tx));
    let requester = UhidRequester::new(Arc::clone(&shared_writer));
    assert!(!requester.is_supported());
    requester.set_supported(true);
    assert!(requester.is_supported());
    let start_barrier = Arc::new(Barrier::new(THREADS + 1));

    let mut expected_roles = [0usize; 256];
    let mut handles = Vec::with_capacity(THREADS + 1);

    for tid in 0..THREADS {
        let req = requester.clone();
        let barrier = Arc::clone(&start_barrier);
        for i in 0..REQS_PER_THREAD {
            let role_val = (((tid as u8) & 0x0F) << 4) | ((i as u8) & 0x0F);
            expected_roles[role_val as usize] += 1;
        }
        handles.push(thread::spawn(move || {
            barrier.wait();
            for i in 0..REQS_PER_THREAD {
                let role_val = (((tid as u8) & 0x0F) << 4) | ((i as u8) & 0x0F);
                req.request(role_val)
                    .unwrap_or_else(|e| panic!("thread {tid} iter {i}: request failed: {e}"));
            }
        }));
    }

    // Also interleave multi-byte Control messages on the same shared writer mutex to prove
    // records from different message types never tear or corrupt framing.
    {
        let writer = Arc::clone(&shared_writer);
        let barrier = Arc::clone(&start_barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for i in 0..CONTROL_MSGS {
                let payload = format!("concurrent-control-record-{i:04}-{}", "x".repeat(64));
                ToDaemon::Control(payload)
                    .write(&mut *writer.lock().unwrap())
                    .expect("write concurrent control message");
            }
        }));
    }

    // Drop our local clones so EOF arrives once all worker threads finish.
    drop(requester);
    drop(shared_writer);

    let mut received_roles = [0usize; 256];
    let mut uhid_count = 0usize;
    let mut control_count = 0usize;

    while let Some(msg) = ToDaemon::read(&mut rx).expect("read framed ToDaemon message") {
        match msg {
            ToDaemon::RequestUhid { roles } => {
                received_roles[roles as usize] += 1;
                uhid_count += 1;
            }
            ToDaemon::Control(text) => {
                assert!(
                    text.starts_with("concurrent-control-record-"),
                    "corrupted control payload: {text:?}"
                );
                control_count += 1;
            }
            _ => panic!("unexpected ToDaemon variant during concurrent UhidRequester test"),
        }
    }

    for h in handles {
        h.join().expect("worker thread must succeed");
    }

    assert_eq!(uhid_count, THREADS * REQS_PER_THREAD);
    assert_eq!(control_count, CONTROL_MSGS);
    assert_eq!(received_roles, expected_roles);
}
