//! `remoteman-agent`: the Linux host's part inside a GNOME session.
//!
//!     remoteman-agent [--listen ADDR:PORT] [--pair] [--state DIR] [--bitrate MBIT] [--input-backend auto|uhid|uhid-full|eis]
//!     remoteman-agent --daemon [--socket PATH] [--bitrate MBIT] [--input-backend auto|uhid|uhid-full|eis]
//!
//! While a device has the sound on, its speaker is the desktop's output, and the output chosen
//! before comes back afterwards; `--keep-output` leaves the output alone.
//!
//! `--allow files,clipboard`: paired devices may put files into this user's Downloads folder,
//! and share the clipboard both ways. Both are off unless said: any paired device could
//! otherwise write here, or read whatever is copied.
//!
//! By itself it listens and serves one client at a time (a new one takes over); `--pair` lets
//! one unknown device in and remembers it. With `--daemon` it listens for nothing: it attaches
//! to `remotemand`, which owns the port and the trust list and hands it clients.

mod control;
mod gamepad;
mod gpu;
mod input_timing;
mod pam;
mod pipeline;
mod session;
mod uhid_router;
mod volume;

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result};
use remoteman_core::host::{Host, HostOptions};

fn state_dir() -> PathBuf {
    std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("remoteman")
}

fn main() -> Result<()> {
    let level = if std::env::var_os("REMOTEMAN_DEBUG").is_some() { tracing::Level::DEBUG } else { tracing::Level::INFO };
    tracing_subscriber::fmt().with_max_level(level).init();
    let mut listen: SocketAddr = format!("0.0.0.0:{}", remoteman_core::PORT).parse()?;
    let (mut pair, mut state, mut bitrate, mut drop_one_in) = (false, state_dir(), 150u32, None::<u32>);
    let (mut daemon, mut socket) = (false, None::<PathBuf>);
    let (mut advertise, mut advertise_as) = (None::<bool>, None::<String>);
    let mut refs = None::<(u32, u32)>;
    let allowed = session::Allowed::default();
    let (mut allow_files, mut allow_clipboard) = (false, false);
    let mut control_at = None::<PathBuf>;
    let mut take_output = true;
    let mut input_backend_cli = None::<remoteman_uhid::InputBackendMode>;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut value = || args.next().with_context(|| format!("{a} needs a value"));
        match a.as_str() {
            "--listen" => listen = value()?.parse().context("--listen ADDR:PORT")?,
            "--state" => state = value()?.into(),
            "--bitrate" => bitrate = value()?.parse().context("--bitrate in Mbit/s")?,
            "--pair" => pair = true,
            "--daemon" => daemon = true,
            // The device's speaker appears on the desktop but isn't made the output: what
            // plays goes on playing here unless a program is pointed at it. (And for tests,
            // which must leave the real desktop's sound alone.)
            "--keep-output" => take_output = false,
            "--allow" => {
                for what in value()?.split(',') {
                    match what.trim() {
                        "files" => allow_files = true,
                        "clipboard" => allow_clipboard = true,
                        other => anyhow::bail!("--allow {other}: files, clipboard"),
                    }
                }
            }
            // For tests: how many recent and long-term frames the encoder keeps, as "4+2".
            "--test-refs" => {
                let v = value()?;
                let (s, l) = v.split_once('+').context("--test-refs RECENT+LONGTERM")?;
                refs = Some((s.parse()?, l.parse()?));
            }
            "--socket" => socket = Some(value()?.into()),
            // Where the host's owner asks how things stand and changes them (see control.rs).
            // Not a host at all: lock the session if a host left it unlocked for a device.
            "--lock-if-left-unlocked" => {
                session::lock_if_left_unlocked();
                return Ok(());
            }
            "--control" => control_at = Some(value()?.into()),
            // Tell the local network this host is here (or don't), whatever it listens on.
            "--advertise" => advertise = Some(true),
            "--no-advertise" => advertise = Some(false),
            "--advertise-as" => advertise_as = Some(value()?),
            "--input-backend" => {
                let v = value()?;
                input_backend_cli = Some(
                    remoteman_uhid::InputBackendMode::parse(&v)
                        .context("--input-backend auto|uhid|uhid-full|eis")?,
                );
            }
            // For tests: lose one video packet in this many.
            "--test-drop-one-in" => drop_one_in = Some(value()?.parse().context("--test-drop-one-in N")?),
            other => anyhow::bail!("unknown option {other}"),
        }
    }
    // What the owner switched on earlier (from the host's window) holds until switched off;
    // `--allow` adds to it for this run.
    let saved = control::Saved::load(&state);
    allowed.files.store(allow_files || saved.files, std::sync::atomic::Ordering::Relaxed);
    allowed.clipboard.store(allow_clipboard || saved.clipboard, std::sync::atomic::Ordering::Relaxed);
    allowed.unlock.store(saved.unlock, std::sync::atomic::Ordering::Relaxed);
    let env_input_backend = if input_backend_cli.is_none() {
        match std::env::var("RM_INPUT_BACKEND") {
            Ok(v) => Some(v),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                tracing::warn!("invalid RM_INPUT_BACKEND (non-UTF-8); expected auto|uhid|uhid-full|eis, falling back");
                None
            }
        }
    } else {
        None
    };
    let input_backend = control::resolve_input_backend(
        input_backend_cli,
        env_input_backend.as_deref(),
        Some(saved.input_backend),
    );
    allowed.set_input_backend_mode(input_backend);
    allowed.input_status.set_requested(input_backend);
    tracing::debug!(input_backend = %allowed.input_backend_mode(), "configured input backend mode");
    gpu::set_choice(saved.graphics == "integrated");
    let features = control::features(&allowed);
    if daemon {
        // Explicit --socket stays fixed; otherwise prefer the system daemon socket whenever it
        // appears (recovers from boot races where the user agent starts before remotemand).
        let resolve_socket = || {
            socket.clone().unwrap_or_else(|| {
                let system = remoteman_core::relay::socket_path(true);
                if system.exists() { system } else { remoteman_core::relay::socket_path(false) }
            })
        };
        let initial_socket = resolve_socket();
        // The owner's programs ask this agent how things stand, as they ask the standalone
        // host; what is the daemon's to say is asked of the daemon.
        let control_at = control_at.clone().unwrap_or_else(|| control::default_path(remoteman_core::PORT));
        control::serve(&control_at, control::Behind::Daemon(initial_socket), allowed.clone(), state.clone());
        // Catch SIGTERM / SIGINT so systemd stop/upgrade tears down the active session cleanly
        // (restoring disabled physical monitors on Hyprland and the PipeWire default sink).
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let active_stream: std::sync::Arc<std::sync::Mutex<Option<std::os::unix::net::UnixStream>>> = std::sync::Arc::default();
        {
            let stop = stop.clone();
            let active_stream = active_stream.clone();
            std::thread::Builder::new().name("signal".into()).spawn(move || {
                if let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    rt.block_on(async {
                        if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                            tokio::select! {
                                _ = tokio::signal::ctrl_c() => {}
                                _ = term.recv() => {}
                            }
                        } else {
                            let _ = tokio::signal::ctrl_c().await;
                        }
                    });
                }
                stop.store(true, std::sync::atomic::Ordering::SeqCst);
                if let Some(s) = active_stream.lock().unwrap().take() {
                    let _ = s.shutdown(std::net::Shutdown::Both);
                }
            })?;
        }
        // The daemon may start after us, or be restarted: keep trying until signalled to stop.
        let mut said = false;
        while !stop.load(std::sync::atomic::Ordering::SeqCst) {
            let current_socket = resolve_socket();
            match std::os::unix::net::UnixStream::connect(&current_socket) {
                Ok(stream) => {
                    tracing::info!("attached to the daemon at {}", current_socket.display());
                    said = false;
                    if let Ok(dup) = stream.try_clone() {
                        *active_stream.lock().unwrap() = Some(dup);
                    }
                    if stop.load(std::sync::atomic::Ordering::SeqCst) {
                        let _ = stream.shutdown(std::net::Shutdown::Both);
                        break;
                    }
                    if let Err(e) = remoteman_core::relay::run_agent(stream, features.clone(), session::Agent::new(bitrate * 1_000_000, refs, allowed.clone(), take_output)?) {
                        if !stop.load(std::sync::atomic::Ordering::SeqCst) {
                            tracing::warn!("{e:#}");
                        }
                    }
                    active_stream.lock().unwrap().take();
                    if stop.load(std::sync::atomic::Ordering::SeqCst) {
                        break;
                    }
                    tracing::info!("the daemon went away");
                }
                Err(e) if !said => {
                    tracing::info!("no daemon at {} yet ({e}); waiting for it", current_socket.display());
                    said = true;
                }
                Err(_) => {}
            }
            for _ in 0..20 {
                if stop.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
        let _ = std::fs::remove_file(&control_at);
        return Ok(());
    }
    let name = std::fs::read_to_string("/etc/hostname").map(|s| s.trim().to_owned()).unwrap_or_else(|_| "linux".into());
    let said_name = advertise_as.unwrap_or_else(|| name.clone());
    let options = HostOptions {
        listen,
        state,
        name,
        os: "linux".into(),
        features,
        pair,
        input_mode: remoteman_core::InputMode::Clicks,
        test_drop_one_in: drop_one_in,
        wan_relay: None,
    };
    let state_dir = options.state.clone();
    let host = std::sync::Arc::new(Host::start(options, session::Agent::new(bitrate * 1_000_000, refs, allowed.clone(), take_output)?)?);
    tracing::info!("listening on {}; this host's fingerprint is {}", host.address, host.fingerprint);
    let control_at = control_at.unwrap_or_else(|| control::default_path(host.address.port()));
    control::serve(&control_at, control::Behind::Own(std::sync::Arc::downgrade(&host)), allowed, state_dir);
    if pair {
        tracing::info!("pairing: the next unknown device to connect will be trusted");
    }
    // Viewers on this network find a host that can be reached from it; one that listens on
    // this computer alone (a test's) keeps to itself unless told otherwise.
    let _advert = if advertise.unwrap_or(!listen.ip().is_loopback()) {
        match remoteman_desktop::advertise::Advert::start(&said_name, host.address.port(), remoteman_desktop::advertise::records(&host.fingerprint, "linux")) {
            Ok(advert) => {
                tracing::info!(name = said_name, "viewers on this network can find this host");
                Some(advert)
            }
            Err(e) => {
                tracing::warn!("this host isn't advertised on the network (viewers need its address): {e:#}");
                None
            }
        }
    } else {
        None
    };

    // Until Ctrl-C or a request to stop.
    let wait = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    wait.block_on(async {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
        anyhow::Ok(())
    })?;
    let _ = std::fs::remove_file(&control_at);
    // A control request may hold the host for a moment.
    let mut host = host;
    let host = loop {
        match std::sync::Arc::try_unwrap(host) {
            Ok(host) => break host,
            Err(held) => {
                host = held;
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    };
    host.stop();
    Ok(())
}
