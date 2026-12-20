//! UHID device I/O channels (`LinuxUhidChannel` on Linux and `MockUhidChannel` everywhere)
//! plus the shared kernel control-event state machine.

use std::fmt;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
use std::sync::{Condvar, Mutex};
#[cfg(target_os = "linux")]
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

use crate::types::{DeviceRole, DeviceSpec, Error, UhidChannel, WHEEL_HI_RES_MULTIPLIER};
use crate::uapi::{
    DecodedEvent, UHID_DATA_MAX, UHID_FEATURE_REPORT, UHID_OUTPUT_REPORT, decode_event,
    encode_get_report_reply, encode_set_report_reply,
};
#[cfg(target_os = "linux")]
use crate::uapi::{UHID_EVENT_SIZE, encode_create2, encode_destroy, encode_input2};

/// HID Feature Report ID for the mouse high-resolution wheel multiplier.
///
/// Bit 0 enables the vertical wheel multiplier (`1` -> `120`), and bit 1 enables
/// the horizontal pan multiplier (`1` -> `120`).
pub const MOUSE_FEATURE_RES_MULT_ID: u8 = 2;

const MOUSE_RES_MULT_VERT_BIT: u8 = 0x01;
const MOUSE_RES_MULT_HORIZ_BIT: u8 = 0x02;
const MOUSE_RES_MULT_BITS: u8 = MOUSE_RES_MULT_VERT_BIT | MOUSE_RES_MULT_HORIZ_BIT;
const KEYBOARD_LED_REPORT_ID: u8 = 1;
const ERRNO_EINVAL: u16 = 22;

#[cfg(target_os = "linux")]
const CONTROL_WRITE_RETRY_TIMEOUT: Duration = Duration::from_millis(10);
#[cfg(target_os = "linux")]
const CONTROL_WRITE_RETRY_INTERVAL: Duration = Duration::from_millis(1);
#[cfg(target_os = "linux")]
const START_WAIT_TIMEOUT: Duration = Duration::from_millis(500);
#[cfg(target_os = "linux")]
const INLINE_INPUT_REPORT_MAX: usize = 64;

struct ControlState {
    role: DeviceRole,
    started: AtomicBool,
    open_count: AtomicU32,
    alive: AtomicBool,
    destroyed: AtomicBool,
    res_mult_flags: AtomicU8,
    resolution_multiplier: AtomicU8,
    horizontal_resolution_multiplier: AtomicU8,
    led_state: AtomicU8,
    start_wait: (Mutex<bool>, Condvar),
}

impl ControlState {
    fn new(role: DeviceRole) -> Self {
        Self {
            role,
            started: AtomicBool::new(false),
            open_count: AtomicU32::new(0),
            alive: AtomicBool::new(true),
            destroyed: AtomicBool::new(false),
            res_mult_flags: AtomicU8::new(0),
            resolution_multiplier: AtomicU8::new(1),
            horizontal_resolution_multiplier: AtomicU8::new(1),
            led_state: AtomicU8::new(0),
            start_wait: (Mutex::new(false), Condvar::new()),
        }
    }

    fn mark_started(&self, started: bool) {
        self.started.store(started, Ordering::Release);
        let mut guard = self.start_wait.0.lock().unwrap_or_else(|e| e.into_inner());
        *guard = started;
        if started {
            self.start_wait.1.notify_all();
        }
    }

    #[cfg(target_os = "linux")]
    fn notify_start_waiters(&self) {
        let _guard = self.start_wait.0.lock().unwrap_or_else(|e| e.into_inner());
        self.start_wait.1.notify_all();
    }

    #[cfg(target_os = "linux")]
    fn wait_for_start(&self, timeout: Duration) {
        let (lock, cv) = &self.start_wait;
        let deadline = Instant::now() + timeout;
        let mut started = lock.lock().unwrap_or_else(|e| e.into_inner());
        while !*started && self.alive.load(Ordering::Acquire) {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (guard, res) = cv
                .wait_timeout(started, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            started = guard;
            if res.timed_out() {
                break;
            }
        }
    }
}

fn extract_keyboard_leds(rnum: Option<u8>, data: &[u8]) -> Option<u8> {
    if data.is_empty() {
        return None;
    }
    let expected_id = match rnum {
        Some(0) => None,
        Some(id) => Some(id),
        None => Some(KEYBOARD_LED_REPORT_ID),
    };
    if data.len() >= 2 && expected_id == Some(data[0]) {
        Some(data[1])
    } else {
        Some(data[0])
    }
}

/// Process a raw kernel `struct uhid_event`, updating `state` and returning any
/// required reply event bytes (`UHID_GET_REPORT_REPLY` or `UHID_SET_REPORT_REPLY`).
fn handle_kernel_event(state: &ControlState, raw: &[u8]) -> Option<Vec<u8>> {
    let ev = decode_event(raw)?;
    match ev {
        DecodedEvent::Start { dev_flags } => {
            state.mark_started(true);
            tracing::debug!(role = ?state.role, dev_flags, "uhid device started");
            None
        }
        DecodedEvent::Stop => {
            state.mark_started(false);
            state.open_count.store(0, Ordering::Release);
            tracing::debug!(role = ?state.role, "uhid device stopped");
            None
        }
        DecodedEvent::Open => {
            let prev = state.open_count.fetch_add(1, Ordering::AcqRel);
            tracing::debug!(
                role = ?state.role,
                open_count = prev.saturating_add(1),
                "uhid device opened"
            );
            None
        }
        DecodedEvent::Close => {
            let mut cur = state.open_count.load(Ordering::Acquire);
            while cur > 0 {
                match state.open_count.compare_exchange_weak(
                    cur,
                    cur - 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        cur -= 1;
                        break;
                    }
                    Err(next) => cur = next,
                }
            }
            tracing::debug!(
                role = ?state.role,
                open_count = cur,
                "uhid device closed"
            );
            None
        }
        DecodedEvent::Output { rtype, data } => {
            if state.role == DeviceRole::Keyboard
                && rtype == UHID_OUTPUT_REPORT
                && let Some(leds) = extract_keyboard_leds(None, &data)
            {
                state.led_state.store(leds, Ordering::Release);
                tracing::debug!(leds, "uhid keyboard LED state updated via UHID_OUTPUT");
            }
            None
        }
        DecodedEvent::GetReport { id, rnum, rtype } => {
            if state.role == DeviceRole::Mouse
                && rtype == UHID_FEATURE_REPORT
                && rnum == MOUSE_FEATURE_RES_MULT_ID
            {
                let flags = state.res_mult_flags.load(Ordering::Acquire);
                let payload = [MOUSE_FEATURE_RES_MULT_ID, flags];
                tracing::debug!(
                    id,
                    rnum,
                    flags,
                    "uhid GET_REPORT replying with mouse resolution multiplier"
                );
                encode_get_report_reply(id, 0, &payload).ok()
            } else {
                tracing::debug!(
                    role = ?state.role,
                    id,
                    rnum,
                    rtype,
                    "uhid GET_REPORT unsupported; replying EINVAL"
                );
                encode_get_report_reply(id, ERRNO_EINVAL, &[]).ok()
            }
        }
        DecodedEvent::SetReport {
            id,
            rnum,
            rtype,
            data,
        } => {
            if state.role == DeviceRole::Mouse
                && rtype == UHID_FEATURE_REPORT
                && rnum == MOUSE_FEATURE_RES_MULT_ID
            {
                let flags = if data.len() >= 2 && data[0] == rnum {
                    Some(data[1])
                } else if !data.is_empty() {
                    Some(data[0])
                } else {
                    None
                };
                if let Some(flags) = flags {
                    state.res_mult_flags.store(flags, Ordering::Release);
                    let v_mult = if flags & MOUSE_RES_MULT_VERT_BIT != 0 {
                        WHEEL_HI_RES_MULTIPLIER
                    } else {
                        1
                    };
                    let h_mult = if flags & MOUSE_RES_MULT_HORIZ_BIT != 0 {
                        WHEEL_HI_RES_MULTIPLIER
                    } else {
                        1
                    };
                    state.resolution_multiplier.store(v_mult, Ordering::Release);
                    state
                        .horizontal_resolution_multiplier
                        .store(h_mult, Ordering::Release);
                    tracing::debug!(
                        id,
                        flags,
                        v_mult,
                        h_mult,
                        "uhid mouse resolution multipliers updated via UHID_SET_REPORT"
                    );
                    Some(encode_set_report_reply(id, 0).to_vec())
                } else {
                    Some(encode_set_report_reply(id, ERRNO_EINVAL).to_vec())
                }
            } else if state.role == DeviceRole::Keyboard
                && rtype == UHID_OUTPUT_REPORT
                && (rnum == 0 || rnum == KEYBOARD_LED_REPORT_ID)
            {
                if let Some(leds) = extract_keyboard_leds(Some(rnum), &data) {
                    state.led_state.store(leds, Ordering::Release);
                    tracing::debug!(
                        id,
                        leds,
                        "uhid keyboard LED state updated via UHID_SET_REPORT"
                    );
                    Some(encode_set_report_reply(id, 0).to_vec())
                } else {
                    Some(encode_set_report_reply(id, ERRNO_EINVAL).to_vec())
                }
            } else {
                tracing::debug!(
                    role = ?state.role,
                    id,
                    rnum,
                    rtype,
                    "uhid SET_REPORT unsupported; replying EINVAL"
                );
                Some(encode_set_report_reply(id, ERRNO_EINVAL).to_vec())
            }
        }
        DecodedEvent::Unknown(ev_type) => {
            tracing::debug!(role = ?state.role, ev_type, "ignoring unknown UHID event");
            None
        }
    }
}

#[cfg(target_os = "linux")]
fn last_io_err(context: &'static str) -> Error {
    Error::Io {
        code: std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO),
        context,
    }
}

#[cfg(target_os = "linux")]
fn ensure_nonblocking(raw_fd: RawFd) -> Result<(), Error> {
    // SAFETY: `F_GETFL` reads descriptor status flags on a valid open fd.
    let flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(last_io_err("fcntl(F_GETFL) on /dev/uhid"));
    }
    if flags & libc::O_NONBLOCK == 0 {
        // SAFETY: `F_SETFL` sets descriptor status flags with a `c_int` argument.
        if unsafe { libc::fcntl(raw_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(last_io_err("fcntl(F_SETFL, O_NONBLOCK) on /dev/uhid"));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn signal_eventfd(wake_fd: RawFd) {
    let val: u64 = 1;
    loop {
        // SAFETY: writing an 8-byte `u64` increment to a valid eventfd.
        let n = unsafe { libc::write(wake_fd, (&val as *const u64).cast(), size_of::<u64>()) };
        if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break;
    }
}

// Linux `drivers/hid/uhid.c` `uhid_char_write()` serializes every `write(2)`
// atomically under `mutex_lock_interruptible(&uhid->devlock)`, so concurrent
// `UHID_INPUT2` and control-reply writes need no userspace mutex.
#[cfg(target_os = "linux")]
fn write_event_once(raw_fd: RawFd, data: &[u8], context: &'static str) -> Result<(), Error> {
    loop {
        // SAFETY: `raw_fd` is kept open by `Arc<OwnedFd>` and `data` is a readable byte slice.
        let n = unsafe { libc::write(raw_fd, data.as_ptr().cast(), data.len()) };
        if n >= 0 {
            if n as usize != data.len() {
                return Err(Error::Io {
                    code: libc::EIO,
                    context,
                });
            }
            return Ok(());
        }
        let code = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        if code == libc::EINTR {
            continue;
        }
        return Err(Error::Io { code, context });
    }
}

#[cfg(target_os = "linux")]
fn write_event_with_retry(
    raw_fd: RawFd,
    data: &[u8],
    timeout: Duration,
    context: &'static str,
) -> Result<(), Error> {
    let deadline = Instant::now() + timeout;
    loop {
        // SAFETY: `raw_fd` is kept open by `Arc<OwnedFd>` and `data` is a readable byte slice.
        let n = unsafe { libc::write(raw_fd, data.as_ptr().cast(), data.len()) };
        if n >= 0 {
            if n as usize != data.len() {
                return Err(Error::Io {
                    code: libc::EIO,
                    context,
                });
            }
            return Ok(());
        }
        let code = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        if code == libc::EINTR {
            continue;
        }
        if code == libc::EAGAIN || code == libc::EWOULDBLOCK {
            let now = Instant::now();
            if now >= deadline {
                return Err(Error::Io { code, context });
            }
            // Linux `uhid_char_poll()` never sets `EPOLLOUT`, so retry via a
            // short bounded sleep instead of `poll(POLLOUT)`.
            std::thread::sleep((deadline - now).min(CONTROL_WRITE_RETRY_INTERVAL));
            continue;
        }
        return Err(Error::Io { code, context });
    }
}

#[cfg(target_os = "linux")]
fn control_loop(fd: Arc<OwnedFd>, wake_fd: Arc<OwnedFd>, state: Arc<ControlState>) {
    let mut buf = vec![0u8; UHID_EVENT_SIZE];

    while !state.destroyed.load(Ordering::Acquire) {
        let mut fds = [
            libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake_fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];

        // SAFETY: `fds` contains two valid open descriptors for the lifetime of this thread.
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if rc < 0 {
            let code = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if code == libc::EINTR {
                continue;
            }
            tracing::warn!(role = ?state.role, code, "uhid control poll failed");
            break;
        }
        if rc == 0 {
            continue;
        }

        if fds[1].revents != 0 {
            if state.destroyed.load(Ordering::Acquire) {
                break;
            }
            let mut counter: u64 = 0;
            // SAFETY: draining an 8-byte counter from a non-blocking eventfd.
            let _ = unsafe {
                libc::read(
                    wake_fd.as_raw_fd(),
                    (&mut counter as *mut u64).cast(),
                    size_of::<u64>(),
                )
            };
        }

        if fds[0].revents & (libc::POLLIN | libc::POLLRDNORM) != 0 {
            let mut fatal = false;
            loop {
                if state.destroyed.load(Ordering::Acquire) {
                    break;
                }
                // SAFETY: reading into `buf` of length `UHID_EVENT_SIZE` from a non-blocking fd.
                let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 {
                    let code = std::io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(libc::EIO);
                    if code == libc::EINTR {
                        continue;
                    }
                    if code == libc::EAGAIN || code == libc::EWOULDBLOCK {
                        break;
                    }
                    tracing::warn!(role = ?state.role, code, "uhid control read failed");
                    fatal = true;
                    break;
                }
                if n == 0 {
                    tracing::debug!(role = ?state.role, "uhid control fd reached EOF");
                    fatal = true;
                    break;
                }

                if let Some(reply) = handle_kernel_event(&state, &buf[..n as usize])
                    && let Err(err) = write_event_with_retry(
                        fd.as_raw_fd(),
                        &reply,
                        CONTROL_WRITE_RETRY_TIMEOUT,
                        "write UHID control reply",
                    )
                {
                    if state.destroyed.load(Ordering::Acquire) {
                        break;
                    }
                    tracing::warn!(role = ?state.role, %err, "uhid control reply write failed");
                    if let Error::Io { code, .. } = err
                        && code != libc::EAGAIN
                        && code != libc::EWOULDBLOCK
                    {
                        fatal = true;
                        break;
                    }
                }
            }
            if fatal {
                break;
            }
        }

        if fds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            tracing::debug!(
                role = ?state.role,
                revents = fds[0].revents,
                "uhid control fd hangup or error"
            );
            break;
        }
    }

    state.alive.store(false, Ordering::Release);
    state.notify_start_waiters();
}

/// Real Linux `/dev/uhid` channel backed by a non-blocking file descriptor and a
/// dedicated background control-event reader thread.
#[cfg(target_os = "linux")]
pub struct LinuxUhidChannel {
    fd: Arc<OwnedFd>,
    wake_fd: Arc<OwnedFd>,
    state: Arc<ControlState>,
    uniq: String,
    ctl_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

#[cfg(target_os = "linux")]
impl LinuxUhidChannel {
    /// Wrap an already-open `/dev/uhid` descriptor (for example received via `SCM_RIGHTS`),
    /// start the control reader thread, and register the device with `UHID_CREATE2`.
    pub fn from_fd(fd: OwnedFd, spec: &DeviceSpec) -> Result<Self, Error> {
        let create_pkt = encode_create2(spec)?;
        ensure_nonblocking(fd.as_raw_fd())?;

        // SAFETY: `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` creates a standalone wakeup fd.
        let wake_raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if wake_raw < 0 {
            return Err(last_io_err("eventfd"));
        }
        // SAFETY: `wake_raw` is a newly created valid descriptor.
        let wake_fd = Arc::new(unsafe { OwnedFd::from_raw_fd(wake_raw) });
        let fd = Arc::new(fd);
        let state = Arc::new(ControlState::new(spec.role));

        let role_tag = match spec.role {
            DeviceRole::Mouse => "mouse",
            DeviceRole::Keyboard => "kbd",
            DeviceRole::AbsPointer => "abs",
        };
        let ctl_fd = Arc::clone(&fd);
        let ctl_wake = Arc::clone(&wake_fd);
        let ctl_state = Arc::clone(&state);

        // Spawn the reader thread BEFORE writing `UHID_CREATE2` so any probe-time
        // `UHID_GET_REPORT`/`UHID_SET_REPORT` from `hid-core` is answered immediately.
        let handle = std::thread::Builder::new()
            .name(format!("uhid-ctl-{role_tag}"))
            .spawn(move || control_loop(ctl_fd, ctl_wake, ctl_state))
            .map_err(|e| Error::Io {
                code: e.raw_os_error().unwrap_or(libc::EAGAIN),
                context: "spawn uhid control thread",
            })?;

        if let Err(err) = write_event_with_retry(
            fd.as_raw_fd(),
            &create_pkt,
            CONTROL_WRITE_RETRY_TIMEOUT,
            "write UHID_CREATE2",
        ) {
            state.destroyed.store(true, Ordering::Release);
            state.alive.store(false, Ordering::Release);
            signal_eventfd(wake_fd.as_raw_fd());
            let _ = handle.join();
            return Err(err);
        }

        state.wait_for_start(START_WAIT_TIMEOUT);

        let channel = Self {
            fd,
            wake_fd,
            state,
            uniq: spec.uniq.clone(),
            ctl_thread: Mutex::new(Some(handle)),
        };

        if !(channel.is_alive() && channel.is_started()) {
            tracing::warn!(
                role = ?spec.role,
                alive = channel.is_alive(),
                started = channel.is_started(),
                "uhid device did not reach started+alive state after UHID_CREATE2"
            );
            let _ = channel.destroy();
            if let Some(ctl) = channel
                .ctl_thread
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                let _ = ctl.join();
            }
            return Err(Error::ChannelDisconnected);
        }

        Ok(channel)
    }

    /// Open `/dev/uhid` directly with `O_RDWR | O_NONBLOCK | O_CLOEXEC` and create the device.
    pub fn open_direct(spec: &DeviceSpec) -> Result<Self, Error> {
        let path = c"/dev/uhid";
        let raw = loop {
            // SAFETY: static NUL-terminated path with standard `open(2)` flags.
            let fd = unsafe {
                libc::open(
                    path.as_ptr(),
                    libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(Error::Io {
                    code: err.raw_os_error().unwrap_or(libc::EIO),
                    context: "open /dev/uhid",
                });
            }
            break fd;
        };
        // SAFETY: `raw` is a newly opened valid file descriptor.
        let owned = unsafe { OwnedFd::from_raw_fd(raw) };
        Self::from_fd(owned, spec)
    }

    /// Destroy the virtual HID device (`UHID_DESTROY`). Idempotent.
    pub fn destroy(&self) -> Result<(), Error> {
        if self.state.destroyed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        self.state.alive.store(false, Ordering::Release);
        self.state.started.store(false, Ordering::Release);
        self.state.open_count.store(0, Ordering::Release);
        let pkt = encode_destroy();
        let res = write_event_with_retry(
            self.fd.as_raw_fd(),
            &pkt,
            CONTROL_WRITE_RETRY_TIMEOUT,
            "write UHID_DESTROY",
        );
        signal_eventfd(self.wake_fd.as_raw_fd());
        res
    }
}

#[cfg(target_os = "linux")]
impl UhidChannel for LinuxUhidChannel {
    fn send_input(&self, report: &[u8]) -> Result<(), Error> {
        if self.state.destroyed.load(Ordering::Acquire) {
            return Err(Error::DeviceClosed);
        }
        if !self.state.alive.load(Ordering::Acquire) {
            return Err(Error::ChannelDisconnected);
        }
        if report.len() <= INLINE_INPUT_REPORT_MAX {
            let mut stack_buf = [0u8; 6 + INLINE_INPUT_REPORT_MAX];
            let n = encode_input2(report, &mut stack_buf)?;
            write_event_once(self.fd.as_raw_fd(), &stack_buf[..n], "write UHID_INPUT2")
        } else {
            if report.len() > UHID_DATA_MAX {
                return Err(Error::ReportTooLarge(report.len()));
            }
            let mut heap_buf = vec![0u8; 6 + report.len()];
            let n = encode_input2(report, &mut heap_buf)?;
            write_event_once(self.fd.as_raw_fd(), &heap_buf[..n], "write UHID_INPUT2")
        }
    }

    fn destroy(&self) -> Result<(), Error> {
        LinuxUhidChannel::destroy(self)
    }

    fn resolution_multiplier(&self) -> u8 {
        self.state.resolution_multiplier.load(Ordering::Acquire)
    }

    fn horizontal_resolution_multiplier(&self) -> u8 {
        self.state
            .horizontal_resolution_multiplier
            .load(Ordering::Acquire)
    }

    fn led_state(&self) -> u8 {
        self.state.led_state.load(Ordering::Acquire)
    }

    fn is_started(&self) -> bool {
        self.state.started.load(Ordering::Acquire)
    }

    fn is_opened(&self) -> bool {
        self.state.open_count.load(Ordering::Acquire) > 0
    }

    fn is_alive(&self) -> bool {
        self.state.alive.load(Ordering::Acquire)
    }

    fn uniq(&self) -> &str {
        &self.uniq
    }
}

#[cfg(target_os = "linux")]
impl Drop for LinuxUhidChannel {
    fn drop(&mut self) {
        let _ = self.destroy();
        signal_eventfd(self.wake_fd.as_raw_fd());
        if let Some(handle) = self
            .ctl_thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = handle.join();
        }
    }
}

#[cfg(target_os = "linux")]
impl fmt::Debug for LinuxUhidChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxUhidChannel")
            .field("role", &self.state.role)
            .field("uniq", &self.uniq)
            .field("started", &self.is_started())
            .field("opened", &self.is_opened())
            .field("alive", &self.is_alive())
            .finish()
    }
}

/// Deterministic in-memory `UhidChannel` implementation available on all platforms.
///
/// Shares the exact kernel control-event state machine with `LinuxUhidChannel` via
/// [`MockUhidChannel::simulate_kernel_event`].
pub struct MockUhidChannel {
    spec: DeviceSpec,
    state: ControlState,
    reports: Mutex<Vec<Vec<u8>>>,
    fail_next: Mutex<Option<Error>>,
}

impl MockUhidChannel {
    pub fn new(spec: &DeviceSpec) -> Self {
        let state = ControlState::new(spec.role);
        state.open_count.store(1, Ordering::Release);
        Self {
            spec: spec.clone(),
            state,
            reports: Mutex::new(Vec::new()),
            fail_next: Mutex::new(None),
        }
    }

    pub fn reports(&self) -> Vec<Vec<u8>> {
        self.reports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn clear_reports(&self) {
        self.reports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    pub fn is_destroyed(&self) -> bool {
        self.state.destroyed.load(Ordering::Acquire)
    }

    pub fn set_resolution_multiplier(&self, mult: u8) {
        self.state
            .resolution_multiplier
            .store(mult, Ordering::Release);
        self.state
            .horizontal_resolution_multiplier
            .store(mult, Ordering::Release);
        let flags = if mult > 1 { MOUSE_RES_MULT_BITS } else { 0 };
        self.state.res_mult_flags.store(flags, Ordering::Release);
    }

    pub fn set_horizontal_resolution_multiplier(&self, mult: u8) {
        self.state
            .horizontal_resolution_multiplier
            .store(mult, Ordering::Release);
        if mult > 1 {
            self.state
                .res_mult_flags
                .fetch_or(MOUSE_RES_MULT_HORIZ_BIT, Ordering::AcqRel);
        } else {
            self.state
                .res_mult_flags
                .fetch_and(!MOUSE_RES_MULT_HORIZ_BIT, Ordering::AcqRel);
        }
    }

    pub fn set_led_state(&self, leds: u8) {
        self.state.led_state.store(leds, Ordering::Release);
    }

    pub fn set_started(&self, started: bool) {
        self.state.mark_started(started);
    }

    pub fn set_opened(&self, opened: bool) {
        self.state
            .open_count
            .store(u32::from(opened), Ordering::Release);
    }

    pub fn set_fail_next(&self, err: Option<Error>) {
        *self.fail_next.lock().unwrap_or_else(|e| e.into_inner()) = err;
    }

    pub fn set_alive(&self, alive: bool) {
        self.state.alive.store(alive, Ordering::Release);
    }

    pub fn spec(&self) -> &DeviceSpec {
        &self.spec
    }

    /// Feed a raw kernel `struct uhid_event` byte slice into the shared control state
    /// machine and return any reply event bytes that would be written to `/dev/uhid`.
    pub fn simulate_kernel_event(&self, raw: &[u8]) -> Option<Vec<u8>> {
        handle_kernel_event(&self.state, raw)
    }
}

impl UhidChannel for MockUhidChannel {
    fn send_input(&self, report: &[u8]) -> Result<(), Error> {
        if let Some(err) = self
            .fail_next
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            return Err(err);
        }
        if self.state.destroyed.load(Ordering::Acquire) {
            return Err(Error::DeviceClosed);
        }
        if !self.state.alive.load(Ordering::Acquire) {
            return Err(Error::ChannelDisconnected);
        }
        if report.is_empty() {
            return Err(Error::OutOfRange);
        }
        if report.len() > UHID_DATA_MAX {
            return Err(Error::ReportTooLarge(report.len()));
        }
        self.reports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(report.to_vec());
        Ok(())
    }

    fn destroy(&self) -> Result<(), Error> {
        if self.state.destroyed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        self.state.alive.store(false, Ordering::Release);
        self.state.started.store(false, Ordering::Release);
        self.state.open_count.store(0, Ordering::Release);
        Ok(())
    }

    fn resolution_multiplier(&self) -> u8 {
        self.state.resolution_multiplier.load(Ordering::Acquire)
    }

    fn horizontal_resolution_multiplier(&self) -> u8 {
        self.state
            .horizontal_resolution_multiplier
            .load(Ordering::Acquire)
    }

    fn led_state(&self) -> u8 {
        self.state.led_state.load(Ordering::Acquire)
    }

    fn is_started(&self) -> bool {
        self.state.started.load(Ordering::Acquire)
    }

    fn is_opened(&self) -> bool {
        self.state.open_count.load(Ordering::Acquire) > 0
    }

    fn is_alive(&self) -> bool {
        self.state.alive.load(Ordering::Acquire)
    }

    fn uniq(&self) -> &str {
        &self.spec.uniq
    }
}

impl fmt::Debug for MockUhidChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockUhidChannel")
            .field("role", &self.spec.role)
            .field("uniq", &self.spec.uniq)
            .field("started", &self.is_started())
            .field("opened", &self.is_opened())
            .field("alive", &self.is_alive())
            .field("destroyed", &self.is_destroyed())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{DEVICE_VERSION, VENDOR_ID};
    use crate::uapi::{
        UHID_CLOSE, UHID_DEV_NUMBERED_FEATURE_REPORTS, UHID_EVENT_SIZE, UHID_GET_REPORT,
        UHID_GET_REPORT_REPLY, UHID_OPEN, UHID_OUTPUT, UHID_SET_REPORT, UHID_SET_REPORT_REPLY,
        UHID_START, UHID_STOP,
    };

    static DUMMY_DESC: [u8; 4] = [0x05, 0x01, 0x09, 0x02];

    fn spec_for(role: DeviceRole) -> DeviceSpec {
        DeviceSpec {
            role,
            name: role.device_name(),
            phys: format!("remoteman/uhid/{role:?}"),
            uniq: format!("rm-{role:?}-1"),
            vendor: VENDOR_ID,
            product: role.product_id(),
            version: DEVICE_VERSION,
            descriptor: &DUMMY_DESC,
        }
    }

    fn make_set_report(id: u32, rnum: u8, rtype: u8, data: &[u8]) -> Vec<u8> {
        let mut raw = vec![0u8; 12 + data.len()];
        raw[0..4].copy_from_slice(&UHID_SET_REPORT.to_ne_bytes());
        raw[4..8].copy_from_slice(&id.to_ne_bytes());
        raw[8] = rnum;
        raw[9] = rtype;
        raw[10..12].copy_from_slice(&(data.len() as u16).to_ne_bytes());
        raw[12..].copy_from_slice(data);
        raw
    }

    fn make_get_report(id: u32, rnum: u8, rtype: u8) -> [u8; 10] {
        let mut raw = [0u8; 10];
        raw[0..4].copy_from_slice(&UHID_GET_REPORT.to_ne_bytes());
        raw[4..8].copy_from_slice(&id.to_ne_bytes());
        raw[8] = rnum;
        raw[9] = rtype;
        raw
    }

    fn make_output(rtype: u8, data: &[u8]) -> Vec<u8> {
        let mut raw = vec![0u8; UHID_EVENT_SIZE];
        raw[0..4].copy_from_slice(&UHID_OUTPUT.to_ne_bytes());
        raw[4..4 + data.len()].copy_from_slice(data);
        raw[4100..4102].copy_from_slice(&(data.len() as u16).to_ne_bytes());
        raw[4102] = rtype;
        raw
    }

    #[test]
    fn set_report_activates_and_resets_mouse_resolution_multiplier() {
        let ch = MockUhidChannel::new(&spec_for(DeviceRole::Mouse));
        assert_eq!(ch.resolution_multiplier(), 1);
        assert_eq!(ch.horizontal_resolution_multiplier(), 1);

        // Numbered format: [rnum, flags] enabling both vertical (bit 0) and horizontal (bit 1)
        let req = make_set_report(11, MOUSE_FEATURE_RES_MULT_ID, UHID_FEATURE_REPORT, &[2, 0x03]);
        let reply = ch.simulate_kernel_event(&req).expect("SET_REPORT reply");
        assert_eq!(reply.len(), 10);
        assert_eq!(
            u32::from_ne_bytes(reply[0..4].try_into().unwrap()),
            UHID_SET_REPORT_REPLY
        );
        assert_eq!(u32::from_ne_bytes(reply[4..8].try_into().unwrap()), 11);
        assert_eq!(u16::from_ne_bytes(reply[8..10].try_into().unwrap()), 0);
        assert_eq!(ch.resolution_multiplier(), WHEEL_HI_RES_MULTIPLIER);
        assert_eq!(
            ch.horizontal_resolution_multiplier(),
            WHEEL_HI_RES_MULTIPLIER
        );

        // Reset both axes back to 1x via 1-byte unprefixed format: [flags]
        let req_off = make_set_report(12, MOUSE_FEATURE_RES_MULT_ID, UHID_FEATURE_REPORT, &[0x00]);
        let reply_off = ch.simulate_kernel_event(&req_off).expect("SET_REPORT reply");
        assert_eq!(u16::from_ne_bytes(reply_off[8..10].try_into().unwrap()), 0);
        assert_eq!(ch.resolution_multiplier(), 1);
        assert_eq!(ch.horizontal_resolution_multiplier(), 1);

        // Enable vertical only (bit 0 = 0x01): horizontal remains 1x
        let req_v = make_set_report(13, MOUSE_FEATURE_RES_MULT_ID, UHID_FEATURE_REPORT, &[0x01]);
        let reply_v = ch.simulate_kernel_event(&req_v).expect("SET_REPORT reply");
        assert_eq!(u16::from_ne_bytes(reply_v[8..10].try_into().unwrap()), 0);
        assert_eq!(ch.resolution_multiplier(), WHEEL_HI_RES_MULTIPLIER);
        assert_eq!(ch.horizontal_resolution_multiplier(), 1);

        // Enable horizontal only (bit 1 = 0x02): vertical returns to 1x
        let req_h =
            make_set_report(14, MOUSE_FEATURE_RES_MULT_ID, UHID_FEATURE_REPORT, &[2, 0x02]);
        let reply_h = ch.simulate_kernel_event(&req_h).expect("SET_REPORT reply");
        assert_eq!(u16::from_ne_bytes(reply_h[8..10].try_into().unwrap()), 0);
        assert_eq!(ch.resolution_multiplier(), 1);
        assert_eq!(
            ch.horizontal_resolution_multiplier(),
            WHEEL_HI_RES_MULTIPLIER
        );

        // Mock setters allow overriding horizontal independently while keeping vertical.
        ch.set_resolution_multiplier(WHEEL_HI_RES_MULTIPLIER);
        assert_eq!(ch.resolution_multiplier(), WHEEL_HI_RES_MULTIPLIER);
        assert_eq!(
            ch.horizontal_resolution_multiplier(),
            WHEEL_HI_RES_MULTIPLIER
        );
        ch.set_horizontal_resolution_multiplier(1);
        assert_eq!(ch.resolution_multiplier(), WHEEL_HI_RES_MULTIPLIER);
        assert_eq!(ch.horizontal_resolution_multiplier(), 1);

        // Empty payload fails with EINVAL
        let req_empty = make_set_report(15, MOUSE_FEATURE_RES_MULT_ID, UHID_FEATURE_REPORT, &[]);
        let reply_empty = ch.simulate_kernel_event(&req_empty).expect("SET_REPORT reply");
        assert_eq!(
            u16::from_ne_bytes(reply_empty[8..10].try_into().unwrap()),
            ERRNO_EINVAL
        );
    }

    #[test]
    fn get_report_replies_with_mouse_flags_or_einval() {
        let mouse = MockUhidChannel::new(&spec_for(DeviceRole::Mouse));

        // Initial GET_REPORT returns [2, 0x00]
        let req = make_get_report(21, MOUSE_FEATURE_RES_MULT_ID, UHID_FEATURE_REPORT);
        let reply = mouse.simulate_kernel_event(&req).expect("GET_REPORT reply");
        assert_eq!(reply.len(), 14);
        assert_eq!(
            u32::from_ne_bytes(reply[0..4].try_into().unwrap()),
            UHID_GET_REPORT_REPLY
        );
        assert_eq!(u32::from_ne_bytes(reply[4..8].try_into().unwrap()), 21);
        assert_eq!(u16::from_ne_bytes(reply[8..10].try_into().unwrap()), 0);
        assert_eq!(u16::from_ne_bytes(reply[10..12].try_into().unwrap()), 2);
        assert_eq!(&reply[12..14], &[MOUSE_FEATURE_RES_MULT_ID, 0x00]);

        // After SET_REPORT(0x03), GET_REPORT returns [2, 0x03]
        let set_req =
            make_set_report(22, MOUSE_FEATURE_RES_MULT_ID, UHID_FEATURE_REPORT, &[2, 0x03]);
        mouse.simulate_kernel_event(&set_req);

        let req2 = make_get_report(23, MOUSE_FEATURE_RES_MULT_ID, UHID_FEATURE_REPORT);
        let reply2 = mouse.simulate_kernel_event(&req2).expect("GET_REPORT reply");
        assert_eq!(u16::from_ne_bytes(reply2[8..10].try_into().unwrap()), 0);
        assert_eq!(&reply2[12..14], &[MOUSE_FEATURE_RES_MULT_ID, 0x03]);

        // Unknown report number replies EINVAL so kernel never stalls
        let req_unk = make_get_report(24, 9, UHID_FEATURE_REPORT);
        let reply_unk = mouse
            .simulate_kernel_event(&req_unk)
            .expect("GET_REPORT error reply");
        assert_eq!(u32::from_ne_bytes(reply_unk[4..8].try_into().unwrap()), 24);
        assert_eq!(
            u16::from_ne_bytes(reply_unk[8..10].try_into().unwrap()),
            ERRNO_EINVAL
        );
        assert_eq!(u16::from_ne_bytes(reply_unk[10..12].try_into().unwrap()), 0);

        // Non-mouse role rejects Feature Report 2 with EINVAL
        let kbd = MockUhidChannel::new(&spec_for(DeviceRole::Keyboard));
        let reply_kbd = kbd
            .simulate_kernel_event(&req)
            .expect("GET_REPORT error reply");
        assert_eq!(
            u16::from_ne_bytes(reply_kbd[8..10].try_into().unwrap()),
            ERRNO_EINVAL
        );
    }

    #[test]
    fn keyboard_led_state_updated_by_output_and_set_report() {
        let kbd = MockUhidChannel::new(&spec_for(DeviceRole::Keyboard));
        assert_eq!(kbd.led_state(), 0);

        // UHID_OUTPUT with report ID prefix [1, 0x05]
        let out1 = make_output(UHID_OUTPUT_REPORT, &[1, 0x05]);
        assert!(kbd.simulate_kernel_event(&out1).is_none());
        assert_eq!(kbd.led_state(), 0x05);

        // UHID_OUTPUT without report ID prefix [0x02]
        let out2 = make_output(UHID_OUTPUT_REPORT, &[0x02]);
        assert!(kbd.simulate_kernel_event(&out2).is_none());
        assert_eq!(kbd.led_state(), 0x02);

        // UHID_SET_REPORT with UHID_OUTPUT_REPORT updates LEDs and replies err=0
        let set_led = make_set_report(31, 1, UHID_OUTPUT_REPORT, &[1, 0x07]);
        let reply = kbd.simulate_kernel_event(&set_led).expect("SET_REPORT reply");
        assert_eq!(u32::from_ne_bytes(reply[4..8].try_into().unwrap()), 31);
        assert_eq!(u16::from_ne_bytes(reply[8..10].try_into().unwrap()), 0);
        assert_eq!(kbd.led_state(), 0x07);

        // Mouse ignores UHID_OUTPUT LED updates
        let mouse = MockUhidChannel::new(&spec_for(DeviceRole::Mouse));
        assert!(mouse.simulate_kernel_event(&out1).is_none());
        assert_eq!(mouse.led_state(), 0);
    }

    #[test]
    fn start_and_stop_events_toggle_started_state() {
        let ch = MockUhidChannel::new(&spec_for(DeviceRole::AbsPointer));
        assert!(!ch.is_started());

        let mut start = [0u8; 12];
        start[0..4].copy_from_slice(&UHID_START.to_ne_bytes());
        start[4..12].copy_from_slice(&UHID_DEV_NUMBERED_FEATURE_REPORTS.to_ne_bytes());
        assert!(ch.simulate_kernel_event(&start).is_none());
        assert!(ch.is_started());

        assert!(ch.simulate_kernel_event(&UHID_STOP.to_ne_bytes()).is_none());
        assert!(!ch.is_started());
    }

    #[test]
    fn open_close_and_stop_events_track_open_count() {
        let ch = MockUhidChannel::new(&spec_for(DeviceRole::Mouse));
        // Mock channels start opened by default for unit tests.
        assert!(ch.is_opened());

        ch.set_opened(false);
        assert!(!ch.is_opened());

        // Closing at count 0 saturates cleanly without underflow.
        assert!(ch.simulate_kernel_event(&UHID_CLOSE.to_ne_bytes()).is_none());
        assert!(!ch.is_opened());

        // Nested opens require matching closes before reporting closed.
        assert!(ch.simulate_kernel_event(&UHID_OPEN.to_ne_bytes()).is_none());
        assert!(ch.is_opened());
        assert!(ch.simulate_kernel_event(&UHID_OPEN.to_ne_bytes()).is_none());
        assert!(ch.is_opened());
        assert!(ch.simulate_kernel_event(&UHID_CLOSE.to_ne_bytes()).is_none());
        assert!(ch.is_opened());
        assert!(ch.simulate_kernel_event(&UHID_CLOSE.to_ne_bytes()).is_none());
        assert!(!ch.is_opened());
        assert!(ch.simulate_kernel_event(&UHID_CLOSE.to_ne_bytes()).is_none());
        assert!(!ch.is_opened());

        // UHID_STOP resets open_count to 0 regardless of active opens.
        assert!(ch.simulate_kernel_event(&UHID_OPEN.to_ne_bytes()).is_none());
        assert!(ch.simulate_kernel_event(&UHID_OPEN.to_ne_bytes()).is_none());
        assert!(ch.is_opened());
        assert!(ch.simulate_kernel_event(&UHID_STOP.to_ne_bytes()).is_none());
        assert!(!ch.is_opened());

        // set_opened(true) and destroy() toggle opened state.
        ch.set_opened(true);
        assert!(ch.is_opened());
        assert!(ch.destroy().is_ok());
        assert!(!ch.is_opened());
    }

    #[test]
    fn mock_channel_reports_fault_injection_and_destroy_idempotence() {
        let spec = spec_for(DeviceRole::Mouse);
        let ch = MockUhidChannel::new(&spec);
        assert_eq!(ch.uniq(), spec.uniq);
        assert_eq!(ch.spec().role, DeviceRole::Mouse);
        assert!(ch.is_alive());
        assert!(!ch.is_destroyed());

        ch.send_input(&[1, 0, 10, -5, 0, 0].map(|v: i8| v as u8))
            .expect("send_input");
        assert_eq!(ch.reports().len(), 1);
        ch.clear_reports();
        assert!(ch.reports().is_empty());

        // Single-shot fault injection
        ch.set_fail_next(Some(Error::Io {
            code: 11,
            context: "injected EAGAIN",
        }));
        assert_eq!(
            ch.send_input(&[1, 0, 0, 0]),
            Err(Error::Io {
                code: 11,
                context: "injected EAGAIN",
            })
        );
        assert!(ch.send_input(&[1, 0, 0, 0]).is_ok());

        // Disconnected state
        ch.set_alive(false);
        assert_eq!(ch.send_input(&[1]), Err(Error::ChannelDisconnected));
        ch.set_alive(true);
        assert!(ch.send_input(&[1]).is_ok());

        // Invalid report bounds
        assert_eq!(ch.send_input(&[]), Err(Error::OutOfRange));
        assert_eq!(
            ch.send_input(&vec![0u8; UHID_DATA_MAX + 1]),
            Err(Error::ReportTooLarge(UHID_DATA_MAX + 1))
        );

        // Destroy is idempotent and closes channel
        ch.set_started(true);
        assert!(ch.destroy().is_ok());
        assert!(ch.is_destroyed());
        assert!(!ch.is_alive());
        assert!(!ch.is_started());
        assert!(ch.destroy().is_ok());
        assert_eq!(ch.send_input(&[1]), Err(Error::DeviceClosed));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn errno_einval_matches_linux_libc() {
        assert_eq!(ERRNO_EINVAL as i32, libc::EINVAL);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_from_fd_rejects_channel_that_dies_before_uhid_start() {
        let mut fds = [-1; 2];
        // SAFETY: `fds` is a valid 2-element array for `socketpair`.
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) },
            0
        );
        // SAFETY: both fds returned by `socketpair` are valid owned descriptors.
        let client_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let peer_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

        let peer = std::thread::spawn(move || {
            let mut buf = vec![0u8; UHID_EVENT_SIZE];
            // Read the `UHID_CREATE2` packet then close without sending `UHID_START`.
            let _ = unsafe { libc::read(peer_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            drop(peer_fd);
        });

        let spec = spec_for(DeviceRole::Mouse);
        let res = LinuxUhidChannel::from_fd(client_fd, &spec);
        peer.join().expect("peer thread");
        assert_eq!(res.unwrap_err(), Error::ChannelDisconnected);
    }
}
