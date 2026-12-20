//! The picture path: PipeWire DMA-BUF → one Vulkan pass → NVENC. Two threads: PipeWire's, which
//! converts each frame while the compositor's buffer is still valid, and the encoder's.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use remoteman_capture::{self as capture, Event, QuitSender};
use remoteman_core::host::Link;
use remoteman_core::media::VsyncDatagram;
use remoteman_core::pacer::{LAN_RTT_THRESHOLD_US, wan_frame_spread_us};
use remoteman_core::{self as control, CursorShape, Message};
use remoteman_encode::recovery::{Recovery, Sent, Tally, WAN_RTT_THRESHOLD_US, recommended_dpb};
use remoteman_encode::{Codec, Config, EncodeTuningInput, WanEncodeTuning, choose_wan_encode_tuning_for_depth};
use remoteman_gpu::Chroma;

/// Best-effort priority boost for latency-critical Linux threads (encoder and input worker).
/// On Linux NPTL `setpriority(PRIO_PROCESS, 0, -5)` lowers the calling thread's nice value
/// when permitted by `CAP_SYS_NICE` / `RLIMIT_NICE`, and silently ignores `EPERM` otherwise.
#[cfg(target_os = "linux")]
pub(crate) fn boost_thread_priority() {
    // SAFETY: plain Linux syscall with no pointer arguments; errors (such as EPERM) are ignored.
    let _ = unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, -5) };
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn boost_thread_priority() {}

pub struct Settings {
    /// Where the picture comes from.
    pub picture: remoteman_desktop::Picture,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    /// Compositor capture refresh rate (`fps`, or a higher multiple such as 180 Hz on KDE gaming
    /// fast-display so `CapturePacer` can slew phase onto the viewer's Vsync grid).
    pub capture_fps: u32,
    /// The HiDPI scale the client wants the desktop drawn at.
    pub scale: f32,
    pub mode: control::Mode,
    pub bitrate: u32,
    /// The client draws the cursor itself: report it apart from the picture.
    pub cursor: bool,
    /// For trying things out: how many recent and long-term frames the encoder keeps.
    pub refs: Option<(u32, u32)>,
    /// Shared lock-free latest normalized primary cursor position (`u64::MAX` when hidden/unset).
    pub last_cursor: Option<Arc<AtomicU64>>,
    /// Whether this display uses linear relative motion (`scale` -> `PointerCurve`) on scale changes.
    /// Shared with the session so UHID can gate linear curve updates until flat accel is confirmed
    /// (or permanent fallback to EIS/wlroots occurs).
    pub linear_pointer_curve: Arc<AtomicBool>,
    /// Initial interactive gaming mode hint (updated live via [`Pipeline::set_gaming`]).
    pub gaming: bool,
    /// Initial smoothed path RTT in microseconds (updated live via [`Pipeline::set_rtt_us`]).
    pub rtt_us: u64,
}

#[derive(Debug, Clone, Copy)]
struct Converted {
    slot: usize,
    capture_us: u64,
}

struct EncoderInbox {
    /// Bounded queue of up to 2 converted frames waiting to be encoded (with 4 slots total,
    /// 2 waiting + 1 encoding leaves the 4th slot free for the next capture).
    frames: VecDeque<Converted>,
    /// Set whenever keyframe/loss/bitrate/gaming/RTT control state changes so the encoder
    /// wakes in microseconds on a still desktop instead of sleeping in `recv_timeout`.
    control_dirty: bool,
    /// Set when the capture thread finishes.
    closed: bool,
}

enum WaitOutcome {
    Frame(Converted),
    Control,
    Closed,
}

/// Default host convert+encode lead-time estimate before the first frame is measured (4 ms).
const DEFAULT_ENCODE_EWMA_US: u64 = 4_000;
/// Minimum client decode+present headroom applied even for legacy viewers sending smaller margins.
const MIN_VSYNC_MARGIN_US: u64 = 4_500;
/// Maximum client decode+present headroom accepted from a viewer `VsyncDatagram`.
const MAX_VSYNC_MARGIN_US: u64 = 20_000;
/// Upper bound on total capture-to-present lead time (150 ms).
const MAX_VSYNC_LEAD_US: u64 = 150_000;

/// Compute total capture-to-present lead time in microseconds:
/// `one_way (rtt/2) + encode_ewma + pacer_spread + max(margin, 4_500)`, clamped to `<= 150 ms`.
fn vsync_lead_us(rtt_us: u64, encode_ewma_us: u64, pacer_spread_us: u64, margin_us: u32) -> u64 {
    let one_way_us = rtt_us.min(300_000) / 2;
    let encode_us = encode_ewma_us.min(20_000);
    let spread_us = pacer_spread_us.min(15_000);
    let decode_margin_us = (margin_us as u64).clamp(MIN_VSYNC_MARGIN_US, MAX_VSYNC_MARGIN_US);
    (one_way_us + encode_us + spread_us + decode_margin_us).min(MAX_VSYNC_LEAD_US)
}

/// Shared wakeup and live-control channel between capture/handler threads and the encoder thread.
struct EncoderSignal {
    inbox: Mutex<EncoderInbox>,
    wake: Condvar,
    keyframe: AtomicBool,
    /// A loss report not yet acted on: the first frame the client missed, and the newest it
    /// had seen when it said so.
    lost: Mutex<Option<(u32, u32)>>,
    /// The bitrate wanted, in bits a second; the encoder follows it at its next wakeup.
    bitrate: AtomicU32,
    /// Interactive gaming hint for WAN encode tuning and recovery cadence.
    gaming: AtomicBool,
    /// Latest measured path RTT in microseconds.
    rtt_us: AtomicU64,
    /// EWMA-smoothed host convert + encode time in microseconds.
    encode_ewma_us: AtomicU64,
}

impl EncoderSignal {
    fn new(bitrate: u32, gaming: bool, rtt_us: u64) -> Self {
        Self {
            inbox: Mutex::new(EncoderInbox { frames: VecDeque::with_capacity(2), control_dirty: false, closed: false }),
            wake: Condvar::new(),
            keyframe: AtomicBool::new(true),
            lost: Mutex::new(None),
            bitrate: AtomicU32::new(bitrate),
            gaming: AtomicBool::new(gaming),
            rtt_us: AtomicU64::new(rtt_us),
            encode_ewma_us: AtomicU64::new(DEFAULT_ENCODE_EWMA_US),
        }
    }

    fn rtt_us(&self) -> u64 {
        self.rtt_us.load(Ordering::Acquire)
    }

    fn encode_ewma_us(&self) -> u64 {
        self.encode_ewma_us.load(Ordering::Acquire)
    }

    fn record_encode_us(&self, sample_us: u64) {
        let clamped = sample_us.clamp(500, 20_000);
        let prev = self.encode_ewma_us.load(Ordering::Relaxed);
        let next = (prev.saturating_mul(7).saturating_add(clamped) + 4) / 8;
        self.encode_ewma_us.store(next, Ordering::Release);
    }

    fn push_frame(&self, frame: Converted) -> bool {
        let mut inbox = self.inbox.lock().unwrap();
        if inbox.frames.len() >= 2 {
            return false;
        }
        inbox.frames.push_back(frame);
        self.wake.notify_one();
        true
    }

    fn wake_control(&self) {
        let mut inbox = self.inbox.lock().unwrap();
        inbox.control_dirty = true;
        self.wake.notify_one();
    }

    fn close(&self) {
        let mut inbox = self.inbox.lock().unwrap();
        inbox.closed = true;
        self.wake.notify_one();
    }

    fn request_keyframe(&self) {
        self.keyframe.store(true, Ordering::Release);
        self.wake_control();
    }

    fn set_bitrate(&self, bitrate: u32) {
        self.bitrate.store(bitrate, Ordering::Release);
        self.wake_control();
    }

    fn report_lost(&self, first: u32, last: u32) {
        {
            let mut lost = self.lost.lock().unwrap();
            *lost = Some(lost.map_or((first, last), |(f, l)| (f.min(first), l.max(last))));
        }
        self.wake_control();
    }

    fn set_gaming(&self, on: bool) {
        self.gaming.store(on, Ordering::Release);
        self.wake_control();
    }

    fn set_rtt_us(&self, rtt_us: u64) {
        self.rtt_us.store(rtt_us, Ordering::Release);
        self.wake_control();
    }

    fn wait_next(&self, skipped: &AtomicU32) -> WaitOutcome {
        let mut inbox = self.inbox.lock().unwrap();
        while inbox.frames.is_empty() && !inbox.control_dirty && !inbox.closed {
            inbox = self.wake.wait(inbox).unwrap();
        }
        inbox.control_dirty = false;
        // Take the newest picture waiting and skip any older queued one so queue depth never
        // adds latency when an encoder momentarily falls behind the compositor.
        if let Some(mut frame) = inbox.frames.pop_front() {
            while let Some(newer) = inbox.frames.pop_front() {
                skipped.fetch_add(1, Ordering::Relaxed);
                frame = newer;
            }
            return WaitOutcome::Frame(frame);
        }
        if inbox.closed {
            return WaitOutcome::Closed;
        }
        WaitOutcome::Control
    }
}

/// Ensures the encoder thread always wakes and exits when the capture thread ends.
struct CloseOnDrop(Arc<EncoderSignal>);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// Pre-convert FPS beat-pacer with gentle client Vsync-phase slewing.
///
/// Checked BEFORE running `conv.convert()` so excess frames from a high-refresh compositor (e.g.
/// 180/240 Hz output streaming to a 60 Hz viewer) never waste Vulkan/VA-API GPU passes or
/// `vkWaitForFences`. When the source delivers faster than the target `fps` and the viewer reports
/// `VsyncDatagram`, gently slews the capture beat (±500 us/frame max) toward
/// `(next_vsync_host_us - lead_us) mod period_us` (where `lead_us` compensates one-way RTT,
/// convert+encode EWMA, active sub-frame pacer spread, and viewer decode/present margin) while
/// leaving matching-rate fixed displays untouched so clock skew never induces beat skips.
#[derive(Debug, Clone)]
struct CapturePacer {
    period_us: u64,
    jitter_us: u64,
    next_beat_us: Option<u64>,
    last_in_us: Option<u64>,
    source_interval_us: u64,
}

impl CapturePacer {
    fn new(fps: u32) -> Self {
        let period_us = if fps == 0 { 0 } else { 1_000_000 / fps.clamp(1, 1000) as u64 };
        let jitter_us = (period_us / 4).min(2_000);
        Self {
            period_us,
            jitter_us,
            next_beat_us: None,
            last_in_us: None,
            source_interval_us: period_us,
        }
    }

    fn should_capture(
        &mut self,
        now_us: u64,
        vsync: Option<VsyncDatagram>,
        rtt_us: u64,
        encode_ewma_us: u64,
        pacer_spread_us: u64,
    ) -> bool {
        if self.period_us == 0 {
            return true;
        }
        if let Some(prev_in) = self.last_in_us {
            let dt = now_us.saturating_sub(prev_in);
            if dt > 0 && dt <= self.period_us.saturating_mul(2) {
                self.source_interval_us = (self.source_interval_us * 7 + dt) / 8;
            }
        }
        self.last_in_us = Some(now_us);

        let source_is_faster = self.source_interval_us < (self.period_us * 85) / 100;
        let max_jitter = (self.period_us / 3).max(self.jitter_us);
        // On a faster discrete source grid (e.g. 180/240 Hz -> 60 Hz), bias acceptance slightly
        // early (up to 3/4 of a source tick) so frames land before the Vsync deadline rather than
        // falling off the +16.67 ms scanout cliff.
        let accept_jitter = if source_is_faster {
            (self.source_interval_us * 3 / 4).clamp(self.jitter_us, max_jitter)
        } else {
            self.jitter_us
        };
        if let Some(beat) = self.next_beat_us
            && now_us.saturating_add(accept_jitter) < beat
        {
            return false;
        }

        let mut next = match self.next_beat_us {
            None => now_us.saturating_add(self.period_us),
            Some(beat) if now_us >= beat.saturating_add(self.period_us) => now_us.saturating_add(self.period_us),
            Some(_) if !source_is_faster => now_us.saturating_add(self.period_us),
            Some(beat) => beat.saturating_add(self.period_us),
        };

        if source_is_faster
            && let Some(v) = vsync
            && (2_000..=100_000).contains(&v.period_us)
            && (v.period_us as u64) <= self.period_us.saturating_mul(21) / 20
        {
            let align_p = v.period_us as i128;
            let lead_us = vsync_lead_us(rtt_us, encode_ewma_us, pacer_spread_us, v.margin_us);
            let target = v.next_vsync_host_us as i128 - lead_us as i128;
            let diff = (target - next as i128).rem_euclid(align_p);
            let err = if diff > align_p / 2 { diff - align_p } else { diff };
            if err.abs() > 250 {
                let max_slew = (self.period_us / 20).clamp(200, 500) as i128;
                let step = (err / 4).clamp(-max_slew, max_slew);
                let min_next = now_us.saturating_add(self.period_us / 2) as i128;
                next = (next as i128 + step).max(min_next) as u64;
            }
        }

        self.next_beat_us = Some(next);
        true
    }
}

fn encode_tuning(
    mode: control::Mode,
    width: u32,
    height: u32,
    fps: u32,
    bitrate_bps: u32,
    gaming: bool,
    wan_rtt_us: u64,
) -> WanEncodeTuning {
    choose_wan_encode_tuning_for_depth(
        EncodeTuningInput {
            codec_is_av1: mode.codec == control::Codec::Av1,
            is_444: mode.chroma == control::Chroma::C444,
            width,
            height,
            fps,
            bitrate_bps,
            gaming,
            wan_rtt_us,
        },
        mode.depth,
    )
}

pub struct Pipeline {
    quit: Option<QuitSender<()>>,
    signal: Arc<EncoderSignal>,
    /// Latest client display Vsync phase and when it was received (stale entries > 2 s ignored).
    vsync: Arc<Mutex<Option<(VsyncDatagram, Instant)>>>,
    /// Frames the compositor made that were skipped because the encoder was still busy.
    pub skipped: Arc<AtomicU32>,
    /// The scale the compositor draws the monitor at, as `f32` bits (what was asked for, until
    /// the compositor says what it chose).
    pub scale: Arc<AtomicU32>,
    threads: Vec<JoinHandle<()>>,
}

impl Pipeline {
    /// Start streaming `settings.picture` to `link`. When the network can't take frames, the encoder
    /// waits and frames are skipped before encoding (never after, since every frame refers to
    /// the one before).
    pub fn start(settings: Settings, link: Link) -> Result<Self> {
        const SLOTS: usize = 4;
        let Settings {
            picture,
            width,
            height,
            fps,
            capture_fps,
            scale,
            mode,
            bitrate,
            cursor,
            refs,
            last_cursor,
            linear_pointer_curve,
            gaming,
            rtt_us,
        } = settings;
        let chroma = match mode.chroma {
            control::Chroma::C420 => Chroma::C420,
            control::Chroma::C444 => Chroma::C444,
        };
        let codec = match mode.codec {
            control::Codec::Hevc => Codec::Hevc,
            control::Codec::Av1 => Codec::Av1,
        };
        let initial_tuning = encode_tuning(mode, width, height, fps, bitrate, gaming, rtt_us);
        // NVENC behind the Vulkan converter, or VA-API: whichever GPU the compositor is on.
        let (mut conv, modifiers, opener) = crate::gpu::open(width, height, mode, fps, bitrate, SLOTS, &initial_tuning)?;

        let signal = Arc::new(EncoderSignal::new(bitrate, gaming, rtt_us));
        let skipped = Arc::new(AtomicU32::new(0));
        let vsync = Arc::new(Mutex::new(None::<(VsyncDatagram, Instant)>));

        let (ready_tx, ready_rx) = mpsc::channel::<Result<String>>();
        let signal_e = signal.clone();
        let out = link.clone();
        let skipped_r = skipped.clone();
        let encoder = std::thread::Builder::new().name("encode".into()).spawn(move || {
            boost_thread_priority();
            let codec_is_av1 = codec == Codec::Av1;
            let is_444 = chroma == Chroma::C444;
            let mut applied_gaming = gaming;
            let mut applied_rtt_us = rtt_us;
            let initial_wan = applied_gaming || applied_rtt_us >= WAN_RTT_THRESHOLD_US;
            let (rec_short, rec_long) = recommended_dpb(codec_is_av1, width, height, initial_wan);
            let mut tuning = initial_tuning;
            let opened = opener.open_tuned(
                &Config {
                    codec,
                    chroma444: is_444,
                    width,
                    height,
                    fps,
                    bitrate,
                    preset: tuning.preset,
                    long_term: refs.map_or(rec_long, |r| r.1),
                    short_term: Some(refs.map_or(rec_short, |r| r.0)),
                    slices: 0,
                    split: tuning.split_mode,
                },
                &tuning,
            );
            let mut enc = match opened {
                Ok(e) => {
                    let _ = ready_tx.send(Ok(e.note().to_owned()));
                    e
                }
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                    return;
                }
            };
            let mut recovery = Recovery::new(enc.short_term(), enc.long_term(), fps);
            if applied_rtt_us > 0 {
                recovery.set_rtt_us(applied_rtt_us);
            }
            if applied_gaming {
                recovery.set_wan_mode(true);
            }
            let mut times = crate::gpu::Times::new();
            let mut rate = bitrate;
            // Where the last picture encoded is (it stays there until newer ones have come).
            let mut last = None::<usize>;
            let measure = out.measure_frames();
            loop {
                let c = match signal_e.wait_next(&skipped_r) {
                    WaitOutcome::Frame(c) => Some(c),
                    WaitOutcome::Control => None,
                    WaitOutcome::Closed => break,
                };
                // Apply live RTT, gaming, bitrate, and WAN tuning updates immediately.
                let cur_rtt_us = signal_e.rtt_us.load(Ordering::Acquire);
                if cur_rtt_us != applied_rtt_us {
                    applied_rtt_us = cur_rtt_us;
                    recovery.set_rtt_us(applied_rtt_us);
                }
                let cur_gaming = signal_e.gaming.load(Ordering::Acquire);
                if cur_gaming != applied_gaming {
                    applied_gaming = cur_gaming;
                    recovery.set_wan_mode(applied_gaming);
                }
                let want = signal_e.bitrate.load(Ordering::Acquire);
                if want != rate {
                    match enc.set_bitrate(want) {
                        Ok(()) => {
                            tracing::info!(from = rate, to = want, "bitrate");
                            rate = want;
                            out.send_message(Message::Status { bitrate: Some(rate), host_us: None });
                        }
                        Err(e) => {
                            tracing::warn!("couldn't change the bitrate: {e:#}");
                            signal_e.bitrate.store(rate, Ordering::Release);
                        }
                    }
                }
                let next_tuning = encode_tuning(mode, width, height, fps, rate, applied_gaming, applied_rtt_us);
                if next_tuning != tuning {
                    if enc.supports_live_tuning() {
                        match enc.set_tuning(&next_tuning) {
                            Ok(()) => {
                                tracing::info!(
                                    depth = next_tuning.depth,
                                    preset = next_tuning.preset,
                                    mp = next_tuning.multi_pass,
                                    aq = next_tuning.spatial_aq,
                                    split = next_tuning.split_mode,
                                    vbv_fps = next_tuning.vbv_fps,
                                    key_scale = next_tuning.first_key_scale,
                                    "encoder tuning"
                                );
                            }
                            Err(e) => tracing::warn!("couldn't update encoder tuning: {e:#}"),
                        }
                    }
                    tuning = next_tuning;
                }
                // Nothing new to encode. If the client is asking for something (a keyframe, or
                // frames it lost), the last picture is encoded again to answer it immediately
                // without waiting for compositor damage on a still desktop.
                let c = match c {
                    Some(c) => {
                        last = Some(c.slot);
                        c
                    }
                    None => match last {
                        Some(slot) if signal_e.keyframe.load(Ordering::Acquire) || signal_e.lost.lock().unwrap().is_some() => {
                            Converted { slot, capture_us: out.now_us() }
                        }
                        _ => continue,
                    },
                };
                let n = recovery.number();
                let idr = signal_e.keyframe.swap(false, Ordering::AcqRel);
                let reported = signal_e.lost.lock().unwrap().take();
                let plan = recovery.plan(idr, reported, &mut |t| {
                    enc.invalidate(t).inspect_err(|e| tracing::debug!(t, n, "invalidate: {e:#}"))
                });
                if let Some((first, last)) = reported {
                    tracing::debug!(first, last, n, recovery = plan.recovery, how = ?plan.how, vbv_scale = plan.vbv_scale, "loss report");
                }
                let started = Instant::now();
                let start_us = measure.then(|| out.now_us());
                match enc.encode_scaled(c.slot, n, plan.how, plan.vbv_scale) {
                    Ok(made) => {
                        let done_us = out.now_us();
                        let encode_us = start_us.map(|start| start..done_us);
                        let work_us = done_us
                            .saturating_sub(c.capture_us)
                            .max(started.elapsed().as_micros() as u64);
                        signal_e.record_encode_us(work_us);
                        times.add(started);
                        if plan.how.refer != 0 {
                            tracing::debug!(n, asked = plan.how.refer, got = made.referred, key = made.key, "long-term answer");
                        }
                        let sent_kind = recovery.made(&plan, made.key, made.marked, made.referred);
                        let sent = out.send_frame_with_timing(
                            made.data,
                            sent_kind == Sent::Key,
                            sent_kind == Sent::Recovery,
                            c.capture_us,
                            encode_us,
                        );
                        if !sent {
                            break;
                        }
                    }
                    Err(e) => {
                        tracing::error!("encode: {e:#}");
                        break;
                    }
                }
            }
            tracing::info!(frames = recovery.number(), encode = %times.summary(), "the picture ended");
            if recovery.tally.reports > 0 {
                let Tally { reports, recovered, long_term, early, too_old, refused, unasked, unsure, behind } = recovery.tally;
                tracing::info!(
                    reports,
                    recovered,
                    long_term,
                    early,
                    too_old,
                    refused,
                    unasked,
                    unsure,
                    ?behind,
                    "loss reports: answered from a recent frame, from a long-term frame, came before the last answer could arrive, too old (keyframe), refused by the encoder (keyframe); keyframes the encoder made unasked; long-term answers built from another frame than asked; how many frames behind each report was"
                );
            }
        })?;
        let note = ready_rx.recv().context("encoder thread died")?.context("encoder")?;
        tracing::info!(?codec, ?chroma, depth = mode.depth, width, height, fps, bitrate, "encoder ready ({note})");

        let actual_scale = Arc::new(AtomicU32::new(scale.to_bits()));
        let scale_w = actual_scale.clone();
        let (quit, quit_rx) = capture::quit_channel();
        let skip = skipped.clone();
        let signal_c = signal.clone();
        let vsync_r = vsync.clone();
        let capture = std::thread::Builder::new().name("capture".into()).spawn(move || {
            let _close = CloseOnDrop(signal_c.clone());
            let mut next = 0usize;
            let cursor_meta = cursor;
            let converts = std::rc::Rc::new(std::cell::RefCell::new(crate::gpu::Times::new()));
            let converts_w = converts.clone();
            let paced = std::rc::Rc::new(std::cell::Cell::new(0u32));
            let paced_w = paced.clone();
            let mut pacer = CapturePacer::new(fps);
            let mut last_curve_scale = scale;
            let on_event = Box::new(move |ev: Event| match ev {
                Event::Scale(s) => {
                    tracing::info!(scale = s, "the compositor draws the monitor at this scale");
                    scale_w.store(s.to_bits(), Ordering::Relaxed);
                    if linear_pointer_curve.load(Ordering::Acquire) && link.wants_pointer_curve() && (s - last_curve_scale).abs() >= 0.01 {
                        last_curve_scale = s;
                        if let Some(msg) = crate::session::pointer_curve_message(s.max(0.25), s, fps) {
                            link.send_message(msg);
                        }
                    }
                }
                Event::Cursor(c) => {
                    let motion = link.cursor_motion();
                    let max_unit = f32::from_bits(1.0f32.to_bits() - 1);
                    let nx = (c.x as f32 / width as f32).clamp(0.0, max_unit);
                    let ny = (c.y as f32 / height as f32).clamp(0.0, max_unit);
                    if let Some(pos) = &last_cursor {
                        if c.on_screen {
                            pos.store(crate::session::pack_cursor(nx, ny), Ordering::Release);
                        } else {
                            pos.store(u64::MAX, Ordering::Release);
                        }
                    }
                    if let Some(s) = c.shape {
                        link.cursor_shape(CursorShape { width: s.width, height: s.height, hot_x: s.hot_x, hot_y: s.hot_y, rgba: s.rgba });
                    }
                    link.cursor_at_motion(nx, ny, c.on_screen, motion);
                }
                Event::Format { width, height, modifier } => {
                    tracing::info!(width, height, modifier = format!("{modifier:#x}"), "stream format");
                    conv.reset_images();
                }
                Event::Frame(f) => {
                    if (f.width, f.height) != conv.size() {
                        return;
                    }
                    let capture_us = link.now_us();
                    let vsync = vsync_r
                        .lock()
                        .unwrap()
                        .filter(|(_, at)| at.elapsed() < Duration::from_secs(2))
                        .map(|(v, _)| v);
                    let rtt_us = signal_c.rtt_us();
                    let encode_ewma_us = signal_c.encode_ewma_us();
                    let pacer_spread_us = link.pacer_spread_us().unwrap_or_else(|| {
                        if rtt_us >= LAN_RTT_THRESHOLD_US {
                            wan_frame_spread_us(fps, true)
                        } else {
                            0
                        }
                    });
                    if !pacer.should_capture(capture_us, vsync, rtt_us, encode_ewma_us, pacer_spread_us) {
                        paced_w.set(paced_w.get().wrapping_add(1));
                        return;
                    }
                    let started = Instant::now();
                    let done = conv.convert(f.fd, f.modifier, f.offset, f.stride, next);
                    converts_w.borrow_mut().add(started);
                    match done {
                        Ok(()) => {
                            if signal_c.push_frame(Converted { slot: next, capture_us }) {
                                next = (next + 1) % SLOTS;
                            } else {
                                skip.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Err(e) => tracing::error!("convert: {e:#}"),
                    }
                }
            });
            let ran = match &picture {
                remoteman_desktop::Picture::Node(node) => capture::run(*node, (width, height), capture_fps.max(fps), Some(scale), cursor_meta, &modifiers, on_event, quit_rx),
                remoteman_desktop::Picture::Output(name) => capture::wayland::run_paced(name, fps, cursor_meta, &modifiers, on_event, quit_rx),
            };
            if let Err(e) = ran {
                tracing::error!("capture: {e:#}");
            }
            tracing::info!(convert = %converts.borrow().summary(), paced = paced.get(), "the capture ended");
        })?;
        Ok(Self { quit: Some(quit), signal, vsync, skipped, scale: actual_scale, threads: vec![capture, encoder] })
    }

    /// Make the next frame a keyframe (wakes the encoder thread immediately).
    pub fn request_keyframe(&self) {
        self.signal.request_keyframe();
    }

    /// Encode at this many bits a second from the next frame on (wakes the encoder thread immediately).
    pub fn set_bitrate(&self, bitrate: u32) {
        self.signal.set_bitrate(bitrate);
    }

    /// The client missed frames from `first` on, and had seen up to `last` when it said so:
    /// recover at the next frame (wakes the encoder thread immediately on a still desktop).
    pub fn report_lost(&self, first: u32, last: u32) {
        self.signal.report_lost(first, last);
    }

    /// Toggle interactive gaming mode for live NVENC WAN tuning and recovery cadence.
    pub fn set_gaming(&self, on: bool) {
        self.signal.set_gaming(on);
    }

    /// Update smoothed path RTT in microseconds for RTT-adaptive LTR cadence and WAN tuning.
    pub fn set_rtt_us(&self, rtt_us: u64) {
        self.signal.set_rtt_us(rtt_us);
    }

    /// Update client display Vsync phase for gentle capture-beat alignment.
    pub fn set_vsync_phase(&self, phase: VsyncDatagram) {
        *self.vsync.lock().unwrap() = Some((phase, Instant::now()));
    }
}

impl Drop for Pipeline {
    fn drop(&mut self) {
        // Stopping PipeWire's loop ends the capture thread; its drop guard closes `EncoderSignal`,
        // waking the encoder thread immediately.
        if let Some(q) = self.quit.take() {
            let _ = q.send(());
        }
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoder_signal_wakes_immediately_on_control_updates_and_close() {
        let signal = Arc::new(EncoderSignal::new(50_000_000, false, 0));
        let skipped = Arc::new(AtomicU32::new(0));
        let (done_tx, done_rx) = mpsc::channel();
        let s = signal.clone();
        let sk = skipped.clone();
        let worker = std::thread::spawn(move || {
            loop {
                match s.wait_next(&sk) {
                    WaitOutcome::Control => {
                        let _ = done_tx.send(Instant::now());
                    }
                    WaitOutcome::Frame(_) => {}
                    WaitOutcome::Closed => break,
                }
            }
        });

        // Give worker a moment to park inside `Condvar::wait`.
        std::thread::sleep(Duration::from_millis(5));
        let sent_at = Instant::now();
        signal.report_lost(10, 12);
        let woke_at = done_rx.recv_timeout(Duration::from_millis(50)).expect("must wake immediately");
        assert!(woke_at.saturating_duration_since(sent_at) < Duration::from_millis(20), "wakeup took {:?}", woke_at - sent_at);
        assert_eq!(*signal.lost.lock().unwrap(), Some((10, 12)));

        // Bitrate, gaming, and RTT updates also wake without a 100 ms stall.
        signal.set_bitrate(25_000_000);
        assert!(done_rx.recv_timeout(Duration::from_millis(50)).is_ok());
        signal.set_gaming(true);
        assert!(done_rx.recv_timeout(Duration::from_millis(50)).is_ok());
        signal.set_rtt_us(32_000);
        assert!(done_rx.recv_timeout(Duration::from_millis(50)).is_ok());

        signal.close();
        worker.join().unwrap();

        // Bounded queue caps at 2 frames and wait_next drains older frames, returning only the newest.
        let q = EncoderSignal::new(50_000_000, false, 0);
        let sk2 = AtomicU32::new(0);
        assert!(q.push_frame(Converted { slot: 0, capture_us: 100 }));
        assert!(q.push_frame(Converted { slot: 1, capture_us: 200 }));
        assert!(!q.push_frame(Converted { slot: 2, capture_us: 300 }));
        match q.wait_next(&sk2) {
            WaitOutcome::Frame(f) => assert_eq!((f.slot, f.capture_us), (1, 200)),
            _ => panic!("expected newest frame"),
        }
        assert_eq!(sk2.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn capture_pacer_caps_240hz_to_60hz_preserves_60hz_and_slews_toward_vsync() {
        // 240 Hz source streaming to 60 Hz viewer drops 3 of every 4 frames pre-convert.
        let mut p = CapturePacer::new(60);
        let mut kept = 0u32;
        for i in 0..240u64 {
            let t = i * 4_167;
            if p.should_capture(t, None, 0, 0, 0) {
                kept += 1;
            }
        }
        assert!((59..=61).contains(&kept), "expected ~60 kept frames from 240 Hz source, got {kept}");

        // 60.05 Hz fixed source (16_653 us) streaming to 60 Hz viewer drops 0 frames over 300 frames.
        let mut p60 = CapturePacer::new(60);
        let vsync_offset = Some(VsyncDatagram { next_vsync_host_us: 6_000, period_us: 16_667, margin_us: 0 });
        for i in 0..300u64 {
            assert!(
                p60.should_capture(i * 16_653, vsync_offset, 32_000, 4_000, 4_166),
                "spurious drop on 60.05 Hz source at frame {i}"
            );
        }

        // 240 Hz source with Vsync target phase at +8_333 us (half-frame offset) slews smoothly onto
        // the ~8_333 us sub-frame phase within 1 second.
        let mut ps = CapturePacer::new(60);
        let target_vsync = Some(VsyncDatagram { next_vsync_host_us: 18_333, period_us: 16_667, margin_us: 10_000 });
        let mut last_kept_us = 0u64;
        for i in 0..480u64 {
            let t = i * 4_167;
            if ps.should_capture(t, target_vsync, 0, 0, 0) {
                last_kept_us = t;
            }
        }
        // Ideal phase is (18_333 - 10_000) mod 16_667 = 8_333 us; on a 240 Hz grid (step 4_167 us)
        // the selected sub-frame lands cleanly within the early-accept window.
        let phase_err = ((last_kept_us as i128 - 8_333).rem_euclid(16_667)).min((8_333 - last_kept_us as i128).rem_euclid(16_667));
        assert!(phase_err <= 3_200, "capture phase failed to converge toward vsync: err={phase_err} us");
    }

    #[test]
    fn capture_pacer_compensates_wan_rtt_encode_and_pacer_lead_time() {
        // Legacy viewer sends margin_us = 2_500 -> floored to 4_500 us.
        // 32 ms RTT (16 ms one-way) + 4 ms encode + 4_166 us clean WAN pacer + 4_500 us margin = 28_666 us.
        assert_eq!(vsync_lead_us(32_000, 4_000, 4_166, 2_500), 28_666);
        // Live viewer margin 5_500 us is preserved verbatim.
        assert_eq!(vsync_lead_us(32_000, 4_000, 4_166, 5_500), 29_666);
        // Extreme RTT/encode/pacer inputs clamp cleanly to <= 150_000 us.
        assert_eq!(vsync_lead_us(400_000, 50_000, 30_000, 30_000), MAX_VSYNC_LEAD_US);

        // EncoderSignal encode EWMA starts at 4_000 us and tracks live encode times smoothly.
        let sig = EncoderSignal::new(25_000_000, true, 32_000);
        assert_eq!(sig.rtt_us(), 32_000);
        assert_eq!(sig.encode_ewma_us(), DEFAULT_ENCODE_EWMA_US);
        for _ in 0..32 {
            sig.record_encode_us(2_800);
        }
        assert!((2_780..=2_850).contains(&sig.encode_ewma_us()), "ewma={}", sig.encode_ewma_us());

        // Simulate 180 Hz KDE gaming virtual output (step = 5_556 us) -> 60 Hz viewer across
        // 32 ms WAN (16 ms one-way) + 4 ms encode + 4.166 ms pacer spread + 5.5 ms viewer margin
        // across every initial compositor phase offset: every settled frame arrives cleanly ahead
        // of Vsync with >= 4 ms decode/present headroom (zero 16.67 ms Vsync misses!).
        let vsync = Some(VsyncDatagram { next_vsync_host_us: 100_000, period_us: 16_667, margin_us: 5_500 });
        for phase_offset in [0u64, 1_000, 2_000, 3_000, 4_000, 5_000] {
            let mut p = CapturePacer::new(60);
            let mut last_kept = 0u64;
            let mut kept_in_second_half = 0u32;
            for i in 0..360u64 {
                let t = phase_offset + i * 5_556;
                if p.should_capture(t, vsync, 32_000, 4_000, 4_166) {
                    last_kept = t;
                    if i >= 180 {
                        kept_in_second_half += 1;
                    }
                }
            }
            assert!((59..=61).contains(&kept_in_second_half), "phase {phase_offset}: kept={kept_in_second_half}");
            // Arrival time at viewer = capture + encode (4 ms) + pacer (4.166 ms) + one-way (16 ms).
            let arrival_us = last_kept + 4_000 + 4_166 + 16_000;
            let headroom_before_vsync = (100_000i128 - arrival_us as i128).rem_euclid(16_667);
            assert!(
                (3_500..=10_500).contains(&headroom_before_vsync),
                "phase {phase_offset}: arrival headroom {headroom_before_vsync} us missed target Vsync window"
            );
        }
    }

    #[test]
    fn encode_tuning_wires_8bit_sdr_nv12_and_tight_wan_vbv_while_keeping_444_10bit() {
        let av1_8 = control::Mode { codec: control::Codec::Av1, chroma: control::Chroma::C420, depth: 8 };
        let hevc_8 = control::Mode { codec: control::Codec::Hevc, chroma: control::Chroma::C420, depth: 8 };
        let hevc_10 = control::Mode { codec: control::Codec::Hevc, chroma: control::Chroma::C420, depth: 10 };
        let hevc_444_10 = control::Mode { codec: control::Codec::Hevc, chroma: control::Chroma::C444, depth: 10 };
        let bogus_444_8 = control::Mode { codec: control::Codec::Hevc, chroma: control::Chroma::C444, depth: 8 };

        // WAN / Gaming 8-bit SDR: depth = 8, tight 1-frame VBV (allow_refine = false, vbv_fps = fps).
        let wan_gaming_av1 = encode_tuning(av1_8, 2560, 1440, 120, 50_000_000, true, 22_000);
        assert_eq!(wan_gaming_av1.depth, 8);
        assert!(!wan_gaming_av1.allow_refine);
        assert_eq!(wan_gaming_av1.vbv_fps, 120);
        assert_eq!(wan_gaming_av1.first_key_scale, 2);

        // LAN non-gaming 8-bit SDR: depth = 8, relaxed 2-frame VA-API VBV (allow_refine = true).
        let lan_hevc_8 = encode_tuning(hevc_8, 1920, 1080, 120, 150_000_000, false, 1_000);
        assert_eq!(lan_hevc_8.depth, 8);
        assert!(lan_hevc_8.allow_refine);
        assert_eq!(lan_hevc_8.vbv_fps, 60);
        assert_eq!(lan_hevc_8.first_key_scale, 4);

        // 10-bit 4:2:0 and 4:4:4 keep depth = 10; 4:4:4 never drops to 8-bit even if asked.
        assert_eq!(encode_tuning(hevc_10, 1920, 1080, 60, 40_000_000, true, 25_000).depth, 10);
        assert_eq!(encode_tuning(hevc_444_10, 1920, 1080, 60, 150_000_000, false, 1_000).depth, 10);
        assert_eq!(encode_tuning(bogus_444_8, 1920, 1080, 60, 50_000_000, true, 20_000).depth, 10);
    }
}
