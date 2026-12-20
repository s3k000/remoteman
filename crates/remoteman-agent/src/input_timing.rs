//! Host-local opt-in input latency capture for Linux (`RM_INPUT_TIMING`, `RM_INPUT_RUN`).
//!
//! Only the input consumer populates the preallocated row buffer; reader threads share
//! only [`monotonic_ns`]. When disabled, all hot-path methods reduce to a single `None`
//! branch with zero clock reads and zero allocations.

use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;

use remoteman_core::host::InputStamp;

/// Host monotonic clock frequency in Hz (`CLOCK_MONOTONIC` in nanoseconds).
pub const CLOCK_FREQ_HZ: i64 = 1_000_000_000;

const LIMIT: usize = u16::MAX as usize;
const COLUMNS: &str =
    "id,kind,route,backend,seq,recv,queued,dequeued,send_start,send_end,done,accepted";

/// Monotonic host clock in nanoseconds (`CLOCK_MONOTONIC` on Unix).
pub fn monotonic_ns() -> i64 {
    #[cfg(unix)]
    {
        // SAFETY: `libc::timespec` is a plain C struct; zero-initialization is valid
        // and `clock_gettime` writes both fields on success.
        let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } == 0 {
            return (ts.tv_sec as i64)
                .saturating_mul(CLOCK_FREQ_HZ)
                .saturating_add(ts.tv_nsec as i64);
        }
        0
    }
    #[cfg(not(unix))]
    {
        0
    }
}

struct Row {
    stamp: InputStamp,
    backend: &'static str,
    send_start: i64,
    send_end: i64,
    done: i64,
    accepted: bool,
}

impl Row {
    fn new(stamp: InputStamp) -> Self {
        Self {
            stamp,
            backend: "none",
            send_start: 0,
            send_end: 0,
            done: 0,
            accepted: false,
        }
    }

    fn write(&self, out: &mut impl Write, id: usize) -> io::Result<()> {
        let InputStamp { kind, route, seq, recv, queued, dequeued } = self.stamp;
        writeln!(
            out,
            "{id},{kind},{route},{},{seq},{recv},{queued},{dequeued},{},{},{},{}",
            self.backend,
            self.send_start,
            self.send_end,
            self.done,
            u8::from(self.accepted),
        )
    }
}

struct Config {
    path: PathBuf,
    run: u8,
}

impl Config {
    fn parse(path: PathBuf, run: Option<&str>) -> Option<Self> {
        if !path.is_absolute() {
            return None;
        }
        let run = match run {
            None | Some("") => 1,
            Some(raw) => {
                if !raw.bytes().all(|c| c.is_ascii_digit()) {
                    return None;
                }
                let parsed = raw.parse::<u8>().ok()?;
                if parsed == 0 {
                    return None;
                }
                parsed
            }
        };
        Some(Self { path, run })
    }
}

struct Capture {
    file: File,
    rows: Vec<Row>,
    dropped: u64,
    open: Option<Row>,
}

impl Capture {
    fn create(config: Config) -> io::Result<Self> {
        if monotonic_ns() <= 0 {
            return Err(io::Error::other("monotonic clock unavailable"));
        }
        let mut rows = Vec::new();
        rows.try_reserve_exact(LIMIT).map_err(io::Error::other)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&config.path)?;
        writeln!(file, "#rm-input-v2-linux,host,{},{CLOCK_FREQ_HZ}\n{COLUMNS}", config.run)?;
        Ok(Self { file, rows, dropped: 0, open: None })
    }

    fn finish(self) -> io::Result<()> {
        // An interrupted handler must never produce a complete-looking file.
        if self.open.is_some() {
            return Err(io::Error::other("unfinished input"));
        }
        let mut out = BufWriter::new(self.file);
        let (mut accepted, mut refused) = (0usize, 0usize);
        for (index, row) in self.rows.iter().enumerate() {
            if row.accepted {
                accepted += 1;
            } else {
                refused += 1;
            }
            row.write(&mut out, index + 1)?;
        }
        let rows = self.rows.len();
        writeln!(out, "#end,{rows},{}", self.dropped)?;
        out.flush()?;
        out.get_ref().sync_all()?;
        tracing::info!(
            rows,
            dropped = self.dropped,
            accepted,
            refused,
            "input timing complete"
        );
        Ok(())
    }
}

/// Opt-in host-local input latency recorder (`RM_INPUT_TIMING=<abs_path>`, `RM_INPUT_RUN=<1..=255>`).
/// Zero overhead when disabled (`None` fastpath, no clock calls).
#[derive(Default)]
pub struct Timing {
    pending: Option<Config>,
    active: Option<Capture>,
}

impl Timing {
    pub fn from_env() -> Self {
        let Some(path) = std::env::var_os("RM_INPUT_TIMING") else {
            return Self::default();
        };
        if path.is_empty() {
            return Self::default();
        }
        let run = match std::env::var("RM_INPUT_RUN") {
            Ok(value) => Some(value),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                tracing::warn!("input timing needs an absolute path and RM_INPUT_RUN in 1..=255");
                return Self::default();
            }
        };
        let pending = Config::parse(PathBuf::from(path), run.as_deref());
        if pending.is_none() {
            tracing::warn!("input timing needs an absolute path and RM_INPUT_RUN in 1..=255");
        }
        Self { pending, active: None }
    }

    /// Construct a capture config directly (primarily for unit tests).
    #[allow(dead_code)]
    pub fn with_path(path: PathBuf, run: u8) -> Self {
        let pending = (path.is_absolute() && run != 0).then_some(Config { path, run });
        if pending.is_none() {
            tracing::warn!("input timing needs an absolute path and run in 1..=255");
        }
        Self { pending, active: None }
    }

    #[inline]
    pub fn enabled(&self) -> bool {
        self.pending.is_some() || self.active.is_some()
    }

    pub fn clock(&self) -> Option<fn() -> i64> {
        self.enabled().then_some(monotonic_ns)
    }

    /// Consume the capture request when a session starts. A file error logs a
    /// warning and leaves timing disabled without disturbing the session or
    /// silently recording a later client.
    pub fn connected(&mut self) {
        let Some(config) = self.pending.take() else {
            return;
        };
        match Capture::create(config) {
            Ok(capture) => self.active = Some(capture),
            Err(error) => tracing::warn!(%error, "could not start input timing"),
        }
    }

    #[inline]
    pub fn begin(&mut self, stamp: InputStamp) {
        let Some(capture) = &mut self.active else {
            return;
        };
        debug_assert!(capture.open.is_none());
        capture.open = Some(Row::new(stamp));
    }

    #[inline]
    pub fn record_send(
        &mut self,
        backend: &'static str,
        send_start: i64,
        send_end: i64,
        accepted: bool,
    ) {
        let Some(row) = self.active.as_mut().and_then(|c| c.open.as_mut()) else {
            return;
        };
        row.backend = backend;
        row.send_start = send_start;
        row.send_end = send_end;
        row.accepted = accepted;
    }

    #[inline]
    pub fn end(&mut self) {
        let Some(capture) = &mut self.active else {
            return;
        };
        let Some(mut row) = capture.open.take() else {
            return;
        };
        if capture.rows.len() >= LIMIT {
            capture.dropped = capture.dropped.saturating_add(1);
        } else {
            row.done = monotonic_ns();
            capture.rows.push(row);
        }
    }

    pub fn finish(&mut self) {
        if let Some(capture) = self.active.take()
            && let Err(error) = capture.finish()
        {
            tracing::warn!(%error, "could not finish input timing");
        }
    }
}

impl Drop for Timing {
    fn drop(&mut self) {
        // Flush cleanly when the session shuts down without an explicit finish,
        // unless unwinding from a panic where the capture may be truncated.
        if !std::thread::panicking() {
            self.finish();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    const STAMP: InputStamp = InputStamp {
        kind: "rel",
        route: "datagram",
        seq: 42,
        recv: 100,
        queued: 110,
        dequeued: 120,
    };

    fn unique_path(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "rm-linux-timing-{tag}-{}-{}-{seq}.csv",
            std::process::id(),
            monotonic_ns()
        ))
    }

    #[test]
    fn disabled_default_has_no_clock_and_no_side_effects() {
        let mut timing = Timing::default();
        assert!(!timing.enabled());
        assert!(timing.clock().is_none());
        timing.connected();
        timing.begin(STAMP);
        timing.record_send("uhid", 130, 140, true);
        timing.end();
        timing.finish();
        assert!(!timing.enabled());
        assert!(timing.clock().is_none());
    }

    #[test]
    fn config_validates_absolute_path_and_run_range() {
        let abs = std::env::temp_dir().join("rm-config-check.csv");
        assert!(Config::parse(PathBuf::from("relative.csv"), Some("1")).is_none());
        assert!(Config::parse(PathBuf::from(""), None).is_none());
        for bad in ["0", "256", "+1", "-1", " 1", "1 ", "0xff", "abc"] {
            assert!(Config::parse(abs.clone(), Some(bad)).is_none(), "expected reject for {bad:?}");
        }
        assert_eq!(Config::parse(abs.clone(), None).unwrap().run, 1);
        assert_eq!(Config::parse(abs.clone(), Some("")).unwrap().run, 1);
        assert_eq!(Config::parse(abs.clone(), Some("1")).unwrap().run, 1);
        assert_eq!(Config::parse(abs.clone(), Some("255")).unwrap().run, 255);

        assert!(!Timing::with_path(PathBuf::from("relative.csv"), 1).enabled());
        assert!(!Timing::with_path(abs, 0).enabled());
    }

    #[test]
    fn full_lifecycle_writes_header_rows_and_footer() {
        let path = unique_path("lifecycle");
        let mut timing = Timing::with_path(path.clone(), 7);
        assert!(timing.enabled());
        assert!(timing.clock().is_some());

        // Finishing before connected() creates nothing and leaves config pending.
        timing.finish();
        assert!(!path.exists());
        assert!(timing.enabled());

        timing.connected();
        assert!(timing.enabled());
        assert!(timing.clock().is_some());
        let header = fs::read_to_string(&path).unwrap();
        assert_eq!(
            header,
            format!("#rm-input-v2-linux,host,7,{CLOCK_FREQ_HZ}\n{COLUMNS}\n")
        );

        timing.begin(STAMP);
        timing.record_send("uhid", 130, 145, true);
        timing.end();

        timing.begin(InputStamp { kind: "abs", route: "stream", seq: 43, recv: 200, queued: 210, dequeued: 220 });
        timing.record_send("uhid-abs", 230, 250, true);
        timing.end();

        timing.begin(InputStamp { kind: "key_down", route: "stream", seq: 44, recv: 300, queued: 310, dequeued: 320 });
        timing.record_send("eis", 330, 360, false);
        timing.end();

        // An event without record_send still produces a well-formed row.
        timing.begin(InputStamp { kind: "rel", route: "preview", seq: 0, recv: 400, queued: 410, dequeued: 420 });
        timing.end();

        // No per-event disk writes before finish().
        assert_eq!(fs::read_to_string(&path).unwrap(), header);

        timing.finish();
        assert!(!timing.enabled());
        assert!(timing.clock().is_none());

        let data = fs::read_to_string(&path).unwrap();
        let lines: Vec<_> = data.lines().collect();
        assert_eq!(lines.len(), 7);
        assert_eq!(lines[0], "#rm-input-v2-linux,host,7,1000000000");
        assert_eq!(lines[1], COLUMNS);

        let check_row = |line: &str, expected_prefix: &str, expected_accepted: &str| {
            let fields: Vec<_> = line.split(',').collect();
            assert_eq!(fields.len(), 12, "row: {line}");
            assert!(line.starts_with(expected_prefix), "row: {line}");
            assert!(fields[10].parse::<i64>().unwrap() > 0, "done timestamp missing: {line}");
            assert_eq!(fields[11], expected_accepted, "row: {line}");
        };
        check_row(lines[2], "1,rel,datagram,uhid,42,100,110,120,130,145,", "1");
        check_row(lines[3], "2,abs,stream,uhid-abs,43,200,210,220,230,250,", "1");
        check_row(lines[4], "3,key_down,stream,eis,44,300,310,320,330,360,", "0");
        check_row(lines[5], "4,rel,preview,none,0,400,410,420,0,0,", "0");
        assert_eq!(lines[6], "#end,4,0");

        // Second connected() after finish() must not re-open or alter the file.
        timing.connected();
        assert!(!timing.enabled());
        assert_eq!(fs::read_to_string(&path).unwrap(), data);

        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn existing_file_is_never_overwritten() {
        let path = unique_path("existing");
        let sentinel = "do-not-overwrite\n";
        fs::write(&path, sentinel).unwrap();

        let mut timing = Timing::with_path(path.clone(), 2);
        assert!(timing.enabled());
        timing.connected();
        assert!(!timing.enabled());
        assert!(timing.clock().is_none());

        timing.begin(STAMP);
        timing.record_send("uhid", 130, 140, true);
        timing.end();
        timing.finish();

        assert_eq!(fs::read_to_string(&path).unwrap(), sentinel);
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn mid_row_abort_omits_footer() {
        // Explicit finish() with an open row.
        let path1 = unique_path("abort-finish");
        {
            let mut timing = Timing::with_path(path1.clone(), 3);
            timing.connected();
            timing.begin(STAMP);
            timing.record_send("uhid", 130, 140, true);
            timing.end();
            timing.begin(STAMP);
            timing.record_send("uhid", 150, 160, true);
            timing.finish();
        }
        let data1 = fs::read_to_string(&path1).unwrap();
        assert!(data1.starts_with("#rm-input-v2-linux,host,3,1000000000\n"));
        assert!(!data1.contains("#end"));
        fs::remove_file(&path1).unwrap();

        // Drop with an open row.
        let path2 = unique_path("abort-drop");
        {
            let mut timing = Timing::with_path(path2.clone(), 4);
            timing.connected();
            timing.begin(STAMP);
        }
        let data2 = fs::read_to_string(&path2).unwrap();
        assert!(data2.starts_with("#rm-input-v2-linux,host,4,1000000000\n"));
        assert!(!data2.contains("#end"));
        fs::remove_file(&path2).unwrap();
    }

    #[test]
    fn drop_flushes_completed_capture() {
        let path = unique_path("drop-flush");
        {
            let mut timing = Timing::with_path(path.clone(), 5);
            timing.connected();
            timing.begin(STAMP);
            timing.record_send("wlroots", 130, 135, true);
            timing.end();
        }
        let data = fs::read_to_string(&path).unwrap();
        let lines: Vec<_> = data.lines().collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0], "#rm-input-v2-linux,host,5,1000000000");
        assert_eq!(lines[1], COLUMNS);
        assert!(lines[2].starts_with("1,rel,datagram,wlroots,42,100,110,120,130,135,"));
        assert!(lines[2].ends_with(",1"));
        assert_eq!(lines[3], "#end,1,0");
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn buffer_limit_counts_dropped_rows_without_overflow() {
        let path = unique_path("limit");
        {
            let mut timing = Timing::with_path(path.clone(), 1);
            timing.connected();
            for _ in 0..LIMIT {
                timing.begin(STAMP);
                timing.record_send("uhid", 130, 131, true);
                timing.end();
            }
            for _ in 0..3 {
                timing.begin(STAMP);
                timing.record_send("uhid", 130, 131, true);
                timing.end();
            }
        }
        let data = fs::read_to_string(&path).unwrap();
        assert_eq!(data.lines().count(), LIMIT + 3);
        assert!(data.ends_with("#end,65535,3\n"));
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn monotonic_clock_is_positive_and_non_decreasing() {
        let mut prev = monotonic_ns();
        assert!(prev > 0);
        for _ in 0..64 {
            let next = monotonic_ns();
            assert!(next >= prev, "clock went backwards: {prev} -> {next}");
            prev = next;
        }
    }
}
