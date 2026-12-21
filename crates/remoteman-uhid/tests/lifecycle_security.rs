//! Security, boundary/fuzz, control-event race, and disconnect stress tests for
//! `remoteman-uhid`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use remoteman_proto::input::{Button, Event};
use remoteman_uhid::descriptor::{
    ABS_POINTER_DESCRIPTOR, ABS_POINTER_MAX, ABS_POINTER_REPORT_ID, ABS_POINTER_REPORT_LEN,
    CONSUMER_REPORT_ID, CONSUMER_REPORT_LEN, KEYBOARD_DESCRIPTOR, KEYBOARD_REPORT_ID,
    KEYBOARD_REPORT_LEN, MOUSE_DESCRIPTOR, MOUSE_FEATURE_RES_MULT_ID, MOUSE_REPORT_ID,
    MOUSE_REPORT_LEN, device_spec,
};
use remoteman_uhid::guard::LEASE_TIMEOUT;
use remoteman_uhid::io::MockUhidChannel;
use remoteman_uhid::report::{KeyboardState, normalized_to_abs15};
use remoteman_uhid::types::WHEEL_HI_RES_MULTIPLIER;
use remoteman_uhid::uapi::{
    DecodedEvent, HID_MAX_DESCRIPTOR_SIZE, UHID_CLOSE, UHID_DATA_MAX, UHID_EVENT_SIZE,
    UHID_FEATURE_REPORT, UHID_GET_REPORT, UHID_GET_REPORT_REPLY, UHID_INPUT_REPORT, UHID_OPEN,
    UHID_OUTPUT, UHID_OUTPUT_REPORT, UHID_SET_REPORT, UHID_SET_REPORT_REPLY, UHID_STOP,
    decode_event,
};
use remoteman_uhid::validator::validate_descriptor;
use remoteman_uhid::{
    DeviceRole, Error, InputBackendMode, RouteOutcome, RouteState, StatusTracker, UhidChannel,
    UhidDeviceSet,
};

const ERRNO_EINVAL: u16 = 22;

#[derive(Debug, Clone, PartialEq, Eq)]
enum ChannelOp {
    Input(DeviceRole, Vec<u8>),
    Destroy(DeviceRole),
}

struct RecordingChannel {
    role: DeviceRole,
    mock: Arc<MockUhidChannel>,
    ops: Arc<Mutex<Vec<ChannelOp>>>,
    send_calls: Arc<AtomicUsize>,
    destroy_calls: Arc<AtomicUsize>,
}

struct ChannelHandles {
    mock: Arc<MockUhidChannel>,
    send_calls: Arc<AtomicUsize>,
    destroy_calls: Arc<AtomicUsize>,
}

impl RecordingChannel {
    fn new(
        role: DeviceRole,
        session: &str,
        ops: Arc<Mutex<Vec<ChannelOp>>>,
    ) -> (Self, ChannelHandles) {
        let spec = device_spec(role, session);
        let mock = Arc::new(MockUhidChannel::new(&spec));
        let send_calls = Arc::new(AtomicUsize::new(0));
        let destroy_calls = Arc::new(AtomicUsize::new(0));
        let ch = Self {
            role,
            mock: Arc::clone(&mock),
            ops,
            send_calls: Arc::clone(&send_calls),
            destroy_calls: Arc::clone(&destroy_calls),
        };
        let handles = ChannelHandles {
            mock,
            send_calls,
            destroy_calls,
        };
        (ch, handles)
    }
}

impl UhidChannel for RecordingChannel {
    fn send_input(&self, report: &[u8]) -> Result<(), Error> {
        self.send_calls.fetch_add(1, Ordering::SeqCst);
        let res = self.mock.send_input(report);
        if res.is_ok() {
            self.ops
                .lock()
                .unwrap()
                .push(ChannelOp::Input(self.role, report.to_vec()));
        }
        res
    }

    fn destroy(&self) -> Result<(), Error> {
        self.destroy_calls.fetch_add(1, Ordering::SeqCst);
        let res = self.mock.destroy();
        self.ops
            .lock()
            .unwrap()
            .push(ChannelOp::Destroy(self.role));
        res
    }

    fn resolution_multiplier(&self) -> u8 {
        self.mock.resolution_multiplier()
    }

    fn horizontal_resolution_multiplier(&self) -> u8 {
        self.mock.horizontal_resolution_multiplier()
    }

    fn led_state(&self) -> u8 {
        self.mock.led_state()
    }

    fn is_started(&self) -> bool {
        self.mock.is_started()
    }

    fn is_opened(&self) -> bool {
        self.mock.is_opened()
    }

    fn is_alive(&self) -> bool {
        self.mock.is_alive()
    }

    fn uniq(&self) -> &str {
        self.mock.uniq()
    }
}

fn make_full_set(
    session: &str,
) -> (
    UhidDeviceSet,
    ChannelHandles,
    ChannelHandles,
    ChannelHandles,
    Arc<Mutex<Vec<ChannelOp>>>,
) {
    let ops = Arc::new(Mutex::new(Vec::new()));
    let (mouse_ch, mouse) = RecordingChannel::new(DeviceRole::Mouse, session, Arc::clone(&ops));
    let (kb_ch, kb) = RecordingChannel::new(DeviceRole::Keyboard, session, Arc::clone(&ops));
    let (abs_ch, abs) = RecordingChannel::new(DeviceRole::AbsPointer, session, Arc::clone(&ops));
    let set = UhidDeviceSet::from_channels(
        Some(Box::new(mouse_ch)),
        Some(Box::new(kb_ch)),
        Some(Box::new(abs_ch)),
    );
    (set, mouse, kb, abs, ops)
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

fn decode_mouse_report(report: &[u8]) -> (u8, u8, i16, i16, i16, i16) {
    assert_eq!(report.len(), MOUSE_REPORT_LEN);
    (
        report[0],
        report[1],
        i16::from_le_bytes([report[2], report[3]]),
        i16::from_le_bytes([report[4], report[5]]),
        i16::from_le_bytes([report[6], report[7]]),
        i16::from_le_bytes([report[8], report[9]]),
    )
}

fn decode_abs_report(report: &[u8]) -> (u8, u8, u16, u16) {
    assert_eq!(report.len(), ABS_POINTER_REPORT_LEN);
    (
        report[0],
        report[1],
        u16::from_le_bytes([report[2], report[3]]),
        u16::from_le_bytes([report[4], report[5]]),
    )
}

fn assert_valid_mouse_report(report: &[u8]) {
    let (id, buttons, dx, dy, wheel, pan) = decode_mouse_report(report);
    assert_eq!(id, MOUSE_REPORT_ID);
    assert_eq!(buttons & !0x1F, 0, "mouse pad bits must stay zero");
    assert!((-32767..=32767).contains(&dx), "invalid mouse dx={dx}");
    assert!((-32767..=32767).contains(&dy), "invalid mouse dy={dy}");
    assert!(
        (-32767..=32767).contains(&wheel),
        "invalid mouse wheel={wheel}"
    );
    assert!((-32767..=32767).contains(&pan), "invalid mouse pan={pan}");
}

fn assert_valid_abs_report(report: &[u8]) {
    let (id, buttons, x, y) = decode_abs_report(report);
    assert_eq!(id, ABS_POINTER_REPORT_ID);
    assert_eq!(buttons & !0x1F, 0, "abs pad bits must stay zero");
    assert!(x <= ABS_POINTER_MAX, "abs x={x} out of bounds");
    assert!(y <= ABS_POINTER_MAX, "abs y={y} out of bounds");
}

fn assert_valid_keyboard_or_consumer_report(report: &[u8]) {
    assert!(!report.is_empty(), "empty keyboard/consumer report");
    match report[0] {
        KEYBOARD_REPORT_ID => {
            assert_eq!(report.len(), KEYBOARD_REPORT_LEN);
            assert_eq!(
                report[2] & 0x0F,
                0,
                "reserved usages 0x00..=0x03 pad bits must stay zero"
            );
        }
        CONSUMER_REPORT_ID => {
            assert_eq!(report.len(), CONSUMER_REPORT_LEN);
            assert_eq!(
                report[1] & !0x7F,
                0,
                "consumer top pad bit must stay zero"
            );
        }
        other => panic!("unexpected keyboard/consumer report ID {other}"),
    }
}

fn assert_no_ctrl_alt_del_report(reports: &[Vec<u8>]) {
    for report in reports {
        if report.first() == Some(&KEYBOARD_REPORT_ID) {
            assert_eq!(report.len(), KEYBOARD_REPORT_LEN);
            let has_ctrl = (report[1] & 0x11) != 0;
            let has_alt = (report[1] & 0x44) != 0;
            let has_del = (report[2 + (0x4C >> 3)] & (1u8 << (0x4C & 7))) != 0;
            let has_kp_del = (report[2 + (0x63 >> 3)] & (1u8 << (0x63 & 7))) != 0;
            assert!(
                !(has_ctrl && has_alt && (has_del || has_kp_del)),
                "Ctrl+Alt+Del simultaneously set in keyboard report: {report:02x?}"
            );
        }
    }
}

fn assert_no_sysrq_report(reports: &[Vec<u8>]) {
    const PRTSC_IDX: usize = 0x46 >> 3;
    const PRTSC_MASK: u8 = 1u8 << (0x46 & 7);
    for report in reports {
        if report.first() == Some(&KEYBOARD_REPORT_ID) {
            assert_eq!(report.len(), KEYBOARD_REPORT_LEN);
            let has_alt = (report[1] & 0x44) != 0;
            let has_prtsc = (report[2 + PRTSC_IDX] & PRTSC_MASK) != 0;
            if has_alt && has_prtsc {
                let other_non_modifier = report[2..].iter().enumerate().any(|(idx, &byte)| {
                    let masked = if idx == PRTSC_IDX {
                        byte & !PRTSC_MASK
                    } else {
                        byte
                    };
                    masked != 0
                });
                assert!(
                    !other_non_modifier,
                    "Alt+SysRq+key simultaneously set in keyboard report: {report:02x?}"
                );
            }
        }
    }
}

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

#[test]
fn stress_1000_connect_disconnect_cycles_release_and_destroy_cleanly() {
    let status = StatusTracker::new(InputBackendMode::UhidFull);
    let mut prev = status.snapshot();

    for cycle in 0..1000usize {
        let session = format!("stress-{cycle}");
        let (mut set, mouse, kb, abs, ops) = make_full_set(&session);
        status.set_route(Some("uhid-full"), RouteState::Active, None);
        assert!(set.is_alive());
        assert!(!set.any_held());

        let key_usage = 0x04 + (cycle % 24) as u16;
        if cycle % 2 == 0 {
            assert_eq!(
                set.inject(&Event::PointerTo { x: 0.25, y: 0.75 }, true, &status),
                RouteOutcome::Handled
            );
            assert_eq!(
                set.inject(
                    &Event::ButtonAt {
                        x: 0.25,
                        y: 0.75,
                        button: Button::Left,
                        down: true,
                    },
                    true,
                    &status
                ),
                RouteOutcome::Handled
            );
            assert_eq!(
                set.inject(
                    &Event::Button {
                        button: Button::Left,
                        down: false,
                    },
                    true,
                    &status
                ),
                RouteOutcome::Handled
            );
            assert_eq!(
                set.inject(&Event::PointerBy { dx: 7.0, dy: -3.0 }, true, &status),
                RouteOutcome::Handled
            );
            assert_eq!(
                set.inject(
                    &Event::Button {
                        button: Button::Left,
                        down: true,
                    },
                    true,
                    &status
                ),
                RouteOutcome::Handled
            );
            assert_eq!(
                set.inject(&Event::Scroll { dx: 40.0, dy: 40.0 }, true, &status),
                RouteOutcome::Handled
            );
            assert_eq!(
                set.inject(
                    &Event::Key {
                        usage: key_usage,
                        down: true,
                    },
                    true,
                    &status
                ),
                RouteOutcome::Handled
            );
            assert_eq!(
                set.inject(
                    &Event::Key {
                        usage: 0x7F,
                        down: true,
                    },
                    true,
                    &status
                ),
                RouteOutcome::Handled
            );
            assert!(set.any_held());

            ops.lock().unwrap().clear();
            drop(set);

            let log = ops.lock().unwrap().clone();
            assert_eq!(log.len(), 6, "cycle {cycle}: expected 3 releases + 3 destroys");
            assert_eq!(
                log[0],
                ChannelOp::Input(DeviceRole::Mouse, vec![MOUSE_REPORT_ID, 0, 0, 0, 0, 0, 0, 0, 0, 0])
            );
            let mut zero_kb = vec![0u8; KEYBOARD_REPORT_LEN];
            zero_kb[0] = KEYBOARD_REPORT_ID;
            assert_eq!(log[1], ChannelOp::Input(DeviceRole::Keyboard, zero_kb));
            assert_eq!(
                log[2],
                ChannelOp::Input(DeviceRole::Keyboard, vec![CONSUMER_REPORT_ID, 0])
            );
            assert_eq!(log[3], ChannelOp::Destroy(DeviceRole::Mouse));
            assert_eq!(log[4], ChannelOp::Destroy(DeviceRole::Keyboard));
            assert_eq!(log[5], ChannelOp::Destroy(DeviceRole::AbsPointer));
        } else {
            let set_hi = make_set_report(
                cycle as u32,
                MOUSE_FEATURE_RES_MULT_ID,
                UHID_FEATURE_REPORT,
                &[MOUSE_FEATURE_RES_MULT_ID, 0x03],
            );
            assert!(mouse.mock.simulate_kernel_event(&set_hi).is_some());
            assert_eq!(set.wheel_multiplier(), WHEEL_HI_RES_MULTIPLIER);

            assert_eq!(
                set.inject(&Event::PointerBy { dx: -5.0, dy: 4.0 }, true, &status),
                RouteOutcome::Handled
            );
            assert_eq!(
                set.inject(&Event::Scroll { dx: 0.0, dy: 40.0 }, true, &status),
                RouteOutcome::Handled
            );
            assert_eq!(
                set.inject(
                    &Event::Button {
                        button: Button::Right,
                        down: true,
                    },
                    true,
                    &status
                ),
                RouteOutcome::Handled
            );
            assert_eq!(
                set.inject(
                    &Event::Button {
                        button: Button::Right,
                        down: false,
                    },
                    true,
                    &status
                ),
                RouteOutcome::Handled
            );
            assert_eq!(
                set.inject(&Event::PointerTo { x: 0.75, y: 0.25 }, true, &status),
                RouteOutcome::Handled
            );
            assert_eq!(
                set.inject(
                    &Event::ButtonAt {
                        x: 0.75,
                        y: 0.25,
                        button: Button::Right,
                        down: true,
                    },
                    true,
                    &status
                ),
                RouteOutcome::Handled
            );
            assert_eq!(
                set.inject(
                    &Event::Key {
                        usage: key_usage,
                        down: true,
                    },
                    true,
                    &status
                ),
                RouteOutcome::Handled
            );
            assert_eq!(
                set.inject(
                    &Event::Key {
                        usage: 0x80,
                        down: true,
                    },
                    true,
                    &status
                ),
                RouteOutcome::Handled
            );
            assert!(set.any_held());

            ops.lock().unwrap().clear();
            set.release_all_and_destroy();
            assert!(!set.any_held(), "cycle {cycle}: held state stuck after teardown");
            assert!(!set.is_alive(), "cycle {cycle}: set still alive after teardown");
            // Second teardown + Drop must be strictly idempotent with zero extra channel ops.
            set.release_all_and_destroy();
            drop(set);

            let log = ops.lock().unwrap().clone();
            assert_eq!(log.len(), 6, "cycle {cycle}: expected 3 releases + 3 destroys");
            let mut zero_kb = vec![0u8; KEYBOARD_REPORT_LEN];
            zero_kb[0] = KEYBOARD_REPORT_ID;
            assert_eq!(log[0], ChannelOp::Input(DeviceRole::Keyboard, zero_kb));
            assert_eq!(
                log[1],
                ChannelOp::Input(DeviceRole::Keyboard, vec![CONSUMER_REPORT_ID, 0])
            );
            match &log[2] {
                ChannelOp::Input(DeviceRole::AbsPointer, bytes) => {
                    assert_valid_abs_report(bytes);
                    assert_eq!(bytes[1], 0, "abs buttons must be released to 0");
                }
                other => panic!("cycle {cycle}: expected abs release third, got {other:?}"),
            }
            assert_eq!(log[3], ChannelOp::Destroy(DeviceRole::Mouse));
            assert_eq!(log[4], ChannelOp::Destroy(DeviceRole::Keyboard));
            assert_eq!(log[5], ChannelOp::Destroy(DeviceRole::AbsPointer));
        }

        assert!(mouse.mock.is_destroyed() && !mouse.mock.is_alive());
        assert!(kb.mock.is_destroyed() && !kb.mock.is_alive());
        assert!(abs.mock.is_destroyed() && !abs.mock.is_alive());

        let snap = status.snapshot();
        assert!(
            snap.uhid_mouse > prev.uhid_mouse,
            "cycle {cycle}: uhid_mouse not monotonic"
        );
        assert!(
            snap.uhid_relative > prev.uhid_relative,
            "cycle {cycle}: uhid_relative not monotonic"
        );
        assert!(
            snap.uhid_keyboard > prev.uhid_keyboard,
            "cycle {cycle}: uhid_keyboard not monotonic"
        );
        assert!(
            snap.uhid_abs > prev.uhid_abs,
            "cycle {cycle}: uhid_abs not monotonic"
        );
        prev = snap;
    }

    assert_eq!(prev.uhid_relative, 1000);
    assert_eq!(prev.uhid_mouse, 500 * 3 + 500 * 4);
    assert_eq!(prev.uhid_keyboard, 1000 * 2);
    assert_eq!(prev.uhid_abs, 500 * 3 + 500 * 2);
}

#[test]
fn nkro_12_simultaneous_keys_abrupt_disconnect_releases_in_strict_order() {
    let status = StatusTracker::new(InputBackendMode::UhidFull);

    // 12 simultaneous Page 7 keys (exceeds 6KRO limit).
    let twelve_keys: [u16; 12] = [
        0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    ];

    // Part A: 12 NKRO keys + Consumer Mute + Mouse Left/Right buttons -> abrupt Drop.
    {
        let (mut set, mouse, kb, abs, ops) = make_full_set("nkro-rel");
        for &usage in &twelve_keys {
            assert_eq!(
                set.inject(&Event::Key { usage, down: true }, true, &status),
                RouteOutcome::Handled
            );
        }
        let kb_reports = kb.mock.reports();
        let last_kb = kb_reports.last().expect("keyboard report");
        assert_eq!(last_kb.len(), KEYBOARD_REPORT_LEN);
        assert_eq!(last_kb[0], KEYBOARD_REPORT_ID);
        for &usage in &twelve_keys {
            let byte = last_kb[2 + ((usage >> 3) as usize)];
            assert_ne!(
                byte & (1u8 << (usage & 7)),
                0,
                "NKRO bit for usage 0x{usage:02x} must be set simultaneously"
            );
        }

        // Consumer Mute (0x7F).
        assert_eq!(
            set.inject(&Event::Key { usage: 0x7F, down: true }, true, &status),
            RouteOutcome::Handled
        );
        assert_eq!(kb.mock.reports().last().unwrap(), &[CONSUMER_REPORT_ID, 0x01]);

        // Mouse Left + Right buttons on Relative channel.
        assert_eq!(
            set.inject(&Event::PointerBy { dx: 4.0, dy: -2.0 }, true, &status),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject(
                &Event::Button {
                    button: Button::Left,
                    down: true,
                },
                true,
                &status
            ),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject(
                &Event::Button {
                    button: Button::Right,
                    down: true,
                },
                true,
                &status
            ),
            RouteOutcome::Handled
        );
        assert_eq!(mouse.mock.reports().last().unwrap()[1], 0x03);

        // Attempt ButtonAt while relative chord is active: chord guard keeps all held buttons
        // on Relative Mouse so Mouse + Abs never split a chord.
        assert_eq!(
            set.inject(
                &Event::ButtonAt {
                    x: 0.5,
                    y: 0.5,
                    button: Button::Middle,
                    down: true,
                },
                true,
                &status
            ),
            RouteOutcome::Handled
        );
        assert_eq!(mouse.mock.reports().last().unwrap()[1], 0x07);
        assert!(abs.mock.reports().is_empty());

        ops.lock().unwrap().clear();
        drop(set);

        let log = ops.lock().unwrap().clone();
        assert_eq!(log.len(), 6, "expected Mouse, NKRO Kb, Consumer releases then 3 destroys");

        assert_eq!(
            log[0],
            ChannelOp::Input(
                DeviceRole::Mouse,
                vec![MOUSE_REPORT_ID, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            )
        );
        let mut zero_kb = vec![0u8; KEYBOARD_REPORT_LEN];
        zero_kb[0] = KEYBOARD_REPORT_ID;
        assert_eq!(log[1], ChannelOp::Input(DeviceRole::Keyboard, zero_kb));
        assert_eq!(
            log[2],
            ChannelOp::Input(DeviceRole::Keyboard, vec![CONSUMER_REPORT_ID, 0])
        );
        assert_eq!(log[3], ChannelOp::Destroy(DeviceRole::Mouse));
        assert_eq!(log[4], ChannelOp::Destroy(DeviceRole::Keyboard));
        assert_eq!(log[5], ChannelOp::Destroy(DeviceRole::AbsPointer));
        assert!(mouse.mock.is_destroyed() && kb.mock.is_destroyed() && abs.mock.is_destroyed());
    }

    // Part B: 12 NKRO keys + Consumer Mute + Abs Pointer buttons -> abrupt Drop.
    {
        let (mut set, mouse, kb, abs, ops) = make_full_set("nkro-abs");
        for &usage in &twelve_keys {
            assert_eq!(
                set.inject(&Event::Key { usage, down: true }, true, &status),
                RouteOutcome::Handled
            );
        }
        assert_eq!(
            set.inject(&Event::Key { usage: 0x7F, down: true }, true, &status),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject(
                &Event::ButtonAt {
                    x: 0.75,
                    y: 0.25,
                    button: Button::Left,
                    down: true,
                },
                true,
                &status
            ),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject(
                &Event::Button {
                    button: Button::Right,
                    down: true,
                },
                true,
                &status
            ),
            RouteOutcome::Handled
        );
        let last_abs = abs.mock.reports().pop().expect("abs report");
        assert_eq!(last_abs[0], ABS_POINTER_REPORT_ID);
        assert_eq!(last_abs[1], 0x03);

        ops.lock().unwrap().clear();
        drop(set);

        let log = ops.lock().unwrap().clone();
        assert_eq!(log.len(), 6, "expected NKRO Kb, Consumer, Abs releases then 3 destroys");

        let mut zero_kb = vec![0u8; KEYBOARD_REPORT_LEN];
        zero_kb[0] = KEYBOARD_REPORT_ID;
        assert_eq!(log[0], ChannelOp::Input(DeviceRole::Keyboard, zero_kb));
        assert_eq!(
            log[1],
            ChannelOp::Input(DeviceRole::Keyboard, vec![CONSUMER_REPORT_ID, 0])
        );
        match &log[2] {
            ChannelOp::Input(DeviceRole::AbsPointer, bytes) => {
                let (id, buttons, x, y) = decode_abs_report(bytes);
                assert_eq!(id, ABS_POINTER_REPORT_ID);
                assert_eq!(buttons, 0, "abs buttons must be released to 0");
                // Coordinates preserved at last known position (0.75, 0.25), not snapped to 0.
                assert_eq!((x, y), (24576, 8192));
            }
            other => panic!("expected AbsPointer neutral release third, got {other:?}"),
        }
        assert_eq!(log[3], ChannelOp::Destroy(DeviceRole::Mouse));
        assert_eq!(log[4], ChannelOp::Destroy(DeviceRole::Keyboard));
        assert_eq!(log[5], ChannelOp::Destroy(DeviceRole::AbsPointer));
        assert!(mouse.mock.is_destroyed() && kb.mock.is_destroyed() && abs.mock.is_destroyed());
    }
}

#[test]
fn ctrl_alt_del_blocked_in_every_lr_modifier_combination_and_press_order() {
    let ctrls = [0xE0u16, 0xE4u16]; // LCtrl, RCtrl
    let alts = [0xE2u16, 0xE6u16]; // LAlt, RAlt
    let dels = [0x4Cu16, 0x63u16]; // Delete Forward and Keypad '.' / Delete

    for &del in &dels {
        for &ctrl in &ctrls {
            for &alt in &alts {
                // Cover all 3 "last key" orderings (Del last, Ctrl last, Alt last) across
                // every permutation of the first two keys.
                let orders = [
                    [ctrl, alt, del],
                    [alt, ctrl, del],
                    [alt, del, ctrl],
                    [del, alt, ctrl],
                    [ctrl, del, alt],
                    [del, ctrl, alt],
                ];

                for [k1, k2, k3] in orders {
                let (mut set, mouse, kb, abs, _ops) = make_full_set("cad-guard");
                let status = StatusTracker::new(InputBackendMode::UhidFull);
                let t0 = Instant::now();

                assert_eq!(
                    set.inject_at(&Event::Key { usage: k1, down: true }, true, t0, &status),
                    RouteOutcome::Handled
                );
                assert_eq!(
                    set.inject_at(&Event::Key { usage: k2, down: true }, true, t0, &status),
                    RouteOutcome::Handled
                );
                let kb_before = kb.mock.reports().len();
                let mouse_before = mouse.mock.reports().len();
                let abs_before = abs.mock.reports().len();

                // Completing Ctrl+Alt+Del MUST be refused with zero reports emitted.
                assert_eq!(
                    set.inject_at(
                        &Event::Key {
                            usage: k3,
                            down: true,
                        },
                        true,
                        t0 + Duration::from_millis(100),
                        &status
                    ),
                    RouteOutcome::Refused,
                    "expected Refused for order [{k1:#x}, {k2:#x}, {k3:#x}]"
                );
                assert_eq!(kb.mock.reports().len(), kb_before);

                // In release_only mode, all new holds / pointer moves / scrolls are refused.
                assert_eq!(
                    set.inject_at(
                        &Event::Key {
                            usage: 0x04,
                            down: true,
                        },
                        true,
                        t0 + Duration::from_millis(120),
                        &status
                    ),
                    RouteOutcome::Refused
                );
                assert_eq!(
                    set.inject_at(
                        &Event::Key {
                            usage: 0x7F,
                            down: true,
                        },
                        true,
                        t0 + Duration::from_millis(130),
                        &status
                    ),
                    RouteOutcome::Refused
                );
                assert_eq!(
                    set.inject_at(
                        &Event::PointerBy { dx: 10.0, dy: 10.0 },
                        true,
                        t0 + Duration::from_millis(140),
                        &status
                    ),
                    RouteOutcome::Refused
                );
                assert_eq!(
                    set.inject_at(
                        &Event::Scroll { dx: 0.0, dy: 40.0 },
                        true,
                        t0 + Duration::from_millis(150),
                        &status
                    ),
                    RouteOutcome::Refused
                );
                assert_eq!(
                    set.inject_at(
                        &Event::PointerTo { x: 0.5, y: 0.5 },
                        true,
                        t0 + Duration::from_millis(160),
                        &status
                    ),
                    RouteOutcome::Refused
                );
                assert_eq!(
                    set.inject_at(
                        &Event::Button {
                            button: Button::Left,
                            down: true,
                        },
                        true,
                        t0 + Duration::from_millis(170),
                        &status
                    ),
                    RouteOutcome::Refused
                );
                assert_eq!(
                    set.inject_at(
                        &Event::ButtonAt {
                            x: 0.5,
                            y: 0.5,
                            button: Button::Left,
                            down: true,
                        },
                        true,
                        t0 + Duration::from_millis(180),
                        &status
                    ),
                    RouteOutcome::Refused
                );
                assert_eq!(kb.mock.reports().len(), kb_before);
                assert_eq!(mouse.mock.reports().len(), mouse_before);
                assert_eq!(abs.mock.reports().len(), abs_before);

                // Releasing the refused key k3 is a clean no-op and does NOT clear release_only.
                assert_eq!(
                    set.inject_at(
                        &Event::Key {
                            usage: k3,
                            down: false,
                        },
                        true,
                        t0 + Duration::from_millis(200),
                        &status
                    ),
                    RouteOutcome::Handled
                );
                assert_eq!(
                    set.inject_at(
                        &Event::Key {
                            usage: 0x04,
                            down: true,
                        },
                        true,
                        t0 + Duration::from_millis(210),
                        &status
                    ),
                    RouteOutcome::Refused
                );

                // Releasing only k2 leaves k1 held, so release_only remains active.
                assert_eq!(
                    set.inject_at(
                        &Event::Key {
                            usage: k2,
                            down: false,
                        },
                        true,
                        t0 + Duration::from_millis(250),
                        &status
                    ),
                    RouteOutcome::Handled
                );
                assert!(set.any_held());
                assert_eq!(
                    set.inject_at(
                        &Event::Key {
                            usage: 0x04,
                            down: true,
                        },
                        true,
                        t0 + Duration::from_millis(260),
                        &status
                    ),
                    RouteOutcome::Refused
                );

                // Releasing k1 clears all held keys and exits release_only.
                assert_eq!(
                    set.inject_at(
                        &Event::Key {
                            usage: k1,
                            down: false,
                        },
                        true,
                        t0 + Duration::from_millis(300),
                        &status
                    ),
                    RouteOutcome::Handled
                );
                assert!(!set.any_held());

                // Normal input works again once fully released.
                assert_eq!(
                    set.inject_at(
                        &Event::Key {
                            usage: 0x04,
                            down: true,
                        },
                        true,
                        t0 + Duration::from_millis(310),
                        &status
                    ),
                    RouteOutcome::Handled
                );
                assert_eq!(
                    set.inject_at(
                        &Event::Key {
                            usage: 0x04,
                            down: false,
                        },
                        true,
                        t0 + Duration::from_millis(320),
                        &status
                    ),
                    RouteOutcome::Handled
                );

                assert_no_ctrl_alt_del_report(&kb.mock.reports());
                }
            }
        }
    }
}

#[test]
fn boundary_and_fuzz_inputs_never_panic_or_emit_invalid_hid() {
    let (mut set, mouse, kb, abs, _ops) = make_full_set("fuzz");
    let status = StatusTracker::new(InputBackendMode::UhidFull);

    // 1. PointerBy boundary & adversarial values.
    let bad_rel = [
        (f32::NAN, 0.0),
        (0.0, f32::NAN),
        (f32::NAN, f32::NAN),
        (f32::INFINITY, 0.0),
        (0.0, f32::INFINITY),
        (f32::NEG_INFINITY, 0.0),
        (0.0, f32::NEG_INFINITY),
        (32768.0, 0.0),
        (0.0, 32768.0),
        (-32768.0, 0.0),
        (0.0, -32768.0),
        (f32::MAX, 0.0),
        (0.0, f32::MIN),
        (f32::MIN, f32::MAX),
    ];
    for (dx, dy) in bad_rel {
        let before = mouse.mock.reports().len();
        assert_eq!(
            set.inject(&Event::PointerBy { dx, dy }, true, &status),
            RouteOutcome::Refused,
            "PointerBy({dx:?}, {dy:?}) must be refused"
        );
        assert_eq!(mouse.mock.reports().len(), before);
    }

    // (0.0, 0.0) resets relative remainder and emits nothing.
    let before = mouse.mock.reports().len();
    assert_eq!(
        set.inject(&Event::PointerBy { dx: 0.0, dy: 0.0 }, true, &status),
        RouteOutcome::Handled
    );
    assert_eq!(
        set.inject(&Event::PointerBy { dx: -0.0, dy: -0.0 }, true, &status),
        RouteOutcome::Handled
    );
    assert_eq!(mouse.mock.reports().len(), before);

    // Valid edge deltas clamp cleanly to -32767..=32767.
    for (dx, dy) in [(32767.0, -32767.0), (-32767.5, 32767.5), (0.5, -0.5), (0.5, -0.5)] {
        assert_eq!(
            set.inject(&Event::PointerBy { dx, dy }, true, &status),
            RouteOutcome::Handled
        );
    }

    // 2. Scroll boundary & adversarial values at multiplier=1 and multiplier=120.
    for mult in [1u8, WHEEL_HI_RES_MULTIPLIER] {
        mouse.mock.set_resolution_multiplier(mult);

        for (dx, dy) in [
            (f32::NAN, 0.0),
            (0.0, f32::NAN),
            (f32::INFINITY, 0.0),
            (0.0, f32::INFINITY),
            (f32::NEG_INFINITY, 0.0),
            (0.0, f32::NEG_INFINITY),
        ] {
            let before = mouse.mock.reports().len();
            assert_eq!(
                set.inject(&Event::Scroll { dx, dy }, true, &status),
                RouteOutcome::Refused
            );
            assert_eq!(mouse.mock.reports().len(), before);
        }

        // Huge finite values clamp safely within -32767..=32767.
        for (dx, dy) in [(1e9, -1e9), (-1e9, 1e9), (f32::MAX, f32::MIN), (f32::MIN, f32::MAX)] {
            assert_eq!(
                set.inject(&Event::Scroll { dx, dy }, true, &status),
                RouteOutcome::Handled
            );
        }

        // Tiny sub-notch accumulation + rapid sign flips.
        for _ in 0..400 {
            assert_eq!(
                set.inject(&Event::Scroll { dx: 0.001, dy: 0.001 }, true, &status),
                RouteOutcome::Handled
            );
        }
        for i in 0..200 {
            let sign = if i % 2 == 0 { 1.0 } else { -1.0 };
            let mag = match i % 4 {
                0 => 0.001,
                1 => 15.0,
                2 => 40.0,
                _ => 123.45,
            };
            assert_eq!(
                set.inject(
                    &Event::Scroll {
                        dx: sign * mag,
                        dy: -sign * mag,
                    },
                    true,
                    &status
                ),
                RouteOutcome::Handled
            );
        }
    }

    for rep in mouse.mock.reports() {
        assert_valid_mouse_report(&rep);
    }

    // 3. PointerTo & ButtonAt boundary values.
    for (x, y) in [
        (f32::NAN, 0.5),
        (0.5, f32::NAN),
        (f32::NEG_INFINITY, 0.5),
        (0.5, f32::INFINITY),
    ] {
        let before = abs.mock.reports().len();
        assert_eq!(
            set.inject(&Event::PointerTo { x, y }, true, &status),
            RouteOutcome::Refused
        );
        assert_eq!(abs.mock.reports().len(), before);
    }
    for (x, y, exp_x, exp_y) in [
        (-1.0, 2.0, 0, ABS_POINTER_MAX),
        (2.0, -1.0, ABS_POINTER_MAX, 0),
        (0.0, 0.0, 0, 0),
        (1.0, 1.0, ABS_POINTER_MAX, ABS_POINTER_MAX),
    ] {
        assert_eq!(
            set.inject(&Event::PointerTo { x, y }, true, &status),
            RouteOutcome::Handled
        );
        let (_, buttons, ax, ay) = decode_abs_report(abs.mock.reports().last().unwrap());
        assert_eq!(buttons, 0);
        assert_eq!((ax, ay), (exp_x, exp_y));
    }

    for (x, y) in [
        (f32::NAN, 0.5),
        (0.5, f32::NAN),
        (f32::NEG_INFINITY, 0.5),
        (0.5, f32::INFINITY),
    ] {
        let before = abs.mock.reports().len();
        assert_eq!(
            set.inject(
                &Event::ButtonAt {
                    x,
                    y,
                    button: Button::Left,
                    down: true,
                },
                true,
                &status
            ),
            RouteOutcome::Refused,
            "ButtonAt({x:?}, {y:?}) must be refused"
        );
        assert_eq!(abs.mock.reports().len(), before);
    }
    for (x, y, exp_x, exp_y) in [
        (0.0, 0.0, 0, 0),
        (1.0, 1.0, ABS_POINTER_MAX, ABS_POINTER_MAX),
        (-1.0, 2.0, 0, ABS_POINTER_MAX),
        (2.0, -1.0, ABS_POINTER_MAX, 0),
        (1.001, -0.001, ABS_POINTER_MAX, 0),
    ] {
        assert_eq!(
            set.inject(
                &Event::ButtonAt {
                    x,
                    y,
                    button: Button::Left,
                    down: true,
                },
                true,
                &status
            ),
            RouteOutcome::Handled
        );
        let (_, buttons, ax, ay) = decode_abs_report(abs.mock.reports().last().unwrap());
        assert_eq!(buttons, 0x01);
        assert_eq!((ax, ay), (exp_x, exp_y));
        assert_eq!(
            set.inject(
                &Event::ButtonAt {
                    x,
                    y,
                    button: Button::Left,
                    down: false,
                },
                true,
                &status
            ),
            RouteOutcome::Handled
        );
        let (_, buttons_up, ax_up, ay_up) = decode_abs_report(abs.mock.reports().last().unwrap());
        assert_eq!(buttons_up, 0x00);
        assert_eq!((ax_up, ay_up), (exp_x, exp_y));
    }

    for rep in abs.mock.reports() {
        assert_valid_abs_report(&rep);
    }

    // 4. Key sweep across 0x0000..=0x01FF + 0xFFFF.
    for usage in (0x0000u16..=0x01FF).chain(std::iter::once(0xFFFF)) {
        let before = kb.mock.reports().len();
        let down_outcome = set.inject(&Event::Key { usage, down: true }, true, &status);
        let up_outcome = set.inject(&Event::Key { usage, down: false }, true, &status);

        if KeyboardState::is_supported_usage(usage) {
            assert_eq!(
                down_outcome,
                RouteOutcome::Handled,
                "supported usage 0x{usage:04x} down"
            );
            assert_eq!(
                up_outcome,
                RouteOutcome::Handled,
                "supported usage 0x{usage:04x} up"
            );
            let reports = kb.mock.reports();
            assert_eq!(reports.len(), before + 2);
            assert_valid_keyboard_or_consumer_report(&reports[before]);
            assert_valid_keyboard_or_consumer_report(&reports[before + 1]);
        } else {
            assert_eq!(
                down_outcome,
                RouteOutcome::Fallback,
                "unsupported usage 0x{usage:04x} down"
            );
            assert_eq!(
                up_outcome,
                RouteOutcome::Fallback,
                "unsupported usage 0x{usage:04x} up"
            );
            assert_eq!(kb.mock.reports().len(), before);
        }
    }
    assert!(!set.any_held());

    // Cumulative sweep pressing all usages without releasing first (exercises Refused on CAD).
    for usage in (0x0000u16..=0x01FF).chain(std::iter::once(0xFFFF)) {
        let out = set.inject(&Event::Key { usage, down: true }, true, &status);
        assert!(matches!(
            out,
            RouteOutcome::Handled | RouteOutcome::Fallback | RouteOutcome::Refused
        ));
    }
    let all_kb_reports = kb.mock.reports();
    for rep in &all_kb_reports {
        assert_valid_keyboard_or_consumer_report(rep);
    }
    assert_no_ctrl_alt_del_report(&all_kb_reports);
    assert_no_sysrq_report(&all_kb_reports);

    // 5. Random/adversarial buffers fed to uapi::decode_event and validator::validate_descriptor.
    let mut rng = XorShift64::new(0xD1EC_7F02_5EED_CAFE);
    let fuzz_sizes: Vec<usize> = (0..=128)
        .chain((140..=4500).step_by(37))
        .chain([
            UHID_DATA_MAX - 1,
            UHID_DATA_MAX,
            UHID_DATA_MAX + 1,
            4100,
            4102,
            4103,
            4104,
            UHID_EVENT_SIZE - 1,
            UHID_EVENT_SIZE,
            UHID_EVENT_SIZE + 1,
            HID_MAX_DESCRIPTOR_SIZE - 1,
            HID_MAX_DESCRIPTOR_SIZE,
            HID_MAX_DESCRIPTOR_SIZE + 1,
            4500,
        ])
        .collect();

    let fuzz_mouse = MockUhidChannel::new(&device_spec(DeviceRole::Mouse, "fuzz-ctl"));
    let fuzz_kb = MockUhidChannel::new(&device_spec(DeviceRole::Keyboard, "fuzz-ctl"));
    let fuzz_abs = MockUhidChannel::new(&device_spec(DeviceRole::AbsPointer, "fuzz-ctl"));

    for &len in &fuzz_sizes {
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);

        let decoded = decode_event(&buf);
        if len < 4 {
            assert_eq!(decoded, None);
        } else {
            assert!(decoded.is_some());
            if let Some(DecodedEvent::Output { data, .. } | DecodedEvent::SetReport { data, .. }) =
                decoded
            {
                assert!(data.len() <= UHID_DATA_MAX);
            }
        }
        let _ = fuzz_mouse.simulate_kernel_event(&buf);
        let _ = fuzz_kb.simulate_kernel_event(&buf);
        let _ = fuzz_abs.simulate_kernel_event(&buf);

        let _ = validate_descriptor(&buf);
    }

    // Crafted adversarial UHID_OUTPUT and UHID_SET_REPORT packets with oversized lengths / truncations.
    for ev_type in [UHID_OUTPUT, UHID_SET_REPORT, UHID_GET_REPORT, 0, u32::MAX] {
        for &len in &[4usize, 8, 10, 12, 16, 4100, 4102, 4103, 4380, 4500] {
            let mut buf = vec![0xFFu8; len];
            buf[0..4].copy_from_slice(&ev_type.to_ne_bytes());
            if let Some(DecodedEvent::Output { data, .. } | DecodedEvent::SetReport { data, .. }) =
                decode_event(&buf)
            {
                assert!(data.len() <= UHID_DATA_MAX);
            }
            let _ = fuzz_mouse.simulate_kernel_event(&buf);
            let _ = fuzz_kb.simulate_kernel_event(&buf);
        }
    }

    // Crafted adversarial HID report descriptors: deeply nested collections, push overflow,
    // long items, corrupted/reserved tags, integer overflows, truncations, bit flips.
    let mut deep_nested = Vec::with_capacity(600);
    for _ in 0..200 {
        deep_nested.extend_from_slice(&[0xA1, 0x01]);
    }
    deep_nested.extend(std::iter::repeat_n(0xC0, 200));
    assert!(matches!(
        validate_descriptor(&deep_nested),
        Err(Error::InvalidDescriptor(_))
    ));

    let deep_push = [vec![0xA1, 0x01], vec![0xA4; 64], vec![0xB4; 64], vec![0xC0]].concat();
    assert!(matches!(
        validate_descriptor(&deep_push),
        Err(Error::InvalidDescriptor(_))
    ));

    // Bit-count overflow: Report Size = u32::MAX, Report Count = u32::MAX.
    let bit_overflow = [
        0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x15, 0x00, 0x25, 0x01, 0x77, 0xFF, 0xFF, 0xFF, 0xFF,
        0x97, 0xFF, 0xFF, 0xFF, 0xFF, 0x81, 0x02, 0xC0,
    ];
    assert!(matches!(
        validate_descriptor(&bit_overflow),
        Err(Error::InvalidDescriptor(_))
    ));

    // Corrupted/reserved tags, long items, delimiter abuse, mixed report IDs, non-empty End/Push/Pop.
    let invalid_cases: &[&[u8]] = &[
        &[],
        &[0xFE, 0x00, 0x00],
        &[0x05, 0x01, 0x0C], // reserved item type 3
        &[0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0xF0, 0xC0], // unknown Main tag
        &[0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0xD4, 0xC0], // unknown Global tag
        &[0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0xF8, 0xC0], // unknown Local tag
        &[0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0xC1, 0x00], // End Collection with data
        &[0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0xA5, 0x00, 0xC0], // Push with data
        &[0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0xB5, 0x00, 0xC0], // Pop with data
        &[0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x85, 0x00, 0xC0], // Report ID 0
        &[0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0xA9, 0x01, 0xA9, 0x01, 0xC0], // nested Delimiter
        &[0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0xA9, 0x00, 0xC0], // unmatched Delimiter close
        &[0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0xA9, 0x02, 0xC0], // invalid Delimiter value
        &[
            0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x15, 0x00, 0x25, 0x01, 0x75, 0x08, 0x95, 0x01,
            0x81, 0x02, 0x85, 0x01, 0x81, 0x02, 0xC0,
        ], // mixed unnumbered and numbered reports
    ];
    for case in invalid_cases {
        assert!(
            matches!(validate_descriptor(case), Err(Error::InvalidDescriptor(_))),
            "descriptor case {case:02x?} should be rejected"
        );
    }

    // All 256 single-byte inputs and every truncation/single-byte corruption of built-in descriptors.
    for byte in 0u8..=255 {
        let _ = validate_descriptor(&[byte]);
    }
    for desc in [MOUSE_DESCRIPTOR, ABS_POINTER_DESCRIPTOR] {
        for cut in 0..desc.len() {
            assert!(
                matches!(validate_descriptor(&desc[..cut]), Err(Error::InvalidDescriptor(_))),
                "truncated single-TLC descriptor at byte {cut} must fail"
            );
        }
    }
    // KEYBOARD_DESCRIPTOR has 2 TLCs, so cutting right after TLC 1's End Collection
    // yields a valid 1-TLC descriptor, while any partial TLC must fail or stay < 2 TLCs.
    for cut in 0..KEYBOARD_DESCRIPTOR.len() {
        if let Ok(info) = validate_descriptor(&KEYBOARD_DESCRIPTOR[..cut]) {
            assert_eq!(info.top_level_collections, 1);
        }
    }
    for desc in [MOUSE_DESCRIPTOR, KEYBOARD_DESCRIPTOR, ABS_POINTER_DESCRIPTOR] {
        for pos in 0..desc.len() {
            let mut mutated = desc.to_vec();
            mutated[pos] ^= 0xFF;
            let _ = validate_descriptor(&mutated);
        }
    }
}

#[test]
fn uhid_set_report_race_and_mid_session_multiplier_toggle() {
    let (mut set, mouse, kb, abs, _ops) = make_full_set("mult-toggle");
    let status = StatusTracker::new(InputBackendMode::UhidFull);

    // Helper to check GET_REPORT reply bytes.
    let assert_get_reply = |ch: &MockUhidChannel, id: u32, rnum: u8, rtype: u8, expected: Option<&[u8]>| {
        let req = make_get_report(id, rnum, rtype);
        let reply = ch
            .simulate_kernel_event(&req)
            .expect("GET_REPORT must always produce a reply");
        assert_eq!(
            u32::from_ne_bytes(reply[0..4].try_into().unwrap()),
            UHID_GET_REPORT_REPLY
        );
        assert_eq!(u32::from_ne_bytes(reply[4..8].try_into().unwrap()), id);
        let err = u16::from_ne_bytes(reply[8..10].try_into().unwrap());
        let size = u16::from_ne_bytes(reply[10..12].try_into().unwrap()) as usize;
        assert_eq!(reply.len(), 12 + size);
        match expected {
            Some(payload) => {
                assert_eq!(err, 0);
                assert_eq!(&reply[12..], payload);
            }
            None => {
                assert_eq!(err, ERRNO_EINVAL);
                assert_eq!(size, 0);
            }
        }
    };

    let assert_set_reply =
        |ch: &MockUhidChannel, id: u32, rnum: u8, rtype: u8, data: &[u8], expected_err: u16| {
            let req = make_set_report(id, rnum, rtype, data);
            let reply = ch
                .simulate_kernel_event(&req)
                .expect("SET_REPORT must always produce a reply");
            assert_eq!(reply.len(), 10);
            assert_eq!(
                u32::from_ne_bytes(reply[0..4].try_into().unwrap()),
                UHID_SET_REPORT_REPLY
            );
            assert_eq!(u32::from_ne_bytes(reply[4..8].try_into().unwrap()), id);
            assert_eq!(
                u16::from_ne_bytes(reply[8..10].try_into().unwrap()),
                expected_err
            );
        };

    // Initial state: multiplier = 1, GET_REPORT returns [2, 0x00].
    assert_eq!(set.wheel_multiplier(), 1);
    assert_get_reply(
        &mouse.mock,
        100,
        MOUSE_FEATURE_RES_MULT_ID,
        UHID_FEATURE_REPORT,
        Some(&[MOUSE_FEATURE_RES_MULT_ID, 0x00]),
    );

    // Scroll at multiplier=1: 40 px -> exact +/-1 detent; 20 px -> sub-notch remainder (-0.5).
    assert_eq!(
        set.inject(&Event::Scroll { dx: 40.0, dy: 40.0 }, true, &status),
        RouteOutcome::Handled
    );
    assert_eq!(
        decode_mouse_report(mouse.mock.reports().last().unwrap()),
        (MOUSE_REPORT_ID, 0, 0, 0, -1, 1)
    );
    assert_eq!(status.snapshot().wheel_hi_res_multiplier, 1);

    let before_sub = mouse.mock.reports().len();
    assert_eq!(
        set.inject(&Event::Scroll { dx: 0.0, dy: 20.0 }, true, &status),
        RouteOutcome::Handled
    );
    assert_eq!(mouse.mock.reports().len(), before_sub);

    // Mid-scroll toggle 1 -> 120 via numbered SET_REPORT [2, 0x03].
    assert_set_reply(
        &mouse.mock,
        101,
        MOUSE_FEATURE_RES_MULT_ID,
        UHID_FEATURE_REPORT,
        &[MOUSE_FEATURE_RES_MULT_ID, 0x03],
        0,
    );
    assert_eq!(set.wheel_multiplier(), WHEEL_HI_RES_MULTIPLIER);
    assert_get_reply(
        &mouse.mock,
        102,
        MOUSE_FEATURE_RES_MULT_ID,
        UHID_FEATURE_REPORT,
        Some(&[MOUSE_FEATURE_RES_MULT_ID, 0x03]),
    );

    // Remaining -0.5 + (-20 * 120 / 40 = -60.0) = -60.5 -> wheel = -60.
    assert_eq!(
        set.inject(&Event::Scroll { dx: 0.0, dy: 20.0 }, true, &status),
        RouteOutcome::Handled
    );
    assert_eq!(
        decode_mouse_report(mouse.mock.reports().last().unwrap()),
        (MOUSE_REPORT_ID, 0, 0, 0, -60, 0)
    );
    assert_eq!(status.snapshot().wheel_hi_res_multiplier, 120);

    // Sign flip clears remainder; full 40 px up -> +120, smooth +10/-5 -> pan +30 / wheel -15.
    assert_eq!(
        set.inject(&Event::Scroll { dx: 0.0, dy: -40.0 }, true, &status),
        RouteOutcome::Handled
    );
    assert_eq!(
        decode_mouse_report(mouse.mock.reports().last().unwrap()),
        (MOUSE_REPORT_ID, 0, 0, 0, 120, 0)
    );
    assert_eq!(
        set.inject(&Event::Scroll { dx: 10.0, dy: 5.0 }, true, &status),
        RouteOutcome::Handled
    );
    assert_eq!(
        decode_mouse_report(mouse.mock.reports().last().unwrap()),
        (MOUSE_REPORT_ID, 0, 0, 0, -15, 30)
    );

    // Mid-scroll toggle 120 -> 1 via unprefixed 1-byte SET_REPORT [0x00].
    assert_set_reply(
        &mouse.mock,
        103,
        MOUSE_FEATURE_RES_MULT_ID,
        UHID_FEATURE_REPORT,
        &[0x00],
        0,
    );
    assert_eq!(set.wheel_multiplier(), 1);
    assert_get_reply(
        &mouse.mock,
        104,
        MOUSE_FEATURE_RES_MULT_ID,
        UHID_FEATURE_REPORT,
        Some(&[MOUSE_FEATURE_RES_MULT_ID, 0x00]),
    );
    assert_eq!(
        set.inject(&Event::Scroll { dx: -40.0, dy: 40.0 }, true, &status),
        RouteOutcome::Handled
    );
    assert_eq!(
        decode_mouse_report(mouse.mock.reports().last().unwrap()),
        (MOUSE_REPORT_ID, 0, 0, 0, -1, -1)
    );
    assert_eq!(status.snapshot().wheel_hi_res_multiplier, 1);

    // Mid-scroll toggle 1 -> 120 again (vertical-only bit 0x01).
    assert_set_reply(
        &mouse.mock,
        105,
        MOUSE_FEATURE_RES_MULT_ID,
        UHID_FEATURE_REPORT,
        &[MOUSE_FEATURE_RES_MULT_ID, 0x01],
        0,
    );
    assert_eq!(set.wheel_multiplier(), 120);
    assert_get_reply(
        &mouse.mock,
        106,
        MOUSE_FEATURE_RES_MULT_ID,
        UHID_FEATURE_REPORT,
        Some(&[MOUSE_FEATURE_RES_MULT_ID, 0x01]),
    );
    assert_eq!(
        set.inject(&Event::Scroll { dx: 0.0, dy: 40.0 }, true, &status),
        RouteOutcome::Handled
    );
    assert_eq!(
        decode_mouse_report(mouse.mock.reports().last().unwrap()),
        (MOUSE_REPORT_ID, 0, 0, 0, -120, 0)
    );
    assert_eq!(status.snapshot().wheel_hi_res_multiplier, 120);

    // Unknown report IDs, wrong report types, empty SET_REPORT, and non-mouse roles -> EINVAL.
    for unknown_rnum in [0u8, 1, 3, 9, 255] {
        assert_get_reply(&mouse.mock, 200 + u32::from(unknown_rnum), unknown_rnum, UHID_FEATURE_REPORT, None);
        assert_set_reply(
            &mouse.mock,
            300 + u32::from(unknown_rnum),
            unknown_rnum,
            UHID_FEATURE_REPORT,
            &[unknown_rnum, 0x03],
            ERRNO_EINVAL,
        );
    }
    assert_get_reply(
        &mouse.mock,
        401,
        MOUSE_FEATURE_RES_MULT_ID,
        UHID_INPUT_REPORT,
        None,
    );
    assert_get_reply(
        &mouse.mock,
        402,
        MOUSE_FEATURE_RES_MULT_ID,
        UHID_OUTPUT_REPORT,
        None,
    );
    assert_set_reply(
        &mouse.mock,
        403,
        MOUSE_FEATURE_RES_MULT_ID,
        UHID_FEATURE_REPORT,
        &[],
        ERRNO_EINVAL,
    );
    assert_set_reply(
        &mouse.mock,
        404,
        MOUSE_FEATURE_RES_MULT_ID,
        UHID_OUTPUT_REPORT,
        &[2, 0x03],
        ERRNO_EINVAL,
    );
    assert_get_reply(
        &kb.mock,
        405,
        MOUSE_FEATURE_RES_MULT_ID,
        UHID_FEATURE_REPORT,
        None,
    );
    assert_set_reply(
        &kb.mock,
        406,
        MOUSE_FEATURE_RES_MULT_ID,
        UHID_FEATURE_REPORT,
        &[2, 0x03],
        ERRNO_EINVAL,
    );
    assert_get_reply(
        &abs.mock,
        407,
        MOUSE_FEATURE_RES_MULT_ID,
        UHID_FEATURE_REPORT,
        None,
    );
    assert_set_reply(
        &abs.mock,
        408,
        MOUSE_FEATURE_RES_MULT_ID,
        UHID_FEATURE_REPORT,
        &[2, 0x03],
        ERRNO_EINVAL,
    );

    // Concurrent race: kernel control thread flips SET_REPORT 1 <-> 120 while input thread scrolls.
    mouse.mock.clear_reports();
    let barrier = Arc::new(Barrier::new(2));
    let ctl_barrier = Arc::clone(&barrier);
    let ctl_mouse = Arc::clone(&mouse.mock);
    let ctl = thread::spawn(move || {
        ctl_barrier.wait();
        for i in 0..400u32 {
            let flags = if i % 2 == 0 { 0x03 } else { 0x00 };
            let req = make_set_report(
                1000 + i,
                MOUSE_FEATURE_RES_MULT_ID,
                UHID_FEATURE_REPORT,
                &[MOUSE_FEATURE_RES_MULT_ID, flags],
            );
            let reply = ctl_mouse.simulate_kernel_event(&req).expect("reply");
            assert_eq!(u16::from_ne_bytes(reply[8..10].try_into().unwrap()), 0);
        }
    });

    barrier.wait();
    for _ in 0..400 {
        assert_eq!(
            set.inject(&Event::Scroll { dx: 0.0, dy: 40.0 }, true, &status),
            RouteOutcome::Handled
        );
    }
    ctl.join().expect("control thread must not panic");

    let race_reports = mouse.mock.reports();
    assert_eq!(race_reports.len(), 400);
    for rep in &race_reports {
        let (_, _, _, _, wheel, pan) = decode_mouse_report(rep);
        assert!(
            wheel == -1 || wheel == -120,
            "concurrent scroll wheel must be exactly -1 or -120, got {wheel}"
        );
        assert_eq!(pan, 0);
    }
}

#[test]
fn write_failure_enforces_no_replay_and_permanent_teardown() {
    // 1. Mouse write failure mid-hold -> Failed, neutral releases attempted, destroyed, dead channels untouched.
    {
        let (mut set, mouse, kb, abs, _ops) = make_full_set("fail-mouse");
        let status = StatusTracker::new(InputBackendMode::UhidFull);
        status.set_route(Some("uhid-full"), RouteState::Active, None);

        assert_eq!(
            set.inject(&Event::PointerBy { dx: 2.0, dy: 0.0 }, true, &status),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject(
                &Event::Button {
                    button: Button::Left,
                    down: true,
                },
                true,
                &status
            ),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject(&Event::Key { usage: 0x04, down: true }, true, &status),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject(&Event::Key { usage: 0x7F, down: true }, true, &status),
            RouteOutcome::Handled
        );

        mouse.mock.clear_reports();
        kb.mock.clear_reports();
        mouse.mock.set_fail_next(Some(Error::Io {
            code: 5,
            context: "injected EIO",
        }));

        assert_eq!(
            set.inject(&Event::PointerBy { dx: 10.0, dy: -5.0 }, true, &status),
            RouteOutcome::Failed
        );
        assert!(!set.is_alive());
        assert!(!set.any_held());
        assert!(mouse.mock.is_destroyed());
        assert!(kb.mock.is_destroyed());
        assert!(abs.mock.is_destroyed());
        assert_eq!(status.snapshot().state, RouteState::Error);
        assert_eq!(status.snapshot().reason.as_deref(), Some("write-error"));

        // Neutral releases were emitted during teardown before destroy.
        assert_eq!(
            mouse.mock.reports(),
            vec![vec![MOUSE_REPORT_ID, 0, 0, 0, 0, 0, 0, 0, 0, 0]]
        );
        let kb_teardown = kb.mock.reports();
        assert_eq!(kb_teardown.len(), 2);
        assert_eq!(kb_teardown[0][0], KEYBOARD_REPORT_ID);
        assert!(kb_teardown[0][1..].iter().all(|&b| b == 0));
        assert_eq!(kb_teardown[1], vec![CONSUMER_REPORT_ID, 0]);

        // Snapshot call counts; subsequent calls MUST NEVER touch any dead channel again.
        let m_sends = mouse.send_calls.load(Ordering::SeqCst);
        let k_sends = kb.send_calls.load(Ordering::SeqCst);
        let a_sends = abs.send_calls.load(Ordering::SeqCst);
        let m_destroys = mouse.destroy_calls.load(Ordering::SeqCst);
        let k_destroys = kb.destroy_calls.load(Ordering::SeqCst);
        let a_destroys = abs.destroy_calls.load(Ordering::SeqCst);

        let followups = [
            Event::PointerBy { dx: 1.0, dy: 1.0 },
            Event::Scroll { dx: 0.0, dy: 40.0 },
            Event::Key {
                usage: 0x04,
                down: true,
            },
            Event::Key {
                usage: 0x04,
                down: false,
            },
            Event::PointerTo { x: 0.5, y: 0.5 },
            Event::ButtonAt {
                x: 0.5,
                y: 0.5,
                button: Button::Left,
                down: true,
            },
            Event::Button {
                button: Button::Left,
                down: false,
            },
            Event::Display(0),
            Event::Text("hello".into()),
        ];
        for ev in &followups {
            assert_eq!(set.inject(ev, true, &status), RouteOutcome::Failed);
        }
        assert!(!set.maintain(Instant::now(), true, &status));
        set.release_all_and_destroy();
        drop(set);

        assert_eq!(mouse.send_calls.load(Ordering::SeqCst), m_sends);
        assert_eq!(kb.send_calls.load(Ordering::SeqCst), k_sends);
        assert_eq!(abs.send_calls.load(Ordering::SeqCst), a_sends);
        assert_eq!(mouse.destroy_calls.load(Ordering::SeqCst), m_destroys);
        assert_eq!(kb.destroy_calls.load(Ordering::SeqCst), k_destroys);
        assert_eq!(abs.destroy_calls.load(Ordering::SeqCst), a_destroys);
    }

    // 2. Keyboard write failure mid-hold -> permanent teardown, zero subsequent channel touches.
    {
        let (mut set, mouse, kb, abs, _ops) = make_full_set("fail-kb");
        let status = StatusTracker::new(InputBackendMode::UhidFull);

        assert_eq!(
            set.inject(&Event::Key { usage: 0x04, down: true }, true, &status),
            RouteOutcome::Handled
        );
        kb.mock.set_fail_next(Some(Error::Io {
            code: 19,
            context: "ENODEV",
        }));
        assert_eq!(
            set.inject(&Event::Key { usage: 0x05, down: true }, true, &status),
            RouteOutcome::Failed
        );
        assert!(!set.is_alive());
        assert!(mouse.mock.is_destroyed() && kb.mock.is_destroyed() && abs.mock.is_destroyed());

        let m_sends = mouse.send_calls.load(Ordering::SeqCst);
        let k_sends = kb.send_calls.load(Ordering::SeqCst);
        let a_sends = abs.send_calls.load(Ordering::SeqCst);
        assert_eq!(
            set.inject(&Event::Key { usage: 0x04, down: false }, true, &status),
            RouteOutcome::Failed
        );
        assert_eq!(
            set.inject(&Event::PointerBy { dx: 5.0, dy: 0.0 }, true, &status),
            RouteOutcome::Failed
        );
        assert_eq!(mouse.send_calls.load(Ordering::SeqCst), m_sends);
        assert_eq!(kb.send_calls.load(Ordering::SeqCst), k_sends);
        assert_eq!(abs.send_calls.load(Ordering::SeqCst), a_sends);
    }

    // 3. AbsPointer write failure mid-hold -> permanent teardown, zero subsequent channel touches.
    {
        let (mut set, mouse, kb, abs, _ops) = make_full_set("fail-abs");
        let status = StatusTracker::new(InputBackendMode::UhidFull);

        assert_eq!(
            set.inject(
                &Event::ButtonAt {
                    x: 0.5,
                    y: 0.5,
                    button: Button::Left,
                    down: true,
                },
                true,
                &status
            ),
            RouteOutcome::Handled
        );
        abs.mock.set_fail_next(Some(Error::Io {
            code: 5,
            context: "EIO",
        }));
        assert_eq!(
            set.inject(&Event::PointerTo { x: 0.6, y: 0.6 }, true, &status),
            RouteOutcome::Failed
        );
        assert!(!set.is_alive());
        assert!(mouse.mock.is_destroyed() && kb.mock.is_destroyed() && abs.mock.is_destroyed());

        let a_sends = abs.send_calls.load(Ordering::SeqCst);
        assert_eq!(
            set.inject(&Event::PointerTo { x: 0.7, y: 0.7 }, true, &status),
            RouteOutcome::Failed
        );
        assert_eq!(abs.send_calls.load(Ordering::SeqCst), a_sends);
    }
}

#[test]
fn lease_watchdog_expires_held_input_without_keepalive() {
    // 1. Held Mouse + Keyboard + Consumer expire at exactly now + 2s without keepalive.
    {
        let (mut set, mouse, kb, abs, ops) = make_full_set("watchdog-rel");
        let status = StatusTracker::new(InputBackendMode::UhidFull);
        status.set_route(Some("uhid-full"), RouteState::Active, None);
        let t0 = Instant::now();

        assert_eq!(
            set.inject_at(&Event::PointerBy { dx: 3.0, dy: 0.0 }, true, t0, &status),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject_at(
                &Event::Button {
                    button: Button::Left,
                    down: true,
                },
                true,
                t0,
                &status
            ),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject_at(&Event::Key { usage: 0x04, down: true }, true, t0, &status),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject_at(&Event::Key { usage: 0x7F, down: true }, true, t0, &status),
            RouteOutcome::Handled
        );
        assert!(set.any_held());

        // Maintenance ticks with keepalive=false must NOT extend the deadline.
        assert!(set.maintain(t0 + Duration::from_secs(1), false, &status));
        assert!(set.maintain(t0 + Duration::from_millis(1999), false, &status));
        assert!(set.is_alive());
        assert!(set.any_held());

        ops.lock().unwrap().clear();
        assert!(!set.maintain(t0 + LEASE_TIMEOUT, false, &status));
        assert!(!set.is_alive());
        assert!(!set.any_held());
        assert!(mouse.mock.is_destroyed() && kb.mock.is_destroyed() && abs.mock.is_destroyed());
        assert_eq!(status.snapshot().state, RouteState::Error);
        assert_eq!(status.snapshot().reason.as_deref(), Some("lease-expired"));

        let log = ops.lock().unwrap().clone();
        assert_eq!(log.len(), 6);
        assert_eq!(
            log[0],
            ChannelOp::Input(
                DeviceRole::Mouse,
                vec![MOUSE_REPORT_ID, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            )
        );
        let mut zero_kb = vec![0u8; KEYBOARD_REPORT_LEN];
        zero_kb[0] = KEYBOARD_REPORT_ID;
        assert_eq!(log[1], ChannelOp::Input(DeviceRole::Keyboard, zero_kb));
        assert_eq!(
            log[2],
            ChannelOp::Input(DeviceRole::Keyboard, vec![CONSUMER_REPORT_ID, 0])
        );
        assert_eq!(log[3], ChannelOp::Destroy(DeviceRole::Mouse));
        assert_eq!(log[4], ChannelOp::Destroy(DeviceRole::Keyboard));
        assert_eq!(log[5], ChannelOp::Destroy(DeviceRole::AbsPointer));
    }

    // 2. Healthy keepalive=true extends held lease; stopping keepalive expires 2s later.
    {
        let (mut set, mouse, kb, abs, ops) = make_full_set("watchdog-abs");
        let status = StatusTracker::new(InputBackendMode::UhidFull);
        let t0 = Instant::now();

        assert_eq!(
            set.inject_at(
                &Event::ButtonAt {
                    x: 0.5,
                    y: 0.5,
                    button: Button::Left,
                    down: true,
                },
                true,
                t0,
                &status
            ),
            RouteOutcome::Handled
        );

        // Renew every 1s up to t0 + 5s -> stays alive.
        for sec in 1..=5 {
            assert!(set.maintain(t0 + Duration::from_secs(sec), true, &status));
            assert!(set.is_alive());
        }

        // Stop keepalive at t0 + 5s -> expires at t0 + 7s.
        ops.lock().unwrap().clear();
        assert!(!set.maintain(t0 + Duration::from_secs(7), false, &status));
        assert!(!set.is_alive());
        assert!(mouse.mock.is_destroyed() && kb.mock.is_destroyed() && abs.mock.is_destroyed());
        let log = ops.lock().unwrap().clone();
        assert_eq!(log.len(), 4);
        match &log[0] {
            ChannelOp::Input(DeviceRole::AbsPointer, bytes) => {
                assert_valid_abs_report(bytes);
                assert_eq!(bytes[1], 0);
            }
            other => panic!("expected AbsPointer release first, got {other:?}"),
        }
        assert_eq!(log[1], ChannelOp::Destroy(DeviceRole::Mouse));
        assert_eq!(log[2], ChannelOp::Destroy(DeviceRole::Keyboard));
        assert_eq!(log[3], ChannelOp::Destroy(DeviceRole::AbsPointer));
    }

    // 3. Idle set (no held inputs) never expires even far past 2s without keepalive.
    {
        let (mut set, _mouse, _kb, _abs, _ops) = make_full_set("watchdog-idle");
        let status = StatusTracker::new(InputBackendMode::UhidFull);
        let t0 = Instant::now();
        assert!(!set.any_held());
        assert!(set.maintain(t0 + Duration::from_secs(600), false, &status));
        assert!(set.is_alive());
    }

    // 4. Stalled inject_at also enforces lease expiry and returns RouteOutcome::Failed.
    {
        let (mut set, mouse, kb, abs, _ops) = make_full_set("watchdog-inject");
        let status = StatusTracker::new(InputBackendMode::UhidFull);
        let t0 = Instant::now();
        assert_eq!(
            set.inject_at(&Event::Key { usage: 0x04, down: true }, true, t0, &status),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject_at(
                &Event::PointerBy { dx: 1.0, dy: 0.0 },
                true,
                t0 + LEASE_TIMEOUT,
                &status
            ),
            RouteOutcome::Failed
        );
        assert!(!set.is_alive());
        assert!(mouse.mock.is_destroyed() && kb.mock.is_destroyed() && abs.mock.is_destroyed());
        assert_eq!(status.snapshot().reason.as_deref(), Some("lease-expired"));
    }
}

#[test]
fn allow_uhid_abs_flip_mid_button_chord_leaves_zero_stuck_buttons() {
    let (mut set, _mouse, _kb, abs, _ops) = make_full_set("abs-flip");
    let status = StatusTracker::new(InputBackendMode::UhidFull);

    // Case 1: allow_uhid_abs flips false -> true mid-chord (ButtonAt press + ButtonAt release).
    assert_eq!(
        set.inject(
            &Event::ButtonAt {
                x: 0.25,
                y: 0.25,
                button: Button::Left,
                down: true,
            },
            false,
            &status
        ),
        RouteOutcome::Fallback
    );
    assert!(abs.mock.reports().is_empty());
    assert!(!set.any_held());

    // Flip allow_uhid_abs = true mid-hold; second button and both releases MUST stay on Fallback.
    assert_eq!(
        set.inject(
            &Event::Button {
                button: Button::Right,
                down: true,
            },
            true,
            &status
        ),
        RouteOutcome::Fallback
    );
    assert_eq!(
        set.inject(
            &Event::ButtonAt {
                x: 0.75,
                y: 0.75,
                button: Button::Left,
                down: false,
            },
            true,
            &status
        ),
        RouteOutcome::Fallback
    );
    assert_eq!(
        set.inject(
            &Event::Button {
                button: Button::Right,
                down: false,
            },
            true,
            &status
        ),
        RouteOutcome::Fallback
    );
    assert!(abs.mock.reports().is_empty());

    // Case 2: allow_uhid_abs flips true -> false mid-chord (ButtonAt press, PointerTo, ButtonAt/Button release).
    assert_eq!(
        set.inject(
            &Event::ButtonAt {
                x: 0.5,
                y: 0.5,
                button: Button::Left,
                down: true,
            },
            true,
            &status
        ),
        RouteOutcome::Handled
    );
    assert_eq!(decode_abs_report(abs.mock.reports().last().unwrap()).1, 0x01);
    assert!(set.any_held());

    // Flip allow_uhid_abs = false mid-hold.
    assert_eq!(
        set.inject(&Event::PointerTo { x: 0.6, y: 0.6 }, false, &status),
        RouteOutcome::Fallback
    );
    // Additional button press during active AbsUhid chord stays on AbsUhid.
    assert_eq!(
        set.inject(
            &Event::ButtonAt {
                x: 0.6,
                y: 0.6,
                button: Button::Right,
                down: true,
            },
            false,
            &status
        ),
        RouteOutcome::Handled
    );
    assert_eq!(decode_abs_report(abs.mock.reports().last().unwrap()).1, 0x03);

    // Release both buttons while allow_uhid_abs is still false: BOTH route to AbsUhid!
    assert_eq!(
        set.inject(
            &Event::ButtonAt {
                x: 0.6,
                y: 0.6,
                button: Button::Left,
                down: false,
            },
            false,
            &status
        ),
        RouteOutcome::Handled
    );
    assert_eq!(decode_abs_report(abs.mock.reports().last().unwrap()).1, 0x02);
    assert_eq!(
        set.inject(
            &Event::Button {
                button: Button::Right,
                down: false,
            },
            false,
            &status
        ),
        RouteOutcome::Handled
    );
    assert_eq!(decode_abs_report(abs.mock.reports().last().unwrap()).1, 0x00);
    assert!(!set.any_held());

    // After chord completes while allow_uhid_abs = false, new press goes to Fallback.
    let abs_len = abs.mock.reports().len();
    assert_eq!(
        set.inject(
            &Event::Button {
                button: Button::Left,
                down: true,
            },
            false,
            &status
        ),
        RouteOutcome::Fallback
    );
    assert_eq!(abs.mock.reports().len(), abs_len);
}

#[test]
fn button_at_release_with_slight_overshoot_still_releases() {
    let (mut set, _mouse, _kb, abs, _ops) = make_full_set("overshoot-release");
    let status = StatusTracker::new(InputBackendMode::UhidFull);

    // 1. AbsUhid chord pressed inside bounds, released at slight overshoot (1.001, -0.001).
    assert_eq!(
        set.inject(
            &Event::ButtonAt {
                x: 0.99,
                y: 0.01,
                button: Button::Left,
                down: true,
            },
            true,
            &status
        ),
        RouteOutcome::Handled
    );
    assert!(set.any_held());

    assert_eq!(
        set.inject(
            &Event::ButtonAt {
                x: 1.001,
                y: -0.001,
                button: Button::Left,
                down: false,
            },
            true,
            &status
        ),
        RouteOutcome::Handled
    );
    assert!(!set.any_held());
    assert_eq!(
        decode_abs_report(abs.mock.reports().last().unwrap()),
        (ABS_POINTER_REPORT_ID, 0x00, ABS_POINTER_MAX, 0)
    );

    // 2. Fallback chord pressed inside bounds, released at slight overshoot (-0.001, 1.001).
    assert_eq!(
        set.inject(
            &Event::ButtonAt {
                x: 0.01,
                y: 0.99,
                button: Button::Left,
                down: true,
            },
            false,
            &status
        ),
        RouteOutcome::Fallback
    );
    assert_eq!(
        set.inject(
            &Event::ButtonAt {
                x: -0.001,
                y: 1.001,
                button: Button::Left,
                down: false,
            },
            false,
            &status
        ),
        RouteOutcome::Fallback
    );
}

#[test]
fn independent_vertical_and_horizontal_resolution_multipliers() {
    let (mut set, mouse, _kb, _abs, _ops) = make_full_set("indep-res-mult");
    let status = StatusTracker::new(InputBackendMode::UhidFull);

    // Vertical-only (0x01): vertical scales 120x, horizontal stays 1x.
    let req_v = make_set_report(
        501,
        MOUSE_FEATURE_RES_MULT_ID,
        UHID_FEATURE_REPORT,
        &[MOUSE_FEATURE_RES_MULT_ID, 0x01],
    );
    let reply_v = mouse.mock.simulate_kernel_event(&req_v).expect("reply");
    assert_eq!(u16::from_ne_bytes(reply_v[8..10].try_into().unwrap()), 0);
    assert_eq!(set.wheel_multiplier(), WHEEL_HI_RES_MULTIPLIER);
    assert_eq!(set.horizontal_wheel_multiplier(), 1);

    assert_eq!(
        set.inject(&Event::Scroll { dx: 40.0, dy: 40.0 }, true, &status),
        RouteOutcome::Handled
    );
    assert_eq!(
        decode_mouse_report(mouse.mock.reports().last().unwrap()),
        (MOUSE_REPORT_ID, 0, 0, 0, -120, 1)
    );

    // Horizontal-only (0x02): vertical stays 1x, horizontal scales 120x.
    let req_h = make_set_report(
        502,
        MOUSE_FEATURE_RES_MULT_ID,
        UHID_FEATURE_REPORT,
        &[MOUSE_FEATURE_RES_MULT_ID, 0x02],
    );
    let reply_h = mouse.mock.simulate_kernel_event(&req_h).expect("reply");
    assert_eq!(u16::from_ne_bytes(reply_h[8..10].try_into().unwrap()), 0);
    assert_eq!(set.wheel_multiplier(), 1);
    assert_eq!(set.horizontal_wheel_multiplier(), WHEEL_HI_RES_MULTIPLIER);

    assert_eq!(
        set.inject(&Event::Scroll { dx: 40.0, dy: 40.0 }, true, &status),
        RouteOutcome::Handled
    );
    assert_eq!(
        decode_mouse_report(mouse.mock.reports().last().unwrap()),
        (MOUSE_REPORT_ID, 0, 0, 0, -1, 120)
    );
}

#[test]
fn ctrl_alt_kp_delete_blocked_in_all_press_orders() {
    let ctrls = [0xE0u16, 0xE4u16];
    let alts = [0xE2u16, 0xE6u16];
    let kp_del = 0x63u16;

    for &ctrl in &ctrls {
        for &alt in &alts {
            for [k1, k2, k3] in [
                [ctrl, alt, kp_del],
                [alt, ctrl, kp_del],
                [ctrl, kp_del, alt],
                [kp_del, ctrl, alt],
                [alt, kp_del, ctrl],
                [kp_del, alt, ctrl],
            ] {
                let (mut set, _mouse, kb, _abs, _ops) = make_full_set("kp-del-cad");
                let status = StatusTracker::new(InputBackendMode::UhidFull);

                assert_eq!(
                    set.inject(&Event::Key { usage: k1, down: true }, true, &status),
                    RouteOutcome::Handled
                );
                assert_eq!(
                    set.inject(&Event::Key { usage: k2, down: true }, true, &status),
                    RouteOutcome::Handled
                );
                let reports_before = kb.mock.reports().len();
                assert_eq!(
                    set.inject(&Event::Key { usage: k3, down: true }, true, &status),
                    RouteOutcome::Refused,
                    "Ctrl+Alt+KP_Delete must be refused for [{k1:#x}, {k2:#x}, {k3:#x}]"
                );
                assert_eq!(kb.mock.reports().len(), reports_before);
                assert_no_ctrl_alt_del_report(&kb.mock.reports());
            }
        }
    }
}

#[test]
fn magic_sysrq_blocked_in_every_order_while_alt_prtsc_preserved() {
    let alts = [0xE2u16, 0xE6u16];
    let prtsc = 0x46u16;
    let cmds = [0x0Bu16, 0x05, 0x15, 0x08, 0x0C, 0x16, 0x18, 0x12]; // H, B, R, E, I, S, U, O

    for &alt in &alts {
        // Alt+PrtSc alone succeeds and emits both reports.
        let (mut set, _mouse, kb, _abs, _ops) = make_full_set("alt-prtsc");
        let status = StatusTracker::new(InputBackendMode::UhidFull);
        assert_eq!(
            set.inject(&Event::Key { usage: alt, down: true }, true, &status),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject(&Event::Key { usage: prtsc, down: true }, true, &status),
            RouteOutcome::Handled
        );
        assert_eq!(kb.mock.reports().len(), 2);
        assert_eq!(
            set.inject(&Event::Key { usage: prtsc, down: false }, true, &status),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject(&Event::Key { usage: alt, down: false }, true, &status),
            RouteOutcome::Handled
        );
        assert!(!set.any_held());
        assert_no_sysrq_report(&kb.mock.reports());

        // Completing Alt+PrtSc+cmd in any order is refused and enters release_only.
        for &cmd in &cmds {
            for [k1, k2, k3] in [
                [alt, prtsc, cmd],
                [prtsc, alt, cmd],
                [alt, cmd, prtsc],
                [cmd, alt, prtsc],
                [prtsc, cmd, alt],
                [cmd, prtsc, alt],
            ] {
                let (mut set, _mouse, kb, _abs, _ops) = make_full_set("sysrq-guard");
                let status = StatusTracker::new(InputBackendMode::UhidFull);

                assert_eq!(
                    set.inject(&Event::Key { usage: k1, down: true }, true, &status),
                    RouteOutcome::Handled
                );
                assert_eq!(
                    set.inject(&Event::Key { usage: k2, down: true }, true, &status),
                    RouteOutcome::Handled
                );
                let reports_before = kb.mock.reports().len();
                assert_eq!(
                    set.inject(&Event::Key { usage: k3, down: true }, true, &status),
                    RouteOutcome::Refused,
                    "Alt+SysRq must be refused for [{k1:#x}, {k2:#x}, {k3:#x}]"
                );
                assert_eq!(kb.mock.reports().len(), reports_before);

                // In release_only mode, new presses are refused until held keys are released.
                assert_eq!(
                    set.inject(&Event::Key { usage: 0x04, down: true }, true, &status),
                    RouteOutcome::Refused
                );
                assert_eq!(
                    set.inject(&Event::Key { usage: k2, down: false }, true, &status),
                    RouteOutcome::Handled
                );
                assert_eq!(
                    set.inject(&Event::Key { usage: k1, down: false }, true, &status),
                    RouteOutcome::Handled
                );
                assert!(!set.any_held());
                assert_eq!(
                    set.inject(&Event::Key { usage: 0x04, down: true }, true, &status),
                    RouteOutcome::Handled
                );
                assert_no_sysrq_report(&kb.mock.reports());
            }
        }

        // Latched Magic SysRq (Alt↓ PrtSc↓ PrtSc↑ B↓) and dual-Alt handoff (LAlt↓ RAlt↓ PrtSc↓
        // PrtSc↑ LAlt↑ B↓) must also be refused until every Alt key is released.
        let (mut set, _mouse, kb, _abs, _ops) = make_full_set("sysrq-latched");
        let status = StatusTracker::new(InputBackendMode::UhidFull);
        assert_eq!(set.inject(&Event::Key { usage: alt, down: true }, true, &status), RouteOutcome::Handled);
        assert_eq!(set.inject(&Event::Key { usage: prtsc, down: true }, true, &status), RouteOutcome::Handled);
        assert_eq!(set.inject(&Event::Key { usage: prtsc, down: false }, true, &status), RouteOutcome::Handled);
        let reports_before = kb.mock.reports().len();
        assert_eq!(set.inject(&Event::Key { usage: 0x05, down: true }, true, &status), RouteOutcome::Refused);
        assert_eq!(kb.mock.reports().len(), reports_before);
        assert_eq!(set.inject(&Event::Key { usage: alt, down: false }, true, &status), RouteOutcome::Handled);
        assert!(!set.any_held());
        assert_eq!(set.inject(&Event::Key { usage: 0x05, down: true }, true, &status), RouteOutcome::Handled);
    }

    // Dual-Alt latched handoff: LAlt↓ RAlt↓ PrtSc↓ PrtSc↑ LAlt↑ B↓ refused until RAlt↑.
    let (mut set, _mouse, kb, _abs, _ops) = make_full_set("sysrq-dual-alt");
    let status = StatusTracker::new(InputBackendMode::UhidFull);
    assert_eq!(set.inject(&Event::Key { usage: 0xE2, down: true }, true, &status), RouteOutcome::Handled);
    assert_eq!(set.inject(&Event::Key { usage: 0xE6, down: true }, true, &status), RouteOutcome::Handled);
    assert_eq!(set.inject(&Event::Key { usage: prtsc, down: true }, true, &status), RouteOutcome::Handled);
    assert_eq!(set.inject(&Event::Key { usage: prtsc, down: false }, true, &status), RouteOutcome::Handled);
    assert_eq!(set.inject(&Event::Key { usage: 0xE2, down: false }, true, &status), RouteOutcome::Handled);
    let reports_before = kb.mock.reports().len();
    assert_eq!(set.inject(&Event::Key { usage: 0x05, down: true }, true, &status), RouteOutcome::Refused);
    assert_eq!(kb.mock.reports().len(), reports_before);
    assert_eq!(set.inject(&Event::Key { usage: 0xE6, down: false }, true, &status), RouteOutcome::Handled);
    assert!(!set.any_held());
    assert_eq!(set.inject(&Event::Key { usage: 0x05, down: true }, true, &status), RouteOutcome::Handled);
}

#[test]
fn release_only_survives_healthy_keepalive_and_expires_without_keepalive() {
    for [k1, k2, k3] in [[0xE0u16, 0xE2, 0x4C], [0xE2, 0x46, 0x0B]] {
        let (mut set, mouse, kb, abs, _ops) = make_full_set("ro-keepalive");
        let status = StatusTracker::new(InputBackendMode::UhidFull);
        let t0 = Instant::now();

        assert_eq!(
            set.inject_at(&Event::Key { usage: k1, down: true }, true, t0, &status),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject_at(&Event::Key { usage: k2, down: true }, true, t0, &status),
            RouteOutcome::Handled
        );
        assert_eq!(
            set.inject_at(&Event::Key { usage: k3, down: true }, true, t0, &status),
            RouteOutcome::Refused
        );

        // Healthy worker ticks every 500ms keep the set alive past 2s in release_only.
        for step in 1..=6 {
            assert!(set.maintain(t0 + Duration::from_millis(500 * step), true, &status));
            assert!(set.is_alive());
        }
        // New presses remain refused throughout release_only.
        assert_eq!(
            set.inject_at(
                &Event::Key { usage: 0x04, down: true },
                true,
                t0 + Duration::from_secs(3),
                &status
            ),
            RouteOutcome::Refused
        );

        // Once keepalive stops (false), the lease expires 2s after the last renewal (t0 + 3s).
        assert!(set.maintain(t0 + Duration::from_secs(4), false, &status));
        assert!(!set.maintain(t0 + Duration::from_secs(3) + LEASE_TIMEOUT, false, &status));
        assert!(!set.is_alive());
        assert!(mouse.mock.is_destroyed() && kb.mock.is_destroyed() && abs.mock.is_destroyed());
        assert_eq!(status.snapshot().reason.as_deref(), Some("lease-expired"));
    }
}

#[test]
fn uhid_open_close_lifecycle_gates_device_set_is_opened() {
    let (mut set, mouse, kb, abs, _ops) = make_full_set("open-close");
    assert!(set.is_opened());
    assert_eq!(set.mouse_uniq(), Some(mouse.mock.uniq()));

    // Reset all channels to unopened and simulate kernel UHID_OPEN arriving one by one.
    mouse.mock.set_opened(false);
    kb.mock.set_opened(false);
    abs.mock.set_opened(false);
    assert!(!set.is_opened());

    assert!(mouse.mock.simulate_kernel_event(&UHID_OPEN.to_ne_bytes()).is_none());
    assert!(!set.is_opened());
    assert!(kb.mock.simulate_kernel_event(&UHID_OPEN.to_ne_bytes()).is_none());
    assert!(!set.is_opened());
    assert!(abs.mock.simulate_kernel_event(&UHID_OPEN.to_ne_bytes()).is_none());
    assert!(set.is_opened());

    // Reference-counted opens on mouse stay open across a single close.
    assert!(mouse.mock.simulate_kernel_event(&UHID_OPEN.to_ne_bytes()).is_none());
    assert!(mouse.mock.simulate_kernel_event(&UHID_CLOSE.to_ne_bytes()).is_none());
    assert!(set.is_opened());
    assert!(mouse.mock.simulate_kernel_event(&UHID_CLOSE.to_ne_bytes()).is_none());
    assert!(!set.is_opened());

    // Re-open mouse, then UHID_STOP on keyboard clears opened state.
    assert!(mouse.mock.simulate_kernel_event(&UHID_OPEN.to_ne_bytes()).is_none());
    assert!(set.is_opened());
    assert!(kb.mock.simulate_kernel_event(&UHID_STOP.to_ne_bytes()).is_none());
    assert!(!set.is_opened());

    // Re-open keyboard, then teardown marks device set not opened.
    assert!(kb.mock.simulate_kernel_event(&UHID_OPEN.to_ne_bytes()).is_none());
    assert!(set.is_opened());
    set.release_all_and_destroy();
    assert!(!set.is_opened());
}

#[test]
fn normalized_to_abs15_zero_misses_at_4k_both_conventions() {
    for dim in [3840u64, 2160] {
        for p in 0..dim {
            let f = p as f32 / dim as f32;
            let code = normalized_to_abs15(f).unwrap();
            assert_eq!(
                (u64::from(code) * dim) / 32768,
                p,
                "4K libinput (/ 32768) miss at dim={dim}, p={p}, code={code}"
            );
            assert_eq!(
                (u64::from(code) * dim) / 32767,
                p,
                "4K / 32767 miss at dim={dim}, p={p}, code={code}"
            );
        }
    }
}
