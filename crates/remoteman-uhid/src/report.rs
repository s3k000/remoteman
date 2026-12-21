//! Stateful HID report builders for Mouse, NKRO Keyboard + Consumer, and AbsPointer.

use remoteman_proto::input::Button;

use crate::descriptor::{
    ABS_POINTER_MAX, ABS_POINTER_REPORT_ID, ABS_POINTER_REPORT_LEN, CONSUMER_REPORT_ID,
    CONSUMER_REPORT_LEN, KEYBOARD_REPORT_ID, KEYBOARD_REPORT_LEN, MOUSE_REPORT_ID,
    MOUSE_REPORT_LEN, NKRO_MAX_USAGE,
};
use crate::types::{Error, SCROLL_PIXELS_PER_NOTCH};

const MAX_REL_AXIS: f64 = 32767.0;
const MIN_REL_AXIS: f64 = -32767.0;

const MOD_CTRL_MASK: u8 = 0x11; // Left Ctrl (bit 0) | Right Ctrl (bit 4)
const MOD_ALT_MASK: u8 = 0x44; // Left Alt (bit 2) | Right Alt (bit 6)
const USAGE_PRINT_SCREEN: usize = 0x46;
const USAGE_DELETE_FORWARD: usize = 0x4C;
const USAGE_KEYPAD_DELETE: usize = 0x63;

const fn button_mask(button: Button) -> u8 {
    match button {
        Button::Left => 1 << 0,
        Button::Right => 1 << 1,
        Button::Middle => 1 << 2,
        Button::Back => 1 << 3,
        Button::Forward => 1 << 4,
    }
}

const fn consumer_bit(usage: u16) -> Option<u8> {
    match usage {
        0x7F => Some(1 << 0), // Mute
        0x80 => Some(1 << 1), // Volume Increment
        0x81 => Some(1 << 2), // Volume Decrement
        _ => None,
    }
}

fn encode_mouse_report(
    buttons: u8,
    dx: i16,
    dy: i16,
    wheel: i16,
    pan: i16,
) -> [u8; MOUSE_REPORT_LEN] {
    let [dx_lo, dx_hi] = dx.to_le_bytes();
    let [dy_lo, dy_hi] = dy.to_le_bytes();
    let [w_lo, w_hi] = wheel.to_le_bytes();
    let [p_lo, p_hi] = pan.to_le_bytes();
    [
        MOUSE_REPORT_ID,
        buttons,
        dx_lo,
        dx_hi,
        dy_lo,
        dy_hi,
        w_lo,
        w_hi,
        p_lo,
        p_hi,
    ]
}

fn encode_abs_report(buttons: u8, x: u16, y: u16) -> [u8; ABS_POINTER_REPORT_LEN] {
    let [x_lo, x_hi] = x.to_le_bytes();
    let [y_lo, y_hi] = y.to_le_bytes();
    [ABS_POINTER_REPORT_ID, buttons, x_lo, x_hi, y_lo, y_hi]
}

/// Convert a normalized `[0.0, 1.0]` display fraction into a 15-bit HID absolute coordinate
/// in `0..=32767`, matching libinput's `/ 32768` axis scaling with zero pixel misses at 4K.
pub fn normalized_to_abs15(fraction: f32) -> Result<u16, Error> {
    if !fraction.is_finite() {
        return Err(Error::NonFiniteInput);
    }
    let clamped = f64::from(fraction).clamp(0.0, 1.0);
    let code = (clamped * 32768.0).ceil();
    Ok((code as u16).min(ABS_POINTER_MAX))
}

/// Relative mouse state with sub-pixel movement and high-resolution scroll accumulators.
#[derive(Debug, Clone, Default)]
pub struct MouseState {
    buttons: u8,
    rem_x: f64,
    rem_y: f64,
    scroll_v_rem: f64,
    scroll_h_rem: f64,
}

impl MouseState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn buttons(&self) -> u8 {
        self.buttons
    }

    pub fn any_held(&self) -> bool {
        self.buttons != 0
    }

    pub fn set_button(&mut self, button: Button, down: bool) -> [u8; MOUSE_REPORT_LEN] {
        let mask = button_mask(button);
        if down {
            self.buttons |= mask;
        } else {
            self.buttons &= !mask;
        }
        encode_mouse_report(self.buttons, 0, 0, 0, 0)
    }

    pub fn move_relative(
        &mut self,
        dx: f32,
        dy: f32,
    ) -> Result<Option<[u8; MOUSE_REPORT_LEN]>, Error> {
        if !dx.is_finite() || !dy.is_finite() {
            return Err(Error::NonFiniteInput);
        }
        if dx.abs() >= 32768.0 || dy.abs() >= 32768.0 {
            return Err(Error::OutOfRange);
        }
        // `(0.0, 0.0)` marks a relative-capture boundary (`input_relative_start_v1`).
        if dx == 0.0 && dy == 0.0 {
            self.reset_relative_remainder();
            return Ok(None);
        }

        let total_x = self.rem_x + f64::from(dx);
        let total_y = self.rem_y + f64::from(dy);

        let ix = total_x.trunc().clamp(MIN_REL_AXIS, MAX_REL_AXIS) as i16;
        let iy = total_y.trunc().clamp(MIN_REL_AXIS, MAX_REL_AXIS) as i16;
        self.rem_x = total_x.fract();
        self.rem_y = total_y.fract();

        if ix == 0 && iy == 0 {
            return Ok(None);
        }
        Ok(Some(encode_mouse_report(self.buttons, ix, iy, 0, 0)))
    }

    pub fn reset_relative_remainder(&mut self) {
        self.rem_x = 0.0;
        self.rem_y = 0.0;
    }

    pub fn scroll(
        &mut self,
        dx: f32,
        dy: f32,
        multiplier: u8,
    ) -> Result<Option<[u8; MOUSE_REPORT_LEN]>, Error> {
        self.scroll_axes(dx, dy, multiplier, multiplier)
    }

    pub fn scroll_axes(
        &mut self,
        dx: f32,
        dy: f32,
        v_multiplier: u8,
        h_multiplier: u8,
    ) -> Result<Option<[u8; MOUSE_REPORT_LEN]>, Error> {
        if !dx.is_finite() || !dy.is_finite() {
            return Err(Error::NonFiniteInput);
        }

        let v_mult = f64::from(v_multiplier.max(1));
        let h_mult = f64::from(h_multiplier.max(1));
        // Protocol: `+dy` scrolls down; HID Wheel is positive up -> negate `dy`.
        // Protocol: `+dx` scrolls right; HID AC Pan is positive right -> keep `+dx`.
        let v_delta = (-f64::from(dy) * v_mult) / SCROLL_PIXELS_PER_NOTCH;
        let h_delta = (f64::from(dx) * h_mult) / SCROLL_PIXELS_PER_NOTCH;

        if (v_delta > 0.0 && self.scroll_v_rem < 0.0) || (v_delta < 0.0 && self.scroll_v_rem > 0.0)
        {
            self.scroll_v_rem = 0.0;
        }
        if (h_delta > 0.0 && self.scroll_h_rem < 0.0) || (h_delta < 0.0 && self.scroll_h_rem > 0.0)
        {
            self.scroll_h_rem = 0.0;
        }

        let v_total = self.scroll_v_rem + v_delta;
        let h_total = self.scroll_h_rem + h_delta;

        let wheel = v_total.trunc().clamp(MIN_REL_AXIS, MAX_REL_AXIS) as i16;
        let pan = h_total.trunc().clamp(MIN_REL_AXIS, MAX_REL_AXIS) as i16;
        self.scroll_v_rem = v_total.fract();
        self.scroll_h_rem = h_total.fract();

        if wheel == 0 && pan == 0 {
            return Ok(None);
        }
        Ok(Some(encode_mouse_report(self.buttons, 0, 0, wheel, pan)))
    }

    pub fn reset_scroll_remainder(&mut self) {
        self.scroll_v_rem = 0.0;
        self.scroll_h_rem = 0.0;
    }

    pub fn release_all(&mut self) -> Option<[u8; MOUSE_REPORT_LEN]> {
        self.reset_relative_remainder();
        self.reset_scroll_remainder();
        if self.buttons == 0 {
            return None;
        }
        self.buttons = 0;
        Some(encode_mouse_report(0, 0, 0, 0, 0))
    }
}

/// Result of applying a key transition to [`KeyboardState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyUpdate {
    Keyboard([u8; KEYBOARD_REPORT_LEN]),
    Consumer([u8; CONSUMER_REPORT_LEN]),
    Unchanged,
}

/// NKRO keyboard and Consumer Control state with `Ctrl+Alt+Del` and Magic SysRq protection.
#[derive(Debug, Clone, Default)]
pub struct KeyboardState {
    mods: u8,
    bitmap: [u8; 19],
    consumer: u8,
    /// Latched while an Alt key remains held after PrintScreen/SysRq (`0x46`) was pressed
    /// together with Alt, matching Linux `drivers/tty/sysrq.c` (`sysrq_down`).
    sysrq_armed: bool,
}

impl KeyboardState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns true if `usage` is a supported HID Page 7 keyboard/modifier usage
    /// matching the Windows VHF `RMH4` allowlist.
    pub fn is_supported_usage(usage: u16) -> bool {
        matches!(
            usage,
            0x04..=0x65
                | 0x67
                | 0x68..=0x73
                | 0x7F..=0x81
                | 0x85
                | 0x87..=0x91
                | 0xE0..=0xE7
        )
    }

    pub fn apply_key(&mut self, usage: u16, down: bool) -> Result<KeyUpdate, Error> {
        if let Some(bit) = consumer_bit(usage) {
            let held = (self.consumer & bit) != 0;
            if held == down {
                return Ok(KeyUpdate::Unchanged);
            }
            self.consumer ^= bit;
            return Ok(KeyUpdate::Consumer([CONSUMER_REPORT_ID, self.consumer]));
        }

        if !Self::is_supported_usage(usage) {
            return Err(Error::UnsupportedUsage(usage));
        }

        let mut next_mods = self.mods;
        let mut next_bitmap = self.bitmap;

        let is_modifier = (0xE0..=0xE7).contains(&usage);
        if is_modifier {
            let mask = 1u8 << ((usage - 0xE0) as u8);
            if ((next_mods & mask) != 0) == down {
                return Ok(KeyUpdate::Unchanged);
            }
            next_mods ^= mask;
        } else {
            debug_assert!(usage <= NKRO_MAX_USAGE);
            let idx = (usage >> 3) as usize;
            let mask = 1u8 << ((usage & 7) as u8);
            if ((next_bitmap[idx] & mask) != 0) == down {
                return Ok(KeyUpdate::Unchanged);
            }
            next_bitmap[idx] ^= mask;
        }

        let del_forward_set =
            (next_bitmap[USAGE_DELETE_FORWARD >> 3] & (1u8 << (USAGE_DELETE_FORWARD & 7))) != 0;
        let kp_del_set =
            (next_bitmap[USAGE_KEYPAD_DELETE >> 3] & (1u8 << (USAGE_KEYPAD_DELETE & 7))) != 0;
        if down
            && (next_mods & MOD_CTRL_MASK) != 0
            && (next_mods & MOD_ALT_MASK) != 0
            && (del_forward_set || kp_del_set)
        {
            return Err(Error::CtrlAltDelRefused);
        }

        // Block Linux Magic SysRq (`Alt` + PrintScreen/SysRq `0x46` + any other non-modifier key)
        // in both held-chord and kernel-latched (`Alt↓ PrtSc↓ PrtSc↑ <cmd>↓`) sequences while
        // preserving `Alt+0x46` alone for active-window screenshots.
        let alt_now_held = (next_mods & MOD_ALT_MASK) != 0;
        let prtsc_idx = USAGE_PRINT_SCREEN >> 3;
        let prtsc_mask = 1u8 << (USAGE_PRINT_SCREEN & 7);
        let prtsc_set = (next_bitmap[prtsc_idx] & prtsc_mask) != 0;
        if down && self.sysrq_armed && !is_modifier && usage != USAGE_PRINT_SCREEN as u16 {
            return Err(Error::SysRqRefused);
        }
        if down && alt_now_held && prtsc_set {
            let other_non_modifier_held = next_bitmap.iter().enumerate().any(|(idx, &byte)| {
                let masked = if idx == prtsc_idx {
                    byte & !prtsc_mask
                } else {
                    byte
                };
                masked != 0
            });
            if other_non_modifier_held {
                return Err(Error::SysRqRefused);
            }
        }

        self.mods = next_mods;
        self.bitmap = next_bitmap;
        if !alt_now_held {
            self.sysrq_armed = false;
        } else if down
            && ((usage == USAGE_PRINT_SCREEN as u16 && alt_now_held)
                || (matches!(usage, 0xE2 | 0xE6) && prtsc_set))
        {
            self.sysrq_armed = true;
        }
        Ok(KeyUpdate::Keyboard(self.encode_keyboard_report()))
    }

    pub fn any_held(&self) -> bool {
        self.has_keys_held() || self.has_consumer_held()
    }

    pub fn has_keys_held(&self) -> bool {
        self.mods != 0 || self.bitmap != [0u8; 19]
    }

    pub fn has_consumer_held(&self) -> bool {
        self.consumer != 0
    }

    pub fn held_key_count(&self) -> usize {
        let bitmap_count: usize = self.bitmap.iter().map(|b| b.count_ones() as usize).sum();
        self.mods.count_ones() as usize + bitmap_count + self.consumer.count_ones() as usize
    }

    pub fn release_keyboard(&mut self) -> Option<[u8; KEYBOARD_REPORT_LEN]> {
        self.sysrq_armed = false;
        if !self.has_keys_held() {
            return None;
        }
        self.mods = 0;
        self.bitmap = [0u8; 19];
        Some(self.encode_keyboard_report())
    }

    pub fn release_consumer(&mut self) -> Option<[u8; CONSUMER_REPORT_LEN]> {
        if !self.has_consumer_held() {
            return None;
        }
        self.consumer = 0;
        Some([CONSUMER_REPORT_ID, 0])
    }

    fn encode_keyboard_report(&self) -> [u8; KEYBOARD_REPORT_LEN] {
        let mut report = [0u8; KEYBOARD_REPORT_LEN];
        report[0] = KEYBOARD_REPORT_ID;
        report[1] = self.mods;
        report[2..].copy_from_slice(&self.bitmap);
        report
    }
}

/// Dedicated absolute pointer state tracking button mask and last positioned coordinates.
#[derive(Debug, Clone)]
pub struct AbsPointerState {
    buttons: u8,
    last_xy: (u16, u16),
}

impl Default for AbsPointerState {
    fn default() -> Self {
        Self::new()
    }
}

impl AbsPointerState {
    pub fn new() -> Self {
        Self {
            buttons: 0,
            last_xy: (16384, 16384),
        }
    }

    pub fn buttons(&self) -> u8 {
        self.buttons
    }

    pub fn any_held(&self) -> bool {
        self.buttons != 0
    }

    pub fn move_to(&mut self, x: f32, y: f32) -> Result<[u8; ABS_POINTER_REPORT_LEN], Error> {
        let ax = normalized_to_abs15(x)?;
        let ay = normalized_to_abs15(y)?;
        self.last_xy = (ax, ay);
        Ok(encode_abs_report(self.buttons, ax, ay))
    }

    pub fn button_at(
        &mut self,
        x: f32,
        y: f32,
        button: Button,
        down: bool,
    ) -> Result<[u8; ABS_POINTER_REPORT_LEN], Error> {
        let ax = normalized_to_abs15(x)?;
        let ay = normalized_to_abs15(y)?;
        self.last_xy = (ax, ay);
        let mask = button_mask(button);
        if down {
            self.buttons |= mask;
        } else {
            self.buttons &= !mask;
        }
        Ok(encode_abs_report(self.buttons, ax, ay))
    }

    pub fn set_button(&mut self, button: Button, down: bool) -> Option<[u8; ABS_POINTER_REPORT_LEN]> {
        let mask = button_mask(button);
        let held = (self.buttons & mask) != 0;
        if held == down {
            return None;
        }
        self.buttons ^= mask;
        let (x, y) = self.last_xy;
        Some(encode_abs_report(self.buttons, x, y))
    }

    pub fn release_all(&mut self) -> Option<[u8; ABS_POINTER_REPORT_LEN]> {
        if self.buttons == 0 {
            return None;
        }
        self.buttons = 0;
        let (x, y) = self.last_xy;
        Some(encode_abs_report(0, x, y))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::WHEEL_HI_RES_MULTIPLIER;

    fn decode_mouse(report: [u8; MOUSE_REPORT_LEN]) -> (u8, u8, i16, i16, i16, i16) {
        (
            report[0],
            report[1],
            i16::from_le_bytes([report[2], report[3]]),
            i16::from_le_bytes([report[4], report[5]]),
            i16::from_le_bytes([report[6], report[7]]),
            i16::from_le_bytes([report[8], report[9]]),
        )
    }

    fn decode_abs(report: [u8; ABS_POINTER_REPORT_LEN]) -> (u8, u8, u16, u16) {
        (
            report[0],
            report[1],
            u16::from_le_bytes([report[2], report[3]]),
            u16::from_le_bytes([report[4], report[5]]),
        )
    }

    #[test]
    fn mouse_subpixel_accumulation_zero_reset_and_clamping() {
        let mut mouse = MouseState::new();
        assert!(!mouse.any_held());

        // Sub-pixel increments accumulate until >= 1.0.
        assert_eq!(mouse.move_relative(0.4, -0.4).unwrap(), None);
        assert_eq!(mouse.move_relative(0.4, -0.4).unwrap(), None);
        let rep = mouse.move_relative(0.4, -0.4).unwrap().unwrap();
        assert_eq!(decode_mouse(rep), (MOUSE_REPORT_ID, 0, 1, -1, 0, 0));

        // Capture boundary `(0.0, 0.0)` clears accumulated remainders and emits nothing.
        assert_eq!(mouse.move_relative(0.6, 0.6).unwrap(), None);
        assert_eq!(mouse.move_relative(0.0, 0.0).unwrap(), None);
        assert_eq!(mouse.move_relative(0.6, 0.6).unwrap(), None);

        // Rejects non-finite and out-of-range deltas.
        assert_eq!(
            mouse.move_relative(f32::NAN, 0.0),
            Err(Error::NonFiniteInput)
        );
        assert_eq!(
            mouse.move_relative(0.0, f32::INFINITY),
            Err(Error::NonFiniteInput)
        );
        assert_eq!(mouse.move_relative(32768.0, 0.0), Err(Error::OutOfRange));
        assert_eq!(mouse.move_relative(0.0, -32768.0), Err(Error::OutOfRange));

        // Symmetric clamping never emits `-32768`.
        mouse.reset_relative_remainder();
        assert_eq!(mouse.move_relative(-0.5, 0.5).unwrap(), None);
        let rep = mouse.move_relative(-32767.75, 32767.75).unwrap().unwrap();
        assert_eq!(
            decode_mouse(rep),
            (MOUSE_REPORT_ID, 0, -32767, 32767, 0, 0)
        );

        // Button state persists in movement reports and clears on release_all.
        let down = mouse.set_button(Button::Left, true);
        assert_eq!(decode_mouse(down), (MOUSE_REPORT_ID, 0x01, 0, 0, 0, 0));
        assert!(mouse.any_held());
        assert_eq!(mouse.buttons(), 0x01);

        let neutral = mouse.release_all().unwrap();
        assert_eq!(neutral, [MOUSE_REPORT_ID, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(!mouse.any_held());
        assert_eq!(mouse.release_all(), None);
    }

    #[test]
    fn mouse_scroll_hi_res_discrete_trackpad_and_sign_flip() {
        let mut mouse = MouseState::new();

        // 40 px discrete notch at multiplier 120 -> exact +/-120.
        let down = mouse
            .scroll(0.0, 40.0, WHEEL_HI_RES_MULTIPLIER)
            .unwrap()
            .unwrap();
        assert_eq!(decode_mouse(down), (MOUSE_REPORT_ID, 0, 0, 0, -120, 0));

        let up = mouse
            .scroll(0.0, -40.0, WHEEL_HI_RES_MULTIPLIER)
            .unwrap()
            .unwrap();
        assert_eq!(decode_mouse(up), (MOUSE_REPORT_ID, 0, 0, 0, 120, 0));

        // Horizontal scroll: +dx -> +pan.
        let right = mouse
            .scroll(40.0, 0.0, WHEEL_HI_RES_MULTIPLIER)
            .unwrap()
            .unwrap();
        assert_eq!(decode_mouse(right), (MOUSE_REPORT_ID, 0, 0, 0, 0, 120));

        // Smooth trackpad 5.0 px at multiplier 120 -> +/-15.
        let smooth = mouse
            .scroll(-5.0, 5.0, WHEEL_HI_RES_MULTIPLIER)
            .unwrap()
            .unwrap();
        assert_eq!(decode_mouse(smooth), (MOUSE_REPORT_ID, 0, 0, 0, -15, -15));

        // Fallback multiplier 1: 40 px -> exact +/-1 discrete detent.
        let discrete = mouse.scroll(40.0, 40.0, 1).unwrap().unwrap();
        assert_eq!(decode_mouse(discrete), (MOUSE_REPORT_ID, 0, 0, 0, -1, 1));

        // Sign-flip resets fractional remainder to prevent sticky reversal lag.
        assert_eq!(mouse.scroll(0.0, 30.0, 1).unwrap(), None); // v_rem = -0.75
        // Reverse by 20 px (+0.5) twice: without sign-flip reset, first +0.5 would
        // leave -0.25 and second +0.5 would only reach +0.25 (still 0).
        // With sign-flip reset, first +0.5 resets rem to 0 -> +0.5, second reaches +1.0!
        assert_eq!(mouse.scroll(0.0, -20.0, 1).unwrap(), None);
        let rev = mouse.scroll(0.0, -20.0, 1).unwrap().unwrap();
        assert_eq!(decode_mouse(rev), (MOUSE_REPORT_ID, 0, 0, 0, 1, 0));

        // Non-finite scroll rejected.
        assert_eq!(
            mouse.scroll(f32::NAN, 0.0, 120),
            Err(Error::NonFiniteInput)
        );
        assert_eq!(
            mouse.scroll(0.0, f32::NEG_INFINITY, 120),
            Err(Error::NonFiniteInput)
        );
    }

    #[test]
    fn mouse_scroll_axes_scales_vertical_and_horizontal_independently() {
        let mut mouse = MouseState::new();

        // Vertical hi-res (120), horizontal discrete (1).
        let v_only = mouse
            .scroll_axes(40.0, 40.0, WHEEL_HI_RES_MULTIPLIER, 1)
            .unwrap()
            .unwrap();
        assert_eq!(decode_mouse(v_only), (MOUSE_REPORT_ID, 0, 0, 0, -120, 1));

        // Vertical discrete (1), horizontal hi-res (120).
        let h_only = mouse
            .scroll_axes(40.0, 40.0, 1, WHEEL_HI_RES_MULTIPLIER)
            .unwrap()
            .unwrap();
        assert_eq!(decode_mouse(h_only), (MOUSE_REPORT_ID, 0, 0, 0, -1, 120));

        // Sub-notch 10 px with vertical-only 120 -> wheel = -30, pan stays accumulated (0).
        let sub = mouse
            .scroll_axes(10.0, 10.0, WHEEL_HI_RES_MULTIPLIER, 1)
            .unwrap()
            .unwrap();
        assert_eq!(decode_mouse(sub), (MOUSE_REPORT_ID, 0, 0, 0, -30, 0));
    }

    #[test]
    fn keyboard_nkro_12_keys_and_consumer_controls() {
        let mut kb = KeyboardState::new();
        assert!(!kb.any_held());
        assert_eq!(kb.held_key_count(), 0);

        // Press 12 simultaneous Page 7 keys (well beyond 6KRO).
        let usages: [u16; 12] = [
            0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        ];
        let mut last_report = [0u8; KEYBOARD_REPORT_LEN];
        for &u in &usages {
            match kb.apply_key(u, true).unwrap() {
                KeyUpdate::Keyboard(rep) => last_report = rep,
                other => panic!("expected Keyboard update, got {other:?}"),
            }
        }
        assert_eq!(kb.held_key_count(), 12);
        assert!(kb.has_keys_held());
        assert!(!kb.has_consumer_held());
        assert_eq!(last_report[0], KEYBOARD_REPORT_ID);
        assert_eq!(last_report[1], 0);
        for &u in &usages {
            let byte = last_report[2 + ((u >> 3) as usize)];
            assert_ne!(byte & (1u8 << (u & 7)), 0, "usage 0x{u:02x} bit must be set");
        }

        // Redundant key-down yields Unchanged.
        assert_eq!(kb.apply_key(0x04, true).unwrap(), KeyUpdate::Unchanged);

        // Consumer volume/mute keys map to Report ID 2 bits 0..=2.
        assert_eq!(
            kb.apply_key(0x7F, true).unwrap(),
            KeyUpdate::Consumer([CONSUMER_REPORT_ID, 0x01])
        );
        assert_eq!(
            kb.apply_key(0x80, true).unwrap(),
            KeyUpdate::Consumer([CONSUMER_REPORT_ID, 0x03])
        );
        assert_eq!(
            kb.apply_key(0x81, true).unwrap(),
            KeyUpdate::Consumer([CONSUMER_REPORT_ID, 0x07])
        );
        assert!(kb.has_consumer_held());
        assert_eq!(kb.held_key_count(), 15);

        // Unsupported usage rejected.
        assert_eq!(kb.apply_key(0x00, true), Err(Error::UnsupportedUsage(0x00)));
        assert_eq!(kb.apply_key(0x98, true), Err(Error::UnsupportedUsage(0x98)));

        // Release keyboard and consumer independently.
        let kb_zero = kb.release_keyboard().unwrap();
        assert_eq!(kb_zero[0], KEYBOARD_REPORT_ID);
        assert!(kb_zero[1..].iter().all(|&b| b == 0));
        assert!(!kb.has_keys_held());
        assert!(kb.has_consumer_held());
        assert_eq!(kb.release_keyboard(), None);

        let cons_zero = kb.release_consumer().unwrap();
        assert_eq!(cons_zero, [CONSUMER_REPORT_ID, 0]);
        assert!(!kb.any_held());
        assert_eq!(kb.held_key_count(), 0);
        assert_eq!(kb.release_consumer(), None);
    }

    #[test]
    fn keyboard_refuses_ctrl_alt_del_in_every_order_without_mutating_state() {
        let ctrls = [0xE0u16, 0xE4u16];
        let alts = [0xE2u16, 0xE6u16];
        let dels = [0x4Cu16, 0x63u16]; // Delete Forward and Keypad '.' / Delete

        for &del in &dels {
            for &ctrl in &ctrls {
                for &alt in &alts {
                    let orders = [
                        [ctrl, alt, del],
                        [alt, ctrl, del],
                        [ctrl, del, alt],
                        [del, ctrl, alt],
                        [alt, del, ctrl],
                        [del, alt, ctrl],
                    ];
                    for [first, second, third] in orders {
                        let mut kb = KeyboardState::new();
                        assert!(matches!(
                            kb.apply_key(first, true),
                            Ok(KeyUpdate::Keyboard(_))
                        ));
                        assert!(matches!(
                            kb.apply_key(second, true),
                            Ok(KeyUpdate::Keyboard(_))
                        ));
                        assert_eq!(kb.held_key_count(), 2);

                        // Completing Ctrl+Alt+Del (or Ctrl+Alt+KP_Del) must be refused
                        // and leave state untouched.
                        assert_eq!(kb.apply_key(third, true), Err(Error::CtrlAltDelRefused));
                        assert_eq!(kb.held_key_count(), 2);

                        // Releasing `third` is a no-op because it was never accepted.
                        assert_eq!(kb.apply_key(third, false).unwrap(), KeyUpdate::Unchanged);
                        assert_eq!(kb.held_key_count(), 2);

                        // Releasing the two held keys cleanly empties state.
                        assert!(matches!(
                            kb.apply_key(second, false),
                            Ok(KeyUpdate::Keyboard(_))
                        ));
                        assert!(matches!(
                            kb.apply_key(first, false),
                            Ok(KeyUpdate::Keyboard(_))
                        ));
                        assert!(!kb.any_held());
                    }
                }
            }
        }
    }

    #[test]
    fn abs_pointer_coordinates_atomic_button_at_and_non_finite_rejection() {
        assert_eq!(normalized_to_abs15(0.0).unwrap(), 0);
        assert_eq!(normalized_to_abs15(1.0).unwrap(), ABS_POINTER_MAX);
        assert_eq!(normalized_to_abs15(0.5).unwrap(), 16384);
        assert_eq!(normalized_to_abs15(-0.5).unwrap(), 0);
        assert_eq!(normalized_to_abs15(1.5).unwrap(), ABS_POINTER_MAX);
        assert_eq!(normalized_to_abs15(f32::NAN), Err(Error::NonFiniteInput));
        assert_eq!(
            normalized_to_abs15(f32::INFINITY),
            Err(Error::NonFiniteInput)
        );

        let mut abs = AbsPointerState::new();
        assert!(!abs.any_held());

        // Move updates coordinates with buttons = 0.
        let moved = abs.move_to(0.25, 0.75).unwrap();
        assert_eq!(
            decode_abs(moved),
            (ABS_POINTER_REPORT_ID, 0x00, 8192, 24576)
        );

        // Atomic button_at carries both new coordinates and button bit in one report.
        let clicked = abs.button_at(0.5, 0.5, Button::Right, true).unwrap();
        assert_eq!(
            decode_abs(clicked),
            (ABS_POINTER_REPORT_ID, 0x02, 16384, 16384)
        );
        assert!(abs.any_held());
        assert_eq!(abs.buttons(), 0x02);

        // Non-finite button_at rejects without mutating button mask or coordinates.
        assert_eq!(
            abs.button_at(f32::NAN, 0.5, Button::Left, true),
            Err(Error::NonFiniteInput)
        );
        assert_eq!(abs.buttons(), 0x02);

        // Positionless set_button uses last known coordinates and deduplicates.
        assert_eq!(abs.set_button(Button::Right, true), None);
        let up = abs.set_button(Button::Right, false).unwrap();
        assert_eq!(
            decode_abs(up),
            (ABS_POINTER_REPORT_ID, 0x00, 16384, 16384)
        );
        assert!(!abs.any_held());

        // release_all releases held buttons at last_xy without jumping to (0, 0).
        let _ = abs.button_at(1.0, 0.0, Button::Back, true).unwrap();
        let rel = abs.release_all().unwrap();
        assert_eq!(
            decode_abs(rel),
            (ABS_POINTER_REPORT_ID, 0x00, ABS_POINTER_MAX, 0)
        );
        assert_eq!(abs.release_all(), None);
    }

    #[test]
    fn keyboard_allows_alt_prtsc_and_refuses_magic_sysrq_in_every_order() {
        let alts = [0xE2u16, 0xE6u16]; // Left Alt, Right Alt
        let prtsc = 0x46u16;

        // Alt + PrintScreen alone (both press orders and with extra modifiers like Shift/Ctrl)
        // must succeed so desktop active-window screenshots work normally.
        for &alt in &alts {
            for [first, second] in [[alt, prtsc], [prtsc, alt]] {
                let mut kb = KeyboardState::new();
                assert!(matches!(
                    kb.apply_key(first, true),
                    Ok(KeyUpdate::Keyboard(_))
                ));
                assert!(matches!(
                    kb.apply_key(second, true),
                    Ok(KeyUpdate::Keyboard(_))
                ));
                assert_eq!(kb.held_key_count(), 2);

                // Additional modifiers alongside Alt+PrtSc are allowed.
                assert!(matches!(
                    kb.apply_key(0xE1, true),
                    Ok(KeyUpdate::Keyboard(_))
                ));
                assert!(matches!(
                    kb.apply_key(0xE1, false),
                    Ok(KeyUpdate::Keyboard(_))
                ));

                assert!(matches!(
                    kb.apply_key(second, false),
                    Ok(KeyUpdate::Keyboard(_))
                ));
                assert!(matches!(
                    kb.apply_key(first, false),
                    Ok(KeyUpdate::Keyboard(_))
                ));
                assert!(!kb.any_held());
            }
        }

        // Alt + PrintScreen + any non-modifier key (e.g., H, B, R, E, I, S, U, O) must be
        // refused in every press order without mutating keyboard state.
        let sysrq_cmds: [u16; 8] = [0x0B, 0x05, 0x15, 0x08, 0x0C, 0x16, 0x18, 0x12];
        for &alt in &alts {
            for &cmd in &sysrq_cmds {
                let orders = [
                    [alt, prtsc, cmd],
                    [prtsc, alt, cmd],
                    [alt, cmd, prtsc],
                    [cmd, alt, prtsc],
                    [prtsc, cmd, alt],
                    [cmd, prtsc, alt],
                ];
                for [first, second, third] in orders {
                    let mut kb = KeyboardState::new();
                    assert!(matches!(
                        kb.apply_key(first, true),
                        Ok(KeyUpdate::Keyboard(_))
                    ));
                    assert!(matches!(
                        kb.apply_key(second, true),
                        Ok(KeyUpdate::Keyboard(_))
                    ));
                    assert_eq!(kb.held_key_count(), 2);

                    assert_eq!(
                        kb.apply_key(third, true),
                        Err(Error::SysRqRefused),
                        "expected SysRqRefused for order [{first:#x}, {second:#x}, {third:#x}]"
                    );
                    assert_eq!(kb.held_key_count(), 2);

                    // Releasing the refused third key is a no-op.
                    assert_eq!(kb.apply_key(third, false).unwrap(), KeyUpdate::Unchanged);
                    assert_eq!(kb.held_key_count(), 2);

                    assert!(matches!(
                        kb.apply_key(second, false),
                        Ok(KeyUpdate::Keyboard(_))
                    ));
                    assert!(matches!(
                        kb.apply_key(first, false),
                        Ok(KeyUpdate::Keyboard(_))
                    ));
                    assert!(!kb.any_held());
                }
            }
        }
    }

    #[test]
    fn keyboard_refuses_latched_magic_sysrq_after_prtsc_release_until_all_alt_released() {
        let lalt = 0xE2u16;
        let ralt = 0xE6u16;
        let prtsc = 0x46u16;
        let reisub: [u16; 6] = [0x15, 0x08, 0x0C, 0x16, 0x18, 0x05]; // R, E, I, S, U, B

        // 1. Latched order with either Alt: Alt↓ PrtSc↓ PrtSc↑ <cmd>↓ (and full R-E-I-S-U-B walk)
        //    must all be refused while Alt stays down, and normal typing resumes once Alt releases.
        for alt in [lalt, ralt] {
            for [first, second] in [[alt, prtsc], [prtsc, alt]] {
                let mut kb = KeyboardState::new();
                assert!(matches!(kb.apply_key(first, true), Ok(KeyUpdate::Keyboard(_))));
                assert!(matches!(kb.apply_key(second, true), Ok(KeyUpdate::Keyboard(_))));
                // Release PrintScreen while Alt stays down: Linux sysrq_down stays latched.
                assert!(matches!(kb.apply_key(prtsc, false), Ok(KeyUpdate::Keyboard(_))));
                assert_eq!(kb.held_key_count(), 1);

                // Every R-E-I-S-U-B command key is refused without mutating state.
                for &cmd in &reisub {
                    assert_eq!(kb.apply_key(cmd, true), Err(Error::SysRqRefused));
                    assert_eq!(kb.apply_key(cmd, false).unwrap(), KeyUpdate::Unchanged);
                }

                // Tapping PrtSc again while Alt is held still works (screenshot) and stays latched.
                assert!(matches!(kb.apply_key(prtsc, true), Ok(KeyUpdate::Keyboard(_))));
                assert!(matches!(kb.apply_key(prtsc, false), Ok(KeyUpdate::Keyboard(_))));
                assert_eq!(kb.apply_key(0x05, true), Err(Error::SysRqRefused));

                // Releasing Alt disarms the latch so normal keys work again.
                assert!(matches!(kb.apply_key(alt, false), Ok(KeyUpdate::Keyboard(_))));
                assert!(!kb.any_held());
                assert!(matches!(kb.apply_key(0x05, true), Ok(KeyUpdate::Keyboard(_))));
            }
        }

        // 2. Dual-Alt handoff: LAlt↓ RAlt↓ PrtSc↓ PrtSc↑ LAlt↑ B↓ must STILL refuse B because
        //    RAlt remains down; releasing RAlt clears the latch.
        let mut kb = KeyboardState::new();
        assert!(matches!(kb.apply_key(lalt, true), Ok(KeyUpdate::Keyboard(_))));
        assert!(matches!(kb.apply_key(ralt, true), Ok(KeyUpdate::Keyboard(_))));
        assert!(matches!(kb.apply_key(prtsc, true), Ok(KeyUpdate::Keyboard(_))));
        assert!(matches!(kb.apply_key(prtsc, false), Ok(KeyUpdate::Keyboard(_))));
        assert!(matches!(kb.apply_key(lalt, false), Ok(KeyUpdate::Keyboard(_))));
        assert_eq!(kb.apply_key(0x05, true), Err(Error::SysRqRefused));
        assert!(matches!(kb.apply_key(ralt, false), Ok(KeyUpdate::Keyboard(_))));
        assert!(matches!(kb.apply_key(0x05, true), Ok(KeyUpdate::Keyboard(_))));

        // 3. release_keyboard() clears the latch cleanly.
        let mut kb = KeyboardState::new();
        let _ = kb.apply_key(lalt, true).unwrap();
        let _ = kb.apply_key(prtsc, true).unwrap();
        let _ = kb.apply_key(prtsc, false).unwrap();
        assert!(kb.release_keyboard().is_some());
        assert!(matches!(kb.apply_key(0x05, true), Ok(KeyUpdate::Keyboard(_))));
    }

    #[test]
    fn normalized_to_abs15_hits_every_pixel_at_4k_1440p_and_1080p() {
        assert_eq!(normalized_to_abs15(0.0).unwrap(), 0);
        assert_eq!(normalized_to_abs15(0.25).unwrap(), 8192);
        assert_eq!(normalized_to_abs15(0.5).unwrap(), 16384);
        assert_eq!(normalized_to_abs15(0.75).unwrap(), 24576);
        assert_eq!(normalized_to_abs15(1.0).unwrap(), 32767);

        for dim in [3840u64, 2160, 2560, 1440, 1920, 1080] {
            for p in 0..dim {
                let frac = p as f32 / dim as f32;
                let code = normalized_to_abs15(frac).unwrap();
                assert_eq!(
                    (u64::from(code) * dim) / 32768,
                    p,
                    "libinput (/ 32768) miss at dim={dim}, p={p}, code={code}"
                );
                assert_eq!(
                    (u64::from(code) * dim) / 32767,
                    p,
                    "/ 32767 miss at dim={dim}, p={p}, code={code}"
                );

                let endpoint_frac = p as f32 / (dim - 1) as f32;
                let endpoint_code = normalized_to_abs15(endpoint_frac).unwrap();
                assert_eq!(
                    (u64::from(endpoint_code) * (dim - 1)) / 32767,
                    p,
                    "endpoint (/ 32767) miss at dim={dim}, p={p}, code={endpoint_code}"
                );
            }
        }
    }
}
