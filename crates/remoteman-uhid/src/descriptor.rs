//! Static USB HID report descriptors for single-function virtual UHID devices.
//!
//! Each device role (`Mouse`, `Keyboard`, `AbsPointer`) gets its own `/dev/uhid`
//! file descriptor so Linux `hid-input`, `udev`, and `libinput` classify every
//! input node cleanly without relying on `HID_QUIRK_MULTI_INPUT`.

use crate::types::{DEVICE_VERSION, DeviceRole, DeviceSpec, VENDOR_ID};

/// Input report ID for relative pointer movement, buttons, and high-res wheels.
pub const MOUSE_REPORT_ID: u8 = 1;
/// Feature report ID for the vertical wheel and horizontal AC Pan resolution multipliers.
pub const MOUSE_FEATURE_RES_MULT_ID: u8 = 2;
/// Wire length in bytes of a Mouse input report (including leading report ID).
///
/// Layout: `[1, buttons, dx_lo, dx_hi, dy_lo, dy_hi, wheel_lo, wheel_hi, pan_lo, pan_hi]`.
pub const MOUSE_REPORT_LEN: usize = 10;
/// Wire length in bytes of the Mouse resolution-multiplier feature report (including report ID).
///
/// Layout: `[2, flags]` where bit 0 enables vertical wheel multiplier (120) and
/// bit 1 enables horizontal AC Pan multiplier (120).
pub const MOUSE_FEATURE_RES_MULT_LEN: usize = 2;

/// Input report ID for the 21-byte NKRO keyboard report.
pub const KEYBOARD_REPORT_ID: u8 = 1;
/// Wire length in bytes of the NKRO keyboard input report (including report ID).
///
/// Layout: `[1, modifiers, bitmap[19]]` matching the Windows VHF `RMH4` layout.
pub const KEYBOARD_REPORT_LEN: usize = 21;
/// Wire length in bytes of the keyboard LED output report (including report ID).
///
/// Layout: `[1, leds]` where bits 0..=4 are Num Lock, Caps Lock, Scroll Lock,
/// Compose, and Kana.
pub const KEYBOARD_LED_REPORT_LEN: usize = 2;
/// Input report ID for Consumer Control media/volume buttons on the keyboard device.
pub const CONSUMER_REPORT_ID: u8 = 2;
/// Wire length in bytes of the Consumer Control input report (including report ID).
///
/// Layout: `[2, bits]` where bits 0..=6 carry Mute, Vol+, Vol-, Play/Pause,
/// Next Track, Prev Track, and Stop.
pub const CONSUMER_REPORT_LEN: usize = 2;
/// Highest Page 7 usage represented in the NKRO keyboard bitmap (`0x04..=0x97`).
pub const NKRO_MAX_USAGE: u16 = 0x97;

/// Input report ID for the dedicated absolute pointer device.
pub const ABS_POINTER_REPORT_ID: u8 = 1;
/// Wire length in bytes of an absolute pointer input report (including report ID).
///
/// Layout: `[1, buttons, x_lo, x_hi, y_lo, y_hi]`.
pub const ABS_POINTER_REPORT_LEN: usize = 6;
/// Maximum logical and physical coordinate on the absolute pointer (`0..=32767`).
pub const ABS_POINTER_MAX: u16 = 32767;

/// Relative mouse descriptor with 5 buttons, 16-bit X/Y, and 16-bit vertical wheel +
/// horizontal AC Pan with HUTRR48 Resolution Multiplier (`1..=120`) feature controls.
#[rustfmt::skip]
pub const MOUSE_DESCRIPTOR: &[u8] = &[
    0x05, 0x01,                    // Usage Page (Generic Desktop)
    0x09, 0x02,                    // Usage (Mouse)
    0xA1, 0x01,                    // Collection (Application)
    0x09, 0x01,                    //   Usage (Pointer)
    0xA1, 0x00,                    //   Collection (Physical)

    // Input Report ID 1: 5 buttons + 3 constant pad bits (byte 1)
    0x85, MOUSE_REPORT_ID,         //     Report ID (1)
    0x05, 0x09,                    //     Usage Page (Button)
    0x19, 0x01,                    //     Usage Minimum (Button 1)
    0x29, 0x05,                    //     Usage Maximum (Button 5)
    0x15, 0x00,                    //     Logical Minimum (0)
    0x25, 0x01,                    //     Logical Maximum (1)
    0x75, 0x01,                    //     Report Size (1)
    0x95, 0x05,                    //     Report Count (5)
    0x81, 0x02,                    //     Input (Data, Var, Abs)
    0x75, 0x03,                    //     Report Size (3)
    0x95, 0x01,                    //     Report Count (1)
    0x81, 0x03,                    //     Input (Const, Var, Abs)

    // Input Report ID 1: Relative 16-bit X, Y (bytes 2..=5)
    0x05, 0x01,                    //     Usage Page (Generic Desktop)
    0x09, 0x30,                    //     Usage (X)
    0x09, 0x31,                    //     Usage (Y)
    0x16, 0x01, 0x80,              //     Logical Minimum (-32767)
    0x26, 0xFF, 0x7F,              //     Logical Maximum (32767)
    0x75, 0x10,                    //     Report Size (16)
    0x95, 0x02,                    //     Report Count (2)
    0x81, 0x06,                    //     Input (Data, Var, Rel)

    // Vertical Wheel Logical Collection (Resolution Multiplier + 16-bit Wheel)
    0xA1, 0x02,                    //     Collection (Logical)
    0x85, MOUSE_FEATURE_RES_MULT_ID, //     Report ID (2)
    0x05, 0x01,                    //       Usage Page (Generic Desktop)
    0x09, 0x48,                    //       Usage (Resolution Multiplier)
    0x15, 0x00,                    //       Logical Minimum (0)
    0x25, 0x01,                    //       Logical Maximum (1)
    0x35, 0x01,                    //       Physical Minimum (1)
    0x45, 0x78,                    //       Physical Maximum (120)
    0x75, 0x01,                    //       Report Size (1)
    0x95, 0x01,                    //       Report Count (1)
    0xB1, 0x02,                    //       Feature (Data, Var, Abs)
    0x85, MOUSE_REPORT_ID,         //       Report ID (1)
    0x05, 0x01,                    //       Usage Page (Generic Desktop)
    0x09, 0x38,                    //       Usage (Wheel)
    0x16, 0x01, 0x80,              //       Logical Minimum (-32767)
    0x26, 0xFF, 0x7F,              //       Logical Maximum (32767)
    0x35, 0x00,                    //       Physical Minimum (0) -- reset
    0x45, 0x00,                    //       Physical Maximum (0) -- reset
    0x75, 0x10,                    //       Report Size (16)
    0x95, 0x01,                    //       Report Count (1)
    0x81, 0x06,                    //       Input (Data, Var, Rel)
    0xC0,                          //     End Collection (Logical)

    // Horizontal AC Pan Logical Collection (Resolution Multiplier + 6-bit pad + 16-bit AC Pan)
    0xA1, 0x02,                    //     Collection (Logical)
    0x85, MOUSE_FEATURE_RES_MULT_ID, //     Report ID (2)
    0x05, 0x01,                    //       Usage Page (Generic Desktop)
    0x09, 0x48,                    //       Usage (Resolution Multiplier)
    0x15, 0x00,                    //       Logical Minimum (0)
    0x25, 0x01,                    //       Logical Maximum (1)
    0x35, 0x01,                    //       Physical Minimum (1)
    0x45, 0x78,                    //       Physical Maximum (120)
    0x75, 0x01,                    //       Report Size (1)
    0x95, 0x01,                    //       Report Count (1)
    0xB1, 0x02,                    //       Feature (Data, Var, Abs)
    0x75, 0x06,                    //       Report Size (6)
    0x95, 0x01,                    //       Report Count (1)
    0xB1, 0x03,                    //       Feature (Const, Var, Abs)
    0x85, MOUSE_REPORT_ID,         //       Report ID (1)
    0x05, 0x0C,                    //       Usage Page (Consumer)
    0x0A, 0x38, 0x02,              //       Usage (AC Pan, 0x0238)
    0x16, 0x01, 0x80,              //       Logical Minimum (-32767)
    0x26, 0xFF, 0x7F,              //       Logical Maximum (32767)
    0x35, 0x00,                    //       Physical Minimum (0) -- reset
    0x45, 0x00,                    //       Physical Maximum (0) -- reset
    0x75, 0x10,                    //       Report Size (16)
    0x95, 0x01,                    //       Report Count (1)
    0x81, 0x06,                    //       Input (Data, Var, Rel)
    0xC0,                          //     End Collection (Logical)

    0xC0,                          //   End Collection (Physical)
    0xC0,                          // End Collection (Application)
];

/// NKRO keyboard descriptor (8 modifiers + 148-key bitmap + 5 LEDs) plus a
/// Consumer Control top-level collection for media and volume buttons.
#[rustfmt::skip]
pub const KEYBOARD_DESCRIPTOR: &[u8] = &[
    // TLC 1: NKRO Keyboard (Input ID 1 = 21 bytes, Output ID 1 = 2 bytes)
    0x05, 0x01,                    // Usage Page (Generic Desktop)
    0x09, 0x06,                    // Usage (Keyboard)
    0xA1, 0x01,                    // Collection (Application)
    0x85, KEYBOARD_REPORT_ID,      //   Report ID (1)
    0x05, 0x07,                    //   Usage Page (Keyboard/Keypad)
    0x19, 0xE0,                    //   Usage Minimum (Left Control, 0xE0)
    0x29, 0xE7,                    //   Usage Maximum (Right GUI, 0xE7)
    0x15, 0x00,                    //   Logical Minimum (0)
    0x25, 0x01,                    //   Logical Maximum (1)
    0x75, 0x01,                    //   Report Size (1)
    0x95, 0x08,                    //   Report Count (8)
    0x81, 0x02,                    //   Input (Data, Var, Abs)
    0x75, 0x04,                    //   Report Size (4)
    0x95, 0x01,                    //   Report Count (1)
    0x81, 0x03,                    //   Input (Const, Var, Abs) -- reserved usages 0x00..=0x03
    0x19, 0x04,                    //   Usage Minimum (0x04)
    0x29, 0x97,                    //   Usage Maximum (0x97)
    0x15, 0x00,                    //   Logical Minimum (0)
    0x25, 0x01,                    //   Logical Maximum (1)
    0x75, 0x01,                    //   Report Size (1)
    0x95, 0x94,                    //   Report Count (148)
    0x81, 0x02,                    //   Input (Data, Var, Abs)

    // Output Report ID 1: 5 LEDs + 3 constant pad bits
    0x85, KEYBOARD_REPORT_ID,      //   Report ID (1)
    0x05, 0x08,                    //   Usage Page (LEDs)
    0x19, 0x01,                    //   Usage Minimum (Num Lock)
    0x29, 0x05,                    //   Usage Maximum (Kana)
    0x15, 0x00,                    //   Logical Minimum (0)
    0x25, 0x01,                    //   Logical Maximum (1)
    0x75, 0x01,                    //   Report Size (1)
    0x95, 0x05,                    //   Report Count (5)
    0x91, 0x02,                    //   Output (Data, Var, Abs)
    0x75, 0x03,                    //   Report Size (3)
    0x95, 0x01,                    //   Report Count (1)
    0x91, 0x03,                    //   Output (Const, Var, Abs)
    0xC0,                          // End Collection (Application)

    // TLC 2: Consumer Control (Input ID 2 = 2 bytes)
    0x05, 0x0C,                    // Usage Page (Consumer)
    0x09, 0x01,                    // Usage (Consumer Control)
    0xA1, 0x01,                    // Collection (Application)
    0x85, CONSUMER_REPORT_ID,      //   Report ID (2)
    0x15, 0x00,                    //   Logical Minimum (0)
    0x25, 0x01,                    //   Logical Maximum (1)
    0x75, 0x01,                    //   Report Size (1)
    0x95, 0x07,                    //   Report Count (7)
    0x09, 0xE2,                    //   Usage (Mute)
    0x09, 0xE9,                    //   Usage (Volume Increment)
    0x09, 0xEA,                    //   Usage (Volume Decrement)
    0x09, 0xCD,                    //   Usage (Play/Pause)
    0x09, 0xB5,                    //   Usage (Scan Next Track)
    0x09, 0xB6,                    //   Usage (Scan Previous Track)
    0x09, 0xB7,                    //   Usage (Stop)
    0x81, 0x02,                    //   Input (Data, Var, Abs)
    0x75, 0x01,                    //   Report Size (1)
    0x95, 0x01,                    //   Report Count (1)
    0x81, 0x03,                    //   Input (Const, Var, Abs)
    0xC0,                          // End Collection (Application)
];

/// Dedicated absolute pointer descriptor (5 buttons + 16-bit absolute X/Y `0..=32767`).
///
/// Intentionally omits `BTN_TOUCH` and `EV_REL` so Linux `udev`/`libinput` classify
/// this node purely as an absolute pointer device rather than a touchscreen or mouse.
#[rustfmt::skip]
pub const ABS_POINTER_DESCRIPTOR: &[u8] = &[
    0x05, 0x01,                    // Usage Page (Generic Desktop)
    0x09, 0x01,                    // Usage (Pointer)
    0xA1, 0x01,                    // Collection (Application)
    0x09, 0x01,                    //   Usage (Pointer)
    0xA1, 0x00,                    //   Collection (Physical)
    0x85, ABS_POINTER_REPORT_ID,   //     Report ID (1)
    0x05, 0x09,                    //     Usage Page (Button)
    0x19, 0x01,                    //     Usage Minimum (Button 1)
    0x29, 0x05,                    //     Usage Maximum (Button 5)
    0x15, 0x00,                    //     Logical Minimum (0)
    0x25, 0x01,                    //     Logical Maximum (1)
    0x75, 0x01,                    //     Report Size (1)
    0x95, 0x05,                    //     Report Count (5)
    0x81, 0x02,                    //     Input (Data, Var, Abs)
    0x75, 0x03,                    //     Report Size (3)
    0x95, 0x01,                    //     Report Count (1)
    0x81, 0x03,                    //     Input (Const, Var, Abs)
    0x05, 0x01,                    //     Usage Page (Generic Desktop)
    0x09, 0x30,                    //     Usage (X)
    0x09, 0x31,                    //     Usage (Y)
    0x15, 0x00,                    //     Logical Minimum (0)
    0x26, 0xFF, 0x7F,              //     Logical Maximum (32767)
    0x35, 0x00,                    //     Physical Minimum (0)
    0x46, 0xFF, 0x7F,              //     Physical Maximum (32767)
    0x75, 0x10,                    //     Report Size (16)
    0x95, 0x02,                    //     Report Count (2)
    0x81, 0x02,                    //     Input (Data, Var, Abs)
    0xC0,                          //   End Collection (Physical)
    0xC0,                          // End Collection (Application)
];

/// Return the static USB HID report descriptor for a single-function device role.
pub const fn descriptor_for(role: DeviceRole) -> &'static [u8] {
    match role {
        DeviceRole::Mouse => MOUSE_DESCRIPTOR,
        DeviceRole::Keyboard => KEYBOARD_DESCRIPTOR,
        DeviceRole::AbsPointer => ABS_POINTER_DESCRIPTOR,
    }
}

const fn role_slug(role: DeviceRole) -> &'static str {
    match role {
        DeviceRole::Mouse => "mouse",
        DeviceRole::Keyboard => "keyboard",
        DeviceRole::AbsPointer => "abs-pointer",
    }
}

/// Build the UHID device specification (`phys`, `uniq`, VID/PID, name, descriptor)
/// for the given role and session tag.
pub fn device_spec(role: DeviceRole, session_tag: &str) -> DeviceSpec {
    let slug = role_slug(role);
    let phys = format!("remoteman/uhid/{slug}");

    // `uhid_create2_req.uniq` is a 64-byte NUL-terminated buffer; keep the tag
    // bounded so `rm-uhid-{tag}-{slug}` always fits within 63 bytes.
    let raw_tag = if session_tag.is_empty() {
        "default"
    } else {
        session_tag
    };
    let mut tag_end = raw_tag.len().min(40);
    while !raw_tag.is_char_boundary(tag_end) {
        tag_end -= 1;
    }
    let tag = &raw_tag[..tag_end];
    let uniq = format!("rm-uhid-{tag}-{slug}");

    DeviceSpec {
        role,
        name: role.device_name(),
        phys,
        uniq,
        vendor: VENDOR_ID,
        product: role.product_id(),
        version: DEVICE_VERSION,
        descriptor: descriptor_for(role),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{PRODUCT_ABS_POINTER, PRODUCT_KEYBOARD, PRODUCT_MOUSE};
    use crate::validator::validate_descriptor;

    #[test]
    fn mouse_descriptor_validates_with_exact_report_sizes_and_res_mult() {
        let info = validate_descriptor(MOUSE_DESCRIPTOR).expect("mouse descriptor must be valid");
        assert_eq!(info.top_level_collections, 1);
        assert!(info.has_resolution_multiplier);
        assert_eq!(info.input_report_bytes.len(), 1);
        assert_eq!(
            info.input_report_bytes.get(&MOUSE_REPORT_ID),
            Some(&MOUSE_REPORT_LEN)
        );
        assert!(info.output_report_bytes.is_empty());
        assert_eq!(info.feature_report_bytes.len(), 1);
        assert_eq!(
            info.feature_report_bytes.get(&MOUSE_FEATURE_RES_MULT_ID),
            Some(&MOUSE_FEATURE_RES_MULT_LEN)
        );
    }

    #[test]
    fn keyboard_descriptor_validates_with_exact_nkro_led_and_consumer_sizes() {
        let info =
            validate_descriptor(KEYBOARD_DESCRIPTOR).expect("keyboard descriptor must be valid");
        assert_eq!(info.top_level_collections, 2);
        assert!(!info.has_resolution_multiplier);
        assert_eq!(info.input_report_bytes.len(), 2);
        assert_eq!(
            info.input_report_bytes.get(&KEYBOARD_REPORT_ID),
            Some(&KEYBOARD_REPORT_LEN)
        );
        assert_eq!(
            info.input_report_bytes.get(&CONSUMER_REPORT_ID),
            Some(&CONSUMER_REPORT_LEN)
        );
        assert_eq!(info.output_report_bytes.len(), 1);
        assert_eq!(
            info.output_report_bytes.get(&KEYBOARD_REPORT_ID),
            Some(&KEYBOARD_LED_REPORT_LEN)
        );
        assert!(info.feature_report_bytes.is_empty());
    }

    #[test]
    fn abs_pointer_descriptor_validates_with_exact_size_and_no_res_mult() {
        let info = validate_descriptor(ABS_POINTER_DESCRIPTOR)
            .expect("abs pointer descriptor must be valid");
        assert_eq!(info.top_level_collections, 1);
        assert!(!info.has_resolution_multiplier);
        assert_eq!(info.input_report_bytes.len(), 1);
        assert_eq!(
            info.input_report_bytes.get(&ABS_POINTER_REPORT_ID),
            Some(&ABS_POINTER_REPORT_LEN)
        );
        assert!(info.output_report_bytes.is_empty());
        assert!(info.feature_report_bytes.is_empty());
    }

    #[test]
    fn descriptor_for_and_device_spec_cover_all_roles() {
        assert_eq!(descriptor_for(DeviceRole::Mouse), MOUSE_DESCRIPTOR);
        assert_eq!(descriptor_for(DeviceRole::Keyboard), KEYBOARD_DESCRIPTOR);
        assert_eq!(
            descriptor_for(DeviceRole::AbsPointer),
            ABS_POINTER_DESCRIPTOR
        );

        let mouse = device_spec(DeviceRole::Mouse, "sess42");
        assert_eq!(mouse.role, DeviceRole::Mouse);
        assert_eq!(mouse.vendor, VENDOR_ID);
        assert_eq!(mouse.product, PRODUCT_MOUSE);
        assert_eq!(mouse.version, DEVICE_VERSION);
        assert_eq!(mouse.phys, "remoteman/uhid/mouse");
        assert_eq!(mouse.uniq, "rm-uhid-sess42-mouse");
        assert_eq!(mouse.descriptor, MOUSE_DESCRIPTOR);

        let kb = device_spec(DeviceRole::Keyboard, "sess42");
        assert_eq!(kb.product, PRODUCT_KEYBOARD);
        assert_eq!(kb.phys, "remoteman/uhid/keyboard");
        assert_eq!(kb.uniq, "rm-uhid-sess42-keyboard");

        let abs = device_spec(DeviceRole::AbsPointer, "");
        assert_eq!(abs.product, PRODUCT_ABS_POINTER);
        assert_eq!(abs.phys, "remoteman/uhid/abs-pointer");
        assert_eq!(abs.uniq, "rm-uhid-default-abs-pointer");
        assert!(abs.uniq.len() < 64);

        let long_tag = "x".repeat(120);
        let bounded = device_spec(DeviceRole::AbsPointer, &long_tag);
        assert!(bounded.uniq.len() < 64);
    }
}
