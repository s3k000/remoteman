use std::fmt;

use serde::{Deserialize, Serialize};

/// Bitmask flags describing which virtual UHID device roles are requested or active.
pub const ROLE_MOUSE: u8 = 1 << 0;
pub const ROLE_KEYBOARD: u8 = 1 << 1;
pub const ROLE_ABS_POINTER: u8 = 1 << 2;

/// Default hybrid mode: relative mouse + high-res/discrete wheel + NKRO keyboard.
pub const ROLES_HYBRID: u8 = ROLE_MOUSE | ROLE_KEYBOARD;
/// Full UHID mode: adds dedicated absolute pointer device.
pub const ROLES_FULL: u8 = ROLE_MOUSE | ROLE_KEYBOARD | ROLE_ABS_POINTER;
pub const ROLES_ALL_MASK: u8 = ROLES_FULL;

/// Virtual USB vendor and product IDs (aligned with the Windows VHF HID driver).
pub const VENDOR_ID: u32 = 0xFFFE;
pub const PRODUCT_MOUSE: u32 = 0x524D;
pub const PRODUCT_KEYBOARD: u32 = 0x524E;
pub const PRODUCT_ABS_POINTER: u32 = 0x524F;
pub const DEVICE_VERSION: u32 = 0x0001_0000;

/// High-resolution wheel multiplier target (120 units per physical detent).
pub const WHEEL_HI_RES_MULTIPLIER: u8 = 120;
/// Protocol scroll pixels corresponding to one discrete mouse wheel detent.
pub const SCROLL_PIXELS_PER_NOTCH: f64 = 40.0;

/// Single-function virtual HID device roles.
///
/// Separate `/dev/uhid` nodes prevent Linux `hid-input` from merging unrelated
/// top-level collections into a single `/dev/input/event*` node without
/// `HID_QUIRK_MULTI_INPUT`, ensuring clean `udev`/`libinput` classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DeviceRole {
    Mouse,
    Keyboard,
    AbsPointer,
}

impl DeviceRole {
    pub const fn bit(self) -> u8 {
        match self {
            Self::Mouse => ROLE_MOUSE,
            Self::Keyboard => ROLE_KEYBOARD,
            Self::AbsPointer => ROLE_ABS_POINTER,
        }
    }

    pub const fn product_id(self) -> u32 {
        match self {
            Self::Mouse => PRODUCT_MOUSE,
            Self::Keyboard => PRODUCT_KEYBOARD,
            Self::AbsPointer => PRODUCT_ABS_POINTER,
        }
    }

    pub const fn device_name(self) -> &'static str {
        match self {
            Self::Mouse => "Remoteman DirectWire Mouse",
            Self::Keyboard => "Remoteman DirectWire Keyboard",
            Self::AbsPointer => "Remoteman DirectWire Absolute Pointer",
        }
    }

    /// Canonical role ordering for multi-FD `SCM_RIGHTS` handoff.
    pub fn roles_in_mask(mask: u8) -> Vec<Self> {
        let mut out = Vec::with_capacity(3);
        if mask & ROLE_MOUSE != 0 {
            out.push(Self::Mouse);
        }
        if mask & ROLE_KEYBOARD != 0 {
            out.push(Self::Keyboard);
        }
        if mask & ROLE_ABS_POINTER != 0 {
            out.push(Self::AbsPointer);
        }
        out
    }

    pub const fn valid_mask(mask: u8) -> bool {
        mask != 0 && (mask & !ROLES_ALL_MASK) == 0
    }
}

/// Requested Linux input backend mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InputBackendMode {
    /// Hybrid UHID (relative mouse + wheel + NKRO keyboard on `/dev/uhid`,
    /// absolute pointer/text/touch/pen on desktop backend) with automatic fallback.
    #[default]
    Auto,
    /// Same as Auto, preferring Hybrid UHID explicitly.
    Uhid,
    /// Full UHID: also requests the dedicated absolute pointer device for
    /// single-output or KWin-bound absolute injection.
    UhidFull,
    /// Disable UHID completely and stay on the compositor backend (EIS/wlroots/Mutter).
    Eis,
}

impl InputBackendMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Uhid => "uhid",
            Self::UhidFull => "uhid-full",
            Self::Eis => "eis",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "uhid" | "hybrid" | "uhid-hybrid" => Some(Self::Uhid),
            "uhid-full" | "full" => Some(Self::UhidFull),
            "eis" | "desktop" | "off" => Some(Self::Eis),
            _ => None,
        }
    }

    pub const fn uses_uhid(self) -> bool {
        !matches!(self, Self::Eis)
    }

    pub const fn requested_roles(self) -> u8 {
        match self {
            Self::Auto | Self::Uhid => ROLES_HYBRID,
            Self::UhidFull => ROLES_FULL,
            Self::Eis => 0,
        }
    }
}

impl fmt::Display for InputBackendMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Tracks which pointer path owns the currently held button chord.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PointerOwner {
    Relative,
    AbsUhid,
    Fallback,
}

/// Specification passed to a UHID channel at creation time.
#[derive(Debug, Clone)]
pub struct DeviceSpec {
    pub role: DeviceRole,
    pub name: &'static str,
    pub phys: String,
    pub uniq: String,
    pub vendor: u32,
    pub product: u32,
    pub version: u32,
    pub descriptor: &'static [u8],
}

/// Errors produced by `remoteman-uhid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Io { code: i32, context: &'static str },
    InvalidDescriptor(&'static str),
    ReportTooLarge(usize),
    UnsupportedUsage(u16),
    CtrlAltDelRefused,
    SysRqRefused,
    NonFiniteInput,
    OutOfRange,
    DeviceClosed,
    ReleaseOnly,
    LeaseExpired,
    ChannelDisconnected,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { code, context } => write!(f, "{context}: errno {code}"),
            Self::InvalidDescriptor(why) => write!(f, "invalid HID descriptor: {why}"),
            Self::ReportTooLarge(n) => write!(f, "HID report too large: {n} bytes"),
            Self::UnsupportedUsage(u) => write!(f, "unsupported HID keyboard usage: 0x{u:04x}"),
            Self::CtrlAltDelRefused => write!(f, "Ctrl+Alt+Del refused over UHID"),
            Self::SysRqRefused => write!(f, "Alt+SysRq combo refused over UHID"),
            Self::NonFiniteInput => write!(f, "non-finite input coordinate or delta"),
            Self::OutOfRange => write!(f, "input value out of valid range"),
            Self::DeviceClosed => write!(f, "UHID device is closed"),
            Self::ReleaseOnly => write!(f, "UHID device is in release-only recovery mode"),
            Self::LeaseExpired => write!(f, "UHID held-input lease expired"),
            Self::ChannelDisconnected => write!(f, "UHID channel disconnected"),
        }
    }
}

impl std::error::Error for Error {}

/// Transport abstraction for a single `/dev/uhid` virtual device instance.
///
/// Implemented by `LinuxUhidChannel` (real `/dev/uhid` FD + background control thread)
/// on Linux and by `MockUhidChannel` for deterministic unit and lifecycle tests.
pub trait UhidChannel: Send + Sync {
    /// Submit an input report (`UHID_INPUT2`) to the kernel.
    fn send_input(&self, report: &[u8]) -> Result<(), Error>;

    /// Explicitly destroy the virtual HID device (`UHID_DESTROY`). Idempotent.
    fn destroy(&self) -> Result<(), Error>;

    /// Active vertical wheel resolution multiplier negotiated by the host kernel via
    /// `UHID_SET_REPORT` (`1` before negotiation, `120` once bit 0 is enabled).
    fn resolution_multiplier(&self) -> u8;

    /// Active horizontal AC Pan resolution multiplier negotiated by the host kernel via
    /// `UHID_SET_REPORT` (`1` before negotiation, `120` once bit 1 is enabled).
    fn horizontal_resolution_multiplier(&self) -> u8 {
        self.resolution_multiplier()
    }

    /// Most recent keyboard LED state received via `UHID_OUTPUT` / `UHID_SET_REPORT`.
    fn led_state(&self) -> u8;

    /// True once the kernel has emitted `UHID_START`.
    fn is_started(&self) -> bool;

    /// True while at least one consumer holds the virtual HID device open
    /// (`UHID_OPEN` count exceeds `UHID_CLOSE` count).
    fn is_opened(&self) -> bool;

    /// False after `destroy()` or if the control reader hit EOF/error.
    fn is_alive(&self) -> bool;

    /// Unique identifier registered with `UHID_CREATE2` (useful for compositor matching).
    fn uniq(&self) -> &str;
}
