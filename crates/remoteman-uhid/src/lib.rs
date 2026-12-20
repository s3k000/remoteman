//! Linux `/dev/uhid` virtual HID input driver for Remoteman.
//!
//! Provides single-function virtual HID devices (relative mouse with
//! high-resolution scroll wheel, NKRO keyboard + consumer keys, and optional
//! absolute pointer), safe UAPI encoding/decoding, descriptor validation,
//! deadman held-input lease enforcement, per-chord pointer ownership tracking,
//! and status telemetry.

pub mod descriptor;
pub mod device;
pub mod guard;
pub mod io;
pub mod report;
pub mod status;
pub mod types;
pub mod uapi;
pub mod validator;

pub use crate::device::{RouteOutcome, UhidDeviceSet};
pub use crate::status::{RouteState, StatusSnapshot, StatusTracker};
pub use crate::types::{
    DeviceRole, DeviceSpec, Error, InputBackendMode, PointerOwner, ROLE_ABS_POINTER, ROLE_KEYBOARD,
    ROLE_MOUSE, ROLES_ALL_MASK, ROLES_FULL, ROLES_HYBRID, UhidChannel,
};
