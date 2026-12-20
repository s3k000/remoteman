//! Linux kernel UHID (`uapi/linux/uhid.h`) ABI definitions and safe byte encoders/decoders.
//!
//! Pure Rust definitions with no Linux-only syscalls so the module compiles and can be
//! tested on both Linux and macOS hosts.

use crate::types::{DeviceSpec, Error};

pub const UHID_DATA_MAX: usize = 4096;
pub const HID_MAX_DESCRIPTOR_SIZE: usize = 4096;

pub const BUS_USB: u16 = 0x03;

pub const UHID_DESTROY: u32 = 1;
pub const UHID_START: u32 = 2;
pub const UHID_STOP: u32 = 3;
pub const UHID_OPEN: u32 = 4;
pub const UHID_CLOSE: u32 = 5;
pub const UHID_OUTPUT: u32 = 6;
pub const UHID_GET_REPORT: u32 = 9;
pub const UHID_GET_REPORT_REPLY: u32 = 10;
pub const UHID_CREATE2: u32 = 11;
pub const UHID_INPUT2: u32 = 12;
pub const UHID_SET_REPORT: u32 = 13;
pub const UHID_SET_REPORT_REPLY: u32 = 14;

pub const UHID_FEATURE_REPORT: u8 = 0;
pub const UHID_OUTPUT_REPORT: u8 = 1;
pub const UHID_INPUT_REPORT: u8 = 2;

pub const UHID_DEV_NUMBERED_FEATURE_REPORTS: u64 = 1 << 0;
pub const UHID_DEV_NUMBERED_OUTPUT_REPORTS: u64 = 1 << 1;
pub const UHID_DEV_NUMBERED_INPUT_REPORTS: u64 = 1 << 2;

pub const UHID_EVENT_SIZE: usize = std::mem::size_of::<UhidEvent>();

const CREATE2_NAME_OFFSET: usize = 4;
const CREATE2_NAME_LEN: usize = 128;
const CREATE2_PHYS_OFFSET: usize = CREATE2_NAME_OFFSET + CREATE2_NAME_LEN; // 132
const CREATE2_PHYS_LEN: usize = 64;
const CREATE2_UNIQ_OFFSET: usize = CREATE2_PHYS_OFFSET + CREATE2_PHYS_LEN; // 196
const CREATE2_UNIQ_LEN: usize = 64;
const CREATE2_RD_SIZE_OFFSET: usize = CREATE2_UNIQ_OFFSET + CREATE2_UNIQ_LEN; // 260
const CREATE2_BUS_OFFSET: usize = 262;
const CREATE2_VENDOR_OFFSET: usize = 264;
const CREATE2_PRODUCT_OFFSET: usize = 268;
const CREATE2_VERSION_OFFSET: usize = 272;
const CREATE2_COUNTRY_OFFSET: usize = 276;
const CREATE2_RD_DATA_OFFSET: usize = 280;

const OUTPUT_DATA_OFFSET: usize = 4;
const OUTPUT_SIZE_OFFSET: usize = 4 + UHID_DATA_MAX; // 4100
const OUTPUT_RTYPE_OFFSET: usize = OUTPUT_SIZE_OFFSET + 2; // 4102

const GET_REPORT_ID_OFFSET: usize = 4;
const GET_REPORT_RNUM_OFFSET: usize = 8;
const GET_REPORT_RTYPE_OFFSET: usize = 9;

const SET_REPORT_ID_OFFSET: usize = 4;
const SET_REPORT_RNUM_OFFSET: usize = 8;
const SET_REPORT_RTYPE_OFFSET: usize = 9;
const SET_REPORT_SIZE_OFFSET: usize = 10;
const SET_REPORT_DATA_OFFSET: usize = 12;

/// `struct uhid_create2_req` (`uapi/linux/uhid.h`).
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct UhidCreate2Req {
    pub name: [u8; 128],
    pub phys: [u8; 64],
    pub uniq: [u8; 64],
    pub rd_size: u16,
    pub bus: u16,
    pub vendor: u32,
    pub product: u32,
    pub version: u32,
    pub country: u32,
    pub rd_data: [u8; UHID_DATA_MAX],
}

/// `struct uhid_start_req` (`uapi/linux/uhid.h`).
///
/// Intentionally NOT packed, matching the Linux kernel header so that
/// `UhidEventPayload` inherits 8-byte alignment and 4376-byte size on 64-bit targets.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct UhidStartReq {
    pub dev_flags: u64,
}

/// `struct uhid_input2_req` (`uapi/linux/uhid.h`).
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct UhidInput2Req {
    pub size: u16,
    pub data: [u8; UHID_DATA_MAX],
}

/// `struct uhid_output_req` (`uapi/linux/uhid.h`).
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct UhidOutputReq {
    pub data: [u8; UHID_DATA_MAX],
    pub size: u16,
    pub rtype: u8,
}

/// `struct uhid_get_report_req` (`uapi/linux/uhid.h`).
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct UhidGetReportReq {
    pub id: u32,
    pub rnum: u8,
    pub rtype: u8,
}

/// `struct uhid_get_report_reply_req` (`uapi/linux/uhid.h`).
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct UhidGetReportReplyReq {
    pub id: u32,
    pub err: u16,
    pub size: u16,
    pub data: [u8; UHID_DATA_MAX],
}

/// `struct uhid_set_report_req` (`uapi/linux/uhid.h`).
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct UhidSetReportReq {
    pub id: u32,
    pub rnum: u8,
    pub rtype: u8,
    pub size: u16,
    pub data: [u8; UHID_DATA_MAX],
}

/// `struct uhid_set_report_reply_req` (`uapi/linux/uhid.h`).
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct UhidSetReportReplyReq {
    pub id: u32,
    pub err: u16,
}

/// Payload union `u` inside `struct uhid_event` (`uapi/linux/uhid.h`).
#[repr(C)]
#[derive(Clone, Copy)]
pub union UhidEventPayload {
    pub create2: UhidCreate2Req,
    pub start: UhidStartReq,
    pub input2: UhidInput2Req,
    pub output: UhidOutputReq,
    pub get_report: UhidGetReportReq,
    pub get_report_reply: UhidGetReportReplyReq,
    pub set_report: UhidSetReportReq,
    pub set_report_reply: UhidSetReportReplyReq,
}

/// `struct uhid_event` (`uapi/linux/uhid.h`).
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct UhidEvent {
    pub event_type: u32,
    pub payload: UhidEventPayload,
}

/// Decoded kernel-to-userspace event read from `/dev/uhid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedEvent {
    Start {
        dev_flags: u64,
    },
    Stop,
    Open,
    Close,
    Output {
        rtype: u8,
        data: Vec<u8>,
    },
    GetReport {
        id: u32,
        rnum: u8,
        rtype: u8,
    },
    SetReport {
        id: u32,
        rnum: u8,
        rtype: u8,
        data: Vec<u8>,
    },
    Unknown(u32),
}

/// Copy `src` into a fixed-size NUL-terminated buffer `dst`, truncating cleanly
/// at a UTF-8 character boundary and stopping at any embedded NUL byte.
fn copy_cstr_truncated(dst: &mut [u8], src: &str) {
    if dst.len() <= 1 {
        return;
    }
    let prefix = src.split('\0').next().unwrap_or("");
    let max_bytes = dst.len() - 1;
    let mut end = prefix.len().min(max_bytes);
    while end > 0 && !prefix.is_char_boundary(end) {
        end -= 1;
    }
    dst[..end].copy_from_slice(&prefix.as_bytes()[..end]);
    dst[end] = 0;
}

/// Encode a `UHID_CREATE2` event as a full `UHID_EVENT_SIZE` zero-padded buffer.
pub fn encode_create2(spec: &DeviceSpec) -> Result<Vec<u8>, Error> {
    if spec.descriptor.is_empty() {
        return Err(Error::InvalidDescriptor("empty HID report descriptor"));
    }
    if spec.descriptor.len() > HID_MAX_DESCRIPTOR_SIZE {
        return Err(Error::InvalidDescriptor(
            "HID report descriptor exceeds 4096 bytes",
        ));
    }

    let mut buf = vec![0u8; UHID_EVENT_SIZE];
    buf[0..4].copy_from_slice(&UHID_CREATE2.to_ne_bytes());

    copy_cstr_truncated(
        &mut buf[CREATE2_NAME_OFFSET..CREATE2_NAME_OFFSET + CREATE2_NAME_LEN],
        spec.name,
    );
    copy_cstr_truncated(
        &mut buf[CREATE2_PHYS_OFFSET..CREATE2_PHYS_OFFSET + CREATE2_PHYS_LEN],
        &spec.phys,
    );
    copy_cstr_truncated(
        &mut buf[CREATE2_UNIQ_OFFSET..CREATE2_UNIQ_OFFSET + CREATE2_UNIQ_LEN],
        &spec.uniq,
    );

    let rd_size = spec.descriptor.len() as u16;
    buf[CREATE2_RD_SIZE_OFFSET..CREATE2_RD_SIZE_OFFSET + 2].copy_from_slice(&rd_size.to_ne_bytes());
    buf[CREATE2_BUS_OFFSET..CREATE2_BUS_OFFSET + 2].copy_from_slice(&BUS_USB.to_ne_bytes());
    buf[CREATE2_VENDOR_OFFSET..CREATE2_VENDOR_OFFSET + 4]
        .copy_from_slice(&spec.vendor.to_ne_bytes());
    buf[CREATE2_PRODUCT_OFFSET..CREATE2_PRODUCT_OFFSET + 4]
        .copy_from_slice(&spec.product.to_ne_bytes());
    buf[CREATE2_VERSION_OFFSET..CREATE2_VERSION_OFFSET + 4]
        .copy_from_slice(&spec.version.to_ne_bytes());
    buf[CREATE2_COUNTRY_OFFSET..CREATE2_COUNTRY_OFFSET + 4].copy_from_slice(&0u32.to_ne_bytes());
    buf[CREATE2_RD_DATA_OFFSET..CREATE2_RD_DATA_OFFSET + spec.descriptor.len()]
        .copy_from_slice(spec.descriptor);

    Ok(buf)
}

/// Encode a `UHID_INPUT2` short-write event (`4 + 2 + report.len()` bytes) into `buf`.
pub fn encode_input2(report: &[u8], buf: &mut [u8]) -> Result<usize, Error> {
    if report.is_empty() {
        return Err(Error::OutOfRange);
    }
    if report.len() > UHID_DATA_MAX {
        return Err(Error::ReportTooLarge(report.len()));
    }
    let total = 6 + report.len();
    if buf.len() < total {
        return Err(Error::OutOfRange);
    }

    buf[0..4].copy_from_slice(&UHID_INPUT2.to_ne_bytes());
    buf[4..6].copy_from_slice(&(report.len() as u16).to_ne_bytes());
    buf[6..total].copy_from_slice(report);
    Ok(total)
}

/// Encode a `UHID_DESTROY` event header.
pub fn encode_destroy() -> [u8; 4] {
    UHID_DESTROY.to_ne_bytes()
}

/// Encode a `UHID_GET_REPORT_REPLY` short-write event (`4 + 8 + data.len()` bytes).
pub fn encode_get_report_reply(id: u32, err: u16, data: &[u8]) -> Result<Vec<u8>, Error> {
    if data.len() > UHID_DATA_MAX {
        return Err(Error::ReportTooLarge(data.len()));
    }
    let mut buf = Vec::with_capacity(12 + data.len());
    buf.extend_from_slice(&UHID_GET_REPORT_REPLY.to_ne_bytes());
    buf.extend_from_slice(&id.to_ne_bytes());
    buf.extend_from_slice(&err.to_ne_bytes());
    buf.extend_from_slice(&(data.len() as u16).to_ne_bytes());
    buf.extend_from_slice(data);
    Ok(buf)
}

/// Encode a `UHID_SET_REPORT_REPLY` event (`10` bytes).
pub fn encode_set_report_reply(id: u32, err: u16) -> [u8; 10] {
    let mut buf = [0u8; 10];
    buf[0..4].copy_from_slice(&UHID_SET_REPORT_REPLY.to_ne_bytes());
    buf[4..8].copy_from_slice(&id.to_ne_bytes());
    buf[8..10].copy_from_slice(&err.to_ne_bytes());
    buf
}

fn read_u8_padded(raw: &[u8], offset: usize) -> u8 {
    raw.get(offset).copied().unwrap_or(0)
}

fn read_u16_padded(raw: &[u8], offset: usize) -> u16 {
    let mut b = [0u8; 2];
    for (i, dst) in b.iter_mut().enumerate() {
        *dst = raw.get(offset + i).copied().unwrap_or(0);
    }
    u16::from_ne_bytes(b)
}

fn read_u32_padded(raw: &[u8], offset: usize) -> u32 {
    let mut b = [0u8; 4];
    for (i, dst) in b.iter_mut().enumerate() {
        *dst = raw.get(offset + i).copied().unwrap_or(0);
    }
    u32::from_ne_bytes(b)
}

fn read_u64_padded(raw: &[u8], offset: usize) -> u64 {
    let mut b = [0u8; 8];
    for (i, dst) in b.iter_mut().enumerate() {
        *dst = raw.get(offset + i).copied().unwrap_or(0);
    }
    u64::from_ne_bytes(b)
}

fn read_slice_padded(raw: &[u8], offset: usize, len: usize) -> Vec<u8> {
    let clamped = len.min(UHID_DATA_MAX);
    let mut out = vec![0u8; clamped];
    if offset < raw.len() {
        let avail = (raw.len() - offset).min(clamped);
        out[..avail].copy_from_slice(&raw[offset..offset + avail]);
    }
    out
}

/// Decode a raw `struct uhid_event` byte slice read from `/dev/uhid`.
///
/// Short reads are conceptually zero-extended per `uapi/linux/uhid.h`.
/// Returns `None` if fewer than 4 bytes were provided (no event type header).
pub fn decode_event(raw: &[u8]) -> Option<DecodedEvent> {
    if raw.len() < 4 {
        return None;
    }

    let event_type = u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let decoded = match event_type {
        UHID_START => DecodedEvent::Start {
            dev_flags: read_u64_padded(raw, 4),
        },
        UHID_STOP => DecodedEvent::Stop,
        UHID_OPEN => DecodedEvent::Open,
        UHID_CLOSE => DecodedEvent::Close,
        UHID_OUTPUT => {
            let size = (read_u16_padded(raw, OUTPUT_SIZE_OFFSET) as usize).min(UHID_DATA_MAX);
            let rtype = read_u8_padded(raw, OUTPUT_RTYPE_OFFSET);
            let data = read_slice_padded(raw, OUTPUT_DATA_OFFSET, size);
            DecodedEvent::Output { rtype, data }
        }
        UHID_GET_REPORT => DecodedEvent::GetReport {
            id: read_u32_padded(raw, GET_REPORT_ID_OFFSET),
            rnum: read_u8_padded(raw, GET_REPORT_RNUM_OFFSET),
            rtype: read_u8_padded(raw, GET_REPORT_RTYPE_OFFSET),
        },
        UHID_SET_REPORT => {
            let id = read_u32_padded(raw, SET_REPORT_ID_OFFSET);
            let rnum = read_u8_padded(raw, SET_REPORT_RNUM_OFFSET);
            let rtype = read_u8_padded(raw, SET_REPORT_RTYPE_OFFSET);
            let size = (read_u16_padded(raw, SET_REPORT_SIZE_OFFSET) as usize).min(UHID_DATA_MAX);
            let data = read_slice_padded(raw, SET_REPORT_DATA_OFFSET, size);
            DecodedEvent::SetReport {
                id,
                rnum,
                rtype,
                data,
            }
        }
        other => DecodedEvent::Unknown(other),
    };
    Some(decoded)
}

#[cfg(test)]
mod tests {
    use std::mem::{align_of, offset_of, size_of};

    use super::*;
    use crate::types::{DEVICE_VERSION, DeviceRole, PRODUCT_MOUSE, VENDOR_ID};

    fn sample_spec(descriptor: &'static [u8]) -> DeviceSpec {
        DeviceSpec {
            role: DeviceRole::Mouse,
            name: "Remoteman DirectWire Mouse",
            phys: "remoteman/uhid/mouse".to_string(),
            uniq: "rm-mouse-01".to_string(),
            vendor: VENDOR_ID,
            product: PRODUCT_MOUSE,
            version: DEVICE_VERSION,
            descriptor,
        }
    }

    #[test]
    fn uhid_c_abi_sizes_alignments_and_offsets() {
        assert_eq!(size_of::<UhidCreate2Req>(), 4372);
        assert_eq!(align_of::<UhidCreate2Req>(), 1);
        assert_eq!(offset_of!(UhidCreate2Req, name), 0);
        assert_eq!(offset_of!(UhidCreate2Req, phys), 128);
        assert_eq!(offset_of!(UhidCreate2Req, uniq), 192);
        assert_eq!(offset_of!(UhidCreate2Req, rd_size), 256);
        assert_eq!(offset_of!(UhidCreate2Req, bus), 258);
        assert_eq!(offset_of!(UhidCreate2Req, vendor), 260);
        assert_eq!(offset_of!(UhidCreate2Req, product), 264);
        assert_eq!(offset_of!(UhidCreate2Req, version), 268);
        assert_eq!(offset_of!(UhidCreate2Req, country), 272);
        assert_eq!(offset_of!(UhidCreate2Req, rd_data), 276);

        assert_eq!(size_of::<UhidStartReq>(), 8);
        assert_eq!(align_of::<UhidStartReq>(), align_of::<u64>());
        assert_eq!(offset_of!(UhidStartReq, dev_flags), 0);

        assert_eq!(size_of::<UhidInput2Req>(), 4098);
        assert_eq!(align_of::<UhidInput2Req>(), 1);
        assert_eq!(offset_of!(UhidInput2Req, size), 0);
        assert_eq!(offset_of!(UhidInput2Req, data), 2);

        assert_eq!(size_of::<UhidOutputReq>(), 4099);
        assert_eq!(align_of::<UhidOutputReq>(), 1);
        assert_eq!(offset_of!(UhidOutputReq, data), 0);
        assert_eq!(offset_of!(UhidOutputReq, size), 4096);
        assert_eq!(offset_of!(UhidOutputReq, rtype), 4098);

        assert_eq!(size_of::<UhidGetReportReq>(), 6);
        assert_eq!(align_of::<UhidGetReportReq>(), 1);
        assert_eq!(offset_of!(UhidGetReportReq, id), 0);
        assert_eq!(offset_of!(UhidGetReportReq, rnum), 4);
        assert_eq!(offset_of!(UhidGetReportReq, rtype), 5);

        assert_eq!(size_of::<UhidGetReportReplyReq>(), 4104);
        assert_eq!(align_of::<UhidGetReportReplyReq>(), 1);
        assert_eq!(offset_of!(UhidGetReportReplyReq, id), 0);
        assert_eq!(offset_of!(UhidGetReportReplyReq, err), 4);
        assert_eq!(offset_of!(UhidGetReportReplyReq, size), 6);
        assert_eq!(offset_of!(UhidGetReportReplyReq, data), 8);

        assert_eq!(size_of::<UhidSetReportReq>(), 4104);
        assert_eq!(align_of::<UhidSetReportReq>(), 1);
        assert_eq!(offset_of!(UhidSetReportReq, id), 0);
        assert_eq!(offset_of!(UhidSetReportReq, rnum), 4);
        assert_eq!(offset_of!(UhidSetReportReq, rtype), 5);
        assert_eq!(offset_of!(UhidSetReportReq, size), 6);
        assert_eq!(offset_of!(UhidSetReportReq, data), 8);

        assert_eq!(size_of::<UhidSetReportReplyReq>(), 6);
        assert_eq!(align_of::<UhidSetReportReplyReq>(), 1);
        assert_eq!(offset_of!(UhidSetReportReplyReq, id), 0);
        assert_eq!(offset_of!(UhidSetReportReplyReq, err), 4);

        assert_eq!(align_of::<UhidEventPayload>(), align_of::<u64>());

        assert_eq!(size_of::<UhidEvent>(), UHID_EVENT_SIZE);
        assert_eq!(align_of::<UhidEvent>(), 1);
        assert_eq!(offset_of!(UhidEvent, event_type), 0);
        assert_eq!(offset_of!(UhidEvent, payload), 4);

        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(size_of::<UhidEventPayload>(), 4376);
            assert_eq!(align_of::<UhidEventPayload>(), 8);
            assert_eq!(UHID_EVENT_SIZE, 4380);
            assert_eq!(size_of::<UhidEvent>(), 4380);
        }
    }

    #[test]
    fn encode_create2_layout_and_string_truncation() {
        static DESC: [u8; 6] = [0x05, 0x01, 0x09, 0x02, 0xA1, 0x01];
        let mut spec = sample_spec(&DESC);
        spec.phys = "p".repeat(100);
        spec.uniq = format!("{}ééé", "u".repeat(62));

        let pkt = encode_create2(&spec).expect("valid create2");
        assert_eq!(pkt.len(), UHID_EVENT_SIZE);
        assert_eq!(
            u32::from_ne_bytes(pkt[0..4].try_into().unwrap()),
            UHID_CREATE2
        );
        assert!(pkt[CREATE2_NAME_OFFSET..].starts_with(spec.name.as_bytes()));
        assert_eq!(pkt[CREATE2_NAME_OFFSET + spec.name.len()], 0);

        // phys truncated to 63 bytes + NUL
        assert_eq!(&pkt[CREATE2_PHYS_OFFSET..CREATE2_PHYS_OFFSET + 63], &[b'p'; 63]);
        assert_eq!(pkt[CREATE2_PHYS_OFFSET + 63], 0);

        // uniq stops before splitting 2-byte UTF-8 char at byte 62
        assert_eq!(&pkt[CREATE2_UNIQ_OFFSET..CREATE2_UNIQ_OFFSET + 62], &[b'u'; 62]);
        assert_eq!(pkt[CREATE2_UNIQ_OFFSET + 62], 0);
        assert_eq!(pkt[CREATE2_UNIQ_OFFSET + 63], 0);

        assert_eq!(
            u16::from_ne_bytes(pkt[CREATE2_RD_SIZE_OFFSET..CREATE2_RD_SIZE_OFFSET + 2].try_into().unwrap()),
            DESC.len() as u16
        );
        assert_eq!(
            u16::from_ne_bytes(pkt[CREATE2_BUS_OFFSET..CREATE2_BUS_OFFSET + 2].try_into().unwrap()),
            BUS_USB
        );
        assert_eq!(
            u32::from_ne_bytes(pkt[CREATE2_VENDOR_OFFSET..CREATE2_VENDOR_OFFSET + 4].try_into().unwrap()),
            VENDOR_ID
        );
        assert_eq!(
            u32::from_ne_bytes(pkt[CREATE2_PRODUCT_OFFSET..CREATE2_PRODUCT_OFFSET + 4].try_into().unwrap()),
            PRODUCT_MOUSE
        );
        assert_eq!(
            u32::from_ne_bytes(pkt[CREATE2_VERSION_OFFSET..CREATE2_VERSION_OFFSET + 4].try_into().unwrap()),
            DEVICE_VERSION
        );
        assert_eq!(
            u32::from_ne_bytes(pkt[CREATE2_COUNTRY_OFFSET..CREATE2_COUNTRY_OFFSET + 4].try_into().unwrap()),
            0
        );
        assert_eq!(
            &pkt[CREATE2_RD_DATA_OFFSET..CREATE2_RD_DATA_OFFSET + DESC.len()],
            &DESC
        );
    }

    #[test]
    fn encode_create2_validates_descriptor_bounds() {
        static EMPTY: [u8; 0] = [];
        static MAX_DESC: [u8; HID_MAX_DESCRIPTOR_SIZE] = [0x01; HID_MAX_DESCRIPTOR_SIZE];
        static OVERSIZED: [u8; HID_MAX_DESCRIPTOR_SIZE + 1] = [0x01; HID_MAX_DESCRIPTOR_SIZE + 1];

        assert!(matches!(
            encode_create2(&sample_spec(&EMPTY)),
            Err(Error::InvalidDescriptor(_))
        ));
        assert!(encode_create2(&sample_spec(&MAX_DESC)).is_ok());
        assert!(matches!(
            encode_create2(&sample_spec(&OVERSIZED)),
            Err(Error::InvalidDescriptor(_))
        ));
    }

    #[test]
    fn encode_input2_short_write_and_validation() {
        let mut buf = [0xAAu8; 16];
        let report = [0x01, 0x02, 0xFE, 0x00, 0x05];
        let n = encode_input2(&report, &mut buf).expect("valid input2");
        assert_eq!(n, 6 + report.len());
        assert_eq!(
            u32::from_ne_bytes(buf[0..4].try_into().unwrap()),
            UHID_INPUT2
        );
        assert_eq!(
            u16::from_ne_bytes(buf[4..6].try_into().unwrap()),
            report.len() as u16
        );
        assert_eq!(&buf[6..n], &report);

        assert_eq!(encode_input2(&[], &mut buf), Err(Error::OutOfRange));
        let mut tiny = [0u8; 6];
        assert_eq!(encode_input2(&[1], &mut tiny), Err(Error::OutOfRange));
        let oversized = vec![0u8; UHID_DATA_MAX + 1];
        let mut big = vec![0u8; 6 + oversized.len()];
        assert_eq!(
            encode_input2(&oversized, &mut big),
            Err(Error::ReportTooLarge(UHID_DATA_MAX + 1))
        );
    }

    #[test]
    fn encode_destroy_and_report_replies() {
        let destroy = encode_destroy();
        assert_eq!(u32::from_ne_bytes(destroy), UHID_DESTROY);

        let get_reply = encode_get_report_reply(42, 0, &[2, 0x03]).expect("valid get reply");
        assert_eq!(get_reply.len(), 14);
        assert_eq!(
            u32::from_ne_bytes(get_reply[0..4].try_into().unwrap()),
            UHID_GET_REPORT_REPLY
        );
        assert_eq!(u32::from_ne_bytes(get_reply[4..8].try_into().unwrap()), 42);
        assert_eq!(u16::from_ne_bytes(get_reply[8..10].try_into().unwrap()), 0);
        assert_eq!(u16::from_ne_bytes(get_reply[10..12].try_into().unwrap()), 2);
        assert_eq!(&get_reply[12..14], &[2, 0x03]);

        let err_reply = encode_get_report_reply(99, 22, &[]).expect("valid err reply");
        assert_eq!(err_reply.len(), 12);
        assert_eq!(u16::from_ne_bytes(err_reply[8..10].try_into().unwrap()), 22);
        assert_eq!(u16::from_ne_bytes(err_reply[10..12].try_into().unwrap()), 0);

        let too_big = vec![0u8; UHID_DATA_MAX + 1];
        assert_eq!(
            encode_get_report_reply(1, 0, &too_big),
            Err(Error::ReportTooLarge(UHID_DATA_MAX + 1))
        );

        let set_reply = encode_set_report_reply(77, 22);
        assert_eq!(
            u32::from_ne_bytes(set_reply[0..4].try_into().unwrap()),
            UHID_SET_REPORT_REPLY
        );
        assert_eq!(u32::from_ne_bytes(set_reply[4..8].try_into().unwrap()), 77);
        assert_eq!(u16::from_ne_bytes(set_reply[8..10].try_into().unwrap()), 22);
    }

    #[test]
    fn decode_all_event_types_and_short_reads() {
        assert_eq!(decode_event(&[]), None);
        assert_eq!(decode_event(&[1, 2, 3]), None);

        // Short UHID_START zero-extends dev_flags
        assert_eq!(
            decode_event(&UHID_START.to_ne_bytes()),
            Some(DecodedEvent::Start { dev_flags: 0 })
        );

        let mut start = [0u8; 12];
        start[0..4].copy_from_slice(&UHID_START.to_ne_bytes());
        let flags = UHID_DEV_NUMBERED_FEATURE_REPORTS | UHID_DEV_NUMBERED_INPUT_REPORTS;
        start[4..12].copy_from_slice(&flags.to_ne_bytes());
        assert_eq!(
            decode_event(&start),
            Some(DecodedEvent::Start { dev_flags: flags })
        );

        assert_eq!(decode_event(&UHID_STOP.to_ne_bytes()), Some(DecodedEvent::Stop));
        assert_eq!(decode_event(&UHID_OPEN.to_ne_bytes()), Some(DecodedEvent::Open));
        assert_eq!(decode_event(&UHID_CLOSE.to_ne_bytes()), Some(DecodedEvent::Close));

        // UHID_OUTPUT: data at 4, size at 4100, rtype at 4102
        let mut output = vec![0u8; UHID_EVENT_SIZE];
        output[0..4].copy_from_slice(&UHID_OUTPUT.to_ne_bytes());
        output[4..6].copy_from_slice(&[1, 0x05]);
        output[OUTPUT_SIZE_OFFSET..OUTPUT_SIZE_OFFSET + 2].copy_from_slice(&2u16.to_ne_bytes());
        output[OUTPUT_RTYPE_OFFSET] = UHID_OUTPUT_REPORT;
        assert_eq!(
            decode_event(&output),
            Some(DecodedEvent::Output {
                rtype: UHID_OUTPUT_REPORT,
                data: vec![1, 0x05],
            })
        );

        // UHID_GET_REPORT
        let mut get_rep = [0u8; 10];
        get_rep[0..4].copy_from_slice(&UHID_GET_REPORT.to_ne_bytes());
        get_rep[4..8].copy_from_slice(&123u32.to_ne_bytes());
        get_rep[8] = 2;
        get_rep[9] = UHID_FEATURE_REPORT;
        assert_eq!(
            decode_event(&get_rep),
            Some(DecodedEvent::GetReport {
                id: 123,
                rnum: 2,
                rtype: UHID_FEATURE_REPORT,
            })
        );

        // UHID_SET_REPORT (short buffer)
        let mut set_rep = [0u8; 14];
        set_rep[0..4].copy_from_slice(&UHID_SET_REPORT.to_ne_bytes());
        set_rep[4..8].copy_from_slice(&456u32.to_ne_bytes());
        set_rep[8] = 2;
        set_rep[9] = UHID_FEATURE_REPORT;
        set_rep[10..12].copy_from_slice(&2u16.to_ne_bytes());
        set_rep[12..14].copy_from_slice(&[2, 0x03]);
        assert_eq!(
            decode_event(&set_rep),
            Some(DecodedEvent::SetReport {
                id: 456,
                rnum: 2,
                rtype: UHID_FEATURE_REPORT,
                data: vec![2, 0x03],
            })
        );

        // Unknown event type
        assert_eq!(
            decode_event(&999u32.to_ne_bytes()),
            Some(DecodedEvent::Unknown(999))
        );
    }
}
