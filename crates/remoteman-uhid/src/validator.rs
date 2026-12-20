//! Pure-Rust USB HID 1.11 report descriptor validator.
//!
//! Parses Short Items (Main / Global / Local), maintains the Global state stack
//! (`Push`/`Pop`), verifies collection nesting and byte-aligned report bit totals,
//! and detects HUTRR48 Resolution Multiplier feature controls.

use std::collections::BTreeMap;

use crate::types::Error;

/// Maximum HID report descriptor length accepted by Linux UHID (`HID_MAX_DESCRIPTOR_SIZE`).
pub const HID_MAX_DESCRIPTOR_SIZE: usize = 4096;

const MAX_GLOBAL_STACK_DEPTH: usize = 32;
const MAX_COLLECTION_DEPTH: usize = 64;

const ITEM_TYPE_MAIN: u8 = 0;
const ITEM_TYPE_GLOBAL: u8 = 1;
const ITEM_TYPE_LOCAL: u8 = 2;

const MAIN_INPUT: u8 = 0x8;
const MAIN_OUTPUT: u8 = 0x9;
const MAIN_COLLECTION: u8 = 0xA;
const MAIN_FEATURE: u8 = 0xB;
const MAIN_END_COLLECTION: u8 = 0xC;

const GLOBAL_USAGE_PAGE: u8 = 0x0;
const GLOBAL_LOGICAL_MIN: u8 = 0x1;
const GLOBAL_LOGICAL_MAX: u8 = 0x2;
const GLOBAL_PHYSICAL_MIN: u8 = 0x3;
const GLOBAL_PHYSICAL_MAX: u8 = 0x4;
const GLOBAL_UNIT_EXPONENT: u8 = 0x5;
const GLOBAL_UNIT: u8 = 0x6;
const GLOBAL_REPORT_SIZE: u8 = 0x7;
const GLOBAL_REPORT_ID: u8 = 0x8;
const GLOBAL_REPORT_COUNT: u8 = 0x9;
const GLOBAL_PUSH: u8 = 0xA;
const GLOBAL_POP: u8 = 0xB;

const LOCAL_USAGE: u8 = 0x0;
const LOCAL_USAGE_MIN: u8 = 0x1;
const LOCAL_USAGE_MAX: u8 = 0x2;
const LOCAL_DESIGNATOR_INDEX: u8 = 0x3;
const LOCAL_DESIGNATOR_MIN: u8 = 0x4;
const LOCAL_DESIGNATOR_MAX: u8 = 0x5;
const LOCAL_STRING_INDEX: u8 = 0x7;
const LOCAL_STRING_MIN: u8 = 0x8;
const LOCAL_STRING_MAX: u8 = 0x9;
const LOCAL_DELIMITER: u8 = 0xA;

/// Generic Desktop (`0x0001`) / Resolution Multiplier (`0x0048`).
const USAGE_GD_RESOLUTION_MULTIPLIER: u32 = 0x0001_0048;

/// Summary produced by [`validate_descriptor`] for a valid HID report descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedDescriptor {
    /// Report ID -> total byte length (including the 1-byte Report ID when `id != 0`).
    pub input_report_bytes: BTreeMap<u8, usize>,
    /// Report ID -> total byte length (including the 1-byte Report ID when `id != 0`).
    pub output_report_bytes: BTreeMap<u8, usize>,
    /// Report ID -> total byte length (including the 1-byte Report ID when `id != 0`).
    pub feature_report_bytes: BTreeMap<u8, usize>,
    /// Number of top-level (`depth == 0 -> 1`) collections declared in the descriptor.
    pub top_level_collections: usize,
    /// True if a Feature Data item declares Generic Desktop / Resolution Multiplier
    /// (`0x01` / `0x48`) with `Physical Max > Physical Min`.
    pub has_resolution_multiplier: bool,
}

#[derive(Debug, Clone, Copy, Default)]
struct GlobalState {
    usage_page: Option<u32>,
    logical_min: Option<i32>,
    logical_max: Option<i32>,
    physical_min: i32,
    physical_max: i32,
    has_physical_min: bool,
    has_physical_max: bool,
    report_size: Option<u32>,
    report_id: u8,
    report_count: Option<u32>,
}

#[derive(Debug, Default)]
struct LocalState {
    usages: Vec<(u32, bool)>,
    usage_min: Option<(u32, bool)>,
    usage_max: Option<(u32, bool)>,
    delimiter_depth: usize,
}

impl LocalState {
    fn clear(&mut self) {
        self.usages.clear();
        self.usage_min = None;
        self.usage_max = None;
    }
}

fn decode_udata(data: &[u8]) -> u32 {
    match data.len() {
        0 => 0,
        1 => u32::from(data[0]),
        2 => u32::from(u16::from_le_bytes([data[0], data[1]])),
        4 => u32::from_le_bytes([data[0], data[1], data[2], data[3]]),
        _ => unreachable!("HID short item data length is always 0, 1, 2, or 4"),
    }
}

fn decode_sdata(data: &[u8]) -> i32 {
    match data.len() {
        0 => 0,
        1 => i32::from(data[0] as i8),
        2 => i32::from(i16::from_le_bytes([data[0], data[1]])),
        4 => i32::from_le_bytes([data[0], data[1], data[2], data[3]]),
        _ => unreachable!("HID short item data length is always 0, 1, 2, or 4"),
    }
}

fn resolve_usage(raw: u32, extended: bool, usage_page: Option<u32>) -> u32 {
    if extended {
        raw
    } else {
        (usage_page.unwrap_or(0) << 16) | (raw & 0xFFFF)
    }
}

fn finalize_report_lengths(bits_map: BTreeMap<u8, usize>) -> Result<BTreeMap<u8, usize>, Error> {
    let mut bytes_map = BTreeMap::new();
    for (report_id, bits) in bits_map {
        if bits == 0 || !bits.is_multiple_of(8) {
            return Err(Error::InvalidDescriptor(
                "report bit length is not a multiple of 8",
            ));
        }
        let id_byte = usize::from(report_id != 0);
        let total = (bits / 8)
            .checked_add(id_byte)
            .ok_or(Error::InvalidDescriptor("report byte length overflow"))?;
        bytes_map.insert(report_id, total);
    }
    Ok(bytes_map)
}

/// Validate a raw USB HID 1.11 report descriptor and compute per-report byte lengths.
pub fn validate_descriptor(bytes: &[u8]) -> Result<ValidatedDescriptor, Error> {
    if bytes.is_empty() {
        return Err(Error::InvalidDescriptor("descriptor is empty"));
    }
    if bytes.len() > HID_MAX_DESCRIPTOR_SIZE {
        return Err(Error::InvalidDescriptor(
            "descriptor exceeds 4096-byte UHID limit",
        ));
    }

    let mut global = GlobalState::default();
    let mut stack: Vec<GlobalState> = Vec::new();
    let mut local = LocalState::default();

    let mut collection_depth: usize = 0;
    let mut top_level_collections: usize = 0;
    let mut used_report_ids = false;
    let mut has_resolution_multiplier = false;

    let mut input_bits: BTreeMap<u8, usize> = BTreeMap::new();
    let mut output_bits: BTreeMap<u8, usize> = BTreeMap::new();
    let mut feature_bits: BTreeMap<u8, usize> = BTreeMap::new();

    let mut pos = 0usize;
    while pos < bytes.len() {
        let prefix = bytes[pos];
        if prefix == 0xFE {
            return Err(Error::InvalidDescriptor("long items are not supported"));
        }

        let data_len = match prefix & 0x03 {
            0 => 0usize,
            1 => 1usize,
            2 => 2usize,
            3 => 4usize,
            _ => unreachable!(),
        };
        let item_type = (prefix >> 2) & 0x03;
        let tag = (prefix >> 4) & 0x0F;

        let data_start = pos + 1;
        let data_end = data_start + data_len;
        if data_end > bytes.len() {
            return Err(Error::InvalidDescriptor("truncated HID item"));
        }
        let data = &bytes[data_start..data_end];
        pos = data_end;

        match item_type {
            ITEM_TYPE_MAIN => match tag {
                MAIN_COLLECTION => {
                    if collection_depth == 0 {
                        top_level_collections += 1;
                    }
                    if collection_depth >= MAX_COLLECTION_DEPTH {
                        return Err(Error::InvalidDescriptor("collection nesting too deep"));
                    }
                    collection_depth += 1;
                    local.clear();
                }
                MAIN_END_COLLECTION => {
                    if data_len != 0 {
                        return Err(Error::InvalidDescriptor(
                            "End Collection must not carry data",
                        ));
                    }
                    if collection_depth == 0 {
                        return Err(Error::InvalidDescriptor(
                            "End Collection without matching Collection",
                        ));
                    }
                    collection_depth -= 1;
                    local.clear();
                }
                MAIN_INPUT | MAIN_OUTPUT | MAIN_FEATURE => {
                    if collection_depth == 0 {
                        return Err(Error::InvalidDescriptor(
                            "Main data item outside Collection",
                        ));
                    }
                    let report_size = global
                        .report_size
                        .ok_or(Error::InvalidDescriptor("missing Report Size"))?;
                    let report_count = global
                        .report_count
                        .ok_or(Error::InvalidDescriptor("missing Report Count"))?;
                    if report_size == 0 || report_count == 0 {
                        return Err(Error::InvalidDescriptor(
                            "Report Size and Report Count must be non-zero",
                        ));
                    }

                    let flags = decode_udata(data);
                    let is_const = (flags & 0x01) != 0;

                    if !is_const {
                        let lmin = global
                            .logical_min
                            .ok_or(Error::InvalidDescriptor("missing Logical Minimum"))?;
                        let lmax = global
                            .logical_max
                            .ok_or(Error::InvalidDescriptor("missing Logical Maximum"))?;
                        if lmin > lmax {
                            return Err(Error::InvalidDescriptor(
                                "Logical Minimum exceeds Logical Maximum",
                            ));
                        }
                        if (global.has_physical_min || global.has_physical_max)
                            && !(global.physical_min == 0 && global.physical_max == 0)
                            && global.physical_min > global.physical_max
                        {
                            return Err(Error::InvalidDescriptor(
                                "Physical Minimum exceeds Physical Maximum",
                            ));
                        }
                        if local.usage_min.is_some() != local.usage_max.is_some() {
                            return Err(Error::InvalidDescriptor(
                                "unpaired Usage Minimum / Usage Maximum",
                            ));
                        }
                        if let (Some((min_raw, min_ext)), Some((max_raw, max_ext))) =
                            (local.usage_min, local.usage_max)
                        {
                            let umin = resolve_usage(min_raw, min_ext, global.usage_page);
                            let umax = resolve_usage(max_raw, max_ext, global.usage_page);
                            if umin > umax {
                                return Err(Error::InvalidDescriptor(
                                    "Usage Minimum exceeds Usage Maximum",
                                ));
                            }
                        }

                        if tag == MAIN_FEATURE {
                            let has_res_mult_usage = local.usages.iter().any(|&(raw, ext)| {
                                resolve_usage(raw, ext, global.usage_page)
                                    == USAGE_GD_RESOLUTION_MULTIPLIER
                            }) || match (local.usage_min, local.usage_max) {
                                (Some((min_raw, min_ext)), Some((max_raw, max_ext))) => {
                                    let umin = resolve_usage(min_raw, min_ext, global.usage_page);
                                    let umax = resolve_usage(max_raw, max_ext, global.usage_page);
                                    (umin..=umax).contains(&USAGE_GD_RESOLUTION_MULTIPLIER)
                                }
                                _ => false,
                            };

                            if has_res_mult_usage
                                && global.has_physical_min
                                && global.has_physical_max
                                && global.physical_max > global.physical_min
                                && lmax > lmin
                            {
                                has_resolution_multiplier = true;
                            }
                        }
                    } else if let (Some(lmin), Some(lmax)) =
                        (global.logical_min, global.logical_max)
                        && lmin > lmax
                    {
                        return Err(Error::InvalidDescriptor(
                            "Logical Minimum exceeds Logical Maximum",
                        ));
                    }

                    let bits = (report_size as usize)
                        .checked_mul(report_count as usize)
                        .ok_or(Error::InvalidDescriptor("report bit count overflow"))?;
                    let target = match tag {
                        MAIN_INPUT => &mut input_bits,
                        MAIN_OUTPUT => &mut output_bits,
                        MAIN_FEATURE => &mut feature_bits,
                        _ => unreachable!(),
                    };
                    let entry = target.entry(global.report_id).or_insert(0);
                    *entry = entry
                        .checked_add(bits)
                        .ok_or(Error::InvalidDescriptor("report bit total overflow"))?;

                    local.clear();
                }
                _ => {
                    return Err(Error::InvalidDescriptor("unknown Main item tag"));
                }
            },
            ITEM_TYPE_GLOBAL => match tag {
                GLOBAL_USAGE_PAGE => {
                    let page = decode_udata(data);
                    if page == 0 || page > 0xFFFF {
                        return Err(Error::InvalidDescriptor("invalid Usage Page"));
                    }
                    global.usage_page = Some(page);
                }
                GLOBAL_LOGICAL_MIN => {
                    global.logical_min = Some(decode_sdata(data));
                }
                GLOBAL_LOGICAL_MAX => {
                    global.logical_max = Some(decode_sdata(data));
                }
                GLOBAL_PHYSICAL_MIN => {
                    global.physical_min = decode_sdata(data);
                    global.has_physical_min = true;
                }
                GLOBAL_PHYSICAL_MAX => {
                    global.physical_max = decode_sdata(data);
                    global.has_physical_max = true;
                }
                GLOBAL_UNIT_EXPONENT => {
                    let _ = decode_sdata(data);
                }
                GLOBAL_UNIT => {
                    let _ = decode_udata(data);
                }
                GLOBAL_REPORT_SIZE => {
                    global.report_size = Some(decode_udata(data));
                }
                GLOBAL_REPORT_ID => {
                    let id = decode_udata(data);
                    if id == 0 || id > 255 {
                        return Err(Error::InvalidDescriptor(
                            "invalid Report ID (must be 1..=255)",
                        ));
                    }
                    used_report_ids = true;
                    global.report_id = id as u8;
                }
                GLOBAL_REPORT_COUNT => {
                    global.report_count = Some(decode_udata(data));
                }
                GLOBAL_PUSH => {
                    if data_len != 0 {
                        return Err(Error::InvalidDescriptor("Push must not carry data"));
                    }
                    if stack.len() >= MAX_GLOBAL_STACK_DEPTH {
                        return Err(Error::InvalidDescriptor("Global state stack overflow"));
                    }
                    stack.push(global);
                }
                GLOBAL_POP => {
                    if data_len != 0 {
                        return Err(Error::InvalidDescriptor("Pop must not carry data"));
                    }
                    global = stack.pop().ok_or(Error::InvalidDescriptor(
                        "Pop without matching Push",
                    ))?;
                }
                _ => {
                    return Err(Error::InvalidDescriptor("unknown Global item tag"));
                }
            },
            ITEM_TYPE_LOCAL => match tag {
                LOCAL_USAGE => {
                    local.usages.push((decode_udata(data), data_len == 4));
                }
                LOCAL_USAGE_MIN => {
                    local.usage_min = Some((decode_udata(data), data_len == 4));
                }
                LOCAL_USAGE_MAX => {
                    local.usage_max = Some((decode_udata(data), data_len == 4));
                }
                LOCAL_DESIGNATOR_INDEX
                | LOCAL_DESIGNATOR_MIN
                | LOCAL_DESIGNATOR_MAX
                | LOCAL_STRING_INDEX
                | LOCAL_STRING_MIN
                | LOCAL_STRING_MAX => {
                    let _ = decode_udata(data);
                }
                LOCAL_DELIMITER => match decode_udata(data) {
                    1 => {
                        if local.delimiter_depth != 0 {
                            return Err(Error::InvalidDescriptor("nested Delimiter is invalid"));
                        }
                        local.delimiter_depth = 1;
                    }
                    0 => {
                        if local.delimiter_depth == 0 {
                            return Err(Error::InvalidDescriptor(
                                "Delimiter close without matching open",
                            ));
                        }
                        local.delimiter_depth = 0;
                    }
                    _ => {
                        return Err(Error::InvalidDescriptor("invalid Delimiter value"));
                    }
                },
                _ => {
                    return Err(Error::InvalidDescriptor("unknown Local item tag"));
                }
            },
            _ => {
                return Err(Error::InvalidDescriptor("reserved item type"));
            }
        }
    }

    if collection_depth != 0 {
        return Err(Error::InvalidDescriptor("unclosed Collection"));
    }
    if !stack.is_empty() {
        return Err(Error::InvalidDescriptor("Push without matching Pop"));
    }
    if local.delimiter_depth != 0 {
        return Err(Error::InvalidDescriptor("unclosed Delimiter"));
    }
    if top_level_collections == 0 {
        return Err(Error::InvalidDescriptor(
            "descriptor declares no top-level collection",
        ));
    }

    let has_zero = input_bits.contains_key(&0)
        || output_bits.contains_key(&0)
        || feature_bits.contains_key(&0);
    let has_nonzero = used_report_ids
        || input_bits.keys().any(|&id| id != 0)
        || output_bits.keys().any(|&id| id != 0)
        || feature_bits.keys().any(|&id| id != 0);
    if has_zero && has_nonzero {
        return Err(Error::InvalidDescriptor(
            "mixed numbered and unnumbered reports",
        ));
    }

    Ok(ValidatedDescriptor {
        input_report_bytes: finalize_report_lengths(input_bits)?,
        output_report_bytes: finalize_report_lengths(output_bits)?,
        feature_report_bytes: finalize_report_lengths(feature_bits)?,
        top_level_collections,
        has_resolution_multiplier,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptor::{
        ABS_POINTER_DESCRIPTOR, KEYBOARD_DESCRIPTOR, MOUSE_DESCRIPTOR,
    };

    #[test]
    fn validates_all_builtin_descriptors() {
        assert!(validate_descriptor(MOUSE_DESCRIPTOR).is_ok());
        assert!(validate_descriptor(KEYBOARD_DESCRIPTOR).is_ok());
        assert!(validate_descriptor(ABS_POINTER_DESCRIPTOR).is_ok());
    }

    #[test]
    fn rejects_empty_and_oversized_descriptors() {
        assert!(matches!(
            validate_descriptor(&[]),
            Err(Error::InvalidDescriptor(_))
        ));
        let oversized = vec![0u8; HID_MAX_DESCRIPTOR_SIZE + 1];
        assert!(matches!(
            validate_descriptor(&oversized),
            Err(Error::InvalidDescriptor(_))
        ));
    }

    #[test]
    fn rejects_truncated_and_long_items() {
        // 2-byte Logical Max (`0x26`) missing its second payload byte.
        let truncated = [0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x26, 0xFF];
        assert!(matches!(
            validate_descriptor(&truncated),
            Err(Error::InvalidDescriptor(_))
        ));

        // Long item prefix `0xFE`.
        let long_item = [0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0xFE, 0x01, 0x01, 0x00, 0xC0];
        assert!(matches!(
            validate_descriptor(&long_item),
            Err(Error::InvalidDescriptor(_))
        ));
    }

    #[test]
    fn rejects_unbalanced_collections() {
        // Unclosed collection.
        let unclosed = [
            0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x15, 0x00, 0x25, 0x01, 0x75, 0x08, 0x95, 0x01,
            0x81, 0x02,
        ];
        assert!(matches!(
            validate_descriptor(&unclosed),
            Err(Error::InvalidDescriptor(_))
        ));

        // Extra End Collection.
        let extra_end = [
            0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x15, 0x00, 0x25, 0x01, 0x75, 0x08, 0x95, 0x01,
            0x81, 0x02, 0xC0, 0xC0,
        ];
        assert!(matches!(
            validate_descriptor(&extra_end),
            Err(Error::InvalidDescriptor(_))
        ));
    }

    #[test]
    fn rejects_unaligned_report_bits() {
        // Only 5 bits in Input report ID 1 (missing 3 padding bits).
        let unaligned = [
            0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x85, 0x01, 0x05, 0x09, 0x19, 0x01, 0x29, 0x05,
            0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x05, 0x81, 0x02, 0xC0,
        ];
        assert!(matches!(
            validate_descriptor(&unaligned),
            Err(Error::InvalidDescriptor(_))
        ));
    }

    #[test]
    fn rejects_invalid_logical_range_and_missing_size_or_count() {
        // Logical Min (10) > Logical Max (5).
        let bad_range = [
            0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x15, 0x0A, 0x25, 0x05, 0x75, 0x08, 0x95, 0x01,
            0x81, 0x02, 0xC0,
        ];
        assert!(matches!(
            validate_descriptor(&bad_range),
            Err(Error::InvalidDescriptor(_))
        ));

        // Missing Report Count.
        let missing_count = [
            0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x15, 0x00, 0x25, 0x01, 0x75, 0x08, 0x81, 0x02,
            0xC0,
        ];
        assert!(matches!(
            validate_descriptor(&missing_count),
            Err(Error::InvalidDescriptor(_))
        ));
    }

    #[test]
    fn push_and_pop_preserve_global_state_and_reject_imbalance() {
        // Valid Push/Pop restoring Report Size (8) and Report Count (1) for an unnumbered report.
        let valid_push_pop = [
            0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x15, 0x00, 0x25, 0x01, 0x75, 0x08, 0x95, 0x01,
            0xA4, // Push
            0x75, 0x04, 0x95, 0x02, 0x81, 0x02, // 8 bits
            0xB4, // Pop -> restores Report Size 8, Report Count 1
            0x81, 0x02, // 8 bits -> total 16 bits = 2 bytes (no report ID)
            0xC0,
        ];
        let info = validate_descriptor(&valid_push_pop).expect("valid push/pop descriptor");
        assert_eq!(info.input_report_bytes.get(&0), Some(&2));

        // Unbalanced Push.
        let unbalanced_push = [
            0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0xA4, 0x15, 0x00, 0x25, 0x01, 0x75, 0x08, 0x95,
            0x01, 0x81, 0x02, 0xC0,
        ];
        assert!(matches!(
            validate_descriptor(&unbalanced_push),
            Err(Error::InvalidDescriptor(_))
        ));

        // Unbalanced Pop.
        let unbalanced_pop = [0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0xB4, 0xC0];
        assert!(matches!(
            validate_descriptor(&unbalanced_pop),
            Err(Error::InvalidDescriptor(_))
        ));
    }
}
