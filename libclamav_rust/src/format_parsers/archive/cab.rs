// Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
// SPDX-License-Identifier: GPL-2.0-only

//! Scanner-independent Microsoft Cabinet parser and bounded folder decoder.
//!
//! ## Layout
//!
//! ```text
//! CFHEADER
//!   +-- optional reserve and cabinet-set strings
//!   +-- CFFOLDER[] ----> CFDATA[] (one compressed stream per folder)
//!   `-- CFFILE[]  ----> ranges in the uncompressed folder streams
//! ```
//!
//! ## References
//!
//! - [MS-CAB](https://download.microsoft.com/download/4/D/A/4DA14F27-B4EF-4170-A6E6-5B1EF85B1BAA/%5BMS-CAB%5D.pdf)
//! - [MSZIP](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-mci/27f0a9bf-9567-4e40-ad66-6ae9ab9d2786)
//! - [LZX](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-patch/cc78752a-b4af-4eee-88cb-01f4d8a4c2bf)
//! - [Independent Quantum format notes](https://web.archive.org/web/20110121180357/http://www.russotto.net/quantumcomp.html)
//!
//! ## Scope and outputs
//!
//! The parser returns structural cabinet, folder, file, and data-block
//! records. Folder decompression streams bounded, monotonically increasing
//! output blocks to a caller-owned sink. The [`extraction`] coordinator owns
//! CAB-specific ordering, overlap arbitration, aggregate budgets, partial
//! output, and integrity attribution while delegating materialization to a
//! caller-provided sink. None of these APIs knows about scanner layers,
//! filenames on disk, or child scheduling.
//!
//! ## Bounds and recovery
//!
//! Parsing uses checked CAB-relative arithmetic and never follows cabinet-set
//! names. Once the eight-byte identity is valid, truncated or malformed
//! structures are retained as diagnostics and the successfully parsed prefix
//! remains available. Folder decoding is single-pass and is separately bounded
//! by a caller-provided decoded-work budget. The extraction coordinator also
//! bounds emitted children, per-child bytes, and aggregate output bytes. Stored
//! and MSZIP blocks are decoded before their attacker-controlled `cbUncomp`
//! values are compared, so a false size cannot suppress a bounded payload
//! blocks. LZX and Quantum necessarily use `cbUncomp` as chunk framing and are
//! additionally checked against file ranges.
//!
//! ## Encoding
//!
//! Names carrying the CAB UTF flag are decoded as UTF-8. Other names use the
//! documented Windows-1252 compatibility fallback. Both paths record whether
//! replacement was required.
//!
//! ## Intentional gaps
//!
//! Cabinet-set names are metadata only: this module never resolves additional
//! cabinets. The caller supplies the cabinet's offset within the input.

#![forbid(unsafe_code)]

use std::ops::Range;

use encoding_rs::WINDOWS_1252;

use crate::format_parsers::microsoft_compression;

pub(crate) mod extraction;

pub(crate) const CAB_MAGIC: &[u8; 8] = b"MSCF\0\0\0\0";
pub(crate) const MAX_CAB_STRING_BYTES: usize = 255;
pub(crate) const MAX_RETAINED_NAME_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_DATA_BLOCKS: usize = 131_072;
pub(crate) const MAX_CHECKSUM_INPUT_BYTES: usize = 128 * 1024 * 1024;
pub(crate) const MAX_DIAGNOSTICS: usize = 64;

const HEADER_SIZE: u64 = 36;
const CAB_VERSION_MAJOR: u8 = 1;
const CAB_VERSION_MINOR: u8 = 3;
const FLAG_PREVIOUS_CABINET: u16 = 0x0001;
const FLAG_NEXT_CABINET: u16 = 0x0002;
const FLAG_RESERVE_PRESENT: u16 = 0x0004;
const ATTR_NAME_IS_UTF8: u16 = 0x0080;

/// Resource bounds applied while parsing cabinet structure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CabParseLimits {
    pub(crate) max_retained_name_bytes: usize,
    pub(crate) max_data_blocks: usize,
    pub(crate) max_checksum_input_bytes: usize,
}

impl Default for CabParseLimits {
    fn default() -> Self {
        Self {
            max_retained_name_bytes: MAX_RETAINED_NAME_BYTES,
            max_data_blocks: MAX_DATA_BLOCKS,
            max_checksum_input_bytes: MAX_CHECKSUM_INPUT_BYTES,
        }
    }
}

pub(crate) use super::ArchiveInput as CabInput;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CabCompression {
    Stored,
    Mszip,
    Quantum { level: u8, memory: u8 },
    Lzx { window_bits: u8 },
    Unknown(u16),
}

impl CabCompression {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Stored => "stored",
            Self::Mszip => "mszip",
            Self::Quantum { .. } => "quantum",
            Self::Lzx { .. } => "lzx",
            Self::Unknown(_) => "unknown",
        }
    }

    pub(crate) fn from_raw(raw: u16) -> Self {
        match raw & 0x000f {
            0 => Self::Stored,
            1 => Self::Mszip,
            2 => Self::Quantum {
                level: u8::try_from((raw >> 4) & 0x0f).unwrap_or_default(),
                memory: u8::try_from((raw >> 8) & 0x1f).unwrap_or_default(),
            },
            3 => Self::Lzx {
                window_bits: u8::try_from((raw >> 8) & 0x1f).unwrap_or_default(),
            },
            _ => Self::Unknown(raw & 0x000f),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CabFolderReference {
    Local(u16),
    ContinuedFromPrevious,
    ContinuedToNext,
    ContinuedBoth,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CabString {
    pub(crate) value: String,
    pub(crate) encoding: &'static str,
    pub(crate) lossy: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CabDataBlock {
    pub(crate) checksum: u32,
    pub(crate) checksum_valid: Option<bool>,
    pub(crate) compressed_size: u16,
    pub(crate) uncompressed_size: u16,
    pub(crate) data_range: Range<u64>,
    pub(crate) uncompressed_offset: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CabFolder {
    pub(crate) data_offset: u64,
    pub(crate) declared_block_count: u16,
    pub(crate) compression_raw: u16,
    pub(crate) compression: CabCompression,
    pub(crate) blocks: Vec<CabDataBlock>,
    pub(crate) uncompressed_size: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CabFile {
    pub(crate) index: usize,
    pub(crate) declared_size: u64,
    pub(crate) folder_offset: u64,
    pub(crate) folder: CabFolderReference,
    pub(crate) dos_date: u16,
    pub(crate) dos_time: u16,
    pub(crate) attributes: u16,
    pub(crate) name: CabString,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CabDiagnostic {
    pub(crate) code: &'static str,
    pub(crate) offset: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[expect(
    clippy::struct_field_names,
    reason = "cabinet-set field names intentionally mirror the CAB specification"
)]
pub(crate) struct Cabinet {
    pub(crate) offset: u64,
    pub(crate) declared_size: u64,
    pub(crate) version_major: u8,
    pub(crate) version_minor: u8,
    pub(crate) flags: u16,
    pub(crate) set_id: u16,
    pub(crate) cabinet_index: u16,
    pub(crate) previous_cabinet: Option<CabString>,
    pub(crate) previous_disk: Option<CabString>,
    pub(crate) next_cabinet: Option<CabString>,
    pub(crate) next_disk: Option<CabString>,
    pub(crate) folders: Vec<CabFolder>,
    pub(crate) files: Vec<CabFile>,
    pub(crate) declared_folder_count: u16,
    pub(crate) declared_file_count: u16,
    pub(crate) reserve_header_size: u16,
    pub(crate) reserve_folder_size: u8,
    pub(crate) reserve_data_size: u8,
    pub(crate) malformed: bool,
    pub(crate) truncated: bool,
    pub(crate) limit_reached: bool,
    pub(crate) diagnostics: Vec<CabDiagnostic>,
    pub(crate) diagnostics_omitted: usize,
}

impl Cabinet {
    pub(crate) fn empty(offset: u64) -> Self {
        Self {
            offset,
            declared_size: 0,
            version_major: 0,
            version_minor: 0,
            flags: 0,
            set_id: 0,
            cabinet_index: 0,
            previous_cabinet: None,
            previous_disk: None,
            next_cabinet: None,
            next_disk: None,
            folders: Vec::new(),
            files: Vec::new(),
            declared_folder_count: 0,
            declared_file_count: 0,
            reserve_header_size: 0,
            reserve_folder_size: 0,
            reserve_data_size: 0,
            malformed: false,
            truncated: false,
            limit_reached: false,
            diagnostics: Vec::new(),
            diagnostics_omitted: 0,
        }
    }

    fn record_diagnostic(&mut self, code: &'static str, offset: Option<u64>) {
        if self.diagnostics.len() < MAX_DIAGNOSTICS {
            self.diagnostics.push(CabDiagnostic { code, offset });
        } else {
            self.diagnostics_omitted = self.diagnostics_omitted.saturating_add(1);
        }
    }

    fn diagnostic(&mut self, code: &'static str, offset: Option<u64>) {
        self.malformed = true;
        self.record_diagnostic(code, offset);
    }

    fn limit(&mut self, code: &'static str, offset: Option<u64>) {
        self.limit_reached = true;
        self.record_diagnostic(code, offset);
    }

    fn truncated(&mut self, code: &'static str, offset: Option<u64>) {
        self.truncated = true;
        self.diagnostic(code, offset);
    }

    pub(crate) fn end(&self) -> Option<u64> {
        self.offset.checked_add(self.declared_size)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ParseError {
    WrongFormat,
}

pub(crate) fn has_cab_magic(prefix: &[u8]) -> bool {
    prefix.starts_with(CAB_MAGIC)
}

pub(crate) fn parse(input: &(impl CabInput + ?Sized)) -> Result<Cabinet, ParseError> {
    parse_at(input, 0, CabParseLimits::default())
}

pub(crate) fn parse_at(
    input: &(impl CabInput + ?Sized),
    cabinet_offset: u64,
    limits: CabParseLimits,
) -> Result<Cabinet, ParseError> {
    let identity = input
        .read_exact_at(cabinet_offset, CAB_MAGIC.len())
        .map_err(|_| ParseError::WrongFormat)?;
    if identity.as_slice() != CAB_MAGIC {
        return Err(ParseError::WrongFormat);
    }

    let mut cabinet = Cabinet::empty(cabinet_offset);
    let Ok(header) = input.read_exact_at(cabinet_offset, usize::try_from(HEADER_SIZE).unwrap())
    else {
        cabinet.truncated("truncated_header", Some(cabinet_offset));
        return Ok(cabinet);
    };
    cabinet.declared_size = u64::from(le_u32(&header, 8));
    let files_offset = u64::from(le_u32(&header, 16));
    cabinet.version_minor = header[24];
    cabinet.version_major = header[25];
    cabinet.declared_folder_count = le_u16(&header, 26);
    cabinet.declared_file_count = le_u16(&header, 28);
    cabinet.flags = le_u16(&header, 30);
    cabinet.set_id = le_u16(&header, 32);
    cabinet.cabinet_index = le_u16(&header, 34);
    if cabinet.version_minor != CAB_VERSION_MINOR
        || cabinet.version_major & 0x7f != CAB_VERSION_MAJOR
    {
        cabinet.diagnostic(
            "cabinet_version_unsupported",
            cabinet_offset.checked_add(24),
        );
        return Ok(cabinet);
    }
    if cabinet.version_major != CAB_VERSION_MAJOR {
        // Some archives set the unused high bit of the major version. Their
        // header layout is otherwise unchanged, and older decoders recover
        // members from them. Keep scanning, but do not cache a clean result.
        cabinet.diagnostic("cabinet_version_high_bit", cabinet_offset.checked_add(25));
    }

    let Some(cabinet_end) = cabinet.end() else {
        cabinet.diagnostic("cabinet_size_overflow", Some(cabinet_offset));
        return Ok(cabinet);
    };
    if cabinet.declared_size < HEADER_SIZE || cabinet_end > input.len() {
        cabinet.truncated("cabinet_range_out_of_input", Some(cabinet_offset));
    }
    let effective_end = cabinet_end.min(input.len());
    let mut cursor = cabinet_offset + HEADER_SIZE;

    if cabinet.flags & FLAG_RESERVE_PRESENT != 0 {
        let Ok(reserve) = read_within(input, cursor, 4, effective_end) else {
            cabinet.truncated("truncated_reserve_header", Some(cursor));
            return Ok(cabinet);
        };
        cabinet.reserve_header_size = le_u16(&reserve, 0);
        cabinet.reserve_folder_size = reserve[2];
        cabinet.reserve_data_size = reserve[3];
        cursor += 4;
        let Some(next) = cursor.checked_add(u64::from(cabinet.reserve_header_size)) else {
            cabinet.diagnostic("reserve_header_overflow", Some(cursor));
            return Ok(cabinet);
        };
        if next > effective_end {
            cabinet.truncated("truncated_reserve_header_data", Some(cursor));
            return Ok(cabinet);
        }
        cursor = next;
    }

    let mut retained_name_bytes = 0usize;
    if cabinet.flags & FLAG_PREVIOUS_CABINET != 0 {
        let Some(previous_cabinet) = read_cab_string(
            input,
            &mut cursor,
            effective_end,
            false,
            &mut retained_name_bytes,
            limits,
            &mut cabinet,
        ) else {
            return Ok(cabinet);
        };
        cabinet.previous_cabinet = Some(previous_cabinet);
        let Some(previous_disk) = read_cab_string(
            input,
            &mut cursor,
            effective_end,
            false,
            &mut retained_name_bytes,
            limits,
            &mut cabinet,
        ) else {
            return Ok(cabinet);
        };
        cabinet.previous_disk = Some(previous_disk);
    }
    if cabinet.flags & FLAG_NEXT_CABINET != 0 {
        let Some(next_cabinet) = read_cab_string(
            input,
            &mut cursor,
            effective_end,
            false,
            &mut retained_name_bytes,
            limits,
            &mut cabinet,
        ) else {
            return Ok(cabinet);
        };
        cabinet.next_cabinet = Some(next_cabinet);
        let Some(next_disk) = read_cab_string(
            input,
            &mut cursor,
            effective_end,
            false,
            &mut retained_name_bytes,
            limits,
            &mut cabinet,
        ) else {
            return Ok(cabinet);
        };
        cabinet.next_disk = Some(next_disk);
    }

    parse_folders(input, &mut cabinet, &mut cursor, effective_end);
    if cabinet.folders.len() != usize::from(cabinet.declared_folder_count) {
        return Ok(cabinet);
    }
    let Some(files_end) = parse_files(
        input,
        &mut cabinet,
        files_offset,
        cursor,
        effective_end,
        &mut retained_name_bytes,
        limits,
    ) else {
        return Ok(cabinet);
    };
    parse_data_blocks(input, &mut cabinet, files_end, effective_end, limits);
    Ok(cabinet)
}

fn parse_folders(
    input: &(impl CabInput + ?Sized),
    cabinet: &mut Cabinet,
    cursor: &mut u64,
    cabinet_end: u64,
) {
    let record_size = 8usize + usize::from(cabinet.reserve_folder_size);
    for _ in 0..cabinet.declared_folder_count {
        let Ok(record) = read_within(input, *cursor, record_size, cabinet_end) else {
            cabinet.truncated("truncated_folder_record", Some(*cursor));
            break;
        };
        let relative_data_offset = u64::from(le_u32(&record, 0));
        let Some(data_offset) = cabinet.offset.checked_add(relative_data_offset) else {
            cabinet.diagnostic("folder_data_offset_overflow", Some(*cursor));
            break;
        };
        let declared_block_count = le_u16(&record, 4);
        let compression_raw = le_u16(&record, 6);
        cabinet.folders.push(CabFolder {
            data_offset,
            declared_block_count,
            compression_raw,
            compression: CabCompression::from_raw(compression_raw),
            blocks: Vec::new(),
            uncompressed_size: 0,
        });
        let Some(next) = cursor.checked_add(u64::try_from(record_size).unwrap()) else {
            cabinet.diagnostic("folder_record_offset_overflow", Some(*cursor));
            break;
        };
        *cursor = next;
    }
}

fn parse_files(
    input: &(impl CabInput + ?Sized),
    cabinet: &mut Cabinet,
    files_offset: u64,
    minimum_offset: u64,
    cabinet_end: u64,
    retained_name_bytes: &mut usize,
    limits: CabParseLimits,
) -> Option<u64> {
    let Some(mut cursor) = cabinet.offset.checked_add(files_offset) else {
        cabinet.diagnostic("files_offset_overflow", Some(cabinet.offset));
        return None;
    };
    if cursor < minimum_offset {
        cabinet.diagnostic("files_offset_before_folder_table_end", Some(cursor));
        return None;
    }
    if cursor > cabinet_end {
        cabinet.truncated("files_offset_out_of_range", Some(cursor));
        return None;
    }
    for index in 0..usize::from(cabinet.declared_file_count) {
        let Ok(fixed) = read_within(input, cursor, 16, cabinet_end) else {
            cabinet.truncated("truncated_file_record", Some(cursor));
            break;
        };
        let attributes = le_u16(&fixed, 14);
        cursor += 16;
        let name = read_cab_string(
            input,
            &mut cursor,
            cabinet_end,
            attributes & ATTR_NAME_IS_UTF8 != 0,
            retained_name_bytes,
            limits,
            cabinet,
        )?;
        let folder_index = le_u16(&fixed, 8);
        let folder = match folder_index {
            0xfffd => CabFolderReference::ContinuedFromPrevious,
            0xfffe => CabFolderReference::ContinuedToNext,
            0xffff => CabFolderReference::ContinuedBoth,
            value => CabFolderReference::Local(value),
        };
        cabinet.files.push(CabFile {
            index,
            declared_size: u64::from(le_u32(&fixed, 0)),
            folder_offset: u64::from(le_u32(&fixed, 4)),
            folder,
            dos_date: le_u16(&fixed, 10),
            dos_time: le_u16(&fixed, 12),
            attributes,
            name,
        });
    }
    Some(cursor)
}

fn parse_data_blocks(
    input: &(impl CabInput + ?Sized),
    cabinet: &mut Cabinet,
    minimum_offset: u64,
    cabinet_end: u64,
    limits: CabParseLimits,
) {
    let reserve_data_size = usize::from(cabinet.reserve_data_size);
    let mut blocks_seen = 0usize;
    let mut checksum_input_remaining = limits.max_checksum_input_bytes;
    let mut folder_indexes = (0..cabinet.folders.len()).collect::<Vec<_>>();
    folder_indexes.sort_by_key(|index| cabinet.folders[*index].data_offset);
    let mut previous_stream_end = minimum_offset;
    for folder_index in folder_indexes {
        let mut cursor = cabinet.folders[folder_index].data_offset;
        if cursor < minimum_offset {
            cabinet.diagnostic("folder_data_before_file_table_end", Some(cursor));
            continue;
        }
        if cursor < previous_stream_end {
            cabinet.diagnostic("overlapping_folder_data", Some(cursor));
            continue;
        }
        let mut uncompressed_offset = 0u64;
        let declared = cabinet.folders[folder_index].declared_block_count;
        for _ in 0..declared {
            if blocks_seen >= limits.max_data_blocks {
                cabinet.limit("data_block_limit", Some(cursor));
                return;
            }
            let header_size = 8usize + reserve_data_size;
            let Ok(header) = read_within(input, cursor, header_size, cabinet_end) else {
                cabinet.truncated("truncated_data_block_header", Some(cursor));
                break;
            };
            let checksum = le_u32(&header, 0);
            let compressed_size = le_u16(&header, 4);
            let uncompressed_size = le_u16(&header, 6);
            let Some(data_start) = cursor.checked_add(u64::try_from(header_size).unwrap()) else {
                cabinet.diagnostic("data_block_header_overflow", Some(cursor));
                break;
            };
            let Some(data_end) = data_start.checked_add(u64::from(compressed_size)) else {
                cabinet.diagnostic("data_block_size_overflow", Some(cursor));
                break;
            };
            if data_end > cabinet_end {
                cabinet.truncated("truncated_data_block", Some(data_start));
                break;
            }
            // Checksums are advisory. Do not reread an unbounded amount of
            // compressed data during header parsing; extraction still scans
            // the member when checksum verification is skipped.
            let checksum_valid =
                if checksum == 0 || usize::from(compressed_size) > checksum_input_remaining {
                    None
                } else {
                    checksum_input_remaining -= usize::from(compressed_size);
                    match input.read_exact_at(data_start, usize::from(compressed_size)) {
                        Ok(data) => Some(cab_checksum(&[&header[4..], &data]) == checksum),
                        Err(_) => Some(false),
                    }
                };
            if usize::from(uncompressed_size) > microsoft_compression::CAB_BLOCK_SIZE {
                cabinet.diagnostic("data_block_output_too_large", Some(cursor));
            }
            cabinet.folders[folder_index].blocks.push(CabDataBlock {
                checksum,
                checksum_valid,
                compressed_size,
                uncompressed_size,
                data_range: data_start..data_end,
                uncompressed_offset,
            });
            let Some(next_uncompressed_offset) =
                uncompressed_offset.checked_add(u64::from(uncompressed_size))
            else {
                cabinet.diagnostic("folder_output_size_overflow", Some(cursor));
                break;
            };
            uncompressed_offset = next_uncompressed_offset;
            cursor = data_end;
            blocks_seen = blocks_seen.saturating_add(1);
        }
        cabinet.folders[folder_index].uncompressed_size = uncompressed_offset;
        previous_stream_end = previous_stream_end.max(cursor);
    }
}

fn read_cab_string(
    input: &(impl CabInput + ?Sized),
    cursor: &mut u64,
    end: u64,
    utf8: bool,
    retained_name_bytes: &mut usize,
    limits: CabParseLimits,
    cabinet: &mut Cabinet,
) -> Option<CabString> {
    let start = *cursor;
    let Some(available) = end.checked_sub(start) else {
        cabinet.truncated("cab_string_offset_out_of_range", Some(start));
        return None;
    };
    let inspect = usize::try_from(available.min((MAX_CAB_STRING_BYTES + 1) as u64)).unwrap();
    let Ok(bytes) = input.read_exact_at(start, inspect) else {
        cabinet.truncated("truncated_cab_string", Some(start));
        return None;
    };
    let Some(terminator) = bytes.iter().position(|byte| *byte == 0) else {
        cabinet.diagnostic("unterminated_cab_string", Some(start));
        *cursor = start
            .checked_add(u64::try_from(inspect).unwrap())
            .unwrap_or(end);
        return None;
    };
    *cursor = start
        .checked_add(u64::try_from(terminator + 1).unwrap())
        .unwrap_or(end);
    let raw = &bytes[..terminator];
    let decoded = if utf8 {
        let value = String::from_utf8_lossy(raw);
        let lossy = matches!(value, std::borrow::Cow::Owned(_));
        CabString {
            value: value.into_owned(),
            encoding: "utf-8",
            lossy,
        }
    } else {
        let (value, _, lossy) = WINDOWS_1252.decode(raw);
        CabString {
            value: value.into_owned(),
            encoding: "windows-1252",
            lossy,
        }
    };
    if retained_name_bytes.saturating_add(decoded.value.len()) > limits.max_retained_name_bytes {
        cabinet.limit("retained_name_bytes_limit", Some(start));
        return None;
    }
    *retained_name_bytes = retained_name_bytes.saturating_add(decoded.value.len());
    Some(decoded)
}

fn read_within(
    input: &(impl CabInput + ?Sized),
    offset: u64,
    length: usize,
    end: u64,
) -> Result<Vec<u8>, ()> {
    let length_u64 = u64::try_from(length).map_err(|_| ())?;
    if offset.checked_add(length_u64).is_none_or(|next| next > end) {
        return Err(());
    }
    input.read_exact_at(offset, length).map_err(|_| ())
}

fn le_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn le_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn cab_checksum(parts: &[&[u8]]) -> u32 {
    let mut checksum = 0u32;
    let mut partial = [0u8; 4];
    let mut partial_len = 0usize;
    for part in parts {
        let mut bytes = *part;
        if partial_len != 0 {
            let take = (4 - partial_len).min(bytes.len());
            partial[partial_len..partial_len + take].copy_from_slice(&bytes[..take]);
            partial_len += take;
            bytes = &bytes[take..];
            if partial_len != 4 {
                continue;
            }
            checksum ^= u32::from_le_bytes(partial);
        }
        let mut chunks = bytes.chunks_exact(4);
        for chunk in &mut chunks {
            checksum ^= u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        let remainder = chunks.remainder();
        partial[..remainder.len()].copy_from_slice(remainder);
        partial_len = remainder.len();
    }
    let tail = match &partial[..partial_len] {
        [a] => u32::from(*a),
        [a, b] => (u32::from(*a) << 8) | u32::from(*b),
        [a, b, c] => (u32::from(*a) << 16) | (u32::from(*b) << 8) | u32::from(*c),
        [] => 0,
        _ => unreachable!("chunks_exact remainder is shorter than four bytes"),
    };
    checksum ^ tail
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct FolderDecodeFailure {
    pub(crate) code: &'static str,
    pub(crate) block_index: Option<usize>,
    /// Successfully decoded bytes that are safe to route to archive entries.
    pub(crate) decoded_bytes: u64,
    /// Bounded decoder work to charge against the caller's shared budget.
    ///
    /// This can exceed `decoded_bytes` when a compressed block fails after
    /// consuming input or producing output that cannot safely be returned.
    pub(crate) work_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FolderDecodeControl {
    Continue,
    Stop,
}

/// Decode one folder once and deliver monotonically increasing output blocks.
pub(crate) fn decode_folder(
    input: &(impl CabInput + ?Sized),
    folder: &CabFolder,
    max_decoded_bytes: u64,
    mut output: impl FnMut(u64, &[u8]) -> Result<FolderDecodeControl, &'static str>,
) -> Result<u64, FolderDecodeFailure> {
    enum Decoder {
        Stored,
        Mszip(microsoft_compression::MszipDecoder),
        Lzx(microsoft_compression::LzxDecoder),
        Quantum(microsoft_compression::QuantumDecoder),
    }

    if max_decoded_bytes == 0 && !folder.blocks.is_empty() {
        return Err(FolderDecodeFailure {
            code: "decoded_work_limit",
            block_index: Some(0),
            decoded_bytes: 0,
            work_bytes: 0,
        });
    }

    let mut decoder = match folder.compression {
        CabCompression::Stored => Decoder::Stored,
        CabCompression::Mszip => Decoder::Mszip(microsoft_compression::MszipDecoder::default()),
        CabCompression::Lzx { window_bits } => Decoder::Lzx(
            microsoft_compression::LzxDecoder::new(window_bits).map_err(|error| {
                FolderDecodeFailure {
                    code: error.code(),
                    block_index: None,
                    decoded_bytes: 0,
                    work_bytes: 0,
                }
            })?,
        ),
        CabCompression::Quantum { level, memory } => Decoder::Quantum(
            microsoft_compression::QuantumDecoder::new(memory, level).map_err(|error| {
                FolderDecodeFailure {
                    code: error.code(),
                    block_index: None,
                    decoded_bytes: 0,
                    work_bytes: 0,
                }
            })?,
        ),
        CabCompression::Unknown(_) => {
            return Err(FolderDecodeFailure {
                code: "compression_method_unsupported",
                block_index: None,
                decoded_bytes: 0,
                work_bytes: 0,
            });
        }
    };

    let mut produced_bytes = 0u64;
    let mut deferred_size_failure = None;
    for (block_index, block) in folder.blocks.iter().enumerate() {
        if block.checksum_valid == Some(false) {
            return Err(FolderDecodeFailure {
                code: "data_block_checksum_mismatch",
                block_index: Some(block_index),
                decoded_bytes: produced_bytes,
                work_bytes: produced_bytes,
            });
        }
        let split_declaration = block.uncompressed_size == 0 && block.compressed_size != 0;
        if split_declaration && matches!(&decoder, Decoder::Lzx(_) | Decoder::Quantum(_)) {
            return Err(FolderDecodeFailure {
                code: "split_data_block_requires_next_cabinet",
                block_index: Some(block_index),
                decoded_bytes: produced_bytes,
                work_bytes: produced_bytes,
            });
        }
        let compressed = input
            .read_exact_at(block.data_range.start, usize::from(block.compressed_size))
            .map_err(|_| FolderDecodeFailure {
                code: "data_block_read_failed",
                block_index: Some(block_index),
                decoded_bytes: produced_bytes,
                work_bytes: produced_bytes,
            })?;
        let expected = usize::from(block.uncompressed_size);
        let mut partial_decode_error = None;
        let decode_result = match &mut decoder {
            Decoder::Stored => microsoft_compression::decode_stored(&compressed),
            Decoder::Mszip(decoder) => {
                decoder
                    .decode_next_recovering(&compressed)
                    .map(|(bytes, failure)| {
                        partial_decode_error = failure;
                        bytes
                    })
            }
            Decoder::Lzx(decoder) => decoder.decode_next(&compressed, expected),
            Decoder::Quantum(decoder) => decoder.decode_next(&compressed, expected),
        };
        let bytes = decode_result.map_err(|error| {
            // A failed compressed block may have consumed its complete input
            // and produced bytes internally that cannot be returned safely.
            // Charge one maximum CAB output block, capped by the caller's
            // remaining budget, so many failing folders cannot evade the
            // aggregate decoded-work limit by reporting zero usable output.
            let remaining = max_decoded_bytes.saturating_sub(produced_bytes);
            let failed_block_work = match folder.compression {
                CabCompression::Stored => u64::from(block.compressed_size),
                CabCompression::Mszip
                | CabCompression::Lzx { .. }
                | CabCompression::Quantum { .. } => microsoft_compression::CAB_BLOCK_SIZE as u64,
                CabCompression::Unknown(_) => 0,
            }
            .min(remaining);
            FolderDecodeFailure {
                code: if split_declaration {
                    "split_data_block_requires_next_cabinet"
                } else {
                    error.code()
                },
                block_index: Some(block_index),
                decoded_bytes: produced_bytes,
                work_bytes: produced_bytes.saturating_add(failed_block_work),
            }
        })?;
        let actual = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let remaining = max_decoded_bytes.saturating_sub(produced_bytes);
        let retained = usize::try_from(actual.min(remaining)).unwrap_or(bytes.len());
        let control =
            output(produced_bytes, &bytes[..retained]).map_err(|code| FolderDecodeFailure {
                code,
                block_index: Some(block_index),
                decoded_bytes: produced_bytes.saturating_add(retained as u64),
                work_bytes: produced_bytes.saturating_add(retained as u64),
            })?;
        let delivered = produced_bytes.saturating_add(retained as u64);
        if actual > remaining {
            return Err(FolderDecodeFailure {
                code: "decoded_work_limit",
                block_index: Some(block_index),
                decoded_bytes: delivered,
                work_bytes: delivered,
            });
        }
        let Some(next) = produced_bytes.checked_add(actual) else {
            return Err(FolderDecodeFailure {
                code: "decoded_work_overflow",
                block_index: Some(block_index),
                decoded_bytes: produced_bytes,
                work_bytes: produced_bytes,
            });
        };
        if split_declaration {
            deferred_size_failure
                .get_or_insert(("split_data_block_requires_next_cabinet", block_index));
        } else if bytes.len() != expected {
            deferred_size_failure.get_or_insert(("decompressed_size_mismatch", block_index));
        }
        if let Some(error) = partial_decode_error.as_ref() {
            deferred_size_failure.get_or_insert((error.code(), block_index));
        }
        produced_bytes = next;
        if control == FolderDecodeControl::Stop || partial_decode_error.is_some() {
            break;
        }
    }
    if let Some((code, block_index)) = deferred_size_failure {
        Err(FolderDecodeFailure {
            code,
            block_index: Some(block_index),
            decoded_bytes: produced_bytes,
            work_bytes: produced_bytes,
        })
    } else {
        Ok(produced_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compress, Compression, FlushCompress};

    const MSZIP_FIXTURE: &[u8] = include_bytes!("fixtures/cab/mszip-multiblock.cab");
    const LZX_FIXTURE: &[u8] = include_bytes!("fixtures/cab/lzx-multiblock.cab");
    const QUANTUM_MULTIFRAME_FIXTURE: &[u8] = include_bytes!("fixtures/cab/quantum-multiframe.cab");

    fn quantum_first_block_fixture() -> Vec<u8> {
        let cabinet = parse(QUANTUM_MULTIFRAME_FIXTURE).expect("parse Quantum fixture");
        let block = &cabinet.folders[0].blocks[0];
        let end = usize::try_from(block.data_range.end).expect("fixture size fits usize");
        let mut bytes = QUANTUM_MULTIFRAME_FIXTURE[..end].to_vec();
        // Adjust the CAB length, folder block count, and file size to match
        // the retained first CFDATA block; its checksum remains unchanged.
        bytes[8..12].copy_from_slice(&u32::try_from(end).unwrap().to_le_bytes());
        bytes[40..42].copy_from_slice(&1u16.to_le_bytes());
        let file_table = usize::try_from(le_u32(&bytes, 16)).unwrap();
        bytes[file_table..file_table + 4]
            .copy_from_slice(&u32::from(block.uncompressed_size).to_le_bytes());
        bytes
    }

    fn multiblock_payload() -> Vec<u8> {
        (0..(96 * 1024 + 137))
            .map(|index| u8::try_from((index * 31 + (index / 97) * 17) % 251).unwrap())
            .collect()
    }

    fn assert_fixture(
        bytes: &[u8],
        expected_compression: CabCompression,
        expected_name: &str,
        expected: &[u8],
    ) {
        let cabinet = parse(bytes).expect("parse generated CAB fixture");
        assert_eq!(cabinet.files.len(), 1);
        assert_eq!(cabinet.files[0].name.value, expected_name);
        assert_eq!(cabinet.files[0].declared_size, expected.len() as u64);
        assert_eq!(cabinet.folders.len(), 1);
        assert_eq!(cabinet.folders[0].compression, expected_compression);
        let mut output = Vec::new();
        let decoded = decode_folder(
            bytes,
            &cabinet.folders[0],
            expected.len() as u64,
            |offset, block| {
                assert_eq!(offset, output.len() as u64);
                output.extend_from_slice(block);
                Ok(FolderDecodeControl::Continue)
            },
        )
        .expect("decode generated CAB fixture");
        assert_eq!(decoded, expected.len() as u64);
        assert_eq!(output, expected);
    }

    fn stored_cab(name: &[u8], payload: &[u8]) -> Vec<u8> {
        let header_size = 36usize;
        let folder_size = 8usize;
        let file_offset = header_size + folder_size;
        let file_size = 16 + name.len() + 1;
        let data_offset = file_offset + file_size;
        let cabinet_size = data_offset + 8 + payload.len();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(CAB_MAGIC);
        bytes.extend_from_slice(&u32::try_from(cabinet_size).unwrap().to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&u32::try_from(file_offset).unwrap().to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&[3, 1]);
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&7u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&u32::try_from(data_offset).unwrap().to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0x20u16.to_le_bytes());
        bytes.extend_from_slice(name);
        bytes.push(0);
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_le_bytes());
        bytes.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_le_bytes());
        bytes.extend_from_slice(payload);
        bytes
    }

    fn stored_cab_with_data_reserve(name: &[u8], payload: &[u8], reserve: &[u8]) -> Vec<u8> {
        let header_size = 40usize;
        let folder_size = 8usize;
        let file_offset = header_size + folder_size;
        let file_size = 16 + name.len() + 1;
        let data_offset = file_offset + file_size;
        let cabinet_size = data_offset + 8 + reserve.len() + payload.len();
        let compressed_size = u16::try_from(payload.len()).unwrap();
        let uncompressed_size = compressed_size;
        let mut checksum_header = Vec::with_capacity(4 + reserve.len());
        checksum_header.extend_from_slice(&compressed_size.to_le_bytes());
        checksum_header.extend_from_slice(&uncompressed_size.to_le_bytes());
        checksum_header.extend_from_slice(reserve);
        let checksum = cab_checksum(&[&checksum_header, payload]);

        let mut bytes = Vec::new();
        bytes.extend_from_slice(CAB_MAGIC);
        bytes.extend_from_slice(&u32::try_from(cabinet_size).unwrap().to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&u32::try_from(file_offset).unwrap().to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&[3, 1]);
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&FLAG_RESERVE_PRESENT.to_le_bytes());
        bytes.extend_from_slice(&7u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.push(0);
        bytes.push(u8::try_from(reserve.len()).unwrap());
        bytes.extend_from_slice(&u32::try_from(data_offset).unwrap().to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&0x20u16.to_le_bytes());
        bytes.extend_from_slice(name);
        bytes.push(0);
        bytes.extend_from_slice(&checksum.to_le_bytes());
        bytes.extend_from_slice(&compressed_size.to_le_bytes());
        bytes.extend_from_slice(&uncompressed_size.to_le_bytes());
        bytes.extend_from_slice(reserve);
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn parses_and_decodes_stored_cabinet() {
        let bytes = stored_cab(b"hello.txt", b"hello cab");
        let cabinet = parse(bytes.as_slice()).unwrap();
        assert_eq!(cabinet.files.len(), 1);
        assert_eq!(cabinet.files[0].name.value, "hello.txt");
        assert_eq!(cabinet.folders[0].compression, CabCompression::Stored);
        let mut output = Vec::new();
        decode_folder(&bytes[..], &cabinet.folders[0], 1024, |offset, bytes| {
            assert_eq!(offset, 0);
            output.extend_from_slice(bytes);
            Ok(FolderDecodeControl::Continue)
        })
        .unwrap();
        assert_eq!(output, b"hello cab");
    }

    #[test]
    fn unsupported_cabinet_version_does_not_use_known_layout_offsets() {
        for (minor, major) in [(2u8, 1u8), (3, 2)] {
            let mut bytes = stored_cab(b"hello.txt", b"hello cab");
            bytes[24] = minor;
            bytes[25] = major;

            let cabinet = parse(bytes.as_slice()).expect("CAB identity remains recognized");

            assert!(cabinet.malformed);
            assert!(cabinet.folders.is_empty());
            assert!(cabinet.files.is_empty());
            assert!(cabinet
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "cabinet_version_unsupported"));
        }
    }

    #[test]
    fn cabinet_version_high_bit_preserves_recoverable_members() {
        let mut bytes = stored_cab(b"hello.txt", b"hello cab");
        bytes[25] |= 0x80;
        let cabinet = parse(bytes.as_slice()).expect("CAB identity remains recognized");
        assert!(cabinet.malformed);
        assert_eq!(cabinet.files.len(), 1);
        assert_eq!(cabinet.files[0].name.value, "hello.txt");
    }

    #[test]
    fn data_reserve_bytes_participate_in_the_cfdata_checksum() {
        let mut bytes = stored_cab_with_data_reserve(b"reserved.bin", b"payload", b"reserve");
        let cabinet = parse(bytes.as_slice()).unwrap();
        assert_eq!(cabinet.folders[0].blocks[0].checksum_valid, Some(true));

        let reserve_offset = usize::try_from(cabinet.folders[0].blocks[0].data_range.start)
            .unwrap()
            - b"reserve".len();
        bytes[reserve_offset] ^= 0xff;
        let cabinet = parse(bytes.as_slice()).unwrap();
        assert_eq!(cabinet.folders[0].blocks[0].checksum_valid, Some(false));
    }

    #[test]
    fn checksum_read_budget_does_not_suppress_member_extraction() {
        let bytes = stored_cab_with_data_reserve(b"budget.bin", b"payload", b"reserve");
        let cabinet = parse_at(
            bytes.as_slice(),
            0,
            CabParseLimits {
                max_checksum_input_bytes: 0,
                ..CabParseLimits::default()
            },
        )
        .unwrap();
        assert!(!cabinet.malformed);
        assert_eq!(cabinet.folders[0].blocks[0].checksum_valid, None);
        let mut output = Vec::new();
        decode_folder(&bytes[..], &cabinet.folders[0], 1024, |_, chunk| {
            output.extend_from_slice(chunk);
            Ok(FolderDecodeControl::Continue)
        })
        .unwrap();
        assert_eq!(output, b"payload");
    }

    #[test]
    fn checksum_word_alignment_continues_across_input_parts() {
        let contiguous = b"abcdepayload";
        assert_eq!(
            cab_checksum(&[&b"abcde"[..], &b"payload"[..]]),
            cab_checksum(&[&contiguous[..]])
        );
    }

    #[test]
    fn output_failures_charge_the_decoded_block() {
        let bytes = stored_cab(b"sink.bin", b"payload");
        let cabinet = parse(bytes.as_slice()).unwrap();
        let error = decode_folder(&bytes[..], &cabinet.folders[0], 1024, |_, _| {
            Err("sink_failed")
        })
        .unwrap_err();

        assert_eq!(error.code, "sink_failed");
        assert_eq!(error.decoded_bytes, b"payload".len() as u64);
    }

    #[test]
    fn output_can_stop_folder_decoding_successfully() {
        let cabinet = parse(MSZIP_FIXTURE).expect("parse MSZIP fixture");
        let mut callbacks = 0usize;
        let decoded = decode_folder(MSZIP_FIXTURE, &cabinet.folders[0], u64::MAX, |_, _| {
            callbacks += 1;
            Ok(FolderDecodeControl::Stop)
        })
        .expect("stop after selected output");

        assert_eq!(callbacks, 1);
        assert_eq!(decoded, 32_768);
    }

    #[test]
    fn nonzero_offset_is_relative_to_cabinet_start() {
        let cab = stored_cab(b"offset.bin", b"data");
        let mut bytes = vec![0x90; 17];
        bytes.extend_from_slice(&cab);
        let cabinet = parse_at(bytes.as_slice(), 17, CabParseLimits::default()).unwrap();
        assert_eq!(cabinet.offset, 17);
        assert_eq!(cabinet.files[0].name.value, "offset.bin");
        assert_eq!(cabinet.folders[0].blocks[0].data_range.start, 17 + 79);
    }

    #[test]
    fn parser_limits_do_not_label_a_valid_cabinet_malformed() {
        let bytes = stored_cab(b"limited.bin", b"payload");
        let cabinet = parse_at(
            bytes.as_slice(),
            0,
            CabParseLimits {
                max_data_blocks: 0,
                ..CabParseLimits::default()
            },
        )
        .unwrap();
        assert!(cabinet.limit_reached);
        assert!(!cabinet.malformed);
        assert_eq!(cabinet.diagnostics[0].code, "data_block_limit");
    }

    #[test]
    fn retained_name_limit_counts_decoded_utf8_storage() {
        let bytes = stored_cab(&[0x80], b"payload");
        let cabinet = parse_at(
            bytes.as_slice(),
            0,
            CabParseLimits {
                max_retained_name_bytes: 2,
                ..CabParseLimits::default()
            },
        )
        .unwrap();

        assert!(cabinet.files.is_empty());
        assert!(cabinet.limit_reached);
        assert!(!cabinet.malformed);
        assert_eq!(cabinet.diagnostics[0].code, "retained_name_bytes_limit");
    }

    #[test]
    fn file_table_cannot_point_back_into_folder_records() {
        let mut bytes = stored_cab(b"overlap.bin", b"payload");
        bytes[16..20].copy_from_slice(&36u32.to_le_bytes());
        let cabinet = parse(bytes.as_slice()).unwrap();
        assert!(cabinet.files.is_empty());
        assert!(cabinet.malformed);
        assert_eq!(
            cabinet.diagnostics[0].code,
            "files_offset_before_folder_table_end"
        );
    }

    #[test]
    fn unterminated_cabinet_set_string_stops_structural_parsing() {
        let mut bytes =
            vec![0xff; usize::try_from(HEADER_SIZE).unwrap() + MAX_CAB_STRING_BYTES + 1];
        bytes[..CAB_MAGIC.len()].copy_from_slice(CAB_MAGIC);
        let declared_size = u32::try_from(bytes.len()).unwrap();
        bytes[8..12].copy_from_slice(&declared_size.to_le_bytes());
        bytes[16..20].copy_from_slice(&declared_size.to_le_bytes());
        bytes[24..26].copy_from_slice(&[3, 1]);
        bytes[26..30].fill(0);
        bytes[30..32].copy_from_slice(&FLAG_PREVIOUS_CABINET.to_le_bytes());
        bytes[32..36].fill(0);

        let cabinet = parse(bytes.as_slice()).unwrap();
        assert!(cabinet.previous_cabinet.is_none());
        assert!(cabinet.folders.is_empty());
        assert!(cabinet.files.is_empty());
        assert_eq!(cabinet.diagnostics[0].code, "unterminated_cab_string");
    }

    #[test]
    fn overlapping_folder_streams_are_not_parsed_twice() {
        let mut cabinet = Cabinet::empty(0);
        cabinet.folders = vec![
            CabFolder {
                data_offset: 0,
                declared_block_count: 1,
                compression_raw: 0,
                compression: CabCompression::Stored,
                blocks: Vec::new(),
                uncompressed_size: 0,
            },
            CabFolder {
                data_offset: 0,
                declared_block_count: 1,
                compression_raw: 0,
                compression: CabCompression::Stored,
                blocks: Vec::new(),
                uncompressed_size: 0,
            },
        ];
        let mut block = Vec::new();
        block.extend_from_slice(&0u32.to_le_bytes());
        block.extend_from_slice(&1u16.to_le_bytes());
        block.extend_from_slice(&1u16.to_le_bytes());
        block.push(b'x');

        parse_data_blocks(
            block.as_slice(),
            &mut cabinet,
            0,
            block.len() as u64,
            CabParseLimits::default(),
        );
        assert_eq!(cabinet.folders[0].blocks.len(), 1);
        assert!(cabinet.folders[1].blocks.is_empty());
        assert!(cabinet
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "overlapping_folder_data"));
    }

    #[test]
    fn matching_truncated_header_is_partial_not_wrong_format() {
        let cabinet = parse(CAB_MAGIC.as_slice()).unwrap();
        assert!(cabinet.truncated);
        assert_eq!(cabinet.diagnostics[0].code, "truncated_header");
    }

    #[test]
    fn rejects_wrong_identity() {
        assert_eq!(parse(b"not a cab".as_slice()), Err(ParseError::WrongFormat));
    }

    #[test]
    fn decodes_stored_and_microsoft_generated_fixtures() {
        let stored = stored_cab(b"stored-small.bin", b"ClamAV CAB fixture.\n");
        assert_fixture(
            &stored,
            CabCompression::Stored,
            "stored-small.bin",
            b"ClamAV CAB fixture.\n",
        );
        let expected = multiblock_payload();
        assert_fixture(
            MSZIP_FIXTURE,
            CabCompression::Mszip,
            "mszip-multiblock.bin",
            &expected,
        );
        assert_fixture(
            LZX_FIXTURE,
            CabCompression::Lzx { window_bits: 18 },
            "lzx-multiblock.bin",
            &expected,
        );
    }

    #[test]
    fn decodes_microsoft_generated_quantum_fixtures() {
        let first_block = quantum_first_block_fixture();
        assert_fixture(
            &first_block,
            CabCompression::Quantum {
                level: 7,
                memory: 18,
            },
            "quantum-multiframe.bin",
            &multiblock_payload()[..32 * 1024],
        );
        assert_fixture(
            QUANTUM_MULTIFRAME_FIXTURE,
            CabCompression::Quantum {
                level: 7,
                memory: 18,
            },
            "quantum-multiframe.bin",
            &multiblock_payload(),
        );
    }

    #[test]
    fn segmented_input_matches_contiguous_input() {
        let expected = parse(MSZIP_FIXTURE).expect("parse contiguous fixture");
        for split in 1..MSZIP_FIXTURE.len() {
            let segmented = super::super::SegmentedInput(vec![
                MSZIP_FIXTURE[..split].to_vec(),
                MSZIP_FIXTURE[split..].to_vec(),
            ]);
            assert_eq!(parse(&segmented).expect("parse segmented CAB"), expected);
        }
    }

    #[test]
    fn every_truncation_after_identity_is_recoverable() {
        for end in CAB_MAGIC.len()..MSZIP_FIXTURE.len() {
            assert!(
                parse(&MSZIP_FIXTURE[..end]).is_ok(),
                "failed to recover at byte {end}"
            );
        }
    }

    #[test]
    fn decoded_work_limit_stops_before_an_over_budget_block() {
        let cabinet = parse(MSZIP_FIXTURE).expect("parse MSZIP fixture");
        let error = decode_folder(MSZIP_FIXTURE, &cabinet.folders[0], 32_768, |_, _| {
            Ok(FolderDecodeControl::Continue)
        })
        .expect_err("second block exceeds decoded-work limit");
        assert_eq!(error.code, "decoded_work_limit");
        assert_eq!(error.block_index, Some(1));
        assert_eq!(error.decoded_bytes, 32_768);
    }

    #[test]
    fn exhausted_work_budget_stops_before_decoder_initialization() {
        let cabinet = parse(LZX_FIXTURE).expect("parse LZX fixture");
        let mut output_called = false;

        let error = decode_folder(LZX_FIXTURE, &cabinet.folders[0], 0, |_, _| {
            output_called = true;
            Ok(FolderDecodeControl::Continue)
        })
        .expect_err("a zero work budget must stop before decoding");

        assert_eq!(error.code, "decoded_work_limit");
        assert_eq!(error.block_index, Some(0));
        assert_eq!(error.decoded_bytes, 0);
        assert!(!output_called);
    }

    #[test]
    fn failed_compressed_block_consumes_the_remaining_work_budget() {
        let payload = vec![0u8; microsoft_compression::CAB_BLOCK_SIZE + 1];
        let mut compressor = Compress::new(Compression::fast(), false);
        let mut compressed = b"CK".to_vec();
        compressor
            .compress_vec(&payload, &mut compressed, FlushCompress::Finish)
            .expect("compress oversized MSZIP output");
        let compressed_size = u16::try_from(compressed.len()).expect("small compressed fixture");
        let folder = CabFolder {
            data_offset: 0,
            declared_block_count: 1,
            compression_raw: 1,
            compression: CabCompression::Mszip,
            blocks: vec![CabDataBlock {
                checksum: 0,
                checksum_valid: None,
                compressed_size,
                uncompressed_size: u16::try_from(microsoft_compression::CAB_BLOCK_SIZE)
                    .expect("CAB block size fits u16"),
                data_range: 0..u64::from(compressed_size),
                uncompressed_offset: 0,
            }],
            uncompressed_size: microsoft_compression::CAB_BLOCK_SIZE as u64,
        };
        let mut output_called = false;

        let error = decode_folder(&compressed[..], &folder, 1, |_, _| {
            output_called = true;
            Ok(FolderDecodeControl::Continue)
        })
        .expect_err("oversized MSZIP output must fail");

        assert_eq!(error.code, "decompressed_size_mismatch");
        assert_eq!(error.decoded_bytes, 0);
        assert_eq!(error.work_bytes, 1);
        assert!(!output_called);
    }

    #[test]
    fn understated_mszip_size_is_scanned_before_being_rejected() {
        let mut cabinet = parse(MSZIP_FIXTURE).expect("parse MSZIP fixture");
        cabinet.folders[0].blocks[0].uncompressed_size -= 1;
        let mut output = Vec::new();

        let error = decode_folder(MSZIP_FIXTURE, &cabinet.folders[0], u64::MAX, |_, block| {
            output.extend_from_slice(block);
            Ok(FolderDecodeControl::Continue)
        })
        .expect_err("the observed output must disagree with the declared size");

        assert_eq!(error.code, "decompressed_size_mismatch");
        assert_eq!(output, multiblock_payload());
        assert_eq!(error.decoded_bytes, output.len() as u64);
    }

    #[test]
    fn overstated_mszip_size_is_scanned_before_being_rejected() {
        let mut cabinet = parse(MSZIP_FIXTURE).expect("parse MSZIP fixture");
        cabinet.folders[0].blocks[0].uncompressed_size += 1;
        let mut output = Vec::new();

        let error = decode_folder(MSZIP_FIXTURE, &cabinet.folders[0], u64::MAX, |_, block| {
            output.extend_from_slice(block);
            Ok(FolderDecodeControl::Continue)
        })
        .expect_err("the observed output must disagree with the declared size");

        assert_eq!(error.code, "decompressed_size_mismatch");
        assert_eq!(output, multiblock_payload());
        assert_eq!(error.decoded_bytes, output.len() as u64);
    }

    #[test]
    fn zero_mszip_size_is_decoded_before_split_is_reported() {
        let mut cabinet = parse(MSZIP_FIXTURE).expect("parse MSZIP fixture");
        cabinet.folders[0].blocks[0].uncompressed_size = 0;
        let mut output = Vec::new();
        let error = decode_folder(MSZIP_FIXTURE, &cabinet.folders[0], u64::MAX, |_, block| {
            output.extend_from_slice(block);
            Ok(FolderDecodeControl::Continue)
        })
        .expect_err("a zero size still records a split CFDATA declaration");

        assert_eq!(error.code, "split_data_block_requires_next_cabinet");
        assert_eq!(output, multiblock_payload());
        assert_eq!(error.decoded_bytes, output.len() as u64);
    }

    #[test]
    fn zero_lzx_frame_size_requires_the_next_cabinet_before_decode() {
        let mut cabinet = parse(LZX_FIXTURE).expect("parse LZX fixture");
        cabinet.folders[0].blocks[0].uncompressed_size = 0;
        let mut output_called = false;

        let error = decode_folder(LZX_FIXTURE, &cabinet.folders[0], u64::MAX, |_, _| {
            output_called = true;
            Ok(FolderDecodeControl::Continue)
        })
        .expect_err("LZX has no end marker independent of its frame size");

        assert_eq!(error.code, "split_data_block_requires_next_cabinet");
        assert_eq!(error.decoded_bytes, 0);
        assert!(!output_called);
    }

    #[test]
    fn zero_quantum_frame_size_requires_the_next_cabinet_before_decode() {
        let bytes = quantum_first_block_fixture();
        let mut cabinet = parse(bytes.as_slice()).expect("parse Quantum fixture");
        cabinet.folders[0].blocks[0].uncompressed_size = 0;
        let mut output_called = false;

        let error = decode_folder(bytes.as_slice(), &cabinet.folders[0], u64::MAX, |_, _| {
            output_called = true;
            Ok(FolderDecodeControl::Continue)
        })
        .expect_err("Quantum has no end marker independent of its frame size");

        assert_eq!(error.code, "split_data_block_requires_next_cabinet");
        assert_eq!(error.decoded_bytes, 0);
        assert!(!output_called);
    }

    #[test]
    #[ignore = "requires an external, redistributability-unverified CAB fixture"]
    fn decodes_external_folder_fixture() {
        let path = std::env::var_os("CLAMAV_CAB_EXTERNAL_FIXTURE")
            .expect("set CLAMAV_CAB_EXTERNAL_FIXTURE");
        let bytes = std::fs::read(path).expect("read external CAB fixture");
        let expected = std::env::var_os("CLAMAV_CAB_EXTERNAL_EXPECTED")
            .map(|path| std::fs::read(path).expect("read expected fixture contents"));
        let cabinet = parse(bytes.as_slice()).expect("parse CAB fixture");
        let mut cabinet_output = Vec::new();
        for folder in &cabinet.folders {
            let mut output = Vec::new();
            let decoded = decode_folder(&bytes[..], folder, 1024 * 1024, |offset, block| {
                assert_eq!(offset, output.len() as u64);
                output.extend_from_slice(block);
                Ok(FolderDecodeControl::Continue)
            })
            .expect("decode supported folder");
            assert_eq!(decoded, output.len() as u64);
            cabinet_output.extend_from_slice(&output);
            if expected.is_some() {
                continue;
            }
            let expected: &[u8] = match folder.compression {
                CabCompression::Mszip => {
                    b"If you can read this, the MSZIP decompressor is working!\n"
                }
                CabCompression::Lzx { .. } => concat!(
                    "-----------------------------------------------------------------\n",
                    "If you can read this, the LZX decompressor is working!\n",
                    "-----------------------------------------------------------------\n"
                )
                .as_bytes(),
                CabCompression::Quantum { .. } => {
                    b"If you can read this, the Quantum decompressor is working!\n"
                }
                other => panic!("unexpected external fixture compression: {other:?}"),
            };
            assert_eq!(output, expected);
        }
        if let Some(expected) = expected {
            assert_eq!(cabinet_output, expected);
        }
    }
}
