// Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
// SPDX-License-Identifier: GPL-2.0-only

//! Bounded Microsoft Compiled HTML Help (CHM) parsing.
//!
//! ## Scope
//!
//! This module parses the ITSF/ITSP directory and returns CHM entry facts,
//! exact uncompressed-section ranges, and `MSCompressed` `DataSpace` facts. A
//! validated [`ChmLzxLayout`] describes reset-table access. A separate
//! [`ChmLzxSpan`] describes sequential access when `SpanInfo` replaces the
//! reset table. The sibling [`extraction`] module owns bounded section and LZX
//! routing. The scanner selects entries and materializes output events.
//!
//! ## References
//!
//! Microsoft HTML Help containers use the `ITSF`, `ITSP`, `PMGL`, and `PMGI`
//! structures described by the published HTML Help format notes. Compressed
//! content uses Microsoft's documented LZX bitstream, decoded through the
//! shared Microsoft compression support.
//!
//! The [`sequential_lzx`] module lists the Microsoft specification for LZX
//! decoding. CHM files generated using
//! [Free Pascal `chmcmd`](https://wiki.freepascal.org/Htmlhelp_compiler) as a
//! black-box compiler establish the `ControlData` size count, `SpanInfo`
//! length record, and classic LZX framing in `MSCompressed` content.
//!
//! ## Layout
//!
//! ```text
//! ITSF header -> header sections -> ITSP directory -> PMGL entry chunks
//!                                              \-> PMGI index chunks (inventory only)
//! content section -> section 0 byte ranges | MSCompressed DataSpace records
//! ```
//!
//! ## Bounds And Recovery
//!
//! Directory traversal is monotonic and reads at most one bounded chunk at a
//! time. A valid `ITSF` identity is sufficient to retain partial facts;
//! malformed later records become stable diagnostics. No directory indexes,
//! paths, or `DataSpace` names are followed outside the input.
//!
//! ## Encoding Notes
//!
//! CHM directory names are normally UTF-8. Invalid byte sequences use lossy
//! UTF-8 replacement and retain `name_is_lossy` on the entry. Names beyond the
//! configured path bound retain only a display prefix, set
//! `name_is_truncated`, and are never eligible for child extraction.
//!
//! ## Intentional Gaps
//!
//! Navigation and links inside extracted pages belong to the child format's
//! scanner. A sequential stream can only recover bytes before a failure.

#![forbid(unsafe_code)]

use std::ops::{Range, RangeInclusive};

use super::ArchiveInput;

pub(crate) mod extraction;
mod sequential_lzx;

pub(crate) const CHM_MAGIC: &[u8; 4] = b"ITSF";
pub(crate) const MAX_DIRECTORY_CHUNKS: usize = 131_072;
pub(crate) const MAX_DIRECTORY_BYTES: usize = 128 * 1024 * 1024;
pub(crate) const MAX_ENTRIES: usize = 65_535;
pub(crate) const MAX_PATH_BYTES: usize = 4 * 1024;
pub(crate) const MAX_RETAINED_NAME_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_DIAGNOSTICS: usize = 64;
pub(crate) const MAX_RESET_TABLE_BYTES: usize = 1024 * 1024;
pub(crate) const LZX_FRAME_SIZE: u64 = 32 * 1024;

const ITSF_HEADER_SIZE: usize = 0x38;
const ITSF_V2_HEADER_SIZE: u32 = 0x58;
const ITSF_V3_HEADER_SIZE: u32 = 0x60;
const V2_HEADER_SECTION_TABLE_SIZE: usize = 0x20;
const V3_HEADER_SECTION_TABLE_SIZE: usize = 0x28;
const HEADER_SECTION_ZERO_SIZE: usize = 0x18;
const HEADER_SECTION_ZERO_LENGTH: u64 = 0x18;
const ITSP_HEADER_SIZE: usize = 0x54;
const ITSP_VERSION: u32 = 1;
const ITSP_HEADER_LENGTH: u32 = 0x54;
const PMGL_HEADER_SIZE: usize = 0x14;
const MAX_DIRECTORY_CHUNK_SIZE: usize = 64 * 1024;
const CONTROL_DATA_V1_SIZE: usize = 0x18;
const CONTROL_DATA_V2_SIZE: usize = 0x1c;
const RESET_TABLE_HEADER_SIZE: usize = 0x28;

const CONTENT_NAME: &str = "::DataSpace/Storage/MSCompressed/Content";
const CONTROL_NAME: &str = "::DataSpace/Storage/MSCompressed/ControlData";
const RESET_TABLE_NAME: &str = "::DataSpace/Storage/MSCompressed/Transform/{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable";
const SPAN_INFO_NAME: &str = "::DataSpace/Storage/MSCompressed/SpanInfo";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[expect(
    clippy::struct_field_names,
    reason = "the limits are intentionally named after the bounded input resource"
)]
pub(crate) struct ChmParseLimits {
    pub(crate) max_directory_chunks: usize,
    pub(crate) max_directory_bytes: usize,
    pub(crate) max_entries: usize,
    pub(crate) max_path_bytes: usize,
    pub(crate) max_retained_name_bytes: usize,
    pub(crate) max_reset_table_bytes: usize,
}

impl Default for ChmParseLimits {
    fn default() -> Self {
        Self {
            max_directory_chunks: MAX_DIRECTORY_CHUNKS,
            max_directory_bytes: MAX_DIRECTORY_BYTES,
            max_entries: MAX_ENTRIES,
            max_path_bytes: MAX_PATH_BYTES,
            max_retained_name_bytes: MAX_RETAINED_NAME_BYTES,
            max_reset_table_bytes: MAX_RESET_TABLE_BYTES,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ChmParseError(&'static str);

impl ChmParseError {
    #[cfg(test)]
    pub(crate) fn reason(&self) -> &'static str {
        self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ChmEntry {
    pub(crate) index: usize,
    pub(crate) name: String,
    pub(crate) name_is_lossy: bool,
    pub(crate) name_is_truncated: bool,
    pub(crate) section: u64,
    pub(crate) offset: u64,
    pub(crate) declared_size: u64,
    pub(crate) section_zero_range: Option<Range<u64>>,
    pub(crate) kind: ChmEntryKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ChmEntryKind {
    File,
    Directory,
    Internal,
    UnsupportedSection,
}

impl ChmEntryKind {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "directory",
            Self::Internal => "internal",
            Self::UnsupportedSection => "unsupported_section",
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ChmCompression {
    records: ChmDataSpaceRecords,
    pub(crate) content_range: Option<Range<u64>>,
    pub(crate) window_bits: Option<u8>,
    pub(crate) reset_interval: Option<u64>,
    pub(crate) uncompressed_size: Option<u64>,
    pub(crate) frame_offsets: Vec<u64>,
    pub(crate) frame_offsets_omitted: usize,
    /// Fully validated compressed-stream topology available to extraction.
    pub(crate) layout: Option<ChmLzxLayout>,
    pub(crate) span: Option<ChmLzxSpan>,
}

impl ChmCompression {
    pub(crate) fn is_supported(&self) -> bool {
        self.layout.is_some() || self.span.is_some()
    }

    pub(crate) fn framing(&self) -> Option<&'static str> {
        if self.layout.is_some() {
            Some("reset_table")
        } else {
            self.span.as_ref().map(|_| "span_info")
        }
    }

    pub(crate) fn decodable_extent(&self) -> Option<u64> {
        self.layout
            .as_ref()
            .map(|layout| layout.uncompressed_size)
            .or_else(|| self.span.as_ref().map(|span| span.uncompressed_size))
    }

    pub(crate) fn content_present(&self) -> bool {
        self.records.contains(ChmDataSpaceRecords::CONTENT)
    }

    pub(crate) fn control_data_present(&self) -> bool {
        self.records.contains(ChmDataSpaceRecords::CONTROL)
    }

    pub(crate) fn reset_table_present(&self) -> bool {
        self.records.contains(ChmDataSpaceRecords::RESET_TABLE)
    }

    pub(crate) fn span_info_present(&self) -> bool {
        self.records.contains(ChmDataSpaceRecords::SPAN_INFO)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct ChmDataSpaceRecords(u8);

impl ChmDataSpaceRecords {
    const CONTENT: u8 = 1 << 0;
    const CONTROL: u8 = 1 << 1;
    const RESET_TABLE: u8 = 1 << 2;
    const SPAN_INFO: u8 = 1 << 3;

    fn record(&mut self, bit: u8, present: bool) {
        if present {
            self.0 |= bit;
        }
    }

    const fn contains(self, bit: u8) -> bool {
        self.0 & bit != 0
    }
}

/// Validated LZX framing for the CHM `MSCompressed` content stream.
///
/// Keeping this as one value prevents extraction from observing a mixture of
/// individually optional `ControlData`, `ResetTable`, and content facts. The
/// partial fields on [`ChmCompression`] remain available for diagnostics and
/// metadata when construction of this layout is not possible.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ChmLzxLayout {
    pub(crate) content_range: Range<u64>,
    pub(crate) window_bits: u8,
    pub(crate) uncompressed_size: u64,
    pub(crate) frames_per_reset: u64,
    frame_offsets: Vec<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ChmLzxSpan {
    content_range: Range<u64>,
    window_bits: u8,
    reset_interval: u64,
    uncompressed_size: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ChmLzxFrame {
    pub(crate) source_range: Range<u64>,
    pub(crate) output_offset: u64,
    pub(crate) expected_output: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ChmLzxFrameError {
    IndexUnavailable,
    RangeInvalid,
}

impl ChmLzxLayout {
    pub(crate) fn group_start_for_offset(&self, offset: u64) -> u64 {
        let frame = offset / LZX_FRAME_SIZE;
        frame / self.frames_per_reset * self.frames_per_reset
    }

    pub(crate) fn frame(&self, frame: u64) -> Result<ChmLzxFrame, ChmLzxFrameError> {
        let index = usize::try_from(frame).map_err(|_| ChmLzxFrameError::IndexUnavailable)?;
        let relative_start = self
            .frame_offsets
            .get(index)
            .copied()
            .ok_or(ChmLzxFrameError::IndexUnavailable)?;
        let content_length = self
            .content_range
            .end
            .saturating_sub(self.content_range.start);
        let relative_end = self
            .frame_offsets
            .get(index.saturating_add(1))
            .copied()
            .unwrap_or(content_length);
        let source_start = self
            .content_range
            .start
            .checked_add(relative_start)
            .ok_or(ChmLzxFrameError::RangeInvalid)?;
        let source_end = self
            .content_range
            .start
            .checked_add(relative_end)
            .ok_or(ChmLzxFrameError::RangeInvalid)?;
        if source_end <= source_start || source_end > self.content_range.end {
            return Err(ChmLzxFrameError::RangeInvalid);
        }
        let output_offset = frame
            .checked_mul(LZX_FRAME_SIZE)
            .ok_or(ChmLzxFrameError::RangeInvalid)?;
        let expected_output = self
            .uncompressed_size
            .saturating_sub(output_offset)
            .min(LZX_FRAME_SIZE);
        let expected_output =
            usize::try_from(expected_output).map_err(|_| ChmLzxFrameError::RangeInvalid)?;
        Ok(ChmLzxFrame {
            source_range: source_start..source_end,
            output_offset,
            expected_output,
        })
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ChmDocument {
    pub(crate) version: u32,
    pub(crate) header_length: u32,
    pub(crate) timestamp: u32,
    pub(crate) language_id: u32,
    pub(crate) declared_size: Option<u64>,
    pub(crate) directory_offset: Option<u64>,
    pub(crate) content_offset: Option<u64>,
    pub(crate) directory_chunk_size: Option<u32>,
    pub(crate) directory_chunk_count: usize,
    pub(crate) pmgl_chunk_count: usize,
    pub(crate) pmgi_chunk_count: usize,
    pub(crate) entries: Vec<ChmEntry>,
    pub(crate) entries_omitted: usize,
    retained_name_bytes: usize,
    pub(crate) compression: ChmCompression,
    pub(crate) malformed: bool,
    pub(crate) truncated: bool,
    pub(crate) limit_reached: bool,
    pub(crate) diagnostics: Vec<&'static str>,
    pub(crate) diagnostics_omitted: usize,
    pub(crate) overlay_offset: Option<u64>,
    pub(crate) overlay_size: u64,
}

pub(crate) fn has_chm_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(CHM_MAGIC)
}

pub(crate) fn parse(input: &(impl ArchiveInput + ?Sized)) -> Result<ChmDocument, ChmParseError> {
    parse_with_limits(input, ChmParseLimits::default())
}

pub(crate) fn parse_with_limits(
    input: &(impl ArchiveInput + ?Sized),
    limits: ChmParseLimits,
) -> Result<ChmDocument, ChmParseError> {
    let magic = input
        .read_exact_at(0, CHM_MAGIC.len())
        .map_err(|_| ChmParseError("missing_chm_identity"))?;
    if !has_chm_magic(&magic) {
        return Err(ChmParseError("missing_chm_identity"));
    }
    let retained_header_size =
        usize::try_from(input.len().min(ITSF_HEADER_SIZE as u64)).unwrap_or(ITSF_HEADER_SIZE);
    let header = input
        .read_exact_at(0, retained_header_size)
        .unwrap_or(magic);
    let mut document = ChmDocument {
        version: le_u32(&header, 4).unwrap_or_default(),
        header_length: le_u32(&header, 8).unwrap_or_default(),
        timestamp: le_u32(&header, 16).unwrap_or_default(),
        language_id: le_u32(&header, 20).unwrap_or_default(),
        ..ChmDocument::default()
    };
    if header.len() < ITSF_HEADER_SIZE {
        document.truncated = true;
        document.error("itsf_header_truncated");
        return Ok(document);
    }
    match (document.version, document.header_length) {
        (2, ITSF_V2_HEADER_SIZE) | (3, ITSF_V3_HEADER_SIZE) => {}
        (2 | 3, _) => {
            document.error("itsf_header_length_invalid");
            return Ok(document);
        }
        _ => {
            document.error("itsf_version_unsupported");
            return Ok(document);
        }
    }
    let Some(sections) = parse_header_sections(input, &mut document) else {
        return Ok(document);
    };
    let Some(directory) = parse_directory_layout(input, &mut document, &limits, &sections) else {
        return Ok(document);
    };
    parse_directory_chunks(input, &limits, &directory, &mut document);
    let compression = parse_compression(input, &mut document, limits.max_reset_table_bytes);
    document.compression = compression;
    Ok(document)
}

fn parse_header_sections(
    input: &(impl ArchiveInput + ?Sized),
    document: &mut ChmDocument,
) -> Option<HeaderSections> {
    let table_size = if document.version == 2 {
        V2_HEADER_SECTION_TABLE_SIZE
    } else {
        V3_HEADER_SECTION_TABLE_SIZE
    };
    let table = read_exact(
        input,
        0x38,
        table_size,
        document,
        "header_section_table_truncated",
    )?;
    let (Some(header_zero_offset), Some(header_zero_length)) =
        (le_u64(&table, 0), le_u64(&table, 8))
    else {
        document.error("header_section_table_malformed");
        return None;
    };
    if header_zero_length != HEADER_SECTION_ZERO_LENGTH {
        document.error("header_section_zero_length_invalid");
        return None;
    }
    if header_zero_offset < u64::from(document.header_length) {
        document.error("header_section_zero_overlaps_itsf_header");
        return None;
    }
    let Some(header_zero_end) = header_zero_offset.checked_add(header_zero_length) else {
        document.error("header_section_zero_range_invalid");
        return None;
    };
    if header_zero_end > input.len() {
        document.truncated = true;
        document.error("header_section_zero_truncated");
        return None;
    }
    let (Some(directory_offset), Some(directory_length)) = (le_u64(&table, 16), le_u64(&table, 24))
    else {
        document.error("header_section_table_malformed");
        return None;
    };
    if directory_offset < header_zero_end {
        document.error("directory_section_overlaps_required_headers");
        return None;
    }
    document.directory_offset = Some(directory_offset);
    let content_offset = (document.version >= 3)
        .then(|| le_u64(&table, 32))
        .flatten();
    let header_zero = read_exact(
        input,
        header_zero_offset,
        HEADER_SECTION_ZERO_SIZE,
        document,
        "header_section_zero_truncated",
    )?;
    document.declared_size = le_u64(&header_zero, 8);
    if let Some(declared_size) = document.declared_size {
        let required_header_end = u64::from(document.header_length).max(header_zero_end);
        if declared_size < required_header_end {
            document.error("declared_file_size_before_required_headers");
            return None;
        }
        if declared_size > input.len() {
            document.truncated = true;
            document.error("declared_file_size_truncated");
        } else if declared_size < input.len() {
            document.overlay_offset = Some(declared_size);
            document.overlay_size = input.len().saturating_sub(declared_size);
        }
    }
    Some(HeaderSections {
        directory_offset,
        directory_length,
        content_offset,
    })
}

struct HeaderSections {
    directory_offset: u64,
    directory_length: u64,
    content_offset: Option<u64>,
}

struct DirectoryLayout {
    start: u64,
    content_offset: u64,
    chunk_size: u32,
    chunks: usize,
    pmgl_range: Option<RangeInclusive<usize>>,
}

fn parse_directory_layout(
    input: &(impl ArchiveInput + ?Sized),
    document: &mut ChmDocument,
    limits: &ChmParseLimits,
    sections: &HeaderSections,
) -> Option<DirectoryLayout> {
    let Some(directory_end) = sections
        .directory_offset
        .checked_add(sections.directory_length)
    else {
        document.error("directory_section_overflow");
        return None;
    };
    if sections.directory_length < ITSP_HEADER_SIZE as u64 {
        document.error("directory_section_too_short");
        return None;
    }
    if directory_end > effective_end(input, document) {
        document.truncated = true;
        document.error("directory_section_out_of_range");
        return None;
    }
    let itsp = read_exact(
        input,
        sections.directory_offset,
        ITSP_HEADER_SIZE,
        document,
        "itsp_header_truncated",
    )?;
    if itsp.get(..4) != Some(b"ITSP") {
        document.error("missing_itsp_identity");
        return None;
    }
    if le_u32(&itsp, 4) != Some(ITSP_VERSION) {
        document.error("itsp_version_unsupported");
        return None;
    }
    if le_u32(&itsp, 8) != Some(ITSP_HEADER_LENGTH) {
        document.error("itsp_header_length_invalid");
        return None;
    }
    let (Some(chunk_size), Some(chunk_count)) = (le_u32(&itsp, 16), le_u32(&itsp, 44)) else {
        document.error("itsp_header_malformed");
        return None;
    };
    let first_pmgl = le_u32(&itsp, 32).unwrap_or_default();
    let last_pmgl = le_u32(&itsp, 36).unwrap_or_default();
    document.directory_chunk_size = Some(chunk_size);
    let Some(directory_start) = sections
        .directory_offset
        .checked_add(ITSP_HEADER_SIZE as u64)
    else {
        document.error("directory_offset_overflow");
        return None;
    };
    if !(PMGL_HEADER_SIZE + 2..=MAX_DIRECTORY_CHUNK_SIZE).contains(&(chunk_size as usize)) {
        document.error("directory_chunk_size_invalid");
        return None;
    }
    let declared_chunks = usize::try_from(chunk_count).unwrap_or(usize::MAX);
    let byte_budget_chunks = limits.max_directory_bytes / chunk_size as usize;
    let mut chunks = declared_chunks
        .min(limits.max_directory_chunks)
        .min(byte_budget_chunks);
    if declared_chunks > chunks {
        document.limit("directory_chunk_limit");
    }
    let content_offset = if document.version < 3 {
        // Version 2 files do not store the content offset. The directory
        // section length may cover only ITSP, so derive the offset from the
        // full declared chunk array rather than from that section length.
        u64::from(chunk_size)
            .checked_mul(u64::from(chunk_count))
            .and_then(|length| directory_start.checked_add(length))
    } else {
        sections.content_offset
    };
    document.content_offset = content_offset;
    let Some(content_offset) = content_offset else {
        document.error("content_offset_missing");
        return None;
    };
    if content_offset > effective_end(input, document) {
        document.truncated = true;
        document.error("content_offset_out_of_range");
        return None;
    }
    if document.version >= 3 && content_offset < directory_end {
        document.error("directory_content_overlap");
        return None;
    }
    let available_directory_bytes = if document.version < 3 {
        content_offset.saturating_sub(directory_start)
    } else {
        directory_end.saturating_sub(directory_start)
    };
    let available_chunks =
        usize::try_from(available_directory_bytes / u64::from(chunk_size)).unwrap_or(usize::MAX);
    if chunks > available_chunks {
        chunks = available_chunks;
        document.error("directory_chunks_out_of_range");
    }
    document.directory_chunk_count = chunks;
    let pmgl_range = match (first_pmgl, last_pmgl) {
        (u32::MAX, u32::MAX) => None,
        (u32::MAX, _) | (_, u32::MAX) => {
            document.error("pmgl_range_invalid");
            return None;
        }
        (first, last) if first <= last && last < chunk_count => Some(
            usize::try_from(first).unwrap_or(usize::MAX)
                ..=usize::try_from(last).unwrap_or(usize::MAX),
        ),
        _ => {
            document.error("pmgl_range_invalid");
            return None;
        }
    };
    Some(DirectoryLayout {
        start: directory_start,
        content_offset,
        chunk_size,
        chunks,
        pmgl_range,
    })
}

fn parse_directory_chunks(
    input: &(impl ArchiveInput + ?Sized),
    limits: &ChmParseLimits,
    layout: &DirectoryLayout,
    document: &mut ChmDocument,
) {
    for chunk_index in 0..layout.chunks {
        let Some(chunk_offset) = u64::from(layout.chunk_size)
            .checked_mul(chunk_index as u64)
            .and_then(|value| layout.start.checked_add(value))
        else {
            document.error("directory_chunk_offset_overflow");
            break;
        };
        let Some(chunk) = read_exact(
            input,
            chunk_offset,
            layout.chunk_size as usize,
            document,
            "directory_chunk_truncated",
        ) else {
            break;
        };
        let is_declared_pmgl = layout
            .pmgl_range
            .as_ref()
            .is_some_and(|range| range.contains(&chunk_index));
        if is_declared_pmgl {
            if chunk.get(..4) != Some(b"PMGL") {
                document.error("declared_pmgl_chunk_missing");
                continue;
            }
            document.pmgl_chunk_count = document.pmgl_chunk_count.saturating_add(1);
            parse_pmgl_chunk(
                &chunk,
                layout.content_offset,
                effective_end(input, document),
                limits,
                document,
            );
            if document.entries_omitted != 0 {
                break;
            }
            continue;
        }
        match chunk.get(..4) {
            Some(b"PMGL") => {
                document.error("pmgl_chunk_outside_declared_range");
            }
            Some(b"PMGI") => {
                document.pmgi_chunk_count = document.pmgi_chunk_count.saturating_add(1);
                parse_pmgi_chunk(&chunk, document);
            }
            _ => document.error("directory_chunk_unknown"),
        }
    }
}

fn parse_pmgl_chunk(
    chunk: &[u8],
    content_offset: u64,
    input_len: u64,
    limits: &ChmParseLimits,
    document: &mut ChmDocument,
) {
    let Some(quickref_size) = le_u32(chunk, 4).and_then(|value| usize::try_from(value).ok()) else {
        document.error("pmgl_quickref_malformed");
        return;
    };
    if quickref_size < 2 || quickref_size > chunk.len().saturating_sub(PMGL_HEADER_SIZE) {
        document.error("pmgl_quickref_invalid");
        return;
    }
    let records_end = chunk.len().saturating_sub(quickref_size);
    let Some(entry_count) = chunk
        .get(chunk.len().saturating_sub(2)..)
        .and_then(|value| value.try_into().ok())
        .map(u16::from_le_bytes)
    else {
        document.error("pmgl_entry_count_missing");
        return;
    };
    let mut cursor = PMGL_HEADER_SIZE;
    for _ in 0..usize::from(entry_count) {
        let Some(name_length) = read_cword(chunk, &mut cursor, records_end) else {
            document.error("pmgl_name_length_invalid");
            break;
        };
        let Ok(name_length) = usize::try_from(name_length) else {
            document.error("pmgl_name_length_invalid");
            break;
        };
        let Some(name_end) = cursor
            .checked_add(name_length)
            .filter(|end| *end <= records_end)
        else {
            document.truncated = true;
            document.error("pmgl_name_truncated");
            break;
        };
        let Some(name_bytes) = chunk.get(cursor..name_end) else {
            document.truncated = true;
            document.error("pmgl_name_truncated");
            break;
        };
        cursor = name_end;
        let (name, name_is_lossy, name_is_truncated) =
            decode_name(name_bytes, limits.max_path_bytes, document);
        let (Some(section), Some(offset), Some(declared_size)) = (
            read_cword(chunk, &mut cursor, records_end),
            read_cword(chunk, &mut cursor, records_end),
            read_cword(chunk, &mut cursor, records_end),
        ) else {
            document.error("pmgl_entry_fields_invalid");
            break;
        };
        if document.entries.len() >= limits.max_entries
            || document.retained_name_bytes.saturating_add(name.len())
                > limits.max_retained_name_bytes
        {
            document.entries_omitted = document.entries_omitted.saturating_add(1);
            document.limit("entry_metadata_limit");
            break;
        }
        let kind = classify_entry(&name, section);
        let section_zero_range = if section == 0 {
            let available = input_len.saturating_sub(content_offset);
            if offset > available {
                None
            } else {
                let remaining = available - offset;
                if declared_size > remaining {
                    document.error("section_zero_range_invalid");
                }
                if declared_size > remaining && kind != ChmEntryKind::File {
                    None
                } else {
                    let start = content_offset + offset;
                    Some(start..start + declared_size.min(remaining))
                }
            }
        } else {
            None
        };
        if section == 0 && section_zero_range.is_none() {
            document.error("section_zero_range_invalid");
        }
        let index = document.entries.len();
        document.retained_name_bytes = document.retained_name_bytes.saturating_add(name.len());
        document.entries.push(ChmEntry {
            index,
            name,
            name_is_lossy,
            name_is_truncated,
            section,
            offset,
            declared_size,
            section_zero_range,
            kind,
        });
    }
}

fn classify_entry(name: &str, section: u64) -> ChmEntryKind {
    let stream_name = name.strip_prefix('/').unwrap_or(name);
    if stream_name.starts_with("::") || stream_name.starts_with('#') || stream_name.starts_with('$')
    {
        ChmEntryKind::Internal
    } else if name.ends_with('/') {
        ChmEntryKind::Directory
    } else if section > 1 {
        ChmEntryKind::UnsupportedSection
    } else {
        ChmEntryKind::File
    }
}

/// Validate PMGI framing without following its index links.
///
/// PMGL is walked monotonically above, so following PMGI links cannot recover
/// more entries and would introduce avoidable cycle handling. The quickref
/// region is still structural container data and must remain inside the chunk.
fn parse_pmgi_chunk(chunk: &[u8], document: &mut ChmDocument) {
    const PMGI_HEADER_SIZE: usize = 0x08;
    let Some(quickref_size) = le_u32(chunk, 4).and_then(|value| usize::try_from(value).ok()) else {
        document.error("pmgi_quickref_malformed");
        return;
    };
    // PMGI reserves the trailing quickref region for an implementation-defined
    // index. Its free padding is not required to be a sequence of `u16`
    // values, so an odd-sized region is valid as long as it stays in-chunk.
    if quickref_size < 2 || quickref_size > chunk.len().saturating_sub(PMGI_HEADER_SIZE) {
        document.error("pmgi_quickref_invalid");
    }
}

fn parse_compression(
    input: &(impl ArchiveInput + ?Sized),
    document: &mut ChmDocument,
    max_reset_table_bytes: usize,
) -> ChmCompression {
    let mut compression = ChmCompression::default();
    if document.content_offset.is_none() {
        return compression;
    }
    let (content, duplicate_content) = unique_dataspace_entry(&document.entries, CONTENT_NAME);
    let (control, duplicate_control) = unique_dataspace_entry(&document.entries, CONTROL_NAME);
    let (reset, duplicate_reset) = unique_dataspace_entry(&document.entries, RESET_TABLE_NAME);
    let (span, duplicate_span) = unique_dataspace_entry(&document.entries, SPAN_INFO_NAME);
    compression
        .records
        .record(ChmDataSpaceRecords::CONTENT, content.is_some());
    compression
        .records
        .record(ChmDataSpaceRecords::CONTROL, control.is_some());
    compression
        .records
        .record(ChmDataSpaceRecords::RESET_TABLE, reset.is_some());
    compression
        .records
        .record(ChmDataSpaceRecords::SPAN_INFO, span.is_some());
    for (duplicate, diagnostic) in [
        (duplicate_content, "compressed_content_duplicate"),
        (duplicate_control, "control_data_duplicate"),
        (duplicate_reset, "reset_table_duplicate"),
        (duplicate_span, "span_info_duplicate"),
    ] {
        if duplicate {
            document.error(diagnostic);
        }
    }
    if duplicate_content || duplicate_control || duplicate_reset || duplicate_span {
        return compression;
    }
    let mut invalid_section = false;
    for (entry, diagnostic) in [
        (content.as_ref(), "compressed_content_section_invalid"),
        (control.as_ref(), "control_data_section_invalid"),
        (reset.as_ref(), "reset_table_section_invalid"),
        (span.as_ref(), "span_info_section_invalid"),
    ] {
        if entry.is_some_and(|entry| entry.section != 0) {
            document.error(diagnostic);
            invalid_section = true;
        }
    }
    if invalid_section {
        return compression;
    }
    compression.content_range = content.and_then(|entry| entry.section_zero_range);
    let Some(control) = control else {
        return compression;
    };
    let Some(control) = parse_control_data(input, &control, document) else {
        return compression;
    };
    compression.reset_interval = Some(control.reset_interval);
    compression.window_bits = Some(control.window_bits);
    let Some(reset) = reset else {
        if let (Some(span), Some(content_range), false) = (
            span,
            compression.content_range.clone(),
            document.limit_reached,
        ) {
            let Some(uncompressed_size) = parse_span_info(input, &span, document) else {
                return compression;
            };
            if uncompressed_size != 0 && content_range.is_empty() {
                document.error("span_info_content_empty");
                return compression;
            }
            compression.uncompressed_size = Some(uncompressed_size);
            compression.span = Some(ChmLzxSpan {
                content_range,
                window_bits: control.window_bits,
                reset_interval: control.reset_interval,
                uncompressed_size,
            });
        }
        return compression;
    };
    let Some(reset) = parse_reset_table(input, &reset, max_reset_table_bytes, document) else {
        return compression;
    };
    compression.frame_offsets = reset.frame_offsets;
    compression.frame_offsets_omitted = reset.frame_offsets_omitted;
    compression.uncompressed_size = Some(reset.uncompressed_size);
    let expected_frames = reset.uncompressed_size.div_ceil(LZX_FRAME_SIZE);
    let frame_count_covers_stream = usize::try_from(expected_frames)
        .is_ok_and(|expected| compression.frame_offsets.len() >= expected);
    if !frame_count_covers_stream {
        document.error("reset_table_frame_count_invalid");
    }
    let lengths_plausible = reset.uncompressed_size == 0 || reset.compressed_size != 0;
    if !lengths_plausible {
        document.error("reset_table_compressed_size_invalid");
    }
    let compressed_range = if lengths_plausible {
        compression.content_range.as_ref().and_then(|range| {
            range
                .start
                .checked_add(reset.compressed_size)
                .filter(|end| *end <= range.end)
                .map(|end| range.start..end)
        })
    } else {
        None
    };
    if lengths_plausible && compression.content_range.is_some() && compressed_range.is_none() {
        document.error("reset_table_compressed_size_out_of_range");
    }
    let offsets_fit_content = compressed_range.as_ref().is_some_and(|range| {
        compression
            .frame_offsets
            .last()
            .is_none_or(|offset| *offset <= range.end.saturating_sub(range.start))
    });
    if !offsets_fit_content {
        document.error("reset_table_offset_out_of_range");
    }
    let required_frame_ranges_valid = compressed_range.as_ref().is_some_and(|range| {
        usize::try_from(expected_frames).is_ok_and(|required_frames| {
            let compressed_len = range.end.saturating_sub(range.start);
            frame_count_covers_stream
                && (0..required_frames).all(|index| {
                    let start = compression.frame_offsets[index];
                    let end = compression
                        .frame_offsets
                        .get(index.saturating_add(1))
                        .copied()
                        .unwrap_or(compressed_len);
                    start < end && end <= compressed_len
                })
        })
    });
    if frame_count_covers_stream && offsets_fit_content && !required_frame_ranges_valid {
        document.error("reset_table_frame_range_invalid");
    }
    if let (Some(content_range), Some(window_bits), Some(reset_interval), true) = (
        compressed_range,
        compression.window_bits,
        compression.reset_interval,
        !compression.frame_offsets.is_empty()
            && compression.frame_offsets_omitted == 0
            && frame_count_covers_stream
            && offsets_fit_content
            && required_frame_ranges_valid,
    ) {
        let frames_per_reset = reset_interval / LZX_FRAME_SIZE;
        if frames_per_reset != 0 {
            compression.layout = Some(ChmLzxLayout {
                content_range,
                window_bits,
                uncompressed_size: reset.uncompressed_size,
                frames_per_reset,
                frame_offsets: compression.frame_offsets.clone(),
            });
        }
    }
    compression
}

fn parse_span_info(
    input: &(impl ArchiveInput + ?Sized),
    span: &ChmEntry,
    document: &mut ChmDocument,
) -> Option<u64> {
    let Some(range) = span.section_zero_range.as_ref() else {
        document.error("span_info_range_invalid");
        return None;
    };
    if range.end - range.start != 8 {
        document.error("span_info_size_invalid");
        return None;
    }
    let bytes = read_exact(input, range.start, 8, document, "span_info_truncated")?;
    let length = le_u64(&bytes, 0)?;
    if i64::try_from(length).is_err() {
        document.error("span_info_length_invalid");
        return None;
    }
    Some(length)
}

fn unique_dataspace_entry(entries: &[ChmEntry], name: &str) -> (Option<ChmEntry>, bool) {
    let mut matching = entries
        .iter()
        .filter(|entry| entry.name.strip_prefix('/').unwrap_or(&entry.name) == name);
    let first = matching.next().cloned();
    (first, matching.next().is_some())
}

struct LzxControlData {
    reset_interval: u64,
    window_bits: u8,
}

fn parse_control_data(
    input: &(impl ArchiveInput + ?Sized),
    entry: &ChmEntry,
    document: &mut ChmDocument,
) -> Option<LzxControlData> {
    let Some(range) = entry.section_zero_range.as_ref() else {
        document.error("control_data_range_invalid");
        return None;
    };
    let range_len = range.end.saturating_sub(range.start);
    if range_len != CONTROL_DATA_V1_SIZE as u64 && range_len != CONTROL_DATA_V2_SIZE as u64 {
        document.error("control_data_size_invalid");
        return None;
    }
    let Ok(control_len) = usize::try_from(range_len) else {
        document.error("control_data_size_invalid");
        return None;
    };
    let Ok(control) = input.read_exact_at(range.start, control_len) else {
        document.truncated = true;
        document.error("control_data_truncated");
        return None;
    };
    // The independently generated Free Pascal CHM fixture counts DWORDs
    // following the size field. Preserve the byte-count form as well.
    let size_field = le_u32(&control, 0).map(u64::from);
    if size_field != Some(range_len) && size_field.map(|size| (size + 1) * 4) != Some(range_len) {
        document.error("control_data_size_invalid");
        return None;
    }
    if control.get(4..8) != Some(b"LZXC") {
        document.error("control_data_identity_invalid");
        return None;
    }
    let Some(version) = le_u32(&control, 8) else {
        document.error("control_data_malformed");
        return None;
    };
    let (reset_interval, window_size) = match (version, control_len) {
        (1, CONTROL_DATA_V1_SIZE) => (
            le_u32(&control, 12).map(u64::from),
            le_u32(&control, 16).map(u64::from),
        ),
        (2, CONTROL_DATA_V2_SIZE) => (
            le_u32(&control, 12).map(|value| u64::from(value).saturating_mul(LZX_FRAME_SIZE)),
            le_u32(&control, 16).map(|value| u64::from(value).saturating_mul(LZX_FRAME_SIZE)),
        ),
        (1 | 2, _) => {
            document.error("control_data_size_invalid");
            return None;
        }
        _ => {
            document.error("control_data_version_unsupported");
            return None;
        }
    };
    let reset_interval =
        reset_interval.filter(|value| *value != 0 && value.is_multiple_of(LZX_FRAME_SIZE));
    let window_bits = window_size.and_then(window_bits);
    let (Some(reset_interval), Some(window_bits)) = (reset_interval, window_bits) else {
        document.error("control_data_parameters_invalid");
        return None;
    };
    Some(LzxControlData {
        reset_interval,
        window_bits,
    })
}

struct LzxResetTable {
    uncompressed_size: u64,
    compressed_size: u64,
    frame_offsets: Vec<u64>,
    frame_offsets_omitted: usize,
}

fn parse_reset_table(
    input: &(impl ArchiveInput + ?Sized),
    entry: &ChmEntry,
    max_reset_table_bytes: usize,
    document: &mut ChmDocument,
) -> Option<LzxResetTable> {
    let Some(range) = entry.section_zero_range.as_ref() else {
        document.error("reset_table_range_invalid");
        return None;
    };
    let range_len = range.end.saturating_sub(range.start);
    if range_len < RESET_TABLE_HEADER_SIZE as u64 {
        document.error("reset_table_size_invalid");
        return None;
    }
    if range_len > max_reset_table_bytes as u64 {
        document.limit("reset_table_limit");
        return None;
    }
    let Ok(table_length) = usize::try_from(range_len) else {
        document.limit("reset_table_limit");
        return None;
    };
    let Ok(table) = input.read_exact_at(range.start, table_length) else {
        document.truncated = true;
        document.error("reset_table_truncated");
        return None;
    };
    let (
        Some(entry_count),
        Some(entry_size),
        Some(table_offset),
        Some(uncompressed_size),
        Some(compressed_size),
        Some(block_length),
    ) = (
        le_u32(&table, 4),
        le_u32(&table, 8),
        le_u32(&table, 12),
        le_u64(&table, 16),
        le_u64(&table, 24),
        le_u64(&table, 32),
    )
    else {
        document.error("reset_table_header_malformed");
        return None;
    };
    if block_length != LZX_FRAME_SIZE || !matches!(entry_size, 4 | 8) {
        document.error("reset_table_parameters_invalid");
        return None;
    }
    let Ok(entry_size) = usize::try_from(entry_size) else {
        document.error("reset_table_parameters_invalid");
        return None;
    };
    let Ok(table_offset) = usize::try_from(table_offset) else {
        document.error("reset_table_offset_invalid");
        return None;
    };
    if table_offset < RESET_TABLE_HEADER_SIZE {
        document.error("reset_table_offset_invalid");
        return None;
    }
    let Ok(entry_count) = usize::try_from(entry_count) else {
        document.limit("reset_table_entry_limit");
        return None;
    };
    let available = table.len().saturating_sub(table_offset) / entry_size;
    if entry_count > available {
        document.error("reset_table_entries_truncated");
        return None;
    }
    let retained = entry_count.min(available).min(MAX_DIRECTORY_CHUNKS);
    if retained != entry_count {
        document.limit("reset_table_entry_limit");
    }
    let mut frame_offsets = Vec::with_capacity(retained);
    for index in 0..retained {
        let offset = table_offset.saturating_add(index.saturating_mul(entry_size));
        let value = match entry_size {
            4 => le_u32(&table, offset).map(u64::from),
            8 => le_u64(&table, offset),
            _ => None,
        };
        let Some(value) = value else {
            document.error("reset_table_entry_malformed");
            return None;
        };
        if index == 0 && value != 0 {
            document.error("reset_table_first_offset_invalid");
            return None;
        }
        if frame_offsets
            .last()
            .is_some_and(|previous| value < *previous)
        {
            document.error("reset_table_offsets_not_monotonic");
            return None;
        }
        frame_offsets.push(value);
    }
    Some(LzxResetTable {
        uncompressed_size,
        compressed_size,
        frame_offsets,
        frame_offsets_omitted: entry_count.saturating_sub(retained),
    })
}

fn decode_name(bytes: &[u8], limit: usize, document: &mut ChmDocument) -> (String, bool, bool) {
    let truncated = bytes.len() > limit;
    let retained = if truncated {
        document.limit("chm_path_limit");
        &bytes[..limit]
    } else {
        bytes
    };
    let lossy = std::str::from_utf8(retained).is_err();
    (
        String::from_utf8_lossy(retained).into_owned(),
        lossy,
        truncated,
    )
}

fn read_exact(
    input: &(impl ArchiveInput + ?Sized),
    offset: u64,
    length: usize,
    document: &mut ChmDocument,
    error: &'static str,
) -> Option<Vec<u8>> {
    if let Ok(value) = input.read_exact_at(offset, length) {
        Some(value)
    } else {
        document.truncated = true;
        document.error(error);
        None
    }
}

fn effective_end(input: &(impl ArchiveInput + ?Sized), document: &ChmDocument) -> u64 {
    document
        .declared_size
        .unwrap_or_else(|| input.len())
        .min(input.len())
}

fn read_cword(bytes: &[u8], cursor: &mut usize, end: usize) -> Option<u64> {
    let mut value = 0u64;
    for _ in 0..10 {
        if *cursor >= end {
            return None;
        }
        let byte = *bytes.get(*cursor)?;
        *cursor = cursor.saturating_add(1);
        if value > (u64::MAX >> 7) {
            return None;
        }
        value = (value << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    bytes
        .get(offset..offset.checked_add(4)?)?
        .try_into()
        .ok()
        .map(u32::from_le_bytes)
}

fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    bytes
        .get(offset..offset.checked_add(8)?)?
        .try_into()
        .ok()
        .map(u64::from_le_bytes)
}

fn window_bits(size: u64) -> Option<u8> {
    match size {
        0x0000_8000 => Some(15),
        0x0001_0000 => Some(16),
        0x0002_0000 => Some(17),
        0x0004_0000 => Some(18),
        0x0008_0000 => Some(19),
        0x0010_0000 => Some(20),
        0x0020_0000 => Some(21),
        _ => None,
    }
}

impl ChmDocument {
    fn error(&mut self, code: &'static str) {
        self.malformed = true;
        if self.diagnostics.len() < MAX_DIAGNOSTICS {
            self.diagnostics.push(code);
        } else {
            self.diagnostics_omitted = self.diagnostics_omitted.saturating_add(1);
        }
    }

    fn limit(&mut self, code: &'static str) {
        self.limit_reached = true;
        if self.diagnostics.contains(&code) {
            return;
        }
        if self.diagnostics.len() < MAX_DIAGNOSTICS {
            self.diagnostics.push(code);
        } else {
            self.diagnostics_omitted = self.diagnostics_omitted.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cword(value: u64) -> Vec<u8> {
        let mut groups = vec![u8::try_from(value & 0x7f).unwrap()];
        let mut value = value >> 7;
        while value != 0 {
            groups.push(u8::try_from(value & 0x7f).unwrap() | 0x80);
            value >>= 7;
        }
        groups.reverse();
        let prefix_len = groups.len().saturating_sub(1);
        for byte in &mut groups[..prefix_len] {
            *byte |= 0x80;
        }
        groups
    }

    fn fixture() -> Vec<u8> {
        let header_zero = 0x80u64;
        let directory = 0xa0u64;
        let content = 0x1100u64;
        let size = 0x1115usize;
        let mut bytes = vec![0u8; size];
        bytes[..4].copy_from_slice(CHM_MAGIC);
        bytes[4..8].copy_from_slice(&3u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&0x60u32.to_le_bytes());
        bytes[0x38..0x40].copy_from_slice(&header_zero.to_le_bytes());
        bytes[0x40..0x48].copy_from_slice(&HEADER_SECTION_ZERO_LENGTH.to_le_bytes());
        bytes[0x48..0x50].copy_from_slice(&directory.to_le_bytes());
        bytes[0x50..0x58].copy_from_slice(&(content - directory).to_le_bytes());
        bytes[0x58..0x60].copy_from_slice(&content.to_le_bytes());
        bytes[0x88..0x90].copy_from_slice(&(size as u64).to_le_bytes());
        bytes[0xa0..0xa4].copy_from_slice(b"ITSP");
        bytes[0xa4..0xa8].copy_from_slice(&ITSP_VERSION.to_le_bytes());
        bytes[0xa8..0xac].copy_from_slice(&ITSP_HEADER_LENGTH.to_le_bytes());
        bytes[0xb0..0xb4].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[0xcc..0xd0].copy_from_slice(&1u32.to_le_bytes());
        bytes[0xc0..0xc4].copy_from_slice(&0u32.to_le_bytes());
        bytes[0xc4..0xc8].copy_from_slice(&0u32.to_le_bytes());
        bytes[0xa0 + ITSP_HEADER_SIZE..0xa0 + ITSP_HEADER_SIZE + 4].copy_from_slice(b"PMGL");
        let chunk = 0xa0 + ITSP_HEADER_SIZE;
        bytes[chunk + 4..chunk + 8].copy_from_slice(&8u32.to_le_bytes());
        let mut entry = Vec::new();
        entry.extend(cword(8));
        entry.extend(b"test.txt");
        entry.extend(cword(0));
        entry.extend(cword(0));
        entry.extend(cword(5));
        bytes[chunk + PMGL_HEADER_SIZE..chunk + PMGL_HEADER_SIZE + entry.len()]
            .copy_from_slice(&entry);
        bytes[chunk + 0x1000 - 2..chunk + 0x1000].copy_from_slice(&1u16.to_le_bytes());
        let content = usize::try_from(content).expect("fixture content offset fits usize");
        bytes[content..content + 5].copy_from_slice(b"hello");
        bytes
    }

    fn two_pmgl_fixture() -> Vec<u8> {
        let original = fixture();
        let directory = 0xa0usize;
        let directory_start = directory + ITSP_HEADER_SIZE;
        let chunk_size = 0x1000usize;
        let content = 0x2100usize;
        let size = content + 0x15;
        let mut bytes = vec![0u8; size];
        bytes[..directory_start].copy_from_slice(&original[..directory_start]);
        bytes[directory_start..directory_start + chunk_size]
            .copy_from_slice(&original[directory_start..directory_start + chunk_size]);
        bytes[directory_start + chunk_size..directory_start + 2 * chunk_size]
            .copy_from_slice(&original[directory_start..directory_start + chunk_size]);
        bytes[0x50..0x58].copy_from_slice(&((content - directory) as u64).to_le_bytes());
        bytes[0x58..0x60].copy_from_slice(&(content as u64).to_le_bytes());
        bytes[0x88..0x90].copy_from_slice(&(size as u64).to_le_bytes());
        bytes[0xcc..0xd0].copy_from_slice(&2u32.to_le_bytes());
        bytes[content..content + 5].copy_from_slice(b"hello");
        bytes
    }

    fn compression_document() -> ChmDocument {
        let system_entry = |index: usize, name: &str, range: Range<u64>| ChmEntry {
            index,
            name: name.to_owned(),
            name_is_lossy: false,
            name_is_truncated: false,
            section: 0,
            offset: range.start,
            declared_size: range.end.saturating_sub(range.start),
            section_zero_range: Some(range),
            kind: ChmEntryKind::Internal,
        };
        ChmDocument {
            content_offset: Some(0),
            entries: vec![
                system_entry(0, CONTENT_NAME, 0..64),
                system_entry(1, CONTROL_NAME, 64..92),
                system_entry(2, RESET_TABLE_NAME, 92..136),
            ],
            ..ChmDocument::default()
        }
    }

    fn compression_bytes() -> Vec<u8> {
        let mut bytes = vec![0u8; 136];
        bytes[64..68].copy_from_slice(
            &u32::try_from(CONTROL_DATA_V2_SIZE)
                .expect("ControlData v2 size fits its length word")
                .to_le_bytes(),
        );
        bytes[68..72].copy_from_slice(b"LZXC");
        bytes[72..76].copy_from_slice(&2u32.to_le_bytes());
        bytes[76..80].copy_from_slice(&1u32.to_le_bytes());
        bytes[80..84].copy_from_slice(&1u32.to_le_bytes());
        bytes[96..100].copy_from_slice(&1u32.to_le_bytes());
        bytes[100..104].copy_from_slice(&4u32.to_le_bytes());
        bytes[104..108].copy_from_slice(&0x28u32.to_le_bytes());
        bytes[108..116].copy_from_slice(&3u64.to_le_bytes());
        bytes[116..124].copy_from_slice(&64u64.to_le_bytes());
        bytes[124..128].copy_from_slice(
            &u32::try_from(LZX_FRAME_SIZE)
                .expect("LZX frame size fits ResetTable field")
                .to_le_bytes(),
        );
        bytes
    }

    #[test]
    fn span_info_requires_an_exact_nonnegative_length_and_absent_reset_table() {
        let mut bytes = compression_bytes();
        bytes.extend_from_slice(&3u64.to_le_bytes());
        let mut document = compression_document();
        let mut span = document.entries[2].clone();
        span.index = 3;
        span.name = SPAN_INFO_NAME.to_owned();
        span.section_zero_range = Some(136..144);
        document.entries.push(span.clone());
        let indexed = parse_compression(&bytes, &mut document.clone(), MAX_RESET_TABLE_BYTES);
        assert_eq!(indexed.framing(), Some("reset_table"));
        bytes[100..104].fill(0);
        let broken = parse_compression(&bytes, &mut document.clone(), MAX_RESET_TABLE_BYTES);
        assert!(!broken.is_supported());

        document.entries.remove(2);
        let sequential = parse_compression(&bytes, &mut document.clone(), MAX_RESET_TABLE_BYTES);
        assert_eq!(sequential.framing(), Some("span_info"));
        assert_eq!(sequential.decodable_extent(), Some(3));
        bytes[143] = 0xff;
        let negative = parse_compression(&bytes, &mut document.clone(), MAX_RESET_TABLE_BYTES);
        assert!(!negative.is_supported());
        span.section_zero_range = Some(136..143);
        document.entries[2] = span;
        let short = parse_compression(&bytes, &mut document, MAX_RESET_TABLE_BYTES);
        assert!(!short.is_supported());
        assert!(document.diagnostics.contains(&"span_info_size_invalid"));
    }

    #[test]
    fn parses_uncompressed_entry() {
        let document = parse(fixture().as_slice()).unwrap();
        assert_eq!(document.entries.len(), 1, "{document:#?}");
        assert_eq!(document.entries[0].name, "test.txt");
        assert_eq!(document.entries[0].section_zero_range, Some(0x1100..0x1105));
    }

    #[test]
    fn version_two_directory_length_can_cover_only_the_header() {
        let mut bytes = fixture();
        bytes[4..8].copy_from_slice(&2u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&ITSF_V2_HEADER_SIZE.to_le_bytes());
        bytes[0x50..0x58].copy_from_slice(&(ITSP_HEADER_SIZE as u64).to_le_bytes());
        let content = 0xa0 + ITSP_HEADER_SIZE + 0x1000;
        bytes[content..content + 5].copy_from_slice(b"hello");

        let document = parse(bytes.as_slice()).unwrap();
        assert_eq!(document.content_offset, Some(content as u64));
        assert_eq!(document.entries.len(), 1);
        assert_eq!(
            document.entries[0].section_zero_range,
            Some(content as u64..content as u64 + 5)
        );
    }

    #[test]
    fn truncated_uncompressed_member_retains_available_prefix() {
        let mut bytes = fixture();
        let chunk = 0xa0 + ITSP_HEADER_SIZE;
        let size_byte = chunk + PMGL_HEADER_SIZE + 1 + 8 + 1 + 1;
        bytes[size_byte] = 127;

        let document = parse(bytes.as_slice()).unwrap();
        assert!(document.malformed);
        assert_eq!(document.entries[0].declared_size, 127);
        assert_eq!(document.entries[0].section_zero_range, Some(0x1100..0x1115));
    }

    #[test]
    fn declared_directory_section_bounds_chunk_enumeration() {
        let mut bytes = fixture();
        bytes[0xcc..0xd0].copy_from_slice(&2u32.to_le_bytes());

        let document = parse(bytes.as_slice()).expect("ITSF remains a CHM document");

        assert_eq!(document.directory_chunk_count, 1);
        assert_eq!(document.entries.len(), 1);
        assert!(document.malformed);
        assert!(document
            .diagnostics
            .contains(&"directory_chunks_out_of_range"));
    }

    #[test]
    fn directory_section_must_contain_the_itsp_header() {
        let mut bytes = fixture();
        bytes[0x50..0x58].copy_from_slice(&((ITSP_HEADER_SIZE as u64) - 1).to_le_bytes());

        let document = parse(bytes.as_slice()).expect("ITSF remains a CHM document");

        assert!(document.malformed);
        assert!(document
            .diagnostics
            .contains(&"directory_section_too_short"));
        assert_eq!(document.directory_chunk_count, 0);
    }

    #[test]
    fn content_section_cannot_overlap_the_declared_directory() {
        let mut bytes = fixture();
        bytes[0x58..0x60].copy_from_slice(&0x10ffu64.to_le_bytes());

        let document = parse(bytes.as_slice()).expect("ITSF remains a CHM document");

        assert!(document.malformed);
        assert!(document.diagnostics.contains(&"directory_content_overlap"));
        assert_eq!(document.directory_chunk_count, 0);
    }

    #[test]
    fn classifies_only_root_level_chm_namespace_streams_as_internal() {
        for name in ["/::DataSpace", "/#SYSTEM", "/#STRINGS", "/$FIftiMain"] {
            assert_eq!(classify_entry(name, 0), ChmEntryKind::Internal, "{name}");
        }
        for name in ["/index.html", "/directory/#topic.html", "/directory/$topic"] {
            assert_eq!(classify_entry(name, 0), ChmEntryKind::File, "{name}");
        }
    }

    #[test]
    fn rejects_wrong_identity() {
        assert_eq!(
            parse(b"nope".as_slice()).unwrap_err().reason(),
            "missing_chm_identity"
        );
    }

    #[test]
    fn recognized_truncated_headers_preserve_partial_metadata() {
        let bytes = fixture();
        for length in [CHM_MAGIC.len(), 8, ITSF_HEADER_SIZE - 1] {
            let document = parse(&bytes[..length]).expect("ITSF identity remains recognized");

            assert!(document.truncated, "length {length}");
            assert!(document.malformed, "length {length}");
            assert!(
                document.diagnostics.contains(&"itsf_header_truncated"),
                "length {length}"
            );
        }
    }

    #[test]
    fn rejects_unsupported_itsf_header_layouts_after_recognizing_identity() {
        for (version, header_length, diagnostic) in [
            (1u32, ITSF_V2_HEADER_SIZE, "itsf_version_unsupported"),
            (4u32, ITSF_V3_HEADER_SIZE, "itsf_version_unsupported"),
            (2u32, ITSF_V3_HEADER_SIZE, "itsf_header_length_invalid"),
            (3u32, ITSF_V2_HEADER_SIZE, "itsf_header_length_invalid"),
        ] {
            let mut bytes = fixture();
            bytes[4..8].copy_from_slice(&version.to_le_bytes());
            bytes[8..12].copy_from_slice(&header_length.to_le_bytes());

            let document = parse(bytes.as_slice()).expect("ITSF identity remains recognized");

            assert!(document.malformed, "version {version}");
            assert!(
                document.diagnostics.contains(&diagnostic),
                "version {version}"
            );
            assert!(document.entries.is_empty(), "version {version}");
        }
    }

    #[test]
    fn rejects_unsupported_itsp_header_layouts_before_parsing_chunks() {
        for (offset, value, diagnostic) in [
            (0xa4usize, 0u32, "itsp_version_unsupported"),
            (0xa4, 2, "itsp_version_unsupported"),
            (0xa8, 0, "itsp_header_length_invalid"),
            (0xa8, ITSP_HEADER_LENGTH + 4, "itsp_header_length_invalid"),
        ] {
            let mut bytes = fixture();
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());

            let document = parse(bytes.as_slice()).expect("ITSF identity remains recognized");

            assert!(document.malformed, "offset {offset:#x}, value {value}");
            assert!(
                document.diagnostics.contains(&diagnostic),
                "offset {offset:#x}, value {value}"
            );
            assert_eq!(document.directory_chunk_count, 0);
            assert!(document.entries.is_empty());
        }
    }

    #[test]
    fn rejects_invalid_header_section_zero_lengths_before_reading_the_layout() {
        for length in [
            0u64,
            HEADER_SECTION_ZERO_LENGTH - 1,
            HEADER_SECTION_ZERO_LENGTH + 1,
        ] {
            let mut bytes = fixture();
            bytes[0x40..0x48].copy_from_slice(&length.to_le_bytes());

            let document = parse(bytes.as_slice()).expect("ITSF identity remains recognized");

            assert!(document.malformed, "length {length}");
            assert!(
                document
                    .diagnostics
                    .contains(&"header_section_zero_length_invalid"),
                "length {length}"
            );
            assert_eq!(document.declared_size, None);
            assert!(document.entries.is_empty());
        }
    }

    #[test]
    fn rejects_invalid_header_section_zero_ranges_before_reading_the_layout() {
        for (offset, diagnostic, truncated) in [
            (u64::MAX, "header_section_zero_range_invalid", false),
            (
                u64::try_from(fixture().len()).expect("fixture length fits u64"),
                "header_section_zero_truncated",
                true,
            ),
        ] {
            let mut bytes = fixture();
            bytes[0x38..0x40].copy_from_slice(&offset.to_le_bytes());

            let document = parse(bytes.as_slice()).expect("ITSF identity remains recognized");

            assert!(document.malformed, "offset {offset}");
            assert_eq!(document.truncated, truncated, "offset {offset}");
            assert!(
                document.diagnostics.contains(&diagnostic),
                "offset {offset}"
            );
            assert_eq!(document.declared_size, None);
            assert!(document.entries.is_empty());
        }
    }

    #[test]
    fn required_header_and_directory_regions_must_not_overlap() {
        let mut overlapping_itsf = fixture();
        overlapping_itsf[0x38..0x40].copy_from_slice(&0x10u64.to_le_bytes());
        let document =
            parse(overlapping_itsf.as_slice()).expect("ITSF identity remains recognized");
        assert!(document.malformed);
        assert!(document
            .diagnostics
            .contains(&"header_section_zero_overlaps_itsf_header"));
        assert_eq!(document.declared_size, None);
        assert!(document.entries.is_empty());

        let mut overlapping_directory = fixture();
        overlapping_directory[0x48..0x50].copy_from_slice(&0x90u64.to_le_bytes());
        let document =
            parse(overlapping_directory.as_slice()).expect("ITSF identity remains recognized");
        assert!(document.malformed);
        assert!(document
            .diagnostics
            .contains(&"directory_section_overlaps_required_headers"));
        assert_eq!(document.declared_size, None);
        assert!(document.entries.is_empty());
    }

    #[test]
    fn rejects_declared_size_before_required_header_sections() {
        for declared_size in [ITSF_V3_HEADER_SIZE - 1, 0x97] {
            let mut bytes = fixture();
            bytes[0x88..0x90].copy_from_slice(&u64::from(declared_size).to_le_bytes());

            let document = parse(bytes.as_slice()).expect("ITSF identity remains recognized");

            assert!(document.malformed, "declared size {declared_size:#x}");
            assert!(!document.truncated, "declared size {declared_size:#x}");
            assert!(
                document
                    .diagnostics
                    .contains(&"declared_file_size_before_required_headers"),
                "declared size {declared_size:#x}"
            );
            assert_eq!(document.overlay_offset, None);
            assert_eq!(document.overlay_size, 0);
            assert!(document.entries.is_empty());
        }
    }

    #[test]
    fn version_two_uses_its_shorter_section_table() {
        let mut bytes = fixture();
        bytes[4..8].copy_from_slice(&2u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&ITSF_V2_HEADER_SIZE.to_le_bytes());
        bytes[0x58..0x60].fill(0xff);

        let document = parse(bytes.as_slice()).expect("supported ITSF v2 document");

        assert!(!document.malformed, "{document:#?}");
        assert_eq!(
            document.content_offset,
            Some(0xa0 + ITSP_HEADER_SIZE as u64 + 0x1000)
        );
        assert_eq!(document.entries.len(), 1);
    }

    #[test]
    fn preserves_partial_facts_after_a_truncated_directory() {
        let mut bytes = fixture();
        bytes.truncate(0xa0 + ITSP_HEADER_SIZE + 8);

        let document = parse(bytes.as_slice()).expect("ITSF remains a CHM document");

        assert!(document.truncated);
        assert!(document.malformed);
        assert!(!document.diagnostics.is_empty());
    }

    #[test]
    fn pmgl_name_cannot_extend_into_quickref_region() {
        let mut bytes = fixture();
        let chunk = 0xa0 + ITSP_HEADER_SIZE;
        bytes[chunk + 4..chunk + 8].copy_from_slice(&0xfe8u32.to_le_bytes());

        let document = parse(bytes.as_slice()).expect("CHM header remains parseable");

        assert!(document.truncated);
        assert!(document.diagnostics.contains(&"pmgl_name_truncated"));
        assert!(document.entries.is_empty());
    }

    #[test]
    fn directory_chunk_limit_is_explicit() {
        let document = parse_with_limits(
            fixture().as_slice(),
            ChmParseLimits {
                max_directory_chunks: 0,
                ..ChmParseLimits::default()
            },
        )
        .expect("bounded directory still parses header");

        assert!(document.limit_reached);
        assert!(!document.malformed);
        assert!(document.diagnostics.contains(&"directory_chunk_limit"));
        assert!(document.entries.is_empty());
    }

    #[test]
    fn directory_byte_budget_limits_parser_work() {
        let document = parse_with_limits(
            fixture().as_slice(),
            ChmParseLimits {
                max_directory_bytes: 0x0fff,
                ..ChmParseLimits::default()
            },
        )
        .expect("bounded directory still parses header");

        assert!(document.limit_reached);
        assert!(document.diagnostics.contains(&"directory_chunk_limit"));
        assert!(document.entries.is_empty());
    }

    #[test]
    fn parses_pmgl_chunks_only_within_the_declared_leaf_range() {
        let mut bytes = two_pmgl_fixture();
        bytes[0xc0..0xc4].copy_from_slice(&1u32.to_le_bytes());
        bytes[0xc4..0xc8].copy_from_slice(&1u32.to_le_bytes());

        let document = parse(bytes.as_slice()).expect("supported CHM fixture");

        assert!(document.malformed);
        assert!(document
            .diagnostics
            .contains(&"pmgl_chunk_outside_declared_range"));
        assert_eq!(document.pmgl_chunk_count, 1);
        assert_eq!(document.entries.len(), 1);
        assert_eq!(document.entries[0].section_zero_range, Some(0x2100..0x2105));
    }

    #[test]
    fn paired_no_leaf_sentinels_describe_a_valid_empty_directory() {
        let mut bytes = fixture();
        let directory = 0xa0u64;
        let content = directory + ITSP_HEADER_SIZE as u64;
        bytes[0x50..0x58].copy_from_slice(&(content - directory).to_le_bytes());
        bytes[0x58..0x60].copy_from_slice(&content.to_le_bytes());
        bytes[0xc0..0xc4].copy_from_slice(&u32::MAX.to_le_bytes());
        bytes[0xc4..0xc8].copy_from_slice(&u32::MAX.to_le_bytes());
        bytes[0xcc..0xd0].copy_from_slice(&0u32.to_le_bytes());

        let document = parse(bytes.as_slice()).expect("empty CHM directory");

        assert!(!document.malformed, "{document:#?}");
        assert_eq!(document.directory_chunk_count, 0);
        assert_eq!(document.pmgl_chunk_count, 0);
        assert!(document.entries.is_empty());
    }

    #[test]
    fn mixed_no_leaf_sentinel_and_index_is_invalid() {
        for (first, last) in [(u32::MAX, 0), (0, u32::MAX)] {
            let mut bytes = fixture();
            bytes[0xc0..0xc4].copy_from_slice(&first.to_le_bytes());
            bytes[0xc4..0xc8].copy_from_slice(&last.to_le_bytes());

            let document = parse(bytes.as_slice()).expect("ITSF identity remains recognized");

            assert!(document.malformed);
            assert!(document.diagnostics.contains(&"pmgl_range_invalid"));
            assert!(document.entries.is_empty());
        }
    }

    #[test]
    fn requires_pmgl_signatures_inside_the_declared_leaf_range() {
        let mut bytes = fixture();
        let chunk = 0xa0 + ITSP_HEADER_SIZE;
        bytes[chunk..chunk + 4].copy_from_slice(b"PMGI");

        let document = parse(bytes.as_slice()).expect("supported CHM fixture");

        assert!(document.malformed);
        assert!(document
            .diagnostics
            .contains(&"declared_pmgl_chunk_missing"));
        assert_eq!(document.pmgl_chunk_count, 0);
        assert_eq!(document.pmgi_chunk_count, 0);
        assert!(document.entries.is_empty());
    }

    #[test]
    fn path_retention_cap_is_not_malformed() {
        let document = parse_with_limits(
            fixture().as_slice(),
            ChmParseLimits {
                max_path_bytes: 4,
                ..ChmParseLimits::default()
            },
        )
        .expect("bounded directory still parses header");

        assert!(document.limit_reached);
        assert!(!document.malformed);
        assert!(document.diagnostics.contains(&"chm_path_limit"));
        assert_eq!(document.entries[0].name, "test");
        assert!(document.entries[0].name_is_truncated);
    }

    #[test]
    fn malformed_pmgi_quickref_marks_the_document_incomplete() {
        let mut bytes = two_pmgl_fixture();
        bytes[0xc0..0xc4].copy_from_slice(&1u32.to_le_bytes());
        bytes[0xc4..0xc8].copy_from_slice(&1u32.to_le_bytes());
        let chunk = 0xa0 + ITSP_HEADER_SIZE;
        bytes[chunk..chunk + 4].copy_from_slice(b"PMGI");
        bytes[chunk + 4..chunk + 8].copy_from_slice(&1u32.to_le_bytes());

        let document = parse(bytes.as_slice()).expect("ITSF remains a CHM document");

        assert_eq!(document.pmgi_chunk_count, 1);
        assert!(document.malformed);
        assert!(document.diagnostics.contains(&"pmgi_quickref_invalid"));
    }

    #[test]
    fn odd_sized_pmgi_quickref_padding_is_valid() {
        let mut bytes = two_pmgl_fixture();
        bytes[0xc0..0xc4].copy_from_slice(&1u32.to_le_bytes());
        bytes[0xc4..0xc8].copy_from_slice(&1u32.to_le_bytes());
        let chunk = 0xa0 + ITSP_HEADER_SIZE;
        bytes[chunk..chunk + 4].copy_from_slice(b"PMGI");
        bytes[chunk + 4..chunk + 8].copy_from_slice(&3u32.to_le_bytes());

        let document = parse(bytes.as_slice()).expect("ITSF remains a CHM document");

        assert_eq!(document.pmgi_chunk_count, 1);
        assert!(!document.malformed, "{document:#?}");
        assert!(!document.diagnostics.contains(&"pmgi_quickref_invalid"));
    }

    #[test]
    fn sparse_pmgi_records_begin_after_the_eight_byte_header() {
        let mut chunk = vec![0u8; 16];
        chunk[..4].copy_from_slice(b"PMGI");
        chunk[4..8].copy_from_slice(&5u32.to_le_bytes());
        let mut document = ChmDocument::default();

        parse_pmgi_chunk(&chunk, &mut document);

        assert!(!document.malformed, "{document:#?}");
        assert!(!document.diagnostics.contains(&"pmgi_quickref_invalid"));
    }

    #[test]
    fn malformed_control_data_is_not_silently_downgraded_to_unsupported() {
        let mut document = compression_document();
        let mut bytes = compression_bytes();
        bytes[68..72].copy_from_slice(b"bad!");

        let compression = parse_compression(bytes.as_slice(), &mut document, 1024);

        assert!(!compression.is_supported());
        assert!(document.malformed);
        assert!(document
            .diagnostics
            .contains(&"control_data_identity_invalid"));
    }

    #[test]
    fn duplicate_dataspace_records_disable_compressed_extraction() {
        for (name, diagnostic) in [
            (CONTENT_NAME, "compressed_content_duplicate"),
            (CONTROL_NAME, "control_data_duplicate"),
            (RESET_TABLE_NAME, "reset_table_duplicate"),
            (SPAN_INFO_NAME, "span_info_duplicate"),
        ] {
            let mut document = compression_document();
            let template = document
                .entries
                .iter()
                .find(|entry| entry.name == name)
                .cloned()
                .unwrap_or_else(|| {
                    let mut entry = document.entries[0].clone();
                    entry.index = document.entries.len();
                    entry.name = name.to_owned();
                    document.entries.push(entry.clone());
                    entry
                });
            let mut duplicate = template;
            duplicate.index = document.entries.len();
            duplicate.name = format!("/{name}");
            document.entries.push(duplicate);

            let compression = parse_compression(
                compression_bytes().as_slice(),
                &mut document,
                MAX_RESET_TABLE_BYTES,
            );

            assert!(!compression.is_supported(), "duplicate {name}");
            assert!(document.malformed, "duplicate {name}");
            assert!(
                document.diagnostics.contains(&diagnostic),
                "duplicate {name}"
            );
        }
    }

    #[test]
    fn reserved_dataspace_records_must_belong_to_section_zero() {
        for (name, diagnostic) in [
            (CONTENT_NAME, "compressed_content_section_invalid"),
            (CONTROL_NAME, "control_data_section_invalid"),
            (RESET_TABLE_NAME, "reset_table_section_invalid"),
            (SPAN_INFO_NAME, "span_info_section_invalid"),
        ] {
            let mut document = compression_document();
            let position = if let Some(position) =
                document.entries.iter().position(|entry| entry.name == name)
            {
                position
            } else {
                let mut entry = document.entries[0].clone();
                entry.index = document.entries.len();
                entry.name = name.to_owned();
                document.entries.push(entry);
                document.entries.len() - 1
            };
            document.entries[position].section = 1;
            document.entries[position].section_zero_range = None;

            let compression = parse_compression(
                compression_bytes().as_slice(),
                &mut document,
                MAX_RESET_TABLE_BYTES,
            );

            assert!(!compression.is_supported(), "reserved stream {name}");
            assert!(document.malformed, "reserved stream {name}");
            assert!(
                document.diagnostics.contains(&diagnostic),
                "reserved stream {name}"
            );
        }
    }

    #[test]
    fn reset_table_cap_is_an_explicit_resource_limit() {
        let mut document = compression_document();
        let bytes = compression_bytes();

        let compression = parse_compression(bytes.as_slice(), &mut document, 16);

        assert!(!compression.is_supported());
        assert!(document.limit_reached);
        assert!(!document.malformed);
        assert!(document.diagnostics.contains(&"reset_table_limit"));
    }

    #[test]
    fn reset_table_block_length_uses_all_64_bits() {
        let mut document = compression_document();
        let mut bytes = compression_bytes();
        bytes[128..132].copy_from_slice(&1u32.to_le_bytes());

        let compression = parse_compression(bytes.as_slice(), &mut document, 1024);

        assert!(!compression.is_supported());
        assert!(document.malformed);
        assert!(document
            .diagnostics
            .contains(&"reset_table_parameters_invalid"));
    }

    #[test]
    fn reset_table_offsets_must_cover_the_uncompressed_stream() {
        let mut document = compression_document();
        let mut bytes = compression_bytes();
        bytes[108..116].copy_from_slice(&(LZX_FRAME_SIZE + 1).to_le_bytes());

        let compression = parse_compression(bytes.as_slice(), &mut document, 1024);

        assert!(!compression.is_supported());
        assert!(document.malformed);
        assert!(document
            .diagnostics
            .contains(&"reset_table_frame_count_invalid"));
    }

    #[test]
    fn required_reset_table_frame_ranges_must_be_nonempty() {
        let mut document = compression_document();
        document.entries[2].declared_size = 48;
        document.entries[2].section_zero_range = Some(92..140);
        let mut bytes = compression_bytes();
        bytes.resize(140, 0);
        bytes[96..100].copy_from_slice(&2u32.to_le_bytes());
        bytes[108..116].copy_from_slice(&(LZX_FRAME_SIZE + 1).to_le_bytes());

        let compression = parse_compression(bytes.as_slice(), &mut document, 1024);

        assert!(!compression.is_supported());
        assert!(document.malformed);
        assert!(document
            .diagnostics
            .contains(&"reset_table_frame_range_invalid"));
    }

    #[test]
    fn reset_table_compressed_size_bounds_the_final_frame() {
        let mut document = compression_document();
        let mut bytes = compression_bytes();
        bytes[116..124].copy_from_slice(&16u64.to_le_bytes());

        let compression = parse_compression(bytes.as_slice(), &mut document, 1024);
        let layout = compression.layout.expect("bounded LZX layout");

        assert_eq!(layout.content_range, 0..16);
        assert_eq!(
            layout.frame(0).expect("first LZX frame").source_range,
            0..16
        );
    }

    #[test]
    fn reset_table_compressed_size_must_fit_the_content_stream() {
        let mut document = compression_document();
        let mut bytes = compression_bytes();
        bytes[116..124].copy_from_slice(&65u64.to_le_bytes());

        let compression = parse_compression(bytes.as_slice(), &mut document, 1024);

        assert!(!compression.is_supported());
        assert!(document.malformed);
        assert!(document
            .diagnostics
            .contains(&"reset_table_compressed_size_out_of_range"));
    }

    #[test]
    fn nonempty_reset_table_requires_a_compressed_stream() {
        let mut document = compression_document();
        let mut bytes = compression_bytes();
        bytes[116..124].copy_from_slice(&0u64.to_le_bytes());

        let compression = parse_compression(bytes.as_slice(), &mut document, 1024);

        assert!(!compression.is_supported());
        assert!(document.malformed);
        assert!(document
            .diagnostics
            .contains(&"reset_table_compressed_size_invalid"));
        assert!(!document
            .diagnostics
            .contains(&"reset_table_compressed_size_out_of_range"));
    }

    #[test]
    fn reset_table_offsets_cannot_overlap_the_header() {
        let mut document = compression_document();
        let mut bytes = compression_bytes();
        bytes[104..108].copy_from_slice(&0u32.to_le_bytes());

        let compression = parse_compression(bytes.as_slice(), &mut document, 1024);

        assert!(!compression.is_supported());
        assert!(document.malformed);
        assert!(document.diagnostics.contains(&"reset_table_offset_invalid"));
    }

    #[test]
    fn rooted_dataspace_streams_are_recognized() {
        let mut document = compression_document();
        for entry in &mut document.entries {
            entry.name.insert(0, '/');
        }

        let compression = parse_compression(compression_bytes().as_slice(), &mut document, 1024);

        assert!(compression.is_supported(), "{document:#?}");
        assert!(compression.content_range.is_some());
    }

    #[test]
    fn version_one_control_data_is_supported() {
        let mut document = compression_document();
        document.entries[1].declared_size = CONTROL_DATA_V1_SIZE as u64;
        document.entries[1].section_zero_range = Some(64..88);
        let mut bytes = compression_bytes();
        bytes[64..68].copy_from_slice(
            &u32::try_from(CONTROL_DATA_V1_SIZE)
                .expect("ControlData v1 size fits its length word")
                .to_le_bytes(),
        );
        bytes[72..76].copy_from_slice(&1u32.to_le_bytes());
        bytes[76..80].copy_from_slice(
            &u32::try_from(LZX_FRAME_SIZE)
                .expect("LZX frame size fits version-one ControlData")
                .to_le_bytes(),
        );
        bytes[80..84].copy_from_slice(&0x8000u32.to_le_bytes());

        let compression = parse_compression(bytes.as_slice(), &mut document, 1024);

        assert!(compression.is_supported(), "{document:#?}");
    }

    #[test]
    fn control_data_internal_length_must_match_its_versioned_record() {
        for (version, length) in [(1u32, CONTROL_DATA_V1_SIZE), (2u32, CONTROL_DATA_V2_SIZE)] {
            let mut document = compression_document();
            document.entries[1].declared_size = length as u64;
            document.entries[1].section_zero_range = Some(64..64 + length as u64);
            let mut bytes = compression_bytes();
            let malformed_length = u32::try_from(length)
                .expect("ControlData size fits its length word")
                .saturating_sub(4);
            bytes[64..68].copy_from_slice(&malformed_length.to_le_bytes());
            bytes[72..76].copy_from_slice(&version.to_le_bytes());

            let compression = parse_compression(bytes.as_slice(), &mut document, 1024);

            assert!(!compression.is_supported(), "version {version}");
            assert!(document.malformed, "version {version}");
            assert!(
                document.diagnostics.contains(&"control_data_size_invalid"),
                "version {version}"
            );
        }
    }

    #[test]
    fn content_presence_survives_an_invalid_content_range() {
        let mut document = compression_document();
        document.entries[0].section_zero_range = None;

        let compression = parse_compression(compression_bytes().as_slice(), &mut document, 1024);

        assert!(compression.content_present());
        assert!(compression.content_range.is_none());
        assert!(!compression.is_supported());
    }

    #[test]
    fn segmented_input_matches_contiguous_parse() {
        let bytes = fixture();
        let fmap = super::super::alternating_segmented_fmap(bytes.clone());

        assert_eq!(parse(bytes.as_slice()).unwrap(), parse(&fmap).unwrap());
    }
}
