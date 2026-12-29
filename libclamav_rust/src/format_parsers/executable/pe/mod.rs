// Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.

//! PE/COFF parser and executable-child inventory.
//!
//! ## Scope
//!
//! This parser reads bounded PE/COFF structure needed by scanner metadata and
//! future YARA/YARA-X-style predicates, identifies ClamAV-known PE packer
//! families as metadata, and identifies extractable resource byte ranges when
//! the parser can prove the range and a useful MIME hint.
//!
//! ## References
//!
//! Compatibility behavior is checked against `ClamAV` `pe.c`, `pe.h`,
//! `pe_structs.h`, `rebuildpe.c`, and packer helpers such as `upx.c`,
//! `aspack.c`, `fsg.c`, `petite.c`, `mew.c`, `upack.c`, and `wwunpack.c`.
//! The structural reference is the Microsoft PE/COFF specification:
//! <https://learn.microsoft.com/en-us/windows/win32/debug/pe-format>.
//!
//! ## Layout
//!
//! ```text
//! file offset 0
//! +-------------------------------+
//! | DOS header ("MZ")             |
//! |   e_lfanew -------------------+----+
//! +-------------------------------+    |
//! | DOS stub / padding            |    |
//! +-------------------------------+    |
//! | PE signature ("PE\0\0")       | <--+
//! | COFF header                   | -> machine, DLL flag, section count,
//! |                               |    optional-header size
//! +-------------------------------+
//! | optional header               | -> PE32/PE32+, entrypoint RVA, image base,
//! |                               |    alignments, checksum, subsystem
//! | data directories              | -> [0] export, [1] import, [2] resource,
//! |                               |    [4] security/certificate, [14] CLR, ...
//! +-------------------------------+
//! | section table                 | -> name, virtual address/size,
//! |                               |    raw pointer/size, flags
//! +-------------------------------+
//! | section raw data              | -> RVA-to-file-offset mapping for imports,
//! |                               |    exports, resources, and entrypoint
//! +-------------------------------+
//! | overlay / certificate tail    | -> exact embedded-child probe when bounded
//! +-------------------------------+
//!
//! resource directory tree:
//!   root -> type id/name -> resource id/name -> language -> data entry
//!        -> RVA/size mapped through sections -> embedded-child probe
//!
//! import directory:
//!   IMAGE_IMPORT_DESCRIPTOR[] -> DLL name RVA -> ILT/IAT thunk table
//!        -> ordinal imports or hint/name records
//! ```
//!
//! ## Parser Outputs
//!
//! Output includes header facts, section records, optional hashes, import and
//! export records, resource child byte ranges, overlay child candidates, packer
//! facts, and bounded parse diagnostics.
//!
//! ## Bounds And Recovery
//!
//! The parser caps section counts, data directories, imports, exports,
//! resources, packer marker scans, strings, child candidates, and parse errors.
//! PE candidates require an `MZ` header and valid `PE\0\0` signature path.
//!
//! ## Intentional Gaps
//!
//! The parser does not materialize scanner children directly. It returns byte
//! ranges and derived facts; the PE file-type handler owns nested fmap scans,
//! generated child scans, and ClamAV limit/accounting behavior.
//!

use std::borrow::Cow;
use std::cmp;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::Range;
use std::sync::Arc;

use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::format_parsers::embedded::{
    EMBEDDED_CHILD_COUNT_LIMIT_EXCEEDED, EmbeddedChildCandidate, EmbeddedChildProbe,
    EmbeddedProbeCache, may_extract_embedded, probe_embedded_child, probe_embedded_prefix,
};

use super::{
    common::{ascii_lowercase_cow, hex_lower},
    unpacker,
};

mod import_ordinals;
pub(crate) mod rebuild;

const PE_SIGNATURE: &[u8; 4] = b"PE\0\0";
const DOS_HEADER_SIZE: usize = 0x40;
const PE_COFF_HEADER_SIZE: usize = 24;
const IMAGE_FILE_DLL: u16 = 0x2000;
const IMAGE_NT_OPTIONAL_HDR32_MAGIC: u16 = 0x10b;
const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x20b;
const IMAGE_DIRECTORY_ENTRY_EXPORT: usize = 0;
const IMAGE_DIRECTORY_ENTRY_IMPORT: usize = 1;
const IMAGE_DIRECTORY_ENTRY_RESOURCE: usize = 2;
const IMAGE_DIRECTORY_ENTRY_SECURITY: usize = 4;
const IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR: usize = 14;

const MAX_SECTIONS: usize = 96;
const MAX_DATA_DIRECTORIES: usize = 16;
const MAX_RETAINED_IMPORT_DLLS: usize = 128;
const MAX_HASHED_IMPORT_DLLS: usize = 1024;
const MAX_IMPORTS_PER_DLL: usize = 1024;
// Limit total thunk decoding even when many descriptors alias the same data.
const MAX_IMPORT_THUNKS: usize = 65_536;
const MAX_EXPORTS: usize = 512;
const MAX_RESOURCE_ENTRIES: usize = 512;
const MAX_RESOURCE_CHILDREN: usize = 256;
const MAX_PARSE_ERRORS: usize = 32;
const MAX_PACKER_MARKER_SCAN: usize = 4096;
const MAX_PE_C_STRING_BYTES: usize = 4096;
const LEGACY_IMPORT_NAME_BYTES: usize = 256;
const MAX_RESOURCE_STRING_CHARS: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PeAnalysisOptions {
    pub(crate) probe_embedded_children: bool,
    pub(crate) calculate_checksum: bool,
    pub(crate) section_hashes: PeHashAlgorithmSet,
    pub(crate) import_table_hashes: PeHashAlgorithmSet,
    pub(crate) calculate_imphash: bool,
    pub(crate) collect_imports: bool,
    pub(crate) remove_missing_sections: bool,
}

impl Default for PeAnalysisOptions {
    fn default() -> Self {
        Self {
            probe_embedded_children: true,
            calculate_checksum: false,
            section_hashes: PeHashAlgorithmSet::default(),
            import_table_hashes: PeHashAlgorithmSet::default(),
            calculate_imphash: false,
            collect_imports: true,
            remove_missing_sections: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct PeHashAlgorithmSet {
    pub(crate) md5: bool,
    pub(crate) sha1: bool,
    pub(crate) sha256: bool,
}

impl PeHashAlgorithmSet {
    fn is_empty(self) -> bool {
        !self.md5 && !self.sha1 && !self.sha256
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "parser output mirrors independent PE metadata booleans"
)]
pub(crate) struct PeAnalysis {
    pub(crate) is_pe: bool,
    pub(crate) is_32bit: bool,
    pub(crate) is_64bit: bool,
    pub(crate) is_dll: bool,
    pub(crate) pe_header_offset: Option<u32>,
    pub(crate) machine: Option<u16>,
    pub(crate) characteristics: Option<u16>,
    pub(crate) timestamp: Option<u32>,
    pub(crate) pointer_to_symbol_table: Option<u32>,
    pub(crate) number_of_symbols: Option<u32>,
    pub(crate) optional_header_size: Option<u16>,
    pub(crate) optional_header_magic: Option<u16>,
    pub(crate) major_linker_version: Option<u8>,
    pub(crate) minor_linker_version: Option<u8>,
    pub(crate) size_of_code: Option<u32>,
    pub(crate) size_of_initialized_data: Option<u32>,
    pub(crate) size_of_uninitialized_data: Option<u32>,
    pub(crate) subsystem: Option<u16>,
    pub(crate) dll_characteristics: Option<u16>,
    pub(crate) image_base: Option<u64>,
    pub(crate) entrypoint_rva: Option<u32>,
    pub(crate) entrypoint_offset: Option<u64>,
    pub(crate) base_of_code: Option<u32>,
    pub(crate) base_of_data: Option<u32>,
    pub(crate) checksum: Option<u32>,
    pub(crate) calculated_checksum: Option<u32>,
    pub(crate) section_alignment: Option<u32>,
    pub(crate) file_alignment: Option<u32>,
    pub(crate) major_operating_system_version: Option<u16>,
    pub(crate) minor_operating_system_version: Option<u16>,
    pub(crate) major_image_version: Option<u16>,
    pub(crate) minor_image_version: Option<u16>,
    pub(crate) major_subsystem_version: Option<u16>,
    pub(crate) minor_subsystem_version: Option<u16>,
    pub(crate) win32_version_value: Option<u32>,
    pub(crate) size_of_image: Option<u32>,
    pub(crate) size_of_headers: Option<u32>,
    pub(crate) size_of_stack_reserve: Option<u64>,
    pub(crate) size_of_stack_commit: Option<u64>,
    pub(crate) size_of_heap_reserve: Option<u64>,
    pub(crate) size_of_heap_commit: Option<u64>,
    pub(crate) loader_flags: Option<u32>,
    pub(crate) number_of_rva_and_sizes: Option<u32>,
    pub(crate) sections: Vec<PeSection>,
    pub(crate) data_directories: Vec<PeDataDirectory>,
    pub(crate) imports: Vec<PeImportLibrary>,
    pub(crate) import_hashes: Option<PeImportHashAnalysis>,
    pub(crate) exports: Vec<PeExport>,
    pub(crate) resources: Vec<PeResource>,
    pub(crate) resource_children: Vec<PeResourceChild>,
    pub(crate) overlay: Option<PeOverlay>,
    pub(crate) overlay_children: Vec<PeOverlayChild>,
    pub(crate) packers: Vec<PePacker>,
    pub(crate) upx_layout_candidate: bool,
    pub(crate) unpacked_children: Vec<PeUnpackedChild>,
    pub(crate) version_info_offset: Option<u64>,
    pub(crate) clr_runtime_header: Option<PeDataDirectory>,
    pub(crate) parse_errors: Vec<String>,
}

impl PeAnalysis {
    pub(crate) fn entrypoint_file_range(&self, file_len: usize) -> Option<Range<usize>> {
        let rva = self.entrypoint_rva.filter(|rva| *rva != 0)?;
        self.file_range_for_rva(rva, file_len)
    }

    pub(crate) fn file_range_for_rva(&self, rva: u32, file_len: usize) -> Option<Range<usize>> {
        PeRvaMapper::new(&self.sections, self.rva_header_size(), file_len).file_range(rva)
    }

    /// The in-memory header span used for RVA mapping, including section alignment padding.
    pub(crate) fn rva_header_size(&self) -> u32 {
        let declared_size = self.size_of_headers.unwrap_or_default();
        let alignment = self.section_alignment.unwrap_or_default();
        if alignment == 0 {
            return declared_size;
        }
        declared_size
            .checked_next_multiple_of(alignment)
            .unwrap_or(declared_size)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct PeImportHashAnalysis {
    pub(crate) size: u64,
    pub(crate) md5: Option<String>,
    pub(crate) sha1: Option<String>,
    pub(crate) sha256: Option<String>,
    pub(crate) imphash: Option<String>,
    pub(crate) status: &'static str,
    pub(crate) skip_reason: Option<&'static str>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct PeSection {
    pub(crate) index: usize,
    pub(crate) name: String,
    pub(crate) virtual_size: u32,
    pub(crate) virtual_address: u32,
    pub(crate) raw_size: u32,
    pub(crate) raw_offset: u32,
    pub(crate) declared_virtual_address: u32,
    pub(crate) declared_virtual_size: u32,
    pub(crate) declared_raw_offset: u32,
    pub(crate) declared_raw_size: u32,
    pub(crate) characteristics: u32,
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) hash_size: Option<u64>,
    pub(crate) md5: Option<String>,
    pub(crate) sha1: Option<String>,
    pub(crate) sha256: Option<String>,
}

impl PeSection {
    /// The original PE raw offset and declared size clipped at the end of
    /// the file. Legacy packers can use a different layout from the mapper.
    pub(super) fn declared_raw_range(&self, bytes: &[u8]) -> Option<(u32, u32)> {
        let offset = self.declared_raw_offset;
        let size = self.declared_raw_size;
        let available = (bytes.len() as u64).checked_sub(u64::from(offset))?;
        Some((
            offset,
            size.min(u32::try_from(available).unwrap_or(u32::MAX)),
        ))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PeDataDirectory {
    pub(crate) index: usize,
    pub(crate) name: &'static str,
    pub(crate) rva: u32,
    pub(crate) size: u32,
    pub(crate) file_offset: Option<u64>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct PeImportLibrary {
    pub(crate) dll: String,
    pub(crate) name_unresolved: bool,
    pub(crate) descriptor_rva: u32,
    pub(crate) descriptor_offset: Option<u64>,
    pub(crate) imports: Vec<PeImport>,
    pub(crate) imports_omitted: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum PeImport {
    Name {
        name: String,
        hint: u16,
        resolved: bool,
    },
    Ordinal(u64),
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct PeExport {
    pub(crate) index: usize,
    pub(crate) name: Option<String>,
    pub(crate) ordinal: u32,
    pub(crate) rva: u32,
    pub(crate) file_offset: Option<u64>,
    pub(crate) forwarder: Option<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct PeResource {
    pub(crate) index: usize,
    pub(crate) type_id: Option<u32>,
    pub(crate) type_name: Option<String>,
    pub(crate) name_id: Option<u32>,
    pub(crate) name: Option<String>,
    pub(crate) language_id: Option<u32>,
    pub(crate) rva: u32,
    pub(crate) file_offset: Option<u64>,
    pub(crate) size: u32,
    pub(crate) codepage: u32,
    pub(crate) mime: Option<&'static str>,
    pub(crate) extracted: bool,
    pub(crate) skip_reason: Option<&'static str>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct PeResourceChild {
    pub(crate) resource_index: usize,
    pub(crate) file_offset: u64,
    pub(crate) size: u64,
    pub(crate) mime: &'static str,
    pub(crate) filename: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct PeOverlay {
    pub(crate) offset: u64,
    pub(crate) size: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct PeOverlayChild {
    pub(crate) index: usize,
    pub(crate) source_offset: u64,
    pub(crate) source_size: u64,
    pub(crate) mime: &'static str,
    pub(crate) range_status: &'static str,
    pub(crate) range_basis: &'static str,
    pub(crate) status: &'static str,
    pub(crate) skip_reason: Option<&'static str>,
    pub(crate) filename: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PePacker {
    pub(crate) name: &'static str,
    pub(crate) confidence: &'static str,
    pub(crate) status: &'static str,
    pub(crate) detail: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PeUnpackedChild {
    pub(crate) index: usize,
    pub(crate) packer: &'static str,
    pub(crate) status: &'static str,
    pub(crate) source_offset: Option<u64>,
    pub(crate) source_size: Option<u64>,
    pub(crate) unpacked_size: Option<u64>,
    pub(crate) mime: &'static str,
    pub(crate) skip_reason: Option<&'static str>,
    pub(crate) bytes: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
struct PeHeaders {
    section_table_offset: usize,
    section_table_end: Option<usize>,
    section_count: usize,
    is_64bit: bool,
    resource_directory: Option<PeDataDirectory>,
    export_directory: Option<PeDataDirectory>,
    import_directory: Option<PeDataDirectory>,
}

#[derive(Debug)]
struct ResourceFrame {
    offset: usize,
    depth: usize,
    type_id: Option<u32>,
    type_name: Option<Arc<str>>,
    name_id: Option<u32>,
    name: Option<Arc<str>>,
}

#[derive(Clone, Copy, Debug)]
struct ResourceLeafPath<'a> {
    type_id: Option<u32>,
    type_name: Option<&'a str>,
    name_id: Option<u32>,
    name: Option<&'a str>,
    language_id: Option<u32>,
}

#[derive(Clone, Debug, Default)]
struct ResourceChildDecision {
    mime: Option<&'static str>,
    child: Option<PeResourceChild>,
    extracted: bool,
    skip_reason: Option<&'static str>,
}

/// Parse PE metadata from one object.
#[cfg(test)]
pub(crate) fn analyze(bytes: &[u8]) -> PeAnalysis {
    let mut analysis = analyze_with_options(bytes, PeAnalysisOptions::default());
    unpack(
        bytes,
        &mut analysis,
        super::UNLIMITED_UNPACK,
        |_| true,
        |_| true,
    );
    analysis
}

/// Parse PE metadata from one object with caller-controlled probe policy.
pub(crate) fn analyze_with_options(bytes: &[u8], options: PeAnalysisOptions) -> PeAnalysis {
    let mut analysis = PeAnalysis::default();
    if options.calculate_checksum {
        analysis.calculated_checksum = Some(calculate_pe_checksum(bytes));
    }
    let Some(headers) = parse_headers(bytes, &mut analysis) else {
        return analysis;
    };
    parse_sections(
        &bytes[headers.section_table_offset..],
        bytes.len(),
        &headers,
        &mut analysis,
        options.remove_missing_sections,
    );
    calculate_pe_section_hashes(bytes, &mut analysis.sections, options.section_hashes);
    let entrypoint_range = locate_entrypoint(&mut analysis, bytes.len());
    parse_data_directory_payloads(bytes, &headers, &mut analysis, options);
    analysis.overlay = compute_overlay(bytes.len(), &headers, &analysis);
    if options.probe_embedded_children {
        analysis.overlay_children = probe_overlay_children(bytes, analysis.overlay.as_ref());
    }
    let section_hints = PackerSectionHints::from_sections(&analysis.sections);
    analysis.upx_layout_candidate = section_hints.upx_layout;
    analysis.packers = detect_packers(bytes, section_hints, &analysis, entrypoint_range);
    analysis
}

/// Header and section facts needed for executable-relative signature matching.
pub(crate) fn analyze_target_info<B: AsRef<[u8]>>(
    file_len: usize,
    mut read: impl FnMut(usize, usize) -> Option<B>,
) -> Option<PeAnalysis> {
    if file_len < DOS_HEADER_SIZE {
        return None;
    }
    let dos = read(0, DOS_HEADER_SIZE)?;
    let dos = dos.as_ref();
    if !has_dos_magic(dos) {
        return None;
    }
    let pe_offset = usize::try_from(read_u32_le(dos, 0x3c)?).ok()?;
    let remaining = file_len.checked_sub(pe_offset)?;
    if remaining < PE_COFF_HEADER_SIZE {
        return None;
    }

    let coff = read(pe_offset, PE_COFF_HEADER_SIZE)?;
    let optional_size = usize::from(read_u16_le(coff.as_ref(), 20)?);
    if optional_size > remaining - PE_COFF_HEADER_SIZE {
        return None;
    }
    // The parser only consults the fixed optional fields and 16 directories.
    let optional_prefix = optional_size.min(112 + MAX_DATA_DIRECTORIES * 8);
    let nt = read(pe_offset, PE_COFF_HEADER_SIZE + optional_prefix)?;
    let mut analysis = PeAnalysis::default();
    let headers = parse_nt_headers(nt.as_ref(), pe_offset, file_len, &mut analysis)?;

    let table_size = headers.section_count.min(MAX_SECTIONS) * 40;
    let table_size = table_size.min(file_len - headers.section_table_offset);
    if table_size != 0 {
        let table = read(headers.section_table_offset, table_size)?;
        parse_sections(table.as_ref(), file_len, &headers, &mut analysis, false);
    }
    locate_entrypoint(&mut analysis, file_len);
    analysis.overlay = compute_overlay(file_len, &headers, &analysis);
    Some(analysis)
}

fn locate_entrypoint(analysis: &mut PeAnalysis, file_len: usize) -> Option<Range<usize>> {
    let range = analysis.entrypoint_file_range(file_len);
    // Legacy ClamAV EP-relative signatures use offset zero for a mapped RVA
    // zero. Packer probing still requires an explicitly present entry point.
    analysis.entrypoint_offset = if analysis.entrypoint_rva == Some(0) {
        analysis
            .file_range_for_rva(0, file_len)
            .map(|range| range.start as u64)
    } else {
        range.as_ref().map(|range| range.start as u64)
    };
    range
}

pub(crate) fn may_unpack(
    bytes: &[u8],
    analysis: &PeAnalysis,
    enabled: impl Fn(&str) -> bool,
) -> bool {
    unpacker::may_unpack_pe(bytes, analysis, enabled)
}

pub(crate) fn unpack(
    bytes: &[u8],
    analysis: &mut PeAnalysis,
    limit: &super::UnpackLimit<'_>,
    enabled: impl Fn(&str) -> bool,
    on_child: impl FnMut(&mut PeUnpackedChild) -> bool,
) {
    analysis.unpacked_children = unpacker::unpack_pe(bytes, analysis, limit, enabled, on_child);
    promote_successful_structural_upx(analysis);
}

/// Structural failures historically reported when ClamAV's broken executable
/// heuristic is active. Optional directory and resource diagnostics are separate.
pub(crate) fn broken_headers(analysis: &PeAnalysis) -> bool {
    if analysis.parse_errors.iter().any(|reason| {
        matches!(
            reason.as_str(),
            "pe_header_too_short"
                | "optional_header_truncated"
                | "optional_header_too_small"
                | "section_table_truncated"
                | "section_count_exceeded"
        )
    }) {
        return true;
    }
    if !analysis.is_pe {
        // DOS and NE objects can reach the MZ scanner without a PE header.
        return false;
    }
    if analysis.sections.is_empty()
        || (analysis.entrypoint_rva != Some(0) && analysis.entrypoint_offset.is_none())
    {
        return true;
    }

    let section_alignment = analysis.section_alignment.unwrap_or_default();
    let file_alignment = analysis.file_alignment.unwrap_or_default();
    let native = analysis.subsystem == Some(1);
    if section_alignment == 0
        || (!native
            && (section_alignment % 0x1000 != 0
                || file_alignment == 0
                || file_alignment % 0x200 != 0))
    {
        return true;
    }

    let mut expected_rva = Some(analysis.rva_header_size());
    for section in &analysis.sections {
        if section.declared_virtual_address >> 31 != 0
            || section.declared_virtual_size >> 31 != 0
            || (section.raw_size != 0 && section.declared_raw_offset >> 31 != 0)
            || section.declared_raw_size >> 31 != 0
            || expected_rva != Some(section.declared_virtual_address)
        {
            return true;
        }
        expected_rva = section
            .declared_virtual_address
            .checked_add(section.virtual_size);
    }
    false
}

/// Check a raw embedded candidate before reserving a nested scan. Read only
/// the DOS, NT and bounded section headers, even when the candidate is large.
pub(crate) fn probe_header<B: AsRef<[u8]>, E>(
    len: usize,
    mut read: impl FnMut(usize, usize) -> Result<B, E>,
) -> Result<bool, E> {
    let mut read_error = None;
    let analysis = analyze_target_info(len, |offset, size| match read(offset, size) {
        Ok(bytes) => Some(bytes),
        Err(error) => {
            read_error = Some(error);
            None
        }
    });
    if let Some(error) = read_error {
        return Err(error);
    }
    Ok(analysis.is_some_and(|analysis| {
        !analysis.sections.is_empty()
            && analysis.entrypoint_offset.is_some()
            && !analysis.parse_errors.iter().any(|error| {
                matches!(
                    error.as_str(),
                    "section_count_exceeded"
                        | "section_table_truncated"
                        | "section_record_truncated"
                )
            })
    }))
}

fn minimum_optional_header_size(magic: u16) -> Option<usize> {
    match magic {
        IMAGE_NT_OPTIONAL_HDR32_MAGIC => Some(96),
        IMAGE_NT_OPTIONAL_HDR64_MAGIC => Some(112),
        _ => None,
    }
}

fn parse_headers(bytes: &[u8], analysis: &mut PeAnalysis) -> Option<PeHeaders> {
    if bytes.len() < DOS_HEADER_SIZE {
        push_error(&mut analysis.parse_errors, "pe_header_too_short");
        return None;
    }
    if !has_dos_magic(bytes) {
        push_error(&mut analysis.parse_errors, "missing_mz_magic");
        return None;
    }
    let Some(pe_offset) = read_u32_le(bytes, 0x3c).and_then(|offset| usize::try_from(offset).ok())
    else {
        push_error(&mut analysis.parse_errors, "invalid_e_lfanew");
        return None;
    };
    let Some(nt) = bytes
        .get(pe_offset..)
        .filter(|nt| nt.len() >= PE_COFF_HEADER_SIZE)
    else {
        push_error(&mut analysis.parse_errors, "invalid_e_lfanew");
        return None;
    };
    parse_nt_headers(nt, pe_offset, bytes.len(), analysis)
}

fn parse_nt_headers(
    bytes: &[u8],
    pe_offset: usize,
    file_len: usize,
    analysis: &mut PeAnalysis,
) -> Option<PeHeaders> {
    if bytes.get(..PE_SIGNATURE.len()) != Some(PE_SIGNATURE) {
        push_error(&mut analysis.parse_errors, "missing_pe_signature");
        return None;
    }
    let coff_offset = 4;
    let machine = read_u16_le(bytes, coff_offset)?;
    let section_count = read_u16_le(bytes, coff_offset + 2)? as usize;
    let timestamp = read_u32_le(bytes, coff_offset + 4)?;
    let pointer_to_symbol_table = read_u32_le(bytes, coff_offset + 8)?;
    let number_of_symbols = read_u32_le(bytes, coff_offset + 12)?;
    let optional_header_size_u16 = read_u16_le(bytes, coff_offset + 16)?;
    let optional_header_size = optional_header_size_u16 as usize;
    let characteristics = read_u16_le(bytes, coff_offset + 18)?;
    let optional_header_offset = coff_offset.checked_add(20)?;
    let local_section_offset = optional_header_offset.checked_add(optional_header_size)?;
    let Some(section_table_offset) = pe_offset.checked_add(local_section_offset) else {
        push_error(
            &mut analysis.parse_errors,
            "optional_header_offset_overflow",
        );
        return None;
    };
    if section_table_offset > file_len {
        push_error(&mut analysis.parse_errors, "optional_header_truncated");
        return None;
    }
    let section_table_end = section_table_offset
        .checked_add(section_count.saturating_mul(40))
        .filter(|&end| end <= file_len);
    if section_table_end.is_none() {
        push_error(&mut analysis.parse_errors, "section_table_truncated");
    }
    if section_count > MAX_SECTIONS {
        push_error(&mut analysis.parse_errors, "section_count_exceeded");
    }
    let optional_header_magic = read_u16_le(bytes, optional_header_offset)?;
    let is_32bit = optional_header_magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    let is_64bit = optional_header_magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    let Some(minimum_optional_header_size) = minimum_optional_header_size(optional_header_magic)
    else {
        push_error(&mut analysis.parse_errors, "unknown_optional_header_magic");
        return None;
    };
    if optional_header_size < minimum_optional_header_size {
        push_error(&mut analysis.parse_errors, "optional_header_too_small");
        return None;
    }

    let major_linker_version = *bytes.get(optional_header_offset + 2)?;
    let minor_linker_version = *bytes.get(optional_header_offset + 3)?;
    let size_of_code = read_u32_le(bytes, optional_header_offset + 4)?;
    let size_of_initialized_data = read_u32_le(bytes, optional_header_offset + 8)?;
    let size_of_uninitialized_data = read_u32_le(bytes, optional_header_offset + 12)?;
    let entrypoint_rva = read_u32_le(bytes, optional_header_offset + 16)?;
    let base_of_code = read_u32_le(bytes, optional_header_offset + 20)?;
    let image_base = if is_64bit {
        read_u64_le(bytes, optional_header_offset + 24)?
    } else {
        u64::from(read_u32_le(bytes, optional_header_offset + 28)?)
    };
    let base_of_data = if is_64bit {
        None
    } else {
        Some(read_u32_le(bytes, optional_header_offset + 24)?)
    };
    let section_alignment = read_u32_le(bytes, optional_header_offset + 32)?;
    let file_alignment = read_u32_le(bytes, optional_header_offset + 36)?;
    let major_operating_system_version = read_u16_le(bytes, optional_header_offset + 40)?;
    let minor_operating_system_version = read_u16_le(bytes, optional_header_offset + 42)?;
    let major_image_version = read_u16_le(bytes, optional_header_offset + 44)?;
    let minor_image_version = read_u16_le(bytes, optional_header_offset + 46)?;
    let major_subsystem_version = read_u16_le(bytes, optional_header_offset + 48)?;
    let minor_subsystem_version = read_u16_le(bytes, optional_header_offset + 50)?;
    let win32_version_value = read_u32_le(bytes, optional_header_offset + 52)?;
    let size_of_image = read_u32_le(bytes, optional_header_offset + 56)?;
    let size_of_headers = read_u32_le(bytes, optional_header_offset + 60)?;
    let checksum = read_u32_le(bytes, optional_header_offset + 64)?;
    let subsystem = read_u16_le(bytes, optional_header_offset + 68)?;
    let dll_characteristics = read_u16_le(bytes, optional_header_offset + 70)?;
    let (
        size_of_stack_reserve,
        size_of_stack_commit,
        size_of_heap_reserve,
        size_of_heap_commit,
        loader_flags,
    ) = if is_64bit {
        (
            read_u64_le(bytes, optional_header_offset + 72)?,
            read_u64_le(bytes, optional_header_offset + 80)?,
            read_u64_le(bytes, optional_header_offset + 88)?,
            read_u64_le(bytes, optional_header_offset + 96)?,
            read_u32_le(bytes, optional_header_offset + 104)?,
        )
    } else {
        (
            u64::from(read_u32_le(bytes, optional_header_offset + 72)?),
            u64::from(read_u32_le(bytes, optional_header_offset + 76)?),
            u64::from(read_u32_le(bytes, optional_header_offset + 80)?),
            u64::from(read_u32_le(bytes, optional_header_offset + 84)?),
            read_u32_le(bytes, optional_header_offset + 88)?,
        )
    };
    let number_of_rva_and_sizes = if is_64bit {
        read_u32_le(bytes, optional_header_offset + 108)?
    } else {
        read_u32_le(bytes, optional_header_offset + 92)?
    };

    analysis.is_pe = true;
    analysis.is_32bit = is_32bit;
    analysis.is_64bit = is_64bit;
    analysis.is_dll = characteristics & IMAGE_FILE_DLL != 0;
    analysis.pe_header_offset = Some(pe_offset as u32);
    analysis.machine = Some(machine);
    analysis.characteristics = Some(characteristics);
    analysis.timestamp = Some(timestamp);
    analysis.pointer_to_symbol_table = Some(pointer_to_symbol_table);
    analysis.number_of_symbols = Some(number_of_symbols);
    analysis.optional_header_size = Some(optional_header_size_u16);
    analysis.optional_header_magic = Some(optional_header_magic);
    analysis.major_linker_version = Some(major_linker_version);
    analysis.minor_linker_version = Some(minor_linker_version);
    analysis.size_of_code = Some(size_of_code);
    analysis.size_of_initialized_data = Some(size_of_initialized_data);
    analysis.size_of_uninitialized_data = Some(size_of_uninitialized_data);
    analysis.subsystem = Some(subsystem);
    analysis.dll_characteristics = Some(dll_characteristics);
    analysis.image_base = Some(image_base);
    analysis.entrypoint_rva = Some(entrypoint_rva);
    analysis.base_of_code = Some(base_of_code);
    analysis.base_of_data = base_of_data;
    analysis.checksum = Some(checksum);
    analysis.section_alignment = Some(section_alignment);
    analysis.file_alignment = Some(file_alignment);
    analysis.major_operating_system_version = Some(major_operating_system_version);
    analysis.minor_operating_system_version = Some(minor_operating_system_version);
    analysis.major_image_version = Some(major_image_version);
    analysis.minor_image_version = Some(minor_image_version);
    analysis.major_subsystem_version = Some(major_subsystem_version);
    analysis.minor_subsystem_version = Some(minor_subsystem_version);
    analysis.win32_version_value = Some(win32_version_value);
    analysis.size_of_image = Some(size_of_image);
    analysis.size_of_headers = Some(size_of_headers);
    analysis.size_of_stack_reserve = Some(size_of_stack_reserve);
    analysis.size_of_stack_commit = Some(size_of_stack_commit);
    analysis.size_of_heap_reserve = Some(size_of_heap_reserve);
    analysis.size_of_heap_commit = Some(size_of_heap_commit);
    analysis.loader_flags = Some(loader_flags);
    analysis.number_of_rva_and_sizes = Some(number_of_rva_and_sizes);

    let directory_offset = optional_header_offset + minimum_optional_header_size;
    let declared_directory_count = cmp::min(number_of_rva_and_sizes as usize, MAX_DATA_DIRECTORIES);
    let available_directory_count = local_section_offset.saturating_sub(directory_offset) / 8;
    let directory_count = cmp::min(declared_directory_count, available_directory_count);
    if directory_count < declared_directory_count {
        push_error(
            &mut analysis.parse_errors,
            "data_directory_count_exceeds_optional_header",
        );
    }
    parse_data_directories(bytes, directory_offset, directory_count, analysis);
    let mut import_directory = None;
    let mut export_directory = None;
    let mut resource_directory = None;
    let mut clr_runtime_header = None;
    for directory in &analysis.data_directories {
        if directory.rva == 0 || directory.size == 0 {
            continue;
        }
        match directory.index {
            IMAGE_DIRECTORY_ENTRY_IMPORT => import_directory = Some(*directory),
            IMAGE_DIRECTORY_ENTRY_EXPORT => export_directory = Some(*directory),
            IMAGE_DIRECTORY_ENTRY_RESOURCE => resource_directory = Some(*directory),
            IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR => clr_runtime_header = Some(*directory),
            _ => {}
        }
    }
    analysis.clr_runtime_header = clr_runtime_header;

    Some(PeHeaders {
        section_table_offset,
        section_table_end,
        section_count,
        is_64bit,
        resource_directory,
        export_directory,
        import_directory,
    })
}

pub(crate) fn has_dos_magic(bytes: &[u8]) -> bool {
    bytes.get(..2) == Some(b"MZ")
}

fn parse_sections(
    bytes: &[u8],
    file_len: usize,
    headers: &PeHeaders,
    analysis: &mut PeAnalysis,
    remove_missing: bool,
) {
    let count = cmp::min(headers.section_count, MAX_SECTIONS);
    let record_offset = |index| table_record_offset(0, 40, index);
    let declared_alignment = analysis.file_alignment.unwrap_or_default();
    // Some valid packed PEs declare a larger FileAlignment but use legacy
    // 512-byte raw section starts. Select one alignment for the whole table.
    let file_alignment = if declared_alignment != 0
        && declared_alignment != 0x200
        && (0..count).any(|index| {
            let Some(record) =
                record_offset(index).and_then(|offset| bytes.get(offset..offset.checked_add(40)?))
            else {
                return false;
            };
            let raw_size = read_u32_le(record, 16).unwrap_or_default();
            let raw_offset = read_u32_le(record, 20).unwrap_or_default();
            raw_size != 0
                && u64::from(raw_offset) < file_len as u64
                && raw_offset % declared_alignment != 0
                && raw_offset % 0x200 == 0
        }) {
        0x200
    } else {
        declared_alignment
    };
    for section_index in 0..count {
        let Some(offset) = record_offset(section_index) else {
            push_error(&mut analysis.parse_errors, "section_offset_overflow");
            break;
        };
        if offset.checked_add(40).is_none_or(|end| end > bytes.len()) {
            push_error(&mut analysis.parse_errors, "section_record_truncated");
            break;
        }
        let Some(name_end) = offset.checked_add(8) else {
            push_error(&mut analysis.parse_errors, "section_offset_overflow");
            break;
        };
        let name = section_name(&bytes[offset..name_end]);
        let declared_virtual_size = read_u32_le(bytes, offset + 8).unwrap_or_default();
        let declared_virtual_address = read_u32_le(bytes, offset + 12).unwrap_or_default();
        let declared_raw_size = read_u32_le(bytes, offset + 16).unwrap_or_default();
        let declared_raw_offset = read_u32_le(bytes, offset + 20).unwrap_or_default();
        let characteristics = read_u32_le(bytes, offset + 36).unwrap_or_default();
        let virtual_address = align_down(
            declared_virtual_address,
            analysis.section_alignment.unwrap_or_default(),
        );
        let mut virtual_size = align_up(
            declared_virtual_size,
            analysis.section_alignment.unwrap_or_default(),
        );
        let raw_offset = align_down(declared_raw_offset, file_alignment);
        let mut raw_size = align_up(declared_raw_size, file_alignment);
        raw_size =
            clamp_section_raw_size(raw_size, raw_offset, declared_raw_offset, file_len as u64);
        if virtual_size == 0 && raw_size != 0 {
            virtual_size = align_up(
                section_file_backed_size(declared_raw_size, declared_raw_offset, file_len as u64),
                analysis.section_alignment.unwrap_or_default(),
            );
        }
        let start = u64::from(raw_offset);
        let end = if let Some(end) = start.checked_add(u64::from(raw_size)) {
            end
        } else {
            push_error(&mut analysis.parse_errors, "section_raw_data_overflow");
            u64::MAX
        };
        if declared_raw_size != 0
            && u64::from(declared_raw_offset)
                .checked_add(u64::from(declared_raw_size))
                .is_none_or(|end| end > file_len as u64)
        {
            push_error(&mut analysis.parse_errors, "section_raw_data_truncated");
        }
        // A section declaring bytes beyond EOF cannot participate in the
        // scan-time layout. An actual virtual-only section still can.
        if remove_missing && declared_raw_size != 0 && raw_size == 0 {
            push_error(&mut analysis.parse_errors, "section_raw_data_missing");
            continue;
        }
        analysis.sections.push(PeSection {
            index: section_index + 1,
            name,
            virtual_size,
            virtual_address,
            raw_size,
            raw_offset,
            characteristics,
            declared_virtual_address,
            declared_virtual_size,
            declared_raw_offset,
            declared_raw_size,
            start,
            end,
            hash_size: None,
            md5: None,
            sha1: None,
            sha256: None,
        });
    }
}

fn clamp_section_raw_size(
    raw_size: u32,
    raw_offset: u32,
    declared_raw_offset: u32,
    file_len: u64,
) -> u32 {
    if u64::from(declared_raw_offset) >= file_len {
        return 0;
    }
    section_file_backed_size(raw_size, raw_offset, file_len)
}

pub(crate) fn section_file_backed_size(size: u32, offset: u32, file_len: u64) -> u32 {
    let available = file_len.saturating_sub(u64::from(offset));
    size.min(u32::try_from(available).unwrap_or(u32::MAX))
}

fn calculate_pe_section_hashes(
    bytes: &[u8],
    sections: &mut [PeSection],
    algorithms: PeHashAlgorithmSet,
) {
    if algorithms.is_empty() {
        return;
    }
    for section in sections {
        let Some(section_bytes) = section_hash_bytes(section, bytes) else {
            continue;
        };
        let hashes = hash_bytes(section_bytes, algorithms);
        section.hash_size = Some(hashes.size);
        section.md5 = hashes.md5;
        section.sha1 = hashes.sha1;
        section.sha256 = hashes.sha256;
    }
}

fn section_hash_bytes<'a>(section: &PeSection, bytes: &'a [u8]) -> Option<&'a [u8]> {
    if section.raw_size == 0 {
        return None;
    }
    let start = usize::try_from(section.start).ok()?;
    if start >= bytes.len() {
        return None;
    }
    let declared_size = usize::try_from(section.raw_size).ok()?;
    let end = start
        .checked_add(declared_size)
        .unwrap_or(bytes.len())
        .min(bytes.len());
    if end <= start {
        return None;
    }
    Some(&bytes[start..end])
}

fn parse_data_directories(
    bytes: &[u8],
    directory_offset: usize,
    count: usize,
    analysis: &mut PeAnalysis,
) {
    for index in 0..count {
        let Some(offset) = index
            .checked_mul(8)
            .and_then(|delta| directory_offset.checked_add(delta))
        else {
            push_error(&mut analysis.parse_errors, "data_directory_offset_overflow");
            break;
        };
        if offset.checked_add(8).is_none_or(|end| end > bytes.len()) {
            push_error(&mut analysis.parse_errors, "data_directory_truncated");
            break;
        }
        let rva = read_u32_le(bytes, offset).unwrap_or_default();
        let size = read_u32_le(bytes, offset + 4).unwrap_or_default();
        analysis.data_directories.push(PeDataDirectory {
            index,
            name: data_directory_name(index),
            rva,
            size,
            file_offset: None,
        });
    }
}

fn parse_data_directory_payloads(
    bytes: &[u8],
    headers: &PeHeaders,
    analysis: &mut PeAnalysis,
    options: PeAnalysisOptions,
) {
    let mut rvas = PeRvaMapper::new(&analysis.sections, analysis.rva_header_size(), bytes.len());
    for directory in &mut analysis.data_directories {
        directory.file_offset = if directory.rva == 0 || directory.size == 0 {
            None
        } else if directory.index == IMAGE_DIRECTORY_ENTRY_SECURITY {
            let offset = u64::from(directory.rva);
            (offset < bytes.len() as u64).then_some(offset)
        } else {
            rvas.offset(directory.rva).map(|offset| offset as u64)
        };
    }
    if let Some(directory) = &headers.import_directory {
        parse_imports(bytes, directory, headers.is_64bit, analysis, options);
    }
    if let Some(directory) = &headers.export_directory {
        parse_exports(bytes, directory, analysis);
    }
    if options.probe_embedded_children
        && let Some(directory) = &headers.resource_directory
    {
        parse_resources(bytes, directory, analysis);
    }
}

fn parse_imports(
    bytes: &[u8],
    directory: &PeDataDirectory,
    is_64bit: bool,
    analysis: &mut PeAnalysis,
    options: PeAnalysisOptions,
) {
    let mut hasher = PeImportHasher::new(options.import_table_hashes, options.calculate_imphash);
    let descriptor_limit = if hasher.is_some() {
        MAX_HASHED_IMPORT_DLLS
    } else if options.collect_imports {
        MAX_RETAINED_IMPORT_DLLS
    } else {
        return;
    };
    let mut rvas = PeRvaMapper::new(&analysis.sections, analysis.rva_header_size(), bytes.len());
    let Some(directory_range) = rvas.contiguous_prefix(directory.rva, directory.size as usize)
    else {
        push_error(&mut analysis.parse_errors, "import_directory_unmapped");
        return;
    };
    if directory_range.len() != directory.size as usize {
        push_error(&mut analysis.parse_errors, "import_directory_truncated");
        return;
    }
    let descriptor_size = 20;
    let mut descriptor_offset = directory_range.start;
    let directory_end = directory_range.end;
    let mut descriptor_count = 0usize;
    let mut remaining_thunks = MAX_IMPORT_THUNKS;
    let mut legacy_hash_active = true;
    while directory_end - descriptor_offset >= descriptor_size {
        let descriptor = &bytes[descriptor_offset..descriptor_offset + descriptor_size];
        if descriptor == [0; 20] {
            break;
        }
        let original_first_thunk = read_u32_le(descriptor, 0).unwrap_or_default();
        let name_rva = read_u32_le(descriptor, 12).unwrap_or_default();
        let first_thunk = read_u32_le(descriptor, 16).unwrap_or_default();
        // Keep the legacy hash boundary independent of retained import metadata.
        legacy_hash_active &= directory_end - descriptor_offset > descriptor_size && name_rva != 0;
        descriptor_count += 1;
        if descriptor_count > descriptor_limit {
            push_error(&mut analysis.parse_errors, "import_dll_limit_exceeded");
            if legacy_hash_active && let Some(hasher) = &mut hasher {
                hasher.imports_omitted = true;
            }
            break;
        }
        if options.collect_imports && descriptor_count == MAX_RETAINED_IMPORT_DLLS + 1 {
            push_error(&mut analysis.parse_errors, "import_dll_metadata_omitted");
        }
        let dll = read_rva_c_string_cached(bytes, name_rva, &mut rvas);
        let thunk_width = if is_64bit { 8 } else { 4 };
        let max_thunk_bytes = (remaining_thunks + 1) * thunk_width;
        let mut map_thunk = |rva| {
            (rva != 0)
                .then(|| rvas.contiguous_prefix(rva, max_thunk_bytes))
                .flatten()
                .filter(|range| range.start != 0 && range.len() >= thunk_width)
        };
        let thunk_range = map_thunk(original_first_thunk).or_else(|| map_thunk(first_thunk));
        if legacy_hash_active
            && (dll.is_none() || thunk_range.is_none())
            && let Some(hasher) = &mut hasher
        {
            hasher.imports_omitted = true;
        }
        let retain = options.collect_imports && descriptor_count <= MAX_RETAINED_IMPORT_DLLS;
        let compute_hash =
            legacy_hash_active && hasher.as_ref().is_some_and(|hash| !hash.imports_omitted);
        if !compute_hash && !retain {
            break;
        }
        let hash_library = dll.as_deref().filter(|_| compute_hash).map(|dll| {
            let dll = import_name_prefix(dll, LEGACY_IMPORT_NAME_BYTES);
            (dll, legacy_import_library_name(dll))
        });
        let mut hash_import = |import: &PeImport| {
            if let Some((hasher, (dll, library))) = hasher.as_mut().zip(hash_library.as_ref()) {
                hasher.add_legacy_import(dll, library, import);
            }
        };
        let (imports, imports_omitted, thunk_status) = parse_import_thunks(
            bytes,
            thunk_range,
            is_64bit,
            &mut rvas,
            &mut analysis.parse_errors,
            PeImportWalk {
                retained_limit: if retain { MAX_IMPORTS_PER_DLL } else { 0 },
                remaining_thunks: &mut remaining_thunks,
                emit: compute_hash.then_some(&mut hash_import),
            },
        );
        if retain {
            let descriptor_rva = if let Some(rva) = descriptor_count
                .saturating_sub(1)
                .checked_mul(descriptor_size)
                .and_then(|delta| u32::try_from(delta).ok())
                .and_then(|delta| directory.rva.checked_add(delta))
            {
                rva
            } else {
                push_error(&mut analysis.parse_errors, "import_descriptor_rva_overflow");
                directory.rva
            };
            analysis.imports.push(PeImportLibrary {
                name_unresolved: dll.is_none(),
                dll: dll.unwrap_or_else(|| format!("unmapped_{name_rva:08X}")),
                descriptor_rva,
                descriptor_offset: Some(descriptor_offset as u64),
                imports,
                imports_omitted,
            });
        }
        if thunk_status != ImportThunkStatus::Complete {
            if legacy_hash_active && let Some(hasher) = &mut hasher {
                hasher.imports_omitted = true;
            }
            if thunk_status == ImportThunkStatus::WorkExhausted {
                break;
            }
        }
        descriptor_offset += descriptor_size;
    }
    if directory_end - descriptor_offset < descriptor_size {
        push_error(&mut analysis.parse_errors, "import_directory_unterminated");
    }
    analysis.import_hashes = hasher.and_then(PeImportHasher::finish);
}

struct PeImportWalk<'a> {
    retained_limit: usize,
    remaining_thunks: &'a mut usize,
    emit: Option<&'a mut dyn FnMut(&PeImport)>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ImportThunkStatus {
    Complete,
    Incomplete,
    WorkExhausted,
}

fn parse_import_thunks(
    bytes: &[u8],
    thunk_range: Option<Range<usize>>,
    is_64bit: bool,
    rvas: &mut PeRvaMapper<'_>,
    parse_errors: &mut Vec<String>,
    mut walk: PeImportWalk<'_>,
) -> (Vec<PeImport>, usize, ImportThunkStatus) {
    let Some(backing) = thunk_range else {
        push_error(parse_errors, "import_thunk_unmapped");
        return (Vec::new(), 0, ImportThunkStatus::Incomplete);
    };
    let mut thunk_offset = backing.start;
    let thunk_size = if is_64bit { 8 } else { 4 };
    let ordinal_mask = if is_64bit {
        0x8000_0000_0000_0000u64
    } else {
        0x8000_0000u64
    };
    let rva_mask = if is_64bit {
        0x7fff_ffff_ffff_ffffu64
    } else {
        0x7fff_ffffu64
    };
    let mut imports = Vec::new();
    let mut omitted = 0usize;
    let status = loop {
        if thunk_offset
            .checked_add(thunk_size)
            .is_none_or(|end| end > backing.end)
        {
            push_error(parse_errors, "import_thunk_truncated");
            break ImportThunkStatus::Incomplete;
        }
        let thunk = if is_64bit {
            read_u64_le(bytes, thunk_offset).unwrap_or_default()
        } else {
            u64::from(read_u32_le(bytes, thunk_offset).unwrap_or_default())
        };
        if thunk == 0 {
            break ImportThunkStatus::Complete;
        }
        if imports.len() == walk.retained_limit && walk.emit.is_none() {
            push_error(parse_errors, "import_thunks_omitted");
            return (imports, 1, ImportThunkStatus::Incomplete);
        }
        if *walk.remaining_thunks == 0 {
            push_error(parse_errors, "import_thunk_work_limit");
            return (imports, omitted, ImportThunkStatus::WorkExhausted);
        }
        *walk.remaining_thunks -= 1;
        let Some(next_thunk_offset) = thunk_offset.checked_add(thunk_size) else {
            push_error(parse_errors, "import_thunk_offset_overflow");
            break ImportThunkStatus::Incomplete;
        };
        thunk_offset = next_thunk_offset;
        let import = if thunk & ordinal_mask != 0 {
            PeImport::Ordinal(thunk & 0xffff)
        } else {
            let name_rva_raw = thunk & rva_mask;
            if let Ok(name_rva) = u32::try_from(name_rva_raw) {
                if let Some(backing) = rvas
                    .contiguous_prefix(name_rva, 2 + MAX_PE_C_STRING_BYTES)
                    .filter(|range| range.len() > 2)
                {
                    let hint = read_u16_le(bytes, backing.start).unwrap_or_default();
                    let name = read_c_string(bytes, backing.start + 2..backing.end);
                    PeImport::Name {
                        resolved: name.is_some(),
                        name: name.unwrap_or_else(|| format!("unreadable_{name_rva:08X}")),
                        hint,
                    }
                } else {
                    PeImport::Name {
                        name: format!("unmapped_{name_rva:08X}"),
                        hint: 0,
                        resolved: false,
                    }
                }
            } else {
                push_error(parse_errors, "import_name_rva_overflow");
                PeImport::Name {
                    name: format!("unmapped_{name_rva_raw:016X}"),
                    hint: 0,
                    resolved: false,
                }
            }
        };
        if let Some(emit) = &mut walk.emit {
            emit(&import);
        }
        if imports.len() < walk.retained_limit {
            imports.push(import);
        } else {
            omitted += 1;
        }
    };
    if omitted != 0 && walk.retained_limit != 0 {
        push_error(parse_errors, "import_thunks_omitted");
    }
    (imports, omitted, status)
}

fn parse_exports(bytes: &[u8], directory: &PeDataDirectory, analysis: &mut PeAnalysis) {
    let mut rvas = PeRvaMapper::new(&analysis.sections, analysis.rva_header_size(), bytes.len());
    let Some(export_range) = rvas.file_range(directory.rva) else {
        push_error(&mut analysis.parse_errors, "export_directory_unmapped");
        return;
    };
    if directory.size < 40 || export_range.len() < 40 {
        push_error(&mut analysis.parse_errors, "export_directory_truncated");
        return;
    }
    let export_offset = export_range.start;
    let ordinal_base = read_u32_le(bytes, export_offset + 16).unwrap_or_default();
    let function_count = read_u32_le(bytes, export_offset + 20).unwrap_or_default();
    let name_count = read_u32_le(bytes, export_offset + 24).unwrap_or_default();
    let address_of_functions = read_u32_le(bytes, export_offset + 28).unwrap_or_default();
    let address_of_names = read_u32_le(bytes, export_offset + 32).unwrap_or_default();
    let address_of_name_ordinals = read_u32_le(bytes, export_offset + 36).unwrap_or_default();
    if function_count == 0 {
        return;
    }
    let Some(functions) = rvas
        .file_range(address_of_functions)
        .filter(|_| address_of_functions != 0)
    else {
        push_error(&mut analysis.parse_errors, "export_functions_unmapped");
        return;
    };
    let mut names_by_ordinal = parse_export_names(
        bytes,
        &mut rvas,
        name_count,
        address_of_names,
        address_of_name_ordinals,
        &mut analysis.parse_errors,
    );
    for i in 0..cmp::min(function_count as usize, MAX_EXPORTS) {
        let Some(function_rva_offset) = table_record_offset(functions.start, 4, i) else {
            push_error(
                &mut analysis.parse_errors,
                "export_function_record_overflow",
            );
            break;
        };
        if function_rva_offset
            .checked_add(4)
            .is_none_or(|end| end > functions.end)
        {
            push_error(
                &mut analysis.parse_errors,
                "export_function_record_truncated",
            );
            break;
        }
        let rva = read_u32_le(bytes, function_rva_offset).unwrap_or_default();
        if rva == 0 {
            continue;
        }
        let file_offset = rvas.offset(rva).map(|offset| offset as u64);
        let forwarder = directory.rva.checked_add(directory.size).and_then(|end| {
            if !(directory.rva..end).contains(&rva) {
                return None;
            }
            let backing = rvas.file_range(rva)?;
            let length = ((end - rva) as usize).min(backing.len());
            read_c_string(bytes, backing.start..backing.start + length)
        });
        let Ok(export_index) = u32::try_from(i) else {
            push_error(&mut analysis.parse_errors, "export_index_overflow");
            break;
        };
        let ordinal = ordinal_base.checked_add(export_index).unwrap_or_else(|| {
            push_error(&mut analysis.parse_errors, "export_ordinal_overflow");
            ordinal_base
        });
        analysis.exports.push(PeExport {
            index: i + 1,
            name: names_by_ordinal.remove(&export_index),
            ordinal,
            rva,
            file_offset,
            forwarder,
        });
    }
}

fn parse_export_names(
    bytes: &[u8],
    rvas: &mut PeRvaMapper<'_>,
    name_count: u32,
    names_rva: u32,
    ordinals_rva: u32,
    errors: &mut Vec<String>,
) -> HashMap<u32, String> {
    let mut result = HashMap::new();
    if name_count == 0 {
        return result;
    }
    let Some(names) = rvas.file_range(names_rva).filter(|_| names_rva != 0) else {
        push_error(errors, "export_names_unmapped");
        return result;
    };
    let Some(ordinals) = rvas.file_range(ordinals_rva).filter(|_| ordinals_rva != 0) else {
        push_error(errors, "export_ordinals_unmapped");
        return result;
    };
    let requested = (name_count as usize).min(MAX_EXPORTS);
    let available = requested.min(names.len() / 4).min(ordinals.len() / 2);
    if available < requested {
        push_error(errors, "export_name_record_truncated");
    }
    for i in 0..available {
        let string_rva = read_u32_le(bytes, names.start + 4 * i).unwrap_or_default();
        let ordinal = read_u16_le(bytes, ordinals.start + 2 * i).unwrap_or_default();
        if let Some(name) = read_rva_c_string_cached(bytes, string_rva, rvas) {
            result.insert(u32::from(ordinal), name);
        }
    }
    result
}

/// Find bounded PE version resources independently of the general inventory.
/// Only the numeric RT_VERSION branch is traversed, so unrelated resources
/// cannot consume the version-info budget.
pub(crate) fn version_info_resource_ranges<B: AsRef<[u8]>>(
    file_len: usize,
    analysis: &PeAnalysis,
    read: &impl Fn(usize, usize) -> Option<B>,
) -> Vec<Range<usize>> {
    const RT_VERSION: u32 = 16;
    const MAX_VERSION_RESOURCES: usize = 16;
    const MAX_VERSION_BRANCH_ENTRIES: usize = 512;

    let Some(directory) = analysis
        .data_directories
        .iter()
        .find(|directory| directory.index == IMAGE_DIRECTORY_ENTRY_RESOURCE)
    else {
        return Vec::new();
    };
    if directory.rva == 0 || directory.size == 0 {
        return Vec::new();
    }
    let mut rvas = PeRvaMapper::new(&analysis.sections, analysis.rva_header_size(), file_len);
    let Some(range) = resource_directory_range(&mut rvas, directory) else {
        return Vec::new();
    };
    let base = range.start;

    let Some((named_count, id_count, entries_base)) =
        resource_directory_entries(read, base, &range)
    else {
        return Vec::new();
    };
    if id_count == 0 {
        return Vec::new();
    }
    let id_entries = entries_base + named_count * 8;
    let Some(entries) = read(id_entries, id_count * 8) else {
        return Vec::new();
    };
    let Some(version_branch) = entries.as_ref().chunks_exact(8).find_map(|record| {
        if read_u32_le(record, 0) != Some(RT_VERSION) {
            return None;
        }
        let target = read_u32_le(record, 4)?;
        (target & 0x8000_0000 != 0)
            .then(|| base.checked_add((target & 0x7fff_ffff) as usize))
            .flatten()
    }) else {
        return Vec::new();
    };
    drop(entries);
    let Some((named_count, id_count, entries_base)) =
        resource_directory_entries(read, version_branch, &range)
    else {
        return Vec::new();
    };
    let mut seen_directories = HashSet::new();
    let mut results = Vec::new();
    let mut budget = MAX_VERSION_BRANCH_ENTRIES;
    for index in 0..(named_count + id_count).min(MAX_VERSION_BRANCH_ENTRIES) {
        let Some(name_entry) = table_record_offset(entries_base, 8, index) else {
            break;
        };
        let Some(target) = read(name_entry + 4, 4).and_then(|data| read_u32_le(data.as_ref(), 0))
        else {
            break;
        };
        if target & 0x8000_0000 == 0 {
            continue;
        }
        let Some(language_directory) = base.checked_add((target & 0x7fff_ffff) as usize) else {
            continue;
        };
        if !seen_directories.insert(language_directory) {
            continue;
        }
        let Some((named_count, id_count, languages_base)) =
            resource_directory_entries(read, language_directory, &range)
        else {
            continue;
        };
        for language_index in 0..(named_count + id_count).min(budget) {
            budget -= 1;
            let Some(entry) = table_record_offset(languages_base, 8, language_index) else {
                break;
            };
            let Some(data) = read(entry + 4, 4).and_then(|data| read_u32_le(data.as_ref(), 0))
            else {
                break;
            };
            if data & 0x8000_0000 != 0 {
                continue;
            }
            if let Some(payload) = version_resource_payload(read, &mut rvas, &range, data)
                && !results.contains(&payload)
            {
                results.push(payload);
                if results.len() == MAX_VERSION_RESOURCES {
                    return results;
                }
            }
        }
        if budget == 0 {
            break;
        }
    }
    results
}

fn version_resource_payload<B: AsRef<[u8]>>(
    read: &impl Fn(usize, usize) -> Option<B>,
    rvas: &mut PeRvaMapper<'_>,
    resource_range: &Range<usize>,
    relative_entry: u32,
) -> Option<Range<usize>> {
    let entry = resource_range
        .start
        .checked_add(usize::try_from(relative_entry).ok()?)?;
    if !range_contains(resource_range, entry, 16) {
        return None;
    }
    let record = read(entry, 8)?;
    let rva = read_u32_le(record.as_ref(), 0)?;
    let size = read_u32_le(record.as_ref(), 4)?;
    rvas.data_range(rva, size).filter(|range| !range.is_empty())
}

fn resource_directory_entries<B: AsRef<[u8]>>(
    read: &impl Fn(usize, usize) -> Option<B>,
    directory_offset: usize,
    range: &Range<usize>,
) -> Option<(usize, usize, usize)> {
    if !range_contains(range, directory_offset, 16) {
        return None;
    }
    let counts = read(directory_offset + 12, 4)?;
    let named_count = usize::from(read_u16_le(counts.as_ref(), 0)?);
    let id_count = usize::from(read_u16_le(counts.as_ref(), 2)?);
    let entries_base = directory_offset.checked_add(16)?;
    let table_size = (named_count + id_count).checked_mul(8)?;
    range_contains(range, entries_base, table_size).then_some((named_count, id_count, entries_base))
}

fn parse_resources(bytes: &[u8], directory: &PeDataDirectory, analysis: &mut PeAnalysis) {
    let mut rvas = PeRvaMapper::new(&analysis.sections, analysis.rva_header_size(), bytes.len());
    let Some(resource_range) = resource_directory_range(&mut rvas, directory) else {
        push_error(
            &mut analysis.parse_errors,
            "resource_directory_range_invalid",
        );
        return;
    };
    let resource_base = resource_range.start;
    if resource_range.len() < directory.size as usize {
        push_error(&mut analysis.parse_errors, "resource_directory_truncated");
    }
    let mut queue = VecDeque::with_capacity(1);
    let mut visited = HashSet::new();
    let mut processed_entries = 0usize;
    let mut child_ranges = HashSet::new();
    let mut probes = EmbeddedProbeCache::default();
    queue.push_back(ResourceFrame {
        offset: resource_base,
        depth: 0,
        type_id: None,
        type_name: None,
        name_id: None,
        name: None,
    });
    while let Some(frame) = queue.pop_front() {
        if processed_entries >= MAX_RESOURCE_ENTRIES {
            push_error(&mut analysis.parse_errors, "resource_entry_limit_exceeded");
            break;
        }
        if !visited.insert(frame.offset) {
            push_error(&mut analysis.parse_errors, "resource_directory_cycle");
            continue;
        }
        if !range_contains(&resource_range, frame.offset, 16) {
            push_error(&mut analysis.parse_errors, "resource_directory_truncated");
            continue;
        }
        let named_count = read_u16_le(bytes, frame.offset + 12).unwrap_or_default() as usize;
        let id_count = read_u16_le(bytes, frame.offset + 14).unwrap_or_default() as usize;
        let entry_count = named_count.saturating_add(id_count);
        for i in 0..entry_count {
            if processed_entries >= MAX_RESOURCE_ENTRIES {
                push_error(&mut analysis.parse_errors, "resource_entry_limit_exceeded");
                return;
            }
            processed_entries = processed_entries.saturating_add(1);
            let Some(entries_base) = frame.offset.checked_add(16) else {
                push_error(&mut analysis.parse_errors, "resource_entry_offset_overflow");
                break;
            };
            let Some(entry_offset) = table_record_offset(entries_base, 8, i) else {
                push_error(&mut analysis.parse_errors, "resource_entry_offset_overflow");
                break;
            };
            if !range_contains(&resource_range, entry_offset, 8) {
                push_error(&mut analysis.parse_errors, "resource_entry_truncated");
                break;
            }
            let name_raw = read_u32_le(bytes, entry_offset).unwrap_or_default();
            let data_raw = read_u32_le(bytes, entry_offset + 4).unwrap_or_default();
            let named = name_raw & 0x8000_0000 != 0;
            let id = name_raw & 0x7fff_ffff;
            let string_name = named.then(|| {
                Arc::<str>::from(
                    read_resource_string(bytes, resource_base, id as usize, &resource_range)
                        .unwrap_or_else(|| format!("unreadable_{id:08X}")),
                )
            });
            if data_raw & 0x8000_0000 != 0 {
                let subdir_offset = (data_raw & 0x7fff_ffff) as usize;
                if let Some(next_offset) = resource_base.checked_add(subdir_offset) {
                    if !range_contains(&resource_range, next_offset, 16) {
                        push_error(
                            &mut analysis.parse_errors,
                            "resource_subdirectory_out_of_bounds",
                        );
                        continue;
                    }
                    let child_frame =
                        resource_child_frame(&frame, named, id, string_name, next_offset);
                    if child_frame.depth <= 8 {
                        queue.push_back(child_frame);
                    } else {
                        push_error(
                            &mut analysis.parse_errors,
                            "resource_directory_depth_exceeded",
                        );
                    }
                } else {
                    push_error(
                        &mut analysis.parse_errors,
                        "resource_subdirectory_offset_overflow",
                    );
                }
                continue;
            }
            let resource_path = resource_leaf_path(&frame, named, id, string_name.as_ref());
            let Some(data_entry_offset) = resource_base.checked_add(data_raw as usize) else {
                push_error(
                    &mut analysis.parse_errors,
                    "resource_data_entry_offset_overflow",
                );
                continue;
            };
            if !range_contains(&resource_range, data_entry_offset, 16) {
                push_error(
                    &mut analysis.parse_errors,
                    "resource_data_entry_out_of_bounds",
                );
                continue;
            }
            let rva = read_u32_le(bytes, data_entry_offset).unwrap_or_default();
            let size = read_u32_le(bytes, data_entry_offset + 4).unwrap_or_default();
            let codepage = read_u32_le(bytes, data_entry_offset + 8).unwrap_or_default();
            let file_offset = rvas.data_range(rva, size).map(|range| range.start as u64);
            let resource_index = analysis.resources.len() + 1;
            let mut child_decision =
                if let Some(offset) = file_offset.and_then(|offset| usize::try_from(offset).ok()) {
                    if analysis.resource_children.len() >= MAX_RESOURCE_CHILDREN
                        && !child_ranges
                            .iter()
                            .any(|&(start, _)| start == offset as u64)
                    {
                        let candidate = probe_embedded_prefix(bytes, offset, size as usize);
                        ResourceChildDecision {
                            skip_reason: candidate
                                .is_some_and(may_extract_embedded)
                                .then_some(EMBEDDED_CHILD_COUNT_LIMIT_EXCEEDED),
                            ..ResourceChildDecision::default()
                        }
                    } else {
                        resource_child_decision(
                            probes.probe(bytes, offset, size as usize),
                            resource_index,
                            file_offset,
                            bytes.len(),
                        )
                    }
                } else {
                    ResourceChildDecision::default()
                };
            if let Some(child) = child_decision.child.take() {
                let range = (child.file_offset, child.size);
                if !child_ranges.contains(&range) {
                    if analysis.resource_children.len() < MAX_RESOURCE_CHILDREN {
                        child_ranges.insert(range);
                        analysis.resource_children.push(child);
                    } else {
                        child_decision.extracted = false;
                        child_decision.skip_reason = Some(EMBEDDED_CHILD_COUNT_LIMIT_EXCEEDED);
                    }
                }
            }
            if resource_path.type_id == Some(16) && analysis.version_info_offset.is_none() {
                analysis.version_info_offset = file_offset;
            }
            analysis.resources.push(PeResource {
                index: resource_index,
                type_id: resource_path.type_id,
                type_name: resource_path.type_name.map(str::to_owned),
                name_id: resource_path.name_id,
                name: resource_path.name.map(str::to_owned),
                language_id: resource_path.language_id,
                rva,
                file_offset,
                size,
                codepage,
                mime: child_decision.mime,
                extracted: child_decision.extracted,
                skip_reason: child_decision.skip_reason,
            });
        }
    }
}

fn resource_child_decision(
    probe: Option<EmbeddedChildProbe>,
    resource_index: usize,
    file_offset: Option<u64>,
    bytes_len: usize,
) -> ResourceChildDecision {
    match probe {
        Some(EmbeddedChildProbe::Valid(candidate)) => {
            let child = resource_child(candidate, resource_index, file_offset, bytes_len);
            let extracted = child.is_some();
            ResourceChildDecision {
                mime: Some(candidate.mime),
                child,
                extracted,
                skip_reason: (!extracted).then_some("resource_child_limit_or_range"),
            }
        }
        Some(EmbeddedChildProbe::Rejected(rejection)) => ResourceChildDecision {
            mime: Some(rejection.mime),
            child: None,
            extracted: false,
            skip_reason: Some(rejection.skip_reason),
        },
        None => ResourceChildDecision {
            mime: None,
            child: None,
            extracted: false,
            skip_reason: Some("unknown_resource_mime"),
        },
    }
}

fn resource_child(
    candidate: EmbeddedChildCandidate,
    resource_index: usize,
    file_offset: Option<u64>,
    bytes_len: usize,
) -> Option<PeResourceChild> {
    let file_offset = file_offset?;
    let end = file_offset.checked_add(candidate.size)?;
    if !usize::try_from(end).is_ok_and(|end| end <= bytes_len) {
        return None;
    }
    Some(PeResourceChild {
        resource_index,
        file_offset,
        size: candidate.size,
        mime: candidate.mime,
        filename: format!("resource-{resource_index}.{ext}", ext = candidate.extension),
    })
}

fn resource_child_frame(
    frame: &ResourceFrame,
    named: bool,
    id: u32,
    string_name: Option<Arc<str>>,
    offset: usize,
) -> ResourceFrame {
    let depth = frame.depth.saturating_add(1);
    match frame.depth {
        0 => ResourceFrame {
            offset,
            depth,
            type_id: (!named).then_some(id),
            type_name: string_name,
            name_id: None,
            name: None,
        },
        1 => ResourceFrame {
            offset,
            depth,
            type_id: frame.type_id,
            type_name: frame.type_name.as_ref().map(Arc::clone),
            name_id: (!named).then_some(id),
            name: string_name,
        },
        _ => ResourceFrame {
            offset,
            depth,
            type_id: frame.type_id,
            type_name: frame.type_name.as_ref().map(Arc::clone),
            name_id: frame.name_id,
            name: frame.name.as_ref().map(Arc::clone),
        },
    }
}

fn resource_leaf_path<'a>(
    frame: &'a ResourceFrame,
    named: bool,
    id: u32,
    string_name: Option<&'a Arc<str>>,
) -> ResourceLeafPath<'a> {
    match frame.depth {
        0 => ResourceLeafPath {
            type_id: (!named).then_some(id),
            type_name: string_name.map(std::convert::AsRef::as_ref),
            name_id: None,
            name: None,
            language_id: None,
        },
        1 => ResourceLeafPath {
            type_id: frame.type_id,
            type_name: frame.type_name.as_deref(),
            name_id: (!named).then_some(id),
            name: string_name.map(std::convert::AsRef::as_ref),
            language_id: None,
        },
        _ => ResourceLeafPath {
            type_id: frame.type_id,
            type_name: frame.type_name.as_deref(),
            name_id: frame.name_id,
            name: frame.name.as_deref(),
            language_id: (!named).then_some(id),
        },
    }
}

fn compute_overlay(
    file_len: usize,
    headers: &PeHeaders,
    analysis: &PeAnalysis,
) -> Option<PeOverlay> {
    if headers.section_count > MAX_SECTIONS {
        return None;
    }
    // The declared SizeOfHeaders can be zero or smaller than the headers we parsed.
    // A valid overlay starts after the entire on-disk header and section table.
    let header_end = u64::try_from(headers.section_table_end?).ok()?;
    let mut end = header_end.max(u64::from(analysis.size_of_headers.unwrap_or_default()));
    for section in &analysis.sections {
        if section.raw_size != 0 {
            end = end.max(section.end);
        }
    }
    let len = file_len as u64;
    if end < len {
        Some(PeOverlay {
            offset: end,
            size: len - end,
        })
    } else {
        None
    }
}

fn probe_overlay_children(bytes: &[u8], overlay: Option<&PeOverlay>) -> Vec<PeOverlayChild> {
    let Some(overlay) = overlay else {
        return Vec::new();
    };
    let Ok(offset) = usize::try_from(overlay.offset) else {
        return vec![rejected_overlay_child(
            1,
            overlay.offset,
            overlay.size,
            "application/octet-stream",
            "unknown",
            "overlay_offset",
            "overlay_offset_unrepresentable",
        )];
    };
    let Ok(overlay_size) = usize::try_from(overlay.size) else {
        return vec![rejected_overlay_child(
            1,
            overlay.offset,
            overlay.size,
            "application/octet-stream",
            "unknown",
            "overlay_size",
            "overlay_size_unrepresentable",
        )];
    };
    let Some(end) = offset.checked_add(overlay_size) else {
        return vec![rejected_overlay_child(
            1,
            overlay.offset,
            overlay.size,
            "application/octet-stream",
            "unknown",
            "overlay_range",
            "overlay_range_overflow",
        )];
    };
    let Some(sample) = bytes.get(offset..end) else {
        return vec![rejected_overlay_child(
            1,
            overlay.offset,
            overlay.size,
            "application/octet-stream",
            "unknown",
            "overlay_range",
            "overlay_range_invalid",
        )];
    };
    match probe_embedded_child(sample) {
        Some(EmbeddedChildProbe::Valid(candidate)) if candidate.size <= overlay.size => {
            vec![PeOverlayChild {
                index: 1,
                source_offset: overlay.offset,
                source_size: candidate.size,
                mime: candidate.mime,
                range_status: candidate.range_status,
                range_basis: candidate.range_basis,
                status: "extracted",
                skip_reason: None,
                filename: format!("overlay-1.{ext}", ext = candidate.extension),
            }]
        }
        Some(EmbeddedChildProbe::Valid(candidate)) => vec![rejected_overlay_child(
            1,
            overlay.offset,
            candidate.size,
            candidate.mime,
            "unknown",
            candidate.range_basis,
            "overlay_child_range_invalid",
        )],
        Some(EmbeddedChildProbe::Rejected(rejection)) => vec![PeOverlayChild {
            index: 1,
            source_offset: overlay.offset,
            source_size: rejection.source_size,
            mime: rejection.mime,
            range_status: rejection.range_status,
            range_basis: rejection.range_basis,
            status: "not_extracted",
            skip_reason: Some(rejection.skip_reason),
            filename: String::new(),
        }],
        None => Vec::new(),
    }
}

fn rejected_overlay_child(
    index: usize,
    source_offset: u64,
    source_size: u64,
    mime: &'static str,
    range_status: &'static str,
    range_basis: &'static str,
    skip_reason: &'static str,
) -> PeOverlayChild {
    PeOverlayChild {
        index,
        source_offset,
        source_size,
        mime,
        range_status,
        range_basis,
        status: "not_extracted",
        skip_reason: Some(skip_reason),
        filename: String::new(),
    }
}

fn detect_packers(
    bytes: &[u8],
    section_hints: PackerSectionHints,
    analysis: &PeAnalysis,
    entrypoint_range: Option<Range<usize>>,
) -> Vec<PePacker> {
    let entrypoint_marker_bytes = entrypoint_range
        .and_then(|range| {
            bytes.get(range.start..range.start + range.len().min(MAX_PACKER_MARKER_SCAN))
        })
        .unwrap_or_default();
    let entrypoint_markers = PackerEntrypointMarkers::from_bytes(entrypoint_marker_bytes);
    let mut packers = Vec::new();
    let mut add = |name: &'static str, detail: Option<String>| {
        packers.push(PePacker {
            name,
            confidence: "heuristic",
            status: "detected",
            detail,
        });
    };
    if section_hints.upx || entrypoint_markers.upx {
        let detail = if section_hints.upx {
            "UPX section"
        } else {
            "UPX marker"
        };
        add("upx", Some(detail.to_owned()));
    }
    if section_hints.aspack || entrypoint_markers.aspack {
        add("aspack", Some("ASPack section or marker".to_owned()));
    }
    let fsg_layout = unpacker::fsg_layout_candidate(analysis, entrypoint_marker_bytes);
    if section_hints.fsg
        || entrypoint_markers.fsg
        || (section_hints.clamav
            && (entrypoint_markers.papadding || has_rebuilt_fsg_padding(bytes, &analysis.sections)))
        || fsg_layout
    {
        let detail = if fsg_layout {
            "FSG entrypoint and section layout"
        } else {
            "FSG section or marker"
        };
        add("fsg", Some(detail.to_owned()));
    }
    if entrypoint_markers.petite || section_hints.petite {
        add("petite", Some("Petite marker".to_owned()));
    }
    if entrypoint_markers.pespin || section_hints.pespin {
        add("pespin", Some("PESpin marker".to_owned()));
    }
    if entrypoint_markers.wwpack || section_hints.wwpack {
        add("wwpack", Some("WWPack marker".to_owned()));
    }
    if entrypoint_markers.nspack || section_hints.nspack {
        add("nspack", Some("NsPack marker".to_owned()));
    }
    if entrypoint_markers.upack
        || section_hints.upack
        || (entrypoint_markers.load_library_a
            && entrypoint_markers.get_proc_address
            && section_hints.upack_unnamed_or_non_ascii)
    {
        add("upack", Some("Upack marker".to_owned()));
    }
    if entrypoint_markers.mew || section_hints.mew {
        add("mew", Some("MEW marker".to_owned()));
    }
    if section_hints.yc || (entrypoint_markers.yc && entrypoint_markers.unpack) {
        add("yc", Some("yC marker".to_owned()));
    }
    packers
}

fn has_rebuilt_fsg_padding(bytes: &[u8], sections: &[PeSection]) -> bool {
    // ClamAV-rebuilt FSG samples can carry this marker in the resource section.
    sections
        .iter()
        .filter(|section| matches_ignore_ascii_case(&section.name, ".rsrc"))
        .any(|section| {
            let size = (section.raw_size as usize).min(MAX_PACKER_MARKER_SCAN);
            let Some(start) = usize::try_from(section.start).ok() else {
                return false;
            };
            bytes
                .get(start..start + size)
                .is_some_and(|sample| contains_ascii_case_insensitive(sample, b"PAPADDING"))
        })
}

fn promote_successful_structural_upx(analysis: &mut PeAnalysis) {
    if !analysis.upx_layout_candidate || analysis.packers.iter().any(|packer| packer.name == "upx")
    {
        return;
    }
    let unpacked = analysis
        .unpacked_children
        .iter()
        .any(|child| child.packer == "upx" && child.status == "unpacked");
    if unpacked {
        analysis.packers.push(PePacker {
            name: "upx",
            confidence: "heuristic",
            status: "detected",
            detail: Some("UPX structural section pair".to_owned()),
        });
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "named packer marker flags are less error-prone than manual bit masks"
)]
struct PackerEntrypointMarkers {
    upx: bool,
    aspack: bool,
    fsg: bool,
    papadding: bool,
    petite: bool,
    pespin: bool,
    wwpack: bool,
    nspack: bool,
    upack: bool,
    load_library_a: bool,
    get_proc_address: bool,
    mew: bool,
    yc: bool,
    unpack: bool,
}

impl PackerEntrypointMarkers {
    fn from_bytes(bytes: &[u8]) -> Self {
        let mut markers = Self::default();
        for offset in 0..bytes.len() {
            if markers.all_found() {
                break;
            }
            let tail = &bytes[offset..];
            match bytes[offset].to_ascii_lowercase() {
                b'a' => markers.aspack |= starts_ascii_case_insensitive(tail, b"ASPack"),
                b'f' => markers.fsg |= starts_ascii_case_insensitive(tail, b"FSG!"),
                b'g' => {
                    markers.get_proc_address |=
                        starts_ascii_case_insensitive(tail, b"GetProcAddress");
                }
                b'l' => {
                    markers.load_library_a |= starts_ascii_case_insensitive(tail, b"LoadLibraryA");
                }
                b'm' => markers.mew |= starts_ascii_case_insensitive(tail, b"MEW"),
                b'n' => markers.nspack |= starts_ascii_case_insensitive(tail, b"NsPack"),
                b'p' => {
                    markers.papadding |= starts_ascii_case_insensitive(tail, b"PAPADDING");
                    markers.petite |= starts_ascii_case_insensitive(tail, b"Petite");
                    markers.pespin |= starts_ascii_case_insensitive(tail, b"PESpin");
                }
                b'u' => {
                    markers.upack |= starts_ascii_case_insensitive(tail, b"UPack");
                    markers.unpack |= starts_ascii_case_insensitive(tail, b"unpack");
                    markers.upx |= starts_ascii_case_insensitive(tail, b"UPX!");
                }
                b'w' => markers.wwpack |= starts_ascii_case_insensitive(tail, b"WWPACK"),
                b'y' => markers.yc |= starts_ascii_case_insensitive(tail, b"yC"),
                _ => {}
            }
        }
        markers
    }

    fn all_found(self) -> bool {
        self.upx
            && self.aspack
            && self.fsg
            && self.papadding
            && self.petite
            && self.pespin
            && self.wwpack
            && self.nspack
            && self.upack
            && self.load_library_a
            && self.get_proc_address
            && self.mew
            && self.yc
            && self.unpack
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "named packer section hints document each independent heuristic"
)]
struct PackerSectionHints {
    upx: bool,
    upx_layout: bool,
    aspack: bool,
    fsg: bool,
    clamav: bool,
    petite: bool,
    pespin: bool,
    wwpack: bool,
    nspack: bool,
    upack: bool,
    upack_unnamed_or_non_ascii: bool,
    mew: bool,
    yc: bool,
}

impl PackerSectionHints {
    fn from_sections(sections: &[PeSection]) -> Self {
        let mut hints = Self {
            upx_layout: sections.windows(2).any(|pair| {
                pair[0].raw_size == 0
                    && pair[0].virtual_size != 0
                    && pair[1].raw_size != 0
                    && pair[1].virtual_size != 0
            }),
            ..Self::default()
        };
        for section in sections {
            let name = section.name.as_str();
            let name_bytes = name.as_bytes();
            hints.upx |= matches_ignore_ascii_case(name, "upx0")
                || matches_ignore_ascii_case(name, "upx1")
                || matches_ignore_ascii_case(name, "upx2");
            hints.aspack |= contains_ascii_case_insensitive(name_bytes, b"aspack")
                || matches_ignore_ascii_case(name, ".adata");
            hints.fsg |= contains_ascii_case_insensitive(name_bytes, b"fsg");
            hints.clamav |= matches_ignore_ascii_case(name, ".clamav");
            hints.petite |= contains_ascii_case_insensitive(name_bytes, b"petite");
            hints.pespin |= contains_ascii_case_insensitive(name_bytes, b"pespin")
                || matches_ignore_ascii_case(name, "kungbim");
            hints.wwpack |= contains_ascii_case_insensitive(name_bytes, b"wwpack");
            hints.nspack |= contains_ascii_case_insensitive(name_bytes, b"nsp");
            hints.upack |= contains_ascii_case_insensitive(name_bytes, b"upack");
            hints.upack_unnamed_or_non_ascii |= name.is_empty() || !name.is_ascii();
            hints.mew |= contains_ascii_case_insensitive(name_bytes, b"mew");
            hints.yc |= matches_ignore_ascii_case(name, "yc");
            if hints.all_found() {
                break;
            }
        }
        hints
    }

    fn all_found(self) -> bool {
        self.upx
            && self.aspack
            && self.fsg
            && self.clamav
            && self.petite
            && self.pespin
            && self.wwpack
            && self.nspack
            && self.upack
            && self.upack_unnamed_or_non_ascii
            && self.mew
            && self.yc
    }
}

fn matches_ignore_ascii_case(value: &str, expected: &str) -> bool {
    value.len() == expected.len() && value.eq_ignore_ascii_case(expected)
}

#[cfg(test)]
pub(crate) fn file_offset_for_rva(
    rva: u32,
    sections: &[PeSection],
    header_span: u32,
    file_len: usize,
) -> Option<usize> {
    PeRvaMapper::new(sections, header_span, file_len).offset(rva)
}

struct PeRvaCache {
    index: usize,
    preferred_rvas: Range<u64>,
}

fn flat_file_offset(rva: u32, file_len: usize) -> Option<usize> {
    let offset = usize::try_from(rva).ok()?;
    (offset < file_len).then_some(offset)
}

struct PeRvaMapper<'a> {
    sections: &'a [PeSection],
    header_span: u32,
    file_len: usize,
    cache: Option<PeRvaCache>,
}

impl<'a> PeRvaMapper<'a> {
    fn new(sections: &'a [PeSection], header_span: u32, file_len: usize) -> Self {
        Self {
            sections,
            header_span,
            file_len,
            cache: None,
        }
    }

    fn offset(&mut self, rva: u32) -> Option<usize> {
        self.file_range(rva).map(|range| range.start)
    }

    /// The contiguous file-backed range starting at an RVA in its winning mapping.
    fn file_range(&mut self, rva: u32) -> Option<Range<usize>> {
        // File-backed header bytes take precedence over every section and cache hit.
        if rva < self.header_span {
            let offset = flat_file_offset(rva, self.file_len)?;
            return Some(offset..(self.header_span as usize).min(self.file_len));
        }
        map_section_rva(rva, self.sections, self.file_len, &mut self.cache)
    }

    /// Extends a file-backed range only while both coordinate spaces are
    /// contiguous. The caller bounds how much of a directory or table is needed.
    fn contiguous_prefix(&mut self, rva: u32, limit: usize) -> Option<Range<usize>> {
        let mut range = self.file_range(rva)?;
        while range.len() < limit {
            let Some(next) = u32::try_from(range.len())
                .ok()
                .and_then(|size| rva.checked_add(size))
                .and_then(|next_rva| self.file_range(next_rva))
            else {
                break;
            };
            if next.start != range.end || next.is_empty() {
                break;
            }
            range.end = next.end;
        }
        range.end = range.start + range.len().min(limit);
        Some(range)
    }

    fn data_range(&mut self, rva: u32, size: u32) -> Option<Range<usize>> {
        if rva == 0 {
            return None;
        }
        let backing = self.file_range(rva)?;
        let end = backing.start.checked_add(usize::try_from(size).ok()?)?;
        (end <= backing.end).then_some(backing.start..end)
    }
}

/// Maps bytes in the last matching raw section, stopping at the next
/// higher-priority mapping or end of the available data.
fn map_section_rva(
    rva: u32,
    sections: &[PeSection],
    file_len: usize,
    cache: &mut Option<PeRvaCache>,
) -> Option<Range<usize>> {
    let rva = u64::from(rva);
    if let Some(cached) = cache
        && cached.preferred_rvas.contains(&rva)
        && let Some(section) = sections.get(cached.index)
    {
        return section_raw_file_range(rva, section, cached.preferred_rvas.end, file_len);
    }

    for (index, section) in sections.iter().enumerate().rev() {
        let raw = section_raw_rva_range(section);
        if raw.contains(&rva) {
            let mut preferred_rvas = raw;
            for later in sections[index + 1..]
                .iter()
                .filter(|section| section.raw_size != 0)
            {
                let range = section_raw_rva_range(later);
                if range.end <= rva {
                    preferred_rvas.start = preferred_rvas.start.max(range.end);
                } else {
                    preferred_rvas.end = preferred_rvas.end.min(range.start);
                }
            }
            let end = preferred_rvas.end;
            *cache = Some(PeRvaCache {
                index,
                preferred_rvas,
            });
            return section_raw_file_range(rva, section, end, file_len);
        }
    }
    None
}

fn section_raw_rva_range(section: &PeSection) -> Range<u64> {
    let start = u64::from(section.virtual_address);
    start..start + u64::from(section.raw_size)
}

fn section_raw_file_range(
    rva: u64,
    section: &PeSection,
    rva_end: u64,
    file_len: usize,
) -> Option<Range<usize>> {
    let delta = u32::try_from(rva.checked_sub(u64::from(section.virtual_address))?).ok()?;
    let offset = usize::try_from(section.raw_offset.checked_add(delta)?).ok()?;
    if offset >= file_len {
        return None;
    }
    let available = usize::try_from(rva_end - rva).ok()?.min(file_len - offset);
    Some(offset..offset + available)
}

fn read_rva_c_string_cached(bytes: &[u8], rva: u32, rvas: &mut PeRvaMapper<'_>) -> Option<String> {
    if rva == 0 {
        return None;
    }
    read_c_string(bytes, rvas.contiguous_prefix(rva, MAX_PE_C_STRING_BYTES)?)
}

fn read_c_string(bytes: &[u8], range: Range<usize>) -> Option<String> {
    let value = bytes.get(range.start..range.start + range.len().min(MAX_PE_C_STRING_BYTES))?;
    let nul = value.iter().position(|byte| *byte == 0)?;
    Some(String::from_utf8_lossy(&value[..nul]).into_owned())
}

fn resource_directory_range(
    rvas: &mut PeRvaMapper<'_>,
    directory: &PeDataDirectory,
) -> Option<Range<usize>> {
    if directory.rva == 0 {
        return None;
    }
    let backing = rvas.file_range(directory.rva)?;
    let length = (directory.size as usize).min(backing.len());
    (length != 0).then_some(backing.start..backing.start + length)
}

fn range_contains(range: &Range<usize>, offset: usize, len: usize) -> bool {
    offset >= range.start && offset.checked_add(len).is_some_and(|end| end <= range.end)
}

fn table_record_offset(base: usize, record_size: usize, index: usize) -> Option<usize> {
    index
        .checked_mul(record_size)
        .and_then(|relative| base.checked_add(relative))
}

fn read_resource_string(
    bytes: &[u8],
    resource_base: usize,
    offset: usize,
    resource_range: &Range<usize>,
) -> Option<String> {
    let absolute = resource_base.checked_add(offset)?;
    if !range_contains(resource_range, absolute, 2) {
        return None;
    }
    let char_count = read_u16_le(bytes, absolute)? as usize;
    if char_count > MAX_RESOURCE_STRING_CHARS {
        return None;
    }
    let bytes_start = absolute.checked_add(2)?;
    let bytes_len = char_count.checked_mul(2)?;
    if !range_contains(resource_range, bytes_start, bytes_len) {
        return None;
    }
    let raw = bytes.get(bytes_start..bytes_start.checked_add(bytes_len)?)?;
    Some(decode_utf16le_lossy(raw, char_count))
}

fn decode_utf16le_lossy(raw: &[u8], char_count: usize) -> String {
    let units = raw
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]));
    let mut out = String::with_capacity(char_count);
    for decoded in char::decode_utf16(units) {
        out.push(decoded.unwrap_or(char::REPLACEMENT_CHARACTER));
    }
    out
}

fn section_name(raw: &[u8]) -> String {
    let len = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..len]).trim().to_owned()
}

#[derive(Clone, Debug)]
struct PeComputedHashes {
    size: u64,
    md5: Option<String>,
    sha1: Option<String>,
    sha256: Option<String>,
}

fn hash_bytes(bytes: &[u8], algorithms: PeHashAlgorithmSet) -> PeComputedHashes {
    PeComputedHashes {
        size: bytes.len() as u64,
        md5: algorithms.md5.then(|| hex_lower(&Md5::digest(bytes))),
        sha1: algorithms.sha1.then(|| hex_lower(&Sha1::digest(bytes))),
        sha256: algorithms.sha256.then(|| hex_lower(&Sha256::digest(bytes))),
    }
}

struct PeImportHasher {
    algorithms: PeHashAlgorithmSet,
    calculate_imphash: bool,
    md5: Option<Md5>,
    sha1: Option<Sha1>,
    sha256: Option<Sha256>,
    size: u64,
    imports_omitted: bool,
}

impl PeImportHasher {
    fn new(algorithms: PeHashAlgorithmSet, calculate_imphash: bool) -> Option<Self> {
        if algorithms.is_empty() && !calculate_imphash {
            return None;
        }
        Some(Self {
            algorithms,
            calculate_imphash,
            md5: (algorithms.md5 || calculate_imphash).then(Md5::new),
            sha1: algorithms.sha1.then(Sha1::new),
            sha256: algorithms.sha256.then(Sha256::new),
            size: 0,
            imports_omitted: false,
        })
    }

    fn add_legacy_import(&mut self, dll: &str, library: &str, import: &PeImport) {
        if self.imports_omitted {
            return;
        }
        let function = match import {
            PeImport::Name {
                name,
                resolved: true,
                ..
            } => {
                // Validate the exact legacy prefix before case folding. Trimming or
                // discarding a malformed name could match a different import table.
                let Some(name) =
                    name.get(..name.len().min(LEGACY_IMPORT_NAME_BYTES))
                        .filter(|name| {
                            name.bytes().all(|byte| {
                                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.')
                            })
                        })
                else {
                    self.imports_omitted = true;
                    return;
                };
                ascii_lowercase_cow(name)
            }
            PeImport::Name {
                resolved: false, ..
            } => return,
            PeImport::Ordinal(ordinal) => import_ordinals::resolve(dll, *ordinal),
        };
        self.add_import(library, function.as_ref());
    }

    fn add_import(&mut self, library: &str, function: &str) {
        if self.size != 0 {
            self.update(b",");
        }
        self.update(library.as_bytes());
        self.update(b".");
        self.update(function.as_bytes());
    }

    fn update(&mut self, chunk: &[u8]) {
        self.size = self.size.saturating_add(chunk.len() as u64);
        if let Some(hasher) = &mut self.md5 {
            hasher.update(chunk);
        }
        if let Some(hasher) = &mut self.sha1 {
            hasher.update(chunk);
        }
        if let Some(hasher) = &mut self.sha256 {
            hasher.update(chunk);
        }
    }

    fn finish(self) -> Option<PeImportHashAnalysis> {
        if self.imports_omitted {
            return Some(PeImportHashAnalysis {
                status: "not_computed",
                skip_reason: Some("imports_omitted"),
                ..PeImportHashAnalysis::default()
            });
        }
        if self.size == 0 {
            return None;
        }
        let md5 = self.md5.map(|hasher| hex_lower(&hasher.finalize()));
        let (md5, imphash) = split_import_md5(md5, self.algorithms.md5, self.calculate_imphash);
        Some(PeImportHashAnalysis {
            size: self.size,
            md5,
            sha1: self.sha1.map(|hasher| hex_lower(&hasher.finalize())),
            sha256: self.sha256.map(|hasher| hex_lower(&hasher.finalize())),
            imphash,
            status: "computed",
            skip_reason: None,
        })
    }
}

fn split_import_md5(
    value: Option<String>,
    needs_md5: bool,
    needs_imphash: bool,
) -> (Option<String>, Option<String>) {
    match (needs_md5, needs_imphash, value) {
        (true, true, Some(value)) => (Some(value.clone()), Some(value)),
        (true, false, value) => (value, None),
        (false, true, value) => (None, value),
        _ => (None, None),
    }
}

pub(crate) fn for_each_normalized_import(
    analysis: &PeAnalysis,
    max_name_bytes: usize,
    mut visit: impl FnMut(&str, &str),
) {
    for library in &analysis.imports {
        if library.name_unresolved {
            continue;
        }
        let dll = import_name_prefix(&library.dll, max_name_bytes);
        let Some(name) = normalized_import_library_name(dll) else {
            continue;
        };
        for import in &library.imports {
            if let Some(function) = normalized_import_function_name(dll, import, max_name_bytes) {
                visit(name.as_ref(), function.as_ref());
            }
        }
    }
}

fn import_name_prefix(name: &str, max_bytes: usize) -> &str {
    let mut end = name.len().min(max_bytes);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    &name[..end]
}

fn legacy_import_library_name(dll: &str) -> Cow<'_, str> {
    let mut name = ascii_lowercase_cow(dll);
    // Match ClamAV's import stream, which checks the first dot for a known extension.
    if let Some(dot) = name.find('.')
        && [".dll", ".sys", ".ocx"]
            .iter()
            .any(|extension| name[dot..].starts_with(extension))
    {
        match &mut name {
            Cow::Borrowed(value) => *value = &value[..dot],
            Cow::Owned(value) => value.truncate(dot),
        }
    }
    name
}

fn normalized_import_library_name(dll: &str) -> Option<Cow<'_, str>> {
    let name = legacy_import_library_name(dll.trim());
    (!name.is_empty()).then_some(name)
}

fn normalized_import_function_name<'a>(
    dll: &str,
    import: &'a PeImport,
    max_name_bytes: usize,
) -> Option<Cow<'a, str>> {
    match import {
        PeImport::Name {
            name,
            resolved: true,
            ..
        } => {
            let name = ascii_lowercase_cow(import_name_prefix(name, max_name_bytes).trim());
            (!name.is_empty()).then_some(name)
        }
        PeImport::Name {
            resolved: false, ..
        } => None,
        PeImport::Ordinal(ordinal) => Some(import_ordinals::resolve(dll, *ordinal)),
    }
}

fn align_down(value: u32, alignment: u32) -> u32 {
    if alignment == 0 {
        value
    } else {
        value / alignment * alignment
    }
}

fn align_up(value: u32, alignment: u32) -> u32 {
    if alignment == 0 || value == 0 {
        value
    } else {
        let addend = alignment - 1;
        let Some(adjusted) = value.checked_add(addend) else {
            return u32::MAX / alignment * alignment;
        };
        adjusted / alignment * alignment
    }
}

fn data_directory_name(index: usize) -> &'static str {
    match index {
        0 => "export",
        1 => "import",
        2 => "resource",
        3 => "exception",
        4 => "certificate",
        5 => "base_relocation",
        6 => "debug",
        7 => "architecture",
        8 => "global_pointer",
        9 => "tls",
        10 => "load_config",
        11 => "bound_import",
        12 => "iat",
        13 => "delay_import",
        14 => "clr_runtime_header",
        15 => "reserved",
        _ => "unknown",
    }
}

fn calculate_pe_checksum(bytes: &[u8]) -> u32 {
    let checksum_offset = read_u32_le(bytes, 0x3c)
        .and_then(|pe_offset| usize::try_from(pe_offset).ok())
        .and_then(|pe_offset| pe_offset.checked_add(4 + 20 + 64));
    let mut sum = 0u64;
    let mut i = 0usize;
    while i < bytes.len() {
        if checksum_offset.is_some_and(|offset| i == offset || i == offset + 2) {
            i += 2;
            continue;
        }
        let word = if i + 1 < bytes.len() {
            u64::from(u16::from_le_bytes([bytes[i], bytes[i + 1]]))
        } else {
            u64::from(bytes[i])
        };
        sum = (sum & 0xffff) + word + (sum >> 16);
        i += 2;
    }
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    let folded_sum = u32::try_from(sum).expect("folded PE checksum fits in u32");
    let length_low =
        u32::try_from(bytes.len() & 0xffff_ffffusize).expect("masked PE length fits in u32");
    folded_sum.wrapping_add(length_low)
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let first = needle[0].to_ascii_lowercase();
    let last_start = haystack.len() - needle.len();
    for start in 0..=last_start {
        if haystack[start].to_ascii_lowercase() == first
            && haystack[start..start + needle.len()].eq_ignore_ascii_case(needle)
        {
            return true;
        }
    }
    false
}

fn starts_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .get(..needle.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(needle))
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let raw = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([raw[0], raw[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let raw = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]))
}

fn push_error(errors: &mut Vec<String>, error: &'static str) {
    if errors.len() < MAX_PARSE_ERRORS {
        errors.push(error.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_usize_to_u16(value: usize) -> u16 {
        u16::try_from(value).expect("fixture value fits in u16")
    }

    fn fixture_usize_to_u32(value: usize) -> u32 {
        u32::try_from(value).expect("fixture value fits in u32")
    }

    fn minimal_pe() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x400];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&(0x80u32).to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(PE_SIGNATURE);
        let coff = 0x84;
        bytes[coff..coff + 2].copy_from_slice(&(0x14cu16).to_le_bytes());
        bytes[coff + 2..coff + 4].copy_from_slice(&(1u16).to_le_bytes());
        bytes[coff + 16..coff + 18].copy_from_slice(&(0xe0u16).to_le_bytes());
        bytes[coff + 18..coff + 20].copy_from_slice(&(0x0102u16).to_le_bytes());
        let optional = coff + 20;
        bytes[optional..optional + 2]
            .copy_from_slice(&(IMAGE_NT_OPTIONAL_HDR32_MAGIC).to_le_bytes());
        bytes[optional + 16..optional + 20].copy_from_slice(&(0x1000u32).to_le_bytes());
        bytes[optional + 28..optional + 32].copy_from_slice(&(0x0040_0000_u32).to_le_bytes());
        bytes[optional + 32..optional + 36].copy_from_slice(&(0x1000u32).to_le_bytes());
        bytes[optional + 36..optional + 40].copy_from_slice(&(0x200u32).to_le_bytes());
        bytes[optional + 56..optional + 60].copy_from_slice(&(0x2000u32).to_le_bytes());
        bytes[optional + 60..optional + 64].copy_from_slice(&(0x200u32).to_le_bytes());
        bytes[optional + 68..optional + 70].copy_from_slice(&(3u16).to_le_bytes());
        bytes[optional + 92..optional + 96].copy_from_slice(&(16u32).to_le_bytes());
        let section = optional + 0xe0;
        bytes[section..section + 8].copy_from_slice(b".text\0\0\0");
        bytes[section + 8..section + 12].copy_from_slice(&(0x100u32).to_le_bytes());
        bytes[section + 12..section + 16].copy_from_slice(&(0x1000u32).to_le_bytes());
        bytes[section + 16..section + 20].copy_from_slice(&(0x200u32).to_le_bytes());
        bytes[section + 20..section + 24].copy_from_slice(&(0x200u32).to_le_bytes());
        bytes[section + 36..section + 40].copy_from_slice(&(0x6000_0020_u32).to_le_bytes());
        bytes[0x200..0x204].copy_from_slice(b"\x55\x8b\xec\xc3");
        bytes
    }

    #[test]
    fn embedded_pe_header_probe_rejects_structural_errors() {
        let probe = |bytes: &[u8]| {
            probe_header(bytes.len(), |at, size| {
                Ok::<_, std::convert::Infallible>(&bytes[at..at + size])
            })
            .unwrap()
        };
        let mut bytes = minimal_pe();
        assert!(probe(&bytes));
        assert!(!probe(&bytes[..0x180]));
        bytes[0x86..0x88].fill(0);
        assert!(!probe(&bytes));
        bytes[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        bytes[0xa8..0xac].copy_from_slice(&0x2800u32.to_le_bytes());
        assert!(!probe(&bytes));
        bytes[0xa8..0xac].fill(0);
        assert!(probe(&bytes));
    }

    #[test]
    fn header_probe_reads_only_bounded_headers_at_a_distant_pe_offset() {
        let mut bytes = minimal_pe();
        let pe_offset = 0x4000_0000;
        bytes[0x3c..0x40].copy_from_slice(&0x4000_0000u32.to_le_bytes());
        let mut reads = Vec::new();
        let probed = probe_header(pe_offset + 0x1000_0000, |at, size| {
            reads.push((at, size));
            if at == 0 && size == 64 {
                return Ok(&bytes[..64]);
            }
            let start = at
                .checked_sub(pe_offset)
                .and_then(|at| 0x80usize.checked_add(at))
                .ok_or("probe read outside the PE headers")?;
            bytes[..0x1a0]
                .get(start..start + size)
                .ok_or("probe read outside the PE headers")
        });
        assert_eq!(probed, Ok(true));
        assert_eq!(
            reads,
            [
                (0, 64),
                (pe_offset, 24),
                (pe_offset, 24 + 224),
                (pe_offset + 24 + 224, 40),
            ]
        );
    }

    fn minimal_pe_with_png_resource() -> Vec<u8> {
        minimal_pe_with_resource(&minimal_png())
    }

    fn minimal_pe_with_resource(payload: &[u8]) -> Vec<u8> {
        let mut bytes = minimal_pe();
        let required_len = 0x380usize + payload.len();
        if required_len > bytes.len() {
            bytes.resize(required_len, 0);
            let section = 0x84 + 20 + 0xe0;
            let raw_size = fixture_usize_to_u32(required_len - 0x200);
            bytes[section + 8..section + 12].copy_from_slice(&raw_size.to_le_bytes());
            bytes[section + 16..section + 20].copy_from_slice(&raw_size.to_le_bytes());
        }
        let optional = 0x84 + 20;
        let resource_directory = optional + 96 + IMAGE_DIRECTORY_ENTRY_RESOURCE * 8;
        bytes[resource_directory..resource_directory + 4]
            .copy_from_slice(&(0x1100u32).to_le_bytes());
        bytes[resource_directory + 4..resource_directory + 8]
            .copy_from_slice(&(0x90u32).to_le_bytes());

        let base = 0x300usize;
        bytes[base + 14..base + 16].copy_from_slice(&(1u16).to_le_bytes());
        bytes[base + 16..base + 20].copy_from_slice(&(10u32).to_le_bytes());
        bytes[base + 20..base + 24].copy_from_slice(&(0x8000_0020u32).to_le_bytes());

        let name_dir = base + 0x20;
        bytes[name_dir + 14..name_dir + 16].copy_from_slice(&(1u16).to_le_bytes());
        bytes[name_dir + 16..name_dir + 20].copy_from_slice(&(1u32).to_le_bytes());
        bytes[name_dir + 20..name_dir + 24].copy_from_slice(&(0x8000_0040u32).to_le_bytes());

        let lang_dir = base + 0x40;
        bytes[lang_dir + 14..lang_dir + 16].copy_from_slice(&(1u16).to_le_bytes());
        bytes[lang_dir + 16..lang_dir + 20].copy_from_slice(&(1033u32).to_le_bytes());
        bytes[lang_dir + 20..lang_dir + 24].copy_from_slice(&(0x60u32).to_le_bytes());

        let data_entry = base + 0x60;
        bytes[data_entry..data_entry + 4].copy_from_slice(&(0x1180u32).to_le_bytes());
        bytes[data_entry + 4..data_entry + 8]
            .copy_from_slice(&fixture_usize_to_u32(payload.len()).to_le_bytes());
        bytes[0x380..0x380 + payload.len()].copy_from_slice(payload);
        bytes
    }

    fn pe_with_many_root_resource_entries(entry_count: usize) -> Vec<u8> {
        let mut bytes = minimal_pe();
        let base = 0x300usize;
        let table_size = 16usize + entry_count.saturating_mul(8);
        let required_len = base.saturating_add(table_size);
        if required_len > bytes.len() {
            bytes.resize(required_len, 0);
            let section = 0x84 + 20 + 0xe0;
            let raw_size = fixture_usize_to_u32(required_len - 0x200);
            bytes[section + 8..section + 12].copy_from_slice(&raw_size.to_le_bytes());
            bytes[section + 16..section + 20].copy_from_slice(&raw_size.to_le_bytes());
        }
        let optional = 0x84 + 20;
        let resource_directory = optional + 96 + IMAGE_DIRECTORY_ENTRY_RESOURCE * 8;
        bytes[resource_directory..resource_directory + 4]
            .copy_from_slice(&(0x1100u32).to_le_bytes());
        bytes[resource_directory + 4..resource_directory + 8]
            .copy_from_slice(&fixture_usize_to_u32(table_size).to_le_bytes());
        bytes[base + 14..base + 16]
            .copy_from_slice(&fixture_usize_to_u16(entry_count).to_le_bytes());
        bytes
    }

    fn minimal_png() -> Vec<u8> {
        b"\x89PNG\r\n\x1a\n\0\0\0\0IEND\xae\x42\x60\x82".to_vec()
    }

    fn minimal_empty_zip() -> Vec<u8> {
        b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0".to_vec()
    }

    fn minimal_pdf() -> Vec<u8> {
        b"%PDF-1.7\n%%EOF\n".to_vec()
    }

    fn minimal_embedded_pe() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x200];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&(0x80u32).to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(PE_SIGNATURE);
        let coff = 0x84;
        bytes[coff..coff + 2].copy_from_slice(&(0x14cu16).to_le_bytes());
        bytes[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        bytes[coff + 16..coff + 18].copy_from_slice(&(0xe0u16).to_le_bytes());
        let optional = coff + 20;
        bytes[optional..optional + 2]
            .copy_from_slice(&(IMAGE_NT_OPTIONAL_HDR32_MAGIC).to_le_bytes());
        bytes[optional + 60..optional + 64].copy_from_slice(&(0x200u32).to_le_bytes());
        bytes
    }

    #[test]
    fn normalizes_dll_specific_ordinals_like_named_imports() {
        for (dll, ordinal, name) in [
            ("WS2_32.DLL", 1, "accept"),
            ("wsock32.dll", 1, "accept"),
            ("oleaut32.dll", 2, "sysallocstring"),
            ("other.dll", 1, "ord1"),
            ("ws2_32.sys", 1, "ord1"),
            ("ws2_32.dll", u64::from(u16::MAX), "ord65535"),
        ] {
            assert_eq!(
                normalized_import_function_name(
                    dll,
                    &PeImport::Ordinal(ordinal),
                    LEGACY_IMPORT_NAME_BYTES
                )
                .as_deref(),
                Some(name)
            );
        }
    }

    #[test]
    fn pe_uses_sector_alignment_when_raw_sections_disagree_with_the_header() {
        let mut bytes = minimal_pe();
        bytes.resize(0x800, 0);
        let optional = 0x98;
        let section = optional + 0xe0;
        bytes[optional + 36..optional + 40].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[section + 20..section + 24].copy_from_slice(&0x600_u32.to_le_bytes());

        let analysis = analyze(&bytes);
        assert_eq!(analysis.file_alignment, Some(0x1000));
        assert_eq!(analysis.sections[0].raw_offset, 0x600);
        assert_eq!(analysis.sections[0].raw_size, 0x200);
        assert_eq!(analysis.entrypoint_offset, Some(0x600));
    }

    #[test]
    fn parses_minimal_pe32_headers_and_sections() {
        let analysis = analyze(&minimal_pe());

        assert!(analysis.is_pe);
        assert!(analysis.is_32bit);
        assert!(!analysis.is_64bit);
        assert_eq!(analysis.machine, Some(0x14c));
        assert_eq!(analysis.entrypoint_rva, Some(0x1000));
        assert_eq!(analysis.entrypoint_offset, Some(0x200));
        assert_eq!(analysis.sections.len(), 1);
        assert_eq!(analysis.sections[0].name, ".text");
        assert_eq!(analysis.sections[0].start, 0x200);
        assert_eq!(analysis.sections[0].end, 0x400);
    }

    #[test]
    fn target_info_reads_a_remote_header_without_reading_the_gap_or_overlay() {
        let mut bytes = minimal_pe();
        let pe_offset = 0x10_000;
        bytes.resize(0x20_000, 0);
        bytes.copy_within(0x80..0x1a0, pe_offset);
        bytes[0x3c..0x40].copy_from_slice(&fixture_usize_to_u32(pe_offset).to_le_bytes());
        let reads = std::cell::Cell::new(0);
        let targeted = analyze_target_info(bytes.len(), |offset, size| {
            reads.set(reads.get() + size);
            bytes.get(offset..offset + size)
        })
        .unwrap();
        let full = analyze(&bytes);
        assert_eq!(targeted.sections, full.sections);
        assert_eq!(targeted.entrypoint_offset, full.entrypoint_offset);
        assert_eq!(targeted.data_directories, full.data_directories);
        assert_eq!(targeted.overlay, full.overlay);
        assert!(reads.get() < 512);
    }

    #[test]
    fn version_info_walk_returns_payload_ranges_without_reading_payloads() {
        let mut bytes = minimal_pe_with_resource(&[0; 64]);
        bytes[0x310..0x314].copy_from_slice(&16_u32.to_le_bytes());
        let analysis =
            analyze_target_info(bytes.len(), |at, size| bytes.get(at..at + size)).unwrap();
        let payloads = version_info_resource_ranges(bytes.len(), &analysis, &|at, size| {
            assert!(at + size <= 0x380);
            bytes.get(at..at + size)
        });
        assert_eq!(payloads, vec![0x380..0x3c0]);
    }

    #[test]
    fn unpack_preflight_keeps_redirected_nspack_candidates() {
        let mut bytes = minimal_pe();
        let analysis = analyze(&bytes);
        assert!(!may_unpack(&bytes, &analysis, |_| true));
        bytes[0x200] = 0xe9;
        assert!(may_unpack(&bytes, &analysis, |name| name == "nspack"));
    }

    #[test]
    fn computes_requested_section_hashes_only() {
        let mut bytes = minimal_pe();
        bytes[0x200..0x203].copy_from_slice(b"abc");
        let expected_sha1 = hex_lower(&Sha1::digest(&bytes[0x200..0x400]));
        let analysis = analyze_with_options(
            &bytes,
            PeAnalysisOptions {
                section_hashes: PeHashAlgorithmSet {
                    sha1: true,
                    ..PeHashAlgorithmSet::default()
                },
                ..PeAnalysisOptions::default()
            },
        );

        assert_eq!(
            analysis.sections[0].sha1.as_deref(),
            Some(expected_sha1.as_str())
        );
        assert_eq!(analysis.sections[0].hash_size, Some(0x200));
        assert_eq!(analysis.sections[0].md5, None);
        assert_eq!(analysis.sections[0].sha256, None);
    }

    #[test]
    fn omits_section_hashes_without_hash_options() {
        let analysis = analyze(&minimal_pe());

        assert_eq!(analysis.sections[0].md5, None);
        assert_eq!(analysis.sections[0].sha1, None);
        assert_eq!(analysis.sections[0].sha256, None);
        assert_eq!(analysis.sections[0].hash_size, None);
    }

    fn calculate_pe_import_hashes(
        analysis: &PeAnalysis,
        algorithms: PeHashAlgorithmSet,
        calculate_imphash: bool,
    ) -> Option<PeImportHashAnalysis> {
        let mut hasher = PeImportHasher::new(algorithms, calculate_imphash)?;
        hasher.imports_omitted = analysis
            .imports
            .iter()
            .any(|library| library.imports_omitted != 0);
        for_each_normalized_import(analysis, LEGACY_IMPORT_NAME_BYTES, |dll, function| {
            hasher.add_import(dll, function)
        });
        hasher.finish()
    }

    #[test]
    fn import_hashes_match_for_named_and_ordinal_winsock_imports() {
        let mut analysis = PeAnalysis {
            imports: vec![PeImportLibrary {
                dll: "WS2_32.dll".to_owned(),
                imports: vec![PeImport::Ordinal(1)],
                ..PeImportLibrary::default()
            }],
            ..PeAnalysis::default()
        };
        let algorithms = PeHashAlgorithmSet {
            md5: true,
            sha1: true,
            sha256: true,
        };
        let ordinal = calculate_pe_import_hashes(&analysis, algorithms, true).unwrap();
        analysis.imports[0].imports[0] = PeImport::Name {
            name: "accept".to_owned(),
            hint: 0,
            resolved: true,
        };
        let named = calculate_pe_import_hashes(&analysis, algorithms, true).unwrap();
        assert_eq!(ordinal, named);
    }

    #[test]
    fn missing_virtual_size_uses_available_raw_section_bytes() {
        let mut bytes = minimal_pe();
        let section = 0x98 + 0xe0;
        bytes[section + 8..section + 12].fill(0);
        bytes[section + 16..section + 20].copy_from_slice(&0x20000u32.to_le_bytes());

        let analysis = analyze(&bytes);
        assert_eq!(analysis.sections[0].raw_size, 0x200);
        assert_eq!(analysis.sections[0].virtual_size, 0x1000);
        assert!(
            analysis
                .parse_errors
                .iter()
                .any(|reason| reason == "section_raw_data_truncated")
        );
    }

    #[test]
    fn import_signature_names_use_the_legacy_byte_limit() {
        let mut bytes = minimal_pe();
        bytes.resize(0xb00, 0);
        let import = 0x98 + 104;
        bytes[import..import + 4].copy_from_slice(&0x1100u32.to_le_bytes());
        bytes[import + 4..import + 8].copy_from_slice(&40u32.to_le_bytes());
        bytes[0x300..0x304].copy_from_slice(&0x800u32.to_le_bytes());
        bytes[0x30c..0x310].copy_from_slice(&0x500u32.to_le_bytes());
        bytes[0x800..0x804].copy_from_slice(&0x840u32.to_le_bytes());
        let library = format!("Lib{}.dll", "a".repeat(300));
        let function = format!("Function{}", "b".repeat(300));
        bytes[0x500..0x500 + library.len()].copy_from_slice(library.as_bytes());
        bytes[0x842..0x842 + function.len()].copy_from_slice(function.as_bytes());

        let expected_stream = format!(
            "{}.{}",
            library[..256].to_ascii_lowercase(),
            function[..256].to_ascii_lowercase(),
        );
        let expected = hex_lower(&Md5::digest(expected_stream.as_bytes()));
        for collect_imports in [false, true] {
            let analysis = analyze_with_options(
                &bytes,
                PeAnalysisOptions {
                    collect_imports,
                    calculate_imphash: true,
                    ..PeAnalysisOptions::default()
                },
            );
            let hashes = analysis
                .import_hashes
                .as_ref()
                .expect("legacy import digest");
            assert_eq!(hashes.imphash.as_deref(), Some(expected.as_str()));
            if collect_imports {
                let mut names = Vec::new();
                for_each_normalized_import(&analysis, usize::MAX, |dll, name| {
                    names.push((dll.to_owned(), name.to_owned()));
                });
                assert_eq!(
                    names,
                    [(
                        library[..library.len() - 4].to_ascii_lowercase(),
                        function.to_ascii_lowercase()
                    )]
                );
            }
        }
    }

    #[test]
    fn resources_cannot_claim_payload_bytes_from_the_overlay() {
        let mut bytes = minimal_pe_with_png_resource();
        let png = minimal_png();
        bytes[0x360..0x364].copy_from_slice(&0x11fcu32.to_le_bytes());
        bytes.truncate(0x3fc);
        bytes.extend_from_slice(&png);
        let analysis = analyze_with_options(&bytes, PeAnalysisOptions::default());
        assert_eq!(analysis.resources[0].file_offset, None);
        assert!(analysis.resource_children.is_empty());
    }

    #[test]
    fn ordinal_only_exports_stop_at_the_function_mapping_boundary() {
        let mut bytes = minimal_pe();
        bytes.extend_from_slice(&0x1100u32.to_le_bytes());
        let directory = 0x98 + 96;
        bytes[directory..directory + 4].copy_from_slice(&0x1080u32.to_le_bytes());
        bytes[directory + 4..directory + 8].copy_from_slice(&40u32.to_le_bytes());
        bytes[0x290..0x294].copy_from_slice(&1u32.to_le_bytes());
        bytes[0x294..0x298].copy_from_slice(&2u32.to_le_bytes());
        bytes[0x29c..0x2a0].copy_from_slice(&0x11fcu32.to_le_bytes());
        bytes[0x3fc..0x400].copy_from_slice(&0x1000u32.to_le_bytes());

        let analysis = analyze_with_options(&bytes, PeAnalysisOptions::default());
        assert_eq!(analysis.exports.len(), 1);
        assert_eq!(analysis.exports[0].ordinal, 1);
        assert!(analysis.exports[0].name.is_none());
        assert_eq!(analysis.exports[0].file_offset, Some(0x200));
        assert!(
            analysis
                .parse_errors
                .iter()
                .any(|error| error == "export_function_record_truncated")
        );
    }

    #[test]
    fn import_mapping_extends_only_across_contiguous_raw_and_virtual_ranges() {
        let first = PeSection {
            virtual_address: 0x1000,
            virtual_size: 0x100,
            raw_offset: 0x200,
            raw_size: 0x100,
            ..PeSection::default()
        };
        for (rva, raw, expected_end) in [
            (0x1100, 0x300, 0x310),
            (0x1101, 0x300, 0x300),
            (0x1100, 0x301, 0x300),
        ] {
            let sections = [
                first.clone(),
                PeSection {
                    virtual_address: rva,
                    raw_offset: raw,
                    ..first.clone()
                },
            ];
            let mut mapper = PeRvaMapper::new(&sections, 0x200, 0x500);
            assert_eq!(
                mapper.contiguous_prefix(0x10f0, 32),
                Some(0x2f0..expected_end)
            );
        }
    }

    #[test]
    fn import_hash_covers_adjacent_thunks_and_rejects_a_truncated_prefix() {
        let mut bytes = [0; 0x300];
        let section = PeSection {
            virtual_address: 0x1000,
            virtual_size: 0x100,
            raw_offset: 0x100,
            raw_size: 0x100,
            ..PeSection::default()
        };
        bytes[0x100..0x104].copy_from_slice(&0x10fcu32.to_le_bytes());
        bytes[0x10c..0x110].copy_from_slice(&0x1040u32.to_le_bytes());
        bytes[0x140..0x149].copy_from_slice(b"demo.dll\0");
        bytes[0x1fc..0x200].copy_from_slice(&0x8000_0001u32.to_le_bytes());
        bytes[0x200..0x204].copy_from_slice(&0x8000_0002u32.to_le_bytes());
        let directory = PeDataDirectory {
            index: 1,
            name: "import",
            rva: 0x1000,
            size: 40,
            file_offset: None,
        };
        let options = PeAnalysisOptions {
            calculate_imphash: true,
            ..PeAnalysisOptions::default()
        };
        for (second_rva, expected) in [
            (
                0x1100,
                Some(hex_lower(&Md5::digest(b"demo.ord1,demo.ord2"))),
            ),
            (0x1101, None),
        ] {
            let mut analysis = PeAnalysis {
                sections: vec![
                    section.clone(),
                    PeSection {
                        virtual_address: second_rva,
                        raw_offset: 0x200,
                        ..section.clone()
                    },
                ],
                ..PeAnalysis::default()
            };
            parse_imports(&bytes, &directory, false, &mut analysis, options);
            assert_eq!(
                analysis.import_hashes.and_then(|hash| hash.imphash),
                expected
            );
        }
    }

    #[test]
    fn import_tables_cannot_read_past_their_file_backed_mapping() {
        let mut bytes = [0; 0xa0];
        let section = PeSection {
            virtual_address: 0x1000,
            virtual_size: 0x20,
            raw_offset: 0x40,
            raw_size: 0x20,
            ..PeSection::default()
        };
        bytes[0x50..0x54].copy_from_slice(&0x101cu32.to_le_bytes());
        bytes[0x54..0x58].copy_from_slice(&0x8000_0001u32.to_le_bytes());
        bytes[0x58..0x5c].copy_from_slice(&0x8000_0007u32.to_le_bytes());
        bytes[0x5e..0x60].copy_from_slice(b"AB");
        bytes[0x60..0x64].copy_from_slice(&0x8000_0043u32.to_le_bytes());
        let mut rvas = PeRvaMapper::new(std::slice::from_ref(&section), 0x40, bytes.len());
        let mut errors = Vec::new();

        let thunk_range = rvas.file_range(0x1010);
        let mut remaining_thunks = MAX_IMPORT_THUNKS;
        let (imports, _, _) = parse_import_thunks(
            &bytes,
            thunk_range,
            false,
            &mut rvas,
            &mut errors,
            PeImportWalk {
                retained_limit: MAX_IMPORTS_PER_DLL,
                remaining_thunks: &mut remaining_thunks,
                emit: None,
            },
        );
        assert!(matches!(
            &imports[0],
            PeImport::Name {
                resolved: false,
                ..
            }
        ));
        assert_eq!(imports.len(), 4);
        assert_eq!(errors, ["import_thunk_truncated"]);
        assert!(!imports.contains(&PeImport::Ordinal(0x43)));
        assert!(rvas.file_range(0x80).is_none());
        assert!(read_rva_c_string_cached(&bytes, 0x101e, &mut rvas).is_none());
    }

    #[test]
    fn packer_probe_does_not_read_past_the_entrypoint_mapping() {
        let mut bytes = minimal_pe();
        bytes[0xa8..0xac].copy_from_slice(&0x11ffu32.to_le_bytes());
        bytes.extend_from_slice(b"UPX!");
        let analysis = analyze_with_options(&bytes, PeAnalysisOptions::default());
        assert_eq!(
            analysis.entrypoint_file_range(bytes.len()),
            Some(0x3ff..0x400)
        );
        assert!(!analysis.packers.iter().any(|packer| packer.name == "upx"));

        bytes[0xa8..0xac].fill(0);
        let analysis = analyze_with_options(&bytes, PeAnalysisOptions::default());
        assert_eq!(analysis.entrypoint_rva, Some(0));
        assert_eq!(analysis.entrypoint_offset, Some(0));
        assert!(analysis.entrypoint_file_range(bytes.len()).is_none());
    }

    #[test]
    fn readable_first_thunk_is_used_when_original_thunk_has_no_complete_entry() {
        let mut bytes = minimal_pe();
        let import = 0x98 + 104;
        bytes[import..import + 4].copy_from_slice(&0x1100u32.to_le_bytes());
        bytes[import + 4..import + 8].copy_from_slice(&40u32.to_le_bytes());
        bytes[0x300..0x304].copy_from_slice(&0x11ffu32.to_le_bytes());
        bytes[0x30c..0x310].copy_from_slice(&0x1140u32.to_le_bytes());
        bytes[0x310..0x314].copy_from_slice(&0x1180u32.to_le_bytes());
        bytes[0x340..0x349].copy_from_slice(b"demo.dll\0");
        bytes[0x380..0x384].copy_from_slice(&0x8000_0007u32.to_le_bytes());

        let analysis = analyze_with_options(&bytes, PeAnalysisOptions::default());
        assert_eq!(analysis.imports[0].imports, [PeImport::Ordinal(7)]);
    }

    #[test]
    fn a_zero_resource_rva_never_maps_the_header() {
        let mut rvas = PeRvaMapper::new(&[], 0x200, 0x400);
        let directory = PeDataDirectory {
            index: IMAGE_DIRECTORY_ENTRY_RESOURCE,
            name: data_directory_name(IMAGE_DIRECTORY_ENTRY_RESOURCE),
            rva: 0,
            size: 32,
            file_offset: None,
        };
        assert!(resource_directory_range(&mut rvas, &directory).is_none());
    }

    #[test]
    fn import_inventory_and_legacy_hash_use_their_directory_boundaries() {
        let mut bytes = minimal_pe();
        let import = 0x98 + 104;
        bytes[import..import + 4].copy_from_slice(&0x1100u32.to_le_bytes());
        bytes[0x300..0x304].copy_from_slice(&0x1180u32.to_le_bytes());
        bytes[0x30c..0x310].copy_from_slice(&0x1140u32.to_le_bytes());
        bytes[0x314..0x318].copy_from_slice(&0x1190u32.to_le_bytes());
        bytes[0x320..0x324].copy_from_slice(&0x1160u32.to_le_bytes());
        bytes[0x340..0x349].copy_from_slice(b"demo.dll\0");
        bytes[0x360..0x36a].copy_from_slice(b"extra.dll\0");
        bytes[0x380..0x384].copy_from_slice(&0x11c0u32.to_le_bytes());
        bytes[0x390..0x394].copy_from_slice(&0x11d0u32.to_le_bytes());
        bytes[0x3c2..0x3c7].copy_from_slice(b"Func\0");
        bytes[0x3d2..0x3d8].copy_from_slice(b"Other\0");

        let expected = hex_lower(&Md5::digest(b"demo.func"));
        for (size, expected_libraries) in [(21u32, 1), (32, 1), (39, 1), (40, 2)] {
            bytes[import + 4..import + 8].copy_from_slice(&size.to_le_bytes());
            let analysis = analyze_with_options(
                &bytes,
                PeAnalysisOptions {
                    calculate_imphash: true,
                    ..PeAnalysisOptions::default()
                },
            );
            assert_eq!(analysis.imports.len(), expected_libraries);
            let hashes = analysis
                .import_hashes
                .expect("import hash bounded by the directory");
            assert_eq!(hashes.imphash.as_deref(), Some(expected.as_str()));
        }

        bytes[import + 4..import + 8].copy_from_slice(&0x200u32.to_le_bytes());
        let analysis = analyze_with_options(
            &bytes,
            PeAnalysisOptions {
                calculate_imphash: true,
                ..PeAnalysisOptions::default()
            },
        );
        assert!(analysis.imports.is_empty());
        assert!(analysis.import_hashes.is_none());
    }

    #[test]
    fn import_hashes_keep_real_names_that_resemble_parse_diagnostics() {
        let mut bytes = minimal_pe();
        let import = 0x98 + 104;
        bytes[import..import + 4].copy_from_slice(&0x1100u32.to_le_bytes());
        bytes[import + 4..import + 8].copy_from_slice(&40u32.to_le_bytes());
        bytes[0x300..0x304].copy_from_slice(&0x11c0u32.to_le_bytes());
        bytes[0x30c..0x310].copy_from_slice(&0x1140u32.to_le_bytes());
        bytes[0x340..0x354].copy_from_slice(b"unmapped_plugin.dll\0");
        bytes[0x382..0x392].copy_from_slice(b"unmapped_buffer\0");
        bytes[0x3a2..0x3b2].copy_from_slice(b"unreadable_data\0");
        for (index, rva) in [0x1180u32, 0x1300, 0x11a0].into_iter().enumerate() {
            let offset = 0x3c0 + 4 * index;
            bytes[offset..offset + 4].copy_from_slice(&rva.to_le_bytes());
        }

        let expected = hex_lower(&Md5::digest(
            b"unmapped_plugin.unmapped_buffer,unmapped_plugin.unreadable_data",
        ));
        for collect_imports in [true, false] {
            let options = PeAnalysisOptions {
                collect_imports,
                calculate_imphash: true,
                ..PeAnalysisOptions::default()
            };
            let analysis = analyze_with_options(&bytes, options);
            let hashes = analysis.import_hashes.as_ref().expect("real import names");
            assert_eq!(hashes.imphash.as_deref(), Some(expected.as_str()));
            if collect_imports {
                let mut imports = Vec::new();
                for_each_normalized_import(&analysis, usize::MAX, |dll, function| {
                    imports.push(format!("{dll}.{function}"));
                });
                assert_eq!(
                    imports,
                    [
                        "unmapped_plugin.unmapped_buffer",
                        "unmapped_plugin.unreadable_data"
                    ]
                );
            } else {
                assert!(analysis.imports.is_empty());
            }
        }

        bytes[0x30c..0x310].copy_from_slice(&0x1300u32.to_le_bytes());
        let analysis = analyze_with_options(
            &bytes,
            PeAnalysisOptions {
                calculate_imphash: true,
                ..PeAnalysisOptions::default()
            },
        );
        assert!(analysis.imports[0].name_unresolved);
        assert_eq!(
            analysis
                .import_hashes
                .as_ref()
                .and_then(|hashes| hashes.skip_reason),
            Some("imports_omitted")
        );
    }

    #[test]
    fn import_hashes_use_normalized_import_stream() {
        let mut analysis = PeAnalysis::default();
        analysis.imports.push(PeImportLibrary {
            dll: "KERNEL32.dll".to_owned(),
            imports: vec![PeImport::Name {
                name: "CreateFileA".to_owned(),
                hint: 0,
                resolved: true,
            }],
            ..PeImportLibrary::default()
        });
        let normalized = b"kernel32.createfilea";
        let expected_md5 = hex_lower(&Md5::digest(normalized));
        let expected_sha256 = hex_lower(&Sha256::digest(normalized));
        let hashes = calculate_pe_import_hashes(
            &analysis,
            PeHashAlgorithmSet {
                md5: true,
                sha256: true,
                ..PeHashAlgorithmSet::default()
            },
            true,
        )
        .expect("import hashes");

        assert_eq!(hashes.size, normalized.len() as u64);
        assert_eq!(hashes.md5.as_deref(), Some(expected_md5.as_str()));
        assert_eq!(hashes.sha1, None);
        assert_eq!(hashes.sha256.as_deref(), Some(expected_sha256.as_str()));
        assert_eq!(hashes.status, "computed");
        assert_eq!(hashes.imphash.as_deref(), Some(expected_md5.as_str()));

        let imphash_only =
            calculate_pe_import_hashes(&analysis, PeHashAlgorithmSet::default(), true)
                .expect("imphash-only import hash");
        assert_eq!(imphash_only.md5, None);
        assert_eq!(imphash_only.imphash.as_deref(), Some(expected_md5.as_str()));
    }

    #[test]
    fn import_hashes_skip_truncated_import_inventory() {
        let mut analysis = PeAnalysis::default();
        analysis.imports.push(PeImportLibrary {
            dll: "KERNEL32.dll".to_owned(),
            imports_omitted: 1,
            ..PeImportLibrary::default()
        });
        let hashes = calculate_pe_import_hashes(&analysis, PeHashAlgorithmSet::default(), true)
            .expect("not-computed import hash status");

        assert_eq!(hashes.status, "not_computed");
        assert_eq!(hashes.skip_reason, Some("imports_omitted"));
        assert_eq!(hashes.md5, None);
        assert_eq!(hashes.imphash, None);
    }

    #[test]
    fn import_hashes_include_libraries_beyond_inventory_limit() {
        let descriptor_count = MAX_RETAINED_IMPORT_DLLS + 1;
        let mut bytes = vec![0; 0x1000];
        let descriptor_base = 0x100;
        for index in 0..descriptor_count {
            let offset = descriptor_base + index * 20;
            bytes[offset..offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
            bytes[offset + 12..offset + 16].copy_from_slice(&0xd00u32.to_le_bytes());
            bytes[offset + 16..offset + 20].copy_from_slice(&0xd20u32.to_le_bytes());
        }
        let last_name_offset = descriptor_base + (descriptor_count - 1) * 20 + 12;
        bytes[last_name_offset..last_name_offset + 4].copy_from_slice(&0xd80u32.to_le_bytes());
        bytes[0xd00..0xd09].copy_from_slice(b"demo.dll\0");
        bytes[0xd80..0xd8f].copy_from_slice(b"demo.extra.dll\0");
        bytes[0xd20..0xd24].copy_from_slice(&0xd40u32.to_le_bytes());
        bytes[0xd42..0xd47].copy_from_slice(b"Func\0");

        let directory = PeDataDirectory {
            index: 1,
            name: "Import",
            rva: 0x100,
            size: ((descriptor_count + 1) * 20) as u32,
            file_offset: None,
        };
        let mut analysis = PeAnalysis {
            size_of_headers: Some(0xe00),
            ..PeAnalysis::default()
        };
        parse_imports(
            &bytes,
            &directory,
            false,
            &mut analysis,
            PeAnalysisOptions {
                calculate_imphash: true,
                ..PeAnalysisOptions::default()
            },
        );

        assert_eq!(analysis.imports.len(), MAX_RETAINED_IMPORT_DLLS);
        let mut imports = vec!["demo.func"; descriptor_count - 1];
        imports.push("demo.extra.dll.func");
        let normalized = imports.join(",");
        let expected = hex_lower(&Md5::digest(normalized.as_bytes()));
        let hashes = analysis
            .import_hashes
            .expect("complete requested import hash");
        assert_eq!(hashes.size, normalized.len() as u64);
        assert_eq!(hashes.imphash.as_deref(), Some(expected.as_str()));
    }

    #[test]
    fn import_digest_includes_thunks_beyond_the_retained_metadata_limit() {
        let thunk_count = MAX_IMPORTS_PER_DLL + 1;
        let table = 0x100usize;
        let mut bytes = vec![0; table + (thunk_count + 1) * 4];
        bytes[0x2c..0x30].copy_from_slice(&0x80u32.to_le_bytes());
        bytes[0x30..0x34].copy_from_slice(&0x100u32.to_le_bytes());
        bytes[0x80..0x89].copy_from_slice(b"demo.dll\0");
        for index in 0..thunk_count {
            let offset = table + index * 4;
            let ordinal = if index == thunk_count - 1 { 2 } else { 1 };
            bytes[offset..offset + 4].copy_from_slice(&(0x8000_0000u32 | ordinal).to_le_bytes());
        }
        let directory = PeDataDirectory {
            index: 1,
            name: "Import",
            rva: 0x20,
            size: 40,
            file_offset: None,
        };
        let mut analysis = PeAnalysis {
            size_of_headers: Some(u32::try_from(bytes.len()).unwrap()),
            ..PeAnalysis::default()
        };
        let options = PeAnalysisOptions {
            calculate_imphash: true,
            ..PeAnalysisOptions::default()
        };
        parse_imports(&bytes, &directory, false, &mut analysis, options);
        assert_eq!(analysis.imports[0].imports.len(), MAX_IMPORTS_PER_DLL);
        assert_eq!(analysis.imports[0].imports_omitted, 1);
        let mut normalized = vec!["demo.ord1"; MAX_IMPORTS_PER_DLL];
        normalized.push("demo.ord2");
        let expected = hex_lower(&Md5::digest(normalized.join(",").as_bytes()));
        let hashes = analysis.import_hashes.expect("complete import hash");
        assert_eq!(hashes.imphash.as_deref(), Some(expected.as_str()));
    }

    fn parse_test_thunks(
        bytes: &[u8],
        is_64bit: bool,
        parse_errors: &mut Vec<String>,
    ) -> (Vec<PeImport>, usize) {
        let mut remaining_thunks = MAX_IMPORT_THUNKS;
        let (imports, omitted, _) = parse_import_thunks(
            bytes,
            Some(0..bytes.len()),
            is_64bit,
            &mut PeRvaMapper::new(&[], 0, bytes.len()),
            parse_errors,
            PeImportWalk {
                retained_limit: MAX_IMPORTS_PER_DLL,
                remaining_thunks: &mut remaining_thunks,
                emit: None,
            },
        );
        (imports, omitted)
    }

    #[test]
    fn overwide_pe64_import_name_rva_does_not_repeat_thunk() {
        let mut bytes = vec![0; 24];
        bytes[0..8].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        bytes[8..16].copy_from_slice(&0x8000_0000_0000_0001u64.to_le_bytes());
        let mut parse_errors = Vec::new();

        let (imports, omitted) = parse_test_thunks(&bytes, true, &mut parse_errors);

        assert_eq!(imports.len(), 2);
        assert_eq!(imports[1], PeImport::Ordinal(1));
        assert_eq!(omitted, 0);
        assert_eq!(parse_errors, ["import_name_rva_overflow"]);
    }

    #[test]
    fn import_thunks_stop_after_per_dll_limit() {
        let thunk_count = MAX_IMPORTS_PER_DLL + 64;
        let mut bytes = vec![0u8; thunk_count * 4];
        for index in 0..thunk_count {
            let offset = index * 4;
            bytes[offset..offset + 4].copy_from_slice(&0x8000_0001u32.to_le_bytes());
        }
        let mut parse_errors = Vec::new();

        let (imports, omitted) = parse_test_thunks(&bytes, false, &mut parse_errors);

        assert_eq!(imports.len(), MAX_IMPORTS_PER_DLL);
        assert_eq!(omitted, 1);
        assert!(
            parse_errors
                .iter()
                .any(|error| error == "import_thunks_omitted"),
            "{parse_errors:?}"
        );
    }

    #[test]
    fn rejects_non_pe_without_panicking() {
        let analysis = analyze(b"not a pe");

        assert!(!analysis.is_pe);
        assert!(
            analysis
                .parse_errors
                .contains(&"pe_header_too_short".to_owned())
        );
    }

    #[test]
    fn detects_upx_section_names() {
        let mut bytes = minimal_pe();
        let section = 0x84 + 20 + 0xe0;
        bytes[section..section + 8].copy_from_slice(b"UPX0\0\0\0\0");

        let analysis = analyze(&bytes);

        assert_eq!(analysis.packers.len(), 1);
        assert_eq!(analysis.packers[0].name, "upx");
        assert_eq!(analysis.unpacked_children[0].status, "not_unpacked");
    }

    #[test]
    fn structural_upx_section_pair_without_valid_payload_remains_probe_only() {
        let mut bytes = minimal_pe();
        let coff = 0x84;
        bytes[coff + 2..coff + 4].copy_from_slice(&(2u16).to_le_bytes());
        let optional = coff + 20;
        bytes[optional + 16..optional + 20].copy_from_slice(&(0x2000u32).to_le_bytes());
        bytes[optional + 56..optional + 60].copy_from_slice(&(0x3000u32).to_le_bytes());
        let section = optional + 0xe0;

        bytes[section..section + 8].copy_from_slice(b"CODE\0\0\0\0");
        bytes[section + 8..section + 12].copy_from_slice(&(0x1000u32).to_le_bytes());
        bytes[section + 12..section + 16].copy_from_slice(&(0x1000u32).to_le_bytes());
        bytes[section + 16..section + 20].copy_from_slice(&(0u32).to_le_bytes());
        bytes[section + 20..section + 24].copy_from_slice(&(0x200u32).to_le_bytes());
        bytes[section + 36..section + 40].copy_from_slice(&(0xe000_0020_u32).to_le_bytes());

        let section = section + 40;
        bytes[section..section + 8].copy_from_slice(b"DATA\0\0\0\0");
        bytes[section + 8..section + 12].copy_from_slice(&(0x1000u32).to_le_bytes());
        bytes[section + 12..section + 16].copy_from_slice(&(0x2000u32).to_le_bytes());
        bytes[section + 16..section + 20].copy_from_slice(&(0x200u32).to_le_bytes());
        bytes[section + 20..section + 24].copy_from_slice(&(0x200u32).to_le_bytes());
        bytes[section + 36..section + 40].copy_from_slice(&(0xe000_0040_u32).to_le_bytes());

        let analysis = analyze(&bytes);

        assert!(analysis.upx_layout_candidate);
        assert!(analysis.packers.is_empty());
        assert!(analysis.unpacked_children.is_empty());
    }

    #[test]
    fn successful_structural_upx_probe_promotes_packer_metadata() {
        let mut analysis = PeAnalysis {
            upx_layout_candidate: true,
            unpacked_children: vec![PeUnpackedChild {
                index: 1,
                packer: "upx",
                status: "unpacked",
                source_offset: Some(0x200),
                source_size: Some(0x100),
                unpacked_size: Some(0x300),
                mime: "application/x-dosexec",
                skip_reason: None,
                bytes: None,
            }],
            ..PeAnalysis::default()
        };

        promote_successful_structural_upx(&mut analysis);

        assert_eq!(analysis.packers.len(), 1);
        assert_eq!(analysis.packers[0].name, "upx");
        assert_eq!(
            analysis.packers[0].detail.as_deref(),
            Some("UPX structural section pair")
        );
    }

    #[test]
    fn ignores_packer_marker_strings_outside_entrypoint_stub() {
        let mut bytes = minimal_pe();
        bytes.resize(0x200 + MAX_PACKER_MARKER_SCAN + 0x100, 0);
        bytes.extend_from_slice(
            b"ASPack Petite PESpin WWPACK NsPack UPack MEW yC unpack \
              LoadLibraryA GetProcAddress FSG! PAPADDING",
        );

        let analysis = analyze(&bytes);

        assert!(
            analysis.packers.is_empty(),
            "ordinary PE payload strings should not produce packer metadata: {:?}",
            analysis.packers
        );
        assert!(analysis.unpacked_children.is_empty());
    }

    #[test]
    fn resource_strings_are_length_bounded() {
        let mut bytes = vec![0u8; 2 + (MAX_RESOURCE_STRING_CHARS + 1) * 2];
        bytes[0..2]
            .copy_from_slice(&(fixture_usize_to_u16(MAX_RESOURCE_STRING_CHARS) + 1).to_le_bytes());

        assert_eq!(read_resource_string(&bytes, 0, 0, &(0..bytes.len())), None);
    }

    #[test]
    fn resource_directory_entries_are_globally_capped() {
        let analysis = analyze(&pe_with_many_root_resource_entries(
            MAX_RESOURCE_ENTRIES + 64,
        ));

        assert_eq!(analysis.resources.len(), MAX_RESOURCE_ENTRIES);
        assert!(
            analysis
                .parse_errors
                .iter()
                .any(|error| error == "resource_entry_limit_exceeded"),
            "{:?}",
            analysis.parse_errors
        );
    }

    #[test]
    fn cached_rva_mapping_preserves_section_precedence_for_overlapping_sections() {
        for (last_raw_size, expected) in [(0x100, Some(0x400)), (0, Some(0x280))] {
            let sections = [
                PeSection {
                    virtual_address: 0x2000,
                    virtual_size: 0x110,
                    raw_offset: 0x200,
                    raw_size: 0x110,
                    ..PeSection::default()
                },
                PeSection {
                    virtual_address: 0x2080,
                    virtual_size: 0x100,
                    raw_offset: 0x400,
                    raw_size: last_raw_size,
                    ..PeSection::default()
                },
            ];
            let mut rvas = PeRvaMapper::new(&sections, 0x200, 0x600);
            assert_eq!(rvas.offset(0x2040), Some(0x240));
            assert_eq!(rvas.offset(0x2080), expected);
            assert_eq!(
                PeRvaMapper::new(&sections, 0x200, 0x600).offset(0x2080),
                expected
            );
            assert_eq!(
                file_offset_for_rva(0x2080, &sections, 0x200, 0x600),
                expected
            );
            assert_eq!(rvas.offset(0x2040), Some(0x240));
        }
    }

    #[test]
    fn pe_header_rvas_take_precedence_over_overlapping_sections() {
        let sections = [PeSection {
            virtual_address: 0,
            virtual_size: 0x400,
            raw_offset: 0x200,
            raw_size: 0x400,
            ..PeSection::default()
        }];

        let mut rvas = PeRvaMapper::new(&sections, 0x200, 0x600);
        assert_eq!(rvas.offset(0x220), Some(0x420)); // Warm the section cache.
        assert_eq!(rvas.offset(0x180), Some(0x180));
        assert_eq!(rvas.offset(0x200), Some(0x400));
        assert_eq!(
            file_offset_for_rva(0x180, &sections, 0x200, 0x600),
            Some(0x180)
        );

        let truncated = [PeSection {
            virtual_address: 0x170,
            virtual_size: 0x20,
            raw_size: 0x20,
            ..PeSection::default()
        }];
        assert_eq!(
            PeRvaMapper::new(&truncated, 0x200, 0x100).offset(0x180),
            None
        );
        assert_eq!(file_offset_for_rva(0x180, &truncated, 0x200, 0x100), None);
    }

    #[test]
    fn overlapping_section_preserves_header_entrypoint_and_imports() {
        let mut bytes = minimal_pe();
        let optional = 0x98;
        let section = optional + 0xe0;
        bytes[section + 12..section + 16].fill(0);
        bytes[optional + 16..optional + 20].copy_from_slice(&0x1c8u32.to_le_bytes());
        bytes[optional + 104..optional + 108].copy_from_slice(&0x1a0u32.to_le_bytes());
        bytes[optional + 108..optional + 112].copy_from_slice(&40u32.to_le_bytes());
        bytes[0x1a0..0x1a4].copy_from_slice(&0x1e0u32.to_le_bytes());
        bytes[0x1ac..0x1b0].copy_from_slice(&0x1d0u32.to_le_bytes());
        bytes[0x1d0..0x1d9].copy_from_slice(b"demo.dll\0");
        bytes[0x1e0..0x1e4].copy_from_slice(&0x1f0u32.to_le_bytes());
        bytes[0x1f2..0x1f7].copy_from_slice(b"Func\0");

        let analysis = analyze_with_options(
            &bytes,
            PeAnalysisOptions {
                calculate_imphash: true,
                ..PeAnalysisOptions::default()
            },
        );
        assert_eq!(analysis.entrypoint_offset, Some(0x1c8));
        assert_eq!(analysis.data_directories[1].file_offset, Some(0x1a0));
        let [library] = analysis.imports.as_slice() else {
            panic!("expected one import library");
        };
        assert_eq!(library.dll, "demo.dll");
        assert_eq!(
            library.imports,
            [PeImport::Name {
                name: "Func".to_owned(),
                hint: 0,
                resolved: true,
            }]
        );
        let expected = hex_lower(&Md5::digest(b"demo.func"));
        let hashes = analysis.import_hashes.expect("mapped imports");
        assert_eq!(hashes.imphash.as_deref(), Some(expected.as_str()));
    }

    #[test]
    fn security_directory_uses_its_raw_file_offset() {
        let mut bytes = minimal_pe();
        bytes.resize(0x1200, 0);
        let security = 0x98 + 96 + 4 * 8;
        bytes[security..security + 4].copy_from_slice(&0x1080u32.to_le_bytes());
        bytes[security + 4..security + 8].copy_from_slice(&8u32.to_le_bytes());
        let analysis = analyze(&bytes);
        assert_eq!(analysis.data_directories[4].file_offset, Some(0x1080));
    }

    #[test]
    fn imports_in_aligned_header_padding_are_mapped() {
        for section_rva in [0u32, 0x1000] {
            let mut bytes = minimal_pe();
            bytes.resize(0x900, 0);
            let optional = 0x98;
            let section = optional + 0xe0;
            bytes[section + 12..section + 16].copy_from_slice(&section_rva.to_le_bytes());
            bytes[optional + 16..optional + 20].copy_from_slice(&0x880u32.to_le_bytes());
            bytes[optional + 104..optional + 108].copy_from_slice(&0x700u32.to_le_bytes());
            bytes[optional + 108..optional + 112].copy_from_slice(&40u32.to_le_bytes());
            bytes[0x700..0x704].copy_from_slice(&0x800u32.to_le_bytes());
            bytes[0x70c..0x710].copy_from_slice(&0x760u32.to_le_bytes());
            bytes[0x760..0x769].copy_from_slice(b"demo.dll\0");
            bytes[0x800..0x804].copy_from_slice(&0x840u32.to_le_bytes());
            bytes[0x842..0x847].copy_from_slice(b"Func\0");

            let analysis = analyze_with_options(
                &bytes,
                PeAnalysisOptions {
                    calculate_imphash: true,
                    ..PeAnalysisOptions::default()
                },
            );
            assert_eq!(analysis.size_of_headers, Some(0x200));
            assert_eq!(analysis.rva_header_size(), 0x1000);
            assert_eq!(analysis.entrypoint_offset, Some(0x880));
            assert_eq!(analysis.data_directories[1].file_offset, Some(0x700));
            let [library] = analysis.imports.as_slice() else {
                panic!("expected one import library");
            };
            assert_eq!(library.dll, "demo.dll");
            assert_eq!(
                library.imports,
                [PeImport::Name {
                    name: "Func".to_owned(),
                    hint: 0,
                    resolved: true,
                }]
            );
            assert_eq!(
                file_offset_for_rva(
                    0x900,
                    &analysis.sections,
                    analysis.rva_header_size(),
                    bytes.len()
                ),
                None
            );
            let expected = hex_lower(&Md5::digest(b"demo.func"));
            let hashes = analysis.import_hashes.expect("mapped imports");
            assert_eq!(hashes.imphash.as_deref(), Some(expected.as_str()));
        }
    }

    #[test]
    fn entrypoint_does_not_map_unowned_file_bytes_from_an_rva_gap() {
        let mut bytes = minimal_pe();
        bytes.resize(0x3000, 0);
        let optional = 0x98;
        bytes[optional + 16..optional + 20].copy_from_slice(&0x2800u32.to_le_bytes());
        let analysis = analyze(&bytes);
        assert_eq!(analysis.entrypoint_rva, Some(0x2800));
        assert_eq!(analysis.entrypoint_offset, None);
    }

    #[test]
    fn rva_mapping_rejects_virtual_section_tail_without_raw_bytes() {
        let mut bytes = minimal_pe();
        let optional = 0x84 + 20;
        bytes[optional + 16..optional + 20].copy_from_slice(&(0x1300u32).to_le_bytes());
        let analysis = analyze(&bytes);

        assert_eq!(analysis.entrypoint_rva, Some(0x1300));
        assert_eq!(analysis.entrypoint_offset, None);
        assert_eq!(
            PeRvaMapper::new(&analysis.sections, 0x200, bytes.len()).offset(0x1300),
            None
        );
        assert_eq!(
            PeRvaMapper::new(&analysis.sections, 0x200, bytes.len()).offset(0x11ff),
            Some(0x3ff)
        );
    }

    #[test]
    fn data_directories_are_clamped_to_optional_header_size() {
        let mut bytes = minimal_pe();
        let coff = 0x84;
        let optional = coff + 20;
        let old_section = optional + 0xe0;
        let new_section = optional + 0x60;
        let section_record = bytes[old_section..old_section + 40].to_vec();
        bytes[new_section..new_section + 40].copy_from_slice(&section_record);
        bytes[old_section..old_section + 40].fill(0);
        bytes[coff + 16..coff + 18].copy_from_slice(&(0x60u16).to_le_bytes());
        bytes[optional + 92..optional + 96].copy_from_slice(&(16u32).to_le_bytes());

        let analysis = analyze(&bytes);

        assert!(analysis.is_pe);
        assert_eq!(analysis.number_of_rva_and_sizes, Some(16));
        assert!(analysis.data_directories.is_empty());
        assert!(
            analysis
                .parse_errors
                .contains(&"data_directory_count_exceeds_optional_header".to_owned())
        );
        assert_eq!(analysis.sections[0].name, ".text");
    }

    #[test]
    fn goblin_differential_minimal_pe_sections() {
        let bytes = minimal_pe();
        let analysis = analyze(&bytes);
        let goblin = goblin::pe::PE::parse(&bytes).expect("goblin parses minimal fixture");

        assert_eq!(goblin.sections.len(), analysis.sections.len());
        assert_eq!(goblin.entry, analysis.entrypoint_rva.unwrap());
        assert_eq!(
            u64::from(goblin.sections[0].pointer_to_raw_data),
            analysis.sections[0].start
        );
        assert_eq!(
            u64::from(goblin.sections[0].size_of_raw_data),
            u64::from(analysis.sections[0].raw_size)
        );
    }

    #[test]
    fn parses_png_resource_as_extractable_child() {
        let analysis = analyze(&minimal_pe_with_png_resource());

        assert_eq!(analysis.resources.len(), 1);
        assert_eq!(analysis.resources[0].type_id, Some(10));
        assert_eq!(analysis.resources[0].language_id, Some(1033));
        assert_eq!(analysis.resources[0].mime, Some("image/png"));
        assert!(analysis.resources[0].extracted);
        assert_eq!(analysis.resource_children.len(), 1);
        assert_eq!(analysis.resource_children[0].file_offset, 0x380);
        assert_eq!(
            analysis.resource_children[0].size,
            minimal_png().len() as u64
        );
    }

    #[test]
    fn pe_resource_children_are_capped_at_256() {
        let count = 257;
        let base = 0x300;
        let png = minimal_png();
        let mut bytes = pe_with_many_root_resource_entries(count);
        let descriptors = base + 16 + count * 8;
        let payloads = descriptors + count * 16;
        bytes.resize(payloads + count * png.len(), 0);

        let raw_size = fixture_usize_to_u32(bytes.len() - 0x200);
        let section = 0x98 + 0xe0;
        bytes[section + 8..section + 12].copy_from_slice(&raw_size.to_le_bytes());
        bytes[section + 16..section + 20].copy_from_slice(&raw_size.to_le_bytes());
        let directory = 0x98 + 96 + IMAGE_DIRECTORY_ENTRY_RESOURCE * 8;
        bytes[directory + 4..directory + 8]
            .copy_from_slice(&fixture_usize_to_u32(payloads - base).to_le_bytes());

        for index in 0..count {
            let entry = base + 16 + index * 8;
            let descriptor = descriptors + index * 16;
            let payload = payloads + index * png.len();
            bytes[entry..entry + 4].copy_from_slice(&fixture_usize_to_u32(index + 1).to_le_bytes());
            bytes[entry + 4..entry + 8]
                .copy_from_slice(&fixture_usize_to_u32(descriptor - base).to_le_bytes());
            bytes[descriptor..descriptor + 4]
                .copy_from_slice(&(0x1000 + fixture_usize_to_u32(payload - 0x200)).to_le_bytes());
            bytes[descriptor + 4..descriptor + 8]
                .copy_from_slice(&fixture_usize_to_u32(png.len()).to_le_bytes());
            bytes[payload..payload + png.len()].copy_from_slice(&png);
        }

        let analysis = analyze(&bytes);
        assert_eq!(analysis.resource_children.len(), 256);
        assert_eq!(analysis.resources.len(), count);
        assert!(
            analysis.resources[..256]
                .iter()
                .all(|resource| resource.extracted)
        );
        assert_eq!(
            analysis.resources[256].skip_reason,
            Some(EMBEDDED_CHILD_COUNT_LIMIT_EXCEEDED)
        );
    }

    #[test]
    fn resource_aliases_do_not_displace_a_later_unique_child() {
        let repeats = MAX_RESOURCE_CHILDREN + 1;
        let section = 0x98 + 0xe0;
        let table = 0x200;
        let entries_end = 16 + (repeats + 1) * 8;
        let payload_start = entries_end + 32;
        let png = minimal_png();
        let raw_size =
            0x200u32 * (fixture_usize_to_u32(payload_start + 2 * png.len()).div_ceil(0x200));
        let mut pe = minimal_pe();
        pe.resize(table + raw_size as usize, 0);
        pe[table..].fill(0);
        pe[section + 16..section + 20].copy_from_slice(&raw_size.to_le_bytes());
        let directory = 0x98 + 96 + IMAGE_DIRECTORY_ENTRY_RESOURCE * 8;
        pe[directory..directory + 4].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[directory + 4..directory + 8]
            .copy_from_slice(&fixture_usize_to_u32(payload_start).to_le_bytes());
        pe[table + 14..table + 16]
            .copy_from_slice(&u16::try_from(repeats + 1).unwrap().to_le_bytes());
        for index in 0..=repeats {
            let entry = table + 16 + index * 8;
            let data = entries_end + if index == repeats { 16 } else { 0 };
            pe[entry..entry + 4].copy_from_slice(&fixture_usize_to_u32(100 + index).to_le_bytes());
            pe[entry + 4..entry + 8].copy_from_slice(&fixture_usize_to_u32(data).to_le_bytes());
        }
        for index in 0..2 {
            let data = table + entries_end + index * 16;
            let offset = payload_start + index * png.len();
            pe[data..data + 4]
                .copy_from_slice(&(0x1000 + fixture_usize_to_u32(offset)).to_le_bytes());
            pe[data + 4..data + 8].copy_from_slice(&fixture_usize_to_u32(png.len()).to_le_bytes());
            pe[table + offset..table + offset + png.len()].copy_from_slice(png.as_ref());
        }

        let analysis = analyze(&pe);
        assert_eq!(analysis.resources.len(), repeats + 1);
        assert_eq!(analysis.resource_children.len(), 2);
        assert_eq!(analysis.resource_children[0].resource_index, 1);
        assert_eq!(analysis.resource_children[1].resource_index, repeats + 1);
        assert!(analysis.resources.iter().all(|row| row.extracted));
    }

    #[test]
    fn resource_data_entry_offsets_must_stay_inside_resource_directory() {
        let mut bytes = minimal_pe_with_png_resource();
        let optional = 0x84 + 20;
        let resource_directory = optional + 96 + IMAGE_DIRECTORY_ENTRY_RESOURCE * 8;
        bytes[resource_directory + 4..resource_directory + 8]
            .copy_from_slice(&(0x70u32).to_le_bytes());
        let base = 0x300usize;
        let lang_dir = base + 0x40;
        bytes[lang_dir + 20..lang_dir + 24].copy_from_slice(&(0x80u32).to_le_bytes());

        let analysis = analyze(&bytes);

        assert!(analysis.resources.is_empty());
        assert!(analysis.resource_children.is_empty());
        assert!(
            analysis
                .parse_errors
                .contains(&"resource_data_entry_out_of_bounds".to_owned())
        );
    }

    #[test]
    fn padded_resource_extracts_only_validated_child_size() {
        let png = minimal_png();
        let mut payload = png.clone();
        payload.extend_from_slice(b"resource padding");
        let analysis = analyze(&minimal_pe_with_resource(&payload));

        assert_eq!(analysis.resources.len(), 1);
        assert_eq!(
            analysis.resources[0].size,
            fixture_usize_to_u32(payload.len())
        );
        assert_eq!(analysis.resources[0].mime, Some("image/png"));
        assert!(analysis.resources[0].extracted);
        assert_eq!(analysis.resource_children.len(), 1);
        assert_eq!(analysis.resource_children[0].file_offset, 0x380);
        assert_eq!(analysis.resource_children[0].size, png.len() as u64);
    }

    #[test]
    fn parses_zip_pdf_and_pe_resources_as_extractable_children() {
        let fixtures = [
            (minimal_empty_zip(), "application/zip"),
            (minimal_pdf(), "application/pdf"),
            (minimal_embedded_pe(), "application/x-dosexec"),
        ];

        for (payload, expected_mime) in fixtures {
            let analysis = analyze(&minimal_pe_with_resource(&payload));

            assert_eq!(analysis.resources.len(), 1);
            assert_eq!(analysis.resources[0].mime, Some(expected_mime));
            assert!(analysis.resources[0].extracted);
            assert_eq!(analysis.resource_children.len(), 1);
            assert_eq!(analysis.resource_children[0].file_offset, 0x380);
            assert_eq!(analysis.resource_children[0].size, payload.len() as u64);
            assert_eq!(analysis.resource_children[0].mime, expected_mime);
        }
    }

    #[test]
    fn pe_overlay_starts_after_headers_when_declared_header_size_is_zero() {
        let mut bytes = minimal_pe();
        let optional_header = 0x98;
        let section = optional_header + 0xe0;
        bytes[optional_header + 60..optional_header + 64].fill(0);
        bytes[section + 16..section + 24].fill(0);
        bytes.truncate(section + 40);

        let analysis = analyze(&bytes);
        assert!(analysis.is_pe);
        assert!(analysis.overlay.is_none());
        assert!(analysis.overlay_children.is_empty());

        let overlay_offset = bytes.len() as u64;
        let zip = minimal_empty_zip();
        bytes.extend_from_slice(&zip);
        let analysis = analyze(&bytes);
        assert_eq!(analysis.overlay.unwrap().offset, overlay_offset);
        assert_eq!(analysis.overlay_children.len(), 1);
        assert_eq!(analysis.overlay_children[0].source_offset, overlay_offset);
        assert_eq!(analysis.overlay_children[0].source_size, zip.len() as u64);
    }

    #[test]
    fn probes_zip_overlay_as_exact_overlay_child() {
        let mut bytes = minimal_pe();
        let overlay_offset = bytes.len() as u64;
        let zip = minimal_empty_zip();
        bytes.extend_from_slice(&zip);

        let analysis = analyze(&bytes);

        assert_eq!(
            analysis.overlay.as_ref().map(|overlay| overlay.offset),
            Some(overlay_offset)
        );
        assert_eq!(analysis.overlay_children.len(), 1);
        let child = &analysis.overlay_children[0];
        assert_eq!(child.source_offset, overlay_offset);
        assert_eq!(child.source_size, zip.len() as u64);
        assert_eq!(child.mime, "application/zip");
        assert_eq!(child.range_status, "exact");
        assert_eq!(child.range_basis, "zip_eocd");
        assert_eq!(child.status, "extracted");
    }

    #[test]
    fn ignores_junk_overlay_without_false_child() {
        let mut bytes = minimal_pe();
        bytes.extend_from_slice(b"junk overlay");

        let analysis = analyze(&bytes);

        assert!(analysis.overlay.is_some());
        assert!(analysis.overlay_children.is_empty());
    }

    #[test]
    fn records_tail_bounded_pdf_overlay_without_extracting() {
        let mut bytes = minimal_pe();
        bytes.extend_from_slice(b"%PDF-1.7\n");

        let analysis = analyze(&bytes);

        assert_eq!(analysis.overlay_children.len(), 1);
        let child = &analysis.overlay_children[0];
        assert_eq!(child.mime, "application/pdf");
        assert_eq!(child.status, "not_extracted");
        assert_eq!(child.range_status, "tail_bounded");
        assert_eq!(child.skip_reason, Some("tail_bounded_range_not_extracted"));
    }

    #[test]
    fn embedded_child_probing_can_be_disabled() {
        let mut bytes = minimal_pe_with_png_resource();
        bytes.extend_from_slice(&minimal_empty_zip());

        let analysis = analyze_with_options(
            &bytes,
            PeAnalysisOptions {
                probe_embedded_children: false,
                ..PeAnalysisOptions::default()
            },
        );

        assert!(analysis.overlay.is_some());
        assert!(analysis.overlay_children.is_empty());
        assert!(analysis.resource_children.is_empty());
        assert!(analysis.resources.is_empty());
    }
}
