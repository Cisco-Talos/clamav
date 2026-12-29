// Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.

//! Bounded embedded-child candidate probing.
//!
//! These helpers validate a child candidate that starts at a known byte range.
//! They are deliberately not a broad scanner: callers choose the candidate
//! range, such as a structured resource or a parser-computed overlay.
//!
//! The first-phase allowlist covers PE, ZIP, PDF, common image types, and
//! documented SFX archive candidates. Probing is capped to a bounded prefix and
//! only exact-range validators return extractable candidates. Tail-bounded or
//! unsupported candidates remain metadata so callers do not silently scan
//! parent tails with polluted object hashes.
//!
//! ## References
//!
//! The probing policy follows Inkie's file-type parser parity design for
//! parser-owned children and bounded SFX/overlay discovery. PE, ZIP, and PDF
//! validation details should be checked against the corresponding parser module
//! docs.
//!
//! ## Record Graph
//!
//! ```text
//! caller-provided byte range
//!   +-- bounded prefix probe
//!   +-- exact-range validator for an allowlisted embedded format
//!   +-- EmbeddedChildProbe::Valid or metadata-only rejection
//! ```

use std::cmp;
use std::collections::HashMap;

pub(crate) const MAX_EMBEDDED_CHILD_BYTES: u64 = 128 * 1024 * 1024;
// Allow two maximum-size probes, including their over-limit sentinel byte.
const EMBEDDED_PROBE_BUDGET: u64 = 2 * (MAX_EMBEDDED_CHILD_BYTES + 1);
pub(crate) const EMBEDDED_PROBE_BUDGET_EXHAUSTED: &str = "embedded_probe_budget_exhausted";
pub(crate) const EMBEDDED_CHILD_COUNT_LIMIT_EXCEEDED: &str = "embedded_child_count_limit_exceeded";
pub(crate) const EMBEDDED_CHILD_SIZE_LIMIT_EXCEEDED: &str = "embedded_child_size_limit_exceeded";
const MAGIC_PREFIX_BYTES: usize = 8;
const UNSUPPORTED_EMBEDDED_FORMAT: &str = "unsupported_overlay_candidate";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EmbeddedChildCandidate {
    pub(crate) mime: &'static str,
    pub(crate) size: u64,
    pub(crate) range_status: &'static str,
    pub(crate) range_basis: &'static str,
    pub(crate) extension: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EmbeddedChildRejection {
    pub(crate) mime: &'static str,
    pub(crate) source_size: u64,
    pub(crate) range_status: &'static str,
    pub(crate) range_basis: &'static str,
    pub(crate) skip_reason: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EmbeddedChildProbe {
    Valid(EmbeddedChildCandidate),
    Rejected(EmbeddedChildRejection),
}

/// Per-object cache and cumulative work budget for repeated extraction probes.
pub(crate) struct EmbeddedProbeCache {
    probes: HashMap<(usize, usize), Option<EmbeddedChildProbe>>,
    remaining: u64,
}

impl Default for EmbeddedProbeCache {
    fn default() -> Self {
        Self {
            probes: HashMap::new(),
            remaining: EMBEDDED_PROBE_BUDGET,
        }
    }
}

impl EmbeddedProbeCache {
    pub(crate) fn has_probed(&self, offset: usize, size: usize) -> bool {
        self.probes.contains_key(&(offset, size))
    }

    pub(crate) fn probe(
        &mut self,
        bytes: &[u8],
        offset: usize,
        size: usize,
    ) -> Option<EmbeddedChildProbe> {
        let sample = bytes.get(offset..offset.checked_add(size)?)?;
        let probe_len = (sample.len() as u64).min(MAX_EMBEDDED_CHILD_BYTES + 1);
        *self.probes.entry((offset, size)).or_insert_with(|| {
            let prefix = &sample[..sample.len().min(MAGIC_PREFIX_BYTES)];
            let recognized = probe_embedded_child(prefix)?;
            if let EmbeddedChildProbe::Rejected(rejection) = recognized
                && rejection.skip_reason == UNSUPPORTED_EMBEDDED_FORMAT
            {
                return Some(unsupported_candidate(rejection.mime, sample.len() as u64));
            }
            let Some(remaining) = self.remaining.checked_sub(probe_len) else {
                return Some(probe_budget_exhausted(recognized, sample.len() as u64));
            };
            self.remaining = remaining;
            probe_embedded_child(sample)
        })
    }
}

/// Checks only the signature prefix when no more children can be scheduled.
pub(crate) fn probe_embedded_prefix(
    bytes: &[u8],
    offset: usize,
    size: usize,
) -> Option<EmbeddedChildProbe> {
    let prefix_size = size.min(MAGIC_PREFIX_BYTES);
    probe_embedded_child(bytes.get(offset..offset.checked_add(prefix_size)?)?)
}

pub(crate) fn may_extract_embedded(probe: EmbeddedChildProbe) -> bool {
    !matches!(probe, EmbeddedChildProbe::Rejected(rejection)
        if rejection.skip_reason == UNSUPPORTED_EMBEDDED_FORMAT)
}

fn probe_budget_exhausted(probe: EmbeddedChildProbe, size: u64) -> EmbeddedChildProbe {
    let mime = match probe {
        EmbeddedChildProbe::Valid(candidate) => candidate.mime,
        EmbeddedChildProbe::Rejected(rejection) => rejection.mime,
    };
    rejected(
        mime,
        size,
        "unknown",
        "probe_budget",
        EMBEDDED_PROBE_BUDGET_EXHAUSTED,
    )
}

pub(crate) fn probe_embedded_child(bytes: &[u8]) -> Option<EmbeddedChildProbe> {
    if bytes.is_empty() {
        return None;
    }
    let probe_limit = usize::try_from(MAX_EMBEDDED_CHILD_BYTES.checked_add(1)?).ok()?;
    let source_size = bytes.len() as u64;
    let bytes = &bytes[..bytes.len().min(probe_limit)];
    if bytes.starts_with(b"MZ") {
        return Some(validated(
            "application/x-dosexec",
            "exe",
            "pe_headers",
            source_size,
            validate_pe_size(bytes),
        ));
    }
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        return Some(validated(
            "application/zip",
            "zip",
            "zip_eocd",
            source_size,
            validate_zip_size(bytes),
        ));
    }
    if bytes.starts_with(b"%PDF-") {
        return Some(match validate_pdf_size(bytes) {
            Ok(size) => valid_candidate("application/pdf", "pdf", size, "pdf_eof"),
            Err("pdf_eof_not_found") => rejected(
                "application/pdf",
                source_size,
                "tail_bounded",
                "magic_to_parent_end",
                "tail_bounded_range_not_extracted",
            ),
            Err(reason) => rejected(
                "application/pdf",
                source_size,
                "unknown",
                "pdf_header",
                reason,
            ),
        });
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some(validated(
            "image/png",
            "png",
            "png_iend",
            source_size,
            validate_png_size(bytes),
        ));
    }
    if bytes.starts_with(b"\xff\xd8\xff") {
        return Some(validated(
            "image/jpeg",
            "jpg",
            "jpeg_eoi",
            source_size,
            validate_jpeg_size(bytes),
        ));
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some(validated(
            "image/gif",
            "gif",
            "gif_trailer",
            source_size,
            validate_gif_size(bytes),
        ));
    }
    if bytes.starts_with(b"BM") {
        return Some(validated(
            "image/bmp",
            "bmp",
            "bmp_file_size",
            source_size,
            validate_bmp_size(bytes),
        ));
    }
    if bytes.starts_with(b"Rar!\x1a\x07\x00") || bytes.starts_with(b"Rar!\x1a\x07\x01\x00") {
        return Some(unsupported_candidate("application/x-rar", source_size));
    }
    if bytes.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return Some(unsupported_candidate(
            "application/x-7z-compressed",
            source_size,
        ));
    }
    if bytes.starts_with(b"MSCF") {
        return Some(unsupported_candidate(
            "application/vnd.ms-cab-compressed",
            source_size,
        ));
    }
    if bytes.starts_with(b"\x60\xea") {
        return Some(unsupported_candidate("application/x-arj", source_size));
    }
    None
}

fn validated(
    mime: &'static str,
    extension: &'static str,
    range_basis: &'static str,
    source_size: u64,
    result: Result<u64, &'static str>,
) -> EmbeddedChildProbe {
    match result {
        Ok(size) => valid_candidate(mime, extension, size, range_basis),
        Err(reason) => rejected(mime, source_size, "unknown", range_basis, reason),
    }
}

fn valid_candidate(
    mime: &'static str,
    extension: &'static str,
    size: u64,
    range_basis: &'static str,
) -> EmbeddedChildProbe {
    if size == 0 {
        return rejected(mime, size, "unknown", range_basis, "embedded_child_empty");
    }
    if size > MAX_EMBEDDED_CHILD_BYTES {
        return rejected(
            mime,
            size,
            "exact",
            range_basis,
            EMBEDDED_CHILD_SIZE_LIMIT_EXCEEDED,
        );
    }
    EmbeddedChildProbe::Valid(EmbeddedChildCandidate {
        mime,
        size,
        range_status: "exact",
        range_basis,
        extension,
    })
}

fn unsupported_candidate(mime: &'static str, source_size: u64) -> EmbeddedChildProbe {
    rejected(
        mime,
        source_size,
        "tail_bounded",
        "magic_to_parent_end",
        UNSUPPORTED_EMBEDDED_FORMAT,
    )
}

fn rejected(
    mime: &'static str,
    source_size: u64,
    range_status: &'static str,
    range_basis: &'static str,
    skip_reason: &'static str,
) -> EmbeddedChildProbe {
    EmbeddedChildProbe::Rejected(EmbeddedChildRejection {
        mime,
        source_size,
        range_status,
        range_basis,
        skip_reason,
    })
}

// PKWARE APPNOTE, chapters 4.3.12–4.3.16. A candidate footer backed
// by a central directory takes precedence over marker bytes in a comment.
fn validate_zip_size(bytes: &[u8]) -> Result<u64, &'static str> {
    const FOOTER_LEN: usize = 22;
    if bytes.len() < FOOTER_LEN {
        return Err("zip_candidate_too_short");
    }
    let start = bytes
        .len()
        .saturating_sub(FOOTER_LEN + usize::from(u16::MAX));
    let mut fallback = None;
    for (index, footer) in bytes[start..].windows(FOOTER_LEN).enumerate().rev() {
        if !footer.starts_with(b"PK\x05\x06") {
            continue;
        }
        let offset = start + index;
        let comment = usize::from(u16::from_le_bytes([footer[20], footer[21]]));
        if comment > bytes.len() - offset - FOOTER_LEN {
            continue;
        }
        let end = (offset + FOOTER_LEN + comment) as u64;
        fallback.get_or_insert(end);
        if let Some(directory) = zip_directory_at(bytes, offset, footer)
            && directory.supports_footer(bytes, offset as u64)
        {
            return Ok(end);
        }
    }
    fallback.ok_or("zip_eocd_not_found")
}

struct ZipDirectory {
    entries: u64,
    length: u64,
    offset: u64,
}

impl ZipDirectory {
    fn supports_footer(&self, bytes: &[u8], footer: u64) -> bool {
        if self.entries == 0 {
            return self.length == 0 && self.offset == footer;
        }
        self.length >= 46
            && self
                .offset
                .checked_add(self.length)
                .is_some_and(|end| end <= footer)
            && usize::try_from(self.offset)
                .ok()
                .and_then(|start| bytes.get(start..))
                .is_some_and(|tail| tail.starts_with(b"PK\x01\x02"))
    }
}

fn zip_directory_at(bytes: &[u8], offset: usize, footer: &[u8]) -> Option<ZipDirectory> {
    let entries = read_u16_le(footer, 10)?;
    let length = read_u32_le(footer, 12)?;
    let start = read_u32_le(footer, 16)?;
    if entries == u16::MAX || length == u32::MAX || start == u32::MAX {
        let locator_start = offset.checked_sub(20)?;
        let locator = bytes.get(locator_start..offset)?;
        if !locator.starts_with(b"PK\x06\x07") {
            return None;
        }
        let start = usize::try_from(read_u64_le(locator, 8)?).ok()?;
        let record = bytes.get(start..start.checked_add(56)?)?;
        let declared_length = usize::try_from(read_u64_le(record, 4)?).ok()?;
        if !record.starts_with(b"PK\x06\x06")
            || declared_length < 44
            || start.checked_add(12)?.checked_add(declared_length)? != locator_start
        {
            return None;
        }
        return Some(ZipDirectory {
            entries: read_u64_le(record, 32)?,
            length: read_u64_le(record, 40)?,
            offset: read_u64_le(record, 48)?,
        });
    }
    Some(ZipDirectory {
        entries: u64::from(entries),
        length: u64::from(length),
        offset: u64::from(start),
    })
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let raw = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes(raw.try_into().ok()?))
}

fn validate_pdf_size(bytes: &[u8]) -> Result<u64, &'static str> {
    let Some(eof) = memchr::memmem::rfind(bytes, b"%%EOF") else {
        return Err("pdf_eof_not_found");
    };
    let mut end = eof.checked_add(5).ok_or("pdf_size_overflow")?;
    while end < bytes.len() && matches!(bytes[end], b'\r' | b'\n') {
        end += 1;
    }
    Ok(end as u64)
}

fn validate_png_size(bytes: &[u8]) -> Result<u64, &'static str> {
    let mut offset = 8usize;
    loop {
        let header_end = offset.checked_add(8).ok_or("png_chunk_offset_overflow")?;
        if header_end > bytes.len() {
            return Err("png_chunk_truncated");
        }
        let length_raw = bytes
            .get(offset..offset.checked_add(4).ok_or("png_chunk_offset_overflow")?)
            .ok_or("png_chunk_truncated")?;
        let length =
            u32::from_be_bytes([length_raw[0], length_raw[1], length_raw[2], length_raw[3]])
                as usize;
        let chunk_type_start = offset.checked_add(4).ok_or("png_chunk_offset_overflow")?;
        let chunk_type = &bytes[chunk_type_start..header_end];
        let chunk_end = header_end
            .checked_add(length)
            .and_then(|end| end.checked_add(4))
            .ok_or("png_chunk_size_overflow")?;
        if chunk_end > bytes.len() {
            return Err("png_chunk_truncated");
        }
        if chunk_type == b"IEND" {
            return Ok(chunk_end as u64);
        }
        offset = chunk_end;
    }
}

// ITU-T T.81 Annex B: only entropy-coded scan data uses byte stuffing.
// Length-delimited marker payloads can contain arbitrary marker-like bytes.
fn validate_jpeg_size(bytes: &[u8]) -> Result<u64, &'static str> {
    let mut remaining = bytes.get(2..).ok_or("jpeg_eoi_not_found")?;
    let mut in_scan = false;
    while !remaining.is_empty() {
        if in_scan {
            let marker = memchr::memchr(0xff, remaining).ok_or("jpeg_eoi_not_found")?;
            remaining = &remaining[marker..];
        }
        let Some(after_prefix) = remaining.strip_prefix(&[0xff]) else {
            return Err("jpeg_marker_expected");
        };
        let marker_offset = after_prefix
            .iter()
            .position(|&byte| byte != 0xff)
            .ok_or("jpeg_eoi_not_found")?;
        let Some((&marker, payload)) = after_prefix[marker_offset..].split_first() else {
            return Err("jpeg_eoi_not_found");
        };
        remaining = payload;
        match marker {
            0xd9 => return Ok((bytes.len() - remaining.len()) as u64),
            0x00 | 0xd0..=0xd7 if in_scan => continue,
            0x01 => continue, // Standalone TEM marker.
            0x00 | 0xd0..=0xd8 => return Err("jpeg_unexpected_marker"),
            _ => {}
        }
        let [high, low, ..] = payload else {
            return Err("jpeg_segment_truncated");
        };
        let length = usize::from(u16::from_be_bytes([*high, *low]));
        if length < 2 {
            return Err("jpeg_invalid_segment_length");
        }
        remaining = payload.get(length..).ok_or("jpeg_segment_truncated")?;
        in_scan = marker == 0xda;
    }
    Err("jpeg_eoi_not_found")
}

fn validate_gif_size(bytes: &[u8]) -> Result<u64, &'static str> {
    if bytes.len() < 13 {
        return Err("gif_header_truncated");
    }
    let packed = bytes[10];
    let mut offset = 13usize;
    if packed & 0x80 != 0 {
        let table_size = 3usize
            .checked_mul(1usize << ((packed & 0x07) + 1))
            .ok_or("gif_color_table_size_overflow")?;
        offset = offset
            .checked_add(table_size)
            .ok_or("gif_color_table_offset_overflow")?;
    }
    loop {
        let Some(&kind) = bytes.get(offset) else {
            return Err("gif_trailer_not_found");
        };
        offset = offset.checked_add(1).ok_or("gif_offset_overflow")?;
        match kind {
            0x3b => return Ok(offset as u64),
            0x21 => {
                offset = offset.checked_add(1).ok_or("gif_extension_overflow")?;
                offset = skip_gif_subblocks(bytes, offset)?;
            }
            0x2c => {
                let descriptor_end = offset
                    .checked_add(9)
                    .ok_or("gif_image_descriptor_overflow")?;
                if descriptor_end > bytes.len() {
                    return Err("gif_image_descriptor_truncated");
                }
                let image_packed = bytes[descriptor_end - 1];
                offset = descriptor_end;
                if image_packed & 0x80 != 0 {
                    let table_size = 3usize
                        .checked_mul(1usize << ((image_packed & 0x07) + 1))
                        .ok_or("gif_local_color_table_size_overflow")?;
                    offset = offset
                        .checked_add(table_size)
                        .ok_or("gif_local_color_table_offset_overflow")?;
                }
                offset = offset.checked_add(1).ok_or("gif_lzw_offset_overflow")?;
                offset = skip_gif_subblocks(bytes, offset)?;
            }
            _ => return Err("gif_block_type_invalid"),
        }
    }
}

fn skip_gif_subblocks(bytes: &[u8], mut offset: usize) -> Result<usize, &'static str> {
    loop {
        let Some(&size) = bytes.get(offset) else {
            return Err("gif_subblock_truncated");
        };
        offset += 1;
        if size == 0 {
            return Ok(offset);
        }
        offset = offset
            .checked_add(size as usize)
            .ok_or("gif_subblock_offset_overflow")?;
        if offset > bytes.len() {
            return Err("gif_subblock_truncated");
        }
    }
}

fn validate_bmp_size(bytes: &[u8]) -> Result<u64, &'static str> {
    if bytes.len() < 14 {
        return Err("bmp_header_truncated");
    }
    let size = u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]) as usize;
    if size < 14 {
        return Err("bmp_size_invalid");
    }
    if size > bytes.len() {
        return Err("bmp_truncated");
    }
    Ok(size as u64)
}

fn validate_pe_size(bytes: &[u8]) -> Result<u64, &'static str> {
    if bytes.len() < 0x40 {
        return Err("pe_candidate_too_short");
    }
    let pe_offset = read_u32_le(bytes, 0x3c).ok_or("pe_lfanew_missing")? as usize;
    if bytes.get(pe_offset..pe_offset.checked_add(4).ok_or("pe_offset_overflow")?)
        != Some(b"PE\0\0")
    {
        return Err("pe_signature_missing");
    }
    let coff = pe_offset.checked_add(4).ok_or("pe_coff_offset_overflow")?;
    let section_count = read_u16_le(bytes, coff + 2).ok_or("pe_coff_truncated")? as usize;
    let optional_size = read_u16_le(bytes, coff + 16).ok_or("pe_coff_truncated")? as usize;
    let optional = coff.checked_add(20).ok_or("pe_optional_offset_overflow")?;
    let section_table = optional
        .checked_add(optional_size)
        .ok_or("pe_section_table_overflow")?;
    if section_table > bytes.len() {
        return Err("pe_optional_header_truncated");
    }
    if section_count == 0 || section_count > 96 {
        return Err("pe_section_count_invalid");
    }
    let minimum_optional_size = match read_u16_le(bytes, optional) {
        Some(0x10b) => 96,
        Some(0x20b) => 112,
        _ => return Err("pe_optional_header_magic_invalid"),
    };
    if optional_size < minimum_optional_size {
        return Err("pe_optional_header_truncated");
    }
    let entrypoint = read_u32_le(bytes, optional + 16).ok_or("pe_entrypoint_missing")?;
    let header_size = read_u32_le(bytes, optional + 60).ok_or("pe_header_size_missing")?;
    let mut entrypoint_mapped = entrypoint == 0 || entrypoint < header_size;
    let mut end = section_table
        .checked_add(
            section_count
                .checked_mul(40)
                .ok_or("pe_section_table_size_overflow")?,
        )
        .ok_or("pe_section_table_size_overflow")?;
    if optional_size >= 64
        && let Some(size_of_headers) = read_u32_le(bytes, optional + 60)
    {
        end = cmp::max(end, size_of_headers as usize);
    }
    for index in 0..section_count {
        let section = section_table
            .checked_add(index.checked_mul(40).ok_or("pe_section_offset_overflow")?)
            .ok_or("pe_section_offset_overflow")?;
        if section.checked_add(40).is_none_or(|end| end > bytes.len()) {
            return Err("pe_section_table_truncated");
        }
        let raw_size = read_u32_le(bytes, section + 16).unwrap_or_default() as usize;
        let raw_offset = read_u32_le(bytes, section + 20).unwrap_or_default() as usize;
        if raw_size != 0 {
            let rva = read_u32_le(bytes, section + 12).unwrap_or_default();
            entrypoint_mapped |= entrypoint
                .checked_sub(rva)
                .is_some_and(|delta| (delta as usize) < raw_size);
            end = cmp::max(
                end,
                raw_offset
                    .checked_add(raw_size)
                    .ok_or("pe_raw_size_overflow")?,
            );
        }
    }
    if !entrypoint_mapped {
        return Err("pe_entrypoint_unmapped");
    }
    if let Some((cert_offset, cert_size)) = pe_certificate_directory(bytes, optional, optional_size)
        && cert_size != 0
    {
        end = cmp::max(
            end,
            cert_offset
                .checked_add(cert_size)
                .ok_or("pe_certificate_size_overflow")?,
        );
    }
    if end > bytes.len() {
        return Err("pe_candidate_truncated");
    }
    Ok(end as u64)
}

fn pe_certificate_directory(
    bytes: &[u8],
    optional: usize,
    optional_size: usize,
) -> Option<(usize, usize)> {
    let magic = read_u16_le(bytes, optional)?;
    let data_directories = match magic {
        0x10b => optional.checked_add(96)?,
        0x20b => optional.checked_add(112)?,
        _ => return None,
    };
    let cert = data_directories.checked_add(4 * 8)?;
    if cert.checked_add(8)? > optional.checked_add(optional_size)? {
        return None;
    }
    Some((
        read_u32_le(bytes, cert)? as usize,
        read_u32_le(bytes, cert + 4)? as usize,
    ))
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let raw = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([raw[0], raw[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_prefix_does_not_spend_the_validation_budget() {
        let bytes = b"MSCFplaceholder%PDF-1.7\n%%EOF";
        let pdf_offset = 15;
        let pdf_size = bytes.len() - pdf_offset;
        let mut probes = EmbeddedProbeCache {
            remaining: pdf_size as u64,
            ..EmbeddedProbeCache::default()
        };
        assert!(matches!(
            probes.probe(bytes, 0, bytes.len()),
            Some(EmbeddedChildProbe::Rejected(rejection))
                if rejection.skip_reason == UNSUPPORTED_EMBEDDED_FORMAT
        ));
        assert_eq!(probes.remaining, pdf_size as u64);
        assert!(matches!(
            probes.probe(bytes, pdf_offset, pdf_size),
            Some(EmbeddedChildProbe::Valid(candidate)) if candidate.size == pdf_size as u64
        ));
    }

    #[test]
    fn embedded_probes_share_a_budget_but_reuse_exact_aliases() {
        let bytes = b"%PDF-1.7\n%PDF-1.6\nnot-embedded";
        let first_size = b"%PDF-1.7\n".len();
        let second_size = b"%PDF-1.6\n".len();
        let mut probes = EmbeddedProbeCache {
            remaining: first_size as u64,
            ..EmbeddedProbeCache::default()
        };
        assert!(probes.probe(bytes, 18, 12).is_none());
        assert_eq!(probes.remaining, first_size as u64);
        let first = probes.probe(bytes, 0, first_size);
        let Some(EmbeddedChildProbe::Rejected(rejected)) = first else {
            panic!("expected recognized PDF with a missing EOF marker");
        };
        assert_eq!(rejected.skip_reason, "tail_bounded_range_not_extracted");
        assert_eq!(probes.remaining, 0);
        assert_eq!(probes.probe(bytes, 0, first_size), first);
        let Some(EmbeddedChildProbe::Rejected(rejected)) =
            probes.probe(bytes, first_size, second_size)
        else {
            panic!("expected a budget-exhausted PDF candidate");
        };
        assert_eq!(rejected.skip_reason, "embedded_probe_budget_exhausted");
    }

    #[test]
    fn zip_probe_preserves_comments_containing_decoy_footers() {
        for zip64 in [false, true] {
            let mut archive = b"PK\x03\x04".to_vec();
            archive.resize(30, 0);
            archive.extend_from_slice(b"PK\x01\x02");
            archive.resize(76, 0);
            if zip64 {
                let mut record = [0u8; 56];
                record[..4].copy_from_slice(b"PK\x06\x06");
                record[4..12].copy_from_slice(&44u64.to_le_bytes());
                record[32..40].copy_from_slice(&1u64.to_le_bytes());
                record[40..48].copy_from_slice(&46u64.to_le_bytes());
                record[48..56].copy_from_slice(&30u64.to_le_bytes());
                archive.extend_from_slice(&record);
                let mut locator = [0u8; 20];
                locator[..4].copy_from_slice(b"PK\x06\x07");
                locator[8..16].copy_from_slice(&76u64.to_le_bytes());
                archive.extend_from_slice(&locator);
            }

            let mut footer = [0u8; 22];
            footer[..4].copy_from_slice(b"PK\x05\x06");
            let (count, length, offset) = if zip64 {
                (u16::MAX, u32::MAX, u32::MAX)
            } else {
                (1, 46, 30)
            };
            footer[8..10].copy_from_slice(&count.to_le_bytes());
            footer[10..12].copy_from_slice(&count.to_le_bytes());
            footer[12..16].copy_from_slice(&length.to_le_bytes());
            footer[16..20].copy_from_slice(&offset.to_le_bytes());
            footer[20..22].copy_from_slice(&26u16.to_le_bytes());
            archive.extend_from_slice(&footer);
            archive.extend_from_slice(b"PK\x05\x06");
            archive.extend_from_slice(&[0; 18]);
            archive.extend_from_slice(b"note");
            let expected = archive.len() as u64;
            archive.extend_from_slice(b"outside the ZIP");
            assert_eq!(validate_zip_size(&archive), Ok(expected));
        }
    }

    #[test]
    fn jpeg_probe_skips_marker_bytes_inside_an_application_segment() {
        let jpeg = b"\xff\xd8\xff\xe2\0\x05\xff\xd9\0\xff\xda\0\x02a\xff\xd9tail";
        let Some(EmbeddedChildProbe::Valid(child)) = probe_embedded_child(jpeg) else {
            panic!("expected complete JPEG");
        };
        assert_eq!(child.size, (jpeg.len() - 4) as u64);
    }

    #[test]
    fn jpeg_range_probe_passes_stuffing_and_restart_markers_in_scan_data() {
        let bytes = b"\xff\xd8\xff\xda\0\x02a\xff\0\xd9\xff\xd0b\xff\xff\xd9tail";
        assert_eq!(validate_jpeg_size(bytes), Ok((bytes.len() - 4) as u64));
        assert_eq!(
            validate_jpeg_size(b"\xff\xd8\xff\xe1\x00\x08\xff\xd9"),
            Err("jpeg_segment_truncated")
        );
        assert_eq!(
            validate_jpeg_size(b"\xff\xd8\xff\xe1\0\x01\xff\xd9"),
            Err("jpeg_invalid_segment_length")
        );
    }

    #[test]
    fn probes_exact_png_size() {
        let png = b"\x89PNG\r\n\x1a\n\0\0\0\0IEND\xae\x42\x60\x82tail";
        let Some(EmbeddedChildProbe::Valid(candidate)) = probe_embedded_child(png) else {
            panic!("expected png candidate");
        };
        assert_eq!(candidate.mime, "image/png");
        assert_eq!(candidate.size, 20);
        assert_eq!(candidate.range_status, "exact");
    }

    #[test]
    fn records_tail_bounded_pdf_without_eof_as_rejected() {
        let Some(EmbeddedChildProbe::Rejected(rejection)) = probe_embedded_child(b"%PDF-1.7\n")
        else {
            panic!("expected pdf rejection");
        };
        assert_eq!(rejection.mime, "application/pdf");
        assert_eq!(rejection.range_status, "tail_bounded");
        assert_eq!(rejection.skip_reason, "tail_bounded_range_not_extracted");
    }
}
