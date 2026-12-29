// Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.

//! Safe Rust MEW PE unpacking helpers.
//!
//! This module ports the bounded MEW 1.1 paths from `ClamAV`
//! `libclamav/packlibs.c`, `libclamav/mew.c`, and the PE32 dispatch checks in
//! `libclamav/pe.c`. `ClamAV` does not run this legacy path for PE32+ inputs.
//!
//! ## State Machine
//!
//! ```text
//! PE analysis -> MEW marker and segment table -> bounded LZMA/MEW decode
//!     -> reconstructed section set -> ClamAV-style PE rebuild
//! ```
//!
//! The LZMA variant uses part of the packed section as scratch space before
//! processing its length-framed raw streams. The rebuilt PE contains only the
//! final image, excluding the scratch area.

#[cfg(test)]
use super::super::UNLIMITED_UNPACK;
use super::super::UnpackLimit;
use crate::format_parsers::executable::{
    UnpackedArtifact,
    pe::{
        PeAnalysis, PeSection,
        rebuild::{self, RebuildOptions, RebuildSection},
    },
};

const MAX_MEW_BUFFER_BYTES: u64 = 128 * 1024 * 1024;
const MAX_MEW_SEGMENTS: usize = 64;
const MEW_LZMA_WORKSPACE_BYTES: usize = 0x6e6c;
const MEW_LZMA_RECORD_HEADER_BYTES: usize = 13;
// Leave room for the range decoder and probability tables under the 64 MiB
// decoder memory limit.
const MEW_LZMA_MAX_DICTIONARY_BYTES: u32 = (64 * 1024 - 128) * 1024;

pub(crate) type MewUnpacked = UnpackedArtifact;

pub(crate) fn unpack_pe(
    bytes: &[u8],
    analysis: &PeAnalysis,
    limit: &UnpackLimit<'_>,
) -> Result<MewUnpacked, &'static str> {
    if analysis.is_64bit {
        return Err("mew_pe64_not_supported_by_clamav");
    }
    let image_base = u32::try_from(analysis.image_base.unwrap_or_default())
        .map_err(|_| "mew_image_base_out_of_range")?;
    let pair = find_empty_section_pair(&analysis.sections).ok_or("mew_section_pair_not_found")?;
    let empty = &analysis.sections[pair];
    let packed = &analysis.sections[pair + 1];
    let ep_rva = analysis.entrypoint_rva.ok_or("mew_entrypoint_missing")?;
    let ep = super::pe_entrypoint_sample(bytes, analysis);
    if ep.len() < 16 || ep.first() != Some(&0xe9) {
        return Err("mew_stub_not_recognized");
    }

    let rel = read_u32_le(ep, 1).ok_or("mew_jump_target_missing")?;
    let fileoffset = ep_rva.wrapping_add(rel).wrapping_add(5);
    if fileoffset != 0x154 && fileoffset != 0x158 {
        return Err("mew_jump_target_not_recognized");
    }
    let tbuff_offset = usize::try_from(fileoffset).map_err(|_| "mew_tbuff_offset_overflow")?;
    let tbuff = bytes
        .get(
            tbuff_offset
                ..tbuff_offset
                    .checked_add(0xb0)
                    .ok_or("mew_tbuff_range_invalid")?,
        )
        .ok_or("mew_tbuff_range_invalid")?;
    let mut offdiff = read_u32_le(tbuff, 1)
        .and_then(|value| value.checked_sub(image_base))
        .ok_or("mew_source_offset_invalid")?;
    if offdiff <= packed.virtual_address
        || offdiff
            >= packed
                .virtual_address
                .checked_add(packed.raw_offset)
                .and_then(|value| value.checked_sub(4))
                .ok_or("mew_source_offset_invalid")?
    {
        return Err("mew_source_offset_out_of_bounds");
    }
    offdiff = offdiff
        .checked_sub(packed.virtual_address)
        .ok_or("mew_source_offset_underflow")?;

    let ssize = packed.virtual_size;
    let dsize = empty.virtual_size;
    let total = ssize.checked_add(dsize).ok_or("mew_buffer_size_overflow")?;
    if total == 0 || u64::from(total) > MAX_MEW_BUFFER_BYTES {
        return Err("mew_buffer_size_limit_exceeded");
    }
    let minimum_raw_size = offdiff.checked_add(12).ok_or("mew_size_mismatch")?;
    if offdiff >= total || packed.raw_size < minimum_raw_size {
        return Err("mew_size_mismatch");
    }
    if packed.raw_size > ssize {
        return Err("mew_raw_size_mismatch");
    }

    let packed_bytes = section_bytes(bytes, packed).ok_or("mew_source_range_invalid")?;
    let total = usize::try_from(total).map_err(|_| "mew_buffer_size_overflow")?;
    let dsize_usize = usize::try_from(dsize).map_err(|_| "mew_destination_size_overflow")?;
    limit(total as u64)?;
    let mut src = vec![0u8; total];
    let copy_len = packed_bytes.len().min(
        total
            .checked_sub(dsize_usize)
            .ok_or("mew_buffer_size_underflow")?,
    );
    let copy_end = dsize_usize
        .checked_add(copy_len)
        .ok_or("mew_copy_range_overflow")?;
    src[dsize_usize..copy_end].copy_from_slice(&packed_bytes[..copy_len]);
    let old_ep = read_u32_le(
        &src,
        dsize_usize
            .checked_add(usize::try_from(offdiff).map_err(|_| "mew_source_offset_overflow")?)
            .and_then(|value| value.checked_add(4))
            .ok_or("mew_entrypoint_record_missing")?,
    )
    .and_then(|value| value.checked_sub(image_base))
    .ok_or("mew_entrypoint_invalid")?;
    let sections = if tbuff.get(0x7b) == Some(&0xe8) {
        let displacement = read_u32_le(tbuff, 0x7c).ok_or("mew_lzma_call_missing")?;
        let target = fileoffset.wrapping_add(0x80).wrapping_add(displacement);
        if target
            .checked_sub(packed.virtual_address)
            .and_then(|offset| offset.checked_add(4))
            .is_none_or(|end| end > ssize)
        {
            return Err("mew_lzma_call_out_of_bounds");
        }
        // The special-variant opcode is in the mapped unpacking routine,
        // which the first-stage decoder can populate.
        let marker = target
            .checked_sub(empty.virtual_address)
            .and_then(|offset| offset.checked_add(8))
            .and_then(|offset| usize::try_from(offset).ok())
            .ok_or("mew_lzma_call_out_of_bounds")?;
        unmew11_lzma(
            &mut src,
            offdiff,
            ssize,
            dsize,
            image_base,
            empty.virtual_address,
            marker,
        )?;
        vec![RebuildSection {
            source_offset: 0,
            rva: empty.virtual_address,
            virtual_size: dsize,
            raw_size: dsize,
        }]
    } else {
        unmew11_non_lzma(
            &mut src,
            offdiff,
            ssize,
            dsize,
            image_base,
            empty.virtual_address,
        )?
    };
    let bytes = rebuild::rebuild_pe_from_sections(
        &src[..dsize_usize],
        &sections,
        RebuildOptions {
            section_alignment_override: Some(0x1000),
            ..RebuildOptions::legacy_pe32(image_base, old_ep)
        },
        limit,
    )?;
    Ok(UnpackedArtifact {
        bytes,
        source_offset: packed
            .start
            .checked_add(u64::from(offdiff))
            .ok_or("mew_source_offset_overflow")?,
        source_size: u64::from(
            packed
                .raw_size
                .checked_sub(offdiff)
                .ok_or("mew_source_size_underflow")?,
        ),
    })
}

#[expect(
    clippy::similar_names,
    reason = "local names mirror unpacker x86 register names"
)]
fn unmew11_non_lzma(
    src: &mut [u8],
    off: u32,
    ssize: u32,
    dsize: u32,
    base: u32,
    vadd: u32,
) -> Result<Vec<RebuildSection>, &'static str> {
    let vma = base.checked_add(vadd).ok_or("mew_vma_overflow")?;
    let size_sum = ssize.checked_add(dsize).ok_or("mew_size_sum_overflow")?;
    let off = usize::try_from(off).map_err(|_| "mew_offset_overflow")?;
    let dsize_usize = usize::try_from(dsize).map_err(|_| "mew_destination_size_overflow")?;
    let ssize_usize = usize::try_from(ssize).map_err(|_| "mew_source_size_overflow")?;
    if dsize_usize
        .checked_add(off)
        .and_then(|value| value.checked_add(12))
        .is_none_or(|end| end > src.len())
    {
        return Err("mew_data_reference_out_of_bounds");
    }
    let source = dsize_usize
        .checked_add(off)
        .ok_or("mew_source_offset_overflow")?;
    let entry_point = read_u32_le(src, source + 4).ok_or("mew_entrypoint_record_missing")?;
    let newedi = read_u32_le(src, source + 8).ok_or("mew_destination_record_missing")?;
    if entry_point < base {
        return Err("mew_entrypoint_invalid");
    }
    let mut lesi = source.checked_add(12).ok_or("mew_source_offset_overflow")?;
    let mut ledi = usize::try_from(newedi.checked_sub(vma).ok_or("mew_destination_underflow")?)
        .map_err(|_| "mew_destination_offset_overflow")?;
    let mut loc_ds = usize::try_from(
        size_sum
            .checked_sub(newedi.checked_sub(vma).ok_or("mew_destination_underflow")?)
            .ok_or("mew_destination_size_underflow")?,
    )
    .map_err(|_| "mew_destination_size_overflow")?;
    let mut loc_ss = ssize_usize
        .checked_sub(12)
        .and_then(|value| value.checked_sub(off))
        .ok_or("mew_source_size_underflow")?;

    let mut sections = Vec::new();
    let mut section_start = 0u32;
    for _ in 0..MAX_MEW_SEGMENTS {
        if lesi.checked_add(loc_ss).is_none_or(|end| end > src.len())
            || ledi.checked_add(loc_ds).is_none_or(|end| end > src.len())
        {
            return Err("mew_segment_out_of_bounds");
        }
        let (consumed, written) = unmew_into(src, lesi, loc_ss, ledi, loc_ds)?;
        let f1 = lesi
            .checked_add(consumed)
            .ok_or("mew_source_offset_overflow")?;
        if f1.checked_add(4).is_none_or(|end| end > src.len()) {
            return Err("mew_next_section_out_of_bounds");
        }
        let next_va = read_u32_le(src, f1).ok_or("mew_next_section_missing")?;
        let f2 = ledi
            .checked_add(written)
            .ok_or("mew_destination_offset_overflow")?;
        // The base MEW format reconstructs a section at each page-aligned
        // stream end. The destination buffer already contains the padding.
        let section_end = f2
            .checked_add(0xfff)
            .and_then(|end| u32::try_from(end & !0xfff).ok())
            .filter(|&end| end <= dsize)
            .ok_or("mew_unpacked_payload_out_of_bounds")?;
        let section_size = section_end
            .checked_sub(section_start)
            .ok_or("mew_section_boundaries_not_ordered")?;
        sections.push(RebuildSection {
            source_offset: section_start,
            rva: vadd
                .checked_add(section_start)
                .ok_or("mew_section_rva_overflow")?,
            virtual_size: section_size,
            raw_size: section_size,
        });
        section_start = section_end;
        loc_ss = loc_ss
            .checked_sub(consumed.checked_add(4).ok_or("mew_source_size_underflow")?)
            .ok_or("mew_source_size_underflow")?;
        lesi = f1.checked_add(4).ok_or("mew_source_offset_overflow")?;
        if next_va == 0 {
            return Ok(sections);
        }
        let next = usize::try_from(
            next_va
                .checked_sub(vma)
                .ok_or("mew_next_section_underflow")?,
        )
        .map_err(|_| "mew_next_section_offset_overflow")?;
        ledi = next;
        loc_ds = usize::try_from(
            size_sum
                .checked_sub(
                    next_va
                        .checked_sub(vma)
                        .ok_or("mew_next_section_underflow")?,
                )
                .ok_or("mew_destination_size_underflow")?,
        )
        .map_err(|_| "mew_destination_size_overflow")?;
    }
    Err("mew_segment_limit_exceeded")
}

#[expect(
    clippy::similar_names,
    reason = "local names mirror unpacker x86 register names"
)]
fn unmew11_lzma(
    src: &mut [u8],
    off: u32,
    ssize: u32,
    dsize: u32,
    base: u32,
    vadd: u32,
    marker: usize,
) -> Result<(), &'static str> {
    let vma = base.checked_add(vadd).ok_or("mew_vma_overflow")?;
    let size_sum = ssize.checked_add(dsize).ok_or("mew_size_sum_overflow")?;
    let off = usize::try_from(off).map_err(|_| "mew_offset_overflow")?;
    let dsize_usize = usize::try_from(dsize).map_err(|_| "mew_destination_size_overflow")?;
    let ssize_usize = usize::try_from(ssize).map_err(|_| "mew_source_size_overflow")?;
    if dsize_usize
        .checked_add(off)
        .and_then(|value| value.checked_add(12))
        .is_none_or(|end| end > src.len())
    {
        return Err("mew_data_reference_out_of_bounds");
    }
    let source = dsize_usize
        .checked_add(off)
        .ok_or("mew_source_offset_overflow")?;
    let entry_point = read_u32_le(src, source + 4).ok_or("mew_entrypoint_record_missing")?;
    let newedi = read_u32_le(src, source + 8).ok_or("mew_destination_record_missing")?;
    if entry_point < base {
        return Err("mew_entrypoint_invalid");
    }
    let mut lesi = source.checked_add(12).ok_or("mew_source_offset_overflow")?;
    let mut ledi = usize::try_from(newedi.checked_sub(vma).ok_or("mew_destination_underflow")?)
        .map_err(|_| "mew_destination_offset_overflow")?;
    let mut loc_ds = usize::try_from(
        size_sum
            .checked_sub(newedi.checked_sub(vma).ok_or("mew_destination_underflow")?)
            .ok_or("mew_destination_size_underflow")?,
    )
    .map_err(|_| "mew_destination_size_overflow")?;
    let mut loc_ss = ssize_usize
        .checked_sub(12)
        .and_then(|value| value.checked_sub(off))
        .ok_or("mew_source_size_underflow")?;

    for _ in 0..MAX_MEW_SEGMENTS {
        if lesi.checked_add(loc_ss).is_none_or(|end| end > src.len())
            || ledi.checked_add(loc_ds).is_none_or(|end| end > src.len())
        {
            return Err("mew_segment_out_of_bounds");
        }
        let (consumed, _) = unmew_into(src, lesi, loc_ss, ledi, loc_ds)?;
        let f1 = lesi
            .checked_add(consumed)
            .ok_or("mew_source_offset_overflow")?;
        if f1.checked_add(4).is_none_or(|end| end > src.len()) {
            return Err("mew_next_section_out_of_bounds");
        }
        let next_va = read_u32_le(src, f1).ok_or("mew_next_section_missing")?;
        loc_ss = loc_ss
            .checked_sub(consumed.checked_add(4).ok_or("mew_source_size_underflow")?)
            .ok_or("mew_source_size_underflow")?;
        lesi = f1.checked_add(4).ok_or("mew_source_offset_overflow")?;
        if next_va == 0 {
            let special = *src.get(marker).ok_or("mew_lzma_call_out_of_bounds")? == 0x50;
            decode_mew_lzma_records(src, lesi, vma, special)?;
            return Ok(());
        }
        let next = usize::try_from(
            next_va
                .checked_sub(vma)
                .ok_or("mew_next_section_underflow")?,
        )
        .map_err(|_| "mew_next_section_offset_overflow")?;
        ledi = next;
        loc_ds = usize::try_from(
            size_sum
                .checked_sub(
                    next_va
                        .checked_sub(vma)
                        .ok_or("mew_next_section_underflow")?,
                )
                .ok_or("mew_destination_size_underflow")?,
        )
        .map_err(|_| "mew_destination_size_overflow")?;
    }
    Err("mew_segment_limit_exceeded")
}

fn decode_mew_lzma_records(
    src: &mut [u8],
    offset: usize,
    vma: u32,
    special: bool,
) -> Result<(), &'static str> {
    let mut cursor = offset;
    let fixup_size = if special {
        let size = read_u32_le(src, cursor).ok_or("mew_lzma_fixup_size_missing")?;
        cursor += 4;
        Some(size as usize)
    } else {
        None
    };
    let workspace = read_u32_le(src, cursor)
        .and_then(|address| address.checked_sub(vma))
        .ok_or("mew_lzma_probability_base_invalid")? as usize;
    if workspace
        .checked_add(MEW_LZMA_WORKSPACE_BYTES)
        .is_none_or(|end| end > src.len())
    {
        return Err("mew_lzma_probability_base_out_of_bounds");
    }
    cursor += 4;

    // Bound aggregate decode work even if records target overlapping ranges.
    let mut output_budget = src.len();
    for _ in 0..MAX_MEW_SEGMENTS {
        let output_size = read_u32_le(src, cursor).ok_or("mew_lzma_output_size_missing")? as usize;
        if output_size == 0 {
            return if special || output_budget == src.len() {
                Err("mew_lzma_empty_output")
            } else {
                Ok(())
            };
        }
        let header = src
            .get(cursor..)
            .and_then(|remaining| remaining.get(..MEW_LZMA_RECORD_HEADER_BYTES))
            .ok_or("mew_lzma_record_truncated")?;
        let destination = read_u32_le(header, 4)
            .and_then(|address| address.checked_sub(vma))
            .ok_or("mew_lzma_destination_invalid")? as usize;
        let output_end = destination
            .checked_add(output_size)
            .filter(|&end| end <= src.len())
            .ok_or("mew_lzma_destination_out_of_bounds")?;
        let compressed_size = read_u32_le(header, 8).ok_or("mew_lzma_size_missing")? as usize;
        cursor += MEW_LZMA_RECORD_HEADER_BYTES;
        let source_end = cursor
            .checked_add(compressed_size)
            .filter(|&end| end <= src.len())
            .ok_or("mew_lzma_source_out_of_bounds")?;
        output_budget = output_budget
            .checked_sub(output_size)
            .ok_or("mew_lzma_output_limit_exceeded")?;

        // MEW supplies lc=4, lp=0 and pb=2 in its stub. The record starts
        // directly at the range coder, with no LZMA properties header.
        let dictionary_size = u32::try_from(output_size)
            .unwrap_or(u32::MAX)
            .clamp(lzma_rust2::DICT_SIZE_MIN, MEW_LZMA_MAX_DICTIONARY_BYTES);
        let decoded = super::decode_lzma_exact(
            &src[cursor..source_end],
            output_size,
            4,
            0,
            2,
            dictionary_size,
        )
        .ok_or("mew_lzma_decode_failed")?;
        src[destination..output_end].copy_from_slice(&decoded);

        if let Some(size) = fixup_size {
            if let Some(bytes) = src.get_mut(destination..destination.saturating_add(size)) {
                restore_mew_call_offsets(bytes);
            }
            return Ok(());
        }
        cursor = source_end;
    }
    if read_u32_le(src, cursor) == Some(0) {
        return Ok(());
    }
    Err("mew_lzma_record_limit_exceeded")
}

fn restore_mew_call_offsets(bytes: &mut [u8]) {
    let mut offset = 0;
    while offset < bytes.len().saturating_sub(5) {
        if matches!(bytes[offset], 0xe8 | 0xe9) {
            let operand = &mut bytes[offset + 1..offset + 5];
            let address = u32::from_be_bytes([operand[0], operand[1], operand[2], operand[3]]);
            let next = u32::try_from(offset + 1).unwrap_or(u32::MAX);
            operand.copy_from_slice(&address.wrapping_sub(next).to_le_bytes());
            offset += 5;
        } else {
            offset += 1;
        }
    }
}

fn unmew_into(
    buffer: &mut [u8],
    source_offset: usize,
    ssize: usize,
    dest_offset: usize,
    dsize: usize,
) -> Result<(usize, usize), &'static str> {
    if ssize == 0 || dsize == 0 {
        return Err("mew_empty_stream");
    }
    let mut bits = MewBitReader::new(buffer, source_offset, ssize);
    let mut dcur = dest_offset;
    let dend = dest_offset
        .checked_add(dsize)
        .ok_or("mew_output_offset_overflow")?;
    let mut oldback = 0usize;
    let mut lostbit = true;
    copy_literal(buffer, &mut bits.scur, bits.send, &mut dcur, dend)?;
    loop {
        if bits.double(buffer)? {
            let mut backsize = 0usize;
            let backbytes;
            if bits.double(buffer)? {
                if bits.double(buffer)? {
                    lostbit = true;
                    backsize += 1;
                    let mut value = 0x10usize;
                    while value < 0x100 {
                        let bit = usize::from(bits.double(buffer)?);
                        value = value
                            .checked_mul(2)
                            .and_then(|value| value.checked_add(bit))
                            .ok_or("mew_integer_overflow")?;
                    }
                    let value = value & 0xff;
                    if value == 0 {
                        if dcur >= dend {
                            return Err("mew_output_out_of_bounds");
                        }
                        let out = buffer.get_mut(dcur).ok_or("mew_output_out_of_bounds")?;
                        *out = 0;
                        dcur += 1;
                        continue;
                    }
                    backbytes = value;
                } else {
                    let byte = next_source_byte(buffer, &mut bits.scur, bits.send)? as usize;
                    backsize = backsize
                        .checked_mul(2)
                        .and_then(|value| value.checked_add(byte & 1))
                        .ok_or("mew_integer_overflow")?;
                    let value = byte >> 1;
                    if value == 0 {
                        break;
                    }
                    backsize = backsize.checked_add(2).ok_or("mew_integer_overflow")?;
                    oldback = value;
                    lostbit = false;
                    backbytes = value;
                }
            } else {
                backsize = 1;
                loop {
                    let bit = usize::from(bits.double(buffer)?);
                    backsize = backsize
                        .checked_mul(2)
                        .and_then(|value| value.checked_add(bit))
                        .ok_or("mew_integer_overflow")?;
                    if !bits.double(buffer)? {
                        break;
                    }
                }
                backsize = backsize
                    .checked_sub(1 + usize::from(lostbit))
                    .ok_or("mew_backsize_underflow")?;
                if backsize == 0 {
                    backsize = 1;
                    loop {
                        let bit = usize::from(bits.double(buffer)?);
                        backsize = backsize
                            .checked_mul(2)
                            .and_then(|value| value.checked_add(bit))
                            .ok_or("mew_integer_overflow")?;
                        if !bits.double(buffer)? {
                            break;
                        }
                    }
                    backbytes = oldback;
                } else {
                    let byte = next_source_byte(buffer, &mut bits.scur, bits.send)? as usize;
                    backbytes = byte
                        .checked_add(
                            backsize
                                .checked_sub(1)
                                .and_then(|value| value.checked_mul(256))
                                .ok_or("mew_integer_overflow")?,
                        )
                        .ok_or("mew_integer_overflow")?;
                    backsize = 1;
                    loop {
                        let bit = usize::from(bits.double(buffer)?);
                        backsize = backsize
                            .checked_mul(2)
                            .and_then(|value| value.checked_add(bit))
                            .ok_or("mew_integer_overflow")?;
                        if !bits.double(buffer)? {
                            break;
                        }
                    }
                    let extra = usize::from(backbytes >= 0x7d00)
                        + usize::from(backbytes >= 0x500)
                        + 2 * usize::from(backbytes <= 0x7f);
                    backsize = backsize.checked_add(extra).ok_or("mew_integer_overflow")?;
                    oldback = backbytes;
                }
                lostbit = false;
            }
            copy_backref(buffer, &mut dcur, dest_offset, dend, backbytes, backsize)?;
        } else {
            copy_literal(buffer, &mut bits.scur, bits.send, &mut dcur, dend)?;
            lostbit = true;
        }
    }
    Ok((bits.scur - source_offset, dcur - dest_offset))
}

struct MewBitReader {
    mydl: u8,
    scur: usize,
    send: usize,
}

impl MewBitReader {
    fn new(buffer: &[u8], source_offset: usize, ssize: usize) -> Self {
        Self {
            mydl: 0x80,
            scur: source_offset,
            send: source_offset
                .checked_add(ssize)
                .unwrap_or(buffer.len())
                .min(buffer.len()),
        }
    }

    fn double(&mut self, buffer: &[u8]) -> Result<bool, &'static str> {
        let olddl = self.mydl;
        self.mydl = self.mydl.wrapping_mul(2);
        if olddl == 0 || olddl == 0x80 {
            let byte = *buffer.get(self.scur).ok_or("mew_input_out_of_bounds")?;
            if self.scur >= self.send {
                return Err("mew_input_out_of_bounds");
            }
            self.mydl = byte.wrapping_mul(2).wrapping_add(1);
            self.scur = self
                .scur
                .checked_add(1)
                .ok_or("mew_source_offset_overflow")?;
            Ok(byte >> 7 != 0)
        } else {
            Ok(olddl >> 7 != 0)
        }
    }
}

fn copy_literal(
    buffer: &mut [u8],
    scur: &mut usize,
    send: usize,
    dcur: &mut usize,
    dend: usize,
) -> Result<(), &'static str> {
    let byte = next_source_byte(buffer, scur, send)?;
    if *dcur >= dend {
        return Err("mew_output_out_of_bounds");
    }
    let out = buffer.get_mut(*dcur).ok_or("mew_output_out_of_bounds")?;
    *out = byte;
    *dcur = dcur.checked_add(1).ok_or("mew_output_offset_overflow")?;
    Ok(())
}

fn next_source_byte(buffer: &[u8], scur: &mut usize, send: usize) -> Result<u8, &'static str> {
    if *scur >= send {
        return Err("mew_input_out_of_bounds");
    }
    let byte = *buffer.get(*scur).ok_or("mew_input_out_of_bounds")?;
    *scur = scur.checked_add(1).ok_or("mew_source_offset_overflow")?;
    Ok(byte)
}

fn copy_backref(
    buffer: &mut [u8],
    dcur: &mut usize,
    dest_start: usize,
    dend: usize,
    backbytes: usize,
    backsize: usize,
) -> Result<(), &'static str> {
    if backbytes == 0 {
        return Err("mew_zero_backref");
    }
    let mut src = dcur
        .checked_sub(backbytes)
        .ok_or("mew_backref_before_start")?;
    if src < dest_start {
        return Err("mew_backref_before_start");
    }
    let end = dcur
        .checked_add(backsize)
        .ok_or("mew_output_offset_overflow")?;
    if end > dend || end > buffer.len() {
        return Err("mew_output_out_of_bounds");
    }
    while *dcur < end {
        let byte = *buffer.get(src).ok_or("mew_backref_out_of_bounds")?;
        buffer[*dcur] = byte;
        src = src.checked_add(1).ok_or("mew_backref_offset_overflow")?;
        *dcur = dcur.checked_add(1).ok_or("mew_output_offset_overflow")?;
    }
    Ok(())
}

fn find_empty_section_pair(sections: &[PeSection]) -> Option<usize> {
    sections.windows(2).position(|pair| {
        pair[0].raw_size == 0
            && pair[0].virtual_size != 0
            && pair[1].raw_size != 0
            && pair[1].virtual_size != 0
    })
}

fn section_bytes<'a>(bytes: &'a [u8], section: &PeSection) -> Option<&'a [u8]> {
    let start = usize::try_from(section.start).ok()?;
    let size = usize::try_from(section.raw_size).ok()?;
    bytes.get(start..start.checked_add(size)?)
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Raw LZMA1 with lc=4, lp=0, pb=2, followed by its end marker.
    const RECORD_DATA: &[u8] = b"\xe8\x00\x00\x00\x19Harmless MEW record. ";
    const RAW_RECORD: &[u8] = &[
        0x00, 0x74, 0x00, 0x30, 0x03, 0x24, 0x83, 0x09, 0xc8, 0xe1, 0x44, 0xd6, 0x2b, 0x47, 0xf5,
        0x65, 0x1b, 0x3f, 0xc2, 0xcb, 0x58, 0xda, 0xc7, 0x35, 0xf5, 0x54, 0x28, 0x92, 0xde, 0xbf,
        0xc2, 0xff, 0xff, 0x7a, 0xdc, 0x00, 0x00,
    ];
    const TEST_VMA: u32 = 0x0040_1000;

    fn append_record(table: &mut Vec<u8>, destination: u32) {
        table.extend_from_slice(&u32::try_from(RECORD_DATA.len()).unwrap().to_le_bytes());
        table.extend_from_slice(&(TEST_VMA + destination).to_le_bytes());
        table.extend_from_slice(&u32::try_from(RAW_RECORD.len()).unwrap().to_le_bytes());
        table.push(0);
        table.extend_from_slice(RAW_RECORD);
    }

    #[test]
    fn lzma_records_write_to_declared_offsets_and_stop_at_terminator() {
        let mut buffer = vec![0_u8; 0x8000];
        let mut table = (TEST_VMA + 0x1000).to_le_bytes().to_vec();
        append_record(&mut table, 32);
        append_record(&mut table, 96);
        table.extend_from_slice(&0_u32.to_le_bytes());
        buffer[0x100..0x100 + table.len()].copy_from_slice(&table);
        decode_mew_lzma_records(&mut buffer, 0x100, TEST_VMA, false).unwrap();
        assert_eq!(&buffer[..32], &[0; 32]);
        assert_eq!(&buffer[32..32 + RECORD_DATA.len()], RECORD_DATA);
        assert_eq!(&buffer[96..96 + RECORD_DATA.len()], RECORD_DATA);
    }

    #[test]
    fn lzma_special_record_restores_relative_calls() {
        let mut buffer = vec![0_u8; 0x8000];
        let mut table = u32::try_from(RECORD_DATA.len())
            .unwrap()
            .to_le_bytes()
            .to_vec();
        table.extend_from_slice(&(TEST_VMA + 0x1000).to_le_bytes());
        append_record(&mut table, 32);
        buffer[0x100..0x100 + table.len()].copy_from_slice(&table);
        decode_mew_lzma_records(&mut buffer, 0x100, TEST_VMA, true).unwrap();
        assert_eq!(&buffer[32..37], &[0xe8, 24, 0, 0, 0]);
        assert_eq!(&buffer[37..32 + RECORD_DATA.len()], &RECORD_DATA[5..]);
    }

    #[test]
    fn lzma_rejects_a_record_that_runs_past_the_working_buffer() {
        let mut buffer = vec![0_u8; 0x8000];
        let mut table = (TEST_VMA + 0x1000).to_le_bytes().to_vec();
        append_record(&mut table, 0x7ff0);
        buffer[0x100..0x100 + table.len()].copy_from_slice(&table);
        assert_eq!(
            decode_mew_lzma_records(&mut buffer, 0x100, TEST_VMA, false),
            Err("mew_lzma_destination_out_of_bounds"),
        );
        table.truncate(4);
        append_record(&mut table, 32);
        let truncated = buffer.len() - 22;
        buffer[truncated..].copy_from_slice(&table[..22]);
        assert_eq!(
            decode_mew_lzma_records(&mut buffer, truncated, TEST_VMA, false),
            Err("mew_lzma_source_out_of_bounds"),
        );
    }

    #[test]
    fn zero_literal_cannot_write_past_the_declared_output() {
        let mut image = [b'A', 0xe1, 0x80, 0, 0, b'X'];
        assert_eq!(
            unmew_into(&mut image, 0, 4, 4, 1),
            Err("mew_output_out_of_bounds")
        );
        assert_eq!(&image[4..], b"AX");
    }

    #[test]
    fn non_lzma_mew_keeps_the_page_aligned_boundary_of_each_stream() {
        let mut image = vec![0; 0x3000];
        let base = 0x0040_0000u32;
        let vadd = 0x1000;
        image[0x2004..0x2008].copy_from_slice(&(base + vadd).to_le_bytes());
        image[0x2008..0x200c].copy_from_slice(&(base + vadd).to_le_bytes());
        image[0x200c..0x200f].copy_from_slice(b"A\xc0\0");
        image[0x200f..0x2013].copy_from_slice(&(base + vadd + 0x1000).to_le_bytes());
        image[0x2013..0x2016].copy_from_slice(b"B\xc0\0");

        let sections = unmew11_non_lzma(&mut image, 0, 0x1000, 0x2000, base, vadd).unwrap();
        assert_eq!(
            sections,
            [
                RebuildSection {
                    source_offset: 0,
                    rva: 0x1000,
                    virtual_size: 0x1000,
                    raw_size: 0x1000
                },
                RebuildSection {
                    source_offset: 0x1000,
                    rva: 0x2000,
                    virtual_size: 0x1000,
                    raw_size: 0x1000
                },
            ]
        );
        assert_eq!(image[0], b'A');
        assert_eq!(image[0x1000], b'B');
    }

    #[test]
    fn rejects_empty_mew_image() {
        let analysis = PeAnalysis::default();
        assert_eq!(
            unpack_pe(&[], &analysis, UNLIMITED_UNPACK).unwrap_err(),
            "mew_section_pair_not_found"
        );
    }
}
