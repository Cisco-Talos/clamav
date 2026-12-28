// Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.

//! Packer-family unpackers for executable formats.
//!
//! Individual modules are organized by packer family rather than executable
//! format so UPX and similar packers can grow ELF or Mach-O paths later. The
//! current dispatcher wires PE packer paths plus ELF UPX and converts packer
//! output into format-specific unpacked-child metadata.
//!
//! ## References
//!
//! Individual unpacker modules name the `ClamAV` packer source files they port,
//! such as `upx.c`, `aspack.c`, `fsg.c`, `petite.c`, `mew.c`, `upack.c`,
//! `wwunpack.c`, and `upx_elf.c`. PE rebuild output is handled by
//! `pe::rebuild`, which follows `ClamAV` `rebuildpe.c`.
//!
//! ## Container Graph
//!
//! ```text
//! executable parser analysis
//!   +-- detected packer facts
//!   +-- packer-family decoder
//!   +-- UnpackedArtifact bytes
//!   +-- PE rebuild, when needed for PE packers
//!   +-- direct ELF unpacked bytes for ELF UPX
//!   +-- file-type handler scans a generated unpacked child
//! ```
//!
//! ## Bounds And Recovery
//!
//! Dispatch samples only bounded entrypoint bytes. Individual decoders own
//! their packer-specific caps and return stable unsupported or malformed
//! reasons instead of panicking.

use super::{
    UnpackLimit, UnpackedArtifact,
    elf::{ElfAnalysis, ElfSegment, ElfUnpackedChild},
    pe::{PeAnalysis, PeSection, PeUnpackedChild},
};

mod aspack;
mod fsg;
mod mew;
mod nspack;
mod pespin;
mod petite;
mod upack;
mod upx;
mod upx_elf;
mod wwpack;
mod yc;

type PeUnpackFn =
    fn(&[u8], &PeAnalysis, &UnpackLimit<'_>) -> Result<UnpackedArtifact, &'static str>;

const OTHER_PE_PACKERS: [&str; 9] = [
    "fsg", "mew", "upack", "petite", "pespin", "yc", "wwpack", "aspack", "nspack",
];

const MAX_PE_ENTRYPOINT_SAMPLE: usize = 4096;

const MAX_LZMA_DECODER_MEMORY_KIB: u32 = 64 * 1024;

/// Decode a known-size raw stream once, checking the decoder's full work
/// allocation before initialization and requiring its terminal state.
fn decode_lzma_exact(
    source: &[u8],
    output_size: usize,
    lc: u32,
    lp: u32,
    pb: u32,
    dictionary_size: u32,
) -> Option<Vec<u8>> {
    use std::io::Read as _;

    let memory_kib = lzma_rust2::lzma_get_memory_usage(dictionary_size, lc, lp).ok()?;
    if memory_kib > MAX_LZMA_DECODER_MEMORY_KIB {
        return None;
    }
    let size = u64::try_from(output_size).ok()?;
    let mut reader =
        lzma_rust2::LzmaReader::new(source, size, lc, lp, pb, dictionary_size, None).ok()?;
    reader.set_relaxed_end_condition(false);
    let mut bytes = Vec::with_capacity(output_size.min(8192));
    reader
        .take(size.checked_add(1)?)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() == output_size).then_some(bytes)
}

pub(super) fn pe_entrypoint_sample<'a>(bytes: &'a [u8], analysis: &PeAnalysis) -> &'a [u8] {
    let Some(range) = analysis.entrypoint_file_range(bytes.len()) else {
        return &[];
    };
    &bytes[range.start..range.start + range.len().min(MAX_PE_ENTRYPOINT_SAMPLE)]
}

/// Leave named candidates to their unpackers. For unnamed structural
/// fallbacks, rule out only layouts the unpacker itself cannot accept.
pub(super) fn may_unpack_pe(
    bytes: &[u8],
    analysis: &PeAnalysis,
    enabled: impl Fn(&str) -> bool,
) -> bool {
    if analysis.packers.iter().any(|packer| enabled(packer.name))
        || (analysis.upx_layout_candidate && enabled("upx"))
    {
        return true;
    }
    if analysis.is_64bit || analysis.sections.is_empty() {
        return false;
    }
    let ep = pe_entrypoint_sample(bytes, analysis);
    let count = analysis.sections.len();
    OTHER_PE_PACKERS
        .iter()
        .filter(|name| enabled(name))
        .any(|name| match *name {
            "fsg" => fsg_layout_candidate(analysis, ep),
            "mew" => count >= 2 && ep.len() >= 16 && ep.first() == Some(&0xe9),
            "upack" => {
                ep.len() >= 168
                    && matches!(
                        (count, ep.first()),
                        (2, Some(0x60 | 0xbe)) | (3, Some(0xbe))
                    )
            }
            "petite" => count >= 2 && ep.len() >= 200 && ep.first() == Some(&0xb8),
            "pespin" => {
                count >= 2
                    && ep.get(4..14) == Some(&[0xe8, 0, 0, 0, 0, 0x8b, 0x1c, 0x24, 0x83, 0xc3])
            }
            "yc" => {
                count >= 2
                    && analysis.entrypoint_rva
                        == analysis
                            .sections
                            .last()
                            .map(|section| section.virtual_address.saturating_add(0x60))
            }
            "wwpack" => count >= 2 && ep.first() == Some(&0x53),
            "aspack" => ep.len() >= 0x3bf && ep.first() == Some(&0x60),
            // NsPack can jump to its actual stub.
            "nspack" => matches!(ep.first(), Some(0x9c | 0xe9)),
            _ => true,
        })
}

pub(super) fn unpack_pe(
    bytes: &[u8],
    analysis: &PeAnalysis,
    limit: &UnpackLimit<'_>,
    enabled: impl Fn(&str) -> bool,
    mut on_child: impl FnMut(&mut PeUnpackedChild) -> bool,
) -> Vec<PeUnpackedChild> {
    let (source_offset, source_size) = pe_source_span(&analysis.sections);
    let mut children = Vec::new();
    for packer in &analysis.packers {
        let index = children.len() + 1;
        let result = match pe_unpacker(packer.name) {
            Some(unpack) if enabled(packer.name) => unpack(bytes, analysis, limit),
            Some(_) => Err("unpacker_disabled"),
            None => Err("unsupported_packer_family"),
        };
        let mut child = result.map_or_else(
            |reason| {
                skipped_pe_unpacked_child(index, packer.name, source_offset, source_size, reason)
            },
            |artifact| unpacked_child_from_artifact(index, packer.name, artifact),
        );
        let keep_going = on_child(&mut child);
        children.push(child);
        if !keep_going {
            return children;
        }
    }
    let structural = OTHER_PE_PACKERS
        .into_iter()
        .chain(analysis.upx_layout_candidate.then_some("upx"));
    for name in structural {
        if !enabled(name) || analysis.packers.iter().any(|packer| packer.name == name) {
            continue;
        }
        let Some(unpack) = pe_unpacker(name) else {
            continue;
        };
        let index = children.len() + 1;
        let mut child = match unpack(bytes, analysis, limit) {
            Ok(artifact) => unpacked_child_from_artifact(index, name, artifact),
            Err(super::UPX_PACKHEADER_PROBE_LIMIT) => skipped_pe_unpacked_child(
                index,
                name,
                source_offset,
                source_size,
                super::UPX_PACKHEADER_PROBE_LIMIT,
            ),
            Err(_) => continue,
        };
        let keep_going = on_child(&mut child);
        children.push(child);
        if !keep_going {
            break;
        }
    }
    children
}

type ElfUnpackFn =
    fn(&[u8], &ElfAnalysis, &UnpackLimit<'_>) -> Result<UnpackedArtifact, &'static str>;

pub(super) fn unpack_elf(
    bytes: &[u8],
    analysis: &ElfAnalysis,
    limit: &UnpackLimit<'_>,
) -> Vec<ElfUnpackedChild> {
    if analysis.packers.is_empty() {
        return Vec::new();
    }
    let (source_offset, source_size) = elf_source_span(&analysis.segments);
    analysis
        .packers
        .iter()
        .enumerate()
        .map(|(index, packer)| {
            let index = index + 1;
            if let Some(unpack) = elf_unpacker(packer.name) {
                return unpack(bytes, analysis, limit).map_or_else(
                    |reason| {
                        skipped_elf_unpacked_child(
                            index,
                            packer.name,
                            source_offset,
                            source_size,
                            reason,
                        )
                    },
                    |artifact| elf_unpacked_child_from_artifact(index, packer.name, artifact),
                );
            }
            skipped_elf_unpacked_child(
                index,
                packer.name,
                source_offset,
                source_size,
                "unsupported_packer_family",
            )
        })
        .collect()
}

pub(super) fn fsg_layout_candidate(analysis: &PeAnalysis, entrypoint: &[u8]) -> bool {
    fsg::layout_candidate(analysis, entrypoint)
}

fn pe_unpacker(name: &str) -> Option<PeUnpackFn> {
    match name {
        "upx" => Some(upx::unpack_pe),
        "fsg" => Some(fsg::unpack_pe),
        "wwpack" => Some(wwpack::unpack_pe),
        "aspack" => Some(aspack::unpack_pe),
        "mew" => Some(mew::unpack_pe),
        "yc" => Some(yc::unpack_pe),
        "nspack" => Some(nspack::unpack_pe),
        "petite" => Some(petite::unpack_pe),
        "pespin" => Some(pespin::unpack_pe),
        "upack" => Some(upack::unpack_pe),
        _ => None,
    }
}

fn elf_unpacker(name: &str) -> Option<ElfUnpackFn> {
    match name {
        "upx" => Some(upx_elf::unpack_elf),
        _ => None,
    }
}

fn pe_source_span(sections: &[PeSection]) -> (Option<u64>, Option<u64>) {
    source_span(
        sections
            .iter()
            .filter(|section| section.raw_size != 0)
            .map(|section| (section.start, section.end)),
    )
}

fn elf_source_span(segments: &[ElfSegment]) -> (Option<u64>, Option<u64>) {
    source_span(
        segments
            .iter()
            .filter(|segment| segment.file_size != 0)
            .filter_map(|segment| {
                Some((
                    segment.offset,
                    segment.offset.checked_add(segment.file_size)?,
                ))
            }),
    )
}

fn source_span(ranges: impl Iterator<Item = (u64, u64)>) -> (Option<u64>, Option<u64>) {
    let mut source_offset = None::<u64>;
    let mut source_end = None::<u64>;
    for (start, end) in ranges {
        source_offset = Some(source_offset.map_or(start, |offset| offset.min(start)));
        source_end = Some(source_end.map_or(end, |current| current.max(end)));
    }
    let source_size = source_offset
        .zip(source_end)
        .and_then(|(start, end)| end.checked_sub(start));
    (source_offset, source_size)
}

fn elf_unpacked_child_from_artifact(
    index: usize,
    packer: &'static str,
    artifact: UnpackedArtifact,
) -> ElfUnpackedChild {
    let unpacked_size = artifact.bytes.len() as u64;
    ElfUnpackedChild {
        index,
        packer,
        status: "unpacked",
        source_offset: Some(artifact.source_offset),
        source_size: Some(artifact.source_size),
        unpacked_size: Some(unpacked_size),
        mime: "application/x-elf",
        skip_reason: None,
        bytes: Some(artifact.bytes),
    }
}

fn unpacked_child_from_artifact(
    index: usize,
    packer: &'static str,
    artifact: UnpackedArtifact,
) -> PeUnpackedChild {
    let unpacked_size = artifact.bytes.len() as u64;
    PeUnpackedChild {
        index,
        packer,
        status: "unpacked",
        source_offset: Some(artifact.source_offset),
        source_size: Some(artifact.source_size),
        unpacked_size: Some(unpacked_size),
        mime: "application/x-dosexec",
        skip_reason: None,
        bytes: Some(artifact.bytes),
    }
}

fn skipped_pe_unpacked_child(
    index: usize,
    packer: &'static str,
    source_offset: Option<u64>,
    source_size: Option<u64>,
    reason: &'static str,
) -> PeUnpackedChild {
    PeUnpackedChild {
        index,
        packer,
        status: "not_unpacked",
        source_offset,
        source_size,
        unpacked_size: None,
        mime: "application/x-dosexec",
        skip_reason: Some(reason),
        bytes: None,
    }
}

fn skipped_elf_unpacked_child(
    index: usize,
    packer: &'static str,
    source_offset: Option<u64>,
    source_size: Option<u64>,
    reason: &'static str,
) -> ElfUnpackedChild {
    ElfUnpackedChild {
        index,
        packer,
        status: "not_unpacked",
        source_offset,
        source_size,
        unpacked_size: None,
        mime: "application/x-elf",
        skip_reason: Some(reason),
        bytes: None,
    }
}
