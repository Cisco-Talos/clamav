// Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
// SPDX-License-Identifier: GPL-2.0-only

//! Scanner-independent, bounded CHM entry extraction.
//!
//! This coordinator owns CHM section routing, entry ordering, LZX reset-group
//! recovery, and aggregate work accounting. Callers select entries after
//! applying scanner policy and provide an [`ArchiveMemberSink`] to
//! materialize exact source ranges or streamed output. Scanner types and
//! `Fmap` do not appear in this module.

use crate::format_parsers::{
    archive::{
        materialization::{ArchiveMemberSink, MaterializationError, RangeEmission},
        ArchiveInput,
    },
    microsoft_compression::LzxDecoder,
};

use super::{
    sequential_lzx::{DecodeError as SequentialError, SequentialLzx},
    ChmDocument, ChmEntryKind, ChmLzxFrameError, ChmLzxLayout, ChmLzxSpan, LZX_FRAME_SIZE,
};

const MAX_OVERLAP_REPLAY_WORK: u64 = 1024 * 1024 * 1024;
const MIN_OVERLAP_REPLAY_CHARGE: u64 = 32 * 1024;
const MAX_OVERLAP_REPLAY_PASSES: usize = 64;

/// Scanner-selected bounds for one CHM extraction operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ChmExtractionLimits {
    pub(crate) child_size: u64,
    pub(crate) total_size: u64,
    /// Maximum decoded bytes, including bytes outside selected members.
    pub(crate) decoded_work: u64,
    pub(crate) children: usize,
    pub(crate) compressed_frame_input: u64,
}

/// Stable internal reason that one CHM entry was not fully extracted.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum ChmEntrySkipReason {
    MetadataOnly,
    UnsupportedSection,
    CompressedSection,
    ChildSizeLimit,
    EntryRangeUnavailable,
    ChildLimit,
    TotalSizeLimit,
    OverlappingEntry,
    ResetTableUnavailable,
    LzxDecodeFailed,
    LzxFrameInputLimit,
    OverlapWorkLimit,
}

impl ChmEntrySkipReason {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::MetadataOnly => "metadata_only_entry",
            Self::UnsupportedSection => "unsupported_section",
            Self::CompressedSection => "compressed_section",
            Self::ChildSizeLimit => "child_size_limit",
            Self::EntryRangeUnavailable => "entry_range_unavailable",
            Self::ChildLimit => "child_limit",
            Self::TotalSizeLimit => "total_size_limit",
            Self::OverlappingEntry => "overlapping_entry",
            Self::ResetTableUnavailable => "reset_table_unavailable",
            Self::LzxDecodeFailed => "lzx_decode_failed",
            Self::LzxFrameInputLimit => "lzx_frame_input_limit",
            Self::OverlapWorkLimit => "overlap_work_limit",
        }
    }
}

/// Aggregate extraction condition that should affect scan completeness.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum ChmExtractionIssue {
    DecodeFailed,
    FrameInputLimit,
}

/// Extraction facts for one entry, indexed identically to
/// [`ChmDocument::entries`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ChmEntryExtraction {
    pub(crate) extracted: bool,
    pub(crate) complete: bool,
    pub(crate) skip_reason: Option<ChmEntrySkipReason>,
}

/// Bounded extraction facts returned to the scanner adapter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ChmExtractionReport {
    pub(crate) entries: Vec<ChmEntryExtraction>,
    pub(crate) issues: Vec<ChmExtractionIssue>,
    pub(crate) decoded_work: u64,
    pub(crate) emitted_bytes: u64,
}

/// Extract policy-selected CHM file entries through a caller-owned sink.
///
/// `selected` uses the same positional indexing as `document.entries`. A false
/// value leaves an otherwise extractable file untouched so the caller can
/// retain its own policy reason, such as an unsafe archive path.
pub(crate) fn extract<S: ArchiveMemberSink>(
    input: &(impl ArchiveInput + ?Sized),
    document: &ChmDocument,
    selected: &[bool],
    limits: ChmExtractionLimits,
    sink: &mut S,
) -> Result<ChmExtractionReport, MaterializationError<S::Error>> {
    let mut result = Extractor::new(input, document, selected, limits, sink).run()?;
    let mut remaining_output = limits.total_size.saturating_sub(result.emitted_bytes);
    let mut remaining_work = limits.decoded_work.saturating_sub(result.decoded_work);
    let mut replay_work = remaining_work.min(MAX_OVERLAP_REPLAY_WORK);
    let mut remaining_children = limits.children.saturating_sub(
        result
            .entries
            .iter()
            .filter(|entry| entry.extracted)
            .count(),
    );

    for _ in 0..MAX_OVERLAP_REPLAY_PASSES {
        let replay: Vec<bool> = result
            .entries
            .iter()
            .map(|entry| entry.skip_reason == Some(ChmEntrySkipReason::OverlappingEntry))
            .collect();
        if !replay.iter().any(|selected| *selected) {
            return Ok(result);
        }
        if remaining_children == 0
            || remaining_output == 0
            || remaining_work < MIN_OVERLAP_REPLAY_CHARGE
            || replay_work < MIN_OVERLAP_REPLAY_CHARGE
        {
            break;
        }
        let replay_limits = ChmExtractionLimits {
            child_size: limits.child_size,
            total_size: remaining_output,
            decoded_work: remaining_work.min(replay_work),
            children: remaining_children,
            compressed_frame_input: limits.compressed_frame_input,
        };
        let pass = Extractor::new(input, document, &replay, replay_limits, sink).run()?;
        let emitted = pass.entries.iter().filter(|entry| entry.extracted).count();
        remaining_children = remaining_children.saturating_sub(emitted);
        remaining_output = remaining_output.saturating_sub(pass.emitted_bytes);
        let work_charge = pass.decoded_work.max(MIN_OVERLAP_REPLAY_CHARGE);
        remaining_work = remaining_work.saturating_sub(work_charge);
        replay_work = replay_work.saturating_sub(work_charge);
        result.decoded_work = result.decoded_work.saturating_add(pass.decoded_work);
        result.emitted_bytes = result.emitted_bytes.saturating_add(pass.emitted_bytes);
        for issue in pass.issues {
            if !result.issues.contains(&issue) {
                result.issues.push(issue);
            }
        }
        for (position, entry) in pass.entries.into_iter().enumerate() {
            if replay[position] {
                result.entries[position] = entry;
            }
        }
    }

    for entry in &mut result.entries {
        if entry.skip_reason == Some(ChmEntrySkipReason::OverlappingEntry) {
            entry.skip_reason = Some(if remaining_children == 0 {
                ChmEntrySkipReason::ChildLimit
            } else if remaining_output == 0 {
                ChmEntrySkipReason::TotalSizeLimit
            } else {
                ChmEntrySkipReason::OverlapWorkLimit
            });
        }
    }
    Ok(result)
}

struct ActiveEntry {
    position: usize,
    written: u64,
}

struct Extractor<'a, I: ?Sized, S> {
    input: &'a I,
    document: &'a ChmDocument,
    selected: &'a [bool],
    limits: ChmExtractionLimits,
    sink: &'a mut S,
    report: ChmExtractionReport,
    emitted: usize,
    emitted_bytes_remaining: u64,
    decoded_work_remaining: u64,
    targets: Vec<usize>,
    target_position: usize,
    current_group: Option<u64>,
    next_frame: u64,
    decoder: Option<LzxDecoder>,
    active: Option<ActiveEntry>,
}

impl<'a, I, S> Extractor<'a, I, S>
where
    I: ArchiveInput + ?Sized,
    S: ArchiveMemberSink,
{
    fn new(
        input: &'a I,
        document: &'a ChmDocument,
        selected: &'a [bool],
        limits: ChmExtractionLimits,
        sink: &'a mut S,
    ) -> Self {
        let mut report = ChmExtractionReport {
            entries: vec![ChmEntryExtraction::default(); document.entries.len()],
            issues: Vec::new(),
            decoded_work: 0,
            emitted_bytes: 0,
        };
        initialize_rejections(document, selected, limits.child_size, &mut report.entries);
        Self {
            input,
            document,
            selected,
            limits,
            sink,
            report,
            emitted: 0,
            emitted_bytes_remaining: limits.total_size,
            decoded_work_remaining: limits.decoded_work,
            targets: Vec::new(),
            target_position: 0,
            current_group: None,
            next_frame: 0,
            decoder: None,
            active: None,
        }
    }

    fn run(mut self) -> Result<ChmExtractionReport, MaterializationError<S::Error>> {
        self.extract_section_zero()?;
        self.extract_empty_section_one()?;
        self.prepare_compressed_targets();
        if let Some(layout) = self.document.compression.layout.as_ref() {
            self.extract_compressed(layout)?;
        } else if let Some(span) = self.document.compression.span.as_ref() {
            self.extract_sequential(span)?;
        }
        self.report.emitted_bytes = self
            .limits
            .total_size
            .saturating_sub(self.emitted_bytes_remaining);
        Ok(self.report)
    }

    fn extract_empty_section_one(&mut self) -> Result<(), MaterializationError<S::Error>> {
        for position in 0..self.document.entries.len() {
            let entry = &self.document.entries[position];
            if entry.section != 1
                || entry.declared_size != 0
                || !self.selected.get(position).copied().unwrap_or(false)
                || self.report.entries[position].skip_reason.is_some()
            {
                continue;
            }
            if self.emitted >= self.limits.children {
                self.report.entries[position].skip_reason = Some(ChmEntrySkipReason::ChildLimit);
                continue;
            }
            self.sink
                .emit_empty(position)
                .map_err(|source| MaterializationError { source })?;
            self.complete_entry(position, 0, true, None);
        }
        Ok(())
    }

    fn extract_section_zero(&mut self) -> Result<(), MaterializationError<S::Error>> {
        for position in 0..self.document.entries.len() {
            let entry = &self.document.entries[position];
            if entry.section != 0
                || !self.selected.get(position).copied().unwrap_or(false)
                || self.report.entries[position].skip_reason.is_some()
            {
                continue;
            }
            if self.emitted >= self.limits.children {
                self.report.entries[position].skip_reason = Some(ChmEntrySkipReason::ChildLimit);
                continue;
            }
            let Some(range) = entry.section_zero_range.as_ref() else {
                self.report.entries[position].skip_reason =
                    Some(ChmEntrySkipReason::EntryRangeUnavailable);
                continue;
            };
            if entry.declared_size == 0 {
                self.sink
                    .emit_empty(position)
                    .map_err(|source| MaterializationError { source })?;
                self.complete_entry(position, 0, true, None);
                continue;
            }
            let emitted_length = entry
                .declared_size
                .min(range.end - range.start)
                .min(self.limits.child_size)
                .min(self.emitted_bytes_remaining);
            if emitted_length == 0 {
                self.report.entries[position].skip_reason =
                    Some(ChmEntrySkipReason::TotalSizeLimit);
                continue;
            }
            match self
                .sink
                .emit_range(position, range.start, emitted_length)
                .map_err(|source| MaterializationError { source })?
            {
                RangeEmission::Emitted => {
                    let complete = emitted_length == entry.declared_size;
                    let reason = if complete {
                        None
                    } else if emitted_length == self.limits.child_size {
                        Some(ChmEntrySkipReason::ChildSizeLimit)
                    } else if emitted_length == self.emitted_bytes_remaining {
                        Some(ChmEntrySkipReason::TotalSizeLimit)
                    } else {
                        Some(ChmEntrySkipReason::EntryRangeUnavailable)
                    };
                    self.complete_entry(position, emitted_length, complete, reason);
                }
                RangeEmission::Unavailable => {
                    self.report.entries[position].skip_reason =
                        Some(ChmEntrySkipReason::EntryRangeUnavailable);
                }
            }
        }
        self.decoded_work_remaining = self.decoded_work_remaining.saturating_sub(
            self.limits
                .total_size
                .saturating_sub(self.emitted_bytes_remaining),
        );
        Ok(())
    }

    fn prepare_compressed_targets(&mut self) {
        self.targets = self
            .document
            .entries
            .iter()
            .enumerate()
            .filter_map(|(position, entry)| {
                (entry.section == 1
                    && self.selected.get(position).copied().unwrap_or(false)
                    && !self.report.entries[position].extracted
                    && self.report.entries[position].skip_reason.is_none())
                .then_some(position)
            })
            .collect();
        self.targets
            .sort_unstable_by_key(|position| self.document.entries[*position].offset);

        let mut previous_end = None;
        self.targets.retain(|position| {
            let entry = &self.document.entries[*position];
            let Some(extent) = self.document.compression.decodable_extent() else {
                self.report.entries[*position].skip_reason =
                    Some(ChmEntrySkipReason::CompressedSection);
                return false;
            };
            if entry.offset >= extent && entry.declared_size != 0 {
                self.report.entries[*position].skip_reason =
                    Some(ChmEntrySkipReason::EntryRangeUnavailable);
                return false;
            }
            let end = entry
                .offset
                .saturating_add(entry.declared_size.min(self.limits.child_size))
                .min(extent);
            if entry.declared_size != 0 {
                if previous_end.is_some_and(|previous| entry.offset < previous) {
                    self.report.entries[*position].skip_reason =
                        Some(ChmEntrySkipReason::OverlappingEntry);
                    return false;
                }
                previous_end = Some(end);
            }
            true
        });
    }

    fn extract_sequential(
        &mut self,
        span: &ChmLzxSpan,
    ) -> Result<(), MaterializationError<S::Error>> {
        if self.emitted_bytes_remaining == 0 {
            return self.finish_work_limited_targets();
        }
        if self.targets.is_empty() {
            return Ok(());
        }
        if self.emitted >= self.limits.children {
            return self.finish_remaining_targets(ChmEntrySkipReason::ChildLimit);
        }
        if self.decoded_work_remaining < span.uncompressed_size.min(LZX_FRAME_SIZE) {
            return self.finish_work_limited_targets();
        }
        let Ok(mut decoder) = SequentialLzx::new(
            self.input,
            span.content_range.clone(),
            span.window_bits,
            span.reset_interval,
        ) else {
            self.record_issue(ChmExtractionIssue::DecodeFailed);
            return self.finish_remaining_targets(ChmEntrySkipReason::LzxDecodeFailed);
        };
        let mut output_offset = 0;
        while self.target_position < self.targets.len() {
            if self.active.is_none() && self.emitted >= self.limits.children {
                return self.finish_remaining_targets(ChmEntrySkipReason::ChildLimit);
            }
            let expected = (span.uncompressed_size - output_offset).min(LZX_FRAME_SIZE);
            if expected == 0 {
                self.record_issue(ChmExtractionIssue::DecodeFailed);
                return self.finish_remaining_targets(ChmEntrySkipReason::LzxDecodeFailed);
            }
            if expected > self.decoded_work_remaining {
                return self.finish_work_limited_targets();
            }
            self.decoded_work_remaining -= expected;
            self.report.decoded_work += expected;
            let frame_size = usize::try_from(expected).expect("CHM frame size fits usize");
            let bytes = match decoder.next_frame(frame_size, self.limits.compressed_frame_input) {
                Ok(bytes) => bytes,
                Err(SequentialError::FrameInputLimit) => {
                    self.record_issue(ChmExtractionIssue::FrameInputLimit);
                    return self.finish_remaining_targets(ChmEntrySkipReason::LzxFrameInputLimit);
                }
                Err(SequentialError::Invalid | SequentialError::Truncated) => {
                    self.record_issue(ChmExtractionIssue::DecodeFailed);
                    return self.finish_remaining_targets(ChmEntrySkipReason::LzxDecodeFailed);
                }
            };
            self.route_frame(&DecodedFrame {
                output_offset,
                bytes,
            })?;
            output_offset += expected;
        }
        Ok(())
    }

    fn extract_compressed(
        &mut self,
        layout: &ChmLzxLayout,
    ) -> Result<(), MaterializationError<S::Error>> {
        while self.target_position < self.targets.len() || self.active.is_some() {
            if self.active.is_none() && self.emitted >= self.limits.children {
                for &position in &self.targets[self.target_position..] {
                    if self.report.entries[position].skip_reason.is_none() {
                        self.report.entries[position].skip_reason =
                            Some(ChmEntrySkipReason::ChildLimit);
                    }
                }
                break;
            }
            let position = self.active.as_ref().map_or_else(
                || self.targets[self.target_position],
                |active| active.position,
            );
            if self.decoded_work_remaining == 0 || self.emitted_bytes_remaining == 0 {
                self.finish_work_limited_targets()?;
                break;
            }

            let group_start = if self.active.is_some() {
                self.next_frame / layout.frames_per_reset * layout.frames_per_reset
            } else {
                layout.group_start_for_offset(self.document.entries[position].offset)
            };
            if self.current_group != Some(group_start)
                && self.begin_group(layout, group_start).is_err()
            {
                self.record_issue(ChmExtractionIssue::DecodeFailed);
                self.recover_group(layout, group_start, ChmEntrySkipReason::LzxDecodeFailed)?;
                continue;
            }

            let frame = match self.decode_next_frame(layout) {
                Ok(frame) => frame,
                Err(reason) => {
                    if reason == ChmEntrySkipReason::TotalSizeLimit {
                        self.finish_work_limited_targets()?;
                        break;
                    }
                    match reason {
                        ChmEntrySkipReason::LzxFrameInputLimit => {
                            self.record_issue(ChmExtractionIssue::FrameInputLimit);
                        }
                        ChmEntrySkipReason::LzxDecodeFailed => {
                            self.record_issue(ChmExtractionIssue::DecodeFailed);
                        }
                        _ => {}
                    }
                    self.recover_group(layout, group_start, reason)?;
                    continue;
                }
            };
            self.route_frame(&frame)?;
            self.next_frame = self.next_frame.saturating_add(1);
        }
        Ok(())
    }

    /// Finish the target list without opening another decoder once no complete
    /// LZX frame can fit within the remaining decoded-work budget.
    fn finish_work_limited_targets(&mut self) -> Result<(), MaterializationError<S::Error>> {
        self.finish_remaining_targets(ChmEntrySkipReason::TotalSizeLimit)?;
        self.current_group = None;
        self.decoder = None;
        Ok(())
    }

    fn finish_remaining_targets(
        &mut self,
        reason: ChmEntrySkipReason,
    ) -> Result<(), MaterializationError<S::Error>> {
        self.recover_active(reason)?;
        while let Some(&position) = self.targets.get(self.target_position) {
            if self.report.entries[position].skip_reason.is_none() {
                self.report.entries[position].skip_reason = Some(reason);
            }
            self.target_position = self.target_position.saturating_add(1);
        }
        Ok(())
    }

    fn begin_group(
        &mut self,
        layout: &ChmLzxLayout,
        group_start: u64,
    ) -> Result<(), ChmEntrySkipReason> {
        self.decoder = Some(
            LzxDecoder::new(layout.window_bits).map_err(|_| ChmEntrySkipReason::LzxDecodeFailed)?,
        );
        self.current_group = Some(group_start);
        self.next_frame = group_start;
        Ok(())
    }

    fn decode_next_frame(
        &mut self,
        layout: &ChmLzxLayout,
    ) -> Result<DecodedFrame, ChmEntrySkipReason> {
        let frame = layout.frame(self.next_frame).map_err(|error| match error {
            ChmLzxFrameError::IndexUnavailable => ChmEntrySkipReason::ResetTableUnavailable,
            ChmLzxFrameError::RangeInvalid => ChmEntrySkipReason::LzxDecodeFailed,
        })?;
        let compressed_length = frame
            .source_range
            .end
            .saturating_sub(frame.source_range.start);
        if compressed_length > self.limits.compressed_frame_input {
            return Err(ChmEntrySkipReason::LzxFrameInputLimit);
        }
        let expected = u64::try_from(frame.expected_output).unwrap_or(u64::MAX);
        if expected > self.decoded_work_remaining {
            return Err(ChmEntrySkipReason::TotalSizeLimit);
        }
        let length =
            usize::try_from(compressed_length).map_err(|_| ChmEntrySkipReason::LzxDecodeFailed)?;
        let bytes = self
            .input
            .read_exact_at(frame.source_range.start, length)
            .map_err(|_| ChmEntrySkipReason::LzxDecodeFailed)?;
        self.decoded_work_remaining = self.decoded_work_remaining.saturating_sub(expected);
        self.report.decoded_work = self.report.decoded_work.saturating_add(expected);
        let decoder = self
            .decoder
            .as_mut()
            .ok_or(ChmEntrySkipReason::LzxDecodeFailed)?;
        let bytes = decoder
            .decode_next(&bytes, frame.expected_output)
            .map_err(|_| ChmEntrySkipReason::LzxDecodeFailed)?;
        Ok(DecodedFrame {
            output_offset: frame.output_offset,
            bytes,
        })
    }

    fn route_frame(&mut self, frame: &DecodedFrame) -> Result<(), MaterializationError<S::Error>> {
        let frame_start = frame.output_offset;
        let frame_end = frame_start.saturating_add(frame.bytes.len() as u64);
        while self.target_position < self.targets.len() {
            let position = self.targets[self.target_position];
            let entry = &self.document.entries[position];
            let extent = self.document.compression.decodable_extent().unwrap_or(0);
            let entry_end = entry
                .offset
                .saturating_add(entry.declared_size.min(self.limits.child_size))
                .min(extent)
                .min(entry.offset.saturating_add(self.emitted_bytes_remaining));
            if entry.offset >= frame_end {
                break;
            }
            if self.active.is_none() {
                if self.emitted >= self.limits.children {
                    self.report.entries[position].skip_reason =
                        Some(ChmEntrySkipReason::ChildLimit);
                    self.target_position = self.target_position.saturating_add(1);
                    continue;
                }
                self.sink
                    .begin_stream(position, entry_end.saturating_sub(entry.offset))
                    .map_err(|source| MaterializationError { source })?;
                self.active = Some(ActiveEntry {
                    position,
                    written: 0,
                });
            }
            let active = self.active.as_mut().expect("active CHM entry");
            if active.position != position {
                break;
            }
            let copy_start = entry.offset.max(frame_start);
            let copy_end = entry_end.min(frame_end);
            if copy_end > copy_start {
                let start = usize::try_from(copy_start.saturating_sub(frame_start)).unwrap_or(0);
                let end = usize::try_from(copy_end.saturating_sub(frame_start)).unwrap_or(start);
                self.sink
                    .write_stream(&frame.bytes[start..end])
                    .map_err(|source| MaterializationError { source })?;
                active.written = active
                    .written
                    .saturating_add(copy_end.saturating_sub(copy_start));
            }
            if entry_end > frame_end {
                break;
            }
            let complete = self
                .active
                .as_ref()
                .is_some_and(|active| active.written == entry.declared_size);
            if complete {
                self.finish_active(true, None)?;
            } else if entry.declared_size > self.limits.child_size {
                self.finish_active(false, Some(ChmEntrySkipReason::ChildSizeLimit))?;
            } else if entry.declared_size > self.emitted_bytes_remaining {
                self.finish_active(false, Some(ChmEntrySkipReason::TotalSizeLimit))?;
            } else {
                self.record_issue(ChmExtractionIssue::DecodeFailed);
                self.finish_active(false, Some(ChmEntrySkipReason::LzxDecodeFailed))?;
            }
            self.target_position = self.target_position.saturating_add(1);
        }
        Ok(())
    }

    fn recover_group(
        &mut self,
        layout: &ChmLzxLayout,
        failed_group_start: u64,
        reason: ChmEntrySkipReason,
    ) -> Result<(), MaterializationError<S::Error>> {
        self.recover_active(reason)?;
        while let Some(&position) = self.targets.get(self.target_position) {
            let entry_group = layout.group_start_for_offset(self.document.entries[position].offset);
            if entry_group > failed_group_start
                && self.report.entries[position].skip_reason.is_none()
            {
                break;
            }
            if self.report.entries[position].skip_reason.is_none() {
                self.report.entries[position].skip_reason = Some(reason);
            }
            self.target_position = self.target_position.saturating_add(1);
        }
        self.current_group = None;
        self.decoder = None;
        Ok(())
    }

    fn recover_active(
        &mut self,
        reason: ChmEntrySkipReason,
    ) -> Result<(), MaterializationError<S::Error>> {
        let Some(active) = self.active.take() else {
            return Ok(());
        };
        if active.written == 0 {
            self.sink
                .discard_stream(active.position)
                .map_err(|source| MaterializationError { source })?;
        } else {
            self.sink
                .finish_stream(active.position, active.written, false)
                .map_err(|source| MaterializationError { source })?;
            self.report.entries[active.position].extracted = true;
            self.emitted = self.emitted.saturating_add(1);
            self.emitted_bytes_remaining =
                self.emitted_bytes_remaining.saturating_sub(active.written);
        }
        self.report.entries[active.position].complete = false;
        self.report.entries[active.position].skip_reason = Some(reason);
        Ok(())
    }

    fn finish_active(
        &mut self,
        complete: bool,
        reason: Option<ChmEntrySkipReason>,
    ) -> Result<(), MaterializationError<S::Error>> {
        let active = self.active.take().expect("active CHM entry");
        self.sink
            .finish_stream(active.position, active.written, complete)
            .map_err(|source| MaterializationError { source })?;
        self.complete_entry(active.position, active.written, complete, reason);
        Ok(())
    }

    fn complete_entry(
        &mut self,
        position: usize,
        emitted_bytes: u64,
        complete: bool,
        reason: Option<ChmEntrySkipReason>,
    ) {
        let result = &mut self.report.entries[position];
        result.extracted = true;
        result.complete = complete;
        result.skip_reason = reason;
        self.emitted = self.emitted.saturating_add(1);
        self.emitted_bytes_remaining = self.emitted_bytes_remaining.saturating_sub(emitted_bytes);
    }

    fn record_issue(&mut self, issue: ChmExtractionIssue) {
        if !self.report.issues.contains(&issue) {
            self.report.issues.push(issue);
        }
    }
}

struct DecodedFrame {
    output_offset: u64,
    bytes: Vec<u8>,
}

fn initialize_rejections(
    document: &ChmDocument,
    selected: &[bool],
    child_size_limit: u64,
    results: &mut [ChmEntryExtraction],
) {
    for (position, entry) in document.entries.iter().enumerate() {
        results[position].skip_reason = match entry.kind {
            ChmEntryKind::Internal | ChmEntryKind::Directory => {
                Some(ChmEntrySkipReason::MetadataOnly)
            }
            ChmEntryKind::UnsupportedSection => Some(ChmEntrySkipReason::UnsupportedSection),
            ChmEntryKind::File
                if entry.section == 1
                    && entry.declared_size != 0
                    && !document.compression.is_supported() =>
            {
                Some(ChmEntrySkipReason::CompressedSection)
            }
            ChmEntryKind::File
                if selected.get(position).copied().unwrap_or(false)
                    && child_size_limit == 0
                    && entry.declared_size != 0 =>
            {
                Some(ChmEntrySkipReason::ChildSizeLimit)
            }
            ChmEntryKind::File if entry.section == 0 && entry.section_zero_range.is_none() => {
                Some(ChmEntrySkipReason::EntryRangeUnavailable)
            }
            ChmEntryKind::File => None,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format_parsers::archive::materialization::RangeEmission;
    use std::ops::Range;

    #[derive(Default)]
    struct RecordingSink {
        active: Option<(usize, Vec<u8>)>,
        finished: Vec<(usize, Vec<u8>, bool)>,
    }

    impl ArchiveMemberSink for RecordingSink {
        type Error = ();

        fn emit_range(
            &mut self,
            _entry_position: usize,
            _source_offset: u64,
            _length: u64,
        ) -> Result<RangeEmission, Self::Error> {
            Ok(RangeEmission::Emitted)
        }

        fn emit_empty(&mut self, entry_position: usize) -> Result<(), Self::Error> {
            self.finished.push((entry_position, Vec::new(), true));
            Ok(())
        }

        fn begin_stream(
            &mut self,
            entry_position: usize,
            _expected_length: u64,
        ) -> Result<(), Self::Error> {
            self.active = Some((entry_position, Vec::new()));
            Ok(())
        }

        fn write_stream(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
            self.active
                .as_mut()
                .expect("active test stream")
                .1
                .extend_from_slice(bytes);
            Ok(())
        }

        fn discard_stream(&mut self, entry_position: usize) -> Result<(), Self::Error> {
            let (position, _) = self.active.take().expect("active test stream");
            assert_eq!(position, entry_position);
            Ok(())
        }

        fn finish_stream(
            &mut self,
            entry_position: usize,
            _produced_length: u64,
            complete: bool,
        ) -> Result<(), Self::Error> {
            let (position, bytes) = self.active.take().expect("active test stream");
            assert_eq!(position, entry_position);
            self.finished.push((position, bytes, complete));
            Ok(())
        }
    }

    fn compressed_document() -> ChmDocument {
        let layout = ChmLzxLayout {
            content_range: 0..0,
            window_bits: 15,
            uncompressed_size: 2 * super::super::LZX_FRAME_SIZE,
            frames_per_reset: 1,
            frame_offsets: vec![0, 0],
        };
        ChmDocument {
            entries: vec![
                compressed_entry(0, 0),
                compressed_entry(1, super::super::LZX_FRAME_SIZE),
            ],
            compression: super::super::ChmCompression {
                records: super::super::ChmDataSpaceRecords(
                    super::super::ChmDataSpaceRecords::CONTENT
                        | super::super::ChmDataSpaceRecords::CONTROL
                        | super::super::ChmDataSpaceRecords::RESET_TABLE,
                ),
                content_range: Some(0..0),
                window_bits: Some(15),
                reset_interval: Some(super::super::LZX_FRAME_SIZE),
                uncompressed_size: Some(2 * super::super::LZX_FRAME_SIZE),
                frame_offsets: vec![0, 0],
                layout: Some(layout),
                ..super::super::ChmCompression::default()
            },
            ..ChmDocument::default()
        }
    }

    fn compressed_entry(index: usize, offset: u64) -> super::super::ChmEntry {
        super::super::ChmEntry {
            index,
            name: format!("entry-{index}"),
            name_is_lossy: false,
            name_is_truncated: false,
            section: 1,
            offset,
            declared_size: 8,
            section_zero_range: None,
            kind: ChmEntryKind::File,
        }
    }

    fn limits() -> ChmExtractionLimits {
        ChmExtractionLimits {
            child_size: 1_024,
            total_size: 1_024,
            decoded_work: 1_024,
            children: 8,
            compressed_frame_input: 64 * 1_024,
        }
    }

    #[test]
    fn sequential_failure_preserves_complete_and_in_progress_children() {
        let mut document = compressed_document();
        let frame_size = usize::try_from(LZX_FRAME_SIZE).unwrap();
        let content = super::super::sequential_lzx::tests::stored_group(&vec![b'X'; frame_size]);
        document.compression.layout = None;
        document.compression.span = Some(ChmLzxSpan {
            content_range: 0..content.len() as u64,
            window_bits: 15,
            reset_interval: LZX_FRAME_SIZE,
            uncompressed_size: 2 * LZX_FRAME_SIZE,
        });
        document.entries[1].offset = LZX_FRAME_SIZE - 4;
        let mut sink = RecordingSink::default();
        let report = extract(
            &content,
            &document,
            &[true, true],
            ChmExtractionLimits {
                total_size: 2 * LZX_FRAME_SIZE,
                decoded_work: 2 * LZX_FRAME_SIZE,
                ..limits()
            },
            &mut sink,
        )
        .unwrap();
        assert_eq!(
            sink.finished,
            [(0, vec![b'X'; 8], true), (1, vec![b'X'; 4], false)]
        );
        assert_eq!(report.issues, [ChmExtractionIssue::DecodeFailed]);
        assert_eq!(
            report.entries[1].skip_reason,
            Some(ChmEntrySkipReason::LzxDecodeFailed)
        );
    }

    #[test]
    fn oversized_declared_member_still_emits_a_bounded_prefix() {
        let mut document = compressed_document();
        let frame_size = usize::try_from(LZX_FRAME_SIZE).unwrap();
        let content = super::super::sequential_lzx::tests::stored_group(&vec![b'X'; frame_size]);
        document.compression.layout = None;
        document.compression.span = Some(ChmLzxSpan {
            content_range: 0..content.len() as u64,
            window_bits: 15,
            reset_interval: LZX_FRAME_SIZE,
            uncompressed_size: LZX_FRAME_SIZE,
        });
        document.entries.truncate(1);
        document.entries[0].declared_size = u64::MAX;
        let mut sink = RecordingSink::default();
        let report = extract(
            &content,
            &document,
            &[true],
            ChmExtractionLimits {
                child_size: 8,
                total_size: LZX_FRAME_SIZE,
                decoded_work: LZX_FRAME_SIZE,
                ..limits()
            },
            &mut sink,
        )
        .unwrap();
        assert_eq!(sink.finished, [(0, vec![b'X'; 8], false)]);
        assert_eq!(
            report.entries[0].skip_reason,
            Some(ChmEntrySkipReason::ChildSizeLimit)
        );
    }

    #[test]
    fn overlapping_compressed_members_are_both_extracted() {
        let mut document = compressed_document();
        let content =
            super::super::sequential_lzx::tests::stored_group(&vec![b'X'; LZX_FRAME_SIZE as usize]);
        document.compression.layout = None;
        document.compression.span = Some(ChmLzxSpan {
            content_range: 0..content.len() as u64,
            window_bits: 15,
            reset_interval: LZX_FRAME_SIZE,
            uncompressed_size: LZX_FRAME_SIZE,
        });
        document.entries[1].offset = 4;
        let mut sink = RecordingSink::default();
        let report = extract(
            &content,
            &document,
            &[true, true],
            ChmExtractionLimits {
                total_size: 16,
                decoded_work: 2 * LZX_FRAME_SIZE,
                ..limits()
            },
            &mut sink,
        )
        .unwrap();
        assert_eq!(
            sink.finished,
            [(0, vec![b'X'; 8], true), (1, vec![b'X'; 8], true)]
        );
        assert!(report.entries.iter().all(|entry| entry.complete));
    }

    #[test]
    fn sequential_work_limit_charges_frames_before_selected_member() {
        let mut document = compressed_document();
        let frame_size = usize::try_from(LZX_FRAME_SIZE).unwrap();
        let content = super::super::sequential_lzx::tests::stored_group(&vec![b'X'; frame_size]);
        document.compression.layout = None;
        document.compression.span = Some(ChmLzxSpan {
            content_range: 0..content.len() as u64,
            window_bits: 15,
            reset_interval: LZX_FRAME_SIZE,
            uncompressed_size: 2 * LZX_FRAME_SIZE,
        });
        let mut sink = RecordingSink::default();
        let report = extract(
            &content,
            &document,
            &[false, true],
            ChmExtractionLimits {
                total_size: LZX_FRAME_SIZE,
                decoded_work: LZX_FRAME_SIZE,
                ..limits()
            },
            &mut sink,
        )
        .unwrap();
        assert_eq!(report.decoded_work, LZX_FRAME_SIZE);
        assert!(sink.finished.is_empty());
        assert_eq!(
            report.entries[1].skip_reason,
            Some(ChmEntrySkipReason::TotalSizeLimit)
        );
    }

    #[test]
    fn small_member_can_use_a_full_decode_frame() {
        let mut document = compressed_document();
        let content =
            super::super::sequential_lzx::tests::stored_group(&vec![b'X'; LZX_FRAME_SIZE as usize]);
        document.compression.layout = None;
        document.compression.span = Some(ChmLzxSpan {
            content_range: 0..content.len() as u64,
            window_bits: 15,
            reset_interval: LZX_FRAME_SIZE,
            uncompressed_size: LZX_FRAME_SIZE,
        });
        document.entries.truncate(1);
        let mut sink = RecordingSink::default();
        let report = extract(
            &content,
            &document,
            &[true],
            ChmExtractionLimits {
                total_size: 8,
                decoded_work: LZX_FRAME_SIZE,
                ..limits()
            },
            &mut sink,
        )
        .unwrap();
        assert_eq!(sink.finished, [(0, vec![b'X'; 8], true)]);
        assert!(report.entries[0].complete);
    }

    #[test]
    fn failed_reset_group_preserves_the_next_independent_group() {
        let document = compressed_document();
        let layout = document.compression.layout.as_ref().expect("LZX layout");
        let selected = vec![true; document.entries.len()];
        let mut sink = RecordingSink::default();
        let mut extractor = Extractor::new(&[][..], &document, &selected, limits(), &mut sink);
        extractor.prepare_compressed_targets();

        extractor
            .recover_group(layout, 0, ChmEntrySkipReason::LzxDecodeFailed)
            .expect("reset-group recovery");

        assert_eq!(extractor.target_position, 1);
        assert_eq!(
            extractor.report.entries[0].skip_reason,
            Some(ChmEntrySkipReason::LzxDecodeFailed)
        );
        assert_eq!(extractor.report.entries[1].skip_reason, None);
    }

    #[test]
    fn recovery_emits_a_bounded_partial_stream() {
        let document = compressed_document();
        let selected = vec![true; document.entries.len()];
        let mut sink = RecordingSink::default();
        sink.begin_stream(0, 8).expect("begin stream");
        sink.write_stream(b"part").expect("write stream");
        let mut extractor = Extractor::new(&[][..], &document, &selected, limits(), &mut sink);
        extractor.active = Some(ActiveEntry {
            position: 0,
            written: 4,
        });

        extractor
            .recover_active(ChmEntrySkipReason::LzxDecodeFailed)
            .expect("partial recovery");

        assert!(extractor.report.entries[0].extracted);
        assert!(!extractor.report.entries[0].complete);
        assert_eq!(
            extractor.report.entries[0].skip_reason,
            Some(ChmEntrySkipReason::LzxDecodeFailed)
        );
        assert_eq!(extractor.sink.finished, vec![(0, b"part".to_vec(), false)]);
    }

    #[test]
    fn validated_layout_rejects_missing_and_invalid_frame_ranges() {
        let mut layout = compressed_document()
            .compression
            .layout
            .expect("LZX layout");
        assert_eq!(layout.frame(2), Err(ChmLzxFrameError::IndexUnavailable));
        layout.content_range = Range { start: 1, end: 0 };
        assert_eq!(layout.frame(0), Err(ChmLzxFrameError::RangeInvalid));
        layout.content_range = 0..1;
        layout.frame_offsets = vec![0, 0];
        assert_eq!(layout.frame(0), Err(ChmLzxFrameError::RangeInvalid));
    }

    #[test]
    fn exhausted_child_budget_skips_compressed_entries_without_decoding() {
        let document = compressed_document();
        let selected = vec![true; document.entries.len()];
        let mut sink = RecordingSink::default();
        let mut constrained = limits();
        constrained.children = 0;

        let report = extract(&[][..], &document, &selected, constrained, &mut sink)
            .expect("bounded extraction");

        assert_eq!(report.decoded_work, 0);
        assert!(sink.finished.is_empty());
        assert!(report
            .entries
            .iter()
            .all(|entry| { entry.skip_reason == Some(ChmEntrySkipReason::ChildLimit) }));
    }

    #[test]
    fn policy_unselected_entry_does_not_consume_the_child_size_limit() {
        let mut document = compressed_document();
        document.entries[0].declared_size = 2_048;
        let selected = vec![false; document.entries.len()];
        let mut sink = RecordingSink::default();

        let report = extract(&[][..], &document, &selected, limits(), &mut sink)
            .expect("policy-skipped extraction");

        assert_eq!(report.entries[0].skip_reason, None);
        assert!(sink.finished.is_empty());
    }

    #[test]
    fn empty_compressed_entry_inside_a_nonempty_range_is_not_overlapping() {
        let mut document = compressed_document();
        document.entries[1].offset = document.entries[0].offset;
        document.entries[1].declared_size = 0;
        let selected = vec![true; document.entries.len()];
        let mut sink = RecordingSink::default();
        let mut extractor = Extractor::new(&[][..], &document, &selected, limits(), &mut sink);

        extractor.prepare_compressed_targets();

        assert_eq!(extractor.targets.len(), 2);
        assert!(extractor
            .report
            .entries
            .iter()
            .all(|entry| entry.skip_reason != Some(ChmEntrySkipReason::OverlappingEntry)));
    }

    #[test]
    fn empty_section_one_entry_does_not_require_an_lzx_layout() {
        let mut document = compressed_document();
        document.entries.truncate(1);
        document.entries[0].declared_size = 0;
        document.compression.layout = None;
        let selected = vec![true];
        let mut sink = RecordingSink::default();

        let report = extract(&[][..], &document, &selected, limits(), &mut sink)
            .expect("empty section-one extraction");

        assert!(report.entries[0].extracted);
        assert!(report.entries[0].complete);
        assert_eq!(report.entries[0].skip_reason, None);
        assert_eq!(sink.finished, vec![(0, Vec::new(), true)]);
    }

    #[test]
    fn exhausted_work_budget_stops_before_constructing_reset_decoders() {
        let mut document = compressed_document();
        document
            .compression
            .layout
            .as_mut()
            .expect("LZX layout")
            .window_bits = u8::MAX;
        let selected = vec![true; document.entries.len()];
        let mut sink = RecordingSink::default();
        let mut constrained = limits();
        constrained.total_size = 0;

        let report = extract(&[][..], &document, &selected, constrained, &mut sink)
            .expect("bounded extraction");

        assert_eq!(report.decoded_work, 0);
        assert!(sink.finished.is_empty());
        assert!(report
            .entries
            .iter()
            .all(|entry| { entry.skip_reason == Some(ChmEntrySkipReason::TotalSizeLimit) }));
    }
}
