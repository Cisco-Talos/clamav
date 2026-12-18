// Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
// SPDX-License-Identifier: GPL-2.0-only

//! Scanner-independent CAB extraction planning and folder-stream routing.
//!
//! This module turns parsed [`Cabinet`](super::Cabinet) records into bounded
//! member-extraction events. It owns CAB-specific ordering, overlap,
//! decompression, partial-output, checksum-attribution, and resource-accounting
//! policy. Callers provide a sink that decides how emitted ranges and streamed
//! bytes are materialized; no scanner, layer, or `Fmap` types appear here.
//!
//! ## Extraction flow
//!
//! ```text
//! parsed CFFILE records
//!        |
//!        +-- validate folder references and bounded overlaps
//!        +-- emit exact stored ranges when safe
//!        `-- decode each remaining folder once
//!                 |
//!                 `-- route monotonic output into one active member sink
//! ```

use super::{
    decode_folder, CabCompression, CabFile, CabFolder, CabFolderReference, CabInput, Cabinet,
    FolderDecodeControl,
};
use crate::format_parsers::archive::materialization::{
    ArchiveMemberSink, MaterializationError, RangeEmission,
};

// Replaying a compressed folder for overlapping entries has a separate work
// budget so adversarial indexes cannot force unbounded repeated decompression.
const MAX_OVERLAP_REPLAY_WORK: u64 = 1024 * 1024 * 1024;
const MIN_OVERLAP_REPLAY_CHARGE: u64 = 32 * 1024;

/// Scanner-selected bounds for one CAB extraction operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CabExtractionLimits {
    pub(crate) child_size: u64,
    pub(crate) total_size: u64,
    /// Maximum decoded bytes, including bytes outside selected members.
    pub(crate) decoded_work: u64,
    pub(crate) children: usize,
}

/// Result for one `CFFILE` record, indexed identically to `Cabinet::files`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct CabEntryExtraction {
    pub(crate) extracted: bool,
    pub(crate) complete: bool,
    pub(crate) integrity_valid: Option<bool>,
    pub(crate) skip_reason: Option<&'static str>,
}

/// Bounded extraction facts returned to a transport or scanner adapter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CabExtractionReport {
    pub(crate) entries: Vec<CabEntryExtraction>,
    pub(crate) folder_errors: Vec<Option<&'static str>>,
}

/// Extract selected CAB entries through a caller-owned bounded sink.
///
/// `selected` must use the same positional indexing as `cabinet.files`.
/// Unselected entries are excluded from extraction planning, although invalid
/// folder references remain format facts in the returned report. This allows
/// the caller to apply scanner-specific path or policy rejections independently
/// without suppressing malformed or multipart CAB metadata.
#[allow(
    clippy::too_many_lines,
    reason = "folder traversal keeps the two aggregate budgets and recovery state together"
)]
pub(crate) fn extract<S: ArchiveMemberSink>(
    input: &(impl CabInput + ?Sized),
    cabinet: &Cabinet,
    selected: &[bool],
    limits: CabExtractionLimits,
    sink: &mut S,
) -> Result<CabExtractionReport, MaterializationError<S::Error>> {
    let mut report = CabExtractionReport {
        entries: vec![CabEntryExtraction::default(); cabinet.files.len()],
        folder_errors: vec![None; cabinet.folders.len()],
    };
    initialize_entry_rejections(cabinet, &mut report.entries);
    let files_by_folder = group_local_files_by_folder(cabinet, selected, &report.entries);
    let mut emitted = 0usize;
    let mut decoded_work_remaining = limits.decoded_work;
    let mut emitted_bytes_remaining = limits.total_size;
    let mut overlap_work_remaining = limits.decoded_work.min(MAX_OVERLAP_REPLAY_WORK);

    for (folder_index, folder) in cabinet.folders.iter().enumerate() {
        let unsupported = unsupported_compression_code(folder.compression);
        if let Some(code) = unsupported {
            report.folder_errors[folder_index] = Some(code);
        }
        let mut entry_indexes = files_by_folder[folder_index]
            .iter()
            .copied()
            .filter(|index| report.entries[*index].skip_reason.is_none())
            .collect::<Vec<_>>();

        emit_direct_stored_entries(
            sink,
            folder,
            &cabinet.files,
            &mut report.entries,
            &mut entry_indexes,
            &mut emitted,
            &mut decoded_work_remaining,
            &mut emitted_bytes_remaining,
            limits.child_size,
            limits.children,
        )?;
        reject_overlapping_entries(
            &cabinet.files,
            std::slice::from_ref(&entry_indexes),
            &mut report.entries,
            limits.child_size,
        );
        let overlapping = entry_indexes
            .iter()
            .copied()
            .filter(|index| report.entries[*index].skip_reason == Some("overlapping_folder_range"))
            .collect::<Vec<_>>();
        entry_indexes.retain(|index| report.entries[*index].skip_reason.is_none());
        let (empty_entries, nonempty_entries): (Vec<_>, Vec<_>) = entry_indexes
            .into_iter()
            .partition(|index| cabinet.files[*index].declared_size == 0);
        entry_indexes = nonempty_entries;
        let required_empty_offset = empty_entries
            .iter()
            .map(|index| cabinet.files[*index].folder_offset)
            .max()
            .unwrap_or(0);

        if unsupported.is_some() {
            for index in entry_indexes.into_iter().chain(empty_entries) {
                report.entries[index].skip_reason = Some("unsupported_compression");
            }
            continue;
        }
        if entry_indexes.is_empty() && required_empty_offset == 0 {
            emit_empty_entries(
                sink,
                &cabinet.files,
                &mut report.entries,
                &empty_entries,
                &mut emitted,
                0,
                "missing_folder_output",
                limits.children,
            )?;
            continue;
        }
        if emitted >= limits.children {
            for index in entry_indexes.into_iter().chain(empty_entries) {
                report.entries[index].skip_reason = Some("child_limit");
            }
            continue;
        }
        if decoded_work_remaining == 0 || emitted_bytes_remaining == 0 {
            for &index in &entry_indexes {
                report.entries[index].skip_reason = Some("total_size_limit");
            }
            emit_empty_entries(
                sink,
                &cabinet.files,
                &mut report.entries,
                &empty_entries,
                &mut emitted,
                0,
                "total_size_limit",
                limits.children,
            )?;
            report.folder_errors[folder_index] = Some("decoded_work_limit");
            continue;
        }

        let mut router = FolderRouter::new(
            sink,
            &cabinet.files,
            &mut report.entries,
            entry_indexes,
            &mut emitted,
            &mut emitted_bytes_remaining,
            limits.child_size,
            limits.children,
        );
        let decode = decode_folder(input, folder, decoded_work_remaining, |offset, bytes| {
            let control = router.push(offset, bytes)?;
            let observed_end = offset.saturating_add(bytes.len() as u64);
            if control == FolderDecodeControl::Stop && observed_end < required_empty_offset {
                Ok(FolderDecodeControl::Continue)
            } else {
                Ok(control)
            }
        });
        let (decode_error, observed_output) = match decode {
            Ok(decoded) => {
                decoded_work_remaining = decoded_work_remaining.saturating_sub(decoded);
                router.finish("folder_stream_ended_early")?;
                (None, decoded)
            }
            Err(error) => {
                decoded_work_remaining = decoded_work_remaining.saturating_sub(error.work_bytes);
                if let Some(source) = router.take_sink_error() {
                    return Err(MaterializationError { source });
                }
                router.finish_partial(error.code)?;
                (Some(error.code), error.decoded_bytes)
            }
        };
        drop(router);
        let empty_missing_reason = if decode_error == Some("decoded_work_limit") {
            "total_size_limit"
        } else {
            "missing_folder_output"
        };
        emit_empty_entries(
            sink,
            &cabinet.files,
            &mut report.entries,
            &empty_entries,
            &mut emitted,
            observed_output,
            empty_missing_reason,
            limits.children,
        )?;
        if let Some(code) = decode_error {
            report.folder_errors[folder_index] = Some(code);
        } else {
            assign_entry_integrity(
                folder,
                &cabinet.files,
                &files_by_folder[folder_index],
                &mut report.entries,
            );
        }

        for position in overlapping {
            if emitted >= limits.children {
                report.entries[position].skip_reason = Some("child_limit");
                continue;
            }
            let budget = decoded_work_remaining.min(overlap_work_remaining);
            if emitted_bytes_remaining == 0 || budget < MIN_OVERLAP_REPLAY_CHARGE {
                report.entries[position].skip_reason = Some("total_size_limit");
                report.folder_errors[folder_index] = Some("decoded_work_limit");
                continue;
            }
            report.entries[position].skip_reason = None;
            let mut router = FolderRouter::new(
                sink,
                &cabinet.files,
                &mut report.entries,
                vec![position],
                &mut emitted,
                &mut emitted_bytes_remaining,
                limits.child_size,
                limits.children,
            );
            let decoded = decode_folder(input, folder, budget, |offset, bytes| {
                router.push(offset, bytes)
            });
            let work = match decoded {
                Ok(bytes) => {
                    router.finish("folder_stream_ended_early")?;
                    bytes
                }
                Err(error) => {
                    if let Some(source) = router.take_sink_error() {
                        return Err(MaterializationError { source });
                    }
                    router.finish_partial(error.code)?;
                    report.folder_errors[folder_index] = Some(error.code);
                    error.work_bytes
                }
            };
            let charge = work.max(MIN_OVERLAP_REPLAY_CHARGE);
            decoded_work_remaining = decoded_work_remaining.saturating_sub(charge);
            overlap_work_remaining = overlap_work_remaining.saturating_sub(charge);
        }
    }

    Ok(report)
}

fn initialize_entry_rejections(cabinet: &Cabinet, results: &mut [CabEntryExtraction]) {
    for (position, entry) in cabinet.files.iter().enumerate() {
        match entry.folder {
            CabFolderReference::Local(index) if usize::from(index) >= cabinet.folders.len() => {
                results[position].skip_reason = Some("folder_index_out_of_range");
            }
            CabFolderReference::Local(_) => {}
            CabFolderReference::ContinuedFromPrevious
            | CabFolderReference::ContinuedToNext
            | CabFolderReference::ContinuedBoth => {
                results[position].skip_reason = Some("requires_other_cabinet");
            }
        }
    }
}

fn unsupported_compression_code(compression: CabCompression) -> Option<&'static str> {
    match compression {
        CabCompression::Unknown(_) => Some("compression_method_unsupported"),
        CabCompression::Stored
        | CabCompression::Mszip
        | CabCompression::Lzx { .. }
        | CabCompression::Quantum { .. } => None,
    }
}

fn group_local_files_by_folder(
    cabinet: &Cabinet,
    selected: &[bool],
    results: &[CabEntryExtraction],
) -> Vec<Vec<usize>> {
    let mut grouped = vec![Vec::new(); cabinet.folders.len()];
    for (position, entry) in cabinet.files.iter().enumerate() {
        if !selected.get(position).copied().unwrap_or(false)
            || results[position].skip_reason.is_some()
        {
            continue;
        }
        let CabFolderReference::Local(folder_index) = entry.folder else {
            continue;
        };
        if let Some(indexes) = grouped.get_mut(usize::from(folder_index)) {
            indexes.push(position);
        }
    }
    for indexes in &mut grouped {
        indexes.sort_by_key(|position| (cabinet.files[*position].folder_offset, *position));
    }
    grouped
}

fn reject_overlapping_entries(
    files: &[CabFile],
    files_by_folder: &[Vec<usize>],
    results: &mut [CabEntryExtraction],
    child_size_limit: u64,
) {
    for indexes in files_by_folder {
        let mut previous_end = 0u64;
        for &position in indexes {
            if results[position].skip_reason.is_some() || files[position].declared_size == 0 {
                continue;
            }
            let entry = &files[position];
            if entry.folder_offset < previous_end {
                results[position].skip_reason = Some("overlapping_folder_range");
                continue;
            }
            previous_end = entry
                .folder_offset
                .saturating_add(entry.declared_size.min(child_size_limit));
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit shared extraction budgets"
)]
fn emit_direct_stored_entries<S: ArchiveMemberSink>(
    sink: &mut S,
    folder: &CabFolder,
    entries: &[CabFile],
    results: &mut [CabEntryExtraction],
    entry_indexes: &mut Vec<usize>,
    emitted: &mut usize,
    decoded_work_remaining: &mut u64,
    emitted_bytes_remaining: &mut u64,
    child_size_limit: u64,
    child_limit: usize,
) -> Result<(), MaterializationError<S::Error>> {
    if folder.compression != CabCompression::Stored
        || folder
            .blocks
            .iter()
            .any(|block| block.compressed_size != block.uncompressed_size)
    {
        return Ok(());
    }
    let mut retained = Vec::with_capacity(entry_indexes.len());
    let mut block_cursor = 0usize;
    for position in entry_indexes.drain(..) {
        let entry = &entries[position];
        if entry.declared_size == 0 {
            retained.push(position);
            continue;
        }
        if *emitted >= child_limit {
            results[position].skip_reason = Some("child_limit");
            continue;
        }
        if entry.declared_size > child_size_limit {
            retained.push(position);
            continue;
        }
        if entry.declared_size > *emitted_bytes_remaining
            || entry.declared_size > *decoded_work_remaining
        {
            retained.push(position);
            continue;
        }
        advance_block_cursor(folder, entry.folder_offset, &mut block_cursor);
        let entry_end = entry.folder_offset.saturating_add(entry.declared_size);
        let Some(block) = folder.blocks.get(block_cursor).filter(|block| {
            let block_end = block
                .uncompressed_offset
                .saturating_add(u64::from(block.uncompressed_size));
            entry.folder_offset >= block.uncompressed_offset && entry_end <= block_end
        }) else {
            retained.push(position);
            continue;
        };
        if block.checksum_valid == Some(false) {
            results[position].skip_reason = Some("data_block_checksum_mismatch");
            continue;
        }
        let relative = entry.folder_offset - block.uncompressed_offset;
        let source_offset = block.data_range.start.saturating_add(relative);
        match sink
            .emit_range(position, source_offset, entry.declared_size)
            .map_err(|source| MaterializationError { source })?
        {
            RangeEmission::Emitted => {
                results[position].extracted = true;
                results[position].complete = true;
                results[position].integrity_valid = block.checksum_valid;
                *emitted = emitted.saturating_add(1);
                *decoded_work_remaining -= entry.declared_size;
                *emitted_bytes_remaining -= entry.declared_size;
            }
            RangeEmission::Unavailable => {
                results[position].skip_reason = Some("stored_range_failed");
            }
        }
    }
    *entry_indexes = retained;
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit output and availability bounds"
)]
fn emit_empty_entries<S: ArchiveMemberSink>(
    sink: &mut S,
    entries: &[CabFile],
    results: &mut [CabEntryExtraction],
    entry_indexes: &[usize],
    emitted: &mut usize,
    observed_output: u64,
    unavailable_reason: &'static str,
    child_limit: usize,
) -> Result<(), MaterializationError<S::Error>> {
    for &position in entry_indexes {
        if entries[position].folder_offset > observed_output {
            results[position].skip_reason = Some(unavailable_reason);
            continue;
        }
        if *emitted >= child_limit {
            results[position].skip_reason = Some("child_limit");
            continue;
        }
        sink.emit_empty(position)
            .map_err(|source| MaterializationError { source })?;
        results[position].extracted = true;
        results[position].complete = true;
        *emitted = emitted.saturating_add(1);
    }
    Ok(())
}

struct ActiveEntry {
    position: usize,
    written: u64,
}

struct FolderRouter<'a, S: ArchiveMemberSink> {
    sink: &'a mut S,
    entries: &'a [CabFile],
    results: &'a mut [CabEntryExtraction],
    indexes: Vec<usize>,
    next: usize,
    active: Option<ActiveEntry>,
    emitted: &'a mut usize,
    emitted_bytes_remaining: &'a mut u64,
    child_size_limit: u64,
    child_limit: usize,
    sink_error: Option<S::Error>,
}

impl<'a, S: ArchiveMemberSink> FolderRouter<'a, S> {
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit shared extraction state"
    )]
    fn new(
        sink: &'a mut S,
        entries: &'a [CabFile],
        results: &'a mut [CabEntryExtraction],
        indexes: Vec<usize>,
        emitted: &'a mut usize,
        emitted_bytes_remaining: &'a mut u64,
        child_size_limit: u64,
        child_limit: usize,
    ) -> Self {
        Self {
            sink,
            entries,
            results,
            indexes,
            next: 0,
            active: None,
            emitted,
            emitted_bytes_remaining,
            child_size_limit,
            child_limit,
            sink_error: None,
        }
    }

    fn take_sink_error(&mut self) -> Option<S::Error> {
        self.sink_error.take()
    }

    fn push(
        &mut self,
        block_offset: u64,
        bytes: &[u8],
    ) -> Result<FolderDecodeControl, &'static str> {
        let block_end = block_offset.saturating_add(bytes.len() as u64);
        loop {
            if self.active.is_none() {
                let Some(position) = self.indexes.get(self.next).copied() else {
                    return Ok(FolderDecodeControl::Stop);
                };
                let entry = &self.entries[position];
                if *self.emitted >= self.child_limit {
                    self.results[position].skip_reason = Some("child_limit");
                    self.next = self.next.saturating_add(1);
                    continue;
                }
                if *self.emitted_bytes_remaining == 0 {
                    self.results[position].skip_reason = Some("total_size_limit");
                    return Err("total_size_limit");
                }
                if self.child_size_limit == 0 {
                    self.results[position].skip_reason = Some("file_size_limit");
                    self.next = self.next.saturating_add(1);
                    continue;
                }
                if entry.folder_offset >= block_end {
                    return Ok(FolderDecodeControl::Continue);
                }
                if entry.folder_offset < block_offset {
                    self.results[position].skip_reason = Some("missing_folder_output");
                    self.next = self.next.saturating_add(1);
                    continue;
                }
                let expected_length = entry
                    .declared_size
                    .min(self.child_size_limit)
                    .min(*self.emitted_bytes_remaining);
                if let Err(source) = self.sink.begin_stream(position, expected_length) {
                    self.sink_error = Some(source);
                    return Err("child_begin_failed");
                }
                self.active = Some(ActiveEntry {
                    position,
                    written: 0,
                });
            }

            let active = self.active.as_mut().expect("active CAB entry");
            let entry = &self.entries[active.position];
            let wanted_start = entry.folder_offset.saturating_add(active.written);
            if wanted_start >= block_end {
                return Ok(FolderDecodeControl::Continue);
            }
            let source_start = usize::try_from(wanted_start.saturating_sub(block_offset))
                .map_err(|_| "folder_offset_overflow")?;
            let remaining = entry.declared_size.saturating_sub(active.written);
            let available =
                u64::try_from(bytes.len().saturating_sub(source_start)).unwrap_or(u64::MAX);
            let child_remaining = self.child_size_limit.saturating_sub(active.written);
            let total_remaining = self.emitted_bytes_remaining.saturating_sub(active.written);
            let take = remaining
                .min(available)
                .min(child_remaining)
                .min(total_remaining);
            let take_usize = usize::try_from(take).map_err(|_| "folder_output_too_large")?;
            if let Err(source) = self
                .sink
                .write_stream(&bytes[source_start..source_start + take_usize])
            {
                self.sink_error = Some(source);
                return Err("child_write_failed");
            }
            active.written = active.written.saturating_add(take);
            if active.written == entry.declared_size {
                self.finish_active(true, None)?;
                continue;
            }
            if active.written == self.child_size_limit {
                self.finish_active(false, Some("file_size_limit"))?;
                continue;
            }
            if active.written == *self.emitted_bytes_remaining {
                self.finish_active(false, Some("total_size_limit"))?;
                return Err("total_size_limit");
            }
            return Ok(FolderDecodeControl::Continue);
        }
    }

    fn finish(&mut self, missing_code: &'static str) -> Result<(), MaterializationError<S::Error>> {
        if self.active.is_some() {
            self.finish_active_external(false, Some(missing_code))?;
        }
        for position in self.indexes.iter().skip(self.next).copied() {
            if self.results[position].skip_reason.is_none() {
                self.results[position].skip_reason = Some(missing_code);
            }
        }
        Ok(())
    }

    fn finish_partial(&mut self, code: &'static str) -> Result<(), MaterializationError<S::Error>> {
        if self.active.is_some() {
            self.finish_active_external(false, Some(code))?;
        }
        for position in self.indexes.iter().skip(self.next).copied() {
            if self.results[position].skip_reason.is_none() {
                self.results[position].skip_reason = Some("folder_not_processed");
            }
        }
        Ok(())
    }

    fn finish_active(
        &mut self,
        complete: bool,
        reason: Option<&'static str>,
    ) -> Result<(), &'static str> {
        if let Err(MaterializationError { source }) = self.finish_active_external(complete, reason)
        {
            self.sink_error = Some(source);
            return Err("child_finish_failed");
        }
        Ok(())
    }

    fn finish_active_external(
        &mut self,
        complete: bool,
        reason: Option<&'static str>,
    ) -> Result<(), MaterializationError<S::Error>> {
        let active = self.active.take().expect("active CAB entry");
        if active.written == 0 {
            self.sink
                .discard_stream(active.position)
                .map_err(|source| MaterializationError { source })?;
        } else {
            self.sink
                .finish_stream(active.position, active.written, complete)
                .map_err(|source| MaterializationError { source })?;
            self.results[active.position].extracted = true;
            self.results[active.position].complete = complete;
            *self.emitted = self.emitted.saturating_add(1);
            *self.emitted_bytes_remaining -= active.written;
        }
        if let Some(reason) = reason {
            self.results[active.position].skip_reason = Some(reason);
        }
        self.next = self.next.saturating_add(1);
        Ok(())
    }
}

fn advance_block_cursor(folder: &CabFolder, entry_start: u64, block_cursor: &mut usize) {
    while let Some(block) = folder.blocks.get(*block_cursor) {
        let block_end = block
            .uncompressed_offset
            .saturating_add(u64::from(block.uncompressed_size));
        if block_end > entry_start {
            break;
        }
        *block_cursor = (*block_cursor).saturating_add(1);
    }
}

fn assign_entry_integrity(
    folder: &CabFolder,
    entries: &[CabFile],
    entry_indexes: &[usize],
    results: &mut [CabEntryExtraction],
) {
    let mut block_cursor = 0usize;
    for &position in entry_indexes {
        let entry = &entries[position];
        advance_block_cursor(folder, entry.folder_offset, &mut block_cursor);
        if !results[position].complete || entry.declared_size == 0 {
            continue;
        }
        let Some(entry_end) = entry.folder_offset.checked_add(entry.declared_size) else {
            continue;
        };
        let mut relevant = false;
        let mut all_present = true;
        let mut all_valid = true;
        for block in folder.blocks.iter().skip(block_cursor) {
            if block.uncompressed_offset >= entry_end {
                break;
            }
            let block_end = block
                .uncompressed_offset
                .saturating_add(u64::from(block.uncompressed_size));
            if block_end <= entry.folder_offset {
                continue;
            }
            relevant = true;
            match block.checksum_valid {
                Some(valid) => all_valid &= valid,
                None => all_present = false,
            }
        }
        results[position].integrity_valid = (relevant && all_present).then_some(all_valid);
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use super::*;
    use crate::format_parsers::archive::cab::{CabDataBlock, CabString};

    #[derive(Default)]
    struct RecordingSink {
        ranges: Vec<(usize, u64, u64)>,
    }

    impl ArchiveMemberSink for RecordingSink {
        type Error = Infallible;

        fn emit_range(
            &mut self,
            entry_position: usize,
            source_offset: u64,
            length: u64,
        ) -> Result<RangeEmission, Self::Error> {
            self.ranges.push((entry_position, source_offset, length));
            Ok(RangeEmission::Emitted)
        }

        fn emit_empty(&mut self, _entry_position: usize) -> Result<(), Self::Error> {
            Ok(())
        }

        fn begin_stream(
            &mut self,
            _entry_position: usize,
            _expected_length: u64,
        ) -> Result<(), Self::Error> {
            Ok(())
        }

        fn write_stream(&mut self, _bytes: &[u8]) -> Result<(), Self::Error> {
            Ok(())
        }

        fn discard_stream(&mut self, _entry_position: usize) -> Result<(), Self::Error> {
            Ok(())
        }

        fn finish_stream(
            &mut self,
            _entry_position: usize,
            _produced_length: u64,
            _complete: bool,
        ) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    fn file(index: usize, declared_size: u64, folder_offset: u64) -> CabFile {
        CabFile {
            index,
            declared_size,
            folder_offset,
            folder: CabFolderReference::Local(0),
            dos_date: 0,
            dos_time: 0,
            attributes: 0,
            name: CabString {
                value: format!("entry-{index}.bin"),
                encoding: "windows-1252",
                lossy: false,
            },
        }
    }

    fn stored_folder(blocks: Vec<CabDataBlock>) -> CabFolder {
        CabFolder {
            data_offset: 0,
            declared_block_count: u16::try_from(blocks.len()).unwrap(),
            compression_raw: 0,
            compression: CabCompression::Stored,
            uncompressed_size: blocks
                .iter()
                .map(|block| u64::from(block.uncompressed_size))
                .sum(),
            blocks,
        }
    }

    fn cabinet_with_files(files: Vec<CabFile>) -> Cabinet {
        let mut cabinet = Cabinet::empty(0);
        cabinet.folders.push(stored_folder(Vec::new()));
        cabinet.files = files;
        cabinet
    }

    #[test]
    fn unselected_entry_does_not_reserve_an_overlapping_range() {
        let cabinet = cabinet_with_files(vec![file(0, 4, 0), file(1, 4, 0)]);
        let selected = [false, true];
        let mut results = vec![CabEntryExtraction::default(); cabinet.files.len()];

        let grouped = group_local_files_by_folder(&cabinet, &selected, &results);
        reject_overlapping_entries(&cabinet.files, &grouped, &mut results, u64::MAX);

        assert_eq!(grouped[0], vec![1]);
        assert_eq!(results[1].skip_reason, None);
    }

    #[test]
    fn empty_entry_does_not_reserve_an_overlapping_range() {
        let cabinet = cabinet_with_files(vec![file(0, 4, 0), file(1, 0, 0)]);
        let selected = [true, true];
        let mut results = vec![CabEntryExtraction::default(); cabinet.files.len()];

        let grouped = group_local_files_by_folder(&cabinet, &selected, &results);
        reject_overlapping_entries(&cabinet.files, &grouped, &mut results, u64::MAX);

        assert_eq!(results[0].skip_reason, None);
        assert_eq!(results[1].skip_reason, None);
    }

    #[test]
    fn oversized_entry_only_reserves_its_scannable_prefix() {
        let cabinet = cabinet_with_files(vec![file(0, 1_000_000, 0), file(1, 4, 8)]);
        let selected = [true, true];
        let mut results = vec![CabEntryExtraction::default(); cabinet.files.len()];

        let grouped = group_local_files_by_folder(&cabinet, &selected, &results);
        reject_overlapping_entries(&cabinet.files, &grouped, &mut results, 4);

        assert_eq!(results[0].skip_reason, None);
        assert_eq!(results[1].skip_reason, None);
    }

    #[test]
    fn direct_stored_entry_charges_shared_work_budget() {
        let folder = stored_folder(vec![CabDataBlock {
            checksum: 0,
            checksum_valid: None,
            compressed_size: 7,
            uncompressed_size: 7,
            data_range: 100..107,
            uncompressed_offset: 0,
        }]);
        let files = vec![file(0, 7, 0)];
        let mut results = vec![CabEntryExtraction::default()];
        let mut indexes = vec![0];
        let mut emitted = 0;
        let mut work_remaining = 7;
        let mut output_remaining = u64::MAX;
        let mut sink = RecordingSink::default();

        emit_direct_stored_entries(
            &mut sink,
            &folder,
            &files,
            &mut results,
            &mut indexes,
            &mut emitted,
            &mut work_remaining,
            &mut output_remaining,
            u64::MAX,
            1_024,
        )
        .unwrap();

        assert_eq!(sink.ranges, vec![(0, 100, 7)]);
        assert_eq!(work_remaining, 0);
        assert!(indexes.is_empty());
    }

    #[test]
    fn direct_stored_entry_above_child_limit_uses_bounded_streaming_path() {
        let folder = stored_folder(vec![CabDataBlock {
            checksum: 0,
            checksum_valid: None,
            compressed_size: 7,
            uncompressed_size: 7,
            data_range: 100..107,
            uncompressed_offset: 0,
        }]);
        let files = vec![file(0, 7, 0)];
        let mut results = vec![CabEntryExtraction::default()];
        let mut indexes = vec![0];
        let mut emitted = 0;
        let mut work_remaining = u64::MAX;
        let mut output_remaining = u64::MAX;
        let mut sink = RecordingSink::default();

        emit_direct_stored_entries(
            &mut sink,
            &folder,
            &files,
            &mut results,
            &mut indexes,
            &mut emitted,
            &mut work_remaining,
            &mut output_remaining,
            4,
            1_024,
        )
        .unwrap();

        assert!(sink.ranges.is_empty());
        assert_eq!(indexes, vec![0]);
        assert_eq!(emitted, 0);
        assert_eq!(results[0].skip_reason, None);
    }

    #[test]
    fn stored_size_mismatch_disables_all_zero_copy_ranges() {
        let folder = stored_folder(vec![
            CabDataBlock {
                checksum: 0,
                checksum_valid: None,
                compressed_size: 4,
                uncompressed_size: 1,
                data_range: 0..4,
                uncompressed_offset: 0,
            },
            CabDataBlock {
                checksum: 0,
                checksum_valid: None,
                compressed_size: 4,
                uncompressed_size: 4,
                data_range: 4..8,
                uncompressed_offset: 1,
            },
        ]);
        let files = vec![file(0, 4, 1)];
        let mut results = vec![CabEntryExtraction::default()];
        let mut indexes = vec![0];
        let mut emitted = 0;
        let mut work_remaining = u64::MAX;
        let mut output_remaining = u64::MAX;
        let mut sink = RecordingSink::default();

        emit_direct_stored_entries(
            &mut sink,
            &folder,
            &files,
            &mut results,
            &mut indexes,
            &mut emitted,
            &mut work_remaining,
            &mut output_remaining,
            u64::MAX,
            1_024,
        )
        .unwrap();

        assert!(sink.ranges.is_empty());
        assert_eq!(indexes, vec![0]);
        assert_eq!(emitted, 0);
    }
}
