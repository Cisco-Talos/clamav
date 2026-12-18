// Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates.
// SPDX-License-Identifier: GPL-2.0-only

//! Private C interfaces for CAB and CHM extraction.

use std::{
    cell::Cell,
    convert::TryFrom,
    panic::{catch_unwind, AssertUnwindSafe},
};

use super::{
    cab::{self, extraction::CabExtractionLimits},
    chm::{self, extraction::ChmExtractionLimits, ChmEntryKind},
    stream_sink::{
        scan_metadata, ArchiveStreamCallbacks, CallbackConsumer, StreamSink, LIMIT_FILE,
        LIMIT_FILES, LIMIT_TOTAL, LIMIT_WORK,
    },
    ArchiveInput,
};
use crate::{
    fmap::{Error as FMapError, FMap},
    sys::{self, cl_error_t},
    util::check_scan_time_limit,
};

#[inline]
fn panic_status() -> cl_error_t {
    #[cfg(clamav_fuzzing)]
    std::process::abort();

    #[cfg(not(clamav_fuzzing))]
    {
        sys::cl_error_t_CL_EFORMAT
    }
}

/// Scanner-derived budgets. Unlimited scanner settings are translated to
/// maximum values by the C caller; zero here means no budget remains.
#[repr(C)]
pub struct ArchiveScanLimits {
    pub child_size: u64,
    pub total_size: u64,
    pub decoded_work: u64,
    pub children: usize,
    pub compressed_frame_input: u64,
}

/// Check the scan deadline during all parser and decoder input reads.
struct CheckedInput<'a> {
    fmap: &'a FMap,
    ctx: *mut sys::cli_ctx,
    failure: Cell<Option<cl_error_t>>,
}

impl ArchiveInput for CheckedInput<'_> {
    fn len(&self) -> u64 {
        self.fmap.len() as u64
    }

    fn read_exact_at(&self, offset: u64, length: usize) -> Result<Vec<u8>, ()> {
        if self.failure.get().is_some() {
            return Err(());
        }
        let status = unsafe { check_scan_time_limit(self.ctx) };
        if status != sys::cl_error_t_CL_SUCCESS {
            self.failure.set(Some(status));
            return Err(());
        }
        let offset = usize::try_from(offset).map_err(|_| ())?;
        match self.fmap.read_owned(offset, length) {
            Ok(bytes) => Ok(bytes),
            Err(FMapError::Allocation) => {
                self.failure.set(Some(sys::cl_error_t_CL_EMEM));
                Err(())
            }
            Err(FMapError::UninitializedPtr(_)) => {
                self.failure.set(Some(sys::cl_error_t_CL_EMAP));
                Err(())
            }
            Err(_) => Err(()),
        }
    }
}

/// Return the validated length of a CAB embedded in an fmap.
///
/// # Safety
///
/// All pointers must remain valid for the duration of the call, and `size`
/// must be writable. The fmap must remain valid while parsing.
#[no_mangle]
pub unsafe extern "C" fn cli_rust_cab_size(
    fmap: *mut sys::cl_fmap_t,
    ctx: *mut sys::cli_ctx,
    offset: usize,
    size: *mut usize,
) -> cl_error_t {
    if fmap.is_null() || ctx.is_null() || size.is_null() {
        return sys::cl_error_t_CL_EARG;
    }
    *size = 0;
    match catch_unwind(AssertUnwindSafe(|| {
        let fmap = FMap::try_from(fmap).map_err(|_| sys::cl_error_t_CL_EARG)?;
        let input = CheckedInput {
            fmap: &fmap,
            ctx,
            failure: Cell::new(None),
        };
        let cabinet = cab::parse_at(&input, offset as u64, cab::CabParseLimits::default())
            .map_err(|_| input.failure.get().unwrap_or(sys::cl_error_t_CL_EFORMAT))?;
        if let Some(status) = input.failure.get() {
            return Err(status);
        }
        if cabinet.truncated
            || cabinet.declared_size < 36
            || cabinet.end().is_none_or(|end| end > input.len())
        {
            return Err(sys::cl_error_t_CL_EFORMAT);
        }
        usize::try_from(cabinet.declared_size).map_err(|_| sys::cl_error_t_CL_EFORMAT)
    })) {
        Ok(Ok(value)) => {
            *size = value;
            sys::cl_error_t_CL_SUCCESS
        }
        Ok(Err(status)) => status,
        Err(_) => panic_status(),
    }
}

/// Parse and extract a CAB using scanner-owned callbacks.
///
/// # Safety
///
/// `fmap`, `ctx`, `limits`, and `callbacks` must be valid for the duration of
/// the call. Callback pointers must satisfy `ArchiveStreamCallbacks`'s
/// contract. Callbacks must not retain pointers passed by this function.
#[no_mangle]
pub unsafe extern "C" fn cli_rust_scan_cab(
    fmap: *mut sys::cl_fmap_t,
    ctx: *mut sys::cli_ctx,
    offset: u64,
    limits: *const ArchiveScanLimits,
    callbacks: *const ArchiveStreamCallbacks,
) -> cl_error_t {
    if fmap.is_null() || ctx.is_null() || limits.is_null() || callbacks.is_null() {
        return sys::cl_error_t_CL_EARG;
    }
    match catch_unwind(AssertUnwindSafe(|| unsafe {
        scan_cab(fmap, ctx, offset, &*limits, &*callbacks)
    })) {
        Ok(status) => status,
        Err(_) => panic_status(),
    }
}

unsafe fn scan_cab(
    fmap: *mut sys::cl_fmap_t,
    ctx: *mut sys::cli_ctx,
    offset: u64,
    limits: &ArchiveScanLimits,
    callbacks: &ArchiveStreamCallbacks,
) -> cl_error_t {
    let fmap = match FMap::try_from(fmap) {
        Ok(fmap) => fmap,
        Err(_) => return sys::cl_error_t_CL_EARG,
    };
    let input = CheckedInput {
        fmap: &fmap,
        ctx,
        failure: Cell::new(None),
    };
    let cabinet = match cab::parse_at(&input, offset, cab::CabParseLimits::default()) {
        Ok(cabinet) => cabinet,
        Err(_) => return input.failure.get().unwrap_or(sys::cl_error_t_CL_EFORMAT),
    };
    if let Some(status) = input.failure.get() {
        return status;
    }
    log::debug!("CAB parser diagnostics: {:?}", cabinet.diagnostics);
    for (position, file) in cabinet.files.iter().enumerate() {
        if let Err(status) =
            scan_metadata(callbacks, position, &file.name.value, file.declared_size)
        {
            return status;
        }
    }
    let names = cabinet
        .files
        .iter()
        .map(|file| file.name.value.as_str())
        .collect();
    let consumer = CallbackConsumer::new(callbacks, names);
    let mut sink = StreamSink::new(&input, consumer);
    let selected = vec![true; cabinet.files.len()];
    let result = cab::extraction::extract(
        &input,
        &cabinet,
        &selected,
        CabExtractionLimits {
            child_size: limits.child_size,
            total_size: limits.total_size,
            decoded_work: limits.decoded_work,
            children: limits.children,
        },
        &mut sink,
    );
    match result {
        Err(error) => error.source,
        Ok(report) => {
            log::debug!(
                "CAB extraction: first folder errors {:?}, first entries {:?}",
                &report.folder_errors[..report.folder_errors.len().min(8)],
                &report.entries[..report.entries.len().min(8)]
            );
            let incomplete_scan = cabinet.malformed
                || cabinet.truncated
                || report.folder_errors.iter().any(Option::is_some)
                || report.entries.iter().any(|entry| !entry.complete);
            if incomplete_scan {
                if let Some(incomplete) = callbacks.incomplete {
                    incomplete(callbacks.context);
                }
            }
            if let Some(limit) = callbacks.limit {
                if cabinet.limit_reached
                    || report
                        .folder_errors
                        .iter()
                        .any(|reason| *reason == Some("decoded_work_limit"))
                {
                    limit(callbacks.context, LIMIT_WORK);
                }
                for entry in &report.entries {
                    match entry.skip_reason {
                        Some("child_limit") => limit(callbacks.context, LIMIT_FILES),
                        Some("file_size_limit") => limit(callbacks.context, LIMIT_FILE),
                        Some("total_size_limit") => limit(callbacks.context, LIMIT_TOTAL),
                        _ => {}
                    }
                }
            }
            input.failure.get().unwrap_or(sys::cl_error_t_CL_SUCCESS)
        }
    }
}

/// Parse and extract a CHM using scanner-owned callbacks.
///
/// # Safety
///
/// The pointer and callback requirements are the same as `cli_rust_scan_cab`.
#[no_mangle]
pub unsafe extern "C" fn cli_rust_scan_chm(
    fmap: *mut sys::cl_fmap_t,
    ctx: *mut sys::cli_ctx,
    limits: *const ArchiveScanLimits,
    callbacks: *const ArchiveStreamCallbacks,
) -> cl_error_t {
    if fmap.is_null() || ctx.is_null() || limits.is_null() || callbacks.is_null() {
        return sys::cl_error_t_CL_EARG;
    }
    match catch_unwind(AssertUnwindSafe(|| unsafe {
        scan_chm(fmap, ctx, &*limits, &*callbacks)
    })) {
        Ok(status) => status,
        Err(_) => panic_status(),
    }
}

unsafe fn scan_chm(
    fmap: *mut sys::cl_fmap_t,
    ctx: *mut sys::cli_ctx,
    limits: &ArchiveScanLimits,
    callbacks: &ArchiveStreamCallbacks,
) -> cl_error_t {
    let fmap = match FMap::try_from(fmap) {
        Ok(fmap) => fmap,
        Err(_) => return sys::cl_error_t_CL_EARG,
    };
    let input = CheckedInput {
        fmap: &fmap,
        ctx,
        failure: Cell::new(None),
    };
    let document = match chm::parse(&input) {
        Ok(document) => document,
        Err(_) => return input.failure.get().unwrap_or(sys::cl_error_t_CL_EFORMAT),
    };
    if let Some(status) = input.failure.get() {
        return status;
    }
    log::debug!("CHM parser diagnostics: {:?}", document.diagnostics);
    for (position, entry) in document.entries.iter().enumerate() {
        if entry.kind == ChmEntryKind::File {
            if let Err(status) =
                scan_metadata(callbacks, position, &entry.name, entry.declared_size)
            {
                return status;
            }
        }
    }
    let names = document
        .entries
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    let consumer = CallbackConsumer::new(callbacks, names);
    let mut sink = StreamSink::new(&input, consumer);
    let selected: Vec<bool> = document
        .entries
        .iter()
        .map(|entry| entry.kind == ChmEntryKind::File)
        .collect();
    let result = chm::extraction::extract(
        &input,
        &document,
        &selected,
        ChmExtractionLimits {
            child_size: limits.child_size,
            total_size: limits.total_size,
            decoded_work: limits.decoded_work,
            children: limits.children,
            compressed_frame_input: limits.compressed_frame_input,
        },
        &mut sink,
    );
    match result {
        Err(error) => error.source,
        Ok(report) => {
            let incomplete_scan = document.malformed
                || document.truncated
                || !report.issues.is_empty()
                || report.entries.iter().enumerate().any(|(position, result)| {
                    document.entries[position].kind == ChmEntryKind::File && !result.complete
                });
            if incomplete_scan {
                if let Some(incomplete) = callbacks.incomplete {
                    incomplete(callbacks.context);
                }
            }
            if let Some(limit) = callbacks.limit {
                use chm::extraction::{ChmEntrySkipReason as Reason, ChmExtractionIssue};
                if document.limit_reached
                    || report.issues.contains(&ChmExtractionIssue::FrameInputLimit)
                {
                    limit(callbacks.context, LIMIT_WORK);
                }
                for entry in &report.entries {
                    match entry.skip_reason {
                        Some(Reason::ChildLimit) => limit(callbacks.context, LIMIT_FILES),
                        Some(Reason::ChildSizeLimit) => limit(callbacks.context, LIMIT_FILE),
                        Some(Reason::TotalSizeLimit) => limit(callbacks.context, LIMIT_TOTAL),
                        Some(Reason::LzxFrameInputLimit | Reason::OverlapWorkLimit) => {
                            limit(callbacks.context, LIMIT_WORK)
                        }
                        _ => {}
                    }
                }
            }
            input.failure.get().unwrap_or(sys::cl_error_t_CL_SUCCESS)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;

    #[test]
    fn null_arguments_are_rejected_before_dereferencing() {
        let limits = ArchiveScanLimits {
            child_size: 1,
            total_size: 1,
            decoded_work: 1,
            children: 1,
            compressed_frame_input: 1,
        };
        let callbacks = ArchiveStreamCallbacks {
            context: ptr::null_mut(),
            metadata: None,
            begin: None,
            write: None,
            discard: None,
            finish: None,
            limit: None,
            incomplete: None,
        };
        unsafe {
            assert_eq!(
                cli_rust_scan_cab(ptr::null_mut(), ptr::null_mut(), 0, &limits, &callbacks),
                sys::cl_error_t_CL_EARG
            );
            assert_eq!(
                cli_rust_scan_chm(ptr::null_mut(), ptr::null_mut(), &limits, &callbacks),
                sys::cl_error_t_CL_EARG
            );
        }
    }
}
