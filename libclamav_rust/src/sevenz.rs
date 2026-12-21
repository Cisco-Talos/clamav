/*
 * Streaming 7z scanner for libclamav.
 *
 * Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates.
 * SPDX-License-Identifier: GPL-2.0-only
 */

use std::{
    ffi::{CStr, CString},
    io::{self, Read, Seek, SeekFrom},
    mem,
    panic::{self, AssertUnwindSafe},
};

use log::{debug, warn};
use sevenz_rust2::{ArchiveReader, EntryDecision, Error as SevenZError, Password};

use crate::{
    archive_scan::{ScanContext, TempFile},
    fmap::FMap,
    sys::{
        cl_error_t, cl_error_t_CL_EFORMAT, cl_error_t_CL_EMAXFILES, cl_error_t_CL_EMAXSIZE,
        cl_error_t_CL_ERROR, cl_error_t_CL_EWRITE, cl_error_t_CL_SUCCESS, cl_error_t_CL_VIRUS,
        cli_ctx,
    },
};

const EXTRACTION_CHUNK_SIZE: usize = 64 * 1024;
const DECODER_MEMORY_LIMIT_KB: usize = 128 * 1024;
const HEURISTIC_ENCRYPTED_ARCHIVE: u32 = 0x40;
const HEURISTIC_EXCEEDS_MAX: u32 = 0x4;

struct FMapReader<'a> {
    fmap: &'a FMap,
    base: usize,
    position: usize,
}

impl<'a> FMapReader<'a> {
    fn new(fmap: &'a FMap, base: usize) -> io::Result<Self> {
        if base > fmap.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "7z offset past EOF",
            ));
        }
        Ok(Self {
            fmap,
            base,
            position: 0,
        })
    }

    fn len(&self) -> usize {
        self.fmap.len() - self.base
    }
}

impl Read for FMapReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = buf.len().min(self.len().saturating_sub(self.position));
        if count == 0 {
            return Ok(0);
        }
        let at = self.base.checked_add(self.position).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "7z read offset overflow")
        })?;
        let source = self
            .fmap
            .need_off(at, count)
            .map_err(|error| io::Error::new(io::ErrorKind::UnexpectedEof, error))?;
        buf[..count].copy_from_slice(source);
        self.position += count;
        Ok(count)
    }
}

impl Seek for FMapReader<'_> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let len = i128::try_from(self.len()).map_err(|_| io::Error::other("7z size overflow"))?;
        let current =
            i128::try_from(self.position).map_err(|_| io::Error::other("7z position overflow"))?;
        let next = match from {
            SeekFrom::Start(value) => i128::from(value),
            SeekFrom::End(delta) => len + i128::from(delta),
            SeekFrom::Current(delta) => current + i128::from(delta),
        };
        if !(0..=len).contains(&next) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid 7z seek",
            ));
        }
        self.position = usize::try_from(next).map_err(|_| io::Error::other("7z seek overflow"))?;
        Ok(self.position as u64)
    }
}

fn record_limit_result(ctx: &ScanContext<'_>, limit: cl_error_t) -> cl_error_t {
    if limit == cl_error_t_CL_EMAXSIZE || limit == cl_error_t_CL_EMAXFILES {
        if ctx.heuristic_enabled(HEURISTIC_EXCEEDS_MAX) {
            cl_error_t_CL_VIRUS
        } else {
            cl_error_t_CL_SUCCESS
        }
    } else {
        limit
    }
}

fn merge_scan_result(current: cl_error_t, next: cl_error_t) -> cl_error_t {
    // A detection is final, and a later clean result must never erase an
    // earlier result. Otherwise retain the newest non-clean error so callers
    // receive the failure closest to where archive processing stopped.
    if current == cl_error_t_CL_VIRUS || next == cl_error_t_CL_SUCCESS {
        current
    } else {
        next
    }
}

fn report_encrypted(ctx: &ScanContext<'_>) -> cl_error_t {
    if ctx.heuristic_enabled(HEURISTIC_ENCRYPTED_ARCHIVE) {
        const NAME: &CStr = match CStr::from_bytes_with_nul(b"Heuristics.Encrypted.7Zip\0") {
            Ok(name) => name,
            Err(_) => panic!("invalid 7z heuristic name"),
        };
        ctx.append_heuristic(NAME)
    } else {
        cl_error_t_CL_SUCCESS
    }
}

fn scan_entry(ctx: &ScanContext<'_>, temp: TempFile, name: &CStr) -> cl_error_t {
    let (result, cleanup) = temp.scan(ctx, Some(name));
    if result == cl_error_t_CL_SUCCESS {
        cleanup
    } else {
        result
    }
}

fn is_encrypted_error(error: &SevenZError) -> bool {
    matches!(
        error,
        SevenZError::PasswordRequired | SevenZError::MaybeBadPassword(_)
    )
}

fn is_unsupported_error(error: &SevenZError) -> bool {
    // Unsupported-but-well-formed content preserves the former scanner's clean
    // result. Structural, CRC, truncation, and resource errors intentionally do
    // not enter this set and are surfaced as CL_EFORMAT.
    matches!(
        error,
        SevenZError::ExternalUnsupported
            | SevenZError::UnsupportedCompressionMethod(_)
            | SevenZError::Unsupported(_)
    )
}

fn scan_impl(ctx: &ScanContext<'_>, offset: usize) -> cl_error_t {
    let source = match FMapReader::new(ctx.fmap(), offset) {
        Ok(source) => source,
        Err(error) => {
            debug!("Invalid 7z source: {error}");
            return cl_error_t_CL_EFORMAT;
        }
    };
    let mut archive = match ArchiveReader::new_with_memory_limit(
        source,
        Password::empty(),
        DECODER_MEMORY_LIMIT_KB,
    ) {
        Ok(archive) => archive,
        Err(error) if is_encrypted_error(&error) => return report_encrypted(ctx),
        Err(error) if is_unsupported_error(&error) => {
            debug!("Unsupported 7z archive: {error}");
            return cl_error_t_CL_SUCCESS;
        }
        Err(error) => {
            debug!("Unable to parse 7z archive: {error}");
            return cl_error_t_CL_EFORMAT;
        }
    };
    // Keep decoder resource use predictable inside a process that may scan many
    // files concurrently. Dictionary/model memory is bounded separately above.
    archive.set_thread_count(1);

    let mut scan_result = cl_error_t_CL_SUCCESS;

    // Compression blocks are not required to follow file-table order, and
    // streamless entries are visited after all blocks by the extraction API.
    // Match metadata separately in the original table order so `filepos`
    // retains the zero-based value exposed by the former C SDK scanner.
    for (filepos, entry) in archive.archive().files.iter().enumerate() {
        // The old scanner did not submit directory metadata. Empty files and
        // anti-items are non-directory table entries and remain eligible.
        if entry.is_directory {
            continue;
        }

        let limit = ctx.check_limits("7unz", 0);
        if limit != cl_error_t_CL_SUCCESS {
            return merge_scan_result(scan_result, record_limit_result(ctx, limit));
        }

        let is_encrypted = archive.archive().is_file_encrypted(filepos);
        if is_encrypted && ctx.heuristic_enabled(HEURISTIC_ENCRYPTED_ARCHIVE) {
            return merge_scan_result(scan_result, report_encrypted(ctx));
        }

        let metadata = ctx.scan_metadata(
            &entry.name,
            usize::try_from(entry.size).unwrap_or(usize::MAX),
            is_encrypted,
            filepos,
            if entry.has_crc { entry.crc as i32 } else { 0 },
        );
        if metadata != cl_error_t_CL_SUCCESS {
            return merge_scan_result(scan_result, metadata);
        }
    }

    let extraction = archive.for_each_entries_with_decision_allowing_surplus(|entry, reader| {
        if !entry.has_stream || entry.is_directory || entry.is_anti_item {
            return Ok(EntryDecision::Continue);
        }

        let limit = ctx.check_limits("7unz", 0);
        if limit != cl_error_t_CL_SUCCESS {
            scan_result = merge_scan_result(scan_result, record_limit_result(ctx, limit));
            return Ok(EntryDecision::Stop);
        }

        let name = CString::new(entry.name.as_bytes()).unwrap_or_else(|_| CString::default());
        // Some malformed or unusual archives associate a stream with an entry
        // that ultimately produces no bytes. Delay allocating the temporary
        // file until the decoder returns the first bounded output chunk.
        let mut temp: Option<TempFile> = None;
        let mut actual_size = 0u64;
        let mut buffer = [0u8; EXTRACTION_CHUNK_SIZE];
        loop {
            let count = match reader.read(&mut buffer) {
                Ok(count) => count,
                Err(error) => {
                    // A falsified size, CRC failure, or truncated stream must not
                    // discard bytes the decoder already produced. Scan the
                    // bounded partial output before reporting the format error.
                    if let Some(temp) = temp.take() {
                        let entry_result = scan_entry(ctx, temp, &name);
                        scan_result = merge_scan_result(scan_result, entry_result);
                        if entry_result != cl_error_t_CL_SUCCESS {
                            return Ok(EntryDecision::Stop);
                        }
                    }
                    return Err(error.into());
                }
            };
            if count == 0 {
                break;
            }
            actual_size = actual_size.checked_add(count as u64).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "7z extracted size overflow")
            })?;
            // Enforce limits using bytes actually produced, never entry.size.
            let limit = ctx.check_limits("7unz", actual_size);
            if limit != cl_error_t_CL_SUCCESS {
                scan_result = merge_scan_result(scan_result, record_limit_result(ctx, limit));
                // A size limit applies to the current compression block. Skip
                // its remaining members, but let independent later blocks scan.
                return Ok(if limit == cl_error_t_CL_EMAXSIZE {
                    EntryDecision::SkipBlock
                } else {
                    EntryDecision::Stop
                });
            }
            if temp.is_none() {
                temp = match ctx.temp_file() {
                    Ok(temp) => Some(temp),
                    Err(error) => {
                        scan_result = merge_scan_result(scan_result, error);
                        return Ok(EntryDecision::Stop);
                    }
                };
            }
            let Some(temp) = temp.as_ref() else {
                return Err(io::Error::other("7z temporary file was not created").into());
            };
            if temp.write_all(&buffer[..count]).is_err() {
                scan_result = merge_scan_result(scan_result, cl_error_t_CL_EWRITE);
                return Ok(EntryDecision::Stop);
            }
        }
        if let Some(temp) = temp {
            // Consume the temp file so each entry is scanned once; explicit
            // cleanup also lets us report unlink failures to the caller.
            let entry_result = scan_entry(ctx, temp, &name);
            scan_result = merge_scan_result(scan_result, entry_result);
            if entry_result != cl_error_t_CL_SUCCESS {
                return Ok(EntryDecision::Stop);
            }
        }
        Ok(EntryDecision::Continue)
    });

    match extraction {
        Ok(()) => scan_result,
        Err(error) if is_encrypted_error(&error) => {
            merge_scan_result(scan_result, report_encrypted(ctx))
        }
        Err(error) if is_unsupported_error(&error) => {
            debug!("Unsupported 7z compression method: {error}");
            scan_result
        }
        Err(error) => {
            debug!("7z extraction failed: {error}");
            if scan_result == cl_error_t_CL_SUCCESS {
                cl_error_t_CL_EFORMAT
            } else {
                scan_result
            }
        }
    }
}

/// Scan a 7z archive at the specified offset in the current layer.
///
/// # Safety
///
/// A non-null `ctx` must be valid for the entire scanner call, as required by
/// `ScanContext::new`.
#[no_mangle]
pub unsafe extern "C" fn scan_7z(ctx: *mut cli_ctx, offset: usize) -> cl_error_t {
    match panic::catch_unwind(AssertUnwindSafe(|| {
        let Some(ctx) = (unsafe { ScanContext::new(ctx) }) else {
            warn!("Unable to access 7z scan context or fmap");
            return cl_error_t_CL_ERROR;
        };
        scan_impl(&ctx, offset)
    })) {
        // Malformed archives are logged by scan_impl. Keep the established
        // archive-scanner policy of treating them as clean here so a malformed
        // nested archive cannot prevent its parent's later entries from being
        // scanned.
        Ok(result) if result == cl_error_t_CL_EFORMAT => cl_error_t_CL_SUCCESS,
        Ok(result) => result,
        Err(payload) => {
            let dropping = panic::catch_unwind(AssertUnwindSafe(|| drop(payload)));
            if let Err(payload) = dropping {
                mem::forget(payload);
            }
            let logging =
                panic::catch_unwind(AssertUnwindSafe(|| warn!("Panic while parsing 7z archive")));
            if let Err(payload) = logging {
                mem::forget(payload);
            }
            cl_error_t_CL_ERROR
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn malformed_file_table_respects_metadata_memory_limit() {
        // The header fits in 1 KiB, but its 32 declared entries do not. The
        // filename property is truncated, so this is not a valid archive.
        let mut header = [0; 64];
        header[..5].copy_from_slice(&[0x01, 0x05, 32, 0x11, 60]);
        let checksum = |bytes: &[u8]| {
            let mut crc = flate2::Crc::new();
            crc.update(bytes);
            crc.sum().to_le_bytes()
        };
        let mut start = [0; 20];
        start[8..16].copy_from_slice(&(header.len() as u64).to_le_bytes());
        start[16..20].copy_from_slice(&checksum(&header));

        let mut archive = Vec::from(*b"7z\xbc\xaf\x27\x1c\x00\x04");
        archive.extend_from_slice(&checksum(&start));
        archive.extend_from_slice(&start);
        archive.extend_from_slice(&header);

        let limited =
            ArchiveReader::new_with_memory_limit(Cursor::new(&archive), Password::empty(), 1);
        let error = limited.err();
        assert!(
            matches!(error, Some(SevenZError::MaxMemLimited { .. })),
            "{error:?}"
        );

        let larger =
            ArchiveReader::new_with_memory_limit(Cursor::new(&archive), Password::empty(), 64);
        assert!(larger.is_err());
        assert!(!matches!(larger, Err(SevenZError::MaxMemLimited { .. })));
    }
}
