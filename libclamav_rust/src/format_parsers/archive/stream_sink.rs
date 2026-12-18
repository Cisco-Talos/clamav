// Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates.
// SPDX-License-Identifier: GPL-2.0-only

//! Shared streaming adapter for archive extraction.
//!
//! The caller supplies a sink that owns each output stream. Input ranges are
//! copied in bounded chunks, so materializing a stored member does not require
//! a buffer proportional to the member's length.

use super::materialization::{ArchiveMemberSink, RangeEmission};
use super::ArchiveInput;
use crate::sys::{cl_error_t, cl_error_t_CL_EARG, cl_error_t_CL_SUCCESS};
use std::ffi::c_void;

const READ_CHUNK_SIZE: usize = 64 * 1024;

/// Operations implemented by a scanner for one active archive member.
pub(crate) trait StreamConsumer {
    type Error;

    fn begin(&mut self, position: usize, expected_length: u64) -> Result<(), Self::Error>;
    fn write(&mut self, bytes: &[u8]) -> Result<(), Self::Error>;
    fn discard(&mut self, position: usize) -> Result<(), Self::Error>;
    fn finish(&mut self, position: usize, length: u64, complete: bool) -> Result<(), Self::Error>;
}

/// Synchronous scanner callbacks for streaming an archive member.
///
/// All callbacks and `context` must remain valid until extraction returns.
/// Name and data pointers are borrowed and valid only for the callback. The
/// caller owns and cleans up any output opened by `begin`, including on error.
#[repr(C)]
pub struct ArchiveStreamCallbacks {
    pub context: *mut c_void,
    pub metadata:
        Option<unsafe extern "C" fn(*mut c_void, usize, *const u8, usize, u64) -> cl_error_t>,
    pub begin:
        Option<unsafe extern "C" fn(*mut c_void, usize, *const u8, usize, u64) -> cl_error_t>,
    pub write: Option<unsafe extern "C" fn(*mut c_void, *const u8, usize) -> cl_error_t>,
    pub discard: Option<unsafe extern "C" fn(*mut c_void, usize) -> cl_error_t>,
    pub finish: Option<unsafe extern "C" fn(*mut c_void, usize, u64, bool) -> cl_error_t>,
    pub limit: Option<unsafe extern "C" fn(*mut c_void, u32)>,
    /// Mark a scan incomplete without claiming a scanner resource limit.
    pub incomplete: Option<unsafe extern "C" fn(*mut c_void)>,
}

pub(crate) const LIMIT_FILE: u32 = 1;
pub(crate) const LIMIT_TOTAL: u32 = 2;
pub(crate) const LIMIT_FILES: u32 = 3;
pub(crate) const LIMIT_WORK: u32 = 4;

/// Invoke the scanner's callbacks with names borrowed from the parsed archive.
pub(crate) struct CallbackConsumer<'a> {
    callbacks: &'a ArchiveStreamCallbacks,
    names: Vec<&'a str>,
}

impl<'a> CallbackConsumer<'a> {
    /// The callbacks must obey the lifetime and ownership contract documented
    /// on `ArchiveStreamCallbacks` for the lifetime of this consumer.
    pub(crate) unsafe fn new(callbacks: &'a ArchiveStreamCallbacks, names: Vec<&'a str>) -> Self {
        Self { callbacks, names }
    }
}

/// Pass one archive entry's metadata to the scanner before decompression.
///
/// # Safety
///
/// The callback context and function pointer must satisfy the contract on
/// `ArchiveStreamCallbacks`. The callback must not retain the name pointer.
pub(crate) unsafe fn scan_metadata(
    callbacks: &ArchiveStreamCallbacks,
    position: usize,
    name: &str,
    length: u64,
) -> Result<(), cl_error_t> {
    let callback = callbacks.metadata.ok_or(cl_error_t_CL_EARG)?;
    check_status(unsafe {
        callback(
            callbacks.context,
            position,
            name.as_ptr(),
            name.len(),
            length,
        )
    })
}

fn check_status(status: cl_error_t) -> Result<(), cl_error_t> {
    if status == cl_error_t_CL_SUCCESS {
        Ok(())
    } else {
        Err(status)
    }
}

impl StreamConsumer for CallbackConsumer<'_> {
    type Error = cl_error_t;

    fn begin(&mut self, position: usize, expected_length: u64) -> Result<(), Self::Error> {
        let name = self.names.get(position).ok_or(cl_error_t_CL_EARG)?;
        let callback = self.callbacks.begin.ok_or(cl_error_t_CL_EARG)?;
        check_status(unsafe {
            callback(
                self.callbacks.context,
                position,
                name.as_ptr(),
                name.len(),
                expected_length,
            )
        })
    }

    fn write(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
        let callback = self.callbacks.write.ok_or(cl_error_t_CL_EARG)?;
        check_status(unsafe { callback(self.callbacks.context, bytes.as_ptr(), bytes.len()) })
    }

    fn discard(&mut self, position: usize) -> Result<(), Self::Error> {
        let callback = self.callbacks.discard.ok_or(cl_error_t_CL_EARG)?;
        check_status(unsafe { callback(self.callbacks.context, position) })
    }

    fn finish(&mut self, position: usize, length: u64, complete: bool) -> Result<(), Self::Error> {
        let callback = self.callbacks.finish.ok_or(cl_error_t_CL_EARG)?;
        check_status(unsafe { callback(self.callbacks.context, position, length, complete) })
    }
}

/// Connect an archive coordinator to a scanner-owned streaming consumer.
pub(crate) struct StreamSink<'a, I: ?Sized, S> {
    input: &'a I,
    consumer: S,
}

impl<'a, I: ?Sized, S> StreamSink<'a, I, S> {
    pub(crate) fn new(input: &'a I, consumer: S) -> Self {
        Self { input, consumer }
    }
}

impl<I: ArchiveInput + ?Sized, S: StreamConsumer> ArchiveMemberSink for StreamSink<'_, I, S> {
    type Error = S::Error;

    fn emit_range(
        &mut self,
        position: usize,
        offset: u64,
        length: u64,
    ) -> Result<RangeEmission, Self::Error> {
        let end = match offset.checked_add(length) {
            Some(end) if end <= self.input.len() => end,
            _ => return Ok(RangeEmission::Unavailable),
        };

        self.consumer.begin(position, length)?;
        let mut cursor = offset;
        while cursor < end {
            let count = (end - cursor).min(READ_CHUNK_SIZE as u64) as usize;
            match self.input.read_exact_at(cursor, count) {
                Ok(bytes) if bytes.len() == count => self.consumer.write(&bytes)?,
                _ => {
                    self.consumer.finish(position, cursor - offset, false)?;
                    return Ok(RangeEmission::Unavailable);
                }
            }
            cursor += count as u64;
        }
        self.consumer.finish(position, length, true)?;
        Ok(RangeEmission::Emitted)
    }

    fn emit_empty(&mut self, position: usize) -> Result<(), Self::Error> {
        self.consumer.begin(position, 0)?;
        self.consumer.finish(position, 0, true)
    }

    fn begin_stream(&mut self, position: usize, length: u64) -> Result<(), Self::Error> {
        self.consumer.begin(position, length)
    }

    fn write_stream(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
        self.consumer.write(bytes)
    }

    fn discard_stream(&mut self, position: usize) -> Result<(), Self::Error> {
        self.consumer.discard(position)
    }

    fn finish_stream(
        &mut self,
        position: usize,
        length: u64,
        complete: bool,
    ) -> Result<(), Self::Error> {
        self.consumer.finish(position, length, complete)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct RecordingConsumer {
        bytes: Vec<u8>,
        chunks: Vec<usize>,
        finished: Vec<(usize, u64, bool)>,
        begun: Vec<(usize, u64)>,
    }

    impl StreamConsumer for RecordingConsumer {
        type Error = ();

        fn begin(&mut self, position: usize, expected_length: u64) -> Result<(), ()> {
            self.begun.push((position, expected_length));
            Ok(())
        }

        fn write(&mut self, bytes: &[u8]) -> Result<(), ()> {
            self.chunks.push(bytes.len());
            self.bytes.extend_from_slice(bytes);
            Ok(())
        }

        fn discard(&mut self, _position: usize) -> Result<(), ()> {
            Ok(())
        }

        fn finish(&mut self, position: usize, length: u64, complete: bool) -> Result<(), ()> {
            self.finished.push((position, length, complete));
            Ok(())
        }
    }

    #[test]
    fn range_is_copied_in_bounded_chunks() {
        let input = vec![42; READ_CHUNK_SIZE * 2 + 7];
        let mut sink = StreamSink::new(&input, RecordingConsumer::default());
        assert_eq!(
            sink.emit_range(4, 1, (input.len() - 1) as u64),
            Ok(RangeEmission::Emitted)
        );
        assert_eq!(sink.consumer.bytes, input[1..]);
        assert_eq!(sink.consumer.chunks, [READ_CHUNK_SIZE, READ_CHUNK_SIZE, 6]);
        assert_eq!(
            sink.consumer.finished,
            [(4, (input.len() - 1) as u64, true)]
        );
    }

    #[test]
    fn invalid_range_is_rejected_before_opening_output() {
        let input = vec![1, 2, 3];
        let mut sink = StreamSink::new(&input, RecordingConsumer::default());
        assert_eq!(
            sink.emit_range(0, u64::MAX, 1),
            Ok(RangeEmission::Unavailable)
        );
        assert_eq!(sink.emit_range(0, 2, 2), Ok(RangeEmission::Unavailable));
        assert!(sink.consumer.begun.is_empty());
    }

    struct FailingInput;

    impl ArchiveInput for FailingInput {
        fn len(&self) -> u64 {
            (READ_CHUNK_SIZE * 2) as u64
        }
        fn read_exact_at(&self, offset: u64, length: usize) -> Result<Vec<u8>, ()> {
            if offset == 0 {
                Ok(vec![7; length])
            } else {
                Err(())
            }
        }
    }

    #[test]
    fn failed_read_finishes_partial_output() {
        let mut sink = StreamSink::new(&FailingInput, RecordingConsumer::default());
        assert_eq!(
            sink.emit_range(2, 0, (READ_CHUNK_SIZE * 2) as u64),
            Ok(RangeEmission::Unavailable)
        );
        assert_eq!(sink.consumer.bytes.len(), READ_CHUNK_SIZE);
        assert_eq!(sink.consumer.finished, [(2, READ_CHUNK_SIZE as u64, false)]);
    }
}
