// Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
// SPDX-License-Identifier: GPL-2.0-only

//! Container-neutral materialization interface for archive members.
//!
//! Archive extraction coordinators own container structure, decompression,
//! ordering, recovery, and resource accounting. Implementors of
//! [`ArchiveMemberSink`] decide how exact source ranges and streamed member
//! bytes become scanner layers or another caller-owned representation.
//!
//! Only the materialization lifecycle is shared here. CAB folders and CHM LZX
//! reset groups intentionally retain separate extraction coordinators because
//! their framing and recovery rules differ.

/// Whether an exact source range was materialized by the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RangeEmission {
    Emitted,
    Unavailable,
}

/// Materialization operations needed by a bounded archive extractor.
///
/// At most one streamed member may be active. `entry_position` is the
/// container coordinator's positional entry index; stable format-specific
/// indexes remain available on the parsed entry records.
pub(crate) trait ArchiveMemberSink {
    type Error;

    fn emit_range(
        &mut self,
        entry_position: usize,
        source_offset: u64,
        length: u64,
    ) -> Result<RangeEmission, Self::Error>;

    fn emit_empty(&mut self, entry_position: usize) -> Result<(), Self::Error>;

    fn begin_stream(
        &mut self,
        entry_position: usize,
        expected_length: u64,
    ) -> Result<(), Self::Error>;

    fn write_stream(&mut self, bytes: &[u8]) -> Result<(), Self::Error>;

    fn discard_stream(&mut self, entry_position: usize) -> Result<(), Self::Error>;

    fn finish_stream(
        &mut self,
        entry_position: usize,
        produced_length: u64,
        complete: bool,
    ) -> Result<(), Self::Error>;
}

/// Fatal materialization failure originating in the caller-owned sink.
#[derive(Debug)]
pub(crate) struct MaterializationError<E> {
    pub(crate) source: E,
}
