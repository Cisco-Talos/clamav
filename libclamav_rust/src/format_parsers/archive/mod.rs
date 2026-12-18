// Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates.
// SPDX-License-Identifier: GPL-2.0-only

pub(crate) mod cab;
pub(crate) mod chm;
mod ffi;
pub(crate) mod materialization;
pub(crate) mod stream_sink;

/// Bounded random access to the input being scanned.
pub(crate) trait ArchiveInput {
    fn len(&self) -> u64;
    fn read_exact_at(&self, offset: u64, length: usize) -> Result<Vec<u8>, ()>;
}

impl ArchiveInput for crate::fmap::FMap {
    fn len(&self) -> u64 {
        self.len() as u64
    }

    fn read_exact_at(&self, offset: u64, length: usize) -> Result<Vec<u8>, ()> {
        let offset = usize::try_from(offset).map_err(|_| ())?;
        self.read_owned(offset, length).map_err(|_| ())
    }
}

impl ArchiveInput for [u8] {
    fn len(&self) -> u64 {
        <[u8]>::len(self) as u64
    }

    fn read_exact_at(&self, offset: u64, length: usize) -> Result<Vec<u8>, ()> {
        let start = usize::try_from(offset).map_err(|_| ())?;
        let end = start.checked_add(length).ok_or(())?;
        self.get(start..end).map(<[u8]>::to_vec).ok_or(())
    }
}

impl ArchiveInput for Vec<u8> {
    fn len(&self) -> u64 {
        self.as_slice().len() as u64
    }

    fn read_exact_at(&self, offset: u64, length: usize) -> Result<Vec<u8>, ()> {
        self.as_slice().read_exact_at(offset, length)
    }
}

#[cfg(test)]
pub(crate) struct SegmentedInput(pub(crate) Vec<Vec<u8>>);

#[cfg(test)]
impl ArchiveInput for SegmentedInput {
    fn len(&self) -> u64 {
        self.0.iter().map(|segment| segment.len() as u64).sum()
    }

    fn read_exact_at(&self, offset: u64, length: usize) -> Result<Vec<u8>, ()> {
        let end = offset.checked_add(length as u64).ok_or(())?;
        if end > self.len() {
            return Err(());
        }
        let mut result = Vec::with_capacity(length);
        let mut position = 0u64;
        for segment in &self.0 {
            let segment_end = position + segment.len() as u64;
            let start = offset.max(position).min(segment_end);
            let stop = end.min(segment_end).max(position);
            if start < stop {
                result.extend_from_slice(
                    &segment[(start - position) as usize..(stop - position) as usize],
                );
            }
            position = segment_end;
        }
        Ok(result)
    }
}

#[cfg(test)]
pub(crate) fn alternating_segmented_fmap(bytes: Vec<u8>) -> SegmentedInput {
    SegmentedInput(bytes.chunks(2).map(|chunk| chunk.to_vec()).collect())
}
