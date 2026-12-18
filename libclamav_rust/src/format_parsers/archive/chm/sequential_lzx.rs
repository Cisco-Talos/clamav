// Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
// SPDX-License-Identifier: GPL-2.0-only

//! Sequential LZX frames for CHM streams without a frame index.
//!
//! ## References
//!
//! - [MS-PATCH](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-patch/cc78752a-b4af-4eee-88cb-01f4d8a4c2bf),
//!   sections 2.1–2.7 and 3, for the bit order, blocks, trees, matches, and E8
//!   transform. CHM uses classic LZX, with no Delta chunk prefixes, reference
//!   data, or extended match lengths.
//! - CHM files generated with Free Pascal `chmcmd` 3.2.2 independently
//!   verify framing across reset groups.
//!
//! ## Layout and bounds
//!
//! A reset group has a stream header followed by LZX blocks. Blocks can cross
//! 32 KiB output frame boundaries. A bounded input window retains lookahead,
//! while a ring retains raw history and each output frame is transformed
//! separately. A decode failure is terminal because there is no seek index.

#![forbid(unsafe_code)]

use std::ops::Range;

use super::{ArchiveInput, LZX_FRAME_SIZE};

const FRAME_SIZE: usize = 32 * 1024;
const READ_WINDOW: usize = 16 * 1024;
const LITERALS: usize = 256;
const LENGTH_CODES: usize = 249;
const MAX_CODE_BITS: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DecodeError {
    Truncated,
    Invalid,
    FrameInputLimit,
}

struct BitInput<'a, I: ?Sized> {
    input: &'a I,
    end: u64,
    offset: u64,
    frame_end: u64,
    bytes: Vec<u8>,
    position: usize,
    word: u16,
    bits_left: u8,
}

impl<I: ArchiveInput + ?Sized> BitInput<'_, I> {
    fn raw(&mut self) -> Result<u8, DecodeError> {
        if self.offset == self.end {
            return Err(DecodeError::Truncated);
        }
        if self.offset >= self.frame_end {
            return Err(DecodeError::FrameInputLimit);
        }
        if self.position == self.bytes.len() {
            let len = (self.end - self.offset)
                .min(self.frame_end - self.offset)
                .min(READ_WINDOW as u64);
            let len = usize::try_from(len).map_err(|_| DecodeError::Invalid)?;
            self.bytes = self
                .input
                .read_exact_at(self.offset, len)
                .map_err(|_| DecodeError::Truncated)?;
            self.position = 0;
        }
        let value = *self
            .bytes
            .get(self.position)
            .ok_or(DecodeError::Truncated)?;
        self.position += 1;
        self.offset += 1;
        Ok(value)
    }

    fn bits(&mut self, mut count: u8) -> Result<u32, DecodeError> {
        let mut value = 0;
        while count != 0 {
            if self.bits_left == 0 {
                self.word = u16::from_le_bytes([self.raw()?, self.raw()?]);
                self.bits_left = 16;
            }
            let take = count.min(self.bits_left);
            self.bits_left -= take;
            count -= take;
            let mask = (1u32 << take) - 1;
            value = (value << take) | (u32::from(self.word >> self.bits_left) & mask);
        }
        Ok(value)
    }

    fn word_align(&mut self) {
        self.bits_left = 0;
    }

    fn stored_offsets(&mut self) -> Result<[usize; 3], DecodeError> {
        if self.bits_left == 0 {
            self.bits(16)?;
        }
        self.word_align();
        let mut offsets = [0; 3];
        for offset in &mut offsets {
            *offset = usize::try_from(u32::from_le_bytes([
                self.raw()?,
                self.raw()?,
                self.raw()?,
                self.raw()?,
            ]))
            .map_err(|_| DecodeError::Invalid)?;
        }
        Ok(offsets)
    }
}

#[derive(Default)]
struct CanonicalTree {
    counts: [usize; MAX_CODE_BITS + 1],
    symbols: Vec<usize>,
}

impl CanonicalTree {
    fn build(lengths: &[u8], allow_empty: bool) -> Result<Self, DecodeError> {
        let mut tree = Self::default();
        for &length in lengths.iter().filter(|&&length| length != 0) {
            *tree
                .counts
                .get_mut(usize::from(length))
                .ok_or(DecodeError::Invalid)? += 1;
        }
        let mut unused = 1usize;
        let mut starts = [0usize; MAX_CODE_BITS + 1];
        let mut total = 0;
        for (length, &count) in tree.counts.iter().enumerate().skip(1) {
            unused = (unused * 2)
                .checked_sub(count)
                .ok_or(DecodeError::Invalid)?;
            starts[length] = total;
            total += count;
        }
        if unused != 0 && !(allow_empty && total == 0) {
            return Err(DecodeError::Invalid);
        }
        tree.symbols.resize(total, 0);
        for (symbol, &length) in lengths
            .iter()
            .enumerate()
            .filter(|(_, length)| **length != 0)
        {
            let start = &mut starts[usize::from(length)];
            tree.symbols[*start] = symbol;
            *start += 1;
        }
        Ok(tree)
    }

    fn read(
        &self,
        input: &mut BitInput<'_, impl ArchiveInput + ?Sized>,
    ) -> Result<usize, DecodeError> {
        if self.symbols.is_empty() {
            return Err(DecodeError::Invalid);
        }
        let mut candidate = 0;
        let mut base = 0;
        for &count in self.counts.iter().skip(1) {
            candidate = candidate * 2 + input.bits(1)? as usize;
            if candidate < count {
                return Ok(self.symbols[base + candidate]);
            }
            candidate -= count;
            base += count;
        }
        Err(DecodeError::Invalid)
    }
}

fn update_lengths(
    input: &mut BitInput<'_, impl ArchiveInput + ?Sized>,
    lengths: &mut [u8],
) -> Result<(), DecodeError> {
    let mut pretree_lengths = [0u8; 20];
    for length in &mut pretree_lengths {
        *length = u8::try_from(input.bits(4)?).map_err(|_| DecodeError::Invalid)?;
    }
    let pretree = CanonicalTree::build(&pretree_lengths, false)?;
    let mut position = 0;
    while position < lengths.len() {
        let code = pretree.read(input)?;
        let old = usize::from(lengths[position]);
        let (count, value) = match code {
            0..=16 => (1, (old + 17 - code) % 17),
            17 => (4 + input.bits(4)? as usize, 0),
            18 => (20 + input.bits(5)? as usize, 0),
            19 => {
                let count = 4 + input.bits(1)? as usize;
                let delta = pretree.read(input)?;
                if delta > 16 {
                    return Err(DecodeError::Invalid);
                }
                (count, (old + 17 - delta) % 17)
            }
            _ => return Err(DecodeError::Invalid),
        };
        let end = position + count;
        lengths
            .get_mut(position..end)
            .ok_or(DecodeError::Invalid)?
            .fill(u8::try_from(value).map_err(|_| DecodeError::Invalid)?);
        position = end;
    }
    Ok(())
}

#[derive(Default)]
enum Block {
    #[default]
    Verbatim,
    Aligned(CanonicalTree),
    Stored {
        odd: bool,
    },
}

pub(super) struct SequentialLzx<'a, I: ?Sized> {
    bits: BitInput<'a, I>,
    reset_interval: u64,
    output_offset: u64,
    translation_size: i64,
    history: Vec<u8>,
    write: usize,
    available: usize,
    repeated: [usize; 3],
    remaining_in_block: usize,
    block: Block,
    main_lengths: Vec<u8>,
    length_lengths: [u8; LENGTH_CODES],
    main_tree: CanonicalTree,
    length_tree: CanonicalTree,
    slots: Vec<(usize, u8)>,
}

impl<'a, I: ArchiveInput + ?Sized> SequentialLzx<'a, I> {
    pub(super) fn new(
        input: &'a I,
        range: Range<u64>,
        window_bits: u8,
        reset_interval: u64,
    ) -> Result<Self, DecodeError> {
        if range.start >= range.end || range.end > input.len() || reset_interval == 0 {
            return Err(DecodeError::Invalid);
        }
        let slots_count = match window_bits {
            15..=19 => 2 * usize::from(window_bits),
            20 => 42,
            21 => 50,
            _ => return Err(DecodeError::Invalid),
        };
        let mut base = 0;
        let slots = (0..slots_count)
            .map(|slot| {
                let width = u8::try_from((slot.saturating_sub(2) / 2).min(17)).unwrap_or(17);
                let entry = (base, width);
                base += 1 << width;
                entry
            })
            .collect();
        Ok(Self {
            bits: BitInput {
                input,
                end: range.end,
                offset: range.start,
                frame_end: range.start,
                bytes: Vec::new(),
                position: 0,
                word: 0,
                bits_left: 0,
            },
            reset_interval,
            output_offset: 0,
            translation_size: 0,
            history: vec![0; 1 << window_bits],
            write: 0,
            available: 0,
            repeated: [1; 3],
            remaining_in_block: 0,
            block: Block::default(),
            main_lengths: vec![0; LITERALS + 8 * slots_count],
            length_lengths: [0; LENGTH_CODES],
            main_tree: CanonicalTree::default(),
            length_tree: CanonicalTree::default(),
            slots,
        })
    }

    fn reset_group(&mut self) -> Result<(), DecodeError> {
        if self.remaining_in_block != 0 {
            return Err(DecodeError::Invalid);
        }
        self.finish_stored_block()?;
        self.write = 0;
        self.available = 0;
        self.repeated = [1; 3];
        self.main_lengths.fill(0);
        self.length_lengths.fill(0);
        self.translation_size = if self.bits.bits(1)? == 0 {
            0
        } else {
            i64::from(i32::from_be_bytes(self.bits.bits(32)?.to_be_bytes()))
        };
        Ok(())
    }

    fn finish_stored_block(&mut self) -> Result<(), DecodeError> {
        if matches!(self.block, Block::Stored { odd: true }) {
            self.bits.raw()?;
        }
        self.block = Block::default();
        Ok(())
    }

    fn start_block(&mut self) -> Result<(), DecodeError> {
        self.finish_stored_block()?;
        let kind = self.bits.bits(3)?;
        let count = self.bits.bits(24)? as usize;
        if count == 0 {
            return Err(DecodeError::Invalid);
        }
        self.remaining_in_block = count;
        self.block = match kind {
            1 => Block::Verbatim,
            2 => {
                let mut lengths = [0u8; 8];
                for length in &mut lengths {
                    *length = u8::try_from(self.bits.bits(3)?).map_err(|_| DecodeError::Invalid)?;
                }
                Block::Aligned(CanonicalTree::build(&lengths, true)?)
            }
            3 => {
                self.repeated = self.bits.stored_offsets()?;
                self.block = Block::Stored {
                    odd: !count.is_multiple_of(2),
                };
                return Ok(());
            }
            _ => return Err(DecodeError::Invalid),
        };
        let (literals, matches) = self.main_lengths.split_at_mut(LITERALS);
        update_lengths(&mut self.bits, literals)?;
        update_lengths(&mut self.bits, matches)?;
        update_lengths(&mut self.bits, &mut self.length_lengths)?;
        self.main_tree = CanonicalTree::build(&self.main_lengths, false)?;
        self.length_tree = CanonicalTree::build(&self.length_lengths, true)?;
        Ok(())
    }

    fn offset(&mut self, slot: usize) -> Result<usize, DecodeError> {
        if slot < self.repeated.len() {
            self.repeated.swap(0, slot);
            return Ok(self.repeated[0]);
        }
        let &(base, width) = self.slots.get(slot).ok_or(DecodeError::Invalid)?;
        let footer = match &self.block {
            Block::Aligned(aligned) if width >= 3 => {
                self.bits.bits(width - 3)? as usize * 8 + aligned.read(&mut self.bits)?
            }
            _ => self.bits.bits(width)? as usize,
        };
        let offset = base + footer - 2;
        self.repeated = [offset, self.repeated[0], self.repeated[1]];
        Ok(offset)
    }

    fn push(&mut self, output: &mut Vec<u8>, byte: u8) {
        self.history[self.write] = byte;
        self.write = (self.write + 1) & (self.history.len() - 1);
        self.available = (self.available + 1).min(self.history.len());
        output.push(byte);
    }

    pub(super) fn next_frame(
        &mut self,
        expected: usize,
        input_limit: u64,
    ) -> Result<Vec<u8>, DecodeError> {
        debug_assert!((1..=FRAME_SIZE).contains(&expected));
        self.bits.frame_end = self.bits.offset.saturating_add(input_limit);
        if self.output_offset.is_multiple_of(self.reset_interval) {
            self.reset_group()?;
        }
        let mut output = Vec::with_capacity(expected);
        while output.len() < expected {
            if self.remaining_in_block == 0 {
                self.start_block()?;
            }
            if matches!(self.block, Block::Stored { .. }) {
                let count = self.remaining_in_block.min(expected - output.len());
                for _ in 0..count {
                    let byte = self.bits.raw()?;
                    self.push(&mut output, byte);
                }
                self.remaining_in_block -= count;
                continue;
            }
            let symbol = self.main_tree.read(&mut self.bits)?;
            if symbol < LITERALS {
                self.push(
                    &mut output,
                    u8::try_from(symbol).map_err(|_| DecodeError::Invalid)?,
                );
                self.remaining_in_block -= 1;
                continue;
            }
            let match_code = symbol - LITERALS;
            let length_header = match_code % 8;
            let length = if length_header == 7 {
                9 + self.length_tree.read(&mut self.bits)?
            } else {
                2 + length_header
            };
            let offset = self.offset(match_code / 8)?;
            if offset == 0
                || offset > self.available
                || length > self.remaining_in_block
                || length > FRAME_SIZE - output.len()
            {
                return Err(DecodeError::Invalid);
            }
            // The logical end of the final frame can precede compressor padding.
            let retained = length.min(expected - output.len());
            for _ in 0..retained {
                let source = (self.write + self.history.len() - offset) & (self.history.len() - 1);
                self.push(&mut output, self.history[source]);
            }
            self.remaining_in_block -= length;
        }
        self.bits.word_align();
        reverse_e8(&mut output, self.output_offset, self.translation_size);
        self.output_offset = self
            .output_offset
            .checked_add(LZX_FRAME_SIZE)
            .ok_or(DecodeError::Invalid)?;
        Ok(output)
    }
}

fn reverse_e8(output: &mut [u8], offset: u64, translation_size: i64) {
    if translation_size <= 0 || offset >= 1 << 30 {
        return;
    }
    let mut index = 0;
    while index < output.len().saturating_sub(10) {
        if output[index] != 0xe8 {
            index += 1;
            continue;
        }
        let position =
            i64::try_from(offset).unwrap_or_default() + i64::try_from(index).unwrap_or_default();
        let operand = [
            output[index + 1],
            output[index + 2],
            output[index + 3],
            output[index + 4],
        ];
        let value = i64::from(i32::from_le_bytes(operand));
        if value >= -position && value < translation_size {
            let displacement = if value < 0 {
                value + translation_size
            } else {
                value - position
            };
            if let Ok(displacement) = i32::try_from(displacement) {
                output[index + 1..index + 5].copy_from_slice(&displacement.to_le_bytes());
            }
        }
        index += 5;
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::cell::Cell;

    /// MS-PATCH §3 framing, with a CHM stream header and no Delta prefix.
    pub(in super::super) fn stored_group(bytes: &[u8]) -> Vec<u8> {
        assert!(!bytes.is_empty() && bytes.len() < 1 << 24);
        let header = (3u32 << 28) | (u32::try_from(bytes.len()).unwrap() << 4);
        let words = header.to_be_bytes();
        let mut group = vec![words[1], words[0], words[3], words[2]];
        for _ in 0..3 {
            group.extend_from_slice(&1u32.to_le_bytes());
        }
        group.extend_from_slice(bytes);
        if !bytes.len().is_multiple_of(2) {
            group.push(0);
        }
        group
    }

    #[test]
    fn stored_block_crosses_frames_and_starts_a_new_reset_group() {
        let data = vec![b'A'; 2 * FRAME_SIZE];
        let mut encoded = stored_group(&data);
        encoded.extend(stored_group(b"end"));
        let mut lzx = SequentialLzx::new(
            encoded.as_slice(),
            0..encoded.len() as u64,
            15,
            2 * LZX_FRAME_SIZE,
        )
        .unwrap();
        assert_eq!(
            lzx.next_frame(FRAME_SIZE, 65_536).unwrap(),
            data[..FRAME_SIZE]
        );
        assert_eq!(
            lzx.next_frame(FRAME_SIZE, 65_536).unwrap(),
            data[FRAME_SIZE..]
        );
        assert_eq!(lzx.next_frame(3, 65_536).unwrap(), b"end");
    }

    #[test]
    fn read_is_limited_to_content_extent_and_frame_budget() {
        let encoded = stored_group(b"abc");
        let make =
            |end| SequentialLzx::new(encoded.as_slice(), 0..end, 15, LZX_FRAME_SIZE).unwrap();
        assert_eq!(make(17).next_frame(3, 64), Err(DecodeError::Truncated));
        assert_eq!(
            make(20).next_frame(3, 17),
            Err(DecodeError::FrameInputLimit)
        );

        struct ObservedInput<'a> {
            bytes: &'a [u8],
            furthest_read: Cell<u64>,
        }
        impl ArchiveInput for ObservedInput<'_> {
            fn len(&self) -> u64 {
                self.bytes.len() as u64
            }
            fn read_exact_at(&self, offset: u64, length: usize) -> Result<Vec<u8>, ()> {
                let end = offset.checked_add(length as u64).ok_or(())?;
                self.furthest_read.set(self.furthest_read.get().max(end));
                self.bytes.read_exact_at(offset, length)
            }
        }
        let observed = ObservedInput {
            bytes: &encoded,
            furthest_read: Cell::new(0),
        };
        let mut decoder =
            SequentialLzx::new(&observed, 0..encoded.len() as u64, 15, LZX_FRAME_SIZE).unwrap();
        assert_eq!(decoder.next_frame(3, 17), Err(DecodeError::FrameInputLimit));
        assert!(observed.furthest_read.get() <= 17);
    }

    #[test]
    fn e8_reversal_uses_absolute_frame_offset() {
        let mut frame = [0; 32];
        frame[1] = 0xe8;
        frame[2..6].copy_from_slice(&33_000i32.to_le_bytes());
        reverse_e8(&mut frame, LZX_FRAME_SIZE, 65_536);
        assert_eq!(i32::from_le_bytes(frame[2..6].try_into().unwrap()), 231);
    }
}
