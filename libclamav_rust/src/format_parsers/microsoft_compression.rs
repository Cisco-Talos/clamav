// Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
// SPDX-License-Identifier: GPL-2.0-only

//! Bounded, container-neutral Microsoft compression decoders.
//!
//! The decoders in this module retain only the state required by their wire
//! formats. They know nothing about CAB records, scanner layers, metadata, or
//! child objects, so the same state machines can serve multiple archive
//! formats.
//!
//! ## References and lifecycle
//!
//! - [MSZIP](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-mci/27f0a9bf-9567-4e40-ad66-6ae9ab9d2786)
//! - [LZX](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-patch/cc78752a-b4af-4eee-88cb-01f4d8a4c2bf)
//!
//! One decoder instance represents one logical compressed stream. Callers feed
//! blocks in order, route each returned block immediately, and reset or discard
//! the decoder at a stream boundary. Output is limited to the 32-KiB CAB block
//! maximum before allocation. Stored and MSZIP output lengths are observed from
//! the data rather than trusted from a container header. LZX requires the
//! caller-supplied chunk length as part of its framing; Quantum likewise uses
//! the requested frame length as part of its arithmetic-code contract. Callers
//! must therefore validate folder extents against container member ranges.
//!
//! The Quantum decoder is an original safe-Rust implementation based on
//! [Matthew Russotto's independently published format notes][quantum-notes]
//! and arithmetic decoder description. It does not derive from libmspack,
//! Wine, or another copyleft implementation.
//!
//! [quantum-notes]: https://web.archive.org/web/20110121180357/http://www.russotto.net/quantumcomp.html

#![forbid(unsafe_code)]

use flate2::{Decompress, FlushDecompress, Status};
use lzxd::{Lzxd, WindowSize};

/// Maximum uncompressed output of one LZX frame.
///
/// CAB calls these CFDATA blocks; CHM `ResetTable`s use the same 32-KiB LZX
/// frame unit. The container-neutral name keeps the decoder lifecycle reusable.
pub(crate) const LZX_FRAME_SIZE: usize = 32 * 1024;

/// Maximum uncompressed size of one CAB compression block.
pub(crate) const CAB_BLOCK_SIZE: usize = LZX_FRAME_SIZE;

/// A bounded decompression failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum DecodeError {
    InvalidMszipSignature,
    MszipTrailingData { consumed: usize, available: usize },
    InvalidLzxWindow(u8),
    InvalidQuantumWindow(u8),
    InvalidQuantumLevel(u8),
    OutputSize { expected: usize, actual: usize },
    Deflate(String),
    Lzx(String),
    Quantum(&'static str),
}

impl DecodeError {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::InvalidMszipSignature => "mszip_missing_ck",
            Self::MszipTrailingData { .. } => "mszip_trailing_data",
            Self::InvalidLzxWindow(_) => "lzx_invalid_window",
            Self::InvalidQuantumWindow(_) => "quantum_invalid_window",
            Self::InvalidQuantumLevel(_) => "quantum_invalid_level",
            Self::OutputSize { .. } => "decompressed_size_mismatch",
            Self::Deflate(_) => "mszip_decode_failed",
            Self::Lzx(_) => "lzx_decode_failed",
            Self::Quantum(reason) => reason,
        }
    }
}

const QUANTUM_POSITION_BASE: [u32; 42] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1_024, 1_536,
    2_048, 3_072, 4_096, 6_144, 8_192, 12_288, 16_384, 24_576, 32_768, 49_152, 65_536, 98_304,
    131_072, 196_608, 262_144, 393_216, 524_288, 786_432, 1_048_576, 1_572_864,
];
const QUANTUM_POSITION_EXTRA_BITS: [u8; 42] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 17, 17, 18, 18, 19, 19,
];
const QUANTUM_LENGTH_BASE: [u16; 27] = [
    0, 1, 2, 3, 4, 5, 6, 8, 10, 12, 14, 18, 22, 26, 30, 38, 46, 54, 62, 78, 94, 110, 126, 158, 190,
    222, 254,
];
const QUANTUM_LENGTH_EXTRA_BITS: [u8; 27] = [
    0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const QUANTUM_POSITION_SLOT_COUNTS: [usize; 12] = [20, 22, 24, 26, 28, 30, 32, 34, 36, 38, 40, 42];

#[derive(Clone, Debug)]
struct QuantumModelEntry {
    symbol: u16,
    cumulative: u16,
}

#[derive(Clone, Debug)]
struct QuantumModel {
    entries: Vec<QuantumModelEntry>,
    time_to_reorder: u16,
}

impl QuantumModel {
    fn new(symbol_count: usize, first_symbol: u16) -> Self {
        let mut entries = Vec::with_capacity(symbol_count + 1);
        for index in 0..symbol_count {
            entries.push(QuantumModelEntry {
                symbol: first_symbol + u16::try_from(index).expect("bounded Quantum model"),
                cumulative: u16::try_from(symbol_count - index).expect("bounded Quantum model"),
            });
        }
        entries.push(QuantumModelEntry {
            symbol: 0,
            cumulative: 0,
        });
        Self {
            entries,
            time_to_reorder: 4,
        }
    }

    fn decode(&mut self, decoder: &mut QuantumArithmeticDecoder<'_>) -> Result<u16, DecodeError> {
        let total = u32::from(self.entries[0].cumulative);
        let scaled = decoder.scaled_frequency(total)?;
        let selected = self
            .entries
            .windows(2)
            .position(|pair| u32::from(pair[1].cumulative) <= scaled)
            .ok_or(DecodeError::Quantum("model_frequency_out_of_range"))?;
        let upper = u32::from(self.entries[selected].cumulative);
        let lower = u32::from(self.entries[selected + 1].cumulative);
        decoder.consume(upper, lower, total)?;
        let symbol = self.entries[selected].symbol;
        self.update(selected);
        Ok(symbol)
    }

    fn update(&mut self, selected: usize) {
        for entry in &mut self.entries[..=selected] {
            entry.cumulative += 8;
        }
        if self.entries[0].cumulative <= 3_800 {
            return;
        }
        self.time_to_reorder -= 1;
        if self.time_to_reorder == 0 {
            self.reorder();
        } else {
            self.rescale_cumulative();
        }
    }

    fn rescale_cumulative(&mut self) {
        let symbol_count = self.entries.len() - 1;
        for index in (0..symbol_count).rev() {
            self.entries[index].cumulative /= 2;
            if self.entries[index].cumulative <= self.entries[index + 1].cumulative {
                self.entries[index].cumulative = self.entries[index + 1].cumulative + 1;
            }
        }
    }

    fn reorder(&mut self) {
        let symbol_count = self.entries.len() - 1;
        for index in 0..symbol_count {
            self.entries[index].cumulative =
                (self.entries[index].cumulative - self.entries[index + 1].cumulative).div_ceil(2);
        }
        for index in 0..symbol_count {
            for candidate in index + 1..symbol_count {
                if self.entries[candidate].cumulative > self.entries[index].cumulative {
                    self.entries.swap(index, candidate);
                }
            }
        }
        let mut cumulative = 0u16;
        self.entries[symbol_count].cumulative = 0;
        for index in (0..symbol_count).rev() {
            cumulative += self.entries[index].cumulative;
            self.entries[index].cumulative = cumulative;
        }
        self.time_to_reorder = 50;
    }
}

struct QuantumBitReader<'a> {
    bytes: &'a [u8],
    next_byte: usize,
    word: u16,
    bits_remaining: u8,
}

impl<'a> QuantumBitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            next_byte: 0,
            word: 0,
            bits_remaining: 0,
        }
    }

    fn bit(&mut self) -> Result<u32, DecodeError> {
        if self.bits_remaining == 0 {
            let first = self.read_byte()?;
            let second = self.read_byte()?;
            self.word = u16::from_be_bytes([first, second]);
            self.bits_remaining = 16;
        }
        let bit = u32::from(self.word >> 15);
        self.word <<= 1;
        self.bits_remaining -= 1;
        Ok(bit)
    }

    fn read_byte(&mut self) -> Result<u8, DecodeError> {
        let virtual_end = self
            .bytes
            .len()
            .checked_add(2)
            .ok_or(DecodeError::Quantum("bitstream_offset_overflow"))?;
        if self.next_byte >= virtual_end {
            return Err(DecodeError::Quantum("truncated_bitstream"));
        }
        let byte = self.bytes.get(self.next_byte).copied().unwrap_or(0);
        self.next_byte = self
            .next_byte
            .checked_add(1)
            .ok_or(DecodeError::Quantum("bitstream_offset_overflow"))?;
        Ok(byte)
    }
}

struct QuantumArithmeticDecoder<'a> {
    bits: QuantumBitReader<'a>,
    low: u32,
    high: u32,
    code: u32,
}

impl<'a> QuantumArithmeticDecoder<'a> {
    fn new(bytes: &'a [u8]) -> Result<Self, DecodeError> {
        let mut bits = QuantumBitReader::new(bytes);
        let mut code = 0u32;
        for _ in 0..16 {
            code = (code << 1) | bits.bit()?;
        }
        Ok(Self {
            bits,
            low: 0,
            high: 0xffff,
            code,
        })
    }

    fn scaled_frequency(&self, total: u32) -> Result<u32, DecodeError> {
        if total == 0 {
            return Err(DecodeError::Quantum("zero_model_frequency"));
        }
        let range = self
            .high
            .checked_sub(self.low)
            .and_then(|value| value.checked_add(1))
            .ok_or(DecodeError::Quantum("invalid_arithmetic_state"))?;
        let code_offset = self
            .code
            .checked_sub(self.low)
            .and_then(|value| value.checked_add(1))
            .ok_or(DecodeError::Quantum("invalid_arithmetic_state"))?;
        let numerator = code_offset
            .checked_mul(total)
            .and_then(|value| value.checked_sub(1))
            .ok_or(DecodeError::Quantum("arithmetic_overflow"))?;
        Ok(numerator / range)
    }

    fn consume(&mut self, upper: u32, lower: u32, total: u32) -> Result<(), DecodeError> {
        if lower >= upper || upper > total {
            return Err(DecodeError::Quantum("invalid_model_interval"));
        }
        let range = self
            .high
            .checked_sub(self.low)
            .and_then(|value| value.checked_add(1))
            .ok_or(DecodeError::Quantum("invalid_arithmetic_state"))?;
        let upper_delta = upper
            .checked_mul(range)
            .map(|value| value / total)
            .and_then(|value| value.checked_sub(1))
            .ok_or(DecodeError::Quantum("arithmetic_overflow"))?;
        let lower_delta = lower
            .checked_mul(range)
            .map(|value| value / total)
            .ok_or(DecodeError::Quantum("arithmetic_overflow"))?;
        self.high = self
            .low
            .checked_add(upper_delta)
            .ok_or(DecodeError::Quantum("arithmetic_overflow"))?;
        self.low = self
            .low
            .checked_add(lower_delta)
            .ok_or(DecodeError::Quantum("arithmetic_overflow"))?;
        loop {
            if (self.low & 0x8000) == (self.high & 0x8000) {
                // Equal high bits are shifted out below.
            } else if self.low & 0x4000 != 0 && self.high & 0x4000 == 0 {
                self.code ^= 0x4000;
                self.low &= 0x3fff;
                self.high |= 0x4000;
            } else {
                break;
            }
            self.low = (self.low << 1) & 0xffff;
            self.high = ((self.high << 1) | 1) & 0xffff;
            self.code = ((self.code << 1) & 0xffff) | self.bits.bit()?;
        }
        Ok(())
    }

    fn direct_bits(&mut self, count: u8) -> Result<u32, DecodeError> {
        let mut value = 0u32;
        for _ in 0..count {
            value = (value << 1) | self.bits.bit()?;
        }
        Ok(value)
    }
}

/// Stateful Quantum decoder for one CAB folder stream.
pub(crate) struct QuantumDecoder {
    selector: QuantumModel,
    literals: [QuantumModel; 4],
    match3_positions: QuantumModel,
    match4_positions: QuantumModel,
    match_positions: QuantumModel,
    match_lengths: QuantumModel,
    window: Vec<u8>,
    window_position: usize,
}

impl QuantumDecoder {
    pub(crate) fn new(window_bits: u8, level: u8) -> Result<Self, DecodeError> {
        if !(10..=21).contains(&window_bits) {
            return Err(DecodeError::InvalidQuantumWindow(window_bits));
        }
        if !(1..=7).contains(&level) {
            return Err(DecodeError::InvalidQuantumLevel(level));
        }
        let position_slots = QUANTUM_POSITION_SLOT_COUNTS[usize::from(window_bits - 10)];
        Ok(Self {
            selector: QuantumModel::new(7, 0),
            literals: [
                QuantumModel::new(64, 0),
                QuantumModel::new(64, 64),
                QuantumModel::new(64, 128),
                QuantumModel::new(64, 192),
            ],
            match3_positions: QuantumModel::new(position_slots.min(24), 0),
            match4_positions: QuantumModel::new(position_slots.min(36), 0),
            match_positions: QuantumModel::new(position_slots, 0),
            match_lengths: QuantumModel::new(27, 0),
            window: vec![0; 1usize << window_bits],
            window_position: 0,
        })
    }

    pub(crate) fn decode_next(
        &mut self,
        input: &[u8],
        expected: usize,
    ) -> Result<Vec<u8>, DecodeError> {
        // Quantum arithmetic frames do not carry an independent end symbol.
        // The requested length is part of the decode contract, not a trusted
        // capacity hint. The CAB adapter checks the resulting folder extent
        // against the member ranges and reports missing output as incomplete.
        if expected > LZX_FRAME_SIZE {
            return Err(DecodeError::OutputSize {
                expected: LZX_FRAME_SIZE,
                actual: expected,
            });
        }
        if expected == 0 {
            return Ok(Vec::new());
        }
        let mut arithmetic = QuantumArithmeticDecoder::new(input)?;
        let mut output = Vec::with_capacity(expected);
        while output.len() < expected {
            let selector = self.selector.decode(&mut arithmetic)?;
            match selector {
                0..=3 => {
                    let literal = self.literals[usize::from(selector)]
                        .decode(&mut arithmetic)
                        .and_then(|symbol| {
                            u8::try_from(symbol)
                                .map_err(|_| DecodeError::Quantum("literal_out_of_range"))
                        })?;
                    self.emit_byte(literal, &mut output);
                }
                4 => {
                    let offset =
                        decode_quantum_position(&mut self.match3_positions, &mut arithmetic)?;
                    self.emit_match(offset, 3, expected, &mut output)?;
                }
                5 => {
                    let offset =
                        decode_quantum_position(&mut self.match4_positions, &mut arithmetic)?;
                    self.emit_match(offset, 4, expected, &mut output)?;
                }
                6 => {
                    let length_slot = usize::from(self.match_lengths.decode(&mut arithmetic)?);
                    let length = usize::from(QUANTUM_LENGTH_BASE[length_slot])
                        + usize::try_from(
                            arithmetic.direct_bits(QUANTUM_LENGTH_EXTRA_BITS[length_slot])?,
                        )
                        .map_err(|_| DecodeError::Quantum("match_length_out_of_range"))?
                        + 5;
                    let offset =
                        decode_quantum_position(&mut self.match_positions, &mut arithmetic)?;
                    self.emit_match(offset, length, expected, &mut output)?;
                }
                _ => return Err(DecodeError::Quantum("selector_out_of_range")),
            }
        }
        Ok(output)
    }

    fn emit_match(
        &mut self,
        offset: usize,
        length: usize,
        expected: usize,
        output: &mut Vec<u8>,
    ) -> Result<(), DecodeError> {
        if offset == 0 || offset > self.window.len() {
            return Err(DecodeError::Quantum("match_offset_out_of_range"));
        }
        if output
            .len()
            .checked_add(length)
            .is_none_or(|end| end > expected)
        {
            return Err(DecodeError::Quantum("match_crosses_frame"));
        }
        for _ in 0..length {
            let source = (self.window_position + self.window.len() - offset) % self.window.len();
            self.emit_byte(self.window[source], output);
        }
        Ok(())
    }

    fn emit_byte(&mut self, byte: u8, output: &mut Vec<u8>) {
        output.push(byte);
        self.window[self.window_position] = byte;
        self.window_position = (self.window_position + 1) % self.window.len();
    }

    #[allow(dead_code, reason = "the reset lifecycle is reserved for CHM reuse")]
    pub(crate) fn reset(&mut self, window_bits: u8, level: u8) -> Result<(), DecodeError> {
        *self = Self::new(window_bits, level)?;
        Ok(())
    }
}

fn decode_quantum_position(
    model: &mut QuantumModel,
    arithmetic: &mut QuantumArithmeticDecoder<'_>,
) -> Result<usize, DecodeError> {
    let slot = usize::from(model.decode(arithmetic)?);
    let extra = arithmetic.direct_bits(QUANTUM_POSITION_EXTRA_BITS[slot])?;
    usize::try_from(QUANTUM_POSITION_BASE[slot] + extra + 1)
        .map_err(|_| DecodeError::Quantum("match_offset_out_of_range"))
}

/// Copy one stored block without trusting the container's output-size field.
pub(crate) fn decode_stored(input: &[u8]) -> Result<Vec<u8>, DecodeError> {
    if input.len() > CAB_BLOCK_SIZE {
        return Err(DecodeError::OutputSize {
            expected: CAB_BLOCK_SIZE,
            actual: input.len(),
        });
    }
    Ok(input.to_vec())
}

/// Stateful MSZIP decoder with the preceding 32-KiB output dictionary.
#[derive(Default)]
pub(crate) struct MszipDecoder {
    history: Vec<u8>,
}

impl MszipDecoder {
    pub(crate) fn decode_next(&mut self, input: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let (output, failure) = self.decode_next_recovering(input)?;
        match failure {
            Some(error) => Err(error),
            None => Ok(output),
        }
    }

    /// Preserve an observed output prefix when the deflate stream ends badly.
    /// The caller must stop this folder and mark its scan incomplete.
    pub(crate) fn decode_next_recovering(
        &mut self,
        input: &[u8],
    ) -> Result<(Vec<u8>, Option<DecodeError>), DecodeError> {
        if !input.starts_with(b"CK") {
            return Err(DecodeError::InvalidMszipSignature);
        }
        let mut decoder = Decompress::new(false);
        if !self.history.is_empty() {
            decoder
                .set_dictionary(&self.history)
                .map_err(|error| DecodeError::Deflate(error.to_string()))?;
        }
        // Reserve one byte beyond the CAB block maximum so a compressed stream
        // cannot use an understated container size to hide an oversized block.
        // `decompress_vec` does not expose bytes already written when zlib
        // reports an error. Use an initialized bounded slice so malformed
        // streams can still yield their safe, observed output prefix.
        let mut output = vec![0; CAB_BLOCK_SIZE + 1];
        let status = decoder.decompress(&input[2..], &mut output, FlushDecompress::Finish);
        let produced = usize::try_from(decoder.total_out()).unwrap_or(usize::MAX);
        if produced > output.len() {
            return Err(DecodeError::OutputSize {
                expected: CAB_BLOCK_SIZE,
                actual: produced,
            });
        }
        output.truncate(produced);
        if output.len() > CAB_BLOCK_SIZE {
            output.truncate(CAB_BLOCK_SIZE);
            return Ok((
                output,
                Some(DecodeError::OutputSize {
                    expected: CAB_BLOCK_SIZE,
                    actual: produced,
                }),
            ));
        }
        let compressed_len = input.len() - 2;
        let consumed = usize::try_from(decoder.total_in()).unwrap_or(usize::MAX);
        let failure = match status {
            Err(error) => Some(DecodeError::Deflate(error.to_string())),
            Ok(Status::StreamEnd) if consumed == compressed_len => None,
            Ok(Status::StreamEnd) => Some(DecodeError::MszipTrailingData {
                consumed,
                available: compressed_len,
            }),
            Ok(_) => Some(DecodeError::OutputSize {
                expected: CAB_BLOCK_SIZE,
                actual: output.len(),
            }),
        };
        if output.is_empty() {
            if let Some(error) = failure.as_ref() {
                return Err(error.clone());
            }
        }
        if failure.is_none() {
            self.history.extend_from_slice(&output);
            if self.history.len() > CAB_BLOCK_SIZE {
                let discard = self.history.len() - CAB_BLOCK_SIZE;
                self.history.drain(..discard);
            }
        }
        Ok((output, failure))
    }

    #[allow(dead_code, reason = "the reset lifecycle is reserved for CHM reuse")]
    pub(crate) fn reset(&mut self) {
        self.history.clear();
    }
}

/// Stateful LZX decoder. One instance represents one folder stream.
pub(crate) struct LzxDecoder {
    decoder: Lzxd,
}

impl LzxDecoder {
    pub(crate) fn new(window_bits: u8) -> Result<Self, DecodeError> {
        let window = match window_bits {
            15 => WindowSize::KB32,
            16 => WindowSize::KB64,
            17 => WindowSize::KB128,
            18 => WindowSize::KB256,
            19 => WindowSize::KB512,
            20 => WindowSize::MB1,
            21 => WindowSize::MB2,
            22 => WindowSize::MB4,
            23 => WindowSize::MB8,
            24 => WindowSize::MB16,
            25 => WindowSize::MB32,
            other => return Err(DecodeError::InvalidLzxWindow(other)),
        };
        Ok(Self {
            decoder: Lzxd::new(window),
        })
    }

    pub(crate) fn decode_next(
        &mut self,
        input: &[u8],
        expected: usize,
    ) -> Result<Vec<u8>, DecodeError> {
        // Unlike deflate, an LZX chunk has no independently observable end
        // marker. Its output length is a required decode parameter, not an
        // allocation hint. The CAB adapter cross-checks folder/member extents.
        if expected > CAB_BLOCK_SIZE {
            return Err(DecodeError::OutputSize {
                expected: CAB_BLOCK_SIZE,
                actual: expected,
            });
        }
        self.decoder
            .decompress_next(input, expected)
            .map(<[u8]>::to_vec)
            .map_err(|error| DecodeError::Lzx(error.to_string()))
    }

    #[allow(dead_code, reason = "the reset lifecycle is reserved for CHM reuse")]
    pub(crate) fn reset(&mut self) {
        self.decoder.reset();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compress, Compression, FlushCompress};

    fn mszip_block(input: &[u8], dictionary: &[u8]) -> Vec<u8> {
        let mut compressor = Compress::new(Compression::fast(), false);
        if !dictionary.is_empty() {
            compressor.set_dictionary(dictionary).unwrap();
        }
        let mut compressed = Vec::with_capacity(input.len().saturating_add(64));
        compressor
            .compress_vec(input, &mut compressed, FlushCompress::Finish)
            .unwrap();
        let mut block = b"CK".to_vec();
        block.extend_from_slice(&compressed);
        block
    }

    #[test]
    fn stored_uses_observed_length() {
        assert_eq!(decode_stored(b"cab").unwrap(), b"cab");
    }

    #[test]
    fn quantum_bit_reader_allows_only_the_format_zero_overread() {
        let mut reader = QuantumBitReader::new(&[]);
        for _ in 0..16 {
            assert_eq!(reader.bit().unwrap(), 0);
        }
        assert_eq!(
            reader.bit(),
            Err(DecodeError::Quantum("truncated_bitstream"))
        );
    }

    #[test]
    fn quantum_matches_can_reference_the_zero_initialized_window() {
        let mut decoder = QuantumDecoder::new(10, 1).unwrap();
        let mut output = Vec::new();
        decoder.emit_match(1024, 3, 3, &mut output).unwrap();
        assert_eq!(output, vec![0; 3]);
    }

    #[test]
    fn empty_quantum_frame_does_not_require_an_arithmetic_header() {
        assert_eq!(
            QuantumDecoder::new(10, 1).unwrap().decode_next(&[], 0),
            Ok(Vec::new())
        );
    }

    #[test]
    fn malformed_quantum_inputs_return_errors_without_panicking() {
        for length in 0..64 {
            for seed in 0..16u8 {
                let input = (0..length)
                    .map(|index| {
                        u8::try_from(index)
                            .unwrap()
                            .wrapping_mul(37)
                            .wrapping_add(seed)
                    })
                    .collect::<Vec<_>>();
                let _ = QuantumDecoder::new(10, 1).unwrap().decode_next(&input, 256);
            }
        }
    }

    #[test]
    fn mszip_requires_ck_signature() {
        let error = MszipDecoder::default().decode_next(b"not-mszip");
        assert_eq!(error, Err(DecodeError::InvalidMszipSignature));
    }

    #[test]
    fn mszip_carries_the_previous_block_dictionary() {
        let first = vec![b'a'; CAB_BLOCK_SIZE];
        let second = [vec![b'a'; 4096], b"cab dictionary".to_vec()].concat();
        let first_block = mszip_block(&first, &[]);
        let second_block = mszip_block(&second, &first);
        let mut decoder = MszipDecoder::default();
        assert_eq!(decoder.decode_next(&first_block).unwrap(), first);
        assert_eq!(decoder.decode_next(&second_block).unwrap(), second);
    }

    #[test]
    fn mszip_retains_rolling_history_across_a_short_block() {
        let first = (0..CAB_BLOCK_SIZE)
            .map(|index| u8::try_from(index % 251).unwrap())
            .collect::<Vec<_>>();
        let second = b"short intermediate block".to_vec();
        let mut dictionary = first.clone();
        dictionary.extend_from_slice(&second);
        let discard = dictionary.len() - CAB_BLOCK_SIZE;
        dictionary.drain(..discard);
        let third = dictionary[..4096].to_vec();

        let first_block = mszip_block(&first, &[]);
        let second_block = mszip_block(&second, &first);
        let third_block = mszip_block(&third, &dictionary);
        let mut decoder = MszipDecoder::default();
        assert_eq!(decoder.decode_next(&first_block).unwrap(), first);
        assert_eq!(decoder.decode_next(&second_block).unwrap(), second);
        assert_eq!(decoder.decode_next(&third_block).unwrap(), third);
    }

    #[test]
    fn stored_rejects_oversized_blocks_before_allocation() {
        let oversized = CAB_BLOCK_SIZE + 1;
        assert!(matches!(
            decode_stored(&vec![0; oversized]),
            Err(DecodeError::OutputSize { .. })
        ));
    }

    #[test]
    fn mszip_rejects_observed_output_over_the_block_limit() {
        let input = vec![b'a'; CAB_BLOCK_SIZE + 1];
        let encoded = mszip_block(&input, &[]);
        assert!(matches!(
            MszipDecoder::default().decode_next(&encoded),
            Err(DecodeError::OutputSize { .. })
        ));
        let (prefix, failure) = MszipDecoder::default()
            .decode_next_recovering(&encoded)
            .expect("observed output remains available for a partial scan");
        assert_eq!(prefix.len(), CAB_BLOCK_SIZE);
        assert_eq!(prefix, input[..CAB_BLOCK_SIZE]);
        assert!(matches!(failure, Some(DecodeError::OutputSize { .. })));
    }

    #[test]
    fn mszip_rejects_bytes_after_the_deflate_stream() {
        let mut encoded = mszip_block(b"payload", &[]);
        encoded.extend_from_slice(b"hidden suffix");

        assert!(matches!(
            MszipDecoder::default().decode_next(&encoded),
            Err(DecodeError::MszipTrailingData {
                consumed,
                available
            }) if consumed < available
        ));
    }

    #[test]
    fn lzx_rejects_out_of_range_window() {
        assert!(matches!(
            LzxDecoder::new(14),
            Err(DecodeError::InvalidLzxWindow(14))
        ));
    }

    #[test]
    fn lzx_reset_restarts_folder_state() {
        let encoded = [
            0x00, 0x30, 0x30, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00,
            0x00, 0x00, b'a', b'b', b'c', 0x00,
        ];
        let mut decoder = LzxDecoder::new(15).unwrap();
        assert_eq!(decoder.decode_next(&encoded, 3).unwrap(), b"abc");
        decoder.reset();
        assert_eq!(decoder.decode_next(&encoded, 3).unwrap(), b"abc");
    }
}
