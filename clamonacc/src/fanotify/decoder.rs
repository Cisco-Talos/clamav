//! Pure native-endian Linux ABI decoder. No casts, alignment assumptions or fd
//! adoption: synthetic bytes can never cause a descriptor to be closed.
use crate::error::ClamonaccError;
use std::{ffi::OsString, io, os::unix::ffi::OsStringExt};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fid {
    pub fsid: [i32; 2],
    pub handle_type: i32,
    pub handle: Vec<u8>,
    pub name: Option<OsString>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Info {
    Fid { kind: u8, fid: Fid },
    Unknown { kind: u8, bytes: Vec<u8> },
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedEvent {
    pub mask: u64,
    /// Raw ABI value only. `fanotify::Event::fd` owns the real descriptor.
    pub fd: i32,
    pub pid: i32,
    pub info: Vec<Info>,
}
pub(super) fn invalid(offset: usize, reason: &str) -> ClamonaccError {
    ClamonaccError::Io {
        context: format!("decoding fanotify at offset {offset}"),
        source: io::Error::new(io::ErrorKind::InvalidData, reason.to_owned()),
    }
}
// Callers establish the full fixed-size header/record before these reads.
pub(super) fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_ne_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}
fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_ne_bytes([b[i], b[i + 1]])
}
/// Metadata frame boundaries are useful even when an info record is malformed:
/// the syscall boundary must close descriptors in *all* frames on decode error.
pub(super) fn frame(b: &[u8], offset: usize) -> Result<&[u8], ClamonaccError> {
    if b.len() < 24 {
        return Err(invalid(offset, "truncated metadata"));
    }
    let len = u32_at(b, 0) as usize;
    if len < 24 || len > b.len() {
        return Err(invalid(offset, "invalid event_len"));
    }
    Ok(&b[..len])
}
pub fn decode(mut bytes: &[u8]) -> Result<Vec<DecodedEvent>, ClamonaccError> {
    let mut events = Vec::new();
    let mut offset = 0;
    while !bytes.is_empty() {
        let b = frame(bytes, offset)?;
        if b[4] != 3 {
            return Err(invalid(
                offset + 4,
                "unsupported metadata version (expected 3)",
            ));
        }
        let meta_len = u16_at(b, 6) as usize;
        if meta_len < 24 || meta_len > b.len() {
            return Err(invalid(offset + 6, "invalid metadata_len"));
        }
        let mut info = Vec::new();
        let mut at = meta_len;
        while at < b.len() {
            let tail = &b[at..];
            if tail.len() < 4 {
                return Err(invalid(offset + at, "truncated info header"));
            }
            let len = u16_at(tail, 2) as usize;
            if len < 4 || len > tail.len() {
                return Err(invalid(offset + at, "invalid info length"));
            }
            let record = &tail[..len];
            let kind = record[0];
            info.push(match kind {
                1 | 2 | 3 | 10 | 12 => {
                    // info_header(4), fsid(8), file_handle header(8).
                    if len < 20 {
                        return Err(invalid(offset + at, "truncated file handle header"));
                    }
                    let size = u32_at(record, 12) as usize;
                    let end = 20usize
                        .checked_add(size)
                        .filter(|end| *end <= len)
                        .ok_or_else(|| {
                            invalid(offset + at + 12, "handle_bytes exceeds info record")
                        })?;
                    let name = if matches!(kind, 2 | 10 | 12) {
                        let n = record[end..]
                            .iter()
                            .position(|x| *x == 0)
                            .ok_or_else(|| invalid(offset + at + end, "unterminated DFID_NAME"))?;
                        Some(OsString::from_vec(record[end..end + n].to_vec()))
                    } else {
                        None
                    };
                    Info::Fid {
                        kind,
                        fid: Fid {
                            fsid: [u32_at(record, 4) as i32, u32_at(record, 8) as i32],
                            handle_type: u32_at(record, 16) as i32,
                            handle: record[20..end].to_vec(),
                            name,
                        },
                    }
                }
                _ => Info::Unknown {
                    kind,
                    bytes: record[4..].to_vec(),
                },
            });
            // Linux includes 4-byte padding in hdr.len. Do not round again or
            // assume either 8-byte alignment or a fixed-size opaque handle.
            at += len;
        }
        events.push(DecodedEvent {
            mask: u64::from_ne_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
            fd: u32_at(b, 16) as i32,
            pid: u32_at(b, 20) as i32,
            info,
        });
        offset += b.len();
        bytes = &bytes[b.len()..];
    }
    Ok(events)
}
