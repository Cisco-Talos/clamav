//! Request framing. An error after a write requires the caller to discard the
//! connection: a partial INSTREAM cannot be resynchronized safely.
use super::rights;
use crate::error::ClamonaccError;
use std::{
    io,
    os::{fd::BorrowedFd, unix::ffi::OsStrExt},
    path::Path,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};

pub enum Command<'a> {
    Ping,
    Version,
    /// Each nonempty slice becomes one frame. An empty list is an empty stream.
    Instream {
        chunks: &'a [&'a [u8]],
    },
    Fildes {
        fd: BorrowedFd<'a>,
    },
    ContScan {
        path: &'a Path,
    },
    MultiScan {
        path: &'a Path,
    },
    AllMatchScan {
        path: &'a Path,
    },
}
fn invalid(option: &str, reason: &str) -> ClamonaccError {
    ClamonaccError::Config {
        option: option.into(),
        value: String::new(),
        reason: reason.into(),
    }
}
fn io_error(context: &str, source: io::Error) -> ClamonaccError {
    ClamonaccError::Io {
        context: context.into(),
        source,
    }
}
async fn write(stream: &mut UnixStream, bytes: &[u8]) -> Result<(), ClamonaccError> {
    stream
        .write_all(bytes)
        .await
        .map_err(|e| io_error("writing clamd request", e))
}
fn scan_send(source: ClamonaccError, read_reply: bool) -> ClamonaccError {
    ClamonaccError::ScanSend {
        read_reply,
        source: Box::new(source),
    }
}
pub async fn send_command(
    stream: &mut UnixStream,
    command: Command<'_>,
) -> Result<(), ClamonaccError> {
    let (verb, path) = match command {
        Command::Ping => return write(stream, b"zPING\0").await,
        Command::Version => return write(stream, b"zVERSION\0").await,
        Command::Fildes { fd } => {
            write(stream, b"zFILDES\0")
                .await
                .map_err(|e| scan_send(e, false))?;
            return rights::send_fd(stream, fd)
                .await
                .map_err(|e| scan_send(e, false));
        }
        Command::Instream { chunks } => {
            // Validate before sending anything: a zero frame ends the request.
            for chunk in chunks {
                if chunk.is_empty() || chunk.len() > u32::MAX as usize {
                    return Err(invalid("INSTREAM chunk", "expected 1..=u32::MAX bytes"));
                }
            }
            write(stream, b"zINSTREAM\0")
                .await
                .map_err(|e| scan_send(e, false))?;
            for chunk in chunks {
                write(stream, &(chunk.len() as u32).to_be_bytes())
                    .await
                    .map_err(|e| scan_send(e, false))?;
                write(stream, chunk).await.map_err(|e| scan_send(e, true))?;
            }
            return write(stream, &[0; 4]).await.map_err(|e| scan_send(e, true));
        }
        Command::ContScan { path } => (b"zCONTSCAN ".as_slice(), path),
        Command::MultiScan { path } => (b"zMULTISCAN ".as_slice(), path),
        Command::AllMatchScan { path } => (b"zALLMATCHSCAN ".as_slice(), path),
    };
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.contains(&0) {
        return Err(invalid("scan path", "empty path or embedded NUL"));
    }
    let mut frame = Vec::with_capacity(verb.len() + bytes.len() + 1);
    frame.extend_from_slice(verb);
    frame.extend_from_slice(bytes);
    frame.push(0);
    write(stream, &frame).await.map_err(|e| scan_send(e, false))
}
/// Send exactly the stat-sized payload. The worker supplies the already-open
/// file and metadata, avoiding reopening a pathname here. Bytes appended after
/// stat are not sent; shrinkage is a loud UnexpectedEof, never a truncated scan.
/// Ordinary files retain C's one size header followed by bounded read chunks.
/// Above u32::MAX, split into valid frames instead of truncating C's u32 header.
pub async fn send_instream<R: AsyncRead + Unpin>(
    stream: &mut UnixStream,
    reader: &mut R,
    size: u64,
    maxstream: u64,
) -> Result<(), ClamonaccError> {
    if size > maxstream {
        return Err(invalid(
            "StreamMaxLength",
            &format!("stat size {size} exceeds limit {maxstream}"),
        ));
    }
    write(stream, b"zINSTREAM\0").await?;
    let mut remaining = size;
    let mut buf = [0u8; 8192];
    while remaining > 0 {
        let frame = remaining.min(u32::MAX as u64) as u32;
        write(stream, &frame.to_be_bytes()).await?;
        let mut pending = frame as usize;
        while pending > 0 {
            let want = pending.min(buf.len());
            let n = match reader.read(&mut buf[..want]).await {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                result => result.map_err(|e| io_error("reading stat-sized clamd INSTREAM", e))?,
            };
            if n == 0 {
                return Err(io_error(
                    "file shrank during clamd INSTREAM",
                    io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "payload shorter than stat size; discard connection",
                    ),
                ));
            }
            write(stream, &buf[..n]).await?;
            pending -= n;
        }
        remaining -= u64::from(frame);
    }
    write(stream, &[0; 4]).await
}
