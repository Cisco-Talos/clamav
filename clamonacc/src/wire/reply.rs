//! Reply classification retains pathname/signature bytes, including non-UTF-8.
use crate::error::ClamonaccError;
use std::collections::HashSet;
use tokio::io::{AsyncRead, AsyncReadExt};
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorKind {
    Stat,
    Access,
    Generic,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Pong,
    Version(Vec<u8>),
    Ok {
        name: Vec<u8>,
    },
    Found {
        name: Vec<u8>,
        signature: Vec<u8>,
    },
    Error {
        name: Option<Vec<u8>>,
        message: Vec<u8>,
        kind: ErrorKind,
    },
    UnknownCommand,
}
fn malformed(bytes: &[u8], context: &str) -> ClamonaccError {
    ClamonaccError::ClamdReply {
        bytes: bytes.to_vec(),
        context: context.into(),
    }
}
fn split_name(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let at = bytes.windows(2).rposition(|w| w == b": ")?;
    let (name, tail) = (&bytes[..at], &bytes[at + 2..]);
    if name.is_empty() || tail.is_empty() {
        None
    } else {
        Some((name, tail))
    }
}
pub fn parse_reply(bytes: &[u8]) -> Result<Reply, ClamonaccError> {
    let body = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    if body.is_empty() || body.contains(&0) {
        return Err(malformed(
            bytes,
            "empty or embedded-NUL reply; clamd may be down",
        ));
    }
    if body == b"PONG" {
        return Ok(Reply::Pong);
    }
    if body.starts_with(b"ClamAV ") && body.len() > 7 {
        return Ok(Reply::Version(body.to_vec()));
    }
    if body == b"UNKNOWN COMMAND" {
        return Ok(Reply::UnknownCommand);
    }
    if let Some(name) = body.strip_suffix(b": OK").filter(|n| !n.is_empty()) {
        return Ok(Reply::Ok {
            name: name.to_vec(),
        });
    }
    if let Some(found) = body.strip_suffix(b" FOUND") {
        if let Some((name, signature)) = split_name(found) {
            return Ok(Reply::Found {
                name: name.to_vec(),
                signature: signature.to_vec(),
            });
        }
    }
    if let Some(error) = body.strip_suffix(b" ERROR").filter(|s| !s.is_empty()) {
        // Known C error suffixes may themselves contain ': ' (lstat). Strip
        // the whole known message before looking for a pathname separator.
        for (message, kind) in [
            (b"No such file or directory.".as_slice(), ErrorKind::Stat),
            (b"Can't open file or directory".as_slice(), ErrorKind::Stat),
            (b"Access denied.".as_slice(), ErrorKind::Access),
            (b"Can't access file".as_slice(), ErrorKind::Access),
            (
                b"lstat() failed: Permission denied.".as_slice(),
                ErrorKind::Access,
            ),
        ] {
            if error == message {
                return Ok(Reply::Error {
                    name: None,
                    message: message.to_vec(),
                    kind,
                });
            }
            if let Some(name) = error
                .strip_suffix(message)
                .and_then(|s| s.strip_suffix(b": "))
                .filter(|n| !n.is_empty())
            {
                return Ok(Reply::Error {
                    name: Some(name.to_vec()),
                    message: message.to_vec(),
                    kind,
                });
            }
        }
        let (name, message) = match split_name(error) {
            Some((n, m)) => (Some(n.to_vec()), m),
            None => (None, error),
        };
        return Ok(Reply::Error {
            name,
            message: message.to_vec(),
            kind: ErrorKind::Generic,
        });
    }
    Err(malformed(bytes, "unrecognized clamd reply"))
}
/// Consume one z-command reply, without stealing any bytes from the next one.
/// Limits allocation to 64 KiB even if the peer never terminates its reply.
/// Caller owns timeout/reconnect policy. On every error discard the socket.
pub async fn read_reply<R: AsyncRead + Unpin>(
    reader: &mut R,
    context: &str,
) -> Result<Reply, ClamonaccError> {
    let mut bytes = Vec::new();
    while bytes.len() < 65536 {
        match reader.read_u8().await {
            Ok(0) => {
                return parse_reply(&bytes)
                    .map_err(|e| malformed(&bytes, &format!("{context}: {e}")))
            }
            Ok(b) => bytes.push(b),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(malformed(
                    &bytes,
                    &format!("{context}: incomplete clamd reply: {e}"),
                ))
            }
        }
    }
    Err(malformed(
        &bytes,
        &format!("{context}: reply exceeds 65536 bytes"),
    ))
}
/// One instance per scan. Counts infected files once across ALLMATCH replies,
/// even if replies for different files interleave. No static cross-scan state.
#[derive(Default)]
pub struct ReplyParser {
    seen: HashSet<Vec<u8>>,
}
impl ReplyParser {
    /// True only when this reply adds an infected file to the scan count.
    /// Every Found reply remains available to the worker for signature reporting.
    pub fn record(&mut self, reply: &Reply, allmatch: bool) -> bool {
        match reply {
            Reply::Found { name, .. } => !allmatch || self.seen.insert(name.clone()),
            _ => false,
        }
    }
}
