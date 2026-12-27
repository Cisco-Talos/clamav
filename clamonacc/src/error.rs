//! Context retained across configuration, kernel and clamd boundaries.
use std::{io, path::PathBuf};

/// Public receive diagnostics from communication.c, separate from the retained
/// transport/parser cause. Parse failures are only printed in C's debug mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanReadDiagnostic {
    Silent,
    NoReply,
    Communication,
    Rejected,
    Overlong,
    Timeout,
}

#[derive(Debug, thiserror::Error)]
pub enum ClamonaccError {
    #[error("I/O while connecting clamd {path:?}: {source}")]
    ClamdDiscoveryConnect {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("cannot admit event consumer queue: {source}")]
    QueueAdmission {
        #[source]
        source: Box<ClamonaccError>,
    },
    #[error("cannot admit DDD task: {source}")]
    DddAdmission {
        #[source]
        source: Box<ClamonaccError>,
    },
    #[error("cannot set up clamd client: {source}")]
    ClientSetup {
        #[source]
        source: Box<ClamonaccError>,
    },
    #[error("scan worker {path:?}, attempt {attempt}/{attempts}, infected={infected}: {source}")]
    ScanWorker {
        path: PathBuf,
        attempt: u64,
        attempts: u64,
        infected: bool,
        #[source]
        source: Box<ClamonaccError>,
    },
    #[error(
        "FID resolution {operation}, mount {mnt_id}, root {root:?}, handle {handle:?}: {source}"
    )]
    FidResolution {
        operation: String,
        mnt_id: u64,
        root: Option<PathBuf>,
        handle: Vec<u8>,
        #[source]
        source: io::Error,
    },
    #[error("syscall {name} (path {path:?}): {source}")]
    Syscall {
        name: &'static str,
        path: Option<PathBuf>,
        #[source]
        source: io::Error,
    },
    #[error("clamd reply ({context}): {} (raw {bytes:?})", String::from_utf8_lossy(.bytes))]
    ClamdReply { bytes: Vec<u8>, context: String },
    /// Receive/parsing failure after a scan was sent, without a daemon ERROR
    /// record. A reply that never completed is a scan error of the worker's
    /// retry ladder; a complete record that is not a clamd record is a parse
    /// failure, reported and allowed. The C client counted neither.
    #[error("scan reply could not be read: {source}")]
    ScanRead {
        diagnostic: ScanReadDiagnostic,
        #[source]
        source: Box<ClamonaccError>,
    },
    /// Complete records observed before a later receive/parse failure. The
    /// worker must preserve their output and actions, independently of the
    /// terminal scan count returned by the C client contract.
    #[error("scan reply failed after {} records: {source}", .replies.len())]
    ScanReplies {
        replies: Vec<crate::wire::reply::Reply>,
        #[source]
        source: Box<ClamonaccError>,
    },
    /// A failed scan transmission leaves a poisoned session. C still reads
    /// a daemon reply after a payload/terminator failure, but not after a
    /// command/header/descriptor failure. The worker treats it as a scan
    /// error for reporting and retries, but permission settlement allows it
    /// independently of OnAccessDenyOnError, matching the C client.
    #[error("scan request could not be sent: {source}")]
    ScanSend {
        read_reply: bool,
        #[source]
        source: Box<ClamonaccError>,
    },
    #[error("configuration {option}={value:?}: {reason}")]
    Config {
        option: String,
        value: String,
        reason: String,
    },
    /// A configuration file line clamonacc refused: which of its two files it
    /// is in, its 1-based line, and what was wrong with it.
    #[error("{file} line {line}: {source}")]
    ConfigLine {
        file: ConfigFile,
        line: usize,
        #[source]
        source: Box<ClamonaccError>,
    },
    #[error("Linux kernel {found} is unsupported; required >= {required} (FAN_REPORT_DFID_NAME)")]
    KernelFloor {
        found: String,
        required: &'static str,
    },
    #[error("blocked: {reason}")]
    Blocked { reason: String },
    #[error("I/O while {context}: {source}")]
    Io {
        context: String,
        #[source]
        source: io::Error,
    },
}

/// Which of clamonacc's two configuration files a line belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFile {
    Clamonacc,
    Clamd,
}
impl std::fmt::Display for ConfigFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Clamonacc => "clamonacc.conf",
            Self::Clamd => "clamd.conf",
        })
    }
}

/// An I/O failure's reason as the C client prints it: strerror, without the
/// " (os error N)" suffix io::Error appends.
pub fn public_reason(reason: &str) -> &str {
    reason.split(" (os error").next().unwrap_or(reason)
}
