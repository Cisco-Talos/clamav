//! Scan execution without a global scan lock. Await every admitted job; arbitrary
//! task abortion cannot preserve kernel permission custody. EventLoop calls the
//! response-free Scanner adapter; standalone users call handle(Job).
use crate::{
    error::{ClamonaccError, ScanReadDiagnostic},
    eventloop::Scanner,
    excludes::path::ExcludePatterns,
    fanotify::{Event, Fanotify},
    options::Options,
    policy::ScanResult,
    pool::{ClamdPool, ScanRequest},
    queue::Job,
    wire::reply::{ErrorKind, Reply},
};
use std::{
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions},
    future::Future,
    io,
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Component, Path, PathBuf},
    sync::{Arc, OnceLock},
};
use tokio::io::AsyncReadExt;

/// Whether a failed catch-up step lost its object or failed outright.
/// `Some(true)`: the object was already gone (ENOENT, ESTALE). That is a race
/// with whoever is changing the directory, and nothing is left to protect.
/// `Some(false)`: the object is there and stays unscanned (ELOOP, ENOTDIR,
/// EACCES, or ENAMETOOLONG for one nested deeper than a path can name): a gap
/// in protection, to be warned about. `None`: not one
/// object's failure, such as a missing capability or exhausted memory, which
/// ends the catch-up. The watch tree asks the same of a directory it could
/// not mark or list.
pub(crate) fn catch_up_loss(error: &io::Error) -> Option<bool> {
    match error.raw_os_error() {
        Some(libc::ENOENT | libc::ESTALE) => Some(true),
        Some(libc::ELOOP | libc::ENOTDIR | libc::EACCES | libc::ENAMETOOLONG) => Some(false),
        // A filesystem that cannot give file handles (name_to_handle_at
        // EOPNOTSUPP, ENOSYS; an overlayfs or network mount). One such
        // directory cannot be tracked, but the sweep around it goes on.
        Some(libc::EOPNOTSUPP | libc::ENOSYS) => Some(false),
        _ => None,
    }
}
/// One object the catch-up of a new directory could not scan, or one
/// directory its watch tree could not mark or list.
pub(crate) struct CatchUpSkip {
    line: Vec<u8>,
    /// The object was already gone, so nothing is left unscanned.
    vanished: bool,
}
impl CatchUpSkip {
    /// `None` when the failure is not one object's loss: that ends the
    /// catch-up instead of being reported as a skip. `what` names the object,
    /// with its leading space; `step` precedes the public reason.
    pub(crate) fn new(what: &[u8], step: &str, error: &io::Error) -> Option<Self> {
        Self::skipped(b"catch-up scan", what, step, error)
    }
    /// A directory the watch tree could not mark. It is left unwatched, so
    /// nothing created in it raises an event of its own: the same loss as a
    /// file left unscanned, reported the same way.
    pub(crate) fn of_directory(path: &[u8], step: &str, error: &io::Error) -> Option<Self> {
        let mut what = b" '".to_vec();
        what.extend_from_slice(path);
        what.push(b'\'');
        Self::watching(&what, step, error)
    }
    /// A directory the watch tree could not list, named by the walk's own
    /// account of where it was: that already quotes the directory.
    pub(crate) fn watching(what: &[u8], step: &str, error: &io::Error) -> Option<Self> {
        Self::skipped(b"watching", what, step, error)
    }
    /// The line "Clamonacc: skipped <skipped_what><what>: <step><reason>".
    fn skipped(skipped_what: &[u8], what: &[u8], step: &str, error: &io::Error) -> Option<Self> {
        let mut line = b"Clamonacc: skipped ".to_vec();
        line.extend_from_slice(skipped_what);
        line.extend_from_slice(what);
        line.extend_from_slice(b": ");
        line.extend_from_slice(step.as_bytes());
        line.extend_from_slice(crate::error::public_reason(&error.to_string()).as_bytes());
        Some(Self {
            line,
            vanished: catch_up_loss(error)?,
        })
    }
    /// The object is a path, quoted in the bytes the filesystem uses.
    pub(crate) fn of(path: &[u8], step: &str, error: &io::Error) -> Option<Self> {
        let mut what = b" of '".to_vec();
        what.extend_from_slice(path);
        what.push(b'\'');
        Self::new(&what, step, error)
    }
    /// The whole line without its level: "Clamonacc: skipped catch-up scan ...".
    #[cfg(test)]
    pub(crate) fn line(&self) -> &[u8] {
        &self.line
    }
    /// The object had already gone: a race, not a gap in protection.
    #[cfg(test)]
    pub(crate) fn vanished(&self) -> bool {
        self.vanished
    }
    /// Report the skip. An object that had already gone is a verbose line, on
    /// stdout and in the log; one that stays unscanned is a warning, on
    /// stderr and in the log. A diagnostic that cannot be written is dropped:
    /// it must not fail the scan it describes.
    pub(crate) fn report(&self, output: &dyn ScanOutput, verbose: bool) {
        if self.vanished {
            if verbose {
                let _ = output.write(&self.line);
            }
        } else {
            let mut warning = b"WARNING: ".to_vec();
            warning.extend_from_slice(&self.line);
            let _ = output.error(&warning);
        }
    }
}
pub trait ClamdPoolLike: Send + Sync + 'static {
    /// Exactly one attempt. Retry ownership belongs to the worker.
    fn scan_once(
        &self,
        request: ScanRequest<'_>,
    ) -> impl Future<Output = Result<Vec<Reply>, ClamonaccError>> + Send;
}
/// The CLI supplies its already-open logger; library callers can omit output.
pub trait ScanOutput: Send + Sync + 'static {
    fn write(&self, message: &[u8]) -> Result<(), ClamonaccError>;
    fn error(&self, message: &[u8]) -> Result<(), ClamonaccError> {
        stderr_line(message)
    }
}
impl ClamdPoolLike for ClamdPool {
    async fn scan_once(&self, request: ScanRequest<'_>) -> Result<Vec<Reply>, ClamonaccError> {
        // Do not call ClamdPool::scan: it retries replayable requests internally.
        self.acquire()
            .await?
            .scan(request)
            .await
            .map_err(|source| match source {
                // The pool returns recognized daemon ERROR records in its
                // reply vector. A bare ClamdReply here is a protocol failure
                // (for example PONG where a scan record belongs), never that
                // scan's ERROR verdict. Retain its cause, retries and reports.
                source @ ClamonaccError::ClamdReply { .. } => ClamonaccError::ScanRead {
                    diagnostic: ScanReadDiagnostic::Communication,
                    source: Box::new(source),
                },
                source => source,
            })
    }
}
pub struct ScanWorker<P: ClamdPoolLike, F: Fanotify> {
    pool: P,
    fanotify: Arc<F>,
    group: Arc<F::Group>,
    options: Options,
    output: Option<Arc<dyn ScanOutput>>,
    watch_roots: Option<Vec<PathBuf>>,
    /// Compiled once on first directory scan instead of per event: the exclude
    /// set was already validated at startup, and recompiling it per scan is a
    /// needless fallible allocation on the hot path.
    exclude_patterns: OnceLock<Arc<ExcludePatterns>>,
}
impl<P: ClamdPoolLike, F: Fanotify + 'static> ScanWorker<P, F> {
    pub fn new(pool: P, fanotify: Arc<F>, group: Arc<F::Group>, mut options: Options) -> Self {
        // --move, --copy and --remove act on the file that was scanned, so
        // clamd must read the held file and not open a pathname that may name
        // another one by then: pass the descriptor, or the content where
        // there is no local socket to pass it over (client.c
        // onas_setup_client does the same).
        if options.has_action() && !options.stream {
            options.fdpass = options.local_socket.is_some();
            options.stream = !options.fdpass;
        }
        Self {
            pool,
            fanotify,
            group,
            options,
            output: None,
            watch_roots: None,
            exclude_patterns: OnceLock::new(),
        }
    }
    fn path_in_scope(&self, path: &Path) -> Result<bool, ClamonaccError> {
        if let Some(roots) = &self.watch_roots {
            let patterns = match self.exclude_patterns.get() {
                Some(patterns) => patterns.clone(),
                None => {
                    let compiled = Arc::new(ExcludePatterns::compile(&self.options.exclude_paths)?);
                    self.exclude_patterns.get_or_init(|| compiled).clone()
                }
            };
            if !roots.iter().any(|root| path.starts_with(root))
                || path
                    .ancestors()
                    .any(|ancestor| patterns.is_excluded(ancestor))
                || self
                    .options
                    .temporary_directory
                    .as_ref()
                    .is_some_and(|tmp| path.starts_with(tmp))
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
    /// Scope broad content subscriptions to the admitted watch namespace.
    /// A skipped permission is still answered once by scan_and_respond.
    pub fn with_watch_roots(mut self, roots: Vec<PathBuf>) -> Self {
        self.watch_roots = Some(roots);
        self
    }
    pub fn with_output(mut self, output: impl ScanOutput) -> Self {
        self.output = Some(Arc::new(output));
        self
    }
    fn report(&self, message: &[u8]) -> Result<(), ClamonaccError> {
        match &self.output {
            Some(output) => output.write(message),
            None => Ok(()),
        }
    }
    /// A verbose line, on stdout and in the log. One that cannot be written
    /// is dropped: a diagnostic must not fail the scan it describes.
    fn verbose(&self, mut line: Vec<u8>, path: &Path) {
        if let (true, Some(output)) = (self.options.verbose, &self.output) {
            line.extend_from_slice(path.as_os_str().as_bytes());
            line.push(b'\'');
            let _ = output.write(&line);
        }
    }
    fn daemon_names_findings(&self) -> bool {
        !self.options.stream
            && !self.options.fdpass
            && (self.options.multiscan || !self.options.allmatch)
    }
    fn report_error(&self, message: &[u8]) -> Result<(), ClamonaccError> {
        match &self.output {
            Some(output) => output.error(message),
            None => stderr_line(message),
        }
    }
    fn report_replies(
        &self,
        path: &Path,
        replies: &[Reply],
        first_attempt: bool,
    ) -> Result<(), ClamonaccError> {
        // onas_dsresult renders CONT/MULTI from the complete daemon record.
        // Its enum places ALLMATCH after STREAM, so ALLMATCH historically
        // renders the event path like STREAM/FILDES despite its path command.
        let daemon_name = self.daemon_names_findings();
        // A line that could not be written does not hold back the rest.
        let mut said = Ok(());
        for reply in replies {
            if daemon_name {
                let (name, body, found) = match reply {
                    Reply::Found { name, signature } => (name, signature, true),
                    Reply::Error {
                        kind: ErrorKind::Stat,
                        ..
                    } => continue,
                    Reply::Error {
                        name: Some(name),
                        message,
                        ..
                    } => (name, message, false),
                    _ => continue,
                };
                said = said.and(self.report(&daemon_record(name, body, found)));
                continue;
            }
            let (body, suffix) = match reply {
                Reply::Found { signature, .. } => {
                    // dsresult truncates a non-space final colon, then drops
                    // the final parenthesized suffix before rendering FOUND.
                    let end = signature
                        .iter()
                        .rposition(|b| *b == b':')
                        .filter(|at| signature.get(at + 1) != Some(&b' '));
                    let mut rendered = end.map_or(signature.as_slice(), |at| &signature[..at]);
                    if end.is_some() {
                        if let Some(at) = rendered.iter().rposition(|b| *b == b'(') {
                            rendered = &rendered[..at];
                        }
                    }
                    (rendered, b" FOUND".as_slice())
                }
                // C logs missing/unopenable files only at debug level.
                Reply::Error {
                    kind: ErrorKind::Stat,
                    ..
                } => continue,
                Reply::Error { message, .. } => {
                    // onas_dsresult renders from its final ':', including
                    // messages such as 'lstat() failed: Permission denied.'.
                    let start = message
                        .windows(2)
                        .rposition(|w| w == b": ")
                        .map_or(0, |at| at + 2);
                    (&message[start..], b" ERROR".as_slice())
                }
                _ => continue,
            };
            let mut message = path.as_os_str().as_bytes().to_vec();
            message.extend_from_slice(b": ");
            message.extend_from_slice(body);
            message.extend_from_slice(suffix);
            said = said.and(self.report(&message));
        }
        // The C retry wrapper announces the initial failure once. Subsequent
        // attempts still emit their daemon records, without another summary.
        if first_attempt
            && replies.iter().any(|r| matches!(r, Reply::Error { .. }))
            && !matches!(
                replies.last(),
                Some(Reply::Error {
                    kind: ErrorKind::Stat | ErrorKind::Access,
                    ..
                })
            )
        {
            let mut message = b"ClamMisc: Unexpected issue; Daemon failed to scan: ".to_vec();
            message.extend_from_slice(path.as_os_str().as_bytes());
            said = said.and(self.report(&message));
        }
        said
    }
    /// The public line of a send or read failure: communication.c's for a
    /// reply, the request's own error for a send.
    fn report_transport_failure(
        &self,
        path: &Path,
        error: &ClamonaccError,
    ) -> Result<(), ClamonaccError> {
        match error {
            ClamonaccError::ScanRead { diagnostic, .. } => {
                self.report_read_failure(path, *diagnostic)
            }
            ClamonaccError::ScanSend { .. } => {
                stderr_line(format!("Clamonacc: scan {path:?}: {error}").as_bytes())
            }
            _ => Ok(()),
        }
    }
    fn report_read_failure(
        &self,
        path: &Path,
        diagnostic: ScanReadDiagnostic,
    ) -> Result<(), ClamonaccError> {
        let message = match diagnostic {
            ScanReadDiagnostic::Silent => return Ok(()),
            ScanReadDiagnostic::NoReply => {
                let mut message = path.as_os_str().as_bytes().to_vec();
                message.extend_from_slice(b": no reply from clamd");
                return self.report(&message);
            }
            ScanReadDiagnostic::Communication if self.options.fdpass && !self.options.stream => {
                b"ERROR: Communication error".as_slice()
            }
            ScanReadDiagnostic::Communication => {
                b"ERROR: Communication error, clamd received unknown command".as_slice()
            }
            ScanReadDiagnostic::Rejected => {
                b"ERROR: Command rejected by clamd (wrong clamd version?)".as_slice()
            }
            ScanReadDiagnostic::Overlong => b"ERROR: Overlong reply from clamd".as_slice(),
            ScanReadDiagnostic::Timeout => {
                b"ERROR: ClamCom: TIMEOUT while waiting on socket (recv)".as_slice()
            }
        };
        self.report_error(message)
    }
    /// Retains the queue's capacity permit and fd through the single response.
    pub async fn handle(&self, job: Job) -> Result<(), ClamonaccError> {
        crate::eventloop::scan_and_respond(
            &*self.fanotify,
            &*self.group,
            self,
            job.event(),
            self.options.deny_on_error,
        )
        .await
    }
    async fn scan_file(&self, fd: &OwnedFd, path: &Path) -> Result<ScanResult, ClamonaccError> {
        let procpath = proc_fd(fd);
        let metadata = tokio::fs::metadata(&procpath).await.map_err(|e| {
            let error = io_error(format!("stat scan file {path:?}"), e);
            scan_error(path, 1, 1, false, error)
        })?;
        if !metadata.is_file()
            || (self.options.max_file_size != 0 && metadata.len() > self.options.max_file_size)
        {
            return Ok(ScanResult::Skipped);
        }
        // onas_send_stream returns a soft skip before sending a command when
        // the stat size exceeds maxstream. It does not increment the daemon
        // error counter, retry, or deny permission under deny-on-error. The
        // gate exists only in STREAM mode; client.c sends pathname commands
        // without a client-side stream limit and FILDES has none either.
        if self.options.stream && metadata.len() > self.options.stream_max_length {
            return Ok(ScanResult::Skipped);
        }
        self.scan_attempts(fd, path, metadata.len()).await
    }
    /// Retry ladder corresponding to onas_scan; scan_file owns the size gate.
    async fn scan_attempts(
        &self,
        fd: &OwnedFd,
        path: &Path,
        len: u64,
    ) -> Result<ScanResult, ClamonaccError> {
        let procpath = proc_fd(fd);
        let total = u64::from(self.options.retry_attempts) + 1;
        // A verdict clamd has given stands for the whole scan, whatever
        // follows it: a later record of the same reply, a reply that breaks
        // off or runs out of time, or a retry's answer. The C client keeps
        // only a count, which a failed reply resets to zero, so it allows an
        // execution after a FOUND (client.c onas_client_scan). A detection
        // is not undone by a failure after it, and OnAccessDenyOnError is not
        // consulted: this denies at the default too. Every FOUND record is a
        // detection. protocol.c does not count one under ALLMATCH when the
        // file is the one it counted last, so it allows an infected file's
        // second execution in a row; that defect is not kept.
        let mut detected = false;
        for attempt in 1..=total {
            let result = async {
                // open(/proc/self/fd/N) gives a NEW file description at offset 0,
                // unlike dup/try_clone. It preserves the original inode even
                // after rename/unlink, and clamd cannot advance the event fd.
                let replies = if self.options.stream {
                    let file = tokio::fs::File::open(&procpath)
                        .await
                        .map_err(|e| io_error(format!("reopen scan file {path:?}"), e))?;
                    // Existing pool API accepts replayable owned bytes. Bound
                    // reads to stat size; never send appended bytes or silently
                    // accept shrinkage. The future owns the buffer through I/O.
                    let mut bytes = Vec::new();
                    file.take(len)
                        .read_to_end(&mut bytes)
                        .await
                        .map_err(|e| io_error(format!("read scan file {path:?}"), e))?;
                    if bytes.len() as u64 != len {
                        return Err(io_error(
                            format!("scan file {path:?} shrank during INSTREAM"),
                            io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "payload shorter than stat size",
                            ),
                        ));
                    }
                    self.pool.scan_once(ScanRequest::Bytes(&bytes)).await?
                } else if self.options.fdpass && self.options.local_socket.is_some() {
                    let file = tokio::fs::File::open(&procpath)
                        .await
                        .map_err(|e| io_error(format!("reopen scan file {path:?}"), e))?;
                    self.pool.scan_once(ScanRequest::Fd(file.as_fd())).await?
                } else {
                    // client.c onas_setup_client selects the daemon-open
                    // pathname commands for a local socket without
                    // --stream/--fdpass: zCONTSCAN/zMULTISCAN/zALLMATCHSCAN.
                    self.pool.scan_once(ScanRequest::Path(path)).await?
                };
                Ok(replies)
            }
            .await;
            // The second element says the failure's diagnostic was written
            // where the failure was examined.
            let (result, reported) = match result {
                Ok(replies) => {
                    replies.iter().for_each(crate::eventloop::note_detection);
                    // Reporting failures retain confirmed detection custody.
                    let found = replies.iter().find(|r| matches!(r, Reply::Found { .. }));
                    let infected = found.is_some();
                    detected |= infected;
                    // A line that could not be written holds back neither the
                    // action on a detected file nor another file's answer.
                    let said = self.report_replies(path, &replies, attempt == 1);
                    if let Some(reply) = found {
                        self.finding_action(fd, path, reply)
                            .await
                            .and(said)
                            .map_err(|e| scan_error(path, attempt, total, true, e))?;
                    }
                    (classify(&replies, infected), false)
                }
                Err(ClamonaccError::ScanReplies { replies, source }) => {
                    replies.iter().for_each(crate::eventloop::note_detection);
                    detected |= replies.iter().any(|r| matches!(r, Reply::Found { .. }));
                    let mut acted = false;
                    // The first line that could not be written. As above, it
                    // holds nothing back.
                    let mut unsaid = None;
                    // dsresult reports and acts on each record as it reads
                    // it, so a FOUND before the bad tail keeps its line and
                    // its action.
                    for reply in &replies {
                        let said = self.report_replies(path, std::slice::from_ref(reply), false);
                        unsaid = unsaid.or(said.err());
                        if matches!(reply, Reply::Found { .. }) && !acted {
                            self.finding_action(fd, path, reply)
                                .await
                                .map_err(|e| scan_error(path, attempt, total, true, e))?;
                            acted = true;
                        }
                    }
                    let diagnostic = match &*source {
                        ClamonaccError::ScanRead { diagnostic, .. } => *diagnostic,
                        _ => ScanReadDiagnostic::Silent,
                    };
                    unsaid = unsaid.or(self.report_read_failure(path, diagnostic).err());
                    let bare = replies.is_empty();
                    let errors: Vec<_> = replies
                        .into_iter()
                        .filter(|r| matches!(r, Reply::Error { .. }))
                        .collect();
                    if detected {
                        // The records before the failure were reported and
                        // acted on above; one of them was a detection, and
                        // that is the scan's verdict. Nothing after it is
                        // asked of clamd: not the rest of this reply, and not
                        // a retry.
                        return match unsaid {
                            Some(e) => Err(scan_error(path, attempt, total, true, e)),
                            None => Ok(ScanResult::Infected),
                        };
                    }
                    if errors.is_empty() {
                        // Records came before the failure, and none was a
                        // finding: their output and actions stand, and the
                        // permission is clean. A lone record that is not a
                        // clamd record, or a reply that could not be read,
                        // is the scan's own failure: it goes down the ladder
                        // like a daemon ERROR record.
                        if !bare {
                            return Ok(ScanResult::Skipped);
                        }
                        // Nothing came before a reply that could not be read:
                        // the scan is this failure's, decided by the ladder
                        // below, as a daemon ERROR record would be.
                        (Err(*source), true)
                    } else {
                        // Only recognized ERROR records set the source counter
                        // and enter its retry ladder after a terminal parse/read.
                        if attempt == 1 {
                            let mut summary = if diagnostic == ScanReadDiagnostic::Silent {
                                b"ClamMisc: Internal issue; Failed to parse reply from daemon: "
                                    .to_vec()
                            } else {
                                b"ClamMisc: Unexpected issue; Daemon failed to scan: ".to_vec()
                            };
                            summary.extend_from_slice(path.as_os_str().as_bytes());
                            if diagnostic == ScanReadDiagnostic::Silent {
                                summary.push(b')');
                            }
                            let _ = self.report(&summary);
                        }
                        (classify(&errors, false), true)
                    }
                }
                Err(error) => (Err(error), false),
            };
            // A detection in any attempt is the scan's result. It is returned
            // before the ladder below can retry, so a later attempt's answer,
            // an OK included, cannot replace it.
            let result = match result {
                Ok(_) if detected => return Ok(ScanResult::Infected),
                Err(error) if detected => {
                    return Err(scan_error(path, attempt, total, true, error))
                }
                other => other,
            };
            match result {
                Ok(result) => return Ok(result),
                Err(
                    error @ (ClamonaccError::ScanRead { .. } | ClamonaccError::ScanSend { .. }),
                ) => {
                    if !reported {
                        // The answer is the exchange's, written down or not.
                        let _ = self.report_transport_failure(path, &error);
                    }
                    // Keep the failure, retry context and diagnostic. The
                    // permission is settled by OnAccessDenyOnError, as for a
                    // daemon ERROR record: the C client counts a failed
                    // exchange as an error too. The pool already discarded
                    // this unusable connection.
                    if attempt == total {
                        return Err(scan_error(path, attempt, total, false, error));
                    }
                }
                Err(error) => {
                    let terminal = matches!(error, ClamonaccError::Config { .. });
                    if terminal || attempt == total {
                        return Err(scan_error(path, attempt, total, false, error));
                    }
                }
            }
        }
        unreachable!("first attempt always exists")
    }
    async fn finding_action(
        &self,
        fd: &OwnedFd,
        path: &Path,
        reply: &Reply,
    ) -> Result<(), ClamonaccError> {
        if !self.options.has_action() {
            return Ok(());
        }
        if !matches!(reply, Reply::Found { .. }) {
            return Ok(());
        }
        // The scanned file, whatever name the reply carries.
        self.action(fd, path).await
    }
    async fn action(&self, fd: &OwnedFd, path: &Path) -> Result<(), ClamonaccError> {
        let action = if let Some(dir) = &self.options.move_to {
            Some(Action::Move(dir.clone()))
        } else if let Some(dir) = &self.options.copy_to {
            Some(Action::Copy(dir.clone()))
        } else if self.options.remove {
            Some(Action::Remove)
        } else {
            None
        };
        let Some(action) = action else { return Ok(()) };
        let verb: &[u8] = match &action {
            Action::Move(_) => b": moved to '",
            Action::Copy(_) => b": copied to '",
            Action::Remove => b": Removed.",
        };
        let source = fd
            .try_clone()
            .map_err(|e| io_error(format!("retain action fd {path:?}"), e))?;
        let moved = path.to_path_buf();
        // The quarantine file is named by the blocking work itself: a second
        // file of the same name is kept under a suffixed one.
        let kept = tokio::task::spawn_blocking(move || quarantine(source, &moved, action))
            .await
            .map_err(|e| io_error("joining quarantine action", io::Error::other(e)))??;
        let mut message = path.as_os_str().as_bytes().to_vec();
        message.extend_from_slice(verb);
        if let Some(kept) = kept {
            message.extend_from_slice(kept.as_os_str().as_bytes());
            message.push(b'\'');
        }
        self.report(&message)
    }
}
impl<P: ClamdPoolLike, F: Fanotify + 'static> Scanner for ScanWorker<P, F> {
    fn in_scope(&self, event: &Event) -> Result<bool, ClamonaccError> {
        if self.watch_roots.is_none() {
            return Ok(true);
        }
        let fd = event.fd.as_ref().ok_or_else(|| {
            io_error(
                "scope event missing fd",
                io::Error::from_raw_os_error(libc::EBADF),
            )
        })?;
        let path = match std::fs::read_link(proc_fd(fd)) {
            Ok(path) => path,
            // Nested deeper than a path can name. Whether it is in scope is
            // not known, so it is not waved through: its scan fails, and is
            // answered as one that did.
            Err(error) if error.raw_os_error() == Some(libc::ENAMETOOLONG) => return Ok(true),
            Err(error) => return Err(io_error("scope event pathname", error)),
        };
        self.path_in_scope(&path)
    }
    fn scan_failed(&self, error: &ClamonaccError) {
        // As everywhere a diagnostic follows a settled event: a log that
        // cannot be written must not undo it.
        let _ = self.report_error(format!("ERROR: Clamonacc: {error}").as_bytes());
    }
    fn queued_execution(&self) {
        if self.options.verbose {
            let _ = self.report(b"ClamFanotif: queued execution");
        }
    }
    fn answered(&self, event: &Event, response: crate::fanotify::Response) {
        if self.options.verbose {
            let _ = self.report(
                format!(
                    "ClamFanotif: answered execution pid {} fd {}: {response:?}",
                    event.metadata.pid, event.metadata.fd
                )
                .as_bytes(),
            );
        }
    }
    async fn scan(&self, event: &Event) -> Result<ScanResult, ClamonaccError> {
        let fd = event.fd.as_ref().ok_or_else(|| {
            io_error(
                format!(
                    "scan event missing fd, mask {:#x}, pid {}",
                    event.metadata.mask, event.metadata.pid
                ),
                io::Error::from_raw_os_error(libc::EBADF),
            )
        })?;
        let procpath = proc_fd(fd);
        let path = tokio::fs::read_link(&procpath).await.map_err(|e| {
            let error = io_error(format!("resolve scan fd {}", fd.as_raw_fd()), e);
            scan_error(&procpath, 1, 1, false, error)
        })?;
        if !self.path_in_scope(&path)? {
            return Ok(ScanResult::Skipped);
        }
        let metadata = tokio::fs::metadata(&procpath).await.map_err(|e| {
            let error = io_error(format!("stat scan fd {} path {path:?}", fd.as_raw_fd()), e);
            scan_error(&path, 1, 1, false, error)
        })?;
        if !metadata.is_dir() {
            // thread.c's line for each file it scans.
            self.verbose(b"ClamWorker: performing scanning on file '".to_vec(), &path);
            return self.scan_file(fd, &path).await;
        }
        // Directory events reach the worker only through the new-directory
        // catch-up, which always runs; scan what the directory already holds.
        // thread.c names an extra scan of a directory once, not its files.
        self.verbose(
            b"ClamWorker: performing (extra) scanning on directory '".to_vec(),
            &path,
        );
        self.handle_dir(&path).await
    }
}
impl<P: ClamdPoolLike, F: Fanotify + 'static> ScanWorker<P, F> {
    /// thread.c's onas_scan_thread_handle_dir: the directory/extra-scan half
    /// of onas_scan_worker's dispatch. FTS walk + per-child open/scan
    /// aggregation; the file half lives in scan_file.
    async fn handle_dir(&self, path: &Path) -> Result<ScanResult, ClamonaccError> {
        let patterns = match self.exclude_patterns.get() {
            Some(patterns) => patterns.clone(),
            // get_or_try_init is unstable; compile, then keep whichever
            // thread won the race (both compiled the same validated set).
            None => {
                let compiled = Arc::new(ExcludePatterns::compile(&self.options.exclude_paths)?);
                self.exclude_patterns.get_or_init(|| compiled).clone()
            }
        };
        let tmpdir = self.options.temporary_directory.clone();
        let root = path.to_path_buf();
        let paths = tokio::task::spawn_blocking(move || {
            let prune = |p: &Path| {
                patterns.is_excluded(p) || tmpdir.as_ref().is_some_and(|tmp| p.starts_with(tmp))
            };
            crate::traversal::walk(
                &root,
                crate::traversal::WalkOptions {
                    prune: Some(&prune),
                },
            )
            .filter_map(|entry| match entry {
                Ok(e) if e.file_type().is_file() => Some(Ok(e.into_path())),
                Ok(_) => None,
                Err(e) => Some(Err(e)),
            })
            .collect::<Vec<_>>()
        })
        .await
        .map_err(|e| io_error(format!("join extra scan {path:?}"), io::Error::other(e)))?;
        let mut aggregate = ScanResult::Skipped;
        let mut error = None;
        // The daemon's ERROR record for one child, when that is the only
        // failure so far.
        let mut daemon_error = None;
        // One failure must not stop later children from being checked. Detection
        // dominates errors, and actions apply once per infected physical file.
        // Whoever created the directory is usually still changing it, so a
        // child that vanished, or that cannot be opened, is reported and
        // skipped: the catch-up must not stop the scanner over one file.
        for entry in paths {
            let result = async {
                let path = match entry {
                    Ok(path) => path,
                    Err(ClamonaccError::Io { context, source }) => {
                        let step = format!("{context}: ");
                        return if self.reported(CatchUpSkip::new(b"", &step, &source)) {
                            Ok(ScanResult::Skipped)
                        } else {
                            Err(ClamonaccError::Io { context, source })
                        };
                    }
                    Err(error) => return Err(error),
                };
                let file = match tokio::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(&path)
                    .await
                {
                    Ok(file) => file,
                    Err(e) => {
                        let skipped = CatchUpSkip::of(path.as_os_str().as_bytes(), "", &e);
                        return if self.reported(skipped) {
                            Ok(ScanResult::Skipped)
                        } else {
                            Err(io_error(format!("open extra scan {path:?}"), e))
                        };
                    }
                };
                let fd = file.into_std().await.into();
                self.scan_file(&fd, &path).await
            }
            .await;
            match result {
                Ok(ScanResult::Infected) => aggregate = ScanResult::Infected,
                Ok(ScanResult::Clean) if aggregate != ScanResult::Infected => {
                    aggregate = ScanResult::Clean
                }
                Ok(_) => (),
                Err(e) => {
                    if matches!(&e, ClamonaccError::ScanWorker { infected: true, .. }) {
                        aggregate = ScanResult::Infected;
                    }
                    // A daemon ERROR record for one child, or an exchange
                    // that failed for it, is that child's own report, already
                    // written by the scan: the file was renamed or unlinked
                    // between the walk and its scan, or the daemon could not
                    // read or answer it. It is kept apart from real failures,
                    // which always stay.
                    if error.is_none() && (daemon_replied(&e) || scan_exchange_failed(&e)) {
                        daemon_error.get_or_insert(e);
                    } else {
                        error.get_or_insert(e);
                    }
                }
            }
        }
        // A daemon error is the directory's failure only where there is
        // something to fail for. Wrapped in a second failure it would name the
        // whole directory, and the event loop would report it a second time
        // as a local one. With a detection it stays, and says the directory is infected.
        let failure = error.or(match aggregate {
            ScanResult::Infected => daemon_error,
            _ => None,
        });
        if let Some(e) = failure {
            return Err(scan_error(path, 1, 1, aggregate == ScanResult::Infected, e));
        }
        Ok(aggregate)
    }
    /// Report a skip of the catch-up, when the failure is one object's loss.
    /// False when it is not, and the caller returns it.
    fn reported(&self, skip: Option<CatchUpSkip>) -> bool {
        match skip {
            Some(skip) => {
                if let Some(output) = &self.output {
                    skip.report(&**output, self.options.verbose);
                }
                true
            }
            None => false,
        }
    }
}
/// Whether a scan's failure is the daemon's ERROR record for that one scan:
/// the event loop settles such a failure without ending (`settled_scan`).
/// One definition, so the catch-up of a directory classifies a child's daemon
/// reply exactly as a permission event's own.
pub(crate) fn daemon_replied(error: &ClamonaccError) -> bool {
    matches!(
        error,
        ClamonaccError::ScanWorker { source, .. }
            if matches!(**source, ClamonaccError::ClamdReply { .. })
    )
}
/// Whether the pool's report of an exchange is one that clamd did not answer
/// with a verdict: the request could not be sent, the reply could not be read
/// to its end, or it was a record that is not clamd's. Each is an error of
/// that scan, as a daemon ERROR record is.
pub(crate) fn exchange_failed(error: &ClamonaccError) -> bool {
    matches!(
        error,
        ClamonaccError::ScanSend { .. } | ClamonaccError::ScanRead { .. }
    )
}
/// Whether an error is the failure of one file's scan or of the action on it:
/// a file that shrank, a reopen or a quarantine that failed. It is that file's
/// loss and must not end the scanner. A configuration error is not.
pub(crate) fn one_scan_failed(error: &ClamonaccError) -> bool {
    match error {
        // An exchange with clamd that failed is clamd's answer for that scan.
        // The worker wrote the client's own line for it, where C has one; a
        // record that is not clamd's has none, as in C.
        ClamonaccError::ScanWorker { source, .. } if exchange_failed(source) => false,
        ClamonaccError::ScanWorker { source, .. } => match &**source {
            ClamonaccError::Config { .. } => false,
            nested @ ClamonaccError::ScanWorker { .. } => one_scan_failed(nested),
            _ => true,
        },
        _ => false,
    }
}
/// Whether a scan's failure is its exchange with clamd failing after the
/// last retry. Like the daemon's ERROR record it is clamd's answer for that
/// one scan, and the event loop settles it without ending (`settled_scan`).
/// The catch-up of a directory may wrap a child's in its own failure, so
/// both levels are looked at.
pub(crate) fn scan_exchange_failed(error: &ClamonaccError) -> bool {
    let ClamonaccError::ScanWorker { source, .. } = error else {
        return false;
    };
    match &**source {
        ClamonaccError::ScanWorker { source, .. } => exchange_failed(source),
        source => exchange_failed(source),
    }
}
fn classify(replies: &[Reply], infected: bool) -> Result<ScanResult, ClamonaccError> {
    if infected {
        return Ok(ScanResult::Infected);
    }
    if replies.is_empty() {
        // client.c resets dsresult's -1 to zero, so a pathname exchange whose
        // records were all ignored leaves the permission clean, not failed.
        return Ok(ScanResult::Clean);
    }
    if replies
        .iter()
        .all(|r| matches!(r, Reply::Ok { .. } | Reply::Found { .. }))
    {
        return Ok(ScanResult::Clean);
    }
    let mut bytes = Vec::new();
    for reply in replies {
        if let Reply::Error { name, message, .. } = reply {
            if !bytes.is_empty() {
                bytes.push(0);
            }
            if let Some(name) = name {
                bytes.extend_from_slice(name);
                bytes.extend_from_slice(b": ");
            }
            bytes.extend_from_slice(message);
            bytes.extend_from_slice(b" ERROR");
        }
    }
    Err(ClamonaccError::ClamdReply {
        bytes,
        context: format!("scan failed: {replies:?}"),
    })
}
/// The fd anchor spelling: every pathname operation on a held descriptor
/// goes through `/proc/self/fd/N`. One definition so a typo cannot compile.
pub(crate) fn proc_fd(fd: &impl std::os::fd::AsRawFd) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}
fn io_error(context: impl Into<String>, source: io::Error) -> ClamonaccError {
    ClamonaccError::Io {
        context: context.into(),
        source,
    }
}
/// Write one line to locked stderr; the shared body of the ScanOutput
/// fallback and report_error's no-output path.
pub(crate) fn stderr_line(message: &[u8]) -> Result<(), ClamonaccError> {
    use std::io::Write;
    let mut stderr = io::stderr().lock();
    stderr
        .write_all(message)
        .and_then(|_| stderr.write_all(b"\n"))
        .map_err(|e| io_error("writing scan diagnostic", e))
}
fn scan_error(
    path: &Path,
    attempt: u64,
    attempts: u64,
    infected: bool,
    source: ClamonaccError,
) -> ClamonaccError {
    ClamonaccError::ScanWorker {
        path: path.to_path_buf(),
        attempt,
        attempts,
        infected,
        source: Box::new(source),
    }
}
// Render once for both public output and the daemon-selected action pathname.
fn daemon_record(name: &[u8], body: &[u8], found: bool) -> Vec<u8> {
    let mut message = name.to_vec();
    message.extend_from_slice(b": ");
    message.extend_from_slice(body);
    if !found {
        message.extend_from_slice(b" ERROR");
    }
    if let Some(at) = message.iter().rposition(|b| *b == b':') {
        if message.get(at + 1) != Some(&b' ') {
            message.truncate(at);
            if let Some(at) = message.iter().rposition(|b| *b == b'(') {
                message.truncate(at);
            }
        }
    }
    if found {
        message.extend_from_slice(b" FOUND");
    }
    message
}
enum Action {
    Move(PathBuf),
    Copy(PathBuf),
    Remove,
}
/// Act on the scanned file as `action` says. A move or a copy returns the
/// quarantine file it created, which may carry a suffixed name.
fn quarantine(fd: OwnedFd, path: &Path, action: Action) -> Result<Option<PathBuf>, ClamonaccError> {
    let source = File::open(proc_fd(&fd))
        .map_err(|e| io_error(format!("open quarantine source {path:?}"), e))?;
    let metadata = source
        .metadata()
        .map_err(|e| io_error(format!("stat quarantine source {path:?}"), e))?;
    let parent = path.parent().ok_or_else(|| {
        io_error(
            format!("quarantine parent {path:?}"),
            io::Error::from_raw_os_error(libc::EINVAL),
        )
    })?;
    let name = path.file_name().ok_or_else(|| {
        io_error(
            format!("quarantine basename {path:?}"),
            io::Error::from_raw_os_error(libc::EINVAL),
        )
    })?;
    let source_parent = physical_dir(parent)
        .map_err(|e| io_error(format!("open quarantine parent {parent:?}"), e))?;
    // Anchor every subsequent pathname operation to the held directory fd.
    let anchored_source = proc_fd(&source_parent).join(name);
    let current = fs::symlink_metadata(&anchored_source)
        .map_err(|e| io_error(format!("stat quarantine path {path:?}"), e))?;
    // Never act on a replacement file or a symlink which took the old name.
    if metadata.dev() != current.dev() || metadata.ino() != current.ino() || !current.is_file() {
        return Err(io_error(
            format!("quarantine path {path:?} no longer names scanned inode"),
            io::Error::from_raw_os_error(libc::ESTALE),
        ));
    }
    let kept = match &action {
        Action::Copy(dir) | Action::Move(dir) => {
            let target_parent = physical_dir(dir).map_err(|e| {
                io_error(
                    format!("open quarantine destination {dir:?} for {path:?}"),
                    e,
                )
            })?;
            Some(keep_under(
                &target_parent,
                dir,
                &fd,
                name,
                path,
                &source,
                matches!(&action, Action::Move(_)),
            )?)
        }
        Action::Remove => None,
    };
    if matches!(action, Action::Move(_) | Action::Remove) {
        // Re-check after link/copy before deleting. Standard pathname operations do
        // not provide an atomic unlink-by-inode; concurrent writers can still
        // race this final check. Deploy actions only in a trusted namespace.
        let current = fs::symlink_metadata(&anchored_source)
            .map_err(|e| io_error(format!("recheck quarantine source {path:?}"), e))?;
        if current.dev() != metadata.dev() || current.ino() != metadata.ino() {
            return Err(io_error(
                format!("quarantine source {path:?} replaced before removal"),
                io::Error::from_raw_os_error(libc::ESTALE),
            ));
        }
        fs::remove_file(&anchored_source)
            .map_err(|e| io_error(format!("remove quarantine source {path:?}"), e))?;
    }
    Ok(kept)
}
/// getdest's candidates (common/actions.c): the bare name, then `name.001`
/// up to `name.999`.
const QUARANTINE_SUFFIXES: u32 = 999;
fn quarantine_candidate(name: &OsStr, suffix: u32) -> OsString {
    if suffix == 0 {
        return name.to_owned();
    }
    let mut candidate = name.as_bytes().to_vec();
    candidate.extend_from_slice(format!(".{suffix:03}").as_bytes());
    OsString::from_vec(candidate)
}
/// Keep the scanned file under the opened directory `dir`, and return the
/// path it was given: the first of getdest's candidates that is free.
fn keep_under(
    target_parent: &File,
    dir: &Path,
    fd: &OwnedFd,
    name: &OsStr,
    path: &Path,
    source: &File,
    moving: bool,
) -> Result<PathBuf, ClamonaccError> {
    for suffix in 0..=QUARANTINE_SUFFIXES {
        let candidate = quarantine_candidate(name, suffix);
        let target = dir.join(&candidate);
        // Link the owned inode instead of reopening a mutable pathname.
        // Like C's rename-then-copy, unavailable hardlink operations fall
        // back to copying owned bytes. create_new still forbids overwrites.
        let linked = moving
            && nix::unistd::linkat(
                nix::fcntl::AT_FDCWD,
                &proc_fd(fd),
                target_parent,
                candidate.as_os_str(),
                nix::fcntl::AtFlags::AT_SYMLINK_FOLLOW,
            )
            .is_ok();
        if linked {
            return Ok(target);
        }
        // create_new forbids destination overwrite and symlink following.
        let mut out = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(proc_fd(target_parent).join(&candidate))
        {
            Ok(out) => out,
            // A name that exists is no error: getdest goes on to the next
            // candidate. Any other errno ends the attempt.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(io_error(
                    format!("create quarantine {target:?} from {path:?}"),
                    e,
                ));
            }
        };
        let copy = io::copy(&mut &*source, &mut out).and_then(|_| out.sync_all());
        if let Err(e) = copy {
            // As in C, a failed copy leaves nothing behind: the source stays,
            // and each further access would add another partial file. Only the
            // file made here is removed, not one that has taken its name.
            let partial = proc_fd(target_parent).join(&candidate);
            if let (Ok(made), Ok(named)) = (out.metadata(), fs::symlink_metadata(&partial)) {
                if (made.dev(), made.ino()) == (named.dev(), named.ino()) {
                    let _ = fs::remove_file(&partial);
                }
            }
            return Err(io_error(
                format!("copy quarantine {path:?} to {target:?}"),
                e,
            ));
        }
        return Ok(target);
    }
    Err(io_error(
        format!(
            "quarantine {path:?} into {dir:?}: every name up to {:?} is taken",
            quarantine_candidate(name, QUARANTINE_SUFFIXES)
        ),
        io::Error::from_raw_os_error(libc::EEXIST),
    ))
}
/// Linux /proc dirfd paths let safe std calls retain directory custody. Walk
/// components physically, refusing symlink ancestors, rather than stat-then-use
/// of an unanchored path. Only the final entry can race an inode recheck.
fn physical_dir(path: &Path) -> io::Result<File> {
    let mut dir = File::open(if path.is_absolute() { "/" } else { "." })?;
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => {
                let anchored = proc_fd(&dir).join(name);
                dir = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(anchored)?;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "quarantine directory contains parent/prefix component",
                ))
            }
        }
    }
    Ok(dir)
}
#[cfg(test)]
mod tests;
