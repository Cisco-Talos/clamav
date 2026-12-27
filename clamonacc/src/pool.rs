//! Bounded clamd transport. Each slot owns a session and each lease owns a
//! complete exchange. No socket mutex is held across I/O. A cancelled exchange
//! drops its socket before returning the slot, so partial replies cannot leak.
//! OnAccessCurlTimeout is the deadline of every exchange, one deadline for the
//! whole of it.
use crate::{
    error::{ClamonaccError, ScanReadDiagnostic},
    options::{Options, ZERO_CURL_TIMEOUT},
    wire::{
        endpoint::Endpoint,
        proto::{send_command, Command},
        reply::{parse_reply, Reply},
    },
};
use std::{
    collections::VecDeque,
    io,
    os::fd::BorrowedFd,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
    time::{sleep, sleep_until, timeout, Instant},
};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanType {
    Stream,
    Fildes,
    Multi,
    AllMatch,
    Cont,
}
/// Requests must be replayable to retry. FDs share an open-file offset with
/// clamd, so FD requests are attempted once; the worker must reopen/rewind before
/// requesting another attempt. Byte slices and pathnames can be replayed.
#[derive(Clone, Copy)]
pub enum ScanRequest<'a> {
    Bytes(&'a [u8]),
    Fd(BorrowedFd<'a>),
    Path(&'a Path),
}
#[derive(Clone, Copy)]
pub struct PoolTiming {
    pub health_interval: Duration,
    pub backoff_initial: Duration,
    pub backoff_max: Duration,
}
impl Default for PoolTiming {
    fn default() -> Self {
        Self {
            health_interval: Duration::from_secs(30),
            backoff_initial: Duration::from_millis(50),
            backoff_max: Duration::from_secs(2),
        }
    }
}
/// Last observed state per slot, including checked-out slots. An exchange in
/// progress retains its last result; failure or cancellation marks it unhealthy.
/// This is diagnostic state, not a promise that a live daemon cannot later fail.
#[derive(Debug, PartialEq, Eq)]
pub struct Health {
    pub healthy: usize,
    pub reconnecting: usize,
}
struct Session {
    socket: BufReader<UnixStream>,
    next_id: u32,
}
struct Slot {
    id: usize,
    session: Option<Session>,
    pending: Option<UnixStream>,
    ready: Instant,
    backoff: Duration,
}
struct Inner {
    endpoint: Endpoint,
    options: Options,
    timing: PoolTiming,
    slots: Mutex<VecDeque<Slot>>,
    permits: Arc<Semaphore>,
    healthy: Vec<AtomicBool>,
}
struct Owner {
    inner: Arc<Inner>,
    task: Mutex<Option<JoinHandle<()>>>,
}
impl Drop for Owner {
    fn drop(&mut self) {
        if let Some(task) = lock(&self.task).take() {
            task.abort();
        }
    }
}
#[derive(Clone)]
pub struct ClamdPool {
    owner: Arc<Owner>,
}
/// Dropping a clean lease checks it in synchronously. No spawned checkin task
/// can outlive the pool. A socket removed for an exchange returns only after a
/// complete, validated reply; cancellation drops it instead.
pub struct PooledConn {
    inner: Arc<Inner>,
    slot: Option<Slot>,
    _permit: OwnedSemaphorePermit,
}
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
fn io_error(context: impl Into<String>, source: io::Error) -> ClamonaccError {
    ClamonaccError::Io {
        context: context.into(),
        source,
    }
}
fn invalid(option: &str, reason: &str) -> ClamonaccError {
    ClamonaccError::Config {
        option: option.into(),
        value: String::new(),
        reason: reason.into(),
    }
}
fn reply_error(bytes: Vec<u8>, context: impl Into<String>) -> ClamonaccError {
    ClamonaccError::ClamdReply {
        bytes,
        context: context.into(),
    }
}
/// A deadline expiry mid-exchange is a transport failure, not a daemon ERROR
/// record: keep the source error-counter semantics (ScanRead after the first
/// reply byte, ScanSend before it) while retaining the diagnostic source.
fn exchange_timeout(receiving: bool, source: ClamonaccError) -> ClamonaccError {
    if receiving {
        ClamonaccError::ScanRead {
            diagnostic: ScanReadDiagnostic::Timeout,
            source: Box::new(source),
        }
    } else {
        ClamonaccError::ScanSend {
            read_reply: false,
            source: Box::new(source),
        }
    }
}
impl Inner {
    fn context(&self) -> String {
        format!("clamd endpoint {:?}", self.endpoint)
    }
    fn failed(&self, slot: &mut Slot) {
        slot.session = None;
        slot.pending = None;
        self.healthy[slot.id].store(false, Ordering::Release);
        slot.ready = Instant::now() + slot.backoff;
        slot.backoff = slot.backoff.saturating_mul(2).min(self.timing.backoff_max);
    }
    fn succeeded(&self, slot: &mut Slot) {
        slot.backoff = self.timing.backoff_initial;
        self.healthy[slot.id].store(true, Ordering::Release);
    }
    async fn connect(&self) -> Result<UnixStream, ClamonaccError> {
        let Endpoint::Unix(path) = &self.endpoint;
        UnixStream::connect(path)
            .await
            .map_err(|e| ClamonaccError::ScanSend {
                read_reply: false,
                source: Box::new(io_error(self.context(), e)),
            })
    }
    async fn establish(&self, slot: &mut Slot) -> Result<(), ClamonaccError> {
        if slot.session.is_some() {
            return Ok(());
        }
        sleep_until(slot.ready).await;
        let mut partial = Vec::new();
        let result = timeout(self.options.curl_timeout, async {
            let mut socket = match slot.pending.take() {
                Some(socket) => socket,
                None => self.connect().await?,
            };
            socket
                .write_all(b"zIDSESSION\0")
                .await
                .map_err(|e| io_error(self.context(), e))?;
            let mut session = Session {
                socket: BufReader::new(socket),
                next_id: 1,
            };
            send_command(session.socket.get_mut(), Command::Ping).await?;
            if session_reply(&mut session, &mut partial).await? != Reply::Pong {
                return Err(reply_error(
                    Vec::new(),
                    "expected session PONG during connect",
                ));
            }
            Ok(session)
        })
        .await
        .map_err(|_| {
            reply_error(
                partial,
                format!("{} session connect/PING timed out", self.context()),
            )
        })
        .and_then(|r| r);
        match result {
            Ok(session) => {
                slot.session = Some(session);
                self.healthy[slot.id].store(true, Ordering::Release);
                Ok(())
            }
            Err(e) => {
                self.failed(slot);
                Err(e)
            }
        }
    }
}
impl ClamdPool {
    /// Preconnect exactly `size` slots (= OnAccessMaxThreads at assembly). A
    /// failed startup is an error; periodic recovery begins only after startup.
    pub async fn new(
        endpoint: Endpoint,
        size: usize,
        options: Options,
    ) -> Result<Self, ClamonaccError> {
        Self::with_timing(endpoint, size, options, PoolTiming::default()).await
    }
    pub async fn with_timing(
        endpoint: Endpoint,
        size: usize,
        options: Options,
        timing: PoolTiming,
    ) -> Result<Self, ClamonaccError> {
        Self::initialize(endpoint, size, options, timing, true).await
    }
    /// Reserve connected sockets without scan-session traffic. CLI discovery
    /// probes precede this phase; the first lease validates its session PONG
    /// before any scan, using the same deadline and eviction path as reconnect.
    pub(crate) async fn preconnect(
        endpoint: Endpoint,
        size: usize,
        options: Options,
    ) -> Result<Self, ClamonaccError> {
        Self::initialize(endpoint, size, options, PoolTiming::default(), false).await
    }
    async fn initialize(
        endpoint: Endpoint,
        size: usize,
        options: Options,
        timing: PoolTiming,
        establish_sessions: bool,
    ) -> Result<Self, ClamonaccError> {
        if size == 0 || size > Semaphore::MAX_PERMITS {
            return Err(invalid(
                "OnAccessMaxThreads",
                "pool size must fit semaphore and be nonzero",
            ));
        }
        // A literal Options has no parser to refuse a zero deadline.
        if options.curl_timeout.is_zero() {
            return Err(invalid("OnAccessCurlTimeout", ZERO_CURL_TIMEOUT));
        }
        if timing.health_interval.is_zero()
            || timing.backoff_initial.is_zero()
            || timing.backoff_max < timing.backoff_initial
        {
            return Err(invalid(
                "pool timing",
                "nonzero interval/backoff and max >= initial required",
            ));
        }
        let inner = Arc::new(Inner {
            endpoint,
            options,
            timing,
            slots: Mutex::new(VecDeque::with_capacity(size)),
            permits: Arc::new(Semaphore::new(size)),
            healthy: (0..size).map(|_| AtomicBool::new(false)).collect(),
        });
        for id in 0..size {
            let mut slot = Slot {
                id,
                session: None,
                pending: None,
                ready: Instant::now(),
                backoff: timing.backoff_initial,
            };
            if establish_sessions {
                inner.establish(&mut slot).await?;
            } else {
                slot.pending = Some(
                    timeout(inner.options.curl_timeout, inner.connect())
                        .await
                        .map_err(|_| reply_error(Vec::new(), "pool preconnect timed out"))??,
                );
            }
            lock(&inner.slots).push_back(slot);
        }
        let weak = Arc::downgrade(&inner);
        let task = tokio::spawn(async move {
            loop {
                sleep(timing.health_interval).await;
                let Some(inner) = weak.upgrade() else { break };
                if inner.permits.is_closed() {
                    break;
                }
                // Checkout uses the same capacity bound as scans. Inspect at
                // most size slots, rotating them fairly; never probe a busy
                // connection or create an extra connection to bypass a lease.
                for _ in 0..inner.healthy.len() {
                    let Ok(permit) = inner.permits.clone().try_acquire_owned() else {
                        break;
                    };
                    let slot = lock(&inner.slots).pop_front();
                    let Some(slot) = slot else { break };
                    let mut lease = PooledConn {
                        inner: inner.clone(),
                        slot: Some(slot),
                        _permit: permit,
                    };
                    if lease
                        .slot
                        .as_ref()
                        .is_some_and(|s| s.ready > Instant::now())
                    {
                        continue;
                    }
                    let _ = lease.ping().await;
                }
            }
        });
        Ok(Self {
            owner: Arc::new(Owner {
                inner,
                task: Mutex::new(Some(task)),
            }),
        })
    }
    pub async fn acquire(&self) -> Result<PooledConn, ClamonaccError> {
        let inner = &self.owner.inner;
        let permit = inner.permits.clone().acquire_owned().await.map_err(|_| {
            io_error(
                inner.context(),
                io::Error::new(io::ErrorKind::BrokenPipe, "pool shut down"),
            )
        })?;
        let slot = lock(&inner.slots).pop_front().ok_or_else(|| {
            io_error(
                inner.context(),
                io::Error::other("pool capacity invariant violated"),
            )
        })?;
        let lease = PooledConn {
            inner: inner.clone(),
            slot: Some(slot),
            _permit: permit,
        };
        Ok(lease)
    }
    /// Test convenience retry ladder. The production binary never
    /// calls this: scan traffic goes through `ClamdPoolLike::scan_once`
    /// (one attempt), because retry ownership belongs to the worker, whose
    /// ladder also decides what a ScanRead/ScanSend failure means for the
    /// permission (retried, then allowed unless clamd had reported a
    /// finding), which this method does not. Do not "simplify" the worker onto it.
    pub async fn scan(&self, request: ScanRequest<'_>) -> Result<Vec<Reply>, ClamonaccError> {
        let retries = if matches!(request, ScanRequest::Fd(_)) {
            0
        } else {
            self.options().retry_attempts
        };
        let total = u64::from(retries) + 1;
        for attempt in 1..=total {
            let result = match self.acquire().await {
                Ok(mut lease) => lease.scan(request).await,
                Err(e) => Err(e),
            };
            match result {
                Ok(replies) => return Ok(replies),
                Err(e @ ClamonaccError::Config { .. }) => return Err(e),
                Err(e) if attempt == total || self.owner.inner.permits.is_closed() => {
                    return Err(io_error(
                        format!(
                            "{} scan attempt {attempt}/{total}",
                            self.owner.inner.context()
                        ),
                        io::Error::other(e),
                    ))
                }
                Err(_) => {}
            }
        }
        Err(io_error(
            self.owner.inner.context(),
            io::Error::other("no scan attempt executed"),
        ))
    }
    pub fn health(&self) -> Health {
        let states = &self.owner.inner.healthy;
        let healthy = states.iter().filter(|s| s.load(Ordering::Acquire)).count();
        Health {
            healthy,
            reconnecting: states.len() - healthy,
        }
    }
    /// C client setup precedence, including explicit --stream overriding fdpass.
    pub fn scan_type(&self) -> ScanType {
        let o = self.options();
        if o.stream {
            ScanType::Stream
        } else if o.fdpass && o.local_socket.is_some() {
            ScanType::Fildes
        } else if o.multiscan {
            ScanType::Multi
        } else if o.allmatch {
            ScanType::AllMatch
        } else {
            ScanType::Cont
        }
    }
    /// Owned immutable registration of retry, deny-on-error, stream limit,
    /// print-infected and move/remove/copy configuration. The worker executes actions
    /// after FOUND; the transport never mutates files itself.
    pub fn options(&self) -> &Options {
        &self.owner.inner.options
    }
    /// Stop probes, wake blocked acquirers and discard idle sessions. Active
    /// leases finish under their deadline and close on return. Assembly owns
    /// joining workers before final shutdown.
    pub async fn shutdown(&self) {
        self.owner.inner.permits.close();
        let task = lock(&self.owner.task).take();
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
        lock(&self.owner.inner.slots).clear();
        for state in &self.owner.inner.healthy {
            state.store(false, Ordering::Release);
        }
    }
}
impl PooledConn {
    async fn establish(&mut self) -> Result<(), ClamonaccError> {
        let slot = self
            .slot
            .as_mut()
            .ok_or_else(|| io_error("pool lease", io::Error::other("missing slot")))?;
        self.inner.establish(slot).await
    }
    async fn ping(&mut self) -> Result<(), ClamonaccError> {
        self.establish().await?;
        let slot = self
            .slot
            .as_mut()
            .ok_or_else(|| io_error("pool PING", io::Error::other("missing slot")))?;
        let Some(mut session) = slot.session.take() else {
            return Err(io_error("pool PING", io::Error::other("missing session")));
        };
        let mut partial = Vec::new();
        let result = timeout(self.inner.options.curl_timeout, async {
            send_command(session.socket.get_mut(), Command::Ping).await?;
            let reply = session_reply(&mut session, &mut partial).await?;
            if reply == Reply::Pong {
                Ok(())
            } else {
                Err(reply_error(Vec::new(), "expected health PONG"))
            }
        })
        .await
        .map_err(|_| {
            reply_error(
                partial,
                format!("{} health PING timed out", self.inner.context()),
            )
        })
        .and_then(|r| r);
        match result {
            Ok(()) => {
                slot.session = Some(session);
                self.inner.succeeded(slot);
                Ok(())
            }
            Err(e) => {
                self.inner.failed(slot);
                Err(e)
            }
        }
    }
    pub async fn scan(&mut self, request: ScanRequest<'_>) -> Result<Vec<Reply>, ClamonaccError> {
        if let ScanRequest::Bytes(bytes) = request {
            if bytes.len() as u64 > self.inner.options.stream_max_length {
                return Err(invalid("StreamMaxLength", "scan bytes exceed daemon limit"));
            }
        }
        if matches!(request, ScanRequest::Path(_)) {
            return self.scan_path(request).await;
        }
        // No scan command or scan verdict exists if its session cannot open.
        // Keep the handshake error as a source, while telling the permission
        // caller this attempt failed before it could transmit the scan.
        self.establish().await.map_err(|source| match source {
            source @ (ClamonaccError::ClamdReply { .. } | ClamonaccError::Io { .. }) => {
                ClamonaccError::ScanSend {
                    read_reply: false,
                    source: Box::new(source),
                }
            }
            source => source,
        })?;
        let slot = self
            .slot
            .as_mut()
            .ok_or_else(|| io_error("pool scan", io::Error::other("missing slot")))?;
        let Some(mut session) = slot.session.take() else {
            return Err(io_error("pool scan", io::Error::other("missing session")));
        };
        let mut poisoned = false;
        let mut receiving = false;
        let mut partial = Vec::new();
        let mut replies = Vec::new();
        let result = timeout(self.inner.options.curl_timeout, async {
            match request {
                ScanRequest::Bytes(bytes) => {
                    let chunks = if bytes.is_empty() {
                        Vec::new()
                    } else {
                        vec![bytes]
                    };
                    send_scan_command(
                        &mut session,
                        Command::Instream { chunks: &chunks },
                        &mut poisoned,
                    )
                    .await?;
                }
                ScanRequest::Fd(fd) => {
                    send_command(session.socket.get_mut(), Command::Fildes { fd }).await?
                }
                ScanRequest::Path(_) => unreachable!("pathname scans never borrow a session"),
            }
            receiving = true;
            let reply = session_reply_mode(&mut session, &mut partial, true).await?;
            validate_scan_reply(&reply, &[])?;
            // Preserve sick-session eviction on a daemon ERROR, while giving
            // the worker the typed record for diagnostics and retry policy.
            poisoned |= matches!(reply, Reply::Error { .. });
            crate::eventloop::note_detection(&reply);
            replies.push(reply);
            finish_scan_replies(&mut session, &mut partial, &mut replies, &mut poisoned).await
        })
        .await
        .map_err(|_| {
            // Expiry is a transport failure, not a daemon ERROR record.
            exchange_timeout(
                receiving,
                reply_error(
                    partial,
                    format!(
                        "{} scan request/reply timed out; connection discarded",
                        self.inner.context()
                    ),
                ),
            )
        })
        .and_then(|r| r);
        match result {
            Ok(()) => {
                if poisoned {
                    self.inner.failed(slot);
                } else {
                    slot.session = Some(session);
                    self.inner.succeeded(slot);
                }
                Ok(replies)
            }
            Err(e) => {
                self.inner.failed(slot);
                if replies.is_empty() {
                    Err(e)
                } else {
                    Err(ClamonaccError::ScanReplies {
                        replies,
                        source: Box::new(e),
                    })
                }
            }
        }
    }
    /// client.c opens one fresh connection per pathname scan
    /// (onas_client_scan) and sends the literal CONTSCAN/MULTISCAN/ALLMATCHSCAN
    /// command; the reusable session slots are left untouched and no
    /// IDSESSION/PING framing is emitted around the exchange.
    async fn scan_path(&mut self, request: ScanRequest<'_>) -> Result<Vec<Reply>, ClamonaccError> {
        let ScanRequest::Path(path) = request else {
            unreachable!("scan_path only accepts pathname requests");
        };
        let mut receiving = false;
        let mut replies = Vec::new();
        let result = timeout(self.inner.options.curl_timeout, async {
            let mut socket = BufReader::new(self.inner.connect().await?);
            let o = &self.inner.options;
            let cmd = if o.multiscan {
                Command::MultiScan { path }
            } else if o.allmatch {
                Command::AllMatchScan { path }
            } else {
                Command::ContScan { path }
            };
            send_command(socket.get_mut(), cmd).await?;
            receiving = true;
            // onas_recvln reads pathname replies into its PATH_MAX + 1024
            // buffer and onas_dsresult treats each record per its branch
            // matrix: matched records count, unmatched records with a usable
            // colon are ignored while reading continues, a record without one
            // terminates the exchange, and receive failures never deny.
            let mut records = false;
            loop {
                let mut scratch = Vec::new();
                let record = match read_scan_frame(&mut socket, b"", &mut scratch).await {
                    Ok(record) => record,
                    // The one-shot pathname peer closes after its records;
                    // with at least one consumed record that close ends the
                    // exchange, while a bare close is onas_dsresult's
                    // !beenthere no-reply diagnostic carried to the worker.
                    Err(ClamonaccError::ScanRead {
                        diagnostic: ScanReadDiagnostic::NoReply,
                        ..
                    }) if records => break,
                    Err(error) => return Err(error),
                };
                records = true;
                match pathname_record(&record) {
                    PathnameRecord::Ignored => {}
                    PathnameRecord::Terminal => {
                        return Err(ClamonaccError::ScanRead {
                            diagnostic: ScanReadDiagnostic::Silent,
                            source: Box::new(reply_error(record, "unrecognized clamd reply")),
                        });
                    }
                    PathnameRecord::Record(reply) => {
                        validate_scan_reply(&reply, &record)?;
                        crate::eventloop::note_detection(&reply);
                        replies.push(reply);
                        if replies.len() > 65536 {
                            return Err(reply_error(
                                Vec::new(),
                                "pathname scan exceeds reply count bound",
                            ));
                        }
                    }
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| {
            // Pathname exchanges never retain partial bytes: each record is
            // read into its own per-iteration scratch buffer, so the timeout
            // diagnostic carries an empty tail by construction.
            exchange_timeout(
                receiving,
                reply_error(
                    Vec::new(),
                    format!(
                        "{} pathname scan timed out; connection discarded",
                        self.inner.context()
                    ),
                ),
            )
        })
        .and_then(|r| r);
        match result {
            Ok(()) => Ok(replies),
            Err(e) => {
                if replies.is_empty() {
                    Err(e)
                } else {
                    Err(ClamonaccError::ScanReplies {
                        replies,
                        source: Box::new(e),
                    })
                }
            }
        }
    }
}
/// onas_dsresult's per-record treatment of daemon-open pathname replies.
enum PathnameRecord {
    /// No branch matched the record; C keeps reading (beenthere is set).
    Ignored,
    /// C's terminal parse failure: reading stops and client.c resets the
    /// counted infected total to zero before the permission verdict.
    Terminal,
    Record(Reply),
}
/// protocol.c parses only records longer than seven bytes (including the
/// NUL) and only after its colon dance leaves a usable pathname colon.
/// The frame arrives without its terminating NUL.
fn pathname_record(record: &[u8]) -> PathnameRecord {
    let body = record;
    if body.len() < 7 {
        return PathnameRecord::Ignored;
    }
    let usable_colon = match body.iter().rposition(|&b| b == b':') {
        Some(at) if body.get(at + 1) == Some(&b' ') => true,
        Some(at) => {
            let stripped = &body[..at];
            let stripped = match stripped.iter().rposition(|&b| b == b'(') {
                Some(open) => &stripped[..open],
                None => stripped,
            };
            stripped.contains(&b':')
        }
        None => false,
    };
    if !usable_colon {
        return PathnameRecord::Terminal;
    }
    match parse_reply(body) {
        Ok(reply @ (Reply::Ok { .. } | Reply::Found { .. } | Reply::Error { .. })) => {
            PathnameRecord::Record(reply)
        }
        Ok(_) => PathnameRecord::Terminal,
        Err(_) => PathnameRecord::Ignored,
    }
}
/// A session has no EOF between scans. A numbered health PONG delimits the
/// records preceding the next exchange, including fragmented malformed tails.
/// Never return a socket carrying unread scan bytes to the reusable pool.
async fn finish_scan_replies(
    session: &mut Session,
    partial: &mut Vec<u8>,
    replies: &mut Vec<Reply>,
    poisoned: &mut bool,
) -> Result<(), ClamonaccError> {
    let scan_prefix = format!("{}: ", session.next_id - 1);
    let pong = format!("{}: PONG", session.next_id);
    // A one-shot/closing peer may already have sent all records and EOF. Drain
    // those bytes even when it refuses the extra session health probe.
    if send_command(session.socket.get_mut(), Command::Ping)
        .await
        .is_err()
    {
        *poisoned = true;
    }
    loop {
        let raw = match read_scan_frame(&mut session.socket, scan_prefix.as_bytes(), partial).await
        {
            Ok(raw) => raw,
            Err(ClamonaccError::ScanRead {
                diagnostic: ScanReadDiagnostic::NoReply,
                ..
            }) => {
                *poisoned = true;
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        if raw == pong.as_bytes() {
            session.next_id = session
                .next_id
                .checked_add(1)
                .ok_or_else(|| reply_error(raw, "session id exhausted; reconnect required"))?;
            return Ok(());
        }
        let diagnostic = if raw.ends_with(pong.as_bytes()) {
            // An unterminated scan record swallowed the following health
            // frame. This is a receive failure, not a complete bad record.
            ScanReadDiagnostic::Communication
        } else {
            ScanReadDiagnostic::Silent
        };
        let body = raw.strip_prefix(scan_prefix.as_bytes()).unwrap_or(&raw);
        // The rootless adapter prefixes the first record of each response;
        // real clamd prefixes each one. Reject another numeric session ID.
        let wrong_id = body.first().is_some_and(u8::is_ascii_digit)
            && body
                .windows(2)
                .position(|w| w == b": ")
                .is_some_and(|at| body[..at].iter().all(u8::is_ascii_digit));
        let reply = if wrong_id || diagnostic == ScanReadDiagnostic::Communication {
            Err(reply_error(raw.clone(), "unexpected scan session framing"))
        } else {
            parse_reply(body).and_then(|reply| {
                validate_scan_reply(&reply, &raw)?;
                Ok(reply)
            })
        }
        .map_err(|source| ClamonaccError::ScanRead {
            diagnostic,
            source: Box::new(source),
        })?;
        *poisoned |= matches!(reply, Reply::Error { .. });
        crate::eventloop::note_detection(&reply);
        replies.push(reply);
        if replies.len() > 65536 {
            return Err(reply_error(raw, "session scan exceeds reply count bound"));
        }
    }
}
async fn send_scan_command(
    session: &mut Session,
    command: Command<'_>,
    poisoned: &mut bool,
) -> Result<(), ClamonaccError> {
    match send_command(session.socket.get_mut(), command).await {
        Err(
            error @ ClamonaccError::ScanSend {
                read_reply: true, ..
            },
        ) => {
            // A partial payload may already have a FOUND/ERROR reply. Finish
            // the write half so the peer can observe truncation and close;
            // never return this session to the pool even after a valid reply.
            *poisoned = true;
            let _ = crate::worker::stderr_line(format!("Clamonacc: {error}").as_bytes());
            let _ = session.socket.get_mut().shutdown().await;
            Ok(())
        }
        result => result,
    }
}
impl Drop for PooledConn {
    fn drop(&mut self) {
        if let Some(mut slot) = self.slot.take() {
            if slot.session.is_none() {
                self.inner.healthy[slot.id].store(false, Ordering::Release);
            }
            if self.inner.permits.is_closed() {
                slot.session = None;
            } else {
                lock(&self.inner.slots).push_back(slot);
            }
        }
        // _permit drops after slot return, so a waking acquirer finds its slot.
    }
}
fn validate_scan_reply(reply: &Reply, raw: &[u8]) -> Result<(), ClamonaccError> {
    match reply {
        Reply::Ok { .. } | Reply::Found { .. } | Reply::Error { .. } => Ok(()),
        _ => Err(reply_error(raw.to_vec(), format!("scan failed: {reply:?}"))),
    }
}
async fn session_reply(
    session: &mut Session,
    partial: &mut Vec<u8>,
) -> Result<Reply, ClamonaccError> {
    session_reply_mode(session, partial, false).await
}
async fn session_reply_mode(
    session: &mut Session,
    partial: &mut Vec<u8>,
    scanning: bool,
) -> Result<Reply, ClamonaccError> {
    let receive_error = |source| {
        if scanning {
            ClamonaccError::ScanRead {
                diagnostic: ScanReadDiagnostic::Silent,
                source: Box::new(source),
            }
        } else {
            source
        }
    };
    let prefix = format!("{}: ", session.next_id);
    let raw = if scanning {
        read_scan_frame(&mut session.socket, prefix.as_bytes(), partial).await?
    } else {
        read_frame(&mut session.socket, false, partial)
            .await?
            .ok_or_else(|| reply_error(Vec::new(), "empty session reply"))?
    };
    let body = raw.strip_prefix(prefix.as_bytes()).ok_or_else(|| {
        reply_error(
            raw.clone(),
            format!("session reply expected id {}", session.next_id),
        )
    })?;
    let reply = parse_reply(body).map_err(receive_error)?;
    session.next_id = session
        .next_id
        .checked_add(1)
        .ok_or_else(|| reply_error(raw.clone(), "session id exhausted; reconnect required"))?;
    Ok(reply)
}
/// The C receive buffer is PATH_MAX + 1024 bytes, including its NUL.
/// Session IDs are framing and do not consume the source reply-byte budget.
///
/// Records are taken from the buffer in blocks, not one byte per await: a
/// reader that returns a block holds the bytes after a record's terminator for
/// the next call, so the buffer must live as long as the connection (as the C
/// receiver's does) and a record read here costs one wake-up per arrival.
async fn read_scan_frame<R>(
    socket: &mut R,
    prefix: &[u8],
    raw: &mut Vec<u8>,
) -> Result<Vec<u8>, ClamonaccError>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    let failure = |diagnostic, raw: &Vec<u8>, context: &str| ClamonaccError::ScanRead {
        diagnostic,
        source: Box::new(reply_error(raw.clone(), context)),
    };
    let limit = prefix.len() + 5120;
    while raw.len() < limit {
        let room = limit - raw.len();
        let outcome = async {
            let block = socket.fill_buf().await?;
            if block.is_empty() {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            // Take up to the terminator, which ends the record and is not part
            // of it, or as much as the bound still allows.
            let (taken, terminated) = match block.iter().position(|&byte| byte == 0) {
                Some(at) if at < room => (at + 1, true),
                _ => (block.len().min(room), false),
            };
            raw.extend_from_slice(&block[..taken - usize::from(terminated)]);
            socket.consume(taken);
            Ok::<_, io::Error>(terminated)
        }
        .await;
        match outcome {
            Ok(true) => return Ok(std::mem::take(raw)),
            Ok(false) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                let body = raw.strip_prefix(prefix).unwrap_or(raw);
                let diagnostic = if error.kind() == io::ErrorKind::UnexpectedEof && body.is_empty()
                {
                    ScanReadDiagnostic::NoReply
                } else if body == b"UNKNOWN COMMAND\n" {
                    ScanReadDiagnostic::Rejected
                } else {
                    ScanReadDiagnostic::Communication
                };
                return Err(failure(
                    diagnostic,
                    raw,
                    &format!("incomplete pool reply: {error}"),
                ));
            }
        }
    }
    Err(failure(
        ScanReadDiagnostic::Overlong,
        raw,
        "scan reply exceeds 5120 bytes",
    ))
}
async fn read_frame<R: tokio::io::AsyncRead + Unpin>(
    socket: &mut R,
    allow_eof: bool,
    raw: &mut Vec<u8>,
) -> Result<Option<Vec<u8>>, ClamonaccError> {
    while raw.len() < 65536 {
        match socket.read_u8().await {
            Ok(0) => return Ok(Some(std::mem::take(raw))),
            Ok(b) => raw.push(b),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && raw.is_empty() && allow_eof => {
                return Ok(None)
            }
            Err(e) => {
                return Err(reply_error(
                    raw.clone(),
                    format!("incomplete pool reply: {e}"),
                ))
            }
        }
    }
    Err(reply_error(raw.clone(), "pool reply exceeds 65536 bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_pathname_connect_failure_keeps_exchange_custody_and_errno() {
        let root =
            std::env::temp_dir().join(format!("clamonacc-connect-error-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("socket");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let pool = ClamdPool::preconnect(Endpoint::Unix(path.clone()), 1, Options::default())
            .await
            .unwrap();
        drop(listener);
        std::fs::remove_file(&path).unwrap();
        let result = pool
            .acquire()
            .await
            .unwrap()
            .scan(ScanRequest::Path(std::path::Path::new("/clean")))
            .await;
        pool.shutdown().await;
        std::fs::remove_dir(&root).unwrap();
        let error = result.unwrap_err();
        assert!(
            crate::worker::exchange_failed(&error),
            "connection failure escaped scan settlement: {error:?}"
        );
        let ClamonaccError::ScanSend {
            read_reply: false,
            source,
        } = error
        else {
            panic!("wrong error {error:?}")
        };
        assert!(
            matches!(*source, ClamonaccError::Io { source, .. } if source.raw_os_error() == Some(libc::ENOENT))
        );
    }

    // OnAccessCurlTimeout is the deadline of every exchange with clamd, and a
    // zero deadline is none: it is refused before any connection is made, for
    // a pool that starts sessions and for one that only preconnects, naming
    // the option the user wrote.
    #[tokio::test]
    async fn a_zero_curl_timeout_is_rejected_naming_the_option() {
        let options = Options {
            curl_timeout: Duration::ZERO,
            ..Options::default()
        };
        let endpoint = Endpoint::Unix("/dev/null/not-a-socket".into());
        for error in [
            ClamdPool::new(endpoint.clone(), 1, options.clone())
                .await
                .err()
                .unwrap(),
            ClamdPool::preconnect(endpoint, 1, options)
                .await
                .err()
                .unwrap(),
        ] {
            assert!(
                matches!(error, ClamonaccError::Config { ref option, .. } if option == "OnAccessCurlTimeout"),
                "{error}"
            );
        }
    }

    // ---- read_scan_frame, driven by an in-memory reader so no result depends on timing or a socket ----

    /// The error as `read_scan_frame` reports it: diagnostic, the bytes kept, the context string.
    type ReadFailure = (ScanReadDiagnostic, Vec<u8>, String);

    fn failure_of(error: ClamonaccError) -> ReadFailure {
        let ClamonaccError::ScanRead { diagnostic, source } = &error else {
            panic!("not a ScanRead error: {error:?}")
        };
        let ClamonaccError::ClamdReply { bytes, context } = &**source else {
            panic!("ScanRead without a ClamdReply source: {error:?}")
        };
        (*diagnostic, bytes.clone(), context.clone())
    }

    /// A reader whose every fill is scripted, so fragmented arrival and `Interrupted` can be
    /// produced on demand instead of hoped for. It counts its fills: how many reads a record
    /// cost is the block test's one assertion, and it needs no clock.
    struct Scripted {
        steps: std::collections::VecDeque<Step>,
        buffer: Vec<u8>,
        /// awaited single-byte reads (`read_u8`), as a byte-at-a-time reader makes them
        reads: usize,
        /// awaited buffer fills (`fill_buf`), as a block reader makes them
        fills: usize,
    }
    enum Step {
        Bytes(&'static [u8]),
        Interrupted,
    }
    impl Scripted {
        fn new(steps: Vec<Step>) -> Self {
            Self {
                steps: steps.into(),
                buffer: Vec::new(),
                reads: 0,
                fills: 0,
            }
        }
    }
    impl tokio::io::AsyncRead for Scripted {
        // Serves the same script one call at a time, so a byte-at-a-time reader can be measured
        // against it: every call is one awaited read, exactly as read_u8 is on a socket.
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            out: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let this = self.get_mut();
            this.reads += 1;
            if this.buffer.is_empty() {
                match this.steps.pop_front() {
                    None => return std::task::Poll::Ready(Ok(())),
                    Some(Step::Bytes(bytes)) => this.buffer = bytes.to_vec(),
                    Some(Step::Interrupted) => {
                        return std::task::Poll::Ready(Err(std::io::ErrorKind::Interrupted.into()))
                    }
                }
            }
            let n = out.remaining().min(1).min(this.buffer.len());
            out.put_slice(&this.buffer[..n]);
            this.buffer.drain(..n);
            std::task::Poll::Ready(Ok(()))
        }
    }
    impl tokio::io::AsyncBufRead for Scripted {
        fn poll_fill_buf(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<&[u8]>> {
            let this = self.get_mut();
            this.fills += 1;
            if this.buffer.is_empty() {
                match this.steps.pop_front() {
                    None => return std::task::Poll::Ready(Ok(&[])),
                    Some(Step::Bytes(bytes)) => this.buffer = bytes.to_vec(),
                    Some(Step::Interrupted) => {
                        return std::task::Poll::Ready(Err(std::io::ErrorKind::Interrupted.into()))
                    }
                }
            }
            std::task::Poll::Ready(Ok(&this.buffer))
        }
        fn consume(mut self: std::pin::Pin<&mut Self>, amount: usize) {
            self.buffer.drain(..amount);
        }
    }

    // The first seven tests pin the diagnostics every branch reports: record, bound, close, refusal
    // and interruption. The last two pin that a record is read in blocks, not one byte per await.

    #[tokio::test]
    async fn a_record_ends_at_its_terminator_and_leaves_the_rest_for_the_next_call() {
        let mut socket = Scripted::new(vec![Step::Bytes(b"a\0bb\0")]);
        let mut raw = Vec::new();
        assert_eq!(
            read_scan_frame(&mut socket, b"", &mut raw).await.unwrap(),
            b"a"
        );
        assert!(raw.is_empty(), "raw is taken, not kept: {raw:?}");
        assert_eq!(
            read_scan_frame(&mut socket, b"", &mut raw).await.unwrap(),
            b"bb"
        );
        let failure = failure_of(
            read_scan_frame(&mut socket, b"", &mut raw)
                .await
                .unwrap_err(),
        );
        assert_eq!(failure.0, ScanReadDiagnostic::NoReply);
        assert!(failure.1.is_empty());
        assert_eq!(failure.2, "incomplete pool reply: unexpected end of file");
        // An empty record is a successful, empty reply, not a close.
        let mut socket = Scripted::new(vec![Step::Bytes(b"\0")]);
        assert_eq!(
            read_scan_frame(&mut socket, b"", &mut raw).await.unwrap(),
            b""
        );
    }

    #[tokio::test]
    async fn a_bare_close_is_no_reply() {
        let mut socket = Scripted::new(vec![]);
        let mut raw = Vec::new();
        let failure = failure_of(
            read_scan_frame(&mut socket, b"", &mut raw)
                .await
                .unwrap_err(),
        );
        assert_eq!(failure.0, ScanReadDiagnostic::NoReply);
        assert!(failure.1.is_empty());
        assert_eq!(failure.2, "incomplete pool reply: unexpected end of file");
    }

    #[tokio::test]
    async fn an_unterminated_record_is_a_communication_failure() {
        let mut socket = Scripted::new(vec![Step::Bytes(b"unfinished")]);
        let mut raw = Vec::new();
        let failure = failure_of(
            read_scan_frame(&mut socket, b"", &mut raw)
                .await
                .unwrap_err(),
        );
        assert_eq!(failure.0, ScanReadDiagnostic::Communication);
        assert_eq!(failure.1, b"unfinished");
        assert_eq!(failure.2, "incomplete pool reply: unexpected end of file");
    }

    #[tokio::test]
    async fn an_unterminated_refusal_is_rejected() {
        let mut socket = Scripted::new(vec![Step::Bytes(b"UNKNOWN COMMAND\n")]);
        let mut raw = Vec::new();
        let failure = failure_of(
            read_scan_frame(&mut socket, b"", &mut raw)
                .await
                .unwrap_err(),
        );
        assert_eq!(failure.0, ScanReadDiagnostic::Rejected);
        assert_eq!(failure.1, b"UNKNOWN COMMAND\n");
        let mut socket = Scripted::new(vec![Step::Bytes(b"1: UNKNOWN COMMAND\n")]);
        let mut raw = Vec::new();
        let failure = failure_of(
            read_scan_frame(&mut socket, b"1: ", &mut raw)
                .await
                .unwrap_err(),
        );
        assert_eq!(failure.0, ScanReadDiagnostic::Rejected);
        assert_eq!(failure.1, b"1: UNKNOWN COMMAND\n");
    }

    #[tokio::test]
    async fn a_prefix_then_close_is_no_reply() {
        let mut socket = Scripted::new(vec![Step::Bytes(b"1: ")]);
        let mut raw = Vec::new();
        let failure = failure_of(
            read_scan_frame(&mut socket, b"1: ", &mut raw)
                .await
                .unwrap_err(),
        );
        assert_eq!(failure.0, ScanReadDiagnostic::NoReply);
        assert_eq!(failure.1, b"1: ");
    }

    fn leaked(bytes: Vec<u8>) -> &'static [u8] {
        Box::leak(bytes.into_boxed_slice())
    }

    #[tokio::test]
    async fn a_record_of_the_buffer_size_without_a_terminator_is_overlong() {
        // 6,000 bytes and no NUL: Overlong at exactly 5,120 bytes kept.
        let six_thousand = leaked(vec![b'x'; 6000]);
        let mut socket = Scripted::new(vec![Step::Bytes(six_thousand)]);
        let mut raw = Vec::new();
        let failure = failure_of(
            read_scan_frame(&mut socket, b"", &mut raw)
                .await
                .unwrap_err(),
        );
        assert_eq!(failure.0, ScanReadDiagnostic::Overlong);
        assert_eq!(failure.1.len(), 5120);
        assert_eq!(failure.1, six_thousand[..5120]);
        assert_eq!(failure.2, "scan reply exceeds 5120 bytes");

        // With a session prefix the prefix is framing and does not consume the 5,120-byte budget:
        // the bound is prefix.len() + 5,120 = 5,123 bytes held, all of them kept and reported.
        let mut prefixed = b"1: ".to_vec();
        prefixed.extend_from_slice(&vec![b'y'; 5120]);
        let mut socket = Scripted::new(vec![Step::Bytes(leaked(prefixed))]);
        let mut raw = Vec::new();
        let failure = failure_of(
            read_scan_frame(&mut socket, b"1: ", &mut raw)
                .await
                .unwrap_err(),
        );
        assert_eq!(failure.0, ScanReadDiagnostic::Overlong);
        assert_eq!(failure.1.len(), 5123);
        assert_eq!(&failure.1[..3], b"1: ");

        // The longest record that fits: one byte short of the bound, then the NUL. 5,122 bytes of
        // record including the prefix. The NUL terminates it and is not part of what is returned.
        let mut fits = b"1: ".to_vec();
        fits.extend_from_slice(&vec![b'z'; 5119]);
        fits.push(0);
        let fits = leaked(fits);
        let mut socket = Scripted::new(vec![Step::Bytes(fits)]);
        let mut raw = Vec::new();
        let record = read_scan_frame(&mut socket, b"1: ", &mut raw)
            .await
            .unwrap();
        assert_eq!(record.len(), 5122);
        assert_eq!(record, fits[..5122]);

        // One byte more, and the NUL comes too late.
        let mut late = b"1: ".to_vec();
        late.extend_from_slice(&vec![b'z'; 5120]);
        late.push(0);
        let mut socket = Scripted::new(vec![Step::Bytes(leaked(late))]);
        let mut raw = Vec::new();
        let failure = failure_of(
            read_scan_frame(&mut socket, b"1: ", &mut raw)
                .await
                .unwrap_err(),
        );
        assert_eq!(failure.0, ScanReadDiagnostic::Overlong);
        assert_eq!(failure.1.len(), 5123);

        // One byte short of the bound with NO terminator: the bound is not reached, so the close is a
        // communication failure, not Overlong.
        let mut short = b"1: ".to_vec();
        short.extend_from_slice(&vec![b'y'; 5119]);
        let mut socket = Scripted::new(vec![Step::Bytes(leaked(short))]);
        let mut raw = Vec::new();
        let failure = failure_of(
            read_scan_frame(&mut socket, b"1: ", &mut raw)
                .await
                .unwrap_err(),
        );
        assert_eq!(failure.0, ScanReadDiagnostic::Communication);
        assert_eq!(failure.1.len(), 5122);

        // Bytes already held when the call begins count toward the bound.
        let more = leaked(vec![b'w'; 1000]);
        let mut socket = Scripted::new(vec![Step::Bytes(more)]);
        let mut raw = vec![b'v'; 5000];
        let failure = failure_of(
            read_scan_frame(&mut socket, b"", &mut raw)
                .await
                .unwrap_err(),
        );
        assert_eq!(failure.0, ScanReadDiagnostic::Overlong);
        assert_eq!(failure.1.len(), 5120);
        assert_eq!(&failure.1[..5000], &[b'v'; 5000][..]);
        assert_eq!(&failure.1[5000..], &[b'w'; 120][..]);
    }

    #[tokio::test]
    async fn an_interrupted_read_is_retried() {
        let mut interrupted = Scripted::new(vec![Step::Interrupted, Step::Bytes(b"stream: OK\0")]);
        let mut raw = Vec::new();
        let with_interrupt = read_scan_frame(&mut interrupted, b"", &mut raw)
            .await
            .unwrap();
        let mut plain = Scripted::new(vec![Step::Bytes(b"stream: OK\0")]);
        let mut raw = Vec::new();
        let without = read_scan_frame(&mut plain, b"", &mut raw).await.unwrap();
        assert_eq!(with_interrupt, without);
        assert_eq!(with_interrupt, b"stream: OK");
    }

    #[tokio::test]
    async fn a_record_arriving_in_fragments_is_joined() {
        let mut socket = Scripted::new(vec![
            Step::Bytes(b"str"),
            Step::Bytes(b"eam: "),
            Step::Bytes(b"OK\0"),
        ]);
        let mut raw = Vec::new();
        assert_eq!(
            read_scan_frame(&mut socket, b"", &mut raw).await.unwrap(),
            b"stream: OK"
        );
        // One fill per arrival, never one per byte.
        assert_eq!(socket.reads, 0);
        assert_eq!(socket.fills, 3);
    }

    #[tokio::test]
    async fn a_record_is_read_in_blocks() {
        // The guard against a return to one byte per await: a 6,000-byte record must cost a
        // handful of reads, not 5,121 of them. It needs no clock, so it cannot flake.
        let six_thousand = leaked(vec![b'x'; 6000]);
        let mut socket = Scripted::new(vec![Step::Bytes(six_thousand)]);
        let mut raw = Vec::new();
        let failure = failure_of(
            read_scan_frame(&mut socket, b"", &mut raw)
                .await
                .unwrap_err(),
        );
        assert_eq!(failure.0, ScanReadDiagnostic::Overlong);
        assert_eq!(failure.1.len(), 5120);
        assert_eq!(
            socket.reads, 0,
            "a bound-sized record cost {} single-byte reads: one byte per await is back",
            socket.reads
        );
        // Measured: the block reader takes exactly one fill for a record that arrives whole and
        // has no terminator, be it 16 bytes or 6,000. Tighter than "a handful" on purpose.
        assert_eq!(
            socket.fills, 1,
            "a bound-sized record took {} buffer reads; one was expected",
            socket.fills
        );
    }
}
