//! Cooperative nonblocking fanotify producer and bounded scan dispatch.
use crate::fanotify::readiness::Watched;
use crate::{
    error::ClamonaccError,
    excludes::owner::Decision,
    fanotify::{decoder::DecodedEvent, Event, Fanotify, GroupKind},
    policy::ScanResult,
    queue::{EventQueue, EventQueueHandle},
    worker::ScanOutput,
};
use std::{
    future::Future,
    os::{
        fd::{AsFd, AsRawFd},
        unix::ffi::OsStrExt,
    },
    sync::Arc,
    time::Duration,
};
use tokio::io::unix::{AsyncFd, AsyncFdReadyGuard};
pub trait OwnerCheck: Send + Sync + 'static {
    fn check(&self, pid: u32) -> impl Future<Output = Result<Decision, ClamonaccError>> + Send;
}
/// The directory stream's consumer. A directory event carries no permission
/// response, so the sink may wait for capacity: a burst of new directories
/// slows the producer instead of stopping the scanner.
pub trait DddSink: Send + Sync + 'static {
    fn directory_event(
        &self,
        event: &DecodedEvent,
    ) -> impl Future<Output = Result<(), ClamonaccError>> + Send;
}
/// The worker supplies scanning and actions, returning its final aggregate result.
/// Implementations must return errors rather than panic, must terminate, and
/// must never write fanotify responses; this dispatcher owns those responses.
pub trait Scanner: Send + Sync + 'static {
    /// Notification after a successful kernel permission response. Diagnostic
    /// implementations must not fail the response they describe.
    fn answered(&self, _event: &Event, _response: crate::fanotify::Response) {}
    /// Broad subscriptions must filter before owner-error permission policy.
    fn in_scope(&self, _event: &Event) -> Result<bool, ClamonaccError> {
        Ok(true)
    }
    fn queued_execution(&self) {}
    /// One scan failed for a local reason and was settled, or one event's file
    /// could not be opened; say so.
    fn scan_failed(&self, _error: &ClamonaccError) {}

    fn scan(
        &self,
        event: &Event,
    ) -> impl Future<Output = Result<ScanResult, ClamonaccError>> + Send;
}
pub trait Clock: Send + Sync + 'static {
    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send;
}
pub struct TokioClock;
impl Clock for TokioClock {
    async fn sleep(&self, d: Duration) {
        tokio::time::sleep(d).await;
    }
}
#[derive(Clone, Copy)]
pub struct ThrottlePolicy {
    pub exhausted: Duration,
    pub poll: Duration,
}
impl Default for ThrottlePolicy {
    fn default() -> Self {
        Self {
            exhausted: Duration::from_secs(3),
            poll: Duration::from_millis(5),
        }
    }
}
/// Group MUST be nonblocking. Timer polling bounds idle CPU and shutdown latency;
/// all blocking owner/NSS operations belong in OwnerCheck's blocking adapter.
/// To stop, send true through shutdown and await run. Dropping/aborting run or
/// panicking inside an injected collaborator cannot preserve permission custody.
pub struct EventLoop<F: Fanotify, O, D, S, C = TokioClock> {
    pub fanotify: Arc<F>,
    pub content_group: Arc<F::Group>,
    pub directory_group: Arc<F::Group>,
    pub owner: O,
    pub ddd: D,
    pub scanner: Arc<S>,
    pub clock: C,
    pub throttle: ThrottlePolicy,
    pub sender: EventQueueHandle,
    pub queue: EventQueue,
    pub shutdown: tokio::sync::watch::Receiver<bool>,
    pub deny_on_error: bool,
    /// Set by the CLI with --verbose: the C client's two per-event lines
    /// (fanotif.c), written to stdout and the log. None prints neither.
    pub verbose: Option<Arc<dyn ScanOutput>>,
}
impl<F: Fanotify + 'static, O: OwnerCheck, D: DddSink, S: Scanner, C: Clock>
    EventLoop<F, O, D, S, C>
{
    /// Stop admission, finish active scans and settle queued permissions on all
    /// returned errors and cooperative shutdown. A failed response is reported,
    /// never retried: exactly-once attempts cannot guarantee a successful write
    /// when the kernel group is unavailable.
    ///
    /// A stop signal ends this differently from a clean group closure, by the
    /// shutdown rule: only the accesses HELD by prevention —
    /// executions — are finished; everything else queued is answered, not
    /// scanned; permission events still unread in the group are read and
    /// answered too, so no held execution is left to the group's close. The
    /// whole drain is bounded: the join of in-flight scans, the stop-window
    /// dispatch and the group drain together may not outlive this deadline,
    /// which is set from the service's stop timeout (systemd's default 90 s
    /// measured with `busctl get-property ... DefaultTimeoutStopUSec`), less a
    /// margin for the process's own exit. This differs from the C client,
    /// which waits for its whole thread pool unconditionally.
    pub async fn run(self) -> Result<(), ClamonaccError> {
        const SERVICE_STOP_TIMEOUT: Duration = Duration::from_secs(90);
        const EXIT_MARGIN: Duration = Duration::from_secs(10);
        self.run_with_stop_window(SERVICE_STOP_TIMEOUT - EXIT_MARGIN)
            .await
    }
    pub(crate) async fn run_with_stop_window(
        mut self,
        window: Duration,
    ) -> Result<(), ClamonaccError> {
        let mut jobs = tokio::task::JoinSet::new();
        let (expire, expired) = tokio::sync::watch::channel(false);
        let cutoff = Cutoff {
            expired,
            answered: Arc::default(),
        };
        let mut held = Held::default();
        let outcome = self.drive(&mut jobs, &cutoff, &mut held).await;
        let signal_stop = matches!(outcome, Ok(false));
        if signal_stop && !jobs.is_empty() {
            if let Some(output) = &self.verbose {
                let _ = output.write(b"ClamScanQueue: stop requested");
            }
        }
        // One deadline for the whole stop, taken when the stop is known: the
        // join of in-flight scans, the queued-execution scans and the group
        // drain all share it, so their sum cannot outlive it.
        let stop_deadline = tokio::time::Instant::now() + window;
        // Never abort workers: they own permission custody through response.
        // On a signal stop the wait is bounded by the service stop timeout:
        // the pool's in-flight scans are the only work that may hold an
        // execution, and systemd kills the process at the timeout anyway.
        let mut error = outcome.is_err();
        let mut worker_error = None;
        let mut joined_before_deadline = 0usize;
        // Owners first, while the scans in flight go on: an access that needs
        // no scan must not wait behind those that do.
        let mut unscanned = held.unscanned;
        let mut waiting = Vec::new();
        let lookups_end = stop_deadline.min(tokio::time::Instant::now() + LOOKUPS_AT_STOP);
        for Waiting { event, checked } in held.waiting {
            if checked || !signal_stop {
                waiting.push(event);
                continue;
            }
            let response = match self
                .unscanned_at_stop(&event, lookups_end, &mut held.lookups_hang)
                .await
            {
                Ok(None) => {
                    waiting.push(event);
                    continue;
                }
                Ok(Some(response)) => response,
                Err(e) => {
                    worker_error.get_or_insert(e);
                    fallback(self.deny_on_error)
                }
            };
            unscanned += 1;
            if let Err(e) = answer_unscanned(
                &*self.fanotify,
                &*self.content_group,
                &*self.scanner,
                &event,
                response,
            ) {
                worker_error.get_or_insert(e);
            }
        }
        if signal_stop {
            let _ = tokio::time::timeout_at(stop_deadline, async {
                while let Some(result) = jobs.join_next().await {
                    joined_before_deadline += 1;
                    if let Err(e) = joined(result) {
                        worker_error.get_or_insert(e);
                        error = true;
                    }
                }
            })
            .await;
            // What still runs at the deadline is cut off: each scan is given
            // up at its next wait, and its task answers the access it holds.
            // The queue's close below waits for these same tasks.
            let _ = expire.send(true);
            while let Some(result) = jobs.join_next().await {
                if let Err(e) = joined(result) {
                    worker_error.get_or_insert(e);
                    error = true;
                }
            }
        } else {
            while let Some(result) = jobs.join_next().await {
                if let Err(e) = joined(result) {
                    worker_error.get_or_insert(e);
                    error = true;
                }
            }
        }
        let scan_remaining = matches!(outcome, Ok(true)) && !error;
        let remaining = self.queue.close().await;
        let mut settled_permissions = 0usize;
        let mut dropped_scans = 0usize;
        let mut answered_at_deadline = cutoff.answered.load(std::sync::atomic::Ordering::SeqCst);
        for event in remaining.into_iter().chain(waiting) {
            let result = if scan_remaining {
                settled_scan(
                    &*self.scanner,
                    scan_and_respond(
                        &*self.fanotify,
                        &*self.content_group,
                        &*self.scanner,
                        &event,
                        self.deny_on_error,
                    )
                    .await,
                )
            } else if signal_stop && permission(&event) {
                // The owner's rule, at a stop signal only: a held execution
                // is answered after the scan it still gets, never merely
                // allowed at fallback. An error exit keeps the old settling:
                // the fallback answer, so a failing loop denies exactly as
                // the batch cleanup does. Past the stop deadline the scan is
                // skipped and the fallback answer is written instead, so a
                // queue of held executions cannot each spend a full scan
                // deadline after the join already used the window.
                if tokio::time::Instant::now() < stop_deadline {
                    settled_permissions += 1;
                    if let Some(output) = &self.verbose {
                        let _ = output.write(
                            format!(
                                "ClamScanQueue: finishing held execution pid {}",
                                event.metadata.pid
                            )
                            .as_bytes(),
                        );
                    }
                    let detected = Detected::default();
                    match tokio::time::timeout_at(
                        stop_deadline,
                        detected.watch(scan_and_respond(
                            &*self.fanotify,
                            &*self.content_group,
                            &*self.scanner,
                            &event,
                            self.deny_on_error,
                        )),
                    )
                    .await
                    {
                        Ok(result) => settled_scan(&*self.scanner, result),
                        Err(_) => {
                            answered_at_deadline += 1;
                            detected.settle(
                                &*self.fanotify,
                                &*self.content_group,
                                &*self.scanner,
                                &event,
                                self.deny_on_error,
                            )
                        }
                    }
                } else {
                    answered_at_deadline += 1;
                    answer_unscanned(
                        &*self.fanotify,
                        &*self.content_group,
                        &*self.scanner,
                        &event,
                        fallback(self.deny_on_error),
                    )
                }
            } else {
                dropped_scans += 1;
                if let Some(output) = &self.verbose {
                    let _ = output.write(
                        format!(
                            "ClamScanQueue: dropped notification pid {}",
                            event.metadata.pid
                        )
                        .as_bytes(),
                    );
                }
                answer_unscanned(
                    &*self.fanotify,
                    &*self.content_group,
                    &*self.scanner,
                    &event,
                    fallback(self.deny_on_error),
                )
            };
            if let Err(e) = result {
                worker_error.get_or_insert(e);
            }
        }
        let mut drained_from_group = 0usize;
        if signal_stop {
            drained_from_group = answer_pending(
                &*self.fanotify,
                &*self.content_group,
                &*self.scanner,
                self.deny_on_error,
                self.verbose.as_deref(),
            );
        }
        if signal_stop
            && joined_before_deadline
                + dropped_scans
                + settled_permissions
                + answered_at_deadline
                + unscanned
                + drained_from_group
                > 0
        {
            if let Some(output) = &self.verbose {
                let _ = output.write(
                    format!(
                        "ClamScanQueue: stop: {joined_before_deadline} scans finished, {dropped_scans} dropped, {settled_permissions} held executions answered, {answered_at_deadline} answered at the stop deadline, {drained_from_group} events drained from the group, {unscanned} answered without a scan"
                    )
                    .as_bytes(),
                );
            }
        }
        outcome?;
        if let Some(error) = worker_error {
            return Err(error);
        }
        Ok(())
    }
    /// The answer at a stop for an execution whose scope and owner were not
    /// looked at yet, or None if it is to be scanned. Once a lookup hangs no
    /// other is tried: each would hold the stop up as long.
    async fn unscanned_at_stop(
        &self,
        event: &Event,
        deadline: tokio::time::Instant,
        lookups_hang: &mut bool,
    ) -> Result<Option<crate::fanotify::Response>, ClamonaccError> {
        if !self.scanner.in_scope(event)? {
            return Ok(Some(crate::fanotify::Response::Allow));
        }
        let until = deadline.min(tokio::time::Instant::now() + LOOKUP_GRACE);
        let decision = if *lookups_hang {
            None
        } else {
            let check = self.owner.check(event.metadata.pid as u32);
            tokio::time::timeout_at(until, check).await.ok()
        };
        let Some(decision) = decision else {
            *lookups_hang = true;
            return Ok(Some(fallback(self.deny_on_error)));
        };
        let verdict =
            crate::policy::owner_short_circuit(&decision?, &event.metadata, self.deny_on_error);
        Ok(verdict.map(|verdict| match verdict {
            crate::policy::Verdict::Deny => crate::fanotify::Response::Deny,
            _ => crate::fanotify::Response::Allow,
        }))
    }
    // true = clean group closure: finish admitted scans. false = signal stop.
    async fn drive(
        &mut self,
        jobs: &mut tokio::task::JoinSet<Result<(), ClamonaccError>>,
        cutoff: &Cutoff,
        held: &mut Held,
    ) -> Result<bool, ClamonaccError> {
        // The sink is borrowed apart from everything else the loop owns. A
        // directory event can hold the loop for a long wait on it, while the
        // rest of the loop goes on reading its content group; the two cannot
        // both borrow the whole loop.
        let EventLoop {
            fanotify,
            content_group,
            directory_group,
            owner,
            ddd,
            scanner,
            clock,
            throttle,
            sender,
            queue,
            shutdown,
            deny_on_error,
            verbose,
        } = self;
        let mut lane = Lane {
            fanotify,
            content_group,
            directory_group,
            owner,
            scanner,
            clock,
            throttle,
            sender,
            queue,
            shutdown,
            deny_on_error: *deny_on_error,
            verbose,
            cutoff,
            held,
            sink: std::marker::PhantomData,
        };
        let mut groups = Groups::new(
            Arc::clone(lane.content_group),
            Arc::clone(lane.directory_group),
        );
        // What a read needs, bound before the loop: a turn waits on these
        // while the loop's other branches borrow the scan queue. The kernel
        // behind its Arc, as a read needs `&F`, not `&Arc<F>`.
        let fanotify: &F = lane.fanotify.as_ref();
        let (clock, throttle) = (lane.clock, lane.throttle);
        loop {
            if *lane.shutdown.borrow() {
                return Ok(false);
            }
            // Alternate preference so a busy or throttled group cannot
            // monopolize reads from the other descriptor.
            let taken = tokio::select! {
                biased;
                _ = lane.shutdown.changed() => { if *lane.shutdown.borrow() || lane.shutdown.has_changed().is_err() { return Ok(false); } continue; },
                result = jobs.join_next(), if !jobs.is_empty() => { joined(result.expect("nonempty jobs"))?; continue; },
                job = lane.queue.recv() => { if let Some(job)=job { lane.dispatch(job,jobs); } continue; },
                taken = groups.read_either(fanotify, clock, throttle) => taken?,
            };
            match taken {
                Taken::Batch(kind, events) => {
                    if lane.routed(kind, events, jobs, &mut groups, &*ddd).await? == Flow::Stop {
                        return Ok(false);
                    }
                }
                Taken::Unopened(error) => lane.scanner.scan_failed(&error),
                Taken::Nothing => {}
            }
            if groups.both_closed() {
                return Ok(true);
            }
        }
    }
}
/// Everything the event loop owns but its directory sink, borrowed. While
/// one directory event waits for the sink, the rest of the loop works
/// through this.
struct Lane<'a, F: Fanotify, O, S, C, D> {
    fanotify: &'a Arc<F>,
    content_group: &'a Arc<F::Group>,
    directory_group: &'a Arc<F::Group>,
    owner: &'a mut O,
    scanner: &'a Arc<S>,
    clock: &'a C,
    throttle: &'a ThrottlePolicy,
    sender: &'a EventQueueHandle,
    queue: &'a mut EventQueue,
    shutdown: &'a mut tokio::sync::watch::Receiver<bool>,
    deny_on_error: bool,
    verbose: &'a Option<Arc<dyn ScanOutput>>,
    cutoff: &'a Cutoff,
    held: &'a mut Held,
    /// The sink's type, which the lane's impl is written against.
    sink: std::marker::PhantomData<fn(&'a D)>,
}
/// An execution that was read but had no place in the scan queue yet when a
/// stop was asked for. It is finished with the queued ones.
struct Waiting {
    event: Event,
    /// Its scope and owner were looked at, and it is to be scanned.
    checked: bool,
}
/// What the loop still holds unanswered when it ends for a stop.
#[derive(Default)]
struct Held {
    waiting: Vec<Waiting>,
    /// An owner lookup did not end in time. No other is tried.
    lookups_hang: bool,
    /// Executions the stop already answered without a scan.
    unscanned: usize,
}
/// How long a stop waits for an owner lookup, which can hang on a directory
/// service that does not answer.
const LOOKUP_GRACE: Duration = Duration::from_secs(1);
/// How long a stop spends on all of them. The rest of the window is the scans'.
const LOOKUPS_AT_STOP: Duration = Duration::from_secs(5);
/// The end of the stop window, as the scans in flight see it.
#[derive(Clone)]
struct Cutoff {
    expired: tokio::sync::watch::Receiver<bool>,
    /// Held accesses answered because the window ended before their scan.
    answered: Arc<std::sync::atomic::AtomicUsize>,
}
/// What one read of a group came to.
enum Taken {
    /// Events to route now.
    Batch(GroupKind, Vec<Event>),
    /// One event's file could not be opened, and it is time to say so.
    Unopened(ClamonaccError),
    /// Nothing to route: the group was empty, its read failed and is backed
    /// off, or its descriptor is gone.
    Nothing,
}
/// How a read batch was routed to its end, or how the wait on the sink for
/// one directory event ended, when neither failed.
#[derive(Debug, PartialEq, Eq)]
enum Flow {
    /// Every event was routed; the event was admitted.
    On,
    /// A stop was asked for: the batch's permissions are settled, and the
    /// event is not admitted.
    Stop,
}
const CONTENT: usize = 0;
const DIRECTORY: usize = 1;
/// Both groups' read state: their epoll registrations, whether each is
/// closed, and when each may be read again. It owns its own references to the
/// groups, so it borrows nothing from the loop.
struct Groups<G: AsFd> {
    groups: [Arc<G>; 2],
    watch: [Option<AsyncFd<Watched<G>>>; 2],
    closed: [bool; 2],
    ready: [tokio::time::Instant; 2],
    /// The group read last. The other is offered first next.
    last: usize,
    /// Reads in a row that failed for one event's file.
    unopened: u32,
    /// When such a failure was last reported.
    told: Option<tokio::time::Instant>,
    buffer: [u8; 4096],
}
impl<G: AsFd> Groups<G> {
    fn new(content: Arc<G>, directory: Arc<G>) -> Self {
        Self {
            groups: [content.clone(), directory.clone()],
            watch: [Watched::register(&content), Watched::register(&directory)],
            closed: [false; 2],
            ready: [tokio::time::Instant::now(); 2],
            // The content group is offered first.
            last: DIRECTORY,
            unopened: 0,
            told: None,
            buffer: [0; 4096],
        }
    }
    fn both_closed(&self) -> bool {
        self.closed.iter().all(|closed| *closed)
    }
    /// Resolve when the group may be read: never, if it is closed; once its
    /// back-off is over; then as soon as epoll says it is readable, or on the
    /// next poll tick, whichever is first. The tick is a floor, so no group
    /// is read later than it would be on the tick alone, and a descriptor
    /// epoll refuses is still read on it.
    async fn turn(&self, index: usize, clock: &impl Clock, poll: Duration) {
        if self.closed[index] {
            return std::future::pending().await;
        }
        if tokio::time::Instant::now() < self.ready[index] {
            tokio::time::sleep_until(self.ready[index]).await;
        } else if let Some(watched) = &self.watch[index] {
            // The guard is dropped unread: readiness is cleared only by a
            // read that found the group empty.
            tokio::select! {
                _ = watched.readable() => {}
                _ = clock.sleep(poll) => {}
            }
        } else {
            clock.sleep(poll).await;
        }
    }
    /// One event's file could not be opened. The next event can be read at
    /// once: whoever can make opens fail can queue many, and must not hold up
    /// the accesses behind them. Only a long run of failures pauses, so that
    /// one that never ends cannot occupy the thread. They are reported, but
    /// not each: the first, and then one in every REPORT.
    fn unopened(
        &mut self,
        index: usize,
        error: ClamonaccError,
        throttle: &ThrottlePolicy,
    ) -> Taken {
        const RUN: u32 = 256;
        const REPORT: Duration = Duration::from_secs(30);
        let now = tokio::time::Instant::now();
        self.unopened = self.unopened.wrapping_add(1);
        if self.unopened.is_multiple_of(RUN) {
            self.ready[index] = now + throttle.poll;
        }
        if self.told.is_some_and(|told| now < told + REPORT) {
            return Taken::Nothing;
        }
        self.told = Some(now);
        Taken::Unopened(match error {
            ClamonaccError::Syscall { source, .. } => ClamonaccError::Io {
                context: "opening the file of a fanotify event, which is not scanned".into(),
                source,
            },
            error => error,
        })
    }
    /// Read whichever group's turn comes first, the one not read last offered
    /// first, so a busy or throttled group cannot starve the other.
    async fn read_either<F>(
        &mut self,
        fanotify: &F,
        clock: &impl Clock,
        throttle: &ThrottlePolicy,
    ) -> Result<Taken, ClamonaccError>
    where
        F: Fanotify<Group = G>,
    {
        let (first, second) = (1 - self.last, self.last);
        let index = tokio::select! {
            biased;
            _ = self.turn(first, clock, throttle.poll) => first,
            _ = self.turn(second, clock, throttle.poll) => second,
        };
        self.last = index;
        self.read(index, fanotify, throttle).await
    }
    /// Read the content group, once its turn comes.
    async fn read_content<F>(
        &mut self,
        fanotify: &F,
        clock: &impl Clock,
        throttle: &ThrottlePolicy,
    ) -> Result<Taken, ClamonaccError>
    where
        F: Fanotify<Group = G>,
    {
        self.turn(CONTENT, clock, throttle.poll).await;
        self.read(CONTENT, fanotify, throttle).await
    }
    /// Read the group, through its readiness guard: an event landing after
    /// the read is not cleared with it. A closed group is not read. A failed
    /// read is backed off as the throttle says; only a failure that is
    /// nobody's is an error.
    async fn read<F>(
        &mut self,
        index: usize,
        fanotify: &F,
        throttle: &ThrottlePolicy,
    ) -> Result<Taken, ClamonaccError>
    where
        F: Fanotify<Group = G>,
    {
        if self.closed[index] {
            return Ok(Taken::Nothing);
        }
        let kind = match index {
            CONTENT => GroupKind::Content,
            _ => GroupKind::Directory,
        };
        // The guard is taken before the read, so that an event landing after
        // the read cannot be cleared with it.
        let guard = match &self.watch[index] {
            Some(watched) => guard(watched).await,
            None => None,
        };
        let read = fanotify.read(&self.groups[index], &mut self.buffer);
        if let (Some(mut guard), Err(e)) = (guard, &read) {
            if errno(e) == Some(libc::EAGAIN) {
                guard.clear_ready();
            }
        }
        match read {
            Ok(events) => {
                self.unopened = 0;
                Ok(Taken::Batch(kind, events))
            }
            Err(e) => {
                let delay = match errno(&e) {
                    Some(libc::EMFILE) | Some(libc::ENFILE) => throttle.exhausted,
                    Some(libc::EAGAIN) | Some(libc::EINTR) => return Ok(Taken::Nothing),
                    Some(libc::EBADF) if groups_own(&e) => {
                        self.closed[index] = true;
                        return Ok(Taken::Nothing);
                    }
                    _ if groups_own(&e) => return Err(e),
                    // One event's file, EOVERFLOW included.
                    _ => return Ok(self.unopened(index, e, throttle)),
                };
                self.ready[index] = tokio::time::Instant::now() + delay;
                Ok(Taken::Nothing)
            }
        }
    }
}
impl<'a, F: Fanotify + 'static, O: OwnerCheck, D: DddSink, S: Scanner, C: Clock>
    Lane<'a, F, O, S, C, D>
{
    fn dispatch(
        &self,
        job: crate::queue::Job,
        jobs: &mut tokio::task::JoinSet<Result<(), ClamonaccError>>,
    ) {
        let f = self.fanotify.clone();
        let group = self.content_group.clone();
        let scanner = self.scanner.clone();
        let deny = self.deny_on_error;
        let Cutoff {
            mut expired,
            answered,
        } = self.cutoff.clone();
        jobs.spawn(async move {
            // The scan answers in the same turn it ends in, so giving it up
            // while it waits leaves the access unanswered, never half answered.
            let detected = Detected::default();
            tokio::select! {
                biased;
                result = detected.watch(scan_and_respond(&*f, &*group, &*scanner, job.event(), deny)) => {
                    settled_scan(&*scanner, result)
                }
                Ok(_) = expired.wait_for(|expired| *expired) => {
                    if permission(job.event()) {
                        answered.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    detected.settle(&*f, &*group, &*scanner, job.event(), deny)
                }
            }
        });
    }
    /// Route every event of one read batch, in order.
    async fn routed(
        &mut self,
        kind: GroupKind,
        events: Vec<Event>,
        jobs: &mut tokio::task::JoinSet<Result<(), ClamonaccError>>,
        groups: &mut Groups<F::Group>,
        ddd: &D,
    ) -> Result<Flow, ClamonaccError> {
        self.each(events, jobs, &mut Any { kind, groups, ddd })
            .await
    }
    /// Route every event of one read batch of the content group. This is
    /// what runs while a directory event waits for the sink, so it can never
    /// reach that wait: a content event has no directory to hand over.
    async fn routed_content(
        &mut self,
        events: Vec<Event>,
        jobs: &mut tokio::task::JoinSet<Result<(), ClamonaccError>>,
    ) -> Result<Flow, ClamonaccError> {
        self.each(events, jobs, &mut ContentOnly).await
    }
    /// Route each event of a batch through `one`. On any route failure,
    /// settle every unread permission of the batch before releasing it. A batch
    /// that stops short without a failure ends as the event that stopped it
    /// says: a stop, or a closure.
    async fn each<E: PerEvent<F, O, D, S, C>>(
        &mut self,
        events: Vec<Event>,
        jobs: &mut tokio::task::JoinSet<Result<(), ClamonaccError>>,
        one: &mut E,
    ) -> Result<Flow, ClamonaccError> {
        // Bound local custody to one read batch. Admit execution requests
        // before normal backpressure can pause processing of this already-read
        // batch. Stable within each lane.
        let mut events = events;
        events.sort_by_key(|event| !permission(event));
        let mut events = events.into_iter();
        while let Some(event) = events.next() {
            let result = one.per_event(self, event, jobs).await;
            if !matches!(result, Ok(Flow::On)) {
                let mut cleanup = None;
                for event in events {
                    if permission(&event) && matches!(result, Ok(Flow::Stop)) {
                        self.held.waiting.push(Waiting {
                            event,
                            checked: false,
                        });
                        continue;
                    }
                    if let Err(e) = answer_unscanned(
                        &**self.fanotify,
                        &**self.content_group,
                        &**self.scanner,
                        &event,
                        fallback(self.deny_on_error),
                    ) {
                        cleanup.get_or_insert(e);
                    }
                }
                match result {
                    Err(e) => return Err(e),
                    Ok(flow) => {
                        if let Some(e) = cleanup {
                            return Err(e);
                        }
                        return Ok(flow);
                    }
                }
            }
        }
        Ok(Flow::On)
    }
    /// Hand a directory event to the sink and wait until it is admitted. The
    /// sink's channels are bounded, so a burst of new directories waits here
    /// instead of ending the event loop.
    ///
    /// Only the directory stream waits. The content stream is read, answered
    /// and dispatched meanwhile: under prevention every process exec'ing on a
    /// marked path waits for that answer, and it must not wait behind the
    /// catch-up of however many new directories came first. The directory
    /// group is not read until the event is admitted, so local custody stays
    /// one directory event and one content batch.
    ///
    /// Scans keep being dispatched during the wait as well: the catch-up half
    /// cannot drain its channel until the scan queue admits a job.
    ///
    async fn admit_directory(
        &mut self,
        event: &DecodedEvent,
        jobs: &mut tokio::task::JoinSet<Result<(), ClamonaccError>>,
        groups: &mut Groups<F::Group>,
        ddd: &D,
    ) -> Result<Flow, ClamonaccError> {
        // One future for the whole wait. Starting it over after a scan was
        // dispatched could send the sink's first command a second time.
        let mut admitted = std::pin::pin!(ddd.directory_event(event));
        // Borrowed on their own, as in the loop: a turn waits on them while
        // the other branches borrow the scan queue.
        let fanotify: &F = self.fanotify.as_ref();
        let (clock, throttle) = (self.clock, self.throttle);
        loop {
            tokio::select! {
                biased;
                _ = self.shutdown.changed() => {
                    if *self.shutdown.borrow() || self.shutdown.has_changed().is_err() {
                        return Ok(Flow::Stop);
                    }
                }
                result = &mut admitted => return result.map(|_| Flow::On),
                result = jobs.join_next(), if !jobs.is_empty() => { joined(result.expect("nonempty jobs"))?; }
                job = self.queue.recv() => { if let Some(job)=job { self.dispatch(job,jobs); } }
                // The content group alone: the directory group waits for the
                // event, and a content batch never waits for the sink.
                taken = groups.read_content(fanotify, clock, throttle) => {
                    // A content batch only: it is routed without the sink, so
                    // this wait is never entered again from inside itself.
                    // A stop asked while it was routed ends the wait as a stop,
                    // even if the read that carried it closed the last group.
                    match taken? {
                        Taken::Batch(_, events) => {
                            if self.routed_content(events, jobs).await? == Flow::Stop {
                                return Ok(Flow::Stop);
                            }
                        }
                        Taken::Unopened(error) => self.scanner.scan_failed(&error),
                        Taken::Nothing => {}
                    }
                }
            }
        }
    }
    async fn route(
        &mut self,
        kind: GroupKind,
        event: Event,
        jobs: &mut tokio::task::JoinSet<Result<(), ClamonaccError>>,
        groups: &mut Groups<F::Group>,
        ddd: &D,
    ) -> Result<Flow, ClamonaccError> {
        if *self.shutdown.borrow() {
            if permission(&event) {
                self.held.waiting.push(Waiting {
                    event,
                    checked: false,
                });
            }
            return Ok(Flow::Stop);
        }
        // Only the directory stream feeds DDD. Content events use open
        // descriptors; they never need the directory group's FID resolver.
        if kind == GroupKind::Directory && permission(&event) {
            return Err(problem("permission event on directory fanotify group"));
        }
        if event.metadata.mask & libc::FAN_Q_OVERFLOW != 0 {
            answer_unscanned(
                &**self.fanotify,
                &**self.content_group,
                &**self.scanner,
                &event,
                fallback(self.deny_on_error),
            )?;
            return Err(problem(
                "fanotify queue overflow: DDD watch state requires reconciliation",
            ));
        }
        if kind == GroupKind::Directory {
            // A directory event the tree follows waits for the sink (the
            // mark before the walk). A FILE MOVED INTO a watched directory
            // is not the tree's to track, but it is scanned on arrival: the
            // CLI's DirectorySink hands it to the catch-up, and the tree's
            // own command filter ignores it. Only FAN_MOVED_TO: a file CREATED
            // in the tree is scanned at its first open by the content group
            // (owner checks and prevention apply there), and feeding every
            // creation to the catch-up would bypass that exclusion. Both go
            // through the same select-based wait: the sink may wait for the
            // catch-up channel's capacity, and that wait must never delay a
            // content answer or a stop — a burst slows this stream, not the
            // scanner.
            if event.metadata.mask & (libc::FAN_ONDIR | libc::FAN_MOVED_TO) != 0
                && self
                    .admit_directory(&event.metadata, jobs, groups, ddd)
                    .await?
                    == Flow::Stop
            {
                return Ok(Flow::Stop);
            }
            return Ok(Flow::On);
        }
        self.route_content(event, jobs).await
    }
    /// An event of the content group: the owner check, and either an answer
    /// at once or a place in the scan queue. Nothing here waits for the sink.
    async fn route_content(
        &mut self,
        event: Event,
        jobs: &mut tokio::task::JoinSet<Result<(), ClamonaccError>>,
    ) -> Result<Flow, ClamonaccError> {
        // Events read while a directory event waits come here directly. After a
        // stop none of them may start a lookup of its own.
        if *self.shutdown.borrow() {
            if permission(&event) {
                self.held.waiting.push(Waiting {
                    event,
                    checked: false,
                });
            }
            return Ok(Flow::Stop);
        }
        if !permission(&event) && event.metadata.mask & libc::FAN_ONDIR != 0 {
            return Ok(Flow::On);
        }
        match self.scanner.in_scope(&event) {
            Ok(true) => {}
            Ok(false) => {
                answer_unscanned(
                    &**self.fanotify,
                    &**self.content_group,
                    &**self.scanner,
                    &event,
                    crate::fanotify::Response::Allow,
                )?;
                return Ok(Flow::On);
            }
            Err(error) => {
                answer_unscanned(
                    &**self.fanotify,
                    &**self.content_group,
                    &**self.scanner,
                    &event,
                    fallback(self.deny_on_error),
                )?;
                return Err(error);
            }
        }
        // A lookup can hang on a directory service that does not answer. A
        // stop gives it a moment more, then answers the access without it. The
        // stop is watched on a copy, so the loop still sees it for itself.
        let mut stop = self.shutdown.clone();
        let checked = {
            let mut check = std::pin::pin!(self.owner.check(event.metadata.pid as u32));
            tokio::select! {
                biased;
                checked = &mut check => Some(checked),
                _ = async { let _ = stop.wait_for(|stop| *stop).await; } => {
                    tokio::time::timeout(LOOKUP_GRACE, check).await.ok()
                }
            }
        };
        let Some(checked) = checked else {
            self.held.lookups_hang = true;
            self.held.unscanned += usize::from(permission(&event));
            answer_unscanned(
                &**self.fanotify,
                &**self.content_group,
                &**self.scanner,
                &event,
                fallback(self.deny_on_error),
            )?;
            return Ok(Flow::Stop);
        };
        let decision = match checked {
            Ok(d) => d,
            Err(e) => {
                answer_unscanned(
                    &**self.fanotify,
                    &**self.content_group,
                    &**self.scanner,
                    &event,
                    fallback(self.deny_on_error),
                )?;
                return Err(e);
            }
        };
        if let Some(verdict) =
            crate::policy::owner_short_circuit(&decision, &event.metadata, self.deny_on_error)
        {
            let response = if verdict == crate::policy::Verdict::Deny {
                crate::fanotify::Response::Deny
            } else {
                crate::fanotify::Response::Allow
            };
            // The answer is written before the line: under prevention the
            // process that raised the event waits for it, and it must not
            // wait on a verbose line's writer (a full stdout pipe, say).
            answer_unscanned(
                &**self.fanotify,
                &**self.content_group,
                &**self.scanner,
                &event,
                response,
            )?;
            // fanotif.c names every exclusion but its own PID.
            if matches!(
                decision,
                Decision::ExcludeOwner | Decision::ExcludeForSafety { .. }
            ) {
                self.skipped(&event);
            }
            return Ok(Flow::On);
        }
        let held = permission(&event);
        let mut event = Some(event);
        let admitted = self.admit(&mut event, held, jobs).await;
        // Not admitted: the loop is ending. At a stop an execution still held
        // here is finished with the queued ones; at a failure it is answered.
        if let (true, Some(event)) = (held, event) {
            if matches!(admitted, Ok(Flow::Stop)) {
                self.held.waiting.push(Waiting {
                    event,
                    checked: true,
                });
                return admitted;
            }
            let answered = answer_unscanned(
                &**self.fanotify,
                &**self.content_group,
                &**self.scanner,
                &event,
                fallback(self.deny_on_error),
            );
            return admitted.and_then(|flow| answered.map(|()| flow));
        }
        if admitted? == Flow::Stop {
            return Ok(Flow::Stop);
        }
        if held {
            self.scanner.queued_execution();
        }
        self.queued();
        Ok(Flow::On)
    }
    /// Wait until the scan queue has room for the event, and take it. Both
    /// lanes are bounded, and anyone who may execute or read a watched file can
    /// fill them, so a full lane holds up this stream and never ends the loop.
    /// The event is left with the caller when the loop is to end instead.
    async fn admit(
        &mut self,
        event: &mut Option<Event>,
        held: bool,
        jobs: &mut tokio::task::JoinSet<Result<(), ClamonaccError>>,
    ) -> Result<Flow, ClamonaccError> {
        // One wait for the whole call: asked for anew after every scan that
        // ends, it would go behind whoever else waits for room each time.
        let sender = self.sender;
        let mut wait = std::pin::pin!(async move {
            if held {
                sender.enqueue_exec(event).await
            } else {
                sender.enqueue_normal(event).await
            }
        });
        loop {
            // recv makes room while admission waits; no read can allocate
            // another batch until this event is admitted.
            tokio::select! {
                biased;
                _ = self.shutdown.changed() => { if *self.shutdown.borrow() || self.shutdown.has_changed().is_err() { return Ok(Flow::Stop); } }
                result = &mut wait => {
                    return result
                        .map(|()| Flow::On)
                        .map_err(|e| problem(&format!("scan queue admission {e:?}")));
                }
                result = jobs.join_next(), if !jobs.is_empty() => { joined(result.expect("nonempty jobs"))?; }
                job = self.queue.recv() => { if let Some(job)=job { self.dispatch(job,jobs); } }
            }
        }
    }
    /// fanotif.c's verbose line for every event it feeds to the scan queue.
    fn queued(&self) {
        if let Some(output) = &self.verbose {
            let _ = output.write(b"ClamFanotif: attempting to feed consumer queue");
        }
    }
    /// fanotif.c's verbose line for an event the owner check excluded: the
    /// event's path, as /proc/self/fd/N names it. A line that cannot be
    /// written is dropped: a diagnostic must not fail the event.
    ///
    /// The path is read with the one syscall procfs needs, on this thread: a
    /// hop to the blocking pool costs a thread hand-off, far more than the
    /// call, and only --verbose reaches here.
    fn skipped(&self, event: &Event) {
        let Some(output) = &self.verbose else {
            return;
        };
        let mut line = b"ClamFanotif: ".to_vec();
        let fd = event.fd.as_ref().map_or(-1, |fd| fd.as_raw_fd());
        match std::fs::read_link(format!("/proc/self/fd/{fd}")) {
            Ok(path) => line.extend_from_slice(path.as_os_str().as_bytes()),
            // The descriptor is gone, or was never there: name it by number.
            Err(_) => line.extend_from_slice(format!("fd {fd}").as_bytes()),
        }
        line.extend_from_slice(b" skipped (excluded UID)");
        let _ = output.write(&line);
    }
}

/// How one event of a read batch is routed. A trait, so the future of each
/// event can borrow the lane and the scan jobs it is given: a closure
/// returning its own future could not, and boxing one would cost every event
/// an allocation.
trait PerEvent<F: Fanotify, O, D, S, C> {
    async fn per_event(
        &mut self,
        lane: &mut Lane<'_, F, O, S, C, D>,
        event: Event,
        jobs: &mut tokio::task::JoinSet<Result<(), ClamonaccError>>,
    ) -> Result<Flow, ClamonaccError>;
}
/// An event of either group.
struct Any<'w, G: AsFd, D> {
    kind: GroupKind,
    groups: &'w mut Groups<G>,
    ddd: &'w D,
}
impl<F: Fanotify + 'static, O: OwnerCheck, D: DddSink, S: Scanner, C: Clock> PerEvent<F, O, D, S, C>
    for Any<'_, F::Group, D>
{
    async fn per_event(
        &mut self,
        lane: &mut Lane<'_, F, O, S, C, D>,
        event: Event,
        jobs: &mut tokio::task::JoinSet<Result<(), ClamonaccError>>,
    ) -> Result<Flow, ClamonaccError> {
        lane.route(self.kind, event, jobs, self.groups, self.ddd)
            .await
    }
}
/// An event of the content group, which never waits for the sink.
struct ContentOnly;
impl<F: Fanotify + 'static, O: OwnerCheck, D: DddSink, S: Scanner, C: Clock> PerEvent<F, O, D, S, C>
    for ContentOnly
{
    async fn per_event(
        &mut self,
        lane: &mut Lane<'_, F, O, S, C, D>,
        event: Event,
        jobs: &mut tokio::task::JoinSet<Result<(), ClamonaccError>>,
    ) -> Result<Flow, ClamonaccError> {
        lane.route_content(event, jobs).await
    }
}
impl OwnerCheck
    for crate::excludes::owner::OwnerFilter<
        crate::fanotify::process::ProcOwnerLookup,
        crate::fanotify::process::ThreadSleeper,
    >
{
    async fn check(&self, pid: u32) -> Result<Decision, ClamonaccError> {
        self.check_process(pid).await
    }
}
/// Read and answer every permission event still pending in the content
/// group, without scanning: at a stop the kernel may still hold
/// executions the loop never read. The group is nonblocking, so a read
/// that ends in EAGAIN (nothing pending) or a closed group ends the
/// drain; a permission read here is answered at the fallback (the scan
/// window is already spent), anything else is simply dropped. Each batch
/// is answered and its descriptors closed before the next is read, so a
/// long queue cannot use them up. New executions can keep the queue from
/// ever being empty, so the drain is bounded; closing the group settles
/// what is left. Returns how many events were read.
pub(crate) fn answer_pending<F: Fanotify, S: Scanner>(
    fanotify: &F,
    group: &F::Group,
    scanner: &S,
    deny_on_error: bool,
    verbose: Option<&dyn ScanOutput>,
) -> usize {
    const DRAIN: Duration = Duration::from_secs(1);
    let started = std::time::Instant::now();
    let mut drained = 0;
    while started.elapsed() < DRAIN {
        let mut buffer = [0u8; 4096];
        let events = match fanotify.read(group, &mut buffer) {
            Ok(events) if events.is_empty() => break,
            Ok(events) => events,
            Err(e) if errno(&e) == Some(libc::EAGAIN) || groups_own(&e) => break,
            Err(_) => continue,
        };
        for event in events {
            let _ = answer_unscanned(fanotify, group, scanner, &event, fallback(deny_on_error));
            drained += 1;
            if let Some(output) = verbose {
                let _ = output.write(
                    format!(
                        "ClamScanQueue: drained {} pid {}",
                        if permission(&event) {
                            "permission"
                        } else {
                            "notification"
                        },
                        event.metadata.pid
                    )
                    .as_bytes(),
                );
            }
        }
    }
    drained
}
/// Whether a failed group read is the group's own failure. The kernel opens an
/// event's file as the event is read, and any other error is what that file's
/// filesystem or a security module answered: the event is gone from the queue,
/// answered by the kernel if it was an access, and the next can be read. C
/// goes on after EACCES. An error without a number is no answer of the kernel.
fn groups_own(error: &ClamonaccError) -> bool {
    use crate::fanotify::EVENT_OPEN;
    !matches!(error, ClamonaccError::Syscall { name, .. } if *name == EVENT_OPEN)
        && matches!(
            errno(error),
            None | Some(libc::EBADF | libc::EINVAL | libc::EFAULT)
        )
}
fn errno(e: &ClamonaccError) -> Option<i32> {
    match e {
        ClamonaccError::Syscall { source, .. } | ClamonaccError::Io { source, .. } => {
            source.raw_os_error()
        }
        _ => None,
    }
}
/// The readiness guard if the group is marked readable now, else None.
async fn guard<G: AsFd>(fd: &AsyncFd<Watched<G>>) -> Option<AsyncFdReadyGuard<'_, Watched<G>>> {
    std::future::poll_fn(|cx| {
        std::task::Poll::Ready(match fd.poll_read_ready(cx) {
            std::task::Poll::Ready(Ok(guard)) => Some(guard),
            _ => None,
        })
    })
    .await
}
fn permission(event: &Event) -> bool {
    crate::fanotify::GroupKind::permission_mask(event.metadata.mask)
}
tokio::task_local! {
    static DETECTED: Detected;
}
/// Whether clamd has reported a finding for the scan being run. The scan can
/// be given up at the stop deadline while the rest of the reply is awaited or
/// the file is being quarantined, and what it already knew must survive it: a
/// detection denies, whatever comes after.
#[derive(Clone, Default)]
pub(crate) struct Detected(Arc<std::sync::atomic::AtomicBool>);
impl Detected {
    pub(crate) fn watch<T: Future>(&self, scan: T) -> impl Future<Output = T::Output> {
        DETECTED.scope(self.clone(), scan)
    }
    /// Answer an access whose scan was given up. A detection is answered
    /// directly, as a finished scan's is: the file may have been moved out of
    /// the watched trees since, and stays denied.
    fn settle<F: Fanotify, S: Scanner>(
        &self,
        f: &F,
        g: &F::Group,
        scanner: &S,
        e: &Event,
        deny: bool,
    ) -> Result<(), ClamonaccError> {
        match self.fallback(false) {
            crate::fanotify::Response::Deny => {
                answer(f, g, scanner, e, crate::fanotify::Response::Deny)
            }
            _ => answer_unscanned(f, g, scanner, e, fallback(deny)),
        }
    }
    /// The answer to an access whose scan was given up.
    pub(crate) fn fallback(&self, deny: bool) -> crate::fanotify::Response {
        fallback(deny || self.0.load(std::sync::atomic::Ordering::SeqCst))
    }
}
/// Called for each record clamd sends, as it is read.
pub(crate) fn note_detection(reply: &crate::wire::reply::Reply) {
    if matches!(reply, crate::wire::reply::Reply::Found { .. }) {
        let _ = DETECTED.try_with(|d| d.0.store(true, std::sync::atomic::Ordering::SeqCst));
    }
}
fn fallback(deny: bool) -> crate::fanotify::Response {
    if deny {
        crate::fanotify::Response::Deny
    } else {
        crate::fanotify::Response::Allow
    }
}
fn problem(context: &str) -> ClamonaccError {
    ClamonaccError::Io {
        context: context.into(),
        source: std::io::Error::other(context.to_owned()),
    }
}
// A daemon scan error does not terminate the producer, and neither does an
// exchange with clamd that could not be completed: both are clamd's answer
// for that one scan. A local failure of one scan, or of the action on one
// infected file, is that file's: anyone who can write a watched file can cause
// one, so it is reported and the scanner goes on, as the C client does. A
// response that could not be written still ends the loop. The permission is
// settled before this call.
fn settled_scan<S: Scanner>(
    scanner: &S,
    result: Result<(), ClamonaccError>,
) -> Result<(), ClamonaccError> {
    match result {
        Err(error)
            if crate::worker::daemon_replied(&error)
                || crate::worker::scan_exchange_failed(&error) =>
        {
            // The worker owns daemon-record output, including retry summaries.
            // Preserve its contextual error for callers without printing a
            // second, Rust-specific diagnostic after the permission response.
            Ok(())
        }
        Err(error) if crate::worker::one_scan_failed(&error) => {
            scanner.scan_failed(&error);
            Ok(())
        }
        result => result,
    }
}
fn joined(
    result: Result<Result<(), ClamonaccError>, tokio::task::JoinError>,
) -> Result<(), ClamonaccError> {
    result.map_err(|e| ClamonaccError::Io {
        context: "scan task join".into(),
        source: std::io::Error::other(e),
    })?
}
// A broad mount may hold permissions outside the configured watch namespace.
// This also applies to stop and batch cleanup. Completed scan verdicts use
// answer directly so a detection is never undone by later namespace changes.
fn answer_unscanned<F: Fanotify, S: Scanner>(
    f: &F,
    g: &F::Group,
    scanner: &S,
    e: &Event,
    response: crate::fanotify::Response,
) -> Result<(), ClamonaccError> {
    let response = if matches!(scanner.in_scope(e), Ok(false)) {
        crate::fanotify::Response::Allow
    } else {
        response
    };
    answer(f, g, scanner, e, response)
}
fn answer<F: Fanotify, S: Scanner>(
    f: &F,
    g: &F::Group,
    scanner: &S,
    e: &Event,
    response: crate::fanotify::Response,
) -> Result<(), ClamonaccError> {
    if permission(e) {
        let fd = e.fd.as_ref().ok_or_else(|| {
            problem(&format!(
                "permission event missing owned fd: mask {:#x}, pid {}",
                e.metadata.mask, e.metadata.pid
            ))
        })?;
        f.respond(
            g,
            &crate::fanotify::FanotifyResponse {
                fd: std::os::fd::AsFd::as_fd(fd),
                response,
            },
        )
        .map_err(|error| ClamonaccError::Io {
            context: format!(
                "responding to event fd {}, mask {:#x}, pid {}: {error}",
                e.metadata.fd, e.metadata.mask, e.metadata.pid
            ),
            source: std::io::Error::other(error),
        })?;
        scanner.answered(e, response);
    }
    Ok(())
}
pub(crate) async fn scan_and_respond<F: Fanotify, S: Scanner>(
    f: &F,
    g: &F::Group,
    s: &S,
    e: &Event,
    deny: bool,
) -> Result<(), ClamonaccError> {
    let result = s.scan(e).await;
    // A confirmed detection stays denied even if its quarantine action failed.
    let scan = match &result {
        Ok(scan) => *scan,
        Err(ClamonaccError::ScanWorker { infected: true, .. }) => ScanResult::Infected,
        // A failed exchange with clamd is an error of that scan, settled
        // by OnAccessDenyOnError like a daemon ERROR record.
        Err(error) if crate::worker::scan_exchange_failed(error) => ScanResult::Error,
        Err(_) => ScanResult::Error,
    };
    let response = match crate::policy::decide(&e.metadata, scan, deny) {
        crate::policy::Verdict::Deny => crate::fanotify::Response::Deny,
        _ => crate::fanotify::Response::Allow,
    };
    answer(f, g, s, e, response)?;
    result.map(|_| ())
}
#[cfg(test)]
mod tests;
