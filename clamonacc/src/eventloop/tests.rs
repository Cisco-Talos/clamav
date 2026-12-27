use super::*;
use crate::error::ScanReadDiagnostic;
use crate::fanotify::Events;
use crate::fanotify::Response;
use crate::test_support::fake_fanotify;
use fake_fanotify::{Call, FakeFanotify};
use std::{collections::VecDeque, fs::File, os::fd::AsRawFd, sync::Mutex};
struct Owner(bool);
impl OwnerCheck for Owner {
    async fn check(&self, pid: u32) -> Result<Decision, ClamonaccError> {
        if pid == 99 {
            return Err(failure("owner lookup"));
        }
        Ok(if self.0 {
            Decision::ExcludeOwner
        } else {
            Decision::Scan
        })
    }
}
struct Sink(Arc<Mutex<Vec<u64>>>);
impl DddSink for Sink {
    async fn directory_event(&self, e: &DecodedEvent) -> Result<(), ClamonaccError> {
        self.0.lock().unwrap().push(e.mask);
        Ok(())
    }
}
struct Scan {
    seen: Arc<Mutex<Vec<i32>>>,
    outcome: ScanResult,
    fail: bool,
}
impl Scanner for Scan {
    async fn scan(&self, e: &Event) -> Result<ScanResult, ClamonaccError> {
        self.seen.lock().unwrap().push(e.metadata.pid);
        tokio::task::yield_now().await;
        if self.fail {
            Err(failure("scan error"))
        } else {
            Ok(self.outcome)
        }
    }
}
struct FakeClock(Arc<Mutex<Vec<Duration>>>);
impl Clock for FakeClock {
    async fn sleep(&self, d: Duration) {
        self.0.lock().unwrap().push(d);
        tokio::task::yield_now().await;
    }
}
fn failure(s: &str) -> ClamonaccError {
    ClamonaccError::Io {
        context: s.into(),
        source: std::io::Error::other(s.to_owned()),
    }
}
fn event(pid: i32, mask: u64) -> Event {
    let fd: std::os::fd::OwnedFd = File::open("/dev/null").unwrap().into();
    Event {
        metadata: DecodedEvent {
            mask,
            fd: fd.as_raw_fd(),
            pid,
            info: vec![],
        },
        fd: Some(fd),
    }
}
type Loop = EventLoop<FakeFanotify, Owner, Sink, Scan, FakeClock>;
fn setup(exclude: bool) -> (Loop, tokio::sync::watch::Sender<bool>) {
    with_sink(exclude, Sink(Arc::default()))
}
fn with_sink<D: DddSink>(
    exclude: bool,
    ddd: D,
) -> (
    EventLoop<FakeFanotify, Owner, D, Scan, FakeClock>,
    tokio::sync::watch::Sender<bool>,
) {
    custom(Owner(exclude), ddd)
}
fn custom<O: OwnerCheck, D: DddSink>(
    owner: O,
    ddd: D,
) -> (
    EventLoop<FakeFanotify, O, D, Scan, FakeClock>,
    tokio::sync::watch::Sender<bool>,
) {
    let fanotify = Arc::new(FakeFanotify::default());
    let group = Arc::new(fanotify.init(crate::fanotify::GroupKind::Content).unwrap());
    let directory_group = Arc::new(
        fanotify
            .init(crate::fanotify::GroupKind::Directory)
            .unwrap(),
    );
    let (sender, queue) = crate::queue::new(1, 1, 2);
    let (tx, shutdown) = tokio::sync::watch::channel(false);
    (
        EventLoop {
            fanotify,
            content_group: group,
            directory_group,
            owner,
            ddd,
            scanner: Arc::new(Scan {
                seen: Arc::default(),
                outcome: ScanResult::Clean,
                fail: false,
            }),
            clock: FakeClock(Arc::default()),
            throttle: ThrottlePolicy {
                exhausted: Duration::from_millis(3),
                poll: Duration::from_millis(1),
            },
            sender,
            queue,
            shutdown,
            deny_on_error: false,
            verbose: None,
        },
        tx,
    )
}
fn responses(fake: &FakeFanotify) -> Vec<(i32, Response)> {
    fake.calls
        .lock()
        .unwrap()
        .iter()
        .filter_map(|c| {
            if let Call::Respond { fd, response, .. } = c {
                Some((*fd, *response))
            } else {
                None
            }
        })
        .collect()
}
async fn run<F: Fanotify + 'static, O: OwnerCheck, D: DddSink, S: Scanner, C: Clock>(
    l: EventLoop<F, O, D, S, C>,
) -> Result<(), ClamonaccError> {
    tokio::time::timeout(Duration::from_secs(2), l.run())
        .await
        .expect("loop must terminate")
}
#[tokio::test]
async fn read_decode_route_priority_and_scan_response() {
    let (l, _tx) = setup(false);
    let f = l.fanotify.clone();
    let seen = l.scanner.seen.clone();
    let dirs = l.ddd.0.clone();
    let normal = event(1, libc::FAN_CLOSE_WRITE);
    let exec = event(2, libc::FAN_OPEN_EXEC_PERM);
    let fd = exec.metadata.fd;
    f.reads.lock().unwrap().push_back(Ok(vec![normal, exec]));
    f.push_group_bytes(
        crate::fanotify::GroupKind::Directory,
        &fake_fanotify::event(
            libc::FAN_CREATE | libc::FAN_ONDIR,
            -1,
            &[fake_fanotify::dfid(2, Some(b"child\xff"))],
        ),
    );
    f.reads.lock().unwrap().push_back(Err(libc::EBADF));
    f.directory_reads
        .lock()
        .unwrap()
        .push_back(Err(libc::EBADF));
    run(l).await.unwrap();
    assert_eq!(*seen.lock().unwrap(), vec![2, 1]);
    assert_eq!(responses(&f), vec![(fd, Response::Allow)]);
    assert_eq!(
        *dirs.lock().unwrap(),
        vec![libc::FAN_CREATE | libc::FAN_ONDIR]
    );
}
#[tokio::test]
async fn owner_exclusion_replies_immediately_without_dispatch() {
    let (l, _tx) = setup(true);
    let f = l.fanotify.clone();
    let seen = l.scanner.seen.clone();
    let e = event(1, libc::FAN_OPEN_EXEC_PERM);
    let fd = e.metadata.fd;
    f.reads.lock().unwrap().extend([
        Ok(vec![e, event(2, libc::FAN_CLOSE_WRITE)]),
        Err(libc::EBADF),
    ]);
    f.directory_reads
        .lock()
        .unwrap()
        .push_back(Err(libc::EBADF));
    run(l).await.unwrap();
    assert_eq!(responses(&f), vec![(fd, Response::Allow)]);
    assert!(seen.lock().unwrap().is_empty());
}
#[tokio::test]
async fn errno_ladder_uses_injected_clock_and_clean_ebadf() {
    let (l, _tx) = setup(false);
    let f = l.fanotify.clone();
    let clock = l.clock.0.clone();
    f.reads.lock().unwrap().extend([
        Err(libc::EOVERFLOW),
        Err(libc::EMFILE),
        Err(libc::EINTR),
        Err(libc::EAGAIN),
        Err(libc::EBADF),
    ]);
    f.directory_reads
        .lock()
        .unwrap()
        .push_back(Err(libc::EBADF));
    run(l).await.unwrap();
    let sleeps = clock.lock().unwrap();
    assert!(
        sleeps.iter().all(|d| *d <= Duration::from_millis(1)),
        "resource backoff must not block the other descriptor"
    );
}
#[tokio::test]
async fn a_read_error_of_the_group_is_typed_and_fatal() {
    let (l, _tx) = setup(false);
    l.fanotify
        .reads
        .lock()
        .unwrap()
        .push_back(Err(libc::EINVAL));
    assert!(
        matches!(run(l).await,Err(ClamonaccError::Syscall{name:"read",source,..})if source.raw_os_error()==Some(libc::EINVAL))
    );
}
#[tokio::test]
async fn owner_failure_settles_current_rest_of_batch_and_queued_permissions() {
    let (mut l, _tx) = setup(false);
    l.deny_on_error = true;
    let f = l.fanotify.clone();
    let es = vec![
        event(1, libc::FAN_OPEN_EXEC_PERM),
        event(99, libc::FAN_OPEN_EXEC_PERM),
        event(3, libc::FAN_OPEN_EXEC_PERM),
    ];
    let ids: Vec<_> = es.iter().map(|e| e.metadata.fd).collect();
    f.reads.lock().unwrap().push_back(Ok(es));
    assert!(run(l)
        .await
        .unwrap_err()
        .to_string()
        .contains("owner lookup"));
    let r = responses(&f);
    for fd in ids {
        assert_eq!(r.iter().filter(|(id, _)| *id == fd).count(), 1);
    }
    assert!(
        r.iter().all(|(_, r)| *r == Response::Deny),
        "responses: {r:?}"
    );
}
/// More executions held at once than the lane has room for wait for it: anyone
/// who may execute a watched file can cause that, so it must not end the
/// scanner, and each is answered by its own scan.
#[tokio::test]
async fn executions_beyond_the_lane_wait_and_each_is_scanned() {
    let (mut l, _tx) = setup(false);
    l.scanner = Arc::new(Scan {
        seen: Arc::default(),
        outcome: ScanResult::Infected,
        fail: false,
    });
    let f = l.fanotify.clone();
    let seen = l.scanner.seen.clone();
    let es: Vec<_> = (100..270)
        .map(|i| event(i, libc::FAN_OPEN_EXEC_PERM))
        .collect();
    let mut expected: Vec<_> = es.iter().map(|e| (e.metadata.fd, Response::Deny)).collect();
    f.reads.lock().unwrap().extend([Ok(es), Err(libc::EBADF)]);
    f.directory_reads
        .lock()
        .unwrap()
        .push_back(Err(libc::EBADF));
    run(l).await.unwrap();
    let mut answered = responses(&f);
    answered.sort_by_key(|(fd, _)| *fd);
    expected.sort_by_key(|(fd, _)| *fd);
    assert_eq!(answered, expected);
    let mut seen = seen.lock().unwrap().clone();
    seen.sort_unstable();
    assert_eq!(seen, (100..270).collect::<Vec<_>>());
}
/// A scan that ends only when it is let go.
struct Gated {
    seen: Mutex<Vec<i32>>,
    gate: tokio::sync::Semaphore,
    started: tokio::sync::Semaphore,
    fail: bool,
}
impl Scanner for Gated {
    async fn scan(&self, e: &Event) -> Result<ScanResult, ClamonaccError> {
        self.seen.lock().unwrap().push(e.metadata.pid);
        self.started.add_permits(1);
        self.gate.acquire().await.unwrap().forget();
        if self.fail {
            Err(failure("scan error"))
        } else {
            Ok(ScanResult::Clean)
        }
    }
}
/// An execution still waiting for room when the loop ends, by a stop or by a
/// failure, is answered once like every other.
#[tokio::test]
async fn an_execution_waiting_for_room_is_answered_when_the_loop_ends() {
    for fail in [false, true] {
        let (l, tx) = setup(false);
        let f = l.fanotify.clone();
        let scanner = Arc::new(Gated {
            seen: Mutex::default(),
            gate: tokio::sync::Semaphore::new(0),
            started: tokio::sync::Semaphore::new(0),
            fail,
        });
        let l = EventLoop {
            fanotify: l.fanotify,
            content_group: l.content_group,
            directory_group: l.directory_group,
            owner: l.owner,
            ddd: l.ddd,
            scanner: scanner.clone(),
            clock: l.clock,
            throttle: l.throttle,
            sender: l.sender,
            queue: l.queue,
            shutdown: l.shutdown,
            deny_on_error: false,
            verbose: None,
        };
        // Two are scanned at a time and one has room to wait: three are left.
        let es: Vec<_> = (0..6).map(|i| event(i, libc::FAN_OPEN_EXEC_PERM)).collect();
        let mut fds: Vec<_> = es.iter().map(|e| e.metadata.fd).collect();
        f.reads.lock().unwrap().push_back(Ok(es));
        let ended = async {
            scanner.started.acquire_many(2).await.unwrap().forget();
            if !fail {
                tx.send(true).unwrap();
            }
            scanner.gate.add_permits(6);
        };
        let (result, _) = tokio::join!(run(l), tokio::time::timeout(Duration::from_secs(1), ended));
        assert_eq!(result.is_err(), fail);
        let mut answered: Vec<_> = responses(&f).into_iter().map(|(fd, _)| fd).collect();
        answered.sort_unstable();
        fds.sort_unstable();
        assert_eq!(answered, fds, "fail: {fail}");
    }
}
/// The shutdown rule holds for executions that were read but had no
/// room in the queue yet: a stop finishes their scans too. One whose owner was
/// not looked up yet still is, and an excluded user's is not scanned.
#[tokio::test]
async fn a_stop_scans_the_executions_still_waiting_for_room() {
    struct ByPid;
    impl OwnerCheck for ByPid {
        async fn check(&self, pid: u32) -> Result<Decision, ClamonaccError> {
            Ok(match pid {
                1000 => Decision::ExcludeOwner,
                _ => Decision::Scan,
            })
        }
    }
    let (l, tx) = custom(ByPid, Sink(Arc::default()));
    let f = l.fanotify.clone();
    let scanner = Arc::new(Gated {
        seen: Mutex::default(),
        gate: tokio::sync::Semaphore::new(0),
        started: tokio::sync::Semaphore::new(0),
        fail: false,
    });
    let l = EventLoop {
        fanotify: l.fanotify,
        content_group: l.content_group,
        directory_group: l.directory_group,
        owner: l.owner,
        ddd: l.ddd,
        scanner: scanner.clone(),
        clock: l.clock,
        throttle: l.throttle,
        sender: l.sender,
        queue: l.queue,
        shutdown: l.shutdown,
        deny_on_error: true,
        verbose: None,
    };
    // Two are scanned at a time and one has room to wait: 3 waits for room,
    // and the owners of the rest were not looked up.
    let es: Vec<_> = [0, 1, 2, 3, 4, 1000, 5]
        .map(|pid| event(pid, libc::FAN_OPEN_EXEC_PERM))
        .into();
    let mut expected: Vec<_> = es
        .iter()
        .map(|e| (e.metadata.fd, Response::Allow))
        .collect();
    f.reads.lock().unwrap().push_back(Ok(es));
    let stop = async {
        scanner.started.acquire_many(2).await.unwrap().forget();
        tokio::time::sleep(Duration::from_millis(50)).await;
        tx.send(true).unwrap();
        scanner.gate.add_permits(100);
    };
    let (result, ()) = tokio::join!(run(l), stop);
    result.unwrap();
    let mut seen = scanner.seen.lock().unwrap().clone();
    seen.sort_unstable();
    assert_eq!(seen, [0, 1, 2, 3, 4, 5]);
    let mut answered = responses(&f);
    answered.sort_by_key(|(fd, _)| *fd);
    expected.sort_by_key(|(fd, _)| *fd);
    assert_eq!(answered, expected);
}
/// An excluded user's execution needs no scan, so at a stop it is not held up
/// behind those that do, though it was read after them.
#[tokio::test]
async fn a_stop_answers_an_excluded_execution_before_the_scans_end() {
    struct ByPid;
    impl OwnerCheck for ByPid {
        async fn check(&self, pid: u32) -> Result<Decision, ClamonaccError> {
            Ok(match pid {
                1000 => Decision::ExcludeOwner,
                _ => Decision::Scan,
            })
        }
    }
    let (l, tx) = custom(ByPid, Sink(Arc::default()));
    let f = l.fanotify.clone();
    let scanner = Arc::new(Gated {
        seen: Mutex::default(),
        gate: tokio::sync::Semaphore::new(0),
        started: tokio::sync::Semaphore::new(0),
        fail: false,
    });
    let l = EventLoop {
        fanotify: l.fanotify,
        content_group: l.content_group,
        directory_group: l.directory_group,
        owner: l.owner,
        ddd: l.ddd,
        scanner: scanner.clone(),
        clock: l.clock,
        throttle: l.throttle,
        sender: l.sender,
        queue: l.queue,
        shutdown: l.shutdown,
        deny_on_error: true,
        verbose: None,
    };
    let es: Vec<_> = [0, 1, 2, 3, 1000]
        .map(|pid| event(pid, libc::FAN_OPEN_EXEC_PERM))
        .into();
    let excluded = es[4].metadata.fd;
    f.reads.lock().unwrap().push_back(Ok(es));
    let stop = async {
        scanner.started.acquire_many(2).await.unwrap().forget();
        tokio::time::sleep(Duration::from_millis(50)).await;
        tx.send(true).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let answered = responses(&f);
        scanner.gate.add_permits(100);
        answered
    };
    let (result, before) = tokio::join!(run(l), stop);
    result.unwrap();
    assert_eq!(before, [(excluded, Response::Allow)]);
    assert_eq!(responses(&f).len(), 5);
}
/// The lookup a stop cuts off is the one that hangs: none is tried after it.
#[tokio::test]
async fn a_stop_that_cuts_a_lookup_off_tries_no_other() {
    struct Hangs(tokio::sync::watch::Sender<bool>, Arc<Mutex<Vec<u32>>>);
    impl OwnerCheck for Hangs {
        async fn check(&self, pid: u32) -> Result<Decision, ClamonaccError> {
            self.1.lock().unwrap().push(pid);
            self.0.send_replace(true);
            std::future::pending().await
        }
    }
    let asked = Arc::<Mutex<Vec<u32>>>::default();
    let (tx, shutdown) = tokio::sync::watch::channel(false);
    let (mut l, _) = custom(Hangs(tx, asked.clone()), Sink(Arc::default()));
    l.shutdown = shutdown;
    let lines = Arc::new(StopLines(Mutex::default()));
    l.verbose = Some(lines.clone());
    let f = l.fanotify.clone();
    let es: Vec<_> = (1..5)
        .map(|pid| event(pid, libc::FAN_OPEN_EXEC_PERM))
        .collect();
    f.reads.lock().unwrap().push_back(Ok(es));
    let _ = tokio::time::timeout(Duration::from_secs(5), l.run())
        .await
        .expect("the stop must end");
    assert_eq!(*asked.lock().unwrap(), [1]);
    assert_eq!(responses(&f).len(), 4);
    let lines = lines.0.lock().unwrap();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("4 answered without a scan")),
        "{lines:?}"
    );
}
/// The loop keeps its place in the line for room: each scan that ends makes
/// room, and it must not go to the catch-up's directories that asked later.
#[tokio::test]
async fn an_event_waiting_for_room_is_not_overtaken_by_later_producers() {
    let (l, _tx) = setup(false);
    let f = l.fanotify.clone();
    let scanner = Arc::new(Gated {
        seen: Mutex::default(),
        gate: tokio::sync::Semaphore::new(0),
        started: tokio::sync::Semaphore::new(0),
        fail: false,
    });
    let sender = l.sender.clone();
    let l = EventLoop {
        fanotify: l.fanotify,
        content_group: l.content_group,
        directory_group: l.directory_group,
        owner: l.owner,
        ddd: l.ddd,
        scanner: scanner.clone(),
        clock: l.clock,
        throttle: l.throttle,
        sender: l.sender,
        queue: l.queue,
        shutdown: l.shutdown,
        deny_on_error: false,
        verbose: None,
    };
    // Two are scanned at a time and one has room to wait: 3 waits for room.
    let batch = (0..4).map(|i| event(i, libc::FAN_CLOSE_WRITE)).collect();
    f.reads
        .lock()
        .unwrap()
        .extend([Ok(batch), Err(libc::EBADF)]);
    f.directory_reads
        .lock()
        .unwrap()
        .push_back(Err(libc::EBADF));
    let others = async {
        scanner.started.acquire_many(2).await.unwrap().forget();
        tokio::time::sleep(Duration::from_millis(50)).await;
        for pid in 100..110 {
            let sender = sender.clone();
            tokio::spawn(async move {
                let mut event = Some(event(pid, libc::FAN_CLOSE_WRITE));
                let _ = sender.enqueue_normal(&mut event).await;
            });
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        scanner.gate.add_permits(100);
    };
    let (result, ()) = tokio::join!(run(l), others);
    result.unwrap();
    let seen = scanner.seen.lock().unwrap();
    let ours = seen.iter().position(|pid| *pid == 3).unwrap();
    assert!(seen[..ours].iter().all(|pid| *pid < 100), "{seen:?}");
}
/// EOVERFLOW is one file's open failing, as EACCES is: it must not hold up the
/// accesses behind it.
#[tokio::test]
async fn a_file_too_large_to_open_does_not_delay_the_next_event() {
    let (mut l, _tx) = setup(false);
    l.throttle.exhausted = Duration::from_secs(60);
    let f = l.fanotify.clone();
    let e = event(1, libc::FAN_OPEN_EXEC_PERM);
    let fd = e.metadata.fd;
    f.reads
        .lock()
        .unwrap()
        .extend([Err(libc::EOVERFLOW), Ok(vec![e]), Err(libc::EBADF)]);
    f.directory_reads
        .lock()
        .unwrap()
        .push_back(Err(libc::EBADF));
    run(l).await.unwrap();
    assert_eq!(responses(&f), vec![(fd, Response::Allow)]);
}
/// Every verbose line the loop writes.
struct Recorder(Arc<Mutex<Vec<Vec<u8>>>>);
impl crate::worker::ScanOutput for Recorder {
    fn write(&self, message: &[u8]) -> Result<(), ClamonaccError> {
        self.0.lock().unwrap().push(message.to_vec());
        Ok(())
    }
}
struct SelfOwner;
impl OwnerCheck for SelfOwner {
    async fn check(&self, _: u32) -> Result<Decision, ClamonaccError> {
        Ok(Decision::ExcludeSelf)
    }
}
struct UnknownOwner;
impl OwnerCheck for UnknownOwner {
    async fn check(&self, _: u32) -> Result<Decision, ClamonaccError> {
        Ok(Decision::ExcludeForSafety {
            errno: Some(libc::EMFILE),
        })
    }
}
#[tokio::test]
async fn verbose_names_an_owner_exclusion_by_path_and_never_the_scanner_itself() {
    // One excluded permission event per loop; the owner decides which kind.
    async fn excluded<O: OwnerCheck>(owner: O) -> (Vec<Vec<u8>>, Vec<(i32, Response)>) {
        let (mut l, _tx) = custom(owner, Sink(Arc::default()));
        let lines = Arc::new(Mutex::new(Vec::new()));
        l.verbose = Some(Arc::new(Recorder(lines.clone())));
        let f = l.fanotify.clone();
        let e = event(1, libc::FAN_OPEN_EXEC_PERM);
        f.reads
            .lock()
            .unwrap()
            .extend([Ok(vec![e]), Err(libc::EBADF)]);
        f.directory_reads
            .lock()
            .unwrap()
            .push_back(Err(libc::EBADF));
        run(l).await.unwrap();
        let lines = lines.lock().unwrap().clone();
        (lines, responses(&f))
    }
    // The path is what /proc/self/fd/N names: fanotif.c's own spelling.
    let named = vec![b"ClamFanotif: /dev/null skipped (excluded UID)".to_vec()];
    // An excluded UID, and an owner that could not be looked up: one line.
    for (lines, answered) in [excluded(Owner(true)).await, excluded(UnknownOwner).await] {
        assert_eq!(lines, named);
        assert_eq!(
            answered
                .iter()
                .map(|(_, response)| *response)
                .collect::<Vec<_>>(),
            vec![Response::Allow],
            "an excluded permission is answered at once, exactly once"
        );
    }
    // The scanner's own events are excluded without a line.
    let (lines, answered) = excluded(SelfOwner).await;
    assert!(lines.is_empty(), "{lines:?}");
    assert_eq!(answered.len(), 1);
}
/// Every verbose line the loop writes.
type Lines = Arc<Mutex<Vec<Vec<u8>>>>;
/// The writer's gate: shut until the test opens it.
type Gate = Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>;
struct StalledWriter {
    gate: Gate,
    written: Lines,
}
impl crate::worker::ScanOutput for StalledWriter {
    fn write(&self, message: &[u8]) -> Result<(), ClamonaccError> {
        self.written.lock().unwrap().push(message.to_vec());
        let (lock, released) = &*self.gate;
        let mut open = lock.lock().unwrap();
        while !*open {
            open = released.wait(open).unwrap();
        }
        Ok(())
    }
}
impl StalledWriter {
    fn build() -> (Arc<Self>, Lines) {
        let written: Lines = Arc::default();
        (
            Arc::new(Self {
                gate: Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new())),
                written: written.clone(),
            }),
            written,
        )
    }
    /// Let the writer go, whichever way the test ends.
    fn release(&self) {
        *self.gate.0.lock().unwrap() = true;
        self.gate.1.notify_all();
    }
}
// The answer to an excluded permission event does not wait for its verbose
// line. The line is still written, once its writer can proceed.
#[test]
fn an_excluded_permission_is_answered_while_its_verbose_writer_is_stalled() {
    let (writer, written) = StalledWriter::build();
    let (mut l, _tx) = setup(true);
    l.verbose = Some(writer.clone());
    let f = l.fanotify.clone();
    let e = event(1, libc::FAN_OPEN_EXEC_PERM);
    let fd = e.metadata.fd;
    f.reads
        .lock()
        .unwrap()
        .extend([Ok(vec![e]), Err(libc::EBADF)]);
    f.directory_reads
        .lock()
        .unwrap()
        .push_back(Err(libc::EBADF));
    // The loop has its own runtime, with a worker to spare: a stalled writer
    // on its task is exactly the stall a full pipe causes, and nothing else
    // is needed for the answer to be written.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let answered = {
        let seen = f.clone();
        let written = written.clone();
        runtime.spawn(async move {
            let started = std::time::Instant::now();
            loop {
                // Only once the loop is in its writer is the answer being
                // asked of a loop whose writer is stalled.
                if !written.lock().unwrap().is_empty() && !responses(&seen).is_empty() {
                    return true;
                }
                if started.elapsed() > Duration::from_secs(2) {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
    };
    let run = runtime.spawn(run(l));
    // The loop cannot finish while its writer is stalled: whether it answered
    // first is what this asks, and the loop's own timeout lets it end.
    let answered_first = runtime.block_on(async {
        // The watcher answers within its own 2 s or gives up; this ceiling
        // is only for a runtime that would leave it waiting.
        let answered = matches!(
            tokio::time::timeout(Duration::from_secs(4), answered).await,
            Ok(Ok(true))
        );
        writer.release();
        answered
    });
    let outcome = runtime.block_on(run);
    assert!(
        answered_first,
        "an excluded permission must be answered while its verbose line's writer is stalled"
    );
    outcome
        .expect("the loop must end")
        .expect("the loop ends cleanly");
    assert_eq!(responses(&f), vec![(fd, Response::Allow)]);
    assert_eq!(
        written.lock().unwrap().as_slice(),
        [b"ClamFanotif: /dev/null skipped (excluded UID)".to_vec()].as_slice()
    );
}
#[tokio::test]
async fn verbose_names_every_event_queued_for_scanning() {
    let (mut l, _tx) = setup(false);
    let lines = Arc::new(Mutex::new(Vec::new()));
    l.verbose = Some(Arc::new(Recorder(lines.clone())));
    l.fanotify.reads.lock().unwrap().push_back(Ok(vec![
        event(1, libc::FAN_CLOSE_WRITE),
        event(2, libc::FAN_OPEN_EXEC_PERM),
    ]));
    l.fanotify.reads.lock().unwrap().push_back(Err(libc::EBADF));
    l.fanotify
        .directory_reads
        .lock()
        .unwrap()
        .push_back(Err(libc::EBADF));
    run(l).await.unwrap();
    // Once for the permission event, once for the notification.
    assert_eq!(
        *lines.lock().unwrap(),
        vec![b"ClamFanotif: attempting to feed consumer queue".to_vec(); 2]
    );
}
#[tokio::test]
async fn verbose_names_an_excluded_event_without_a_descriptor_by_number() {
    let (mut l, _tx) = setup(true);
    let lines = Arc::new(Mutex::new(Vec::new()));
    l.verbose = Some(Arc::new(Recorder(lines.clone())));
    let mut e = event(1, libc::FAN_CLOSE_WRITE);
    e.fd = None;
    l.fanotify.reads.lock().unwrap().push_back(Ok(vec![e]));
    l.fanotify.reads.lock().unwrap().push_back(Err(libc::EBADF));
    l.fanotify
        .directory_reads
        .lock()
        .unwrap()
        .push_back(Err(libc::EBADF));
    run(l).await.unwrap();
    assert_eq!(
        *lines.lock().unwrap(),
        vec![b"ClamFanotif: fd -1 skipped (excluded UID)".to_vec()]
    );
}
#[tokio::test]
async fn normal_backpressure_progresses_without_drops() {
    let (l, _tx) = setup(false);
    let f = l.fanotify.clone();
    let seen = l.scanner.seen.clone();
    f.reads.lock().unwrap().extend([
        Ok((0..12).map(|i| event(i, libc::FAN_CLOSE_WRITE)).collect()),
        Err(libc::EBADF),
    ]);
    f.directory_reads
        .lock()
        .unwrap()
        .push_back(Err(libc::EBADF));
    run(l).await.unwrap();
    let ids = seen.lock().unwrap();
    assert_eq!(*ids, (0..12).collect::<Vec<_>>());
    assert!(responses(&f).is_empty());
}
#[tokio::test]
async fn scanner_failure_still_answers_once_with_error_policy() {
    let (mut l, _tx) = setup(false);
    l.scanner = Arc::new(Scan {
        seen: Arc::default(),
        outcome: ScanResult::Clean,
        fail: true,
    });
    l.deny_on_error = true;
    let f = l.fanotify.clone();
    let e = event(4, libc::FAN_OPEN_EXEC_PERM);
    let fd = e.metadata.fd;
    f.reads
        .lock()
        .unwrap()
        .extend([Ok(vec![e]), Err(libc::EBADF)]);
    assert!(run(l).await.is_err());
    assert_eq!(responses(&f), vec![(fd, Response::Deny)]);
}
/// A scanner whose answer to each scan is scripted, in order; a scan with
/// no answer left is clean.
struct Scripted(Mutex<VecDeque<Result<ScanResult, ClamonaccError>>>);
impl Scanner for Scripted {
    async fn scan(&self, _: &Event) -> Result<ScanResult, ClamonaccError> {
        self.0
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Ok(ScanResult::Clean))
    }
}
/// The worker's report of a scan whose exchange with clamd could not be
/// completed: a reply that never came, after the last retry.
fn failed_exchange() -> ClamonaccError {
    ClamonaccError::ScanWorker {
        path: "/scanned".into(),
        attempt: 1,
        attempts: 1,
        infected: false,
        source: Box::new(ClamonaccError::ScanRead {
            diagnostic: ScanReadDiagnostic::NoReply,
            source: Box::new(failure("incomplete pool reply: end of file")),
        }),
    }
}
// A scan clamd never answered is the daemon's answer for that one scan. The
// permission follows OnAccessDenyOnError, and the loop goes on to the next event;
// the failure's diagnostic and contextual result remain available.
#[tokio::test]
async fn a_transport_failure_of_one_scan_is_settled_and_the_loop_keeps_running() {
    for (denied, expected) in [(true, Response::Deny), (false, Response::Allow)] {
        let fanotify = Arc::new(FakeFanotify::default());
        // One scan at a time, so that the two permissions are answered in the
        // order they arrive; room for both in the execution lane.
        let (sender, queue) = crate::queue::new(1, 2, 1);
        let (_tx, shutdown) = tokio::sync::watch::channel(false);
        let l = EventLoop {
            content_group: Arc::new(fanotify.init(crate::fanotify::GroupKind::Content).unwrap()),
            directory_group: Arc::new(
                fanotify
                    .init(crate::fanotify::GroupKind::Directory)
                    .unwrap(),
            ),
            fanotify: fanotify.clone(),
            owner: Owner(false),
            ddd: Sink(Arc::default()),
            scanner: Arc::new(Scripted(Mutex::new(VecDeque::from([
                Err(failed_exchange()),
                Ok(ScanResult::Clean),
            ])))),
            clock: FakeClock(Arc::default()),
            throttle: ThrottlePolicy {
                poll: Duration::from_millis(1),
                ..ThrottlePolicy::default()
            },
            sender,
            queue,
            shutdown,
            deny_on_error: denied,
            verbose: None,
        };
        let first = event(1, libc::FAN_OPEN_EXEC_PERM);
        let second = event(2, libc::FAN_OPEN_EXEC_PERM);
        let ids = (first.metadata.fd, second.metadata.fd);
        l.fanotify
            .reads
            .lock()
            .unwrap()
            .push_back(Ok(vec![first, second]));
        l.fanotify.reads.lock().unwrap().push_back(Err(libc::EBADF));
        l.fanotify
            .directory_reads
            .lock()
            .unwrap()
            .push_back(Err(libc::EBADF));
        run(l)
            .await
            .expect("a scan clamd never answered must not end the loop");
        assert_eq!(
            responses(&fanotify),
            vec![(ids.0, expected), (ids.1, Response::Allow)],
            "deny_on_error={denied}: the next permission is still scanned and allowed"
        );
    }
}
/// A scanner that fails its first scan as told and records what it is told
/// about failures; later scans are clean.
struct Failing {
    first: Mutex<Option<ClamonaccError>>,
    told: Mutex<Vec<String>>,
}
impl Scanner for Failing {
    async fn scan(&self, _: &Event) -> Result<ScanResult, ClamonaccError> {
        match self.first.lock().unwrap().take() {
            Some(error) => Err(error),
            None => Ok(ScanResult::Clean),
        }
    }
    fn scan_failed(&self, error: &ClamonaccError) {
        self.told.lock().unwrap().push(error.to_string());
    }
}
fn with_scanner<S: Scanner>(
    scanner: Arc<S>,
    max_threads: usize,
) -> (
    EventLoop<FakeFanotify, Owner, Sink, S, FakeClock>,
    tokio::sync::watch::Sender<bool>,
) {
    let (l, tx) = setup(false);
    let (sender, queue) = crate::queue::new(4, 4, max_threads);
    (
        EventLoop {
            fanotify: l.fanotify,
            content_group: l.content_group,
            directory_group: l.directory_group,
            owner: l.owner,
            ddd: l.ddd,
            scanner,
            clock: l.clock,
            throttle: l.throttle,
            sender,
            queue,
            shutdown: l.shutdown,
            deny_on_error: false,
            verbose: None,
        },
        tx,
    )
}
// Whoever can write a watched file can make its scan fail locally, by cutting
// it short while it is read. That is one file's failure: it is answered by
// policy and reported, and the scanner goes on, as the C client does.
#[tokio::test]
async fn a_local_failure_of_one_scan_is_reported_and_the_loop_keeps_running() {
    for (deny, infected, expected) in [
        (false, false, Response::Allow),
        (true, false, Response::Deny),
        (false, true, Response::Deny),
    ] {
        let scanner = Arc::new(Failing {
            first: Mutex::new(Some(ClamonaccError::ScanWorker {
                path: "/scanned".into(),
                attempt: 1,
                attempts: 1,
                infected,
                source: Box::new(failure("shrank during INSTREAM")),
            })),
            told: Mutex::default(),
        });
        let (mut l, _tx) = with_scanner(scanner.clone(), 1);
        l.deny_on_error = deny;
        let f = l.fanotify.clone();
        let (first, second) = (
            event(1, libc::FAN_OPEN_EXEC_PERM),
            event(2, libc::FAN_OPEN_EXEC_PERM),
        );
        let ids = (first.metadata.fd, second.metadata.fd);
        f.reads
            .lock()
            .unwrap()
            .extend([Ok(vec![first, second]), Err(libc::EBADF)]);
        f.directory_reads
            .lock()
            .unwrap()
            .push_back(Err(libc::EBADF));
        run(l).await.expect("one file must not end the scanner");
        assert_eq!(
            responses(&f),
            vec![(ids.0, expected), (ids.1, Response::Allow)]
        );
        let told = scanner.told.lock().unwrap();
        assert!(told.len() == 1 && told[0].contains("shrank"), "{told:?}");
    }
}
/// A scanner whose scans never end; it says when one has begun.
struct Stuck(tokio::sync::watch::Sender<usize>);
impl Scanner for Stuck {
    async fn scan(&self, _: &Event) -> Result<ScanResult, ClamonaccError> {
        self.0.send_modify(|begun| *begun += 1);
        std::future::pending().await
    }
}
// The stop window bounds the whole stop. Scans still running when it ends are
// given up and their accesses answered, each once; they used to be waited for
// without limit when the queue was closed.
#[tokio::test]
async fn the_stop_window_ends_scans_that_never_finish_and_answers_their_accesses() {
    for (deny, expected) in [(false, Response::Allow), (true, Response::Deny)] {
        let (begun, mut started) = tokio::sync::watch::channel(0);
        let (mut l, tx) = with_scanner(Arc::new(Stuck(begun)), 1);
        l.deny_on_error = deny;
        let lines = Arc::new(StopLines::default());
        l.verbose = Some(lines.clone());
        let f = l.fanotify.clone();
        // One worker: the first is being scanned, the second still queued.
        let events: Vec<_> = (1..=2)
            .map(|pid| event(pid, libc::FAN_OPEN_EXEC_PERM))
            .collect();
        let mut ids: Vec<_> = events.iter().map(|e| e.metadata.fd).collect();
        f.reads.lock().unwrap().push_back(Ok(events));
        let stopping = tokio::spawn(l.run_with_stop_window(Duration::from_millis(50)));
        started.wait_for(|begun| *begun == 1).await.unwrap();
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), stopping)
            .await
            .expect("the stop must end with its window")
            .unwrap()
            .unwrap();
        let mut answered = responses(&f);
        answered.sort_by_key(|(fd, _)| *fd);
        ids.sort_unstable();
        assert_eq!(
            answered,
            ids.iter().map(|fd| (*fd, expected)).collect::<Vec<_>>()
        );
        let lines = lines.0.lock().unwrap();
        assert!(
            lines
                .iter()
                .any(|l| l.contains("2 answered at the stop deadline")),
            "{lines:?}"
        );
    }
}
#[derive(Default)]
struct StopLines(Mutex<Vec<String>>);
impl ScanOutput for StopLines {
    fn write(&self, line: &[u8]) -> Result<(), ClamonaccError> {
        self.0
            .lock()
            .unwrap()
            .push(String::from_utf8_lossy(line).into_owned());
        Ok(())
    }
}
#[tokio::test]
async fn signal_shutdown_answers_the_queue_and_drains_the_content_group() {
    let (l, tx) = setup(false);
    let f = l.fanotify.clone();
    let e = event(1, libc::FAN_OPEN_EXEC_PERM);
    let fd = e.metadata.fd;
    l.sender.try_enqueue(e, crate::queue::Lane::Exec).unwrap();
    tx.send(true).unwrap();
    f.directory_reads
        .lock()
        .unwrap()
        .push_back(Err(libc::EBADF));
    run(l).await.unwrap();
    assert_eq!(responses(&f), vec![(fd, Response::Allow)]);
    // The stop drains the content group for still-held executions (the
    // shutdown rule): a read of the group happens, but nothing
    // further is scanned from it.
    assert!(f
        .calls
        .lock()
        .unwrap()
        .iter()
        .any(|c| matches!(c, Call::Read(crate::fanotify::GroupKind::Content))));
}
/// The shutdown rule: at a stop signal a HELD
/// execution still queued is scanned and answered by that scan, not allowed
/// at fallback; a queued NOTIFICATION is dropped without a scan. The old
/// code answered both at fallback (Clean still allows an infected scan's
/// Deny would be lost, so the scan must actually run).
#[tokio::test]
async fn signal_stop_scans_a_queued_execution_and_drops_a_queued_notification() {
    let (mut l, tx) = setup(false);
    l.scanner = Arc::new(Scan {
        seen: l.scanner.seen.clone(),
        outcome: ScanResult::Infected,
        fail: false,
    });
    let f = l.fanotify.clone();
    let scanned = l.scanner.seen.clone();
    let exec = event(1, libc::FAN_OPEN_EXEC_PERM);
    let exec_fd = exec.metadata.fd;
    let note = event(2, libc::FAN_CLOSE_WRITE);
    l.sender
        .try_enqueue(exec, crate::queue::Lane::Exec)
        .unwrap();
    l.sender
        .try_enqueue(note, crate::queue::Lane::Normal)
        .unwrap();
    tx.send(true).unwrap();
    f.directory_reads
        .lock()
        .unwrap()
        .push_back(Err(libc::EBADF));
    run(l).await.unwrap();
    // The execution was scanned (its pid recorded) and DENIED by the scan's
    // Infected verdict — not allowed at the fallback.
    assert_eq!(*scanned.lock().unwrap(), vec![1]);
    assert!(responses(&f).contains(&(exec_fd, Response::Deny)));
    // The notification was not scanned.
    assert!(!scanned.lock().unwrap().contains(&2));
}
#[tokio::test]
async fn response_write_failure_is_loud_and_not_retried() {
    let (l, _tx) = setup(true);
    let f = l.fanotify.clone();
    f.faults.lock().unwrap().push_back(("write", libc::EIO));
    let e = event(1, libc::FAN_OPEN_EXEC_PERM);
    f.reads.lock().unwrap().push_back(Ok(vec![e]));
    assert!(run(l).await.unwrap_err().to_string().contains("write"));
    assert_eq!(responses(&f).len(), 1);
}

#[tokio::test]
async fn overflow_record_is_fatal_instead_of_silently_losing_watch_state() {
    let (l, _tx) = setup(false);
    l.fanotify
        .push_bytes(&fake_fanotify::event(libc::FAN_Q_OVERFLOW, -1, &[]));
    assert!(run(l)
        .await
        .unwrap_err()
        .to_string()
        .contains("reconciliation"));
}
#[tokio::test]
async fn failed_response_does_not_prevent_answers_to_later_permissions() {
    let (l, _tx) = setup(true);
    let f = l.fanotify.clone();
    f.faults.lock().unwrap().push_back(("write", libc::EIO));
    let es: Vec<_> = (0..3).map(|i| event(i, libc::FAN_OPEN_EXEC_PERM)).collect();
    let ids: Vec<_> = es.iter().map(|e| e.metadata.fd).collect();
    f.reads.lock().unwrap().push_back(Ok(es));
    assert!(run(l).await.is_err());
    let r = responses(&f);
    for fd in ids {
        assert_eq!(r.iter().filter(|(id, _)| *id == fd).count(), 1);
    }
}

#[test]
fn eventloop_constructs_two_independently_owned_groups() {
    let (l, _tx) = setup(false);
    assert_eq!(
        l.fanotify
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|call| matches!(call, Call::Init(_)))
            .count(),
        2,
        "event loop requires separate content and directory descriptors"
    );
}

/// A sink at capacity: it holds every directory event until the test opens
/// the gate, and says so first.
struct HoldingSink {
    admitted: Arc<Mutex<u64>>,
    gate: Arc<tokio::sync::Semaphore>,
    entered: tokio::sync::watch::Sender<bool>,
}
impl DddSink for HoldingSink {
    async fn directory_event(&self, _: &DecodedEvent) -> Result<(), ClamonaccError> {
        let _ = self.entered.send(true);
        self.gate.acquire().await.expect("gate").forget();
        *self.admitted.lock().unwrap() += 1;
        Ok(())
    }
}
type Holding = EventLoop<FakeFanotify, Owner, HoldingSink, Scan, FakeClock>;
fn holding() -> (
    Holding,
    tokio::sync::watch::Sender<bool>,
    Arc<tokio::sync::Semaphore>,
    tokio::sync::watch::Receiver<bool>,
) {
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let (entered, waited) = tokio::sync::watch::channel(false);
    let (l, tx) = with_sink(
        false,
        HoldingSink {
            admitted: Arc::default(),
            gate: gate.clone(),
            entered,
        },
    );
    l.fanotify.push_group_bytes(
        crate::fanotify::GroupKind::Directory,
        &fake_fanotify::event(
            libc::FAN_CREATE | libc::FAN_ONDIR,
            -1,
            &[fake_fanotify::dfid(2, Some(b"child"))],
        ),
    );
    l.fanotify
        .directory_reads
        .lock()
        .unwrap()
        .push_back(Err(libc::EBADF));
    l.fanotify.reads.lock().unwrap().push_back(Err(libc::EBADF));
    (l, tx, gate, waited)
}
/// `holding()`, with the content group left open and empty: it never closes
/// on its own, and nothing is scripted for it. The test feeds it once the
/// loop is parked, and closes it when it is done.
fn holding_with_content_open() -> (
    Holding,
    tokio::sync::watch::Sender<bool>,
    Arc<tokio::sync::Semaphore>,
    tokio::sync::watch::Receiver<bool>,
) {
    let (l, tx, gate, waited) = holding();
    // An empty read for now; the closing read is the test's to script.
    let mut reads = l.fanotify.reads.lock().unwrap();
    reads.clear();
    reads.push_back(Err(libc::EAGAIN));
    drop(reads);
    (l, tx, gate, waited)
}
fn reads(f: &FakeFanotify) -> [usize; 2] {
    let calls = f.calls.lock().unwrap();
    [
        crate::fanotify::GroupKind::Content,
        crate::fanotify::GroupKind::Directory,
    ]
    .map(|kind| {
        calls
            .iter()
            .filter(|call| matches!(call, Call::Read(k) if *k == kind))
            .count()
    })
}
#[tokio::test]
async fn a_sink_at_capacity_pauses_directory_reads_and_nothing_else() {
    let (l, _tx, gate, mut waited) = holding();
    let f = l.fanotify.clone();
    let admitted = l.ddd.admitted.clone();
    let run = l.run();
    tokio::pin!(run);
    tokio::select! {
        result = &mut run => panic!("the loop ended while its sink held the event: {result:?}"),
        _ = waited.changed() => {}
    }
    // The loop is parked on the sink. The directory group is not read again
    // meanwhile, so no second directory event is taken into custody.
    let before = reads(&f);
    assert_eq!(before[1], 1, "the directory batch was read once");
    for _ in 0..20 {
        tokio::select! {
            result = &mut run => panic!("the loop ended while its sink held the event: {result:?}"),
            _ = tokio::time::sleep(Duration::from_millis(1)) => {}
        }
    }
    assert_eq!(
        reads(&f)[1],
        before[1],
        "no directory batch is read while the sink waits"
    );
    assert_eq!(*admitted.lock().unwrap(), 0);
    // Capacity returns: the event is admitted and the loop carries on.
    gate.add_permits(1);
    tokio::time::timeout(Duration::from_secs(2), run)
        .await
        .expect("loop must resume")
        .unwrap();
    assert_eq!(*admitted.lock().unwrap(), 1);
    let after = reads(&f);
    assert_eq!(
        after[1], 2,
        "the directory group was read again after the admission"
    );
}
// A loop parked on its sink, holding one directory event, keeps reading its
// content group. An exec permission request that arrives long after it parked
// is answered, and a notification is scanned. Under prevention every process
// exec'ing on a marked path waits for that answer: it must not wait for the
// catch-up of however many new directories came first.
//
// The loop runs as its own task, as it does in the client, and the event
// arrives 30 ms after the loop parked: a test whose event is queued before
// the loop parks is answered by its first parked read, and would pass for a
// loop that never read the group again.
#[tokio::test]
async fn a_sink_at_capacity_does_not_hold_up_exec_permission_requests() {
    let (l, _tx, gate, mut waited) = holding_with_content_open();
    let f = l.fanotify.clone();
    let admitted = l.ddd.admitted.clone();
    let seen = l.scanner.seen.clone();
    let run = tokio::spawn(l.run());
    waited.changed().await.unwrap();
    assert_eq!(*admitted.lock().unwrap(), 0, "the sink holds the event");
    let parked = reads(&f);
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        reads(&f)[1],
        parked[1],
        "no directory batch is read while the sink waits"
    );
    let exec = event(5, libc::FAN_OPEN_EXEC_PERM);
    let exec_fd = exec.metadata.fd;
    f.reads
        .lock()
        .unwrap()
        .push_front(Ok(vec![exec, event(6, libc::FAN_CLOSE_WRITE)]));
    tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            if responses(&f).iter().any(|(fd, _)| *fd == exec_fd)
                && seen.lock().unwrap().contains(&6)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the content group must be read while the sink holds a directory event");
    assert_eq!(responses(&f), vec![(exec_fd, Response::Allow)]);
    assert_eq!(
        *admitted.lock().unwrap(),
        0,
        "the directory event is still parked"
    );
    assert_eq!(reads(&f)[1], parked[1], "and no directory batch was read");
    // The content group closes under the parked loop, then the sink lets go:
    // both groups are closed, and the loop ends cleanly.
    f.reads.lock().unwrap().push_back(Err(libc::EBADF));
    gate.add_permits(1);
    tokio::time::timeout(Duration::from_secs(2), run)
        .await
        .expect("loop must resume")
        .expect("the loop's task joined")
        .unwrap();
}

#[tokio::test]
async fn shutdown_releases_a_loop_parked_on_its_sink() {
    let (l, tx, _gate, mut waited) = holding();
    let f = l.fanotify.clone();
    let admitted = l.ddd.admitted.clone();
    let run = l.run();
    tokio::pin!(run);
    tokio::select! {
        result = &mut run => panic!("the loop ended while its sink held the event: {result:?}"),
        _ = waited.changed() => {}
    }
    tx.send(true).unwrap();
    // A stop is a stop: the held event is not waited for, and not admitted.
    tokio::time::timeout(Duration::from_secs(2), run)
        .await
        .expect("shutdown must release the loop")
        .unwrap();
    assert_eq!(*admitted.lock().unwrap(), 0);
    assert_eq!(reads(&f)[1], 1);
    assert!(responses(&f).is_empty());
}

/// A clock whose tick never comes: a loop that reads only on the tick
/// never reads at all.
struct StoppedClock;
impl Clock for StoppedClock {
    async fn sleep(&self, _: Duration) {
        std::future::pending::<()>().await
    }
}
/// Groups backed by pipes, so the runtime's epoll can report them readable.
/// Each group delivers its scripted reads, then is closed (EBADF).
struct PipeFan {
    content: Mutex<VecDeque<Events>>,
    reads: Mutex<Vec<GroupKind>>,
}
struct PipeGroup(std::io::PipeReader, GroupKind);
impl std::os::fd::AsFd for PipeGroup {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.0.as_fd()
    }
}
impl Fanotify for PipeFan {
    type Group = PipeGroup;
    fn init(&self, _: GroupKind) -> Result<PipeGroup, ClamonaccError> {
        unreachable!("the test owns both pipe-backed groups")
    }
    fn mark(
        &self,
        _: &PipeGroup,
        _: u32,
        _: u64,
        _: &std::path::Path,
    ) -> Result<(), ClamonaccError> {
        unreachable!("no marks in this test")
    }
    fn read(&self, group: &PipeGroup, _: &mut [u8]) -> Result<Events, ClamonaccError> {
        self.reads.lock().unwrap().push(group.1);
        let next = match group.1 {
            GroupKind::Content => self.content.lock().unwrap().pop_front(),
            GroupKind::Directory => None,
        };
        next.ok_or_else(|| ClamonaccError::Syscall {
            name: "read",
            path: None,
            source: std::io::Error::from_raw_os_error(libc::EBADF),
        })
    }
    fn respond(
        &self,
        _: &PipeGroup,
        _: &crate::fanotify::FanotifyResponse<'_>,
    ) -> Result<(), ClamonaccError> {
        Ok(())
    }
}
#[tokio::test]
async fn a_readable_group_is_read_without_waiting_for_the_poll_tick() {
    use std::io::Write;
    let (content, mut content_writer) = std::io::pipe().unwrap();
    let (directory, mut directory_writer) = std::io::pipe().unwrap();
    // Both descriptors are readable from the start.
    content_writer.write_all(b"x").unwrap();
    directory_writer.write_all(b"x").unwrap();
    let fanotify = Arc::new(PipeFan {
        content: Mutex::new(VecDeque::from([vec![event(7, libc::FAN_CLOSE_WRITE)]])),
        reads: Mutex::default(),
    });
    let (sender, queue) = crate::queue::new(1, 1, 2);
    let (_tx, shutdown) = tokio::sync::watch::channel(false);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let l = EventLoop {
        fanotify: fanotify.clone(),
        content_group: Arc::new(PipeGroup(content, GroupKind::Content)),
        directory_group: Arc::new(PipeGroup(directory, GroupKind::Directory)),
        owner: Owner(false),
        ddd: Sink(Arc::default()),
        scanner: Arc::new(Scan {
            seen: seen.clone(),
            outcome: ScanResult::Clean,
            fail: false,
        }),
        clock: StoppedClock,
        throttle: ThrottlePolicy::default(),
        sender,
        queue,
        shutdown,
        deny_on_error: false,
        verbose: None,
    };
    run(l).await.unwrap();
    assert_eq!(
        *seen.lock().unwrap(),
        vec![7],
        "the event was read and scanned"
    );
    let reads = fanotify.reads.lock().unwrap();
    assert_eq!(
        reads.iter().filter(|k| **k == GroupKind::Content).count(),
        2,
        "content: one batch, then the read that found the group closed"
    );
    assert_eq!(
        reads.iter().filter(|k| **k == GroupKind::Directory).count(),
        1
    );
}

#[tokio::test]
async fn outside_root_permissions_are_allowed_before_owner_error_policy() {
    struct Outside;
    impl Scanner for Outside {
        fn in_scope(&self, _: &Event) -> Result<bool, ClamonaccError> {
            Ok(false)
        }
        async fn scan(&self, _: &Event) -> Result<ScanResult, ClamonaccError> {
            panic!("outside-root event must not reach scanner");
        }
    }
    let (l, _tx) = setup(false);
    let f = l.fanotify.clone();
    let l = EventLoop {
        fanotify: l.fanotify,
        content_group: l.content_group,
        directory_group: l.directory_group,
        owner: l.owner,
        ddd: l.ddd,
        scanner: Arc::new(Outside),
        clock: l.clock,
        throttle: l.throttle,
        sender: l.sender,
        queue: l.queue,
        shutdown: l.shutdown,
        deny_on_error: true,
        verbose: None,
    };
    let e = event(99, libc::FAN_OPEN_EXEC_PERM); // Owner(99) fails if consulted.
    let fd = e.metadata.fd;
    f.reads
        .lock()
        .unwrap()
        .extend([Ok(vec![e]), Err(libc::EBADF)]);
    f.directory_reads
        .lock()
        .unwrap()
        .push_back(Err(libc::EBADF));
    let result = run(l).await;
    assert!(
        result.is_ok(),
        "out-of-scope owner must not be queried: {result:?}"
    );
    assert_eq!(responses(&f), vec![(fd, Response::Allow)]);
}

#[tokio::test]
async fn outside_root_permissions_in_the_stop_drain_are_allowed() {
    struct Outside;
    impl Scanner for Outside {
        fn in_scope(&self, _: &Event) -> Result<bool, ClamonaccError> {
            Ok(false)
        }
        async fn scan(&self, _: &Event) -> Result<ScanResult, ClamonaccError> {
            panic!("stop drain does not scan unread permissions");
        }
    }
    let (l, tx) = setup(false);
    let f = l.fanotify.clone();
    let l = EventLoop {
        fanotify: l.fanotify,
        content_group: l.content_group,
        directory_group: l.directory_group,
        owner: l.owner,
        ddd: l.ddd,
        scanner: Arc::new(Outside),
        clock: l.clock,
        throttle: l.throttle,
        sender: l.sender,
        queue: l.queue,
        shutdown: l.shutdown,
        deny_on_error: true,
        verbose: None,
    };
    let e = event(99, libc::FAN_OPEN_EXEC_PERM);
    let fd = e.metadata.fd;
    f.reads
        .lock()
        .unwrap()
        .extend([Ok(vec![e]), Err(libc::EBADF)]);
    tx.send(true).unwrap();
    run(l).await.unwrap();
    assert_eq!(responses(&f), vec![(fd, Response::Allow)]);
}

// Reading an event opens its file, and one that cannot be opened (a security
// module's refusal) is that file's: C recovers and goes on too.
#[tokio::test]
async fn a_file_the_kernel_cannot_open_for_us_does_not_end_the_loop() {
    let (l, _tx) = setup(false);
    let f = l.fanotify.clone();
    let next = event(1, libc::FAN_OPEN_EXEC_PERM);
    let fd = next.metadata.fd;
    f.reads
        .lock()
        .unwrap()
        .extend([Err(libc::EACCES), Ok(vec![next]), Err(libc::EBADF)]);
    f.directory_reads
        .lock()
        .unwrap()
        .push_back(Err(libc::EBADF));
    run(l).await.unwrap();
    assert_eq!(responses(&f), vec![(fd, Response::Allow)]);
}
// Each batch read at a stop is answered, and its descriptors closed, before
// the next is read, and a read that fails for one event is not the last.
#[tokio::test]
async fn the_stop_drain_answers_each_batch_before_the_next_read() {
    let (l, tx) = setup(false);
    let f = l.fanotify.clone();
    let events = [1, 2].map(|pid| event(pid, libc::FAN_OPEN_EXEC_PERM));
    let ids = [events[0].metadata.fd, events[1].metadata.fd];
    let [first, second] = events;
    f.reads.lock().unwrap().extend([
        Ok(vec![first]),
        Err(libc::EMFILE),
        Err(libc::EACCES),
        Ok(vec![second]),
    ]);
    tx.send(true).unwrap();
    run(l).await.unwrap();
    assert_eq!(responses(&f), ids.map(|fd| (fd, Response::Allow)).to_vec());
    let calls = f.calls.lock().unwrap();
    let answered = calls
        .iter()
        .position(|c| matches!(c, Call::Respond { .. }))
        .unwrap();
    let reads = |calls: &[Call]| {
        calls
            .iter()
            .filter(|c| matches!(c, Call::Read(crate::fanotify::GroupKind::Content)))
            .count()
    };
    assert_eq!(reads(&calls[..answered]), 1, "{calls:?}");
}
// An owner lookup that hangs (a directory service that does not answer) must
// not hold up a stop, or the access that waits for it.
#[tokio::test]
async fn an_owner_lookup_that_never_ends_does_not_hold_up_a_stop() {
    struct Hung(tokio::sync::watch::Sender<bool>);
    impl OwnerCheck for Hung {
        async fn check(&self, _: u32) -> Result<Decision, ClamonaccError> {
            self.0.send_replace(true);
            std::future::pending().await
        }
    }
    let (asked, mut waiting) = tokio::sync::watch::channel(false);
    let (l, tx) = custom(Hung(asked), Sink(Arc::default()));
    let f = l.fanotify.clone();
    let e = event(1, libc::FAN_OPEN_EXEC_PERM);
    let fd = e.metadata.fd;
    f.reads.lock().unwrap().push_back(Ok(vec![e]));
    let stopping = tokio::spawn(l.run());
    waiting.wait_for(|asked| *asked).await.unwrap();
    tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(10), stopping)
        .await
        .expect("the stop must not wait for the lookup")
        .unwrap()
        .unwrap();
    assert_eq!(responses(&f), vec![(fd, Response::Allow)]);
}

// The kernel opens an event's file as the event is read. Whatever that file's
// filesystem answers (a dead user-space server, a network that timed out) is
// that event's failure; only the group's own failures end the loop.
#[tokio::test]
async fn any_failure_to_open_an_events_file_leaves_the_loop_running() {
    for errno in [libc::ENOTCONN, libc::ETIMEDOUT, libc::ENOMEM, libc::EPERM] {
        let (l, _tx) = setup(false);
        let f = l.fanotify.clone();
        let next = event(1, libc::FAN_OPEN_EXEC_PERM);
        let fd = next.metadata.fd;
        f.reads
            .lock()
            .unwrap()
            .extend([Err(errno), Ok(vec![next]), Err(libc::EBADF)]);
        f.directory_reads
            .lock()
            .unwrap()
            .push_back(Err(libc::EBADF));
        run(l)
            .await
            .unwrap_or_else(|e| panic!("errno {errno}: {e}"));
        assert_eq!(responses(&f), vec![(fd, Response::Allow)], "errno {errno}");
    }
}
// Under a broad mount an access outside the watched trees is allowed. A file
// clamd has reported stays denied even if it was moved out of them since.
#[tokio::test]
async fn a_detection_given_up_at_the_deadline_is_denied_after_leaving_the_scope() {
    struct MovedAway(tokio::sync::watch::Sender<bool>);
    impl Scanner for MovedAway {
        fn in_scope(&self, _: &Event) -> Result<bool, ClamonaccError> {
            Ok(!*self.0.borrow())
        }
        async fn scan(&self, _: &Event) -> Result<ScanResult, ClamonaccError> {
            note_detection(&crate::wire::reply::Reply::Found {
                name: b"stream".to_vec(),
                signature: b"Eicar".to_vec(),
            });
            self.0.send_replace(true);
            std::future::pending().await
        }
    }
    let (moved, mut waiting) = tokio::sync::watch::channel(false);
    let (l, tx) = with_scanner(Arc::new(MovedAway(moved)), 1);
    let f = l.fanotify.clone();
    let e = event(1, libc::FAN_OPEN_EXEC_PERM);
    let fd = e.metadata.fd;
    f.reads.lock().unwrap().push_back(Ok(vec![e]));
    let stopping = tokio::spawn(l.run_with_stop_window(Duration::from_millis(50)));
    waiting.wait_for(|moved| *moved).await.unwrap();
    tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), stopping)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(responses(&f), vec![(fd, Response::Deny)]);
}
// Accesses read while a directory event waits for the watch tree are routed
// on their own. A stop asked meanwhile still looks up the owners of the
// executions among them, to finish their scans, but a lookup that hangs is the
// last: each would hold the stop up as long.
#[tokio::test]
async fn a_stop_during_a_directory_wait_tries_no_owner_lookup_after_one_that_hangs() {
    struct Stops(
        Mutex<Option<tokio::sync::watch::Sender<bool>>>,
        Arc<Mutex<Vec<u32>>>,
    );
    impl OwnerCheck for Stops {
        async fn check(&self, pid: u32) -> Result<Decision, ClamonaccError> {
            self.1.lock().unwrap().push(pid);
            if let Some(stop) = &*self.0.lock().unwrap() {
                stop.send_replace(true);
            }
            if pid != 1 {
                std::future::pending::<()>().await;
            }
            Ok(Decision::Scan)
        }
    }
    struct Full;
    impl DddSink for Full {
        async fn directory_event(&self, _: &DecodedEvent) -> Result<(), ClamonaccError> {
            std::future::pending().await
        }
    }
    let asked = Arc::<Mutex<Vec<u32>>>::default();
    let (mut l, _) = custom(Stops(Mutex::default(), asked.clone()), Full);
    let (tx, shutdown) = tokio::sync::watch::channel(false);
    l.shutdown = shutdown;
    (l.sender, l.queue) = crate::queue::new(4, 4, 2);
    *l.owner.0.lock().unwrap() = Some(tx);
    let f = l.fanotify.clone();
    let events = [1, 2, 4, 5].map(|pid| event(pid, libc::FAN_OPEN_EXEC_PERM));
    let mut ids = events.each_ref().map(|e| e.metadata.fd).to_vec();
    f.reads
        .lock()
        .unwrap()
        .extend([Err(libc::EAGAIN), Ok(events.into())]);
    f.directory_reads
        .lock()
        .unwrap()
        .push_back(Ok(vec![event(3, libc::FAN_CREATE | libc::FAN_ONDIR)]));
    // Within the two seconds `run` allows, for a grace of one.
    run(l).await.unwrap();
    assert_eq!(*asked.lock().unwrap(), [1, 2]);
    let mut answered: Vec<_> = responses(&f).into_iter().map(|(fd, _)| fd).collect();
    answered.sort_unstable();
    ids.sort_unstable();
    assert_eq!(answered, ids, "each access is answered once");
}

// Whoever can make opens fail can queue many such events. They must not hold
// up the accesses behind them, nor fill the log: the first is reported.
#[tokio::test]
async fn many_unopenable_files_neither_delay_the_next_access_nor_flood_the_log() {
    let scanner = Arc::new(Failing {
        first: Mutex::new(None),
        told: Mutex::default(),
    });
    let (mut l, _tx) = with_scanner(scanner.clone(), 1);
    l.throttle.poll = Duration::from_millis(20);
    let f = l.fanotify.clone();
    let next = event(1, libc::FAN_OPEN_EXEC_PERM);
    let fd = next.metadata.fd;
    f.reads.lock().unwrap().extend(
        (0..1000)
            .map(|_| Err(libc::ENOTCONN))
            .chain([Ok(vec![next]), Err(libc::EBADF)]),
    );
    f.directory_reads
        .lock()
        .unwrap()
        .push_back(Err(libc::EBADF));
    run(l).await.unwrap();
    assert_eq!(responses(&f), vec![(fd, Response::Allow)]);
    let told = scanner.told.lock().unwrap();
    assert_eq!(told.len(), 1, "{told:?}");
}
