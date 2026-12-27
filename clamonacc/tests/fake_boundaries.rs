//! Rootless proof: independent streams, response custody and group lifetime.
mod fake_fanotify;
use clamonacc::{
    error::ClamonaccError,
    eventloop::{DddSink, EventLoop, OwnerCheck, Scanner, ThrottlePolicy, TokioClock},
    excludes::owner::Decision,
    fanotify::{decoder::DecodedEvent, Event, Fanotify, GroupKind, Response},
    policy::ScanResult,
};
use fake_fanotify::{Call, FakeFanotify};
use std::{
    fs::File,
    os::fd::{AsRawFd, OwnedFd},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
struct Owner;
impl OwnerCheck for Owner {
    async fn check(&self, _: u32) -> Result<Decision, ClamonaccError> {
        Ok(Decision::Scan)
    }
}
struct Sink(Arc<Mutex<Vec<i32>>>);
impl DddSink for Sink {
    async fn directory_event(&self, e: &DecodedEvent) -> Result<(), ClamonaccError> {
        self.0.lock().unwrap().push(e.pid);
        Ok(())
    }
}
struct Scan(Arc<Mutex<Vec<i32>>>);
impl Scanner for Scan {
    async fn scan(&self, e: &Event) -> Result<ScanResult, ClamonaccError> {
        self.0.lock().unwrap().push(e.metadata.pid);
        Ok(ScanResult::Clean)
    }
}
fn event(pid: i32, mask: u64) -> Event {
    let fd: OwnedFd = File::open("/dev/null").unwrap().into();
    Event {
        metadata: DecodedEvent {
            pid,
            mask,
            fd: fd.as_raw_fd(),
            info: vec![],
        },
        fd: Some(fd),
    }
}
type Loop = EventLoop<FakeFanotify, Owner, Sink, Scan>;
fn setup() -> (Loop, tokio::sync::watch::Sender<bool>) {
    let fanotify = Arc::new(FakeFanotify::default());
    let content_group = Arc::new(fanotify.init(GroupKind::Content).unwrap());
    let directory_group = Arc::new(fanotify.init(GroupKind::Directory).unwrap());
    assert_ne!(content_group.as_raw_fd(), directory_group.as_raw_fd());
    let (sender, queue) = clamonacc::queue::try_new(8, 8, 2).unwrap();
    let (stop, shutdown) = tokio::sync::watch::channel(false);
    (
        EventLoop {
            fanotify,
            content_group,
            directory_group,
            owner: Owner,
            ddd: Sink(Arc::default()),
            scanner: Arc::new(Scan(Arc::default())),
            clock: TokioClock,
            throttle: ThrottlePolicy {
                exhausted: Duration::from_secs(60),
                poll: Duration::from_millis(1),
            },
            sender,
            queue,
            shutdown,
            deny_on_error: true,
            verbose: None,
        },
        stop,
    )
}
#[tokio::test]
async fn interleaved_streams_route_by_group_and_release_both_descriptors() {
    let (l, _stop) = setup();
    let content = Arc::downgrade(&l.content_group);
    let directory = Arc::downgrade(&l.directory_group);
    let f = l.fanotify.clone();
    let scans = l.scanner.0.clone();
    let dirs = l.ddd.0.clone();
    let permission = event(2, libc::FAN_OPEN_EXEC_PERM);
    let fd = permission.metadata.fd;
    f.reads.lock().unwrap().extend([
        Ok(vec![event(1, libc::FAN_OPEN), permission]),
        Err(libc::EBADF),
    ]);
    f.directory_reads.lock().unwrap().extend([
        Ok(vec![event(3, libc::FAN_CREATE | libc::FAN_ONDIR)]),
        Ok(vec![event(4, libc::FAN_DELETE | libc::FAN_ONDIR)]),
        Err(libc::EBADF),
    ]);
    tokio::time::timeout(Duration::from_secs(1), l.run())
        .await
        .unwrap()
        .unwrap();
    let mut scanned = scans.lock().unwrap().clone();
    scanned.sort();
    assert_eq!(scanned, [1, 2]);
    assert_eq!(*dirs.lock().unwrap(), [3, 4]);
    let calls = f.calls.lock().unwrap();
    let responses: Vec<_> = calls
        .iter()
        .filter_map(|c| match c {
            Call::Respond { kind, fd, response } => Some((*kind, *fd, *response)),
            _ => None,
        })
        .collect();
    assert_eq!(responses, [(GroupKind::Content, fd, Response::Allow)]);
    assert!(content.upgrade().is_none() && directory.upgrade().is_none());
}
#[tokio::test]
async fn content_backoff_does_not_stall_directory_events_or_hide_fatal_error() {
    let (l, _stop) = setup();
    let dirs = l.ddd.0.clone();
    l.fanotify
        .reads
        .lock()
        .unwrap()
        .push_back(Err(libc::EMFILE));
    l.fanotify.directory_reads.lock().unwrap().extend([
        Ok(vec![event(7, libc::FAN_CREATE | libc::FAN_ONDIR)]),
        Err(libc::EINVAL),
    ]);
    let error = tokio::time::timeout(Duration::from_secs(1), l.run())
        .await
        .expect("other group must progress during 60s backoff")
        .unwrap_err();
    assert_eq!(*dirs.lock().unwrap(), [7]);
    assert!(
        matches!(error, ClamonaccError::Syscall {source, ..} if source.raw_os_error()==Some(libc::EINVAL))
    );
}
#[tokio::test]
async fn directory_backoff_does_not_stall_content_or_hide_fatal_error() {
    let (l, _stop) = setup();
    let scans = l.scanner.0.clone();
    l.fanotify
        .directory_reads
        .lock()
        .unwrap()
        .push_back(Err(libc::EMFILE));
    l.fanotify
        .reads
        .lock()
        .unwrap()
        .extend([Ok(vec![event(8, libc::FAN_OPEN)]), Err(libc::EINVAL)]);
    assert!(tokio::time::timeout(Duration::from_secs(1), l.run())
        .await
        .expect("other group must progress during 60s backoff")
        .is_err());
    assert_eq!(*scans.lock().unwrap(), [8]);
}
#[tokio::test]
async fn directory_file_entries_never_enter_scan_queue_and_content_dirs_never_enter_ddd() {
    let (l, _stop) = setup();
    let scans = l.scanner.0.clone();
    let dirs = l.ddd.0.clone();
    l.fanotify.reads.lock().unwrap().extend([
        Ok(vec![event(1, libc::FAN_OPEN | libc::FAN_ONDIR)]),
        Err(libc::EBADF),
    ]);
    l.fanotify.directory_reads.lock().unwrap().extend([
        Ok(vec![event(2, libc::FAN_MOVED_TO)]),
        Ok(vec![event(3, libc::FAN_CREATE)]),
        Err(libc::EBADF),
    ]);
    tokio::time::timeout(Duration::from_secs(1), l.run())
        .await
        .unwrap()
        .unwrap();
    assert!(scans.lock().unwrap().is_empty());
    // The directory group's MOVED-TO FILE event reaches the sink (the
    // renamed-in extra-scanning case; the sink decides whether to scan it)
    // but never the scan queue, and content directories never reach the
    // sink. A CREATE file event does not reach it either: its first open is
    // the content group's, with owner checks and prevention.
    assert_eq!(*dirs.lock().unwrap(), vec![2]);
    // The CREATE event after it is not handed to the sink (pid 3 would show).
}
#[tokio::test]
async fn shutdown_drains_the_content_group_and_releases_both() {
    let (l, stop) = setup();
    let f = l.fanotify.clone();
    let content = Arc::downgrade(&l.content_group);
    let directory = Arc::downgrade(&l.directory_group);
    stop.send(true).unwrap();
    l.run().await.unwrap();
    assert!(content.upgrade().is_none() && directory.upgrade().is_none());
    // The stop drains the content group once for still-held executions
    // (the shutdown rule): a read of the content group happens,
    // the directory group is not read.
    let calls = f.calls.lock().unwrap();
    assert!(calls
        .iter()
        .any(|c| matches!(c, Call::Read(GroupKind::Content))));
    assert!(!calls
        .iter()
        .any(|c| matches!(c, Call::Read(GroupKind::Directory))));
}
#[test]
fn mark_failure_on_either_group_is_contextual_and_other_group_remains_usable() {
    for failed in [GroupKind::Content, GroupKind::Directory] {
        let f = FakeFanotify::default();
        let content = f.init(GroupKind::Content).unwrap();
        let directory = f.init(GroupKind::Directory).unwrap();
        f.mark_faults
            .lock()
            .unwrap()
            .push_back((failed, libc::EACCES));
        for (kind, group) in [
            (GroupKind::Content, &content),
            (GroupKind::Directory, &directory),
        ] {
            let result = f.mark(
                group,
                libc::FAN_MARK_ADD,
                kind.mark_mask(true),
                Path::new("/watched"),
            );
            if kind == failed {
                let error = result.unwrap_err();
                let text = error.to_string();
                assert!(
                    text.contains("fanotify_mark")
                        && text.contains("/watched")
                        && text.contains(if kind == GroupKind::Content {
                            "content"
                        } else {
                            "directory"
                        }),
                    "{text}"
                );
            } else {
                result.unwrap();
            }
        }
    }
}

#[tokio::test]
async fn exact_account_excludes_svc_but_scans_svc_worker_permission() {
    use clamonacc::excludes::owner::{OwnerFilter, PwLookup, Sleeper, UserName};
    struct Names(Arc<Mutex<Vec<(u32, UserName)>>>);
    impl PwLookup for Names {
        fn getpwuid(&self, uid: u32) -> std::io::Result<Option<UserName>> {
            let name: UserName = if uid == 1 { "svc" } else { "svc-worker" }.into();
            self.0.lock().unwrap().push((uid, name.clone()));
            Ok(Some(name))
        }
    }
    struct NoSleep;
    impl Sleeper for NoSleep {
        fn sleep(&self, _: Duration) {
            panic!("successful name lookup must not sleep");
        }
    }
    struct Owners(OwnerFilter<Names, NoSleep>);
    impl OwnerCheck for Owners {
        async fn check(&self, pid: u32) -> Result<Decision, ClamonaccError> {
            Ok(self.0.check(pid, pid))
        }
    }
    struct Infected(Arc<Mutex<Vec<i32>>>);
    impl Scanner for Infected {
        async fn scan(&self, event: &Event) -> Result<ScanResult, ClamonaccError> {
            self.0.lock().unwrap().push(event.metadata.pid);
            Ok(ScanResult::Infected)
        }
    }
    let (base, _stop) = setup();
    let fan = base.fanotify.clone();
    let scans = Arc::new(Mutex::new(Vec::new()));
    let names = Arc::new(Mutex::new(Vec::new()));
    let exact = event(1, libc::FAN_OPEN_EXEC_PERM);
    let prefix = event(2, libc::FAN_OPEN_EXEC_PERM);
    let exact_fd = exact.metadata.fd;
    let prefix_fd = prefix.metadata.fd;
    fan.reads
        .lock()
        .unwrap()
        .extend([Ok(vec![exact, prefix]), Err(libc::EBADF)]);
    fan.directory_reads
        .lock()
        .unwrap()
        .push_back(Err(libc::EBADF));
    let run = EventLoop {
        fanotify: base.fanotify,
        content_group: base.content_group,
        directory_group: base.directory_group,
        owner: Owners(OwnerFilter {
            excluded_uids: vec![],
            exclude_root: false,
            excluded_names: vec!["svc".into()],
            self_pid: u32::MAX,
            lookup: Names(names.clone()),
            sleeper: NoSleep,
        }),
        ddd: base.ddd,
        scanner: Arc::new(Infected(scans.clone())),
        clock: base.clock,
        throttle: base.throttle,
        sender: base.sender,
        queue: base.queue,
        shutdown: base.shutdown,
        deny_on_error: true,
        verbose: None,
    };
    tokio::time::timeout(Duration::from_secs(1), run.run())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(*scans.lock().unwrap(), [2]);
    let calls = fan.calls.lock().unwrap();
    let replies: Vec<_> = calls
        .iter()
        .filter_map(|c| match c {
            Call::Respond { fd, response, .. } => Some((*fd, *response)),
            _ => None,
        })
        .collect();
    assert_eq!(
        replies,
        [(exact_fd, Response::Allow), (prefix_fd, Response::Deny)]
    );
    let observations = names.lock().unwrap();
    assert_eq!(
        observations.as_slice(),
        &[(1, "svc".into()), (2, "svc-worker".into())]
    );
    // A deterministic NSS fixture, explicitly separate from packaged-binary
    // startup evidence; the real OwnerFilter, EventLoop and response route run.
    eprintln!(
        "owner-integration: {{\"adapter\":\"deterministic PwLookup\",\"names\":[\"{}\",\"{}\"],\"scanned_pids\":{:?},\"responses\":[{},{}]}}",
        observations[0].1.to_str().unwrap(), observations[1].1.to_str().unwrap(),
        *scans.lock().unwrap(),
        if replies[0].1 == Response::Allow { 1 } else { 2 },
        if replies[1].1 == Response::Allow { 1 } else { 2 },
    );
}
