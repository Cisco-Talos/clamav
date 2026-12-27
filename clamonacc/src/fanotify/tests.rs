use super::*;
use crate::test_support::fake_fanotify;
use fake_fanotify::{dfid, event};
use std::{
    fs::File,
    io::{Read, Write},
    os::{
        fd::{AsRawFd, IntoRawFd},
        unix::{ffi::OsStrExt, net::UnixStream},
    },
};

#[test]
fn decoder_preserves_native_abi_non_utf8_name_and_opaque_handle() {
    let events = decoder::decode(&event(0x40000100, -1, &[dfid(2, Some(b"a\xff"))])).unwrap();
    assert_eq!(events.len(), 1);
    let e = &events[0];
    assert_eq!((e.mask, e.fd, e.pid), (0x40000100, -1, 123));
    match &e.info[0] {
        decoder::Info::Fid { kind, fid } => {
            assert_eq!(*kind, 2);
            assert_eq!(fid.fsid, [17, -9]);
            assert_eq!(fid.handle_type, 42);
            assert_eq!(fid.handle, [0x80, 0x90, 0xa0]);
            assert_eq!(fid.name.as_ref().unwrap().as_bytes(), b"a\xff");
        }
        other => panic!("{other:?}"),
    }
}
#[test]
fn decoder_rejects_every_truncated_prefix() {
    let b = event(0x100, -1, &[dfid(2, Some(b"new directory"))]);
    for n in 1..b.len() {
        let err = decoder::decode(&b[..n]).expect_err(&format!("prefix {n}"));
        assert!(err.to_string().contains("offset"), "{err}");
    }
    assert!(decoder::decode(&[]).unwrap().is_empty());
}
#[test]
fn decoder_rejects_invalid_lengths_versions_handles_and_names() {
    let b = event(0x100, -1, &[dfid(2, Some(b"ab"))]);
    let mut cases = Vec::new();
    for n in [0u32, 23, u32::MAX] {
        let mut x = b.clone();
        x[..4].copy_from_slice(&n.to_ne_bytes());
        cases.push(x);
    }
    for n in [0u16, 23, u16::MAX] {
        let mut x = b.clone();
        x[6..8].copy_from_slice(&n.to_ne_bytes());
        cases.push(x);
    }
    let mut x = b.clone();
    x[4] = 4;
    cases.push(x);
    for n in [0u16, 3, 19, u16::MAX] {
        let mut x = b.clone();
        x[26..28].copy_from_slice(&n.to_ne_bytes());
        cases.push(x);
    }
    let mut x = b.clone();
    x[36..40].copy_from_slice(&u32::MAX.to_ne_bytes());
    cases.push(x);
    let mut x = b.clone();
    x[47..].fill(b'x');
    cases.push(x);
    for (i, x) in cases.iter().enumerate() {
        assert!(decoder::decode(x).is_err(), "bad case {i} accepted");
    }
}
#[test]
fn decoder_handles_padding_multiple_records_and_concatenated_events() {
    let mut unknown = vec![99, 0];
    unknown.extend(8u16.to_ne_bytes());
    unknown.extend([1, 2, 3, 4]);
    let mut b = event(0x100, -1, &[dfid(2, Some(b"")), dfid(1, None), unknown]);
    b.extend(event(0x4000, -1, &[]));
    let es = decoder::decode(&b).unwrap();
    assert_eq!(es.len(), 2);
    assert_eq!(es[0].info.len(), 3);
    assert!(matches!(&es[0].info[1],decoder::Info::Fid{kind:1,fid} if fid.name.is_none()));
    assert!(matches!(&es[0].info[2],decoder::Info::Unknown{kind:99,bytes} if bytes==&[1,2,3,4]));
    assert_eq!(es[1].mask, 0x4000);
}
#[test]
fn decoder_respects_extended_metadata_and_unaligned_input() {
    let mut b = event(8, -1, &[dfid(3, None)]);
    b.splice(24..24, [9, 9, 9, 9]);
    let n = b.len() as u32;
    b[..4].copy_from_slice(&n.to_ne_bytes());
    b[6..8].copy_from_slice(&28u16.to_ne_bytes());
    let mut unaligned = vec![0];
    unaligned.extend(b);
    assert_eq!(decoder::decode(&unaligned[1..]).unwrap()[0].info.len(), 1);
}
#[test]
fn init_keeps_per_kind_flags_and_never_retries_on_error() {
    let mut count = 0;
    let err = init_with(GroupKind::Directory, |flags, event_flags| {
        count += 1;
        assert_eq!(flags, 0xc33);
        assert_eq!(
            event_flags,
            (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as u32
        );
        Err(std::io::Error::from_raw_os_error(libc::EINVAL))
    })
    .err()
    .unwrap();
    assert_eq!(count, 1);
    let s = err.to_string();
    assert!(s.contains("fanotify_init"));
    assert!(s.contains("directory"));
    let group = init_with(GroupKind::Content, |_, _| {
        Ok(File::open("/dev/null").unwrap().into())
    })
    .unwrap();
    assert!(group.as_fd().as_raw_fd() >= 0);
}
#[test]
fn real_mark_preserves_path_errno_and_rejects_nul() {
    let group = Group(File::open("/dev/null").unwrap().into(), GroupKind::Content);
    let e = LinuxFanotify
        .mark(&group, 1, 8, Path::new("/tmp/missing-mark"))
        .unwrap_err();
    assert!(e.to_string().contains("/tmp/missing-mark"));
    assert!(
        matches!(e,ClamonaccError::Syscall{name:"fanotify_mark content",source,..} if source.raw_os_error().is_some())
    );
    assert!(LinuxFanotify
        .mark(&group, 1, 8, Path::new("/bad\0path"))
        .is_err());
}
#[test]
fn real_respond_writes_exact_allow_and_deny_abi() {
    let (a, mut b) = UnixStream::pair().unwrap();
    let group = Group(a.into(), GroupKind::Content);
    let file = File::open("/dev/null").unwrap();
    for (response, value) in [(Response::Allow, 1u32), (Response::Deny, 2u32)] {
        LinuxFanotify
            .respond(
                &group,
                &FanotifyResponse {
                    fd: file.as_fd(),
                    response,
                },
            )
            .unwrap();
        let mut bytes = [0; 8];
        b.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes[..4], &file.as_raw_fd().to_ne_bytes());
        assert_eq!(&bytes[4..], &value.to_ne_bytes());
    }
    let readonly = Group(File::open("/dev/null").unwrap().into(), GroupKind::Content);
    assert!(matches!(
        LinuxFanotify.respond(
            &readonly,
            &FanotifyResponse {
                fd: file.as_fd(),
                response: Response::Allow
            }
        ),
        Err(ClamonaccError::Syscall { name: "write", .. })
    ));
}
#[test]
fn real_read_owns_and_closes_delivered_event_fd() {
    let (a, mut b) = UnixStream::pair().unwrap();
    let group = Group(a.into(), GroupKind::Content);
    // Keep a separate witness of the open file description, never inspect a
    // closed fd number (other parallel tests can reuse it).
    let (delivered, mut witness) = UnixStream::pair().unwrap();
    let fd = delivered.into_raw_fd();
    b.write_all(&event(8, fd, &[])).unwrap();
    let es = LinuxFanotify.read(&group, &mut [0; 4096]).unwrap();
    assert_eq!(es[0].fd.as_ref().unwrap().as_raw_fd(), fd);
    drop(es);
    assert_eq!(witness.read(&mut [0; 1]).unwrap(), 0);
    b.shutdown(std::net::Shutdown::Write).unwrap();
    assert!(
        LinuxFanotify.read(&group, &mut [0; 4096]).is_err(),
        "EOF cannot spin event loop"
    );
}
#[test]
fn real_read_closes_all_fds_if_later_record_is_malformed() {
    let (a, mut b) = UnixStream::pair().unwrap();
    let group = Group(a.into(), GroupKind::Content);
    let (delivered, mut witness) = UnixStream::pair().unwrap();
    let fd = delivered.into_raw_fd();
    let mut bytes = event(8, fd, &[]);
    let mut bad = event(0x100, -1, &[dfid(2, Some(b"bad"))]);
    bad[4] = 8;
    bytes.extend(bad);
    b.write_all(&bytes).unwrap();
    assert!(LinuxFanotify.read(&group, &mut [0; 4096]).is_err());
    assert_eq!(witness.read(&mut [0; 1]).unwrap(), 0);
}
#[test]
fn real_read_errors_remain_typed_for_eventloop_errno_ladder() {
    let (a, _b) = UnixStream::pair().unwrap();
    a.set_nonblocking(true).unwrap();
    let group = Group(a.into(), GroupKind::Content);
    let e = LinuxFanotify.read(&group, &mut [0; 4096]).unwrap_err();
    assert!(
        matches!(e,ClamonaccError::Syscall{name:"read",source,..} if source.raw_os_error()==Some(libc::EAGAIN))
    );
    assert!(LinuxFanotify.read(&group, &mut [0; 1]).is_err());
}
#[test]
fn trait_fake_is_reusable_for_recording_and_errno_faults() {
    use fake_fanotify::{Call, FakeFanotify};
    let fake = FakeFanotify::default();
    let content = fake.init(GroupKind::Content).unwrap();
    let directory = fake.init(GroupKind::Directory).unwrap();
    let f = File::open("/dev/null").unwrap();
    for (kind, group) in [
        (GroupKind::Content, &content),
        (GroupKind::Directory, &directory),
    ] {
        let mask = kind.mark_mask(false);
        fake.mark(group, 1, mask, Path::new("/watched")).unwrap();
        fake.push_group_bytes(kind, &event(mask, -1, &[]));
        assert_eq!(
            fake.read(group, &mut [0; 4096]).unwrap()[0].metadata.mask,
            mask
        );
        for errno in [libc::EOVERFLOW, libc::EMFILE, libc::EACCES] {
            match kind {
                GroupKind::Content => &fake.reads,
                GroupKind::Directory => &fake.directory_reads,
            }
            .lock()
            .unwrap()
            .push_back(Err(errno));
            assert!(
                matches!(fake.read(group,&mut [0;4096]),Err(ClamonaccError::Syscall{source,..}) if source.raw_os_error()==Some(errno))
            );
        }
    }
    fake.respond(
        &content,
        &FanotifyResponse {
            fd: f.as_fd(),
            response: Response::Allow,
        },
    )
    .unwrap();
    let calls = fake.calls.lock().unwrap();
    for kind in [GroupKind::Content, GroupKind::Directory] {
        assert!(calls.iter().any(|c| matches!(c, Call::Mark{kind:k, flags:1, mask, path} if *k==kind && *mask==kind.mark_mask(false) && path==Path::new("/watched"))));
    }
}
/// Real fanotify against the kernel: both groups are initialised and mark a
/// temporary directory; a child executes a script in it, which raises the
/// permission event the content group subscribes to under prevention
/// (`FAN_OPEN_EXEC_PERM`); the event is read, answered ALLOW, and the child
/// must then run to completion. A file created afterwards must raise
/// `FAN_CREATE` on the directory group.
///
/// Ignored by default because fanotify needs CAP_SYS_ADMIN. Run it as root
/// with `cargo test -p clamonacc --lib -- --ignored real_fanotify`. The
/// temporary directory must be on a filesystem that allows exec (not a
/// `noexec` /tmp) and that fanotify can mark with file handles.
#[test]
#[ignore = "needs CAP_SYS_ADMIN: run with `cargo test -- --ignored` as root"]
fn real_fanotify_init_mark_permission_smoke() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    use std::{os::unix::fs::PermissionsExt, path::PathBuf, sync::Mutex};

    /// One read of a nonblocking group. An empty queue is EAGAIN, which is
    /// no events yet and not a failure.
    fn poll(group: &Group) -> Vec<Event> {
        match LinuxFanotify.read(group, &mut [0u8; 8192]) {
            Ok(events) => events,
            Err(ClamonaccError::Syscall { source, .. })
                if source.kind() == io::ErrorKind::WouldBlock =>
            {
                std::thread::sleep(Duration::from_millis(10));
                Vec::new()
            }
            Err(error) => panic!("reading the group: {error}"),
        }
    }

    let dir = std::env::temp_dir().join(format!("clamonacc-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    // The script exists before the marks, so creating it raises nothing.
    let script = dir.join("probe.sh");
    std::fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let content = LinuxFanotify
        .init(GroupKind::Content)
        .expect("content group: requires CAP_SYS_ADMIN");
    let directory = LinuxFanotify
        .init(GroupKind::Directory)
        .expect("directory group: requires CAP_SYS_ADMIN");
    for (group, kind) in [
        (&content, GroupKind::Content),
        (&directory, GroupKind::Directory),
    ] {
        LinuxFanotify
            .mark(group, libc::FAN_MARK_ADD, kind.mark_mask(true), &dir)
            .unwrap_or_else(|error| panic!("marking {dir:?} for {kind:?}: {error}"));
    }

    // The exec blocks in the kernel until its event is answered, so the child
    // runs while another thread reads the group. That thread answers every
    // permission event ALLOW until the child is done, so nothing can leave
    // the child blocked, and notes what each event named.
    let answered = Mutex::new(Vec::<(u64, i32, PathBuf)>::new());
    let finished = AtomicBool::new(false);
    let status = std::thread::scope(|scope| {
        let responder = scope.spawn(|| {
            let deadline = Instant::now() + Duration::from_secs(20);
            while !finished.load(Ordering::SeqCst) && Instant::now() < deadline {
                for event in poll(&content) {
                    if !GroupKind::permission_mask(event.metadata.mask) {
                        continue;
                    }
                    let fd = event.fd.as_ref().expect("a permission event carries an fd");
                    let named =
                        std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).unwrap();
                    LinuxFanotify
                        .respond(
                            &content,
                            &FanotifyResponse {
                                fd: fd.as_fd(),
                                response: Response::Allow,
                            },
                        )
                        .expect("writing ALLOW");
                    answered
                        .lock()
                        .unwrap()
                        .push((event.metadata.mask, event.metadata.pid, named));
                }
            }
        });
        let status = std::process::Command::new(&script).status();
        finished.store(true, Ordering::SeqCst);
        responder.join().expect("responder thread");
        status
    });
    let status = status.expect("spawning the script");
    assert!(status.success(), "the allowed script failed: {status}");
    let answered = answered.into_inner().unwrap();
    let exec = answered
        .iter()
        .find(|(mask, _, _)| mask & libc::FAN_OPEN_EXEC_PERM != 0)
        .unwrap_or_else(|| panic!("no FAN_OPEN_EXEC_PERM event was answered: {answered:?}"));
    assert_eq!(exec.2, script.canonicalize().unwrap());
    assert_ne!(
        exec.1 as u32,
        std::process::id(),
        "the event names the exec'ing child, not the test"
    );

    // The directory group sees what is created in the marked directory.
    std::fs::write(dir.join("created"), b"x").unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut created = false;
    while !created && Instant::now() < deadline {
        created = poll(&directory)
            .iter()
            .any(|event| event.metadata.mask & libc::FAN_CREATE != 0);
    }
    assert!(created, "no FAN_CREATE event on the directory group");

    drop((content, directory));
    std::fs::remove_dir_all(&dir).unwrap();
}

mod eventloop {
    use super::*;
    #[test]
    fn malformed_later_record_answers_prior_permission_before_closing_fd() {
        let (a, mut peer) = UnixStream::pair().unwrap();
        let group = Group(a.into(), GroupKind::Content);
        let (delivered, mut witness) = UnixStream::pair().unwrap();
        let fd = delivered.into_raw_fd();
        let mut bytes = event(libc::FAN_OPEN_EXEC_PERM, fd, &[]);
        let mut bad = event(libc::FAN_ONDIR, -1, &[]);
        bad[4] = 8;
        bytes.extend(bad);
        peer.write_all(&bytes).unwrap();
        assert!(LinuxFanotify.read(&group, &mut [0; 4096]).is_err());
        peer.set_read_timeout(Some(std::time::Duration::from_millis(50)))
            .unwrap();
        let mut response = [0; 8];
        peer.read_exact(&mut response)
            .expect("prior permission must receive a response on decode failure");
        assert_eq!(i32::from_ne_bytes(response[..4].try_into().unwrap()), fd);
        assert_eq!(
            u32::from_ne_bytes(response[4..].try_into().unwrap()),
            2,
            "corrupt batch fails closed"
        );
        assert_eq!(
            witness.read(&mut [0; 1]).unwrap(),
            0,
            "event fd closed after reply"
        );
    }
}

#[test]
fn content_init_does_not_request_directory_fid_reporting() {
    init_with(GroupKind::Content, |flags, _| {
        assert_eq!(
            flags & (libc::FAN_REPORT_DIR_FID | libc::FAN_REPORT_NAME),
            0,
            "content permission group must not request directory FIDs"
        );
        assert_ne!(flags & libc::FAN_CLASS_CONTENT, 0);
        Ok(File::open("/dev/null").unwrap().into())
    })
    .unwrap();
}

#[test]
fn both_group_init_flags_and_masks_match_d1_amendment_exactly() {
    let content = init_with(GroupKind::Content, |flags, _| {
        assert_eq!(flags, 0x37);
        Ok(File::open("/dev/null").unwrap().into())
    })
    .unwrap();
    let directory = init_with(GroupKind::Directory, |flags, _| {
        assert_eq!(flags, 0xc33);
        Ok(File::open("/dev/null").unwrap().into())
    })
    .unwrap();
    assert_ne!(content.as_fd().as_raw_fd(), directory.as_fd().as_raw_fd());
    assert_eq!(GroupKind::Content.mark_mask(false), 0x08000029);
    assert_eq!(GroupKind::Content.mark_mask(true), 0x08040029);
    assert_eq!(GroupKind::Directory.mark_mask(false), 0x400003c0);
    assert_eq!(
        GroupKind::Directory.mark_mask(true),
        GroupKind::Directory.mark_mask(false)
    );
    for (group, kind) in [
        (&content, GroupKind::Content),
        (&directory, GroupKind::Directory),
    ] {
        let error = LinuxFanotify
            .mark(
                group,
                libc::FAN_MARK_ADD,
                kind.mark_mask(false),
                Path::new("/watch"),
            )
            .unwrap_err();
        let text = error.to_string();
        assert!(
            text.contains(kind.mark_operation()) && text.contains("/watch"),
            "{text}"
        );
        assert!(
            matches!(error, ClamonaccError::Syscall { source, .. } if source.raw_os_error().is_some())
        );
    }
}

#[test]
fn init_failure_names_each_group_and_preserves_errno_without_retry() {
    for kind in [GroupKind::Content, GroupKind::Directory] {
        let mut calls = 0;
        let error = init_with(kind, |_, _| {
            calls += 1;
            Err(std::io::Error::from_raw_os_error(libc::EPERM))
        })
        .unwrap_err();
        assert_eq!(calls, 1);
        assert!(error.to_string().contains(kind.init_operation()));
        assert!(
            matches!(error, ClamonaccError::Syscall { source, .. } if source.raw_os_error() == Some(libc::EPERM))
        );
    }
}

use crate::test_support::fake_clamd;

// Rootless integration: fake delivery, real clamd wire and response encoder.
mod exec_permission {
    use super::*;
    use crate::{
        eventloop::{DddSink, EventLoop, OwnerCheck, Scanner, ThrottlePolicy, TokioClock},
        excludes::owner::Decision,
        policy::ScanResult,
        queue,
        wire::{
            proto::{send_command, Command},
            reply::{read_reply, Reply},
        },
    };
    use std::{
        collections::VecDeque,
        path::PathBuf,
        sync::{Arc, Mutex},
        time::Duration,
    };

    struct Delivery(Mutex<VecDeque<Events>>);
    impl Fanotify for Delivery {
        type Group = Group;
        fn init(&self, _: GroupKind) -> Result<Group, ClamonaccError> {
            unreachable!("fixture owns both pipe-backed groups")
        }
        fn mark(&self, _: &Group, _: u32, _: u64, _: &Path) -> Result<(), ClamonaccError> {
            unreachable!("subscription masks are checked separately")
        }
        fn read(&self, group: &Group, _: &mut [u8]) -> Result<Events, ClamonaccError> {
            if group.1 == GroupKind::Content {
                if let Some(events) = self.0.lock().unwrap().pop_front() {
                    return Ok(events);
                }
            }
            Err(ClamonaccError::Syscall {
                name: "read",
                path: None,
                source: std::io::Error::from_raw_os_error(libc::EBADF),
            })
        }
        fn respond(
            &self,
            group: &Group,
            response: &FanotifyResponse<'_>,
        ) -> Result<(), ClamonaccError> {
            assert_eq!(group.1, GroupKind::Content);
            LinuxFanotify.respond(group, response)
        }
    }
    struct Owner(bool);
    impl OwnerCheck for Owner {
        async fn check(&self, _: u32) -> Result<Decision, ClamonaccError> {
            Ok(if self.0 {
                Decision::ExcludeForSafety {
                    errno: Some(libc::ESRCH),
                }
            } else {
                Decision::Scan
            })
        }
    }
    struct Ddd;
    impl DddSink for Ddd {
        async fn directory_event(&self, _: &decoder::DecodedEvent) -> Result<(), ClamonaccError> {
            panic!("exec permission must not reach DDD")
        }
    }
    struct PeerScan(Option<PathBuf>);
    impl Scanner for PeerScan {
        async fn scan(&self, event: &Event) -> Result<ScanResult, ClamonaccError> {
            let path = self
                .0
                .as_ref()
                .expect("unknown owner must be denied without scanning");
            let mut socket = tokio::net::UnixStream::connect(path).await.unwrap();
            send_command(
                &mut socket,
                Command::Fildes {
                    fd: event.fd.as_ref().unwrap().as_fd(),
                },
            )
            .await?;
            Ok(match read_reply(&mut socket, "exec fixture").await? {
                Reply::Ok { .. } => ScanResult::Clean,
                Reply::Found { .. } => ScanResult::Infected,
                _ => ScanResult::Error,
            })
        }
    }
    #[test]
    fn prevention_subscribes_only_exec_permission_on_content_group() {
        for prevention in [false, true] {
            let options = crate::options::Options::parse(
                &format!(
                    "OnAccessPrevention {}\n",
                    if prevention { "yes" } else { "no" }
                ),
                &[],
            )
            .unwrap();
            assert_eq!(
                GroupKind::Content.mark_mask(options.prevention) & libc::FAN_OPEN_EXEC_PERM != 0,
                prevention
            );
            for kind in [GroupKind::Content, GroupKind::Directory] {
                assert_eq!(
                    kind.mark_mask(options.prevention)
                        & (libc::FAN_OPEN_PERM | libc::FAN_ACCESS_PERM),
                    0
                );
            }
            assert_eq!(
                GroupKind::Directory.mark_mask(options.prevention) & libc::FAN_OPEN_EXEC_PERM,
                0
            );
        }
    }
    async fn run(reply: Option<&[u8]>, expected: u32, deny_on_error: bool) {
        let peer = reply.map(|bytes| fake_clamd::FakeClamd::start(bytes.to_vec(), true));
        let (content, mut witness) = UnixStream::pair().unwrap();
        witness
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let (directory, mut directory_witness) = UnixStream::pair().unwrap();
        let fd: OwnedFd = File::open("/dev/null").unwrap().into();
        let raw = fd.as_raw_fd();
        let event = Event {
            metadata: decoder::DecodedEvent {
                mask: libc::FAN_OPEN_EXEC_PERM,
                fd: raw,
                pid: 123,
                info: vec![],
            },
            fd: Some(fd),
        };
        let (sender, queue) = queue::new(1, 1, 1);
        let (_stop, shutdown) = tokio::sync::watch::channel(false);
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            EventLoop {
                fanotify: Arc::new(Delivery(Mutex::new(VecDeque::from([vec![event]])))),
                content_group: Arc::new(Group(content.into(), GroupKind::Content)),
                directory_group: Arc::new(Group(directory.into(), GroupKind::Directory)),
                owner: Owner(peer.is_none()),
                ddd: Ddd,
                scanner: Arc::new(PeerScan(peer.as_ref().map(|p| p.path.clone()))),
                sender,
                queue,
                clock: TokioClock,
                throttle: ThrottlePolicy::default(),
                shutdown,
                deny_on_error,
                verbose: None,
            }
            .run(),
        )
        .await;
        if let Some(peer) = peer {
            let request = peer.finish().await;
            assert_eq!(request.command, b"zFILDES");
            assert_eq!(request.fd_bytes, Some(vec![]));
        }
        result.unwrap().unwrap();
        let mut bytes = Vec::new();
        witness.read_to_end(&mut bytes).unwrap();
        let mut expected_bytes = raw.to_ne_bytes().to_vec();
        expected_bytes.extend(expected.to_ne_bytes());
        assert_eq!(
            bytes, expected_bytes,
            "exactly one native fanotify_response"
        );
        assert_eq!(directory_witness.read(&mut [0; 1]).unwrap(), 0);
    }
    #[tokio::test]
    async fn scanned_clean_exec_writes_allow_bytes() {
        run(Some(b"stream: OK\0"), 1, true).await;
    }
    #[tokio::test]
    async fn infected_exec_writes_deny_bytes() {
        run(Some(b"stream: Eicar FOUND\0"), 2, false).await;
    }
    #[tokio::test]
    async fn errored_exec_writes_deny_bytes() {
        run(Some(b"stream: failed ERROR\0"), 2, true).await;
    }
    #[tokio::test]
    async fn undetermined_owner_exec_is_denied_without_scanning() {
        run(None, 2, true).await;
    }
}

// Expectations use literal Linux ABI bits, independently of mask construction.
// Mutants: dropping close-write/DDD bits or restoring all-open prevention fail.
#[test]
fn mask_table_keeps_notifications_and_ddd_and_adds_only_exec_permission() {
    let notification = 0x1 | 0x20 | 0x8 | 0x0800_0000;
    let ddd = 0x100 | 0x200 | 0x40 | 0x80 | 0x4000_0000;
    assert_eq!(
        (GroupKind::Content.mark_mask(false) | GroupKind::Directory.mark_mask(false)),
        notification | ddd
    );
    assert_eq!(
        (GroupKind::Content.mark_mask(true) | GroupKind::Directory.mark_mask(true)),
        notification | ddd | 0x0004_0000
    );
    assert_eq!(
        (GroupKind::Content.mark_mask(true) | GroupKind::Directory.mark_mask(true))
            & (0x0001_0000 | 0x0002_0000),
        0
    );
}

// A filesystem may answer an event's open with any error, one that would mean
// a bad group included. The group is known to be open, so it is not blamed: a
// write-only descriptor is open too, and its read says EBADF.
#[test]
fn an_error_that_would_mean_a_bad_group_is_an_events_while_the_group_is_open() {
    let unreadable = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .unwrap();
    let group = Group(unreadable.into(), GroupKind::Content);
    let error = LinuxFanotify.read(&group, &mut [0; 4096]).unwrap_err();
    assert!(
        matches!(&error, ClamonaccError::Syscall { name, source, .. }
            if *name == EVENT_OPEN && source.raw_os_error() == Some(libc::EBADF)),
        "{error}"
    );
}
// The kernel drops the events of a read that ends in EFAULT, accesses it holds
// included. Going on would leave those held; closing the group releases them.
#[test]
fn a_read_that_loses_events_is_never_taken_for_one_files_failure() {
    assert!(!is_event_open(Some(libc::EFAULT)));
    assert!(is_event_open(Some(libc::EBADF)) && is_event_open(Some(libc::EINVAL)));
}
