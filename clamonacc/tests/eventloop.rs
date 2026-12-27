mod fake_clamd;
mod fake_fanotify;
mod eventloop {
    use super::{
        fake_clamd::FakeClamd,
        fake_fanotify::{Call, FakeFanotify},
    };
    use clamonacc::{
        error::ClamonaccError,
        eventloop::*,
        excludes::owner::Decision,
        fanotify::{decoder::DecodedEvent, Event, Fanotify, Response},
        policy::ScanResult,
        queue,
        wire::{
            proto::{send_command, Command},
            reply::{read_reply, Reply},
        },
    };
    use std::{
        fs::File,
        os::fd::{AsFd, AsRawFd},
        path::PathBuf,
        sync::Arc,
        time::Duration,
    };
    use tokio::sync::Semaphore;
    struct Owner;
    impl OwnerCheck for Owner {
        async fn check(&self, _: u32) -> Result<Decision, ClamonaccError> {
            Ok(Decision::Scan)
        }
    }
    struct Ddd;
    impl DddSink for Ddd {
        async fn directory_event(&self, _: &DecodedEvent) -> Result<(), ClamonaccError> {
            Ok(())
        }
    }
    struct PeerScan(PathBuf);
    impl Scanner for PeerScan {
        async fn scan(&self, event: &Event) -> Result<ScanResult, ClamonaccError> {
            let mut socket = tokio::net::UnixStream::connect(&self.0)
                .await
                .map_err(|source| ClamonaccError::Io {
                    context: "test clamd connect".into(),
                    source,
                })?;
            send_command(
                &mut socket,
                Command::Fildes {
                    fd: event.fd.as_ref().unwrap().as_fd(),
                },
            )
            .await?;
            Ok(match read_reply(&mut socket, "loop scan").await? {
                Reply::Found { .. } => ScanResult::Infected,
                Reply::Ok { .. } => ScanResult::Clean,
                _ => ScanResult::Error,
            })
        }
    }
    fn permission() -> Event {
        let fd: std::os::fd::OwnedFd = File::open("/dev/null").unwrap().into();
        Event {
            metadata: DecodedEvent {
                mask: libc::FAN_OPEN_EXEC_PERM,
                fd: fd.as_raw_fd(),
                pid: 123,
                info: vec![],
            },
            fd: Some(fd),
        }
    }
    fn make<S: Scanner>(
        scanner: S,
    ) -> (
        EventLoop<FakeFanotify, Owner, Ddd, S>,
        tokio::sync::watch::Sender<bool>,
    ) {
        let fanotify = Arc::new(FakeFanotify::default());
        let group = Arc::new(
            fanotify
                .init(clamonacc::fanotify::GroupKind::Content)
                .unwrap(),
        );
        let directory_group = Arc::new(
            fanotify
                .init(clamonacc::fanotify::GroupKind::Directory)
                .unwrap(),
        );
        let (sender, queue) = queue::try_new(1, 1, 1).unwrap();
        let (tx, shutdown) = tokio::sync::watch::channel(false);
        (
            EventLoop {
                fanotify,
                content_group: group,
                directory_group,
                owner: Owner,
                ddd: Ddd,
                scanner: Arc::new(scanner),
                sender,
                queue,
                clock: TokioClock,
                throttle: ThrottlePolicy {
                    poll: Duration::from_millis(1),
                    ..ThrottlePolicy::default()
                },
                shutdown,
                deny_on_error: false,
                verbose: None,
            },
            tx,
        )
    }
    #[tokio::test]
    async fn real_clamd_wire_detection_denies_permission_once() {
        let peer = FakeClamd::start(b"fd: Eicar-Test-Signature FOUND\0".to_vec(), true);
        let (l, _tx) = make(PeerScan(peer.path.clone()));
        let f = l.fanotify.clone();
        let e = permission();
        let fd = e.metadata.fd;
        f.reads
            .lock()
            .unwrap()
            .extend([Ok(vec![e]), Err(libc::EBADF)]);
        f.directory_reads
            .lock()
            .unwrap()
            .push_back(Err(libc::EBADF));
        tokio::time::timeout(Duration::from_secs(2), l.run())
            .await
            .unwrap()
            .unwrap();
        let request = peer.finish().await;
        assert_eq!(request.command, b"zFILDES");
        assert_eq!(request.fd_bytes, Some(vec![]));
        let responses: Vec<_> = f
            .calls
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
            .collect();
        assert_eq!(responses, vec![(fd, Response::Deny)]);
    }
    struct GatedScan {
        started: Arc<Semaphore>,
        release: Arc<Semaphore>,
    }
    impl Scanner for GatedScan {
        async fn scan(&self, _: &Event) -> Result<ScanResult, ClamonaccError> {
            self.started.add_permits(1);
            self.release.acquire().await.unwrap().forget();
            Ok(ScanResult::Clean)
        }
    }
    #[tokio::test]
    async fn signal_waits_for_active_scan_and_responds_before_exit() {
        let started = Arc::new(Semaphore::new(0));
        let release = Arc::new(Semaphore::new(0));
        let (l, tx) = make(GatedScan {
            started: started.clone(),
            release: release.clone(),
        });
        let f = l.fanotify.clone();
        let e = permission();
        let fd = e.metadata.fd;
        f.reads.lock().unwrap().push_back(Ok(vec![e]));
        let mut task = tokio::spawn(l.run());
        tokio::time::timeout(Duration::from_secs(2), started.acquire())
            .await
            .unwrap()
            .unwrap()
            .forget();
        tx.send(true).unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(20), &mut task)
            .await
            .is_err());
        release.add_permits(1);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let calls = f.calls.lock().unwrap();
        assert_eq!(
            calls
                .iter()
                .filter(|c| matches!(c,Call::Respond{fd:id,response:Response::Allow,..}if *id==fd))
                .count(),
            1
        );
    }
}

mod ddd_integration {
    use super::fake_fanotify::{self, Call, FakeFanotify};
    use clamonacc::{
        ddd::task::{DddConfig, DddTask},
        error::ClamonaccError,
        eventloop::{DddSink, EventLoop, OwnerCheck, Scanner, ThrottlePolicy, TokioClock},
        excludes::{owner::Decision, path::ExcludePatterns},
        fanotify::{
            decoder::DecodedEvent,
            resolve::{HandleResolver, Mount},
            Event, Fanotify, GroupKind,
        },
        policy::ScanResult,
        queue,
    };
    use std::{
        fs::{self, File},
        os::fd::OwnedFd,
        path::PathBuf,
        sync::Arc,
        time::Duration,
    };
    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    struct Resolver(PathBuf);
    impl HandleResolver for Resolver {
        fn open_by_handle(&self, _: u64, _: &[u8]) -> Result<OwnedFd, ClamonaccError> {
            Ok(File::open(&self.0).unwrap().into())
        }
        fn mount_root(&self, _: u64) -> Result<PathBuf, ClamonaccError> {
            Ok(self.0.clone())
        }
    }
    struct Sink(Arc<DddTask<FakeFanotify, Resolver>>);
    impl DddSink for Sink {
        async fn directory_event(&self, event: &DecodedEvent) -> Result<(), ClamonaccError> {
            self.0.directory_event(event).await
        }
    }
    struct NeverContent;
    impl OwnerCheck for NeverContent {
        async fn check(&self, _: u32) -> Result<Decision, ClamonaccError> {
            panic!("directory events must not request a content owner")
        }
    }
    impl Scanner for NeverContent {
        async fn scan(&self, _: &Event) -> Result<ScanResult, ClamonaccError> {
            panic!("directory events must not enter clamd scan queue")
        }
    }
    #[tokio::test]
    async fn directory_stream_drives_real_ddd_to_mark_and_unmark_both_groups() {
        let root =
            Temp(std::env::temp_dir().join(format!("clamonacc-loop-{}", std::process::id())));
        fs::create_dir(&root.0).unwrap();
        let fan = Arc::new(FakeFanotify::default());
        let content_group = Arc::new(fan.init(GroupKind::Content).unwrap());
        let directory_group = Arc::new(fan.init(GroupKind::Directory).unwrap());
        let (ddd, runner) = DddTask::try_new(
            fan.clone(),
            content_group.clone(),
            directory_group.clone(),
            Arc::new(Resolver(root.0.clone())),
            DddConfig {
                capacity: 2,
                excludes: ExcludePatterns::compile(&[]).unwrap(),
                tmpdir: None,
                exclude_roots: vec![],
                disabled: false,
                mount_mode: false,
                prevention: false,
                mounts: vec![Mount {
                    fsid: [17, -9],
                    mnt_id: 1,
                }],
                output: None,
                verbose: false,
            },
        )
        .unwrap();
        let ddd = Arc::new(ddd);
        let runner = tokio::spawn(runner.run());
        ddd.initial_sweep(std::slice::from_ref(&root.0))
            .await
            .unwrap();
        let child = root.0.join("child");
        fs::create_dir(&child).unwrap();
        for mask in [libc::FAN_CREATE, libc::FAN_DELETE] {
            fan.push_group_bytes(
                GroupKind::Directory,
                &fake_fanotify::event(
                    mask | libc::FAN_ONDIR,
                    -1,
                    &[fake_fanotify::dfid(2, Some(b"child"))],
                ),
            );
        }
        fan.reads.lock().unwrap().push_back(Err(libc::EBADF));
        fan.directory_reads
            .lock()
            .unwrap()
            .push_back(Err(libc::EBADF));
        let (sender, queue) = queue::try_new(1, 1, 1).unwrap();
        let (_stop, shutdown) = tokio::sync::watch::channel(false);
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            EventLoop {
                fanotify: fan.clone(),
                content_group,
                directory_group,
                owner: NeverContent,
                ddd: Sink(ddd.clone()),
                scanner: Arc::new(NeverContent),
                sender,
                queue,
                clock: TokioClock,
                throttle: ThrottlePolicy {
                    poll: Duration::from_millis(1),
                    ..ThrottlePolicy::default()
                },
                shutdown,
                deny_on_error: true,
                verbose: None,
            }
            .run(),
        )
        .await;
        ddd.shutdown().await.unwrap();
        runner.await.unwrap().unwrap();
        result.unwrap().unwrap();
        let marks: Vec<_> = fan
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter_map(|call| match call {
                Call::Mark {
                    kind,
                    flags,
                    mask,
                    path,
                } if path == &child => Some((*kind, *flags, *mask)),
                _ => None,
            })
            .collect();
        let content_mask =
            libc::FAN_ACCESS | libc::FAN_OPEN | libc::FAN_CLOSE_WRITE | libc::FAN_EVENT_ON_CHILD;
        let directory_mask = libc::FAN_CREATE | libc::FAN_DELETE | libc::FAN_MOVE | libc::FAN_ONDIR;
        assert_eq!(
            marks,
            vec![
                (GroupKind::Content, libc::FAN_MARK_ADD, content_mask),
                (GroupKind::Directory, libc::FAN_MARK_ADD, directory_mask),
                (GroupKind::Content, libc::FAN_MARK_REMOVE, content_mask),
                (GroupKind::Directory, libc::FAN_MARK_REMOVE, directory_mask),
            ]
        );
    }
}
