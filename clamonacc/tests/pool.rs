#[path = "fake_clamd.rs"]
mod fake_clamd;
#[path = "fake_fanotify.rs"]
mod fake_fanotify;
mod pool {
    use super::fake_clamd;
    use clamonacc::{
        error::{ClamonaccError, ScanReadDiagnostic},
        options::{ConfigFiles, Options},
        pool::*,
        wire::{endpoint::Endpoint, reply::Reply},
    };
    use std::{
        io,
        path::PathBuf,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{UnixListener, UnixStream},
        sync::{watch, Semaphore},
        task::{JoinHandle, JoinSet},
        time::{sleep, timeout, Instant},
    };
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    const LIMIT: Duration = Duration::from_secs(3);

    // Discovery must be observable before session establishment even when the
    // daemon has not been scheduled yet. Removing cli::health's initial probe
    // makes the first accepted connection an idle/pending IDSESSION instead.
    #[tokio::test(flavor = "current_thread")]
    async fn discovery_precedes_session_without_scheduling_the_peer() {
        use std::{future::Future, io::Read, task::Poll};

        for owner in [
            "OnAccessExcludeUname no-such-account-xyz",
            "OnAccessExcludeUID 4294967294",
        ] {
            let root = std::env::temp_dir().join(format!(
                "clamonacc-order-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&root).unwrap();
            let socket = root.join("clamd.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let clamd = root.join("clamd.conf");
            std::fs::write(&clamd, format!("LocalSocket {}\n", socket.display())).unwrap();
            let config = root.join("clamonacc.conf");
            std::fs::write(
                &config,
                format!(
                    "ClamdConfig {}\nOnAccessMaxThreads 1\nOnAccessIncludePath {}\n{owner}\n",
                    clamd.display(),
                    root.display()
                ),
            )
            .unwrap();
            let mut startup = Box::pin(clamonacc::cli::run(
                clamonacc::cli::compiled_config_defaults(),
                vec![
                    "--foreground".into(),
                    "-c".into(),
                    config.display().to_string(),
                ],
                Arc::new(crate::fake_fanotify::FakeFanotify::default()),
                Arc::new(clamonacc::fanotify::live_handles::LinuxHandleResolver::default()),
                Vec::new(),
            ));
            let first = std::future::poll_fn(|cx| Poll::Ready(startup.as_mut().poll(cx))).await;
            assert!(
                first.is_pending(),
                "startup must await session PONG: {first:?}"
            );
            let (stream, _) = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
            let mut stream = stream.into_std().unwrap();
            let mut bytes = [0u8; 32];
            let received = stream.read(&mut bytes);
            // Retain the observation, then close every resource before asserting.
            drop(startup);
            drop(stream);
            drop(listener);
            std::fs::remove_dir_all(root).unwrap();
            assert_eq!(received.unwrap_or(0), 6, "missing discovery for {owner}");
            assert_eq!(
                &bytes[..6],
                b"zPING\0",
                "discovery must precede IDSESSION for {owner}"
            );
        }
    }
    // C startup_checks/setup_client/check_client_connection each sends a
    // standalone ping. An idle scanner must not start a scan session instead.
    #[test]
    fn idle_packaged_startup_preserves_three_standalone_pings() {
        let app = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap();
        let output = std::process::Command::new("python3")
            .args([
                "-I",
                "-c",
                r#"
import json, pathlib, subprocess, sys, tempfile
app = pathlib.Path(sys.argv[2])
# The C scenario of this name keeps its OnAccess* lines in clamd.conf. This
# client reads them from clamonacc.conf, which names clamd.conf.
scenario = {
    'argv': ['-c', '{onacc}', '--foreground'],
    'conf': 'LocalSocket {sock}\n',
    'onacc': 'ClamdConfig {conf}\nOnAccessMaxThreads 1\nOnAccessIncludePath {tmp}\n'
             'OnAccessExcludeUname no-such-account-xyz\n',
    'clamd': 'pong', 'timeout': 8}
with tempfile.TemporaryDirectory(prefix='clamonacc-') as temp:
    preload = pathlib.Path(temp) / 'fakefan.so'
    subprocess.run(['cc', '-shared', '-fPIC', '-o', str(preload),
        str(app / 'harness/fake_fanotify_preload.c')], check=True,
        capture_output=True, timeout=30)
    result = subprocess.run([sys.executable, '-I', str(app / 'harness/run_scenario.py'),
        '--preload', str(preload), sys.argv[1]],
        input=json.dumps(scenario).encode(), capture_output=True, timeout=30, cwd=app)
assert result.returncode == 0, result.stderr.decode(errors='replace')
report = json.loads(result.stdout)
assert report == {'clamd_received': ['zPING', 'zPING', 'zPING'],
    'exit': None, 'stderr': '',
    'stdout': "ClamInotif: watching '{tmp}' (and all sub-directories)\n"}, report
"#,
            ])
            .arg(env!("CARGO_BIN_EXE_clamonacc"))
            .arg(app)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    /// A daemon that speaks the session and pathname protocols, as `mode`
    /// bends them. 0 is a healthy daemon. 1 holds a scan after reading it,
    /// until `gate` releases it. 2 numbers every session frame with another
    /// session's number. 3 cuts a scan reply short and never finishes it.
    /// 4 never answers a PING. 5 answers a scan with an unterminated
    /// "UNKNOWN COMMAND" and EOF. 6 numbers only the health PONG that
    /// follows a scan with another session's number. 7 answers a scan with
    /// PONG. 8 closes with the INSTREAM command, mid-payload. 9 never answers
    /// a pathname scan. 10 and 15 answer a session's first PING with another
    /// record. 11 closes with that PING. 12 answers it with 70000 bytes and
    /// no terminator. 14 never reads a payload.
    struct Peer {
        path: PathBuf,
        stop: watch::Sender<bool>,
        task: Option<JoinHandle<()>>,
        accepted: Arc<AtomicUsize>,
        scans: Arc<AtomicUsize>,
        pings: Arc<AtomicUsize>,
        fail: Arc<AtomicUsize>,
        mode: Arc<AtomicUsize>,
        gate: Arc<Semaphore>,
        commands: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        path_script: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    }
    impl Peer {
        fn start() -> Self {
            // A killed run can leave its socket behind, and process numbers are reused.
            let path = loop {
                let path = std::env::temp_dir().join(format!(
                    "clam-pool-{}-{}.sock",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                if !path.exists() {
                    break path;
                }
            };
            Self::at(path)
        }
        fn at(path: PathBuf) -> Self {
            let listener = UnixListener::bind(&path).unwrap();
            let (stop, mut stopped) = watch::channel(false);
            let accepted = Arc::new(AtomicUsize::new(0));
            let scans = Arc::new(AtomicUsize::new(0));
            let pings = Arc::new(AtomicUsize::new(0));
            let fail = Arc::new(AtomicUsize::new(0));
            let mode = Arc::new(AtomicUsize::new(0));
            let gate = Arc::new(Semaphore::new(0));
            let commands = Arc::new(std::sync::Mutex::new(Vec::new()));
            let path_script = Arc::new(std::sync::Mutex::new(Vec::new()));
            let (a, s, p, f, m, g, c, ps) = (
                accepted.clone(),
                scans.clone(),
                pings.clone(),
                fail.clone(),
                mode.clone(),
                gate.clone(),
                commands.clone(),
                path_script.clone(),
            );
            let task = tokio::spawn(async move {
                let mut children: JoinSet<io::Result<()>> = JoinSet::new();
                loop {
                    tokio::select! {
                    _=stopped.changed()=>break,
                    Some(result)=children.join_next(), if !children.is_empty()=> { result.unwrap().unwrap(); },
                    result=listener.accept()=> { let (socket,_)=result.unwrap(); a.fetch_add(1,Ordering::SeqCst); children.spawn(serve(socket,s.clone(),p.clone(),f.clone(),m.clone(),g.clone(),c.clone(),ps.clone())); }
                    }
                }
                children.abort_all();
                while let Some(r) = children.join_next().await {
                    if let Err(e) = r {
                        assert!(e.is_cancelled(), "{e}");
                    }
                }
            });
            Self {
                path,
                stop,
                task: Some(task),
                accepted,
                scans,
                pings,
                fail,
                mode,
                gate,
                commands,
                path_script,
            }
        }
        async fn finish(mut self) {
            self.stop.send(true).unwrap();
            self.task.take().unwrap().await.unwrap();
        }
    }
    impl Drop for Peer {
        fn drop(&mut self) {
            if let Some(t) = self.task.take() {
                t.abort();
            }
            let _ = std::fs::remove_file(&self.path);
        }
    }
    #[allow(clippy::too_many_arguments)]
    async fn serve(
        mut socket: UnixStream,
        scans: Arc<AtomicUsize>,
        pings: Arc<AtomicUsize>,
        fail: Arc<AtomicUsize>,
        mode: Arc<AtomicUsize>,
        gate: Arc<Semaphore>,
        commands: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        path_script: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    ) -> io::Result<()> {
        let mut session = false;
        let mut id = 0u32;
        loop {
            let mut cmd = Vec::new();
            loop {
                match socket.read_u8().await {
                    Ok(0) => break,
                    Ok(b) => cmd.push(b),
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                    Err(e) => return Err(e),
                }
                if cmd.len() > 4096 {
                    return Err(io::Error::other("command too long"));
                }
            }
            commands.lock().unwrap().push(cmd.clone());
            if cmd == b"zIDSESSION" {
                assert!(!session);
                session = true;
                continue;
            }
            if cmd == b"zEND" {
                return Ok(());
            }
            id += 1;
            let body = if cmd == b"zPING" {
                pings.fetch_add(1, Ordering::SeqCst);
                match mode.load(Ordering::SeqCst) {
                    4 => std::future::pending::<Vec<u8>>().await,
                    // The session's first PING, answered with no record.
                    11 => return Ok(()),
                    12 => {
                        socket.write_all(&[b'x'; 70000]).await?;
                        std::future::pending::<Vec<u8>>().await
                    }
                    10 => b"UNKNOWN COMMAND".to_vec(),
                    15 => b"nonsense".to_vec(),
                    _ => b"PONG".to_vec(),
                }
            } else if cmd == b"zINSTREAM" {
                // 8: the connection closes with the command, mid-payload;
                // 14: the payload is never read.
                if matches!(mode.load(Ordering::SeqCst), 8 | 14) {
                    if mode.load(Ordering::SeqCst) == 14 {
                        std::future::pending::<()>().await;
                    }
                    return Ok(());
                }
                let mut data = Vec::new();
                loop {
                    let n = socket.read_u32().await?;
                    if n == 0 {
                        break;
                    }
                    assert!(n < 1000000);
                    let mut chunk = vec![0; n as usize];
                    socket.read_exact(&mut chunk).await?;
                    data.extend(chunk);
                }
                scans.fetch_add(1, Ordering::SeqCst);
                if mode.load(Ordering::SeqCst) == 5 {
                    // An unterminated refusal, then EOF.
                    socket
                        .write_all(format!("{id}: UNKNOWN COMMAND\n").as_bytes())
                        .await?;
                    return Ok(());
                }
                if fail
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    .is_ok()
                {
                    return Ok(());
                }
                if mode.load(Ordering::SeqCst) == 1 {
                    gate.acquire().await.unwrap().forget();
                }
                if data == b"infected" {
                    b"stream: Eicar FOUND".to_vec()
                } else if mode.load(Ordering::SeqCst) == 7 {
                    b"PONG".to_vec()
                } else {
                    b"stream: OK".to_vec()
                }
            } else if cmd == b"zFILDES" {
                let data = fake_clamd::receive_fd(&socket)
                    .await?
                    .expect("missing descriptor");
                assert_eq!(data, b"fd-data");
                scans.fetch_add(1, Ordering::SeqCst);
                b"fd[1]: OK".to_vec()
            } else if cmd.starts_with(b"zCONTSCAN ")
                || cmd.starts_with(b"zALLMATCHSCAN ")
                || cmd.starts_with(b"zMULTISCAN ")
            {
                assert!(!session, "daemon rejects path command inside session");
                scans.fetch_add(1, Ordering::SeqCst);
                if mode.load(Ordering::SeqCst) == 9 {
                    std::future::pending::<()>().await;
                }
                let script = path_script.lock().unwrap().clone();
                if script.is_empty() {
                    socket.write_all(b"/a: Eicar FOUND\0/b: OK\0").await?;
                } else {
                    for chunk in &script {
                        if !chunk.is_empty() {
                            socket.write_all(chunk).await?;
                        }
                    }
                }
                return Ok(());
            } else {
                panic!("unexpected command {cmd:?}")
            };
            let mut frame = if session {
                // 2: every frame under another session's number; 6: only the
                // health PONG that follows a scan.
                let stray = mode.load(Ordering::SeqCst) == 2
                    || (mode.load(Ordering::SeqCst) == 6
                        && cmd == b"zPING"
                        && scans.load(Ordering::SeqCst) > 0);
                format!("{}: ", if stray { id + 99 } else { id }).into_bytes()
            } else {
                Vec::new()
            };
            frame.extend(body);
            frame.push(0);
            if mode.load(Ordering::SeqCst) == 3 && cmd == b"zINSTREAM" {
                socket.write_all(b"2: stream: O").await?;
                std::future::pending::<()>().await;
            }
            if socket.write_all(&frame).await.is_err() {
                return Ok(());
            }
            if !session {
                return Ok(());
            }
        }
    }
    fn timing() -> PoolTiming {
        PoolTiming {
            health_interval: Duration::from_secs(60),
            backoff_initial: Duration::from_millis(10),
            backoff_max: Duration::from_millis(40),
        }
    }
    /// ClamdPool::scan wraps the final attempt in an Io context; the worker
    /// consumes the unwrapped PooledConn error, so tests inspect that layer.
    fn scan_error(error: &ClamonaccError) -> &ClamonaccError {
        match error {
            ClamonaccError::Io { source, .. } => source
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<ClamonaccError>())
                .expect("wrapped scan error"),
            inner => inner,
        }
    }
    fn opts() -> Options {
        Options {
            curl_timeout: Duration::from_millis(100),
            ..Options::default()
        }
    }
    async fn pool(peer: &Peer, n: usize, options: Options) -> ClamdPool {
        ClamdPool::with_timing(Endpoint::Unix(peer.path.clone()), n, options, timing())
            .await
            .unwrap()
    }
    async fn wait_for(mut f: impl FnMut() -> bool) {
        timeout(LIMIT, async {
            while !f() {
                sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();
    }
    #[tokio::test]
    async fn n_scans_run_concurrently_and_n_plus_one_waits() {
        let peer = Peer::start();
        let pool = Arc::new(pool(&peer, 3, opts()).await);
        assert_eq!(peer.accepted.load(Ordering::SeqCst), 3);
        peer.mode.store(1, Ordering::SeqCst);
        let mut jobs = JoinSet::new();
        for _ in 0..3 {
            let p = pool.clone();
            jobs.spawn(async move { p.scan(ScanRequest::Bytes(b"clean")).await.unwrap() });
        }
        wait_for(|| peer.scans.load(Ordering::SeqCst) == 3).await;
        assert!(timeout(Duration::from_millis(25), pool.acquire())
            .await
            .is_err());
        peer.gate.add_permits(3);
        while let Some(r) = jobs.join_next().await {
            assert!(matches!(r.unwrap()[0], Reply::Ok { .. }));
        }
        let lease = timeout(LIMIT, pool.acquire()).await.unwrap().unwrap();
        drop(lease);
        pool.shutdown().await;
        peer.finish().await;
    }
    #[tokio::test]
    async fn stream_sessions_reuse_connection_without_crossing_replies() {
        let peer = Peer::start();
        let p = pool(&peer, 1, opts()).await;
        assert_eq!(
            p.scan(ScanRequest::Bytes(b"clean")).await.unwrap(),
            vec![Reply::Ok {
                name: b"stream".to_vec()
            }]
        );
        assert_eq!(
            p.scan(ScanRequest::Bytes(b"infected")).await.unwrap(),
            vec![Reply::Found {
                name: b"stream".to_vec(),
                signature: b"Eicar".to_vec()
            }]
        );
        assert_eq!(peer.accepted.load(Ordering::SeqCst), 1);
        p.shutdown().await;
        peer.finish().await;
    }
    #[tokio::test]
    async fn dead_connection_is_evicted_and_retry_uses_replacement() {
        let peer = Peer::start();
        let p = pool(
            &peer,
            1,
            Options {
                retry_attempts: 1,
                ..opts()
            },
        )
        .await;
        peer.fail.store(1, Ordering::SeqCst);
        assert!(matches!(
            p.scan(ScanRequest::Bytes(b"clean")).await.unwrap()[0],
            Reply::Ok { .. }
        ));
        assert_eq!(peer.scans.load(Ordering::SeqCst), 2);
        assert_eq!(peer.accepted.load(Ordering::SeqCst), 2);
        p.shutdown().await;
        peer.finish().await;
    }
    #[tokio::test]
    async fn retries_stop_at_configured_bound_with_context_and_backoff() {
        let peer = Peer::start();
        let p = pool(
            &peer,
            1,
            Options {
                retry_attempts: 2,
                ..opts()
            },
        )
        .await;
        peer.fail.store(20, Ordering::SeqCst);
        let start = Instant::now();
        let err = p
            .scan(ScanRequest::Bytes(b"clean"))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("attempt 3/3"), "{err}");
        assert!(err.contains("clam-pool"), "{err}");
        assert_eq!(peer.scans.load(Ordering::SeqCst), 3);
        assert!(start.elapsed() >= Duration::from_millis(20));
        p.shutdown().await;
        peer.finish().await;
    }
    #[tokio::test]
    async fn session_id_mismatch_is_loud_and_never_reused() {
        let peer = Peer::start();
        let p = pool(&peer, 1, opts()).await;
        peer.mode.store(2, Ordering::SeqCst);
        let err = p
            .scan(ScanRequest::Bytes(b"clean"))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("session"), "{err}");
        assert_eq!(p.health().reconnecting, 1);
        peer.mode.store(0, Ordering::SeqCst);
        p.scan(ScanRequest::Bytes(b"clean")).await.unwrap();
        assert_eq!(peer.accepted.load(Ordering::SeqCst), 2);
        p.shutdown().await;
        peer.finish().await;
    }
    #[tokio::test]
    async fn timeout_discards_partial_reply_and_returns_permit() {
        let peer = Peer::start();
        let p = pool(&peer, 1, opts()).await;
        peer.mode.store(3, Ordering::SeqCst);
        let err = timeout(LIMIT, p.scan(ScanRequest::Bytes(b"clean")))
            .await
            .unwrap()
            .unwrap_err()
            .to_string();
        assert!(err.contains("timed out"), "{err}");
        assert!(
            err.contains("2: stream: O"),
            "timeout must retain partial reply: {err}"
        );
        peer.mode.store(0, Ordering::SeqCst);
        timeout(LIMIT, p.scan(ScanRequest::Bytes(b"clean")))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer.accepted.load(Ordering::SeqCst), 2);
        p.shutdown().await;
        peer.finish().await;
    }
    #[tokio::test]
    async fn cancelled_request_evicts_socket_and_releases_capacity() {
        let peer = Peer::start();
        let p = pool(&peer, 1, opts()).await;
        peer.mode.store(1, Ordering::SeqCst);
        assert!(timeout(
            Duration::from_millis(25),
            p.scan(ScanRequest::Bytes(b"clean"))
        )
        .await
        .is_err());
        peer.mode.store(0, Ordering::SeqCst);
        timeout(LIMIT, p.scan(ScanRequest::Bytes(b"clean")))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer.accepted.load(Ordering::SeqCst), 2);
        p.shutdown().await;
        peer.finish().await;
    }
    #[tokio::test]
    async fn background_ping_detects_dead_endpoint_and_reconnects() {
        let peer = Peer::start();
        let path = peer.path.clone();
        let p = ClamdPool::with_timing(
            Endpoint::Unix(path.clone()),
            1,
            opts(),
            PoolTiming {
                health_interval: Duration::from_millis(15),
                ..timing()
            },
        )
        .await
        .unwrap();
        wait_for(|| peer.pings.load(Ordering::SeqCst) >= 2).await;
        peer.finish().await;
        wait_for(|| p.health().reconnecting == 1).await;
        let replacement = Peer::at(path);
        wait_for(|| p.health().healthy == 1).await;
        p.scan(ScanRequest::Bytes(b"clean")).await.unwrap();
        p.shutdown().await;
        let count = replacement.pings.load(Ordering::SeqCst);
        sleep(Duration::from_millis(40)).await;
        assert_eq!(replacement.pings.load(Ordering::SeqCst), count);
        replacement.finish().await;
    }
    #[tokio::test]
    async fn path_scan_collects_until_eof_outside_session() {
        // protocol.c parses only records longer than seven bytes including
        // the NUL, so the second record stays above that source gate.
        let peer = Peer::start();
        *peer.path_script.lock().unwrap() =
            vec![b"/a: Eicar FOUND\0".to_vec(), b"/bc: OK\0".to_vec()];
        let p = pool(&peer, 1, opts()).await;
        let r = p
            .scan(ScanRequest::Path(std::path::Path::new("/tree")))
            .await
            .unwrap();
        assert_eq!(r.len(), 2);
        assert!(matches!(r[0], Reply::Found { .. }));
        assert!(matches!(r[1], Reply::Ok { .. }));
        p.scan(ScanRequest::Bytes(b"clean")).await.unwrap();
        p.shutdown().await;
        peer.finish().await;
    }
    /// onas_dsresult ignores records its branches do not recognize while a
    /// colon is usable, keeps reading after them, and allows in the end.
    #[tokio::test]
    async fn path_scan_ignores_unrecognized_records_and_continues() {
        let peer = Peer::start();
        *peer.path_script.lock().unwrap() = vec![
            b"xFOUND\0".to_vec(),
            b"\0".to_vec(),
            b" ERROR\0".to_vec(),
            b"stream: SOMETHING\0".to_vec(),
            b"stream: Fixture FOUND \0".to_vec(),
            b"daemon-name: OK\0".to_vec(),
        ];
        let p = pool(&peer, 1, opts()).await;
        let r = p
            .scan(ScanRequest::Path(std::path::Path::new("/tree")))
            .await
            .unwrap();
        assert_eq!(
            r,
            vec![Reply::Ok {
                name: b"daemon-name".to_vec()
            }]
        );
        p.shutdown().await;
        peer.finish().await;
    }
    /// A record with no usable colon is onas_dsresult's terminal parse
    /// failure: reading stops, the counted infected total is discarded and
    /// client.c resets it, so the worker must see a silent receive failure.
    #[tokio::test]
    async fn path_scan_colonless_record_is_terminal_silent_failure() {
        let peer = Peer::start();
        *peer.path_script.lock().unwrap() = vec![
            b"daemon-name: First FOUND\0".to_vec(),
            b"Fixture FOUND\0".to_vec(),
        ];
        let p = pool(&peer, 1, opts()).await;
        let error = p
            .scan(ScanRequest::Path(std::path::Path::new("/tree")))
            .await
            .unwrap_err();
        match scan_error(&error) {
            ClamonaccError::ScanReplies { replies, source } => {
                assert_eq!(replies.len(), 1, "{error}");
                assert!(matches!(replies[0], Reply::Found { .. }), "{error}");
                assert!(
                    matches!(
                        &**source,
                        ClamonaccError::ScanRead {
                            diagnostic: ScanReadDiagnostic::Silent,
                            ..
                        }
                    ),
                    "{error}"
                );
            }
            other => panic!("unexpected error {other:?}"),
        }
        assert_eq!(peer.scans.load(Ordering::SeqCst), 1);
        p.shutdown().await;
        peer.finish().await;
    }
    /// onas_recvln's clean close without any record is the no-reply case:
    /// the worker prints the C diagnostic and allows.
    #[tokio::test]
    async fn path_scan_close_without_records_reports_no_reply() {
        let peer = Peer::start();
        *peer.path_script.lock().unwrap() = vec![Vec::new()];
        let p = pool(&peer, 1, opts()).await;
        let error = p
            .scan(ScanRequest::Path(std::path::Path::new("/tree")))
            .await
            .unwrap_err();
        assert!(
            matches!(
                scan_error(&error),
                ClamonaccError::ScanRead {
                    diagnostic: ScanReadDiagnostic::NoReply,
                    ..
                }
            ),
            "{error}"
        );
        p.shutdown().await;
        peer.finish().await;
    }
    /// A record truncated by the connection close is onas_recvln's -1: the
    /// C communication diagnostic is retained and earlier records survive.
    #[tokio::test]
    async fn path_scan_truncated_record_is_communication_failure() {
        let peer = Peer::start();
        *peer.path_script.lock().unwrap() = vec![
            b"daemon-name: First FOUND\0".to_vec(),
            b"unfinished".to_vec(),
        ];
        let p = pool(&peer, 1, opts()).await;
        let error = p
            .scan(ScanRequest::Path(std::path::Path::new("/tree")))
            .await
            .unwrap_err();
        match scan_error(&error) {
            ClamonaccError::ScanReplies { replies, source } => {
                assert_eq!(replies.len(), 1, "{error}");
                assert!(
                    matches!(
                        &**source,
                        ClamonaccError::ScanRead {
                            diagnostic: ScanReadDiagnostic::Communication,
                            ..
                        }
                    ),
                    "{error}"
                );
            }
            other => panic!("unexpected error {other:?}"),
        }
        p.shutdown().await;
        peer.finish().await;
    }
    #[tokio::test]
    async fn path_scan_bare_truncated_record_is_communication_failure() {
        let peer = Peer::start();
        *peer.path_script.lock().unwrap() = vec![b"stream: Fixture FOUND".to_vec()];
        let p = pool(&peer, 1, opts()).await;
        let error = p
            .scan(ScanRequest::Path(std::path::Path::new("/tree")))
            .await
            .unwrap_err();
        assert!(
            matches!(
                scan_error(&error),
                ClamonaccError::ScanRead {
                    diagnostic: ScanReadDiagnostic::Communication,
                    ..
                }
            ),
            "{error}"
        );
        p.shutdown().await;
        peer.finish().await;
    }
    /// onas_recvln's buffer is PATH_MAX + 1024 bytes; an undelimited record
    /// of that size is the C overlong failure, not a 64 KiB pool frame.
    #[tokio::test]
    async fn path_scan_overlong_record_keeps_source_buffer_bound() {
        let peer = Peer::start();
        *peer.path_script.lock().unwrap() = vec![vec![b'x'; 6000]];
        let p = pool(&peer, 1, opts()).await;
        let error = p
            .scan(ScanRequest::Path(std::path::Path::new("/tree")))
            .await
            .unwrap_err();
        assert!(
            matches!(
                scan_error(&error),
                ClamonaccError::ScanRead {
                    diagnostic: ScanReadDiagnostic::Overlong,
                    ..
                }
            ),
            "{error}"
        );
        p.shutdown().await;
        peer.finish().await;
    }
    // client.c opens one fresh connection per pathname scan and never wraps
    // it in IDSESSION; the reusable session must survive untouched so a later
    // INSTREAM scan still reuses the original session connection.
    #[tokio::test]
    async fn path_scans_are_one_shot_and_leave_the_session_reusable() {
        let peer = Peer::start();
        let p = pool(&peer, 1, opts()).await;
        assert_eq!(peer.accepted.load(Ordering::SeqCst), 1);
        p.scan(ScanRequest::Path(std::path::Path::new("/tree")))
            .await
            .unwrap();
        p.scan(ScanRequest::Path(std::path::Path::new("/tree")))
            .await
            .unwrap();
        assert_eq!(peer.accepted.load(Ordering::SeqCst), 3);
        p.scan(ScanRequest::Bytes(b"clean")).await.unwrap();
        assert_eq!(peer.accepted.load(Ordering::SeqCst), 3);
        p.shutdown().await;
        let commands = peer.commands.lock().unwrap().clone();
        peer.finish().await;
        assert_eq!(
            commands,
            vec![
                b"zIDSESSION".to_vec(),
                b"zPING".to_vec(),
                b"zCONTSCAN /tree".to_vec(),
                b"zCONTSCAN /tree".to_vec(),
                b"zINSTREAM".to_vec(),
                b"zPING".to_vec(),
            ]
        );
    }
    #[tokio::test]
    async fn fd_scan_uses_real_rights_in_reusable_session() {
        use std::{io::Write, os::fd::AsFd};
        let peer = Peer::start();
        let p = pool(&peer, 1, opts()).await;
        let file_path = std::env::temp_dir().join(format!("pool-fd-{}", std::process::id()));
        let mut file = std::fs::File::create(&file_path).unwrap();
        file.write_all(b"fd-data").unwrap();
        drop(file);
        let file = std::fs::File::open(&file_path).unwrap();
        assert_eq!(
            p.scan(ScanRequest::Fd(file.as_fd())).await.unwrap(),
            vec![Reply::Ok {
                name: b"fd[1]".to_vec()
            }]
        );
        p.scan(ScanRequest::Bytes(b"clean")).await.unwrap();
        assert_eq!(peer.accepted.load(Ordering::SeqCst), 1);
        std::fs::remove_file(file_path).unwrap();
        p.shutdown().await;
        peer.finish().await;
    }
    /// Release the reply a peer in mode 1 is holding, once it has received one
    /// more scan than `scans`, after holding it for `held`.
    async fn release_after(
        counts: Arc<AtomicUsize>,
        gate: Arc<Semaphore>,
        scans: usize,
        held: Duration,
    ) {
        timeout(LIMIT, async move {
            while counts.load(Ordering::SeqCst) <= scans {
                sleep(Duration::from_millis(2)).await;
            }
            sleep(held).await;
            gate.add_permits(1);
        })
        .await
        .expect("the peer never received the scan");
    }
    /// OnAccessCurlTimeout is the deadline of a scan. A daemon that holds its
    /// reply for 1200 ms is given up once the configured 600 ms have passed,
    /// with a timeout to show and no reply; given 4000 ms, the same scan
    /// waits for the reply and is answered.
    #[tokio::test]
    async fn curl_timeout_is_the_deadline_of_a_scan_and_a_larger_value_lets_it_finish() {
        const HELD: Duration = Duration::from_millis(1200);
        let peer = Peer::start();
        peer.mode.store(1, Ordering::SeqCst);
        for (setting, cut_off) in [(600, true), (4000, false)] {
            let release = tokio::spawn(release_after(
                peer.scans.clone(),
                peer.gate.clone(),
                peer.scans.load(Ordering::SeqCst),
                HELD,
            ));
            let p = pool(
                &peer,
                1,
                Options {
                    curl_timeout: Duration::from_millis(setting),
                    ..Options::default()
                },
            )
            .await;
            let start = Instant::now();
            // Past the setting, so that the setting ends a scan that hangs.
            let limit = LIMIT + Duration::from_millis(setting);
            let result = timeout(limit, p.scan(ScanRequest::Bytes(b"clean")))
                .await
                .expect("the setting, not the test, must end the scan");
            let elapsed = start.elapsed();
            release.await.unwrap();
            p.shutdown().await;
            if cut_off {
                assert!(
                    elapsed >= Duration::from_millis(setting) && elapsed < Duration::from_secs(2),
                    "a {setting} ms deadline must end the scan at about that time, not after {elapsed:?}"
                );
                assert!(
                    matches!(
                        scan_error(&result.unwrap_err()),
                        ClamonaccError::ScanRead {
                            diagnostic: ScanReadDiagnostic::Timeout,
                            ..
                        }
                    ),
                    "the scan must run into OnAccessCurlTimeout"
                );
            } else {
                assert!(
                    elapsed >= HELD,
                    "the reply was held for {HELD:?}; the scan returned after {elapsed:?}"
                );
                assert!(
                    matches!(result.unwrap()[0], Reply::Ok { .. }),
                    "a larger setting lets the scan finish"
                );
            }
        }
        assert_eq!(
            peer.scans.load(Ordering::SeqCst),
            2,
            "one scan per setting, each delivered to the daemon"
        );
        peer.finish().await;
    }
    // The name is kept: harness/test_clamonacc_target_faults.py selects this
    // test by it. Since OnAccessCurlTimeout became the deadline of every
    // exchange with clamd, the body pins that setting as what bounds the
    // startup session PING: a daemon that never answers it is given up once
    // the configured time has passed.
    #[tokio::test]
    async fn unix_deadline_bounds_startup_ping_even_with_large_curl_timeout() {
        let peer = Peer::start();
        peer.mode.store(4, Ordering::SeqCst);
        let start = Instant::now();
        let result = timeout(
            LIMIT,
            ClamdPool::with_timing(
                Endpoint::Unix(peer.path.clone()),
                1,
                Options {
                    curl_timeout: Duration::from_millis(300),
                    ..Options::default()
                },
                timing(),
            ),
        )
        .await;
        let elapsed = start.elapsed();
        peer.finish().await;
        let error = result
            .expect("OnAccessCurlTimeout must end the startup PING before the outer test limit")
            .err()
            .expect("hung PING must time out")
            .to_string();
        assert!(error.contains("connect/PING timed out"), "{error}");
        assert!(
            elapsed < Duration::from_secs(2),
            "a 300 ms setting held the startup for {elapsed:?}"
        );
    }
    #[tokio::test]
    async fn a_pending_health_probe_retains_last_observed_health_until_it_fails() {
        let peer = Peer::start();
        let p = ClamdPool::with_timing(
            Endpoint::Unix(peer.path.clone()),
            1,
            Options {
                curl_timeout: LIMIT,
                ..opts()
            },
            PoolTiming {
                health_interval: Duration::from_millis(15),
                ..timing()
            },
        )
        .await
        .unwrap();
        peer.mode.store(4, Ordering::SeqCst);
        // The current-thread peer has consumed and withheld the health PING.
        wait_for(|| peer.pings.load(Ordering::SeqCst) >= 2).await;
        let pending = p.health();
        peer.finish().await;
        wait_for(|| p.health().reconnecting == 1).await;
        let failed = p.health();
        p.shutdown().await;
        assert_eq!(
            pending,
            Health {
                healthy: 1,
                reconnecting: 0
            }
        );
        assert_eq!(
            failed,
            Health {
                healthy: 0,
                reconnecting: 1
            }
        );
    }

    #[tokio::test]
    async fn a_pending_scan_retains_last_observed_health_but_cancellation_evicts_it() {
        let peer = Peer::start();
        let p = pool(
            &peer,
            1,
            Options {
                curl_timeout: LIMIT,
                ..opts()
            },
        )
        .await;
        peer.mode.store(1, Ordering::SeqCst);
        let scanning = p.clone();
        let scan = tokio::spawn(async move { scanning.scan(ScanRequest::Bytes(b"clean")).await });
        wait_for(|| peer.scans.load(Ordering::SeqCst) == 1).await;
        let pending = p.health();
        scan.abort();
        assert!(scan.await.unwrap_err().is_cancelled());
        let cancelled = p.health();
        peer.mode.store(0, Ordering::SeqCst);
        p.scan(ScanRequest::Bytes(b"clean")).await.unwrap();
        let recovered = p.health();
        let accepted = peer.accepted.load(Ordering::SeqCst);
        p.shutdown().await;
        peer.finish().await;
        assert_eq!(
            pending,
            Health {
                healthy: 1,
                reconnecting: 0
            }
        );
        assert_eq!(
            cancelled,
            Health {
                healthy: 0,
                reconnecting: 1
            }
        );
        assert_eq!(
            recovered,
            Health {
                healthy: 1,
                reconnecting: 0
            }
        );
        assert_eq!(accepted, 2);
    }

    #[tokio::test]
    async fn unix_deadline_bounds_health_ping_and_replaces_sick_session() {
        let peer = Peer::start();
        let p = ClamdPool::with_timing(
            Endpoint::Unix(peer.path.clone()),
            1,
            opts(),
            PoolTiming {
                health_interval: Duration::from_millis(15),
                ..timing()
            },
        )
        .await
        .unwrap();
        peer.mode.store(4, Ordering::SeqCst);
        wait_for(|| p.health().reconnecting == 1).await;
        peer.mode.store(0, Ordering::SeqCst);
        timeout(LIMIT, p.scan(ScanRequest::Bytes(b"clean")))
            .await
            .unwrap()
            .unwrap();
        assert!(peer.accepted.load(Ordering::SeqCst) >= 2);
        assert_eq!(p.health().healthy, 1);
        p.shutdown().await;
        peer.finish().await;
    }
    #[tokio::test]
    async fn unix_deadline_renews_for_each_exchange_in_reused_session() {
        let peer = Peer::start();
        let p = pool(
            &peer,
            1,
            Options {
                curl_timeout: Duration::from_millis(1000),
                ..opts()
            },
        )
        .await;
        peer.mode.store(1, Ordering::SeqCst);
        for count in 1..=2 {
            let pool = p.clone();
            let scan = tokio::spawn(async move { pool.scan(ScanRequest::Bytes(b"clean")).await });
            wait_for(|| peer.scans.load(Ordering::SeqCst) == count).await;
            sleep(Duration::from_millis(600)).await;
            peer.gate.add_permits(1);
            timeout(LIMIT, scan).await.unwrap().unwrap().unwrap();
        }
        assert_eq!(peer.accepted.load(Ordering::SeqCst), 1);
        p.shutdown().await;
        peer.finish().await;
    }
    /// A configured OnAccessCurlTimeout of 0 is no deadline at all: every
    /// exchange would fail at once. It is refused where the line is read,
    /// naming the option, and no connection is ever made.
    #[tokio::test]
    async fn parsed_zero_curl_timeout_never_builds_a_pool() {
        let peer = Peer::start();
        let refused = Options::parse("OnAccessCurlTimeout 0\n", &[]);
        let accepted = peer.accepted.load(Ordering::SeqCst);
        peer.finish().await;
        let error = refused
            .expect_err("OnAccessCurlTimeout 0 must be refused")
            .to_string();
        assert!(error.contains("OnAccessCurlTimeout"), "{error}");
        assert_eq!(accepted, 0);
    }
    #[tokio::test]
    async fn invalid_capacity_timeout_and_shutdown_are_contextual() {
        let peer = Peer::start();
        for (n, o) in [
            (0, opts()),
            (
                1,
                Options {
                    curl_timeout: Duration::ZERO,
                    ..opts()
                },
            ),
        ] {
            assert!(ClamdPool::new(Endpoint::Unix(peer.path.clone()), n, o)
                .await
                .is_err());
        }
        let p = pool(&peer, 1, opts()).await;
        p.shutdown().await;
        assert!(p.acquire().await.is_err());
        peer.finish().await;
    }
    #[tokio::test]
    async fn client_settings_keep_c_precedence_and_action_registration() {
        let peer = Peer::start();
        for (flags, want) in [
            (vec![], ScanType::Cont),
            (vec!["--allmatch"], ScanType::AllMatch),
            (vec!["--multiscan", "--allmatch"], ScanType::Multi),
            (vec!["--fdpass", "--multiscan"], ScanType::Fildes),
            (vec!["--stream", "--fdpass"], ScanType::Stream),
        ] {
            let mut o = Options::parse_files(
                ConfigFiles {
                    clamonacc: "OnAccessDenyOnError yes\nOnAccessRetryAttempts 2\n",
                    clamd: "LocalSocket /run/clamd.sock\n",
                },
                &flags.into_iter().map(str::to_owned).collect::<Vec<_>>(),
            )
            .unwrap()
            .0;
            o.move_to = Some("/quarantine".into());
            let p = pool(&peer, 1, o).await;
            assert_eq!(p.scan_type(), want);
            assert!(p.options().deny_on_error);
            assert_eq!(p.options().retry_attempts, 2);
            assert_eq!(p.options().move_to, Some("/quarantine".into()));
            p.shutdown().await;
        }
        peer.finish().await;
    }

    /// The session a slot opens with has to begin with a PONG record. A
    /// daemon that answers its first PING with another record, with no
    /// record, with nothing, or with more than the reply buffer holds, does
    /// not get a session, and each is reported as what it was.
    #[tokio::test]
    async fn a_session_that_does_not_open_with_a_pong_record_is_not_established() {
        for (mode, expected, deadline) in [
            (
                10,
                "expected session PONG during connect",
                opts().curl_timeout,
            ),
            (15, "unrecognized clamd reply", opts().curl_timeout),
            (11, "incomplete pool reply", opts().curl_timeout),
            // Read to the buffer's end, a byte at a time: not a timing test.
            (12, "pool reply exceeds 65536 bytes", Duration::from_secs(5)),
        ] {
            let peer = Peer::start();
            peer.mode.store(mode, Ordering::SeqCst);
            let error = ClamdPool::with_timing(
                Endpoint::Unix(peer.path.clone()),
                1,
                Options {
                    curl_timeout: deadline,
                    ..opts()
                },
                timing(),
            )
            .await
            .err()
            .expect("a session must open with a PONG record");
            peer.finish().await;
            assert!(
                matches!(error, ClamonaccError::ClamdReply { .. }),
                "{mode}: {error}"
            );
            assert!(error.to_string().contains(expected), "{mode}: {error}");
        }
    }

    /// Scan replies the pool refuses, each as its own failure: the daemon's
    /// unterminated refusal, a PONG where the scan's record should be, and a
    /// health PONG under another session's number.
    #[tokio::test]
    async fn scan_replies_that_break_the_session_are_refused_as_what_they_are() {
        let peer = Peer::start();
        peer.mode.store(5, Ordering::SeqCst);
        let p = pool(&peer, 1, opts()).await;
        let error = p.scan(ScanRequest::Bytes(b"clean")).await.unwrap_err();
        assert!(
            matches!(
                scan_error(&error),
                ClamonaccError::ScanRead {
                    diagnostic: ScanReadDiagnostic::Rejected,
                    ..
                }
            ),
            "{error}"
        );
        p.shutdown().await;
        peer.finish().await;

        let peer = Peer::start();
        peer.mode.store(7, Ordering::SeqCst);
        let p = pool(&peer, 1, opts()).await;
        let error = p.scan(ScanRequest::Bytes(b"clean")).await.unwrap_err();
        assert!(
            matches!(
                scan_error(&error),
                ClamonaccError::ClamdReply { ref context, .. }
                    if context.contains("scan failed: Pong")
            ),
            "{error}"
        );
        p.shutdown().await;
        peer.finish().await;

        let peer = Peer::start();
        peer.mode.store(6, Ordering::SeqCst);
        let p = pool(&peer, 1, opts()).await;
        let error = p.scan(ScanRequest::Bytes(b"clean")).await.unwrap_err();
        let ClamonaccError::ScanReplies { replies, source } = scan_error(&error) else {
            panic!("{error}")
        };
        // The scan's own record was read; the framing after it was not.
        assert!(matches!(replies[..], [Reply::Ok { .. }]));
        assert!(
            matches!(
                **source,
                ClamonaccError::ScanRead {
                    diagnostic: ScanReadDiagnostic::Silent,
                    ..
                }
            ) && source
                .to_string()
                .contains("unexpected scan session framing"),
            "{error}"
        );
        p.shutdown().await;
        peer.finish().await;
    }

    /// A daemon that closes with the INSTREAM command fails the payload
    /// write after the command was sent. The pool finishes the write half,
    /// reads what is left, and never returns that session.
    #[tokio::test]
    async fn a_payload_cut_short_by_the_daemon_ends_the_session() {
        let peer = Peer::start();
        peer.mode.store(8, Ordering::SeqCst);
        let p = pool(&peer, 1, opts()).await;
        let error = p
            .scan(ScanRequest::Bytes(&vec![0u8; 1 << 20]))
            .await
            .unwrap_err();
        // What the read side then sees is the kernel's to decide: a reset,
        // with the payload still unread, or a clean end of stream.
        assert!(
            matches!(
                scan_error(&error),
                ClamonaccError::ScanRead {
                    diagnostic: ScanReadDiagnostic::Communication | ScanReadDiagnostic::Silent,
                    ..
                }
            ) && error.to_string().contains("scan reply could not be read"),
            "{error}"
        );
        peer.mode.store(0, Ordering::SeqCst);
        let replies = p.scan(ScanRequest::Bytes(b"clean")).await.unwrap();
        assert!(matches!(replies[..], [Reply::Ok { .. }]));
        assert!(
            peer.accepted.load(Ordering::SeqCst) >= 2,
            "the slot was replaced"
        );
        p.shutdown().await;
        peer.finish().await;
    }

    /// A daemon that reads the command and then no more leaves the payload
    /// write pending: the exchange deadline ends it while it is still being
    /// sent, which is a send failure.
    #[tokio::test]
    async fn a_payload_the_daemon_never_reads_times_out_while_being_sent() {
        let peer = Peer::start();
        peer.mode.store(14, Ordering::SeqCst);
        let p = pool(&peer, 1, opts()).await;
        let error = p
            .scan(ScanRequest::Bytes(&vec![0u8; 1 << 20]))
            .await
            .unwrap_err();
        assert!(
            matches!(
                scan_error(&error),
                ClamonaccError::ScanSend {
                    read_reply: false,
                    ref source
                } if source.to_string().contains("timed out")
            ),
            "{error}"
        );
        peer.mode.store(0, Ordering::SeqCst);
        assert_eq!(p.scan(ScanRequest::Bytes(b"clean")).await.unwrap().len(), 1);
        p.shutdown().await;
        peer.finish().await;
    }

    /// A pathname scan the daemon never answers runs into the exchange
    /// deadline after its command was sent, and its connection is dropped.
    #[tokio::test]
    async fn a_pathname_scan_the_daemon_never_answers_times_out() {
        let peer = Peer::start();
        peer.mode.store(9, Ordering::SeqCst);
        let p = pool(&peer, 1, opts()).await;
        let error = p
            .scan(ScanRequest::Path(std::path::Path::new("/tree")))
            .await
            .unwrap_err();
        assert!(
            matches!(
                scan_error(&error),
                ClamonaccError::ScanRead {
                    diagnostic: ScanReadDiagnostic::Timeout,
                    ref source
                } if source.to_string().contains("pathname scan timed out")
            ),
            "{error}"
        );
        assert_eq!(peer.accepted.load(Ordering::SeqCst), 2);
        p.shutdown().await;
        peer.finish().await;
    }

    /// protocol.c sends an empty stream as the command and its terminator,
    /// and reads it as a scan like any other.
    #[tokio::test]
    async fn an_empty_stream_is_a_scan_of_nothing() {
        let peer = Peer::start();
        let p = pool(&peer, 1, opts()).await;
        let replies = p.scan(ScanRequest::Bytes(&[])).await.unwrap();
        assert!(matches!(replies[..], [Reply::Ok { .. }]));
        assert_eq!(peer.scans.load(Ordering::SeqCst), 1);
        p.shutdown().await;
        peer.finish().await;
    }

    /// The periodic probe never waits for a busy connection: a slot that is
    /// leased is left alone, and so is one still backing off after a failure.
    #[tokio::test]
    async fn the_health_probe_leaves_a_leased_slot_alone_and_one_backing_off() {
        let peer = Peer::start();
        let p = ClamdPool::with_timing(
            Endpoint::Unix(peer.path.clone()),
            1,
            opts(),
            PoolTiming {
                health_interval: Duration::from_millis(15),
                ..timing()
            },
        )
        .await
        .unwrap();
        let lease = p.acquire().await.unwrap();
        sleep(Duration::from_millis(70)).await;
        drop(lease);
        // The daemon stops answering: the exchange fails, and the slot backs
        // off for longer than an interval between probes.
        peer.mode.store(4, Ordering::SeqCst);
        assert!(p.scan(ScanRequest::Bytes(b"clean")).await.is_err());
        sleep(Duration::from_millis(400)).await;
        assert_eq!(p.health().reconnecting, 1);
        peer.mode.store(0, Ordering::SeqCst);
        assert_eq!(p.scan(ScanRequest::Bytes(b"clean")).await.unwrap().len(), 1);
        assert_eq!(p.health().healthy, 1);
        p.shutdown().await;
        peer.finish().await;
    }

    /// Pool timing must be nonzero and ordered, and is checked before any
    /// connection is made. A pool dropped without shutdown stops its probe.
    /// A payload over the stream limit is refused. A lease outlived by its
    /// pool gives up its session, and nothing can be scanned afterwards.
    #[tokio::test]
    async fn timing_limits_and_abandoned_leases_are_enforced() {
        let peer = Peer::start();
        let endpoint = Endpoint::Unix(peer.path.clone());
        for bad in [
            PoolTiming {
                health_interval: Duration::ZERO,
                ..timing()
            },
            PoolTiming {
                backoff_initial: Duration::ZERO,
                ..timing()
            },
            PoolTiming {
                backoff_max: Duration::from_millis(5),
                ..timing()
            },
        ] {
            let error = ClamdPool::with_timing(endpoint.clone(), 1, opts(), bad)
                .await
                .err()
                .expect("pool timing is validated");
            assert!(
                matches!(
                    error,
                    ClamonaccError::Config { ref option, .. } if option == "pool timing"
                ),
                "{error}"
            );
        }
        assert_eq!(peer.accepted.load(Ordering::SeqCst), 0);

        drop(pool(&peer, 1, opts()).await);
        sleep(Duration::from_millis(20)).await;

        let p = pool(
            &peer,
            1,
            Options {
                stream_max_length: 4,
                ..opts()
            },
        )
        .await;
        let error = p.scan(ScanRequest::Bytes(b"12345")).await.unwrap_err();
        assert!(
            matches!(
                *scan_error(&error),
                ClamonaccError::Config { ref option, .. } if option == "StreamMaxLength"
            ),
            "{error}"
        );
        assert_eq!(peer.scans.load(Ordering::SeqCst), 0);
        let lease = p.acquire().await.unwrap();
        p.shutdown().await;
        drop(lease);
        assert!(p.acquire().await.is_err());
        let error = p.scan(ScanRequest::Bytes(b"clean")).await.unwrap_err();
        assert!(error.to_string().contains("scan attempt 1/1"), "{error}");
        peer.finish().await;
    }
}
