use super::*;
use crate::test_support::fake_clamd;
use crate::test_support::fake_fanotify;
use crate::{
    fanotify::{decoder::DecodedEvent, Response},
    pool::PoolTiming,
    wire::{endpoint::Endpoint, reply::parse_reply},
};
use fake_fanotify::{Call, FakeFanotify};
use std::{
    collections::{HashMap, VecDeque},
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::Read,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixListener,
};
static NEXT: AtomicUsize = AtomicUsize::new(0);
/// A trace of one test run, kept in memory and written only when an assertion
/// is about to fail. Inert unless `CLAMONACC_TEST_TRACE` names a directory.
mod trace {
    use std::{
        sync::{
            atomic::{AtomicU64, Ordering},
            Mutex, OnceLock,
        },
        time::Instant,
    };
    static START: OnceLock<Instant> = OnceLock::new();
    static LINES: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
    static ID: AtomicU64 = AtomicU64::new(0);
    pub fn mark(what: impl AsRef<str>) {
        let start = *START.get_or_init(Instant::now);
        let lines = LINES.get_or_init(|| Mutex::new(Vec::new()));
        if let Ok(mut lines) = lines.lock() {
            lines.push(format!(
                "{:10.3} ms  {}",
                start.elapsed().as_secs_f64() * 1e3,
                what.as_ref()
            ));
        }
    }
    pub fn keep(test: &str, context: &str) {
        let Ok(dir) = std::env::var("CLAMONACC_TEST_TRACE") else {
            return;
        };
        let Some(lines) = LINES.get() else {
            return;
        };
        let Ok(mut lines) = lines.lock() else {
            return;
        };
        let path = std::path::Path::new(&dir).join(format!(
            "{test}-{}-{}.log",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::write(
            &path,
            format!(
                "# pid {}\n# {context}\n{}\n",
                std::process::id(),
                lines.join("\n")
            ),
        );
        lines.clear();
    }
}
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        // A killed run can leave its directory behind, and process numbers are
        // reused: take the next name when one exists.
        let p = loop {
            let p = std::env::temp_dir().join(format!(
                "clamonacc-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&p) {
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                made => break made.map(|()| p).unwrap(),
            }
        };
        Self(p)
    }
    fn file(&self, name: impl AsRef<Path>, bytes: &[u8]) -> PathBuf {
        let p = self.0.join(name);
        fs::write(&p, bytes).unwrap();
        p
    }
}
/// A test may leave a directory nobody can list, which cannot be removed
/// unless it is empty.
fn make_readable(directory: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(directory, fs::Permissions::from_mode(0o755));
    for entry in fs::read_dir(directory).into_iter().flatten().flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            make_readable(&entry.path());
        }
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        make_readable(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn event(path: &Path, mask: u64) -> Event {
    let fd: OwnedFd = File::open(path).unwrap().into();
    Event {
        metadata: DecodedEvent {
            mask,
            fd: fd.as_raw_fd(),
            pid: 123,
            info: vec![],
        },
        fd: Some(fd),
    }
}
async fn job(e: Event) -> Job {
    let (tx, mut q) = crate::queue::new(2, 2, 2);
    let lane = if e.metadata.mask & libc::FAN_OPEN_EXEC_PERM != 0 {
        crate::queue::Lane::Exec
    } else {
        crate::queue::Lane::Normal
    };
    tx.try_enqueue(e, lane).unwrap();
    q.recv().await.unwrap()
}
fn responses(f: &FakeFanotify) -> Vec<Response> {
    f.calls
        .lock()
        .unwrap()
        .iter()
        .filter_map(|c| match c {
            Call::Respond { response, .. } => Some(*response),
            _ => None,
        })
        .collect()
}
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Sent {
    Bytes,
    Fd,
    Path,
}
#[derive(Default)]
struct FakePool {
    replies: Mutex<VecDeque<Result<Vec<Reply>, ClamonaccError>>>,
    bytes: Mutex<Vec<Vec<u8>>>,
    sent: Mutex<Vec<Sent>>,
    paths: Mutex<Vec<PathBuf>>,
    active: AtomicUsize,
    peak: AtomicUsize,
    barrier: Option<tokio::sync::Barrier>,
}
impl ClamdPoolLike for Arc<FakePool> {
    async fn scan_once(&self, request: ScanRequest<'_>) -> Result<Vec<Reply>, ClamonaccError> {
        let data = match request {
            ScanRequest::Bytes(b) => {
                self.sent.lock().unwrap().push(Sent::Bytes);
                b.to_vec()
            }
            ScanRequest::Fd(fd) => {
                self.sent.lock().unwrap().push(Sent::Fd);
                let mut f = File::open(format!("/proc/self/fd/{}", fd.as_raw_fd())).unwrap();
                let mut b = vec![];
                f.read_to_end(&mut b).unwrap();
                b
            }
            ScanRequest::Path(path) => {
                // Daemon-open parity: the peer opens the literal pathname.
                self.sent.lock().unwrap().push(Sent::Path);
                self.paths.lock().unwrap().push(path.to_path_buf());
                std::fs::read(path).unwrap()
            }
        };
        self.bytes.lock().unwrap().push(data);
        let n = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(n, Ordering::SeqCst);
        if let Some(b) = &self.barrier {
            tokio::time::timeout(Duration::from_secs(2), b.wait())
                .await
                .expect("scans serialized by a mutex");
        }
        self.active.fetch_sub(1, Ordering::SeqCst);
        self.replies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Ok(vec![parse_reply(b"stream: OK").unwrap()]))
    }
}
fn pool(replies: &[&[u8]]) -> Arc<FakePool> {
    Arc::new(FakePool {
        replies: Mutex::new(
            replies
                .iter()
                .map(|r| Ok(vec![parse_reply(r).unwrap()]))
                .collect(),
        ),
        ..FakePool::default()
    })
}
fn worker<P: ClamdPoolLike>(
    p: P,
    opts: Options,
) -> (ScanWorker<P, FakeFanotify>, Arc<FakeFanotify>) {
    let f = Arc::new(FakeFanotify::default());
    let g = Arc::new(f.init(crate::fanotify::GroupKind::Content).unwrap());
    (ScanWorker::new(p, f.clone(), g, opts), f)
}

/// A reported line and where it went: false for stdout and the log, true for
/// stderr and the log.
type Reported = (bool, Vec<u8>);
#[derive(Clone, Default)]
struct Levels(Arc<Mutex<Vec<Reported>>>);
impl ScanOutput for Levels {
    fn write(&self, message: &[u8]) -> Result<(), ClamonaccError> {
        self.0.lock().unwrap().push((false, message.to_vec()));
        Ok(())
    }
    fn error(&self, message: &[u8]) -> Result<(), ClamonaccError> {
        self.0.lock().unwrap().push((true, message.to_vec()));
        Ok(())
    }
}
struct FailingOutput;
impl ScanOutput for FailingOutput {
    fn write(&self, _: &[u8]) -> Result<(), ClamonaccError> {
        Err(io_error(
            "test log write",
            io::Error::from_raw_os_error(libc::ENOSPC),
        ))
    }
}
#[tokio::test]
async fn failed_finding_output_keeps_detection_denied_without_retry() {
    let t = Temp::new();
    let path = t.file("infected", b"threat");
    let pool = pool(&[b"stream: Eicar FOUND"]);
    let (worker, fan) = worker(
        pool.clone(),
        Options {
            deny_on_error: false,
            retry_attempts: 2,
            ..Options::default()
        },
    );
    let error = worker
        .with_output(FailingOutput)
        .handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ClamonaccError::ScanWorker { infected: true, .. }
    ));
    assert_eq!(responses(&fan), vec![Response::Deny]);
    assert_eq!(pool.bytes.lock().unwrap().len(), 1);
}

#[derive(Clone, Default)]
struct RecordedOutput(Arc<Mutex<Vec<Vec<u8>>>>);
impl ScanOutput for RecordedOutput {
    fn write(&self, message: &[u8]) -> Result<(), ClamonaccError> {
        self.0.lock().unwrap().push(message.to_vec());
        Ok(())
    }
}
#[tokio::test]
async fn finding_output_preserves_raw_path_and_signature_bytes() {
    use std::os::unix::ffi::OsStringExt;
    let t = Temp::new();
    let path = t.file(
        std::ffi::OsString::from_vec(b"raw-\xff".to_vec()),
        b"threat",
    );
    let (worker, _) = worker(
        pool(&[b"daemon-name: Sig-\xfe FOUND"]),
        Options {
            stream: true,
            ..Options::default()
        },
    );
    let output = RecordedOutput::default();
    assert_eq!(
        worker
            .with_output(output.clone())
            .scan(&event(&path, libc::FAN_CLOSE_WRITE))
            .await
            .unwrap(),
        ScanResult::Infected
    );
    let mut expected = t.0.as_os_str().as_bytes().to_vec();
    expected.extend_from_slice(b"/raw-\xff: Sig-\xfe FOUND");
    assert_eq!(*output.0.lock().unwrap(), vec![expected]);
}
#[tokio::test]
async fn error_output_preserves_raw_path_and_message_with_contextual_failure() {
    use std::os::unix::ffi::OsStringExt;
    let t = Temp::new();
    let path = t.file(std::ffi::OsString::from_vec(b"raw-\xff".to_vec()), b"scan");
    let (worker, fan) = worker(
        pool(&[b"daemon: bad-\xfe ERROR"]),
        Options {
            stream: true,
            deny_on_error: true,
            ..Options::default()
        },
    );
    let output = RecordedOutput::default();
    let err = worker
        .with_output(output.clone())
        .handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        ClamonaccError::ScanWorker {
            infected: false,
            ..
        }
    ));
    let mut expected = path.as_os_str().as_bytes().to_vec();
    expected.extend_from_slice(b": bad-\xfe ERROR");
    let mut summary = b"ClamMisc: Unexpected issue; Daemon failed to scan: ".to_vec();
    summary.extend_from_slice(path.as_os_str().as_bytes());
    assert_eq!(*output.0.lock().unwrap(), vec![expected, summary]);
    assert_eq!(responses(&fan), vec![Response::Deny]);
}

// Path-command modes render the complete daemon record. In particular a colon
// in the signature/message must not replace the daemon name with the event path.
#[tokio::test]
async fn pathname_modes_preserve_daemon_reply_bytes() {
    for mode in ["cont", "multi"] {
        for (reply, expected, failed) in [
            (
                b"daemon-\xff: Family: Variant FOUND".as_slice(),
                b"daemon-\xff: Family: Variant FOUND".as_slice(),
                false,
            ),
            (
                b"daemon-\xff: Family:Variant FOUND",
                b"daemon-\xff: Family FOUND",
                false,
            ),
            (
                b"daemon-\xff: Family(0123:4567) FOUND",
                b"daemon-\xff: Family FOUND",
                false,
            ),
            (
                b"daemon-\xff: lstat() failed: Permission denied. ERROR",
                b"daemon-\xff: lstat() failed: Permission denied. ERROR",
                true,
            ),
            (
                b"daemon-\xff: stat() failed: Permission denied. ERROR",
                b"daemon-\xff: stat() failed: Permission denied. ERROR",
                true,
            ),
        ] {
            let t = Temp::new();
            let path = t.file("event-name", b"fixture");
            let (worker, _) = worker(
                pool(&[reply]),
                Options {
                    multiscan: mode == "multi",
                    ..Options::default()
                },
            );
            let output = RecordedOutput::default();
            let result = worker
                .with_output(output.clone())
                .scan(&event(&path, libc::FAN_CLOSE_WRITE))
                .await;
            assert_eq!(result.is_err(), failed, "{mode}: {reply:?}");
            let lines = output.0.lock().unwrap();
            assert_eq!(lines[0], expected, "{mode}: {reply:?}");
            assert_eq!(
                lines.len(),
                if reply.starts_with(b"daemon-\xff: stat()") {
                    2
                } else {
                    1
                }
            );
        }
    }
}

#[tokio::test]
async fn oversized_skip_allows_without_clamd_and_zero_limit_is_unlimited() {
    let t = Temp::new();
    let p = t.file("a", b"12345");
    let pool = pool(&[]);
    let (w, f) = worker(
        pool.clone(),
        Options {
            max_file_size: 4,
            ..Options::default()
        },
    );
    assert_eq!(
        w.scan(&event(&p, libc::FAN_CLOSE_WRITE)).await.unwrap(),
        ScanResult::Skipped
    );
    w.handle(job(event(&p, libc::FAN_OPEN_EXEC_PERM)).await)
        .await
        .unwrap();
    assert_eq!(responses(&f), vec![Response::Allow]);
    assert!(pool.bytes.lock().unwrap().is_empty());
    let (w, _) = worker(
        pool.clone(),
        Options {
            max_file_size: 0,
            ..Options::default()
        },
    );
    w.scan(&event(&p, libc::FAN_CLOSE_WRITE)).await.unwrap();
    assert_eq!(pool.bytes.lock().unwrap().len(), 1);
}
#[tokio::test]
async fn clean_threat_and_error_policy_reply_exactly_once() {
    let t = Temp::new();
    let p = t.file("a", b"scan");
    for (reply, deny, expected, error) in [
        (b"stream: OK".as_slice(), true, Response::Allow, false),
        (b"stream: Eicar FOUND", false, Response::Deny, false),
        (b"stream: failed ERROR", false, Response::Allow, true),
        (b"stream: failed ERROR", true, Response::Deny, true),
    ] {
        let (w, f) = worker(
            pool(&[reply]),
            Options {
                deny_on_error: deny,
                ..Options::default()
            },
        );
        assert_eq!(
            w.handle(job(event(&p, libc::FAN_OPEN_EXEC_PERM)).await)
                .await
                .is_err(),
            error
        );
        assert_eq!(responses(&f), vec![expected]);
    }
}
#[tokio::test]
async fn notifications_never_respond_even_on_threat_or_error() {
    let t = Temp::new();
    let p = t.file("a", b"scan");
    for r in [b"stream: Eicar FOUND".as_slice(), b"stream: failed ERROR"] {
        let (w, f) = worker(pool(&[r]), Options::default());
        let _ = w.handle(job(event(&p, libc::FAN_CLOSE_WRITE)).await).await;
        assert!(responses(&f).is_empty());
    }
}
#[tokio::test]
async fn retries_are_first_plus_n_and_error_keeps_attempt_path_and_reply() {
    let t = Temp::new();
    let p = t.file("a", b"scan");
    for n in [0, 1, 3] {
        let r = vec![b"stream: bad ERROR".as_slice(); n + 1];
        let pool = pool(&r);
        let (w, f) = worker(
            pool.clone(),
            Options {
                retry_attempts: n as u32,
                deny_on_error: true,
                ..Options::default()
            },
        );
        let err = w
            .handle(job(event(&p, libc::FAN_OPEN_EXEC_PERM)).await)
            .await
            .unwrap_err();
        let text = err.to_string();
        assert!(
            text.contains(&format!("attempt {}/{}", n + 1, n + 1)),
            "{text}"
        );
        assert!(
            text.contains("bad") && text.contains("stream") && text.contains(p.to_str().unwrap()),
            "{text}"
        );
        assert_eq!(pool.bytes.lock().unwrap().len(), n + 1);
        assert_eq!(responses(&f), vec![Response::Deny]);
    }
    let pool = pool(&[b"stream: bad ERROR", b"stream: OK"]);
    let (w, f) = worker(
        pool.clone(),
        Options {
            retry_attempts: 3,
            ..Options::default()
        },
    );
    w.handle(job(event(&p, libc::FAN_OPEN_EXEC_PERM)).await)
        .await
        .unwrap();
    assert_eq!(pool.bytes.lock().unwrap().len(), 2);
    assert_eq!(responses(&f), vec![Response::Allow]);
}
#[tokio::test]
async fn extra_directory_scan_is_physical_pruned_and_size_filter_is_per_file() {
    let t = Temp::new();
    t.file("large", b"12345");
    t.file("small", b"ok");
    fs::create_dir(t.0.join("excluded")).unwrap();
    t.file("excluded/no", b"no");
    std::os::unix::fs::symlink(t.0.join("small"), t.0.join("link")).unwrap();
    let p = pool(&[]);
    let (w, f) = worker(
        p.clone(),
        Options {
            max_file_size: 3,
            exclude_paths: vec!["/excluded$".into()],
            ..Options::default()
        },
    );
    w.handle(job(event(&t.0, libc::FAN_CREATE | libc::FAN_ONDIR)).await)
        .await
        .unwrap();
    assert_eq!(*p.bytes.lock().unwrap(), vec![b"ok".to_vec()]);
    assert!(responses(&f).is_empty());
}
#[test]
fn only_certain_errnos_are_one_objects_loss() {
    for (errno, vanished) in [
        (libc::ENOENT, Some(true)),
        (libc::ESTALE, Some(true)),
        (libc::ELOOP, Some(false)),
        (libc::ENOTDIR, Some(false)),
        (libc::EACCES, Some(false)),
        (libc::EPERM, None),
        (libc::EINVAL, None),
        (libc::EMFILE, None),
        (libc::ENOMEM, None),
    ] {
        assert_eq!(
            catch_up_loss(&io::Error::from_raw_os_error(errno)),
            vanished,
            "errno {errno}"
        );
    }
    // No errno is no object's loss.
    assert_eq!(catch_up_loss(&io::Error::other("gone wrong")), None);
}
#[test]
fn a_skipped_object_is_a_verbose_line_when_gone_and_a_warning_when_left_unscanned() {
    // A byte that is not UTF-8: the catch-up quotes paths raw.
    const RAW: &[u8] = b"/srv/raw-\xff";
    let gone =
        CatchUpSkip::of(RAW, "opening ", &io::Error::from_raw_os_error(libc::ENOENT)).unwrap();
    assert!(gone.vanished());
    let line = [
        &b"Clamonacc: skipped catch-up scan of '"[..],
        RAW,
        &b"': opening No such file or directory"[..],
    ]
    .concat();
    assert_eq!(gone.line(), line);
    let output = Levels::default();
    gone.report(&output, false);
    assert!(
        output.0.lock().unwrap().is_empty(),
        "a vanished object is a verbose line only"
    );
    gone.report(&output, true);
    assert_eq!(*output.0.lock().unwrap(), vec![(false, line)]);
    // With no object of its own, the step names what was being done.
    let left = CatchUpSkip::new(
        b"",
        "traversing '/srv/x': ",
        &io::Error::from_raw_os_error(libc::EACCES),
    )
    .unwrap();
    assert!(!left.vanished());
    assert_eq!(
        left.line(),
        &b"Clamonacc: skipped catch-up scan: traversing '/srv/x': Permission denied"[..]
    );
    left.report(&output, false);
    let mut warning = b"WARNING: ".to_vec();
    warning.extend_from_slice(left.line());
    assert_eq!(output.0.lock().unwrap().last(), Some(&(true, warning)));
    // A diagnostic that cannot be written is dropped, not failed.
    gone.report(&FailingOutput, true);
    left.report(&FailingOutput, false);
    // A missing capability is not anybody's directory, so it is not a skip.
    assert!(CatchUpSkip::of(RAW, "", &io::Error::from_raw_os_error(libc::EPERM)).is_none());
}

/// A daemon stand-in that changes the other file of the directory while the
/// first one is scanned: by then the catch-up has already walked it.
struct Change {
    scans: Arc<Mutex<Vec<PathBuf>>>,
    change: fn(&Path),
}
impl ClamdPoolLike for Change {
    async fn scan_once(&self, request: ScanRequest<'_>) -> Result<Vec<Reply>, ClamonaccError> {
        let ScanRequest::Path(path) = request else {
            panic!("the daemon-open mode sends a pathname")
        };
        self.scans.lock().unwrap().push(path.to_path_buf());
        // Only the two children of the caught-up directory have a peer.
        let peer = match path.file_name() {
            Some(name) if name == OsStr::new("a") => Some("b"),
            Some(name) if name == OsStr::new("b") => Some("a"),
            _ => None,
        };
        if let Some(peer) = peer {
            (self.change)(&path.with_file_name(peer));
        }
        Ok(vec![parse_reply(b"stream: OK").unwrap()])
    }
}
fn remove(path: &Path) {
    fs::remove_file(path).unwrap();
}
fn replace_with_symlink(path: &Path) {
    fs::remove_file(path).unwrap();
    let nowhere = path.with_file_name("nowhere");
    std::os::unix::fs::symlink(nowhere, path).unwrap();
}
#[tokio::test]
async fn a_file_removed_during_catch_up_is_logged_and_skipped() {
    let t = Temp::new();
    t.file("a", b"first");
    t.file("b", b"second");
    let scans = Arc::new(Mutex::new(Vec::new()));
    let (w, f) = worker(
        Change {
            scans: scans.clone(),
            change: remove,
        },
        Options {
            verbose: true,
            ..Options::default()
        },
    );
    let output = Levels::default();
    w.with_output(output.clone())
        .handle(job(event(&t.0, libc::FAN_CREATE | libc::FAN_ONDIR)).await)
        .await
        .unwrap();
    let scanned = scans.lock().unwrap();
    assert_eq!(scanned.len(), 1, "the other file is gone by its turn");
    let other =
        t.0.join(if scanned[0].file_name() == Some(OsStr::new("a")) {
            "b"
        } else {
            "a"
        });
    let mut line = b"Clamonacc: skipped catch-up scan of '".to_vec();
    line.extend_from_slice(other.as_os_str().as_bytes());
    line.extend_from_slice(b"': No such file or directory");
    // A race with whoever is changing the directory: a verbose line, and no
    // gap to warn about. The directory's own line comes first.
    let mut directory = b"ClamWorker: performing (extra) scanning on directory '".to_vec();
    directory.extend_from_slice(t.0.as_os_str().as_bytes());
    directory.push(b'\'');
    assert_eq!(
        *output.0.lock().unwrap(),
        vec![(false, directory), (false, line)]
    );
    drop(scanned);
    assert!(responses(&f).is_empty());
}
/// thread.c's per-scan line: the file a worker scans is named, with --verbose
/// only, and the line is the same for a permission event and a notification.
#[tokio::test]
async fn verbose_names_each_file_the_worker_scans() {
    let t = Temp::new();
    let path = t.file("watched", b"data");
    for (mask, verbose, named) in [
        (libc::FAN_CLOSE_WRITE, true, true),
        (libc::FAN_OPEN_EXEC_PERM, true, true),
        (libc::FAN_CLOSE_WRITE, false, false),
    ] {
        let (w, _) = worker(
            pool(&[b"stream: OK"]),
            Options {
                stream: true,
                verbose,
                ..Options::default()
            },
        );
        let output = Levels::default();
        w.with_output(output.clone())
            .scan(&event(&path, mask))
            .await
            .unwrap();
        let mut line = b"ClamWorker: performing scanning on file '".to_vec();
        line.extend_from_slice(path.as_os_str().as_bytes());
        line.push(b'\'');
        let expected = if named { vec![(false, line)] } else { vec![] };
        assert_eq!(*output.0.lock().unwrap(), expected, "mask {mask:#x}");
    }
}
#[tokio::test]
async fn a_file_replaced_by_a_symlink_during_catch_up_is_logged_and_skipped() {
    let t = Temp::new();
    t.file("a", b"first");
    t.file("b", b"second");
    let scans = Arc::new(Mutex::new(Vec::new()));
    let (w, f) = worker(
        Change {
            scans: scans.clone(),
            change: replace_with_symlink,
        },
        Options::default(),
    );
    let output = Levels::default();
    w.with_output(output.clone())
        .handle(job(event(&t.0, libc::FAN_CREATE | libc::FAN_ONDIR)).await)
        .await
        .unwrap();
    let scanned = scans.lock().unwrap();
    assert_eq!(scanned.len(), 1);
    let other =
        t.0.join(if scanned[0].file_name() == Some(OsStr::new("a")) {
            "b"
        } else {
            "a"
        });
    let mut warning = b"WARNING: Clamonacc: skipped catch-up scan of '".to_vec();
    warning.extend_from_slice(other.as_os_str().as_bytes());
    warning.extend_from_slice(b"': Too many levels of symbolic links");
    // Still there, and unscanned: a warning, with or without --verbose.
    assert_eq!(*output.0.lock().unwrap(), vec![(true, warning)]);
    drop(scanned);
    assert!(responses(&f).is_empty());
}

// The event loop with the real worker: a catch-up whose child vanished, then
// a later permission event. The loop used to end on the first.
#[tokio::test]
async fn actual_eventloop_keeps_scanning_after_a_catch_up_child_vanished() {
    use crate::{
        eventloop::{DddSink, EventLoop, OwnerCheck, ThrottlePolicy, TokioClock},
        excludes::owner::Decision,
        queue::Lane,
    };
    struct Owner;
    impl OwnerCheck for Owner {
        async fn check(&self, _: u32) -> Result<Decision, ClamonaccError> {
            Ok(Decision::Scan)
        }
    }
    struct Sink;
    impl DddSink for Sink {
        async fn directory_event(&self, _: &DecodedEvent) -> Result<(), ClamonaccError> {
            Ok(())
        }
    }
    let t = Temp::new();
    t.file("a", b"first");
    t.file("b", b"second");
    // Outside the caught-up directory, so only the permission event scans it.
    let outside = Temp::new();
    let later = outside.file("later", b"clean");
    let scans = Arc::new(Mutex::new(Vec::new()));
    let (w, f) = worker(
        Change {
            scans: scans.clone(),
            change: remove,
        },
        Options::default(),
    );
    let group = w.group.clone();
    let w = w.with_output(Levels::default());
    // The catch-up reaches the loop through the queue, as the runner feeds it.
    let (sender, queue) = crate::queue::new(4, 2, 2);
    let (_stop, shutdown) = tokio::sync::watch::channel(false);
    sender
        .try_enqueue(
            event(&t.0, libc::FAN_CREATE | libc::FAN_ONDIR),
            Lane::Normal,
        )
        .unwrap();
    let permission = event(&later, libc::FAN_OPEN_EXEC_PERM);
    f.reads.lock().unwrap().push_back(Ok(vec![permission]));
    f.reads.lock().unwrap().push_back(Err(libc::EBADF));
    f.directory_reads
        .lock()
        .unwrap()
        .push_back(Err(libc::EBADF));
    let eloop = EventLoop {
        fanotify: f.clone(),
        directory_group: Arc::new(f.init(crate::fanotify::GroupKind::Directory).unwrap()),
        content_group: group,
        owner: Owner,
        ddd: Sink,
        scanner: Arc::new(w),
        clock: TokioClock,
        throttle: ThrottlePolicy {
            poll: Duration::from_millis(1),
            ..ThrottlePolicy::default()
        },
        sender,
        queue,
        shutdown,
        deny_on_error: false,
        verbose: None,
    };
    tokio::time::timeout(Duration::from_secs(3), eloop.run())
        .await
        .expect("the loop must finish")
        .expect("a vanished catch-up child is not a failure");
    assert_eq!(responses(&f), vec![Response::Allow]);
    let scanned = scans.lock().unwrap();
    assert!(
        scanned.contains(&later) && scanned.len() == 2,
        "the catch-up scanned one child, then the later file: {scanned:?}"
    );
}

// The event loop with the real worker: a catch-up in which the daemon answers
// one child with an ERROR record, then a later permission event. The daemon's
// error for one file is that file's report; it used to end the loop, nested
// in a second failure that named the whole directory.
#[tokio::test]
async fn actual_eventloop_keeps_scanning_after_a_daemon_error_for_one_catch_up_child() {
    use crate::{
        eventloop::{DddSink, EventLoop, OwnerCheck, ThrottlePolicy, TokioClock},
        excludes::owner::Decision,
        queue::Lane,
    };
    struct Owner;
    impl OwnerCheck for Owner {
        async fn check(&self, _: u32) -> Result<Decision, ClamonaccError> {
            Ok(Decision::Scan)
        }
    }
    struct Sink;
    impl DddSink for Sink {
        async fn directory_event(&self, _: &DecodedEvent) -> Result<(), ClamonaccError> {
            Ok(())
        }
    }
    let t = Temp::new();
    t.file("a", b"first");
    t.file("b", b"second");
    // Outside the caught-up directory, so only the permission event scans it.
    let outside = Temp::new();
    let later = outside.file("later", b"clean");
    // clamd answers child "a" with an ERROR record naming that pathname, as it
    // does a file renamed or unlinked between the walk and its scan. Every
    // other file is clean. Naming the refused file, rather than refusing
    // whichever scan comes first, keeps the test independent of the order in
    // which the catch-up and the permission event reach the daemon.
    let daemon = Arc::new(RefusingDaemon {
        refuse: t.0.join("a"),
        scans: Mutex::new(Vec::new()),
    });
    let (w, f) = worker(daemon.clone(), Options::default());
    let group = w.group.clone();
    let output = Levels::default();
    let w = w.with_output(output.clone());
    // The catch-up reaches the loop through the queue, as the runner feeds it.
    let (sender, queue) = crate::queue::new(4, 2, 2);
    let (_stop, shutdown) = tokio::sync::watch::channel(false);
    sender
        .try_enqueue(
            event(&t.0, libc::FAN_CREATE | libc::FAN_ONDIR),
            Lane::Normal,
        )
        .unwrap();
    let permission = event(&later, libc::FAN_OPEN_EXEC_PERM);
    f.reads.lock().unwrap().push_back(Ok(vec![permission]));
    f.reads.lock().unwrap().push_back(Err(libc::EBADF));
    f.directory_reads
        .lock()
        .unwrap()
        .push_back(Err(libc::EBADF));
    let eloop = EventLoop {
        fanotify: f.clone(),
        directory_group: Arc::new(f.init(crate::fanotify::GroupKind::Directory).unwrap()),
        content_group: group,
        owner: Owner,
        ddd: Sink,
        scanner: Arc::new(w),
        clock: TokioClock,
        throttle: ThrottlePolicy {
            poll: Duration::from_millis(1),
            ..ThrottlePolicy::default()
        },
        sender,
        queue,
        shutdown,
        deny_on_error: false,
        verbose: None,
    };
    tokio::time::timeout(Duration::from_secs(3), eloop.run())
        .await
        .expect("the loop must finish")
        .expect("a daemon error for one catch-up child is not a failure");
    assert_eq!(responses(&f), vec![Response::Allow]);
    // Both children were scanned, the other one despite the daemon's refusal
    // of the first, and the later file too. The catch-up and the permission
    // event run concurrently, so the later file may be scanned before, between
    // or after the children.
    let scans = daemon.scans.lock().unwrap();
    if scans.len() != 3 || responses(&f) != vec![Response::Allow] {
        let context = format!("responses={:?} scans={scans:?}", responses(&f));
        trace::keep("worker_actual_eventloop_daemon_error", &context);
    }
    assert_eq!(scans.len(), 3, "{scans:?}");
    for expected in [t.0.join("a"), t.0.join("b"), later.clone()] {
        assert!(
            scans.contains(&expected),
            "{expected:?} was not scanned: {scans:?}"
        );
    }

    // The daemon's record for the refused child is reported once, as C
    // reports it: the daemon names the file, then its reason. The record for
    // a file that has merely gone missing is not reported at all.
    let refused = t.0.join("a").as_os_str().as_bytes().to_vec();
    let mut line = refused;
    line.extend_from_slice(b": lstat() failed: Permission denied. ERROR");
    let reported = output.0.lock().unwrap();
    assert_eq!(
        reported
            .iter()
            .map(|(_, line)| line.as_slice())
            .collect::<Vec<_>>(),
        vec![line.as_slice()],
        "{reported:?}"
    );
}

/// A daemon whose exchange for one pathname fails: it closes without a word,
/// on every attempt. Every other pathname is answered clean.
struct SilentDaemon {
    silent: PathBuf,
    scans: Mutex<Vec<PathBuf>>,
}
impl ClamdPoolLike for Arc<SilentDaemon> {
    async fn scan_once(&self, request: ScanRequest<'_>) -> Result<Vec<Reply>, ClamonaccError> {
        let ScanRequest::Path(path) = request else {
            panic!("the daemon-open mode sends a pathname");
        };
        self.scans.lock().unwrap().push(path.to_path_buf());
        if path == self.silent {
            return Err(transport_failure(ScanReadDiagnostic::NoReply));
        }
        Ok(vec![parse_reply(b"stream: OK").unwrap()])
    }
}

// The event loop with the real worker: a catch-up in which the daemon drops
// the connection for one child, at every attempt, then a later permission
// event. The child's failed exchange is that catch-up's failure, and the loop
// settles it: returned on the loud path it would have ended the scanner.
#[tokio::test]
async fn actual_eventloop_keeps_scanning_after_a_catch_up_childs_exchange_failed() {
    use crate::{
        eventloop::{DddSink, EventLoop, OwnerCheck, ThrottlePolicy, TokioClock},
        excludes::owner::Decision,
        queue::Lane,
    };
    struct Owner;
    impl OwnerCheck for Owner {
        async fn check(&self, _: u32) -> Result<Decision, ClamonaccError> {
            Ok(Decision::Scan)
        }
    }
    struct Sink;
    impl DddSink for Sink {
        async fn directory_event(&self, _: &DecodedEvent) -> Result<(), ClamonaccError> {
            Ok(())
        }
    }
    let t = Temp::new();
    t.file("a", b"first");
    t.file("b", b"second");
    // Outside the caught-up directory, so only the permission event scans it.
    let outside = Temp::new();
    let later = outside.file("later", b"clean");
    // The daemon never answers for child "a". Naming the child whose exchange
    // fails, rather than failing whichever scan comes first, keeps the test
    // independent of the order in which the catch-up and the permission event
    // reach the daemon.
    let daemon = Arc::new(SilentDaemon {
        silent: t.0.join("a"),
        scans: Mutex::new(Vec::new()),
    });
    let (w, f) = worker(
        daemon.clone(),
        Options {
            retry_attempts: 1,
            ..Options::default()
        },
    );
    let group = w.group.clone();
    let output = Levels::default();
    let w = w.with_output(output.clone());
    // The catch-up reaches the loop through the queue, as the runner feeds it.
    let (sender, queue) = crate::queue::new(4, 2, 2);
    let (_stop, shutdown) = tokio::sync::watch::channel(false);
    sender
        .try_enqueue(
            event(&t.0, libc::FAN_CREATE | libc::FAN_ONDIR),
            Lane::Normal,
        )
        .unwrap();
    let permission = event(&later, libc::FAN_OPEN_EXEC_PERM);
    f.reads.lock().unwrap().push_back(Ok(vec![permission]));
    f.reads.lock().unwrap().push_back(Err(libc::EBADF));
    f.directory_reads
        .lock()
        .unwrap()
        .push_back(Err(libc::EBADF));
    let eloop = EventLoop {
        fanotify: f.clone(),
        directory_group: Arc::new(f.init(crate::fanotify::GroupKind::Directory).unwrap()),
        content_group: group,
        owner: Owner,
        ddd: Sink,
        scanner: Arc::new(w),
        clock: TokioClock,
        throttle: ThrottlePolicy {
            poll: Duration::from_millis(1),
            ..ThrottlePolicy::default()
        },
        sender,
        queue,
        shutdown,
        deny_on_error: true,
        verbose: None,
    };
    tokio::time::timeout(Duration::from_secs(3), eloop.run())
        .await
        .expect("the loop must finish")
        .expect("a child's failed exchange must not end the scanner");
    assert_eq!(responses(&f), vec![Response::Allow]);
    // Child "a" was asked for as many times as there are attempts, "b" and
    // the later file once each; the catch-up and the permission event run
    // concurrently, so the later file may come before, between or after them.
    let scans = daemon.scans.lock().unwrap();
    assert_eq!(scans.len(), 4, "{scans:?}");
    assert_eq!(
        scans.iter().filter(|path| **path == t.0.join("a")).count(),
        2,
        "{scans:?}"
    );
    for expected in [t.0.join("b"), later.clone()] {
        assert!(
            scans.contains(&expected),
            "{expected:?} was not scanned: {scans:?}"
        );
    }
    // The daemon's silence over "a" is reported once per attempt, and the
    // catch-up's own failure adds no second diagnostic.
    let mut silent = t.0.join("a").as_os_str().as_bytes().to_vec();
    silent.extend_from_slice(b": no reply from clamd");
    let reported = output.0.lock().unwrap();
    assert_eq!(
        reported
            .iter()
            .map(|(_, line)| line.as_slice())
            .collect::<Vec<_>>(),
        vec![silent.as_slice(), silent.as_slice()],
        "{reported:?}"
    );
}

/// A daemon that answers each pathname from a table keyed by its file name.
/// A name missing from the table is clean.
struct TableDaemon {
    answers: HashMap<OsString, Vec<u8>>,
}
impl ClamdPoolLike for Arc<TableDaemon> {
    async fn scan_once(&self, request: ScanRequest<'_>) -> Result<Vec<Reply>, ClamonaccError> {
        // A file handed over by descriptor is told apart by the name it has.
        let path = match request {
            ScanRequest::Path(path) => path.to_path_buf(),
            ScanRequest::Fd(fd) => fs::read_link(proc_fd(&fd)).unwrap(),
            ScanRequest::Bytes(_) => panic!("a local socket never needs the content"),
        };
        let record = self
            .answers
            .get(&path.file_name().unwrap().to_os_string())
            .cloned()
            .unwrap_or_else(|| b"stream: OK".to_vec());
        Ok(vec![parse_reply(&record).unwrap()])
    }
}
/// Catch up a directory holding `files`, one file per daemon answer.
async fn catch_up(
    answers: &[(&str, &[u8])],
    options: Options,
) -> Result<ScanResult, ClamonaccError> {
    let t = Temp::new();
    for (name, _) in answers {
        t.file(name, b"data");
    }
    let daemon = Arc::new(TableDaemon {
        answers: answers
            .iter()
            .map(|(name, record)| (OsString::from(name), record.to_vec()))
            .collect(),
    });
    let (w, _) = worker(daemon, options);
    w.handle(job(event(&t.0, libc::FAN_CREATE | libc::FAN_ONDIR)).await)
        .await
        .map(|()| ScanResult::Clean)
}

// An exchange with clamd that fails for one child is that child's own report,
// as a daemon ERROR record is: the directory is not a failure, and nothing is
// said about the directory a second time.
#[tokio::test]
async fn a_failed_exchange_of_one_child_is_that_childs_report() {
    let t = Temp::new();
    for name in ["refused", "clean"] {
        t.file(name, b"data");
    }
    let daemon = Arc::new(FailingDaemon {
        fail: "refused".into(),
    });
    let (w, _) = worker(daemon, Options::default());
    let output = Levels::default();
    let result = w
        .with_output(output.clone())
        .handle(job(event(&t.0, libc::FAN_CREATE | libc::FAN_ONDIR)).await)
        .await;
    assert!(result.is_ok(), "{result:?}");
    let said = output.0.lock().unwrap().clone();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].1.ends_with(b"refused: no reply from clamd"),
        "{said:?}"
    );
}

// The daemon's error for one child is only that child's report while nothing
// worse came of the directory. A detection keeps it, and says the directory
// is infected; a real failure of another child is the directory's failure,
// whichever came first.
#[tokio::test]
async fn a_childs_daemon_error_yields_to_a_detection_and_to_a_real_failure() {
    const STAT: &[u8] = b"/x: lstat() failed: Permission denied. ERROR";
    const FOUND: &[u8] = b"/x: Eicar-Test-Signature FOUND";
    const CLEAN: &[u8] = b"stream: OK";
    // Only a daemon error: the directory is not a failure.
    let result = catch_up(&[("refused", STAT), ("clean", CLEAN)], Options::default()).await;
    assert!(
        matches!(result, Ok(ScanResult::Clean)),
        "a child's daemon error is not the directory's: {result:?}"
    );
    // The likeliest one: a file unlinked or renamed between the walk and its
    // scan. The daemon's stat failure is not printed, as in C.
    const GONE: &[u8] = b"/x: lstat() failed: No such file or directory. ERROR";
    let t = Temp::new();
    t.file("gone", b"data");
    t.file("clean", b"data");
    let daemon = Arc::new(TableDaemon {
        answers: [("gone".into(), GONE.to_vec())].into_iter().collect(),
    });
    let (w, _) = worker(daemon, Options::default());
    let output = Levels::default();
    let result = w
        .with_output(output.clone())
        .handle(job(event(&t.0, libc::FAN_CREATE | libc::FAN_ONDIR)).await)
        .await;
    assert!(result.is_ok(), "{result:?}");
    assert!(
        output.0.lock().unwrap().is_empty(),
        "a stat failure is not printed"
    );
    // A daemon error and a detection, in either order: the detection
    // dominates, and the failure says the directory is infected.
    for answers in [
        [("refused", STAT), ("infected", FOUND)],
        [("infected", FOUND), ("refused", STAT)],
    ] {
        let error = catch_up(&answers, Options::default())
            .await
            .expect_err("a detection is a failure that denies");
        assert!(
            matches!(&error, ClamonaccError::ScanWorker { infected: true, .. }),
            "{answers:?}: {error}"
        );
    }
    // A daemon error and a real failure of another child: the real one is the
    // directory's failure, and is not mistaken for a daemon reply.
    let options = Options {
        move_to: Some(PathBuf::from("/nonexistent-quarantine-directory")),
        local_socket: Some(PathBuf::from("/tmp/clamonacc-catch-up.sock")),
        ..Options::default()
    };
    let error = catch_up(&[("refused", STAT), ("infected", FOUND)], options)
        .await
        .expect_err("a failed quarantine is the directory's failure");
    assert!(
        matches!(&error, ClamonaccError::ScanWorker { infected: true, source, .. }
            if !daemon_replied(source)),
        "{error}"
    );
}

/// A daemon whose exchange fails for one file and answers the rest clean.
struct FailingDaemon {
    fail: OsString,
}
impl ClamdPoolLike for Arc<FailingDaemon> {
    async fn scan_once(&self, request: ScanRequest<'_>) -> Result<Vec<Reply>, ClamonaccError> {
        let ScanRequest::Path(path) = request else {
            panic!("the daemon-open mode sends a pathname");
        };
        if path.file_name() == Some(&self.fail) {
            return Err(transport_failure(ScanReadDiagnostic::NoReply));
        }
        Ok(vec![parse_reply(b"stream: OK").unwrap()])
    }
}

/// A daemon that refuses the first pathname it is sent, with the record clamd
/// writes for a file it cannot stat, and answers the rest clean.
struct RefusingDaemon {
    refuse: PathBuf,
    scans: Mutex<Vec<PathBuf>>,
}
impl ClamdPoolLike for Arc<RefusingDaemon> {
    async fn scan_once(&self, request: ScanRequest<'_>) -> Result<Vec<Reply>, ClamonaccError> {
        let ScanRequest::Path(path) = request else {
            panic!("the daemon-open mode sends a pathname");
        };
        let mut scans = self.scans.lock().unwrap();
        scans.push(path.to_path_buf());
        trace::mark(format!("daemon asked: {}", path.display()));
        let reply = if path == self.refuse.as_path() {
            format!(
                "{}: lstat() failed: Permission denied. ERROR",
                path.display()
            )
        } else {
            "stream: OK".to_owned()
        };
        drop(scans);
        Ok(vec![parse_reply(reply.as_bytes()).unwrap()])
    }
}
const UNREADABLE: &str = "CLAMONACC_CATCH_UP_UNREADABLE_ROOT";
/// A subdirectory the catch-up cannot read is warned about once, and the walk
/// goes on to the files it can read. Root bypasses mode bits, so the test
/// re-runs itself as an unprivileged user there.
#[tokio::test]
async fn catch_up_walks_past_an_unreadable_subdirectory() {
    use std::{
        os::unix::{fs::PermissionsExt, process::CommandExt},
        process::Command,
    };
    if let Some(root) = std::env::var_os(UNREADABLE) {
        unreadable_subdirectory(Path::new(&root)).await;
        return;
    }
    let t = Temp::new();
    fs::create_dir(t.0.join("blocked")).unwrap();
    fs::write(t.0.join("blocked/secret"), b"hidden").unwrap();
    t.file("visible", b"visible");
    fs::set_permissions(t.0.join("blocked"), fs::Permissions::from_mode(0o0)).unwrap();
    if fs::read_dir(t.0.join("blocked")).is_ok() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "worker::tests::catch_up_walks_past_an_unreadable_subdirectory",
                "--nocapture",
            ])
            .env(UNREADABLE, &t.0)
            .uid(65534)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "child failed: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    unreadable_subdirectory(&t.0).await;
}
async fn unreadable_subdirectory(root: &Path) {
    let p = pool(&[]);
    let (w, _) = worker(p.clone(), Options::default());
    let output = Levels::default();
    w.with_output(output.clone())
        .handle(job(event(root, libc::FAN_CREATE | libc::FAN_ONDIR)).await)
        .await
        .unwrap();
    assert_eq!(*p.bytes.lock().unwrap(), vec![b"visible".to_vec()]);
    assert_eq!(
        *output.0.lock().unwrap(),
        vec![(
            true,
            format!(
                "WARNING: Clamonacc: skipped catch-up scan: traversing {:?} at depth 1 (root {:?}): Permission denied",
                root.join("blocked"),
                root
            )
            .into_bytes()
        )]
    );
}
#[tokio::test]
async fn same_filesystem_move_retains_owned_inode_and_hard_links() {
    let t = Temp::new();
    let path = t.file("infected", b"threat");
    let original = fs::metadata(&path).unwrap();
    fs::hard_link(&path, t.0.join("alias")).unwrap();
    fs::create_dir(t.0.join("q")).unwrap();
    let (w, f) = worker(
        pool(&[b"stream: Eicar FOUND"]),
        Options {
            stream: true,
            move_to: Some(t.0.join("q")),
            ..Options::default()
        },
    );
    w.handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
        .await
        .unwrap();
    let moved = fs::metadata(t.0.join("q/infected")).unwrap();
    assert_eq!((moved.dev(), moved.ino()), (original.dev(), original.ino()));
    assert_eq!(fs::metadata(t.0.join("alias")).unwrap().ino(), moved.ino());
    assert!(!path.exists());
    assert_eq!(responses(&f), vec![Response::Deny]);
}

#[tokio::test]
async fn cross_filesystem_move_copies_owned_bytes_before_removal() {
    let t = Temp::new();
    let path = t.file("infected", b"threat");
    let source_device = fs::metadata(&path).unwrap().dev();
    let destination = ["/dev/shm", "/tmp"].into_iter().find_map(|root| {
        if fs::metadata(root).ok()?.dev() == source_device {
            return None;
        }
        let directory = PathBuf::from(root).join(format!(
            "clamonacc-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).ok()?;
        Some(Temp(directory))
    });
    let Some(destination) = destination else {
        eprintln!("EXDEV venue unavailable: no distinct writable filesystem");
        return;
    };
    let (w, f) = worker(
        pool(&[b"stream: Eicar FOUND"]),
        Options {
            stream: true,
            move_to: Some(destination.0.clone()),
            ..Options::default()
        },
    );
    w.handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
        .await
        .unwrap();
    assert_eq!(fs::read(destination.0.join("infected")).unwrap(), b"threat");
    assert!(!path.exists());
    assert_eq!(responses(&f), vec![Response::Deny]);
}

#[tokio::test]
async fn quarantine_move_copy_remove_and_no_overwrite() {
    for mode in ["move", "copy", "remove"] {
        let t = Temp::new();
        let path = t.file("infected", b"threat");
        let dest = t.0.join("q");
        fs::create_dir(&dest).unwrap();
        let mut o = Options {
            stream: true,
            ..Options::default()
        };
        match mode {
            "move" => o.move_to = Some(dest.clone()),
            "copy" => o.copy_to = Some(dest.clone()),
            _ => o.remove = true,
        };
        let (w, f) = worker(pool(&[b"stream: Eicar FOUND"]), o);
        w.handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
            .await
            .unwrap();
        assert_eq!(responses(&f), vec![Response::Deny]);
        assert_eq!(path.exists(), mode == "copy");
        if mode != "remove" {
            assert_eq!(fs::read(dest.join("infected")).unwrap(), b"threat");
        }
    }
    // The same name again: C's getdest keeps the second file as name.001, so
    // nothing that was in the directory changes, and the move still happens.
    let t = Temp::new();
    let path = t.file("infected", b"threat");
    fs::create_dir(t.0.join("q")).unwrap();
    let existing = t.file("q/infected", b"keep");
    let (w, f) = worker(
        pool(&[b"stream: Eicar FOUND"]),
        Options {
            stream: true,
            move_to: Some(t.0.join("q")),
            ..Options::default()
        },
    );
    w.handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
        .await
        .unwrap();
    assert_eq!(responses(&f), vec![Response::Deny]);
    assert_eq!(fs::read(existing).unwrap(), b"keep");
    assert_eq!(fs::read(t.0.join("q/infected.001")).unwrap(), b"threat");
    assert!(!path.exists());
}

/// The options that keep a finding in `dir`, by `mode`: "move" or "copy".
fn keeping(dir: &Path, mode: &str) -> Options {
    Options {
        stream: true,
        move_to: (mode == "move").then(|| dir.to_path_buf()),
        copy_to: (mode == "copy").then(|| dir.to_path_buf()),
        ..Options::default()
    }
}

/// The line a kept finding reports: its path, the verb of `mode`, and the
/// quarantine file actually used.
fn kept_line(path: &Path, mode: &str, kept: &Path) -> Vec<u8> {
    let mut line = path.as_os_str().as_bytes().to_vec();
    line.extend_from_slice(if mode == "move" {
        b": moved to '"
    } else {
        b": copied to '"
    });
    line.extend_from_slice(kept.as_os_str().as_bytes());
    line.push(b'\'');
    line
}

/// Every line the worker reported that names a quarantine file.
fn kept_lines(output: &RecordedOutput) -> Vec<Vec<u8>> {
    output
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|line| line.ends_with(b"'") && line.windows(5).any(|w| w == b" to '"))
        .cloned()
        .collect()
}

// getdest (common/actions.c) never overwrites: the bare name is the first
// candidate and name.001 the next, so a second detection of the same file
// name keeps a second quarantine file. The report line names the file that
// was actually used.
#[tokio::test]
async fn a_second_detection_of_the_same_name_is_kept_as_name_001() {
    for mode in ["move", "copy"] {
        let t = Temp::new();
        let dir = t.0.join("q");
        fs::create_dir(&dir).unwrap();
        let (w, f) = worker(
            pool(&[b"stream: Eicar FOUND", b"stream: Eicar FOUND"]),
            keeping(&dir, mode),
        );
        let output = RecordedOutput::default();
        let w = w.with_output(output.clone());
        let first = t.file("infected", b"first");
        w.handle(job(event(&first, libc::FAN_OPEN_EXEC_PERM)).await)
            .await
            .unwrap();
        // The same name again, under a file that is there a second time.
        let second = t.file("infected", b"second");
        w.handle(job(event(&second, libc::FAN_OPEN_EXEC_PERM)).await)
            .await
            .unwrap();
        assert_eq!(
            responses(&f),
            vec![Response::Deny, Response::Deny],
            "{mode}"
        );
        assert_eq!(
            fs::read(dir.join("infected")).unwrap(),
            b"first",
            "{mode}: the first quarantine file is kept"
        );
        assert_eq!(
            fs::read(dir.join("infected.001")).unwrap(),
            b"second",
            "{mode}"
        );
        assert_eq!(second.exists(), mode == "copy", "{mode}: the source");
        assert_eq!(
            fs::read_dir(&dir).unwrap().count(),
            2,
            "{mode}: two quarantine files, no more"
        );
        assert_eq!(
            kept_lines(&output),
            [
                kept_line(&first, mode, &dir.join("infected")),
                kept_line(&second, mode, &dir.join("infected.001"))
            ],
            "{mode}"
        );
    }
}

/// `name` for 0, then `name.001` for 1 and so on: getdest's candidates.
fn suffixed(name: &str, n: u32) -> String {
    if n == 0 {
        name.to_owned()
    } else {
        format!("{name}.{n:03}")
    }
}

// The candidates run from the bare name to name.999. The thousandth file of
// one name is kept as name.999; the next finds every name taken, the action
// fails, and nothing that exists changes.
#[tokio::test]
async fn quarantine_names_run_from_the_bare_name_to_999_and_then_fail() {
    for mode in ["move", "copy"] {
        let t = Temp::new();
        let dir = t.0.join("q");
        fs::create_dir(&dir).unwrap();
        // name and name.001 to name.998 are taken.
        for n in 0..999 {
            t.file(format!("q/{}", suffixed("infected", n)), b"taken");
        }
        let (w, f) = worker(
            pool(&[b"stream: Eicar FOUND", b"stream: Eicar FOUND"]),
            keeping(&dir, mode),
        );
        let path = t.file("infected", b"nine hundred ninety-ninth");
        w.handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
            .await
            .unwrap();
        assert_eq!(
            fs::read(dir.join("infected.999")).unwrap(),
            b"nine hundred ninety-ninth",
            "{mode}"
        );
        assert_eq!(path.exists(), mode == "copy", "{mode}: the source");
        // Every name from the bare one to .999 is taken now.
        let again = t.file("infected", b"one thousand and first");
        let error = w
            .handle(job(event(&again, libc::FAN_OPEN_EXEC_PERM)).await)
            .await
            .unwrap_err();
        assert!(
            matches!(error, ClamonaccError::ScanWorker { infected: true, .. }),
            "{mode}: {error}"
        );
        let text = error.to_string();
        assert!(
            text.contains("infected.999") && text.contains("taken"),
            "{mode}: {text}"
        );
        assert!(
            again.exists(),
            "{mode}: the source is kept when nothing is free"
        );
        assert_eq!(fs::read(dir.join("infected")).unwrap(), b"taken");
        assert_eq!(
            fs::read(dir.join("infected.999")).unwrap(),
            b"nine hundred ninety-ninth"
        );
        assert_eq!(
            fs::read_dir(&dir).unwrap().count(),
            1000,
            "{mode}: no name beyond .999 was tried"
        );
        assert_eq!(
            responses(&f),
            vec![Response::Deny, Response::Deny],
            "{mode}"
        );
    }
}

// An error other than "exists" is not a collision: getdest breaks on any
// other errno, so the attempt ends with it at once and no other name is
// tried. A destination directory that cannot be opened is one, and it fails
// before any candidate.
#[tokio::test]
async fn quarantine_destination_that_cannot_be_opened_fails_without_trying_suffixes() {
    use std::error::Error;
    let t = Temp::new();
    let path = t.file("infected", b"threat");
    for mode in ["move", "copy"] {
        let missing = t.0.join("missing");
        let (w, f) = worker(pool(&[b"stream: Eicar FOUND"]), keeping(&missing, mode));
        let error = w
            .handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
            .await
            .unwrap_err();
        let text = error.to_string();
        assert!(
            text.contains("open quarantine destination") && text.contains("missing"),
            "{mode}: {text}"
        );
        let refused = error
            .source()
            .unwrap()
            .downcast_ref::<Box<ClamonaccError>>()
            .unwrap();
        assert!(
            matches!(
                refused.as_ref(),
                ClamonaccError::Io { ref source, .. }
                    if source.raw_os_error() == Some(libc::ENOENT)
            ),
            "{mode}: the directory's own error, not a collision: {refused}"
        );
        assert!(path.exists(), "{mode}: the source is kept");
        assert_eq!(responses(&f), vec![Response::Deny], "{mode}");
    }
    assert!(!t.0.join("missing").exists());
}

// The same rule at a candidate: a file whose name is as long as the
// filesystem allows is kept once; kept again, the bare name is taken and the
// first suffixed candidate no longer fits. That error ends the attempt at
// once, with nothing created.
#[tokio::test]
async fn a_quarantine_error_other_than_exists_ends_the_attempt_at_once() {
    use std::error::Error;
    let t = Temp::new();
    let dir = t.0.join("q");
    fs::create_dir(&dir).unwrap();
    // The longest file name this filesystem takes, found by asking it.
    let mut length = 255;
    while fs::write(dir.join("x".repeat(length)), b"probe").is_err() {
        length -= 1;
        assert!(length > 8, "no usable file name length");
    }
    fs::remove_file(dir.join("x".repeat(length))).unwrap();
    let name = "x".repeat(length);
    for mode in ["move", "copy"] {
        let (w, f) = worker(
            pool(&[b"stream: Eicar FOUND", b"stream: Eicar FOUND"]),
            keeping(&dir, mode),
        );
        let path = t.file(&name, b"first");
        w.handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
            .await
            .unwrap();
        assert_eq!(fs::read(dir.join(&name)).unwrap(), b"first", "{mode}");
        let again = t.file(&name, b"second");
        let error = w
            .handle(job(event(&again, libc::FAN_OPEN_EXEC_PERM)).await)
            .await
            .unwrap_err();
        assert!(
            matches!(error, ClamonaccError::ScanWorker { infected: true, .. }),
            "{mode}: {error}"
        );
        let source = error.source().unwrap();
        assert!(
            matches!(
                source.downcast_ref::<Box<ClamonaccError>>(),
                Some(inner) if matches!(inner.as_ref(), ClamonaccError::Io { ref source, .. } if source.raw_os_error() == Some(libc::ENAMETOOLONG))
            ),
            "{mode}: {error}"
        );
        assert!(again.exists(), "{mode}: the source is kept");
        assert_eq!(fs::read(dir.join(&name)).unwrap(), b"first", "{mode}");
        assert_eq!(
            fs::read_dir(&dir).unwrap().count(),
            1,
            "{mode}: nothing was created"
        );
        assert_eq!(
            responses(&f),
            vec![Response::Deny, Response::Deny],
            "{mode}"
        );
        fs::remove_file(dir.join(&name)).unwrap();
    }
}
#[tokio::test]
async fn action_failure_stays_denied_and_contextual_even_when_deny_on_error_is_false() {
    let t = Temp::new();
    let path = t.file("infected", b"threat");
    for copy in [false, true] {
        let o = Options {
            stream: true,
            move_to: (!copy).then(|| t.0.join("missing")),
            copy_to: copy.then(|| t.0.join("missing")),
            deny_on_error: false,
            ..Options::default()
        };
        let (w, f) = worker(pool(&[b"stream: Eicar FOUND"]), o);
        let e = w
            .handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("infected") && e.contains("missing"), "{e}");
        assert_eq!(responses(&f), vec![Response::Deny]);
    }
}
#[tokio::test]
async fn no_global_mutex_allows_overlapping_jobs() {
    let t = Temp::new();
    let p = t.file("a", b"scan");
    let pool = Arc::new(FakePool {
        barrier: Some(tokio::sync::Barrier::new(3)),
        ..FakePool::default()
    });
    let (w, f) = worker(pool.clone(), Options::default());
    let (tx, mut q) = crate::queue::new(3, 3, 3);
    for _ in 0..3 {
        tx.try_enqueue(
            event(&p, libc::FAN_OPEN_EXEC_PERM),
            crate::queue::Lane::Exec,
        )
        .unwrap();
    }
    let a = q.recv().await.unwrap();
    let b = q.recv().await.unwrap();
    let c = q.recv().await.unwrap();
    let (a, b, c) = tokio::join!(w.handle(a), w.handle(b), w.handle(c));
    a.unwrap();
    b.unwrap();
    c.unwrap();
    assert_eq!(pool.peak.load(Ordering::SeqCst), 3);
    assert_eq!(responses(&f), vec![Response::Allow; 3]);
}
// Real Unix socket bridge to the independent fake_clamd grammar. The production
// pool needs IDSESSION; bridge adds only numbered session framing, forwarding
// raw INSTREAM/FILDES payloads to the existing one-request oracle.
async fn bridge(listener: UnixListener, replies: Vec<Vec<u8>>) -> Vec<fake_clamd::Request> {
    let mut results = vec![];
    for reply in replies {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut prefix = vec![0; 10];
        socket.read_exact(&mut prefix).await.unwrap();
        assert_eq!(prefix, b"zIDSESSION");
        assert_eq!(socket.read_u8().await.unwrap(), 0);
        let mut ping = vec![0; 6];
        socket.read_exact(&mut ping).await.unwrap();
        assert_eq!(ping, b"zPING\0");
        socket.write_all(b"1: PONG\0").await.unwrap();
        let oracle = fake_clamd::FakeClamd::start(reply.clone(), true);
        let mut peer = tokio::net::UnixStream::connect(&oracle.path).await.unwrap();
        let mut command = vec![];
        loop {
            let b = socket.read_u8().await.unwrap();
            if b == 0 {
                break;
            }
            command.push(b);
        }
        if command == b"zINSTREAM" {
            peer.write_all(b"zINSTREAM\0").await.unwrap();
            loop {
                let n = socket.read_u32().await.unwrap();
                peer.write_u32(n).await.unwrap();
                if n == 0 {
                    break;
                }
                let mut b = vec![0; n as usize];
                socket.read_exact(&mut b).await.unwrap();
                peer.write_all(&b).await.unwrap();
            }
        } else {
            assert_eq!(command, b"zFILDES");
            let bytes = fake_clamd::receive_fd(&socket).await.unwrap().unwrap();
            let t = Temp::new();
            let p = t.file("fd", &bytes);
            let file = File::open(p).unwrap();
            crate::wire::proto::send_command(
                &mut peer,
                crate::wire::proto::Command::Fildes {
                    fd: std::os::fd::AsFd::as_fd(&file),
                },
            )
            .await
            .unwrap();
        }
        let mut actual = vec![0; reply.len()];
        peer.read_exact(&mut actual).await.unwrap();
        assert_eq!(actual, reply);
        socket.write_all(b"2: ").await.unwrap();
        socket.write_all(&actual).await.unwrap();
        results.push(oracle.finish().await);
        // Close after a single scan: forces a fresh session on retry.
    }
    results
}
#[tokio::test]
async fn real_pool_session_setup_failure_is_answered_and_reported_each_attempt() {
    for deny_on_error in [true, false] {
        for reply in [
            None,
            Some(b"nonsense\0".as_slice()),
            Some(b"1: unfinished".as_slice()),
        ] {
            let t = Temp::new();
            let path = t.file("data", b"clean");
            let socket = t.0.join("clamd.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let server = tokio::spawn(async move {
                for _ in 0..2 {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    assert_eq!(read_command(&mut socket).await, b"zIDSESSION");
                    assert_eq!(read_command(&mut socket).await, b"zPING");
                    if let Some(reply) = reply {
                        socket.write_all(reply).await.unwrap();
                    } else {
                        // The client must end its own deadline and discard the socket.
                        assert!(socket.read_u8().await.is_err());
                    }
                }
            });
            let options = Options {
                stream: true,
                deny_on_error,
                retry_attempts: 1,
                curl_timeout: Duration::from_millis(100),
                ..Options::default()
            };
            let pool = ClamdPool::preconnect(Endpoint::Unix(socket), 1, options.clone())
                .await
                .unwrap();
            let (w, f) = worker(pool.clone(), options);
            let output = Levels::default();
            let result = w
                .with_output(output.clone())
                .handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
                .await;
            pool.shutdown().await;
            tokio::time::timeout(Duration::from_secs(3), server)
                .await
                .unwrap()
                .unwrap();
            assert!(
                matches!(
                    result,
                    Err(ClamonaccError::ScanWorker { attempt: 2, attempts: 2, infected: false, ref source, .. })
                        if matches!(**source, ClamonaccError::ScanSend { read_reply: false, .. })
                ),
                "session failure must retain both attempts and pre-send custody: {result:?}"
            );
            let expected = if deny_on_error {
                Response::Deny
            } else {
                Response::Allow
            };
            assert_eq!(responses(&f), vec![expected], "{deny_on_error} {reply:?}");
            // ScanSend has its per-attempt stderr line, not a second logger line;
            // the shipped failed-transmission regression pins that distinction.
            assert!(output.0.lock().unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn real_pool_unexpected_scan_pong_is_answered_and_reported_each_attempt() {
    for deny_on_error in [true, false] {
        let t = Temp::new();
        let path = t.file("data", b"clean");
        let socket = t.0.join("clamd.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(bridge(listener, vec![b"PONG\0".to_vec(); 2]));
        let options = Options {
            stream: true,
            deny_on_error,
            retry_attempts: 1,
            ..Options::default()
        };
        let pool = ClamdPool::new(Endpoint::Unix(socket), 1, options.clone())
            .await
            .unwrap();
        let (w, f) = worker(pool.clone(), options);
        let output = Levels::default();
        let result = w
            .with_output(output.clone())
            .handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
            .await;
        pool.shutdown().await;
        let requests = tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
        assert!(
            result.is_err(),
            "unexpected scan record must retain its contextual error"
        );
        let expected = if deny_on_error {
            Response::Deny
        } else {
            Response::Allow
        };
        assert_eq!(responses(&f), vec![expected], "{deny_on_error}");
        assert_eq!(requests.len(), 2);
        assert_eq!(
            output.0.lock().unwrap().len(),
            2,
            "report each of the two failed attempts"
        );
    }
}

#[tokio::test]
async fn real_pool_instream_routes_literal_frames_clean_threat_error() {
    for reply in [
        b"stream: OK\0".as_slice(),
        b"stream: Eicar FOUND\0",
        b"stream: bad ERROR\0",
    ] {
        let t = Temp::new();
        let path = t.file("data", b"actual scan bytes");
        let socket = t.0.join("clamd.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(bridge(listener, vec![reply.to_vec()]));
        let options = Options {
            stream: true,
            deny_on_error: true,
            ..Options::default()
        };
        let pool = ClamdPool::new(Endpoint::Unix(socket), 1, options.clone())
            .await
            .unwrap();
        let (w, f) = worker(pool.clone(), options);
        let result = w
            .handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
            .await;
        assert_eq!(result.is_err(), reply == b"stream: bad ERROR\0");
        assert_eq!(
            responses(&f),
            vec![if reply == b"stream: OK\0" {
                Response::Allow
            } else {
                Response::Deny
            }]
        );
        pool.shutdown().await;
        let requests = server.await.unwrap();
        assert_eq!(requests[0].command, b"zINSTREAM");
        assert_eq!(requests[0].chunks, vec![b"actual scan bytes".to_vec()]);
    }
}
// A FOUND record, and then a reply that is not clean after it: a malformed
// record, an unfinished one, or nothing more. The finding is printed and
// acted on as before, and the execution is denied whatever follows the
// finding and whatever OnAccessDenyOnError says. Its name states the denial;
// the C client resets its count when the reply fails, and allowed.
#[tokio::test]
async fn real_pool_found_before_bad_tail_keeps_action_and_denies() {
    for tail in [b"malformed record\0".as_slice(), b"unfinished"] {
        found_before_tail_denies(tail).await;
    }
}
#[tokio::test]
async fn found_before_clean_close_denies() {
    found_before_tail_denies(b"").await;
}
async fn found_before_tail_denies(tail: &[u8]) {
    for deny_on_error in [false, true] {
        for remove in [false, true] {
            let t = Temp::new();
            let path = t.file("data", b"original inode");
            let socket = t.0.join("clamd.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let mut reply = b"stream: First FOUND\0".to_vec();
            reply.extend_from_slice(tail);
            let server = tokio::spawn(bridge(listener, vec![reply]));
            let options = Options {
                stream: true,
                remove,
                deny_on_error,
                retry_attempts: 2,
                ..Options::default()
            };
            let pool = ClamdPool::new(Endpoint::Unix(socket), 1, options.clone())
                .await
                .unwrap();
            let (worker, fan) = worker(pool.clone(), options);
            let output = RecordedOutput::default();
            worker
                .with_output(output.clone())
                .handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
                .await
                .unwrap();
            pool.shutdown().await;
            let requests = server.await.unwrap();
            assert_eq!(requests.len(), 1, "a received FOUND must not be retried");
            assert_eq!(requests[0].chunks, vec![b"original inode".to_vec()]);
            assert_eq!(
                responses(&fan),
                vec![Response::Deny],
                "deny_on_error={deny_on_error}, tail={tail:?}"
            );
            assert_eq!(path.exists(), !remove);
            let lines = output.0.lock().unwrap();
            let mut expected = path.as_os_str().as_bytes().to_vec();
            expected.extend_from_slice(b": First FOUND");
            assert_eq!(lines[0], expected);
            assert_eq!(lines.len(), if remove { 2 } else { 1 });
        }
    }
}
#[tokio::test]
async fn found_before_retry_ok_still_denies() {
    for deny_on_error in [false, true] {
        for broken in [false, true] {
            let t = Temp::new();
            let path = t.file("data", b"fixture");
            let records = vec![
                parse_reply(b"stream: First FOUND").unwrap(),
                parse_reply(b"stream: bad ERROR").unwrap(),
            ];
            let first = if broken {
                failed_after(
                    records,
                    transport_failure(ScanReadDiagnostic::Communication),
                )
            } else {
                Ok(records)
            };
            let pool = answering(vec![first, Ok(vec![parse_reply(b"stream: OK").unwrap()])]);
            let (worker, fan) = worker(
                pool.clone(),
                Options {
                    deny_on_error,
                    retry_attempts: 1,
                    ..Options::default()
                },
            );
            worker
                .handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
                .await
                .unwrap();
            assert_eq!(responses(&fan), vec![Response::Deny]);
            assert_eq!(
                pool.sent.lock().unwrap().len(),
                1,
                "later OK must remain unconsumed"
            );
        }
    }
}
#[tokio::test]
async fn found_before_deadline_denies() {
    for deny_on_error in [false, true] {
        let t = Temp::new();
        let path = t.file("data", b"fixture");
        let socket = t.0.join("clamd.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            async fn command(s: &mut tokio::net::UnixStream) -> Vec<u8> {
                let mut out = vec![];
                loop {
                    let b = s.read_u8().await.unwrap();
                    if b == 0 {
                        return out;
                    }
                    out.push(b);
                }
            }
            let (mut s, _) = listener.accept().await.unwrap();
            assert_eq!(command(&mut s).await, b"zIDSESSION");
            assert_eq!(command(&mut s).await, b"zPING");
            s.write_all(b"1: PONG\0").await.unwrap();
            assert_eq!(command(&mut s).await, b"zINSTREAM");
            assert_eq!(s.read_u32().await.unwrap(), 7);
            let mut data = [0; 7];
            s.read_exact(&mut data).await.unwrap();
            assert_eq!(s.read_u32().await.unwrap(), 0);
            s.write_all(b"2: stream: First FOUND\0").await.unwrap();
            assert_eq!(command(&mut s).await, b"zPING");
            // Withhold the delimiter's reply until the client's deadline closes it.
            assert!(tokio::time::timeout(Duration::from_secs(2), s.read_u8())
                .await
                .unwrap()
                .is_err());
        });
        let options = Options {
            stream: true,
            deny_on_error,
            curl_timeout: Duration::from_millis(100),
            ..Options::default()
        };
        let pool = ClamdPool::new(Endpoint::Unix(socket), 1, options.clone())
            .await
            .unwrap();
        let (worker, fan) = worker(pool.clone(), options);
        worker
            .handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
            .await
            .unwrap();
        pool.shutdown().await;
        server.await.unwrap();
        assert_eq!(responses(&fan), vec![Response::Deny]);
    }
}
#[tokio::test]
async fn session_health_delimits_fragmented_records_before_reuse() {
    for (tail, expected, lines) in [
        (
            b"2: stream: Second FOUND\0".as_slice(),
            ScanResult::Infected,
            2,
        ),
        (b"2: malformed record\0", ScanResult::Infected, 1),
        (b"unfinished", ScanResult::Infected, 1),
    ] {
        let t = Temp::new();
        let path = t.file("data", b"fixture");
        let socket = t.0.join("clamd.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            async fn command(socket: &mut tokio::net::UnixStream) -> Vec<u8> {
                let mut bytes = Vec::new();
                loop {
                    let byte = socket.read_u8().await.unwrap();
                    if byte == 0 {
                        return bytes;
                    }
                    bytes.push(byte);
                }
            }
            let (mut socket, _) = listener.accept().await.unwrap();
            assert_eq!(command(&mut socket).await, b"zIDSESSION");
            assert_eq!(command(&mut socket).await, b"zPING");
            socket.write_all(b"1: PONG\0").await.unwrap();
            assert_eq!(command(&mut socket).await, b"zINSTREAM");
            assert_eq!(socket.read_u32().await.unwrap(), 7);
            let mut data = [0; 7];
            socket.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"fixture");
            assert_eq!(socket.read_u32().await.unwrap(), 0);
            socket.write_all(b"2: stream: First FOUND\0").await.unwrap();
            // No timer or currently-readable-byte guess can find this tail:
            // release it only when the client begins its next health probe.
            assert_eq!(command(&mut socket).await, b"zPING");
            for byte in tail {
                socket.write_all(&[*byte]).await.unwrap();
                tokio::task::yield_now().await;
            }
            let _ = socket.write_all(b"3: PONG\0").await;
        });
        let options = Options {
            stream: true,
            ..Options::default()
        };
        let pool = ClamdPool::new(Endpoint::Unix(socket), 1, options.clone())
            .await
            .unwrap();
        let (worker, _) = worker(pool.clone(), options);
        let output = RecordedOutput::default();
        let result = worker
            .with_output(output.clone())
            .scan(&event(&path, libc::FAN_CLOSE_WRITE))
            .await;
        pool.shutdown().await;
        server.await.unwrap();
        assert_eq!(result.unwrap(), expected);
        assert_eq!(output.0.lock().unwrap().len(), lines);
    }
}

#[tokio::test]
async fn failed_tail_diagnostic_retains_detection_custody() {
    struct FailingDiagnostic;
    impl ScanOutput for FailingDiagnostic {
        fn write(&self, _: &[u8]) -> Result<(), ClamonaccError> {
            Ok(())
        }
        fn error(&self, _: &[u8]) -> Result<(), ClamonaccError> {
            Err(io_error(
                "test diagnostic write",
                io::Error::from_raw_os_error(libc::ENOSPC),
            ))
        }
    }
    let t = Temp::new();
    let path = t.file("data", b"fixture");
    let socket = t.0.join("clamd.sock");
    let server = tokio::spawn(bridge(
        UnixListener::bind(&socket).unwrap(),
        vec![b"stream: First FOUND\0unfinished".to_vec()],
    ));
    let options = Options {
        stream: true,
        deny_on_error: false,
        ..Options::default()
    };
    let pool = ClamdPool::new(Endpoint::Unix(socket), 1, options.clone())
        .await
        .unwrap();
    let (worker, fan) = worker(pool.clone(), options);
    let result = worker
        .with_output(FailingDiagnostic)
        .handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
        .await;
    pool.shutdown().await;
    server.await.unwrap();
    assert!(
        matches!(
            result,
            Err(ClamonaccError::ScanWorker { infected: true, .. })
        ),
        "{result:?}"
    );
    assert_eq!(responses(&fan), vec![Response::Deny]);
}

// The name is kept: harness/test_clamonacc_target_faults.py selects this test
// by it and matches its fault line. A reply clamd begins and never finishes
// is an exchange that could not be completed. It is answered by
// OnAccessDenyOnError, and the replacement connection still scans the next
// permission.
#[tokio::test]
async fn partial_reply_deadline_is_answered_and_replacement_scans_next_permission() {
    for (deny_on_error, expected) in [
        (true, vec![Response::Deny, Response::Allow]),
        (false, vec![Response::Allow, Response::Allow]),
    ] {
        let t = Temp::new();
        let path = t.file("data", b"fixture");
        let socket = t.0.join("clamd.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let server_hits = hits.clone();
        let server = tokio::spawn(async move {
            async fn command(socket: &mut tokio::net::UnixStream) -> Vec<u8> {
                let mut command = Vec::new();
                loop {
                    let byte = socket.read_u8().await.unwrap();
                    if byte == 0 {
                        return command;
                    }
                    command.push(byte);
                }
            }
            for connection in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                assert_eq!(command(&mut socket).await, b"zIDSESSION");
                assert_eq!(command(&mut socket).await, b"zPING");
                socket.write_all(b"1: PONG\0").await.unwrap();
                assert_eq!(command(&mut socket).await, b"zINSTREAM");
                assert_eq!(socket.read_u32().await.unwrap(), 7);
                let mut bytes = [0; 7];
                socket.read_exact(&mut bytes).await.unwrap();
                assert_eq!(&bytes, b"fixture");
                assert_eq!(socket.read_u32().await.unwrap(), 0);
                if connection == 0 {
                    socket.write_all(b"2: stream: O").await.unwrap();
                    server_hits.fetch_add(1, Ordering::SeqCst);
                    // Hold a real incomplete reply until the client deadline
                    // closes the poisoned connection. No synthetic timeout error.
                    let closed = tokio::time::timeout(Duration::from_secs(2), socket.read_u8())
                        .await
                        .expect("deadline did not close first connection")
                        .unwrap_err();
                    assert_eq!(closed.kind(), std::io::ErrorKind::UnexpectedEof);
                } else {
                    socket.write_all(b"2: stream: OK\0").await.unwrap();
                }
            }
        });
        let options = Options {
            stream: true,
            deny_on_error,
            curl_timeout: Duration::from_millis(80),
            ..Options::default()
        };
        let pool = ClamdPool::with_timing(
            Endpoint::Unix(socket),
            1,
            options.clone(),
            PoolTiming {
                health_interval: Duration::from_secs(60),
                backoff_initial: Duration::from_millis(1),
                backoff_max: Duration::from_millis(2),
            },
        )
        .await
        .unwrap();
        let (worker, fake) = worker(pool.clone(), options);
        let first = worker
            .handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
            .await;
        let second = worker
            .handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
            .await;
        pool.shutdown().await;
        server.await.unwrap();
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "withheld reply fault did not fire"
        );
        // The scan's own report of its exchange, kept for the caller: the
        // event loop settles it, as it settles a daemon ERROR record.
        assert!(
            matches!(
                first,
                Err(ClamonaccError::ScanWorker {
                    infected: false,
                    ref source,
                    ..
                }) if matches!(&**source, ClamonaccError::ScanRead {
                    diagnostic: ScanReadDiagnostic::Timeout,
                    ..
                })
            ),
            "deny_on_error={deny_on_error}: {first:?}"
        );
        second.unwrap();
        assert_eq!(responses(&fake), expected, "deny_on_error={deny_on_error}");
    }
    eprintln!("fault: withheld_complete_reply; hit=1; connections=2");
}

/// A session daemon that reads every scan in full. The first `dropped` scans
/// get no reply at all: their connection closes. Every later scan is
/// answered clean, and the health ping after it is answered too.
struct DroppingDaemon {
    requests: Arc<AtomicUsize>,
    stop: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}
impl DroppingDaemon {
    async fn start(listener: UnixListener, dropped: usize) -> Self {
        let requests = Arc::new(AtomicUsize::new(0));
        let (stop, mut stopped) = tokio::sync::watch::channel(false);
        let seen = requests.clone();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = stopped.changed() => break,
                    accepted = listener.accept() => {
                        let (mut socket, _) = accepted.unwrap();
                        let seen = seen.clone();
                        connections.spawn(async move {
                            assert_eq!(read_command(&mut socket).await, b"zIDSESSION");
                            assert_eq!(read_command(&mut socket).await, b"zPING");
                            socket.write_all(b"1: PONG\0").await.unwrap();
                            assert_eq!(read_command(&mut socket).await, b"zINSTREAM");
                            let size = socket.read_u32().await.unwrap();
                            let mut bytes = vec![0; size as usize];
                            socket.read_exact(&mut bytes).await.unwrap();
                            assert_eq!(socket.read_u32().await.unwrap(), 0);
                            let request = seen.fetch_add(1, Ordering::SeqCst);
                            if request < dropped {
                                // No reply: the connection just closes.
                                return;
                            }
                            socket.write_all(b"2: stream: OK\0").await.unwrap();
                            assert_eq!(read_command(&mut socket).await, b"zPING");
                            let _ = socket.write_all(b"3: PONG\0").await;
                        });
                    }
                }
            }
            connections.abort_all();
            while let Some(result) = connections.join_next().await {
                if let Err(error) = result {
                    assert!(error.is_cancelled(), "{error}");
                }
            }
        });
        Self {
            requests,
            stop,
            task,
        }
    }
    async fn finish(self) {
        let _ = self.stop.send(true);
        self.task.await.unwrap();
    }
}
/// One NUL-terminated command off a session connection.
async fn read_command(socket: &mut tokio::net::UnixStream) -> Vec<u8> {
    let mut command = Vec::new();
    loop {
        let byte = socket.read_u8().await.unwrap();
        if byte == 0 {
            return command;
        }
        command.push(byte);
    }
}

// A daemon that accepts a scan and then drops the connection has not answered
// it. The scan stays in the retry ladder, as a daemon ERROR record does, so
// it is asked for OnAccessRetryAttempts + 1 times; a scan none of them
// answered is denied when OnAccessDenyOnError is on. An answered retry ends
// the ladder with clamd's own answer.
#[tokio::test]
async fn a_daemon_that_closes_after_the_command_is_retried_then_answered_by_deny_on_error() {
    for (deny_on_error, retries, dropped, requests, answered) in [
        (true, 2, usize::MAX, 3, Response::Deny),
        (false, 2, usize::MAX, 3, Response::Allow),
        (true, 0, usize::MAX, 1, Response::Deny),
        (true, 2, 2, 3, Response::Allow),
    ] {
        let t = Temp::new();
        let path = t.file("data", b"clean");
        let socket = t.0.join("clamd.sock");
        let daemon = DroppingDaemon::start(UnixListener::bind(&socket).unwrap(), dropped).await;
        let options = Options {
            stream: true,
            deny_on_error,
            retry_attempts: retries,
            ..Options::default()
        };
        let pool = ClamdPool::new(Endpoint::Unix(socket), 1, options.clone())
            .await
            .unwrap();
        let (worker, fan) = worker(pool.clone(), options);
        let result = worker
            .handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
            .await;
        pool.shutdown().await;
        let asked = daemon.requests.load(Ordering::SeqCst);
        daemon.finish().await;
        let case = format!(
            "deny_on_error={deny_on_error} retries={retries} dropped={dropped}: {result:?}"
        );
        assert_eq!(asked, requests, "{case}");
        assert_eq!(responses(&fan), vec![answered], "{case}");
        if dropped > usize::try_from(retries).unwrap() {
            // Every attempt failed: the scan's failure is its last exchange.
            assert!(
                matches!(
                    result,
                    Err(ClamonaccError::ScanWorker {
                        attempt,
                        attempts,
                        infected: false,
                        ref source,
                        ..
                    }) if attempt == attempts
                        && attempts == u64::from(retries) + 1
                        && matches!(
                            **source,
                            ClamonaccError::ScanRead {
                                diagnostic: ScanReadDiagnostic::NoReply,
                                ..
                            }
                        )
                ),
                "{case}"
            );
        } else {
            result.unwrap();
        }
    }
}

#[tokio::test]
async fn real_fdpass_retry_resends_identical_bytes_even_if_original_offset_advanced() {
    use std::io::{Seek, SeekFrom};
    let t = Temp::new();
    let path = t.file("data", b"whole file on every attempt");
    let socket = t.0.join("clamd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = tokio::spawn(bridge(
        listener,
        vec![b"stream: bad ERROR\0".to_vec(), b"stream: OK\0".to_vec()],
    ));
    let o = Options {
        fdpass: true,
        local_socket: Some(socket.clone()),
        retry_attempts: 1,
        ..Options::default()
    };
    let pool = ClamdPool::with_timing(
        Endpoint::Unix(socket),
        1,
        o.clone(),
        PoolTiming {
            health_interval: Duration::from_secs(60),
            backoff_initial: Duration::from_millis(1),
            backoff_max: Duration::from_millis(2),
        },
    )
    .await
    .unwrap();
    let (w, f) = worker(pool.clone(), o);
    let mut file = File::open(&path).unwrap();
    file.seek(SeekFrom::Start(9)).unwrap();
    let fd: OwnedFd = file.into();
    let e = Event {
        metadata: DecodedEvent {
            mask: libc::FAN_OPEN_EXEC_PERM,
            fd: fd.as_raw_fd(),
            pid: 123,
            info: vec![],
        },
        fd: Some(fd),
    };
    w.handle(job(e).await).await.unwrap();
    assert_eq!(responses(&f), vec![Response::Allow]);
    pool.shutdown().await;
    let requests = server.await.unwrap();
    assert_eq!(requests.len(), 2);
    for r in requests {
        assert_eq!(r.command, b"zFILDES");
        assert_eq!(r.fd_bytes.unwrap(), b"whole file on every attempt");
    }
}
#[tokio::test]
async fn missing_fd_transport_failure_and_response_failure_are_loud_once() {
    let t = Temp::new();
    let path = t.file("data", b"data");
    let p = pool(&[]);
    p.replies.lock().unwrap().push_back(Err(ClamonaccError::Io {
        context: "mid-scan disconnect".into(),
        source: std::io::Error::from_raw_os_error(libc::ECONNRESET),
    }));
    let (w, f) = worker(
        p,
        Options {
            deny_on_error: true,
            ..Options::default()
        },
    );
    let err = w
        .handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("mid-scan") && err.contains("attempt 1/1"));
    assert_eq!(responses(&f), vec![Response::Deny]);
    let mut e = event(&path, libc::FAN_OPEN_EXEC_PERM);
    e.fd = None;
    assert!(w
        .handle(job(e).await)
        .await
        .unwrap_err()
        .to_string()
        .contains("missing"));
    assert_eq!(responses(&f).len(), 1);
    let (w, f) = worker(pool(&[]), Options::default());
    f.faults.lock().unwrap().push_back(("write", libc::ENOENT));
    let err = w
        .handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("responding") && err.contains("fd"));
    assert_eq!(responses(&f), vec![Response::Allow]);
}
#[tokio::test]
async fn oversized_stream_skips_silently_without_pool_or_retry() {
    let t = Temp::new();
    let path = t.file("data", b"too long");
    for deny_on_error in [false, true] {
        for fdpass in [false, true] {
            let p = pool(&[]);
            let (w, f) = worker(
                p.clone(),
                Options {
                    stream: true,
                    fdpass,
                    stream_max_length: 2,
                    deny_on_error,
                    retry_attempts: 3,
                    ..Options::default()
                },
            );
            let output = RecordedOutput::default();
            w.with_output(output.clone())
                .handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
                .await
                .expect("oversized INSTREAM is a skip, not a daemon failure");
            assert!(p.bytes.lock().unwrap().is_empty());
            assert!(output.0.lock().unwrap().is_empty());
            assert_eq!(responses(&f), vec![Response::Allow]);
        }
    }
}
#[tokio::test]
async fn stream_size_boundary_and_fdpass_keep_scanning() {
    let t = Temp::new();
    for (name, bytes, limit, stream, fdpass) in [
        ("equal", b"ok".as_slice(), 2, true, false),
        ("empty", b"".as_slice(), 0, true, false),
        ("fdpass", b"too long".as_slice(), 2, false, true),
    ] {
        let path = t.file(name, bytes);
        let p = pool(&[b"stream: Fixture FOUND"]);
        let (w, f) = worker(
            p.clone(),
            Options {
                stream,
                fdpass,
                stream_max_length: limit,
                ..Options::default()
            },
        );
        w.handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
            .await
            .unwrap();
        assert_eq!(*p.bytes.lock().unwrap(), vec![bytes.to_vec()], "{name}");
        assert_eq!(responses(&f), vec![Response::Deny], "{name}");
    }
}
#[tokio::test]
async fn renamed_and_unlinked_files_scan_the_owned_inode_and_raw_names_survive() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
    let t = Temp::new();
    let path = t.file(OsStr::from_bytes(b"raw-\xff"), b"original");
    let e = event(&path, libc::FAN_OPEN_EXEC_PERM);
    fs::rename(&path, t.0.join("renamed")).unwrap();
    fs::write(&path, b"replacement").unwrap();
    let p = pool(&[]);
    // Held-inode custody is the STREAM/FILDES transport property (onas_send_stream
    // reads the event fd); default-mode pathname scans follow client.c and let
    // the daemon open the mutable pathname instead.
    let (w, f) = worker(
        p.clone(),
        Options {
            stream: true,
            ..Options::default()
        },
    );
    w.handle(job(e).await).await.unwrap();
    assert_eq!(*p.bytes.lock().unwrap(), vec![b"original".to_vec()]);
    assert_eq!(responses(&f), vec![Response::Allow]);
    let e = event(&path, libc::FAN_OPEN_EXEC_PERM);
    fs::remove_file(&path).unwrap();
    w.handle(job(e).await).await.unwrap();
    assert_eq!(p.bytes.lock().unwrap()[1], b"replacement");
    assert_eq!(responses(&f).len(), 2);
    let path = t.file(OsStr::from_bytes(b"raw-\xff"), b"infected");
    fs::create_dir(t.0.join("q")).unwrap();
    let (w, f) = worker(
        pool(&[b"stream: Eicar FOUND"]),
        Options {
            stream: true,
            copy_to: Some(t.0.join("q")),
            ..Options::default()
        },
    );
    w.handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
        .await
        .unwrap();
    assert!(t.0.join("q").join(OsStr::from_bytes(b"raw-\xff")).exists());
    assert_eq!(responses(&f), vec![Response::Deny]);
}
#[tokio::test]
async fn detection_dominates_mixed_replies_and_directory_errors() {
    let t = Temp::new();
    let path = t.file("data", b"data");
    let p = pool(&[]);
    p.replies.lock().unwrap().push_back(Ok(vec![
        parse_reply(b"stream: bad ERROR").unwrap(),
        parse_reply(b"stream: Eicar FOUND").unwrap(),
    ]));
    let (w, f) = worker(p, Options::default());
    w.handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
        .await
        .unwrap();
    assert_eq!(responses(&f), vec![Response::Deny]);
    t.file("second", b"data");
    let p = pool(&[b"stream: bad ERROR", b"stream: Eicar FOUND"]);
    let (w, f) = worker(p.clone(), Options::default());
    let e = w
        .handle(job(event(&t.0, libc::FAN_OPEN_EXEC_PERM | libc::FAN_ONDIR)).await)
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("infected=true"), "{e}");
    assert_eq!(p.bytes.lock().unwrap().len(), 2);
    assert_eq!(responses(&f), vec![Response::Deny]);
}
#[tokio::test]
async fn replaced_action_source_is_preserved_and_execution_stays_denied() {
    let t = Temp::new();
    let path = t.file("data", b"original");
    let e = event(&path, libc::FAN_OPEN_EXEC_PERM);
    fs::rename(&path, t.0.join("old")).unwrap();
    // /proc readlink now names old, so replace that resolved pathname during scan.
    struct Replace(PathBuf);
    impl ClamdPoolLike for Replace {
        async fn scan_once(&self, _: ScanRequest<'_>) -> Result<Vec<Reply>, ClamonaccError> {
            fs::remove_file(&self.0).unwrap();
            fs::write(&self.0, b"replacement").unwrap();
            Ok(vec![parse_reply(b"stream: Eicar FOUND").unwrap()])
        }
    }
    let (w, f) = worker(
        Replace(t.0.join("old")),
        Options {
            stream: true,
            remove: true,
            ..Options::default()
        },
    );
    let err = w.handle(job(e).await).await.unwrap_err().to_string();
    assert!(err.contains("inode"), "{err}");
    assert_eq!(fs::read(t.0.join("old")).unwrap(), b"replacement");
    assert_eq!(responses(&f), vec![Response::Deny]);
}
#[tokio::test]
async fn actual_eventloop_owns_one_response_when_worker_action_fails() {
    use crate::{
        eventloop::{DddSink, EventLoop, OwnerCheck, ThrottlePolicy, TokioClock},
        excludes::owner::Decision,
    };
    struct Owner;
    impl OwnerCheck for Owner {
        async fn check(&self, _: u32) -> Result<Decision, ClamonaccError> {
            Ok(Decision::Scan)
        }
    }
    struct Sink;
    impl DddSink for Sink {
        async fn directory_event(&self, _: &DecodedEvent) -> Result<(), ClamonaccError> {
            Ok(())
        }
    }
    let t = Temp::new();
    let path = t.file("infected", b"data");
    let (w, f) = worker(
        pool(&[b"stream: Eicar FOUND"]),
        Options {
            stream: true,
            copy_to: Some(t.0.join("missing")),
            ..Options::default()
        },
    );
    let output = Levels::default();
    let w = w.with_output(output.clone());
    f.reads
        .lock()
        .unwrap()
        .push_back(Ok(vec![event(&path, libc::FAN_OPEN_EXEC_PERM)]));
    f.reads.lock().unwrap().push_back(Err(libc::EBADF));
    f.directory_reads
        .lock()
        .unwrap()
        .push_back(Err(libc::EBADF));
    let (sender, queue) = crate::queue::new(2, 2, 2);
    let (_stop, shutdown) = tokio::sync::watch::channel(false);
    let group = w.group.clone();
    let eloop = EventLoop {
        fanotify: f.clone(),
        directory_group: Arc::new(f.init(crate::fanotify::GroupKind::Directory).unwrap()),
        content_group: group,
        owner: Owner,
        ddd: Sink,
        scanner: Arc::new(w),
        clock: TokioClock,
        throttle: ThrottlePolicy {
            poll: Duration::from_millis(1),
            ..ThrottlePolicy::default()
        },
        sender,
        queue,
        shutdown,
        deny_on_error: false,
        verbose: None,
    };
    let result = tokio::time::timeout(Duration::from_secs(3), eloop.run())
        .await
        .unwrap();
    // As in C, a quarantine that fails is reported and the scanner goes on.
    result.expect("a failed quarantine must not end the scanner");
    let reported = output.0.lock().unwrap();
    let failures: Vec<_> = reported.iter().filter(|(error, _)| *error).collect();
    assert_eq!(failures.len(), 1, "{reported:?}");
    let failure = String::from_utf8_lossy(&failures[0].1);
    assert!(
        failure.starts_with("ERROR: Clamonacc: ") && failure.contains("missing"),
        "{failure}"
    );
    assert_eq!(responses(&f), vec![Response::Deny]);
}
/// Occupies the runtime's only blocking thread as soon as a finding is
/// reported, so the quarantine that follows it cannot start.
struct StallsQuarantine {
    found: tokio::sync::watch::Sender<bool>,
    release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}
impl ScanOutput for StallsQuarantine {
    fn write(&self, line: &[u8]) -> Result<(), ClamonaccError> {
        if line.ends_with(b" FOUND") {
            if let Some(release) = self.release.lock().unwrap().take() {
                tokio::task::spawn_blocking(move || release.recv());
                self.found.send_replace(true);
            }
        }
        Ok(())
    }
}
// clamd has reported the file and its quarantine is still running when the
// stop deadline gives the scan up. The detection stands: the execution is
// denied, whether the scan was in flight at the signal or was still queued.
#[test]
fn a_detection_stays_denied_when_the_stop_deadline_interrupts_its_quarantine() {
    use crate::{
        eventloop::{DddSink, EventLoop, OwnerCheck, ThrottlePolicy, TokioClock},
        excludes::owner::Decision,
    };
    struct Owner;
    impl OwnerCheck for Owner {
        async fn check(&self, _: u32) -> Result<Decision, ClamonaccError> {
            Ok(Decision::Scan)
        }
    }
    struct Sink;
    impl DddSink for Sink {
        async fn directory_event(&self, _: &DecodedEvent) -> Result<(), ClamonaccError> {
            Ok(())
        }
    }
    for queued in [false, true] {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let t = Temp::new();
        let path = t.file("infected", b"data");
        let copies = t.0.join("copies");
        fs::create_dir(&copies).unwrap();
        let (release, held) = std::sync::mpsc::channel();
        let answered = runtime.block_on(async {
            let (w, f) = worker(
                pool(&[b"stream: Eicar FOUND"]),
                Options {
                    stream: true,
                    copy_to: Some(copies),
                    ..Options::default()
                },
            );
            let (found, mut reported) = tokio::sync::watch::channel(false);
            let w = w.with_output(StallsQuarantine {
                found,
                release: Mutex::new(Some(held)),
            });
            let (sender, queue) = crate::queue::new(2, 2, 2);
            let (stop, shutdown) = tokio::sync::watch::channel(false);
            let execution = event(&path, libc::FAN_OPEN_EXEC_PERM);
            // A queued scan begins inside the window, so it needs time to
            // reach its finding; one in flight has reached it already.
            let window = if queued {
                sender
                    .try_enqueue(execution, crate::queue::Lane::Exec)
                    .unwrap();
                stop.send(true).unwrap();
                Duration::from_secs(3)
            } else {
                f.reads.lock().unwrap().push_back(Ok(vec![execution]));
                Duration::from_millis(50)
            };
            let eloop = EventLoop {
                fanotify: f.clone(),
                directory_group: Arc::new(f.init(crate::fanotify::GroupKind::Directory).unwrap()),
                content_group: w.group.clone(),
                owner: Owner,
                ddd: Sink,
                scanner: Arc::new(w),
                clock: TokioClock,
                throttle: ThrottlePolicy {
                    poll: Duration::from_millis(1),
                    ..ThrottlePolicy::default()
                },
                sender,
                queue,
                shutdown,
                deny_on_error: false,
                verbose: None,
            };
            let stopping = tokio::spawn(eloop.run_with_stop_window(window));
            tokio::time::timeout(Duration::from_secs(20), reported.wait_for(|found| *found))
                .await
                .expect("the finding must be reported")
                .unwrap();
            stop.send_replace(true);
            tokio::time::timeout(Duration::from_secs(20), stopping)
                .await
                .expect("the stop must end with its window")
                .unwrap()
                .unwrap();
            responses(&f)
        });
        drop(release);
        assert_eq!(answered, vec![Response::Deny], "queued: {queued}");
    }
}
// A daemon that reports a finding and then neither ends its reply nor closes:
// the finding is known from its record, before the exchange is over, so a scan
// given up there still denies. Each transport has its own reply reader.
#[tokio::test]
async fn a_finding_is_known_as_soon_as_its_record_is_read() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    for mode in ["stream", "later record", "fdpass", "path"] {
        let t = Temp::new();
        let path = t.file("infected", b"data");
        let socket = t.0.join("clamd.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let mut peers = tokio::task::JoinSet::new();
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                peers.spawn(async move {
                    let mut stream = BufReader::new(stream);
                    let mut asked = 0;
                    loop {
                        let mut command = vec![];
                        if stream.read_until(0, &mut command).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let found: &[u8] = match command.as_slice() {
                            b"zIDSESSION\0" => continue,
                            b"zPING\0" => {
                                asked += 1;
                                let pong = format!("{asked}: PONG\0");
                                stream.write_all(pong.as_bytes()).await.unwrap();
                                continue;
                            }
                            b"zINSTREAM\0" | b"zFILDES\0" => {
                                asked += 1;
                                let first = if mode == "later record" {
                                    format!("{asked}: stream: OK\0")
                                } else {
                                    String::new()
                                };
                                &format!("{first}{asked}: stream: Eicar FOUND\0").into_bytes()
                            }
                            _ => b"/infected: Eicar FOUND\0",
                        };
                        stream.write_all(found).await.unwrap();
                        std::future::pending::<()>().await;
                    }
                });
            }
        });
        let o = Options {
            stream: matches!(mode, "stream" | "later record"),
            fdpass: mode == "fdpass",
            local_socket: Some(socket.clone()),
            curl_timeout: Duration::from_secs(60),
            ..Options::default()
        };
        let pool = ClamdPool::new(Endpoint::Unix(socket), 1, o.clone())
            .await
            .unwrap();
        let (w, _) = worker(pool, o);
        let execution = event(&path, libc::FAN_OPEN_EXEC_PERM);
        let detected = crate::eventloop::Detected::default();
        assert_eq!(detected.fallback(false), Response::Allow, "{mode}");
        tokio::select! {
            result = detected.watch(w.scan(&execution)) => panic!("{mode}: ended: {result:?}"),
            known = tokio::time::timeout(Duration::from_secs(20), async {
                while detected.fallback(false) != Response::Deny {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }) => known.unwrap_or_else(|_| panic!("{mode}: the finding was never noted")),
        }
        server.abort();
    }
}
#[tokio::test]
async fn real_pool_allows_three_streams_to_overlap_at_one_clamd_listener() {
    let t = Temp::new();
    let path = t.file("data", b"overlap");
    let socket = t.0.join("clamd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let barrier = Arc::new(tokio::sync::Barrier::new(3));
    let server = tokio::spawn(async move {
        let mut peers = tokio::task::JoinSet::new();
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let b = barrier.clone();
            peers.spawn(async move {
                let mut greeting = [0; 17];
                stream.read_exact(&mut greeting).await.unwrap();
                assert_eq!(&greeting, b"zIDSESSION\0zPING\0");
                stream.write_all(b"1: PONG\0").await.unwrap();
                let mut command = [0; 10];
                stream.read_exact(&mut command).await.unwrap();
                assert_eq!(&command, b"zINSTREAM\0");
                let mut data = vec![];
                loop {
                    let n = stream.read_u32().await.unwrap();
                    if n == 0 {
                        break;
                    }
                    let start = data.len();
                    data.resize(start + n as usize, 0);
                    stream.read_exact(&mut data[start..]).await.unwrap();
                }
                // No response can complete until all three streams are in-flight.
                tokio::time::timeout(Duration::from_secs(3), b.wait())
                    .await
                    .expect("worker serialized streams");
                stream.write_all(b"2: stream: OK\0").await.unwrap();
                data
            });
        }
        let mut data = vec![];
        while let Some(p) = peers.join_next().await {
            data.push(p.unwrap());
        }
        data
    });
    let o = Options {
        stream: true,
        max_threads: 3,
        ..Options::default()
    };
    let pool = ClamdPool::new(Endpoint::Unix(socket), 3, o.clone())
        .await
        .unwrap();
    let (w, f) = worker(pool.clone(), o);
    let (sender, mut q) = crate::queue::new(3, 3, 3);
    for _ in 0..3 {
        sender
            .try_enqueue(
                event(&path, libc::FAN_OPEN_EXEC_PERM),
                crate::queue::Lane::Exec,
            )
            .unwrap();
    }
    let a = q.recv().await.unwrap();
    let b = q.recv().await.unwrap();
    let c = q.recv().await.unwrap();
    let (a, b, c) = tokio::join!(w.handle(a), w.handle(b), w.handle(c));
    a.unwrap();
    b.unwrap();
    c.unwrap();
    pool.shutdown().await;
    let streams = server.await.unwrap();
    assert_eq!(streams, vec![b"overlap".to_vec(); 3]);
    assert_eq!(responses(&f), vec![Response::Allow; 3]);
}
#[tokio::test]
async fn quarantine_keeps_c_action_precedence_and_refuses_symlinked_directories() {
    let t = Temp::new();
    let path = t.file("data", b"infected");
    fs::create_dir(t.0.join("q")).unwrap();
    let (w, f) = worker(
        pool(&[b"stream: Eicar FOUND"]),
        Options {
            stream: true,
            copy_to: Some(t.0.join("q")),
            remove: true,
            ..Options::default()
        },
    );
    w.handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
        .await
        .unwrap();
    assert!(path.exists(), "C copy takes precedence over remove");
    assert_eq!(fs::read(t.0.join("q/data")).unwrap(), b"infected");
    assert_eq!(responses(&f), vec![Response::Deny]);
    let path = t.file("second", b"infected");
    std::os::unix::fs::symlink(t.0.join("q"), t.0.join("alias")).unwrap();
    let (w, f) = worker(
        pool(&[b"stream: Eicar FOUND"]),
        Options {
            stream: true,
            move_to: Some(t.0.join("alias")),
            ..Options::default()
        },
    );
    let result = w
        .handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
        .await;
    assert!(
        result.is_err(),
        "quarantine must refuse a symlinked destination directory"
    );
    assert!(path.exists());
    assert!(!t.0.join("q/second").exists());
    assert_eq!(responses(&f), vec![Response::Deny]);
}
/// client.c onas_setup_client selects CONT/MULTI/ALLMATCH pathname commands for
/// a local socket without --stream/--fdpass; STREAM and FILDES keep the held
/// event content. The worker must send the literal pathname in those modes.
#[tokio::test]
async fn scan_modes_select_literal_pathname_requests_like_client_c() {
    let t = Temp::new();
    let path = t.file("sample", b"00ff");
    for (options, want) in [
        (Options::default(), Sent::Path),
        (
            Options {
                multiscan: true,
                ..Options::default()
            },
            Sent::Path,
        ),
        (
            Options {
                allmatch: true,
                ..Options::default()
            },
            Sent::Path,
        ),
        (
            Options {
                stream: true,
                ..Options::default()
            },
            Sent::Bytes,
        ),
        (
            Options {
                fdpass: true,
                local_socket: Some(PathBuf::from("/tmp/clamonacc-scan.sock")),
                ..Options::default()
            },
            Sent::Fd,
        ),
    ] {
        let pool = pool(&[b"stream: OK"]);
        let (worker, _) = worker(pool.clone(), options);
        assert_eq!(
            worker
                .scan(&event(&path, libc::FAN_CLOSE_WRITE))
                .await
                .unwrap(),
            ScanResult::Clean
        );
        assert_eq!(*pool.sent.lock().unwrap(), vec![want]);
        if want == Sent::Path {
            assert_eq!(*pool.paths.lock().unwrap(), vec![path.clone()]);
        }
    }
}
/// With --move, --copy or --remove the file acted on must be the file clamd
/// scanned, so clamd is given the held file and never a pathname it would
/// open again: the descriptor over a local socket, else the content.
#[tokio::test]
async fn an_action_never_sends_clamd_a_pathname() {
    let t = Temp::new();
    let path = t.file("sample", b"00ff");
    let socket = Some(PathBuf::from("/tmp/clamonacc-action.sock"));
    for action in ["move", "copy", "remove"] {
        for mode in ["default", "multiscan", "allmatch", "fdpass", "stream"] {
            for local_socket in [socket.clone(), None] {
                let want = if mode == "stream" || local_socket.is_none() {
                    Sent::Bytes
                } else {
                    Sent::Fd
                };
                let options = Options {
                    move_to: (action == "move").then(|| t.0.join("q")),
                    copy_to: (action == "copy").then(|| t.0.join("q")),
                    remove: action == "remove",
                    multiscan: mode == "multiscan",
                    allmatch: mode == "allmatch",
                    fdpass: mode == "fdpass",
                    stream: mode == "stream",
                    local_socket,
                    ..Options::default()
                };
                let pool = pool(&[b"stream: OK"]);
                let (worker, _) = worker(pool.clone(), options);
                worker
                    .scan(&event(&path, libc::FAN_CLOSE_WRITE))
                    .await
                    .unwrap();
                assert_eq!(*pool.sent.lock().unwrap(), vec![want], "{action} {mode}");
            }
        }
    }
}
/// A detection denies every time, under ALLMATCH too. protocol.c counts an
/// ALLMATCH FOUND only for a filename differing from the last one it counted,
/// so the C client allows an infected file's second execution in a row.
#[tokio::test]
async fn allmatch_repeated_path_is_denied_every_time() {
    let t = Temp::new();
    let path = t.file("sample", b"00ff616263");
    let pool = pool(&[b"stream: Fixture FOUND", b"stream: Fixture FOUND"]);
    let (worker, fan) = worker(
        pool.clone(),
        Options {
            allmatch: true,
            ..Options::default()
        },
    );
    let output = RecordedOutput::default();
    let worker = worker.with_output(output.clone());
    worker
        .handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
        .await
        .unwrap();
    worker
        .handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
        .await
        .unwrap();
    assert_eq!(responses(&fan), vec![Response::Deny, Response::Deny]);
    assert_eq!(pool.sent.lock().unwrap().len(), 2);
    assert_eq!(
        output
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.ends_with(b"Fixture FOUND"))
            .count(),
        2,
        "every FOUND record is reported"
    );
}
#[tokio::test]
async fn allmatch_distinct_paths_and_other_modes_stay_denied() {
    let t = Temp::new();
    let first = t.file("first", b"00ff");
    let second = t.file("second", b"00ff");
    let counted = pool(&[b"stream: Eicar FOUND", b"stream: Eicar FOUND"]);
    let (w, fan) = worker(
        counted,
        Options {
            allmatch: true,
            ..Options::default()
        },
    );
    w.handle(job(event(&first, libc::FAN_OPEN_EXEC_PERM)).await)
        .await
        .unwrap();
    w.handle(job(event(&second, libc::FAN_OPEN_EXEC_PERM)).await)
        .await
        .unwrap();
    assert_eq!(
        responses(&fan),
        vec![Response::Deny, Response::Deny],
        "distinct ALLMATCH pathnames are both denied"
    );
    // A repeated CONTSCAN pathname stays denied.
    let pool2 = pool(&[b"stream: Eicar FOUND", b"stream: Eicar FOUND"]);
    let (w, fan) = worker(pool2, Options::default());
    w.handle(job(event(&first, libc::FAN_OPEN_EXEC_PERM)).await)
        .await
        .unwrap();
    w.handle(job(event(&first, libc::FAN_OPEN_EXEC_PERM)).await)
        .await
        .unwrap();
    assert_eq!(
        responses(&fan),
        vec![Response::Deny, Response::Deny],
        "a repeated pathname is denied"
    );
}
/// The C client's `last_filename` is process-static. No such state is kept: a
/// file another worker found infected is denied here as well.
#[tokio::test]
async fn allmatch_detection_is_denied_across_worker_instances() {
    let t = Temp::new();
    let path = t.file("sample", b"00ff");
    let options = Options {
        allmatch: true,
        ..Options::default()
    };
    let (first, _) = worker(pool(&[b"stream: Eicar FOUND"]), options.clone());
    assert_eq!(
        first
            .scan(&event(&path, libc::FAN_OPEN_EXEC_PERM))
            .await
            .unwrap(),
        ScanResult::Infected
    );
    let (second, fan) = worker(pool(&[b"stream: Eicar FOUND"]), options);
    second
        .handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
        .await
        .unwrap();
    assert_eq!(responses(&fan), vec![Response::Deny]);
}

/// A daemon stand-in that answers each scan with the given result, in order.
fn answering(results: Vec<Result<Vec<Reply>, ClamonaccError>>) -> Arc<FakePool> {
    Arc::new(FakePool {
        replies: Mutex::new(results.into()),
        ..FakePool::default()
    })
}

/// The pool's report of an exchange that failed while receiving.
fn transport_failure(diagnostic: ScanReadDiagnostic) -> ClamonaccError {
    ClamonaccError::ScanRead {
        diagnostic,
        source: Box::new(io_error(
            "reading clamd reply",
            io::Error::from_raw_os_error(libc::EIO),
        )),
    }
}

/// The pool's report of records the daemon sent before its exchange failed.
fn failed_after(replies: Vec<Reply>, source: ClamonaccError) -> Result<Vec<Reply>, ClamonaccError> {
    Err(ClamonaccError::ScanReplies {
        replies,
        source: Box::new(source),
    })
}

fn io_failure() -> ClamonaccError {
    io_error(
        "reading clamd reply",
        io::Error::from_raw_os_error(libc::EIO),
    )
}

async fn act(
    pool: Arc<FakePool>,
    options: Options,
    path: &Path,
) -> (Result<(), ClamonaccError>, Vec<Reported>, Vec<Response>) {
    let (worker, fan) = worker(pool, options);
    let output = Levels::default();
    let result = worker
        .with_output(output.clone())
        .handle(job(event(path, libc::FAN_OPEN_EXEC_PERM)).await)
        .await;
    let reported = output.0.lock().unwrap().clone();
    (result, reported, responses(&fan))
}

// communication.c's public receive diagnostics, each on the stream C prints
// it: stdout and the log for a daemon that closed without a word, stderr and
// the log for the rest. None is a daemon ERROR record and none is a reply:
// the scan that got one is retried, as one that got an ERROR record is, and
// after the last attempt the access is answered by OnAccessDenyOnError. A
// complete record that is not a clamd record (Silent) is reported as before
// and not retried.
#[tokio::test]
async fn a_failed_transmission_is_reported_each_attempt_and_then_answered() {
    let t = Temp::new();
    let path = t.file("scan", b"content");
    let mut no_reply = path.as_os_str().as_bytes().to_vec();
    no_reply.extend_from_slice(b": no reply from clamd");
    for (diagnostic, options, expected) in [
        (
            ScanReadDiagnostic::NoReply,
            Options::default(),
            Some((false, no_reply.clone())),
        ),
        (
            ScanReadDiagnostic::Communication,
            Options {
                fdpass: true,
                ..Options::default()
            },
            Some((true, b"ERROR: Communication error".to_vec())),
        ),
        (
            ScanReadDiagnostic::Communication,
            Options {
                fdpass: true,
                stream: true,
                ..Options::default()
            },
            Some((
                true,
                b"ERROR: Communication error, clamd received unknown command".to_vec(),
            )),
        ),
        (
            ScanReadDiagnostic::Communication,
            Options::default(),
            Some((
                true,
                b"ERROR: Communication error, clamd received unknown command".to_vec(),
            )),
        ),
        (
            ScanReadDiagnostic::Rejected,
            Options::default(),
            Some((
                true,
                b"ERROR: Command rejected by clamd (wrong clamd version?)".to_vec(),
            )),
        ),
        (
            ScanReadDiagnostic::Overlong,
            Options::default(),
            Some((true, b"ERROR: Overlong reply from clamd".to_vec())),
        ),
        (ScanReadDiagnostic::Silent, Options::default(), None),
    ] {
        let pool = answering(vec![Err(transport_failure(diagnostic))]);
        let (result, reported, answered) = act(pool.clone(), options, &path).await;
        assert_eq!(
            pool.sent.lock().unwrap().len(),
            1,
            "{diagnostic:?}: OnAccessRetryAttempts is 0, so there is one attempt"
        );
        let expected: Vec<Reported> = expected.into_iter().collect();
        assert_eq!(reported, expected, "{diagnostic:?}");
        {
            // A read that never completed, or a record that is not clamd's, is the scan's failure after its
            // last attempt; the event loop settles it, as it does a daemon
            // ERROR record. OnAccessDenyOnError is off, so the event is
            // allowed.
            assert!(
                matches!(
                    result,
                    Err(ClamonaccError::ScanWorker {
                        attempt: 1,
                        attempts: 1,
                        infected: false,
                        ref source,
                        ..
                    }) if matches!(
                        **source,
                        ClamonaccError::ScanRead { diagnostic: found, .. } if found == diagnostic
                    )
                ),
                "{diagnostic:?}: {result:?}"
            );
        }
        // OnAccessDenyOnError is off in every case here.
        assert_eq!(answered, vec![Response::Allow], "{diagnostic:?}");
    }
    // A request that could not be sent is the scan's failure the same way. It
    // has no public line through the logger: the pool already printed it.
    let pool = answering(vec![Err(ClamonaccError::ScanSend {
        read_reply: false,
        source: Box::new(io_error(
            "writing clamd request",
            io::Error::from_raw_os_error(libc::EPIPE),
        )),
    })]);
    let (result, reported, answered) = act(pool, Options::default(), &path).await;
    assert!(
        matches!(
            result,
            Err(ClamonaccError::ScanWorker {
                infected: false,
                ref source,
                ..
            }) if matches!(&**source, ClamonaccError::ScanSend { read_reply: false, .. })
        ),
        "{result:?}"
    );
    assert_eq!(answered, vec![Response::Allow]);
    assert!(reported.is_empty(), "{reported:?}");

    // Each failed attempt reports its diagnostic once. A retry that is
    // answered ends the ladder there; one that is not makes the last
    // attempt's failure the scan's.
    let line = |text: &Vec<u8>| (false, text.clone());
    let pool = answering(vec![
        Err(transport_failure(ScanReadDiagnostic::NoReply)),
        Err(transport_failure(ScanReadDiagnostic::NoReply)),
        Ok(vec![parse_reply(b"stream: OK").unwrap()]),
    ]);
    let (result, reported, answered) = act(
        pool.clone(),
        Options {
            deny_on_error: true,
            retry_attempts: 2,
            ..Options::default()
        },
        &path,
    )
    .await;
    result.unwrap();
    assert_eq!(pool.sent.lock().unwrap().len(), 3);
    assert_eq!(answered, vec![Response::Allow]);
    assert_eq!(reported, vec![line(&no_reply), line(&no_reply)]);
    let pool = answering(vec![
        Err(transport_failure(ScanReadDiagnostic::NoReply)),
        Err(transport_failure(ScanReadDiagnostic::NoReply)),
    ]);
    let (result, reported, answered) = act(
        pool.clone(),
        Options {
            deny_on_error: true,
            retry_attempts: 1,
            ..Options::default()
        },
        &path,
    )
    .await;
    let error = result.unwrap_err().to_string();
    assert!(error.contains("attempt 2/2"), "{error}");
    assert_eq!(pool.sent.lock().unwrap().len(), 2);
    // OnAccessDenyOnError is on: two unanswered attempts deny the execution.
    assert_eq!(answered, vec![Response::Deny]);
    assert_eq!(reported, vec![line(&no_reply), line(&no_reply)]);
}

// Records the daemon sent before its exchange failed keep their output. A
// finding among them is the scan's verdict, and the execution is denied: the
// count the C client resets is not reset here. Without a finding, and with no
// ERROR record among them, the permission is clean, unless no record came at
// all: a reply that could not be read to its end is then the scan's failure.
// An ERROR record enters the retry ladder, after the one summary C's wrapper
// prints for the first attempt and never again.
#[tokio::test]
async fn records_before_a_failed_exchange_are_reported_and_the_attempt_is_summarised_once() {
    let t = Temp::new();
    let path = t.file("scan", b"content");
    let found = parse_reply(b"stream: Eicar FOUND").unwrap();
    let failed = parse_reply(b"stream: bad ERROR").unwrap();
    let line = |level: bool, text: Vec<u8>| (level, text);
    let record = b"stream: bad ERROR".to_vec();
    let mut internal = b"ClamMisc: Internal issue; Failed to parse reply from daemon: ".to_vec();
    internal.extend_from_slice(path.as_os_str().as_bytes());
    internal.push(b')');
    let mut unexpected = b"ClamMisc: Unexpected issue; Daemon failed to scan: ".to_vec();
    unexpected.extend_from_slice(path.as_os_str().as_bytes());
    let mut no_reply = path.as_os_str().as_bytes().to_vec();
    no_reply.extend_from_slice(b": no reply from clamd");

    // A finding, then an exchange that failed: reported, and the execution
    // denied, at the default OnAccessDenyOnError no.
    let (result, reported, answered) = act(
        answering(vec![failed_after(vec![found.clone()], io_failure())]),
        Options::default(),
        &path,
    )
    .await;
    result.unwrap();
    assert_eq!(answered, vec![Response::Deny]);
    assert_eq!(reported, vec![line(false, b"stream: Eicar FOUND".to_vec())]);

    // No record, and a daemon that closed without a word. With no complete
    // record before it the read never completed, so the scan is failed, not
    // merely reported: the failure is the scan's, and the event loop settles
    // it. OnAccessDenyOnError is off, so the permission is still allowed.
    let (result, reported, answered) = act(
        answering(vec![failed_after(
            Vec::new(),
            transport_failure(ScanReadDiagnostic::NoReply),
        )]),
        Options::default(),
        &path,
    )
    .await;
    assert!(
        matches!(
            result,
            Err(ClamonaccError::ScanWorker {
                infected: false,
                ref source,
                ..
            }) if matches!(
                **source,
                ClamonaccError::ScanRead {
                    diagnostic: ScanReadDiagnostic::NoReply,
                    ..
                }
            )
        ),
        "{result:?}"
    );
    assert_eq!(answered, vec![Response::Allow]);
    assert_eq!(reported, vec![line(false, no_reply)]);

    // An ERROR record whose tail could not be parsed: the parse summary.
    let (result, reported, answered) = act(
        answering(vec![failed_after(vec![failed.clone()], io_failure())]),
        Options::default(),
        &path,
    )
    .await;
    assert!(matches!(
        result.unwrap_err(),
        ClamonaccError::ScanWorker {
            infected: false,
            ..
        }
    ));
    assert_eq!(answered, vec![Response::Allow]);
    assert_eq!(
        reported,
        vec![line(false, record.clone()), line(false, internal.clone())]
    );

    // An ERROR record after a receive failure: the receive diagnostic, then
    // the daemon's summary.
    let (result, reported, answered) = act(
        answering(vec![failed_after(
            vec![failed.clone()],
            transport_failure(ScanReadDiagnostic::Rejected),
        )]),
        Options::default(),
        &path,
    )
    .await;
    assert!(result.is_err());
    assert_eq!(answered, vec![Response::Allow]);
    assert_eq!(
        reported,
        vec![
            line(false, record.clone()),
            line(
                true,
                b"ERROR: Command rejected by clamd (wrong clamd version?)".to_vec()
            ),
            line(false, unexpected),
        ]
    );

    // The second attempt prints its diagnostic, and no second summary.
    let (result, reported, answered) = act(
        answering(vec![
            failed_after(vec![failed.clone()], io_failure()),
            failed_after(vec![failed], transport_failure(ScanReadDiagnostic::Timeout)),
        ]),
        Options {
            retry_attempts: 1,
            ..Options::default()
        },
        &path,
    )
    .await;
    let error = result.unwrap_err().to_string();
    assert!(error.contains("attempt 2/2"), "{error}");
    assert_eq!(answered, vec![Response::Allow]);
    assert_eq!(
        reported,
        vec![
            line(false, record.clone()),
            line(false, internal),
            line(false, record),
            line(
                true,
                b"ERROR: ClamCom: TIMEOUT while waiting on socket (recv)".to_vec()
            ),
        ]
    );
}

// protocol.c resets dsresult's -1 to zero: a pathname exchange whose records
// were all ignored leaves the permission clean. When ERROR records set the
// count, every one of them is kept in the failure, after the summary the C
// wrapper prints once.
#[tokio::test]
async fn an_exchange_without_records_is_clean_and_every_error_record_is_kept() {
    use std::error::Error;
    let t = Temp::new();
    let path = t.file("scan", b"content");
    let (result, reported, answered) =
        act(answering(vec![Ok(Vec::new())]), Options::default(), &path).await;
    result.unwrap();
    assert!(reported.is_empty(), "{reported:?}");
    assert_eq!(answered, vec![Response::Allow]);
    let mut summary = b"ClamMisc: Unexpected issue; Daemon failed to scan: ".to_vec();
    summary.extend_from_slice(path.as_os_str().as_bytes());

    let (result, reported, answered) = act(
        answering(vec![Ok(vec![
            parse_reply(b"stream: first ERROR").unwrap(),
            parse_reply(b"stream: second ERROR").unwrap(),
        ])]),
        Options::default(),
        &path,
    )
    .await;
    let error = result.unwrap_err();
    assert_eq!(answered, vec![Response::Allow]);
    assert_eq!(
        reported,
        vec![
            (false, b"stream: first ERROR".to_vec()),
            (false, b"stream: second ERROR".to_vec()),
            (false, summary),
        ]
    );
    // The worker's failure keeps the daemon's records as its cause.
    let source = error.source().unwrap();
    let cause = source.downcast_ref::<Box<ClamonaccError>>().unwrap();
    let ClamonaccError::ClamdReply { bytes, .. } = cause.as_ref() else {
        panic!("{cause:?}")
    };
    assert_eq!(
        *bytes,
        b"stream: first ERROR\0stream: second ERROR".to_vec()
    );
}

// dsresult logs a file the daemon could not stat only at debug level, in the
// path modes that render its whole record and in the modes that do not.
#[tokio::test]
async fn a_daemon_stat_failure_is_reported_in_neither_mode() {
    let t = Temp::new();
    let path = t.file("scan", b"content");
    for stream in [false, true] {
        let pool = answering(
            [
                b"stream: No such file or directory. ERROR".as_slice(),
                b"stream: Can't open file or directory ERROR",
            ]
            .into_iter()
            .map(|reply| Ok(vec![parse_reply(reply).unwrap()]))
            .collect(),
        );
        let (result, reported, answered) = act(
            pool,
            Options {
                stream,
                retry_attempts: 1,
                ..Options::default()
            },
            &path,
        )
        .await;
        let error = result.unwrap_err().to_string();
        assert!(error.contains("attempt 2/2"), "stream={stream}: {error}");
        assert!(reported.is_empty(), "stream={stream}: {reported:?}");
        assert_eq!(answered, vec![Response::Allow]);
    }
}

// In the stream and filDES modes dsresult prints the event's path and, from
// the record, what follows its last colon: a final colon not followed by a
// space is cut off, and the parenthesised suffix before it with it. The
// path modes apply the same cut to the daemon's record instead
// (test_pathname_modes...).
#[tokio::test]
async fn a_streamed_finding_drops_the_suffix_of_its_signature_like_dsresult() {
    let t = Temp::new();
    let path = t.file("scan", b"content");
    for (signature, rendered) in [
        (&b"Sig(2):1"[..], &b"Sig"[..]),
        (&b"Family(0123:4567)"[..], &b"Family"[..]),
        // The last colon of the record is the one after "Family".
        (&b"Family: Variant"[..], &b"Variant"[..]),
    ] {
        let mut reply = b"stream: ".to_vec();
        reply.extend_from_slice(signature);
        reply.extend_from_slice(b" FOUND");
        let (worker, _) = worker(
            pool(&[&reply]),
            Options {
                stream: true,
                ..Options::default()
            },
        );
        let output = RecordedOutput::default();
        assert_eq!(
            worker
                .with_output(output.clone())
                .scan(&event(&path, libc::FAN_CLOSE_WRITE))
                .await
                .unwrap(),
            ScanResult::Infected
        );
        let mut expected = path.as_os_str().as_bytes().to_vec();
        expected.extend_from_slice(b": ");
        expected.extend_from_slice(rendered);
        expected.extend_from_slice(b" FOUND");
        assert_eq!(*output.0.lock().unwrap(), vec![expected], "{signature:?}");
    }
}

// The INSTREAM gate: the payload is bounded by the stat size, and a file that
// got shorter in between is a loud failure, never a truncated scan.
#[tokio::test]
async fn a_streamed_file_shorter_than_its_stat_size_is_not_sent() {
    let t = Temp::new();
    let path = t.file("shrunk", b"12345");
    let pool = pool(&[]);
    let (worker, _) = worker(
        pool.clone(),
        Options {
            stream: true,
            ..Options::default()
        },
    );
    let fd: OwnedFd = File::open(&path).unwrap().into();
    let error = worker.scan_attempts(&fd, &path, 6).await.unwrap_err();
    assert!(
        error.to_string().contains("shrank during INSTREAM"),
        "{error}"
    );
    let ClamonaccError::ScanWorker { source, .. } = error else {
        panic!("{error}")
    };
    assert!(matches!(
        *source,
        ClamonaccError::Io { ref source, .. } if source.kind() == io::ErrorKind::UnexpectedEof
    ));
    assert!(pool.sent.lock().unwrap().is_empty(), "{:?}", pool.sent);
    // At its real size it is sent, whole.
    worker.scan_attempts(&fd, &path, 5).await.unwrap();
    assert_eq!(*pool.bytes.lock().unwrap(), vec![b"12345".to_vec()]);
}

// The file acted on is the one that was scanned, whatever name the reply
// carries: another file's, one that is gone, or a bare name. The finding is
// reported under the event's path.
#[tokio::test]
async fn an_action_takes_the_scanned_file_whatever_the_daemon_names() {
    let t = Temp::new();
    let event_path = t.file("event", b"threat");
    let named = t.file("named", b"keep");
    let quarantine = t.0.join("q");
    let says = |name: &Path| {
        let mut reply = name.as_os_str().as_bytes().to_vec();
        reply.extend_from_slice(b": Eicar FOUND");
        reply
    };
    let kept = quarantine.join("event");
    for name in [
        event_path.clone(),
        named.clone(),
        t.0.join("gone"),
        PathBuf::from("basename"),
    ] {
        for action in ["move", "copy", "remove"] {
            fs::write(&event_path, b"threat").unwrap();
            let _ = fs::remove_dir_all(&quarantine);
            fs::create_dir(&quarantine).unwrap();
            let options = Options {
                move_to: (action == "move").then(|| quarantine.clone()),
                copy_to: (action == "copy").then(|| quarantine.clone()),
                remove: action == "remove",
                local_socket: Some(PathBuf::from("/tmp/clamonacc-action.sock")),
                ..Options::default()
            };
            let (result, reported, answered) =
                act(pool(&[&says(&name)]), options, &event_path).await;
            result.unwrap();
            assert_eq!(answered, vec![Response::Deny]);
            let done = match action {
                "remove" => {
                    let mut line = event_path.as_os_str().as_bytes().to_vec();
                    line.extend_from_slice(b": Removed.");
                    line
                }
                verb => kept_line(&event_path, verb, &kept),
            };
            assert_eq!(
                reported,
                vec![(false, says(&event_path)), (false, done)],
                "{action} {name:?}"
            );
            assert_eq!(event_path.exists(), action == "copy");
            assert_eq!(kept.exists(), action != "remove");
            assert_eq!(fs::read(&named).unwrap(), b"keep");
        }
    }
}

// A detection whose action failed is still a detection: the catch-up's
// failure says so, and a directory event is a notification, never answered.
#[tokio::test]
async fn a_failed_action_during_a_catch_up_keeps_the_detection_in_its_failure() {
    let t = Temp::new();
    t.file("infected", b"threat");
    let (worker, fan) = worker(
        pool(&[b"stream: Eicar FOUND"]),
        Options {
            stream: true,
            move_to: Some(t.0.join("missing")),
            ..Options::default()
        },
    );
    let error = worker
        .handle(job(event(&t.0, libc::FAN_CREATE | libc::FAN_ONDIR)).await)
        .await
        .unwrap_err();
    assert!(
        matches!(error, ClamonaccError::ScanWorker { infected: true, .. }),
        "{error}"
    );
    assert!(
        error.to_string().contains("open quarantine destination"),
        "{error}"
    );
    assert!(responses(&fan).is_empty());
}

// Refusals no event reaches through the worker: a root path, which has no
// parent; a path ending in `..`, which has no basename; and one that would
// climb out of the scanned directory. A bare name is none of these: its
// parent is the working directory, as in C.
#[test]
fn quarantine_refuses_a_path_it_cannot_anchor() {
    let t = Temp::new();
    let path = t.file("infected", b"threat");
    let fd: OwnedFd = File::open(&path).unwrap().into();
    for (path, refused) in [
        (Path::new("/"), "quarantine parent \"/\""),
        (Path::new("/srv/.."), "quarantine basename \"/srv/..\""),
        (Path::new(""), "quarantine parent \"\""),
    ] {
        let error = quarantine(fd.try_clone().unwrap(), path, Action::Remove).unwrap_err();
        assert!(error.to_string().contains(refused), "{error}");
        assert!(matches!(
            error,
            ClamonaccError::Io { ref source, .. }
                if source.raw_os_error() == Some(libc::EINVAL)
        ));
    }
    // A parent with `..` in it is not walked: every step must be a directory
    // opened without following a symlink.
    let climbing = t.0.join("..").join("infected");
    let error = quarantine(fd.try_clone().unwrap(), &climbing, Action::Remove).unwrap_err();
    let named = format!("open quarantine parent {:?}", t.0.join(".."));
    assert!(error.to_string().contains(&named), "{error}");
    assert!(matches!(
        error,
        ClamonaccError::Io { ref source, .. } if source.kind() == io::ErrorKind::InvalidInput
    ));
    assert_eq!(fs::read(&path).unwrap(), b"threat");
}

// A scan clamd never answered, or whose reply could not be read, is an error
// like a daemon ERROR record: the execution is denied when OnAccessDenyOnError
// is on, and allowed otherwise. The C client does the same since its scan
// retry was given an error count of its own.
#[tokio::test]
async fn transport_failures_follow_on_access_deny_on_error() {
    let t = Temp::new();
    let path = t.file("data", b"clean");
    for diagnostic in [
        ScanReadDiagnostic::NoReply,
        ScanReadDiagnostic::Timeout,
        ScanReadDiagnostic::Communication,
        ScanReadDiagnostic::Overlong,
    ] {
        for deny_on_error in [false, true] {
            let (result, reported, answered) = act(
                answering(vec![Err(transport_failure(diagnostic))]),
                Options {
                    deny_on_error,
                    ..Options::default()
                },
                &path,
            )
            .await;
            assert_eq!(
                answered,
                vec![if deny_on_error {
                    Response::Deny
                } else {
                    Response::Allow
                }],
                "{deny_on_error} {diagnostic:?}: {result:?}"
            );
            assert!(scan_exchange_failed(&result.unwrap_err()), "{diagnostic:?}");
            // The failure is still reported, whichever way it is answered.
            assert!(!reported.is_empty(), "{deny_on_error} {diagnostic:?}");
        }
    }
    // A scan that could not be sent at all.
    for deny_on_error in [false, true] {
        let (result, _, answered) = act(
            answering(vec![Err(ClamonaccError::ScanSend {
                read_reply: false,
                source: Box::new(io_error(
                    "connect/send clamd",
                    io::Error::from_raw_os_error(libc::ECONNREFUSED),
                )),
            })]),
            Options {
                deny_on_error,
                ..Options::default()
            },
            &path,
        )
        .await;
        assert_eq!(
            answered,
            vec![if deny_on_error {
                Response::Deny
            } else {
                Response::Allow
            }],
            "{deny_on_error}: {result:?}"
        );
    }
}

// A complete record that is not a clamd reply is reported as the C client
// reports it, and answered by OnAccessDenyOnError like any other failed scan.
#[tokio::test]
async fn a_reply_that_is_not_a_clamd_record_is_reported_and_not_retried() {
    let t = Temp::new();
    let path = t.file("data", b"clean");
    for deny_on_error in [false, true] {
        let daemon = answering(vec![Err(transport_failure(ScanReadDiagnostic::Silent))]);
        let (result, _, answered) = act(
            daemon.clone(),
            Options {
                deny_on_error,
                ..Options::default()
            },
            &path,
        )
        .await;
        let expected = if deny_on_error {
            Response::Deny
        } else {
            Response::Allow
        };
        assert_eq!(answered, vec![expected], "{deny_on_error}: {result:?}");
        assert_eq!(daemon.sent.lock().unwrap().len(), 1, "it is not retried");
        assert!(
            matches!(
                result,
                Err(ClamonaccError::ScanWorker { ref source, .. })
                    if matches!(&**source, ClamonaccError::ScanRead { .. })
            ),
            "{deny_on_error}: {result:?}"
        );
    }
}

#[tokio::test]
async fn broad_content_subscription_scans_only_admitted_paths_and_answers_every_permission() {
    let t = Temp::new();
    let root = t.0.join("watch");
    fs::create_dir(&root).unwrap();
    fs::create_dir(root.join("sub")).unwrap();
    fs::create_dir(root.join("exclude")).unwrap();
    fs::create_dir(root.join("tmp")).unwrap();
    let outside = t.file("outside", b"clean");
    let normal = t.file("watch/sub/data", b"clean");
    let excluded = t.file("watch/exclude/data", b"clean");
    let temporary = t.file("watch/tmp/data", b"clean");
    let daemon = pool(&[b"stream: OK"]);
    let (worker, fan) = worker(
        daemon.clone(),
        Options {
            stream: true,
            deny_on_error: true,
            exclude_paths: vec!["/exclude$".into()],
            temporary_directory: Some(root.join("tmp")),
            ..Options::default()
        },
    );
    let worker = worker.with_watch_roots(vec![root]);
    for path in [&outside, &excluded, &temporary, &normal] {
        worker
            .handle(job(event(path, libc::FAN_OPEN_EXEC_PERM)).await)
            .await
            .unwrap();
    }
    assert_eq!(responses(&fan), vec![Response::Allow; 4]);
    assert_eq!(daemon.sent.lock().unwrap().len(), 1);
}

/// A directory whose path is about `length` bytes long, made one level at a
/// time through descriptors, since no call takes a path longer than PATH_MAX.
fn deep_directory(base: &Path, length: usize) -> File {
    let mut directory = File::open(base).unwrap();
    let mut path = base.as_os_str().len();
    while path < length {
        let name = "d".repeat((length - path).clamp(2, 201) - 1);
        path += name.len() + 1;
        let next = proc_fd(&directory).join(name);
        fs::create_dir(&next).unwrap();
        directory = File::open(next).unwrap();
    }
    directory
}
// Whoever can write a watched tree can nest a file deeper than any path can
// name. Its scan fails; it must be that file's failure, not the scanner's.
#[tokio::test]
async fn a_file_whose_path_is_too_long_to_name_is_one_scans_failure() {
    let t = Temp::new();
    let deep = deep_directory(&t.0, 4060);
    let path = proc_fd(&deep).join("f".repeat(200));
    fs::write(&path, b"data").unwrap();
    for (deny_on_error, expected) in [(false, Response::Allow), (true, Response::Deny)] {
        let (w, f) = worker(
            pool(&[b"stream: OK"]),
            Options {
                deny_on_error,
                ..Options::default()
            },
        );
        let w = w.with_watch_roots(vec![t.0.clone()]);
        let e = event(&path, libc::FAN_OPEN_EXEC_PERM);
        assert!(
            w.in_scope(&e).unwrap(),
            "an unnameable file is not waved through"
        );
        let error = w.handle(job(e).await).await.unwrap_err();
        assert!(one_scan_failed(&error), "{error}");
        assert_eq!(responses(&f), vec![expected]);
    }
}
// Output that cannot be written changes neither what is done with a detected
// file nor the answer to one clamd never spoke about.
#[tokio::test]
async fn output_that_cannot_be_written_changes_no_action_and_no_answer() {
    let t = Temp::new();
    let copies = t.0.join("copies");
    fs::create_dir(&copies).unwrap();
    let path = t.file("infected", b"data");
    let (w, f) = worker(
        pool(&[b"stream: Eicar FOUND"]),
        Options {
            stream: true,
            copy_to: Some(copies.clone()),
            ..Options::default()
        },
    );
    let _ = w
        .with_output(FailingOutput)
        .handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
        .await;
    assert_eq!(responses(&f), vec![Response::Deny]);
    assert!(copies.join("infected").exists(), "the file is quarantined");

    let (w, f) = worker(
        answering(vec![Err(transport_failure(ScanReadDiagnostic::NoReply))]),
        Options {
            deny_on_error: true,
            ..Options::default()
        },
    );
    let error = w
        .with_output(FailingOutput)
        .handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
        .await
        .unwrap_err();
    assert!(scan_exchange_failed(&error), "{error}");
    assert_eq!(responses(&f), vec![Response::Deny]);
}
// As the C client does: a copy that failed leaves nothing behind, or each
// access to the file would add another partial one.
#[test]
fn a_failed_quarantine_copy_leaves_no_partial_file() {
    let t = Temp::new();
    let dir = t.0.join("q");
    fs::create_dir(&dir).unwrap();
    let path = t.file("infected", b"data");
    let fd: OwnedFd = File::open(&path).unwrap().into();
    // Reading a directory fails, so the copy does once its file exists.
    let unreadable = File::open(&t.0).unwrap();
    let parent = File::open(&dir).unwrap();
    let name = OsStr::new("infected");
    keep_under(&parent, &dir, &fd, name, &path, &unreadable, false).unwrap_err();
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
}

// The logger writes the log even when stdout is gone, so one line that could
// not be shown must not keep the reply's other findings from being tried.
#[tokio::test]
async fn every_finding_of_a_reply_is_reported_even_if_one_line_fails() {
    #[derive(Clone, Default)]
    struct Broken(Arc<Mutex<Vec<Vec<u8>>>>);
    impl ScanOutput for Broken {
        fn write(&self, line: &[u8]) -> Result<(), ClamonaccError> {
            self.0.lock().unwrap().push(line.to_vec());
            FailingOutput.write(line)
        }
    }
    let t = Temp::new();
    let path = t.file("infected", b"data");
    let replies = [b"stream: First FOUND".as_slice(), b"stream: Second FOUND"];
    let (w, f) = worker(
        answering(vec![Ok(replies
            .iter()
            .map(|r| parse_reply(r).unwrap())
            .collect())]),
        Options::default(),
    );
    let output = Broken::default();
    let _ = w
        .with_output(output.clone())
        .handle(job(event(&path, libc::FAN_OPEN_EXEC_PERM)).await)
        .await;
    assert_eq!(responses(&f), vec![Response::Deny]);
    let lines = output.0.lock().unwrap();
    assert_eq!(lines.len(), 2, "{lines:?}");
}
