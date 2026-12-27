use super::*;
use crate::fanotify::{
    decoder::{self, Info},
    resolve::Mount,
};
use crate::test_support::fake_fanotify;
use fake_fanotify::{Call, FakeFanotify};
use std::{
    fs::{self, File},
    os::fd::{BorrowedFd, OwnedFd},
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        Self::new_in(&std::env::temp_dir())
    }
    fn new_in(base: &Path) -> Self {
        // A killed run can leave its directory behind, and process numbers are
        // reused: take the next name when one exists.
        let p = loop {
            let p = base.join(format!(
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
    fn dir(&self, name: &str) -> PathBuf {
        let p = self.0.join(name);
        fs::create_dir_all(&p).unwrap();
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
struct Resolver(PathBuf);
impl HandleResolver for Resolver {
    fn open_by_handle(&self, _: u64, _: &[u8]) -> Result<OwnedFd, ClamonaccError> {
        Ok(File::open(&self.0).unwrap().into())
    }
    fn mount_root(&self, _: u64) -> Result<PathBuf, ClamonaccError> {
        Ok(self.0.clone())
    }
}
fn config(capacity: usize) -> DddConfig {
    DddConfig {
        capacity,
        excludes: ExcludePatterns::compile(&[]).unwrap(),
        tmpdir: None,
        exclude_roots: vec![],
        disabled: false,
        mount_mode: false,
        prevention: true,
        mounts: vec![Mount {
            fsid: [17, -9],
            mnt_id: 1,
        }],
        output: None,
        verbose: false,
    }
}
type Task = DddTask<FakeFanotify, Resolver>;
async fn start(
    t: &Temp,
    c: DddConfig,
) -> (
    Task,
    Arc<FakeFanotify>,
    tokio::task::JoinHandle<Result<(), ClamonaccError>>,
) {
    let fan = Arc::new(FakeFanotify::default());
    let group = Arc::new(fan.init(crate::fanotify::GroupKind::Content).unwrap());
    let directory = Arc::new(fan.init(crate::fanotify::GroupKind::Directory).unwrap());
    let (task, runner) = Task::new(
        fan.clone(),
        group,
        directory,
        Arc::new(Resolver(t.0.clone())),
        c,
    );
    (task, fan, tokio::spawn(runner.run()))
}
async fn finish<F: Fanotify + 'static, R: HandleResolver + 'static>(
    task: DddTask<F, R>,
    join: tokio::task::JoinHandle<Result<(), ClamonaccError>>,
) {
    task.shutdown().await.unwrap();
    join.await.unwrap().unwrap();
}
fn marks(f: &FakeFanotify, flag: u32) -> Vec<PathBuf> {
    f.calls
        .lock()
        .unwrap()
        .iter()
        .filter_map(|c| match c {
            Call::Mark {
                kind: crate::fanotify::GroupKind::Content,
                flags,
                path,
                ..
            } if flags & flag != 0 => Some(path.clone()),
            _ => None,
        })
        .collect()
}
/// A filesystem that cannot give file handles (name_to_handle_at EOPNOTSUPP,
/// as on overlayfs and most network filesystems). The default trait impl
/// cannot fail, so this resolver injects the errno for one named directory.
struct NoHandleResolver {
    root: PathBuf,
    broken: PathBuf,
}
impl HandleResolver for NoHandleResolver {
    fn open_by_handle(&self, _: u64, _: &[u8]) -> Result<OwnedFd, ClamonaccError> {
        Ok(File::open(&self.root).unwrap().into())
    }
    fn mount_root(&self, _: u64) -> Result<PathBuf, ClamonaccError> {
        Ok(self.root.clone())
    }
    fn retain_directory(&self, fd: BorrowedFd<'_>) -> Result<DirectoryAnchor, ClamonaccError> {
        let path = std::fs::read_link(format!(
            "/proc/self/fd/{}",
            std::os::fd::AsRawFd::as_raw_fd(&fd)
        ))
        .unwrap();
        if path == self.broken {
            return Err(ClamonaccError::Io {
                context: "retaining DDD directory file handle".into(),
                source: std::io::Error::from_raw_os_error(libc::EOPNOTSUPP),
            });
        }
        fd.try_clone_to_owned()
            .map(DirectoryAnchor::Descriptor)
            .map_err(|source| ClamonaccError::Io {
                context: "retaining injected directory identity".into(),
                source,
            })
    }
}

/// One directory whose filesystem cannot give file handles no longer ends the
/// sweep: it is reported and left unwatched, and the rest is watched. The
/// error still names its directory, so the user-facing diagnostic can say
/// which path to watch by mount instead.
#[tokio::test]
async fn a_directory_without_file_handle_support_is_reported_and_the_sweep_goes_on() {
    let t = Temp::new();
    let ok = t.dir("ok");
    let plain = t.dir("plain");
    let fan = Arc::new(FakeFanotify::default());
    let group = Arc::new(fan.init(crate::fanotify::GroupKind::Content).unwrap());
    let directory = Arc::new(fan.init(crate::fanotify::GroupKind::Directory).unwrap());
    let resolver = Arc::new(NoHandleResolver {
        root: t.0.clone(),
        broken: ok.clone(),
    });
    let recorder = Arc::new(Recorder::default());
    let (task, runner) = DddTask::new(
        fan.clone(),
        group,
        directory,
        resolver,
        DddConfig {
            output: Some(recorder.clone()),
            verbose: false,
            ..config(16)
        },
    );
    let joined = tokio::spawn(runner.run());
    task.initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap();
    // plain and the root are marked; ok is not, and its loss is a warning.
    let mut actual = marks(&fan, libc::FAN_MARK_ADD);
    actual.sort();
    let mut expected = vec![t.0.clone(), plain.clone()];
    expected.sort();
    assert_eq!(actual, expected);
    let lines = recorder.lines();
    assert!(
        lines.iter().any(|l| {
            l == format!(
                "WARNING: Clamonacc: skipped watching '{}': retaining its file handle: Operation not supported",
                ok.display()
            ).as_bytes()
        }),
        "no warning names the unhandleable directory: {lines:?}"
    );
    task.shutdown().await.unwrap();
    joined.await.unwrap().unwrap();
}

#[tokio::test]
async fn sweep_marks_directories_once_and_never_symlinks_or_files() {
    let t = Temp::new();
    let a = t.dir("a/b");
    fs::write(t.0.join("file"), b"x").unwrap();
    std::os::unix::fs::symlink(&a, t.0.join("link")).unwrap();
    let (task, f, j) = start(&t, config(3)).await;
    task.initial_sweep(&[t.0.clone(), t.0.join("a")])
        .await
        .unwrap();
    task.initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap();
    let mut actual = marks(&f, libc::FAN_MARK_ADD);
    actual.sort();
    let mut expected = vec![t.0.clone(), t.0.join("a"), a];
    expected.sort();
    assert_eq!(actual, expected);
    finish(task, j).await;
}
#[tokio::test]
async fn exclusions_prune_before_any_marks_including_overlapping_roots() {
    let t = Temp::new();
    let skip = t.dir("skip/deep");
    let tmp = t.dir("tmp/deep");
    let list = t.dir("list/deep");
    let ok = t.dir("ok");
    let mut c = config(2);
    c.excludes = ExcludePatterns::compile(&["/skip$".into()]).unwrap();
    c.tmpdir = Some(t.0.join("tmp"));
    c.exclude_roots = vec![t.0.join("list")];
    let (task, f, j) = start(&t, c).await;
    task.initial_sweep(&[t.0.clone(), skip.clone(), tmp, list])
        .await
        .unwrap();
    assert_eq!(marks(&f, libc::FAN_MARK_ADD), vec![t.0.clone(), ok]);
    assert_eq!(
        task.apply_event(DddEvent::Create, &skip).await.unwrap(),
        Outcome::Excluded
    );
    finish(task, j).await;
}
#[tokio::test]
async fn nested_create_recovers_missing_parent_and_duplicate_is_idempotent() {
    let t = Temp::new();
    let (task, f, j) = start(&t, config(4)).await;
    task.initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap();
    let leaf = t.dir("new/deep");
    task.apply_event(DddEvent::Create, &leaf).await.unwrap();
    task.apply_event(DddEvent::Create, &leaf).await.unwrap();
    assert_eq!(
        marks(&f, libc::FAN_MARK_ADD),
        vec![t.0.clone(), t.0.join("new"), leaf]
    );
    finish(task, j).await;
}
#[tokio::test]
async fn delete_and_move_unmark_child_first_and_destination_reinserted() {
    let t = Temp::new();
    let child = t.dir("a/b");
    let (task, f, j) = start(&t, config(5)).await;
    task.initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap();
    let dest = t.0.join("dest");
    fs::rename(t.0.join("a"), &dest).unwrap();
    assert_eq!(
        task.apply_event(DddEvent::MovedFrom, &t.0.join("a"))
            .await
            .unwrap(),
        Outcome::Applied(vec![child, t.0.join("a")])
    );
    task.apply_event(DddEvent::MovedTo, &dest).await.unwrap();
    let removed = task.apply_event(DddEvent::Delete, &dest).await.unwrap();
    assert_eq!(
        removed,
        Outcome::Applied(vec![dest.join("b"), dest.clone()])
    );
    assert_eq!(marks(&f, libc::FAN_MARK_REMOVE).len(), 4);
    finish(task, j).await;
}
#[tokio::test]
async fn fixed_capacity_rejects_create_before_mark_and_reuses_deleted_slots() {
    let t = Temp::new();
    let a = t.dir("a");
    let (task, f, j) = start(&t, config(2)).await;
    task.initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap();
    let b = t.dir("b");
    let err = task
        .apply_event(DddEvent::Create, &b)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("capacity"), "{err}");
    assert_eq!(marks(&f, libc::FAN_MARK_ADD).len(), 2);
    task.apply_event(DddEvent::Delete, &a).await.unwrap();
    task.apply_event(DddEvent::Create, &b).await.unwrap();
    assert_eq!(marks(&f, libc::FAN_MARK_ADD).last(), Some(&b));
    finish(task, j).await;
}
#[tokio::test]
async fn disabled_and_mount_modes_have_explicit_outcomes() {
    let t = Temp::new();
    let child = t.dir("child/deep");
    let mut c = config(1);
    c.disabled = true;
    let (task, f, j) = start(&t, c).await;
    task.initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap();
    assert_eq!(
        task.apply_event(DddEvent::Create, &child).await.unwrap(),
        Outcome::Disabled
    );
    assert!(marks(&f, libc::FAN_MARK_ADD).is_empty());
    finish(task, j).await;
    let mut c = config(1);
    c.mount_mode = true;
    c.prevention = false;
    let (task, f, j) = start(&t, c).await;
    task.initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap();
    assert_eq!(
        task.apply_event(DddEvent::Create, &child).await.unwrap(),
        Outcome::OutsideWatch
    );
    task.initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap();
    assert_eq!(marks(&f, libc::FAN_MARK_ADD), vec![t.0.clone()]);
    assert_eq!(
        group_marks(&f),
        vec![(
            crate::fanotify::GroupKind::Content,
            libc::FAN_MARK_ADD | libc::FAN_MARK_MOUNT
        )]
    );
    assert!(f
        .calls
        .lock()
        .unwrap()
        .iter()
        .any(|c| matches!(c,Call::Mark{flags,..} if flags & libc::FAN_MARK_MOUNT!=0)));
    finish(task, j).await;
}
#[tokio::test]
async fn vanished_mark_and_unmark_report_context_and_still_attempt_siblings() {
    let t = Temp::new();
    let a = t.dir("a/b");
    let (task, f, j) = start(&t, config(5)).await;
    task.initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap();
    f.faults
        .lock()
        .unwrap()
        .push_back(("fanotify_mark", libc::ENOENT));
    let outcome = task
        .apply_event(DddEvent::Delete, &t.0.join("a"))
        .await
        .unwrap();
    assert_eq!(
        outcome,
        Outcome::Vanished {
            path: a,
            errno: libc::ENOENT
        }
    );
    assert_eq!(marks(&f, libc::FAN_MARK_REMOVE).len(), 2);
    let new = t.dir("new");
    f.faults
        .lock()
        .unwrap()
        .push_back(("fanotify_mark", libc::ENOTEMPTY));
    assert_eq!(
        task.apply_event(DddEvent::Create, &new).await.unwrap(),
        Outcome::Vanished {
            path: new,
            errno: libc::ENOTEMPTY
        }
    );
    finish(task, j).await;
}
#[tokio::test]
async fn failed_unmark_is_loud_retryable_and_does_not_skip_remaining_marks() {
    let t = Temp::new();
    t.dir("a/b");
    let (task, f, j) = start(&t, config(3)).await;
    task.initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap();
    f.faults
        .lock()
        .unwrap()
        .push_back(("fanotify_mark", libc::EACCES));
    let error = task
        .apply_event(DddEvent::Delete, &t.0.join("a"))
        .await
        .unwrap_err();
    assert!(
        matches!(error,ClamonaccError::Syscall{source,..} if source.raw_os_error()==Some(libc::EACCES))
    );
    assert_eq!(marks(&f, libc::FAN_MARK_REMOVE).len(), 2);
    task.apply_event(DddEvent::Delete, &t.0.join("a"))
        .await
        .unwrap();
    assert_eq!(marks(&f, libc::FAN_MARK_REMOVE).len(), 3);
    finish(task, j).await;
}
#[tokio::test]
async fn dfid_sink_routes_raw_names_and_drains_before_shutdown() {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};
    let t = Temp::new();
    let (task, f, j) = start(&t, config(2)).await;
    task.initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap();
    let name = OsString::from_vec(b"raw\xff".to_vec());
    let child = t.0.join(&name);
    fs::create_dir(&child).unwrap();
    let bytes = fake_fanotify::event(
        libc::FAN_CREATE | libc::FAN_ONDIR,
        -1,
        &[fake_fanotify::dfid(2, Some(b"raw\xff"))],
    );
    DddSink::directory_event(&task, &decoder::decode(&bytes).unwrap().remove(0))
        .await
        .unwrap();
    task.shutdown().await.unwrap();
    j.await.unwrap().unwrap();
    assert_eq!(marks(&f, libc::FAN_MARK_ADD), vec![t.0.clone(), child]);
}
#[tokio::test]
async fn malformed_directory_event_fails_runner_loudly() {
    let t = Temp::new();
    let (task, _, j) = start(&t, config(2)).await;
    task.initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap();
    DddSink::directory_event(
        &task,
        &DecodedEvent {
            mask: libc::FAN_CREATE | libc::FAN_ONDIR,
            fd: -1,
            pid: 1,
            info: vec![Info::Unknown {
                kind: 99,
                bytes: vec![],
            }],
        },
    )
    .await
    .unwrap();
    let err = j.await.unwrap().unwrap_err().to_string();
    assert!(err.contains("DFID_NAME"), "{err}");
    assert!(task.apply_event(DddEvent::Create, &t.0).await.is_err());
}

#[test]
fn no_grow_capacity_is_presized_and_stable_through_create_remove() {
    let t = Temp::new();
    t.dir("a");
    let fan = Arc::new(FakeFanotify::default());
    let group = Arc::new(fan.init(crate::fanotify::GroupKind::Content).unwrap());
    let directory = Arc::new(fan.init(crate::fanotify::GroupKind::Directory).unwrap());
    let (_task, mut runner) = Task::new(
        fan,
        group,
        directory,
        Arc::new(Resolver(t.0.clone())),
        config(3),
    );
    runner.state.sweep(std::slice::from_ref(&t.0)).unwrap();
    let allocated = runner.state.tree.map.capacity();
    assert_eq!(runner.state.tree.limit, 3);
    let b = t.dir("b");
    runner.state.apply(DddEvent::Create, &b).unwrap();
    assert_eq!(runner.state.tree.map.capacity(), allocated);
    runner.state.apply(DddEvent::Delete, &b).unwrap();
    assert_eq!(runner.state.tree.map.capacity(), allocated);
}
#[tokio::test]
async fn initial_mark_disappearance_is_not_reported_as_success() {
    let t = Temp::new();
    let (task, f, j) = start(&t, config(1)).await;
    f.faults
        .lock()
        .unwrap()
        .push_back(("fanotify_mark", libc::ENOENT));
    let err = task
        .initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("Vanished") && err.contains(&format!("{:?}", t.0)),
        "{err}"
    );
    finish(task, j).await;
}
#[tokio::test]
async fn a_full_command_channel_waits_for_the_runner_and_a_closed_runner_is_detected() {
    use std::future::{poll_fn, Future};
    let t = Temp::new();
    let f = Arc::new(FakeFanotify::default());
    let group = Arc::new(f.init(crate::fanotify::GroupKind::Content).unwrap());
    let directory = Arc::new(f.init(crate::fanotify::GroupKind::Directory).unwrap());
    let (task, runner) = Task::new(
        f,
        group,
        directory,
        Arc::new(Resolver(t.0.clone())),
        config(1),
    );
    let bytes = fake_fanotify::event(
        libc::FAN_CREATE | libc::FAN_ONDIR,
        -1,
        &[fake_fanotify::dfid(2, Some(b"child"))],
    );
    let event = decoder::decode(&bytes).unwrap().remove(0);
    // With no runner draining it, the channel holds exactly its capacity.
    for _ in 0..128 {
        DddSink::directory_event(&task, &event).await.unwrap();
    }
    // The next event waits for capacity. A full channel used to end the
    // scanner; a directory event must never be dropped, so it waits instead.
    let mut overflow = Box::pin(DddSink::directory_event(&task, &event));
    let pending = poll_fn(|cx| std::task::Poll::Ready(overflow.as_mut().poll(cx))).await;
    assert!(
        pending.is_pending(),
        "a full channel must wait for the runner"
    );
    // Once the runner takes a command the event is admitted.
    let joined = tokio::spawn(runner.run());
    overflow.await.unwrap();
    finish(task, joined).await;
    // A runner that has stopped is still an error: the event was not admitted.
    let stopped = Task::new(
        Arc::new(FakeFanotify::default()),
        Arc::new(
            FakeFanotify::default()
                .init(crate::fanotify::GroupKind::Content)
                .unwrap(),
        ),
        Arc::new(
            FakeFanotify::default()
                .init(crate::fanotify::GroupKind::Directory)
                .unwrap(),
        ),
        Arc::new(Resolver(t.0.clone())),
        config(1),
    )
    .0;
    let error = DddSink::directory_event(&stopped, &event)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("closed"), "{error}");
}

#[tokio::test]
async fn startup_capacity_failure_is_atomic_across_roots() {
    let t = Temp::new();
    let a = t.dir("a/child");
    let b = t.dir("b");
    let (task, f, j) = start(&t, config(2)).await;
    let error = task
        .initial_sweep(&[a.parent().unwrap().into(), b])
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("capacity"), "{error}");
    assert!(marks(&f, libc::FAN_MARK_ADD).is_empty());
    finish(task, j).await;
}
#[tokio::test]
async fn partial_mark_failure_keeps_truthful_state_for_retry() {
    let t = Temp::new();
    let (task, f, j) = start(&t, config(3)).await;
    task.initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap();
    let child = t.dir("new/deep");
    f.faults
        .lock()
        .unwrap()
        .push_back(("fanotify_mark", libc::EACCES));
    let error = task
        .apply_event(DddEvent::Create, child.parent().unwrap())
        .await
        .unwrap_err();
    assert!(
        matches!(error,ClamonaccError::Syscall{path:Some(ref p),ref source,..} if p==child.parent().unwrap() && source.raw_os_error()==Some(libc::EACCES))
    );
    task.apply_event(DddEvent::Create, &child).await.unwrap();
    // The failed parent must be retried too; a successful child mark cannot
    // hide an unwatched parent left behind by the earlier failure.
    assert_eq!(
        marks(&f, libc::FAN_MARK_ADD),
        vec![t.0.clone(), t.0.join("new"), t.0.join("new"), child]
    );
    finish(task, j).await;
}
#[tokio::test]
async fn decoded_delete_resolves_parent_without_statting_deleted_child() {
    let t = Temp::new();
    let child = t.dir("child");
    let (task, f, j) = start(&t, config(2)).await;
    task.initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap();
    fs::remove_dir(&child).unwrap();
    let bytes = fake_fanotify::event(
        libc::FAN_DELETE | libc::FAN_ONDIR,
        -1,
        &[fake_fanotify::dfid(2, Some(b"child"))],
    );
    DddSink::directory_event(&task, &decoder::decode(&bytes).unwrap().remove(0))
        .await
        .unwrap();
    task.shutdown().await.unwrap();
    j.await.unwrap().unwrap();
    assert_eq!(marks(&f, libc::FAN_MARK_REMOVE), vec![child]);
}
#[tokio::test]
async fn missing_create_path_returns_typed_vanished_and_outside_paths_are_ignored() {
    let t = Temp::new();
    let (task, f, j) = start(&t, config(2)).await;
    task.initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap();
    let missing = t.0.join("gone");
    assert_eq!(
        task.apply_event(DddEvent::Create, &missing).await.unwrap(),
        Outcome::Vanished {
            path: missing,
            errno: libc::ENOENT
        }
    );
    assert_eq!(
        task.apply_event(DddEvent::Create, Path::new("/outside-watch"))
            .await
            .unwrap(),
        Outcome::OutsideWatch
    );
    assert_eq!(marks(&f, libc::FAN_MARK_ADD), vec![t.0.clone()]);
    finish(task, j).await;
}

// A successful sweep must install both independent kernel watches.
// Removing either DDD mark call must fail this boundary observation.
#[tokio::test]
async fn sweep_installs_both_groups_with_independent_masks() {
    use crate::fanotify::GroupKind;
    let t = Temp::new();
    let (task, f, j) = start(&t, config(1)).await;
    task.initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap();
    finish(task, j).await;
    let marks: Vec<_> = f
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
            } => Some((*kind, *flags, *mask, path.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        marks,
        vec![
            (
                GroupKind::Content,
                libc::FAN_MARK_ADD,
                libc::FAN_ACCESS
                    | libc::FAN_OPEN
                    | libc::FAN_CLOSE_WRITE
                    | libc::FAN_EVENT_ON_CHILD
                    | libc::FAN_OPEN_EXEC_PERM,
                t.0.clone()
            ),
            (
                GroupKind::Directory,
                libc::FAN_MARK_ADD,
                libc::FAN_CREATE | libc::FAN_DELETE | libc::FAN_MOVE | libc::FAN_ONDIR,
                t.0.clone()
            ),
        ],
        "DDD must mark the directory group as well as the content group"
    );
}

#[tokio::test]
async fn directory_mark_failure_rolls_back_content_and_retry_marks_both() {
    use crate::fanotify::GroupKind;
    let t = Temp::new();
    let (task, f, j) = start(&t, config(1)).await;
    f.mark_faults
        .lock()
        .unwrap()
        .push_back((GroupKind::Directory, libc::EACCES));
    let first = task.initial_sweep(std::slice::from_ref(&t.0)).await;
    // Drain before asserting so failure leaves no spawned actor behind.
    let retry = task.initial_sweep(std::slice::from_ref(&t.0)).await;
    finish(task, j).await;
    let error = first
        .expect_err("DDD must notice a directory-group mark failure")
        .to_string();
    assert!(
        error.contains("fanotify_mark directory") && error.contains(t.0.to_str().unwrap()),
        "{error}"
    );
    retry.unwrap();
    let marks: Vec<_> = f
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter_map(|call| match call {
            Call::Mark { kind, flags, .. } => Some((*kind, *flags)),
            _ => None,
        })
        .collect();
    assert_eq!(
        marks,
        vec![
            (GroupKind::Content, libc::FAN_MARK_ADD),
            (GroupKind::Directory, libc::FAN_MARK_ADD),
            (GroupKind::Content, libc::FAN_MARK_REMOVE),
            (GroupKind::Content, libc::FAN_MARK_ADD),
            (GroupKind::Directory, libc::FAN_MARK_ADD),
        ]
    );
}

// Kernel fakes sit below the production paired-mark transaction; these cases
// catch omitted rollback calls, a fixed group order, and lost physical state.
struct PairFixture {
    fan: FakeFanotify,
    content: OwnedFd,
    directory: OwnedFd,
}
impl PairFixture {
    fn new() -> Self {
        use crate::fanotify::GroupKind;
        let fan = FakeFanotify::default();
        let content = fan.init(GroupKind::Content).unwrap();
        let directory = fan.init(GroupKind::Directory).unwrap();
        Self {
            fan,
            content,
            directory,
        }
    }
    fn groups(&self, reverse: bool) -> [(&OwnedFd, crate::fanotify::GroupKind); 2] {
        use crate::fanotify::GroupKind;
        let mut groups = [
            (&self.content, GroupKind::Content),
            (&self.directory, GroupKind::Directory),
        ];
        if reverse {
            groups.reverse();
        }
        groups
    }
}
fn group_marks(f: &FakeFanotify) -> Vec<(crate::fanotify::GroupKind, u32)> {
    f.calls
        .lock()
        .unwrap()
        .iter()
        .filter_map(|call| match call {
            Call::Mark { kind, flags, .. } => Some((*kind, *flags)),
            _ => None,
        })
        .collect()
}
#[test]
fn paired_second_failure_rolls_back_first_in_both_orders() {
    for reverse in [false, true] {
        let pair = PairFixture::new();
        let groups = pair.groups(reverse);
        let (first, second) = (groups[0].1, groups[1].1);
        pair.fan
            .mark_faults
            .lock()
            .unwrap()
            .push_back((second, libc::EACCES));
        let mut marked = [false; 2];
        let error = crate::fanotify::mark_groups(
            &pair.fan,
            groups,
            libc::FAN_MARK_ADD | libc::FAN_MARK_ONLYDIR,
            false,
            Path::new("/watched"),
            &mut marked,
        )
        .unwrap_err();
        assert!(
            matches!(error, ClamonaccError::Syscall { source, .. } if source.raw_os_error() == Some(libc::EACCES))
        );
        assert_eq!(marked, [false; 2]);
        assert_eq!(
            group_marks(&pair.fan),
            vec![
                (first, libc::FAN_MARK_ADD | libc::FAN_MARK_ONLYDIR),
                (second, libc::FAN_MARK_ADD | libc::FAN_MARK_ONLYDIR),
                (first, libc::FAN_MARK_REMOVE | libc::FAN_MARK_ONLYDIR),
            ]
        );
    }
}
#[test]
fn paired_first_failure_never_installs_other_group_in_both_orders() {
    for reverse in [false, true] {
        let pair = PairFixture::new();
        let groups = pair.groups(reverse);
        let first = groups[0].1;
        pair.fan
            .mark_faults
            .lock()
            .unwrap()
            .push_back((first, libc::EPERM));
        let mut marked = [false; 2];
        let error = crate::fanotify::mark_groups(
            &pair.fan,
            groups,
            libc::FAN_MARK_ADD,
            true,
            Path::new("/watched"),
            &mut marked,
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("fanotify_mark") && error.contains("/watched"),
            "{error}"
        );
        assert!(
            error.contains(if reverse { "directory" } else { "content" }),
            "{error}"
        );
        assert_eq!(marked, [false; 2]);
        assert_eq!(group_marks(&pair.fan), vec![(first, libc::FAN_MARK_ADD)]);
    }
}
#[test]
fn paired_unmark_attempts_both_and_retries_only_surviving_mark() {
    for reverse in [false, true] {
        let pair = PairFixture::new();
        let groups = pair.groups(reverse);
        let (first, second) = (groups[0].1, groups[1].1);
        pair.fan
            .mark_faults
            .lock()
            .unwrap()
            .push_back((first, libc::EBUSY));
        let mut marked = [true; 2];
        crate::fanotify::mark_groups(
            &pair.fan,
            groups,
            libc::FAN_MARK_REMOVE,
            false,
            Path::new("/watched"),
            &mut marked,
        )
        .unwrap_err();
        assert_eq!(
            marked,
            if reverse {
                [false, true]
            } else {
                [true, false]
            }
        );
        crate::fanotify::mark_groups(
            &pair.fan,
            groups,
            libc::FAN_MARK_REMOVE,
            false,
            Path::new("/watched"),
            &mut marked,
        )
        .unwrap();
        assert_eq!(marked, [false; 2]);
        assert_eq!(
            group_marks(&pair.fan),
            vec![
                (first, libc::FAN_MARK_REMOVE),
                (second, libc::FAN_MARK_REMOVE),
                (first, libc::FAN_MARK_REMOVE),
            ]
        );
    }
}
#[tokio::test]
async fn failed_rollback_is_loud_and_preserves_state_for_create_or_delete_retry() {
    use crate::fanotify::GroupKind::{Content, Directory};
    for retry_create in [false, true] {
        let t = Temp::new();
        let (task, f, j) = start(&t, config(2)).await;
        task.initial_sweep(std::slice::from_ref(&t.0))
            .await
            .unwrap();
        let child = t.dir("child");
        f.calls.lock().unwrap().clear();
        f.mark_faults
            .lock()
            .unwrap()
            .extend([(Directory, libc::ENOENT), (Content, libc::EBUSY)]);
        let first = task.apply_event(DddEvent::Create, &child).await;
        let mut expected = vec![
            (Content, libc::FAN_MARK_ADD),
            (Directory, libc::FAN_MARK_ADD),
            (Content, libc::FAN_MARK_REMOVE),
        ];
        if retry_create {
            task.apply_event(DddEvent::Create, &child).await.unwrap();
            expected.push((Directory, libc::FAN_MARK_ADD));
        }
        task.apply_event(DddEvent::Delete, &child).await.unwrap();
        expected.push((Content, libc::FAN_MARK_REMOVE));
        if retry_create {
            expected.push((Directory, libc::FAN_MARK_REMOVE));
        }
        finish(task, j).await;
        let error = first
            .expect_err("failed rollback cannot be reported as harmless Vanished")
            .to_string();
        for context in [
            "rollback",
            "fanotify_mark content",
            "fanotify_mark directory",
            child.to_str().unwrap(),
        ] {
            assert!(error.contains(context), "{error}");
        }
        assert_eq!(group_marks(&f), expected);
    }
}
#[tokio::test]
async fn vanished_first_unmark_never_hides_second_group_fatal_error() {
    use crate::fanotify::GroupKind::{Content, Directory};
    let t = Temp::new();
    let child = t.dir("child");
    let (task, f, j) = start(&t, config(2)).await;
    task.initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap();
    f.calls.lock().unwrap().clear();
    f.mark_faults
        .lock()
        .unwrap()
        .extend([(Content, libc::ENOENT), (Directory, libc::EACCES)]);
    let first = task.apply_event(DddEvent::Delete, &child).await;
    let retry = task.apply_event(DddEvent::Delete, &child).await;
    finish(task, j).await;
    let error = first.unwrap_err();
    assert!(
        matches!(error, ClamonaccError::Syscall { name: "fanotify_mark directory", source, .. } if source.raw_os_error() == Some(libc::EACCES))
    );
    retry.unwrap();
    assert_eq!(
        group_marks(&f),
        vec![
            (Content, libc::FAN_MARK_REMOVE),
            (Directory, libc::FAN_MARK_REMOVE),
            (Directory, libc::FAN_MARK_REMOVE)
        ]
    );
}

struct OnceStaleResolver {
    root: PathBuf,
    stale: std::sync::atomic::AtomicBool,
}
impl HandleResolver for OnceStaleResolver {
    fn open_by_handle(&self, _: u64, _: &[u8]) -> Result<OwnedFd, ClamonaccError> {
        if self.stale.swap(false, Ordering::SeqCst) {
            Err(ClamonaccError::Syscall {
                name: "open_by_handle_at",
                path: Some(self.root.clone()),
                source: std::io::Error::from_raw_os_error(libc::ESTALE),
            })
        } else {
            Ok(File::open(&self.root).unwrap().into())
        }
    }
    fn mount_root(&self, _: u64) -> Result<PathBuf, ClamonaccError> {
        Ok(self.root.clone())
    }
}
async fn queued_disappearance_does_not_stop_directory_catchup(stale_parent: bool) {
    use crate::fanotify::GroupKind;
    let t = Temp::new();
    let f = Arc::new(FakeFanotify::default());
    let content = Arc::new(f.init(GroupKind::Content).unwrap());
    let directory = Arc::new(f.init(GroupKind::Directory).unwrap());
    let resolver = Arc::new(OnceStaleResolver {
        root: t.0.clone(),
        stale: std::sync::atomic::AtomicBool::new(stale_parent),
    });
    let (task, runner) = DddTask::new(f.clone(), content, directory, resolver, config(2));
    let runner = tokio::spawn(runner.run());
    task.initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap();
    let surviving = t.dir("surviving");
    for name in [b"vanished".as_slice(), b"surviving".as_slice()] {
        let bytes = fake_fanotify::event(
            libc::FAN_CREATE | libc::FAN_ONDIR,
            -1,
            &[fake_fanotify::dfid(2, Some(name))],
        );
        task.directory_event(&decoder::decode(&bytes).unwrap().remove(0))
            .await
            .unwrap();
    }
    let drained = task.shutdown().await;
    let result = runner.await.unwrap();
    assert!(result.is_ok(), "benign directory disappearance must not stop catch-up (stale_parent={stale_parent}): {result:?}");
    drained.unwrap();
    let marks: Vec<_> = f
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter_map(|call| match call {
            Call::Mark {
                kind, flags, path, ..
            } if path == &surviving => Some((*kind, *flags)),
            _ => None,
        })
        .collect();
    assert_eq!(
        marks,
        vec![
            (GroupKind::Content, libc::FAN_MARK_ADD),
            (GroupKind::Directory, libc::FAN_MARK_ADD)
        ]
    );
}

#[tokio::test]
async fn queued_vanished_create_does_not_stop_directory_catchup() {
    queued_disappearance_does_not_stop_directory_catchup(false).await;
}
#[tokio::test]
async fn queued_stale_parent_handle_does_not_stop_directory_catchup() {
    queued_disappearance_does_not_stop_directory_catchup(true).await;
}

/// Holds the watch tree on the first directory it is asked to retain once it
/// is armed, until it is released.
struct GatedResolver {
    root: PathBuf,
    armed: std::sync::atomic::AtomicBool,
    open: std::sync::Mutex<bool>,
    released: std::sync::Condvar,
}
impl HandleResolver for GatedResolver {
    fn retain_directory(
        &self,
        fd: std::os::fd::BorrowedFd<'_>,
    ) -> Result<crate::fanotify::resolve::DirectoryAnchor, ClamonaccError> {
        if self.armed.swap(false, Ordering::SeqCst) {
            let mut open = self.open.lock().unwrap();
            while !*open {
                open = self.released.wait(open).unwrap();
            }
        }
        fd.try_clone_to_owned()
            .map(crate::fanotify::resolve::DirectoryAnchor::Descriptor)
            .map_err(|source| ClamonaccError::Io {
                context: "retaining gated directory identity".into(),
                source,
            })
    }
    fn open_by_handle(&self, _: u64, _: &[u8]) -> Result<OwnedFd, ClamonaccError> {
        Ok(File::open(&self.root).unwrap().into())
    }
    fn mount_root(&self, _: u64) -> Result<PathBuf, ClamonaccError> {
        Ok(self.root.clone())
    }
}

// The catch-up of a new directory lists it. Until its mark is in place, what
// is created in it raises no event, so a listing taken before then could miss
// it for good. The sink hands the catch-up the moment the tree is done, and
// the event loop does not wait for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_catch_up_of_a_new_directory_waits_for_the_watch_tree() {
    use crate::fanotify::GroupKind;
    use std::time::Duration;
    let t = Temp::new();
    let f = Arc::new(FakeFanotify::default());
    let content = Arc::new(f.init(GroupKind::Content).unwrap());
    let directory = Arc::new(f.init(GroupKind::Directory).unwrap());
    let resolver = Arc::new(GatedResolver {
        root: t.0.clone(),
        armed: std::sync::atomic::AtomicBool::new(false),
        open: std::sync::Mutex::new(false),
        released: std::sync::Condvar::new(),
    });
    let (task, runner) = DddTask::new(f.clone(), content, directory, resolver.clone(), config(8));
    let join = tokio::spawn(runner.run());
    let task = Arc::new(task);
    let (sender, mut catch_ups) = tokio::sync::mpsc::channel::<CatchUp>(4);
    let sink = DirectorySink {
        ddd: task.clone(),
        extra: Some(sender),
    };
    task.initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap();
    let new = t.dir("new");
    let event = |mask, name: &[u8]| {
        decoder::decode(&fake_fanotify::event(
            mask,
            -1,
            &[fake_fanotify::dfid(2, Some(name))],
        ))
        .unwrap()
        .remove(0)
    };
    // Admitted at once: a slow watch tree never holds the event loop.
    resolver.armed.store(true, Ordering::SeqCst);
    let create = event(libc::FAN_CREATE | libc::FAN_ONDIR, b"new");
    tokio::time::timeout(
        Duration::from_secs(2),
        DddSink::directory_event(&sink, &create),
    )
    .await
    .expect("admission waited for the watch tree")
    .unwrap();
    let job = tokio::time::timeout(Duration::from_secs(2), catch_ups.recv())
        .await
        .unwrap()
        .unwrap();
    let mut marked = job.marked.expect("the watch tree follows the directory");
    // The tree is held on the directory, so its mark is not in place yet.
    assert!(
        marked.try_recv().is_err(),
        "the catch-up was let go before the tree had the directory"
    );
    assert!(marks(&f, libc::FAN_MARK_ADD)
        .iter()
        .all(|path| path != &new));
    *resolver.open.lock().unwrap() = true;
    resolver.released.notify_all();
    tokio::time::timeout(Duration::from_secs(2), &mut marked)
        .await
        .expect("the tree never let the catch-up go")
        .unwrap();
    assert!(marks(&f, libc::FAN_MARK_ADD).contains(&new));

    // A file a directory event names is not the tree's to follow. It is still
    // caught up, with nothing to wait for.
    let file = event(libc::FAN_CREATE, b"plain");
    DddSink::directory_event(&sink, &file).await.unwrap();
    let job = tokio::time::timeout(Duration::from_secs(2), catch_ups.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(job.marked.is_none());
    // A directory that goes away is not caught up at all.
    let delete = event(libc::FAN_DELETE | libc::FAN_ONDIR, b"new");
    DddSink::directory_event(&sink, &delete).await.unwrap();
    assert!(catch_ups.try_recv().is_err());
    task.shutdown().await.unwrap();
    join.await.unwrap().unwrap();
}

/// A path-only fake cannot detect a mark left on a renamed inode. Keep the
/// kernel's (group, device, inode) identity independently of DDD's path keys.
#[derive(Default)]
struct InodeFan {
    inner: FakeFanotify,
    active: std::sync::Mutex<std::collections::HashSet<(crate::fanotify::GroupKind, u64, u64)>>,
}
impl Fanotify for InodeFan {
    type Group = OwnedFd;
    fn init(&self, kind: crate::fanotify::GroupKind) -> Result<OwnedFd, ClamonaccError> {
        self.inner.init(kind)
    }
    fn mark(
        &self,
        group: &OwnedFd,
        flags: u32,
        mask: u64,
        path: &Path,
    ) -> Result<(), ClamonaccError> {
        use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
        self.inner.mark(group, flags, mask, path)?;
        let metadata = fs::metadata(path).map_err(|source| ClamonaccError::Syscall {
            name: "fanotify_mark inode fixture",
            path: Some(path.into()),
            source,
        })?;
        let kind = self.inner.groups.lock().unwrap()[&group.as_raw_fd()];
        let key = (kind, metadata.dev(), metadata.ino());
        let mut active = self.active.lock().unwrap();
        if flags & libc::FAN_MARK_ADD != 0 {
            active.insert(key);
        } else if !active.remove(&key) {
            return Err(ClamonaccError::Syscall {
                name: "fanotify_mark inode fixture",
                path: Some(path.into()),
                source: std::io::Error::from_raw_os_error(libc::ENOENT),
            });
        }
        Ok(())
    }
    fn read(
        &self,
        group: &OwnedFd,
        buf: &mut [u8],
    ) -> Result<crate::fanotify::Events, ClamonaccError> {
        self.inner.read(group, buf)
    }
    fn respond(
        &self,
        group: &OwnedFd,
        response: &crate::fanotify::FanotifyResponse<'_>,
    ) -> Result<(), ClamonaccError> {
        self.inner.respond(group, response)
    }
}

#[tokio::test]
async fn renamed_inode_mark_is_not_forgotten_when_old_path_is_replaced() {
    use crate::fanotify::GroupKind;
    use std::os::unix::fs::MetadataExt;
    let t = Temp::new();
    let old = t.dir("old");
    let inode = fs::metadata(&old).unwrap();
    let fan = Arc::new(InodeFan::default());
    let content = Arc::new(fan.init(GroupKind::Content).unwrap());
    let directory = Arc::new(fan.init(GroupKind::Directory).unwrap());
    let (task, runner) = DddTask::new(
        fan.clone(),
        content,
        directory,
        Arc::new(Resolver(t.0.clone())),
        config(3),
    );
    let join = tokio::spawn(runner.run());
    task.initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap();
    fs::rename(&old, t.0.join("renamed")).unwrap();
    fs::create_dir(&old).unwrap();
    let outcome = task.apply_event(DddEvent::MovedFrom, &old).await;
    let original_still_marked = fan
        .active
        .lock()
        .unwrap()
        .iter()
        .any(|(_, dev, ino)| *dev == inode.dev() && *ino == inode.ino());
    // Stop the actor even when the assertion below exposes the remainder.
    task.shutdown().await.unwrap();
    join.await.unwrap().unwrap();
    assert!(
        !original_still_marked && outcome.is_ok(),
        "DDD acknowledged {outcome:?} and forgot a surviving mark on the renamed inode"
    );
}

#[test]
fn stale_native_directory_handles_are_released_with_removed_tree_nodes() {
    struct StaleResolver;
    impl HandleResolver for StaleResolver {
        fn retain_directory(
            &self,
            _: std::os::fd::BorrowedFd<'_>,
        ) -> Result<DirectoryAnchor, ClamonaccError> {
            Ok(DirectoryAnchor::Handle {
                mnt_id: 1,
                bytes: vec![1],
            })
        }
        fn open_by_handle(&self, _: u64, _: &[u8]) -> Result<OwnedFd, ClamonaccError> {
            Err(ClamonaccError::Io {
                context: "stale native inode".into(),
                source: std::io::Error::from_raw_os_error(libc::ESTALE),
            })
        }
        fn mount_root(&self, _: u64) -> Result<PathBuf, ClamonaccError> {
            unreachable!()
        }
    }
    let t = Temp::new();
    let child = t.dir("child");
    let fan = Arc::new(FakeFanotify::default());
    let content = Arc::new(fan.init(crate::fanotify::GroupKind::Content).unwrap());
    let directory = Arc::new(fan.init(crate::fanotify::GroupKind::Directory).unwrap());
    let (_, mut runner) = DddTask::new(fan, content, directory, Arc::new(StaleResolver), config(2));
    runner.state.sweep(std::slice::from_ref(&t.0)).unwrap();
    fs::remove_dir(&child).unwrap();
    assert!(matches!(
        runner.state.remove(&child).unwrap(),
        Outcome::Vanished {
            errno: libc::ESTALE,
            ..
        }
    ));
    assert!(runner.state.tree.get(&child).is_none());
    assert!(
        !runner.state.anchors.contains_key(&child),
        "stale handle survived tree removal and would accumulate on repeated create/delete"
    );
}

/// A stand-in kernel in which something is created inside a directory at the
/// moment its mark lands: the last instant at which it raises no event.
struct AppearingFan {
    inner: FakeFanotify,
    /// The device and inode of the directory: marks name it by descriptor.
    appears_in: (u64, u64),
    late: PathBuf,
    appeared: std::sync::atomic::AtomicBool,
}
impl Fanotify for AppearingFan {
    type Group = OwnedFd;
    fn init(&self, kind: crate::fanotify::GroupKind) -> Result<OwnedFd, ClamonaccError> {
        self.inner.init(kind)
    }
    fn mark(
        &self,
        group: &OwnedFd,
        flags: u32,
        mask: u64,
        path: &Path,
    ) -> Result<(), ClamonaccError> {
        use std::os::unix::fs::MetadataExt;
        self.inner.mark(group, flags, mask, path)?;
        if flags & libc::FAN_MARK_ADD != 0
            && !self.appeared.load(Ordering::SeqCst)
            && fs::metadata(path).is_ok_and(|m| (m.dev(), m.ino()) == self.appears_in)
        {
            self.appeared.store(true, Ordering::SeqCst);
            fs::create_dir(&self.late).unwrap();
        }
        Ok(())
    }
    fn read(
        &self,
        group: &OwnedFd,
        buf: &mut [u8],
    ) -> Result<crate::fanotify::Events, ClamonaccError> {
        self.inner.read(group, buf)
    }
    fn respond(
        &self,
        group: &OwnedFd,
        response: &crate::fanotify::FanotifyResponse<'_>,
    ) -> Result<(), ClamonaccError> {
        self.inner.respond(group, response)
    }
}

// What is created inside a new directory while the watch tree is busy with it
// raises no event. It is only ever found by the listing that follows the
// directory's mark, so that mark has to come first.
#[tokio::test]
async fn a_new_directory_is_marked_before_its_contents_are_listed() {
    use crate::fanotify::GroupKind;
    let t = Temp::new();
    let new = t.dir("new");
    use std::os::unix::fs::MetadataExt;
    let inode = fs::metadata(&new).unwrap();
    let fan = Arc::new(AppearingFan {
        inner: FakeFanotify::default(),
        appears_in: (inode.dev(), inode.ino()),
        late: new.join("late"),
        appeared: std::sync::atomic::AtomicBool::new(false),
    });
    let content = Arc::new(fan.init(GroupKind::Content).unwrap());
    let directory = Arc::new(fan.init(GroupKind::Directory).unwrap());
    let (task, runner) = DddTask::new(
        fan.clone(),
        content,
        directory,
        Arc::new(Resolver(t.0.clone())),
        config(8),
    );
    let join = tokio::spawn(runner.run());
    task.initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap();
    let outcome = task.apply_event(DddEvent::Create, &new).await.unwrap();
    task.shutdown().await.unwrap();
    join.await.unwrap().unwrap();
    let late = new.join("late");
    assert_eq!(outcome, Outcome::Applied(vec![new.clone(), late.clone()]));
    assert_eq!(
        marks(&fan.inner, libc::FAN_MARK_ADD),
        vec![t.0.clone(), new.clone(), late.clone()]
    );
}

/// Every line the watch tree reported, and where: false for stdout and the
/// log, true for stderr and the log.
#[derive(Default)]
struct Recorder(std::sync::Mutex<Vec<(bool, Vec<u8>)>>);
impl crate::worker::ScanOutput for Recorder {
    fn write(&self, message: &[u8]) -> Result<(), ClamonaccError> {
        self.0.lock().unwrap().push((false, message.to_vec()));
        Ok(())
    }
    fn error(&self, message: &[u8]) -> Result<(), ClamonaccError> {
        self.0.lock().unwrap().push((true, message.to_vec()));
        Ok(())
    }
}
impl Recorder {
    fn lines(&self) -> Vec<Vec<u8>> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|(_, line)| line.clone())
            .collect()
    }
}
/// A task over a fake kernel `F`, whose runner reports through `reported`.
/// The kernel comes back with the task, to read what was marked.
async fn start_on<F, R>(
    fan: Arc<F>,
    resolver: Arc<R>,
    reported: Arc<Recorder>,
) -> (
    DddTask<F, R>,
    Arc<F>,
    tokio::task::JoinHandle<Result<(), ClamonaccError>>,
)
where
    F: Fanotify<Group = OwnedFd> + 'static,
    R: HandleResolver + 'static,
{
    let group = Arc::new(fan.init(crate::fanotify::GroupKind::Content).unwrap());
    let directory = Arc::new(fan.init(crate::fanotify::GroupKind::Directory).unwrap());
    let (task, runner) = DddTask::new(
        fan.clone(),
        group,
        directory,
        resolver,
        DddConfig {
            output: Some(reported),
            verbose: false,
            ..config(16)
        },
    );
    let joined = tokio::spawn(runner.run());
    (task, fan, joined)
}
/// The create event for `name`, a directory under the watched root.
fn create(name: &[u8]) -> DecodedEvent {
    decoder::decode(&fake_fanotify::event(
        libc::FAN_CREATE | libc::FAN_ONDIR,
        -1,
        &[fake_fanotify::dfid(2, Some(name))],
    ))
    .unwrap()
    .remove(0)
}
/// The warning that a directory was left unwatched by a mark, as far as its
/// step: the public reason follows.
fn unwatched_by_mark(path: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    let mut line = b"WARNING: Clamonacc: skipped watching '".to_vec();
    line.extend_from_slice(path.as_os_str().as_bytes());
    line.extend_from_slice(b"': marking ");
    line
}

const UNREADABLE_ROOT: &str = "CLAMONACC_DDD_UNREADABLE_ROOT";
const UNREADABLE_PARKED: &str = "CLAMONACC_DDD_UNREADABLE_PARKED";
const UNREADABLE_TEST: &str =
    "ddd::task::tests::an_unreadable_subdirectory_of_a_new_tree_is_reported_and_the_rest_is_watched";

// A new directory holding a subdirectory the watch tree cannot read. That one
// is reported: what it already held stays unknown to the tree. Itself is
// watched, for marking opens a directory by path alone; so are its readable
// siblings; and the runner lives on to the next directory. Root reads any
// directory whatever its mode, so the body runs as `nobody` in a child.
#[tokio::test]
async fn an_unreadable_subdirectory_of_a_new_tree_is_reported_and_the_rest_is_watched() {
    let (owned_root, owned_parked) = match (
        std::env::var_os(UNREADABLE_ROOT),
        std::env::var_os(UNREADABLE_PARKED),
    ) {
        (Some(root), Some(parked)) => (Temp(PathBuf::from(root)), Temp(PathBuf::from(parked))),
        _ => {
            let (root, parked) = (Temp::new(), Temp::new());
            build_unreadable_tree(&parked.0);
            if fs::read_dir(parked.0.join("new/locked")).is_ok() {
                run_as_nobody(
                    &root.0,
                    &parked.0,
                    UNREADABLE_ROOT,
                    UNREADABLE_PARKED,
                    UNREADABLE_TEST,
                    |tree| vec![tree.join("new/locked")],
                );
                return;
            }
            (root, parked)
        }
    };
    unreadable_tree(&owned_root.0, &owned_parked.0).await;
}
/// `new` holds `open/deeper`, which can be read, and `locked/inner`, which
/// cannot.
fn build_unreadable_tree(root: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(root.join("new/open/deeper")).unwrap();
    fs::create_dir_all(root.join("new/locked/inner")).unwrap();
    fs::set_permissions(root.join("new/locked"), fs::Permissions::from_mode(0o000)).unwrap();
}
/// Root's own run of an unreadable-directory test: its body, in a child
/// with another identity. The child brings the parked tree into the watch
/// root and creates a directory there, as a user that owns neither, so both
/// are left writable to it. The directories made unreadable are made
/// readable again afterwards, whoever owns them, so the tree can be removed.
fn run_as_nobody(
    root: &Path,
    parked: &Path,
    root_variable: &'static str,
    parked_variable: &'static str,
    test: &'static str,
    unreadable: impl Fn(&Path) -> Vec<PathBuf>,
) {
    use std::{
        os::unix::{fs::PermissionsExt, process::CommandExt},
        process::Command,
    };
    fs::set_permissions(root, fs::Permissions::from_mode(0o777)).unwrap();
    fs::set_permissions(parked, fs::Permissions::from_mode(0o777)).unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env(root_variable, root)
        .env(parked_variable, parked)
        .uid(65534)
        .output()
        .unwrap();
    // The child may have moved the tree into the watch root.
    for tree in [parked, root] {
        for directory in unreadable(tree) {
            let _ = fs::set_permissions(directory, fs::Permissions::from_mode(0o755));
        }
    }
    assert!(
        output.status.success(),
        "child failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
async fn unreadable_tree(root: &Path, parked: &Path) {
    let new = root.join("new");
    let reported = Arc::new(Recorder::default());
    let (task, f, joined) = start_on(
        Arc::new(FakeFanotify::default()),
        Arc::new(Resolver(root.to_path_buf())),
        reported.clone(),
    )
    .await;
    task.initial_sweep(std::slice::from_ref(&root.to_path_buf()))
        .await
        .unwrap();
    // Created after the sweep, as a real create event's directory is.
    fs::rename(parked.join("new"), &new).unwrap();
    // The second new directory shows the runner outlived the first.
    let later = root.join("later");
    fs::create_dir(&later).unwrap();
    DddSink::directory_event(&task, &create(b"new"))
        .await
        .unwrap();
    let answered = DddSink::directory_event(&task, &create(b"later")).await;
    let drained = task.shutdown().await;
    let runner = joined.await.unwrap();
    assert!(
        runner.is_ok() && drained.is_ok() && answered.is_ok(),
        "an unreadable subdirectory must not stop the watch tree: runner={runner:?} drained={drained:?}"
    );
    // `locked` is watched, and so is every readable directory. What `locked`
    // already held is the gap.
    let mut watched: Vec<_> = marks(&f, libc::FAN_MARK_ADD)
        .into_iter()
        .filter(|path| path.starts_with(&new) || path == &later)
        .collect();
    watched.sort();
    watched.dedup();
    let mut expected = vec![
        new.clone(),
        new.join("locked"),
        new.join("open"),
        new.join("open/deeper"),
        later,
    ];
    expected.sort();
    assert_eq!(
        watched, expected,
        "every directory the walk could name is watched"
    );
    // The warning is in the walk's own words for where it was, without
    // --verbose, and it is the only report.
    let warning = format!(
        "WARNING: Clamonacc: skipped watching: traversing {:?} at depth 1 (root {:?}): Permission denied",
        new.join("locked"),
        new
    );
    assert_eq!(reported.lines(), vec![warning.into_bytes()]);
}

/// A stand-in kernel that fails every mark of the directories it is told to,
/// with a chosen errno and, when a group is named, in that group only.
struct FailingMark {
    inner: FakeFanotify,
    /// (directory, group when not both, errno)
    fails: std::sync::Mutex<Vec<(PathBuf, Option<crate::fanotify::GroupKind>, i32)>>,
}
impl FailingMark {
    fn fail(&self, path: &Path, group: Option<crate::fanotify::GroupKind>, errno: i32) {
        self.fails
            .lock()
            .unwrap()
            .push((path.to_path_buf(), group, errno));
    }
}
impl Fanotify for FailingMark {
    type Group = OwnedFd;
    fn init(&self, kind: crate::fanotify::GroupKind) -> Result<OwnedFd, ClamonaccError> {
        self.inner.init(kind)
    }
    fn mark(
        &self,
        group: &OwnedFd,
        flags: u32,
        mask: u64,
        path: &Path,
    ) -> Result<(), ClamonaccError> {
        use crate::fanotify::GroupKind;
        use std::os::{
            fd::AsRawFd,
            unix::ffi::{OsStrExt, OsStringExt},
        };
        // The tree marks through `/proc/self/fd/N`: name the directory as
        // that descriptor does, so the rules are written against real paths.
        let named = if path.starts_with("/proc/self/fd") {
            let link = std::fs::read_link(path).expect("live DDD inode anchor");
            let bytes = link.as_os_str().as_bytes();
            PathBuf::from(std::ffi::OsString::from_vec(
                bytes.strip_suffix(b" (deleted)").unwrap_or(bytes).to_vec(),
            ))
        } else {
            path.to_path_buf()
        };
        let kind = self.inner.groups.lock().unwrap()[&group.as_raw_fd()];
        let failed =
            self.fails.lock().unwrap().iter().find_map(|(p, g, errno)| {
                (p == &named && g.unwrap_or(kind) == kind).then_some(*errno)
            });
        if let Some(errno) = failed {
            return Err(ClamonaccError::Syscall {
                name: match kind {
                    GroupKind::Content => "fanotify_mark content",
                    GroupKind::Directory => "fanotify_mark directory",
                },
                path: Some(named),
                source: std::io::Error::from_raw_os_error(errno),
            });
        }
        self.inner.mark(group, flags, mask, path)
    }
    fn read(
        &self,
        group: &OwnedFd,
        buf: &mut [u8],
    ) -> Result<crate::fanotify::Events, ClamonaccError> {
        self.inner.read(group, buf)
    }
    fn respond(
        &self,
        group: &OwnedFd,
        response: &crate::fanotify::FanotifyResponse<'_>,
    ) -> Result<(), ClamonaccError> {
        self.inner.respond(group, response)
    }
}
/// What one run of the mark scenario came to.
struct Marked {
    /// The directories marked now, in both groups: a mark that was rolled
    /// back is not one.
    watched: Vec<PathBuf>,
    /// Every line the runner reported.
    lines: Vec<Vec<u8>>,
    /// The runner answered the second directory and shut down cleanly.
    alive: bool,
}
/// Sweep, then create `new/sub` and `later`, arm the kernel through their
/// paths, and send `new` and `later` as create events.
async fn mark_scenario(
    arm: impl FnOnce(&Path, &Path, &Path, &FailingMark),
) -> (Temp, PathBuf, PathBuf, PathBuf, Marked) {
    let t = Temp::new();
    let reported = Arc::new(Recorder::default());
    let (task, fan, joined) = start_on(
        Arc::new(FailingMark {
            inner: FakeFanotify::default(),
            fails: std::sync::Mutex::new(Vec::new()),
        }),
        Arc::new(Resolver(t.0.clone())),
        reported.clone(),
    )
    .await;
    task.initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap();
    // Created after the sweep, as real create events' directories are.
    let new = t.dir("new");
    let sub = t.dir("new/sub");
    let later = t.dir("later");
    arm(&new, &sub, &later, &fan);
    DddSink::directory_event(&task, &create(b"new"))
        .await
        .unwrap();
    let answered = DddSink::directory_event(&task, &create(b"later")).await;
    let drained = task.shutdown().await;
    let runner = joined.await.unwrap();
    let mut slots: std::collections::HashMap<PathBuf, u8> = std::collections::HashMap::new();
    for call in fan.inner.calls.lock().unwrap().iter() {
        if let Call::Mark {
            kind, flags, path, ..
        } = call
        {
            if path.starts_with(&new) || path == &later {
                let bit = match kind {
                    crate::fanotify::GroupKind::Content => 1,
                    crate::fanotify::GroupKind::Directory => 2,
                };
                let marked = slots.entry(path.clone()).or_default();
                if flags & libc::FAN_MARK_ADD != 0 {
                    *marked |= bit;
                } else {
                    *marked &= !bit;
                }
            }
        }
    }
    let mut watched: Vec<PathBuf> = slots
        .into_iter()
        .filter_map(|(path, marked)| (marked == 3).then_some(path))
        .collect();
    watched.sort();
    (
        t,
        new,
        sub,
        later,
        Marked {
            watched,
            lines: reported.lines(),
            alive: runner.is_ok() && drained.is_ok() && answered.is_ok(),
        },
    )
}

// A directory the tree cannot mark, with ENOTDIR, ELOOP or EACCES: the new
// one itself, by either of its two marks, or the one under it. It is reported
// and left unwatched, the rest is still watched, and the runner lives on to
// the next directory.
#[tokio::test]
async fn a_directory_the_tree_cannot_mark_is_reported_and_the_runner_lives() {
    use crate::fanotify::GroupKind;
    for errno in [libc::ENOTDIR, libc::ELOOP, libc::EACCES] {
        // The new directory itself. Its content mark is the first tried; a
        // failure of its directory mark rolls the content one back.
        for group in [GroupKind::Content, GroupKind::Directory] {
            let (_t, new, _sub, later, seen) =
                mark_scenario(move |new, _sub, _later, fan| fan.fail(new, Some(group), errno))
                    .await;
            assert!(
                seen.alive,
                "{errno}, {group:?}, on the new directory: the runner stopped"
            );
            assert!(
                seen.lines.len() == 1 && seen.lines[0].starts_with(&unwatched_by_mark(&new)),
                "{errno}, {group:?}, on the new directory: {:?}",
                seen.lines
            );
            // Nothing under it is marked until it is: a retry starts at the
            // nearest marked ancestor, and so always reaches a parent before
            // its children. The runner carried on to `later`.
            assert_eq!(
                seen.watched,
                vec![later],
                "{errno}, {group:?}, on the new directory"
            );
        }
        // A subdirectory of the new one: reported, with nothing under it.
        let (_t, new, sub, later, seen) =
            mark_scenario(move |_, sub, _later, fan| fan.fail(sub, None, errno)).await;
        assert!(seen.alive, "{errno}, on a subdirectory: the runner stopped");
        assert!(
            seen.lines.len() == 1 && seen.lines[0].starts_with(&unwatched_by_mark(&sub)),
            "{errno}, on a subdirectory: {:?}",
            seen.lines
        );
        let mut expected = vec![new, later];
        expected.sort();
        assert_eq!(
            seen.watched, expected,
            "{errno}, on a subdirectory: the new directory and the next one are watched"
        );
    }
}

/// A new directory that cannot be kept is one loss with one report: nothing
/// under it is tried, or whoever made it could fill the log with a deep tree.
#[tokio::test]
async fn a_new_directory_that_cannot_be_kept_is_reported_once_with_its_subtree() {
    struct Full(PathBuf, PathBuf);
    impl HandleResolver for Full {
        fn open_by_handle(&self, _: u64, _: &[u8]) -> Result<OwnedFd, ClamonaccError> {
            Ok(File::open(&self.0).unwrap().into())
        }
        fn mount_root(&self, _: u64) -> Result<PathBuf, ClamonaccError> {
            Ok(self.0.clone())
        }
        fn retain_directory(&self, fd: BorrowedFd<'_>) -> Result<DirectoryAnchor, ClamonaccError> {
            let fd = fd.try_clone_to_owned().unwrap();
            let path = std::fs::read_link(format!(
                "/proc/self/fd/{}",
                std::os::fd::AsRawFd::as_raw_fd(&fd)
            ))
            .unwrap();
            if path.starts_with(&self.1) {
                return Err(ClamonaccError::Io {
                    context: "keeping more than 7 mounts under the limit of open files".into(),
                    source: std::io::Error::from_raw_os_error(libc::EOPNOTSUPP),
                });
            }
            Ok(DirectoryAnchor::Descriptor(fd))
        }
    }
    let t = Temp::new();
    let new = t.0.join("new");
    let reported = Arc::new(Recorder::default());
    let (task, _fan, joined) = start_on(
        Arc::new(FailingMark {
            inner: FakeFanotify::default(),
            fails: std::sync::Mutex::new(Vec::new()),
        }),
        Arc::new(Full(t.0.clone(), new.clone())),
        reported.clone(),
    )
    .await;
    task.initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap();
    for dir in ["new", "new/a", "new/b", "new/b/c"] {
        t.dir(dir);
    }
    DddSink::directory_event(&task, &create(b"new"))
        .await
        .unwrap();
    finish(task, joined).await;
    let lines = reported.lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let line = String::from_utf8_lossy(&lines[0]).into_owned();
    assert!(line.contains("more than 7 mounts"), "{line}");
    assert!(line.contains(&*new.to_string_lossy()), "{line}");
}

// What is not one directory's loss stays fatal: a missing capability,
// exhausted memory, an invalid request, exhausted descriptors, an I/O error.
#[tokio::test]
async fn a_mark_failure_that_is_not_one_directorys_is_still_fatal() {
    for errno in [
        libc::EPERM,
        libc::ENOMEM,
        libc::EINVAL,
        libc::EMFILE,
        libc::EIO,
    ] {
        for on_new in [true, false] {
            let (_t, _new, _sub, _later, seen) = mark_scenario(move |new, sub, _later, fan| {
                fan.fail(if on_new { new } else { sub }, None, errno)
            })
            .await;
            let on = if on_new {
                "the new directory"
            } else {
                "a subdirectory"
            };
            assert!(
                !seen.alive,
                "{errno} on {on}: not one directory's loss, so the runner must stop"
            );
            assert!(
                seen.lines.is_empty(),
                "{errno} on {on}: a fatal failure is not reported as a skip: {:?}",
                seen.lines
            );
        }
    }
}

const SEVERAL_ROOT: &str = "CLAMONACC_DDD_SEVERAL_ROOT";
const SEVERAL_PARKED: &str = "CLAMONACC_DDD_SEVERAL_PARKED";
const SEVERAL_TEST: &str =
    "ddd::task::tests::each_unreadable_subdirectory_of_a_new_tree_is_reported_on_its_own";
const LOCKED: [&str; 2] = ["locked-a", "locked-b"];

// Two subdirectories of a new tree that the tree cannot read: each is
// reported on its own. A report of the first alone would leave the second a
// gap nobody was told about. Root reads any directory, so the body runs as
// `nobody` in a child.
#[tokio::test]
async fn each_unreadable_subdirectory_of_a_new_tree_is_reported_on_its_own() {
    let (owned_root, owned_parked) = match (
        std::env::var_os(SEVERAL_ROOT),
        std::env::var_os(SEVERAL_PARKED),
    ) {
        (Some(root), Some(parked)) => (Temp(PathBuf::from(root)), Temp(PathBuf::from(parked))),
        _ => {
            let (root, parked) = (Temp::new(), Temp::new());
            build_several_unreadable(&parked.0);
            if fs::read_dir(parked.0.join("new").join(LOCKED[0])).is_ok() {
                run_as_nobody(
                    &root.0,
                    &parked.0,
                    SEVERAL_ROOT,
                    SEVERAL_PARKED,
                    SEVERAL_TEST,
                    locked_directories,
                );
                return;
            }
            (root, parked)
        }
    };
    let (root, parked) = (owned_root.0.clone(), owned_parked.0.clone());
    let new = root.join("new");
    let reported = Arc::new(Recorder::default());
    let (task, f, joined) = start_on(
        Arc::new(FakeFanotify::default()),
        Arc::new(Resolver(root.clone())),
        reported.clone(),
    )
    .await;
    task.initial_sweep(std::slice::from_ref(&root))
        .await
        .unwrap();
    fs::rename(parked.join("new"), &new).unwrap();
    DddSink::directory_event(&task, &create(b"new"))
        .await
        .unwrap();
    let drained = task.shutdown().await;
    let runner = joined.await.unwrap();
    assert!(
        runner.is_ok() && drained.is_ok(),
        "unreadable subdirectories must not stop the watch tree: {runner:?} {drained:?}"
    );
    // One report for each, naming no other directory, and nothing else.
    let lines = reported.lines();
    assert_eq!(lines.len(), LOCKED.len(), "{lines:?}");
    for name in LOCKED {
        let locked = new.join(name);
        let expected = format!(
            "WARNING: Clamonacc: skipped watching: traversing {:?} at depth 1 (root {:?}): Permission denied",
            locked,
            new
        );
        assert!(
            lines.contains(&expected.into_bytes()),
            "{locked:?} was not reported on its own: {lines:?}"
        );
    }
    // Each of them is still watched, as is the readable one.
    for directory in [new.join("open"), new.join(LOCKED[0]), new.join(LOCKED[1])] {
        assert!(
            marks(&f, libc::FAN_MARK_ADD).contains(&directory),
            "{directory:?} is not watched"
        );
    }
}
/// The directories made unreadable in `tree`, wherever it was parked.
fn locked_directories(tree: &Path) -> Vec<PathBuf> {
    LOCKED
        .iter()
        .map(|name| tree.join("new").join(name))
        .collect()
}
/// `new` holds `open`, which can be read, and `locked-a` and `locked-b`,
/// which cannot.
fn build_several_unreadable(root: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let new = root.join("new");
    fs::create_dir_all(new.join("open")).unwrap();
    for name in LOCKED {
        fs::create_dir_all(new.join(name).join("inner")).unwrap();
        fs::set_permissions(new.join(name), fs::Permissions::from_mode(0o000)).unwrap();
    }
}

#[tokio::test]
async fn handleless_roots_share_one_content_mount_mark_and_keep_future_descendants_covered() {
    let t = Temp::new();
    let root = t.dir("plain");
    t.dir("plain/existing");
    let fan = Arc::new(FakeFanotify::default());
    let group = Arc::new(fan.init(GroupKind::Content).unwrap());
    let directory = Arc::new(fan.init(GroupKind::Directory).unwrap());
    let (task, runner) = DddTask::new(
        fan.clone(),
        group,
        directory,
        Arc::new(NoHandleResolver {
            root: t.0.clone(),
            broken: root.clone(),
        }),
        config(16),
    );
    let joined = tokio::spawn(runner.run());
    task.initial_sweep(std::slice::from_ref(&root))
        .await
        .unwrap();
    assert!(
        task.uses_mount_fallback(),
        "only successful root fallback enables broad-content filtering"
    );
    let later = t.dir("plain/later");
    assert_eq!(
        task.apply_event(DddEvent::Create, &later).await.unwrap(),
        Outcome::OutsideWatch
    );
    {
        let calls = fan.calls.lock().unwrap();
        let mount_marks: Vec<_> = calls
            .iter()
            .filter(|c| {
                matches!(c,
        Call::Mark { kind: GroupKind::Content, flags, mask, .. }
        if flags & libc::FAN_MARK_MOUNT != 0 && flags & libc::FAN_MARK_ADD != 0
            && mask & libc::FAN_OPEN_EXEC_PERM != 0)
            })
            .collect();
        assert_eq!(mount_marks.len(), 1, "{calls:?}");
        assert!(
            !calls.iter().any(|c| matches!(
                c,
                Call::Mark {
                    kind: GroupKind::Directory,
                    ..
                }
            )),
            "{calls:?}"
        );
    }
    task.shutdown().await.unwrap();
    joined.await.unwrap().unwrap();
}

// Whoever can write a watched tree can make a directory deeper than any path
// can name. It cannot be watched, and that is reported; the tree lives on.
#[tokio::test]
async fn a_directory_too_deep_to_name_is_reported_and_the_runner_lives() {
    let t = Temp::new();
    let mut root = t.0.clone();
    while root.as_os_str().len() < 3990 {
        let left = 3992 - root.as_os_str().len();
        root.push("d".repeat(left.clamp(2, 201) - 1));
        fs::create_dir(&root).unwrap();
    }
    let reported = Arc::new(Recorder::default());
    let (task, fan, joined) = start_on(
        Arc::new(FakeFanotify::default()),
        Arc::new(Resolver(root.clone())),
        reported.clone(),
    )
    .await;
    task.initial_sweep(std::slice::from_ref(&root))
        .await
        .unwrap();
    let parent = File::open(&root).unwrap();
    let long = "n".repeat(200);
    fs::create_dir(crate::worker::proc_fd(&parent).join(&long)).unwrap();
    fs::create_dir(root.join("next")).unwrap();
    for name in [long.as_bytes(), b"next"] {
        DddSink::directory_event(&task, &create(name))
            .await
            .unwrap();
    }
    finish(task, joined).await;
    assert_eq!(
        marks(&fan, libc::FAN_MARK_ADD),
        vec![root.clone(), root.join("next")]
    );
    assert_eq!(reported.lines().len(), 1, "one directory, one line");
}

// The same directory must not keep the scanner from starting either: what can
// be named is watched, and the one that cannot is reported.
#[tokio::test]
async fn a_directory_too_deep_to_name_does_not_refuse_the_initial_sweep() {
    let t = Temp::new();
    let mut root = t.0.clone();
    while root.as_os_str().len() < 3990 {
        let left = 3992 - root.as_os_str().len();
        root.push("d".repeat(left.clamp(2, 201) - 1));
        fs::create_dir(&root).unwrap();
    }
    let parent = File::open(&root).unwrap();
    fs::create_dir(crate::worker::proc_fd(&parent).join("n".repeat(200))).unwrap();
    fs::create_dir(root.join("z")).unwrap();
    let reported = Arc::new(Recorder::default());
    let (task, fan, joined) = start_on(
        Arc::new(FakeFanotify::default()),
        Arc::new(Resolver(root.clone())),
        reported.clone(),
    )
    .await;
    task.initial_sweep(std::slice::from_ref(&root))
        .await
        .unwrap();
    finish(task, joined).await;
    assert_eq!(
        marks(&fan, libc::FAN_MARK_ADD),
        vec![root.clone(), root.join("z")]
    );
    assert_eq!(reported.lines().len(), 1, "one directory, one line");
}

/// A parent directory that was moved to where no path can name it, once.
struct OnceTooDeep(PathBuf, std::sync::atomic::AtomicBool);
impl HandleResolver for OnceTooDeep {
    fn open_by_handle(&self, mnt_id: u64, handle: &[u8]) -> Result<OwnedFd, ClamonaccError> {
        if self.1.swap(false, Ordering::SeqCst) {
            return Err(ClamonaccError::FidResolution {
                operation: "naming the parent directory".into(),
                mnt_id,
                root: None,
                handle: handle.to_vec(),
                source: std::io::Error::from_raw_os_error(libc::ENAMETOOLONG),
            });
        }
        Ok(File::open(&self.0).unwrap().into())
    }
    fn mount_root(&self, _: u64) -> Result<PathBuf, ClamonaccError> {
        Ok(self.0.clone())
    }
}
#[tokio::test]
async fn an_event_in_a_directory_too_deep_to_name_is_reported_and_the_runner_lives() {
    let t = Temp::new();
    let reported = Arc::new(Recorder::default());
    let (task, fan, joined) = start_on(
        Arc::new(FakeFanotify::default()),
        Arc::new(OnceTooDeep(t.0.clone(), true.into())),
        reported.clone(),
    )
    .await;
    task.initial_sweep(std::slice::from_ref(&t.0))
        .await
        .unwrap();
    let next = t.dir("next");
    for _ in 0..2 {
        DddSink::directory_event(&task, &create(b"next"))
            .await
            .unwrap();
    }
    finish(task, joined).await;
    assert_eq!(marks(&fan, libc::FAN_MARK_ADD), vec![t.0.clone(), next]);
    assert_eq!(reported.lines().len(), 1);
}

#[tokio::test]
async fn explicit_nested_mount_keeps_its_own_mark() {
    // /proc is a separate mount. Only record marks, never subscribe to either.
    let t = Temp::new();
    let mut c = config(2);
    c.mount_mode = true;
    c.prevention = false;
    let (task, fan, join) = start(&t, c).await;
    task.initial_sweep(&["/proc".into(), "/".into(), "/proc".into()])
        .await
        .unwrap();
    assert_eq!(
        marks(&fan, libc::FAN_MARK_MOUNT),
        [PathBuf::from("/"), PathBuf::from("/proc")]
    );
    finish(task, join).await;
}

#[tokio::test]
async fn explicit_ddd_root_below_a_mount_boundary_gets_its_own_walk() {
    // Limit both walks to /dev, its shm mountpoint and our private subtree.
    use std::os::unix::fs::MetadataExt;
    let parent = PathBuf::from("/dev");
    let mount = parent.join("shm");
    if !mount.is_dir()
        || fs::metadata(&parent).unwrap().dev() == fs::metadata(&mount).unwrap().dev()
    {
        return;
    }
    let t = Temp::new_in(&mount);
    let child = t.dir("child");
    let mut c = config(4);
    for (base, keep) in [(&parent, &mount), (&mount, &t.0)] {
        c.exclude_roots.extend(
            fs::read_dir(base)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|path| path != keep),
        );
    }
    let (task, fan, join) = start(&t, c).await;
    task.initial_sweep(&[parent, t.0.clone()]).await.unwrap();
    assert!(marks(&fan, libc::FAN_MARK_ADD).contains(&child));
    finish(task, join).await;
}
