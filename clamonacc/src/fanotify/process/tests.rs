use super::*;
use std::{os::unix::fs::MetadataExt, process::Command, time::Instant};

// Child is always killed and reaped, including assertion failures.
struct Child(std::process::Child);
impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn child() -> Child {
    Child(Command::new("sleep").arg("30").spawn().unwrap())
}

#[test]
fn live_child_owner_is_its_real_uid() {
    let child = child();
    let expected = std::fs::metadata("/proc/self").unwrap().uid();
    assert_eq!(
        ProcOwnerLookup.owner(child.0.id()).unwrap(),
        ProcessOwner::Uid(expected)
    );
}
#[test]
fn reaped_child_is_vanished_with_pid_context() {
    let mut child = child();
    let pid = child.0.id();
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    assert_eq!(
        ProcOwnerLookup.owner(pid).unwrap(),
        ProcessOwner::Vanished { pid }
    );
}
#[test]
fn proc_failures_keep_pid_path_and_errno() {
    for errno in [libc::EACCES, libc::EMFILE, libc::EIO] {
        let error = ProcOwnerLookup
            .owner_with(4321, |path| {
                assert_eq!(path, std::path::Path::new("/proc/4321"));
                Err(io::Error::from_raw_os_error(errno))
            })
            .unwrap_err();
        match error {
            ClamonaccError::Io { context, source } => {
                assert!(context.contains("4321"), "{context}");
                assert!(context.contains("/proc/4321"), "{context}");
                assert_eq!(source.raw_os_error(), Some(errno));
            }
            other => panic!("wrong error {other:?}"),
        }
    }
}
#[test]
fn passwd_lookup_resolves_real_account_and_missing_uid() {
    let uid = std::fs::metadata("/proc/self").unwrap().uid();
    // Independent system NSS oracle; do not assume the host account name.
    let output = Command::new("id").arg("-un").output().unwrap();
    assert!(output.status.success());
    use std::os::unix::ffi::OsStringExt;
    let mut bytes = output.stdout;
    assert_eq!(bytes.pop(), Some(b'\n'));
    assert_eq!(
        ProcOwnerLookup.getpwuid(uid).unwrap(),
        Some(UserName::from_vec(bytes))
    );
    assert_eq!(ProcOwnerLookup.getpwuid(u32::MAX).unwrap(), None);
}
#[tokio::test(flavor = "current_thread")]
async fn production_filter_excludes_self_and_configured_uid() {
    let mut filter = OwnerFilter::production();
    assert_eq!(
        filter.check_process(std::process::id()).await.unwrap(),
        Decision::ExcludeSelf
    );
    let child = child();
    filter
        .excluded_uids
        .push(std::fs::metadata("/proc/self").unwrap().uid());
    assert_eq!(
        filter.check_process(child.0.id()).await.unwrap(),
        Decision::ExcludeOwner
    );
    filter.excluded_uids.clear();
    assert_eq!(
        filter.check_process(child.0.id()).await.unwrap(),
        Decision::Scan
    );
}
#[tokio::test(flavor = "current_thread")]
async fn production_filter_applies_real_username_exclusion() {
    let mut filter = OwnerFilter::production();
    let child = child();
    let name = Command::new("id").arg("-un").output().unwrap();
    use std::os::unix::ffi::OsStringExt;
    let mut bytes = name.stdout;
    bytes.pop();
    filter.excluded_names.push(UserName::from_vec(bytes));
    assert_eq!(
        filter.check_process(child.0.id()).await.unwrap(),
        Decision::ExcludeOwner
    );
}
#[tokio::test(flavor = "current_thread")]
async fn vanished_process_retains_unknown_owner_for_permission_policy() {
    let mut filter = OwnerFilter::production();
    filter.exclude_root = true;
    assert_eq!(
        filter.check_process(u32::MAX).await.unwrap(),
        Decision::VanishedOwner
    );
}
#[tokio::test(flavor = "current_thread")]
async fn blocking_sleep_leaves_runtime_free_and_waits_for_completion() {
    // A direct thread::sleep in sleep_async would prevent timer observation.
    let start = Instant::now();
    let sleep = ThreadSleeper.sleep_async(Duration::from_millis(300));
    tokio::pin!(sleep);
    tokio::select! {
        result = &mut sleep => panic!("sleep finished before timer: {result:?}"),
        _ = tokio::time::sleep(Duration::from_millis(20)) => {}
    }
    assert!(start.elapsed() < Duration::from_millis(250));
    sleep.await.unwrap();
    assert!(start.elapsed() >= Duration::from_millis(300));
}

// The packaged CLI admission tests cover unknown configured account names.
// Event-time UID lookup and exact-name matching remain covered above and in
// excludes::owner; account existence is not a startup admission requirement.

#[test]
fn producer_uid_comes_from_status_credentials_not_proc_inode_ownership() {
    let root = std::env::temp_dir().join(format!("clamonacc-proc-owner-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let inode_uid = std::fs::metadata(&root).unwrap().uid();
    let effective_uid = inode_uid ^ 1;
    std::fs::write(
        root.join("status"),
        format!("Name:	reader\nUid:	{inode_uid}	{effective_uid}	{inode_uid}	{effective_uid}\n"),
    )
    .unwrap();
    let result = proc_uid(&root);
    std::fs::remove_dir_all(&root).unwrap();
    assert_eq!(result.unwrap(), effective_uid);
}

#[test]
fn descriptor_pressure_during_credential_read_excludes_only_that_event() {
    let filter = OwnerFilter::production();
    for errno in [libc::EMFILE, libc::ENFILE] {
        let error = ClamonaccError::Io {
            context: "reading process status".into(),
            source: io::Error::from_raw_os_error(errno),
        };
        assert_eq!(
            filter.check_owner(4321, Err(error)).unwrap(),
            Decision::ExcludeForSafety { errno: Some(errno) }
        );
    }
    assert_eq!(
        filter.check_owner(4321, Ok(ProcessOwner::Uid(1))).unwrap(),
        Decision::Scan
    );
    for errno in [libc::EIO, libc::EPERM] {
        let error = ClamonaccError::Io {
            context: "reading process status".into(),
            source: io::Error::from_raw_os_error(errno),
        };
        assert!(filter.check_owner(4321, Err(error)).is_err());
    }
}

#[test]
fn a_task_disappearing_during_status_read_is_a_vanished_owner() {
    for errno in [libc::ENOENT, libc::ESRCH] {
        assert_eq!(
            ProcOwnerLookup
                .owner_with(4321, |_| Err(io::Error::from_raw_os_error(errno)))
                .unwrap(),
            ProcessOwner::Vanished { pid: 4321 }
        );
    }
}

// The kernel copies a process's name into its status as raw bytes, and any
// user picks the names of their processes.
#[test]
fn a_process_name_that_is_not_utf8_does_not_hide_its_owner() {
    let root = std::env::temp_dir().join(format!("clamonacc-proc-name-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir(&root).unwrap();
    std::fs::write(
        root.join("status"),
        b"Name:\todd\xff\nUmask:\t0022\nUid:\t1000\t1001\t1000\t1000\n",
    )
    .unwrap();
    let result = proc_uid(&root);
    std::fs::remove_dir_all(&root).unwrap();
    assert_eq!(result.unwrap(), 1001);
}
