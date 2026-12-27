use super::*;
use crate::fanotify::decoder::Info;
use crate::test_support::fake_fanotify;
use std::{
    ffi::OsString,
    fs::{self, File},
    io,
    os::{fd::AsFd, unix::ffi::OsStringExt},
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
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
        Self(fs::canonicalize(p).unwrap())
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

struct Fake {
    root: PathBuf,
    directory: PathBuf,
    open_errno: Option<i32>,
    link_errno: Option<i32>,
    root_errno: Option<i32>,
}
fn fault(errno: i32) -> ClamonaccError {
    ClamonaccError::Io {
        context: "injected handle boundary".into(),
        source: io::Error::from_raw_os_error(errno),
    }
}
impl HandleResolver for Fake {
    fn mount_root(&self, mnt_id: u64) -> Result<PathBuf, ClamonaccError> {
        assert_eq!(mnt_id, 71);
        if let Some(e) = self.root_errno {
            return Err(fault(e));
        }
        Ok(self.root.clone())
    }
    fn open_by_handle(&self, mnt_id: u64, handle: &[u8]) -> Result<OwnedFd, ClamonaccError> {
        assert_eq!(mnt_id, 71);
        let mut expected = 3u32.to_ne_bytes().to_vec();
        expected.extend_from_slice(&42i32.to_ne_bytes());
        expected.extend_from_slice(&[0x80, 0x90, 0xa0]);
        assert_eq!(
            handle, expected,
            "handle type/length must survive the boundary"
        );
        if let Some(e) = self.open_errno {
            return Err(fault(e));
        }
        Ok(File::open(&self.directory).unwrap().into())
    }
    fn path_for_fd(&self, fd: BorrowedFd<'_>) -> Result<PathBuf, ClamonaccError> {
        if let Some(e) = self.link_errno {
            return Err(fault(e));
        }
        // Exercise real procfs readlink and OwnedFd lifetime, even in the fake.
        fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).map_err(|_| fault(libc::EBADF))
    }
}
fn fake(root: &Path) -> Fake {
    Fake {
        root: root.into(),
        directory: root.into(),
        open_errno: None,
        link_errno: None,
        root_errno: None,
    }
}
fn table(f: &Fake) -> MountTable<'_> {
    MountTable {
        resolver: f,
        mounts: vec![Mount {
            fsid: [17, -9],
            mnt_id: 71,
        }],
        watch_roots: vec![f.root.clone()],
    }
}
fn info(name: &[u8]) -> Info {
    Info::Fid {
        kind: 2,
        fid: Fid {
            fsid: [17, -9],
            handle_type: 42,
            handle: vec![0x80, 0x90, 0xa0],
            name: Some(OsString::from_vec(name.to_vec())),
        },
    }
}
fn run(i: &Info, t: &MountTable<'_>) -> Result<ResolvedPath, ClamonaccError> {
    let Info::Fid { kind, fid } = i else { panic!() };
    resolve_dfid(*kind, fid, t)
}

#[test]
fn resolves_deleted_child_without_stating_it() {
    let d = Temp::new();
    let f = fake(&d.0);
    assert_eq!(
        run(&info(b"not-present"), &table(&f)).unwrap(),
        ResolvedPath::Found(d.0.join("not-present"))
    );
}
#[test]
fn decoder_to_resolver_preserves_non_utf8_name() {
    let d = Temp::new();
    let f = fake(&d.0);
    let decoded = crate::fanotify::decoder::decode(&fake_fanotify::event(
        0x40000100,
        -1,
        &[fake_fanotify::dfid(2, Some(b"child\xff"))],
    ))
    .unwrap();
    let i = &decoded[0].info[0];
    assert_eq!(
        run(i, &table(&f)).unwrap(),
        ResolvedPath::Found(d.0.join(OsString::from_vec(b"child\xff".to_vec())))
    );
}
#[test]
fn unmatched_filesystem_does_not_open_a_handle() {
    let d = Temp::new();
    let mut f = fake(&d.0);
    f.open_errno = Some(libc::EPERM);
    let mut t = table(&f);
    t.mounts[0].fsid = [99, 0];
    assert_eq!(run(&info(b"a"), &t).unwrap(), ResolvedPath::OutsideWatch);
}
#[test]
fn absent_mount_is_outside_watch() {
    let d = Temp::new();
    let f = fake(&d.0);
    let mut t = table(&f);
    t.mounts.clear();
    assert_eq!(run(&info(b"a"), &t).unwrap(), ResolvedPath::OutsideWatch);
}
#[test]
fn stale_or_missing_open_is_vanished() {
    let d = Temp::new();
    for e in [libc::ENOENT, libc::ESTALE] {
        let mut f = fake(&d.0);
        f.open_errno = Some(e);
        assert_eq!(
            run(&info(b"a"), &table(&f)).unwrap(),
            ResolvedPath::Vanished
        );
    }
}
#[test]
fn revoked_handle_after_open_is_contextual_error() {
    let d = Temp::new();
    let mut f = fake(&d.0);
    f.link_errno = Some(libc::ESTALE);
    let e = run(&info(b"a"), &table(&f)).unwrap_err();
    let ClamonaccError::FidResolution {
        mnt_id,
        root,
        source,
        ..
    } = e
    else {
        panic!("{e}")
    };
    assert_eq!(mnt_id, 71);
    assert_eq!(root, Some(d.0.clone()));
    assert_eq!(source.raw_os_error(), Some(libc::ESTALE));
}
#[test]
fn permission_error_names_required_capability_and_handle() {
    let d = Temp::new();
    let mut f = fake(&d.0);
    f.open_errno = Some(libc::EPERM);
    let e = run(&info(b"a"), &table(&f)).unwrap_err();
    assert!(e.to_string().contains("CAP_DAC_READ_SEARCH"), "{e}");
    let ClamonaccError::FidResolution {
        mnt_id,
        handle,
        source,
        ..
    } = e
    else {
        panic!("{e}")
    };
    assert_eq!(mnt_id, 71);
    assert_eq!(handle, [0x80, 0x90, 0xa0]);
    assert_eq!(source.raw_os_error(), Some(libc::EPERM));
}
#[test]
fn moved_directory_outside_watch_uses_component_containment() {
    let d = Temp::new();
    fs::create_dir(d.0.join("watch")).unwrap();
    fs::create_dir(d.0.join("watch-other")).unwrap();
    let mut f = fake(&d.0);
    f.directory = d.0.join("watch-other");
    let mut t = table(&f);
    t.watch_roots = vec![d.0.join("watch")];
    assert_eq!(run(&info(b"a"), &t).unwrap(), ResolvedPath::OutsideWatch);
}
#[test]
fn wrong_mount_root_is_outside_watch() {
    let d = Temp::new();
    let mut f = fake(&d.0);
    f.root = d.0.join("other-mount");
    assert_eq!(
        run(&info(b"a"), &table(&f)).unwrap(),
        ResolvedPath::OutsideWatch
    );
}
#[test]
fn invalid_names_cannot_escape_directory() {
    let d = Temp::new();
    let f = fake(&d.0);
    for n in [
        b"".as_slice(),
        b"..",
        b"../escape",
        b"/absolute",
        b"a/b",
        b"a\0b",
    ] {
        assert!(run(&info(n), &table(&f)).is_err(), "{n:?}");
    }
}
#[test]
fn dot_name_refers_to_directory_itself() {
    let d = Temp::new();
    let f = fake(&d.0);
    assert_eq!(
        run(&info(b"."), &table(&f)).unwrap(),
        ResolvedPath::Found(d.0.clone())
    );
}
#[test]
fn non_dfid_name_kind_is_refused() {
    let d = Temp::new();
    let f = fake(&d.0);
    let i = info(b"a");
    let Info::Fid { fid, .. } = &i else {
        unreachable!()
    };
    assert!(resolve_dfid(99, fid, &table(&f)).is_err());
    let mut bad = info(b"a");
    let Info::Fid { kind, .. } = &mut bad else {
        unreachable!()
    };
    *kind = 1;
    assert!(run(&bad, &table(&f)).is_err());
}
#[test]
fn duplicate_fsid_does_not_guess_a_mount() {
    let d = Temp::new();
    let f = fake(&d.0);
    let mut t = table(&f);
    t.mounts.push(Mount {
        fsid: [17, -9],
        mnt_id: 72,
    });
    assert!(run(&info(b"a"), &t).is_err());
}
#[test]
fn mount_lookup_failure_retains_errno() {
    let d = Temp::new();
    let mut f = fake(&d.0);
    f.root_errno = Some(libc::EIO);
    let e = run(&info(b"a"), &table(&f)).unwrap_err();
    let ClamonaccError::FidResolution { mnt_id, source, .. } = e else {
        panic!("{e}")
    };
    assert_eq!(mnt_id, 71);
    assert_eq!(source.raw_os_error(), Some(libc::EIO));
}
#[test]
fn default_readlink_keeps_descriptor_borrowed() {
    struct RealLink;
    impl HandleResolver for RealLink {
        fn open_by_handle(&self, _: u64, _: &[u8]) -> Result<OwnedFd, ClamonaccError> {
            unreachable!()
        }
        fn mount_root(&self, _: u64) -> Result<PathBuf, ClamonaccError> {
            unreachable!()
        }
    }
    let d = Temp::new();
    let fd = File::open(&d.0).unwrap();
    assert_eq!(RealLink.path_for_fd(fd.as_fd()).unwrap(), d.0);
    assert!(fd.metadata().unwrap().is_dir());
}

/// A resolver that answers with fixed paths, whatever the handle: to check
/// which of them resolve_dfid refuses.
struct Answer {
    mount_root: Option<PathBuf>,
    link: PathBuf,
    directory: PathBuf,
}
impl HandleResolver for Answer {
    fn mount_root(&self, _: u64) -> Result<PathBuf, ClamonaccError> {
        self.mount_root
            .clone()
            .ok_or_else(|| ClamonaccError::Blocked {
                reason: "mount table suspended".into(),
            })
    }
    fn open_by_handle(&self, _: u64, _: &[u8]) -> Result<OwnedFd, ClamonaccError> {
        Ok(File::open(&self.directory).unwrap().into())
    }
    fn path_for_fd(&self, _: BorrowedFd<'_>) -> Result<PathBuf, ClamonaccError> {
        Ok(self.link.clone())
    }
}

fn refused(
    info: &Info,
    resolver: &dyn HandleResolver,
    watch_roots: Vec<PathBuf>,
) -> ClamonaccError {
    let table = MountTable {
        resolver,
        mounts: vec![Mount {
            fsid: [17, -9],
            mnt_id: 71,
        }],
        watch_roots,
    };
    run(info, &table).unwrap_err()
}

#[test]
fn an_empty_directory_handle_is_refused_before_any_lookup() {
    let t = Temp::new();
    let f = fake(&t.0);
    let Info::Fid { kind, fid } = info(b"child") else {
        panic!()
    };
    let empty = Fid {
        handle: Vec::new(),
        ..fid
    };
    let error = resolve_dfid(kind, &empty, &table(&f)).unwrap_err();
    // The mount the record's fsid names is reported, and nothing was opened.
    assert!(
        error.to_string().contains(
            "validating DFID_NAME, mount 71, root None, handle []: empty directory handle"
        ),
        "{error}"
    );
}

#[test]
fn a_watch_root_that_is_not_an_absolute_namespace_path_is_refused() {
    let t = Temp::new();
    let f = fake(&t.0);
    let mut nul = b"/tmp/\0root".to_vec();
    for root in [
        "relative/root".into(),
        "/tmp/../root".into(),
        OsString::from_vec(std::mem::take(&mut nul)).into(),
    ] {
        let error = refused(&info(b"child"), &f, vec![root]);
        assert!(
            error
                .to_string()
                .contains("watch roots must be absolute paths without '..' or NUL"),
            "{error}"
        );
        assert!(matches!(
            error,
            ClamonaccError::FidResolution { source, .. } if source.kind() == io::ErrorKind::InvalidData
        ));
    }
}

#[test]
fn a_mount_root_or_a_resolved_directory_that_is_not_absolute_is_refused() {
    let t = Temp::new();
    for (mount_root, link, operation) in [
        (
            Some(PathBuf::from("relative/mnt")),
            t.0.clone(),
            "validating mount root",
        ),
        (
            Some(PathBuf::from("/")),
            PathBuf::from("relative/dir"),
            "validating resolved directory",
        ),
    ] {
        let answer = Answer {
            mount_root: mount_root.clone(),
            link,
            directory: t.0.clone(),
        };
        let error = refused(&info(b"child"), &answer, vec![t.0.clone()]);
        let ClamonaccError::FidResolution {
            operation: named,
            root,
            source,
            ..
        } = &error
        else {
            panic!("{error}")
        };
        assert_eq!(named, operation, "{error}");
        // The path refused is reported with the mount root it hangs from.
        assert_eq!(root.as_deref(), mount_root.as_deref(), "{error}");
        assert!(source.kind() == io::ErrorKind::InvalidData, "{error}");
    }
}

#[test]
fn a_mount_lookup_failure_that_is_no_io_failure_stays_the_cause() {
    let t = Temp::new();
    let answer = Answer {
        mount_root: None,
        link: t.0.clone(),
        directory: t.0.clone(),
    };
    let error = refused(&info(b"child"), &answer, vec![t.0.clone()]);
    let ClamonaccError::FidResolution {
        operation,
        root,
        source,
        ..
    } = &error
    else {
        panic!("{error}")
    };
    assert_eq!(operation, "looking up mount root");
    assert!(root.is_none());
    assert!(matches!(
        source
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<ClamonaccError>()),
        Some(ClamonaccError::Blocked { .. })
    ));
}

#[test]
fn an_injected_resolver_keeps_directories_and_registers_no_mount() {
    struct Injected;
    impl HandleResolver for Injected {
        fn open_by_handle(&self, _: u64, _: &[u8]) -> Result<OwnedFd, ClamonaccError> {
            unreachable!("an injected identity is a descriptor, never opened")
        }
        fn mount_root(&self, _: u64) -> Result<PathBuf, ClamonaccError> {
            unreachable!("an injected resolver supplies its mounts directly")
        }
    }
    let d = Temp::new();
    let directory = File::open(&d.0).unwrap();
    let DirectoryAnchor::Descriptor(retained) =
        Injected.retain_directory(directory.as_fd()).unwrap()
    else {
        panic!("an injected identity is a descriptor")
    };
    let same = retained.try_clone().unwrap();
    assert!(File::from(same).metadata().unwrap().is_dir());
    // Reopened, it is a new descriptor for the same directory.
    let reopened = Injected
        .reopen_directory(&DirectoryAnchor::Descriptor(retained))
        .unwrap();
    assert_eq!(
        std::fs::read_link(format!("/proc/self/fd/{}", reopened.as_raw_fd())).unwrap(),
        d.0
    );
    assert!(Injected
        .register_roots(&[d.0.clone(), PathBuf::from("/srv")])
        .unwrap()
        .is_empty());
}
