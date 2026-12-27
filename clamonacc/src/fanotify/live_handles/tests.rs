use super::*;
use std::{os::fd::AsFd, os::unix::fs::MetadataExt};

/// One line of /proc/self/mountinfo in the kernel's field order. Field 0 is
/// the mount id and field 4 the mount point, octal-escaped.
fn line(id: &str, root: &str) -> Vec<u8> {
    format!("{id} 26 0:24 / {root} rw,noatime shared:1 - ext4 /dev/sda1 rw\n").into_bytes()
}

/// What a lookup answered, with its error reduced to text: `io::Error` does
/// not compare.
fn found(result: Option<io::Result<PathBuf>>) -> Option<Result<PathBuf, String>> {
    result.map(|result| result.map_err(|error| error.to_string()))
}

fn errno(error: &ClamonaccError) -> Option<i32> {
    match error {
        ClamonaccError::Io { source, .. } => source.raw_os_error(),
        other => panic!("not an I/O failure: {other:?}"),
    }
}

struct Temp(PathBuf);
impl Temp {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "clamonacc-handles-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// CAP_DAC_READ_SEARCH, as a bit of the effective set.
const CAP_DAC_READ_SEARCH: u64 = 1 << 2;

/// Whether this process may call open_by_handle_at. Read from the process,
/// never assumed: the same test runs with and without the capability.
fn may_open_by_handle() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                let value = line.strip_prefix("CapEff:")?;
                u64::from_str_radix(value.trim(), 16).ok()
            })
        })
        .is_some_and(|effective| effective & CAP_DAC_READ_SEARCH != 0)
}

#[test]
fn capture_registers_previously_unlisted_mount_with_one_anchor() {
    let resolver = LinuxHandleResolver::default();
    let directory = File::open(std::env::temp_dir()).unwrap();
    // The same case occurs when FTS_XDEV yields a foreign mountpoint:
    // only the enclosing watch root's mount was registered at startup.
    for _ in 0..2 {
        let retained = resolver.retain_directory(directory.as_fd()).unwrap();
        let DirectoryAnchor::Handle { mnt_id, bytes } = retained else {
            panic!("production must store handles, not per-directory descriptors");
        };
        assert!(!bytes.is_empty());
        assert!(std::env::temp_dir().starts_with(resolver.mount_root(mnt_id).unwrap()));
    }
    assert_eq!(resolver.mounts.lock().unwrap().anchors.len(), 1);
}

/// Every mount kept holds a descriptor, so their number is bounded. One too
/// many is that mount's own loss. None is dropped to make room, even when it
/// is no longer mounted: watched directories refer to it by its number, which
/// the kernel gives to another mount once nothing holds it.
#[test]
fn a_mount_beyond_the_bound_is_refused_and_none_kept_is_dropped() {
    let resolver = LinuxHandleResolver::default();
    resolver.bound_mounts(1);
    let unmounted = u64::MAX;
    resolver
        .mounts
        .lock()
        .unwrap()
        .anchors
        .insert(unmounted, ("/".into(), File::open("/").unwrap()));
    let directory = File::open(std::env::temp_dir()).unwrap();
    let error = resolver.retain_directory(directory.as_fd()).unwrap_err();
    assert_eq!(errno(&error), Some(libc::EOPNOTSUPP), "{error}");
    let kept: Vec<u64> = resolver
        .mounts
        .lock()
        .unwrap()
        .anchors
        .keys()
        .copied()
        .collect();
    assert_eq!(kept, [unmounted]);
}

#[test]
fn mountinfo_root_decodes_the_escaped_mount_point_of_the_named_mount() {
    let mut table = line("7", "/");
    table.extend(line("42", "/srv/with\\040space"));
    table.extend(line("43", "/srv/back\\134slash"));
    table.extend(line("44", "/srv/caf\\303\\251"));
    let root = |id: &str| found(mountinfo_root(&table, id.parse().unwrap()));
    assert_eq!(root("7"), Some(Ok("/".into())));
    assert_eq!(root("42"), Some(Ok("/srv/with space".into())));
    assert_eq!(root("43"), Some(Ok("/srv/back\\slash".into())));
    let cafe = PathBuf::from(std::ffi::OsString::from_vec(b"/srv/caf\xc3\xa9".to_vec()));
    assert_eq!(root("44"), Some(Ok(cafe)));
    // The kernel compares the mount id numerically, and only field 0 is one.
    assert_eq!(root("4"), None, "no prefix match on the id");
    assert_eq!(root("420"), None, "no suffix match on the id");
    // A line whose id is not a number cannot match, even when it looks like it.
    let unparsable = line("x42", "/srv/nowhere");
    assert_eq!(found(mountinfo_root(&unparsable, 42)), None);
    // A matching line without a mount point is skipped, not guessed.
    let short = b"9 1 0:24 /\n".to_vec();
    assert_eq!(found(mountinfo_root(&short, 9)), None);
    assert_eq!(found(mountinfo_root(&[], 1)), None);
}

#[test]
fn a_truncated_invalid_or_overflowing_mount_escape_is_an_error() {
    for (mount_point, reason) in [
        ("/a\\04", "truncated mount escape"),
        ("/a\\", "truncated mount escape"),
        ("/a\\08a", "invalid mount escape"),
        ("/a\\777", "mount escape overflow"),
    ] {
        let table = line("5", mount_point);
        let error = mountinfo_root(&table, 5).unwrap().unwrap_err();
        assert_eq!(error.to_string(), reason, "{mount_point:?}");
    }
    // Every other escape stands for one byte, and the octal digits are exact.
    let mut table = line("6", "/\\001\\177x");
    table.extend(line("8", "/tmp"));
    let control = PathBuf::from(std::ffi::OsString::from_vec(b"/\x01\x7fx".to_vec()));
    assert_eq!(found(mountinfo_root(&table, 6)), Some(Ok(control)));
    assert_eq!(
        found(mountinfo_root(&table, 8)),
        Some(Ok("/tmp".into())),
        "the line after an escaped one is still found"
    );
}

#[test]
fn roots_on_one_mount_are_registered_once_and_a_missing_root_is_loud() {
    let temp = Temp::new("roots");
    for name in ["a", "b"] {
        std::fs::create_dir(temp.0.join(name)).unwrap();
    }
    let resolver = LinuxHandleResolver::default();
    let mounts = resolver
        .register_roots(&[temp.0.join("a"), temp.0.join("b")])
        .unwrap();
    assert_eq!(mounts.len(), 1, "one mount, one entry");
    let registered = resolver.mounts.lock().unwrap();
    assert_eq!(registered.anchors.len(), 1);
    drop(registered);
    let root = resolver.mount_root(mounts[0].mnt_id).unwrap();
    assert!(temp.0.join("b").starts_with(&root), "{root:?}");
    // A fresh startup snapshot replaces the one before it, mount for mount.
    let again = resolver.register_roots(&[temp.0.join("b")]).unwrap();
    assert_eq!(again.len(), 1);
    assert_eq!(resolver.mount_root(again[0].mnt_id).unwrap(), root);
    // A root that cannot be opened names itself.
    let missing = temp.0.join("missing");
    let error = resolver
        .register_roots(std::slice::from_ref(&missing))
        .unwrap_err();
    assert!(
        error.to_string().contains(&format!("{missing:?}")),
        "{error}"
    );
    assert_eq!(errno(&error), Some(libc::ENOENT));
}

#[test]
fn an_unregistered_mount_is_stale_and_a_malformed_handle_is_invalid() {
    let resolver = LinuxHandleResolver::default();
    let error = resolver.mount_root(u64::MAX).unwrap_err();
    assert_eq!(errno(&error), Some(libc::ESTALE));
    assert!(
        error
            .to_string()
            .contains("mount 18446744073709551615 not registered"),
        "{error}"
    );
    // A handle is the 8-byte native header followed by exactly the length
    // the header declares. Anything else is refused before any syscall.
    let mut declared = 4u32.to_ne_bytes().to_vec();
    declared.extend_from_slice(&1i32.to_ne_bytes());
    declared.extend_from_slice(&[0x11, 0x22, 0x33]);
    for handle in [
        &b""[..],
        &declared[..7],
        declared.as_slice(),
        &declared[..4],
    ] {
        let error = resolver.open_by_handle(4, handle).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("invalid file handle for mount 4"),
            "{handle:?}: {error}"
        );
        assert_eq!(errno(&error), Some(libc::EINVAL), "{handle:?}");
    }
    // A well-formed handle for a mount that was never registered.
    let error = resolver.open_by_handle(4, &[0; 8]).unwrap_err();
    assert!(
        error.to_string().contains("mount 4 not registered"),
        "{error}"
    );
    assert_eq!(errno(&error), Some(libc::ESTALE));
}

#[test]
fn a_retained_handle_reopens_its_directory_only_with_the_capability() {
    let temp = Temp::new("reopen");
    let directory = File::open(&temp.0).unwrap();
    let resolver = LinuxHandleResolver::default();
    let DirectoryAnchor::Handle { mnt_id, bytes } =
        resolver.retain_directory(directory.as_fd()).unwrap()
    else {
        panic!("production must store handles, not per-directory descriptors");
    };
    // The length in the header is the payload's, and the mount is the directory's.
    assert_eq!(
        u32::from_ne_bytes(bytes[..4].try_into().unwrap()) as usize,
        bytes.len() - 8
    );
    assert!(temp.0.starts_with(resolver.mount_root(mnt_id).unwrap()));
    let expected = temp.0.canonicalize().unwrap();
    if may_open_by_handle() {
        let reopened = resolver.open_by_handle(mnt_id, &bytes).unwrap();
        let name = format!("/proc/self/fd/{}", reopened.as_raw_fd());
        assert_eq!(std::fs::read_link(name).unwrap(), expected);
        // The trait's way in, for a consumer holding the anchor.
        let again = resolver
            .reopen_directory(&DirectoryAnchor::Handle {
                mnt_id,
                bytes: bytes.clone(),
            })
            .unwrap();
        assert_eq!(
            File::from(again).metadata().unwrap().ino(),
            std::fs::metadata(&temp.0).unwrap().ino()
        );
    } else {
        let error = resolver.open_by_handle(mnt_id, &bytes).unwrap_err();
        assert_eq!(errno(&error), Some(libc::EPERM), "{error}");
        assert!(
            error.to_string().contains(&format!(
                "open_by_handle_at mount {mnt_id} (requires CAP_DAC_READ_SEARCH)"
            )),
            "{error}"
        );
        let error = resolver
            .reopen_directory(&DirectoryAnchor::Handle {
                mnt_id,
                bytes: bytes.clone(),
            })
            .unwrap_err();
        assert!(error.to_string().contains("CAP_DAC_READ_SEARCH"), "{error}");
    }
}

#[test]
fn a_directory_on_a_filesystem_without_file_handles_is_not_retained() {
    let resolver = LinuxHandleResolver::default();
    // procfs and sysfs export no file handles, on every Linux.
    let directory = File::open("/proc/self").unwrap();
    let error = resolver.retain_directory(directory.as_fd()).unwrap_err();
    assert!(
        matches!(errno(&error), Some(libc::EOPNOTSUPP | libc::ENOSYS)),
        "{error}"
    );
    assert!(
        error
            .to_string()
            .contains("retaining DDD directory file handle"),
        "{error}"
    );
    assert!(resolver.mounts.lock().unwrap().anchors.is_empty());
}

#[test]
fn a_handle_lookup_retries_transient_inode_reuse_but_does_not_forgive_oom() {
    let mut attempts = 0;
    let result: io::Result<()> = lookup_handle(|| {
        attempts += 1;
        Err(io::Error::from_raw_os_error(if attempts == 1 {
            libc::ENOMEM
        } else {
            libc::ESTALE
        }))
    });
    assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::ESTALE));
    assert_eq!(attempts, 2);
    let mut attempts = 0;
    let result: io::Result<()> = lookup_handle(|| {
        attempts += 1;
        Err(io::Error::from_raw_os_error(libc::ENOMEM))
    });
    assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::ENOMEM));
    assert_eq!(attempts, 16);
    for errno in [libc::EPERM, libc::EINVAL, libc::EMFILE, libc::EIO] {
        let mut attempts = 0;
        let result: io::Result<()> = lookup_handle(|| {
            attempts += 1;
            Err(io::Error::from_raw_os_error(errno))
        });
        assert_eq!(result.unwrap_err().raw_os_error(), Some(errno));
        assert_eq!(attempts, 1);
    }
}

#[test]
fn dfid_resolution_sees_a_mount_retained_after_startup() {
    use crate::fanotify::{
        decoder::Fid,
        resolve::{resolve_dfid, MountTable, ResolvedPath},
    };
    let temp = Temp::new("late-mount");
    let path = temp.0.canonicalize().unwrap();
    let resolver = LinuxHandleResolver::default();
    let table = MountTable {
        resolver: &resolver,
        mounts: resolver.register_roots(&["/proc".into()]).unwrap(),
        watch_roots: vec![path.clone()],
    };
    // Read the event's filesystem ID independently of the resolver under test.
    let fsid = LinuxHandleResolver::default()
        .register_roots(std::slice::from_ref(&path))
        .unwrap()[0]
        .fsid;
    // DDD marks directories through O_PATH descriptors. A regular File
    // here would hide kernels that reject an O_PATH mount descriptor.
    use std::os::unix::fs::OpenOptionsExt;
    let directory = File::options()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(&path)
        .unwrap();
    let DirectoryAnchor::Handle { bytes, .. } =
        resolver.retain_directory(directory.as_fd()).unwrap()
    else {
        panic!("expected a Linux directory handle");
    };
    let fid = Fid {
        fsid,
        handle_type: i32::from_ne_bytes(bytes[4..8].try_into().unwrap()),
        handle: bytes[8..].to_vec(),
        name: Some("child".into()),
    };
    let result = resolve_dfid(2, &fid, &table);
    if may_open_by_handle() {
        assert_eq!(result.unwrap(), ResolvedPath::Found(path.join("child")));
    } else {
        // Without the capability we must still reach the handle lookup.
        assert!(
            matches!(result, Err(ClamonaccError::FidResolution { source, .. })
            if source.raw_os_error() == Some(libc::EPERM))
        );
    }
}
