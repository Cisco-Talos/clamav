//! Watched mount registry and privileged open_by_handle_at boundary. Watch
//! descriptors stay owned until all DDD/extra-scan consumers have stopped.
#![allow(unsafe_code)]
use super::resolve::{DirectoryAnchor, HandleResolver, Mount};
use crate::error::ClamonaccError;
use std::{
    collections::HashMap,
    fs::File,
    io,
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
        unix::ffi::OsStringExt,
    },
    path::PathBuf,
    sync::{Arc, Mutex},
};
/// Publish a filesystem ID and its open mount anchor under the same lock.
/// Readers keep just the IDs while resolving an event, never the lock.
#[derive(Default)]
struct MountRegistry {
    anchors: HashMap<u64, (PathBuf, File)>,
    ids: Arc<Vec<Mount>>,
}

#[derive(Default)]
pub struct LinuxHandleResolver {
    mounts: Mutex<MountRegistry>,
    /// The most mounts to keep a descriptor for; no bound until it is set.
    most: std::sync::OnceLock<usize>,
}
/// The kernel mount ID distinguishes bind mounts of the same filesystem.
pub(crate) fn mount_id(fd: &impl AsRawFd) -> io::Result<u64> {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))?;
    info.lines()
        .find_map(|line| line.strip_prefix("mnt_id:")?.trim().parse().ok())
        .ok_or_else(|| io::Error::other("fdinfo missing mnt_id"))
}

fn filesystem_id(fd: &impl AsRawFd) -> Result<[i32; 2], ClamonaccError> {
    let mut stat = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fd is open for the call; stat is writable, aligned
    // storage for one statfs. assume_init below runs only after a
    // successful fstatfs, which fills the whole struct.
    if unsafe { libc::fstatfs(fd.as_raw_fd(), stat.as_mut_ptr()) } < 0 {
        return Err(error(
            "reading mount filesystem ID",
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: fstatfs returned success and initialized the entire struct.
    let stat = unsafe { stat.assume_init() };
    // SAFETY: on Linux fsid_t is `{ __val: [c_int; 2] }`, 8 bytes, and
    // c_int is i32; libc keeps the field private, so its bytes are read
    // as [i32; 2]. The source is a live, initialized fsid_t; the read
    // is unaligned-safe and copies. (The size equality is a fact about
    // libc's definition, not checked here.)
    Ok(unsafe {
        std::ptr::read_unaligned((&stat.f_fsid as *const libc::fsid_t).cast::<[i32; 2]>())
    })
}

/// The number of mounts a mountinfo file lists.
pub(crate) fn mounts_listed(mountinfo: &[u8]) -> usize {
    mountinfo
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .count()
}
fn error(context: impl Into<String>, source: io::Error) -> ClamonaccError {
    ClamonaccError::Io {
        context: context.into(),
        source,
    }
}
fn decode_mount(value: &[u8]) -> io::Result<PathBuf> {
    let mut result = Vec::new();
    let mut i = 0;
    while i < value.len() {
        if value[i] == b'\\' {
            let digits = value
                .get(i + 1..i + 4)
                .ok_or_else(|| io::Error::other("truncated mount escape"))?;
            if !digits.iter().all(|b| matches!(b, b'0'..=b'7')) {
                return Err(io::Error::other("invalid mount escape"));
            }
            let n = (u16::from(digits[0] - b'0') * 64)
                + (u16::from(digits[1] - b'0') * 8)
                + u16::from(digits[2] - b'0');
            result.push(u8::try_from(n).map_err(|_| io::Error::other("mount escape overflow"))?);
            i += 4;
        } else {
            result.push(value[i]);
            i += 1;
        }
    }
    Ok(std::ffi::OsString::from_vec(result).into())
}
/// mountinfo field 4 is the mount point inside the namespace, octal-escaped.
/// Field 0 is the mount id; a line whose id is absent or unparsable cannot
/// match, mirroring the kernel's own numeric comparison.
fn mountinfo_root(mountinfo: &[u8], mnt_id: u64) -> Option<io::Result<PathBuf>> {
    mountinfo.split(|b| *b == b'\n').find_map(|line| {
        let fields: Vec<_> = line.split(|b| *b == b' ').collect();
        let matched = fields
            .first()
            .and_then(|b| std::str::from_utf8(b).ok())
            .and_then(|s| s.parse::<u64>().ok())
            == Some(mnt_id);
        matched.then(|| fields.get(4).map(|value| decode_mount(value)))?
    })
}
// Keep genuine allocation failure fatal. Some kernels also return ENOMEM
// while a stale inode number is being reused; a new lookup can then identify
// the existing ESTALE outcome. This helper runs only in blocking operations.
fn lookup_handle<T>(mut lookup: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for attempt in 0..16 {
        match lookup() {
            Err(error) if error.raw_os_error() == Some(libc::ENOMEM) && attempt < 15 => {
                std::thread::sleep(std::time::Duration::from_millis(1 << attempt.min(6)));
            }
            result => return result,
        }
    }
    unreachable!("last lookup always returns")
}
impl HandleResolver for LinuxHandleResolver {
    fn retain_directory(&self, fd: BorrowedFd<'_>) -> Result<DirectoryAnchor, ClamonaccError> {
        // Linux MAX_HANDLE_SZ is 128. Include its 8-byte native header and
        // use usize storage so the file_handle pointer is naturally aligned.
        let mut storage = vec![0usize; 136usize.div_ceil(std::mem::size_of::<usize>())];
        let handle = storage.as_mut_ptr().cast::<libc::file_handle>();
        let mut mount_id = 0;
        // SAFETY: handle is the start of `storage`, which is zero-initialized,
        // at least size_of::<file_handle>() bytes, and aligned for it (usize
        // alignment exceeds file_handle's). No reference to storage exists, so
        // this raw write to the header field is the only access.
        unsafe {
            (*handle).handle_bytes = 128;
        }
        // SAFETY: fd is borrowed and open for the call; the empty C string is
        // NUL terminated (AT_EMPTY_PATH names fd itself); handle points to
        // 136 writable bytes (8-byte header + the 128 bytes handle_bytes
        // promises the kernel); mount_id is a live c_int. The kernel writes
        // within handle_bytes, or fails with EOVERFLOW if the handle is larger.
        let rc = unsafe {
            libc::name_to_handle_at(
                fd.as_raw_fd(),
                c"".as_ptr(),
                handle,
                &mut mount_id,
                libc::AT_EMPTY_PATH,
            )
        };
        if rc < 0 {
            return Err(error(
                "retaining DDD directory file handle",
                io::Error::last_os_error(),
            ));
        }
        // SAFETY: name_to_handle_at succeeded, so the header is the kernel's.
        // handle is still the start of the live, initialized storage. The
        // reported size is not trusted: it is bounded by 128 just below,
        // before it is used for anything.
        let size = unsafe { (*handle).handle_bytes as usize };
        if size > 128 || mount_id < 0 {
            return Err(error(
                "invalid retained directory file handle",
                io::Error::from_raw_os_error(libc::EINVAL),
            ));
        }
        let mut mounts = self
            .mounts
            .lock()
            .map_err(|_| error("mount snapshot poisoned", io::Error::other("lock poisoned")))?;
        if !mounts.anchors.contains_key(&(mount_id as u64)) {
            let most = self.most.get().copied().unwrap_or(usize::MAX);
            if mounts.anchors.len() >= most {
                // One mount's loss, reported and left unwatched: without a
                // bound mounts would use up what the scans need to open. None
                // is dropped for it. Watched directories refer to a mount by
                // its number, which stays its own only while this holds it.
                return Err(error(
                    format!("keeping more than {most} mounts under the limit of open files"),
                    io::Error::from_raw_os_error(libc::EOPNOTSUPP),
                ));
            }
            // FTS_XDEV yields a foreign mountpoint itself. It still receives
            // paired marks, so retain one anchor for that newly encountered
            // mount. open_by_handle_at can reject an O_PATH mount fd,
            // so reopen the pinned directory as we do for startup roots.
            // Duplicating the descriptor would preserve O_PATH.
            let mountinfo = std::fs::read("/proc/self/mountinfo")
                .map_err(|e| error("reading newly encountered DDD mount", e))?;
            let root = mountinfo_root(&mountinfo, mount_id as u64)
                .ok_or_else(|| {
                    error(
                        format!("new directory mount {mount_id} disappeared"),
                        io::Error::from_raw_os_error(libc::ESTALE),
                    )
                })?
                .map_err(|e| error(format!("decoding new directory mount {mount_id}"), e))?;
            let anchor = File::open(crate::worker::proc_fd(&fd))
                .map_err(|e| error(format!("retaining directory mount {mount_id}"), e))?;
            let mount = Mount {
                fsid: filesystem_id(&anchor)?,
                mnt_id: mount_id as u64,
            };
            mounts.anchors.insert(mount.mnt_id, (root, anchor));
            Arc::make_mut(&mut mounts.ids).push(mount);
        }
        // SAFETY: size <= 128 was checked above, so 8 + size <= 136 bytes, all
        // inside `storage`, which is initialized (zeroed, then written by the
        // kernel). The slice is copied out at once; nothing else touches
        // storage while it is alive.
        let bytes = unsafe { std::slice::from_raw_parts(handle.cast::<u8>(), 8 + size) }.to_vec();
        Ok(DirectoryAnchor::Handle {
            mnt_id: mount_id as u64,
            bytes,
        })
    }

    fn bound_mounts(&self, most: usize) {
        let _ = self.most.set(most);
    }
    fn register_roots(&self, roots: &[PathBuf]) -> Result<Vec<Mount>, ClamonaccError> {
        let mountinfo =
            std::fs::read("/proc/self/mountinfo").map_err(|e| error("reading mountinfo", e))?;
        let mut snapshot = HashMap::new();
        let mut registered = Vec::<Mount>::new();
        for root in roots {
            let file =
                File::open(root).map_err(|e| error(format!("opening mount anchor {root:?}"), e))?;
            let id =
                mount_id(&file).map_err(|e| error(format!("reading mount id for {root:?}"), e))?;
            if registered.iter().any(|m| m.mnt_id == id) {
                continue;
            }
            let root_path = mountinfo_root(&mountinfo, id)
                .ok_or_else(|| {
                    error(
                        format!("mount {id} disappeared for {root:?}"),
                        io::Error::from_raw_os_error(libc::ESTALE),
                    )
                })?
                .map_err(|e| error(format!("decoding mount {id}"), e))?;
            registered.push(Mount {
                fsid: filesystem_id(&file)?,
                mnt_id: id,
            });
            snapshot.insert(id, (root_path, file));
        }
        *self
            .mounts
            .lock()
            .map_err(|_| error("mount snapshot poisoned", io::Error::other("lock poisoned")))? =
            MountRegistry {
                anchors: snapshot,
                ids: Arc::new(registered.clone()),
            };
        Ok(registered)
    }
    fn current_mounts(&self) -> Result<Option<Arc<Vec<Mount>>>, ClamonaccError> {
        let mounts = self
            .mounts
            .lock()
            .map_err(|_| error("mount snapshot poisoned", io::Error::other("lock poisoned")))?;
        Ok(Some(Arc::clone(&mounts.ids)))
    }
    fn mount_root(&self, id: u64) -> Result<PathBuf, ClamonaccError> {
        self.mounts
            .lock()
            .map_err(|_| error("mount snapshot poisoned", io::Error::other("lock poisoned")))?
            .anchors
            .get(&id)
            .map(|(p, _)| p.clone())
            .ok_or_else(|| {
                error(
                    format!("mount {id} not registered"),
                    io::Error::from_raw_os_error(libc::ESTALE),
                )
            })
    }
    fn open_by_handle(&self, id: u64, handle: &[u8]) -> Result<OwnedFd, ClamonaccError> {
        if handle.len() < 8
            || u32::from_ne_bytes(handle[..4].try_into().unwrap()) as usize != handle.len() - 8
        {
            return Err(error(
                format!("invalid file handle for mount {id}"),
                io::Error::from_raw_os_error(libc::EINVAL),
            ));
        }
        // Copy untrusted bytes into naturally aligned file_handle storage.
        let mut storage = vec![0usize; handle.len().div_ceil(std::mem::size_of::<usize>())];
        // SAFETY: storage is a fresh Vec of at least handle.len() bytes, so
        // the destination is valid for writes of that length and cannot
        // overlap `handle`, a borrowed slice that is a different allocation;
        // u8 copies need no alignment. The source length is handle.len().
        unsafe {
            std::ptr::copy_nonoverlapping(
                handle.as_ptr(),
                storage.as_mut_ptr().cast::<u8>(),
                handle.len(),
            );
        }
        let mounts = self
            .mounts
            .lock()
            .map_err(|_| error("mount snapshot poisoned", io::Error::other("lock poisoned")))?;
        let (_, anchor) = mounts.anchors.get(&id).ok_or_else(|| {
            error(
                format!("mount {id} not registered"),
                io::Error::from_raw_os_error(libc::ESTALE),
            )
        })?;
        // SAFETY: anchor is a File held in the map, whose lock `mounts` still
        // holds, so its descriptor is open for the call. storage is aligned,
        // initialized, and holds a header whose handle_bytes was checked
        // against handle.len() - 8 above, so the kernel reads only inside it
        // (it applies its own limit on handle_bytes and validates the type).
        // The variadic int arguments are narrowed by the kernel to the
        // declared int types. On success the syscall returns a new fd that
        // nothing else owns; it is adopted once below.
        let fd = lookup_handle(|| {
            // SAFETY: mount anchor, aligned storage and flags satisfy the
            // contract documented above on every bounded retry.
            let fd = unsafe {
                libc::syscall(
                    libc::SYS_open_by_handle_at,
                    anchor.as_raw_fd(),
                    storage.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(fd)
            }
        })
        .map_err(|source| {
            error(
                format!("open_by_handle_at mount {id} (requires CAP_DAC_READ_SEARCH)"),
                source,
            )
        })?;
        // SAFETY: the syscall succeeded (fd >= 0, so it fits an i32 fd), and
        // returned a new descriptor that nothing else owns.
        Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
    }
}

#[cfg(test)]
mod tests;
