//! Linux fanotify boundary. Reads are synchronous: use a nonblocking group and
//! readiness (e.g. AsyncFd) in the event loop; this layer never sleeps/retries
//! resource errors. Every received event descriptor has one RAII owner.
pub mod decoder;
pub mod live_handles;
mod passwd;
pub mod process;
pub(crate) mod readiness;
pub mod resolve;
/// Process-signal descriptor adapter, confined to the Linux syscall boundary.
pub mod signals;
use crate::error::ClamonaccError;
use std::{
    collections::HashSet,
    ffi::CString,
    io,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::Path,
};

/// Permission events and directory FIDs require separate kernel groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GroupKind {
    Content,
    Directory,
}
impl GroupKind {
    pub fn init_flags(self) -> u32 {
        let common = libc::FAN_UNLIMITED_QUEUE
            | libc::FAN_UNLIMITED_MARKS
            | libc::FAN_NONBLOCK
            | libc::FAN_CLOEXEC;
        common
            | match self {
                Self::Content => libc::FAN_CLASS_CONTENT,
                Self::Directory => libc::FAN_CLASS_NOTIF | libc::FAN_REPORT_DFID_NAME,
            }
    }
    /// Notifications and directory changes are always subscribed.
    /// Prevention adds only EXEC_PERM, never ACCESS_PERM or OPEN_PERM.
    pub fn mark_mask(self, prevention: bool) -> u64 {
        match self {
            Self::Content => {
                libc::FAN_ACCESS
                    | libc::FAN_OPEN
                    | libc::FAN_CLOSE_WRITE
                    | libc::FAN_EVENT_ON_CHILD
                    | if prevention {
                        libc::FAN_OPEN_EXEC_PERM
                    } else {
                        0
                    }
            }
            Self::Directory => {
                libc::FAN_CREATE | libc::FAN_DELETE | libc::FAN_MOVE | libc::FAN_ONDIR
            }
        }
    }
    /// Does this raw fanotify event mask carry an unanswered permission
    /// request? Only EXEC_PERM is ever subscribed (see `mark_mask`), but every
    /// permission kind the ABI can deliver must be answered, so recognize them
    /// all. (Linux FAN_ALL_PERM_EVENTS omits EXEC_PERM.) One definition for
    /// policy, queue admission, the event loop, and the corrupt-batch deny path.
    pub fn permission_mask(mask: u64) -> bool {
        mask & (libc::FAN_OPEN_EXEC_PERM | libc::FAN_OPEN_PERM | libc::FAN_ACCESS_PERM) != 0
    }
    fn init_operation(self) -> &'static str {
        match self {
            Self::Content => "fanotify_init content",
            Self::Directory => "fanotify_init directory",
        }
    }
    fn mark_operation(self) -> &'static str {
        match self {
            Self::Content => "fanotify_mark content",
            Self::Directory => "fanotify_mark directory",
        }
    }
}
/// Apply the DDD watch to both groups (content only for a mount mark).
/// Add failures undo only marks installed by this call; removal attempts all
/// groups even if one fails. `marked` retains per-group syscall outcomes,
/// including failed rollbacks, so retries attempt only outstanding work.
pub(crate) fn mark_groups<F: Fanotify, const N: usize>(
    fan: &F,
    groups: [(&F::Group, GroupKind); N],
    flags: u32,
    prevention: bool,
    path: &Path,
    marked: &mut [bool; 2],
) -> Result<(), ClamonaccError> {
    let adding = flags & libc::FAN_MARK_ADD != 0;
    let mut installed = Vec::with_capacity(N);
    let mut first_error = None;
    for (group, kind) in groups {
        let slot = match kind {
            GroupKind::Content => 0,
            GroupKind::Directory => 1,
        };
        if marked[slot] == adding {
            continue;
        }
        let result = fan
            .mark(group, flags, kind.mark_mask(prevention), path)
            .map_err(|error| mark_context(kind, path, error));
        match result {
            Ok(()) => {
                marked[slot] = adding;
                installed.push((group, kind, slot));
            }
            Err(error) if adding => {
                let rollback_flags = (flags & !libc::FAN_MARK_ADD) | libc::FAN_MARK_REMOVE;
                let mut rollback_errors = Vec::new();
                for (group, kind, slot) in installed.into_iter().rev() {
                    match fan.mark(group, rollback_flags, kind.mark_mask(prevention), path) {
                        Ok(()) => marked[slot] = false,
                        Err(rollback) => {
                            let rollback = mark_context(kind, path, rollback);
                            if mark_vanished(&rollback) {
                                marked[slot] = false;
                            } else {
                                rollback_errors.push(rollback.to_string());
                            }
                        }
                    }
                }
                return if rollback_errors.is_empty() {
                    Err(error)
                } else {
                    // A rollback failure is never downgraded to a vanished
                    // directory just because the original mark raced deletion.
                    Err(ClamonaccError::Io {
                        context: format!(
                            "{error}; rollback failed: {}",
                            rollback_errors.join("; ")
                        ),
                        source: io::Error::other("paired fanotify watch requires reconciliation"),
                    })
                };
            }
            Err(error) => {
                if mark_vanished(&error) {
                    marked[slot] = false;
                }
                // A fatal failure must not be hidden by an earlier harmless
                // disappearance; keep attempting the other group either way.
                if first_error.as_ref().is_none_or(mark_vanished) {
                    first_error = Some(error);
                }
            }
        }
    }
    first_error.map_or(Ok(()), Err)
}
fn mark_context(kind: GroupKind, path: &Path, error: ClamonaccError) -> ClamonaccError {
    match error {
        ClamonaccError::Syscall { source, .. } => {
            syscall(kind.mark_operation(), Some(path), source)
        }
        error => ClamonaccError::Io {
            context: format!("{} at {path:?}", kind.mark_operation()),
            source: io::Error::other(error),
        },
    }
}
fn mark_vanished(error: &ClamonaccError) -> bool {
    matches!(error, ClamonaccError::Syscall { source, .. }
        if matches!(source.raw_os_error(), Some(libc::ENOENT | libc::ENOTEMPTY | libc::ESTALE)))
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Response {
    Allow,
    Deny,
}
#[derive(Debug, Clone, Copy)]
pub struct FanotifyResponse<'a> {
    pub fd: BorrowedFd<'a>,
    pub response: Response,
}
#[derive(Debug)]
pub struct Event {
    pub metadata: decoder::DecodedEvent,
    /// None for FAN_NOFD (e.g. DFID or overflow); closes on every drop path.
    /// Permission response must be written before dropping this descriptor.
    pub fd: Option<OwnedFd>,
}
pub type Events = Vec<Event>;
pub trait Fanotify: Send + Sync {
    type Group: AsFd + Send + Sync;
    /// Creates a nonblocking group with the flags required by its role.
    fn init(&self, kind: GroupKind) -> Result<Self::Group, ClamonaccError>;
    fn mark(
        &self,
        group: &Self::Group,
        flags: u32,
        mask: u64,
        path: &Path,
    ) -> Result<(), ClamonaccError>;
    fn read(&self, group: &Self::Group, buf: &mut [u8]) -> Result<Events, ClamonaccError>;
    fn respond(
        &self,
        group: &Self::Group,
        response: &FanotifyResponse<'_>,
    ) -> Result<(), ClamonaccError>;
}
/// Only init can create a real group. Arbitrary untrusted byte streams cannot
/// be passed to read and mistaken for kernel-owned descriptor transfers.
#[derive(Debug)]
pub struct Group(OwnedFd, GroupKind);
impl AsFd for Group {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}
#[derive(Default)]
pub struct LinuxFanotify;
/// The step of a group read that failed for one event's file, where the number
/// alone would say that the group is bad.
pub(crate) const EVENT_OPEN: &str = "open of an event's file";
/// Whether an error that would mean a bad group is one event's, the group being
/// open: the buffer is good, so it is what the filesystem of that event's file
/// answered to its open. EFAULT is not among them. For any other error the
/// kernel first returns the events it has already copied; for EFAULT it drops
/// them, and an access among them would be held for as long as the group is
/// open. It stays fatal, as in C, and closing the group releases them.
fn is_event_open(errno: Option<i32>) -> bool {
    matches!(errno, Some(libc::EBADF | libc::EINVAL))
}
/// fstat a descriptor this module handed out, without widening the unsafe
/// surface: the one `libc::fstat` call lives here, beside the reads and
/// writes that produce the descriptors it classifies.
#[allow(unsafe_code)]
pub fn file_kind_of(fd: &dyn std::os::unix::io::AsFd) -> Result<FileKind, ClamonaccError> {
    // SAFETY: stat's second argument is a plain old data struct of the size
    // libc declares; it is fully initialized by value and only written to by
    // the call; fd's descriptor is open for the call (borrowed). Only the
    // mode field of the result is read afterwards.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    if unsafe { libc::fstat(fd.as_fd().as_raw_fd(), &mut stat) } < 0 {
        return Err(syscall("fstat", None, io::Error::last_os_error()));
    }
    Ok(FileKind {
        is_directory: stat.st_mode & libc::S_IFMT == libc::S_IFDIR,
    })
}

/// What `file_kind_of` can tell about a descriptor: whether it names a
/// directory. Callers decide what to do with files and other types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileKind {
    pub is_directory: bool,
}

fn syscall(name: &'static str, path: Option<&Path>, source: io::Error) -> ClamonaccError {
    ClamonaccError::Syscall {
        name,
        path: path.map(Path::to_path_buf),
        source,
    }
}
fn init_with(
    kind: GroupKind,
    call: impl FnOnce(u32, u32) -> io::Result<OwnedFd>,
) -> Result<Group, ClamonaccError> {
    call(
        kind.init_flags(),
        (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as u32,
    )
    .map(|fd| Group(fd, kind))
    .map_err(|e| syscall(kind.init_operation(), None, e))
}
// Syscall boundary: each received descriptor has one RAII owner; buffers
// and borrowed fds remain live for the documented unsafe calls below.
#[allow(unsafe_code)]
impl Fanotify for LinuxFanotify {
    type Group = Group;
    fn init(&self, kind: GroupKind) -> Result<Group, ClamonaccError> {
        init_with(kind, |flags, event_flags| {
            // SAFETY: fanotify_init takes only scalar flags, no pointers. On
            // success the new fd is exclusively owned and adopted exactly once.
            let fd = unsafe { libc::fanotify_init(flags, event_flags) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: successful init returned a new, valid, unowned fd.
            Ok(unsafe { OwnedFd::from_raw_fd(fd) })
        })
    }
    fn mark(
        &self,
        group: &Group,
        flags: u32,
        mask: u64,
        path: &Path,
    ) -> Result<(), ClamonaccError> {
        let cpath = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            syscall(
                group.1.mark_operation(),
                Some(path),
                io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"),
            )
        })?;
        // SAFETY: group's descriptor is open for the call (borrowed); cpath is
        // a CString, so it is NUL-terminated, has no interior NUL (checked by
        // CString::new above) and outlives the call. AT_FDCWD makes a
        // relative path relative to the working directory, as C does.
        let rc = unsafe {
            libc::fanotify_mark(
                group.as_fd().as_raw_fd(),
                flags,
                mask,
                libc::AT_FDCWD,
                cpath.as_ptr(),
            )
        };
        if rc < 0 {
            Err(syscall(
                group.1.mark_operation(),
                Some(path),
                io::Error::last_os_error(),
            ))
        } else {
            Ok(())
        }
    }
    fn read(&self, group: &Group, buf: &mut [u8]) -> Result<Events, ClamonaccError> {
        if buf.len() < 24 {
            return Err(syscall(
                "read",
                None,
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "fanotify buffer needs at least 24 bytes",
                ),
            ));
        }
        let n = loop {
            // SAFETY: buf is a &mut [u8], so it is writable for exactly
            // buf.len() bytes and nothing else aliases it during the call;
            // group's descriptor is open for the call (borrowed). The result
            // is checked, and only the first n bytes are read afterwards.
            let n = unsafe {
                libc::read(
                    group.as_fd().as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                )
            };
            if n >= 0 {
                break n as usize;
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                let open = nix::fcntl::fcntl(group, nix::fcntl::FcntlArg::F_GETFD).is_ok();
                let name = if open && is_event_open(e.raw_os_error()) {
                    EVENT_OPEN
                } else {
                    "read"
                };
                return Err(syscall(name, None, e));
            }
        };
        if n == 0 {
            return Err(syscall(
                "read",
                None,
                io::Error::new(io::ErrorKind::UnexpectedEof, "fanotify group closed"),
            ));
        }
        let bytes = &buf[..n];
        let mut remaining = bytes;
        let mut offset = 0;
        let mut fds = Vec::new();
        let mut seen = HashSet::new();
        let mut masks = Vec::new();
        // Preserve descriptor custody through validation. A malformed later
        // frame cannot erase a permission already delivered by the kernel.
        let decoded = (|| {
            // Adopt before strict version/info validation so a later malformed
            // record drops every descriptor already delivered in this read.
            while !remaining.is_empty() {
                let frame = decoder::frame(remaining, offset)?;
                let raw = decoder::u32_at(frame, 16) as i32;
                let fd = if raw >= 0 {
                    if !seen.insert(raw) {
                        return Err(decoder::invalid(offset + 16, "duplicate event descriptor"));
                    }
                    // SAFETY: `group` can only be made by `init`, which wraps a
                    // fanotify_init descriptor, so these bytes are the kernel's
                    // reply to read(2) and the kernel has installed a new fd,
                    // owned by this process alone, for every nonnegative fd in
                    // a metadata record (fd is at offset 16 in every version).
                    // What is checked here: the frame lies inside the bytes
                    // read, and no number is adopted twice. That the bytes come
                    // from the kernel is not checked at run time; a Group built
                    // over another descriptor (tests do) must not be read from
                    // unless its writer owns the descriptors it names. No
                    // public byte decoder adopts a descriptor.
                    Some(unsafe { OwnedFd::from_raw_fd(raw) })
                } else {
                    None
                };
                fds.push(fd);
                masks.push(u64::from_ne_bytes(
                    frame[8..16].try_into().expect("fixed metadata header"),
                ));
                offset += frame.len();
                remaining = &remaining[frame.len()..];
            }
            decoder::decode(bytes)
        })();
        let metadata = match decoded {
            Ok(metadata) => metadata,
            Err(decode_error) => {
                // Fail closed on corrupt input; attempt every response even if
                // one write fails. Never retry an ambiguous write. Descriptors
                // remain live until all attempts complete, then RAII closes.
                let mut response_error = None;
                for (fd, mask) in fds.iter().zip(masks) {
                    if GroupKind::permission_mask(mask) {
                        if let Some(fd) = fd {
                            if let Err(error) = self.respond(
                                group,
                                &FanotifyResponse {
                                    fd: fd.as_fd(),
                                    response: Response::Deny,
                                },
                            ) {
                                response_error.get_or_insert(error);
                            }
                        }
                    }
                }
                if let Some(error) = response_error {
                    return Err(ClamonaccError::Io {
                        context: format!(
                            "{decode_error}; responding to corrupt fanotify batch: {error}"
                        ),
                        source: io::Error::other(error),
                    });
                }
                return Err(decode_error);
            }
        };
        Ok(metadata
            .into_iter()
            .zip(fds)
            .map(|(metadata, fd)| Event { metadata, fd })
            .collect())
    }
    fn respond(&self, group: &Group, r: &FanotifyResponse<'_>) -> Result<(), ClamonaccError> {
        let mut bytes = [0; 8];
        bytes[..4].copy_from_slice(&r.fd.as_raw_fd().to_ne_bytes());
        bytes[4..].copy_from_slice(
            &(match r.response {
                Response::Allow => 1u32,
                Response::Deny => 2u32,
            })
            .to_ne_bytes(),
        );
        loop {
            // SAFETY: bytes is a live, initialized [u8; 8], and the length
            // passed is its size; group's descriptor is open for the call
            // (borrowed). The event fd is only written into the buffer as an
            // integer, never used as a descriptor by this call.
            let n = unsafe {
                libc::write(
                    group.as_fd().as_raw_fd(),
                    bytes.as_ptr().cast(),
                    bytes.len(),
                )
            };
            if n == 8 {
                return Ok(());
            }
            let e = if n < 0 {
                io::Error::last_os_error()
            } else {
                io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!("short fanotify response: {n}/8 bytes"),
                )
            };
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(syscall("write", None, e));
            }
        }
    }
}
#[cfg(test)]
mod tests;
