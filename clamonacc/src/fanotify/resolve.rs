//! Safe, injected DFID_NAME resolution. Live handle syscalls remain privileged.
#![deny(unsafe_code)]
use super::decoder::Fid;
use crate::error::ClamonaccError;
use std::{
    io,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::{Component, Path, PathBuf},
    sync::Arc,
};

#[derive(Debug, PartialEq, Eq)]
pub enum ResolvedPath {
    Found(PathBuf),
    Vanished,
    OutsideWatch,
}

/// Production retains opaque file handles, not one open descriptor per watch.
/// Injected rootless resolvers may keep a descriptor as their identity fixture.
#[derive(Debug)]
pub enum DirectoryAnchor {
    Descriptor(OwnedFd),
    Handle { mnt_id: u64, bytes: Vec<u8> },
}

pub trait HandleResolver: Send + Sync {
    fn retain_directory(&self, fd: BorrowedFd<'_>) -> Result<DirectoryAnchor, ClamonaccError> {
        fd.try_clone_to_owned()
            .map(DirectoryAnchor::Descriptor)
            .map_err(|source| ClamonaccError::Io {
                context: "retaining injected directory identity".into(),
                source,
            })
    }
    fn reopen_directory(&self, anchor: &DirectoryAnchor) -> Result<OwnedFd, ClamonaccError> {
        match anchor {
            DirectoryAnchor::Descriptor(fd) => {
                fd.try_clone().map_err(|source| ClamonaccError::Io {
                    context: "reopening injected directory identity".into(),
                    source,
                })
            }
            DirectoryAnchor::Handle { mnt_id, bytes } => self.open_by_handle(*mnt_id, bytes),
        }
    }

    /// Snapshot watched mounts at startup; injected resolvers may supply a table directly.
    fn register_roots(&self, _roots: &[PathBuf]) -> Result<Vec<Mount>, ClamonaccError> {
        Ok(Vec::new())
    }
    /// Resolvers that discover mounts after registration publish their
    /// current table here. Static resolvers use the supplied startup table.
    fn current_mounts(&self) -> Result<Option<Arc<Vec<Mount>>>, ClamonaccError> {
        Ok(None)
    }
    /// Keep descriptors for at most this many mounts, those of the roots included.
    fn bound_mounts(&self, _most: usize) {}
    /// `handle` is a native-endian Linux file_handle: u32 length, i32 type,
    /// followed by the opaque bytes. Implementations must preserve the type.
    fn open_by_handle(&self, mnt_id: u64, handle: &[u8]) -> Result<OwnedFd, ClamonaccError>;
    fn mount_root(&self, mnt_id: u64) -> Result<PathBuf, ClamonaccError>;
    /// Separate seam for mount revocation between open and readlink.
    fn path_for_fd(&self, fd: BorrowedFd<'_>) -> Result<PathBuf, ClamonaccError> {
        std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).map_err(|source| {
            ClamonaccError::Io {
                context: "reading opened directory handle".into(),
                source,
            }
        })
    }
}

#[derive(Debug, Clone)]
pub struct Mount {
    pub fsid: [i32; 2],
    pub mnt_id: u64,
}

/// Snapshot supplied by startup/watch registration, not inferred from a FID:
/// Linux 5.9 DFID records contain fsid, not a mount id. Watch roots must be
/// absolute namespace paths. Ambiguous fsids are rejected rather than guessed.
pub struct MountTable<'a> {
    pub resolver: &'a dyn HandleResolver,
    pub mounts: Vec<Mount>,
    pub watch_roots: Vec<PathBuf>,
}

/// Resolve the *parent* handle and append the event name without statting the
/// child: delete/move-from events legitimately name an already absent child.
/// This returns a namespace snapshot, not a stable authorization to open that
/// pathname. Later consumers must handle rename/unmount races themselves.
pub fn resolve_dfid(
    kind: u8,
    fid: &Fid,
    mounts: &MountTable<'_>,
) -> Result<ResolvedPath, ClamonaccError> {
    // DDD and catch-up share the resolver. Either can see a directory
    // retained after the startup walk, including on another filesystem.
    let current = mounts.resolver.current_mounts()?;
    let registered = current.as_deref().unwrap_or(&mounts.mounts);
    let mut matching = registered.iter().filter(|m| m.fsid == fid.fsid);
    let mount = matching.next();
    let mnt_id = mount.map_or(0, |m| m.mnt_id);
    let invalid = |reason: &str| {
        resolution_error(
            fid,
            mnt_id,
            None,
            "validating DFID_NAME",
            io::Error::new(io::ErrorKind::InvalidData, reason),
        )
    };
    if !matches!(kind, 2 | 10 | 12) {
        return Err(invalid("record is not a DFID_NAME"));
    }
    let name = fid
        .name
        .as_ref()
        .ok_or_else(|| invalid("DFID_NAME has no name"))?;
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b".." || bytes.contains(&b'/') || bytes.contains(&0) {
        return Err(invalid("event name must be one basename (or '.')"));
    }
    if fid.handle.is_empty() {
        return Err(invalid("empty directory handle"));
    }
    let size =
        u32::try_from(fid.handle.len()).map_err(|_| invalid("handle exceeds Linux u32 length"))?;
    let Some(mount) = mount else {
        return Ok(ResolvedPath::OutsideWatch);
    };
    if matching.next().is_some() {
        return Err(invalid("ambiguous fsid: multiple registered mounts"));
    }
    if mounts.watch_roots.iter().any(|p| !namespace_path(p)) {
        return Err(invalid(
            "watch roots must be absolute paths without '..' or NUL",
        ));
    }
    if mounts.watch_roots.is_empty() {
        return Ok(ResolvedPath::OutsideWatch);
    }
    let resolver = mounts.resolver;
    let root = resolver
        .mount_root(mount.mnt_id)
        .map_err(|e| resolution_error(fid, mnt_id, None, "looking up mount root", into_io(e)))?;
    if !namespace_path(&root) {
        return Err(resolution_error(
            fid,
            mnt_id,
            Some(&root),
            "validating mount root",
            io::Error::new(
                io::ErrorKind::InvalidData,
                "mount root is not an absolute namespace path",
            ),
        ));
    }
    let mut handle = Vec::with_capacity(8 + fid.handle.len());
    handle.extend_from_slice(&size.to_ne_bytes());
    handle.extend_from_slice(&fid.handle_type.to_ne_bytes());
    handle.extend_from_slice(&fid.handle);
    let fd = match resolver.open_by_handle(mnt_id, &handle) {
        Ok(fd) => fd,
        Err(e) => {
            let source = into_io(e);
            if matches!(source.raw_os_error(), Some(libc::ENOENT | libc::ESTALE)) {
                return Ok(ResolvedPath::Vanished);
            }
            let operation = if source.raw_os_error() == Some(libc::EPERM) {
                "open_by_handle_at requires CAP_DAC_READ_SEARCH"
            } else {
                "open_by_handle_at"
            };
            return Err(resolution_error(
                fid,
                mnt_id,
                Some(&root),
                operation,
                source,
            ));
        }
    };
    // fd stays owned through readlink, and closes on success and every error.
    // A post-open revocation is distinct from an already vanished handle.
    let directory = resolver.path_for_fd(fd.as_fd()).map_err(|e| {
        resolution_error(
            fid,
            mnt_id,
            Some(&root),
            "readlink opened directory handle",
            into_io(e),
        )
    })?;
    if !namespace_path(&directory) {
        return Err(resolution_error(
            fid,
            mnt_id,
            Some(&root),
            "validating resolved directory",
            io::Error::new(
                io::ErrorKind::InvalidData,
                "resolved directory is not an absolute namespace path",
            ),
        ));
    }
    if !directory.starts_with(&root) {
        return Ok(ResolvedPath::OutsideWatch);
    }
    let path = if bytes == b"." {
        directory
    } else {
        directory.join(name)
    };
    if mounts
        .watch_roots
        .iter()
        .any(|watched| path.starts_with(watched))
    {
        Ok(ResolvedPath::Found(path))
    } else {
        Ok(ResolvedPath::OutsideWatch)
    }
}

fn namespace_path(path: &Path) -> bool {
    path.is_absolute()
        && !path.as_os_str().as_bytes().contains(&0)
        && !path.components().any(|c| c == Component::ParentDir)
}

fn resolution_error(
    fid: &Fid,
    mnt_id: u64,
    root: Option<&Path>,
    operation: &str,
    source: io::Error,
) -> ClamonaccError {
    ClamonaccError::FidResolution {
        operation: operation.into(),
        mnt_id,
        root: root.map(Path::to_path_buf),
        handle: fid.handle.clone(),
        source,
    }
}

fn into_io(error: ClamonaccError) -> io::Error {
    match error {
        ClamonaccError::Io { source, .. }
        | ClamonaccError::Syscall { source, .. }
        | ClamonaccError::FidResolution { source, .. } => source,
        other => io::Error::other(other),
    }
}

#[cfg(test)]
mod tests;
