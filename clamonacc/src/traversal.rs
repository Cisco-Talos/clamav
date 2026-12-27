//! Shared physical, single-filesystem traversal for DDD sweeps and extra scans.
//!
//! Entries are preorder, including the root, files, and symlinks. A foreign
//! mountpoint is yielded but its contents are not (FTS_XDEV). Callers decide
//! which entry types to scan/mark; directory-only DDD assembly belongs to the watch task.
//! Filesystem I/O is blocking: async callers should use a blocking task.
use crate::error::ClamonaccError;
use std::{fs, io, os::unix::fs::MetadataExt, path::Path};
use walkdir::{DirEntry, WalkDir};

pub type WalkEntry = Result<DirEntry, ClamonaccError>;

/// Return true to omit an entry and, for a directory, its entire subtree.
/// The caller can combine regex, explicit-list, and temporary-dir exclusions.
/// Paths retain their original bytes; they are never canonicalized or decoded.
#[derive(Default)]
pub struct WalkOptions<'a> {
    pub prune: Option<&'a dyn Fn(&Path) -> bool>,
}

/// Physical traversal: neither child nor root symlinks are followed. In
/// particular, a dangling root symlink is a valid entry, not a target-stat error.
/// Errors carry path/depth and remain items so callers can report or stop them.
/// Pruning omits entries before the consumer can mark or scan them. WalkDir
/// may open a directory before yielding it, but no pruned children are visited.
/// There is no snapshot/TOCTOU guarantee against concurrent filesystem changes.
pub fn walk<'a>(root: &Path, opts: WalkOptions<'a>) -> impl Iterator<Item = WalkEntry> + 'a {
    let root = root.to_path_buf();
    // WalkDir's XDEV setup stats the root *target*, even with root-link following
    // disabled. A physical root symlink cannot descend at all, so bypass that
    // target-stat only for this case. All actual directory walks retain XDEV.
    let (mut walker, mut initial_error, root_device) = match fs::symlink_metadata(&root) {
        Ok(metadata) => (
            Some(
                WalkDir::new(&root)
                    .follow_links(false)
                    .follow_root_links(false)
                    .same_file_system(!metadata.file_type().is_symlink())
                    .into_iter(),
            ),
            None,
            Some(metadata.dev()),
        ),
        Err(source) => (
            None,
            Some(ClamonaccError::Io {
                context: format!("reading traversal root {root:?}"),
                source,
            }),
            None,
        ),
    };
    std::iter::from_fn(move || {
        if let Some(error) = initial_error.take() {
            return Some(Err(error));
        }
        let walker = walker.as_mut()?;
        loop {
            let entry = match walker.next()? {
                Ok(entry) => entry,
                Err(error) => return Some(Err(walk_error(error, &root))),
            };
            if opts.prune.is_some_and(|prune| prune(entry.path())) {
                if entry.file_type().is_dir() {
                    // XDEV yields a foreign mountpoint without pushing it onto
                    // WalkDir's directory stack. Skipping that entry would pop
                    // its *parent* and silently discard unrelated siblings.
                    let device = match entry.metadata() {
                        Ok(metadata) => metadata.dev(),
                        Err(error) => return Some(Err(walk_error(error, &root))),
                    };
                    if Some(device) == root_device {
                        walker.skip_current_dir();
                    }
                }
                continue;
            }
            return Some(Ok(entry));
        }
    })
}

fn walk_error(error: walkdir::Error, root: &Path) -> ClamonaccError {
    let context = match error.path() {
        Some(path) => format!(
            "traversing {path:?} at depth {} (root {root:?})",
            error.depth()
        ),
        None => format!("traversing the root {root:?} at depth {}", error.depth()),
    };
    // The I/O error itself, and with it its errno: a caller tells one
    // directory's loss from a real failure by it. A loop walkdir found on
    // its own has none; to the caller it is ELOOP.
    let source = error
        .into_io_error()
        .unwrap_or_else(|| io::Error::from_raw_os_error(libc::ELOOP));
    ClamonaccError::Io { context, source }
}

#[cfg(test)]
mod tests;
