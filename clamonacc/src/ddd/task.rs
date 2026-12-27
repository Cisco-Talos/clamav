//! Single-owner DDD actor; no shared tree or tree locks.
use super::DddTree;
use crate::{
    error::ClamonaccError,
    eventloop::DddSink,
    excludes::path::ExcludePatterns,
    fanotify::{
        decoder::DecodedEvent,
        live_handles::mount_id,
        resolve::{DirectoryAnchor, HandleResolver, Mount},
        Fanotify, GroupKind,
    },
    worker::CatchUpSkip,
};
use std::{
    fs::OpenOptions,
    os::{
        fd::{AsFd, OwnedFd},
        unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::Arc,
};

pub struct DddConfig {
    pub capacity: usize,
    pub excludes: ExcludePatterns,
    pub tmpdir: Option<PathBuf>,
    pub exclude_roots: Vec<PathBuf>,
    pub disabled: bool,
    pub mount_mode: bool,
    pub prevention: bool,
    pub mounts: Vec<Mount>,
    /// Where the runner reports a directory it could not mark or list. None
    /// keeps the reports to itself.
    pub output: Option<Arc<dyn crate::worker::ScanOutput>>,
    /// Whether a report of a directory that had already gone is written at
    /// all, as the C client's verbose lines are.
    pub verbose: bool,
}
#[derive(Debug, Clone, Copy)]
pub enum DddEvent {
    Create,
    Delete,
    MovedTo,
    MovedFrom,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Applied(Vec<PathBuf>),
    Disabled,
    Excluded,
    OutsideWatch,
    Vanished { path: PathBuf, errno: i32 },
}
/// Bounded command handle. The caller must spawn AND supervise DddRunner::run, then
/// await shutdown and the runner. No tasks or processes are spawned by new.
/// The command channel is bounded, and a full one waits for the runner: a
/// directory event is never dropped, and a burst of them never stops the
/// scanner. This is not a scan mutex.
pub struct DddTask<F: Fanotify, R: HandleResolver> {
    sender: tokio::sync::mpsc::Sender<Command>,
    mount_fallback: Arc<std::sync::atomic::AtomicBool>,
    _types: std::marker::PhantomData<(F, R)>,
}
/// Completes once the watch tree has been updated for a directory event.
pub(crate) type Marked = tokio::sync::oneshot::Receiver<()>;

/// A new directory for the catch-up runner: the event, and, when the watch
/// tree follows the directory, when the tree has been updated for it.
pub(crate) struct CatchUp {
    pub(crate) event: DecodedEvent,
    pub(crate) marked: Option<Marked>,
}
pub(crate) struct DirectorySink<F: Fanotify, R: HandleResolver> {
    pub(crate) ddd: Arc<DddTask<F, R>>,
    pub(crate) extra: Option<tokio::sync::mpsc::Sender<CatchUp>>,
}
impl<F: Fanotify + 'static, R: HandleResolver + 'static> DddSink for DirectorySink<F, R> {
    /// The watch tree learns the directory first, then the catch-up runner is
    /// told, and it waits for the tree before it walks: by then the mark is in
    /// place, so whatever is created after the walk's listing raises an event.
    /// Both channels are bounded: either waits for capacity rather than fail,
    /// since catch-up always runs and a burst of new directories must not
    /// stop the scanner.
    async fn directory_event(&self, event: &DecodedEvent) -> Result<(), ClamonaccError> {
        let marked = self.ddd.admit(event).await?;
        let Some(sender) = &self.extra else {
            return Ok(());
        };
        if event.mask & (libc::FAN_CREATE | libc::FAN_MOVED_TO) != 0 {
            sender
                .send(CatchUp {
                    event: event.clone(),
                    marked,
                })
                .await
                .map_err(|_| ClamonaccError::Io {
                    context: "catch-up runner stopped before a new directory was admitted".into(),
                    source: std::io::Error::other("catch-up runner closed"),
                })?;
        }
        Ok(())
    }
}
type Reply = tokio::sync::oneshot::Sender<Result<Outcome, ClamonaccError>>;
enum Command {
    Sweep(Vec<PathBuf>, Reply),
    Apply(DddEvent, PathBuf, Reply),
    Directory(
        u64,
        Vec<(u8, crate::fanotify::decoder::Fid)>,
        Option<tokio::sync::oneshot::Sender<()>>,
    ),
    Shutdown(Reply),
}
pub struct DddRunner<F: Fanotify, R: HandleResolver> {
    receiver: tokio::sync::mpsc::Receiver<Command>,
    state: State<F, R>,
}
struct State<F: Fanotify, R: HandleResolver> {
    fan: Arc<F>,
    group: Arc<F::Group>,
    directory_group: Arc<F::Group>,
    resolver: Arc<R>,
    config: DddConfig,
    tree: DddTree,
    roots: Vec<PathBuf>,
    // Bound by tree capacity; retained through half-mark failures and renames.
    anchors: rustc_hash::FxHashMap<PathBuf, DirectoryAnchor>,
    // Handleless roots use one content mount subscription per mount, with
    // filtering by the configured watch namespace in the worker. They do not
    // acquire directory FIDs or dynamically track directory changes.
    mount_fallback: Arc<std::sync::atomic::AtomicBool>,
    handleless_roots: rustc_hash::FxHashMap<PathBuf, u64>,
    handleless_mounts: rustc_hash::FxHashMap<u64, usize>,
}
fn context(reason: impl Into<String>) -> ClamonaccError {
    ClamonaccError::Io {
        context: "DDD task (reconciliation required)".into(),
        source: std::io::Error::other(reason.into()),
    }
}
/// Panicking convenience for tests; production admission goes through
/// `try_new` so a failed capacity reservation propagates as `ClamonaccError`.
#[cfg(test)]
impl<F: Fanotify + 'static, R: HandleResolver + 'static> DddTask<F, R> {
    pub fn new(
        fan: Arc<F>,
        group: Arc<F::Group>,
        directory_group: Arc<F::Group>,
        resolver: Arc<R>,
        config: DddConfig,
    ) -> (Self, DddRunner<F, R>) {
        Self::try_new(fan, group, directory_group, resolver, config)
            .expect("DDD task capacity reservation")
    }
}

impl<F: Fanotify + 'static, R: HandleResolver + 'static> DddTask<F, R> {
    /// Fallible production admission; partially reserved state is dropped on
    /// error, before a runner is spawned or any directory is marked.
    pub fn try_new(
        fan: Arc<F>,
        group: Arc<F::Group>,
        directory_group: Arc<F::Group>,
        resolver: Arc<R>,
        config: DddConfig,
    ) -> Result<(Self, DddRunner<F, R>), ClamonaccError> {
        let tree = DddTree::try_with_capacity(config.capacity)?;
        let mut anchors = rustc_hash::FxHashMap::default();
        anchors
            .try_reserve(config.capacity)
            .map_err(|source| ClamonaccError::Io {
                context: format!("reserving DDD anchors for {} watches", config.capacity),
                source: std::io::Error::other(source),
            })?;
        let mount_fallback = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (sender, receiver) = tokio::sync::mpsc::channel(128);
        Ok((
            Self {
                sender,
                mount_fallback: mount_fallback.clone(),
                _types: std::marker::PhantomData,
            },
            DddRunner {
                receiver,
                state: State {
                    fan,
                    group,
                    directory_group,
                    resolver,
                    config,
                    tree,
                    roots: vec![],
                    anchors,
                    mount_fallback,
                    handleless_roots: Default::default(),
                    handleless_mounts: Default::default(),
                },
            },
        ))
    }
    pub fn uses_mount_fallback(&self) -> bool {
        self.mount_fallback
            .load(std::sync::atomic::Ordering::Acquire)
    }
    async fn request(
        &self,
        build: impl FnOnce(Reply) -> Command,
    ) -> Result<Outcome, ClamonaccError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.sender
            .send(build(tx))
            .await
            .map_err(|_| context("runner closed"))?;
        rx.await
            .map_err(|_| context("runner stopped before command completion"))?
    }
    pub async fn initial_sweep(&self, roots: &[PathBuf]) -> Result<(), ClamonaccError> {
        match self
            .request(|reply| Command::Sweep(roots.to_vec(), reply))
            .await?
        {
            Outcome::Vanished { path, errno } => Err(context(format!(
                "Vanished initial mark {path:?}, errno {errno}"
            ))),
            _ => Ok(()),
        }
    }
    pub async fn apply_event(
        &self,
        kind: DddEvent,
        path: &Path,
    ) -> Result<Outcome, ClamonaccError> {
        self.request(|reply| Command::Apply(kind, path.into(), reply))
            .await
    }
    /// FIFO barrier: every accepted command preceding shutdown is finished.
    /// Stop producers first. The runner closes admission at this barrier and
    /// drains commands already accepted behind it before acknowledging shutdown.
    pub async fn shutdown(&self) -> Result<(), ClamonaccError> {
        self.request(Command::Shutdown).await.map(|_| ())
    }
}
impl<F: Fanotify + 'static, R: HandleResolver + 'static> DddSink for DddTask<F, R> {
    async fn directory_event(&self, event: &DecodedEvent) -> Result<(), ClamonaccError> {
        self.admit(event).await.map(|_| ())
    }
}
impl<F: Fanotify, R: HandleResolver> DddTask<F, R> {
    /// Admit a directory event and, when the watch tree follows the directory,
    /// say when the tree has been updated for it. The catch-up of a new
    /// directory waits for that: its mark is then in place, so whatever is
    /// created after the catch-up's listing raises an event of its own.
    /// Waiting is left to the catch-up. The event loop only waits for the
    /// command to be admitted, so it keeps reading events through a long walk.
    pub(crate) async fn admit(
        &self,
        event: &DecodedEvent,
    ) -> Result<Option<Marked>, ClamonaccError> {
        let Some(Command::Directory(mask, fids, _)) = self.command(event) else {
            return Ok(None);
        };
        let (marked, done) = tokio::sync::oneshot::channel();
        self.sender
            .send(Command::Directory(mask, fids, Some(marked)))
            .await
            .map_err(|_| context("directory admission: runner closed"))?;
        Ok(Some(done))
    }
    /// The command a directory event becomes, or nothing for an event the
    /// watch tree does not follow.
    fn command(&self, event: &DecodedEvent) -> Option<Command> {
        use crate::fanotify::decoder::{Fid, Info};
        if event.mask & libc::FAN_ONDIR == 0
            || event.mask & (libc::FAN_CREATE | libc::FAN_DELETE | libc::FAN_MOVE) == 0
        {
            return None;
        }
        let fids = event
            .info
            .iter()
            .filter_map(|info| match info {
                Info::Fid { kind, fid } if matches!(kind, 2 | 10 | 12) => Some((
                    *kind,
                    Fid {
                        fsid: fid.fsid,
                        handle_type: fid.handle_type,
                        handle: fid.handle.clone(),
                        name: fid.name.clone(),
                    },
                )),
                _ => None,
            })
            .collect();
        Some(Command::Directory(event.mask, fids, None))
    }
}
impl<F: Fanotify + 'static, R: HandleResolver + 'static> DddRunner<F, R> {
    /// Exclusive state moves into one blocking operation at a time, keeping
    /// traversal, handle resolution and fanotify marks off the async runtime.
    /// Signal and await this future; arbitrary abortion is not supported.
    pub async fn run(mut self) -> Result<(), ClamonaccError> {
        let mut shutdown_replies = Vec::new();
        while let Some(command) = self.receiver.recv().await {
            if let Command::Shutdown(reply) = command {
                self.receiver.close();
                shutdown_replies.push(reply);
                continue;
            }
            let mut state = self.state;
            let (returned, result) = tokio::task::spawn_blocking(move || {
                let result = match command {
                    Command::Sweep(roots, reply) => {
                        let _ = reply.send(state.sweep(&roots));
                        Ok(())
                    }
                    Command::Apply(kind, path, reply) => {
                        let _ = reply.send(state.apply(kind, &path));
                        Ok(())
                    }
                    Command::Directory(mask, fids, marked) => {
                        let result = state.decoded(mask, fids);
                        // Said once the tree has been updated, whatever came
                        // of it: the catch-up of the directory goes on either way.
                        if let Some(marked) = marked {
                            let _ = marked.send(());
                        }
                        result
                    }
                    Command::Shutdown(_) => unreachable!(),
                };
                (state, result)
            })
            .await
            .map_err(|e| ClamonaccError::Io {
                context: "DDD blocking operation".into(),
                source: std::io::Error::other(e),
            })?;
            self.state = returned;
            result?;
        }
        for reply in shutdown_replies {
            let _ = reply.send(Ok(Outcome::Applied(vec![])));
        }
        Ok(())
    }
}
impl<F: Fanotify, R: HandleResolver> State<F, R> {
    fn excluded(&self, path: &Path) -> bool {
        self.config
            .tmpdir
            .as_ref()
            .is_some_and(|p| path.starts_with(p))
            || self
                .config
                .exclude_roots
                .iter()
                .any(|p| path.starts_with(p))
            || path
                .ancestors()
                .any(|p| self.config.excludes.is_excluded(p))
    }
    fn collect(&self, root: &Path) -> Result<Vec<PathBuf>, ClamonaccError> {
        super::validate_path(root)?;
        if self.excluded(root) {
            return Ok(vec![]);
        }
        if self.config.mount_mode {
            let m = std::fs::symlink_metadata(root).map_err(|source| ClamonaccError::Io {
                context: format!("DDD mount root {root:?}"),
                source,
            })?;
            return if m.is_dir() {
                Ok(vec![root.into()])
            } else {
                Err(context(format!(
                    "mount root is not a physical directory: {root:?}"
                )))
            };
        }
        let prune = |p: &Path| self.excluded(p);
        crate::traversal::walk(
            root,
            crate::traversal::WalkOptions {
                prune: Some(&prune),
            },
        )
        .filter_map(|entry| match entry {
            Ok(e) if e.file_type().is_dir() && nameable(e.path()) => Some(Ok(e.into_path())),
            Ok(_) => None,
            // Anyone who can write the tree can nest a directory deeper than
            // a path can name. It must not keep the scanner from starting.
            Err(e) if too_long(&e) => {
                self.report(&e);
                None
            }
            Err(e) => Some(Err(e)),
        })
        .collect()
    }
    /// `collect` for a directory a live event named. Unlike `collect`, a
    /// subdirectory the walk cannot read does not cost the directories it
    /// could: they raise no event of their own until marked, so the listing
    /// must go on to them. Each such loss is returned beside the paths, for
    /// the caller to report.
    ///
    /// The directory's own item comes first. Unreadable, it is the same loss
    /// as any other: it is marked already, so what is created in it raises an
    /// event of its own. Having gone is returned as `collect` returns it, for
    /// the caller to report the race. Any other failure is still an error.
    fn collect_live(&self, root: &Path) -> Result<Listing, ClamonaccError> {
        super::validate_path(root)?;
        if self.excluded(root) {
            return Ok(Listing::Complete(vec![]));
        }
        let prune = |p: &Path| self.excluded(p);
        let mut paths = Vec::new();
        let mut lost = Vec::new();
        let walk = crate::traversal::walk(
            root,
            crate::traversal::WalkOptions {
                prune: Some(&prune),
            },
        );
        for (index, entry) in walk.enumerate() {
            let error = match entry {
                // The directory itself is the walk's first item. The caller
                // has marked it, or reported why it could not: it is not
                // listed again, so one loss is reported once.
                Ok(entry) => {
                    if index > 0 && entry.file_type().is_dir() && nameable(entry.path()) {
                        paths.push(entry.into_path());
                    }
                    continue;
                }
                Err(error) => error,
            };
            if vanished(&error).is_some() {
                // The directory itself: the caller reports the race.
                if index == 0 {
                    return Err(error);
                }
                continue;
            }
            // The walk names the directory it could not read in its context.
            if !Self::unwatchable(&error) {
                return Err(error);
            }
            lost.push(error);
        }
        Ok(match lost.is_empty() {
            true => Listing::Complete(paths),
            false => Listing::Partial(lost, paths),
        })
    }
    /// Whether a failed step left one directory unwatched: it is there, but
    /// the tree cannot mark or list it (ELOOP, ENOTDIR, EACCES), so nothing
    /// created in it raises an event of its own. It is the catch-up's rule
    /// for an object that stays unscanned (`catch_up_loss`). False for any
    /// other failure, which stays an error: a directory that has gone, whose
    /// race the caller reports; a missing capability; exhausted memory; a
    /// mark whose rollback failed and left the two groups out of step.
    /// Whether the error is a filesystem that cannot give file handles
    /// (name_to_handleat EOPNOTSUPP/ENOSYS). One such directory cannot be
    /// tracked, but the sweep around it goes on; the watch tree treats it as
    /// one directory's loss.
    fn handleless(error: &ClamonaccError) -> bool {
        let source = match error {
            ClamonaccError::Syscall { source, .. } | ClamonaccError::Io { source, .. } => source,
            _ => return false,
        };
        matches!(source.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOSYS))
    }
    fn unwatchable(error: &ClamonaccError) -> bool {
        let source = match error {
            ClamonaccError::Syscall { source, .. }
            | ClamonaccError::Io { source, .. }
            | ClamonaccError::FidResolution { source, .. } => source,
            _ => return false,
        };
        // A failed rollback has no errno of its own, so it is refused here
        // with the errors that are nobody's directory.
        crate::worker::catch_up_loss(source) == Some(false)
    }
    /// Report, through the tree's output, the loss of one directory: which,
    /// the step that lost it, and why. A directory that had already gone is a
    /// verbose line; one that stays unwatched is a warning.
    ///
    /// A mark's failure names its directory. A listing's is the walk's error,
    /// whose account of where it was already quotes the directory.
    fn report(&self, error: &ClamonaccError) {
        let Some(output) = &self.config.output else {
            return;
        };
        let skip = match error {
            ClamonaccError::Syscall {
                path: Some(path),
                source,
                ..
            } => CatchUpSkip::of_directory(path.as_os_str().as_bytes(), "marking ", source),
            ClamonaccError::Io { context, source } => {
                // A directory whose handle could not be retained is named in
                // the context this module attaches; report it as that
                // directory's loss, so the line says which path is unwatched.
                if let Some(path) = context
                    .strip_prefix("retaining DDD directory file handle for ")
                    .and_then(|shown| shown.trim_matches('"').parse::<PathBuf>().ok())
                {
                    CatchUpSkip::of_directory(
                        path.as_os_str().as_bytes(),
                        "retaining its file handle: ",
                        source,
                    )
                } else {
                    CatchUpSkip::watching(b"", &format!("{context}: "), source)
                }
            }
            ClamonaccError::FidResolution {
                operation, source, ..
            } => CatchUpSkip::watching(b"", &format!("{operation}: "), source),
            _ => None,
        };
        if let Some(skip) = skip {
            skip.report(&**output, self.config.verbose);
        }
    }
    fn mark_handleless_root(&mut self, path: &Path, fd: OwnedFd) -> Result<(), ClamonaccError> {
        let mount = mount_id(&fd).map_err(|source| ClamonaccError::Io {
            context: format!("mount identity for {path:?}"),
            source,
        })?;
        if !self.handleless_mounts.contains_key(&mount) {
            self.fan.mark(
                &self.group,
                libc::FAN_MARK_ADD | libc::FAN_MARK_MOUNT,
                GroupKind::Content.mark_mask(self.config.prevention),
                &crate::worker::proc_fd(&fd),
            )?;
        }
        *self.handleless_mounts.entry(mount).or_default() += 1;
        self.handleless_roots.insert(path.to_path_buf(), mount);
        self.mount_fallback
            .store(true, std::sync::atomic::Ordering::Release);
        self.anchors
            .insert(path.to_path_buf(), DirectoryAnchor::Descriptor(fd));
        if let Some(node) = self.tree.map.get_mut(path) {
            node.marked = [true, false];
            node.watched = true;
        }
        if let Some(output) = &self.config.output {
            output.write(format!("WARNING: Clamonacc: filesystem without file handles at '{}': watching by content mount subscription, filtered to configured roots; dynamic directory tracking unavailable", path.display()).as_bytes())?;
        }
        Ok(())
    }
    fn mark(&mut self, path: &Path, add: bool) -> Result<(), ClamonaccError> {
        if !add {
            if let Some(mount) = self.handleless_roots.get(path).copied() {
                let anchor = self
                    .anchors
                    .get(path)
                    .ok_or_else(|| context("missing handleless root anchor"))?;
                let fd = self.resolver.reopen_directory(anchor)?;
                if self.handleless_mounts[&mount] == 1 {
                    self.fan.mark(
                        &self.group,
                        libc::FAN_MARK_REMOVE | libc::FAN_MARK_MOUNT,
                        GroupKind::Content.mark_mask(self.config.prevention),
                        &crate::worker::proc_fd(&fd),
                    )?;
                    self.handleless_mounts.remove(&mount);
                } else {
                    *self.handleless_mounts.get_mut(&mount).unwrap() -= 1;
                }
                self.handleless_roots.remove(path);
                self.mount_fallback.store(
                    !self.handleless_roots.is_empty(),
                    std::sync::atomic::Ordering::Release,
                );
                self.anchors.remove(path);
                if let Some(node) = self.tree.map.get_mut(path) {
                    node.marked = [false; 2];
                    node.watched = false;
                }
                return Ok(());
            }
        }
        let mut flags = if add {
            libc::FAN_MARK_ADD
        } else {
            libc::FAN_MARK_REMOVE
        };
        if self.config.mount_mode {
            flags |= libc::FAN_MARK_MOUNT;
        }
        let mut marked = self
            .tree
            .get(path)
            .map(|node| node.marked)
            .unwrap_or_default();
        let fd: OwnedFd = if add && !self.anchors.contains_key(path) {
            let fd: OwnedFd = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)
                // Named like the mark below, with the directory: a symlink or
                // a file in its place (ELOOP, ENOTDIR) is this directory's loss.
                .map_err(|source| ClamonaccError::Syscall {
                    name: "open DDD directory inode",
                    path: Some(path.to_path_buf()),
                    source,
                })?
                .into();
            let anchor = match self.resolver.retain_directory(fd.as_fd()) {
                Ok(anchor) => anchor,
                Err(error)
                    if self.roots.iter().any(|root| root == path) && Self::handleless(&error) =>
                {
                    return self.mark_handleless_root(path, fd);
                }
                Err(error) => {
                    return Err(match error {
                        // The directory is named, so the user-facing diagnostic
                        // can say which path its filesystem cannot track.
                        ClamonaccError::Io {
                            context: step,
                            source,
                        } if matches!(
                            source.raw_os_error(),
                            Some(libc::EOPNOTSUPP | libc::ENOSYS)
                        ) =>
                        {
                            const HANDLE: &str = "retaining DDD directory file handle";
                            ClamonaccError::Io {
                                context: if step == HANDLE {
                                    format!("{HANDLE} for {path:?}")
                                } else {
                                    // Not the filesystem's doing: say whose.
                                    format!("{path:?}: {step}")
                                },
                                source,
                            }
                        }
                        error => error,
                    });
                }
            };
            self.anchors.insert(path.to_path_buf(), anchor);
            fd
        } else {
            let anchor = self
                .anchors
                .get(path)
                .ok_or_else(|| context(format!("missing retained directory inode {path:?}")))?;
            self.resolver
                .reopen_directory(anchor)
                .map_err(|error| match error {
                    ClamonaccError::Io { context, source } => ClamonaccError::Io {
                        context: format!(
                            "{context}; DDD {} {path:?} anchor {anchor:?}",
                            if add { "add" } else { "remove" }
                        ),
                        source,
                    },
                    other => other,
                })?
        };
        let inode_path = crate::worker::proc_fd(&fd);
        // Mount marks already cover the whole mounted tree. DDD is inactive
        // in this mode and the directory group's FID masks cannot be used with
        // FAN_MARK_MOUNT (EINVAL); do not broaden it to a filesystem mark.
        let result = if self.config.mount_mode {
            crate::fanotify::mark_groups(
                &*self.fan,
                [(&self.group, GroupKind::Content)],
                flags,
                self.config.prevention,
                &inode_path,
                &mut marked,
            )
        } else {
            crate::fanotify::mark_groups(
                &*self.fan,
                [
                    (&self.group, GroupKind::Content),
                    (&self.directory_group, GroupKind::Directory),
                ],
                flags,
                self.config.prevention,
                &inode_path,
                &mut marked,
            )
        };
        if let Some(node) = self.tree.map.get_mut(path) {
            node.marked = marked;
            node.watched = marked[0] && (self.config.mount_mode || marked[1]);
        }
        if !marked.iter().any(|m| *m) {
            self.anchors.remove(path);
        }
        // Expose the watch key in diagnostics, while syscalls use held inodes.
        result.map_err(|error| match error {
            ClamonaccError::Syscall { name, source, .. } => ClamonaccError::Syscall {
                name,
                source,
                path: Some(path.to_path_buf()),
            },
            error => context(format!("directory {path:?}: {error}")),
        })
    }
    // A parent walk stops at a foreign filesystem, and a mount mark
    // covers only its own mount. Keep both roots unless coverage is known.
    fn same_mount(parent: &Path, child: &Path) -> bool {
        let id = |path: &Path| {
            let fd = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(path)?;
            mount_id(&fd)
        };
        matches!((id(parent), id(child)), (Ok(a), Ok(b)) if a == b)
    }

    fn sweep(&mut self, roots: &[PathBuf]) -> Result<Outcome, ClamonaccError> {
        if self.config.disabled {
            return Ok(Outcome::Disabled);
        }
        let mut roots = roots.to_vec();
        roots.sort();
        roots.dedup();
        for root in &roots {
            super::validate_path(root)?;
        }
        let mut normalized = Vec::<PathBuf>::new();
        for root in roots {
            if !normalized
                .iter()
                .any(|p| root.starts_with(p) && Self::same_mount(p, &root))
            {
                normalized.push(root);
            }
        }
        let roots = normalized.as_slice();
        // Freeze the watch namespace after successful startup. A repeated sweep
        // may refresh it but cannot silently change which roots are authorized.
        if !self.roots.is_empty() && self.roots != roots {
            return Err(context("initial_sweep roots changed; restart required"));
        }
        let mut paths = Vec::new();
        for root in roots {
            paths.extend(self.collect(root)?);
        }
        paths.sort();
        paths.dedup();
        // Stage every root/edge in a temporary tree before any live mutations
        // or marks; invalid paths/capacity fail atomically across ALL roots.
        let mut candidate = DddTree::try_with_capacity(self.config.capacity)?;
        for path in &paths {
            candidate.insert(path.clone(), super::DirNode::default())?;
        }
        for path in &paths {
            if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
                if candidate.get(parent).is_some() {
                    candidate.add_child(parent, name)?;
                }
            }
        }
        if self.roots.is_empty() {
            self.tree = candidate;
            self.roots = roots.to_vec();
        } else {
            // Merge changed roots without replacing the live map or losing
            // existing mark state. Capacity is checked before any new mark.
            let additional = paths.iter().filter(|p| self.tree.get(p).is_none()).count();
            if additional > self.config.capacity - self.tree.map.len() {
                return Err(self.tree.capacity_error(Path::new("/")));
            }
            for root in roots {
                let subtree: Vec<_> = paths
                    .iter()
                    .filter(|p| p.starts_with(root))
                    .cloned()
                    .collect();
                if !subtree.is_empty() {
                    self.tree.add_hierarchy(root, &subtree)?;
                }
            }
        }
        self.mark_paths(&paths)
    }
    fn mark_paths(&mut self, paths: &[PathBuf]) -> Result<Outcome, ClamonaccError> {
        let mut added = vec![];
        let mut skip_until: Option<&Path> = None;
        for path in paths {
            // A directory that was lost stays unwatched, and nothing under
            // it is marked either: a retry starts at the nearest marked
            // ancestor and always reaches a parent before its children, so
            // skipping a lost directory's whole subtree keeps that order.
            // paths is sorted, so the subtree is contiguous.
            // A separately configured mount below a skipped subtree has
            // its own mark or walk, independent of the enclosing mount.
            if skip_until.is_some_and(|lost| path.starts_with(lost))
                && self.roots.binary_search(path).is_err()
            {
                continue;
            }
            skip_until = None;
            if self.tree.get(path).is_some_and(|n| n.watched) {
                if self.handleless_roots.contains_key(path) {
                    skip_until = Some(path);
                }
                continue;
            }
            match self.mark(path, true) {
                Ok(()) => {
                    added.push(path.clone());
                    if self.handleless_roots.contains_key(path) {
                        skip_until = Some(path);
                    }
                }
                Err(error) => {
                    if let Some(errno) = vanished(&error) {
                        return Ok(Outcome::Vanished {
                            path: path.clone(),
                            errno,
                        });
                    }
                    // A directory whose filesystem cannot give file
                    // handles is one directory's loss, not a failure to
                    // start: it is reported, its subtree is left unwatched,
                    // and the sweep goes on. Everything else stays fatal, as
                    // the pinned rules require: a mark failure that is not
                    // the filesystem's lack of handles still ends the sweep.
                    // Nor is one whose path is too long to be named.
                    if Self::handleless(&error) || too_long(&error) {
                        self.report(&error);
                        skip_until = Some(path);
                        continue;
                    }
                    return Err(error);
                }
            }
        }
        Ok(Outcome::Applied(added))
    }
    fn apply(&mut self, kind: DddEvent, path: &Path) -> Result<Outcome, ClamonaccError> {
        super::validate_path(path)?;
        if self.config.disabled {
            return Ok(Outcome::Disabled);
        }
        if self.config.mount_mode
            || self
                .handleless_roots
                .keys()
                .any(|root| path.starts_with(root))
            || !self.roots.iter().any(|r| path.starts_with(r))
        {
            return Ok(Outcome::OutsideWatch);
        }
        if self.excluded(path) {
            return Ok(Outcome::Excluded);
        }
        match kind {
            DddEvent::Create | DddEvent::MovedTo => {
                // If parents arrived out of order, rebuild the missing branch
                // up to its nearest marked ancestor (never above watch roots).
                // Tracked-but-unmarked parents may remain after a mark failure.
                let mut root = path;
                while let Some(parent) = root.parent() {
                    if self.tree.get(parent).is_some_and(|node| node.watched)
                        || self.roots.iter().any(|p| p == root)
                    {
                        break;
                    }
                    root = parent;
                }
                // The directory is marked before anything in it is listed.
                // What is created in it after the mark raises an event, and
                // what was there before is in the listing. A listing taken
                // first would miss what is created until the mark lands: in
                // no list, and under no mark, it raises no event.
                // Only a directory is marked: a file or a symlink that a
                // directory event names is nothing to track.
                match std::fs::symlink_metadata(root) {
                    Ok(metadata) if metadata.file_type().is_dir() => {}
                    Ok(_) => return Ok(Outcome::Applied(vec![])),
                    Err(source) => {
                        let error = ClamonaccError::Io {
                            context: format!("reading traversal root {root:?}"),
                            source,
                        };
                        if Self::unwatchable(&error) {
                            self.report(&error);
                        }
                        return disappeared(error, root);
                    }
                }
                let mut added = vec![root.to_path_buf()];
                self.tree.add_hierarchy(root, &[])?;
                // A directory the tree cannot watch, because it cannot mark or
                // list it, is one directory's loss. It is reported where it
                // happens, and the first is the result, for the caller to
                // weigh: the initial sweep refuses to start on one, and a live
                // event carries on. What can still be watched is: under a
                // directory that is marked, each subdirectory is marked on its
                // own. Under the new directory itself, nothing is marked until
                // it is, so that a retry, which starts at the nearest marked
                // ancestor, always reaches a parent before its children.
                // Anything else is an error at once.
                let mut lost = None;
                match self.mark_paths(&added) {
                    Ok(Outcome::Applied(_)) => {}
                    Ok(Outcome::Vanished { path, errno }) => {
                        // Gone before its mark: it is no directory to track,
                        // nor is anything that was tracked under it.
                        for gone in self.tree.rm_hierarchy(root) {
                            self.anchors.remove(&gone);
                        }
                        return Ok(Outcome::Vanished { path, errno });
                    }
                    Ok(other) => return Ok(other),
                    Err(error) if Self::unwatchable(&error) => {
                        // Its node stays tracked and unmarked, as after any
                        // mark failure, so a later event under it tries again,
                        // from the top.
                        self.report(&error);
                        return Err(error);
                    }
                    Err(error) => return Err(error),
                }
                // Reported, but no error: its filesystem gives no handles, or
                // its mount is one too many. That holds for all under it.
                if !self.tree.get(root).is_some_and(|node| node.watched) {
                    return Ok(Outcome::Applied(vec![]));
                }
                let paths = match self.collect_live(root) {
                    Ok(Listing::Complete(paths)) => paths,
                    Ok(Listing::Partial(errors, paths)) => {
                        // Each unreadable subdirectory is reported, and the
                        // first stands for them all as the result.
                        for error in errors {
                            self.report(&error);
                            if lost.is_none() {
                                lost = Some(error);
                            }
                        }
                        paths
                    }
                    // Having gone is the caller's race to report.
                    Err(error) => return disappeared(error, root),
                };
                if !paths.is_empty() {
                    self.tree.add_hierarchy(root, &paths)?;
                    match self.mark_live(&paths, &mut lost)? {
                        Outcome::Applied(marked) => added.extend(marked),
                        other => return Ok(other),
                    }
                }
                lost.map_or(Ok(Outcome::Applied(added)), Err)
            }
            DddEvent::Delete | DddEvent::MovedFrom => self.remove(path),
        }
    }
    /// `mark_paths` for the directories a live event found under a new one.
    /// One the tree cannot mark is left unwatched and remembered in `lost`,
    /// and the rest are still marked: each is marked on its own, so a child
    /// of an unwatchable directory is still watched. One that has gone is the
    /// race `mark_paths` reports. Anything else is still an error.
    fn mark_live(
        &mut self,
        paths: &[PathBuf],
        lost: &mut Option<ClamonaccError>,
    ) -> Result<Outcome, ClamonaccError> {
        let mut added = vec![];
        for path in paths {
            if self.tree.get(path).is_some_and(|n| n.watched) {
                continue;
            }
            match self.mark(path, true) {
                Ok(()) => added.push(path.clone()),
                Err(error) => match vanished(&error) {
                    Some(errno) => {
                        return Ok(Outcome::Vanished {
                            path: path.clone(),
                            errno,
                        })
                    }
                    None if Self::unwatchable(&error) => {
                        self.report(&error);
                        lost.get_or_insert(error);
                    }
                    None => return Err(error),
                },
            }
        }
        Ok(Outcome::Applied(added))
    }
    fn remove(&mut self, root: &Path) -> Result<Outcome, ClamonaccError> {
        let mut paths = vec![];
        let mut stack = vec![(root.to_path_buf(), false)];
        while let Some((path, expanded)) = stack.pop() {
            if let Some(node) = self.tree.get(&path) {
                if expanded {
                    paths.push(path);
                } else {
                    stack.push((path.clone(), true));
                    for name in node.children.iter().rev() {
                        stack.push((path.join(name), false));
                    }
                }
            }
        }
        let mut error = None;
        let mut race = None;
        for path in &paths {
            if !self
                .tree
                .get(path)
                .is_some_and(|n| n.marked.iter().any(|marked| *marked))
            {
                continue;
            }
            match self.mark(path, false) {
                Ok(()) => {
                    self.tree.set_watched(path, false);
                }
                Err(e) => {
                    if let Some(errno) = vanished(&e) {
                        self.tree.set_watched(path, false);
                        race.get_or_insert(Outcome::Vanished {
                            path: path.clone(),
                            errno,
                        });
                    } else {
                        error.get_or_insert(e);
                    }
                }
            }
        }
        // Keep failed nodes and their edges for retry; successful unmarks are
        // recorded so retries never remove a mark twice. Attempt all siblings.
        if let Some(e) = error {
            return Err(e);
        }
        let removed = self.tree.rm_hierarchy(root);
        for path in &removed {
            self.anchors.remove(path);
        }
        Ok(race.unwrap_or(Outcome::Applied(removed)))
    }
    fn decoded(
        &mut self,
        mask: u64,
        fids: Vec<(u8, crate::fanotify::decoder::Fid)>,
    ) -> Result<(), ClamonaccError> {
        use crate::fanotify::resolve::{resolve_dfid, MountTable, ResolvedPath};
        if self.config.disabled || self.config.mount_mode {
            return Ok(());
        }
        if fids.is_empty() {
            return Err(context("directory event has no DFID_NAME"));
        }
        // Linux 5.9 move events use MOVED_FROM/TO as separate records. Match
        // named OLD/NEW records too; resolve every path before mutating state.
        // The table is identical for every record of one event: nothing in the
        // loop mutates the resolver, mount snapshot or root list, so build it
        // once here instead of deep-cloning both vectors per record.
        let table = MountTable {
            resolver: &*self.resolver,
            mounts: self.config.mounts.clone(),
            watch_roots: self.roots.clone(),
        };
        let mut actions = vec![];
        for (kind, fid) in fids {
            let resolved = match resolve_dfid(kind, &fid, &table) {
                // A watched directory can be moved to where no path can name
                // it. What happens in it is lost to the tree, and said.
                Err(error) if Self::unwatchable(&error) => {
                    self.report(&error);
                    continue;
                }
                resolved => resolved?,
            };
            match resolved {
                ResolvedPath::Found(path) => {
                    let action = if kind == 10 || mask & libc::FAN_MOVED_FROM != 0 {
                        DddEvent::MovedFrom
                    } else if kind == 12 || mask & libc::FAN_MOVED_TO != 0 {
                        DddEvent::MovedTo
                    } else if mask & libc::FAN_DELETE != 0 {
                        DddEvent::Delete
                    } else {
                        DddEvent::Create
                    };
                    actions.push((action, path));
                }
                // Across groups, queued events may outlive their parent
                // handle. Catch up on later events rather than stop watching.
                ResolvedPath::OutsideWatch | ResolvedPath::Vanished => {}
            }
        }
        for (kind, path) in actions {
            // Disappearance during traversal/marking is the same benign race
            // as an already stale parent handle. So, for a live event, is one
            // directory the tree cannot watch: the event did not ask for the
            // tree to die over it. The tree has reported it already; it
            // carries on. Everything else still propagates, as it does for
            // the sweep.
            match self.apply(kind, &path) {
                // Already reported by the tree, directory by directory.
                Err(error) if Self::unwatchable(&error) => {}
                result => result.map(|_| ())?,
            }
        }
        Ok(())
    }
}
/// What a walk of a new directory found: every subdirectory it could name,
/// or those and each subdirectory it could not read.
enum Listing {
    Complete(Vec<PathBuf>),
    /// Each unreadable directory's error, then the subdirectories found.
    Partial(Vec<ClamonaccError>, Vec<PathBuf>),
}
/// A directory that disappeared before it could be listed or marked: the
/// same benign race in both places, and any other failure stays an error.
fn disappeared(error: ClamonaccError, path: &Path) -> Result<Outcome, ClamonaccError> {
    match vanished(&error) {
        Some(errno) => Ok(Outcome::Vanished {
            path: path.into(),
            errno,
        }),
        None => Err(error),
    }
}
/// Whether a system call can take the path. A walk lists one that is too long,
/// and then fails to open it: that failure is its one report.
fn nameable(path: &Path) -> bool {
    path.as_os_str().len() < libc::PATH_MAX as usize
}
fn too_long(error: &ClamonaccError) -> bool {
    match error {
        ClamonaccError::Io { source, .. } | ClamonaccError::Syscall { source, .. } => {
            source.raw_os_error() == Some(libc::ENAMETOOLONG)
        }
        _ => false,
    }
}
fn vanished(error: &ClamonaccError) -> Option<i32> {
    let source = match error {
        ClamonaccError::Io { source, .. }
        | ClamonaccError::Syscall { source, .. }
        | ClamonaccError::FidResolution { source, .. } => source,
        _ => return None,
    };
    // WalkDir can nest its original errno inside an io::Error. Preserve the
    // expected disappearance classification without swallowing other errors.
    let errno = source.raw_os_error().or_else(|| {
        if source.kind() == std::io::ErrorKind::NotFound {
            Some(libc::ENOENT)
        } else {
            None
        }
    });
    errno.filter(|n| matches!(*n, libc::ENOENT | libc::ENOTEMPTY | libc::ESTALE))
}
#[cfg(test)]
mod tests;
