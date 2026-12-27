//! Production process ownership. /proc metadata and NSS may block; async
//! callers must use check_process, which moves the entire policy/retry ladder
//! onto Tokio's blocking pool. The pure OwnerFilter traits remain synchronous.
//! Configured exclusion names need not resolve at startup: the event owner's
//! complete account name is compared with those literals during check_process.
#![deny(unsafe_code)]
use crate::{
    error::ClamonaccError,
    excludes::owner::{Decision, OwnerFilter, PwLookup, Sleeper, UserName},
};
use std::{io, path::Path, time::Duration};

fn proc_uid(path: &Path) -> io::Result<u32> {
    // A proc directory's inode owner is not a credential snapshot. During
    // exit it can become root-owned before the PID disappears. status reads
    // the task's credentials, or returns ENOENT once no task can supply them.
    // Read as bytes: the process's name is in it too, and need not be UTF-8.
    let status = std::fs::read(path.join("status"))?;
    status
        .split(|byte| *byte == b'\n')
        .find_map(|line| line.strip_prefix(b"Uid:"))
        .and_then(|uids| std::str::from_utf8(uids).ok())
        .and_then(|uids| uids.split_whitespace().nth(1))
        .and_then(|uid| uid.parse().ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "process status has no effective UID",
            )
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessOwner {
    Uid(u32),
    /// Ownership cannot be established. Preserve this for permission policy;
    /// a clean scan cannot establish the identity of a vanished producer.
    Vanished {
        pid: u32,
    },
}
#[derive(Clone, Copy)]
pub struct ProcOwnerLookup;
impl ProcOwnerLookup {
    /// Blocking: call on a blocking worker, never a Tokio runtime worker.
    /// This is a point-in-time snapshot, not protection against PID reuse.
    pub fn owner(&self, pid: u32) -> Result<ProcessOwner, ClamonaccError> {
        self.owner_with(pid, proc_uid)
    }
    fn owner_with(
        &self,
        pid: u32,
        stat: impl FnOnce(&Path) -> io::Result<u32>,
    ) -> Result<ProcessOwner, ClamonaccError> {
        let path = std::path::PathBuf::from(format!("/proc/{pid}"));
        match stat(&path) {
            Ok(uid) => Ok(ProcessOwner::Uid(uid)),
            Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => {
                Ok(ProcessOwner::Vanished { pid })
            }
            Err(source) => Err(ClamonaccError::Io {
                context: format!("reading process owner for pid {pid} at {}", path.display()),
                source,
            }),
        }
    }
}
impl PwLookup for ProcOwnerLookup {
    fn getpwuid(&self, uid: u32) -> io::Result<Option<UserName>> {
        super::passwd::username(uid)
    }
}
#[derive(Clone, Copy)]
pub struct ThreadSleeper;
impl Sleeper for ThreadSleeper {
    /// Synchronous policy hook. Only use from a blocking worker.
    fn sleep(&self, duration: Duration) {
        std::thread::sleep(duration);
    }
}
impl ThreadSleeper {
    /// Standalone async sleep adapter using the same production policy hook.
    /// Await completion: dropping this future does not cancel an OS thread sleep.
    pub async fn sleep_async(&self, duration: Duration) -> Result<(), ClamonaccError> {
        tokio::task::spawn_blocking(move || ThreadSleeper.sleep(duration))
            .await
            .map_err(|error| ClamonaccError::Io {
                context: "joining process-owner sleeper".into(),
                source: io::Error::other(error),
            })
    }
}
impl OwnerFilter<ProcOwnerLookup, ThreadSleeper> {
    /// Empty exclusions; callers populate the existing public policy fields.
    pub fn production() -> Self {
        Self {
            excluded_uids: Vec::new(),
            exclude_root: false,
            excluded_names: Vec::new(),
            self_pid: std::process::id(),
            lookup: ProcOwnerLookup,
            sleeper: ThreadSleeper,
        }
    }
    fn check_owner(
        &self,
        pid: u32,
        owner: Result<ProcessOwner, ClamonaccError>,
    ) -> Result<Decision, ClamonaccError> {
        match owner {
            Ok(ProcessOwner::Uid(uid)) => Ok(self.check(uid, pid)),
            Ok(ProcessOwner::Vanished { .. }) => Ok(Decision::VanishedOwner),
            // Reading status needs a descriptor. A full table is temporary;
            // contain it to this event just as an exhausted NSS lookup is.
            // Other credential-read failures remain fatal and observable.
            Err(ClamonaccError::Io { source, .. })
                if matches!(source.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) =>
            {
                Ok(Decision::ExcludeForSafety {
                    errno: source.raw_os_error(),
                })
            }
            Err(error) => Err(error),
        }
    }
    /// Own a configuration snapshot through the blocking job. No borrow or
    /// lock is retained across NSS or the bounded resource-exhaustion sleeps.
    /// Await during shutdown: spawn_blocking work cannot be aborted once started.
    pub async fn check_process(&self, pid: u32) -> Result<Decision, ClamonaccError> {
        // Immutable fast paths precede both the snapshot and blocking-pool job.
        if pid == self.self_pid {
            return Ok(Decision::ExcludeSelf);
        }
        if self.excluded_uids.is_empty() && self.excluded_names.is_empty() && !self.exclude_root {
            return Ok(Decision::Scan);
        }
        let filter = self.clone();
        tokio::task::spawn_blocking(move || filter.check_owner(pid, filter.lookup.owner(pid)))
            .await
            .map_err(|error| ClamonaccError::Io {
                context: format!("joining process-owner check for pid {pid}"),
                source: io::Error::other(error),
            })?
    }
}
#[cfg(test)]
mod tests;
