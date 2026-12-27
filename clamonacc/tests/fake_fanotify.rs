//! Reusable independent Linux ABI fixtures and recorded/fault-injected Fanotify.
//! No production decoder/encoder is used to construct kernel-shaped input.
#![allow(dead_code)]
use clamonacc::{
    error::ClamonaccError,
    fanotify::{decoder, Event, Events, Fanotify, FanotifyResponse, GroupKind},
};
use std::{
    collections::VecDeque,
    fs::File,
    os::fd::{AsRawFd, OwnedFd},
    path::{Path, PathBuf},
    sync::Mutex,
};

pub fn dfid(kind: u8, name: Option<&[u8]>) -> Vec<u8> {
    let mut b = vec![kind, 0, 0, 0];
    b.extend(17i32.to_ne_bytes());
    b.extend((-9i32).to_ne_bytes());
    b.extend(3u32.to_ne_bytes());
    b.extend(42i32.to_ne_bytes());
    b.extend([0x80, 0x90, 0xa0]);
    if let Some(name) = name {
        b.extend(name);
        b.push(0);
    }
    while !b.len().is_multiple_of(4) {
        b.push(0);
    }
    let n = b.len() as u16;
    b[2..4].copy_from_slice(&n.to_ne_bytes());
    b
}
pub fn event(mask: u64, fd: i32, records: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![0; 24];
    b[4] = 3;
    b[6..8].copy_from_slice(&24u16.to_ne_bytes());
    b[8..16].copy_from_slice(&mask.to_ne_bytes());
    b[16..20].copy_from_slice(&fd.to_ne_bytes());
    b[20..24].copy_from_slice(&123i32.to_ne_bytes());
    for record in records {
        b.extend(record);
    }
    let n = b.len() as u32;
    b[..4].copy_from_slice(&n.to_ne_bytes());
    b
}
#[derive(Debug, PartialEq, Eq)]
pub enum Call {
    Init(GroupKind),
    Mark {
        kind: GroupKind,
        flags: u32,
        mask: u64,
        path: PathBuf,
    },
    Read(GroupKind),
    Respond {
        kind: GroupKind,
        fd: i32,
        response: clamonacc::fanotify::Response,
    },
}
#[derive(Default)]
pub struct FakeFanotify {
    pub calls: Mutex<Vec<Call>>,
    pub groups: Mutex<std::collections::HashMap<i32, GroupKind>>,
    pub directory_reads: Mutex<VecDeque<Result<Events, i32>>>,
    pub mark_faults: Mutex<VecDeque<(GroupKind, i32)>>,
    pub reads: Mutex<VecDeque<Result<Events, i32>>>,
    pub faults: Mutex<VecDeque<(&'static str, i32)>>,
}
impl FakeFanotify {
    pub fn push_bytes(&self, bytes: &[u8]) {
        self.push_group_bytes(GroupKind::Content, bytes);
    }
    pub fn push_group_bytes(&self, kind: GroupKind, bytes: &[u8]) {
        let events = decoder::decode(bytes)
            .expect("fixture ABI")
            .into_iter()
            .map(|metadata| {
                assert_eq!(
                    metadata.fd, -1,
                    "fake raw fixtures must not invent descriptor ownership"
                );
                Event { metadata, fd: None }
            })
            .collect();
        match kind {
            GroupKind::Content => &self.reads,
            GroupKind::Directory => &self.directory_reads,
        }
        .lock()
        .unwrap()
        .push_back(Ok(events));
    }
    fn fault(&self, name: &'static str, path: Option<PathBuf>) -> Result<(), ClamonaccError> {
        let mut faults = self.faults.lock().unwrap();
        if faults.front().map(|x| x.0) == Some(name) {
            let (_, errno) = faults.pop_front().unwrap();
            return Err(ClamonaccError::Syscall {
                name,
                path,
                source: std::io::Error::from_raw_os_error(errno),
            });
        }
        Ok(())
    }
}
impl Fanotify for FakeFanotify {
    type Group = OwnedFd;
    fn init(&self, kind: GroupKind) -> Result<OwnedFd, ClamonaccError> {
        self.calls.lock().unwrap().push(Call::Init(kind));
        self.fault("fanotify_init", None)?;
        let fd: OwnedFd = File::open("/dev/null").unwrap().into();
        self.groups.lock().unwrap().insert(fd.as_raw_fd(), kind);
        Ok(fd)
    }
    fn mark(
        &self,
        group: &OwnedFd,
        flags: u32,
        mask: u64,
        path: &Path,
    ) -> Result<(), ClamonaccError> {
        let kind = self.groups.lock().unwrap()[&group.as_raw_fd()];
        // Record the logical target for existing ordering assertions. InodeFan
        // independently stats the original proc-fd argument to model identity.
        let recorded = if path.starts_with("/proc/self/fd") {
            let link = std::fs::read_link(path).expect("live DDD inode anchor");
            use std::os::unix::ffi::{OsStrExt, OsStringExt};
            let bytes = link.as_os_str().as_bytes();
            PathBuf::from(std::ffi::OsString::from_vec(
                bytes.strip_suffix(b" (deleted)").unwrap_or(bytes).to_vec(),
            ))
        } else {
            path.to_path_buf()
        };
        self.calls.lock().unwrap().push(Call::Mark {
            kind,
            flags,
            mask,
            path: recorded,
        });
        // Linux cannot provide directory-entry events from a mount mark.
        // Model this kernel rule so DDD mount-mode tests cannot admit EINVAL.
        if flags & libc::FAN_MARK_MOUNT != 0
            && mask & (libc::FAN_CREATE | libc::FAN_DELETE | libc::FAN_MOVE) != 0
        {
            return Err(ClamonaccError::Syscall {
                name: match kind {
                    GroupKind::Content => "fanotify_mark content",
                    GroupKind::Directory => "fanotify_mark directory",
                },
                path: Some(path.into()),
                source: std::io::Error::from_raw_os_error(libc::EINVAL),
            });
        }
        let mut faults = self.mark_faults.lock().unwrap();
        if faults.front().map(|(k, _)| *k) == Some(kind) {
            let (_, errno) = faults.pop_front().unwrap();
            return Err(ClamonaccError::Syscall {
                name: match kind {
                    GroupKind::Content => "fanotify_mark content",
                    GroupKind::Directory => "fanotify_mark directory",
                },
                path: Some(path.into()),
                source: std::io::Error::from_raw_os_error(errno),
            });
        }
        self.fault("fanotify_mark", Some(path.into()))
    }
    fn read(&self, group: &OwnedFd, _buf: &mut [u8]) -> Result<Events, ClamonaccError> {
        let kind = self.groups.lock().unwrap()[&group.as_raw_fd()];
        self.calls.lock().unwrap().push(Call::Read(kind));
        self.fault("read", None)?;
        match kind {
            GroupKind::Content => &self.reads,
            GroupKind::Directory => &self.directory_reads,
        }
        .lock()
        .unwrap()
        .pop_front()
        .unwrap_or(Err(libc::EAGAIN))
        .map_err(|errno| ClamonaccError::Syscall {
            name: "read",
            path: None,
            source: std::io::Error::from_raw_os_error(errno),
        })
    }
    fn respond(&self, group: &OwnedFd, r: &FanotifyResponse<'_>) -> Result<(), ClamonaccError> {
        let kind = self.groups.lock().unwrap()[&group.as_raw_fd()];
        self.calls.lock().unwrap().push(Call::Respond {
            kind,
            fd: r.fd.as_raw_fd(),
            response: r.response,
        });
        self.fault("write", None)
    }
}
