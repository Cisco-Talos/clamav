//! UID ownership must come from the event producer's /proc/<pid> metadata.
//! Unknown ownership must remain distinct from an established owner exclusion.
//! No libc passwd calls or thread sleeps are hidden in this pure policy module.
use std::{ffi::OsString, io, time::Duration};
pub type UserName = OsString;
/// Result distinguishes "no passwd entry" from the errno safety ladder.
/// A production implementation must use a thread-safe lookup at the syscall
/// boundary; no getpwuid global buffer is retained by this module.
pub trait PwLookup {
    fn getpwuid(&self, uid: u32) -> io::Result<Option<UserName>>;
}
pub trait Sleeper {
    fn sleep(&self, duration: Duration);
}
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Scan,
    ExcludeSelf,
    ExcludeOwner,
    /// /proc producer disappeared; scan notifications, apply permission policy.
    VanishedOwner,
    ExcludeForSafety {
        errno: Option<i32>,
    },
}
#[derive(Clone)]
pub struct OwnerFilter<L, S> {
    pub excluded_uids: Vec<u32>,
    pub exclude_root: bool,
    pub excluded_names: Vec<UserName>,
    pub self_pid: u32,
    pub lookup: L,
    pub sleeper: S,
}
impl<L: PwLookup, S: Sleeper> OwnerFilter<L, S> {
    /// Check self, explicit UIDs, exact usernames, then the root UID.
    /// OnAccessExcludeUname names the whole account.
    /// Sleep is injected: synchronous callers may block, async callers must
    /// execute this policy off the runtime thread when using a blocking sleeper.
    pub fn check(&self, uid: u32, pid: u32) -> Decision {
        if pid == self.self_pid {
            return Decision::ExcludeSelf;
        }
        if self.excluded_uids.contains(&uid) {
            return Decision::ExcludeOwner;
        }
        if !self.excluded_names.is_empty() {
            let mut retries = 0;
            let user = loop {
                match self.lookup.getpwuid(uid) {
                    Ok(name) => break name,
                    Err(error) => {
                        let errno = error.raw_os_error();
                        if matches!(errno, Some(libc::EMFILE) | Some(libc::ENFILE)) {
                            // C's `3 >= retry` allows FOUR retries after the
                            // first call. Its final exhaustion branch sleeps
                            // once more before excluding: five calls/sleeps.
                            self.sleeper.sleep(Duration::from_secs(6));
                            if retries < 4 {
                                retries += 1;
                                continue;
                            }
                        }
                        return Decision::ExcludeForSafety { errno };
                    }
                }
            };
            if let Some(user) = user {
                // Exact match. The C code's strncmp(name, pw_name, strlen(name))
                // excluded every user whose name merely began with the configured
                // one (OnAccessExcludeUname svc also excluded svc-worker, and
                // `a` excluded everyone starting with a): an exclusion is a
                // security decision and must name the exact account.
                if self.excluded_names.contains(&user) {
                    return Decision::ExcludeOwner;
                }
            }
        }
        if self.exclude_root && uid == 0 {
            Decision::ExcludeOwner
        } else {
            Decision::Scan
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, collections::VecDeque};
    struct Lookup {
        replies: RefCell<VecDeque<io::Result<Option<UserName>>>>,
        seen: RefCell<Vec<u32>>,
    }
    impl PwLookup for Lookup {
        fn getpwuid(&self, uid: u32) -> io::Result<Option<UserName>> {
            self.seen.borrow_mut().push(uid);
            self.replies
                .borrow_mut()
                .pop_front()
                .expect("unexpected lookup")
        }
    }
    #[derive(Default)]
    struct Sleep(RefCell<Vec<Duration>>);
    impl Sleeper for Sleep {
        fn sleep(&self, d: Duration) {
            self.0.borrow_mut().push(d);
        }
    }
    fn filter(replies: Vec<io::Result<Option<UserName>>>) -> OwnerFilter<Lookup, Sleep> {
        OwnerFilter {
            excluded_uids: vec![],
            exclude_root: false,
            excluded_names: vec![],
            self_pid: 42,
            lookup: Lookup {
                replies: RefCell::new(replies.into()),
                seen: RefCell::new(vec![]),
            },
            sleeper: Sleep::default(),
        }
    }
    fn error(e: i32) -> io::Result<Option<UserName>> {
        Err(io::Error::from_raw_os_error(e))
    }
    #[test]
    fn self_is_always_excluded() {
        assert_eq!(filter(vec![]).check(7, 42), Decision::ExcludeSelf);
    }
    #[test]
    fn no_exclusions_scans_without_lookup() {
        assert_eq!(filter(vec![]).check(7, 43), Decision::Scan);
    }
    #[test]
    fn uid_match_precedes_lookup() {
        let mut f = filter(vec![]);
        f.excluded_uids = vec![8, 7];
        f.excluded_names = vec!["service".into()];
        assert_eq!(f.check(7, 43), Decision::ExcludeOwner);
        assert!(f.lookup.seen.borrow().is_empty());
    }
    #[test]
    fn root_exclusion_only_matches_zero() {
        let mut f = filter(vec![]);
        f.exclude_root = true;
        assert_eq!(f.check(0, 43), Decision::ExcludeOwner);
        assert_eq!(f.check(1, 43), Decision::Scan);
    }
    #[test]
    fn names_match_exactly_never_by_prefix() {
        for (name, expected) in [
            ("svc", true),
            ("nobody", true),
            ("svc-worker", false),
            ("sv", false),
            ("other-svc", false),
            ("svcx", false),
        ] {
            let mut f = filter(vec![Ok(Some(name.into()))]);
            f.excluded_names = vec!["nobody".into(), "svc".into()];
            assert_eq!(
                f.check(7, 43),
                if expected {
                    Decision::ExcludeOwner
                } else {
                    Decision::Scan
                }
            );
            assert_eq!(*f.lookup.seen.borrow(), vec![7]);
        }
    }
    #[test]
    fn missing_user_scans_but_root_policy_still_applies() {
        for (uid, expected) in [(7, Decision::Scan), (0, Decision::ExcludeOwner)] {
            let mut f = filter(vec![Ok(None)]);
            f.exclude_root = true;
            f.excluded_names = vec!["svc".into()];
            assert_eq!(f.check(uid, 43), expected);
        }
    }
    #[test]
    fn lookup_errors_exclude_for_safety_without_retry() {
        for errno in [
            libc::EIO,
            libc::EINTR,
            libc::ERANGE,
            libc::EINVAL,
            libc::EACCES,
        ] {
            let mut f = filter(vec![error(errno)]);
            f.excluded_names = vec!["svc".into()];
            assert_eq!(
                f.check(7, 43),
                Decision::ExcludeForSafety { errno: Some(errno) }
            );
            assert!(f.sleeper.0.borrow().is_empty());
        }
    }
    #[test]
    fn fd_exhaustion_retries_then_recovers() {
        let mut f = filter(vec![
            error(libc::EMFILE),
            error(libc::ENFILE),
            Ok(Some("svc".into())),
        ]);
        f.excluded_names = vec!["svc".into()];
        assert_eq!(f.check(7, 43), Decision::ExcludeOwner);
        assert_eq!(*f.sleeper.0.borrow(), vec![Duration::from_secs(6); 2]);
    }
    #[test]
    fn persistent_fd_exhaustion_has_bounded_attempts_and_sleeps() {
        for errno in [libc::EMFILE, libc::ENFILE] {
            let mut f = filter((0..5).map(|_| error(errno)).collect());
            f.excluded_names = vec!["svc".into()];
            assert_eq!(
                f.check(7, 43),
                Decision::ExcludeForSafety { errno: Some(errno) }
            );
            assert_eq!(f.lookup.seen.borrow().len(), 5);
            assert_eq!(*f.sleeper.0.borrow(), vec![Duration::from_secs(6); 5]);
        }
    }
    #[test]
    fn usernames_compare_as_raw_bytes_including_non_utf8() {
        use std::os::unix::ffi::OsStringExt;
        let name = OsString::from_vec(b"svc\xff".to_vec());
        let mut f = filter(vec![Ok(Some(name.clone()))]);
        f.excluded_names = vec![name];
        assert_eq!(f.check(7, 43), Decision::ExcludeOwner);
        let mut g = filter(vec![Ok(Some(OsString::from_vec(
            b"svc\xff-worker".to_vec(),
        )))]);
        g.excluded_names = vec![OsString::from_vec(b"svc\xff".to_vec())];
        assert_eq!(g.check(7, 43), Decision::Scan);
    }
}
