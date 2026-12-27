//! Registration of a fanotify group with the runtime's epoll.
//!
//! Registering a descriptor with tokio is unsafe since tokio 1.54, so it lives
//! inside the fanotify boundary with the crate's other unsafe code. The event
//! loop only holds the returned registration.
#![allow(unsafe_code)]
use std::os::fd::{AsFd, AsRawFd};
use std::sync::Arc;
use tokio::io::unix::AsyncFd;

/// A group registered with the runtime's epoll. It holds its own reference
/// to the group, so the descriptor stays open for as long as it is
/// registered.
pub(crate) struct Watched<G: AsFd>(Arc<G>);
impl<G: AsFd> AsRawFd for Watched<G> {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.0.as_fd().as_raw_fd()
    }
}
impl<G: AsFd> Watched<G> {
    /// None when epoll refuses the descriptor (a regular file, say): that
    /// group is then read on the poll timer, as before.
    // tokio's registration is unsafe since 1.54: the descriptor must stay
    // open and the same for the registration's lifetime.
    pub(crate) fn register(group: &Arc<G>) -> Option<AsyncFd<Self>> {
        // SAFETY: AsyncFd::register_with_interest requires that as_raw_fd
        // names one descriptor, open until the registration is dropped.
        // Watched holds an Arc of the group, and the group's descriptor lives
        // as long as the group, so it is not closed while the AsyncFd exists.
        // That as_raw_fd returns the same descriptor on every call is not
        // checked by the type system: it holds for `fanotify::Group`, whose
        // as_fd returns its one OwnedFd, and is assumed of any other G.
        unsafe {
            AsyncFd::register_with_interest(Self(group.clone()), tokio::io::Interest::READABLE)
        }
        .ok()
    }
}
