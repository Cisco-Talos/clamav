//! Shared unit-test boundaries, loaded once in the library test crate.
#[path = "../tests/fake_clamd.rs"]
pub(crate) mod fake_clamd;
#[path = "../tests/fake_fanotify.rs"]
pub(crate) mod fake_fanotify;
