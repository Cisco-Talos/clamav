//! Linux external fatal-signal descriptor in the documented syscall boundary.
//! No signal handler executes Rust application code. The owned descriptor and
//! async registration are dropped with the CLI, without a helper thread.
#![allow(unsafe_code)]
use nix::sys::{
    signal::{SigSet, Signal},
    signalfd::{SfdFlags, SignalFd},
};
use std::io;
use tokio::io::unix::AsyncFd;

/// Call before creating runtime threads so they inherit the blocked mask.
/// This route handles externally delivered SIGSEGV, as the C CLI does. It
/// does not attempt to recover from a synchronous memory-access fault.
pub fn prepare_external_signals() -> io::Result<()> {
    let mut mask = SigSet::empty();
    mask.add(Signal::SIGSEGV);
    mask.thread_block().map_err(io::Error::from)
}

/// Signals that end a process by default and that this client has no use
/// for. The C client blocks every signal except its stop signals (TERM, INT,
/// USR2), the fault signals and USR1, so none of these could end it: a
/// terminal hangup, a broken pipe on stdout or a stray timer signal left it
/// scanning. Ignoring them gives the same result here. SIGUSR1 is in the list
/// too: the C client's thread pool uses it between its own threads and
/// survives it.
const IGNORED: [Signal; 13] = [
    Signal::SIGHUP,
    Signal::SIGQUIT,
    Signal::SIGUSR1,
    Signal::SIGPIPE,
    Signal::SIGALRM,
    Signal::SIGVTALRM,
    Signal::SIGPROF,
    Signal::SIGXCPU,
    Signal::SIGXFSZ,
    Signal::SIGIO,
    Signal::SIGPWR,
    Signal::SIGSTKFLT,
    Signal::SIGTRAP,
];

/// Ignore the signals in `IGNORED`. Call before creating runtime threads.
/// Nothing is logged. SIGTERM, SIGINT and SIGUSR2 still stop the scanner.
pub fn ignore_unused_signals() -> io::Result<()> {
    use nix::sys::signal::{signal, SigHandler};
    for unused in IGNORED {
        // SAFETY: SIG_IGN installs no handler function, so no Rust code can
        // run in signal context; the call only sets this process's
        // disposition for one signal. Nothing else here claims any signal in
        // IGNORED (the Tokio signals in the CLI are TERM, INT and USR2, and
        // SEGV goes to the signalfd above), and `main` calls this before it
        // creates any thread. An ignored disposition is inherited by a
        // program this process execs; it execs none.
        unsafe { signal(unused, SigHandler::SigIgn) }.map_err(io::Error::from)?;
    }
    Ok(())
}

pub(crate) struct ExternalFatal(Option<AsyncFd<SignalFd>>);
impl ExternalFatal {
    pub(crate) fn new() -> io::Result<Self> {
        // Production main blocked this signal before creating Tokio workers.
        // Injected embedders keep the existing TERM/INT/USR2 Tokio interface.
        if !SigSet::thread_get_mask()
            .map_err(io::Error::from)?
            .contains(Signal::SIGSEGV)
        {
            return Ok(Self(None));
        }
        let mut mask = SigSet::empty();
        mask.add(Signal::SIGSEGV);
        let fd = SignalFd::with_flags(&mask, SfdFlags::SFD_NONBLOCK | SfdFlags::SFD_CLOEXEC)
            .map_err(io::Error::from)?;
        // SAFETY: AsyncFd::register requires that the value's AsRawFd names
        // one descriptor that stays open for as long as it is registered.
        // SignalFd owns its descriptor and returns it from as_raw_fd; the
        // AsyncFd takes ownership of the SignalFd and nothing else can reach
        // or close it, so the same open descriptor is named until the
        // AsyncFd drops (which deregisters it first).
        let fd = unsafe { AsyncFd::register(fd) }.map_err(io::Error::from)?;
        Ok(Self(Some(fd)))
    }
    pub(crate) async fn recv(&self) -> io::Result<()> {
        let Some(fd) = &self.0 else {
            return std::future::pending().await;
        };
        loop {
            let mut ready = fd.readable().await?;
            match ready.try_io(|inner| match inner.get_ref().read_signal() {
                Ok(Some(_)) => Ok(()),
                Ok(None) => Err(io::ErrorKind::WouldBlock.into()),
                Err(error) => Err(io::Error::from(error)),
            }) {
                Ok(result) => return result,
                Err(_) => continue,
            }
        }
    }
}
