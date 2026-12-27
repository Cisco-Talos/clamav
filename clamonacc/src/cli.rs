//! Rootless early exits and supervised scanner lifecycle. No daemon fork occurs
//! after Tokio starts: this release requires --foreground (systemd Type=simple).
use crate::{
    ddd::task::{CatchUp, DddConfig, DddTask, DirectorySink},
    error::{public_reason, ClamonaccError, ConfigFile},
    eventloop::{EventLoop, ThrottlePolicy, TokioClock},
    excludes::{owner::OwnerFilter, path::ExcludePatterns},
    fanotify::{
        decoder::DecodedEvent,
        resolve::{HandleResolver, Mount},
        Fanotify,
    },
    options::{ClamonaccConf, ConfigFlagFile, Fallback, Options},
    pool::ClamdPool,
    wire::{
        endpoint::Endpoint,
        proto::{send_command, Command},
    },
    worker::{CatchUpSkip, ScanWorker},
};
use std::{
    fs::OpenOptions,
    io::{self, Write},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    net::UnixStream,
    signal::unix::{signal, Signal, SignalKind},
    sync::watch,
    time::timeout,
};
const DEFAULT_CONFIG: &str = concat!(env!("CLAMAV_CONFDIR"), "/clamonacc.conf");
const DEFAULT_CLAMD_CONFIG: &str = concat!(env!("CLAMAV_CONFDIR"), "/clamd.conf");
const BUILD_VERSION: &str = env!("CLAMAV_BUILD_VERSION");
const HELP: &str = r#"
           ClamAV: On Access Scanning Application and Client {version}
           By The ClamAV Team: https://www.clamav.net/about.html#credits
           (C) 2026 Cisco Systems, Inc.

    clamonacc [options]

    --help                 -h          Show this help
    --version              -V          Print version number and exit
    --verbose              -v          Be verbose
    --log=FILE             -l FILE     Save scanning output to FILE
    --foreground           -F          Run in the foreground (required: clamonacc does not daemonize)
    --watch-list=FILE      -W FILE     Watch directories from FILE
    --exclude-list=FILE    -e FILE     Exclude directories from FILE
    --ping                 -p A[:I]    Ping clamd up to [A] times at optional interval [I] seconds until it responds; exit status 21 if it never does.
    --wait                 -w          Wait for clamd to start: 31 attempts, one second apart. Optionally use alongside --ping to set attempts [A] and interval [I]; exit status 21 on timeout.
    --remove                           Remove infected files. Be careful!
    --move=DIRECTORY                   Move infected files into DIRECTORY
    --copy=DIRECTORY                   Copy infected files into DIRECTORY
    --config-file=FILE     -c FILE     Read clamonacc.conf from FILE (default: {config})
    --allmatch             -z          Continue scanning within file after finding a match.
    --multiscan            -m          Ask clamd to scan with MULTISCAN
    --fdpass                           Pass filedescriptor to clamd (useful if clamd is running as a different user)
    --stream                           Force streaming files to clamd (for debugging and unit testing)

"#;
fn err(context: impl Into<String>, source: io::Error) -> ClamonaccError {
    ClamonaccError::Io {
        context: context.into(),
        source,
    }
}
fn invalid(message: impl Into<String>) -> ClamonaccError {
    err(
        message,
        io::Error::new(io::ErrorKind::InvalidInput, "startup refused"),
    )
}
/// A line on stderr. Unlike eprintln! it does not panic when nobody can take
/// the line: the log file and the exit status must still follow.
macro_rules! complain {
    ($($line:tt)*) => {{
        let _ = writeln!(io::stderr(), $($line)*);
    }};
}
#[derive(Clone)]
struct Logger(Option<Arc<std::sync::Mutex<std::fs::File>>>);
/// What a path-list reader needs to say one dropped line: stdout and the log
/// file, as the other setup lines do.
pub trait ListLogger {
    fn list_line(&self, lines: &str);
}
impl ListLogger for Logger {
    fn list_line(&self, lines: &str) {
        for line in lines.split('\n') {
            complain!("{line}");
            let _ = self.file_bytes(line.as_bytes());
        }
    }
}
impl Logger {
    fn open(path: Option<&Path>) -> Result<Self, ClamonaccError> {
        Ok(Self(match path {
            Some(p) => Some(Arc::new(std::sync::Mutex::new(
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .mode(0o640)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(p)
                    .map_err(|e| err(format!("opening log {}", p.display()), e))?,
            ))),
            None => None,
        }))
    }
    fn write(&mut self, message: &str) -> Result<(), ClamonaccError> {
        <Self as crate::worker::ScanOutput>::write(self, message.as_bytes())
    }
    fn file(&mut self, message: &str) -> Result<(), ClamonaccError> {
        self.file_bytes(message.as_bytes())
    }
    fn file_bytes(&self, message: &[u8]) -> Result<(), ClamonaccError> {
        if let Some(file) = &self.0 {
            let mut file = file.lock().unwrap_or_else(|e| e.into_inner());
            file.write_all(message)
                .and_then(|_| file.write_all(b"\n"))
                .map_err(|e| err("writing clamonacc log", e))?;
        }
        Ok(())
    }
}
impl crate::worker::ScanOutput for Logger {
    fn write(&self, message: &[u8]) -> Result<(), ClamonaccError> {
        // The log gets its line whether or not anyone still reads stdout.
        let mut stdout = io::stdout().lock();
        let said = stdout
            .write_all(message)
            .and_then(|_| stdout.write_all(b"\n"))
            .map_err(|e| err("writing clamonacc output", e));
        said.and(self.file_bytes(message))
    }
    fn error(&self, message: &[u8]) -> Result<(), ClamonaccError> {
        let mut stderr = io::stderr().lock();
        let said = stderr
            .write_all(message)
            .and_then(|_| stderr.write_all(b"\n"))
            .map_err(|e| err("writing clamonacc diagnostic", e));
        said.and(self.file_bytes(message))
    }
}
/// C's CL_EARG for a log file that cannot be opened: two public lines, on
/// stdout and stderr, and exit status 3.
fn logger_failure(error: &ClamonaccError, path: Option<&Path>) -> i32 {
    if let ClamonaccError::Io { source, .. } = error {
        let reason = source.to_string();
        let reason = public_reason(&reason);
        let _ = writeln!(
            io::stdout(),
            "ERROR: Failed to open log file {}: {reason}",
            path.unwrap_or(Path::new("")).display()
        );
    }
    complain!("ERROR: ClamClient: problem with internal logger");
    3
}

// Adapt CLI spellings without changing the shared, typed option parser.
fn usage(option: &str, value: &str, reason: &str) -> ClamonaccError {
    ClamonaccError::Config {
        option: option.into(),
        value: value.into(),
        reason: reason.into(),
    }
}
// common/actions.c: actsetup selects move, then copy, then remove. A failed
// realpath is informational and leaves every action unregistered.
fn setup_actions(options: &mut Options, logger: &mut Logger) -> Result<(), ClamonaccError> {
    let (name, target) = if let Some(path) = &options.move_to {
        ("move", path.clone())
    } else if let Some(path) = &options.copy_to {
        ("copy", path.clone())
    } else {
        return Ok(());
    };
    options.move_to = None;
    options.copy_to = None;
    options.remove = false;
    let target = match std::fs::canonicalize(&target) {
        Ok(path) => path,
        Err(_) => {
            logger.write(&format!(
                "action_setup: Failed to get realpath of {}",
                target.display()
            ))?;
            return Ok(());
        }
    };
    if !target.is_dir() {
        return Err(usage(
            name,
            &target.to_string_lossy(),
            "action target is not a directory",
        ));
    }
    if name == "move" {
        options.move_to = Some(target);
    } else {
        options.copy_to = Some(target);
    }
    Ok(())
}
fn normalize(args: Vec<String>) -> Result<Vec<String>, ClamonaccError> {
    let mut result = Vec::new();
    let mut iter = args.into_iter().peekable();
    while let Some(arg) = iter.next() {
        // `--debug` and `--log-file` are intentionally not aliases: the C
        // binary owns neither option (optparser warns and skips `--debug`;
        // getopt prefix-matches `--log-file` to CLAMSCAN-only
        // `log-file-type`), so both spellings must fall through to the
        // unknown-option refusal below.
        if arg == "--wait" || arg == "-w" || arg.starts_with("--wait=") {
            let value = arg.split_once('=').map_or("yes", |(_, v)| v);
            let enabled = match value.to_ascii_lowercase().as_str() {
                "yes" | "true" | "1" => true,
                "no" | "false" | "0" => false,
                _ => return Err(usage("wait", value, "incorrect argument format")),
            };
            // C's --wait is a boolean; --ping can override its 31:1 retry
            // default. It is not an elapsed-seconds argument.
            result.push(format!("--wait={enabled}"));
        } else if arg == "--ping"
            || arg == "-p"
            || arg.starts_with("--ping=")
            || (arg.starts_with("-p") && arg.len() > 2)
        {
            let inline = arg
                .strip_prefix("--ping=")
                .or_else(|| arg.strip_prefix("-p").filter(|s| !s.is_empty()));
            let value = match inline {
                Some(v) => v.to_owned(),
                None => iter
                    .next()
                    .ok_or_else(|| usage("ping", &arg, "missing argument"))?,
            };
            // The shared C parser accepts a string here. Numeric validation
            // belongs after discovery, inside the startup health exchange.
            result.push(format!("--ping={value}"));
        } else {
            result.push(arg);
        }
    }
    Ok(result)
}
fn usage_diagnostic(error: &ClamonaccError) -> String {
    let binary = std::env::args_os()
        .next()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let detail = match error {
        ClamonaccError::Config { option, reason, .. }
            if option == "ping" && reason == "missing non-empty argument" =>
        {
            "ERROR: Option --ping (-p) requires a non-empty string argument".into()
        }
        ClamonaccError::Config {
            option,
            value,
            reason,
        } if reason.contains("missing") => {
            let getopt = match option.as_str() {
                "config-file" => format!("{binary}: option requires an argument -- c"),
                "ping" if value == "--ping" => {
                    format!("{binary}: option `--ping' requires an argument")
                }
                _ => format!("{binary}: option `--{option}' requires an argument"),
            };
            format!("{getopt}\nERROR: Incomplete option passed (missing argument)")
        }
        ClamonaccError::Config { option, reason, .. } if reason.contains("unknown CLI") => {
            format!("{binary}: unrecognized option `--{option}'\nERROR: Unknown option passed")
        }
        ClamonaccError::Config { option, .. } if option == "wait" => {
            "ERROR: Incorrect argument format for option --wait (-w)".into()
        }
        _ => format!("ERROR: {error}"),
    };
    format!("{detail}\nERROR: Clamonacc: can't parse command line options")
}
/// clamonacc owns clamonacc.conf, so every line in it has to be a directive
/// the option table gives clamonacc. The table (`common/optparser.c`) is read
/// at compile time rather than maintained a second time.
fn unknown_config_directive(clamonacc_conf: &str) -> Option<(usize, &str)> {
    clamonacc_conf.lines().enumerate().find_map(|(line, text)| {
        let text = text.trim();
        if text.is_empty() || text.starts_with('#') {
            return None;
        }
        let name = text.split_whitespace().next()?;
        (!crate::options::table_owns(name, "OPT_CLAMONACC")).then_some((line + 1, name))
    })
}
/// A clamd.conf directive put in clamonacc.conf gets a hint naming ClamdConfig;
/// an unrelated typo does not.
fn clamd_setting(name: &str) -> bool {
    crate::options::table_owns(name, "OPT_CLAMD")
}
/// The option and reason of a refused configuration line, through the line
/// wrapper that says which file it is in.
fn config_option(error: &ClamonaccError) -> Option<(&str, &str)> {
    match error {
        ClamonaccError::Config { option, reason, .. } => Some((option, reason)),
        ClamonaccError::ConfigLine { source, .. } => config_option(source),
        _ => None,
    }
}

/// The file a refused configuration line is in; clamonacc.conf when the error
/// does not say.
fn config_file(error: &ClamonaccError) -> ConfigFile {
    match error {
        ClamonaccError::ConfigLine { file, .. } => *file,
        _ => ConfigFile::Clamonacc,
    }
}

/// The deprecation warnings for `OnAccess*` lines in clamd.conf: once per key,
/// quoting the key's first line there and naming the file to move it to.
fn config_warnings(fallback: &Fallback, clamonacc: &Path, clamd: &Path) -> Vec<String> {
    let mut warnings = Vec::new();
    if fallback.extra_scanning {
        warnings.push(
            "WARNING: Ignoring deprecated option OnAccessExtraScanning: files in a new directory and files renamed into a watched one are always scanned on arrival (this needs dynamic directory determination)"
                .into(),
        );
    }
    for key in &fallback.deprecated {
        warnings.push(if key.overridden {
            format!(
                "WARNING: ignoring {} at {}:{}; {} sets it",
                key.key,
                clamd.display(),
                key.line,
                clamonacc.display()
            )
        } else {
            format!(
                "WARNING: {} at {}:{} is deprecated there; move it to {}",
                key.key,
                clamd.display(),
                key.line,
                clamonacc.display()
            )
        });
    }
    warnings
}

fn startup_send_diagnostic(error: &ClamonaccError) -> Option<String> {
    let ClamonaccError::Io { context, source } = error else {
        return None;
    };
    if context != "sending startup zPING to clamd" {
        return None;
    }
    let reason = source.to_string();
    let reason = public_reason(&reason);
    Some(format!(
        "ERROR: Can't send to clamd: {reason}\n\
ERROR: ClamClient: could not ping clamd, No error"
    ))
}
fn error_diagnostic(error: &ClamonaccError) -> String {
    if matches!(error, ClamonaccError::QueueAdmission { .. }) {
        return "ERROR: Clamonacc: can't setup event consumer queue".into();
    }
    if matches!(error, ClamonaccError::DddAdmission { .. }) {
        return "ERROR: ClamInotif: Unable to start dynamic directory determination ... \nERROR: Clamonacc: can't setup fanotify".into();
    }

    if let ClamonaccError::Config {
        option,
        value,
        reason,
    } = error
    {
        if matches!(option.as_str(), "move" | "copy")
            && reason == "action target is not a directory"
        {
            return format!("ERROR: '{value}' doesn't exist or is not a directory\nERROR: Clamonacc: can't setup client");
        }
    }
    // Discovery connect failures have a source-defined public diagnostic.
    // The typed error still carries the endpoint and original OS cause;
    // pool construction, send and reply failures keep their own phase text.
    if matches!(error, ClamonaccError::ClamdDiscoveryConnect { .. }) {
        return "ERROR: ClamClient: Could not connect to clamd, Couldn't connect to server\n\
ERROR: Clamonacc: daemon is local, but a connection could not be established"
            .into();
    }
    // Preserve the source's public setup diagnostic while retaining endpoint,
    // errno and phase in the typed error chain. Only connection refusal during
    // pool construction has this contract; health/protocol errors keep context.
    if let ClamonaccError::ClientSetup { source } = error {
        if let Some(message) = startup_send_diagnostic(source) {
            return format!("{message}\nERROR: Clamonacc: can't setup client");
        }
        if matches!(source.as_ref(), ClamonaccError::Io { source, .. }
                    if source.raw_os_error() == Some(libc::ECONNREFUSED))
        {
            return "ERROR: ClamClient: Could not connect to clamd, Couldn't connect to server\n\
ERROR: Clamonacc: can't setup client"
                .into();
        }
    }
    // Preserve C's public client-setup failure for an out-of-range shared TCP
    // setting. This validates configuration only; TCP is never used.
    if let ClamonaccError::Config { option, reason, .. } = error {
        if option == "ping" && reason.ends_with("_str would go past end of buffer") {
            return format!("WARNING: {reason}");
        }
        if option == "OnAccessIncludePath" && reason == "no include path with DDD disabled" {
            return "ERROR: ClamFanotif: please specify at least one path with OnAccessIncludePath\n\
ERROR: Clamonacc: can't setup fanotify".into();
        }
        if option == "TCPSocket" && reason == "TCP port exceeds 65535" {
            return [
                "could not setup curl with tcp port",
                "could not init curl",
                "could not setup curl with tcp port",
                "could not setup curl with tcp address and port",
            ]
            .map(|phase| {
                format!("ERROR: ClamClient: {phase}, A libcurl function was given a bad argument")
            })
            .join("\n");
        }
    }
    // A filesystem that cannot give file handles ends the dynamic sweep. Say
    // it in the user's terms, with the path and the two settings that watch
    // such a tree, rather than the internal step that failed.
    if let ClamonaccError::Io { context, source } = error {
        if context.starts_with("retaining DDD directory file handle for ")
            && matches!(source.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOSYS))
        {
            let shown = context
                .strip_prefix("retaining DDD directory file handle for ")
                .unwrap_or(context);
            return format!(
                "ERROR: ClamInotif: cannot watch {shown} directory by directory: its filesystem does not support file handles\n\
                 ERROR: ClamInotif: watch it with OnAccessMountPath, or use OnAccessDisableDDD to watch only the path itself\n\
                 ERROR: Clamonacc: can't setup fanotify"
            );
        }
    }
    if let Some(message) = startup_send_diagnostic(error) {
        return format!(
            "{message}\nERROR: Clamonacc: daemon is local, but a connection could not be established"
        );
    }
    if let ClamonaccError::Syscall { name, source, .. } = error {
        if name.starts_with("fanotify_init") {
            let reason = public_reason(&source.to_string()).to_owned();
            let mut message = format!("ERROR: Clamonacc: fanotify_init failed: {reason}");
            if source.raw_os_error() == Some(libc::EPERM) {
                message.push_str(
                    "\nERROR: Clamonacc: clamonacc must have elevated permissions ... exiting ...",
                );
            }
            return message;
        }
    }
    let message = match error {
        ClamonaccError::Io { context, source } if source.kind() == io::ErrorKind::InvalidInput => {
            context.clone()
        }
        _ => error.to_string(),
    };
    format!(
        "ERROR: Clamonacc: {}",
        message.strip_prefix("Clamonacc: ").unwrap_or(&message)
    )
}
fn startup_send_result(result: Result<(), ClamonaccError>) -> Result<(), ClamonaccError> {
    // A sent PING needs no reply, but a failed write never established contact.
    // Preserve the original OS error while identifying the discovery phase.
    result.map_err(|error| match error {
        ClamonaccError::Io { source, .. } => err("sending startup zPING to clamd", source),
        other => other,
    })
}
/// The socket address for a configured clamd path; a leading NUL names an
/// abstract socket.
fn unix_address(path: &Path) -> nix::Result<nix::sys::socket::UnixAddr> {
    use nix::sys::socket::UnixAddr;
    let bytes = path.as_os_str().as_bytes();
    if let Some(name) = bytes.strip_prefix(b"\0") {
        UnixAddr::new_abstract(name)
    } else {
        UnixAddr::new(path)
    }
}
/// The UID of the process serving clamd's Unix socket, as the kernel recorded
/// it when that process created the listening socket (`SO_PEERCRED` on a
/// connected socket). Nothing is sent to or read from clamd. Any failure means
/// the daemon's identity is unknown and the caller must not guess.
fn clamd_peer_uid(endpoint: &Endpoint) -> io::Result<u32> {
    use nix::sys::socket::{
        connect, getsockopt, socket, sockopt::PeerCredentials, AddressFamily, SockFlag, SockType,
    };
    let Endpoint::Unix(path) = endpoint;
    let address = unix_address(path)?;
    let fd = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
        None,
    )?;
    connect(fd.as_raw_fd(), &address)?;
    Ok(getsockopt(&fd, PeerCredentials)?.uid())
}
/// The startup gate: clamd's own reads would otherwise raise events that are
/// scanned in turn, so some owner must be excluded. A configured exclusion
/// satisfies it, and clamd is not contacted. Failing that, clamd's UID read
/// from its socket (`peer`) is excluded and named in one log line. With neither, startup is refused.
fn require_owner_exclusion(
    options: &mut Options,
    peer: impl FnOnce() -> io::Result<u32>,
    logger: &mut Logger,
) -> Result<(), ClamonaccError> {
    if !options.exclude_uids.is_empty()
        || !options.exclude_unames.is_empty()
        || options.exclude_root_uid
    {
        return Ok(());
    }
    // A socket made by root says nothing about who serves it: socket
    // activation hands an unprivileged daemon a root-made socket. Excluding
    // root on that evidence would leave everything root does unscanned, so
    // root is only ever excluded when it is configured.
    if let Ok(uid) = peer().and_then(non_root) {
        options.exclude_uids.push(uid);
        return logger.write(&format!(
            "Clamonacc: excluding clamd's UID {uid}, read from its socket"
        ));
    }
    Err(invalid("Clamonacc: at least one of OnAccessExcludeUID, OnAccessExcludeUname, or OnAccessExcludeRootUID must be specified ... it is recommended you exclude the clamd instance UID or uname to prevent infinite event scanning loops"))
}
fn non_root(uid: u32) -> io::Result<u32> {
    if uid == 0 {
        Err(io::Error::other(
            "a root-made socket does not identify clamd's account",
        ))
    } else {
        Ok(uid)
    }
}
/// The failure of a discovery ping whose deadline passed, worded for the
/// deadline that was configured rather than for a fixed one.
fn ping_timeout(deadline: Duration) -> ClamonaccError {
    err(
        "zPING clamd timeout",
        io::Error::new(io::ErrorKind::TimedOut, describe(deadline)),
    )
}
/// A deadline as a person reads it: whole seconds when it is a number of them,
/// milliseconds otherwise.
fn describe(deadline: Duration) -> String {
    if deadline.subsec_nanos() == 0 {
        let seconds = deadline.as_secs();
        format!(
            "{seconds} {}",
            if seconds == 1 { "second" } else { "seconds" }
        )
    } else {
        let millis = deadline.as_millis();
        format!(
            "{millis} {}",
            if millis == 1 {
                "millisecond"
            } else {
                "milliseconds"
            }
        )
    }
}
async fn ping_once(endpoint: &Endpoint, deadline: Duration) -> Result<(), ClamonaccError> {
    timeout(deadline, async {
        use nix::sys::socket::{connect, socket, AddressFamily, SockFlag, SockType};

        let Endpoint::Unix(path) = endpoint;
        let discovery_error = |source: io::Error| ClamonaccError::ClamdDiscoveryConnect {
            path: path.clone(),
            source,
        };
        let address = unix_address(path).map_err(|e| discovery_error(e.into()))?;
        let fd = socket(
            AddressFamily::Unix,
            SockType::Stream,
            SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
            None,
        )
        .map_err(|e| discovery_error(e.into()))?;
        connect(fd.as_raw_fd(), &address).map_err(|e| discovery_error(e.into()))?;
        let mut socket = std::os::unix::net::UnixStream::from(fd);
        // Linux's successful nonblocking Unix connect is already writable.
        // Match C's immediate send: waiting for reactor registration first
        // lets an accepted-then-closed peer win before the command is sent.
        // Actual send failures remain errors; pool health still requires PONG.
        let mut remaining = b"zPING\0".as_slice();
        while !remaining.is_empty() {
            match socket.write(remaining) {
                Ok(0) => {
                    return startup_send_result(Err(err(
                        "writing clamd request",
                        io::Error::from(io::ErrorKind::WriteZero),
                    )));
                }
                Ok(n) => remaining = &remaining[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return startup_send_result(Err(err("writing clamd request", e))),
            }
        }
        if remaining.is_empty() {
            return Ok(());
        }
        // Preserve partial-write progress and the outer deadline when a send
        // really needs readiness, rather than resending the command prefix.
        let mut socket =
            UnixStream::from_std(socket).map_err(|e| err("registering startup clamd socket", e))?;
        startup_send_result(
            tokio::io::AsyncWriteExt::write_all(&mut socket, remaining)
                .await
                .map_err(|e| err("writing clamd request", e)),
        )
    })
    .await
    .map_err(|_| ping_timeout(deadline))?
}
/// The socket `--version` asks, when the configuration names one that can be
/// read. This is the lookup order of a normal start, without its diagnostics: a
/// missing or unusable configuration only means there is no daemon to ask.
fn version_endpoint(
    cli: &Options,
    defaults: &ConfigDefaults,
    args: &[String],
) -> Option<(Endpoint, Duration)> {
    let read = |path: &Path, default: bool| match std::fs::read_to_string(path) {
        Ok(text) => Some(text),
        Err(e) if default && e.kind() == io::ErrorKind::NotFound => Some(String::new()),
        Err(_) => None,
    };
    let named = cli.config_path.as_deref();
    let (text, clamd_by_flag) = match named {
        None => (read(&defaults.clamonacc, true)?, None),
        Some(path) => {
            let text = read(path, false)?;
            match crate::options::config_flag_file(&text) {
                ConfigFlagFile::Clamonacc => (text, None),
                ConfigFlagFile::Clamd { .. } => (read(&defaults.clamonacc, true)?, Some(path)),
            }
        }
    };
    if unknown_config_directive(&text).is_some() {
        return None;
    }
    let conf = ClamonaccConf::parse(&text).ok()?;
    let clamd_path = match clamd_by_flag {
        Some(path) => path.to_path_buf(),
        None => conf.clamd_config(&defaults.clamd),
    };
    let (options, _) = read_clamd(conf, &clamd_path, args).ok()?;
    let endpoint = Endpoint::resolve(&options).ok()?;
    Some((endpoint, options.curl_timeout))
}

/// `--version`, as the C client's onas_print_server_version: ask clamd for its
/// version, and when that is not possible print this client's own. It needs no
/// privileges and never touches fanotify, so a missing or unreadable
/// configuration, an unreachable socket or a daemon that does not answer all
/// end in the client's own line. Whatever clamd answers is printed as it is.
async fn print_server_version(
    endpoint: Option<(Endpoint, Duration)>,
) -> Result<(), ClamonaccError> {
    let local = || println!("ClamAV {BUILD_VERSION}");
    let Some((endpoint, curl_timeout)) = endpoint else {
        local();
        return Ok(());
    };
    // onas_get_clamd_version begins with onas_check_remote's zPING.
    if ping_once(&endpoint, curl_timeout).await.is_err() {
        local();
        return Ok(());
    }
    let Endpoint::Unix(path) = &endpoint;
    get_clamd_version(path, curl_timeout).await
}

/// client.c's onas_get_clamd_version: the zVERSION exchange itself, separated
/// from onas_print_server_version's ping-check and banner above. Returns
/// Ok(()) on every path; failures print the C diagnostics and fall back to
/// the local version banner.
async fn get_clamd_version(path: &Path, curl_timeout: Duration) -> Result<(), ClamonaccError> {
    let mut socket = match UnixStream::connect(path).await {
        Ok(socket) => socket,
        Err(_) => {
            println!("ClamAV {BUILD_VERSION}");
            return Ok(());
        }
    };
    if let Err(error) = send_command(&mut socket, Command::Version).await {
        if let ClamonaccError::Io { source, .. } = error {
            let reason = source.to_string();
            complain!("ERROR: Can't send to clamd: {}", public_reason(&reason));
        }
        println!("ClamAV {BUILD_VERSION}");
        return Ok(());
    }
    let mut record = Vec::new();
    loop {
        match timeout(curl_timeout, socket.read_u8()).await {
            Ok(Ok(0)) => {
                let mut stdout = io::stdout().lock();
                stdout
                    .write_all(&record)
                    .and_then(|_| stdout.write_all(b"\n"))
                    .map_err(|e| err("printing clamd version", e))?;
                record.clear();
            }
            Ok(Ok(byte)) => {
                record.push(byte);
                if record.len() == libc::PATH_MAX as usize + 1024 {
                    complain!("ERROR: Overlong reply from clamd");
                    break;
                }
            }
            Ok(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof && record.is_empty() => {
                break
            }
            Ok(Err(_)) => {
                complain!("ERROR: Communication error, clamd received unknown command");
                break;
            }
            Err(_) => {
                complain!("ERROR: ClamCom: TIMEOUT while waiting on socket (recv)");
                break;
            }
        }
    }
    Ok(())
}

fn startup_attempts(options: &Options) -> Option<u64> {
    // client/client.h: ONAS_DEFAULT_PING_ATTEMPTS=31, INTERVAL=1.
    options
        .ping
        .as_ref()
        .map(|p| p.attempts.max(1))
        .or_else(|| options.wait.then_some(31))
}
async fn health(
    endpoint: &Endpoint,
    options: &Options,
    logger: &mut Logger,
) -> Result<bool, ClamonaccError> {
    let discovery = ping_once(endpoint, options.curl_timeout).await;
    if !options.ping_requested() && !options.wait {
        return discovery.map(|_| true);
    }
    if let Err(error) = discovery {
        if matches!(&error, ClamonaccError::Io { context, .. }
                    if context == "sending startup zPING to clamd")
        {
            // client.c reports a failed discovery send before continuing the
            // ping/wait loop. Only a connection failure prints the retry banner.
            let message = error_diagnostic(&error)
                .lines()
                .take(2)
                .collect::<Vec<_>>()
                .join("\n");
            complain!("{message}");
            logger.file(&message)?;
        } else {
            logger.write(
                "ClamClient: Initial connection failed, Couldn't connect to server. Will try again...",
            )?;
        }
    }
    if let Some(argument) = &options.ping_argument {
        crate::options::Ping::parse(argument)?;
    }
    let attempts = startup_attempts(options);
    let interval = options
        .ping
        .as_ref()
        .map_or(Duration::from_secs(1), |p| p.interval);
    let mut count = 0u64;
    loop {
        if ping_once(endpoint, options.curl_timeout).await.is_ok() {
            return Ok(true);
        }
        count = count.saturating_add(1);
        if attempts.is_some_and(|n| count >= n) {
            logger.write(if options.wait {
                "Wait timeout exceeded; Could not connect to clamd"
            } else {
                "PING timeout exceeded; No response from clamd"
            })?;
            return Ok(false);
        }
        if !options.wait {
            logger.write(&format!(
                "PINGing again in {} {}",
                interval.as_secs(),
                if interval.as_secs() == 1 {
                    "second"
                } else {
                    "seconds"
                }
            ))?;
        }
        // An interval supplied by the user may exceed Instant's range; sleep
        // in bounded slices so it remains interruptible by the outer select.
        let mut remaining = interval;
        while !remaining.is_zero() {
            let slice = remaining.min(Duration::from_secs(86400));
            tokio::time::sleep(slice).await;
            remaining -= slice;
        }
        if interval.is_zero() {
            tokio::task::yield_now().await;
        }
    }
}
struct Signals {
    term: Signal,
    int: Signal,
    usr2: Signal,
    fatal: crate::fanotify::signals::ExternalFatal,
}
impl Signals {
    fn new() -> io::Result<Self> {
        Ok(Self {
            term: signal(SignalKind::terminate())?,
            int: signal(SignalKind::interrupt())?,
            usr2: signal(SignalKind::user_defined2())?,
            fatal: crate::fanotify::signals::ExternalFatal::new()?,
        })
    }
    async fn next(&mut self) -> Result<(), ClamonaccError> {
        let fatal = tokio::select! {
            _ = self.term.recv() => false,
            _ = self.int.recv() => false,
            _ = self.usr2.recv() => false,
            result = self.fatal.recv() => {
                result.map_err(|e| err("reading external fatal signal", e))?;
                true
            },
        };
        if fatal {
            complain!("ERROR: Clamonacc: clamonacc has experienced a fatal error, if you continue to see this error, please run clamonacc with --verbose and report the issue and crash report to the developers");
        }
        Ok(())
    }
}
/// Where clamonacc looks for its two files when `-c` does not name one.
#[derive(Clone, Debug)]
pub struct ConfigDefaults {
    /// clamonacc's own file.
    pub clamonacc: PathBuf,
    /// clamd's file, unless clamonacc.conf names another with `ClamdConfig`.
    pub clamd: PathBuf,
}

/// The build's configuration directory: the one CMake installs the samples in.
pub fn compiled_config_defaults() -> ConfigDefaults {
    ConfigDefaults {
        clamonacc: DEFAULT_CONFIG.into(),
        clamd: DEFAULT_CLAMD_CONFIG.into(),
    }
}

/// Step 2 of the lookup order: the files clamonacc reads.
struct ConfigTexts<'a> {
    /// clamonacc.conf: the file `-c` names, else the default.
    clamonacc_path: &'a Path,
    clamonacc_text: String,
    /// The file `-c` named, with the line and name of its first socket
    /// statement, when that file is clamd's own.
    clamd_by_flag: Option<(&'a Path, usize, &'static str)>,
}

/// clamonacc.conf as it is read: the text of `path`, or an empty text when
/// `path` is the default and does not exist, which is the normal upgrade path.
/// `Err` is the exit status, after the public diagnostic is printed.
fn read_clamonacc_conf(path: &Path, default: bool) -> Result<String, i32> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(e) if default && e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(_) => {
            complain!(
                "ERROR: Clamonacc: can't parse clamonacc configuration file {}",
                path.display()
            );
            Err(2)
        }
    }
}

/// An explicit path that cannot be read is a mistake. A file `-c` names that
/// states clamd's socket is clamd's own file: the way every clamonacc before
/// the split was pointed at configuration. It is read as clamd.conf, so that
/// invocation keeps working, and clamonacc's own file is the default.
fn read_config_files<'a>(
    named: Option<&'a Path>,
    defaults: &'a ConfigDefaults,
) -> Result<ConfigTexts<'a>, i32> {
    let Some(named) = named else {
        return Ok(ConfigTexts {
            clamonacc_path: &defaults.clamonacc,
            clamonacc_text: read_clamonacc_conf(&defaults.clamonacc, true)?,
            clamd_by_flag: None,
        });
    };
    let text = read_clamonacc_conf(named, false)?;
    match crate::options::config_flag_file(&text) {
        ConfigFlagFile::Clamonacc => Ok(ConfigTexts {
            clamonacc_path: named,
            clamonacc_text: text,
            clamd_by_flag: None,
        }),
        ConfigFlagFile::Clamd { line, name } => {
            // Refused there before the split, and in every ClamAV config file.
            if crate::options::example_line(&text).is_some() {
                complain!(
                    "ERROR: Clamonacc: can't parse clamd configuration file {}",
                    named.display()
                );
                return Err(2);
            }
            Ok(ConfigTexts {
                clamonacc_path: &defaults.clamonacc,
                clamonacc_text: read_clamonacc_conf(&defaults.clamonacc, true)?,
                clamd_by_flag: Some((named, line, name)),
            })
        }
    }
}

/// The warning for a `-c` that names clamd's own file.
fn flag_warning(clamd: &Path, line: usize, name: &str, clamonacc: &Path) -> String {
    format!(
        "WARNING: --config-file names clamd's configuration file {}, which states {name} at line {line}. Naming clamd.conf there is deprecated: the file is read as clamd.conf, and clamonacc's own file is {}",
        clamd.display(),
        clamonacc.display()
    )
}

/// Steps 4 and 5 of the lookup order: read the clamd.conf clamonacc.conf names,
/// then build the options with the command line applied. The error names the
/// file the refused line is in.
fn read_clamd(
    conf: ClamonaccConf<'_>,
    clamd_path: &Path,
    args: &[String],
) -> Result<(Options, Fallback), (ConfigFile, ClamonaccError)> {
    let clamd_text = std::fs::read_to_string(clamd_path).map_err(|source| {
        (
            ConfigFile::Clamd,
            err(
                format!("reading clamd config {}", clamd_path.display()),
                source,
            ),
        )
    })?;
    conf.with_clamd(&clamd_text, args)
        .map_err(|e| (config_file(&e), e))
}

/// A refused configuration line: optparser's argument-format diagnostic when
/// the value is what failed, the line of an `OnAccess*` name clamonacc does
/// not know when that line is in clamd.conf, then the file the line is in.
fn configuration_failure(
    file: ConfigFile,
    error: &ClamonaccError,
    clamonacc: &Path,
    clamd: Option<&Path>,
) -> i32 {
    if let Some((option, reason)) = config_option(error) {
        if reason == crate::options::CONFIG_ARGUMENT_FORMAT {
            complain!("ERROR: {reason} for option {option}");
        } else if reason == crate::options::ZERO_CURL_TIMEOUT {
            // This refusal is this client's own, so it says what the setting
            // is, in the line that names it.
            complain!("ERROR: {option} {reason}");
        }
    }
    let (kind, path) = match file {
        ConfigFile::Clamonacc => ("clamonacc", clamonacc),
        ConfigFile::Clamd => ("clamd", clamd.unwrap_or(clamonacc)),
    };
    if file == ConfigFile::Clamd {
        if let ClamonaccError::ConfigLine { line, source, .. } = error {
            if let Some((option, reason)) = config_option(source) {
                if reason == crate::options::UNKNOWN_ONACCESS {
                    complain!(
                        "ERROR: Parse error at {}:{line}: Unknown option {option}",
                        path.display()
                    );
                }
            }
        }
    }
    complain!(
        "ERROR: Clamonacc: can't parse {kind} configuration file {}",
        path.display()
    );
    2
}

/// Injected entrypoint used by subprocess tests. Production always supplies
/// LinuxFanotify, the live handle adapter and the compiled defaults; no
/// environment bypass is accepted.
pub async fn run<F: Fanotify + 'static, R: HandleResolver + 'static>(
    defaults: ConfigDefaults,
    args: Vec<String>,
    fan: Arc<F>,
    resolver: Arc<R>,
    mounts: Vec<Mount>,
) -> i32 {
    let args = match normalize(args) {
        Ok(v) => v,
        Err(e) => {
            complain!("{}", usage_diagnostic(&e));
            return 2;
        }
    };
    // 1. The command line, as ever. `--log` opens the log before any file is
    // read, and its failure is exit status 3.
    let cli = match Options::parse("", &args) {
        Ok(v) => v,
        Err(e) => {
            complain!("{}", usage_diagnostic(&e));
            return 2;
        }
    };
    let mut signals = match Signals::new() {
        Ok(s) => s,
        Err(e) => {
            complain!("ERROR: Clamonacc: installing signals: {e}");
            return 2;
        }
    };
    let mut logger = match Logger::open(cli.log.as_deref()).and_then(|mut logger| {
        if cli.log.is_some() {
            logger.write("--------------------------------------")?;
        }
        Ok(logger)
    }) {
        Ok(logger) => logger,
        Err(error) => return logger_failure(&error, cli.log.as_deref()),
    };
    // `--version` needs no privileges and no readable configuration: it asks
    // clamd when the configuration names a reachable socket and otherwise
    // prints the client's own line. `--help` still wins when both are given.
    if cli.version && !cli.help {
        let endpoint = version_endpoint(&cli, &defaults, &args);
        return match print_server_version(endpoint).await {
            Ok(()) => 0,
            Err(e) => {
                let message = error_diagnostic(&e);
                complain!("{message}");
                let _ = logger.file(&message);
                2
            }
        };
    }
    // 2. clamonacc.conf: the file `-c` names, else the default. A file `-c`
    // names that turns out to be clamd's is read as clamd.conf, and the
    // default stands in for clamonacc's own file.
    let ConfigTexts {
        clamonacc_path,
        clamonacc_text,
        clamd_by_flag,
    } = match read_config_files(cli.config_path.as_deref(), &defaults) {
        Ok(files) => files,
        Err(code) => return code,
    };
    // 3. clamonacc.conf is strict: a directive clamd owns is refused with a
    // hint, because accepting it would look authoritative and be ignored.
    if let Some((line, name)) = unknown_config_directive(&clamonacc_text) {
        complain!(
            "ERROR: Parse error at {}:{line}: Unknown option {name}",
            clamonacc_path.display()
        );
        if clamd_setting(name) {
            complain!(
                "ERROR: Clamonacc: {name} is a clamd.conf setting; name clamd's file with ClamdConfig instead"
            );
        }
        complain!(
            "ERROR: Clamonacc: can't parse clamonacc configuration file {}",
            clamonacc_path.display()
        );
        return 2;
    }
    // 3. clamonacc.conf, parsed strictly. ClamdConfig is read here, so that
    // 4. clamd.conf can be read: the file it names, else the default. A file
    // that cannot be read is fatal.
    let conf = match ClamonaccConf::parse(&clamonacc_text) {
        Ok(conf) => conf,
        Err(error) => {
            return configuration_failure(ConfigFile::Clamonacc, &error, clamonacc_path, None)
        }
    };
    // The command line names clamd's file before any ClamdConfig line does.
    let clamd_path = match clamd_by_flag {
        Some((path, ..)) => path.to_path_buf(),
        None => conf.clamd_config(&defaults.clamd),
    };
    // 5. Build the options from both files, then 6. apply the command line.
    let (mut options, fallback) = match read_clamd(conf, &clamd_path, &args) {
        Ok(read) => read,
        Err((file, error)) => {
            return configuration_failure(file, &error, clamonacc_path, Some(&clamd_path))
        }
    };
    options.config_path = Some(clamonacc_path.to_path_buf());
    // 7. clamonacc.conf's LogFile opens the log once `--log` has not.
    if cli.log.is_none() {
        if let Some(path) = options.log.clone() {
            logger = match Logger::open(Some(&path)) {
                Ok(logger) => logger,
                Err(error) => return logger_failure(&error, Some(&path)),
            };
        }
    }
    // Warnings go to stderr and, now that a log may be open, to the log file.
    // None is gated by --verbose.
    if let Some((path, line, name)) = clamd_by_flag {
        let warning = flag_warning(path, line, name, clamonacc_path);
        complain!("{warning}");
        let _ = logger.file(&warning);
    }
    for warning in config_warnings(&fallback, clamonacc_path, &clamd_path) {
        complain!("{warning}");
        let _ = logger.file(&warning);
    }
    {
        if options.exclude_uids.contains(&0) {
            options.exclude_uids.clear();
        }
        if options.help {
            print!(
                "{}",
                HELP.replace("{version}", BUILD_VERSION)
                    .replace("{config}", DEFAULT_CONFIG)
            );
            return 0;
        }
        let mut ping_timed_out = false;
        let result = async {
            let endpoint = Endpoint::resolve(&options)?;
            // C reports fanotify init failure before daemon I/O, including
            // ping/wait. Both fanotify groups retain that startup order.
            let groups = FanotifyGroups {
                content: Arc::new(fan.init(crate::fanotify::GroupKind::Content)?),
                directory: Arc::new(fan.init(crate::fanotify::GroupKind::Directory)?),
            };
            tokio::select! {
                result = health(&endpoint, &options, &mut logger) => if !result? { ping_timed_out = true; return Ok(()); },
                stop = signals.next() => { stop?; return Ok(()); },
            }
            if options.ping_requested() && !options.wait {
                logger.write("PONG")?;
                return Ok(());
            }
            // A successful wait returns to normal startup's remote discovery
            // before the local-daemon exclusion gate (client.c/main).
            if options.wait {
                ping_once(&endpoint, options.curl_timeout).await?;
            }
            require_owner_exclusion(&mut options, || clamd_peer_uid(&endpoint), &mut logger)?;
            if !options.foreground {
                return Err(invalid(
                    "this Rust release requires --foreground; run clamonacc under a service manager (daemon fork is unsupported)",
                ));
            }
            crate::kernel::check_floor()?;
            generation(
                options,
                endpoint,
                GenerationResources {
                    fan: fan.clone(),
                    groups,
                    resolver: resolver.clone(),
                    mounts: mounts.clone(),
                },
                &mut signals,
                &mut logger,
            )
            .await
        }.await;
        match result {
            Ok(()) => {
                if ping_timed_out {
                    21
                } else {
                    0
                }
            }
            Err(e) => {
                let message = error_diagnostic(&e);
                complain!("{message}");
                let _ = logger.file(&message);
                2
            }
        }
    }
}
/// Resolve and open the directory a catch-up event names, or record why one
/// directory could not be. A directory that cannot be resolved or opened is
/// recorded and skipped: the mark still covers what is written into it later,
/// and one directory must not stop the scanner. Anything that is not one
/// directory's loss, such as a malformed record or a missing capability, is
/// returned and ends the catch-up runner.
fn open_catch_up(
    event: &DecodedEvent,
    table: &crate::fanotify::resolve::MountTable<'_>,
    patterns: &ExcludePatterns,
    tmpdir: Option<&Path>,
    skipped: &mut Vec<CatchUpSkip>,
) -> Result<Option<crate::fanotify::Event>, ClamonaccError> {
    use crate::fanotify::decoder::Info;
    use crate::fanotify::resolve::{resolve_dfid, ResolvedPath};
    for info in &event.info {
        let Info::Fid { kind, fid } = info else {
            continue;
        };
        if !matches!(kind, 2 | 10 | 12) {
            continue;
        }
        let resolved = match resolve_dfid(*kind, fid, table) {
            Ok(resolved) => resolved,
            Err(error) => match &error {
                ClamonaccError::FidResolution {
                    operation, source, ..
                } => {
                    let mut what = b" of new directory '".to_vec();
                    what.extend_from_slice(
                        fid.name
                            .as_deref()
                            .map_or(b"(unnamed)".as_slice(), |name| name.as_bytes()),
                    );
                    what.push(b'\'');
                    if let Some(skip) = CatchUpSkip::new(&what, &format!("{operation}: "), source) {
                        skipped.push(skip);
                        continue;
                    }
                    return Err(error);
                }
                _ => return Err(error),
            },
        };
        let ResolvedPath::Found(path) = resolved else {
            continue;
        };
        if patterns.is_excluded(&path) || tmpdir.is_some_and(|p| path.starts_with(p)) {
            return Ok(None);
        }
        // O_PATH first, so a regular file renamed into the tree can be
        // admitted: it is scanned when it arrives. An O_PATH descriptor names the file for the scan path
        // (which stats and reopens through /proc/self/fd) without opening it.
        // O_PATH ignores the access mode; the O_RDONLY here only satisfies
        // OpenOptions, which refuses to open with no access mode at all.
        let probe = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_PATH | libc::O_CLOEXEC)
            .open(&path);
        let fd: OwnedFd = match probe {
            Ok(probe) => match crate::fanotify::file_kind_of(&probe) {
                Ok(kind) if kind.is_directory => match OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
                    .open(&path)
                {
                    Ok(f) => f.into(),
                    Err(e) => {
                        if let Some(skip) = CatchUpSkip::of(path.as_os_str().as_bytes(), "", &e) {
                            skipped.push(skip);
                            continue;
                        }
                        return Err(err(format!("opening extra scan directory {path:?}"), e));
                    }
                },
                Ok(_) => {
                    // Not a directory. A renamed-in regular file is scanned
                    // now (the C client did so only with
                    // OnAccessExtraScanning). Every other type is skipped (a symlink cannot be opened O_NOFOLLOW; a
                    // fifo or device must not be read here).
                    if std::fs::symlink_metadata(&path)
                        .map(|m| m.is_file())
                        .unwrap_or(false)
                    {
                        let mut metadata = event.clone();
                        metadata.fd = probe.as_raw_fd();
                        return Ok(Some(crate::fanotify::Event {
                            metadata,
                            fd: Some(probe.into()),
                        }));
                    }
                    let e = io::Error::from_raw_os_error(libc::ENOTDIR);
                    if let Some(skip) = CatchUpSkip::of(path.as_os_str().as_bytes(), "", &e) {
                        skipped.push(skip);
                    }
                    continue;
                }
                Err(e) => return Err(e),
            },
            Err(e) => {
                if let Some(skip) = CatchUpSkip::of(path.as_os_str().as_bytes(), "", &e) {
                    skipped.push(skip);
                    continue;
                }
                return Err(err(format!("opening extra scan directory {path:?}"), e));
            }
        };
        let mut metadata = event.clone();
        metadata.fd = fd.as_raw_fd();
        return Ok(Some(crate::fanotify::Event {
            metadata,
            fd: Some(fd),
        }));
    }
    Ok(None)
}

struct FanotifyGroups<G> {
    content: Arc<G>,
    directory: Arc<G>,
}
struct GenerationResources<F: Fanotify, R: HandleResolver> {
    fan: Arc<F>,
    groups: FanotifyGroups<F::Group>,
    resolver: Arc<R>,
    mounts: Vec<Mount>,
}
/// fanotif.c's line for OnAccessMaxFileSize. The option parser turns a
/// configured 0 into the maximum, so the second arm is the line for a zero
/// that only a caller building `Options` directly can produce.
fn size_limit_line(options: &Options) -> String {
    match options.max_file_size {
        0 => "ClamFanotif: file size limit disabled".to_owned(),
        limit => format!("ClamFanotif: max file size limited to {limit} bytes"),
    }
}
async fn generation<F: Fanotify + 'static, R: HandleResolver + 'static>(
    mut options: Options,
    endpoint: Endpoint,
    resources: GenerationResources<F, R>,
    signals: &mut Signals,
    logger: &mut Logger,
) -> Result<(), ClamonaccError> {
    let GenerationResources {
        fan,
        groups,
        resolver,
        mounts,
    } = resources;
    setup_actions(&mut options, logger)?;
    use crate::fanotify::resolve::MountTable;
    // Recursive admission belongs to DDD. Nonrecursive marks may name files
    // and the kernel, rather than a preceding stat, determines their validity.
    // Preserve the physical-path guard against following symlinks.
    // Mount subscriptions take precedence over OnAccessDisableDDD, as in C.
    let mount_mode = !options.mount_paths.is_empty();
    let nonrecursive = !mount_mode && options.disable_ddd;
    let recursive = !mount_mode && !options.disable_ddd;
    let configured_roots = if mount_mode {
        options.mount_paths.clone()
    } else {
        options.include_paths.clone()
    };
    for path in &configured_roots {
        if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(invalid(format!(
                "watch root {path:?} must be a physical directory"
            )));
        }
    }
    if options.max_threads == 0 {
        return Err(invalid("OnAccessMaxThreads must be positive"));
    }
    if options.max_threads > u32::MAX as usize
        || options.max_threads > tokio::sync::Semaphore::MAX_PERMITS
    {
        return Err(invalid(
            "OnAccessMaxThreads exceeds the supported queue bound",
        ));
    }
    // Before the first connection: a limit too low even for those is named.
    let (descriptors, _) =
        nix::sys::resource::getrlimit(nix::sys::resource::Resource::RLIMIT_NOFILE)
            .map_err(|e| err("reading the descriptor limit", e.into()))?;
    // rlim_t is 32 bits wide on some targets.
    #[allow(clippy::useless_conversion)]
    let descriptors = u64::from(descriptors);
    let mount_anchors = if mounts.is_empty() {
        let mountinfo =
            std::fs::read("/proc/self/mountinfo").map_err(|e| err("reading mountinfo", e))?;
        crate::queue::mounts_kept(
            descriptors,
            crate::fanotify::live_handles::mounts_listed(&mountinfo),
        )
    } else {
        mounts.len()
    };
    resolver.bound_mounts(mount_anchors);
    // Read once, as it may be a pipe. A list that cannot be read is dealt with
    // where its directories are added, below.
    let mut watch_list = options
        .watch_list
        .as_ref()
        .filter(|_| recursive)
        .map(std::fs::read);
    // One line is one root.
    let listed = match &watch_list {
        Some(Ok(list)) => list.split(|b| *b == b'\n').count(),
        _ => 0,
    };
    let reserve = crate::queue::reserve(
        options.max_threads,
        configured_roots.len() + listed + mount_anchors,
    );
    let enough = reserve.saturating_add(2 * crate::queue::LEAST);
    if descriptors < enough {
        let warning = format!(
            "WARNING: Clamonacc: the limit of {descriptors} open files is too low for OnAccessMaxThreads {} and the mounts and directories to watch: under load files can go unscanned and the scanner can stop. Raise it to at least {}",
            options.max_threads,
            // An eighth of the limit is kept for mounts to come, and grows with it.
            enough.saturating_mul(8).div_ceil(7)
        );
        complain!("{warning}");
        let _ = logger.file(&warning);
    }
    // Source main establishes its client before fanotify path setup/DDD.
    // setup_client and check_client_connection each repeat the standalone
    // discovery probe. Preallocate the pool's sockets now, and start scan sessions only
    // when a lease or the periodic health task needs one.
    let pool = tokio::select! {
        result = async {
            ping_once(&endpoint, options.curl_timeout)
                .await
                .map_err(|error| match error {
                ClamonaccError::ClamdDiscoveryConnect { path, source } =>
                    err(format!("connecting clamd {path:?} during client setup"), source),
                other => other,
            })?;
            // C main treats a failed post-setup check as CL_BREAK, including
            // a failed PING send. Report it before admitting pool or watches;
            // the same send failure during setup above remains fatal.
            if let Err(error) = ping_once(&endpoint, options.curl_timeout).await {
                let message = match &error {
                    ClamonaccError::ClamdDiscoveryConnect { .. } =>
                        "ERROR: ClamClient: Could not connect to clamd, Couldn't connect to server".to_owned(),
                    _ => match startup_send_diagnostic(&error) {
                        Some(message) => message,
                        None => return Err(error),
                    },
                };
                complain!("{message}");
                logger.file(&message)?;
                return Ok(None);
            }
            ClamdPool::preconnect(endpoint, options.max_threads, options.clone()).await.map(Some)
        } => result.map_err(|source| ClamonaccError::ClientSetup { source: Box::new(source) })?,
        stop = signals.next() => { stop?; return Ok(()); },
    };
    let Some(pool) = pool else {
        return Ok(());
    };
    // Admit the event consumer before directory work, as source main does.
    // Neither a watch message nor a mark may precede a failed queue reservation.
    let room = crate::queue::capacity(descriptors, reserve);
    let (sender, queue) = match crate::queue::try_new(room, room, options.max_threads) {
        Ok(queue) => queue,
        Err(source) => {
            pool.shutdown().await;
            return Err(ClamonaccError::QueueAdmission {
                source: Box::new(source),
            });
        }
    };
    if options.verbose {
        logger.write("Clamonacc: daemon is local")?;
    }
    if mount_mode && options.prevention {
        return Err(invalid(
            "OnAccessMountPath and OnAccessPrevention cannot be combined",
        ));
    }
    // fanotif.c's setup lines. Its "feature not available when watching
    // mounts" never applies: that combination was refused above. With DDD the
    // file size line precedes the watch lines, as there; without it, it
    // follows the marks, below.
    if options.verbose {
        logger.write(if options.prevention {
            "ClamFanotif: kernel-level blocking feature enabled ... preventing malicious files access attempts"
        } else {
            "ClamFanotif: kernel-level blocking feature disabled ..."
        })?;
        if recursive {
            logger.write(&size_limit_line(&options))?;
        }
    }
    if configured_roots.is_empty() && nonrecursive {
        pool.shutdown().await;
        return Err(usage(
            "OnAccessIncludePath",
            "",
            "no include path with DDD disabled",
        ));
    }
    let mut roots = Vec::new();
    let mut watch_messages = Vec::new();
    // As in the C client, refuse the default scratch directory itself
    // but let users explicitly watch a directory of their own under /tmp.
    // An explicitly configured TemporaryDirectory is reserved in full.
    let default_scratch = (!mount_mode && options.temporary_directory.is_none()).then(|| {
        let scratch = std::env::temp_dir();
        if scratch.as_os_str().is_empty() {
            return PathBuf::from("/tmp");
        }
        scratch.canonicalize().unwrap_or(scratch)
    });
    let mut admit = |path: PathBuf, roots: &mut Vec<PathBuf>, logger: &mut Logger| {
        if default_scratch.as_ref() == Some(&path)
            || (!mount_mode
                && options
                    .temporary_directory
                    .as_ref()
                    .is_some_and(|tmp| path.starts_with(tmp)))
        {
            let message = format!(
                "ERROR: ClamFanotif: Not watching path '{}'\n\
                 ERROR: ClamFanotif: ClamOnAcc should not watch the directory clamd is using for temp files\n\
                 ERROR: ClamFanotif: Consider setting TemporaryDirectory in clamd.conf to a different directory.",
                path.display()
            );
            complain!("{message}");
            return logger.file(&message);
        }
        if recursive {
            watch_messages.push(format!(
                "ClamInotif: watching '{}' (and all sub-directories)",
                path.display()
            ));
        }
        roots.push(path);
        Ok(())
    };
    for path in configured_roots {
        if recursive && path == Path::new("/") {
            let message = "ERROR: ClamInotif: Not watching path '/' while DDD is enabled\nERROR: ClamInotif: Please use the OnAccessMountPath option to watch '/'";
            complain!("{message}");
            logger.file(message)?;
            continue;
        }
        if recursive {
            let metadata = std::fs::symlink_metadata(&path)
                .map_err(|e| err(format!("watch root {path:?}"), e))?;
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                return Err(invalid(format!(
                    "watch root {path:?} must be a physical directory"
                )));
            }
        }
        // A failed nonrecursive canonicalize must still reach fanotify_mark;
        // real ENOENT is loud, while injected successful marks remain valid.
        let path = match std::fs::canonicalize(&path) {
            Ok(path) => path,
            Err(_) if !recursive => path,
            Err(e) => return Err(err(format!("watch root {path:?}"), e)),
        };
        admit(path, &mut roots, logger)?;
    }
    let mut exclude_roots = Vec::new();
    let mut ddd_admission_failed = false;
    if recursive {
        for (path, includes) in [
            (options.watch_list.clone(), true),
            (options.exclude_list.clone(), false),
        ] {
            if !includes {
                // inotif.c removes regex matches before opening exclude-list.
                // hash.c cannot detach a standalone root whose parent was not
                // admitted. Its producer reports failure and stops admission;
                // the content loop stays alive, with no partial watch set.
                let patterns = ExcludePatterns::compile(&options.exclude_paths)?;
                if let Some(path) = roots.iter().find(|path| {
                    patterns.is_excluded(path)
                        && !path
                            .parent()
                            .is_some_and(|parent| roots.iter().any(|root| parent.starts_with(root)))
                }) {
                    let message = format!("ERROR: ClamInotif: can't exclude '{}'", path.display());
                    complain!("{message}");
                    logger.file(&message)?;
                    ddd_admission_failed = true;
                    break;
                }
            }
            if let Some(path) = path {
                let read = match watch_list.take().filter(|_| includes) {
                    Some(read) => read,
                    None => std::fs::read(&path),
                };
                let bytes = match read {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        let reason = error.to_string();
                        let reason = public_reason(&reason);
                        let kind = if includes { "include" } else { "exclude" };
                        let message = format!(
                            "ERROR: ClamMisc: could not open path list file `{}', {reason}\nERROR: ClamInotif: could not parse {kind} list (Invalid argument passed to function)",
                            path.display()
                        );
                        complain!("{message}");
                        logger.file(&message)?;
                        ddd_admission_failed = true;
                        break;
                    }
                };
                let kind = if includes { "include" } else { "exclude" };
                let verbose = options.verbose;
                let reporting = crate::excludes::list::ReportingStat {
                    kind,
                    verbose,
                    logger: logger.clone(),
                };
                let paths = crate::excludes::list::parse_opt_list_with(&bytes, &reporting);
                if includes {
                    for path in paths {
                        // Lists use stat to select directories, which follows
                        // symlinks. Apply the same physical-root guard used for
                        // configured includes before canonicalize hides them.
                        let metadata = std::fs::symlink_metadata(&path)
                            .map_err(|e| err(format!("watch root {path:?}"), e))?;
                        if !metadata.is_dir() || metadata.file_type().is_symlink() {
                            return Err(invalid(format!(
                                "watch root {path:?} must be a physical directory"
                            )));
                        }
                        let path = std::fs::canonicalize(&path)
                            .map_err(|e| err(format!("watch root {path:?}"), e))?;
                        admit(path, &mut roots, logger)?;
                    }
                } else {
                    exclude_roots.extend(paths);
                }
            }
        }
        if ddd_admission_failed {
            // C's DDD producer returns here; its content consumer remains
            // alive. Do not admit partially configured roots to the actor.
            roots.clear();
            exclude_roots.clear();
        }
    }
    // Prune the default scratch subtree when walking a parent. Do this
    // after watch-list admission and before workers copy the options.
    if let Some(scratch) = default_scratch {
        if roots.iter().any(|root| scratch.starts_with(root)) {
            options.temporary_directory = Some(scratch);
        }
    }
    // Share literal list exclusions with the worker's existing byte-regex
    // policy. Hex escapes preserve arbitrary pathname bytes and regex syntax;
    // the component boundary prevents /cache from excluding /cache2.
    for path in &mut exclude_roots {
        *path = std::fs::canonicalize(&*path)
            .map_err(|e| err(format!("exclude-list directory {path:?}"), e))?;
        use std::os::unix::ffi::OsStrExt;
        let pattern = if path == Path::new("/") {
            "^/".to_owned()
        } else {
            let bytes = path
                .as_os_str()
                .as_bytes()
                .iter()
                .map(|byte| format!("\\x{byte:02x}"))
                .collect::<String>();
            format!("^{bytes}(?:/|$)")
        };
        options.exclude_paths.push(pattern);
    }
    let patterns = ExcludePatterns::compile(&options.exclude_paths)?;
    // Read the kernel's watch budget. Do not silently fall
    // back to an arbitrary tree size if the host does not expose that budget.
    let budget = std::fs::read_to_string("/proc/sys/fs/inotify/max_user_watches")
        .map_err(|e| err("reading DDD capacity budget", e))?
        .trim()
        .parse::<usize>()
        .map_err(|_| invalid("invalid DDD capacity budget"))?;
    // Both kernel groups are initialized exactly once, in `run`, before the
    // version early return: a second `fan.init` per kind must never happen.
    let FanotifyGroups {
        content: group,
        directory: directory_group,
    } = groups;
    let mounts = if mounts.is_empty() {
        resolver.register_roots(
            &roots
                .iter()
                .filter(|root| root.exists())
                .cloned()
                .collect::<Vec<_>>(),
        )?
    } else {
        mounts
    };
    let admitted = DddTask::try_new(
        fan.clone(),
        group.clone(),
        directory_group.clone(),
        resolver.clone(),
        DddConfig {
            capacity: budget,
            excludes: patterns,
            tmpdir: options.temporary_directory.clone(),
            exclude_roots,
            disabled: nonrecursive || ddd_admission_failed,
            mount_mode,
            prevention: options.prevention,
            mounts: mounts.clone(),
            // A directory the tree cannot mark or list is reported through
            // the logger, as a file the catch-up cannot scan is.
            output: Some(Arc::new(logger.clone())),
            verbose: options.verbose,
        },
    );
    let (ddd, runner) = match admitted {
        Ok(tasks) => tasks,
        Err(source) => {
            pool.shutdown().await;
            return Err(ClamonaccError::DddAdmission {
                source: Box::new(source),
            });
        }
    };
    // A failed DDD admission has not begun watching any configured root.
    for message in watch_messages {
        logger.write(&message)?;
    }
    let ddd = Arc::new(ddd);
    let mut runner = tokio::spawn(runner.run());
    let mut runner_consumed = false;
    // Answers what the marks already placed hold when a stop comes before the
    // event loop runs. It scans nothing.
    let settling = ScanWorker::new(pool.clone(), fan.clone(), group.clone(), options.clone())
        .with_output(logger.clone())
        .with_watch_roots(roots.clone());
    let settle =
        || crate::eventloop::answer_pending(&*fan, &*group, &settling, options.deny_on_error, None);
    let mut swept = false;
    let result = async {
        if options.include_paths.is_empty() && options.watch_list.is_none() && recursive {
            let message =
                "ERROR: ClamInotif: Please specify at least one path with OnAccessIncludePath";
            complain!("{message}");
            logger.file(message)?;
        }
        // Marking a large tree can take minutes, and a stop must not wait for it.
        tokio::select! {
            result = ddd.initial_sweep(&roots) => result?,
            stop = signals.next() => {
                settle();
                return stop;
            }
        }
        if options.verbose && mount_mode {
            for root in &roots {
                logger.write(&format!(
                    "ClamFanotif: recursively watching the mount point '{}'",
                    root.display()
                ))?;
            }
        }
        if nonrecursive {
            for root in &roots {
                fan.mark(
                    &group,
                    libc::FAN_MARK_ADD,
                    crate::fanotify::GroupKind::Content.mark_mask(options.prevention),
                    root,
                )?;
                if options.verbose {
                    logger.write(&format!(
                        "ClamFanotif: watching directory '{}' (non-recursively)",
                        root.display()
                    ))?;
                }
            }
        }
        if options.verbose {
            if !recursive {
                logger.write(&size_limit_line(&options))?;
            }
            logger.write("Clamonacc: beginning event loops")?;
            logger.write(&format!(
                "ClamFanotif: starting fanotify event loop with process id ({}) ... ",
                std::process::id()
            ))?;
        }
        let mut owner = OwnerFilter::production();
        owner.excluded_uids = options.exclude_uids.clone();
        owner.excluded_names = options.exclude_unames.iter().map(Into::into).collect();
        owner.exclude_root = options.exclude_root_uid;
        let (stop, shutdown) = watch::channel(false);
        let (extra_sender, mut extra_receiver) = tokio::sync::mpsc::channel::<CatchUp>(128);
        // The exclude set was validated at startup; compile it once here instead of per admitted directory event.
        let extra_patterns = std::sync::Arc::new(ExcludePatterns::compile(&options.exclude_paths)?);
        let extra_queue = sender.clone();
        let extra_resolver = resolver.clone();
        // Share the startup table, roots and options. resolve_dfid consults
        // the live resolver for mounts discovered while marking directories.
        let extra_roots = std::sync::Arc::new(roots.clone());
        let extra_mounts = std::sync::Arc::new(mounts.clone());
        let extra_options = std::sync::Arc::new(options.clone());
        let extra_output: Arc<dyn crate::worker::ScanOutput> = Arc::new(logger.clone());
        let mut extra_shutdown = shutdown.clone();
        let extra_verbose = options.verbose;
        let extra = async move {
            loop {
                let job = tokio::select! {
                    biased;
                    _ = extra_shutdown.changed() => return Ok::<(), ClamonaccError>(()),
                    job = extra_receiver.recv() => match job {
                        Some(job) => job,
                        None => return Ok(()),
                    }
                };
                // The walk lists the directory only once the watch tree has
                // been updated for it. Until the directory's mark is in place
                // what is created in it raises no event, so a listing taken
                // before then could miss it for good.
                if let Some(marked) = job.marked {
                    tokio::select! {
                        biased;
                        _ = extra_shutdown.changed() => return Ok(()),
                        _ = marked => {}
                    }
                }
                let event = job.event;
                // Handle resolution and directory opens may block. Keep them off
                // Tokio's executor, then use normal-lane backpressure for admission.
                let resolver = extra_resolver.clone();
                let roots = extra_roots.clone();
                let mounts = extra_mounts.clone();
                let opts = extra_options.clone();
                let patterns = extra_patterns.clone();
                let (found, skipped) = tokio::task::spawn_blocking(move || {
                    // MountTable owns its vectors by value; clone once inside
                    // the blocking closure, off the async path.
                    let table = MountTable {
                        resolver: &*resolver,
                        mounts: (*mounts).clone(),
                        watch_roots: (*roots).clone(),
                    };
                    let mut skipped = Vec::new();
                    let found = open_catch_up(
                        &event,
                        &table,
                        &patterns,
                        opts.temporary_directory.as_deref(),
                        &mut skipped,
                    )?;
                    Ok::<_, ClamonaccError>((found, skipped))
                })
                .await
                .map_err(|e| err("extra directory task join", io::Error::other(e)))??;
                for skip in skipped {
                    skip.report(&*extra_output, extra_verbose);
                }
                if let Some(event) = found {
                    let mut event = Some(event);
                    tokio::select! {
                        biased;
                        _ = extra_shutdown.changed() => return Ok(()),
                        result = extra_queue.enqueue_normal(&mut event) => result
                            .map_err(|e| invalid(format!("extra directory queue: {e:?}")))?,
                    }
                    // inotif.c's verbose line for every extra scan it feeds to the queue.
                    if extra_verbose {
                        let _ =
                            extra_output.write(b"ClamInotif: attempting to feed consumer queue");
                    }
                }
            }
        };
        let worker = ScanWorker::new(pool.clone(), fan.clone(), group.clone(), options.clone())
            .with_output(logger.clone());
        let worker = if ddd.uses_mount_fallback() {
            worker.with_watch_roots(roots.clone())
        } else {
            worker
        };
        let worker = Arc::new(worker);
        let eventloop = EventLoop {
            fanotify: fan.clone(),
            content_group: group.clone(),
            directory_group: directory_group.clone(),
            owner,
            // fanotif.c's per-event verbose lines.
            verbose: options
                .verbose
                .then(|| Arc::new(logger.clone()) as Arc<dyn crate::worker::ScanOutput>),
            ddd: DirectorySink {
                ddd: ddd.clone(),
                // New directories are always caught up: a file written before the
                // directory's mark lands raises no event, so their existing files are
                // walked and scanned once the mark is in place.
                extra: Some(extra_sender),
            },
            scanner: worker,
            clock: TokioClock,
            throttle: ThrottlePolicy::default(),
            sender,
            queue,
            shutdown,
            deny_on_error: options.deny_on_error,
        };
        // From here the event loop answers what the marks hold.
        swept = true;
        let run = eventloop.run();
        tokio::pin!(run);
        tokio::pin!(extra);
        let mut runner_finished = false;
        let mut extra_finished = false;
        let mut loop_finished = false;
        let outcome = tokio::select! {
            result=&mut run=>{loop_finished=true;result},
            result = &mut runner => {
                runner_finished = true;
                runner_consumed = true;
                match result {
                    Ok(Err(e)) => Err(e),
                    Err(e) => Err(err("DDD runner join while watching", io::Error::other(e))),
                    Ok(Ok(())) => Err(invalid("DDD runner exited while watching")),
                }
            }
            result = &mut extra => {
                extra_finished = true;
                match result {
                    Err(e) => Err(e),
                    Ok(()) => Err(invalid("extra directory runner exited while watching")),
                }
            }
            stop = signals.next() => stop,
        };
        let _ = stop.send(true);
        let drained = if loop_finished { Ok(()) } else { run.await };
        let extra_result = if !extra_finished {
            tokio::time::timeout(CLEANUP, extra).await.unwrap_or(Ok(()))
        } else {
            Ok(())
        };
        // Runner is awaited below, including if it already failed. Avoid polling
        // its JoinHandle twice after select consumed its result.
        if runner_finished {
            return outcome;
        }
        drained?;
        extra_result?;
        outcome
    }
    .await;
    // If the actor failed, shutdown's sender/oneshot reports closure; all paths
    // still close the pool and await the task that owns the DDD state.
    let ended = tokio::time::timeout(CLEANUP, async {
        let shutdown = ddd.shutdown().await;
        let runner_result = if runner_consumed {
            None
        } else {
            Some(runner.await)
        };
        (shutdown, runner_result)
    });
    let (shutdown, runner_result) = ended.await.unwrap_or((Ok(()), None));
    if !swept {
        // The sweep may have gone on placing marks until now, or a later step
        // of the startup may have failed.
        settle();
    }
    pool.shutdown().await;
    finish_generation(result, shutdown, runner_result)?;
    // The stop was clean whether or not anyone still reads stdout.
    let _ = logger.write("ClamScanQueue: stopped");
    let _ = writeln!(io::stdout(), "Clamonacc: stopped");
    Ok(())
}

/// How long a stop waits for directory work already begun: once for the
/// catch-up, once for the watch tree. A walk of a large tree cannot be
/// interrupted and nothing needs its result any more. With the event loop's
/// window before it and main's wait for blocking threads after it, the whole
/// stays inside the service manager's stop timeout.
const CLEANUP: std::time::Duration = std::time::Duration::from_secs(2);

fn finish_generation(
    result: Result<(), ClamonaccError>,
    shutdown: Result<(), ClamonaccError>,
    runner_result: Option<Result<Result<(), ClamonaccError>, tokio::task::JoinError>>,
) -> Result<(), ClamonaccError> {
    let mut failures = Vec::new();
    if let Some(joined) = runner_result {
        match joined {
            Ok(Err(error)) => failures.push(error),
            Err(error) => failures.push(err("DDD task join", io::Error::other(error))),
            Ok(Ok(())) => {}
        }
    }
    if let Err(error) = result {
        failures.push(error);
    }
    if let Err(error) = shutdown {
        failures.push(error);
    }
    if failures.is_empty() {
        return Ok(());
    }
    let primary = failures.remove(0);
    if failures.is_empty() {
        return Err(primary);
    }
    let secondary = failures
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ");
    Err(err(
        format!("generation cleanup also reported [{secondary}]"),
        io::Error::other(primary),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    /// The socket a clamd listens on, and one connection to it: the peer is
    /// this process, so its credentials are ours.
    #[test]
    fn clamd_peer_uid_is_the_uid_that_made_the_listening_socket() {
        let dir = std::env::temp_dir().join(format!("clamonacc-peer-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("clamd.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let uid = clamd_peer_uid(&Endpoint::Unix(path.clone())).unwrap();
        assert_eq!(
            uid,
            std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&path).unwrap())
        );
        // The probe connected and sent nothing.
        let (mut accepted, _) = listener.accept().unwrap();
        accepted
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let mut byte = [0u8; 1];
        let read = std::io::Read::read(&mut accepted, &mut byte);
        assert!(
            matches!(&read, Ok(0))
                || read
                    .as_ref()
                    .is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock),
            "{read:?}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
    #[test]
    fn clamd_peer_uid_fails_when_nothing_listens() {
        let path =
            std::env::temp_dir().join(format!("clamonacc-nopeer-{}.sock", std::process::id()));
        assert!(clamd_peer_uid(&Endpoint::Unix(path)).is_err());
    }
    #[test]
    fn the_gate_refuses_when_clamds_uid_cannot_be_read() {
        let mut logger = Logger::open(None).unwrap();
        let mut options = Options::default();
        let refused = require_owner_exclusion(
            &mut options,
            || Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
            &mut logger,
        )
        .unwrap_err();
        assert!(error_diagnostic(&refused).contains("at least one of OnAccessExcludeUID"));
        assert!(options.exclude_uids.is_empty() && !options.exclude_root_uid);
    }
    #[test]
    fn a_configured_exclusion_is_never_supplemented_and_clamd_is_not_asked() {
        let mut logger = Logger::open(None).unwrap();
        let mut options = Options::default();
        options.exclude_unames.push("clamav".into());
        require_owner_exclusion(
            &mut options,
            || panic!("clamd was contacted although an exclusion is configured"),
            &mut logger,
        )
        .unwrap();
        assert!(options.exclude_uids.is_empty());
    }
    #[test]
    fn the_gate_excludes_the_uid_it_reads() {
        let mut logger = Logger::open(None).unwrap();
        let mut options = Options::default();
        require_owner_exclusion(&mut options, || Ok(113), &mut logger).unwrap();
        assert_eq!(options.exclude_uids, [113]);
    }
    #[test]
    fn a_root_made_socket_is_never_taken_for_clamds_account() {
        let mut logger = Logger::open(None).unwrap();
        let mut options = Options::default();
        let refused = require_owner_exclusion(&mut options, || Ok(0), &mut logger).unwrap_err();
        assert!(error_diagnostic(&refused).contains("at least one of OnAccessExcludeUID"));
        assert!(options.exclude_uids.is_empty() && !options.exclude_root_uid);
    }
    #[tokio::test]
    async fn discovery_error_retains_path_operation_and_cause() {
        use std::error::Error;
        let path = std::env::temp_dir().join(format!(
            "clamonacc-missing-discovery-{}.sock",
            std::process::id()
        ));
        assert!(!path.exists());
        let error = ping_once(&Endpoint::Unix(path.clone()), Duration::from_secs(5))
            .await
            .unwrap_err();
        let detail = error.to_string();
        assert!(detail.contains(&path.display().to_string()), "{detail}");
        assert!(detail.contains("connecting clamd"), "{detail}");
        assert_eq!(
            error
                .source()
                .unwrap()
                .downcast_ref::<io::Error>()
                .unwrap()
                .raw_os_error(),
            Some(libc::ENOENT)
        );
        assert_eq!(error_diagnostic(&error), "ERROR: ClamClient: Could not connect to clamd, Couldn't connect to server\nERROR: Clamonacc: daemon is local, but a connection could not be established");
        // Other I/O phases must retain their own diagnostics and typed causes.
        let unrelated = err(
            "reading clamd reply",
            io::Error::from_raw_os_error(libc::ENOENT),
        );
        assert_eq!(error_diagnostic(&unrelated), "ERROR: Clamonacc: I/O while reading clamd reply: No such file or directory (os error 2)");
    }
    // The discovery ping's timeout line names the deadline that was
    // configured, OnAccessCurlTimeout, in the unit it is read in: the default
    // still says what it always said.
    #[test]
    fn the_ping_timeout_diagnostic_names_the_configured_deadline() {
        for (deadline, said) in [
            (Duration::from_millis(300), "300 milliseconds"),
            (Duration::from_millis(1), "1 millisecond"),
            (Duration::from_millis(1500), "1500 milliseconds"),
            (Duration::from_secs(1), "1 second"),
            (Duration::from_secs(5), "5 seconds"),
        ] {
            let error = ping_timeout(deadline);
            assert!(
                matches!(error, ClamonaccError::Io { ref source, .. } if source.kind() == io::ErrorKind::TimedOut),
                "{error}"
            );
            let diagnostic = error_diagnostic(&error);
            assert!(
                diagnostic.ends_with(&format!("zPING clamd timeout: {said}")),
                "{deadline:?}: {diagnostic}"
            );
        }
    }
    // The accepted peer can close without replying. A ready Unix connect must
    // send its tiny command before yielding; a readiness-only wait lets the
    // peer close first and turns an otherwise sent PING into retry/exhaustion.
    #[tokio::test(flavor = "current_thread")]
    async fn ping_sends_before_yielding_to_an_accepted_closing_peer() {
        for iteration in 0..16 {
            let path = std::env::temp_dir().join(format!(
                "clamonacc-close-{}-{iteration}.sock",
                std::process::id()
            ));
            let listener = tokio::net::UnixListener::bind(&path).unwrap();
            let peer = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = stream.into_std().unwrap();
                let mut command = [0u8; 6];
                let read = std::io::Read::read(&mut stream, &mut command);
                (read, command)
            });
            tokio::task::yield_now().await;
            let endpoint = Endpoint::Unix(path.clone());
            let mut send = Box::pin(ping_once(&endpoint, Duration::from_secs(5)));
            let first_poll = std::future::poll_fn(|cx| {
                std::task::Poll::Ready(std::future::Future::poll(send.as_mut(), cx))
            })
            .await;
            drop(send);
            let (read, command) = peer.await.unwrap();
            std::fs::remove_file(path).unwrap();
            assert!(
                matches!(first_poll, std::task::Poll::Ready(Ok(()))),
                "iteration {iteration}: send yielded before command: {first_poll:?}"
            );
            assert_eq!(read.unwrap_or(0), 6, "iteration {iteration}");
            assert_eq!(&command, b"zPING\0");
        }
    }
    #[test]
    fn cli_send_failure_never_claims_a_successful_ping() {
        for (errno, accepted) in [
            (libc::EPIPE, false),
            (libc::ECONNRESET, false),
            (libc::ETIMEDOUT, false),
            (libc::EACCES, false),
        ] {
            let result = Err(err(
                "writing clamd request",
                io::Error::from_raw_os_error(errno),
            ));
            assert_eq!(
                startup_send_result(result).is_ok(),
                accepted,
                "errno {errno}"
            );
        }
    }
    #[test]
    fn cli_wait_default_retries_match_c_client_header_and_ping_overrides() {
        for (args, expected) in [
            (vec!["--wait"], Some(31)),
            (vec!["--wait", "--ping=3:0"], Some(3)),
            (vec!["--ping=0:0"], Some(1)),
            (vec![], None),
        ] {
            let args = normalize(args.into_iter().map(String::from).collect()).unwrap();
            let options = Options::parse("", &args).unwrap();
            assert_eq!(startup_attempts(&options), expected);
        }
    }
    #[test]
    fn cli_wait_bad_value_is_a_usage_error() {
        assert!(matches!(
            normalize(vec!["--wait=bad".into()]),
            Err(ClamonaccError::Config { .. })
        ));
    }
    // A regular file renamed into the tree is scanned when it arrives, whatever
    // the configuration says. inotif.c does so only under OnAccessExtraScanning.
    #[test]
    fn catch_up_admits_a_renamed_in_regular_file_and_no_other_kind() {
        use crate::fanotify::decoder::{Fid, Info};
        use crate::fanotify::resolve::{Mount, MountTable};
        let made = std::env::temp_dir().join(format!(
            "clamonacc-catch-up-file-{:?}",
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&made).unwrap();
        std::fs::write(made.join("payload"), b"renamed in").unwrap();
        let root = made.canonicalize().unwrap();
        let resolver = Root {
            path: root.clone(),
            handles_fail: None,
            root_fail: None,
        };
        let table = MountTable {
            resolver: &resolver,
            mounts: vec![Mount {
                fsid: [17, -9],
                mnt_id: 1,
            }],
            watch_roots: vec![root.clone()],
        };
        let patterns = ExcludePatterns::compile(&[]).unwrap();
        let event = |name: &str| DecodedEvent {
            mask: libc::FAN_MOVED_TO,
            fd: -1,
            pid: 123,
            info: vec![Info::Fid {
                kind: 12,
                fid: Fid {
                    fsid: [17, -9],
                    handle_type: 42,
                    handle: vec![0x80, 0x90, 0xa0],
                    name: Some(std::ffi::OsString::from(name)),
                },
            }],
        };
        let run = |name: &str| {
            let mut skipped = Vec::new();
            let found = open_catch_up(&event(name), &table, &patterns, None, &mut skipped)
                .map(|found| found.is_some_and(|found| found.fd.is_some()))
                .map_err(|error| error.to_string());
            (found, skipped.len())
        };
        assert_eq!(run("payload"), (Ok(true), 0));
        // A symlink is never admitted: the event is reported as a skip.
        std::os::unix::fs::symlink("payload", made.join("link")).unwrap();
        assert_eq!(run("link"), (Ok(false), 1));
        std::fs::remove_dir_all(&made).unwrap();
    }

    #[test]
    fn catch_up_reads_directory_names_only_and_leaves_an_excluded_directory_alone() {
        use crate::fanotify::decoder::{Fid, Info};
        use crate::fanotify::resolve::{Mount, MountTable};
        use std::os::unix::ffi::OsStringExt;
        let made =
            std::env::temp_dir().join(format!("clamonacc-catch-up-records-{}", std::process::id()));
        std::fs::create_dir_all(made.join("real")).unwrap();
        // The root is read back through /proc, which resolves every symlink.
        let root = made.canonicalize().unwrap();
        let resolver = Root {
            path: root.clone(),
            handles_fail: None,
            root_fail: None,
        };
        let table = MountTable {
            resolver: &resolver,
            mounts: vec![Mount {
                fsid: [17, -9],
                mnt_id: 1,
            }],
            watch_roots: vec![root.clone()],
        };
        let fid = |kind: u8, name: &[u8]| Info::Fid {
            kind,
            fid: Fid {
                fsid: [17, -9],
                handle_type: 42,
                handle: vec![0x80, 0x90, 0xa0],
                name: Some(std::ffi::OsString::from_vec(name.to_vec())),
            },
        };
        let event = |info: Vec<Info>| DecodedEvent {
            mask: libc::FAN_CREATE | libc::FAN_ONDIR,
            fd: -1,
            pid: 123,
            info,
        };
        let outcome = |info: Vec<Info>, patterns: &ExcludePatterns, tmpdir: Option<&Path>| {
            let mut skipped = Vec::new();
            let found = open_catch_up(&event(info), &table, patterns, tmpdir, &mut skipped)
                .map(|found| found.is_some_and(|found| found.fd.is_some()))
                .map_err(|error| error.to_string());
            (found, skipped.len())
        };
        let none = ExcludePatterns::compile(&[]).unwrap();
        // No record, a record of another kind and a handle without a name
        // name no directory: nothing is looked up and nothing is skipped.
        assert_eq!(outcome(vec![], &none, None), (Ok(false), 0));
        assert_eq!(
            outcome(
                vec![Info::Unknown {
                    kind: 4,
                    bytes: vec![0; 16]
                }],
                &none,
                None
            ),
            (Ok(false), 0)
        );
        assert_eq!(outcome(vec![fid(1, b"real")], &none, None), (Ok(false), 0));
        assert_eq!(outcome(vec![fid(3, b"real")], &none, None), (Ok(false), 0));
        // The first record that names one decides.
        assert_eq!(
            outcome(vec![fid(1, b"real"), fid(2, b"real")], &none, None),
            (Ok(true), 0)
        );
        // A directory under an excluded path, or under the temporary
        // directory, is left to that: it is neither caught up nor a skip.
        let excluded = ExcludePatterns::compile(&[format!("{}/real$", root.display())]).unwrap();
        assert_eq!(
            outcome(vec![fid(2, b"real")], &excluded, None),
            (Ok(false), 0)
        );
        assert_eq!(
            outcome(vec![fid(2, b"real")], &none, Some(&root)),
            (Ok(false), 0)
        );
        // A name too long to open is that one directory's loss: anyone who
        // can write the tree can nest one, and it must not end the catch-up.
        let long = vec![b'a'; 300];
        assert_eq!(outcome(vec![fid(2, &long)], &none, None), (Ok(false), 1));
        std::fs::remove_dir_all(&made).unwrap();
    }
    #[test]
    fn cli_usage_names_the_option_that_lacks_an_argument_and_other_refusals() {
        let binary = std::env::args_os()
            .next()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        assert_eq!(
            usage_diagnostic(&usage("log", "", "missing argument")),
            format!(
                "{binary}: option `--log' requires an argument\n\
                 ERROR: Incomplete option passed (missing argument)\n\
                 ERROR: Clamonacc: can't parse command line options"
            )
        );
        // A refused value is neither: optparser's own line, then the client's.
        assert_eq!(
            usage_diagnostic(&usage(
                "fdpass",
                "perhaps",
                "expected yes/no, true/false or 1/0"
            )),
            "ERROR: configuration fdpass=\"perhaps\": expected yes/no, true/false or 1/0\n\
             ERROR: Clamonacc: can't parse command line options"
        );
    }
    #[test]
    fn cli_setup_failures_keep_the_c_client_public_lines() {
        let send = err(
            "sending startup zPING to clamd",
            io::Error::from_raw_os_error(libc::EPIPE),
        );
        let no_contact = "ERROR: Can't send to clamd: Broken pipe\n\
                          ERROR: ClamClient: could not ping clamd, No error";
        let no_contact = no_contact.replace("\n                ", "\n");
        assert_eq!(
            startup_send_diagnostic(&send).as_deref(),
            Some(no_contact.as_str())
        );
        // Another phase of an I/O failure, or no I/O failure at all.
        assert_eq!(
            startup_send_diagnostic(&err(
                "connecting clamd",
                io::Error::from_raw_os_error(libc::ENOENT)
            )),
            None
        );
        assert_eq!(startup_send_diagnostic(&usage("wait", "x", "y")), None);
        assert_eq!(config_file(&send), ConfigFile::Clamonacc);
        assert_eq!(config_file(&usage("wait", "x", "y")), ConfigFile::Clamonacc);
        assert_eq!(
            error_diagnostic(&send),
            format!(
                "{no_contact}\n\
                 ERROR: Clamonacc: daemon is local, but a connection could not be established"
            )
        );
        assert_eq!(
            error_diagnostic(&ClamonaccError::ClientSetup {
                source: Box::new(err(
                    "sending startup zPING to clamd",
                    io::Error::from_raw_os_error(libc::EPIPE)
                ))
            }),
            format!("{no_contact}\nERROR: Clamonacc: can't setup client")
        );
        // A connection refused while the client is set up has the same first
        // line as a refused discovery.
        let refused = "ERROR: ClamClient: Could not connect to clamd, Couldn't connect to server";
        assert_eq!(
            error_diagnostic(&ClamonaccError::ClientSetup {
                source: Box::new(err(
                    "connecting clamd",
                    io::Error::from_raw_os_error(libc::ECONNREFUSED)
                ))
            }),
            format!("{refused}\nERROR: Clamonacc: can't setup client")
        );
        // Any other failure of the client setup keeps its phase and cause.
        let other = error_diagnostic(&ClamonaccError::ClientSetup {
            source: Box::new(err(
                "connecting clamd",
                io::Error::from_raw_os_error(libc::ETIMEDOUT),
            )),
        });
        assert!(
            other.ends_with(
                "ERROR: Clamonacc: cannot set up clamd client: I/O while connecting clamd: Connection timed out (os error 110)"
            ),
            "{other}"
        );
        // The two admissions that have no configuration line to name.
        assert_eq!(
            error_diagnostic(&ClamonaccError::QueueAdmission {
                source: Box::new(usage("wait", "x", "y"))
            }),
            "ERROR: Clamonacc: can't setup event consumer queue"
        );
        assert_eq!(
            error_diagnostic(&ClamonaccError::DddAdmission {
                source: Box::new(usage("wait", "x", "y"))
            }),
            "ERROR: ClamInotif: Unable to start dynamic directory determination ... \n\
             ERROR: Clamonacc: can't setup fanotify"
        );
        // An action target that is not a directory.
        for (option, target) in [("move", "/srv/quarantine"), ("copy", "/srv/archive")] {
            assert_eq!(
                error_diagnostic(&usage(option, target, "action target is not a directory")),
                format!(
                    "ERROR: '{target}' doesn't exist or is not a directory\n\
                     ERROR: Clamonacc: can't setup client"
                )
            );
        }
        // A ping field that would overflow C's buffer is a warning only.
        for (value, field) in [("1:bad", "interval_str"), ("bad:1", "attempt_str")] {
            let overflow = crate::options::Ping::parse(value).unwrap_err();
            assert_eq!(
                error_diagnostic(&overflow),
                format!("WARNING: {field} would go past end of buffer")
            );
        }
        // No include path with DDD disabled.
        assert_eq!(
            error_diagnostic(&usage(
                "OnAccessIncludePath",
                "",
                "no include path with DDD disabled"
            )),
            "ERROR: ClamFanotif: please specify at least one path with OnAccessIncludePath\n\
             ERROR: Clamonacc: can't setup fanotify"
        );
        // A TCP port out of range, through the four libcurl phases C reports.
        assert_eq!(
            error_diagnostic(&usage("TCPSocket", "70000", "TCP port exceeds 65535")),
            [
                "could not setup curl with tcp port",
                "could not init curl",
                "could not setup curl with tcp port",
                "could not setup curl with tcp address and port",
            ]
            .map(|phase| format!(
                "ERROR: ClamClient: {phase}, A libcurl function was given a bad argument"
            ))
            .join("\n")
        );
    }
    #[test]
    fn cli_a_failed_send_that_is_not_io_is_returned_as_it_is() {
        let returned = startup_send_result(Err(usage("wait", "x", "y"))).unwrap_err();
        assert!(
            matches!(returned, ClamonaccError::Config { ref option, .. } if option == "wait"),
            "{returned}"
        );
    }
    #[test]
    fn the_flag_warning_names_the_file_its_socket_line_and_clamonaccs_own_file() {
        assert_eq!(
            flag_warning(
                Path::new("/etc/clamav/clamd.conf"),
                12,
                "LocalSocket",
                Path::new("/etc/clamav/clamonacc.conf")
            ),
            "WARNING: --config-file names clamd's configuration file /etc/clamav/clamd.conf, \
             which states LocalSocket at line 12. Naming clamd.conf there is deprecated: \
             the file is read as clamd.conf, and clamonacc's own file is /etc/clamav/clamonacc.conf"
        );
    }
    /// An abstract socket is spelled with a leading NUL in the configuration
    /// (LocalSocket \0name), as the C client's curl transport accepts it.
    #[tokio::test]
    async fn discovery_reaches_an_abstract_socket() {
        use nix::sys::socket::{
            bind, listen, socket, AddressFamily, Backlog, SockFlag, SockType, UnixAddr,
        };
        use std::os::unix::ffi::OsStringExt;
        let name = format!("clamonacc-abstract-{}", std::process::id());
        let address = UnixAddr::new_abstract(name.as_bytes()).unwrap();
        let listener = socket(
            AddressFamily::Unix,
            SockType::Stream,
            SockFlag::SOCK_CLOEXEC,
            None,
        )
        .unwrap();
        bind(listener.as_raw_fd(), &address).unwrap();
        listen(&listener, Backlog::new(8).unwrap()).unwrap();
        let mut spelled = vec![0];
        spelled.extend_from_slice(name.as_bytes());
        let spelled = PathBuf::from(std::ffi::OsString::from_vec(spelled));
        ping_once(&Endpoint::Unix(spelled.clone()), Duration::from_secs(5))
            .await
            .unwrap();
        drop(listener);
        // With the listener gone nobody answers, and the failure names the
        // endpoint as every other discovery failure does.
        let error = ping_once(&Endpoint::Unix(spelled), Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ClamonaccError::ClamdDiscoveryConnect { .. }
        ));
        assert_eq!(
            error_diagnostic(&error),
            "ERROR: ClamClient: Could not connect to clamd, Couldn't connect to server\n\
             ERROR: Clamonacc: daemon is local, but a connection could not be established"
        );
    }
    #[test]
    fn cli_negative_ping_uses_c_unsigned_attempts() {
        let args = normalize(vec!["--ping=-1".into()]).unwrap();
        let parsed = Options::parse("", &args).unwrap();
        assert_eq!(parsed.ping.unwrap().attempts, u64::MAX);
    }
    #[test]
    fn cli_ping_empty_signed_and_overflow_fields_match_source_numbers() {
        for (value, attempts, seconds) in [
            (":0", 0, 0),
            ("1:", 1, 0),
            (":", 0, 0),
            ("  +2:  -1", 2, u64::MAX),
            ("\u{b}2:\u{c}0", 2, 0),
            ("-2:0", u64::MAX - 1, 0),
            ("18446744073709551616:0", u64::MAX, 0),
        ] {
            let args = normalize(vec![format!("--ping={value}")]).unwrap();
            let options = Options::parse("", &args).unwrap();
            let ping = options.ping.unwrap();
            assert_eq!(
                (ping.attempts, ping.interval.as_secs()),
                (attempts, seconds),
                "{value:?}"
            );
        }
    }
    #[test]
    fn cli_ping_nonnumeric_values_survive_option_parsing_until_discovery() {
        for value in ["bad:0", "1:bad", "bad:bad", "1:2:3", "1 :0"] {
            let args = normalize(vec![format!("--ping={value}")]).unwrap();
            assert!(Options::parse("", &args).is_ok(), "{value:?}");
        }
    }
    #[test]
    fn cli_bare_ping_requires_an_argument() {
        assert!(normalize(vec!["--ping".into()]).is_err());
    }
    /// The catch-up against a test watch root: every handle opens the root,
    /// and every mount lookup names it, until one of them fails with an errno.
    struct Root {
        path: PathBuf,
        handles_fail: Option<i32>,
        root_fail: Option<i32>,
    }
    impl HandleResolver for Root {
        fn open_by_handle(&self, _: u64, _: &[u8]) -> Result<OwnedFd, ClamonaccError> {
            match self.handles_fail {
                Some(errno) => Err(err(
                    "open_by_handle_at",
                    io::Error::from_raw_os_error(errno),
                )),
                None => Ok(std::fs::File::open(&self.path).unwrap().into()),
            }
        }
        fn mount_root(&self, _: u64) -> Result<PathBuf, ClamonaccError> {
            match self.root_fail {
                Some(errno) => Err(err(
                    "looking up mount root",
                    io::Error::from_raw_os_error(errno),
                )),
                None => Ok(self.path.clone()),
            }
        }
    }
    #[test]
    fn catch_up_skips_one_directorys_loss_and_returns_any_other_failure() {
        use crate::fanotify::decoder::{Fid, Info};
        use crate::fanotify::resolve::{Mount, MountTable};
        use std::os::unix::ffi::OsStringExt;
        let made = std::env::temp_dir().join(format!(
            "clamonacc-catch-up-{:?}",
            std::thread::current().id()
        ));
        // A run that failed here leaves it behind, under a name that recurs.
        let _ = std::fs::remove_dir_all(&made);
        std::fs::create_dir_all(made.join("real")).unwrap();
        // Neither a directory nor a regular file, which would be scanned.
        std::os::unix::net::UnixListener::bind(made.join("file")).unwrap();
        // The root is read back through /proc, which resolves every symlink.
        let root = made.canonicalize().unwrap();
        let catch_up = |name: &[u8], handles_fail: Option<i32>, root_fail: Option<i32>| {
            let resolver = Root {
                path: root.clone(),
                handles_fail,
                root_fail,
            };
            let table = MountTable {
                resolver: &resolver,
                mounts: vec![Mount {
                    fsid: [17, -9],
                    mnt_id: 1,
                }],
                watch_roots: vec![root.clone()],
            };
            let patterns = ExcludePatterns::compile(&[]).unwrap();
            let event = DecodedEvent {
                mask: libc::FAN_CREATE | libc::FAN_ONDIR,
                fd: -1,
                pid: 123,
                info: vec![Info::Fid {
                    kind: 2,
                    fid: Fid {
                        fsid: [17, -9],
                        handle_type: 42,
                        handle: vec![0x80, 0x90, 0xa0],
                        name: Some(std::ffi::OsString::from_vec(name.to_vec())),
                    },
                }],
            };
            let mut skipped = Vec::new();
            let found = open_catch_up(&event, &table, &patterns, None, &mut skipped);
            let lines: Vec<_> = skipped
                .iter()
                .map(|skip| {
                    (
                        String::from_utf8_lossy(skip.line()).into_owned(),
                        skip.vanished(),
                    )
                })
                .collect();
            let found = found
                .map(|found| found.is_some_and(|found| found.fd.is_some()))
                .map_err(|error| error.to_string());
            (found, lines)
        };
        let skip = |what: &str, reason: &str, vanished: bool| {
            (
                format!("Clamonacc: skipped catch-up scan{what}: {reason}"),
                vanished,
            )
        };
        let of = |path: &std::path::Path| format!(" of '{}'", path.display());
        let ok = |opened: bool| Ok::<_, String>(opened);
        let nothing: fn() -> Vec<(String, bool)> = Vec::new;
        // A real directory is opened, and nothing is skipped.
        assert_eq!(catch_up(b"real", None, None), (ok(true), nothing()));
        // A directory that went away is a race: a verbose line.
        assert_eq!(
            catch_up(b"gone", None, None),
            (
                ok(false),
                vec![skip(
                    &of(&root.join("gone")),
                    "No such file or directory",
                    true,
                )]
            )
        );
        // One that is there and cannot be opened stays unscanned: a warning.
        assert_eq!(
            catch_up(b"file", None, None),
            (
                ok(false),
                vec![skip(&of(&root.join("file")), "Not a directory", false,)]
            )
        );
        // A parent whose handle is stale was already resolved to nothing: the
        // new directory went with it, and there is nothing to report.
        assert_eq!(
            catch_up(b"real", Some(libc::ESTALE), None),
            (ok(false), nothing())
        );
        // The same two outcomes for a failure that resolves to an error.
        assert_eq!(
            catch_up(b"real", None, Some(libc::ESTALE)),
            (
                ok(false),
                vec![skip(
                    " of new directory 'real'",
                    "looking up mount root: Stale file handle",
                    true,
                )]
            )
        );
        assert_eq!(
            catch_up(b"real", Some(libc::EACCES), None),
            (
                ok(false),
                vec![skip(
                    " of new directory 'real'",
                    "open_by_handle_at: Permission denied",
                    false,
                )]
            )
        );
        // A missing capability is nobody's directory: it is returned, and
        // would end the catch-up runner.
        assert!(catch_up(b"real", Some(libc::EPERM), None)
            .0
            .unwrap_err()
            .contains("CAP_DAC_READ_SEARCH"),);
        std::fs::remove_dir_all(&made).unwrap();
    }
}

#[cfg(test)]
mod generation_failure_tests {
    use super::*;
    fn closure() -> ClamonaccError {
        err("directory admission", io::Error::other("runner closed"))
    }
    fn origin() -> ClamonaccError {
        err(
            "original DDD operation",
            io::Error::from_raw_os_error(libc::ESTALE),
        )
    }
    #[test]
    fn runner_failure_survives_when_admission_closure_arrives_first() {
        let error =
            finish_generation(Err(closure()), Err(closure()), Some(Ok(Err(origin())))).unwrap_err();
        assert!(
            error.to_string().contains("original DDD operation"),
            "{error}"
        );
    }
    #[test]
    fn runner_failure_retains_independent_cleanup_errors() {
        let error = finish_generation(
            Err(origin()),
            Err(err(
                "independent cleanup",
                io::Error::other("cleanup detail"),
            )),
            None,
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("original DDD operation"),
            "{error}"
        );
        assert!(error.to_string().contains("independent cleanup"), "{error}");
    }
}
