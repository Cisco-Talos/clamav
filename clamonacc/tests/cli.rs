use clamonacc::{
    cli,
    error::ClamonaccError,
    fanotify::{resolve::HandleResolver, Event},
};
mod fake_clamd;
mod fake_fanotify;
use std::{
    fs::{self, File},
    os::fd::OwnedFd,
    path::PathBuf,
    process::{Child, Command, Output},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, OnceLock,
    },
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
static NEXT: AtomicUsize = AtomicUsize::new(0);

/// A trace of one test run, kept in memory and written out only when an
/// assertion fails, so that the passing path is not perturbed. Inert unless
/// `CLAMONACC_TEST_TRACE` names a directory that exists: a campaign that
/// looks for an intermittent failure sets it, and nothing else does.
mod trace {
    use std::{
        sync::{Mutex, OnceLock},
        time::Instant,
    };
    static START: OnceLock<Instant> = OnceLock::new();
    static LINES: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
    fn lines() -> &'static Mutex<Vec<String>> {
        LINES.get_or_init(|| Mutex::new(Vec::new()))
    }
    fn start() -> Instant {
        *START.get_or_init(Instant::now)
    }
    /// Record `what` with the microseconds since this test's first record.
    pub fn mark(what: impl AsRef<str>) {
        if let Ok(mut lines) = lines().lock() {
            lines.push(format!(
                "{:12.3} ms  {}",
                start().elapsed().as_secs_f64() * 1e3,
                what.as_ref()
            ));
        }
    }
    /// Write the trace to `<dir>/<name>.log` if a directory was named. Called
    /// before an assertion that is about to fail.
    pub fn keep(test: &str, context: &str) {
        let Ok(dir) = std::env::var("CLAMONACC_TEST_TRACE") else {
            return;
        };
        let Ok(mut lines) = lines().lock() else {
            return;
        };
        let path = std::path::Path::new(&dir).join(format!("{test}-{}.log", std::process::id()));
        let _ = std::fs::write(
            &path,
            format!(
                "# pid {}\n# {context}\n{}\n",
                std::process::id(),
                lines.join("\n")
            ),
        );
        lines.clear();
    }
}
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        // A killed run can leave its directory behind, and process numbers are
        // reused: take the next name when one exists.
        let p = loop {
            let p = std::env::temp_dir().join(format!(
                "clamonacc-cli-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&p) {
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                made => break made.map(|()| p).unwrap(),
            }
        };
        Self(p)
    }
    /// clamonacc.conf that names a clamd.conf holding `LocalSocket` only;
    /// `extra` lines are appended to clamonacc.conf.
    fn config(&self, socket: &std::path::Path, extra: &str) -> PathBuf {
        let clamd = self.0.join("clamd.conf");
        fs::write(&clamd, format!("LocalSocket {}\n", socket.display())).unwrap();
        let p = self.0.join("clamonacc.conf");
        fs::write(
            &p,
            format!(
                "ClamdConfig {}\nOnAccessMaxThreads 1\n{}",
                clamd.display(),
                extra
            ),
        )
        .unwrap();
        p
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn binary() -> Command {
    // Exercise the shipped entrypoint, replacing only privileged syscalls.
    static PRELOAD: OnceLock<PathBuf> = OnceLock::new();
    let preload = PRELOAD.get_or_init(|| {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .to_path_buf();
        let path = root
            .join("target")
            .join(format!("cli-fakefan-{}.so", std::process::id()));
        // A tree exported without its build directory has no target/ yet.
        let _ = fs::create_dir_all(root.join("target"));
        assert!(Command::new("cc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&path)
            .arg(root.join("harness/fake_fanotify_preload.c"))
            .status()
            .unwrap()
            .success());
        path
    });
    let mut command = Command::new(env!("CARGO_BIN_EXE_clamonacc"));
    command.env("LD_PRELOAD", preload);
    command
}
async fn output(mut command: Command) -> Output {
    tokio::task::spawn_blocking(move || command.output().unwrap())
        .await
        .unwrap()
}
fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}
// Source startup_checks dispatches help after logger/config. `--version` is
// the exception: it needs neither a readable configuration nor privileges.
// These exercise the packaged production entrypoint.
#[tokio::test]
async fn help_requires_readable_config() {
    for arg in ["--help", "-h"] {
        let mut cmd = binary();
        cmd.args([arg, "-c", "/definitely/missing/clamonacc.conf"]);
        let out = output(cmd).await;
        assert_eq!(out.status.code(), Some(2), "{}", text(&out));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"ERROR: Clamonacc: can't parse clamonacc configuration file /definitely/missing/clamonacc.conf\n");
    }
}
#[tokio::test]
async fn help_checks_config_before_dispatch() {
    let tmp = Temp::new();
    let conf = tmp.0.join("invalid.conf");
    fs::write(&conf, "Unrecognized yes\n").unwrap();
    let mut cmd = binary();
    cmd.arg("-c").arg(&conf).arg("--help");
    let out = output(cmd).await;
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(out.stdout.is_empty());
    assert_eq!(String::from_utf8_lossy(&out.stderr), format!("ERROR: Parse error at {}:1: Unknown option Unrecognized\nERROR: Clamonacc: can't parse clamonacc configuration file {}\n", conf.display(), conf.display()));
}
#[tokio::test]
async fn logger_failure_precedes_missing_config_and_help() {
    let tmp = Temp::new();
    let log = tmp.0.join("missing/out.log");
    let mut cmd = binary();
    cmd.arg(format!("--log={}", log.display())).args([
        "--help",
        "-c",
        "/definitely/missing/clamonacc.conf",
    ]);
    let out = output(cmd).await;
    assert_eq!(out.status.code(), Some(3), "{}", text(&out));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!(
            "ERROR: Failed to open log file {}: No such file or directory\n",
            log.display()
        )
    );
    assert_eq!(
        out.stderr,
        b"ERROR: ClamClient: problem with internal logger\n"
    );
}
#[tokio::test]
async fn help_wins_without_endpoint_or_fanotify() {
    let tmp = Temp::new();
    let conf = tmp.config(&tmp.0.join("absent.sock"), "");
    for args in [vec!["--help"], vec!["-h", "-V", "--ping=1:0"]] {
        let mut cmd = binary();
        cmd.arg("-c")
            .arg(&conf)
            .args(args)
            .env("FAKE_FANOTIFY", "eperm");
        let out = output(cmd).await;
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
        assert!(out.stderr.is_empty(), "{}", text(&out));
        let help = String::from_utf8_lossy(&out.stdout);
        assert!(
            help.starts_with(
                "\n           ClamAV: On Access Scanning Application and Client 1.6.0"
            ),
            "{help}"
        );
        assert!(help.contains("    --allmatch             -z          Continue scanning within file after finding a match.\n"));
        assert!(help.ends_with("    --stream                           Force streaming files to clamd (for debugging and unit testing)\n\n"));
    }
}
#[tokio::test]
async fn log_is_initialized_before_valid_help() {
    let tmp = Temp::new();
    let log = tmp.0.join("scanner.log");
    let conf = tmp.config(&tmp.0.join("absent.sock"), "");
    let mut cmd = binary();
    cmd.arg("-c")
        .arg(&conf)
        .arg(format!("--log={}", log.display()))
        .arg("-h");
    let out = output(cmd).await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(out
        .stdout
        .starts_with(b"--------------------------------------\n\n           ClamAV:"));
    assert_eq!(
        fs::read(&log).unwrap(),
        b"--------------------------------------\n"
    );
}
#[tokio::test]
async fn version_needs_no_privileges_and_never_touches_fanotify() {
    let tmp = Temp::new();
    let conf = tmp.config(&tmp.0.join("absent.sock"), "");
    for mode in ["eperm", "einval"] {
        for arg in ["--version", "-V"] {
            let mut cmd = binary();
            cmd.arg("-c").arg(&conf).arg(arg).env("FAKE_FANOTIFY", mode);
            let out = output(cmd).await;
            assert_eq!(out.status.code(), Some(0), "{}", text(&out));
            assert!(
                String::from_utf8_lossy(&out.stdout).starts_with("ClamAV 1.6.0"),
                "{}",
                text(&out)
            );
            assert!(out.stderr.is_empty(), "{}", text(&out));
        }
    }
}
#[tokio::test]
async fn version_without_a_readable_configuration_prints_the_client_version() {
    let tmp = Temp::new();
    let bad = tmp.0.join("bad.conf");
    fs::write(&bad, "Unrecognized yes\n").unwrap();
    let no_clamd = tmp.0.join("no-clamd.conf");
    fs::write(
        &no_clamd,
        format!("ClamdConfig {}/missing.conf\n", tmp.0.display()),
    )
    .unwrap();
    for conf in [
        PathBuf::from("/definitely/missing/clamonacc.conf"),
        bad,
        no_clamd,
    ] {
        let mut cmd = binary();
        cmd.arg("-c")
            .arg(&conf)
            .arg("--version")
            .env("FAKE_FANOTIFY", "eperm");
        let out = output(cmd).await;
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
        assert!(
            String::from_utf8_lossy(&out.stdout).starts_with("ClamAV 1.6.0"),
            "{}",
            text(&out)
        );
        assert!(out.stderr.is_empty(), "{}", text(&out));
    }
}
#[tokio::test]
async fn version_prints_raw_records_and_wins_over_ping() {
    for (reply, expected) in [
        (
            b"ClamAV fixture/27000/date\0".as_slice(),
            b"ClamAV fixture/27000/date\n".as_slice(),
        ),
        (b"UNKNOWN COMMAND\0", b"UNKNOWN COMMAND\n"),
        (b"PONG\0", b"PONG\n"),
        (b"first\0second\0", b"first\nsecond\n"),
        (b"", b""),
    ] {
        let tmp = Temp::new();
        let socket = tmp.0.join("clamd.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let reply = reply.to_vec();
        let peer = tokio::spawn(async move {
            let mut commands = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) =
                    tokio::time::timeout(Duration::from_secs(2), listener.accept())
                        .await
                        .unwrap()
                        .unwrap();
                let mut command = Vec::new();
                loop {
                    let byte = stream.read_u8().await.unwrap();
                    command.push(byte);
                    if byte == 0 {
                        break;
                    }
                }
                commands.push(command);
                let _ = stream.write_all(&reply).await;
            }
            commands
        });
        let conf = tmp.config(&socket, "");
        let mut cmd = binary();
        cmd.arg("-c").arg(&conf).args(["-V", "--ping=1:0"]);
        let out = output(cmd).await;
        let commands = peer.await; // join even when the scanner failed to connect
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
        assert_eq!(out.stdout, expected);
        assert!(out.stderr.is_empty(), "{}", text(&out));
        assert_eq!(
            commands.unwrap(),
            [b"zPING\0".to_vec(), b"zVERSION\0".to_vec()]
        );
    }
}
#[tokio::test]
async fn version_connection_failure_prints_local_fallback() {
    let tmp = Temp::new();
    let conf = tmp.config(&tmp.0.join("absent.sock"), "");
    let mut cmd = binary();
    cmd.arg("-c").arg(&conf).arg("--version");
    let out = output(cmd).await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout).starts_with("ClamAV 1.6.0"),
        "{}",
        text(&out)
    );
    assert!(out.stderr.is_empty(), "{}", text(&out));
}
#[tokio::test]
async fn usage_and_config_errors_exit_two_with_legacy_diagnostics() {
    for args in [
        vec!["--nonsense"],
        vec!["-c"],
        vec!["--wait=bad"],
        vec!["--ping"],
    ] {
        let mut cmd = binary();
        cmd.args(args);
        let out = output(cmd).await;
        assert_eq!(out.status.code(), Some(2), "{}", text(&out));
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("ERROR: Clamonacc: "),
            "{}",
            text(&out)
        );
        assert!(out.stdout.is_empty());
    }
    let mut cmd = binary();
    cmd.args(["-c", "/definitely/missing/clamonacc.conf"]);
    let out = output(cmd).await;
    assert_eq!(out.status.code(), Some(2));
    assert!(
        text(&out).contains("can't parse clamonacc configuration file"),
        "{}",
        text(&out)
    );
}
#[tokio::test]
async fn config_format_errors_keep_option_prefix_and_config_path() {
    let tmp = Temp::new();
    for (option, value) in [
        ("OnAccessDenyOnError", "perhaps"),
        ("OnAccessMaxFileSize", "invalid"),
        ("OnAccessMaxThreads", "nope"),
    ] {
        let (conf, _) = conf_pair(
            &tmp,
            &format!("{option} {value}\n"),
            "LocalSocket /absent\n",
        );
        let mut cmd = binary();
        cmd.arg("-c").arg(&conf).arg("--ping=1:0");
        let out = output(cmd).await;
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            format!("ERROR: Incorrect argument format for option {option}\nERROR: Clamonacc: can't parse clamonacc configuration file {}\n", conf.display())
        );
    }
    // clamd's own settings are validated where they live: the error names clamd.conf.
    let (conf, clamd) = conf_pair(&tmp, "", "TCPSocket not-a-port\n");
    let mut cmd = binary();
    cmd.arg("-c").arg(&conf).arg("--ping=1:0");
    let out = output(cmd).await;
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!("ERROR: Incorrect argument format for option TCPSocket\nERROR: Clamonacc: can't parse clamd configuration file {}\n", clamd.display())
    );
}

/// clamonacc.conf naming a clamd.conf, both written by the test.
fn conf_pair(tmp: &Temp, clamonacc: &str, clamd: &str) -> (PathBuf, PathBuf) {
    let clamd_path = tmp.0.join("clamd.conf");
    fs::write(&clamd_path, clamd).unwrap();
    let clamonacc_path = tmp.0.join("clamonacc.conf");
    fs::write(
        &clamonacc_path,
        format!("ClamdConfig {}\n{clamonacc}", clamd_path.display()),
    )
    .unwrap();
    (clamonacc_path, clamd_path)
}
#[tokio::test]
async fn ping_exhaustion_exits_twenty_one_with_c_retry_messages() {
    let tmp = Temp::new();
    let conf = tmp.config(&tmp.0.join("absent.sock"), "");
    for (attempts, retries) in [("1:0", 0), ("3:0", 2)] {
        let mut cmd = binary();
        cmd.arg("-c").arg(&conf).arg(format!("--ping={attempts}"));
        let out = output(cmd).await;
        assert_eq!(out.status.code(), Some(21), "{}", text(&out));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.starts_with("ClamClient: Initial connection failed, Couldn't connect to server. Will try again...\n"));
        assert_eq!(
            stdout.matches("PINGing again in 0 seconds\n").count(),
            retries
        );
        assert!(stdout.ends_with("PING timeout exceeded; No response from clamd\n"));
        assert!(out.stderr.is_empty(), "{}", text(&out));
    }
}
#[tokio::test]
async fn ping_success_means_sent_even_without_a_pong() {
    // Each success does C's discovery ping followed by the requested ping.
    for response in [
        b"".as_slice(),
        b"UNKNOWN COMMAND\0",
        b"ClamAV 1.5.0/test\0",
        b"PONG\0",
    ] {
        let tmp = Temp::new();
        let socket = tmp.0.join("clamd.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let response = response.to_vec();
        let peer = tokio::spawn(async move {
            let mut commands = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) =
                    tokio::time::timeout(Duration::from_secs(2), listener.accept())
                        .await
                        .unwrap()
                        .unwrap();
                let mut command = Vec::new();
                loop {
                    let b = stream.read_u8().await.unwrap();
                    if b == 0 {
                        break;
                    }
                    command.push(b);
                }
                commands.push(command);
                // A client may close immediately after sending, as the C client does.
                let _ = stream.write_all(&response).await;
            }
            commands
        });
        let conf = tmp.config(&socket, "");
        let mut cmd = binary();
        cmd.arg("-c").arg(conf).args(["--ping=1:0", "--verbose"]);
        let out = output(cmd).await;
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
        assert_eq!(out.stdout, b"PONG\n");
        assert!(out.stderr.is_empty(), "{}", text(&out));
        assert_eq!(peer.await.unwrap(), [b"zPING".to_vec(), b"zPING".to_vec()]);
    }
}
// Observe real startup socket traffic, including connections queued just before
// the scanner exits. The stop branch runs only after the accept backlog drains.
async fn ping_startup(args: &[&str]) -> (Output, Vec<Vec<u8>>) {
    let tmp = Temp::new();
    let socket = tmp.0.join("clamd.sock");
    let conf = tmp.config(&socket, "");
    ping_startup_config(&socket, conf, args).await
}
async fn ping_startup_config(
    socket: &std::path::Path,
    conf: PathBuf,
    args: &[&str],
) -> (Output, Vec<Vec<u8>>) {
    ping_startup_with(socket, move |command| {
        command.arg("-c").arg(conf).args(args);
    })
    .await
}
/// As `ping_startup_config`, with the command line assembled by `splice`.
async fn ping_startup_with(
    socket: &std::path::Path,
    splice: impl FnOnce(&mut Command),
) -> (Output, Vec<Vec<u8>>) {
    let listener = tokio::net::UnixListener::bind(socket).unwrap();
    let (done, mut stopped) = tokio::sync::oneshot::channel();
    let peer = tokio::spawn(async move {
        let mut commands = Vec::new();
        loop {
            let (mut stream, _) = tokio::select! {
                biased;
                incoming = listener.accept() => incoming.unwrap(),
                _ = &mut stopped => break,
            };
            let mut command = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    match stream.read_u8().await {
                        Ok(0) | Err(_) => break,
                        Ok(byte) => command.push(byte),
                    }
                }
            })
            .await
            .unwrap();
            commands.push(command);
            let _ = stream.write_all(b"PONG\0").await;
        }
        commands
    });
    let mut cmd = binary();
    splice(&mut cmd);
    let out = output(cmd).await;
    let _ = done.send(());
    (out, peer.await.unwrap())
}
#[tokio::test]
async fn ping_empty_numeric_fields_send_both_pings() {
    for arg in ["--ping=:0", "--ping=1:", "--ping=:"] {
        let (out, commands) = ping_startup(&[arg]).await;
        assert_eq!(out.status.code(), Some(0), "{arg}: {}", text(&out));
        assert_eq!(out.stdout, b"PONG\n");
        assert!(out.stderr.is_empty(), "{}", text(&out));
        assert_eq!(commands, [b"zPING".to_vec(), b"zPING".to_vec()]);
    }
}
#[tokio::test]
async fn ping_empty_string_is_rejected_before_config_loading() {
    let mut cmd = binary();
    cmd.args(["--ping=", "-c", "/definitely/missing/clamonacc.conf"]);
    let out = output(cmd).await;
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"ERROR: Option --ping (-p) requires a non-empty string argument\nERROR: Clamonacc: can't parse command line options\n");
}
#[tokio::test]
async fn ping_malformed_values_warn_only_after_discovery() {
    for (args, field) in [
        (vec!["--ping=bad:0"], "attempt_str"),
        (vec!["--ping=1:bad"], "interval_str"),
        (vec!["--ping=bad:bad"], "interval_str"),
        (vec!["--ping=1:2:3"], "interval_str"),
        (vec!["--wait", "--ping=1:bad"], "interval_str"),
    ] {
        let (out, commands) = ping_startup(&args).await;
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", text(&out));
        assert!(out.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            format!("WARNING: {field} would go past end of buffer\n")
        );
        assert_eq!(commands, [b"zPING".to_vec()]);
    }
}
#[tokio::test]
async fn ping_fanotify_einval_precedes_daemon_contact() {
    let tmp = Temp::new();
    let conf = tmp.config(&tmp.0.join("absent.sock"), "");
    let mut cmd = binary();
    cmd.arg("-c")
        .arg(conf)
        .arg("--ping=1:0")
        .env("FAKE_FANOTIFY", "einval");
    let out = output(cmd).await;
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert_eq!(
        out.stderr,
        b"ERROR: Clamonacc: fanotify_init failed: Invalid argument\n"
    );
}
#[tokio::test]
async fn wait_ping_rechecks_daemon_before_exclusion_gate() {
    let (out, commands) = ping_startup(&["--wait", "--ping=1:0"]).await;
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(
        text(&out).contains("requires --foreground"),
        "{}",
        text(&out)
    );
    // The gate then reads the daemon's UID from a connection of its own, on
    // which nothing is sent.
    assert_eq!(
        commands,
        [
            b"zPING".to_vec(),
            b"zPING".to_vec(),
            b"zPING".to_vec(),
            Vec::new()
        ]
    );
}
#[tokio::test]
async fn wait_retries_past_numeric_flag_value_until_sigterm() {
    let tmp = Temp::new();
    let conf = tmp.config(&tmp.0.join("absent.sock"), "");
    let stdout = File::create(tmp.0.join("stdout")).unwrap();
    let stderr = File::create(tmp.0.join("stderr")).unwrap();
    let child = binary()
        .arg("-c")
        .arg(conf)
        .args(["--foreground", "--wait=1"])
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .unwrap();
    let mut child = Guard(child);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(
        child.0.try_wait().unwrap().is_none(),
        "--wait=1 is a boolean, not a one-second deadline"
    );
    assert!(Command::new("kill")
        .args(["-TERM", &child.0.id().to_string()])
        .status()
        .unwrap()
        .success());
    let out = tokio::task::spawn_blocking(move || child.0.wait().unwrap())
        .await
        .unwrap();
    assert!(out.success());
    assert_eq!(
        fs::read_to_string(tmp.0.join("stdout")).unwrap(),
        "ClamClient: Initial connection failed, Couldn't connect to server. Will try again...\n"
    );
    assert!(fs::read(tmp.0.join("stderr")).unwrap().is_empty());
}
#[tokio::test]
async fn config_unknown_shared_directive_is_rejected_with_line_number() {
    let tmp = Temp::new();
    let conf = tmp.config(&tmp.0.join("absent.sock"), "ThisIsNotAnOption yes\n");
    let mut cmd = binary();
    cmd.arg("-c").arg(&conf);
    let out = output(cmd).await;
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert_eq!(String::from_utf8_lossy(&out.stderr), format!("ERROR: Parse error at {}:3: Unknown option ThisIsNotAnOption\nERROR: Clamonacc: can't parse clamonacc configuration file {}\n", conf.display(), conf.display()));
    assert!(out.stdout.is_empty());
}
/// No exclusion is configured and clamd is reached over its Unix socket: its
/// UID is read from the socket, excluded, and named in one line. The next
/// startup check, --foreground, is then what refuses.
#[tokio::test]
async fn unconfigured_exclusion_is_met_by_clamds_socket_uid_before_the_foreground_check() {
    // Startup connects twice: the discovery ping, then the credential read. A
    // one-shot fake drops its listener after the first, which made the second
    // connect race the drop. This listener stays up for the whole run and
    // answers each ping with PONG.
    let tmp = Temp::new();
    let socket_path = tmp.0.join("clamd.sock");
    let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
    let accepting = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut command = Vec::new();
                while let Ok(b) = stream.read_u8().await {
                    if b == 0 {
                        break;
                    }
                    command.push(b);
                }
                if command == b"zPING" {
                    let _ = stream.write_all(b"PONG\0").await;
                }
            });
        }
    });
    let conf = tmp.config(&socket_path, "");
    let mut cmd = binary();
    cmd.arg("-c").arg(conf);
    let out = output(cmd).await;
    assert_eq!(out.status.code(), Some(2));
    let shown = text(&out);
    let uid = std::os::unix::fs::MetadataExt::uid(&fs::metadata(&socket_path).unwrap());
    assert!(
        out.stdout
            == format!("Clamonacc: excluding clamd's UID {uid}, read from its socket\n").as_bytes(),
        "{shown}"
    );
    assert!(shown.contains("requires --foreground"), "{shown}");
    assert!(
        !shown.contains("at least one of OnAccessExcludeUID"),
        "{shown}"
    );
    assert!(!shown.contains("fanotify_init"));
    accepting.abort();
}
/// The scanner starts with no exclusion configured when clamd is local, and
/// excludes the UID of the daemon's socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scanner_with_no_exclusion_starts_and_excludes_clamds_uid() {
    let tmp = Temp::new();
    let conf = tmp.config(
        &tmp.0.join("clamd.sock"),
        &format!("OnAccessIncludePath {}\n", tmp.0.display()),
    );
    let started = start(&tmp, &conf, &[], None).await;
    let uid = nix_uid();
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(
        started.stdout,
        format!(
            "Clamonacc: excluding clamd's UID {uid}, read from its socket\n{}{STOPPED}",
            watching(&tmp.0)
        )
    );
    assert_eq!(started.stderr, "");
}
fn nix_uid() -> u32 {
    std::fs::metadata("/proc/self").map_or(0, |m| std::os::unix::fs::MetadataExt::uid(&m))
}
/// Holds the watch tree on `incoming` until the file `release` exists beside
/// the configuration, and says so on stdout while it does. The initial sweep
/// never reaches that directory: it arrives by an event afterwards.
struct GatedResolver {
    root: PathBuf,
    release: PathBuf,
}
impl HandleResolver for GatedResolver {
    fn retain_directory(
        &self,
        fd: std::os::fd::BorrowedFd<'_>,
    ) -> Result<clamonacc::fanotify::resolve::DirectoryAnchor, ClamonaccError> {
        use std::os::fd::AsRawFd;
        // The watch tree names the directory by descriptor, not by path.
        let held = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).ok();
        if held
            .as_deref()
            .is_some_and(|held| held.ends_with("incoming"))
        {
            println!("holding");
            let deadline = Instant::now() + Duration::from_secs(20);
            while !self.release.exists() {
                assert!(
                    Instant::now() < deadline,
                    "the watch tree was never released from the directory"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        fd.try_clone_to_owned()
            .map(clamonacc::fanotify::resolve::DirectoryAnchor::Descriptor)
            .map_err(|source| ClamonaccError::Io {
                context: "retaining gated directory identity".into(),
                source,
            })
    }
    fn open_by_handle(&self, _: u64, _: &[u8]) -> Result<OwnedFd, ClamonaccError> {
        Ok(File::open(&self.root).unwrap().into())
    }
    fn mount_root(&self, _: u64) -> Result<PathBuf, ClamonaccError> {
        Ok("/".into())
    }
}
struct Resolver(PathBuf);
impl HandleResolver for Resolver {
    fn open_by_handle(&self, _: u64, _: &[u8]) -> Result<OwnedFd, ClamonaccError> {
        Ok(File::open(&self.0).unwrap().into())
    }
    fn mount_root(&self, _: u64) -> Result<PathBuf, ClamonaccError> {
        Ok("/".into())
    }
}
// This test executable is the injected subprocess. The shipped binary has no
// environment-variable bypass for kernel protection or fake fanotify.
#[tokio::test]
async fn startup_child() {
    let Ok(config) = std::env::var("CLAMONACC_TEST_CONFIG") else {
        return;
    };
    let mode = std::env::var("CLAMONACC_TEST_MODE").unwrap_or_default();
    let root = PathBuf::from(&config).parent().unwrap().to_path_buf();
    let fan = Arc::new(fake_fanotify::FakeFanotify::default());
    let file = File::open(std::env::var("CLAMONACC_TEST_FILE").unwrap()).unwrap();
    let mut metadata = clamonacc::fanotify::decoder::decode(&fake_fanotify::event(
        libc::FAN_OPEN_EXEC_PERM,
        -1,
        &[],
    ))
    .unwrap()
    .remove(0);
    // A known owner must be a live process. The old invented PID 123 relied
    // on vanished-owner fallback and ceased exercising the scan/drain path
    // when the adapter correctly preserved unknown ownership for denial.
    metadata.pid = std::env::var("CLAMONACC_TEST_OWNER_PID")
        .unwrap()
        .parse()
        .unwrap();
    fan.reads.lock().unwrap().push_back(Ok(vec![Event {
        metadata,
        fd: Some(file.into()),
    }]));
    if mode.starts_with("extra") {
        fan.push_group_bytes(
            clamonacc::fanotify::GroupKind::Directory,
            &fake_fanotify::event(
                libc::FAN_CREATE | libc::FAN_ONDIR,
                -1,
                &[fake_fanotify::dfid(2, Some(b"incoming"))],
            ),
        );
    }
    if mode == "skips" {
        // Two new directories the catch-up cannot open, each in a read of
        // its own: one that is already gone and one that turned out to be a
        // regular file. Each is logged and skipped.
        for name in [b"gone".as_slice(), b"file"] {
            fan.push_group_bytes(
                clamonacc::fanotify::GroupKind::Directory,
                &fake_fanotify::event(
                    libc::FAN_CREATE | libc::FAN_ONDIR,
                    -1,
                    &[fake_fanotify::dfid(2, Some(name))],
                ),
            );
        }
        // A real directory is announced after them: the catch-up goes on.
        fan.push_group_bytes(
            clamonacc::fanotify::GroupKind::Directory,
            &fake_fanotify::event(
                libc::FAN_CREATE | libc::FAN_ONDIR,
                -1,
                &[fake_fanotify::dfid(2, Some(b"incoming"))],
            ),
        );
    }
    if mode == "ddd-error" {
        fan.push_group_bytes(
            clamonacc::fanotify::GroupKind::Directory,
            &fake_fanotify::event(libc::FAN_CREATE | libc::FAN_ONDIR, -1, &[]),
        );
    }
    // `default-config` reads both files from their default locations: the
    // missing clamonacc.conf beside the clamd.conf, as after an upgrade.
    let defaults = if mode == "default-config" {
        cli::ConfigDefaults {
            clamonacc: root.join("clamonacc.conf"),
            clamd: PathBuf::from(&config),
        }
    } else {
        cli::compiled_config_defaults()
    };
    let mut args = vec!["--foreground".into()];
    if mode != "default-config" {
        args.extend(["-c".into(), config]);
    }
    if mode == "skips" {
        // A vanished directory is reported at verbose level only.
        args.push("--verbose".into());
    }
    if mode == "sweep-gated" {
        args.push(format!("--log={}", root.join("scanner.log").display()));
    }
    if mode == "extra-verbose" {
        args.push("--verbose".into());
        args.push(format!("--log={}", root.join("scanner.log").display()));
    }
    if mode == "extra-gated" {
        // The directory arrives after the initial sweep, as a new directory
        // does: once the sweep has marked the root, not before.
        let fan = fan.clone();
        let root = root.clone();
        std::thread::spawn(move || {
            while !fan
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| matches!(c, fake_fanotify::Call::Mark { .. }))
            {
                std::thread::sleep(Duration::from_millis(2));
            }
            fs::create_dir_all(root.join("incoming")).unwrap();
            fs::write(root.join("incoming/child"), b"directory child").unwrap();
            fan.push_group_bytes(
                clamonacc::fanotify::GroupKind::Directory,
                &fake_fanotify::event(
                    libc::FAN_CREATE | libc::FAN_ONDIR,
                    -1,
                    &[fake_fanotify::dfid(2, Some(b"incoming"))],
                ),
            );
        });
    }
    if root.join("exclude-list").exists() {
        args.extend([
            "--exclude-list".into(),
            root.join("exclude-list")
                .into_os_string()
                .into_string()
                .unwrap(),
        ]);
    }
    let mounts = vec![clamonacc::fanotify::resolve::Mount {
        fsid: [17, -9],
        mnt_id: 1,
    }];
    let code = if mode.ends_with("-gated") {
        cli::run(
            defaults,
            args,
            fan.clone(),
            Arc::new(GatedResolver {
                root: root.clone(),
                release: root.join("release"),
            }),
            mounts,
        )
        .await
    } else {
        cli::run(
            defaults,
            args,
            fan.clone(),
            Arc::new(Resolver(root.clone())),
            mounts,
        )
        .await
    };
    if mode == "sweep-gated" {
        // Whole when it appears: the test waits for the name.
        let answers: Vec<_> = fan
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter_map(|c| match c {
                fake_fanotify::Call::Respond { response, .. } => Some(format!("{response:?}")),
                _ => None,
            })
            .collect();
        fs::write(root.join("ending"), format!("{code} {answers:?}")).unwrap();
        fs::rename(root.join("ending"), root.join("ended")).unwrap();
        return;
    }
    let calls = fan.calls.lock().unwrap();
    assert_eq!(
        calls
            .iter()
            .filter(|c| matches!(c, fake_fanotify::Call::Respond { .. }))
            .count(),
        1,
        "{calls:?}"
    );
    assert!(
        calls
            .iter()
            .any(|c| matches!(c, fake_fanotify::Call::Mark { .. })),
        "{calls:?}"
    );
    assert_eq!(code, if mode == "ddd-error" { 2 } else { 0 });
    println!("stranded permissions: 0");
}
struct Guard(Child);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreground_startup_scans_and_sigterm_drains() {
    startup_scenario("normal").await;
}
// The catch-up of a new directory waits for the watch tree to have marked it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_catch_up_of_a_new_directory_waits_for_its_mark() {
    startup_scenario("extra-gated").await;
}
// Section 11, case 2: the default clamonacc.conf is missing and clamd.conf
// has the keys. The scanner starts and scans exactly as when clamonacc.conf
// has them, and prints one warning per key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_default_clamonacc_conf_falls_back_to_clamd_conf_with_one_warning_per_key() {
    startup_scenario("default-config").await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigusr2_drains_and_stops_without_reloading_configuration() {
    startup_scenario("usr2").await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn catch_up_prunes_default_clamd_scratch_and_scans_its_sibling() {
    startup_scenario("extra-tmpdir").await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn created_directory_is_resolved_and_extra_scanned() {
    startup_scenario("extra").await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ddd_failure_stops_and_drains_eventloop() {
    startup_scenario("ddd-error").await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extra_scan_obeys_exclude_list_with_non_utf8_directory() {
    startup_scenario("extra-excludes").await;
}
// The C client's verbose lines for queued events: each event read from
// fanotify, and each catch-up it feeds to the scan queue, on stdout and in
// the log, as fanotif.c and inotif.c print them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verbose_names_each_event_queued_for_scanning() {
    startup_scenario("extra-verbose").await;
}
// A directory the catch-up cannot open is logged and skipped, and the one
// after it is still caught up. Before, any failure but ENOENT ended the extra
// runner, and with it the scanner.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unopenable_new_directories_are_logged_and_skipped() {
    startup_scenario("skips").await;
}
async fn startup_scenario(mode: &str) {
    let usr2 = mode == "usr2";
    let tmp = Temp::new();
    let socket = tmp.0.join("clamd.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let (stop, mut stopped) = tokio::sync::oneshot::channel();
    let scans = Arc::new(AtomicUsize::new(0));
    let observed_scans = scans.clone();
    let inside = Arc::new(AtomicUsize::new(0));
    let observed_inside = inside.clone();
    let server = tokio::spawn(async move {
        let mut jobs = tokio::task::JoinSet::new();
        loop {
            tokio::select! { _=&mut stopped=>break, connection=listener.accept()=>{let(mut s,_)=connection.unwrap();let scans=observed_scans.clone();let inside=observed_inside.clone();jobs.spawn(async move {let mut id=0;let mut session=false;loop {let mut cmd=Vec::new();loop {match s.read_u8().await {Ok(0)=>break,Ok(b)=>cmd.push(b),Err(_)=>return};}match cmd.as_slice(){b"zPING"=>{id+=1;let response=if session {format!("{id}: PONG\0")}else{"PONG\0".into()};if s.write_all(response.as_bytes()).await.is_err() {return;}},b"zIDSESSION"=>{id=0;session=true;},b"zINSTREAM"=>{scans.fetch_add(1,Ordering::SeqCst);loop {let n=s.read_u32().await.unwrap();if n==0 {break}let mut bytes=vec![0;n as usize];s.read_exact(&mut bytes).await.unwrap();}id+=1;let response=format!("{id}: stream: OK\0");if s.write_all(response.as_bytes()).await.is_err() {return;}},cmd if cmd.starts_with(b"zCONTSCAN ")||cmd.starts_with(b"zMULTISCAN ")||cmd.starts_with(b"zALLMATCHSCAN ")=>{scans.fetch_add(1,Ordering::SeqCst);inside.fetch_add(usize::from(cmd.ends_with(b"/incoming/child")),Ordering::SeqCst);trace::mark(format!("daemon asked: {}",String::from_utf8_lossy(cmd)));if s.write_all(b"stream: OK\0").await.is_err() {return;}return;},_=>return}}});}}
        }
        while jobs.join_next().await.is_some() {}
    });
    let file = tmp.0.join("sample");
    fs::write(&file, b"clean payload").unwrap();
    let lines = format!(
        "OnAccessExcludeUID 4294967294\nOnAccessIncludePath {}\n",
        tmp.0.display()
    );
    let mut warnings = String::new();
    let conf = if mode == "default-config" {
        // No clamonacc.conf: every OnAccess* key comes from clamd.conf, once.
        let clamd = tmp.0.join("clamd.conf");
        fs::write(
            &clamd,
            format!(
                "LocalSocket {}\nOnAccessMaxThreads 1\n{lines}",
                socket.display()
            ),
        )
        .unwrap();
        for (key, line) in [
            ("OnAccessMaxThreads", 2),
            ("OnAccessExcludeUID", 3),
            ("OnAccessIncludePath", 4),
        ] {
            warnings.push_str(&format!(
                "WARNING: {key} at {}:{line} is deprecated there; move it to {}\n",
                clamd.display(),
                tmp.0.join("clamonacc.conf").display()
            ));
        }
        clamd
    } else {
        tmp.config(&socket, &lines)
    };
    if mode.starts_with("extra") {
        if mode != "extra-gated" {
            fs::create_dir(tmp.0.join("incoming")).unwrap();
            fs::write(tmp.0.join("incoming/child"), b"directory child").unwrap();
        }
        let mut content = fs::read_to_string(&conf).unwrap();
        content.push_str("OnAccessExtraScanning yes\n");
        fs::write(&conf, content).unwrap();
    }
    if mode == "skips" {
        fs::create_dir(tmp.0.join("incoming")).unwrap();
        fs::write(tmp.0.join("incoming/child"), b"directory child").unwrap();
        // Neither a directory nor a regular file, which would be scanned.
        std::os::unix::net::UnixListener::bind(tmp.0.join("file")).unwrap();
    }
    if mode == "extra-excludes" {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let excluded = tmp
            .0
            .join("incoming")
            .join(std::ffi::OsString::from_vec(b"skip-\xff".to_vec()));
        fs::create_dir(&excluded).unwrap();
        fs::write(excluded.join("ignored"), b"must not scan").unwrap();
        let mut bytes = excluded.as_os_str().as_bytes().to_vec();
        bytes.push(b'\n');
        fs::write(tmp.0.join("exclude-list"), bytes).unwrap();
    }
    let stdout = File::create(tmp.0.join("stdout")).unwrap();
    let stderr = File::create(tmp.0.join("stderr")).unwrap();
    let mut command = Command::new(std::env::current_exe().unwrap());
    if mode == "extra-tmpdir" {
        let scratch = tmp.0.join("incoming/scratch");
        fs::create_dir(&scratch).unwrap();
        fs::write(scratch.join("work"), b"scratch file").unwrap();
        command.env("TMPDIR", scratch);
    }
    let child = command
        .args(["--exact", "startup_child", "--nocapture"])
        .env("CLAMONACC_TEST_CONFIG", &conf)
        .env("CLAMONACC_TEST_MODE", mode)
        .env("CLAMONACC_TEST_FILE", file)
        .env("CLAMONACC_TEST_OWNER_PID", std::process::id().to_string())
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .unwrap();
    let mut child = Guard(child);
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let log = fs::read_to_string(tmp.0.join("stdout")).unwrap();
        if log.contains("watching") {
            break;
        }
        if let Some(status) = child.0.try_wait().unwrap() {
            panic!(
                "child exited {status}: {log} {}",
                fs::read_to_string(tmp.0.join("stderr")).unwrap()
            );
        }
        assert!(Instant::now() < deadline, "never watching: {log}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    if mode == "extra-gated" {
        // The watch tree is held on the new directory, so its mark is not in
        // place. The catch-up lists the directory, and until the mark is there
        // what is created in it raises no event: a listing taken now could
        // miss the file for good.
        loop {
            let shown = fs::read_to_string(tmp.0.join("stdout")).unwrap_or_default();
            if shown.contains("holding") {
                break;
            }
            if let Some(status) = child.0.try_wait().unwrap() {
                panic!(
                    "child exited {status}: {shown} {}",
                    fs::read_to_string(tmp.0.join("stderr")).unwrap()
                );
            }
            assert!(
                Instant::now() < deadline,
                "the watch tree never reached the directory: {shown}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        trace::mark("parent: saw 'holding' in the child's stdout");
        tokio::time::sleep(Duration::from_millis(500)).await;
        trace::mark(format!(
            "parent: 500 ms hold over; inside={} scans={}",
            inside.load(Ordering::SeqCst),
            scans.load(Ordering::SeqCst)
        ));
        if inside.load(Ordering::SeqCst) != 0 {
            let context = format!(
                "mode extra-gated; child pid {}; stdout:\n{}\nstderr:\n{}",
                child.0.id(),
                fs::read_to_string(tmp.0.join("stdout")).unwrap_or_default(),
                fs::read_to_string(tmp.0.join("stderr")).unwrap_or_default()
            );
            trace::keep(
                "the_catch_up_of_a_new_directory_waits_for_its_mark",
                &context,
            );
        }
        assert_eq!(
            inside.load(Ordering::SeqCst),
            0,
            "the catch-up scanned the directory before its mark was in place"
        );
        fs::write(tmp.0.join("release"), b"").unwrap();
    }
    if usr2 {
        // A stopped scanner never opens another generation, even when its
        // config has become invalid. The admitted permission still settles.
        fs::write(&conf, "UnknownDirective yes\n").unwrap();
    }
    if mode == "default-config" {
        assert_eq!(
            fs::read_to_string(tmp.0.join("stderr")).unwrap_or_default(),
            warnings,
            "one warning per key, naming the file to move it to"
        );
    }
    if mode != "ddd-error" {
        let required = if mode.starts_with("extra") || mode == "skips" {
            2
        } else {
            1
        };
        while scans.load(Ordering::SeqCst) < required {
            assert!(
                Instant::now() < deadline,
                "did not scan required {required} files: {} {}",
                fs::read_to_string(tmp.0.join("stdout")).unwrap_or_default(),
                fs::read_to_string(tmp.0.join("stderr")).unwrap_or_default()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(Command::new("kill")
            .args([
                if usr2 { "-USR2" } else { "-TERM" },
                &child.0.id().to_string()
            ])
            .status()
            .unwrap()
            .success());
    }
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(
                status.success(),
                "{} {}",
                fs::read_to_string(tmp.0.join("stdout")).unwrap(),
                fs::read_to_string(tmp.0.join("stderr")).unwrap()
            );
            break;
        }
        assert!(Instant::now() < deadline, "shutdown stranded");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(fs::read_to_string(tmp.0.join("stdout"))
        .unwrap()
        .contains("stranded permissions: 0"));
    stop.send(()).unwrap();
    server.await.unwrap();
    if mode == "extra-tmpdir" {
        assert_eq!(inside.load(Ordering::SeqCst), 1, "sibling was not scanned");
    }
    if matches!(mode, "extra-excludes" | "extra-tmpdir") {
        assert_eq!(
            scans.load(Ordering::SeqCst),
            2,
            "excluded subtree reached clamd"
        );
    }
    if mode == "extra-verbose" {
        let stdout = fs::read_to_string(tmp.0.join("stdout")).unwrap();
        let log = fs::read_to_string(tmp.0.join("scanner.log")).unwrap();
        for line in [
            "ClamFanotif: attempting to feed consumer queue\n",
            "ClamInotif: attempting to feed consumer queue\n",
        ] {
            assert!(stdout.contains(line), "stdout: {stdout}");
            assert!(log.contains(line), "log: {log}");
        }
    }
    if mode == "normal" {
        // Without --verbose there is nothing of the kind.
        let shown = fs::read_to_string(tmp.0.join("stdout")).unwrap();
        assert!(!shown.contains("attempting to feed"), "{shown}");
    }
    if mode == "skips" {
        let shown = |name: &str| format!("'{}'", tmp.0.join(name).display());
        // A directory that is there and cannot be opened stays unscanned: a
        // warning, and the only one on stderr.
        assert_eq!(
            fs::read_to_string(tmp.0.join("stderr")).unwrap(),
            format!(
                "WARNING: Clamonacc: skipped catch-up scan of {}: Not a directory\n",
                shown("file")
            )
        );
        // A directory that is already gone leaves nothing unscanned: a verbose
        // line, on stdout.
        assert!(
            fs::read_to_string(tmp.0.join("stdout"))
                .unwrap()
                .contains(&format!(
                    "Clamonacc: skipped catch-up scan of {}: No such file or directory\n",
                    shown("gone")
                )),
            "a vanished directory is a verbose line"
        );
    }
}

#[tokio::test]
async fn non_foreground_is_refused_and_log_file_is_written() {
    // `--log-file` is not a C option (getopt prefix-matches it to
    // CLAMSCAN-only `log-file-type`): it must be refused with the unknown
    // option diagnostics, never parsed as an alias of `--log`.
    for flag in ["--log-file", "--log"] {
        let peer = fake_clamd::FakeClamd::start(Vec::new(), false);
        let tmp = Temp::new();
        // The refusal case never reaches the daemon: point it at the live
        // peer anyway so a parsing bug that contacts clamd is caught by
        // finish() timing out below.
        let conf = tmp.config(&peer.path, "OnAccessExcludeRootUID yes\n");
        let log = tmp.0.join("scanner.log");
        let mut cmd = binary();
        cmd.arg("-c").arg(conf).arg(flag).arg(&log);
        let out = output(cmd).await;
        assert_eq!(out.status.code(), Some(2));
        let reported = text(&out);
        if flag == "--log" {
            assert!(reported.contains("requires --foreground"), "{}", reported);
            assert!(fs::read_to_string(log)
                .unwrap()
                .contains("requires --foreground"));
            peer.finish().await;
        } else {
            assert!(
                reported.contains("unrecognized option `--log-file'")
                    && reported.contains("ERROR: Unknown option passed"),
                "{}",
                reported
            );
            assert!(!log.exists(), "refused startup must not open a log file");
            // The same refusal holds for --debug alone (a CLAMSCAN/CLAMD-only
            // option the C binary warns about and skips): parsing order must
            // not hide it behind the --log-file failure above.
            let conf2 = tmp.config(&peer.path, "OnAccessExcludeRootUID yes\n");
            let mut cmd2 = binary();
            cmd2.arg("-c").arg(&conf2).arg("--debug");
            let out2 = output(cmd2).await;
            assert_eq!(out2.status.code(), Some(2));
            assert!(
                text(&out2).contains("unrecognized option `--debug'"),
                "{}",
                text(&out2)
            );
            drop(peer);
        }
    }
}
#[tokio::test]
async fn sigterm_interrupts_startup_wait_without_waiting_for_deadline() {
    let tmp = Temp::new();
    let conf = tmp.config(&tmp.0.join("absent.sock"), "");
    let log = tmp.0.join("scanner.log");
    let child = binary()
        .arg("-c")
        .arg(conf)
        .arg("--wait=1")
        .arg("--log")
        .arg(&log)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut child = Guard(child);
    let start = Instant::now();
    while !log.exists() {
        assert!(start.elapsed() < Duration::from_secs(3));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(Command::new("kill")
        .args(["-TERM", &child.0.id().to_string()])
        .status()
        .unwrap()
        .success());
    let start = Instant::now();
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "SIGTERM stranded startup wait"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
/// The C client blocks every signal but its stop signals, so a hangup, a
/// quit, SIGUSR1 or a broken pipe leaves it scanning; so must this one, and it
/// must still stop with status 0 on SIGTERM.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unused_signals_are_ignored_and_sigterm_still_stops_the_scanner_with_status_zero() {
    let tmp = Temp::new();
    let socket = tmp.0.join("clamd.sock");
    let (stop, server, _) = clamd(&socket, false);
    let conf = tmp.config(
        &socket,
        &format!("{OWNER}OnAccessIncludePath {}\n", tmp.0.display()),
    );
    let shown = tmp.0.join("child-stdout");
    let mut child = Guard(
        binary()
            .arg("-c")
            .arg(conf)
            .arg("--foreground")
            .stdout(File::create(&shown).unwrap())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while !fs::read_to_string(&shown)
        .unwrap_or_default()
        .contains("ClamInotif: watching")
    {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "exited during startup"
        );
        assert!(Instant::now() < deadline, "the scanner never came up");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let pid = child.0.id().to_string();
    for name in [
        "-USR1", "-HUP", "-QUIT", "-PIPE", "-ALRM", "-VTALRM", "-PROF", "-XCPU", "-XFSZ", "-IO",
        "-PWR", "-STKFLT", "-TRAP", "-USR1",
    ] {
        assert!(Command::new("kill")
            .args([name, &pid])
            .status()
            .unwrap()
            .success());
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "the scanner died of SIG{}",
            &name[1..]
        );
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        child.0.try_wait().unwrap().is_none(),
        "the scanner died of an ignored signal"
    );
    let log = fs::read_to_string(&shown).unwrap();
    assert!(!log.contains("stopped"), "{log}");
    assert!(Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .unwrap()
        .success());
    let status = tokio::task::spawn_blocking(move || child.0.wait().unwrap())
        .await
        .unwrap();
    assert_eq!(status.code(), Some(0), "{status}");
    stop.send(true).unwrap();
    server.await.unwrap();
}
#[test]
fn live_mount_adapter_snapshots_unprivileged_roots_and_rejects_bad_handles() {
    let resolver = clamonacc::fanotify::live_handles::LinuxHandleResolver::default();
    let tmp = Temp::new();
    let mounts = resolver
        .register_roots(std::slice::from_ref(&tmp.0))
        .unwrap();
    assert_eq!(mounts.len(), 1);
    assert!(mounts[0].mnt_id > 0);
    assert!(tmp
        .0
        .starts_with(resolver.mount_root(mounts[0].mnt_id).unwrap()));
    let error = resolver.open_by_handle(mounts[0].mnt_id, &[0]).unwrap_err();
    assert!(error.to_string().contains("invalid file handle"));
}

#[tokio::test]
async fn wait_retries_until_delayed_socket_exists_then_proceeds() {
    let tmp = Temp::new();
    let expected = tmp.0.join("delayed.sock");
    let conf = tmp.config(&expected, "");
    let start = Instant::now();
    let (release, finished) = tokio::sync::oneshot::channel::<()>();
    let peer = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let listener = tokio::net::UnixListener::bind(expected).unwrap();
        let stamp = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        };
        trace::mark(format!("{} listener bound", stamp()));
        let mut commands = Vec::new();
        // The successful retry is followed by normal startup discovery.
        for _ in 0..2 {
            let (mut stream, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
                .await
                .unwrap()
                .unwrap();
            let mut command = Vec::new();
            loop {
                let b = stream.read_u8().await.unwrap();
                if b == 0 {
                    break;
                }
                command.push(b);
            }
            trace::mark(format!(
                "{} command {} {:?}",
                stamp(),
                commands.len() + 1,
                command
            ));
            commands.push(command);
        }
        // Credential discovery makes a further connection without a command.
        // Keep this fixture alive through the child's full startup path. The
        // timeout bounds cleanup if the command fails before releasing it.
        let _ = tokio::time::timeout(Duration::from_secs(30), finished).await;
        trace::mark(format!("{} dropping listener", stamp()));
        drop(listener);
        trace::mark(format!("{} listener dropped", stamp()));
        commands
    });
    let mut cmd = binary();
    cmd.arg("-c").arg(conf).arg("--wait=1");
    let out = output(cmd).await;
    trace::mark(format!(
        "{} child command completed",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = release.send(());
    trace::keep(
        "delayed-socket",
        &format!("status={:?} output={}", out.status, text(&out)),
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(start.elapsed() >= Duration::from_millis(150));
    assert!(
        text(&out).contains("requires --foreground"),
        "{}",
        text(&out)
    );
    assert_eq!(peer.await.unwrap(), [b"zPING".to_vec(), b"zPING".to_vec()]);
}
#[tokio::test]
async fn watch_root_symlink_is_refused_before_fanotify() {
    let tmp = Temp::new();
    let link = tmp.0.join("link");
    std::os::unix::fs::symlink(&tmp.0, &link).unwrap();
    let peer = fake_clamd::FakeClamd::start(Vec::new(), false);
    let conf = tmp.config(
        &peer.path,
        &format!(
            "OnAccessExcludeRootUID yes\nOnAccessIncludePath {}\n",
            link.display()
        ),
    );
    let mut cmd = binary();
    cmd.arg("-c").arg(conf).arg("--foreground");
    let out = output(cmd).await;
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out).contains("physical directory"), "{}", text(&out));
    assert!(!text(&out).contains("fanotify_init"));
    peer.finish().await;
}

/// The limit of open files the scans need is checked at startup: one too low is
/// named on stderr and in the log, with one that is enough.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_limit_of_open_files_too_low_for_the_scans_is_warned_about() {
    let started = |limit: u64| async move {
        let tmp = Temp::new();
        let socket = tmp.0.join("clamd.sock");
        let (stop, server, _) = clamd(&socket, false);
        let conf = tmp.config(
            &socket,
            &format!("{OWNER}OnAccessIncludePath {}\n", tmp.0.display()),
        );
        let (shown, reported) = (tmp.0.join("child-stdout"), tmp.0.join("child-stderr"));
        let log = tmp.0.join("scanner.log");
        let scanner = binary();
        let mut limited = Command::new("sh");
        limited
            .args(["-c", "ulimit -n \"$0\" && exec \"$@\""])
            .arg(limit.to_string())
            .arg(scanner.get_program())
            .arg("-c")
            .arg(conf)
            .arg("--foreground")
            .arg("--log")
            .arg(&log)
            .stdout(File::create(&shown).unwrap())
            .stderr(File::create(&reported).unwrap());
        for (name, value) in scanner.get_envs() {
            if let Some(value) = value {
                limited.env(name, value);
            }
        }
        let mut child = Guard(limited.spawn().unwrap());
        let deadline = Instant::now() + Duration::from_secs(10);
        while !fs::read_to_string(&shown)
            .unwrap_or_default()
            .contains("ClamInotif: watching")
        {
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "exited during startup: {}",
                fs::read_to_string(&reported).unwrap_or_default()
            );
            assert!(Instant::now() < deadline, "the scanner never came up");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop(child);
        let _ = stop.send(true);
        let _ = server.await;
        (
            fs::read_to_string(&reported).unwrap(),
            fs::read_to_string(&log).unwrap(),
        )
    };
    let (reported, logged) = started(200).await;
    let warning = reported
        .lines()
        .find(|line| line.contains("the limit of 200 open files is too low"))
        .unwrap_or_else(|| panic!("{reported}"));
    assert!(logged.contains(warning), "{logged}");
    let enough = warning.rsplit(' ').next().unwrap().parse().unwrap();
    let (reported, _) = started(enough).await;
    assert!(!reported.contains("open files"), "{enough}: {reported}");
}
/// With nobody to take the diagnostic, the log file still gets the reason and
/// the exit status is still the error's.
#[tokio::test]
async fn an_error_exit_with_an_unwritable_stderr_is_logged_and_keeps_its_status() {
    let tmp = Temp::new();
    let conf = tmp.config(&tmp.0.join("clamd.sock"), "OnAccessExcludeUID 0\n");
    let log = tmp.0.join("scanner.log");
    let status = binary()
        .arg("-c")
        .arg(conf)
        .arg("--foreground")
        .arg("--log")
        .arg(&log)
        .env("FAKE_FANOTIFY", "eperm")
        .stdout(std::process::Stdio::null())
        .stderr(
            fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap(),
        )
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(2));
    let logged = fs::read_to_string(&log).unwrap();
    assert!(logged.contains("fanotify_init failed"), "{logged}");
}
#[tokio::test]
async fn fanotify_eperm_precedes_daemon_contact_and_exclusion_gate() {
    let tmp = Temp::new();
    let socket = tmp.0.join("clamd.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let conf = tmp.config(&socket, "OnAccessExcludeUID 0\n");
    let mut cmd = binary();
    cmd.arg("-c")
        .arg(conf)
        .arg("--foreground")
        .env("FAKE_FANOTIFY", "eperm");
    let out = output(cmd).await;
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"ERROR: Clamonacc: fanotify_init failed: Operation not permitted\nERROR: Clamonacc: clamonacc must have elevated permissions ... exiting ...\n");
    assert!(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err()
    );
}

// Source C accepts configured owner names even when NSS has no such account;
// ordinary fanotify marks determine admissibility when DDD is disabled.
fn admission_case(case: &str) {
    let command = binary();
    let preload = command
        .get_envs()
        .find(|(key, _)| *key == "LD_PRELOAD")
        .and_then(|(_, value)| value)
        .unwrap();
    let result = Command::new("python3")
        .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/admission.py"))
        .arg(env!("CARGO_BIN_EXE_clamonacc"))
        .arg(preload)
        .arg(case)
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", text(&result));
}
#[test]
fn unknown_owner_does_not_prevent_startup() {
    admission_case("unknown-owner");
}
#[test]
fn unknown_owner_no_include_reaches_fanotify_setup() {
    admission_case("unknown-owner-no-include");
}
#[test]
fn no_include_is_reported_after_client_setup() {
    admission_case("no-include");
}
#[test]
fn disabled_ddd_accepts_regular_file_marks() {
    admission_case("regular-file");
}
#[test]
fn disabled_ddd_defers_missing_path_to_mark_syscall() {
    admission_case("missing-path");
}
#[test]
fn disabled_ddd_does_not_announce_recursive_watch() {
    admission_case("disabled-ddd");
}
#[test]
fn ddd_skips_root_and_remains_alive() {
    admission_case("root-skipped");
}
#[test]
fn missing_watch_list_stops_ddd_but_keeps_content_loop() {
    admission_case("watch-list-missing");
}
#[test]
fn missing_exclude_list_stops_ddd_but_keeps_content_loop() {
    admission_case("exclude-list-missing");
}

#[test]
fn mount_prevention_refusal_follows_client_setup() {
    admission_case("mount-prevention");
}

// C client discovery has the same public failure for absent and stale sockets.
// These reach the packaged main; only privileged fanotify syscalls are replaced.
async fn unreachable_socket(stale: bool) {
    let tmp = Temp::new();
    let socket = tmp.0.join("unreachable.sock");
    if stale {
        drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
    }
    let conf = tmp.config(&socket, "");
    let mut cmd = binary();
    cmd.arg("-c").arg(conf).arg("-F");
    let out = output(cmd).await;
    let diagnostic = "ERROR: ClamClient: Could not connect to clamd, Couldn't connect to server\nERROR: Clamonacc: daemon is local, but a connection could not be established\n";
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(out.stdout.is_empty(), "{}", text(&out));
    assert_eq!(out.stderr, diagnostic.as_bytes());
}
#[tokio::test]
async fn missing_local_socket_preserves_source_diagnostic() {
    unreachable_socket(false).await;
}
#[tokio::test]
async fn refused_local_socket_preserves_source_diagnostic() {
    unreachable_socket(true).await;
}

fn action_setup_case(case: &str) {
    let command = binary();
    let preload = command
        .get_envs()
        .find(|(key, _)| *key == "LD_PRELOAD")
        .and_then(|(_, value)| value)
        .unwrap();
    let result = Command::new("python3")
        .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/action_setup.py"))
        .arg(env!("CARGO_BIN_EXE_clamonacc"))
        .arg(preload)
        .arg(case)
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", text(&result));
}
#[test]
fn copy_file_rejects_before_watch_admission() {
    action_setup_case("copy-file");
}
#[test]
fn move_file_rejects_before_watch_admission() {
    action_setup_case("move-file");
}
#[test]
fn copy_missing_logs_and_keeps_scanner_alive() {
    action_setup_case("copy-missing");
}
#[test]
fn move_missing_logs_and_keeps_scanner_alive() {
    action_setup_case("move-missing");
}
#[test]
fn move_registration_precedes_copy_and_remove() {
    action_setup_case("move-precedence");
}
#[test]
fn copy_registration_precedes_remove() {
    action_setup_case("copy-precedence");
}
#[test]
fn valid_move_ignores_invalid_copy() {
    action_setup_case("valid-move");
}
#[test]
fn unresolved_move_never_falls_back_to_copy_or_remove() {
    action_setup_case("missing-move");
}
#[test]
fn ping_exits_before_action_setup() {
    action_setup_case("ping");
}

#[path = "build_identity/mod.rs"]
mod build_identity;

#[path = "signal_contract/mod.rs"]
mod signal_contract;

#[test]
fn regex_excluded_standalone_root_reports_admission_failure_and_stays_alive() {
    admission_case("regex-root-excluded");
}
#[test]
fn nonmatching_regex_preserves_both_watch_groups() {
    admission_case("regex-root-not-matched");
}

#[test]
fn watch_list_symlink_root_retains_physical_path_guard() {
    admission_case("watch-list-symlink");
}

const EXTRA_SCANNING: &str =
    "WARNING: Ignoring deprecated option OnAccessExtraScanning: files in a new directory and files renamed into a watched one are always scanned on arrival (this needs dynamic directory determination)\n";

// clamonacc.conf and clamd.conf: the cases of the configuration
// split, through the shipped entrypoint.

#[tokio::test]
async fn keys_only_in_clamonacc_conf_are_used_and_nothing_is_warned() {
    let tmp = Temp::new();
    let socket = tmp.0.join("clamd.sock");
    let (conf, _) = conf_pair(
        &tmp,
        &format!(
            "OnAccessMaxThreads 1\nOnAccessExcludeUID 4294967294\nOnAccessIncludePath {}\n",
            tmp.0.display()
        ),
        &format!(
            "LocalSocket {}\nDatabaseDirectory /var/lib/clamav\n",
            socket.display()
        ),
    );
    let (out, commands) = ping_startup_config(&socket, conf, &["-F", "--ping=1:0"]).await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert_eq!(out.stdout, b"PONG\n");
    assert_eq!(
        out.stderr, b"",
        "a file that holds only clamonacc's keys warns about nothing"
    );
    assert_eq!(commands, [b"zPING".to_vec(), b"zPING".to_vec()]);
}

#[tokio::test]
async fn a_key_set_in_both_files_comes_from_clamonacc_conf_and_the_clamd_line_is_ignored() {
    let tmp = Temp::new();
    let socket = tmp.0.join("clamd.sock");
    let (conf, clamd) = conf_pair(
        &tmp,
        "OnAccessMaxThreads 1\nOnAccessExcludeUID 4294967294\n",
        &format!(
            "LocalSocket {}\nOnAccessMaxThreads 7\nOnAccessExcludeUID 1\nOnAccessIncludePath /home\n",
            socket.display()
        ),
    );
    let (out, _) = ping_startup_config(&socket, conf.clone(), &["-F", "--ping=1:0"]).await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert_eq!(out.stdout, b"PONG\n");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!(
            "WARNING: ignoring OnAccessMaxThreads at {}:2; {} sets it\n\
             WARNING: ignoring OnAccessExcludeUID at {}:3; {} sets it\n\
             WARNING: OnAccessIncludePath at {}:4 is deprecated there; move it to {}\n",
            clamd.display(),
            conf.display(),
            clamd.display(),
            conf.display(),
            clamd.display(),
            conf.display()
        )
    );
}

#[tokio::test]
async fn deprecation_warnings_reach_stderr_and_an_open_log_file() {
    let tmp = Temp::new();
    let socket = tmp.0.join("clamd.sock");
    let (conf, clamd) = conf_pair(
        &tmp,
        "",
        &format!("LocalSocket {}\nOnAccessMaxThreads 3\n", socket.display()),
    );
    let log = tmp.0.join("scanner.log");
    let flag = format!("--log={}", log.display());
    let (out, _) = ping_startup_config(&socket, conf.clone(), &["-F", "--ping=1:0", &flag]).await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let warning = format!(
        "WARNING: OnAccessMaxThreads at {}:2 is deprecated there; move it to {}\n",
        clamd.display(),
        conf.display()
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), warning);
    let logged = fs::read_to_string(&log).unwrap();
    assert!(logged.contains(&warning), "{logged}");
}

// `-c clamd.conf` is how every release before the split was started, and the
// invocation the rig's harness still uses. Section 11, case 4, as the scanner's
// users meet it: the file is read as what it is, and the scanner starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn config_flag_naming_a_clamd_conf_starts_the_scanner_with_a_deprecation_warning() {
    let tmp = Temp::new();
    // The rig's clamd.conf with its paths moved into the fixture: the socket
    // and the OnAccess* lines in one file, and a line clamonacc has never
    // heard of, as clamd's file may have.
    let clamd = tmp.0.join("clamd.conf");
    fs::write(
        &clamd,
        format!(
            "LocalSocket {}\n\
             LocalSocketMode 666\n\
             DatabaseDirectory /var/lib/clamav\n\
             TemporaryDirectory {}\n\
             Foreground yes\n\
             LogFile {}\n\
             LogTime yes\n\
             LogVerbose yes\n\
             User clamav\n\
             {OWNER}\
             OnAccessIncludePath {}\n\
             CVDCertsDirectory /etc/clamav/certs\n\
             LogClean yes\n\
             LogFileMaxSize 0\n\
             SomeFutureClamdKey yes\n",
            tmp.0.join("clamd.sock").display(),
            tmp.0.join("tmp").display(),
            tmp.0.join("clamd.log").display(),
            tmp.0.display()
        ),
    )
    .unwrap();
    fs::create_dir(tmp.0.join("tmp")).unwrap();
    let started = start(&tmp, &clamd, &[], None).await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.stdout, format!("{}{STOPPED}", watching(&tmp.0)));
    let own = tmp.0.join("default-clamonacc.conf");
    assert_eq!(
        started.stderr,
        format!(
            "WARNING: --config-file names clamd's configuration file {clamd}, which states LocalSocket at line 1. \
             Naming clamd.conf there is deprecated: the file is read as clamd.conf, and clamonacc's own file is {own}\n\
             WARNING: OnAccessExcludeUID at {clamd}:10 is deprecated there; move it to {own}\n\
             WARNING: OnAccessIncludePath at {clamd}:11 is deprecated there; move it to {own}\n",
            clamd = clamd.display(),
            own = own.display()
        )
    );
    assert_eq!(sorted(&started.marks), watched(&tmp.0));
    // clamd's LogFile is clamd's own: clamonacc opened no log.
    assert!(!tmp.0.join("clamd.log").exists());
}

// A file named clamonacc.conf that states clamd's socket: the OnAccess* lines
// and the lines starting with LocalSocket, lifted out of clamd.conf. It is
// not read as clamonacc.conf, which has no socket setting of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_clamonacc_conf_that_states_clamds_socket_is_read_as_clamd_conf() {
    let tmp = Temp::new();
    let conf = tmp.0.join("clamonacc.conf");
    fs::write(
        &conf,
        format!(
            "LocalSocket {}\n\
             LocalSocketMode 666\n\
             {OWNER}\
             OnAccessIncludePath {}\n",
            tmp.0.join("clamd.sock").display(),
            tmp.0.display()
        ),
    )
    .unwrap();
    let started = start(&tmp, &conf, &[], None).await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.stdout, format!("{}{STOPPED}", watching(&tmp.0)));
    let own = tmp.0.join("default-clamonacc.conf");
    assert_eq!(
        started.stderr,
        format!(
            "WARNING: --config-file names clamd's configuration file {conf}, which states LocalSocket at line 1. \
             Naming clamd.conf there is deprecated: the file is read as clamd.conf, and clamonacc's own file is {own}\n\
             WARNING: OnAccessExcludeUID at {conf}:3 is deprecated there; move it to {own}\n\
             WARNING: OnAccessIncludePath at {conf}:4 is deprecated there; move it to {own}\n",
            conf = conf.display(),
            own = own.display()
        )
    );
    assert_eq!(sorted(&started.marks), watched(&tmp.0));
}

// The shipped entrypoint, with the long spelling of the flag. The compiled
// default clamonacc.conf has to be absent here, as it is on a machine that
// has not installed the split.
#[tokio::test]
async fn config_file_flag_naming_clamds_file_reaches_clamd_through_its_socket() {
    let own = cli::compiled_config_defaults().clamonacc;
    assert!(
        !own.exists(),
        "{} exists on this machine; this test needs the default to be absent",
        own.display()
    );
    let tmp = Temp::new();
    let socket = tmp.0.join("clamd.sock");
    let conf = tmp.0.join("clamonacc.conf");
    fs::write(
        &conf,
        format!(
            "LocalSocket {}\nLocalSocketMode 666\nOnAccessMaxThreads 1\n{OWNER}",
            socket.display()
        ),
    )
    .unwrap();
    let (out, commands) = ping_startup_with(&socket, |command| {
        command
            .arg("-F")
            .arg(format!("--config-file={}", conf.display()))
            .arg("--ping=1:0");
    })
    .await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert_eq!(out.stdout, b"PONG\n");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!(
            "WARNING: --config-file names clamd's configuration file {conf}, which states LocalSocket at line 1. \
             Naming clamd.conf there is deprecated: the file is read as clamd.conf, and clamonacc's own file is {own}\n\
             WARNING: OnAccessMaxThreads at {conf}:3 is deprecated there; move it to {own}\n\
             WARNING: OnAccessExcludeUID at {conf}:4 is deprecated there; move it to {own}\n",
            conf = conf.display(),
            own = own.display()
        )
    );
    assert_eq!(commands, [b"zPING".to_vec(), b"zPING".to_vec()]);
}

// Section 11, case 5, where it applies: a file that names clamd's file with
// ClamdConfig is clamonacc's own, and a socket setting in it would look
// authoritative and be ignored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_clamonacc_conf_that_names_a_clamd_conf_is_refused_for_its_socket_line() {
    for first in [false, true] {
        for (name, value) in [
            ("LocalSocket", "/run/clamd.sock"),
            ("TCPSocket", "3310"),
            ("TCPAddr", "any"),
        ] {
            let tmp = Temp::new();
            let conf = tmp.0.join("clamonacc.conf");
            let names = format!("ClamdConfig {}\n", tmp.0.join("clamd.conf").display());
            let socket = format!("{name} {value}\n");
            fs::write(
                &conf,
                if first {
                    socket + &names
                } else {
                    names + &socket
                },
            )
            .unwrap();
            let line = if first { 1 } else { 2 };
            let started = start(&tmp, &conf, &[], None).await;
            assert_eq!(started.code, 2, "{first} {name}: {}", started.stderr);
            assert_eq!(started.stdout, "", "{first} {name}");
            assert_eq!(
                started.stderr,
                format!(
                    "ERROR: Parse error at {conf}:{line}: Unknown option {name}\n\
                     ERROR: Clamonacc: {name} is a clamd.conf setting; name clamd's file with ClamdConfig instead\n\
                     ERROR: Clamonacc: can't parse clamonacc configuration file {conf}\n",
                    conf = conf.display()
                ),
                "{first} {name}"
            );
            assert!(
                started.marks.is_empty(),
                "{first} {name}: {:?}",
                started.marks
            );
        }
    }
}

// clamd's settings that are not the socket do not make a file clamd's.
#[tokio::test]
async fn clamd_settings_are_refused_in_clamonacc_conf() {
    for (name, value) in [
        ("TemporaryDirectory", "/tmp"),
        ("StreamMaxLength", "25M"),
        ("Foreground", "yes"),
        ("DatabaseDirectory", "/var/lib/clamav"),
        ("User", "clamav"),
        ("LocalSocketMode", "666"),
    ] {
        let tmp = Temp::new();
        let conf = tmp.0.join("clamonacc.conf");
        fs::write(&conf, format!("{name} {value}\n")).unwrap();
        let shown = conf.display();
        let mut cmd = binary();
        cmd.arg("-c").arg(&conf).arg("--help");
        let out = output(cmd).await;
        assert_eq!(out.status.code(), Some(2), "{name}: {}", text(&out));
        assert!(out.stdout.is_empty(), "{name}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            format!(
                "ERROR: Parse error at {shown}:1: Unknown option {name}\n\
                 ERROR: Clamonacc: {name} is a clamd.conf setting; name clamd's file with ClamdConfig instead\n\
                 ERROR: Clamonacc: can't parse clamonacc configuration file {shown}\n"
            ),
            "{name}"
        );
    }
}

// As before the split, and as in every ClamAV configuration file: an
// `Example` line is refused, and so is a typo in an OnAccess* name, which
// names its line there as it does when the file is named with ClamdConfig.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn example_and_unknown_onaccess_names_are_fatal_in_a_clamd_conf_named_with_the_flag() {
    for (lines, parse_error) in [
        ("Example\n", None),
        (
            "# Example\nOnAccessExcludeUIDD 5\n",
            Some((3, "OnAccessExcludeUIDD")),
        ),
    ] {
        let tmp = Temp::new();
        let clamd = tmp.0.join("clamd.conf");
        fs::write(
            &clamd,
            format!(
                "LocalSocket {}\n{lines}",
                tmp.0.join("clamd.sock").display()
            ),
        )
        .unwrap();
        let mut expected = String::new();
        if let Some((line, name)) = parse_error {
            expected.push_str(&format!(
                "ERROR: Parse error at {}:{line}: Unknown option {name}\n",
                clamd.display()
            ));
        }
        expected.push_str(&format!(
            "ERROR: Clamonacc: can't parse clamd configuration file {}\n",
            clamd.display()
        ));
        let started = start(&tmp, &clamd, &[], None).await;
        assert_eq!(started.code, 2, "{lines}");
        assert_eq!(started.stdout, "", "{lines}");
        assert_eq!(started.stderr, expected, "{lines:?}");
        assert!(started.marks.is_empty(), "{lines:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tcp_only_clamd_conf_named_with_the_flag_is_still_refused() {
    let tmp = Temp::new();
    let clamd = tmp.0.join("clamd.conf");
    fs::write(&clamd, "TCPSocket 3310\nTCPAddr any\n").unwrap();
    let started = start(&tmp, &clamd, &[], None).await;
    assert_eq!(started.code, 2, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.stdout, "");
    assert_eq!(
        started.stderr,
        format!(
            "WARNING: --config-file names clamd's configuration file {clamd}, which states TCPSocket at line 1. \
             Naming clamd.conf there is deprecated: the file is read as clamd.conf, and clamonacc's own file is {own}\n\
             ERROR: Clamonacc: configuration TCPAddr=\"any\": TCP is not supported, only Unix sockets; \
             configure LocalSocket\n",
            clamd = clamd.display(),
            own = tmp.0.join("default-clamonacc.conf").display()
        )
    );
    assert!(started.marks.is_empty(), "{:?}", started.marks);
}

// The command line names clamd's file before any ClamdConfig line does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_config_flag_names_clamds_file_before_the_default_clamonacc_conf_does() {
    let tmp = Temp::new();
    let clamd = tmp.0.join("clamd.conf");
    fs::write(
        &clamd,
        format!(
            "LocalSocket {}\n{OWNER}OnAccessIncludePath {}\n",
            tmp.0.join("clamd.sock").display(),
            tmp.0.display()
        ),
    )
    .unwrap();
    fs::write(
        tmp.0.join("default-clamonacc.conf"),
        "ClamdConfig /definitely/missing/clamd.conf\n",
    )
    .unwrap();
    let started = start(&tmp, &clamd, &[], None).await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.stdout, format!("{}{STOPPED}", watching(&tmp.0)));
    assert_eq!(sorted(&started.marks), watched(&tmp.0));
    assert!(
        !started.stderr.contains("/definitely/missing"),
        "{}",
        started.stderr
    );
}

// clamonacc.conf is the owner of the OnAccess* keys and of LogFile, also when
// clamd.conf is the file the command line named. clamd's LogFile stays clamd's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_default_clamonacc_conf_wins_per_key_over_a_clamd_conf_named_with_the_flag() {
    let tmp = Temp::new();
    let clamd = tmp.0.join("clamd.conf");
    fs::write(
        &clamd,
        format!(
            "LocalSocket {}\n\
             OnAccessExcludeUID 1\n\
             OnAccessIncludePath {}\n\
             LogFile {}\n",
            tmp.0.join("clamd.sock").display(),
            tmp.0.display(),
            tmp.0.join("clamd.log").display()
        ),
    )
    .unwrap();
    let own = tmp.0.join("default-clamonacc.conf");
    let log = tmp.0.join("clamonacc.log");
    fs::write(
        &own,
        format!("OnAccessExcludeUID 7\nLogFile {log}\n", log = log.display()),
    )
    .unwrap();
    let started = start(&tmp, &clamd, &[], None).await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.stdout, format!("{}{STOPPED}", watching(&tmp.0)));
    assert_eq!(
        started.stderr,
        format!(
            "WARNING: --config-file names clamd's configuration file {clamd}, which states LocalSocket at line 1. \
             Naming clamd.conf there is deprecated: the file is read as clamd.conf, and clamonacc's own file is {own}\n\
             WARNING: ignoring OnAccessExcludeUID at {clamd}:2; {own} sets it\n\
             WARNING: OnAccessIncludePath at {clamd}:3 is deprecated there; move it to {own}\n",
            clamd = clamd.display(),
            own = own.display()
        )
    );
    assert!(fs::read_to_string(&log)
        .unwrap()
        .contains("--config-file names"));
    assert!(!tmp.0.join("clamd.log").exists());
}

// Help reads both files first, as it does when `-c` names clamonacc.conf.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn help_reads_a_clamd_conf_named_with_the_flag_first() {
    let tmp = Temp::new();
    let clamd = tmp.0.join("clamd.conf");
    fs::write(
        &clamd,
        format!(
            "LocalSocket {}\n{OWNER}",
            tmp.0.join("clamd.sock").display()
        ),
    )
    .unwrap();
    let started = start(&tmp, &clamd, &["--help"], None).await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert!(started.stdout.contains("clamonacc [options]\n"));
    assert!(
        started.stderr.contains("is deprecated there"),
        "{}",
        started.stderr
    );
    assert!(started.marks.is_empty(), "{:?}", started.marks);
}

#[tokio::test]
async fn log_file_in_clamonacc_conf_is_opened_unless_the_command_line_names_one() {
    let refused = "a connection could not be established";
    for with_flag in [false, true] {
        let tmp = Temp::new();
        let from_config = tmp.0.join("from-config.log");
        let from_flag = tmp.0.join("from-flag.log");
        let (conf, _) = conf_pair(
            &tmp,
            &format!("LogFile {}\n", from_config.display()),
            "LocalSocket /definitely/absent/clamd.sock\n",
        );
        let mut cmd = binary();
        cmd.arg("-c").arg(&conf).arg("-F");
        if with_flag {
            cmd.arg("--log").arg(&from_flag);
        }
        let out = output(cmd).await;
        assert_eq!(out.status.code(), Some(2), "{}", text(&out));
        assert!(text(&out).contains(refused), "{}", text(&out));
        if with_flag {
            // --log beats LogFile: only the --log file is written.
            assert!(!from_config.exists());
            assert!(fs::read_to_string(&from_flag).unwrap().contains(refused));
        } else {
            assert!(fs::read_to_string(&from_config).unwrap().contains(refused));
            assert!(!from_flag.exists());
        }
    }
}

#[tokio::test]
async fn clamd_config_naming_an_unreadable_file_is_fatal_with_the_clamd_message() {
    let tmp = Temp::new();
    let conf = tmp.0.join("clamonacc.conf");
    fs::write(&conf, "ClamdConfig /definitely/missing/clamd.conf\n").unwrap();
    for flag in ["--help", "-F"] {
        let mut cmd = binary();
        cmd.arg("-c").arg(&conf).arg(flag);
        let out = output(cmd).await;
        assert_eq!(out.status.code(), Some(2), "{flag}: {}", text(&out));
        assert!(out.stdout.is_empty(), "{flag}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "ERROR: Clamonacc: can't parse clamd configuration file /definitely/missing/clamd.conf\n"
        );
    }
}

#[tokio::test]
async fn extra_scanning_in_either_file_warns_once_and_the_client_starts() {
    for (clamonacc, clamd) in [
        ("OnAccessExtraScanning yes\n", ""),
        ("", "OnAccessExtraScanning yes\n"),
        ("OnAccessExtraScanning no\n", "OnAccessExtraScanning yes\n"),
    ] {
        let tmp = Temp::new();
        let socket = tmp.0.join("clamd.sock");
        let (conf, _) = conf_pair(
            &tmp,
            clamonacc,
            &format!("LocalSocket {}\n{clamd}", socket.display()),
        );
        let (out, _) = ping_startup_config(&socket, conf, &["-F", "--ping=1:0"]).await;
        assert_eq!(
            out.status.code(),
            Some(0),
            "{clamonacc:?}/{clamd:?}: {}",
            text(&out)
        );
        assert_eq!(out.stdout, b"PONG\n");
        assert_eq!(String::from_utf8_lossy(&out.stderr), EXTRA_SCANNING);
    }
}

#[tokio::test]
async fn unknown_clamd_names_are_tolerated_but_unknown_onaccess_names_are_fatal() {
    let tmp = Temp::new();
    // clamd reports typos in its own file; clamonacc must not refuse to start
    // because clamd learned a key this build has never heard of.
    let (conf, _) = conf_pair(
        &tmp,
        "",
        "ThisIsNotAnOption yes\nSomeFutureClamdKey /x\nLocalSocket /absent\n",
    );
    let mut cmd = binary();
    cmd.arg("-c").arg(&conf).args(["--help"]);
    let out = output(cmd).await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(out.stderr.is_empty(), "{}", text(&out));

    let (conf, clamd) = conf_pair(&tmp, "", "ScanPE yes\nOnAccessPreventoin yes\n");
    let mut cmd = binary();
    cmd.arg("-c").arg(&conf).args(["--help"]);
    let out = output(cmd).await;
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(out.stdout.is_empty());
    // The line and the name, as before the split, then the file.
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!(
            "ERROR: Parse error at {}:2: Unknown option OnAccessPreventoin\n\
             ERROR: Clamonacc: can't parse clamd configuration file {}\n",
            clamd.display(),
            clamd.display()
        )
    );
}

#[test]
fn compiled_defaults_are_the_builds_confdir() {
    let confdir = PathBuf::from(env!("CLAMAV_CONFDIR"));
    let defaults = cli::compiled_config_defaults();
    assert_eq!(defaults.clamonacc, confdir.join("clamonacc.conf"));
    assert_eq!(defaults.clamd, confdir.join("clamd.conf"));
}

/// Keeps a watched directory as the kernel resolver does, as a file handle.
/// The trait's default keeps a descriptor for each, which a burst under a
/// limit of open files would count against the scanner.
struct HandleOnly(Resolver);
impl HandleResolver for HandleOnly {
    fn retain_directory(
        &self,
        _: std::os::fd::BorrowedFd<'_>,
    ) -> Result<clamonacc::fanotify::resolve::DirectoryAnchor, ClamonaccError> {
        Ok(clamonacc::fanotify::resolve::DirectoryAnchor::Handle {
            mnt_id: 1,
            bytes: Vec::new(),
        })
    }
    fn open_by_handle(&self, id: u64, handle: &[u8]) -> Result<OwnedFd, ClamonaccError> {
        self.0.open_by_handle(id, handle)
    }
    fn mount_root(&self, id: u64) -> Result<PathBuf, ClamonaccError> {
        self.0.mount_root(id)
    }
}
// The injected subprocess for the catch-up burst: more new directories than
// the scan queue (256) and the catch-up channel (128) can hold together.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn burst_child() {
    const DIRECTORIES: usize = 600;
    const PER_READ: usize = 10;
    // The two bounded capacities the burst has to fill: the catch-up channel
    // (cli.rs) and the scan queue's normal lane (cli.rs, 256).
    const CHANNEL: usize = 128;
    const QUEUE: usize = 256;
    let Ok(config) = std::env::var("CLAMONACC_TEST_CONFIG") else {
        return;
    };
    // The scan queue's room follows the descriptor limit, so this process is
    // given the limit that makes it QUEUE, whatever it was started with.
    // One watch root and one mount are kept open.
    const DESCRIPTORS: u64 = 828;
    let reserve = clamonacc::queue::reserve(5, 2);
    assert_eq!(clamonacc::queue::capacity(DESCRIPTORS, reserve), QUEUE);
    nix::sys::resource::setrlimit(
        nix::sys::resource::Resource::RLIMIT_NOFILE,
        DESCRIPTORS,
        DESCRIPTORS,
    )
    .unwrap();
    let root = PathBuf::from(std::env::var("CLAMONACC_TEST_BURST").unwrap());
    let fan = Arc::new(fake_fanotify::FakeFanotify::default());
    // Several events per read, as one kernel buffer would carry them.
    for start in (0..DIRECTORIES).step_by(PER_READ) {
        let mut buffer = Vec::new();
        for index in start..start + PER_READ {
            buffer.extend_from_slice(&fake_fanotify::event(
                libc::FAN_CREATE | libc::FAN_ONDIR,
                -1,
                &[fake_fanotify::dfid(
                    2,
                    Some(format!("d{index:03}").as_bytes()),
                )],
            ));
        }
        fan.push_group_bytes(clamonacc::fanotify::GroupKind::Directory, &buffer);
    }
    let directory_reads = || {
        fan.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|call| {
                matches!(
                    call,
                    fake_fanotify::Call::Read(clamonacc::fanotify::GroupKind::Directory)
                )
            })
            .count()
    };
    // While clamd holds its replies the loop reads every 5 ms until both
    // channels are full, and then stops reading. That pause is the scanner
    // waiting for capacity, which used to be its exit. A pause is only that
    // once more events were read than both channels hold: an idle loop
    // before that point is a slow machine, not backpressure.
    let saturated = async {
        let (mut last, mut since) = (0, Instant::now());
        loop {
            let reads = directory_reads();
            if reads != last {
                last = reads;
                since = Instant::now();
            } else if reads * PER_READ > CHANNEL + QUEUE
                && since.elapsed() > Duration::from_millis(300)
            {
                break reads;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let run = cli::run(
        cli::compiled_config_defaults(),
        vec!["--foreground".into(), "-c".into(), config],
        fan.clone(),
        Arc::new(HandleOnly(Resolver(root))),
        vec![clamonacc::fanotify::resolve::Mount {
            fsid: [17, -9],
            mnt_id: 1,
        }],
    );
    tokio::pin!(run);
    let reads = tokio::select! {
        code = &mut run => {
            // Returning before the pause means the burst ended the scanner.
            println!("scanner exited during the burst with {code}");
            return;
        }
        reads = saturated => reads,
    };
    println!("catch-up saturated after {reads} reads; scanner alive");
    let code = run.await;
    // The last empty poll may or may not precede the signal.
    let reads = directory_reads();
    println!("directory reads: {reads}");
    assert!(reads >= 60, "a batch was never read: {reads}");
    assert_eq!(code, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_burst_of_new_directories_waits_for_capacity_and_is_fully_caught_up() {
    const DIRECTORIES: usize = 600;
    const SATURATED: &str = "catch-up saturated after";
    let tmp = Temp::new();
    for index in 0..DIRECTORIES {
        let dir = tmp.0.join(format!("d{index:03}"));
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("payload"), b"clean payload").unwrap();
    }
    let socket = tmp.0.join("clamd.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let (release, released) = tokio::sync::watch::channel(false);
    let (stop, mut stopped) = tokio::sync::oneshot::channel::<()>();
    let scans = Arc::new(AtomicUsize::new(0));
    let observed = scans.clone();
    let server = tokio::spawn(async move {
        let mut jobs = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut stopped => break,
                connection = listener.accept() => {
                    let (mut stream, _) = connection.unwrap();
                    let scans = observed.clone();
                    let mut released = released.clone();
                    jobs.spawn(async move {
                        // A pathname scan is one fresh connection that ends
                        // with the peer's close; a pool session answers PINGs.
                        let (mut id, mut session) = (0, false);
                        loop {
                            let mut cmd = Vec::new();
                            loop {
                                match stream.read_u8().await {
                                    Ok(0) => break,
                                    Ok(b) => cmd.push(b),
                                    Err(_) => return,
                                }
                            }
                            match cmd.as_slice() {
                                b"zPING" => {
                                    id += 1;
                                    let response = if session {
                                        format!("{id}: PONG\0")
                                    } else {
                                        "PONG\0".into()
                                    };
                                    if stream.write_all(response.as_bytes()).await.is_err() {
                                        return;
                                    }
                                }
                                b"zIDSESSION" => {
                                    id = 0;
                                    session = true;
                                }
                                cmd if cmd.starts_with(b"zCONTSCAN ")
                                    || cmd.starts_with(b"zMULTISCAN ")
                                    || cmd.starts_with(b"zALLMATCHSCAN ") =>
                                {
                                    scans.fetch_add(1, Ordering::SeqCst);
                                    // Hold every scan until the parent has seen
                                    // the scanner wait for capacity.
                                    loop {
                                        if *released.borrow() {
                                            break;
                                        }
                                        if released.changed().await.is_err() {
                                            return;
                                        }
                                    }
                                    let _ = stream.write_all(b"stream: OK\0").await;
                                    return;
                                }
                                _ => return,
                            }
                        }
                    });
                }
            }
        }
        while jobs.join_next().await.is_some() {}
    });
    let conf = tmp.config(
        &socket,
        &format!(
            "OnAccessExcludeUID 4294967294\nOnAccessIncludePath {}\n",
            tmp.0.display()
        ),
    );
    let stdout = File::create(tmp.0.join("stdout")).unwrap();
    let stderr = File::create(tmp.0.join("stderr")).unwrap();
    let mut child = Guard(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "burst_child", "--nocapture"])
            .env("CLAMONACC_TEST_CONFIG", &conf)
            .env("CLAMONACC_TEST_BURST", &tmp.0)
            .stdout(stdout)
            .stderr(stderr)
            .spawn()
            .unwrap(),
    );
    let log = || fs::read_to_string(tmp.0.join("stdout")).unwrap_or_default();
    let err = || fs::read_to_string(tmp.0.join("stderr")).unwrap_or_default();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !log().contains(SATURATED) {
        if let Some(status) = child.0.try_wait().unwrap() {
            panic!(
                "scanner exited {status} during the burst: {} {}",
                log(),
                err()
            );
        }
        assert!(Instant::now() < deadline, "never saturated: {}", log());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Both channels were full and the scanner is still running.
    assert!(
        child.0.try_wait().unwrap().is_none(),
        "the scanner did not survive its full catch-up channel"
    );
    release.send(true).unwrap();
    while scans.load(Ordering::SeqCst) < DIRECTORIES {
        assert!(
            Instant::now() < deadline,
            "caught up {} of {DIRECTORIES}: {} {}",
            scans.load(Ordering::SeqCst),
            log(),
            err()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(Command::new("kill")
        .args(["-TERM", &child.0.id().to_string()])
        .status()
        .unwrap()
        .success());
    let status = tokio::task::spawn_blocking(move || child.0.wait().unwrap())
        .await
        .unwrap();
    stop.send(()).unwrap();
    server.await.unwrap();
    let log = log();
    assert!(status.success(), "{status}: {log} {}", err());
    // A clean stop. The child has checked that every batch was read.
    assert!(
        log.contains("ClamScanQueue: stopped\nClamonacc: stopped\n"),
        "{log}"
    );
    assert_eq!(scans.load(Ordering::SeqCst), DIRECTORIES);
}

// Startup through `run` itself, in a subprocess of this executable. The u35
// and u42 cases (tests/admission.py, tests/action_setup.py) drive the shipped
// binary through harness/run_scenario.py, which gives its children a clean
// environment: those runs leave nothing in a coverage profile, and a scanner
// that stays up is killed there, not stopped. These start the same
// configurations here, stop a scanner that is up with SIGTERM so that it
// exits by itself, and read back what it printed and every mark it asked for.

/// What a started scanner reported.
#[derive(Debug)]
struct Started {
    /// `run`'s exit status when the scanner refused; 0 when the test stopped
    /// a scanner that was up.
    code: i32,
    /// The scanner's stdout and stderr, without this executable's own lines.
    stdout: String,
    stderr: String,
    /// Every fanotify mark it asked for, in order: "<group> flags=<f>
    /// mask=<m> <path>".
    marks: Vec<String>,
    /// The scans the daemon received.
    scans: usize,
}

/// The exclusion every scenario needs to pass the owner gate.
const OWNER: &str = "OnAccessExcludeUID 4294967294\n";
/// The last two lines of a scanner that is stopped.
const STOPPED: &str = "ClamScanQueue: stopped\nClamonacc: stopped\n";

fn watching(root: &std::path::Path) -> String {
    format!(
        "ClamInotif: watching '{}' (and all sub-directories)\n",
        root.display()
    )
}

/// The two marks of a watched directory, content and directory group.
fn watched(root: &std::path::Path) -> Vec<String> {
    let mut marks = vec![
        format!("Directory flags=0x1 mask=0x400003c0 {}", root.display()),
        format!("Content flags=0x1 mask=0x8000029 {}", root.display()),
    ];
    marks.sort();
    marks
}

// The injected subprocess. `run` is awaited as the shipped main awaits it,
// with a permission to execute CLAMONACC_TEST_FILE as its one event when that
// names a file. Two lines of its own tell the test when the event loop is up
// and when the permission was answered; a report at the end carries the exit
// status and the marks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generation_child() {
    let Ok(config) = std::env::var("CLAMONACC_TEST_CONFIG") else {
        return;
    };
    let extra: Vec<String> = std::env::var("CLAMONACC_TEST_ARGS")
        .unwrap_or_default()
        .split('\n')
        .filter(|arg| !arg.is_empty())
        .map(String::from)
        .collect();
    let fan = Arc::new(fake_fanotify::FakeFanotify::default());
    let mut event = None;
    if let Ok(path) = std::env::var("CLAMONACC_TEST_FILE") {
        let file = File::open(&path).unwrap();
        event = Some(path);
        let mut metadata = clamonacc::fanotify::decoder::decode(&fake_fanotify::event(
            libc::FAN_OPEN_EXEC_PERM,
            -1,
            &[],
        ))
        .unwrap()
        .remove(0);
        // A known owner must be a live process: the test's.
        metadata.pid = std::env::var("CLAMONACC_TEST_OWNER_PID")
            .unwrap()
            .parse()
            .unwrap();
        fan.reads.lock().unwrap().push_back(Ok(vec![Event {
            metadata,
            fd: Some(file.into()),
        }]));
    }
    let watched = fan.clone();
    let announce = tokio::spawn(async move {
        let (mut reading, mut responded) = (false, false);
        while !(reading && (responded || event.is_none())) {
            let (read, answered) = {
                // Only the event loop reads a group.
                let calls = watched.calls.lock().unwrap();
                (
                    !reading
                        && calls
                            .iter()
                            .any(|c| matches!(c, fake_fanotify::Call::Read(_))),
                    calls
                        .iter()
                        .any(|c| matches!(c, fake_fanotify::Call::Respond { .. })),
                )
            };
            if read {
                reading = true;
                println!("reading");
            }
            if answered {
                responded = true;
                println!("responded");
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    });
    println!("<<output");
    let mut args = vec!["--foreground".into(), "-c".into(), config.clone()];
    args.extend(extra);
    // A file of this name beside the configuration stands in for the compiled
    // default clamonacc.conf, so that a test decides whether one exists.
    let code = cli::run(
        cli::ConfigDefaults {
            clamonacc: PathBuf::from(&config)
                .parent()
                .unwrap()
                .join("default-clamonacc.conf"),
            clamd: PathBuf::from(&config)
                .parent()
                .unwrap()
                .join("default-clamd.conf"),
        },
        args,
        fan.clone(),
        Arc::new(Resolver(
            PathBuf::from(&config).parent().unwrap().to_path_buf(),
        )),
        vec![clamonacc::fanotify::resolve::Mount {
            fsid: [17, -9],
            mnt_id: 1,
        }],
    )
    .await;
    announce.abort();
    println!("<<report\nexit {code}");
    for call in fan.calls.lock().unwrap().iter() {
        if let fake_fanotify::Call::Mark {
            kind,
            flags,
            mask,
            path,
        } = call
        {
            println!(
                "mark {kind:?} flags={flags:#x} mask={mask:#x} {}",
                path.display()
            );
        }
    }
}

/// A clamd that is up until stopped: every discovery ping gets its PONG,
/// scan sessions speak the IDSESSION framing, and a pathname scan is found
/// infected, or clean, as `infected` says. Returns the stop signal, the task,
/// and the count of scans received.
fn clamd(
    socket: &std::path::Path,
    infected: bool,
) -> (
    tokio::sync::watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
    Arc<AtomicUsize>,
) {
    // A second start on the same fixture must not find the last one's socket.
    let _ = fs::remove_file(socket);
    let listener = tokio::net::UnixListener::bind(socket).unwrap();
    let (stop, mut stopped) = tokio::sync::watch::channel(false);
    let scans = Arc::new(AtomicUsize::new(0));
    let received = scans.clone();
    let server = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = stopped.changed() => break,
                accepted = listener.accept() => {
                    let (stream, _) = accepted.unwrap();
                    connections.spawn(serve(stream, infected, received.clone(), stopped.clone()));
                }
            }
        }
        while connections.join_next().await.is_some() {}
    });
    (stop, server, scans)
}

const SCANS: [&[u8]; 3] = [b"zCONTSCAN ", b"zMULTISCAN ", b"zALLMATCHSCAN "];

async fn serve(
    mut stream: tokio::net::UnixStream,
    infected: bool,
    scans: Arc<AtomicUsize>,
    mut stopped: tokio::sync::watch::Receiver<bool>,
) {
    let mut id = 0;
    let mut session = false;
    loop {
        let mut command = Vec::new();
        let received = tokio::select! {
            _ = stopped.changed() => return,
            received = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    match stream.read_u8().await {
                        Ok(0) => break true,
                        Ok(byte) => command.push(byte),
                        Err(_) => break false,
                    }
                }
            }) => received.unwrap_or(false),
        };
        if !received {
            return;
        }
        let reply: Vec<u8> = match command.as_slice() {
            b"zPING" => {
                id += 1;
                if session {
                    format!("{id}: PONG\0").into_bytes()
                } else {
                    b"PONG\0".to_vec()
                }
            }
            b"zIDSESSION" => {
                session = true;
                id = 0;
                continue;
            }
            b"zINSTREAM" => {
                scans.fetch_add(1, Ordering::SeqCst);
                let payload = async {
                    loop {
                        let size = stream.read_u32().await?;
                        if size == 0 {
                            return Ok::<(), std::io::Error>(());
                        }
                        let mut bytes = vec![0; size as usize];
                        stream.read_exact(&mut bytes).await?;
                    }
                };
                let taken = tokio::select! {
                    _ = stopped.changed() => return,
                    taken = tokio::time::timeout(Duration::from_secs(5), payload) => {
                        taken.map(|taken| taken.is_ok()).unwrap_or(false)
                    }
                };
                if !taken {
                    return;
                }
                id += 1;
                format!("{id}: stream: OK\0").into_bytes()
            }
            // The file itself, as --fdpass and the quarantine options send it.
            b"zFILDES" => {
                let passed = tokio::select! {
                    _ = stopped.changed() => return,
                    passed = tokio::time::timeout(
                        Duration::from_secs(5),
                        fake_clamd::receive_fd(&stream),
                    ) => passed,
                };
                let Ok(Ok(Some(_))) = passed else { return };
                scans.fetch_add(1, Ordering::SeqCst);
                id += 1;
                let verdict = if infected {
                    "Eicar-Test-Signature FOUND"
                } else {
                    "OK"
                };
                format!("{id}: fd[10]: {verdict}\0").into_bytes()
            }
            scan if SCANS.iter().any(|verb| scan.starts_with(verb)) => {
                scans.fetch_add(1, Ordering::SeqCst);
                // One connection per pathname exchange: answer, then close.
                let reply = if infected {
                    let path = &scan[scan.iter().position(|b| *b == b' ').unwrap() + 1..];
                    format!(
                        "{}: Eicar-Test-Signature FOUND\0",
                        String::from_utf8_lossy(path)
                    )
                    .into_bytes()
                } else {
                    b"stream: OK\0".to_vec()
                };
                let _ = stream.write_all(&reply).await;
                return;
            }
            _ => return,
        };
        if stream.write_all(&reply).await.is_err() {
            return;
        }
    }
}

/// The daemon a started scanner talks to, held until the scanner is done.
struct Daemon {
    stop: Option<tokio::sync::watch::Sender<bool>>,
    server: Option<tokio::task::JoinHandle<()>>,
    scans: Arc<AtomicUsize>,
    /// A listener that accepts nothing.
    deaf: Option<OwnedFd>,
}

/// A daemon too busy to accept: its listen backlog has room for `pending`
/// connections, and it accepts none. A connection the client has closed
/// keeps its place, so the next one after them is refused at connect with
/// EAGAIN, with no timing to it.
fn too_busy(socket: &std::path::Path, pending: usize) -> Daemon {
    use nix::sys::socket::{
        bind, listen, socket as make_socket, AddressFamily, Backlog, SockFlag, SockType, UnixAddr,
    };
    use std::os::fd::AsRawFd;
    let listener = make_socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC,
        None,
    )
    .unwrap();
    bind(listener.as_raw_fd(), &UnixAddr::new(socket).unwrap()).unwrap();
    // The kernel allows one connection more than the backlog asks for.
    listen(&listener, Backlog::new(pending as i32 - 1).unwrap()).unwrap();
    Daemon {
        stop: None,
        server: None,
        scans: Arc::new(AtomicUsize::new(0)),
        deaf: Some(listener),
    }
}

/// Start the scanner on `conf` in a subprocess, with `args` after the
/// configuration file, against a daemon that is up. `Some(path)` makes its
/// one event a permission to execute `path`.
async fn start(
    tmp: &Temp,
    conf: &std::path::Path,
    args: &[&str],
    event: Option<&std::path::Path>,
) -> Started {
    let (stop, server, scans) = clamd(&tmp.0.join("clamd.sock"), event.is_some());
    start_against(
        tmp,
        conf,
        args,
        event,
        Daemon {
            stop: Some(stop),
            server: Some(server),
            scans,
            deaf: None,
        },
    )
    .await
}

/// Start the scanner as `start` does, against `daemon`. A scanner that
/// refuses ends by itself; one that is up is stopped with SIGTERM once its
/// event loop reads, or once it has answered the event, and must then exit 0.
async fn start_against(
    tmp: &Temp,
    conf: &std::path::Path,
    args: &[&str],
    event: Option<&std::path::Path>,
    mut daemon: Daemon,
) -> Started {
    let shown = tmp.0.join("child-stdout");
    let reported = tmp.0.join("child-stderr");
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", "generation_child", "--nocapture"])
        .env("TMPDIR", tmp.0.join("clamd-tmp"))
        .env("CLAMONACC_TEST_CONFIG", conf)
        .env("CLAMONACC_TEST_ARGS", args.join("\n"))
        .stdout(File::create(&shown).unwrap())
        .stderr(File::create(&reported).unwrap());
    if let Some(event) = event {
        command
            .env("CLAMONACC_TEST_FILE", event)
            .env("CLAMONACC_TEST_OWNER_PID", std::process::id().to_string());
    }
    let mut child = Guard(command.spawn().unwrap());
    let up = if event.is_some() {
        "\nresponded\n"
    } else {
        "\nreading\n"
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut signalled = false;
    loop {
        let stdout = fs::read_to_string(&shown).unwrap_or_default();
        let stderr = fs::read_to_string(&reported).unwrap_or_default();
        if !signalled && stdout.contains(up) {
            assert!(Command::new("kill")
                .args(["-TERM", &child.0.id().to_string()])
                .status()
                .unwrap()
                .success());
            signalled = true;
        }
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(
                status.success(),
                "the subprocess failed ({status}): {stdout}{stderr}"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the scanner neither refused nor came up: {stdout}{stderr}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    if let Some(stop) = daemon.stop.take() {
        let _ = stop.send(true);
        daemon.server.take().unwrap().await.unwrap();
    }
    // A deaf listener goes with its scanner.
    drop(daemon.deaf.take());
    let stdout = fs::read_to_string(&shown).unwrap();
    let (output, report) = stdout
        .split_once("<<report\n")
        .unwrap_or_else(|| panic!("no report from the subprocess: {stdout}"));
    let output = output
        .split_once("<<output\n")
        .map_or(output, |(_, rest)| rest)
        .replace("reading\n", "")
        .replace("responded\n", "");
    let code = report
        .lines()
        .find_map(|line| line.strip_prefix("exit "))
        .unwrap_or_else(|| panic!("no exit status in {report:?}"))
        .parse()
        .unwrap();
    let marks = report
        .lines()
        .filter_map(|line| line.strip_prefix("mark "))
        .map(str::to_owned)
        .collect();
    Started {
        code,
        stdout: output,
        stderr: fs::read_to_string(&reported).unwrap(),
        marks,
        scans: daemon.scans.load(Ordering::SeqCst),
    }
}

fn sorted(marks: &[String]) -> Vec<String> {
    let mut marks = marks.to_vec();
    marks.sort();
    marks
}

// DDD disabled and nothing to watch: C's inotif producer reports the missing
// include path and returns. Here that is a refusal, after the client is set up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_include_path_with_ddd_disabled_is_refused_after_the_client_is_set_up() {
    let tmp = Temp::new();
    let conf = tmp.config(
        &tmp.0.join("clamd.sock"),
        &format!("{OWNER}OnAccessDisableDDD yes\n"),
    );
    let started = start(&tmp, &conf, &[], None).await;
    assert_eq!(started.code, 2, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.stdout, "");
    assert_eq!(
        started.stderr,
        "ERROR: ClamFanotif: please specify at least one path with OnAccessIncludePath\n\
         ERROR: Clamonacc: can't setup fanotify\n"
    );
    assert!(started.marks.is_empty(), "{:?}", started.marks);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mount_path_with_prevention_is_refused_after_the_client_is_set_up() {
    let tmp = Temp::new();
    let conf = tmp.config(
        &tmp.0.join("clamd.sock"),
        &format!(
            "{OWNER}OnAccessMountPath {}\nOnAccessPrevention yes\n",
            tmp.0.display()
        ),
    );
    let started = start(&tmp, &conf, &[], None).await;
    assert_eq!(started.code, 2, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.stdout, "");
    assert_eq!(
        started.stderr,
        "ERROR: Clamonacc: OnAccessMountPath and OnAccessPrevention cannot be combined\n"
    );
    assert!(started.marks.is_empty(), "{:?}", started.marks);
}

/// A started scanner's stdout with the process id of its event loop line
/// replaced, since the subprocess is not this test's to know.
fn without_pid(stdout: &str) -> String {
    let marker = "ClamFanotif: starting fanotify event loop with process id (";
    let Some(at) = stdout.find(marker) else {
        return stdout.to_owned();
    };
    let digits = at + marker.len();
    let end = digits + stdout[digits..].find(')').unwrap();
    assert!(stdout[digits..end].parse::<u32>().is_ok(), "{stdout}");
    format!("{}PID{}", &stdout[..digits], &stdout[end..])
}

// fanotif.c and clamonacc.c state their setup at -v: the blocking feature, the
// size limit, each watch, and the event loops. With DDD the size limit
// precedes the watch lines of the DDD task, which follow the marks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verbose_states_the_setup_with_ddd() {
    let tmp = Temp::new();
    let conf = tmp.config(
        &tmp.0.join("clamd.sock"),
        &format!(
            "{OWNER}OnAccessIncludePath {}\nOnAccessMaxFileSize 1000\n",
            tmp.0.display()
        ),
    );
    let started = start(&tmp, &conf, &["--verbose"], None).await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(
        without_pid(&started.stdout),
        format!(
            "Clamonacc: daemon is local\n\
             ClamFanotif: kernel-level blocking feature disabled ...\n\
             ClamFanotif: max file size limited to 1000 bytes\n\
             {}\
             Clamonacc: beginning event loops\n\
             ClamFanotif: starting fanotify event loop with process id (PID) ... \n\
             {STOPPED}",
            watching(&tmp.0)
        )
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
// A configured size of 0 is the maximum, as in the C option parser, so the
// line names that limit; "file size limit disabled" is for a limit of 0 that
// no configuration produces.
async fn verbose_states_each_nonrecursive_watch_and_the_unlimited_size() {
    let tmp = Temp::new();
    let conf = tmp.config(
        &tmp.0.join("clamd.sock"),
        &format!(
            "{OWNER}OnAccessDisableDDD yes\nOnAccessPrevention yes\nOnAccessMaxFileSize 0\nOnAccessIncludePath {}\n",
            tmp.0.display()
        ),
    );
    let started = start(&tmp, &conf, &["--verbose"], None).await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(
        without_pid(&started.stdout),
        format!(
            "Clamonacc: daemon is local\n\
             ClamFanotif: kernel-level blocking feature enabled ... preventing malicious files access attempts\n\
             ClamFanotif: watching directory '{}' (non-recursively)\n\
             ClamFanotif: max file size limited to 9223372036854775807 bytes\n\
             Clamonacc: beginning event loops\n\
             ClamFanotif: starting fanotify event loop with process id (PID) ... \n\
             {STOPPED}",
            tmp.0.display()
        )
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verbose_states_each_mount_watched() {
    let tmp = Temp::new();
    let conf = tmp.config(
        &tmp.0.join("clamd.sock"),
        &format!("{OWNER}OnAccessMountPath {}\n", tmp.0.display()),
    );
    let started = start(&tmp, &conf, &["--verbose"], None).await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(
        without_pid(&started.stdout),
        format!(
            "Clamonacc: daemon is local\n\
             ClamFanotif: kernel-level blocking feature disabled ...\n\
             ClamFanotif: recursively watching the mount point '{}'\n\
             ClamFanotif: max file size limited to 5242880 bytes\n\
             Clamonacc: beginning event loops\n\
             ClamFanotif: starting fanotify event loop with process id (PID) ... \n\
             {STOPPED}",
            tmp.0.display()
        )
    );
}

// Without --verbose, none of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn setup_lines_are_verbose_only() {
    let tmp = Temp::new();
    let conf = tmp.config(
        &tmp.0.join("clamd.sock"),
        &format!(
            "{OWNER}OnAccessDisableDDD yes\nOnAccessIncludePath {}\n",
            tmp.0.display()
        ),
    );
    let started = start(&tmp, &conf, &[], None).await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.stdout, STOPPED);
}

// With DDD off, clamd's TemporaryDirectory must not be marked: fanotif.c
// refuses it before marking, and the next include path is watched. The
// refusal is C's three lines, on stderr and in the log.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clamd_temporary_directory_with_ddd_off_is_refused_and_the_next_path_marked() {
    let tmp = Temp::new();
    let scratch = Temp::new();
    // TemporaryDirectory is a clamd.conf setting: the socket and it live in
    // clamd's file, the watch lines in clamonacc's.
    let clamd = tmp.0.join("clamd.conf");
    fs::write(
        &clamd,
        format!(
            "LocalSocket {}\nTemporaryDirectory {}\n",
            tmp.0.join("clamd.sock").display(),
            scratch.0.display()
        ),
    )
    .unwrap();
    let conf = tmp.0.join("clamonacc.conf");
    fs::write(
        &conf,
        format!(
            "ClamdConfig {}\nOnAccessMaxThreads 1\n{OWNER}OnAccessDisableDDD yes\nOnAccessIncludePath {}\nOnAccessIncludePath {}\n",
            clamd.display(),
            scratch.0.display(),
            tmp.0.display()
        ),
    )
    .unwrap();
    let started = start(&tmp, &conf, &["--verbose"], None).await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(
        started.stderr,
        format!(
            "ERROR: ClamFanotif: Not watching path '{}'\n\
             ERROR: ClamFanotif: ClamOnAcc should not watch the directory clamd is using for temp files\n\
             ERROR: ClamFanotif: Consider setting TemporaryDirectory in clamd.conf to a different directory.\n",
            scratch.0.display()
        )
    );
    // Only the second include path is marked, on the content group.
    assert_eq!(
        started.marks,
        [format!(
            "Content flags=0x1 mask=0x8000029 {}",
            tmp.0.display()
        )]
    );
    assert!(
        !started
            .stdout
            .contains(&format!("non-recursively '{}'", scratch.0.display())),
        "the refused path was announced as watched: {}",
        started.stdout
    );
}

// A mount is marked once, on the content group: the kernel gives no
// directory events from a mount mark, so there is no directory group to add.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mount_path_is_marked_on_the_content_group_alone() {
    let tmp = Temp::new();
    let conf = tmp.config(
        &tmp.0.join("clamd.sock"),
        &format!("{OWNER}OnAccessMountPath {}\n", tmp.0.display()),
    );
    let started = start(&tmp, &conf, &[], None).await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.stdout, STOPPED);
    assert_eq!(started.stderr, "");
    assert_eq!(
        started.marks,
        [format!(
            "Content flags=0x11 mask=0x8000029 {}",
            tmp.0.display()
        )]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_root_is_not_watched_while_ddd_is_enabled() {
    let tmp = Temp::new();
    let conf = tmp.config(
        &tmp.0.join("clamd.sock"),
        &format!("{OWNER}OnAccessIncludePath /\n"),
    );
    let started = start(&tmp, &conf, &[], None).await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.stdout, STOPPED);
    assert_eq!(
        started.stderr,
        "ERROR: ClamInotif: Not watching path '/' while DDD is enabled\n\
         ERROR: ClamInotif: Please use the OnAccessMountPath option to watch '/'\n"
    );
    assert!(started.marks.is_empty(), "{:?}", started.marks);
}

// A list file that cannot be read stops the DDD admission: no root is
// admitted, the configured one is still announced, and the scanner stays up
// with nothing marked, as C's content consumer does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_watch_list_stops_the_ddd_admission_and_keeps_the_scanner_up() {
    let tmp = Temp::new();
    let missing = tmp.0.join("missing-list");
    let conf = tmp.config(
        &tmp.0.join("clamd.sock"),
        &format!("{OWNER}OnAccessIncludePath {}\n", tmp.0.display()),
    );
    let started = start(
        &tmp,
        &conf,
        &[&format!("--watch-list={}", missing.display())],
        None,
    )
    .await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.stdout, format!("{}{STOPPED}", watching(&tmp.0)));
    assert_eq!(
        started.stderr,
        format!(
            "ERROR: ClamMisc: could not open path list file `{}', No such file or directory\n\
             ERROR: ClamInotif: could not parse include list (Invalid argument passed to function)\n",
            missing.display()
        )
    );
    assert!(started.marks.is_empty(), "{:?}", started.marks);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_exclude_list_stops_the_ddd_admission_and_keeps_the_scanner_up() {
    let tmp = Temp::new();
    let missing = tmp.0.join("missing-list");
    let conf = tmp.config(
        &tmp.0.join("clamd.sock"),
        &format!("{OWNER}OnAccessIncludePath {}\n", tmp.0.display()),
    );
    let started = start(
        &tmp,
        &conf,
        &[&format!("--exclude-list={}", missing.display())],
        None,
    )
    .await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.stdout, format!("{}{STOPPED}", watching(&tmp.0)));
    assert_eq!(
        started.stderr,
        format!(
            "ERROR: ClamMisc: could not open path list file `{}', No such file or directory\n\
             ERROR: ClamInotif: could not parse exclude list (Invalid argument passed to function)\n",
            missing.display()
        )
    );
    assert!(started.marks.is_empty(), "{:?}", started.marks);
}

// inotif.c removes a root its own OnAccessExcludePath matches before opening
// exclude-list; hash.c cannot detach a root whose parent was not admitted.
// The producer reports the failure and admits no root at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_root_excluded_by_a_regex_is_admitted_neither_nor_any_other() {
    let tmp = Temp::new();
    let conf = tmp.config(
        &tmp.0.join("clamd.sock"),
        &format!(
            "{OWNER}OnAccessIncludePath {}\nOnAccessExcludePath ^{}$\n",
            tmp.0.display(),
            tmp.0.display()
        ),
    );
    let started = start(&tmp, &conf, &[], None).await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.stdout, format!("{}{STOPPED}", watching(&tmp.0)));
    assert_eq!(
        started.stderr,
        format!("ERROR: ClamInotif: can't exclude '{}'\n", tmp.0.display())
    );
    assert!(started.marks.is_empty(), "{:?}", started.marks);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_regex_that_matches_no_root_leaves_both_watch_groups() {
    let tmp = Temp::new();
    let conf = tmp.config(
        &tmp.0.join("clamd.sock"),
        &format!(
            "{OWNER}OnAccessIncludePath {}\nOnAccessExcludePath ^{}/elsewhere$\n",
            tmp.0.display(),
            tmp.0.display()
        ),
    );
    let started = start(&tmp, &conf, &[], None).await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.stdout, format!("{}{STOPPED}", watching(&tmp.0)));
    assert_eq!(started.stderr, "");
    assert_eq!(sorted(&started.marks), watched(&tmp.0));
}

// The lists select their directories with stat, which follows symlinks; the
// guard against a symlinked root is applied before canonicalize hides it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_symlinked_watch_list_entry_is_refused_as_a_watch_root() {
    let tmp = Temp::new();
    fs::create_dir(tmp.0.join("target")).unwrap();
    let link = tmp.0.join("link");
    std::os::unix::fs::symlink(tmp.0.join("target"), &link).unwrap();
    let list = tmp.0.join("watch-list");
    fs::write(&list, format!("{}\n", link.display())).unwrap();
    let started = start(
        &tmp,
        &tmp.config(&tmp.0.join("clamd.sock"), OWNER),
        &[&format!("--watch-list={}", list.display())],
        None,
    )
    .await;
    assert_eq!(started.code, 2, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.stdout, "");
    assert_eq!(
        started.stderr,
        format!(
            "ERROR: Clamonacc: watch root \"{}\" must be a physical directory\n",
            link.display()
        )
    );
    assert!(started.marks.is_empty(), "{:?}", started.marks);
}

/// A shell's <(...) is a pipe, which gives its contents once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watch_list_from_a_pipe_is_read_once_and_watched() {
    let tmp = Temp::new();
    let listed = tmp.0.join("listed");
    fs::create_dir(&listed).unwrap();
    let list = tmp.0.join("watch-list");
    nix::unistd::mkfifo(&list, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let (pipe, line) = (list.clone(), format!("{}\n", listed.display()));
    let writer = std::thread::spawn(move || fs::write(pipe, line).unwrap());
    let started = start(
        &tmp,
        &tmp.config(&tmp.0.join("clamd.sock"), OWNER),
        &[&format!("--watch-list={}", list.display())],
        None,
    )
    .await;
    writer.join().unwrap();
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(sorted(&started.marks), watched(&listed));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watch_list_entry_is_watched_like_a_configured_root() {
    let tmp = Temp::new();
    let listed = tmp.0.join("listed");
    fs::create_dir(&listed).unwrap();
    let list = tmp.0.join("watch-list");
    fs::write(&list, format!("{}\n", listed.display())).unwrap();
    let conf = tmp.config(
        &tmp.0.join("clamd.sock"),
        &format!("{OWNER}OnAccessIncludePath {}\n", tmp.0.display()),
    );
    let started = start(
        &tmp,
        &conf,
        &[&format!("--watch-list={}", list.display())],
        None,
    )
    .await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(
        started.stdout,
        format!("{}{}{STOPPED}", watching(&tmp.0), watching(&listed))
    );
    assert_eq!(started.stderr, "");
    let mut marks = watched(&tmp.0);
    marks.extend(watched(&listed));
    marks.sort();
    assert_eq!(sorted(&started.marks), marks);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watch_root_that_is_a_file_is_refused() {
    let tmp = Temp::new();
    fs::write(tmp.0.join("plain"), b"not a directory").unwrap();
    let plain = tmp.0.join("plain");
    let conf = tmp.config(
        &tmp.0.join("clamd.sock"),
        &format!("{OWNER}OnAccessIncludePath {}\n", plain.display()),
    );
    let started = start(&tmp, &conf, &[], None).await;
    assert_eq!(started.code, 2, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.stdout, "");
    assert_eq!(
        started.stderr,
        format!(
            "ERROR: Clamonacc: watch root \"{}\" must be a physical directory\n",
            plain.display()
        )
    );
}

// With DDD disabled a regular file is a legitimate mark, and a missing path
// is left for fanotify_mark to report, as ordinary marks are.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_ddd_disabled_a_file_and_a_missing_path_are_left_to_the_mark() {
    let tmp = Temp::new();
    let plain = tmp.0.join("plain");
    fs::write(&plain, b"not a directory").unwrap();
    let missing = tmp.0.join("missing");
    for path in [&plain, &missing] {
        let conf = tmp.config(
            &tmp.0.join("clamd.sock"),
            &format!(
                "{OWNER}OnAccessDisableDDD yes\nOnAccessIncludePath {}\n",
                path.display()
            ),
        );
        let started = start(&tmp, &conf, &[], None).await;
        assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
        assert_eq!(started.stdout, STOPPED);
        assert_eq!(started.stderr, "", "{}", path.display());
        assert_eq!(
            started.marks,
            [format!(
                "Content flags=0x1 mask=0x8000029 {}",
                path.display()
            )]
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_zero_or_unbounded_thread_count_is_refused_before_the_client_is_set_up() {
    let tmp = Temp::new();
    let socket = tmp.0.join("clamd.sock");
    for (threads, refused) in [
        (
            "0",
            "ERROR: Clamonacc: OnAccessMaxThreads must be positive\n",
        ),
        (
            "4611686018427387904",
            "ERROR: Clamonacc: OnAccessMaxThreads exceeds the supported queue bound\n",
        ),
    ] {
        let (conf, _) = conf_pair(
            &tmp,
            &format!("OnAccessMaxThreads {threads}\n{OWNER}"),
            &format!("LocalSocket {}\n", socket.display()),
        );
        let started = start(&tmp, &conf, &[], None).await;
        assert_eq!(started.code, 2, "{threads}: {}", started.stdout);
        assert_eq!(started.stdout, "", "{threads}");
        assert_eq!(started.stderr, refused, "{threads}");
        assert!(started.marks.is_empty(), "{threads}: {:?}", started.marks);
    }
}

// No include path at all, DDD enabled: reported as in C, and the content
// consumer stays up all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_any_include_path_the_scanner_reports_it_and_stays_up() {
    let tmp = Temp::new();
    let conf = tmp.config(&tmp.0.join("clamd.sock"), OWNER);
    let started = start(&tmp, &conf, &[], None).await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.stdout, STOPPED);
    assert_eq!(
        started.stderr,
        "ERROR: ClamInotif: Please specify at least one path with OnAccessIncludePath\n"
    );
    assert!(started.marks.is_empty(), "{:?}", started.marks);
}

/// The fixture of the action scenarios: the watched root, the file whose
/// execution is the event, and two quarantine directories.
fn action_fixture() -> (Temp, PathBuf, PathBuf) {
    let tmp = Temp::new();
    fs::write(tmp.0.join("sample"), b"clean payload").unwrap();
    for name in ["q", "copies"] {
        fs::create_dir(tmp.0.join(name)).unwrap();
    }
    let conf = tmp.config(
        &tmp.0.join("clamd.sock"),
        &format!("{OWNER}OnAccessIncludePath {}\n", tmp.0.display()),
    );
    let sample = tmp.0.join("sample");
    (tmp, conf, sample)
}

fn names(directory: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

// actsetup resolves the target's realpath and refuses a file; a directory
// is registered, and an infected file is moved into it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_directory_is_registered_and_the_infected_file_is_moved_there() {
    let (tmp, conf, sample) = action_fixture();
    let quarantine = tmp.0.join("q");
    let started = start(
        &tmp,
        &conf,
        &[&format!("--move={}", quarantine.display())],
        Some(&sample),
    )
    .await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.scans, 1);
    assert_eq!(started.stderr, "");
    assert_eq!(
        started.stdout,
        format!(
            "{}{}: Eicar-Test-Signature FOUND\n{}: moved to '{}'\n{STOPPED}",
            watching(&tmp.0),
            sample.display(),
            sample.display(),
            quarantine.join("sample").display()
        )
    );
    assert!(!sample.exists());
    assert_eq!(
        fs::read(quarantine.join("sample")).unwrap(),
        b"clean payload"
    );
    assert!(names(&tmp.0.join("copies")).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_directory_is_registered_and_the_infected_file_is_copied_there() {
    let (tmp, conf, sample) = action_fixture();
    let copies = tmp.0.join("copies");
    let started = start(
        &tmp,
        &conf,
        &[&format!("--copy={}", copies.display())],
        Some(&sample),
    )
    .await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.scans, 1);
    assert_eq!(started.stderr, "");
    assert_eq!(
        started.stdout,
        format!(
            "{}{}: Eicar-Test-Signature FOUND\n{}: copied to '{}'\n{STOPPED}",
            watching(&tmp.0),
            sample.display(),
            sample.display(),
            copies.join("sample").display()
        )
    );
    assert_eq!(fs::read(&sample).unwrap(), b"clean payload");
    assert_eq!(fs::read(copies.join("sample")).unwrap(), b"clean payload");
}

// actsetup: a failed realpath is informational, and leaves every action
// unregistered, remove included.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unresolved_move_directory_leaves_every_action_unregistered() {
    let (tmp, conf, sample) = action_fixture();
    let missing = tmp.0.join("missing").join("nothing");
    let started = start(
        &tmp,
        &conf,
        &[
            &format!("--move={}", missing.display()),
            &format!("--copy={}", tmp.0.join("copies").display()),
            "--remove",
        ],
        Some(&sample),
    )
    .await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.scans, 1);
    assert_eq!(started.stderr, "");
    assert_eq!(
        started.stdout,
        format!(
            "action_setup: Failed to get realpath of {}\n{}{}: Eicar-Test-Signature FOUND\n{STOPPED}",
            missing.display(),
            watching(&tmp.0),
            sample.display()
        )
    );
    assert_eq!(fs::read(&sample).unwrap(), b"clean payload");
    assert!(names(&tmp.0.join("copies")).is_empty());
    assert!(names(&tmp.0.join("q")).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn move_takes_precedence_over_copy_and_remove() {
    let (tmp, conf, sample) = action_fixture();
    let quarantine = tmp.0.join("q");
    let started = start(
        &tmp,
        &conf,
        &[
            &format!("--move={}", quarantine.display()),
            &format!("--copy={}", tmp.0.join("copies").display()),
            "--remove",
        ],
        Some(&sample),
    )
    .await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert!(started.stdout.contains(&format!(
        "{}: moved to '{}'\n",
        sample.display(),
        quarantine.join("sample").display()
    )));
    assert!(!sample.exists());
    assert_eq!(
        fs::read(quarantine.join("sample")).unwrap(),
        b"clean payload"
    );
    assert!(names(&tmp.0.join("copies")).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn copy_takes_precedence_over_remove() {
    let (tmp, conf, sample) = action_fixture();
    let copies = tmp.0.join("copies");
    let started = start(
        &tmp,
        &conf,
        &[&format!("--copy={}", copies.display()), "--remove"],
        Some(&sample),
    )
    .await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert!(started.stdout.contains(&format!(
        "{}: copied to '{}'\n",
        sample.display(),
        copies.join("sample").display()
    )));
    assert_eq!(fs::read(&sample).unwrap(), b"clean payload");
    assert_eq!(fs::read(copies.join("sample")).unwrap(), b"clean payload");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remove_acts_alone() {
    let (tmp, conf, sample) = action_fixture();
    let named = sample.display().to_string();
    let started = start(&tmp, &conf, &["--remove"], Some(&sample)).await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert!(started.stdout.contains(&format!("{named}: Removed.\n")));
    assert!(!sample.exists());
}

// actsetup: a target that resolves to a file is CL_EARG for that option,
// before anything is watched. The first of move, copy wins; remove is never
// reached behind either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_action_target_that_is_a_file_refuses_startup() {
    let tmp = Temp::new();
    let plain = tmp.0.join("plain");
    fs::write(&plain, b"not a directory").unwrap();
    let conf = tmp.config(&tmp.0.join("clamd.sock"), OWNER);
    for option in ["move", "copy"] {
        let started = start(
            &tmp,
            &conf,
            &[&format!("--{option}={}", plain.display()), "--remove"],
            None,
        )
        .await;
        assert_eq!(started.code, 2, "{option}: {}", started.stdout);
        assert_eq!(started.stdout, "", "{option}");
        assert_eq!(
            started.stderr,
            format!(
                "ERROR: '{}' doesn't exist or is not a directory\n\
                 ERROR: Clamonacc: can't setup client\n",
                plain.display()
            ),
            "{option}"
        );
        assert!(started.marks.is_empty(), "{option}: {:?}", started.marks);
    }
    assert_eq!(fs::read(&plain).unwrap(), b"not a directory");
}

// --stream sends the file's bytes on a scan session of the pool. The slot
// was connected when the client was set up: the session is established on
// that socket, not on a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_scan_runs_on_the_socket_reserved_at_startup() {
    let (tmp, conf, sample) = action_fixture();
    let started = start(&tmp, &conf, &["--stream"], Some(&sample)).await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.scans, 1);
    assert_eq!(started.stderr, "");
    assert_eq!(started.stdout, format!("{}{STOPPED}", watching(&tmp.0)));
    assert_eq!(fs::read(&sample).unwrap(), b"clean payload");
    assert!(names(&tmp.0.join("q")).is_empty());
}

// MULTISCAN and ALLMATCHSCAN are pathname commands too: one connection each,
// with the literal path, answered like CONTSCAN. MULTISCAN renders the
// daemon's record; ALLMATCHSCAN, like the stream modes, the event's path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multiscan_and_allmatch_scan_by_pathname_like_contscan() {
    let (tmp, conf, sample) = action_fixture();
    for option in ["--multiscan", "--allmatch"] {
        let started = start(&tmp, &conf, &[option], Some(&sample)).await;
        assert_eq!(started.code, 0, "{option}: {}", started.stdout);
        assert_eq!(started.scans, 1, "{option}");
        assert_eq!(started.stderr, "", "{option}");
        assert_eq!(
            started.stdout,
            format!(
                "{}{}: Eicar-Test-Signature FOUND\n{STOPPED}",
                watching(&tmp.0),
                sample.display()
            ),
            "{option}"
        );
    }
    // No action is configured: the detection is reported and nothing is done.
    assert_eq!(fs::read(&sample).unwrap(), b"clean payload");
}

fn exclude_list(tmp: &Temp, entry: &std::path::Path) -> String {
    let list = tmp.0.join("exclude-list");
    fs::write(&list, format!("{}\n", entry.display())).unwrap();
    format!("--exclude-list={}", list.display())
}

// The list parser skips an entry that is the filesystem root, as C's does:
// with DDD enabled "/" is not a directory to exclude but a mount to watch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exclude_list_entry_naming_the_filesystem_root_is_skipped() {
    let tmp = Temp::new();
    let conf = tmp.config(
        &tmp.0.join("clamd.sock"),
        &format!("{OWNER}OnAccessIncludePath {}\n", tmp.0.display()),
    );
    let started = start(
        &tmp,
        &conf,
        &[&exclude_list(&tmp, std::path::Path::new("/"))],
        None,
    )
    .await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.stdout, format!("{}{STOPPED}", watching(&tmp.0)));
    assert_eq!(started.stderr, "");
    assert_eq!(sorted(&started.marks), watched(&tmp.0));
}

// An entry under the watched root is not marked, and nothing below it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exclude_list_entry_is_left_out_of_the_watch() {
    let tmp = Temp::new();
    let excluded = tmp.0.join("excluded");
    fs::create_dir(&excluded).unwrap();
    fs::create_dir(excluded.join("below")).unwrap();
    let conf = tmp.config(
        &tmp.0.join("clamd.sock"),
        &format!("{OWNER}OnAccessIncludePath {}\n", tmp.0.display()),
    );
    let argument = exclude_list(&tmp, &excluded);
    let started = start(&tmp, &conf, &[&argument], None).await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.stdout, format!("{}{STOPPED}", watching(&tmp.0)));
    assert_eq!(started.stderr, "");
    assert_eq!(sorted(&started.marks), watched(&tmp.0));
}

// An entry that resolves to the filesystem root, written as a directory
// followed by ".." twice, excludes every directory there is. (One ".." is
// the fixture's parent, not the root.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exclude_list_entry_resolving_to_the_filesystem_root_marks_nothing() {
    let tmp = Temp::new();
    let conf = tmp.config(
        &tmp.0.join("clamd.sock"),
        &format!("{OWNER}OnAccessIncludePath {}\n", tmp.0.display()),
    );
    let argument = exclude_list(&tmp, &tmp.0.join("../.."));
    let started = start(&tmp, &conf, &[&argument], None).await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.stdout, format!("{}{STOPPED}", watching(&tmp.0)));
    assert_eq!(started.stderr, "");
    assert!(started.marks.is_empty(), "{:?}", started.marks);
}

// The standalone probe is connect and send, so a daemon whose listen backlog
// is full refuses it at connect. If that is the client setup's own probe,
// the setup fails and the scanner stops with the cause. If it is the check
// after the setup, C's main breaks off: the line is reported, nothing is
// watched, and the exit status is 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_daemon_too_busy_for_the_setup_ping_stops_the_scanner_with_its_cause() {
    let tmp = Temp::new();
    let socket = tmp.0.join("clamd.sock");
    let conf = tmp.config(
        &socket,
        &format!("{OWNER}OnAccessIncludePath {}\n", tmp.0.display()),
    );
    let started = start_against(&tmp, &conf, &[], None, too_busy(&socket, 1)).await;
    assert_eq!(started.code, 2, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.stdout, "");
    assert_eq!(
        started.stderr,
        format!(
            "ERROR: Clamonacc: cannot set up clamd client: I/O while connecting clamd \
             \"{}\" during client setup: Resource temporarily unavailable (os error 11)\n",
            socket.display()
        )
    );
    assert!(started.marks.is_empty(), "{:?}", started.marks);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_daemon_too_busy_for_the_check_after_setup_is_reported_and_the_scanner_ends() {
    let tmp = Temp::new();
    let socket = tmp.0.join("clamd.sock");
    let conf = tmp.config(
        &socket,
        &format!("{OWNER}OnAccessIncludePath {}\n", tmp.0.display()),
    );
    let started = start_against(&tmp, &conf, &[], None, too_busy(&socket, 2)).await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(started.stdout, "");
    assert_eq!(
        started.stderr,
        "ERROR: ClamClient: Could not connect to clamd, Couldn't connect to server\n"
    );
    assert!(started.marks.is_empty(), "{:?}", started.marks);
}

/// What the peer does with the connection that carries zVERSION.
enum Versioned {
    /// Write these bytes, then close.
    Reply(Vec<u8>),
    /// Read the command and never answer.
    Mute,
}

/// `--version` through the shipped binary, against a peer that takes the
/// discovery ping and treats the version exchange as `versioned` says.
async fn version_against(versioned: Versioned) -> Output {
    let tmp = Temp::new();
    let socket = tmp.0.join("clamd.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let (done, finished) = tokio::sync::oneshot::channel::<()>();
    let mut versioned = Some(versioned);
    let peer = tokio::spawn(async move {
        for expected in [b"zPING".to_vec(), b"zVERSION".to_vec()] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut command = Vec::new();
            loop {
                match stream.read_u8().await {
                    Ok(0) | Err(_) => break,
                    Ok(byte) => command.push(byte),
                }
            }
            assert_eq!(command, expected);
            if expected == b"zVERSION" {
                if let Some(Versioned::Reply(bytes)) = versioned.take() {
                    let _ = stream.write_all(&bytes).await;
                    let _ = stream.shutdown().await;
                }
                // Held, mute or not, until the scanner has exited.
                let _ = finished.await;
                return;
            }
        }
    });
    let conf = tmp.config(&socket, "OnAccessCurlTimeout 300\n");
    let mut cmd = binary();
    cmd.arg("-c").arg(&conf).arg("--version");
    let out = output(cmd).await;
    let _ = done.send(());
    peer.await.unwrap();
    out
}

// onas_print_server_version reads NUL-terminated records into a buffer of
// PATH_MAX + 1024 bytes. A record longer than that is cut off with C's
// line; one the daemon cuts off itself is a communication error; and a
// daemon that says nothing is cut off by OnAccessCurlTimeout.
#[tokio::test]
async fn version_replies_that_never_end_are_cut_off_with_c_lines() {
    let out = version_against(Versioned::Reply(vec![b'x'; libc::PATH_MAX as usize + 1024])).await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(out.stdout.is_empty(), "{}", text(&out));
    assert_eq!(out.stderr, b"ERROR: Overlong reply from clamd\n");

    let out = version_against(Versioned::Reply(b"ClamAV 1.4.0\0cut off".to_vec())).await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert_eq!(out.stdout, b"ClamAV 1.4.0\n");
    assert_eq!(
        out.stderr,
        b"ERROR: Communication error, clamd received unknown command\n"
    );

    let out = version_against(Versioned::Mute).await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(out.stdout.is_empty(), "{}", text(&out));
    assert_eq!(
        out.stderr,
        b"ERROR: ClamCom: TIMEOUT while waiting on socket (recv)\n"
    );
}

// A configured OnAccessCurlTimeout of 0 is no deadline at all. The scanner
// refuses it where the line is, naming the option, before it does anything
// else. --version does not read the configuration that strictly: it has no
// daemon to ask and prints its own line.
#[tokio::test]
async fn a_zero_curl_timeout_is_refused_naming_the_option() {
    let tmp = Temp::new();
    let conf = tmp.config(&tmp.0.join("absent.sock"), "OnAccessCurlTimeout 0\n");
    let mut cmd = binary();
    cmd.arg("-c").arg(&conf).arg("--foreground");
    let out = output(cmd).await;
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(out.stdout.is_empty(), "{}", text(&out));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!(
            "ERROR: OnAccessCurlTimeout must be a positive number of milliseconds: \
             it is the deadline of every connect, send and receive with clamd\n\
             ERROR: Clamonacc: can't parse clamonacc configuration file {}\n",
            conf.display()
        )
    );
    let mut cmd = binary();
    cmd.arg("-c").arg(&conf).arg("--version");
    let out = output(cmd).await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(out.stderr.is_empty(), "{}", text(&out));
    assert!(out.stdout.starts_with(b"ClamAV "), "{}", text(&out));
}

// optparser's line for a value it refuses, and getopt's for an option that
// lacks its argument, each followed by the client's own line.
#[tokio::test]
async fn a_refused_value_and_a_missing_argument_are_usage_errors() {
    let shipped = env!("CARGO_BIN_EXE_clamonacc");
    for (args, expected) in [
        (
            vec!["--log"],
            format!(
                "{shipped}: option `--log' requires an argument\n\
                 ERROR: Incomplete option passed (missing argument)\n\
                 ERROR: Clamonacc: can't parse command line options\n"
            ),
        ),
        (
            vec!["--fdpass=perhaps"],
            "ERROR: configuration fdpass=\"perhaps\": expected yes/no, true/false or 1/0\n\
             ERROR: Clamonacc: can't parse command line options\n"
                .to_owned(),
        ),
    ] {
        let mut cmd = binary();
        cmd.args(&args);
        let out = output(cmd).await;
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", text(&out));
        assert!(out.stdout.is_empty(), "{args:?}");
        assert_eq!(String::from_utf8_lossy(&out.stderr), expected, "{args:?}");
    }
}

// --wait takes its count from --ping, and a daemon that never answers ends
// it with the wait's own line, not the ping's.
#[tokio::test]
async fn wait_times_out_after_the_ping_count() {
    let tmp = Temp::new();
    let conf = tmp.config(&tmp.0.join("absent.sock"), "");
    let mut cmd = binary();
    cmd.arg("-c").arg(&conf).args(["--wait", "--ping=2:0"]);
    let out = output(cmd).await;
    assert_eq!(out.status.code(), Some(21), "{}", text(&out));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ClamClient: Initial connection failed, Couldn't connect to server. Will try again...\n\
         Wait timeout exceeded; Could not connect to clamd\n"
    );
    assert!(out.stderr.is_empty(), "{}", text(&out));
}

// An interval of one second is announced in the singular, as C does.
#[tokio::test]
async fn a_one_second_interval_is_announced_in_the_singular() {
    let tmp = Temp::new();
    let conf = tmp.config(&tmp.0.join("absent.sock"), "");
    let mut cmd = binary();
    cmd.arg("-c").arg(&conf).arg("--ping=2:1");
    let out = output(cmd).await;
    assert_eq!(out.status.code(), Some(21), "{}", text(&out));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "ClamClient: Initial connection failed, Couldn't connect to server. Will try again...\n\
         PINGing again in 1 second\n\
         PING timeout exceeded; No response from clamd\n"
    );
    assert!(out.stderr.is_empty(), "{}", text(&out));
}

// LogFile is clamonacc.conf's now, and a log that cannot be opened there is
// C's CL_EARG: two public lines, and exit status 3.
#[tokio::test]
async fn a_log_file_in_clamonacc_conf_that_cannot_be_opened_is_exit_three() {
    let tmp = Temp::new();
    let log = tmp.0.join("missing").join("scanner.log");
    let (conf, _) = conf_pair(
        &tmp,
        &format!("LogFile {}\n", log.display()),
        "LocalSocket /absent\n",
    );
    let mut cmd = binary();
    cmd.arg("-c").arg(&conf).arg("--ping=1:0");
    let out = output(cmd).await;
    assert_eq!(out.status.code(), Some(3), "{}", text(&out));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!(
            "ERROR: Failed to open log file {}: No such file or directory\n",
            log.display()
        )
    );
    assert_eq!(
        out.stderr,
        b"ERROR: ClamClient: problem with internal logger\n"
    );
}

// Marking a large tree can take minutes. A stop asked meanwhile ends the
// scanner then, not once the tree is done. It is a clean stop, and the log has
// its line, even when nobody reads the scanner's stdout any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_during_the_initial_sweep_does_not_wait_for_it() {
    use std::io::{BufRead, BufReader};
    for unread in [false, true] {
        let tmp = Temp::new();
        let socket = tmp.0.join("clamd.sock");
        let conf = tmp.config(
            &socket,
            &format!(
                "{OWNER}OnAccessIncludePath {}\nOnAccessPrevention yes\nOnAccessDenyOnError yes\n",
                tmp.0.display()
            ),
        );
        let sample = tmp.0.join("sample");
        fs::write(&sample, b"data").unwrap();
        fs::create_dir(tmp.0.join("incoming")).unwrap();
        let (stop, server, _) = clamd(&socket, false);
        let mut child = Guard(
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "startup_child", "--nocapture"])
                .env("CLAMONACC_TEST_CONFIG", &conf)
                .env("CLAMONACC_TEST_MODE", "sweep-gated")
                .env("CLAMONACC_TEST_FILE", &sample)
                .env("CLAMONACC_TEST_OWNER_PID", std::process::id().to_string())
                .stdout(std::process::Stdio::piped())
                // The test executable itself complains of the closed pipe.
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        );
        let stdout = BufReader::new(child.0.stdout.take().unwrap());
        // A child that never gets there gives up by itself and closes the pipe.
        let mut stdout = tokio::task::spawn_blocking(move || {
            let mut stdout = stdout;
            let mut line = String::new();
            while line != "holding\n" {
                line.clear();
                assert_ne!(stdout.read_line(&mut line).unwrap(), 0, "never held");
            }
            Some(stdout)
        })
        .await
        .unwrap();
        if unread {
            stdout = None;
        }
        assert!(Command::new("kill")
            .args(["-TERM", &child.0.id().to_string()])
            .status()
            .unwrap()
            .success());
        // The sweep is still held here: nothing has released it.
        let deadline = Instant::now() + Duration::from_secs(12);
        let ended = tmp.0.join("ended");
        while !ended.exists() {
            assert!(Instant::now() < deadline, "the stop waited for the sweep");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        fs::write(tmp.0.join("release"), b"").unwrap();
        child.0.wait().unwrap();
        drop(stdout);
        // The execution held by a mark already placed is answered by policy.
        assert_eq!(
            fs::read_to_string(&ended).unwrap(),
            "0 [\"Deny\"]",
            "unread: {unread}"
        );
        let log = fs::read_to_string(tmp.0.join("scanner.log")).unwrap();
        assert!(log.contains("ClamScanQueue: stopped\n"), "{log}");
        stop.send(true).unwrap();
        server.await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabling_ddd_keeps_the_mount_subscription() {
    let tmp = Temp::new();
    let conf = tmp.config(
        &tmp.0.join("clamd.sock"),
        &format!(
            "{OWNER}OnAccessMountPath {}\nOnAccessDisableDDD yes\n",
            tmp.0.display()
        ),
    );
    let started = start(&tmp, &conf, &[], None).await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(
        started.marks,
        [format!(
            "Content flags=0x11 mask=0x8000029 {}",
            tmp.0.display()
        )]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_clamd_scratch_is_pruned_from_the_walk() {
    let tmp = Temp::new();
    fs::create_dir_all(tmp.0.join("clamd-tmp/work")).unwrap();
    let sibling = tmp.0.join("clamd-tmp-other");
    fs::create_dir(&sibling).unwrap();
    let conf = tmp.config(
        &tmp.0.join("clamd.sock"),
        &format!("{OWNER}OnAccessIncludePath {}\n", tmp.0.display()),
    );
    let started = start(&tmp, &conf, &[], None).await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    let mut expected = watched(&tmp.0);
    expected.extend(watched(&sibling));
    assert_eq!(sorted(&started.marks), sorted(&expected));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_clamd_scratch_is_refused_with_ddd_disabled() {
    let tmp = Temp::new();
    let scratch = tmp.0.join("clamd-tmp");
    fs::create_dir(&scratch).unwrap();
    let conf = tmp.config(
        &tmp.0.join("clamd.sock"),
        &format!(
            "{OWNER}OnAccessDisableDDD yes\nOnAccessIncludePath {}\nOnAccessIncludePath {}\n",
            scratch.display(),
            tmp.0.display()
        ),
    );
    let started = start(&tmp, &conf, &[], None).await;
    assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
    assert_eq!(
        started.marks,
        [format!(
            "Content flags=0x1 mask=0x8000029 {}",
            tmp.0.display()
        )]
    );
    assert!(started.stderr.contains("TemporaryDirectory"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_scratch_refusal_keeps_an_explicit_subdirectory() {
    for disabled in [false, true] {
        let tmp = Temp::new();
        let scratch = tmp.0.join("clamd-tmp");
        let project = scratch.join("project");
        fs::create_dir_all(&project).unwrap();
        let conf = tmp.config(
            &tmp.0.join("clamd.sock"),
            &format!(
                "{OWNER}OnAccessDisableDDD {}\nOnAccessIncludePath {}\nOnAccessIncludePath {}\n",
                if disabled { "yes" } else { "no" },
                scratch.display(),
                project.display()
            ),
        );
        let started = start(&tmp, &conf, &[], None).await;
        assert_eq!(started.code, 0, "{}{}", started.stdout, started.stderr);
        assert!(started.stderr.contains("TemporaryDirectory"));
        let mut expected = watched(&project);
        if disabled {
            expected.retain(|line| line.starts_with("Content "));
        }
        assert_eq!(sorted(&started.marks), expected);
    }
}
