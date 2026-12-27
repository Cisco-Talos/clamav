use super::*;

const FATAL: &str = "ERROR: Clamonacc: clamonacc has experienced a fatal error, if you continue to see this error, please run clamonacc with --verbose and report the issue and crash report to the developers\n";

// Execute the installed signal path: restoring SIGUSR2 reload, forgetting to
// block external SIGSEGV before runtime creation, losing its fatal report, or
// exiting before cooperative stop messages must fail these subprocess tests.
async fn external_signal(name: &str, fatal: bool) {
    let tmp = Temp::new();
    let socket = tmp.0.join("clamd.sock");
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf();
    let _peer = Guard(
        Command::new("python3")
            .args(["-I"])
            .arg(root.join("harness/fake_clamd.py"))
            .arg(&socket)
            .arg("pong")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(4);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "peer did not bind");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let conf = tmp.config(
        &socket,
        &format!(
            "OnAccessExcludeRootUID yes\nOnAccessDisableDDD yes\nOnAccessIncludePath {}\n",
            tmp.0.display()
        ),
    );
    let trace = tmp.0.join("fanotify.log");
    let mut command = binary();
    command
        .args(["-F", "-c"])
        .arg(&conf)
        .env("FAKE_FANOTIFY_LOG", &trace)
        .stdout(File::create(tmp.0.join("stdout")).unwrap())
        .stderr(File::create(tmp.0.join("stderr")).unwrap());
    let mut child = Guard(command.spawn().unwrap());
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "scanner exited before signal: {}",
            fs::read_to_string(tmp.0.join("stderr")).unwrap()
        );
        let marked = fs::read_to_string(&trace)
            .unwrap_or_default()
            .lines()
            .any(|line| line.starts_with("mark "));
        if marked {
            break;
        }
        assert!(Instant::now() < deadline, "scanner did not admit its watch");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(Command::new("kill")
        .args([name, &child.0.id().to_string()])
        .status()
        .unwrap()
        .success());
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert_eq!(
                status.code(),
                Some(0),
                "{}",
                fs::read_to_string(tmp.0.join("stderr")).unwrap()
            );
            break;
        }
        assert!(Instant::now() < deadline, "{name} did not stop scanner");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        fs::read_to_string(tmp.0.join("stdout")).unwrap(),
        "ClamScanQueue: stopped\nClamonacc: stopped\n"
    );
    assert_eq!(
        fs::read_to_string(tmp.0.join("stderr")).unwrap(),
        if fatal { FATAL } else { "" }
    );
}

#[tokio::test]
async fn sigterm_stops_with_source_public_output() {
    external_signal("-TERM", false).await;
}
#[tokio::test]
async fn sigint_stops_with_source_public_output() {
    external_signal("-INT", false).await;
}
#[tokio::test]
async fn sigusr2_stops_with_source_public_output() {
    external_signal("-USR2", false).await;
}
#[tokio::test]
async fn external_sigsegv_reports_fatal_and_exits_zero() {
    external_signal("-SEGV", true).await;
}
