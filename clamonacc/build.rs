//! Share the enclosing ClamAV package identity, including reproducible dates.
use std::{env, fs, process::Command};
fn main() {
    println!("cargo:rerun-if-changed=../CMakeLists.txt");
    println!("cargo:rerun-if-changed=../build/clamav-config.h");
    println!("cargo:rerun-if-env-changed=CLAMAV_BUILD_VERSION");
    println!("cargo:rerun-if-env-changed=CLAMAV_CONFDIR");
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    let header = fs::read_to_string("../build/clamav-config.h").ok();
    let define = |name: &str| -> Option<String> {
        let prefix = format!("#define {name} \"");
        header
            .as_deref()?
            .lines()
            .find_map(|line| line.strip_prefix(&prefix)?.strip_suffix('"'))
            .map(str::to_owned)
    };
    let version = env::var("CLAMAV_BUILD_VERSION").unwrap_or_else(|_| {
        // Standalone Cargo builds in a configured source tree share CMake's
        // package identity rather than assigning a new development date.
        // An explicit reproducible epoch still requests a fresh identity.
        if env::var_os("SOURCE_DATE_EPOCH").is_none() {
            if let (Some(package), Some(suffix)) = (define("VERSION"), define("VERSION_SUFFIX")) {
                return format!("{package}{suffix}");
            }
        }
        let cmake = fs::read_to_string("../CMakeLists.txt").expect("ClamAV package CMakeLists");
        let package = cmake
            .split("VERSION \"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .expect("ClamAV project VERSION");
        let suffix = cmake
            .lines()
            .find_map(|line| {
                line.strip_prefix("set(VERSION_SUFFIX \"")
                    .and_then(|s| s.strip_suffix("\")"))
            })
            .expect("ClamAV VERSION_SUFFIX");
        let mut date = Command::new("date");
        date.arg("-u");
        if let Ok(epoch) = env::var("SOURCE_DATE_EPOCH") {
            date.args(["-d", &format!("@{epoch}")]);
        }
        let date = date.arg("+%Y%m%d").output().expect("UTC build date");
        assert!(date.status.success(), "invalid build date");
        format!(
            "{package}{}",
            suffix.replace(
                "${TODAY}",
                String::from_utf8(date.stdout).expect("ASCII date").trim()
            )
        )
    });
    assert!(
        !version.is_empty() && !version.contains(['\n', '\r']),
        "invalid ClamAV build version"
    );
    println!("cargo:rustc-env=CLAMAV_BUILD_VERSION={version}");
    // clamonacc.conf and clamd.conf live in the build's CONFDIR. CMake passes
    // it next to the version; a standalone Cargo build finds it in the
    // generated header; a scratch build keeps the value hardcoded before the
    // configuration split.
    let confdir = env::var("CLAMAV_CONFDIR")
        .ok()
        .or_else(|| define("CONFDIR"))
        .unwrap_or_else(|| "/etc/clamav".to_owned());
    assert!(
        !confdir.is_empty() && !confdir.contains(['\n', '\r']),
        "invalid ClamAV configuration directory"
    );
    println!("cargo:rustc-env=CLAMAV_CONFDIR={confdir}");
}
