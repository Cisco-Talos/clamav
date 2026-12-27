//! Exercise Cargo's actual build script independently of the machine's date.
use super::Temp;
use std::{fs, path::Path, process::Command};

const VERSIONED: &str = "#define VERSION \"9.8.7\"\n#define VERSION_SUFFIX \"-devel-19991231\"\n";

/// Run build.rs in a scratch package that may hold a generated clamav-config.h,
/// and return everything it told Cargo.
fn build_script(header: Option<&str>, overrides: &[(&str, &str)]) -> String {
    let tmp = Temp::new();
    let member = tmp.0.join("clamonacc");
    fs::create_dir(&member).unwrap();
    fs::write(
        tmp.0.join("CMakeLists.txt"),
        "project(ClamAV VERSION \"9.8.7\")\nset(VERSION_SUFFIX \"-devel-${TODAY}\")\n",
    )
    .unwrap();
    if let Some(header) = header {
        fs::create_dir(tmp.0.join("build")).unwrap();
        fs::write(tmp.0.join("build/clamav-config.h"), header).unwrap();
    }
    let executable = tmp.0.join("build-identity");
    let compiler = Command::new("rustc")
        .arg("--edition=2021")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("build.rs"))
        .arg("-o")
        .arg(&executable)
        .output()
        .unwrap();
    assert!(
        compiler.status.success(),
        "{}",
        String::from_utf8_lossy(&compiler.stderr)
    );
    let result = Command::new(executable)
        .current_dir(member)
        .env_remove("CLAMAV_BUILD_VERSION")
        .env_remove("CLAMAV_CONFDIR")
        .env_remove("SOURCE_DATE_EPOCH")
        .envs(overrides.iter().copied())
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap()
}

fn emitted(output: &str, name: &str) -> String {
    let prefix = format!("cargo:rustc-env={name}=");
    output
        .lines()
        .find_map(|line| line.strip_prefix(&prefix).map(str::to_owned))
        .unwrap_or_else(|| panic!("build script emits {name}: {output}"))
}

fn identity(header: Option<&str>, overrides: &[(&str, &str)]) -> String {
    emitted(&build_script(header, overrides), "CLAMAV_BUILD_VERSION")
}

fn confdir(header: Option<&str>, overrides: &[(&str, &str)]) -> String {
    emitted(&build_script(header, overrides), "CLAMAV_CONFDIR")
}

#[test]
fn cargo_uses_configured_package_identity_without_an_override() {
    assert_eq!(identity(Some(VERSIONED), &[]), "9.8.7-devel-19991231");
}

#[test]
fn explicit_identity_wins_over_configured_package_and_epoch() {
    assert_eq!(
        identity(
            Some(VERSIONED),
            &[
                ("CLAMAV_BUILD_VERSION", "7.6.5-supplied"),
                ("SOURCE_DATE_EPOCH", "946684800")
            ]
        ),
        "7.6.5-supplied"
    );
}

#[test]
fn reproducible_epoch_wins_over_existing_configuration() {
    assert_eq!(
        identity(Some(VERSIONED), &[("SOURCE_DATE_EPOCH", "946684800")]),
        "9.8.7-devel-20000101"
    );
}

#[test]
fn unconfigured_cargo_preserves_reproducible_identity() {
    assert_eq!(
        identity(None, &[("SOURCE_DATE_EPOCH", "946684800")]),
        "9.8.7-devel-20000101"
    );
}

#[test]
fn confdir_comes_from_the_environment_then_the_header_then_the_hardcoded_default() {
    let configured = format!("{VERSIONED}#define CONFDIR \"/opt/clamav/etc\"\n");
    assert_eq!(confdir(Some(&configured), &[]), "/opt/clamav/etc");
    assert_eq!(
        confdir(Some(&configured), &[("CLAMAV_CONFDIR", "/elsewhere")]),
        "/elsewhere"
    );
    // No CONFDIR in the header, and no header at all: scratch builds keep the
    // value that was hardcoded before clamonacc learned where to find its file.
    assert_eq!(confdir(Some(VERSIONED), &[]), "/etc/clamav");
    assert_eq!(confdir(None, &[]), "/etc/clamav");
    // A reproducible epoch asks for a fresh version, not for another config dir.
    assert_eq!(
        confdir(Some(&configured), &[("SOURCE_DATE_EPOCH", "946684800")]),
        "/opt/clamav/etc"
    );
}
