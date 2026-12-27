//! Linux 5.9 is the minimum ABI for FAN_REPORT_DFID_NAME.
use crate::error::ClamonaccError;

/// Read only the leading major/minor pair. Vendor and backport suffixes
/// never establish support for an ABI missing from that leading version.
pub fn parse_release(release: &str) -> Result<(u32, u32), ClamonaccError> {
    let invalid = || ClamonaccError::Config {
        option: "uname.release".into(),
        value: release.into(),
        reason: "expected a leading numeric major.minor Linux release".into(),
    };
    let (major, remainder) = release.split_once('.').ok_or_else(invalid)?;
    if major.is_empty() || !major.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    let minor_end = remainder
        .bytes()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    if minor_end == 0 {
        return Err(invalid());
    }
    // A patch level or vendor/prerelease suffix may follow the minor.
    if let Some(next) = remainder.as_bytes().get(minor_end) {
        if !matches!(next, b'.' | b'-' | b'+') {
            return Err(invalid());
        }
    }
    let major = major.parse::<u32>().map_err(|_| invalid())?;
    let minor = remainder[..minor_end]
        .parse::<u32>()
        .map_err(|_| invalid())?;
    Ok((major, minor))
}

/// Injectable release check for deterministic startup tests and diagnostics.
pub fn check_release(release: &str) -> Result<(), ClamonaccError> {
    if parse_release(release)? < (5, 9) {
        return Err(ClamonaccError::KernelFloor {
            found: release.into(),
            required: "5.9",
        });
    }
    Ok(())
}

/// Query uname through nix's safe syscall boundary; no crate-local unsafe,
/// subprocess dependency, /proc dependency or silent ABI fallback is needed.
pub fn check_floor() -> Result<(), ClamonaccError> {
    let uts = nix::sys::utsname::uname().map_err(|errno| ClamonaccError::Syscall {
        name: "uname",
        path: None,
        source: std::io::Error::from_raw_os_error(errno as i32),
    })?;
    let release = uts
        .release()
        .to_str()
        .ok_or_else(|| ClamonaccError::Config {
            option: "uname.release".into(),
            value: uts.release().to_string_lossy().into_owned(),
            reason: "kernel release is not UTF-8".into(),
        })?;
    check_release(release)
}
