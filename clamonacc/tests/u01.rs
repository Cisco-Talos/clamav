use clamonacc::{error::ClamonaccError, kernel as kernel_api};

mod error {
    use super::*;
    use std::{error::Error, io, path::PathBuf};

    #[test]
    fn syscall_preserves_name_path_and_cause() {
        let error = ClamonaccError::Syscall {
            name: "fanotify_mark",
            path: Some(PathBuf::from("/watched/file")),
            source: io::Error::from_raw_os_error(13),
        };
        let message = error.to_string();
        assert!(message.contains("fanotify_mark"), "{message}");
        assert!(message.contains("/watched/file"), "{message}");
        assert!(
            message.contains(&io::Error::from_raw_os_error(13).to_string()),
            "{message}"
        );
        assert!(error.source().is_some());
    }

    #[test]
    fn syscall_without_path_still_names_operation() {
        let error = ClamonaccError::Syscall {
            name: "uname",
            path: None,
            source: io::Error::from_raw_os_error(5),
        };
        assert!(error.to_string().contains("uname"));
        assert!(error.source().is_some());
    }

    #[test]
    fn clamd_reply_preserves_raw_bytes_and_scan_context() {
        let bytes = b"/file with spaces: Access denied ERROR\0\xff".to_vec();
        let error = ClamonaccError::ClamdReply {
            bytes: bytes.clone(),
            context: "scan /file with spaces attempt 2".into(),
        };
        let message = error.to_string();
        assert!(
            message.contains("scan /file with spaces attempt 2"),
            "{message}"
        );
        assert!(message.contains("Access denied ERROR"), "{message}");
        assert!(matches!(error, ClamonaccError::ClamdReply { bytes: raw, .. } if raw == bytes));
    }

    #[test]
    fn config_names_option_value_and_reason() {
        let error = ClamonaccError::Config {
            option: "OnAccessExcludePath".into(),
            value: "[".into(),
            reason: "invalid regex".into(),
        };
        let message = error.to_string();
        for context in ["OnAccessExcludePath", "[", "invalid regex"] {
            assert!(message.contains(context), "{message}");
        }
    }

    #[test]
    fn kernel_floor_names_found_and_required() {
        let error = ClamonaccError::KernelFloor {
            found: "5.8.0-arch".into(),
            required: "5.9",
        };
        let message = error.to_string();
        assert!(message.contains("5.8.0-arch"), "{message}");
        assert!(message.contains("5.9"), "{message}");
    }

    #[test]
    fn blocked_retains_concrete_reason() {
        let error = ClamonaccError::Blocked {
            reason: "fanotify requires CAP_SYS_ADMIN".into(),
        };
        assert!(error
            .to_string()
            .contains("fanotify requires CAP_SYS_ADMIN"));
    }

    #[test]
    fn io_preserves_context_and_source() {
        let error = ClamonaccError::Io {
            context: "reading /etc/clamd.conf".into(),
            source: io::Error::from_raw_os_error(2),
        };
        let message = error.to_string();
        assert!(message.contains("reading /etc/clamd.conf"), "{message}");
        assert!(
            message.contains(&io::Error::from_raw_os_error(2).to_string()),
            "{message}"
        );
        assert!(error.source().is_some());
    }
}

mod kernel {
    use super::*;

    #[test]
    fn parses_leading_version_and_vendor_suffixes() {
        for (release, expected) in [
            ("5.8.0-arch", (5, 8)),
            ("5.9", (5, 9)),
            ("5.15.0-1029-azure", (5, 15)),
            ("6.8.0", (6, 8)),
            ("5.4.0-backport-5.9", (5, 4)),
            ("5.9-rc1", (5, 9)),
        ] {
            assert_eq!(
                kernel_api::parse_release(release).unwrap(),
                expected,
                "{release}"
            );
        }
    }

    #[test]
    fn accepts_floor_and_newer_including_next_major() {
        for release in ["5.9", "5.15.0-1029-azure", "6.8.0", "6.0.0", "10.1.0"] {
            kernel_api::check_release(release).unwrap();
        }
    }

    #[test]
    fn rejects_old_releases_even_with_backport_version_in_suffix() {
        for release in ["5.8.0-arch", "5.4.0-backport-5.9", "4.19.300", "3.8"] {
            match kernel_api::check_release(release).unwrap_err() {
                ClamonaccError::KernelFloor { found, required } => {
                    assert_eq!(found, release);
                    assert_eq!(required, "5.9");
                }
                other => panic!("wrong error for {release}: {other}"),
            }
        }
    }

    #[test]
    fn malformed_or_overflowed_release_is_contextual_error_without_panic() {
        for release in [
            "",
            "5",
            "5.",
            "Linux 6.8",
            "x.9",
            "5.x",
            "-5.9",
            "5.9garbage",
            "999999999999999999999999999.9",
        ] {
            let error = kernel_api::check_release(release).unwrap_err();
            assert!(
                matches!(&error, ClamonaccError::Config { option, value, .. }
                if option == "uname.release" && value == release),
                "{error}"
            );
        }
    }

    #[test]
    fn runtime_check_agrees_with_actual_uname_release() {
        let uts = nix::sys::utsname::uname().unwrap();
        let release = uts.release().to_str().unwrap();
        assert_eq!(
            kernel_api::check_floor().is_ok(),
            kernel_api::check_release(release).is_ok()
        );
    }
}
