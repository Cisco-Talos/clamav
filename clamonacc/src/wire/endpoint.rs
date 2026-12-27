//! Owned Unix endpoint configuration; connection lifecycle belongs to the pool.
use crate::{error::ClamonaccError, options::Options};
use std::{os::unix::ffi::OsStrExt, path::PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    Unix(PathBuf),
}

impl Endpoint {
    /// Prefer an explicit LocalSocket, including in a shared Unix/TCP config.
    /// With no endpoint settings the configuration is refused: a default
    /// under `/tmp` is a world-writable path any local user can pre-create,
    /// so clamd impersonation would be one `nc -lU` away (the C daemon's
    /// `/tmp/clamd.socket` fallback is not carried over). TCP-only
    /// configuration is rejected; it must never silently become a
    /// connection to some Unix socket.
    ///
    /// Paths are copied byte-for-byte, without canonicalization, stat or connect.
    /// Relative paths retain their normal working-directory semantics; the pool owns
    /// connection errors (including platform socket pathname length limits).
    pub fn resolve(options: &Options) -> Result<Self, ClamonaccError> {
        if let Some(path) = &options.local_socket {
            let bytes = path.as_os_str().as_bytes();
            let invalid = if bytes.is_empty() {
                Some("Unix socket path must not be empty")
            } else if bytes.contains(&0) {
                Some("Unix socket path must not contain NUL bytes")
            } else {
                None
            };
            if let Some(reason) = invalid {
                return Err(ClamonaccError::Config {
                    option: "LocalSocket".into(),
                    value: format!("{:?}", path.as_os_str()),
                    reason: reason.into(),
                });
            }
            return Ok(Self::Unix(path.clone()));
        }

        if let Some(port) = options.tcp_socket.filter(|port| *port > u16::MAX.into()) {
            return Err(ClamonaccError::Config {
                option: "TCPSocket".into(),
                value: port.to_string(),
                reason: "TCP port exceeds 65535".into(),
            });
        }

        let tcp = if !options.tcp_addrs.is_empty() {
            Some(("TCPAddr", options.tcp_addrs.join(", ")))
        } else {
            options
                .tcp_socket
                .map(|port| ("TCPSocket", port.to_string()))
        };
        if let Some((option, value)) = tcp {
            return Err(ClamonaccError::Config {
                option: option.into(),
                value,
                reason: "TCP is not supported, only Unix sockets; configure LocalSocket".into(),
            });
        }
        Err(ClamonaccError::Config {
            option: "LocalSocket".into(),
            value: String::new(),
            reason: "no clamd endpoint configured; set LocalSocket to clamd's Unix socket \
                     (for example /run/clamav/clamd.sock) — there is no default"
                .into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};

    fn parsed(clamd_conf: &str) -> Options {
        Options::parse_files(
            crate::options::ConfigFiles {
                clamonacc: "",
                clamd: clamd_conf,
            },
            &[],
        )
        .unwrap()
        .0
    }

    #[test]
    fn no_endpoint_is_a_config_error_not_a_tmp_socket() {
        for options in [Options::default(), parsed("# no endpoint\n")] {
            match Endpoint::resolve(&options) {
                Err(ClamonaccError::Config { option, reason, .. }) => {
                    assert_eq!(option, "LocalSocket");
                    assert!(reason.contains("no default"), "{reason}");
                }
                other => panic!("an unconfigured endpoint resolved: {other:?}"),
            }
        }
    }

    #[test]
    fn explicit_local_socket_preserves_path_without_filesystem_lookup() {
        for name in [
            "/nonexistent-clamonacc-test/clamd.socket",
            "relative/../clamd.sock",
        ] {
            assert_eq!(
                Endpoint::resolve(&parsed(&format!("LocalSocket {name}\n"))).unwrap(),
                Endpoint::Unix(PathBuf::from(name))
            );
        }
    }

    #[test]
    fn quoted_local_socket_keeps_spaces() {
        assert_eq!(
            Endpoint::resolve(&parsed("LocalSocket \"/run/clamd socket \"\n")).unwrap(),
            Endpoint::Unix(PathBuf::from("/run/clamd socket "))
        );
    }

    #[test]
    fn local_socket_keeps_non_utf8_bytes() {
        let name = PathBuf::from(OsString::from_vec(b"/run/clamd-\xff.sock".to_vec()));
        let opts = Options {
            local_socket: Some(name.clone()),
            ..Options::default()
        };
        assert_eq!(Endpoint::resolve(&opts).unwrap(), Endpoint::Unix(name));
    }

    fn assert_tcp_rejected(config: &str, expected_option: &str, expected_value: &str) {
        let err = Endpoint::resolve(&parsed(config)).unwrap_err();
        match &err {
            ClamonaccError::Config {
                option,
                value,
                reason,
            } => {
                assert_eq!(option, expected_option);
                assert!(value.contains(expected_value), "{value:?}");
                assert!(reason.contains("Unix"));
                assert!(reason.contains("LocalSocket"));
                assert!(reason.contains("TCP"));
            }
            other => panic!("expected contextual config rejection, got {other:?}"),
        }
        assert!(err.to_string().contains(expected_option));
    }

    #[test]
    fn tcp_address_without_unix_is_rejected() {
        assert_tcp_rejected("TCPAddr 127.0.0.1\n", "TCPAddr", "127.0.0.1");
        assert_tcp_rejected("TCPAddr ::1\nTCPAddr 192.0.2.1\n", "TCPAddr", "::1");
    }

    #[test]
    fn tcp_port_without_unix_is_rejected() {
        assert_tcp_rejected("TCPSocket 3310\n", "TCPSocket", "3310");
    }

    #[test]
    fn tcp_address_and_port_never_fall_back_to_default_unix() {
        assert_tcp_rejected(
            "TCPSocket 3310\nTCPAddr localhost\n",
            "TCPAddr",
            "localhost",
        );
    }

    #[test]
    fn explicit_unix_wins_in_shared_daemon_config() {
        let opts = parsed("LocalSocket /run/clamd.sock\nTCPSocket 3310\nTCPAddr 127.0.0.1\n");
        assert_eq!(
            Endpoint::resolve(&opts).unwrap(),
            Endpoint::Unix("/run/clamd.sock".into())
        );
    }

    #[test]
    fn endpoints_coexist_and_own_their_configuration() {
        let mut first_opts = parsed("LocalSocket /run/first.sock\n");
        let first = Endpoint::resolve(&first_opts).unwrap();
        let second = Endpoint::resolve(&parsed("LocalSocket /run/second.sock\n")).unwrap();
        first_opts.local_socket = Some("/run/changed.sock".into());
        drop(first_opts);
        assert_eq!(first, Endpoint::Unix("/run/first.sock".into()));
        assert_eq!(second, Endpoint::Unix("/run/second.sock".into()));
        assert!(Endpoint::resolve(&Options::default()).is_err());
    }

    #[test]
    fn invalid_explicit_unix_is_visible_instead_of_falling_back() {
        for name in ["", "/run/clamd\0.sock"] {
            let opts = Options {
                local_socket: Some(name.into()),
                tcp_socket: Some(3310),
                ..Options::default()
            };
            match Endpoint::resolve(&opts).unwrap_err() {
                ClamonaccError::Config { option, reason, .. } => {
                    assert_eq!(option, "LocalSocket");
                    assert!(reason.contains(if name.is_empty() { "empty" } else { "NUL" }));
                }
                other => panic!("expected LocalSocket config error, got {other:?}"),
            }
        }
    }
}
