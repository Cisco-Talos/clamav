use super::*;
fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}
const CLAMONACC: &str = include_str!("../../tests/fixtures/clamonacc.conf.options");
const CLAMD: &str = include_str!("../../tests/fixtures/clamd.conf.options");
fn parse(s: &str) -> Options {
    Options::parse(s, &[]).unwrap()
}
fn both(clamonacc: &str, clamd: &str) -> (Options, Fallback) {
    Options::parse_files(ConfigFiles { clamonacc, clamd }, &[]).unwrap()
}
fn refused(text: &str) -> ClamonaccError {
    Options::parse_files(
        ConfigFiles {
            clamonacc: text,
            clamd: "",
        },
        &[],
    )
    .unwrap_err()
}
fn line_of(error: &ClamonaccError) -> (ConfigFile, usize) {
    match error {
        ClamonaccError::ConfigLine { file, line, .. } => (*file, *line),
        other => panic!("not a configuration line: {other}"),
    }
}

#[test]
fn every_consumed_config_name_and_repeated_list_is_typed() {
    let (o, fallback) = both(CLAMONACC, CLAMD);
    assert!(o.prevention && o.exclude_root_uid && o.disable_ddd && o.deny_on_error);
    assert_eq!(
        o.include_paths,
        vec![PathBuf::from("/srv/a"), "/srv/space dir".into()]
    );
    assert_eq!(
        o.mount_paths,
        vec![PathBuf::from("/mnt/a"), "/mnt/b".into()]
    );
    assert_eq!(o.exclude_unames, ["clam", "backup"]);
    assert_eq!(o.exclude_uids, [123, 456]);
    assert_eq!(o.exclude_paths, ["^/srv/cache", "/scratch$"]);
    assert_eq!(o.curl_timeout, Duration::from_millis(1234));
    assert_eq!(
        (o.retry_attempts, o.max_threads, o.max_file_size),
        (3, 7, 12582912)
    );
    assert_eq!(o.log, Some("/var/log/clamav/clamonacc.log".into()));
    assert_eq!(o.local_socket, Some("/run/clamd.sock".into()));
    assert_eq!(o.tcp_socket, Some(3310));
    assert_eq!(o.tcp_addrs, ["127.0.0.1", "::1"]);
    assert_eq!(o.temporary_directory, Some("/var/tmp/clam".into()));
    assert_eq!(o.stream_max_length, 26214400);
    // Nothing came from clamd.conf, so only the tombstone is reported.
    assert_eq!(
        fallback,
        Fallback {
            deprecated: vec![],
            extra_scanning: true,
        }
    );
}
#[test]
fn defaults_are_table_defaults_not_suggested_examples() {
    let o = parse("");
    assert!(!o.prevention && !o.exclude_root_uid && !o.disable_ddd && !o.deny_on_error);
    assert_eq!(
        (
            o.retry_attempts,
            o.max_threads,
            o.max_file_size,
            o.stream_max_length
        ),
        (0, 5, 5242880, 104857600)
    );
    assert_eq!(o.curl_timeout, Duration::from_millis(5000));
    assert!(o.local_socket.is_none() && o.tcp_socket.is_none() && o.temporary_directory.is_none());
    assert!(
        o.include_paths.is_empty()
            && o.exclude_paths.is_empty()
            && o.mount_paths.is_empty()
            && o.exclude_uids.is_empty()
            && o.exclude_unames.is_empty()
            && o.tcp_addrs.is_empty()
    );
    assert!(
        !o.foreground
            && !o.help
            && !o.version
            && !o.remove
            && !o.infected
            && !o.stream
            && !o.fdpass
            && !o.multiscan
            && !o.allmatch
            && !o.wait
            && !o.verbose
            && !o.quiet
            && !o.stdout
    );
    assert!(
        o.ping.is_none()
            && o.log.is_none()
            && o.move_to.is_none()
            && o.copy_to.is_none()
            && o.watch_list.is_none()
            && o.exclude_list.is_none()
    );
}

/// The invariant the loader and the C table share: the names clamonacc accepts
/// in clamonacc.conf are exactly the named rows that carry OPT_CLAMONACC.
#[test]
fn clamonacc_keys_are_exactly_the_option_tables_opt_clamonacc_rows() {
    let table: std::collections::BTreeSet<String> = OPTION_TABLE
        .lines()
        .filter_map(|row| {
            let rest = row.trim_start().strip_prefix("{\"")?;
            let (name, _) = rest.split_once('"')?;
            carries(row, "OPT_CLAMONACC").then(|| name.to_owned())
        })
        .collect();
    assert_eq!(
        table,
        CLAMONACC_KEYS.iter().map(|k| k.to_string()).collect()
    );
}
#[test]
fn the_key_list_is_clamd_config_log_file_and_the_onaccess_names() {
    // Evaluated here as a function, not folded into the constant above.
    let keys = clamonacc_keys();
    assert_eq!(&keys[..2], ["ClamdConfig", "LogFile"]);
    assert_eq!(keys[2..], ONACCESS_KEYS);
    assert_eq!(keys, CLAMONACC_KEYS);
}
#[test]
fn text_after_a_closing_quote_is_refused_unless_it_is_a_comment() {
    let (quoted, _) = both("LogFile \"/var/log/clamonacc.log\" # kept for later\n", "");
    assert_eq!(quoted.log, Some("/var/log/clamonacc.log".into()));
    let error = refused("LogFile \"/var/log/clamonacc.log\" and more\n");
    assert_eq!(line_of(&error), (ConfigFile::Clamonacc, 1));
    assert!(
        error
            .to_string()
            .contains("unexpected text after closing quote"),
        "{error}"
    );
}
#[test]
fn a_lone_double_dash_ends_the_options_and_nothing_may_follow_it() {
    let options = Options::parse("", &args(&["--verbose", "--"])).unwrap();
    assert!(options.verbose);
    assert!(Options::parse("", &args(&[])).unwrap().log.is_none());
    let error = Options::parse("", &args(&["--", "--log", "/x"])).unwrap_err();
    assert!(
        matches!(error, ClamonaccError::Config { ref option, .. } if option == "arguments"),
        "{error}"
    );
}
#[test]
fn clamd_settings_and_every_onaccess_tombstone_belong_to_clamd_in_the_table() {
    for name in CLAMD_SETTINGS {
        assert!(table_owns(name, "OPT_CLAMD"), "{name}");
        assert!(!table_owns(name, "OPT_CLAMONACC"), "{name}");
    }
    // clamd accepts an OnAccess* line left in its file and warns: each one
    // needs a deprecated OPT_CLAMD row as well as clamonacc's live row.
    for name in ONACCESS_KEYS {
        assert!(table_owns(name, "OPT_CLAMD"), "{name}");
        assert!(table_owns(name, "OPT_CLAMONACC"), "{name}");
    }
    // Owners are whole words: a clamdscan-only row is not a clamd setting.
    assert!(carries(
        "{\"X\", NULL, 0, 0, NULL, 0, NULL, 0, OPT_CLAMD | OPT_DEPRECATED}",
        "OPT_CLAMD"
    ));
    assert!(!carries(
        "{\"X\", NULL, 0, 0, NULL, 0, NULL, 0, OPT_CLAMDSCAN}",
        "OPT_CLAMD"
    ));
}

#[test]
fn unknown_onaccess_option_is_fatal_in_either_file_and_clamds_own_lines_are_tolerated() {
    for text in [
        "OnAccessPreventoin yes",
        "OnAccessPreventoin yes\nDatabaseDirectory /x\n",
    ] {
        let e = refused(text).to_string();
        assert!(
            e.contains("OnAccessPreventoin") && e.contains("yes") && e.contains("unknown"),
            "{e}"
        );
    }
    let (o, fallback) = both(
        "",
        "LogTime yes\nUser clamav\nMaxScanSize 400M\nThisIsNotAnOption yes\n",
    );
    assert_eq!(fallback, Fallback::default());
    assert!(o.local_socket.is_none() && o.include_paths.is_empty());
    let error = Options::parse_files(
        ConfigFiles {
            clamonacc: "",
            clamd: "ScanPE yes\nOnAccessDisableDDD perhaps\n",
        },
        &[],
    )
    .unwrap_err();
    assert_eq!(line_of(&error), (ConfigFile::Clamd, 2));
    assert!(error.to_string().contains("OnAccessDisableDDD"), "{error}");
}

#[test]
fn clamonacc_conf_refuses_clamd_settings_unknown_names_and_example() {
    // A socket setting here would look authoritative and be ignored, and
    // clamonacc has no Foreground setting: it still requires -F.
    for (text, line, name, reason) in [
        (
            "LocalSocket /run/clamd.sock\n",
            1,
            "LocalSocket",
            UNKNOWN_OPTION,
        ),
        ("TCPSocket 3310\n", 1, "TCPSocket", UNKNOWN_OPTION),
        ("TCPAddr any\n", 1, "TCPAddr", UNKNOWN_OPTION),
        (
            "TemporaryDirectory /tmp\n",
            1,
            "TemporaryDirectory",
            UNKNOWN_OPTION,
        ),
        (
            "StreamMaxLength 25M\n",
            1,
            "StreamMaxLength",
            UNKNOWN_OPTION,
        ),
        ("Foreground yes\n", 1, "Foreground", UNKNOWN_OPTION),
        (
            "DatabaseDirectory /var/lib/clamav\n",
            1,
            "DatabaseDirectory",
            UNKNOWN_OPTION,
        ),
        (
            "OnAccessPreventoin yes\n",
            1,
            "OnAccessPreventoin",
            UNKNOWN_ONACCESS,
        ),
        (
            "# comment\n\nUnrecognized yes\n",
            3,
            "Unrecognized",
            UNKNOWN_OPTION,
        ),
    ] {
        let error = refused(text);
        assert_eq!(line_of(&error), (ConfigFile::Clamonacc, line), "{text:?}");
        match error {
            ClamonaccError::ConfigLine { source, .. } => match *source {
                ClamonaccError::Config {
                    option,
                    value,
                    reason: found,
                } => {
                    assert_eq!(
                        (option.as_str(), value.as_str(), found.as_str()),
                        (
                            name,
                            text.lines()
                                .nth(line - 1)
                                .unwrap()
                                .split_once(' ')
                                .unwrap()
                                .1,
                            reason
                        ),
                        "{text:?}"
                    );
                }
                other => panic!("{text:?}: {other}"),
            },
            other => panic!("{text:?}: {other}"),
        }
    }
    let example = refused("Example\n");
    assert_eq!(line_of(&example), (ConfigFile::Clamonacc, 1));
    assert!(example.to_string().contains("Example"), "{example}");
}

#[test]
fn sizes_use_binary_units_and_zero_means_unlimited() {
    for (v, want) in [
        ("1", 1),
        ("2K", 2048),
        ("3m", 3145728),
        ("1G", 1073741824),
        ("0", i64::MAX as u64),
    ] {
        let (o, _) = both(
            &format!("OnAccessMaxFileSize {v}"),
            &format!("StreamMaxLength {v}"),
        );
        assert_eq!(o.max_file_size, want, "{v}");
        assert_eq!(o.stream_max_length, want, "{v}");
    }
}
#[test]
fn booleans_accept_c_spellings_case_insensitively() {
    for (s, want) in [
        ("yes", true),
        ("TRUE", true),
        ("1", true),
        ("No", false),
        ("false", false),
        ("0", false),
    ] {
        assert_eq!(parse(&format!("OnAccessPrevention {s}")).prevention, want);
    }
}
#[test]
fn comments_crlf_quotes_and_final_line_survive() {
    let (o, _) = both(
        "  # comment\r\nOnAccessIncludePath \"/space dir\" # comment\r\nOnAccessMaxThreads 9# comment\nOnAccessPrevention YES # comment\n",
        "LocalSocket /run/clamd.sock",
    );
    assert_eq!(o.include_paths, [PathBuf::from("/space dir")]);
    assert_eq!(o.max_threads, 9);
    assert!(o.prevention);
    assert_eq!(o.local_socket, Some("/run/clamd.sock".into()));
}
#[test]
fn malformed_values_return_contextual_errors_from_their_own_file() {
    for (name, value) in [
        ("OnAccessMaxThreads", "-1"),
        ("OnAccessMaxThreads", "5x"),
        ("OnAccessMaxFileSize", "2MB"),
        ("OnAccessMaxFileSize", "18446744073709551615G"),
        ("OnAccessPrevention", "maybe"),
        ("OnAccessExcludeUID", "4294967296"),
        ("OnAccessIncludePath", ""),
        ("ClamdConfig", "\"unterminated"),
        ("LogFile", ""),
    ] {
        let error = ClamonaccConf::parse(&format!("# c\n{name} {value}")).unwrap_err();
        let e = error.to_string();
        assert!(e.contains(name), "{e}");
        assert!(e.contains("clamonacc.conf line 2"), "{e}");
    }
    // A worker count of zero is refused after the files are read, as C does.
    let e = refused("OnAccessMaxThreads 0\n").to_string();
    assert!(
        e.contains("OnAccessMaxThreads") && e.contains("positive"),
        "{e}"
    );
    for (name, value) in [
        ("TCPSocket", "not-a-port"),
        ("TCPSocket", "65536x"),
        ("LocalSocket", "\"unterminated"),
        ("StreamMaxLength", "1MB"),
        ("TCPAddr", "\"open"),
    ] {
        let error = Options::parse_files(
            ConfigFiles {
                clamonacc: "",
                clamd: &format!("{name} {value}"),
            },
            &[],
        )
        .unwrap_err();
        assert_eq!(line_of(&error), (ConfigFile::Clamd, 1));
        assert!(error.to_string().contains(name), "{error}");
    }
}

#[test]
fn unquoted_crlf_socket_retains_carriage_return_like_optparser() {
    // config-crlf-final-line.json: fgets removes LF but optparser's right
    // trim deliberately lists only space, tab and LF, so CR is path data.
    let (options, _) = both(
        "OnAccessMaxThreads 1",
        "# comment\r\nLocalSocket /run/clamd.sock\r\n",
    );
    assert_eq!(options.local_socket, Some("/run/clamd.sock\r".into()));
    assert_eq!(options.max_threads, 1);
    let (quoted, _) = both("", "LocalSocket \"/run/clamd.sock\"\r\n");
    assert_eq!(quoted.local_socket, Some("/run/clamd.sock".into()));
}

#[test]
fn crlf_numeric_and_boolean_arguments_fail_source_format_validation() {
    for (name, value) in [
        ("OnAccessDenyOnError", "yes\r"),
        ("OnAccessMaxThreads", "1\r"),
        ("OnAccessMaxFileSize", "1M\r"),
    ] {
        match Options::parse_files(
            ConfigFiles {
                clamonacc: &format!("{name} {value}\n"),
                clamd: "",
            },
            &[],
        ) {
            Err(ClamonaccError::ConfigLine {
                file: ConfigFile::Clamonacc,
                source,
                ..
            }) => match *source {
                ClamonaccError::Config {
                    option,
                    value: raw,
                    reason,
                } => {
                    assert_eq!(option, name);
                    assert_eq!(raw, value);
                    assert_eq!(reason, CONFIG_ARGUMENT_FORMAT);
                }
                other => panic!("{name}: C's anchored argument regex rejects CR: {other:?}"),
            },
            other => panic!("{name}: C's anchored argument regex rejects CR: {other:?}"),
        }
    }
}

#[test]
fn tcp_port_range_is_deferred_until_client_setup() {
    let (options, _) = both("", "TCPSocket 65536\nTCPAddr 127.0.0.1\n");
    assert_eq!(options.tcp_socket.map(u64::from), Some(65536));
    assert!(crate::wire::endpoint::Endpoint::resolve(&options).is_err());
    let (options, _) = both("", "TCPSocket 65536\nLocalSocket /run/clamd.sock\n");
    assert_eq!(
        crate::wire::endpoint::Endpoint::resolve(&options).unwrap(),
        crate::wire::endpoint::Endpoint::Unix("/run/clamd.sock".into())
    );
}
#[test]
fn repeated_scalars_keep_first_value_like_optaddarg() {
    let (o, _) = both(
        "OnAccessMaxThreads 2\nOnAccessMaxThreads 4\n",
        "LocalSocket /first\nLocalSocket /second",
    );
    assert_eq!(o.max_threads, 2);
    assert_eq!(o.local_socket, Some("/first".into()));
}
#[test]
fn long_cli_flags_and_values_are_preserved() {
    let o = Options::parse(
        "",
        &args(&[
            "--foreground",
            "--config-file=/tmp/c.conf",
            "--log",
            "/tmp/log",
            "--move=/quarantine",
            "--copy",
            "/copies",
            "--remove",
            "--version",
            "--help",
            "--infected",
            "--stream",
            "--fdpass",
            "--multiscan",
            "--allmatch",
            "--watch-list",
            "/watch",
            "--exclude-list=/exclude",
            "--wait",
            "--verbose",
            "--quiet",
            "--stdout",
        ]),
    )
    .unwrap();
    assert!(
        o.foreground
            && o.remove
            && o.version
            && o.help
            && o.infected
            && o.stream
            && o.fdpass
            && o.multiscan
            && o.allmatch
            && o.wait
            && o.verbose
            && o.quiet
            && o.stdout
    );
    assert_eq!(o.config_path, Some("/tmp/c.conf".into()));
    assert_eq!(o.log, Some("/tmp/log".into()));
    assert_eq!(o.move_to, Some("/quarantine".into()));
    assert_eq!(o.copy_to, Some("/copies".into()));
    assert_eq!(o.watch_list, Some("/watch".into()));
    assert_eq!(o.exclude_list, Some("/exclude".into()));
}
#[test]
fn short_aliases_clusters_and_attached_values() {
    let o = Options::parse(
        "",
        &args(&[
            "-FViwhmvz",
            "-c/tmp/c",
            "-l",
            "/log",
            "-W/watch",
            "-e",
            "/exclude",
            "-p3:5",
        ]),
    )
    .unwrap();
    assert!(
        o.foreground
            && o.version
            && o.infected
            && o.wait
            && o.help
            && o.multiscan
            && o.verbose
            && o.allmatch
    );
    assert_eq!(o.config_path, Some("/tmp/c".into()));
    assert_eq!(o.log, Some("/log".into()));
    assert_eq!(o.watch_list, Some("/watch".into()));
    assert_eq!(o.exclude_list, Some("/exclude".into()));
    assert_eq!(
        o.ping,
        Some(Ping {
            attempts: 3,
            interval: Duration::from_secs(5)
        })
    );
}
#[test]
fn ping_forms_and_defaults() {
    for (a, count, secs) in [
        (vec!["--ping"], 31, 1),
        (vec!["--ping", "3:5"], 3, 5),
        (vec!["--ping=2"], 2, 1),
        (vec!["-p", "0:0"], 0, 0),
    ] {
        assert_eq!(
            Options::parse("", &args(&a)).unwrap().ping,
            Some(Ping {
                attempts: count,
                interval: Duration::from_secs(secs)
            })
        );
    }
    // C's string option is validated by onas_ping_clamd after discovery;
    // empty fields and signed/overflow numbers are part of that grammar.
    for v in ["a", "1:", ":2", "1:2:3", "-2", "18446744073709551616"] {
        assert!(Options::parse("", &args(&[&format!("--ping={v}")])).is_ok());
    }
}
#[test]
fn cli_errors_are_not_silently_ignored() {
    for a in [
        vec!["--wat"],
        vec!["-Q"],
        vec!["--log"],
        vec!["-W"],
        vec!["--config-file="],
        vec!["--fdpass=maybe"],
        vec!["unexpected"],
        vec!["--", "unexpected"],
    ] {
        assert!(Options::parse("", &args(&a)).is_err(), "{a:?}");
    }
}
#[test]
fn cli_overrides_config_but_retains_first_cli_scalar() {
    let o = Options::parse_files(
        ConfigFiles {
            clamonacc: "LogFile /config",
            clamd: "",
        },
        &args(&["--foreground", "--log", "/cli", "--log=/later"]),
    )
    .unwrap()
    .0;
    assert!(o.foreground);
    assert_eq!(o.log, Some("/cli".into()));
    assert!(
        !Options::parse_files(ConfigFiles::default(), &args(&["--foreground=no"]))
            .unwrap()
            .0
            .foreground
    );
}
#[test]
fn tcp_only_and_missing_socket_are_deferred_to_endpoint_unit() {
    let (o, _) = both("", "TCPSocket 3310\nTCPAddr localhost");
    assert!(o.local_socket.is_none());
    assert_eq!(o.tcp_socket, Some(3310));
    assert!(both("", "").0.local_socket.is_none());
}

#[test]
fn quoted_path_spaces_are_part_of_the_path() {
    let (o, _) = both(
        "OnAccessIncludePath \"/srv/trailing \"",
        "LocalSocket \" /run/clamd.sock \"",
    );
    assert_eq!(o.include_paths, [PathBuf::from("/srv/trailing ")]);
    assert_eq!(o.local_socket, Some(" /run/clamd.sock ".into()));
}

#[test]
fn fips_limits_cli_is_accepted_as_in_the_current_c_table() {
    // Scanner does not load signatures itself; retain the existing shared CLI flag.
    assert!(Options::parse("", &args(&["--fips-limits"])).is_ok());
    assert!(Options::parse("", &args(&["--fips-limits=no"])).is_ok());
    assert!(Options::parse("", &args(&["--fips-limits=invalid"])).is_err());
}

/// The option, its value and the reason of a refused configuration value,
/// through the line wrapper that says which file it is in.
fn refused_value(error: &ClamonaccError) -> (String, String, String) {
    match error {
        ClamonaccError::ConfigLine { source, .. } => refused_value(source),
        ClamonaccError::Config {
            option,
            value,
            reason,
        } => (option.clone(), value.clone(), reason.clone()),
        other => panic!("not a refused configuration value: {other}"),
    }
}

// OnAccessCurlTimeout is the deadline of every exchange with clamd: the only
// one, read from either file. Zero is no deadline at all and is refused
// where the line is; a line of clamd.conf that clamonacc.conf overrides is
// not applied, so it is not refused either.
#[test]
fn curl_timeout_is_the_only_exchange_deadline_and_zero_is_refused() {
    for millis in [1, 1234, 60000] {
        assert_eq!(
            parse(&format!("OnAccessCurlTimeout {millis}\n")).curl_timeout,
            Duration::from_millis(millis)
        );
    }
    assert_eq!(parse("").curl_timeout, Duration::from_millis(5000));
    let (o, fallback) = both("", "OnAccessCurlTimeout 700\n");
    assert_eq!(o.curl_timeout, Duration::from_millis(700));
    assert_eq!(fallback.deprecated.len(), 1);

    let error = refused("OnAccessMaxThreads 2\nOnAccessCurlTimeout 0\n");
    assert_eq!(line_of(&error), (ConfigFile::Clamonacc, 2));
    let (option, value, reason) = refused_value(&error);
    assert_eq!(
        (option.as_str(), value.as_str()),
        ("OnAccessCurlTimeout", "0")
    );
    assert!(
        reason.contains("deadline"),
        "the refusal says what the setting is: {error}"
    );

    let error = Options::parse_files(
        ConfigFiles {
            clamonacc: "",
            clamd: "LocalSocket /run/clamd.sock\nOnAccessCurlTimeout 0\n",
        },
        &[],
    )
    .unwrap_err();
    assert_eq!(line_of(&error), (ConfigFile::Clamd, 2));
    assert_eq!(
        refused_value(&error).0,
        "OnAccessCurlTimeout",
        "the deprecated line is refused the same way: {error}"
    );

    let (o, _) = both("OnAccessCurlTimeout 900\n", "OnAccessCurlTimeout 0\n");
    assert_eq!(
        o.curl_timeout,
        Duration::from_millis(900),
        "an overridden line is never applied"
    );
}

#[test]
fn clamd_foreground_setting_is_tolerated_and_does_not_select_clamonacc_process_mode() {
    let (o, fallback) = both("", "Foreground yes\nForeground no\n");
    assert!(!o.foreground && fallback == Fallback::default());
    assert!(
        Options::parse_files(
            ConfigFiles {
                clamonacc: "",
                clamd: ""
            },
            &args(&["-F"])
        )
        .unwrap()
        .0
        .foreground
    );
}

#[test]
fn extra_scanning_is_deprecated_and_accepted_in_either_file() {
    for (clamonacc, clamd) in [
        ("OnAccessExtraScanning yes\n", ""),
        ("", "OnAccessExtraScanning no\n"),
        ("OnAccessExtraScanning yes\n", "OnAccessExtraScanning no\n"),
    ] {
        let (_, fallback) = both(clamonacc, clamd);
        assert!(fallback.extra_scanning, "{clamonacc:?}/{clamd:?}");
        assert!(fallback.deprecated.is_empty());
    }
    assert_eq!(
        line_of(&refused("OnAccessExtraScanning maybe\n")),
        (ConfigFile::Clamonacc, 1)
    );
    let clamd = Options::parse_files(
        ConfigFiles {
            clamonacc: "",
            clamd: "OnAccessExtraScanning maybe\n",
        },
        &[],
    )
    .unwrap_err();
    assert_eq!(line_of(&clamd), (ConfigFile::Clamd, 1));
    assert!(
        clamd.to_string().contains("OnAccessExtraScanning"),
        "{clamd}"
    );
}

fn deprecated(key: &str, line: usize, overridden: bool) -> DeprecatedKey {
    DeprecatedKey {
        key: key.into(),
        line,
        overridden,
    }
}

#[test]
fn onaccess_keys_left_in_clamd_conf_are_taken_once_per_key_with_their_first_line() {
    let clamd = "# c\nOnAccessMaxThreads 2\nOnAccessMaxThreads 9\nLocalSocket /run/clamd.sock\nOnAccessIncludePath /home\nOnAccessExcludeUID 1\nOnAccessExcludeUID 2\nThisIsNotAnOption yes\n";
    let (o, fallback) = both("", clamd);
    assert_eq!(o.max_threads, 2);
    assert_eq!(o.include_paths, [PathBuf::from("/home")]);
    assert_eq!(o.exclude_uids, [1, 2]);
    assert_eq!(o.local_socket, Some("/run/clamd.sock".into()));
    assert_eq!(
        fallback,
        Fallback {
            deprecated: vec![
                deprecated("OnAccessMaxThreads", 2, false),
                deprecated("OnAccessIncludePath", 5, false),
                deprecated("OnAccessExcludeUID", 6, false),
            ],
            extra_scanning: false,
        }
    );
}

#[test]
fn clamonacc_conf_wins_per_key_and_repeatable_lists_are_not_merged() {
    let clamd = "OnAccessMaxThreads 9\nOnAccessExcludeUID 1\nOnAccessExcludeUID 2\nOnAccessIncludePath /home\nOnAccessRetryAttempts 3\n";
    let (o, fallback) = both("OnAccessMaxThreads 4\nOnAccessExcludeUID 7\n", clamd);
    assert_eq!(o.max_threads, 4);
    // An exclusion nobody intended is a protection gap: the clamd.conf list
    // is replaced, not extended.
    assert_eq!(o.exclude_uids, [7]);
    // A key clamonacc.conf does not set still comes from clamd.conf.
    assert_eq!(o.include_paths, [PathBuf::from("/home")]);
    assert_eq!(o.retry_attempts, 3);
    assert_eq!(
        fallback.deprecated,
        vec![
            deprecated("OnAccessMaxThreads", 1, true),
            deprecated("OnAccessExcludeUID", 2, true),
            deprecated("OnAccessIncludePath", 4, false),
            deprecated("OnAccessRetryAttempts", 5, false),
        ]
    );
}

#[test]
fn an_overridden_clamd_conf_line_is_ignored_without_being_validated() {
    let (o, fallback) = both("OnAccessMaxThreads 4\n", "OnAccessMaxThreads nope\n");
    assert_eq!(o.max_threads, 4);
    assert_eq!(
        fallback.deprecated,
        vec![deprecated("OnAccessMaxThreads", 1, true)]
    );
    // Without the clamonacc.conf key the same line is a fatal error in clamd.conf.
    assert_eq!(
        line_of(
            &Options::parse_files(
                ConfigFiles {
                    clamonacc: "",
                    clamd: "OnAccessMaxThreads nope\n"
                },
                &[]
            )
            .unwrap_err()
        ),
        (ConfigFile::Clamd, 1)
    );
}

#[test]
fn clamd_config_names_the_clamd_conf_and_is_used_as_written() {
    let default = Path::new("/etc/clamav/clamd.conf");
    let named = ClamonaccConf::parse("ClamdConfig /elsewhere/clamd.conf\n").unwrap();
    assert_eq!(
        named.clamd_config(default),
        PathBuf::from("/elsewhere/clamd.conf")
    );
    // Relative, with symlinked or unusual spelling: nothing is resolved or checked here.
    let relative = ClamonaccConf::parse("ClamdConfig ../daemon.conf\n").unwrap();
    assert_eq!(
        relative.clamd_config(default),
        PathBuf::from("../daemon.conf")
    );
    // The first occurrence wins, as for every single-valued key.
    let twice = ClamonaccConf::parse("ClamdConfig /first\nClamdConfig /second\n").unwrap();
    assert_eq!(twice.clamd_config(default), PathBuf::from("/first"));
    for text in ["", "# nothing\n", "LogFile /log\n"] {
        let conf = ClamonaccConf::parse(text).unwrap();
        assert_eq!(conf.clamd_config(default), default);
    }
    assert_eq!(
        line_of(&refused("ClamdConfig\n")),
        (ConfigFile::Clamonacc, 1)
    );
}

#[test]
fn log_file_is_a_clamonacc_conf_key_that_the_command_line_overrides() {
    let (o, _) = both("LogFile \"/var/log clamonacc.log\"\n", "");
    assert_eq!(o.log, Some("/var/log clamonacc.log".into()));
    // clamd's LogFile is not clamonacc's: it is not taken from clamd.conf.
    assert!(both("", "LogFile /var/log/clamd.log\n").0.log.is_none());
    let o = Options::parse_files(
        ConfigFiles {
            clamonacc: "LogFile /var/log/clamonacc.log\n",
            clamd: "",
        },
        &args(&["--log", "/cli"]),
    )
    .unwrap()
    .0;
    assert_eq!(o.log, Some("/cli".into()));
}

#[test]
fn a_clamonacc_conf_key_cannot_be_set_from_clamd_conf() {
    for name in ["LogFile", "ClamdConfig"] {
        let (o, fallback) = both("", &format!("{name} /from-clamd\n"));
        assert!(o.log.is_none(), "{name}");
        assert_eq!(fallback, Fallback::default(), "{name}");
    }
}

#[test]
fn a_file_stating_clamds_socket_is_clamds_unless_it_names_a_clamd_conf() {
    use ConfigFlagFile::{Clamd, Clamonacc};
    // Every kind of clamonacc.conf, down to the default that does not exist.
    for text in [
        "",
        "# LocalSocket /run/clamav/clamd.sock\n",
        "ClamdConfig /etc/clamav/clamd.conf\n",
        "LogFile /var/log/clamonacc/clamonacc.log\nOnAccessIncludePath /home\n",
        "Foreground yes\nTemporaryDirectory /tmp\n",
        "Localsocket /run/clamd.sock\n",
        "MyLocalSocket /run/clamd.sock\n",
    ] {
        assert_eq!(config_flag_file(text), Clamonacc, "{text:?}");
    }
    // By name alone: a socket statement without its argument is clamd's line
    // to be refused when the file is read as clamd.conf.
    for (text, line, name) in [
        ("LocalSocket /run/clamav/clamd.sock\n", 1, "LocalSocket"),
        ("LocalSocket\n", 1, "LocalSocket"),
        (
            "# clamd\nDatabaseDirectory /var/lib/clamav\n\nTCPSocket 3310\n",
            4,
            "TCPSocket",
        ),
        ("\tTCPAddr any\r\n", 1, "TCPAddr"),
        (
            "OnAccessIncludePath /home\n  LocalSocket /run/clamd.sock\n",
            2,
            "LocalSocket",
        ),
    ] {
        assert_eq!(config_flag_file(text), Clamd { line, name }, "{text:?}");
    }
    // The first socket statement is the one the warning names.
    assert_eq!(
        config_flag_file("TCPAddr any\nLocalSocket /run/clamd.sock\n"),
        Clamd {
            line: 1,
            name: "TCPAddr"
        }
    );
    // A file that names clamd's is a clamonacc.conf, and a socket line in it
    // is the mistake the strict reading refuses with its hint.
    for text in [
        "LocalSocket /run/clamd.sock\nClamdConfig /etc/clamav/clamd.conf\n",
        "ClamdConfig /etc/clamav/clamd.conf\nLocalSocket /run/clamd.sock\n",
        "OnAccessIncludePath /home\nClamdConfig ../daemon.conf\nTCPAddr any\n",
    ] {
        assert_eq!(config_flag_file(text), Clamonacc, "{text:?}");
    }
}

#[test]
fn the_example_directive_is_found_by_line_and_not_in_a_comment() {
    assert_eq!(example_line("Example\n"), Some(1));
    assert_eq!(
        example_line("# Example\n\nLocalSocket /run/clamd.sock\nExample\n"),
        Some(4)
    );
    assert_eq!(example_line("# Example\n"), None);
    assert_eq!(example_line(""), None);
    assert_eq!(example_line("Examples yes\n"), None);
}
