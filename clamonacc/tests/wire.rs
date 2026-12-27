mod fake_clamd;
mod wire {
    use super::fake_clamd::FakeClamd;
    use clamonacc::{
        error::ClamonaccError,
        wire::{
            proto::{send_command, send_instream, Command},
            reply::{parse_reply, read_reply, ErrorKind, Reply, ReplyParser},
        },
    };
    use std::{os::fd::AsFd, path::Path};
    use tokio::{
        io::AsyncReadExt,
        net::UnixStream,
        time::{timeout, Duration},
    };
    async fn connect(fake: &FakeClamd) -> UnixStream {
        UnixStream::connect(&fake.path).await.unwrap()
    }
    #[tokio::test]
    async fn fake_clamd_ping_pong_and_version() {
        for (command, request, response, expected) in [
            (
                Command::Ping,
                b"zPING".as_slice(),
                b"PONG\0".as_slice(),
                Reply::Pong,
            ),
            (
                Command::Version,
                b"zVERSION".as_slice(),
                b"ClamAV 1.4.0/12345/date\0".as_slice(),
                Reply::Version(b"ClamAV 1.4.0/12345/date".to_vec()),
            ),
        ] {
            let fake = FakeClamd::start(response.to_vec(), true);
            let mut stream = connect(&fake).await;
            send_command(&mut stream, command).await.unwrap();
            assert_eq!(read_reply(&mut stream, "probe").await.unwrap(), expected);
            assert_eq!(fake.finish().await.command, request);
        }
    }
    #[tokio::test]
    async fn fake_clamd_multi_frame_and_empty_instream() {
        for chunks in [vec![b"abc".as_slice(), b"defgh".as_slice()], vec![]] {
            let fake = FakeClamd::start(b"stream: OK\0".to_vec(), false);
            let mut stream = connect(&fake).await;
            send_command(&mut stream, Command::Instream { chunks: &chunks })
                .await
                .unwrap();
            assert_eq!(
                read_reply(&mut stream, "stream").await.unwrap(),
                Reply::Ok {
                    name: b"stream".to_vec()
                }
            );
            assert_eq!(fake.finish().await.chunks, chunks);
        }
    }
    #[tokio::test]
    async fn fake_clamd_stat_sized_frame_across_read_boundaries() {
        for n in [0, 8, 8192, 20001] {
            let bytes = vec![0xa5; n];
            let mut reader = bytes.as_slice();
            let fake = FakeClamd::start(b"stream: OK\0".to_vec(), false);
            let mut stream = connect(&fake).await;
            send_instream(&mut stream, &mut reader, n as u64, 30000)
                .await
                .unwrap();
            read_reply(&mut stream, "file").await.unwrap();
            let frames = fake.finish().await.chunks;
            if n == 0 {
                assert!(frames.is_empty());
            } else {
                assert_eq!(frames, vec![bytes]);
            }
        }
    }
    #[tokio::test]
    async fn fake_clamd_stream_limits_and_early_eof() {
        let (mut sender, mut peer) = UnixStream::pair().unwrap();
        let mut input = b"abcd".as_slice();
        assert!(send_instream(&mut sender, &mut input, 4, 3).await.is_err());
        assert!(
            timeout(Duration::from_millis(30), peer.read_u8())
                .await
                .is_err(),
            "limit must reject before sending command"
        );
        let err = send_instream(&mut sender, &mut input, 5, 5)
            .await
            .unwrap_err();
        assert!(
            matches!(err,ClamonaccError::Io {source,..} if source.kind()==std::io::ErrorKind::UnexpectedEof)
        );
    }
    #[tokio::test]
    async fn fake_clamd_found_and_error_families() {
        let cases: Vec<(&[u8], Reply)> = vec![
            (
                b"/a file: Eicar Test FOUND\0",
                Reply::Found {
                    name: b"/a file".to_vec(),
                    signature: b"Eicar Test".to_vec(),
                },
            ),
            (
                b"stream: No such file or directory. ERROR\0",
                Reply::Error {
                    name: Some(b"stream".to_vec()),
                    message: b"No such file or directory.".to_vec(),
                    kind: ErrorKind::Stat,
                },
            ),
            (
                b"stream: Can't open file or directory ERROR\0",
                Reply::Error {
                    name: Some(b"stream".to_vec()),
                    message: b"Can't open file or directory".to_vec(),
                    kind: ErrorKind::Stat,
                },
            ),
            (
                b"stream: Access denied. ERROR\0",
                Reply::Error {
                    name: Some(b"stream".to_vec()),
                    message: b"Access denied.".to_vec(),
                    kind: ErrorKind::Access,
                },
            ),
            (
                b"stream: Can't access file ERROR\0",
                Reply::Error {
                    name: Some(b"stream".to_vec()),
                    message: b"Can't access file".to_vec(),
                    kind: ErrorKind::Access,
                },
            ),
            (
                b"stream: lstat() failed: Permission denied. ERROR\0",
                Reply::Error {
                    name: Some(b"stream".to_vec()),
                    message: b"lstat() failed: Permission denied.".to_vec(),
                    kind: ErrorKind::Access,
                },
            ),
            (
                b"stream: broken ERROR\0",
                Reply::Error {
                    name: Some(b"stream".to_vec()),
                    message: b"broken".to_vec(),
                    kind: ErrorKind::Generic,
                },
            ),
            (
                b"INSTREAM size limit exceeded. ERROR\0",
                Reply::Error {
                    name: None,
                    message: b"INSTREAM size limit exceeded.".to_vec(),
                    kind: ErrorKind::Generic,
                },
            ),
            (b"UNKNOWN COMMAND\0", Reply::UnknownCommand),
        ];
        for (response, expected) in cases {
            let fake = FakeClamd::start(response.to_vec(), true);
            let mut stream = connect(&fake).await;
            send_command(&mut stream, Command::Ping).await.unwrap();
            assert_eq!(read_reply(&mut stream, "families").await.unwrap(), expected);
            fake.finish().await;
        }
    }
    #[test]
    fn suffix_matching_preserves_filename_bytes_and_rejects_malformed() {
        assert_eq!(
            parse_reply(b"/has: colon and \xff: Eicar FOUND\0").unwrap(),
            Reply::Found {
                name: b"/has: colon and \xff".to_vec(),
                signature: b"Eicar".to_vec()
            }
        );
        for bytes in [
            b"".as_slice(),
            b"\0",
            b"garbage",
            b"stream: FOUND",
            b"stream: OK trailing",
            b"stream: bad FOUND suffix",
            b"PONG\0junk",
        ] {
            assert!(
                matches!(parse_reply(bytes),Err(ClamonaccError::ClamdReply{bytes:raw,..}) if raw==bytes)
            );
        }
    }
    // The five daemon errors onas_dsresult knows, with no pathname before
    // them, keep their kind: it logs the two stat ones at debug level only,
    // and counts the access ones. A record whose name, or whose message after
    // ": ", is empty is no record.
    #[test]
    fn known_daemon_errors_without_a_pathname_keep_their_kind() {
        use clamonacc::wire::reply::ErrorKind;
        for (bytes, kind) in [
            (&b"No such file or directory. ERROR"[..], ErrorKind::Stat),
            (
                b"Can't open file or directory ERROR".as_slice(),
                ErrorKind::Stat,
            ),
            (b"Access denied. ERROR".as_slice(), ErrorKind::Access),
            (b"Can't access file ERROR".as_slice(), ErrorKind::Access),
            (
                b"lstat() failed: Permission denied. ERROR".as_slice(),
                ErrorKind::Access,
            ),
        ] {
            assert_eq!(
                parse_reply(bytes).unwrap(),
                Reply::Error {
                    name: None,
                    message: bytes[..bytes.len() - 6].to_vec(),
                    kind,
                },
                "{bytes:?}"
            );
        }
        for bytes in [
            b": Eicar FOUND".as_slice(),
            b"/path:  FOUND",
            b"stream:  OK",
        ] {
            assert!(
                matches!(parse_reply(bytes), Err(ClamonaccError::ClamdReply { .. })),
                "{bytes:?}"
            );
        }
    }
    #[test]
    fn allmatch_dedup_is_owned_by_one_scan() {
        let a = parse_reply(b"/a: One FOUND").unwrap();
        let a2 = parse_reply(b"/a: Two FOUND").unwrap();
        let b = parse_reply(b"/b: One FOUND").unwrap();
        let mut first = ReplyParser::default();
        assert!(first.record(&a, true));
        assert!(!first.record(&a2, true));
        assert!(first.record(&b, true));
        assert!(!first.record(&a, true));
        assert!(!first.record(&Reply::Pong, true));
        let mut next = ReplyParser::default();
        assert!(next.record(&a, true));
        assert!(next.record(&a, false));
        assert!(next.record(&a, false));
    }
    #[tokio::test]
    async fn fake_clamd_partial_or_empty_reply_is_contextual() {
        for bytes in [b"stream: half".as_slice(), b""] {
            let fake = FakeClamd::start(bytes.to_vec(), false);
            let mut stream = connect(&fake).await;
            send_command(&mut stream, Command::Ping).await.unwrap();
            let err = read_reply(&mut stream, "scan /my file attempt 2")
                .await
                .unwrap_err();
            assert!(
                matches!(err,ClamonaccError::ClamdReply{bytes:raw,context} if raw==bytes && context.contains("/my file") && context.contains("2"))
            );
            fake.finish().await;
        }
    }
    #[tokio::test]
    async fn delimited_reader_keeps_following_reply_and_bounds_memory() {
        let mut input = b"PONG\0stream: OK\0".as_slice();
        assert_eq!(read_reply(&mut input, "first").await.unwrap(), Reply::Pong);
        assert_eq!(
            read_reply(&mut input, "second").await.unwrap(),
            Reply::Ok {
                name: b"stream".to_vec()
            }
        );
        let huge = vec![b'x'; 65537];
        let mut input = huge.as_slice();
        assert!(
            matches!(read_reply(&mut input,"bounded").await,Err(ClamonaccError::ClamdReply{bytes,..}) if bytes.len()<=65536)
        );
    }
    #[tokio::test]
    async fn fake_clamd_path_commands_keep_spaces_and_reject_nul() {
        for (cmd, want) in [
            (
                Command::ContScan {
                    path: Path::new("/my file"),
                },
                b"zCONTSCAN /my file".as_slice(),
            ),
            (
                Command::MultiScan {
                    path: Path::new("/my file"),
                },
                b"zMULTISCAN /my file".as_slice(),
            ),
            (
                Command::AllMatchScan {
                    path: Path::new("/my file"),
                },
                b"zALLMATCHSCAN /my file".as_slice(),
            ),
        ] {
            let fake = FakeClamd::start(b"/my file: OK\0".to_vec(), false);
            let mut stream = connect(&fake).await;
            send_command(&mut stream, cmd).await.unwrap();
            read_reply(&mut stream, "path").await.unwrap();
            assert_eq!(fake.finish().await.command, want);
        }
        let (mut sender, mut peer) = UnixStream::pair().unwrap();
        assert!(send_command(
            &mut sender,
            Command::ContScan {
                path: Path::new("/bad\0zPING")
            }
        )
        .await
        .is_err());
        assert!(timeout(Duration::from_millis(30), peer.read_u8())
            .await
            .is_err());
    }
    #[tokio::test]
    async fn fake_clamd_receives_real_fd_with_dummy_byte() {
        let file = std::fs::File::open("Cargo.toml").unwrap();
        let expected = std::fs::read("Cargo.toml").unwrap();
        let fake = FakeClamd::start(b"fd[1]: OK\0".to_vec(), false);
        let mut stream = connect(&fake).await;
        send_command(&mut stream, Command::Fildes { fd: file.as_fd() })
            .await
            .unwrap();
        read_reply(&mut stream, "fd").await.unwrap();
        assert_eq!(fake.finish().await.fd_bytes, Some(expected));
        assert!(file.metadata().is_ok(), "sender retains ownership");
    }
}

mod wire_review {
    use super::fake_clamd::FakeClamd;
    use clamonacc::wire::proto::{send_command, send_instream, Command};
    use tokio::{
        io::AsyncReadExt,
        net::UnixStream,
        time::{timeout, Duration},
    };
    #[tokio::test]
    async fn fake_clamd_empty_chunk_rejected_before_header() {
        let (mut sender, mut peer) = UnixStream::pair().unwrap();
        assert!(send_command(
            &mut sender,
            Command::Instream {
                chunks: &[b"abc", b""]
            }
        )
        .await
        .is_err());
        assert!(timeout(Duration::from_millis(30), peer.read_u8())
            .await
            .is_err());
    }
    #[tokio::test]
    async fn fake_clamd_file_growth_does_not_escape_stat_frame() {
        let fake = FakeClamd::start(b"stream: OK\0".to_vec(), false);
        let mut sender = UnixStream::connect(&fake.path).await.unwrap();
        let mut input = b"abcdef".as_slice();
        send_instream(&mut sender, &mut input, 3, 3).await.unwrap();
        assert_eq!(fake.finish().await.chunks, vec![b"abc".to_vec()]);
        assert_eq!(input, b"def");
    }
}
