//! Safe asynchronous SCM_RIGHTS framing and failure recovery.
//! Descriptor ownership remains with the sender; the kernel duplicates it.
#![deny(unsafe_code)]
use crate::error::ClamonaccError;
use nix::sys::socket::{sendmsg, ControlMessage, MsgFlags};
use std::{
    io::{self, IoSlice},
    os::fd::{AsRawFd, BorrowedFd, RawFd},
};
use tokio::{io::Interest, net::UnixStream};

fn send_once(socket: RawFd, fd: RawFd) -> io::Result<()> {
    // nix owns ancillary-buffer layout and sendmsg's unsafe boundary. Both
    // descriptors are only borrowed for this synchronous call; SCM_RIGHTS
    // duplicates fd in the peer, and MSG_NOSIGNAL suppresses SIGPIPE.
    let sent = sendmsg::<()>(
        socket,
        &[IoSlice::new(&[0])],
        &[ControlMessage::ScmRights(&[fd])],
        MsgFlags::MSG_NOSIGNAL,
        None,
    )?;
    if sent != 1 {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "SCM_RIGHTS dummy byte not sent",
        ));
    }
    Ok(())
}

pub(super) async fn send_fd(stream: &UnixStream, fd: BorrowedFd<'_>) -> Result<(), ClamonaccError> {
    send_raw_fd(stream, fd.as_raw_fd()).await
}
async fn send_raw_fd(stream: &UnixStream, fd: RawFd) -> Result<(), ClamonaccError> {
    let result = loop {
        match stream
            .async_io(Interest::WRITABLE, || send_once(stream.as_raw_fd(), fd))
            .await
        {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => break result,
        }
    };
    if let Err(source) = result {
        // After zFILDES, clamd awaits a payload byte. Attempt it even after a
        // failed SCM_RIGHTS send, so a live peer can reject the missing fd.
        // If the connection itself failed this write fails too: surface both.
        let fallback = async {
            loop {
                stream.writable().await?;
                match stream.try_write(&[0]) {
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) =>
                    {
                        continue
                    }
                    result => break result,
                }
            }
        }
        .await;
        return Err(ClamonaccError::Io {
            context: format!(
                "clamd SCM_RIGHTS sendmsg failed; dummy-byte fallback: {fallback:?}; discard connection"
            ),
            source,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::AsyncReadExt,
        time::{timeout, Duration},
    };
    #[tokio::test]
    async fn invalid_fd_still_unblocks_peer_with_dummy_byte() {
        let (sender, mut peer) = UnixStream::pair().unwrap();
        // The public API only accepts BorrowedFd. Exercise EBADF at the raw
        // syscall boundary without constructing an invalid BorrowedFd.
        let err = send_raw_fd(&sender, -1).await.unwrap_err();
        assert!(
            matches!(err,ClamonaccError::Io {source,context} if source.raw_os_error()==Some(libc::EBADF) && context.contains("SCM_RIGHTS"))
        );
        assert_eq!(
            timeout(Duration::from_secs(1), peer.read_u8())
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }
}
