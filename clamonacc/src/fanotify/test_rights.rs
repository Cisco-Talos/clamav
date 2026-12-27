//! Independent test-peer SCM_RIGHTS syscall boundary, included only by tests.
//! No production codec is imported. recvmsg owns each kernel-delivered fd;
//! OwnedFd closes every adopted descriptor, including rejected messages.
#![allow(unsafe_code)]
use std::io;
use tokio::net::UnixStream;

pub(crate) async fn receive_fd(socket: &UnixStream) -> io::Result<Option<Vec<u8>>> {
    use std::{
        io::Read,
        mem,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
    };
    let descriptors = socket
        .async_io(tokio::io::Interest::READABLE, || {
            let mut storage = [0usize; 16];
            let mut byte = [0xffu8];
            let mut iov = libc::iovec {
                iov_base: byte.as_mut_ptr().cast(),
                iov_len: 1,
            };
            // SAFETY: zero msghdr initialized with live aligned buffers below.
            let mut msg: libc::msghdr = unsafe { mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = storage.as_mut_ptr().cast();
            msg.msg_controllen = mem::size_of_val(&storage);
            // SAFETY: recvmsg writes only into the valid buffers described above.
            let count =
                unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
            if count < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut descriptors = Vec::new();
            // SAFETY: kernel-authored headers are bounded by msg_controllen. Read
            // each c_int only inside its payload, and adopt every received fd once
            // so all error paths close them through OwnedFd.
            unsafe {
                let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
                while !cmsg.is_null() {
                    if (*cmsg).cmsg_level == libc::SOL_SOCKET
                        && (*cmsg).cmsg_type == libc::SCM_RIGHTS
                    {
                        let header = libc::CMSG_LEN(0) as usize;
                        let bytes = (*cmsg).cmsg_len.saturating_sub(header);
                        for i in 0..bytes / mem::size_of::<libc::c_int>() {
                            let fd = libc::CMSG_DATA(cmsg).cast::<libc::c_int>().add(i).read();
                            descriptors.push(OwnedFd::from_raw_fd(fd));
                        }
                    }
                    cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
                }
            }
            if count != 1
                || byte != [0]
                || msg.msg_flags & libc::MSG_CTRUNC != 0
                || descriptors.len() > 1
            {
                return Err(io::Error::other("invalid FILDES payload/ancillary data"));
            }
            Ok(descriptors)
        })
        .await?;
    if let Some(fd) = descriptors.into_iter().next() {
        let mut data = Vec::new();
        std::fs::File::from(fd).read_to_end(&mut data)?;
        Ok(Some(data))
    } else {
        Ok(None)
    }
}
