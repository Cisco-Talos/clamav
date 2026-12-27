//! Reusable independent clamd peer. Literal wire grammar from client/protocol.c,
//! not the Rust encoder/parser. No production codec imports.
#![allow(dead_code)]
#![deny(unsafe_code)]
#[path = "../src/fanotify/test_rights.rs"]
mod test_rights;
use std::{
    io,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};
pub(crate) use test_rights::receive_fd;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixListener,
    task::JoinHandle,
    time::{timeout, Duration},
};
static NEXT: AtomicUsize = AtomicUsize::new(0);
#[derive(Debug)]
pub struct Request {
    pub command: Vec<u8>,
    pub chunks: Vec<Vec<u8>>,
    pub fd_bytes: Option<Vec<u8>>,
}
pub struct FakeClamd {
    pub path: PathBuf,
    task: Option<JoinHandle<io::Result<Request>>>,
}
impl FakeClamd {
    /// One connection, one request. Future pool tests may compose multiple peers.
    pub fn start(response: Vec<u8>, fragmented: bool) -> Self {
        // A killed run can leave its socket behind, and process numbers are reused.
        let path = loop {
            let path = std::env::temp_dir().join(format!(
                "clamonacc-wire-{}-{}.sock",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            if !path.exists() {
                break path;
            }
        };
        let listener = UnixListener::bind(&path).unwrap();
        let task = tokio::spawn(async move {
            timeout(Duration::from_secs(5), async move {
                let (mut socket, _) = listener.accept().await?;
                let mut command = Vec::new();
                loop {
                    let b = socket.read_u8().await?;
                    if b == 0 {
                        break;
                    }
                    if command.len() >= 4096 {
                        return Err(io::Error::other("oversize command"));
                    }
                    command.push(b);
                }
                let mut chunks = Vec::new();
                let mut fd_bytes = None;
                if command == b"zINSTREAM" {
                    loop {
                        let n = socket.read_u32().await?;
                        if n == 0 {
                            break;
                        }
                        if n > 1024 * 1024 {
                            return Err(io::Error::other("oversize test frame"));
                        }
                        let mut data = vec![0; n as usize];
                        socket.read_exact(&mut data).await?;
                        chunks.push(data);
                    }
                } else if command == b"zFILDES" {
                    fd_bytes = receive_fd(&socket).await?;
                }
                if fragmented {
                    for b in response {
                        socket.write_all(&[b]).await?;
                        tokio::task::yield_now().await;
                    }
                } else {
                    socket.write_all(&response).await?;
                }
                socket.shutdown().await?;
                Ok(Request {
                    command,
                    chunks,
                    fd_bytes,
                })
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "fake clamd request"))?
        });
        Self {
            path,
            task: Some(task),
        }
    }
    pub async fn finish(mut self) -> Request {
        self.task.take().unwrap().await.unwrap().unwrap()
    }
}
impl Drop for FakeClamd {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}
