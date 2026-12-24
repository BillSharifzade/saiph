//! Reads a TLS ClientHello without consuming it.

use bytes::{Buf, Bytes, BytesMut};
use rustls::server::Acceptor;
use std::{
    hash::{DefaultHasher, Hash, Hasher},
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

const MAX_HELLO: usize = 64 * 1024;

pub struct Hello {
    pub server_name: Option<String>,
    /// Identifies the client software, not the connection.
    pub fingerprint: u64,
}

/// A stream whose already-read bytes are served again.
pub struct Rewind<S> {
    ahead: Bytes,
    inner: S,
}

/// `None` means the client is not speaking TLS, or not well enough to tell.
/// Either way the returned stream still has every byte.
pub async fn read<S: AsyncRead + Unpin>(mut stream: S) -> io::Result<(Option<Hello>, Rewind<S>)> {
    let mut seen = BytesMut::with_capacity(4096);
    let mut acceptor = Acceptor::default();
    let hello = loop {
        let before = seen.len();
        if stream.read_buf(&mut seen).await? == 0 || seen[0] != 0x16 || seen.len() > MAX_HELLO {
            break None;
        }
        if acceptor.read_tls(&mut &seen[before..]).is_err() {
            break None;
        }
        match acceptor.accept() {
            Ok(None) => {}
            Ok(Some(accepted)) => {
                let hello = accepted.client_hello();
                break Some(Hello {
                    server_name: hello.server_name().map(str::to_ascii_lowercase),
                    fingerprint: fingerprint(&hello),
                });
            }
            Err(_) => break None,
        }
    };
    let ahead = seen.freeze();
    Ok((
        hello,
        Rewind {
            ahead,
            inner: stream,
        },
    ))
}

fn fingerprint(hello: &rustls::server::ClientHello) -> u64 {
    let suites = hello.cipher_suites().iter().map(|s| u16::from(*s));
    let schemes = hello.signature_schemes().iter().map(|s| u16::from(*s));
    let alpn = hello.alpn().into_iter().flatten();
    summary(suites, schemes, alpn)
}

fn summary<'a>(
    suites: impl Iterator<Item = u16>,
    schemes: impl Iterator<Item = u16>,
    alpn: impl Iterator<Item = &'a [u8]>,
) -> u64 {
    // Browsers insert random "GREASE" values to keep servers tolerant.
    let filler = |id: u16| id & 0x0f0f == 0x0a0a;
    let suites: Vec<u16> = suites.filter(|id| !filler(*id)).collect();
    let schemes: Vec<u16> = schemes.filter(|id| !filler(*id)).collect();
    let alpn: Vec<&[u8]> = alpn
        .filter(|p| !matches!(p, [a, b] if filler(u16::from_be_bytes([*a, *b]))))
        .collect();
    let mut hasher = DefaultHasher::new();
    (suites, schemes, alpn).hash(&mut hasher);
    hasher.finish()
}

impl<S: AsyncRead + Unpin> AsyncRead for Rewind<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.ahead.has_remaining() {
            let n = self.ahead.len().min(buf.remaining());
            buf.put_slice(&self.ahead.split_to(n));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Rewind<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_browser_is_recognised_on_every_connection() {
        let chrome = |filler: u16, scheme: u16, h2: &[u8]| {
            let grease = filler.to_be_bytes();
            let alpn: [&[u8]; 3] = [&grease, h2, b"http/1.1"];
            summary(
                [filler, 0x1301, 0x1302].into_iter(),
                [filler, 0x0904, scheme].into_iter(),
                alpn.into_iter(),
            )
        };
        let one = chrome(0xdada, 0x0403, b"h2");
        assert_eq!(one, chrome(0x0a0a, 0x0403, b"h2"));
        assert_ne!(one, chrome(0xdada, 0x0804, b"h2"));
        assert_ne!(one, chrome(0xdada, 0x0403, b"h3"));
    }
}
