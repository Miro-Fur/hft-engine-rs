//! Non-blocking connections for a busy-polling thread: plain TCP or TLS, with buffers allocated
//! once.
//!
//! [`Conn::poll_read`] reads whatever the socket has and appends the plaintext to
//! [`Conn::rx`]; the caller parses frames out of it and drops what it used with
//! [`Conn::consume`]. [`Conn::send`] writes at once and keeps anything the socket would not take
//! for the next [`Conn::flush`] (which `poll_read` also does). Nothing here blocks except the
//! setup functions ([`connect_tcp`], [`Conn::handshake`], [`ws_upgrade`]), which run on a helper
//! thread before the connection is handed to the hot thread.
//!
//! TLS uses rustls's unbuffered API: records are decrypted in place in the receive buffer.
//! Encryption allocates one buffer per record inside rustls; moving encryption to the kernel
//! (kTLS) is the way to remove that.

use crate::ws;
use rustls::{
    ClientConfig, RootCertStore,
    client::UnbufferedClientConnection,
    pki_types::ServerName,
    unbuffered::{ConnectionState, UnbufferedStatus},
};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    sync::Arc,
    time::{Duration, Instant},
};

/// Socket options for a latency-critical connection.
#[derive(Debug, Clone, Copy)]
pub struct SocketOptions {
    /// Kernel receive buffer; `None` keeps the default.
    pub recv_buffer: Option<usize>,
    /// `SO_BUSY_POLL` in µs: the kernel polls the device queue on read instead of waiting for an
    /// interrupt. Needs `CAP_NET_ADMIN` above `net.core.busy_read`; ignored if refused.
    pub busy_poll_us: Option<u32>,
    pub connect_timeout: Duration,
}

impl Default for SocketOptions {
    fn default() -> Self {
        Self { recv_buffer: None, busy_poll_us: Some(50), connect_timeout: Duration::from_secs(5) }
    }
}

/// Resolves `host:port` and connects, trying each address in turn. Blocking: run off the hot
/// path. The returned stream is non-blocking with Nagle off.
pub fn connect_tcp(host: &str, port: u16, options: SocketOptions) -> io::Result<TcpStream> {
    let mut last_err = io::Error::new(io::ErrorKind::NotFound, format!("{host} did not resolve"));
    for addr in (host, port).to_socket_addrs()? {
        match connect_addr(addr, options) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

fn connect_addr(addr: SocketAddr, options: SocketOptions) -> io::Result<TcpStream> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_tcp_nodelay(true)?;
    if let Some(size) = options.recv_buffer {
        socket.set_recv_buffer_size(size)?;
    }
    #[cfg(target_os = "linux")]
    if let Some(us) = options.busy_poll_us {
        // Refused without CAP_NET_ADMIN above the sysctl; the connection works either way.
        let _ = socket.set_busy_poll(us);
    }
    socket.connect_timeout(&SockAddr::from(addr), options.connect_timeout)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// A TLS client configuration with the webpki roots, for `alpn` (e.g. `[b"http/1.1"]`).
pub fn tls_config(alpn: &[&[u8]]) -> Arc<ClientConfig> {
    let roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    tls_config_with_roots(roots, alpn)
}

/// A TLS client configuration trusting `roots`.
pub fn tls_config_with_roots(roots: RootCertStore, alpn: &[&[u8]]) -> Arc<ClientConfig> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(config)
}

/// Buffer sizes of a [`Conn`], fixed at creation.
#[derive(Debug, Clone, Copy)]
pub struct BufferSizes {
    /// Plaintext received and not yet consumed. Must hold the largest message plus what may
    /// arrive behind it before it is consumed.
    pub rx: usize,
    /// Ciphertext received and not yet decrypted (TLS only); at least one 16 KiB record.
    pub tls_in: usize,
    /// Bytes waiting for the socket.
    pub tx: usize,
}

impl Default for BufferSizes {
    fn default() -> Self {
        Self { rx: 1 << 20, tls_in: 1 << 18, tx: 1 << 16 }
    }
}

struct Tls {
    conn: UnbufferedClientConnection,
    incoming: Box<[u8]>,
    in_len: usize,
    /// Reached `WriteTraffic` at least once: the handshake is done.
    established: bool,
}

/// A non-blocking connection, plain or TLS.
pub struct Conn {
    sock: TcpStream,
    tls: Option<Tls>,
    rx: Box<[u8]>,
    rx_len: usize,
    tx: Box<[u8]>,
    tx_start: usize,
    tx_end: usize,
}

impl std::fmt::Debug for Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Conn")
            .field("peer", &self.sock.peer_addr().ok())
            .field("tls", &self.tls.is_some())
            .field("rx_len", &self.rx_len)
            .field("tx_pending", &(self.tx_end - self.tx_start))
            .finish()
    }
}

fn tls_err(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

fn buffer_full(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::OutOfMemory, format!("{what} buffer full"))
}

impl Conn {
    /// A plain TCP connection over a non-blocking stream.
    pub fn plain(sock: TcpStream, sizes: BufferSizes) -> Self {
        Self {
            sock,
            tls: None,
            rx: vec![0; sizes.rx].into_boxed_slice(),
            rx_len: 0,
            tx: vec![0; sizes.tx].into_boxed_slice(),
            tx_start: 0,
            tx_end: 0,
        }
    }

    /// A TLS connection over a non-blocking stream. Call [`Conn::handshake`] before use.
    pub fn tls(sock: TcpStream, config: Arc<ClientConfig>, server_name: &str, sizes: BufferSizes) -> io::Result<Self> {
        let name = ServerName::try_from(server_name.to_owned()).map_err(tls_err)?;
        let conn = UnbufferedClientConnection::new(config, name).map_err(tls_err)?;
        let mut c = Self::plain(sock, sizes);
        c.tls = Some(Tls { conn, incoming: vec![0; sizes.tls_in].into_boxed_slice(), in_len: 0, established: false });
        Ok(c)
    }

    /// Received plaintext not yet consumed.
    #[inline]
    pub fn rx(&self) -> &[u8] {
        &self.rx[..self.rx_len]
    }

    /// Drops the first `n` bytes of [`Conn::rx`].
    #[inline]
    pub fn consume(&mut self, n: usize) {
        let n = n.min(self.rx_len);
        if n == self.rx_len {
            self.rx_len = 0;
        } else if n > 0 {
            self.rx.copy_within(n..self.rx_len, 0);
            self.rx_len -= n;
        }
    }

    /// Bytes still waiting for the socket.
    #[inline]
    pub fn tx_pending(&self) -> usize {
        self.tx_end - self.tx_start
    }

    pub fn is_tls(&self) -> bool {
        self.tls.is_some()
    }

    pub fn socket(&self) -> &TcpStream {
        &self.sock
    }

    /// Reads what the socket has and appends its plaintext to [`Conn::rx`]; also flushes pending
    /// output. Returns the number of plaintext bytes added (0: nothing new). An error means the
    /// connection is unusable (closed by the peer, TLS failure, a full buffer).
    #[inline]
    pub fn poll_read(&mut self) -> io::Result<usize> {
        if self.tx_end > self.tx_start {
            self.flush()?;
        }
        match self.tls.is_some() {
            false => {
                let buf = &mut self.rx[self.rx_len..];
                if buf.is_empty() {
                    return Err(buffer_full("rx"));
                }
                match self.sock.read(buf) {
                    Ok(0) => Err(io::ErrorKind::UnexpectedEof.into()),
                    Ok(n) => {
                        self.rx_len += n;
                        Ok(n)
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(0),
                    Err(e) => Err(e),
                }
            }
            true => {
                let tls = self.tls.as_mut().expect("checked");
                let buf = &mut tls.incoming[tls.in_len..];
                if buf.is_empty() {
                    return Err(buffer_full("tls_in"));
                }
                match self.sock.read(buf) {
                    Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                    Ok(n) => tls.in_len += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(0),
                    Err(e) => return Err(e),
                }
                self.drive(None)
            }
        }
    }

    /// Sends `data` now, keeping whatever the socket does not take for [`Conn::flush`].
    #[inline]
    pub fn send(&mut self, data: &[u8]) -> io::Result<()> {
        if self.tls.is_some() {
            self.drive(Some(data))?;
        } else {
            let space = self.tx.len() - self.tx_end;
            if self.tx_end == self.tx_start {
                // Nothing queued: write straight from the caller's buffer.
                let written = match self.sock.write(data) {
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => 0,
                    Err(e) => return Err(e),
                };
                let rest = &data[written..];
                if !rest.is_empty() {
                    self.tx_start = 0;
                    self.tx[..rest.len()].copy_from_slice(rest);
                    self.tx_end = rest.len();
                }
                return Ok(());
            }
            if data.len() > space {
                return Err(buffer_full("tx"));
            }
            self.tx[self.tx_end..self.tx_end + data.len()].copy_from_slice(data);
            self.tx_end += data.len();
        }
        self.flush()
    }

    /// Writes pending output as far as the socket takes it.
    #[inline]
    pub fn flush(&mut self) -> io::Result<()> {
        while self.tx_start < self.tx_end {
            match self.sock.write(&self.tx[self.tx_start..self.tx_end]) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => self.tx_start += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(e) => return Err(e),
            }
        }
        self.tx_start = 0;
        self.tx_end = 0;
        Ok(())
    }

    /// Runs the TLS state machine over the received ciphertext: decrypted records go to `rx`,
    /// handshake and alert records to `tx`, and `send` is encrypted once the connection can
    /// write. Returns the plaintext bytes added.
    fn drive(&mut self, mut send: Option<&[u8]>) -> io::Result<usize> {
        let Conn { tls, rx, rx_len, tx, tx_start, tx_end, sock } = self;
        let tls = tls.as_mut().expect("drive is only called on TLS connections");
        let mut added = 0;
        loop {
            let UnbufferedStatus { mut discard, state } = tls.conn.process_tls_records(&mut tls.incoming[..tls.in_len]);
            let mut done = false;
            match state.map_err(tls_err)? {
                ConnectionState::ReadTraffic(mut traffic) => {
                    while let Some(record) = traffic.next_record() {
                        let record = record.map_err(tls_err)?;
                        discard += record.discard;
                        let n = record.payload.len();
                        let dst = rx.get_mut(*rx_len..*rx_len + n).ok_or_else(|| buffer_full("rx"))?;
                        dst.copy_from_slice(record.payload);
                        *rx_len += n;
                        added += n;
                    }
                }
                ConnectionState::EncodeTlsData(mut encode) => {
                    let n = encode.encode(&mut tx[*tx_end..]).map_err(tls_err)?;
                    *tx_end += n;
                }
                ConnectionState::TransmitTlsData(transmit) => {
                    // The bytes are queued in order; they go out with the flush below.
                    transmit.done();
                }
                ConnectionState::WriteTraffic(mut write) => {
                    tls.established = true;
                    if let Some(data) = send.take() {
                        let n = write.encrypt(data, &mut tx[*tx_end..]).map_err(tls_err)?;
                        *tx_end += n;
                    }
                    done = true;
                }
                ConnectionState::BlockedHandshake => {
                    if send.is_some() {
                        return Err(io::Error::new(io::ErrorKind::NotConnected, "TLS handshake not finished"));
                    }
                    done = true;
                }
                ConnectionState::PeerClosed | ConnectionState::Closed => {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
                _ => done = true,
            }
            if discard > 0 {
                tls.incoming.copy_within(discard..tls.in_len, 0);
                tls.in_len -= discard;
            }
            if done {
                break;
            }
        }
        // Flush what the state machine queued (handshake, alerts, the encrypted `send`).
        while *tx_start < *tx_end {
            match sock.write(&tx[*tx_start..*tx_end]) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => *tx_start += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        if tx_start == tx_end {
            *tx_start = 0;
            *tx_end = 0;
        }
        Ok(added)
    }

    /// Completes the TLS handshake, spinning on the non-blocking socket until `timeout`.
    /// Off the hot path. A no-op on a plain connection.
    pub fn handshake(&mut self, timeout: Duration) -> io::Result<()> {
        let deadline = Instant::now() + timeout;
        while self.tls.as_ref().is_some_and(|t| !t.established) {
            self.drive(None)?;
            if self.tls.as_ref().is_some_and(|t| t.established) {
                break;
            }
            if Instant::now() > deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let tls = self.tls.as_mut().expect("checked");
            match self.sock.read(&mut tls.incoming[tls.in_len..]) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => tls.in_len += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_micros(200)),
                Err(e) => return Err(e),
            }
        }
        self.flush_blocking(deadline)
    }

    /// Flushes everything, waiting on the socket until `deadline`. Off the hot path.
    pub fn flush_blocking(&mut self, deadline: Instant) -> io::Result<()> {
        loop {
            self.flush()?;
            if self.tx_pending() == 0 {
                return Ok(());
            }
            if Instant::now() > deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(Duration::from_micros(200));
        }
    }

    /// Reads until `done(rx)` returns `Some(n)` or `deadline` passes. Off the hot path.
    pub fn read_until<T>(&mut self, deadline: Instant, mut done: impl FnMut(&[u8]) -> io::Result<Option<T>>) -> io::Result<T> {
        loop {
            if let Some(v) = done(self.rx())? {
                return Ok(v);
            }
            if Instant::now() > deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if self.poll_read()? == 0 {
                std::thread::sleep(Duration::from_micros(200));
            }
        }
    }
}

/// Upgrades a connected (and, for TLS, handshaken) connection to WebSocket. Frames that arrived
/// with the response stay in [`Conn::rx`]. Off the hot path.
pub fn ws_upgrade(conn: &mut Conn, host: &str, path: &str, extra_headers: &[&str], timeout: Duration) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    let mut nonce = [0u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce)
        .map_err(|_| io::Error::other("no randomness"))?;
    let key = ws::handshake_key(nonce);
    conn.send(ws::handshake_request(host, path, &key, extra_headers).as_bytes())?;
    conn.flush_blocking(deadline)?;
    let head = conn.read_until(deadline, |rx| {
        ws::verify_handshake(rx, &key).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))
    })?;
    conn.consume(head);
    Ok(())
}

/// A fresh random WebSocket masking key. Off the hot path: draw one per connection.
pub fn random_mask() -> [u8; 4] {
    let mut mask = [0u8; 4];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut mask);
    mask
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, thread};

    fn spin_read(conn: &mut Conn, want: usize) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while conn.rx().len() < want {
            conn.poll_read().unwrap();
            assert!(Instant::now() < deadline, "timed out with {:?}", conn.rx());
        }
    }

    #[test]
    fn plain_round_trip_and_partial_consume() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"hello");
            s.write_all(b"world!").unwrap();
        });
        let mut conn = Conn::plain(connect_tcp("127.0.0.1", port, SocketOptions::default()).unwrap(), BufferSizes::default());
        conn.send(b"hello").unwrap();
        spin_read(&mut conn, 6);
        assert_eq!(conn.rx(), b"world!");
        conn.consume(5);
        assert_eq!(conn.rx(), b"!");
        server.join().unwrap();
    }

    #[test]
    fn websocket_over_plain_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = Vec::new();
            let mut byte = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                s.read_exact(&mut byte).unwrap();
                req.push(byte[0]);
            }
            let text = String::from_utf8(req).unwrap();
            let key = text.lines().find_map(|l| l.strip_prefix("Sec-WebSocket-Key: ")).unwrap().trim().to_string();
            let accept = ws::expected_accept(&key);
            // The upgrade response and a first frame in one write.
            let mut out = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").into_bytes();
            out.extend_from_slice(&[0x81, 3, b'a', b'b', b'c']);
            s.write_all(&out).unwrap();
            // Read one masked client frame back.
            let mut head = [0u8; 6];
            s.read_exact(&mut head).unwrap();
            let len = (head[1] & 0x7f) as usize;
            let mut body = vec![0u8; len];
            s.read_exact(&mut body).unwrap();
            ws::apply_mask(&mut body, [head[2], head[3], head[4], head[5]]);
            body
        });
        let mut conn = Conn::plain(connect_tcp("127.0.0.1", port, SocketOptions::default()).unwrap(), BufferSizes::default());
        ws_upgrade(&mut conn, "localhost", "/ws", &[], Duration::from_secs(5)).unwrap();
        spin_read(&mut conn, 5);
        let frame = ws::decode(conn.rx(), 1024).unwrap().unwrap();
        assert_eq!(frame.payload, b"abc");
        let len = frame.len;
        conn.consume(len);
        let mut out = [0u8; 64];
        let n = ws::encode(&mut out, ws::Opcode::Text, b"order", random_mask()).unwrap();
        conn.send(&out[..n]).unwrap();
        assert_eq!(server.join().unwrap(), b"order");
    }

    #[test]
    fn tls_round_trip_against_a_rustls_server() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
        let server_config = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der.clone()], key_der)
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(server_config).unwrap();
            let mut stream = rustls::StreamOwned::new(conn, s);
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"ping");
            // A response larger than one TLS record, to exercise several records per read.
            let big = vec![b'x'; 40_000];
            stream.write_all(&big).unwrap();
            stream.flush().unwrap();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).unwrap();
            buf
        });

        let mut roots = RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let config = tls_config_with_roots(roots, &[b"http/1.1"]);
        let sock = connect_tcp("127.0.0.1", port, SocketOptions::default()).unwrap();
        let mut conn = Conn::tls(sock, config, "localhost", BufferSizes::default()).unwrap();
        conn.handshake(Duration::from_secs(5)).unwrap();
        conn.send(b"ping").unwrap();
        spin_read(&mut conn, 40_000);
        assert!(conn.rx().iter().all(|b| *b == b'x'));
        conn.consume(40_000);
        conn.send(b"pong").unwrap();
        assert_eq!(&server.join().unwrap(), b"pong");
    }

    #[test]
    fn peer_close_is_an_error() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || drop(listener.accept().unwrap()));
        let mut conn = Conn::plain(connect_tcp("127.0.0.1", port, SocketOptions::default()).unwrap(), BufferSizes::default());
        server.join().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match conn.poll_read() {
                Ok(_) => assert!(Instant::now() < deadline),
                Err(e) => {
                    assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
                    break;
                }
            }
        }
    }
}
