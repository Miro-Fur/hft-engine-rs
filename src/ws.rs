//! RFC 6455 WebSocket framing for a client, without allocation on the data path.
//!
//! [`decode`] reads one server frame straight out of the receive buffer and borrows its payload.
//! [`encode`] writes one masked client frame into a caller's buffer. The handshake helpers
//! ([`handshake_request`], [`verify_handshake`]) allocate, and run once per connection, off the hot
//! path.

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opcode {
    Continuation,
    Text,
    Binary,
    Close,
    Ping,
    Pong,
}

impl Opcode {
    fn from_bits(bits: u8) -> Option<Self> {
        Some(match bits {
            0x0 => Opcode::Continuation,
            0x1 => Opcode::Text,
            0x2 => Opcode::Binary,
            0x8 => Opcode::Close,
            0x9 => Opcode::Ping,
            0xA => Opcode::Pong,
            _ => return None,
        })
    }

    fn bits(self) -> u8 {
        match self {
            Opcode::Continuation => 0x0,
            Opcode::Text => 0x1,
            Opcode::Binary => 0x2,
            Opcode::Close => 0x8,
            Opcode::Ping => 0x9,
            Opcode::Pong => 0xA,
        }
    }

    pub fn is_control(self) -> bool {
        matches!(self, Opcode::Close | Opcode::Ping | Opcode::Pong)
    }
}

/// A server frame, borrowing its payload from the receive buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    pub fin: bool,
    pub opcode: Opcode,
    pub payload: &'a [u8],
    /// Bytes of the buffer the frame took, header included: drop these before the next decode.
    pub len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsError {
    /// RSV bits set, an unknown opcode, a masked server frame, or an invalid control frame.
    Protocol,
    /// The frame announces a payload larger than the configured maximum.
    TooLarge,
    /// The output buffer cannot hold the frame.
    BufferFull,
}

/// Decodes the frame at the start of `buf`. `Ok(None)` if `buf` does not yet hold a whole frame.
#[inline]
pub fn decode(buf: &[u8], max_payload: usize) -> Result<Option<Frame<'_>>, WsError> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let b0 = buf[0];
    let b1 = buf[1];
    if b0 & 0x70 != 0 {
        return Err(WsError::Protocol);
    }
    let opcode = Opcode::from_bits(b0 & 0x0F).ok_or(WsError::Protocol)?;
    let fin = b0 & 0x80 != 0;
    // A server must not mask (RFC 6455 §5.1).
    if b1 & 0x80 != 0 {
        return Err(WsError::Protocol);
    }
    let (payload_len, header) = match b1 & 0x7F {
        126 => {
            if buf.len() < 4 {
                return Ok(None);
            }
            (u16::from_be_bytes([buf[2], buf[3]]) as u64, 4)
        }
        127 => {
            if buf.len() < 10 {
                return Ok(None);
            }
            let mut b = [0u8; 8];
            b.copy_from_slice(&buf[2..10]);
            (u64::from_be_bytes(b), 10)
        }
        n => (n as u64, 2),
    };
    if opcode.is_control() && (payload_len > 125 || !fin) {
        return Err(WsError::Protocol);
    }
    if payload_len > max_payload as u64 {
        return Err(WsError::TooLarge);
    }
    let total = header + payload_len as usize;
    if buf.len() < total {
        return Ok(None);
    }
    Ok(Some(Frame { fin, opcode, payload: &buf[header..total], len: total }))
}

/// Header bytes a masked client frame of `payload_len` needs.
#[inline]
pub fn header_len(payload_len: usize) -> usize {
    4 + match payload_len {
        0..=125 => 2,
        126..=65535 => 4,
        _ => 10,
    }
}

/// Writes a complete, final, masked client frame to the start of `out`. Returns its length.
#[inline]
pub fn encode(out: &mut [u8], opcode: Opcode, payload: &[u8], mask: [u8; 4]) -> Result<usize, WsError> {
    let header = header_len(payload.len());
    let total = header + payload.len();
    let out = out.get_mut(..total).ok_or(WsError::BufferFull)?;
    out[0] = 0x80 | opcode.bits();
    match payload.len() {
        n @ 0..=125 => out[1] = 0x80 | n as u8,
        n @ 126..=65535 => {
            out[1] = 0x80 | 126;
            out[2..4].copy_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out[1] = 0x80 | 127;
            out[2..10].copy_from_slice(&(n as u64).to_be_bytes());
        }
    }
    out[header - 4..header].copy_from_slice(&mask);
    let body = &mut out[header..];
    body.copy_from_slice(payload);
    apply_mask(body, mask);
    Ok(total)
}

/// XORs `data` with the repeating 4-byte `mask`, a word at a time.
#[inline]
pub fn apply_mask(data: &mut [u8], mask: [u8; 4]) {
    let word = u32::from_ne_bytes(mask);
    let mut chunks = data.chunks_exact_mut(4);
    for chunk in &mut chunks {
        let v = u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) ^ word;
        chunk.copy_from_slice(&v.to_ne_bytes());
    }
    for (b, m) in chunks.into_remainder().iter_mut().zip(mask) {
        *b ^= m;
    }
}

/// The `Sec-WebSocket-Key` for a 16-byte random nonce.
pub fn handshake_key(nonce: [u8; 16]) -> String {
    B64.encode(nonce)
}

/// The HTTP/1.1 upgrade request for `host` and `path` (path includes any query string).
/// `extra_headers` are written as given, each as `"Name: value"`.
pub fn handshake_request(host: &str, path: &str, key: &str, extra_headers: &[&str]) -> String {
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
    );
    for header in extra_headers {
        req.push_str(header);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    req
}

/// The `Sec-WebSocket-Accept` a server must answer to `key`.
pub fn expected_accept(key: &str) -> String {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(key.as_bytes());
    ctx.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    B64.encode(ctx.finish())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeError {
    /// The response is not valid HTTP.
    Malformed,
    /// The server answered something other than `101` (status given).
    Status(u16),
    /// `Sec-WebSocket-Accept` is missing or wrong.
    BadAccept,
}

/// Checks the server's upgrade response at the start of `buf`. `Ok(None)` if incomplete; otherwise
/// the length of the response head, after which WebSocket frames start.
pub fn verify_handshake(buf: &[u8], key: &str) -> Result<Option<usize>, HandshakeError> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut resp = httparse::Response::new(&mut headers);
    let head_len = match resp.parse(buf) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(_) => return Err(HandshakeError::Malformed),
    };
    match resp.code {
        Some(101) => {}
        Some(code) => return Err(HandshakeError::Status(code)),
        None => return Err(HandshakeError::Malformed),
    }
    let expected = expected_accept(key);
    let accept_ok =
        resp.headers.iter().any(|h| h.name.eq_ignore_ascii_case("sec-websocket-accept") && h.value == expected.as_bytes());
    if accept_ok { Ok(Some(head_len)) } else { Err(HandshakeError::BadAccept) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0x80 | opcode];
        match payload.len() {
            n @ 0..=125 => out.push(n as u8),
            n @ 126..=65535 => {
                out.push(126);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                out.push(127);
                out.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn decodes_each_length_form() {
        for len in [0usize, 5, 125, 126, 300, 65535, 65536, 70_000] {
            let payload = vec![b'x'; len];
            let buf = server_frame(0x1, &payload);
            let frame = decode(&buf, 1 << 20).unwrap().unwrap();
            assert_eq!(frame.opcode, Opcode::Text);
            assert!(frame.fin);
            assert_eq!(frame.payload.len(), len);
            assert_eq!(frame.len, buf.len());
        }
    }

    #[test]
    fn partial_frames_wait_for_more() {
        let buf = server_frame(0x1, &[b'a'; 300]);
        for cut in [0, 1, 2, 3, 100, buf.len() - 1] {
            assert_eq!(decode(&buf[..cut], 1 << 20).unwrap(), None, "cut at {cut}");
        }
    }

    #[test]
    fn two_frames_in_one_read() {
        let mut buf = server_frame(0x1, b"first");
        buf.extend(server_frame(0x9, b"ping"));
        let a = decode(&buf, 1024).unwrap().unwrap();
        assert_eq!(a.payload, b"first");
        let b = decode(&buf[a.len..], 1024).unwrap().unwrap();
        assert_eq!((b.opcode, b.payload), (Opcode::Ping, &b"ping"[..]));
    }

    #[test]
    fn rejects_protocol_violations() {
        // Masked server frame.
        assert_eq!(decode(&[0x81, 0x81, 0, 0, 0, 0, b'a'], 1024), Err(WsError::Protocol));
        // RSV bit.
        assert_eq!(decode(&[0xC1, 0x00], 1024), Err(WsError::Protocol));
        // Unknown opcode.
        assert_eq!(decode(&[0x83, 0x00], 1024), Err(WsError::Protocol));
        // Fragmented control frame.
        assert_eq!(decode(&[0x09, 0x00], 1024), Err(WsError::Protocol));
        // Too large.
        assert_eq!(decode(&server_frame(0x1, &[0; 200]), 100), Err(WsError::TooLarge));
    }

    #[test]
    fn encode_masks_and_round_trips() {
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        for len in [0usize, 3, 125, 126, 1000, 70_000] {
            let payload: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let mut out = vec![0u8; len + 14];
            let n = encode(&mut out, Opcode::Text, &payload, mask).unwrap();
            assert_eq!(n, header_len(len) + len);
            assert_eq!(out[0], 0x81);
            assert_eq!(out[1] & 0x80, 0x80);
            let header = header_len(len);
            assert_eq!(&out[header - 4..header], &mask);
            let mut body = out[header..n].to_vec();
            apply_mask(&mut body, mask);
            assert_eq!(body, payload);
        }
    }

    #[test]
    fn rfc_example_masked_hello() {
        // RFC 6455 §5.7: a masked "Hello".
        let mut out = [0u8; 16];
        let n = encode(&mut out, Opcode::Text, b"Hello", [0x37, 0xfa, 0x21, 0x3d]).unwrap();
        assert_eq!(&out[..n], &[0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58]);
    }

    #[test]
    fn encode_into_small_buffer_fails() {
        let mut out = [0u8; 8];
        assert_eq!(encode(&mut out, Opcode::Text, b"too long", [0; 4]), Err(WsError::BufferFull));
    }

    #[test]
    fn handshake_accept_rfc_example() {
        // RFC 6455 §1.3.
        assert_eq!(expected_accept("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        let resp = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                     Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n\x81\x00";
        let head = verify_handshake(resp, "dGhlIHNhbXBsZSBub25jZQ==").unwrap().unwrap();
        assert_eq!(&resp[head..], b"\x81\x00");
        assert_eq!(verify_handshake(&resp[..20], "dGhlIHNhbXBsZSBub25jZQ=="), Ok(None));
        assert_eq!(verify_handshake(resp, "other"), Err(HandshakeError::BadAccept));
        assert_eq!(verify_handshake(b"HTTP/1.1 429 Too Many Requests\r\n\r\n", "k"), Err(HandshakeError::Status(429)));
    }

    #[test]
    fn handshake_request_shape() {
        let req = handshake_request("fstream.binance.com", "/stream?streams=a", "KEY", &["Authorization: x"]);
        assert!(req.starts_with("GET /stream?streams=a HTTP/1.1\r\nHost: fstream.binance.com\r\n"));
        assert!(req.contains("Sec-WebSocket-Key: KEY\r\n"));
        assert!(req.ends_with("Authorization: x\r\n\r\n"));
    }
}
