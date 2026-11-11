//! HTTP/1.1 response parsing for a keep-alive client, without allocation.
//!
//! A `Content-Length` body is borrowed from the receive buffer. A chunked body is copied into a
//! scratch `Vec` reserved at setup; a body that would need more than its spare capacity is an error
//! rather than a reallocation.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Response<'a> {
    pub status: u16,
    pub body: &'a [u8],
    /// Bytes of the receive buffer the response took: drop these before parsing the next one.
    pub len: usize,
    /// `false` if the server sent `Connection: close`.
    pub keep_alive: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpError {
    /// Not a valid HTTP/1.x response.
    Malformed,
    /// A body without `Content-Length` or chunked framing (read-until-close is not supported).
    UnknownLength,
    /// A chunked body larger than the scratch buffer's spare capacity.
    TooLarge,
}

/// Parses the response at the start of `buf`. `Ok(None)` if it is not complete yet.
///
/// `scratch` is cleared and used only for a chunked body.
pub fn parse_response<'a>(buf: &'a [u8], scratch: &'a mut Vec<u8>) -> Result<Option<Response<'a>>, HttpError> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut resp = httparse::Response::new(&mut headers);
    let head_len = match resp.parse(buf) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(_) => return Err(HttpError::Malformed),
    };
    let status = resp.code.ok_or(HttpError::Malformed)?;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut keep_alive = resp.version != Some(0);
    for h in resp.headers.iter() {
        if h.name.eq_ignore_ascii_case("content-length") {
            let text = std::str::from_utf8(h.value).map_err(|_| HttpError::Malformed)?;
            content_length = Some(text.trim().parse().map_err(|_| HttpError::Malformed)?);
        } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
            chunked = contains_token(h.value, b"chunked");
        } else if h.name.eq_ignore_ascii_case("connection") {
            if contains_token(h.value, b"close") {
                keep_alive = false;
            } else if contains_token(h.value, b"keep-alive") {
                keep_alive = true;
            }
        }
    }

    // 1xx, 204 and 304 have no body.
    if (100..200).contains(&status) || status == 204 || status == 304 {
        return Ok(Some(Response { status, body: &[], len: head_len, keep_alive }));
    }
    if chunked {
        scratch.clear();
        return match dechunk(&buf[head_len..], scratch)? {
            Some(body_len) => Ok(Some(Response { status, body: scratch.as_slice(), len: head_len + body_len, keep_alive })),
            None => Ok(None),
        };
    }
    let body_len = content_length.ok_or(HttpError::UnknownLength)?;
    let end = head_len + body_len;
    if buf.len() < end {
        return Ok(None);
    }
    Ok(Some(Response { status, body: &buf[head_len..end], len: end, keep_alive }))
}

fn contains_token(value: &[u8], token: &[u8]) -> bool {
    value.split(|b| *b == b',').any(|part| part.trim_ascii().eq_ignore_ascii_case(token))
}

/// Copies a chunked body's data into `out`. Returns the encoded length consumed (trailers
/// included), or `None` if incomplete.
fn dechunk(mut buf: &[u8], out: &mut Vec<u8>) -> Result<Option<usize>, HttpError> {
    let start_len = buf.len();
    loop {
        let Some(line_end) = find_crlf(buf) else { return Ok(None) };
        let size_text = buf[..line_end].split(|b| *b == b';').next().unwrap_or(&[]).trim_ascii();
        let size = parse_hex(size_text).ok_or(HttpError::Malformed)?;
        buf = &buf[line_end + 2..];
        if size == 0 {
            // Trailer fields, then an empty line.
            loop {
                let Some(end) = find_crlf(buf) else { return Ok(None) };
                buf = &buf[end + 2..];
                if end == 0 {
                    return Ok(Some(start_len - buf.len()));
                }
            }
        }
        if buf.len() < size + 2 {
            return Ok(None);
        }
        if &buf[size..size + 2] != b"\r\n" {
            return Err(HttpError::Malformed);
        }
        if out.capacity() - out.len() < size {
            return Err(HttpError::TooLarge);
        }
        out.extend_from_slice(&buf[..size]);
        buf = &buf[size + 2..];
    }
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn parse_hex(text: &[u8]) -> Option<usize> {
    if text.is_empty() || text.len() > 8 {
        return None;
    }
    let mut n = 0usize;
    for &b in text {
        let d = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        n = n * 16 + d as usize;
    }
    Some(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch() -> Vec<u8> {
        Vec::with_capacity(1024)
    }

    #[test]
    fn content_length_body_is_borrowed() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"uid\":\"x\"}HTTP/1.1";
        let mut s = scratch();
        let r = parse_response(raw, &mut s).unwrap().unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"{\"uid\":\"x\"}");
        assert_eq!(&raw[r.len..], b"HTTP/1.1");
        assert!(r.keep_alive);
    }

    #[test]
    fn incomplete_waits() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"uid\":";
        assert_eq!(parse_response(raw, &mut scratch()).unwrap(), None);
        assert_eq!(parse_response(b"HTTP/1.1 200 O", &mut scratch()).unwrap(), None);
    }

    #[test]
    fn chunked_body_is_reassembled() {
        let raw = b"HTTP/1.1 400 Bad Request\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
                    4\r\n{\"a\"\r\n3;ext=1\r\n:1}\r\n0\r\nX-Trailer: y\r\n\r\nNEXT";
        let mut s = scratch();
        let r = parse_response(raw, &mut s).unwrap().unwrap();
        assert_eq!(r.status, 400);
        assert_eq!(r.body, b"{\"a\":1}");
        assert_eq!(&raw[r.len..], b"NEXT");
        assert!(!r.keep_alive);
    }

    #[test]
    fn chunked_incomplete_and_too_large() {
        let partial = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n";
        assert_eq!(parse_response(partial, &mut scratch()).unwrap(), None);
        let big = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n12345678\r\n0\r\n\r\n";
        let mut tiny = Vec::with_capacity(4);
        assert_eq!(parse_response(big, &mut tiny), Err(HttpError::TooLarge));
    }

    #[test]
    fn bodiless_and_unknown_length() {
        let mut s = scratch();
        let r = parse_response(b"HTTP/1.1 204 No Content\r\n\r\n", &mut s).unwrap().unwrap();
        assert_eq!((r.status, r.body.len()), (204, 0));
        assert_eq!(parse_response(b"HTTP/1.1 200 OK\r\n\r\nbody", &mut scratch()), Err(HttpError::UnknownLength));
        assert_eq!(parse_response(b"garbage\r\n\r\n", &mut scratch()), Err(HttpError::Malformed));
    }

    #[test]
    fn http10_closes_by_default() {
        let mut s = scratch();
        let r = parse_response(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n", &mut s).unwrap().unwrap();
        assert!(!r.keep_alive);
    }
}
