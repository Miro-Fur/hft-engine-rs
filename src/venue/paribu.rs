//! Paribu: REST order entry (`POST /v2/order`) and the v2 `orderbook` stream.
//!
//! Requests are signed `base64(HMAC-SHA256(secret, timestamp + query + body))`, sent as
//! `X-Signature` beside `Authorization` (the API key) and `X-Timestamp`. The HMAC key schedule is
//! computed once, in [`Signer::new`]. An IOC sent with `response_type: "FULL"` answers after
//! matching, with its fills, so the hedge can go out on the response itself.

use crate::{
    Side,
    buf::Cursor,
    fixed,
    json::{self, Value},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};

/// Length of a base64-encoded HMAC-SHA256.
pub const SIGNATURE_LEN: usize = 44;

/// The request signer, with the key's HMAC pads computed up front.
pub struct Signer {
    key: ring::hmac::Key,
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Signer(<redacted>)")
    }
}

impl Signer {
    pub fn new(secret: &[u8]) -> Self {
        Self { key: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret) }
    }

    /// Writes the base64 signature of `timestamp + query + body` into `out`.
    #[inline]
    pub fn sign(&self, timestamp_ms: u64, query: &[u8], body: &[u8], out: &mut [u8; SIGNATURE_LEN]) {
        let mut ts = [0u8; 20];
        let ts_len = fixed::write_u64(&mut ts, timestamp_ms).unwrap_or(0);
        let mut ctx = ring::hmac::Context::with_key(&self.key);
        ctx.update(&ts[..ts_len]);
        ctx.update(query);
        ctx.update(body);
        let tag = ctx.sign();
        // 32 bytes always encode to exactly 44.
        let _ = B64.encode_slice(tag.as_ref(), out);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeInForce {
    Gtc,
    Ioc,
    Fok,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseType {
    /// Acknowledged on acceptance, before matching.
    Ack,
    /// After matching, with the aggregates.
    Result,
    /// After matching, with each fill.
    Full,
}

/// A limit order.
#[derive(Debug, Clone, Copy)]
pub struct LimitOrder<'a> {
    /// `pepe_tl`.
    pub market: &'a [u8],
    pub side: Side,
    pub price: i64,
    pub price_scale: u8,
    pub amount: i64,
    pub amount_scale: u8,
    pub time_in_force: TimeInForce,
    pub response_type: ResponseType,
    /// Echoed back by the account stream and `GET /open-orders`.
    pub client_order_id: &'a [u8],
}

/// Writes `POST /v2/order` requests for one account: the host and key are fixed at setup.
pub struct OrderEncoder {
    host: Box<[u8]>,
    api_key: Box<[u8]>,
    signer: Signer,
}

impl std::fmt::Debug for OrderEncoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OrderEncoder").field("host", &String::from_utf8_lossy(&self.host)).finish_non_exhaustive()
    }
}

/// Largest order body the encoder writes.
const MAX_BODY: usize = 384;

impl OrderEncoder {
    pub fn new(host: &str, api_key: &str, api_secret: &[u8]) -> Self {
        Self { host: host.as_bytes().into(), api_key: api_key.as_bytes().into(), signer: Signer::new(api_secret) }
    }

    /// Writes the whole HTTP/1.1 request to `out`. `None` if it does not fit.
    #[inline]
    pub fn encode(&self, out: &mut [u8], order: &LimitOrder<'_>, timestamp_ms: u64) -> Option<usize> {
        let mut body_buf = [0u8; MAX_BODY];
        let body_len = encode_order_body(&mut body_buf, order)?;
        let body = &body_buf[..body_len];
        let mut signature = [0u8; SIGNATURE_LEN];
        self.signer.sign(timestamp_ms, b"", body, &mut signature);

        let mut c = Cursor::new(out);
        c.put(b"POST /v2/order HTTP/1.1\r\nHost: ")
            .put(&self.host)
            .put(b"\r\nAuthorization: ")
            .put(&self.api_key)
            .put(b"\r\nX-Timestamp: ")
            .put_u64(timestamp_ms)
            .put(b"\r\nX-Signature: ")
            .put(&signature)
            .put(b"\r\nContent-Type: application/json\r\nContent-Length: ")
            .put_u64(body_len as u64)
            .put(b"\r\n\r\n")
            .put(body);
        c.finish()
    }

    /// A signed `GET` with no query, for keeping a connection warm: any cheap authenticated path
    /// the caller chooses.
    pub fn encode_get(&self, out: &mut [u8], path: &str, timestamp_ms: u64) -> Option<usize> {
        let mut signature = [0u8; SIGNATURE_LEN];
        self.signer.sign(timestamp_ms, b"", b"", &mut signature);
        let mut c = Cursor::new(out);
        c.put(b"GET ")
            .put(path.as_bytes())
            .put(b" HTTP/1.1\r\nHost: ")
            .put(&self.host)
            .put(b"\r\nAuthorization: ")
            .put(&self.api_key)
            .put(b"\r\nX-Timestamp: ")
            .put_u64(timestamp_ms)
            .put(b"\r\nX-Signature: ")
            .put(&signature)
            .put(b"\r\n\r\n");
        c.finish()
    }
}

/// The JSON body of an order.
#[inline]
pub fn encode_order_body(out: &mut [u8], order: &LimitOrder<'_>) -> Option<usize> {
    let mut c = Cursor::new(out);
    c.put(b"{\"market\":\"")
        .put(order.market)
        .put(b"\",\"trade\":\"")
        .put(match order.side {
            Side::Buy => &b"buy"[..],
            Side::Sell => &b"sell"[..],
        })
        .put(b"\",\"type\":\"limit\",\"price\":\"")
        .put_fixed(order.price, order.price_scale)
        .put(b"\",\"amount\":\"")
        .put_fixed(order.amount, order.amount_scale)
        .put(b"\"");
    match order.time_in_force {
        TimeInForce::Gtc => {}
        TimeInForce::Ioc => {
            c.put(b",\"time_in_force\":\"IOC\"");
        }
        TimeInForce::Fok => {
            c.put(b",\"time_in_force\":\"FOK\"");
        }
    }
    c.put(b",\"response_type\":\"")
        .put(match order.response_type {
            ResponseType::Ack => &b"ACK"[..],
            ResponseType::Result => &b"RESULT"[..],
            ResponseType::Full => &b"FULL"[..],
        })
        .put(b"\",\"newClientOrderId\":\"")
        .put(order.client_order_id)
        .put(b"\"}");
    c.finish()
}

/// An order response (any `response_type`), borrowed. Numbers stay text; the caller parses them
/// at the market's scales.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OrderResponse<'a> {
    pub uid: &'a [u8],
    /// `new`, `filled`, `cancelled`, ...
    pub status: &'a [u8],
    pub remaining_amount: &'a [u8],
    /// Volume-weighted fill price; `"0"` without fills.
    pub average: &'a [u8],
    /// Filled quote quantity.
    pub total: &'a [u8],
    /// `ACK` when matching did not answer in time (see `warning`) or none was asked for.
    pub response_type: Option<&'a [u8]>,
    /// Set when the extended response timed out: the fills will only come by the account stream.
    pub warning: Option<&'a [u8]>,
    /// The `fills` array, for [`fills`].
    pub fills: Option<&'a [u8]>,
}

pub fn parse_order_response(body: &[u8]) -> Result<OrderResponse<'_>, json::Error> {
    let mut r = OrderResponse::default();
    let mut seen_uid = false;
    for item in json::fields(body) {
        let (key, value) = item?;
        match key {
            b"uid" => {
                r.uid = value.text().unwrap_or_default();
                seen_uid = true;
            }
            b"status" => r.status = value.text().unwrap_or_default(),
            b"remaining_amount" => r.remaining_amount = value.text().unwrap_or_default(),
            b"average" => r.average = value.text().unwrap_or_default(),
            b"total" => r.total = value.text().unwrap_or_default(),
            b"response_type" => r.response_type = value.text(),
            b"warning" => r.warning = value.text(),
            b"fills" => r.fills = value.array(),
            _ => {}
        }
    }
    if seen_uid { Ok(r) } else { Err(json::Error { at: 0 }) }
}

/// One fill of a FULL response, numbers as text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawFill<'a> {
    pub price: &'a [u8],
    pub qty: &'a [u8],
    pub trade_id: &'a [u8],
}

/// The fills of a FULL response's `fills` array.
pub fn fills(array: &[u8]) -> impl Iterator<Item = Result<RawFill<'_>, json::Error>> {
    json::elements(array).map(|item| {
        let obj = item?.object().ok_or(json::Error { at: 0 })?;
        let (mut price, mut qty, mut trade_id) = (None, None, None);
        for f in json::fields(obj) {
            let (k, v) = f?;
            match k {
                b"price" => price = v.text(),
                b"qty" => qty = v.text(),
                b"trade_id" => trade_id = v.text(),
                _ => {}
            }
        }
        match (price, qty) {
            (Some(price), Some(qty)) => Ok(RawFill { price, qty, trade_id: trade_id.unwrap_or_default() }),
            _ => Err(json::Error { at: 0 }),
        }
    })
}

/// An error body: `{"code":...,"message":"..."}`.
pub fn parse_error(body: &[u8]) -> (Option<i64>, Option<&[u8]>) {
    let code =
        json::field(body, b"code").ok().flatten().and_then(Value::text).and_then(|t| std::str::from_utf8(t).ok()?.parse().ok());
    let message = json::field(body, b"message").ok().flatten().and_then(Value::text);
    (code, message)
}

// ── Order book ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Level {
    pub price: i64,
    pub qty: i64,
}

/// One side of a book, best level first, in a buffer allocated once.
#[derive(Debug, Clone)]
pub struct BookSide {
    levels: Vec<Level>,
    /// Bids: higher prices are better.
    descending: bool,
}

impl BookSide {
    fn new(descending: bool, capacity: usize) -> Self {
        Self { levels: Vec::with_capacity(capacity), descending }
    }

    #[inline]
    pub fn levels(&self) -> &[Level] {
        &self.levels
    }

    #[inline]
    pub fn best(&self) -> Option<Level> {
        self.levels.first().copied()
    }

    /// Sets the quantity at `price`; 0 removes the level. Returns `false` if a level had to be
    /// dropped (or was not kept) because the side is full; the worst levels go first.
    #[inline]
    fn upsert(&mut self, price: i64, qty: i64) -> bool {
        let descending = self.descending;
        let found = self.levels.binary_search_by(|l| if descending { price.cmp(&l.price) } else { l.price.cmp(&price) });
        match found {
            Ok(i) if qty == 0 => {
                self.levels.remove(i);
                true
            }
            Ok(i) => {
                self.levels[i].qty = qty;
                true
            }
            Err(_) if qty == 0 => true,
            Err(i) => {
                let full = self.levels.len() == self.levels.capacity();
                if full {
                    if i == self.levels.len() {
                        return false;
                    }
                    self.levels.pop();
                }
                self.levels.insert(i, Level { price, qty });
                !full
            }
        }
    }

    fn clear(&mut self) {
        self.levels.clear();
    }
}

/// A Paribu market's book, kept in sync by its `orderbook` channel's sequence numbers.
#[derive(Debug, Clone)]
pub struct Book {
    pub bids: BookSide,
    pub asks: BookSide,
    /// Sequence of the last frame applied; `None` until a snapshot, and again after a gap.
    seq: Option<u64>,
    /// A side ran out of capacity: levels beyond the kept ones are unknown. The touch stays exact
    /// unless deletions eat through every kept level.
    pub truncated: bool,
    pub price_scale: u8,
    pub qty_scale: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BookUpdate {
    Snapshot,
    Diff,
    /// Nothing changed: a heartbeat at the current sequence, a stale diff, or a frame before the
    /// first snapshot.
    Unchanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BookError {
    Malformed,
    /// A price or quantity needs more decimals than the book's scale.
    Precision,
    /// A frame was missed. The book is invalid until the next snapshot: resubscribe the market.
    Gap {
        last: u64,
        got: u64,
    },
}

impl From<json::Error> for BookError {
    fn from(_: json::Error) -> Self {
        BookError::Malformed
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    Snapshot,
    Diff,
    Heartbeat,
}

/// An `orderbook` frame, borrowed: `{"e":"orderbook","E":...,"s":"btc_tl","r":{"t":...,"sq":...,"b":[...],"a":[...]}}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawBookFrame<'a> {
    pub market: &'a [u8],
    pub event_ms: u64,
    pub kind: FrameKind,
    pub seq: u64,
    pub bids: Option<&'a [u8]>,
    pub asks: Option<&'a [u8]>,
}

/// What a stream frame is: a book frame, or something else (subscription acks, other channels).
#[inline]
pub fn scan_book_frame(payload: &[u8]) -> Result<Option<RawBookFrame<'_>>, BookError> {
    let (mut channel, mut market, mut event_ms, mut data) = (None, None, None, None);
    for item in json::fields(payload) {
        let (key, value) = item?;
        match key {
            b"e" => channel = value.text(),
            b"s" => market = value.text(),
            b"E" => event_ms = value.text().and_then(fixed::parse_u64),
            b"r" => data = value.object(),
            _ => {}
        }
    }
    if channel != Some(b"orderbook") {
        return Ok(None);
    }
    let data = data.ok_or(BookError::Malformed)?;
    let (mut kind, mut seq, mut bids, mut asks) = (None, None, None, None);
    for item in json::fields(data) {
        let (key, value) = item?;
        match key {
            b"t" => {
                kind = match value.text() {
                    Some(b"snapshot") => Some(FrameKind::Snapshot),
                    Some(b"diff") => Some(FrameKind::Diff),
                    Some(b"heartbeat") => Some(FrameKind::Heartbeat),
                    _ => return Err(BookError::Malformed),
                }
            }
            b"sq" => seq = value.text().and_then(fixed::parse_u64),
            b"b" => bids = value.array(),
            b"a" => asks = value.array(),
            _ => {}
        }
    }
    Ok(Some(RawBookFrame {
        market: market.ok_or(BookError::Malformed)?,
        event_ms: event_ms.unwrap_or(0),
        kind: kind.ok_or(BookError::Malformed)?,
        seq: seq.ok_or(BookError::Malformed)?,
        bids,
        asks,
    }))
}

impl Book {
    /// A book holding up to `depth` levels a side, allocated now.
    pub fn new(price_scale: u8, qty_scale: u8, depth: usize) -> Self {
        Self {
            bids: BookSide::new(true, depth),
            asks: BookSide::new(false, depth),
            seq: None,
            truncated: false,
            price_scale,
            qty_scale,
        }
    }

    /// Whether the book is in sync (a snapshot seen, no gap since).
    #[inline]
    pub fn is_synced(&self) -> bool {
        self.seq.is_some()
    }

    /// Marks the book invalid, e.g. after a reconnect: frames are ignored until the next snapshot.
    pub fn invalidate(&mut self) {
        self.seq = None;
    }

    /// Applies one frame of this market, following the same rules as barter-data's Paribu L2
    /// transformer: a snapshot always reseeds; a diff applies only as the next sequence; a
    /// heartbeat ahead of the book, or a diff past the next sequence, is a gap.
    pub fn apply(&mut self, frame: &RawBookFrame<'_>) -> Result<BookUpdate, BookError> {
        match frame.kind {
            FrameKind::Snapshot => {
                self.bids.clear();
                self.asks.clear();
                self.truncated = false;
                self.seq = None;
                self.apply_levels(frame)?;
                self.seq = Some(frame.seq);
                Ok(BookUpdate::Snapshot)
            }
            FrameKind::Diff => {
                let Some(last) = self.seq else { return Ok(BookUpdate::Unchanged) };
                if frame.seq <= last {
                    return Ok(BookUpdate::Unchanged);
                }
                if frame.seq != last + 1 {
                    self.seq = None;
                    return Err(BookError::Gap { last, got: frame.seq });
                }
                if let Err(e) = self.apply_levels(frame) {
                    self.seq = None;
                    return Err(e);
                }
                self.seq = Some(frame.seq);
                Ok(BookUpdate::Diff)
            }
            FrameKind::Heartbeat => match self.seq {
                Some(last) if frame.seq > last => {
                    self.seq = None;
                    Err(BookError::Gap { last, got: frame.seq })
                }
                _ => Ok(BookUpdate::Unchanged),
            },
        }
    }

    fn apply_levels(&mut self, frame: &RawBookFrame<'_>) -> Result<(), BookError> {
        let (ps, qs) = (self.price_scale, self.qty_scale);
        let mut truncated = false;
        for (array, side) in [(frame.bids, &mut self.bids), (frame.asks, &mut self.asks)] {
            let Some(array) = array else { continue };
            for level in json::elements(array) {
                let pair = level?.array().ok_or(BookError::Malformed)?;
                let mut it = json::elements(pair);
                let price = it.next().ok_or(BookError::Malformed)??.text().ok_or(BookError::Malformed)?;
                let qty = it.next().ok_or(BookError::Malformed)??.text().ok_or(BookError::Malformed)?;
                let price = fixed::parse(price, ps).ok_or(BookError::Precision)?;
                let qty = fixed::parse(qty, qs).ok_or(BookError::Precision)?;
                if !side.upsert(price, qty) {
                    truncated = true;
                }
            }
        }
        self.truncated |= truncated;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_matches_the_barter_client_scheme() {
        // base64(HMAC_SHA256(secret, timestamp + query + body)), computed independently.
        let secret = b"secret";
        let body = br#"{"market":"btc_tl"}"#;
        let mut out = [0u8; SIGNATURE_LEN];
        Signer::new(secret).sign(1_700_000_000_000, b"", body, &mut out);

        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
        let tag = ring::hmac::sign(&key, format!("1700000000000{}", std::str::from_utf8(body).unwrap()).as_bytes());
        assert_eq!(&out[..], B64.encode(tag.as_ref()).as_bytes());
    }

    fn ioc_buy() -> LimitOrder<'static> {
        LimitOrder {
            market: b"pepe_tl",
            side: Side::Buy,
            price: 1234,
            price_scale: 8,
            amount: 1_000_000,
            amount_scale: 0,
            time_in_force: TimeInForce::Ioc,
            response_type: ResponseType::Full,
            client_order_id: b"h-1",
        }
    }

    #[test]
    fn encodes_a_signed_order_request() {
        let enc = OrderEncoder::new("api.paribu.com", "KEY", b"secret");
        let mut out = [0u8; 1024];
        let n = enc.encode(&mut out, &ioc_buy(), 1_700_000_000_000).unwrap();
        let text = std::str::from_utf8(&out[..n]).unwrap();
        let body = r#"{"market":"pepe_tl","trade":"buy","type":"limit","price":"0.00001234","amount":"1000000","time_in_force":"IOC","response_type":"FULL","newClientOrderId":"h-1"}"#;
        assert!(text.starts_with(
            "POST /v2/order HTTP/1.1\r\nHost: api.paribu.com\r\nAuthorization: KEY\r\nX-Timestamp: 1700000000000\r\nX-Signature: "
        ));
        assert!(text.ends_with(&format!("Content-Length: {}\r\n\r\n{body}", body.len())));
        let mut sig = [0u8; SIGNATURE_LEN];
        Signer::new(b"secret").sign(1_700_000_000_000, b"", body.as_bytes(), &mut sig);
        assert!(text.contains(&format!("X-Signature: {}\r\n", std::str::from_utf8(&sig).unwrap())));
        // The request parses as HTTP, and the body as JSON.
        let mut headers = [httparse::EMPTY_HEADER; 16];
        let mut req = httparse::Request::new(&mut headers);
        let head = match req.parse(&out[..n]).unwrap() {
            httparse::Status::Complete(h) => h,
            httparse::Status::Partial => panic!("partial"),
        };
        assert!(json::parse(&out[head..n]).is_ok());
        assert!(enc.encode(&mut [0u8; 100], &ioc_buy(), 1).is_none());
    }

    #[test]
    fn gtc_omits_time_in_force() {
        let mut out = [0u8; 384];
        let n = encode_order_body(&mut out, &LimitOrder { time_in_force: TimeInForce::Gtc, ..ioc_buy() }).unwrap();
        assert!(!std::str::from_utf8(&out[..n]).unwrap().contains("time_in_force"));
    }

    #[test]
    fn parses_a_full_response() {
        let body = br#"{"uid":"019e5186-e497","status":"filled","remaining_amount":"0","average":"100000","total":"10000","response_type":"FULL","fills":[{"price":"100000","qty":"0.06","trade_id":"t1"},{"price":"100000","qty":"0.04","trade_id":"t2"}]}"#;
        let r = parse_order_response(body).unwrap();
        assert_eq!((r.uid, r.status, r.remaining_amount), (&b"019e5186-e497"[..], &b"filled"[..], &b"0"[..]));
        assert_eq!(r.warning, None);
        let f: Vec<_> = fills(r.fills.unwrap()).map(Result::unwrap).collect();
        assert_eq!(f.len(), 2);
        assert_eq!(f[1], RawFill { price: b"100000", qty: b"0.04", trade_id: b"t2" });
    }

    #[test]
    fn parses_a_timed_out_ack() {
        let body = br#"{"uid":"u","status":"new","remaining_amount":"0.1","average":"0","total":"0","response_type":"ACK","warning":"extended response timed out"}"#;
        let r = parse_order_response(body).unwrap();
        assert_eq!(r.warning, Some(&b"extended response timed out"[..]));
        assert_eq!(r.fills, None);
        assert!(parse_order_response(br#"{"code":1}"#).is_err());
    }

    #[test]
    fn parses_an_error_body() {
        assert_eq!(
            parse_error(br#"{"code":4001,"message":"insufficient balance"}"#),
            (Some(4001), Some(&b"insufficient balance"[..]))
        );
    }

    fn frame(json: &str) -> RawBookFrame<'_> {
        scan_book_frame(json.as_bytes()).unwrap().unwrap()
    }

    #[test]
    fn book_follows_snapshot_and_diffs() {
        let mut book = Book::new(2, 1, 8);
        let snap = r#"{"e":"orderbook","E":1,"s":"btc_tl","r":{"t":"snapshot","sq":10,"b":[["100.5","1.0"],["101","2"]],"a":[["102","0.5"],["103.25","1"]]}}"#;
        assert_eq!(book.apply(&frame(snap)), Ok(BookUpdate::Snapshot));
        assert_eq!(book.bids.best(), Some(Level { price: 10100, qty: 20 }));
        assert_eq!(book.asks.best(), Some(Level { price: 10200, qty: 5 }));

        let diff = r#"{"e":"orderbook","E":2,"s":"btc_tl","r":{"t":"diff","sq":11,"b":[["101","0"],["101.5","3"]],"a":[["101.75","1"]]}}"#;
        assert_eq!(book.apply(&frame(diff)), Ok(BookUpdate::Diff));
        let bids: Vec<_> = book.bids.levels().iter().map(|l| l.price).collect();
        assert_eq!(bids, [10150, 10050]);
        assert_eq!(book.asks.best().unwrap().price, 10175);

        // Stale and same-sequence heartbeat change nothing.
        assert_eq!(book.apply(&frame(diff)), Ok(BookUpdate::Unchanged));
        let hb = r#"{"e":"orderbook","E":3,"s":"btc_tl","r":{"t":"heartbeat","sq":11}}"#;
        assert_eq!(book.apply(&frame(hb)), Ok(BookUpdate::Unchanged));
    }

    #[test]
    fn gaps_invalidate_until_the_next_snapshot() {
        let mut book = Book::new(0, 0, 8);
        let snap = r#"{"e":"orderbook","E":1,"s":"x","r":{"t":"snapshot","sq":1,"b":[["5","1"]],"a":[["6","1"]]}}"#;
        book.apply(&frame(snap)).unwrap();
        let gap = r#"{"e":"orderbook","E":1,"s":"x","r":{"t":"diff","sq":3,"b":[["5","2"]]}}"#;
        assert_eq!(book.apply(&frame(gap)), Err(BookError::Gap { last: 1, got: 3 }));
        assert!(!book.is_synced());
        let next = r#"{"e":"orderbook","E":1,"s":"x","r":{"t":"diff","sq":4,"b":[["5","9"]]}}"#;
        assert_eq!(book.apply(&frame(next)), Ok(BookUpdate::Unchanged));
        book.apply(&frame(snap)).unwrap();
        assert!(book.is_synced());

        let ahead = r#"{"e":"orderbook","E":1,"s":"x","r":{"t":"heartbeat","sq":2}}"#;
        assert_eq!(book.apply(&frame(ahead)), Err(BookError::Gap { last: 1, got: 2 }));
    }

    #[test]
    fn full_side_drops_the_worst_levels() {
        let mut book = Book::new(0, 0, 2);
        let snap = r#"{"e":"orderbook","E":1,"s":"x","r":{"t":"snapshot","sq":1,"b":[["5","1"],["4","1"],["3","1"]],"a":[]}}"#;
        book.apply(&frame(snap)).unwrap();
        assert!(book.truncated);
        let prices: Vec<_> = book.bids.levels().iter().map(|l| l.price).collect();
        assert_eq!(prices, [5, 4]);
        let better = r#"{"e":"orderbook","E":1,"s":"x","r":{"t":"diff","sq":2,"b":[["6","1"]]}}"#;
        book.apply(&frame(better)).unwrap();
        let prices: Vec<_> = book.bids.levels().iter().map(|l| l.price).collect();
        assert_eq!(prices, [6, 5]);
        assert_eq!(book.bids.levels().len(), book.bids.levels.capacity());
    }

    #[test]
    fn other_frames_are_not_book_frames() {
        assert_eq!(scan_book_frame(br#"{"e":"matches","s":"x","r":{}}"#), Ok(None));
        assert_eq!(scan_book_frame(br#"{"id":1,"result":"ok"}"#), Ok(None));
        assert_eq!(scan_book_frame(br#"{"e":"orderbook","s":"x","r":{"t":"weird","sq":1}}"#), Err(BookError::Malformed));
    }
}
