//! Binance USDⓈ-M futures: the `@bookTicker` market stream and the WebSocket API's `order.place`.
//!
//! The hedge connection authenticates once with `session.logon` (Ed25519 keys only), after which
//! `order.place` carries no `apiKey` or `signature`. The logon itself is signed off the hot path,
//! by the caller (see [`logon_signing_payload`] and [`encode_logon`]).

use crate::{
    Side,
    buf::Cursor,
    fixed,
    json::{self, Value},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TickerError {
    /// Valid JSON but not a `bookTicker` event (e.g. a subscription reply).
    NotBookTicker,
    /// Not the JSON a `bookTicker` event has.
    Malformed,
    /// A price or quantity needs more decimals than the configured scale.
    Precision,
}

impl From<json::Error> for TickerError {
    fn from(_: json::Error) -> Self {
        TickerError::Malformed
    }
}

/// A `bookTicker` event with its numbers still as text, so the caller can pick the scales by
/// symbol before parsing them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawBookTicker<'a> {
    pub symbol: &'a [u8],
    /// `u`: order book update id, increasing per symbol. Duplicate lanes deduplicate on it.
    pub update_id: u64,
    pub bid: &'a [u8],
    pub bid_qty: &'a [u8],
    pub ask: &'a [u8],
    pub ask_qty: &'a [u8],
    /// `T`: transaction time, ms.
    pub transaction_ms: u64,
    /// `E`: event time, ms.
    pub event_ms: u64,
}

/// A `bookTicker` in fixed point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BookTicker {
    pub update_id: u64,
    pub bid: i64,
    pub bid_qty: i64,
    pub ask: i64,
    pub ask_qty: i64,
    pub transaction_ms: u64,
    pub event_ms: u64,
}

impl RawBookTicker<'_> {
    #[inline]
    pub fn parse(&self, price_scale: u8, qty_scale: u8) -> Result<BookTicker, TickerError> {
        let p = |b| fixed::parse(b, price_scale).ok_or(TickerError::Precision);
        let q = |b| fixed::parse(b, qty_scale).ok_or(TickerError::Precision);
        Ok(BookTicker {
            update_id: self.update_id,
            bid: p(self.bid)?,
            bid_qty: q(self.bid_qty)?,
            ask: p(self.ask)?,
            ask_qty: q(self.ask_qty)?,
            transaction_ms: self.transaction_ms,
            event_ms: self.event_ms,
        })
    }
}

/// Scans a `bookTicker` frame payload: a raw stream event, or one wrapped in a combined stream's
/// `{"stream":...,"data":{...}}`.
#[inline]
pub fn scan_book_ticker(payload: &[u8]) -> Result<RawBookTicker<'_>, TickerError> {
    let mut event = payload;
    // A combined stream puts the event under "data".
    if payload.starts_with(b"{\"stream\"") {
        event = json::field(payload, b"data")?.and_then(Value::object).ok_or(TickerError::Malformed)?;
    }

    let mut kind = None;
    let (mut symbol, mut bid, mut bid_qty, mut ask, mut ask_qty) = (None, None, None, None, None);
    let (mut update_id, mut transaction_ms, mut event_ms) = (None, None, None);
    for item in json::fields(event) {
        let (key, value) = item?;
        let [k] = key else { continue };
        match k {
            b'e' => kind = value.text(),
            b's' => symbol = value.text(),
            b'b' => bid = value.text(),
            b'B' => bid_qty = value.text(),
            b'a' => ask = value.text(),
            b'A' => ask_qty = value.text(),
            b'u' => update_id = value.text().and_then(fixed::parse_u64),
            b'T' => transaction_ms = value.text().and_then(fixed::parse_u64),
            b'E' => event_ms = value.text().and_then(fixed::parse_u64),
            _ => {}
        }
    }
    if kind != Some(b"bookTicker") {
        return Err(TickerError::NotBookTicker);
    }
    Ok(RawBookTicker {
        symbol: symbol.ok_or(TickerError::Malformed)?,
        update_id: update_id.ok_or(TickerError::Malformed)?,
        bid: bid.ok_or(TickerError::Malformed)?,
        bid_qty: bid_qty.ok_or(TickerError::Malformed)?,
        ask: ask.ok_or(TickerError::Malformed)?,
        ask_qty: ask_qty.ok_or(TickerError::Malformed)?,
        transaction_ms: transaction_ms.ok_or(TickerError::Malformed)?,
        // Absent from some event variants; the transaction time stands in.
        event_ms: event_ms.or(transaction_ms).ok_or(TickerError::Malformed)?,
    })
}

/// An `order.place` hedge: a limit priced by the exchange (`priceMatch`), never with a price.
#[derive(Debug, Clone, Copy)]
pub struct OrderPlace<'a> {
    /// Request id, echoed in the response.
    pub id: u64,
    pub symbol: &'a [u8],
    pub side: Side,
    /// Contracts, in units of `10^-qty_scale`.
    pub quantity: i64,
    pub qty_scale: u8,
    pub price_match: PriceMatch,
    pub client_order_id: &'a [u8],
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PriceMatch {
    /// The opposite touch on arrival: a taker.
    Opponent,
    /// The same-side touch on arrival: a maker.
    Queue,
}

/// Writes the `order.place` request text (the WebSocket frame payload) to `out`. `None` if `out`
/// is too small.
#[inline]
pub fn encode_order_place(out: &mut [u8], order: &OrderPlace<'_>) -> Option<usize> {
    let mut c = Cursor::new(out);
    c.put(b"{\"id\":")
        .put_u64(order.id)
        .put(b",\"method\":\"order.place\",\"params\":{\"newClientOrderId\":\"")
        .put(order.client_order_id)
        .put(b"\",\"priceMatch\":\"")
        .put(match order.price_match {
            PriceMatch::Opponent => b"OPPONENT",
            PriceMatch::Queue => b"QUEUE",
        })
        .put(b"\",\"quantity\":\"")
        .put_fixed(order.quantity, order.qty_scale)
        .put(b"\",\"side\":\"")
        .put(match order.side {
            Side::Buy => &b"BUY"[..],
            Side::Sell => &b"SELL"[..],
        })
        .put(b"\",\"symbol\":\"")
        .put(order.symbol)
        .put(b"\",\"timeInForce\":\"GTC\",\"timestamp\":")
        .put_u64(order.timestamp_ms)
        .put(b",\"type\":\"LIMIT\"}}");
    c.finish()
}

/// A WebSocket API response, borrowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiResponse<'a> {
    /// The request id; `None` if it was not numeric.
    pub id: Option<u64>,
    pub status: u16,
    /// `error.code`, when `status` is not 200.
    pub error_code: Option<i64>,
    /// The `result` object, when present.
    pub result: Option<&'a [u8]>,
}

pub fn parse_api_response(payload: &[u8]) -> Result<ApiResponse<'_>, json::Error> {
    let (mut id, mut status, mut error_code, mut result) = (None, None, None, None);
    for item in json::fields(payload) {
        let (key, value) = item?;
        match key {
            b"id" => id = value.text().and_then(fixed::parse_u64),
            b"status" => status = value.text().and_then(fixed::parse_u64).and_then(|s| u16::try_from(s).ok()),
            b"result" => result = value.object(),
            b"error" => {
                if let Some(err) = value.object() {
                    error_code =
                        json::field(err, b"code")?.and_then(Value::text).and_then(|t| std::str::from_utf8(t).ok()?.parse().ok());
                }
            }
            _ => {}
        }
    }
    Ok(ApiResponse { id, status: status.ok_or(json::Error { at: 0 })?, error_code, result })
}

/// The text the Ed25519 key signs for `session.logon`: its parameters sorted by name.
pub fn logon_signing_payload(api_key: &str, timestamp_ms: u64) -> String {
    format!("apiKey={api_key}&timestamp={timestamp_ms}")
}

/// The `session.logon` request, with `signature` the base64 Ed25519 signature of
/// [`logon_signing_payload`].
pub fn encode_logon(id: u64, api_key: &str, timestamp_ms: u64, signature: &str) -> String {
    format!(
        "{{\"id\":{id},\"method\":\"session.logon\",\"params\":{{\"apiKey\":\"{api_key}\",\
         \"signature\":\"{signature}\",\"timestamp\":{timestamp_ms}}}}}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const RAW: &[u8] = br#"{"e":"bookTicker","u":400900217,"E":1568014460893,"T":1568014460891,"s":"BNBUSDT","b":"25.35190000","B":"31.21000000","a":"25.36520000","A":"40.66000000"}"#;

    #[test]
    fn scans_a_raw_event() {
        let raw = scan_book_ticker(RAW).unwrap();
        assert_eq!(raw.symbol, b"BNBUSDT");
        assert_eq!(raw.update_id, 400_900_217);
        assert_eq!(raw.transaction_ms, 1_568_014_460_891);
        assert_eq!(raw.event_ms, 1_568_014_460_893);
        let t = raw.parse(4, 2).unwrap();
        assert_eq!((t.bid, t.bid_qty, t.ask, t.ask_qty), (253_519, 3121, 253_652, 4066));
    }

    #[test]
    fn scans_a_combined_stream_event() {
        let mut combined = br#"{"stream":"bnbusdt@bookTicker","data":"#.to_vec();
        combined.extend_from_slice(RAW);
        combined.push(b'}');
        assert_eq!(scan_book_ticker(&combined).unwrap(), scan_book_ticker(RAW).unwrap());
    }

    #[test]
    fn refuses_what_is_not_a_book_ticker() {
        assert_eq!(scan_book_ticker(br#"{"result":null,"id":1}"#), Err(TickerError::NotBookTicker));
        assert_eq!(scan_book_ticker(br#"{"e":"bookTicker","u":1}"#), Err(TickerError::Malformed));
        assert_eq!(scan_book_ticker(br#"{"e":"bookTi"#), Err(TickerError::Malformed));
        assert_eq!(scan_book_ticker(RAW).unwrap().parse(2, 2), Err(TickerError::Precision));
    }

    #[test]
    fn encodes_order_place() {
        let mut out = [0u8; 512];
        let order = OrderPlace {
            id: 42,
            symbol: b"1000PEPEUSDT",
            side: Side::Sell,
            quantity: 15_357,
            qty_scale: 0,
            price_match: PriceMatch::Opponent,
            client_order_id: b"h-7",
            timestamp_ms: 1_762_000_000_000,
        };
        let n = encode_order_place(&mut out, &order).unwrap();
        let text = std::str::from_utf8(&out[..n]).unwrap();
        assert_eq!(
            text,
            r#"{"id":42,"method":"order.place","params":{"newClientOrderId":"h-7","priceMatch":"OPPONENT","quantity":"15357","side":"SELL","symbol":"1000PEPEUSDT","timeInForce":"GTC","timestamp":1762000000000,"type":"LIMIT"}}"#
        );
        // It is valid JSON.
        assert!(json::parse(&out[..n]).is_ok());
        assert!(encode_order_place(&mut [0u8; 40], &order).is_none());
    }

    #[test]
    fn parses_api_responses() {
        let ok = br#"{"id":42,"status":200,"result":{"orderId":325078477,"status":"NEW"},"rateLimits":[]}"#;
        let r = parse_api_response(ok).unwrap();
        assert_eq!((r.id, r.status, r.error_code), (Some(42), 200, None));
        assert_eq!(json::field(r.result.unwrap(), b"status").unwrap(), Some(Value::Str(b"NEW")));

        let err = br#"{"id":"43","status":400,"error":{"code":-2010,"msg":"insufficient"}}"#;
        let r = parse_api_response(err).unwrap();
        assert_eq!((r.id, r.status, r.error_code, r.result), (Some(43), 400, Some(-2010), None));
    }

    #[test]
    fn logon_request() {
        assert_eq!(logon_signing_payload("K", 5), "apiKey=K&timestamp=5");
        let req = encode_logon(1, "K", 5, "c2ln");
        assert_eq!(req, r#"{"id":1,"method":"session.logon","params":{"apiKey":"K","signature":"c2ln","timestamp":5}}"#);
        assert!(json::parse(req.as_bytes()).is_ok());
    }
}
