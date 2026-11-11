//! Per-stage costs of the hot path: parse a tick, apply a book diff, encode and sign an order,
//! frame it, parse the response, encode the hedge.

use criterion::{Criterion, black_box, criterion_group, criterion_main};
use hft_engine::{
    Side, fixed, http1,
    venue::{binance_futures as bf, paribu},
    ws,
};

const TICKER: &[u8] = br#"{"e":"bookTicker","u":8742318841234,"s":"1000PEPEUSDT","b":"0.0098450","B":"1523112","a":"0.0098460","A":"874320","T":1762440000123,"E":1762440000125}"#;

const FULL_BODY: &str = r#"{"uid":"019e5186-e497-725a-9aab-971b4f0560f0","status":"filled","remaining_amount":"0","average":"0.00041700","total":"64.0384","response_type":"FULL","fills":[{"price":"0.00041700","qty":"153569","trade_id":"9f3e"}]}"#;

fn full_response() -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{FULL_BODY}", FULL_BODY.len())
        .into_bytes()
}

fn ticker(c: &mut Criterion) {
    c.bench_function("bookTicker scan + parse", |b| {
        b.iter(|| {
            let raw = bf::scan_book_ticker(black_box(TICKER)).unwrap();
            raw.parse(7, 0).unwrap()
        })
    });
}

fn book(c: &mut Criterion) {
    let mut book = paribu::Book::new(8, 0, 512);
    let mut snap = String::from(r#"{"e":"orderbook","E":1,"s":"pepe_tl","r":{"t":"snapshot","sq":1,"b":["#);
    for i in 0..200 {
        snap.push_str(&format!(r#"["0.000{}","{}"]{}"#, 41700 - i, 1000 + i, if i < 199 { "," } else { "" }));
    }
    snap.push_str(r#"],"a":["#);
    for i in 0..200 {
        snap.push_str(&format!(r#"["0.000{}","{}"]{}"#, 41701 + i, 1000 + i, if i < 199 { "," } else { "" }));
    }
    snap.push_str("]}}");
    book.apply(&paribu::scan_book_frame(snap.as_bytes()).unwrap().unwrap()).unwrap();

    // Consecutive diffs that alternately add and remove a level on each side, so the book keeps
    // its size. Generated up front: nothing is allocated while timing. When they run out, the
    // snapshot is applied again (once per 4096 iterations).
    const N: u64 = 4096;
    let diffs: Vec<String> = (0..N)
        .map(|i| {
            let qty = if i % 2 == 0 { "5000" } else { "0" };
            format!(
                r#"{{"e":"orderbook","E":2,"s":"pepe_tl","r":{{"t":"diff","sq":{},"b":[["0.00041650","{qty}"]],"a":[["0.00041750","{qty}"]]}}}}"#,
                2 + i
            )
        })
        .collect();
    let snap_frame = snap.clone();
    let mut i = 0usize;
    c.bench_function("paribu book diff scan + apply", |b| {
        b.iter(|| {
            if i == diffs.len() {
                book.apply(&paribu::scan_book_frame(snap_frame.as_bytes()).unwrap().unwrap()).unwrap();
                i = 0;
            }
            let frame = paribu::scan_book_frame(black_box(diffs[i].as_bytes())).unwrap().unwrap();
            book.apply(&frame).unwrap();
            i += 1;
        })
    });
}

fn order(c: &mut Criterion) {
    let enc = paribu::OrderEncoder::new("api.paribu.com", "bench-api-key", b"bench-api-secret");
    let order = paribu::LimitOrder {
        market: b"pepe_tl",
        side: Side::Buy,
        price: 41_700,
        price_scale: 8,
        amount: 153_569,
        amount_scale: 0,
        time_in_force: paribu::TimeInForce::Ioc,
        response_type: paribu::ResponseType::Full,
        client_order_id: b"h-000000000123",
    };
    let mut out = [0u8; 1024];
    c.bench_function("paribu order encode + HMAC sign", |b| {
        b.iter(|| enc.encode(black_box(&mut out), black_box(&order), black_box(1_762_440_000_125)).unwrap())
    });

    let full = full_response();
    let mut scratch = Vec::with_capacity(4096);
    c.bench_function("paribu FULL response parse + fills", |b| {
        b.iter(|| {
            let resp = http1::parse_response(black_box(&full), &mut scratch).unwrap().unwrap();
            let r = paribu::parse_order_response(resp.body).unwrap();
            let mut qty = 0i64;
            for f in paribu::fills(r.fills.unwrap()) {
                qty += fixed::parse(f.unwrap().qty, 0).unwrap();
            }
            qty
        })
    });
}

fn hedge(c: &mut Criterion) {
    let mut payload = [0u8; 512];
    let mut frame = [0u8; 600];
    c.bench_function("binance order.place encode + ws frame", |b| {
        b.iter(|| {
            let order = bf::OrderPlace {
                id: 77,
                symbol: b"1000PEPEUSDT",
                side: Side::Sell,
                quantity: black_box(153),
                qty_scale: 0,
                price_match: bf::PriceMatch::Opponent,
                client_order_id: b"h-000000000124",
                timestamp_ms: 1_762_440_000_125,
            };
            let n = bf::encode_order_place(&mut payload, &order).unwrap();
            ws::encode(&mut frame, ws::Opcode::Text, &payload[..n], [0x12, 0x34, 0x56, 0x78]).unwrap()
        })
    });
}

criterion_group!(benches, ticker, book, order, hedge);
criterion_main!(benches);
