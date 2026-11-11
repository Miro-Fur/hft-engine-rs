//! Tick-to-trade rig: the hot path against fake venues on loopback.
//!
//! - A fake Binance feed (plain WebSocket, as through the proxy) streams `bookTicker` frames.
//! - A fake Paribu (TLS, HTTP/1.1 keep-alive) answers every order with a FULL fill.
//! - A fake Binance WebSocket API receives the hedges.
//!
//! The client is a busy-polling loop built from this crate: parse the tick, decide (here: every
//! `FIRE_EVERY`th tick, at a price derived from it), encode + sign the IOC, send; parse the
//! response, encode the hedge, send.
//!
//! Reported, in ns:
//! - `tick→order (in process)`: the read that brought the tick → the order's `write()` returned;
//! - `response→hedge (in process)`: the read that completed the response → the hedge written;
//! - `tick→order (wire, loopback)`: the feed's write → the fake Paribu holding the whole request,
//!   which adds two loopback crossings and the server's TLS work;
//! - heap allocations on the client's hot loop per order (rustls allocates one buffer per
//!   encrypted record; everything else should be zero).
//!
//! Synthetic ticks, not a replay of captured data. Run in release, ideally with the client pinned:
//! `cargo run --release --example ttt_rig -- [ticks] [tick_interval_us] [client_core]`

use hft_engine::{
    Side,
    clock::Clock,
    fixed, http1, net,
    venue::{binance_futures as bf, paribu},
    ws,
};
use rustls::{RootCertStore, pki_types::PrivateKeyDer};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

// ── Allocation counter ─────────────────────────────────────────────────────────

struct Counting;
static ALLOCS: AtomicU64 = AtomicU64::new(0);
static COUNT_ON: AtomicBool = AtomicBool::new(false);

thread_local! {
    /// Only the client thread's allocations count, not the fake venues'.
    static IS_CLIENT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn count_alloc() {
    if COUNT_ON.load(Ordering::Relaxed) && IS_CLIENT.with(|c| c.get()) {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
    }
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count_alloc();
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count_alloc();
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

// ── Settings ───────────────────────────────────────────────────────────────────

const FIRE_EVERY: u64 = 10;
const SYMBOL: &[u8] = b"1000PEPEUSDT";
const PRICE_SCALE: u8 = 7;
const QTY_SCALE: u8 = 0;

type Stamps = Arc<Mutex<Vec<(u64, u64)>>>;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let ticks: u64 = args.get(1).and_then(|a| a.parse().ok()).unwrap_or(20_000);
    let interval = Duration::from_micros(args.get(2).and_then(|a| a.parse().ok()).unwrap_or(100));
    let client_core: Option<usize> = args.get(3).and_then(|a| a.parse().ok());
    let clock = Clock::new();

    // ── Fake venues ──
    let feed_sent: Stamps = Arc::default();
    let order_seen: Stamps = Arc::default();
    let hedge_seen: Stamps = Arc::default();

    let feed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let feed_port = feed_listener.local_addr().unwrap().port();
    let feed = {
        let (clock, sent) = (clock.clone(), feed_sent.clone());
        thread::spawn(move || run_feed(feed_listener, ticks, interval, clock, sent))
    };

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
    let server_config = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap(),
    );
    let paribu_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let paribu_port = paribu_listener.local_addr().unwrap().port();
    let paribu_server = {
        let (clock, seen) = (clock.clone(), order_seen.clone());
        thread::spawn(move || run_paribu(paribu_listener, server_config, clock, seen))
    };

    let api_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let api_port = api_listener.local_addr().unwrap().port();
    let api_server = {
        let (clock, seen) = (clock.clone(), hedge_seen.clone());
        thread::spawn(move || run_ws_api(api_listener, clock, seen))
    };

    // ── Client connections (the helper's job in production) ──
    let opts = net::SocketOptions::default();
    let sizes = net::BufferSizes::default();
    let mut feed_conn = net::Conn::plain(net::connect_tcp("127.0.0.1", feed_port, opts).unwrap(), sizes);
    net::ws_upgrade(&mut feed_conn, "localhost", "/ws/1000pepeusdt@bookTicker", &[], Duration::from_secs(5)).unwrap();

    let mut roots = RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let tls = net::tls_config_with_roots(roots, &[b"http/1.1"]);
    let mut paribu_conn =
        net::Conn::tls(net::connect_tcp("127.0.0.1", paribu_port, opts).unwrap(), tls, "localhost", sizes).unwrap();
    paribu_conn.handshake(Duration::from_secs(5)).unwrap();

    let mut api_conn = net::Conn::plain(net::connect_tcp("127.0.0.1", api_port, opts).unwrap(), sizes);
    net::ws_upgrade(&mut api_conn, "localhost", "/ws-fapi/v1", &[], Duration::from_secs(5)).unwrap();
    let mask = net::random_mask();

    if let Some(core) = client_core {
        let pinned = core_affinity::set_for_current(core_affinity::CoreId { id: core });
        println!("client pinned to core {core}: {pinned}");
    }

    // ── Hot loop ──
    let encoder = paribu::OrderEncoder::new("localhost", "rig-api-key", b"rig-api-secret");
    let mut order_buf = [0u8; 1024];
    let mut hedge_payload = [0u8; 512];
    let mut hedge_frame = [0u8; 600];
    let mut cid = [0u8; 24];
    let mut scratch = Vec::with_capacity(16 << 10);
    let mut in_flight: Option<u64> = None;
    let mut tick_to_order = Vec::with_capacity((ticks / FIRE_EVERY) as usize + 1);
    let mut resp_to_hedge = Vec::with_capacity((ticks / FIRE_EVERY) as usize + 1);
    let mut tick_to_encoded = Vec::with_capacity((ticks / FIRE_EVERY) as usize + 1);
    let mut send_only = Vec::with_capacity((ticks / FIRE_EVERY) as usize + 1);
    let mut allocs_in_send = 0u64;
    let mut allocs_in_ticks = 0u64;
    let mut allocs_in_resp_read = 0u64;
    let mut orders = 0u64;
    let mut hedges = 0u64;
    let mut ticks_seen = 0u64;
    let mut hedge_id = 0u64;
    let deadline = Instant::now() + interval * ticks as u32 + Duration::from_secs(10);

    IS_CLIENT.with(|c| c.set(true));
    ALLOCS.store(0, Ordering::Relaxed);
    COUNT_ON.store(true, Ordering::Relaxed);
    while ticks_seen < ticks && Instant::now() < deadline {
        // Feed.
        if feed_conn.poll_read().unwrap() > 0 {
            let t_read = clock.raw();
            let mut used = 0;
            while let Some(frame) = ws::decode(&feed_conn.rx()[used..], 1 << 16).unwrap() {
                used += frame.len;
                if frame.opcode != ws::Opcode::Text {
                    continue;
                }
                let a0 = ALLOCS.load(Ordering::Relaxed);
                let raw = bf::scan_book_ticker(frame.payload).unwrap();
                let tick = raw.parse(PRICE_SCALE, QTY_SCALE).unwrap();
                ticks_seen += 1;
                if !tick.update_id.is_multiple_of(FIRE_EVERY) || in_flight.is_some() {
                    allocs_in_ticks += ALLOCS.load(Ordering::Relaxed) - a0;
                    continue;
                }
                // Stand-in decision: buy at the perp bid, rescaled to the Paribu market's 8 decimals.
                let limit = fixed::rescale_floor(tick.bid, PRICE_SCALE, 8).unwrap();
                let cid_len = write_cid(&mut cid, b't', tick.update_id);
                let order = paribu::LimitOrder {
                    market: b"pepe_tl",
                    side: Side::Buy,
                    price: limit,
                    price_scale: 8,
                    amount: 153_569,
                    amount_scale: 0,
                    time_in_force: paribu::TimeInForce::Ioc,
                    response_type: paribu::ResponseType::Full,
                    client_order_id: &cid[..cid_len],
                };
                let n = encoder.encode(&mut order_buf, &order, tick.transaction_ms).unwrap();
                let t_encoded = clock.raw();
                let a1 = ALLOCS.load(Ordering::Relaxed);
                paribu_conn.send(&order_buf[..n]).unwrap();
                let t_written = clock.raw();
                allocs_in_send += ALLOCS.load(Ordering::Relaxed) - a1;
                tick_to_order.push(clock.nanos_between(t_read, t_written));
                tick_to_encoded.push(clock.nanos_between(t_read, t_encoded));
                send_only.push(clock.nanos_between(t_encoded, t_written));
                in_flight = Some(tick.update_id);
                orders += 1;
            }
            feed_conn.consume(used);
        }

        // Order responses.
        let a_resp = ALLOCS.load(Ordering::Relaxed);
        let got = paribu_conn.poll_read().unwrap();
        allocs_in_resp_read += ALLOCS.load(Ordering::Relaxed) - a_resp;
        if got > 0 {
            let t_read = clock.raw();
            let rx_len = paribu_conn.rx().len();
            let mut used = 0;
            while used < rx_len {
                let Some(resp) = http1::parse_response(&paribu_conn.rx()[used..], &mut scratch).unwrap() else { break };
                used += resp.len;
                let r = paribu::parse_order_response(resp.body).unwrap();
                let mut filled = 0i64;
                for f in paribu::fills(r.fills.unwrap_or(b"[]")) {
                    filled += fixed::parse(f.unwrap().qty, QTY_SCALE).unwrap();
                }
                let id = in_flight.take().unwrap_or(0);
                if filled > 0 {
                    hedge_id += 1;
                    let cid_len = write_cid(&mut cid, b'h', id);
                    let order = bf::OrderPlace {
                        id: hedge_id,
                        symbol: SYMBOL,
                        side: Side::Sell,
                        quantity: filled / 1000,
                        qty_scale: 0,
                        price_match: bf::PriceMatch::Opponent,
                        client_order_id: &cid[..cid_len],
                        timestamp_ms: 1_762_440_000_000,
                    };
                    let p = bf::encode_order_place(&mut hedge_payload, &order).unwrap();
                    let f = ws::encode(&mut hedge_frame, ws::Opcode::Text, &hedge_payload[..p], mask).unwrap();
                    api_conn.send(&hedge_frame[..f]).unwrap();
                    resp_to_hedge.push(clock.nanos_between(t_read, clock.raw()));
                    hedges += 1;
                }
            }
            paribu_conn.consume(used);
        }
        api_conn.flush().unwrap();
    }
    COUNT_ON.store(false, Ordering::Relaxed);
    let allocs = ALLOCS.load(Ordering::Relaxed);

    drop(feed_conn);
    drop(paribu_conn);
    drop(api_conn);
    feed.join().unwrap();
    paribu_server.join().unwrap();
    api_server.join().unwrap();

    // Wire-to-wire: feed write of tick u → Paribu holding order "t<u>".
    let sent = feed_sent.lock().unwrap();
    let seen = order_seen.lock().unwrap();
    let wire: Vec<u64> = seen
        .iter()
        .filter_map(|(u, t_seen)| {
            sent.binary_search_by_key(u, |(id, _)| *id).ok().map(|i| clock.nanos_between(sent[i].1, *t_seen))
        })
        .collect();

    println!(
        "ticks {ticks_seen}, orders {orders}, hedges {hedges} (hedges seen by the fake API: {})",
        hedge_seen.lock().unwrap().len()
    );
    println!("heap allocations on the client loop: {allocs} ({:.2} per order)", allocs as f64 / orders.max(1) as f64);
    println!("{:<34} {:>8} {:>8} {:>8} {:>8} {:>9}", "ns", "p50", "p90", "p99", "p99.9", "max");
    println!(
        "allocations: {allocs_in_ticks} in non-firing ticks, {allocs_in_send} in order sends, {allocs_in_resp_read} in response reads"
    );
    report("tick→order (in process)", tick_to_order);
    report("  of which tick→encoded", tick_to_encoded);
    report("  of which TLS send", send_only);
    report("response→hedge (in process)", resp_to_hedge);
    report("tick→order (wire, loopback)", wire);
}

fn write_cid(out: &mut [u8; 24], prefix: u8, id: u64) -> usize {
    out[0] = prefix;
    1 + fixed::write_u64(&mut out[1..], id).unwrap()
}

fn report(name: &str, mut samples: Vec<u64>) {
    if samples.is_empty() {
        println!("{name:<34} no samples");
        return;
    }
    samples.sort_unstable();
    let pct = |p: f64| samples[((samples.len() as f64 - 1.0) * p).round() as usize];
    println!("{name:<34} {:>8} {:>8} {:>8} {:>8} {:>9}", pct(0.5), pct(0.9), pct(0.99), pct(0.999), samples[samples.len() - 1]);
}

// ── Fake venues ────────────────────────────────────────────────────────────────

fn accept_ws(listener: &TcpListener) -> TcpStream {
    let (mut s, _) = listener.accept().unwrap();
    s.set_nodelay(true).unwrap();
    let mut req = Vec::new();
    let mut byte = [0u8; 1];
    while !req.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut byte).unwrap();
        req.push(byte[0]);
    }
    let text = String::from_utf8(req).unwrap();
    let key = text.lines().find_map(|l| l.strip_prefix("Sec-WebSocket-Key: ")).unwrap().trim().to_string();
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        ws::expected_accept(&key)
    );
    s.write_all(resp.as_bytes()).unwrap();
    s.set_nonblocking(true).unwrap();
    s
}

/// A read that spins on `WouldBlock`: the fake venues busy-poll like the client, so the rig does
/// not time the kernel waking a sleeping server thread.
fn spin_read(r: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match r.read(buf) {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::hint::spin_loop(),
            other => return other,
        }
    }
}

fn spin_write_all(w: &mut impl Write, mut data: &[u8]) -> std::io::Result<()> {
    while !data.is_empty() {
        match w.write(data) {
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::hint::spin_loop(),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn run_feed(listener: TcpListener, ticks: u64, interval: Duration, clock: Clock, sent: Stamps) {
    let mut s = accept_ws(&listener);
    let mut stamps = Vec::with_capacity(ticks as usize);
    let mut next = Instant::now() + Duration::from_millis(50);
    for u in 1..=ticks {
        let bid = 98_450 + (u % 7) as i64;
        let payload = format!(
            r#"{{"e":"bookTicker","u":{u},"s":"1000PEPEUSDT","b":"0.00{bid}","B":"1523112","a":"0.00{}","A":"874320","T":1762440000123,"E":1762440000125}}"#,
            bid + 1
        );
        let mut frame = vec![0x81, 126];
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload.as_bytes());
        while Instant::now() < next {
            std::hint::spin_loop();
        }
        next += interval;
        if spin_write_all(&mut s, &frame).is_err() {
            break;
        }
        stamps.push((u, clock.raw()));
    }
    *sent.lock().unwrap() = stamps;
    // Keep the socket open until the client is done reading.
    let mut sink = [0u8; 64];
    let _ = spin_read(&mut s, &mut sink);
}

fn run_paribu(listener: TcpListener, config: Arc<rustls::ServerConfig>, clock: Clock, seen: Stamps) {
    let (s, _) = listener.accept().unwrap();
    s.set_nodelay(true).unwrap();
    s.set_nonblocking(true).unwrap();
    let conn = rustls::ServerConnection::new(config).unwrap();
    let mut tls = rustls::StreamOwned::new(conn, s);
    let mut buf = vec![0u8; 1 << 16];
    let mut len = 0;
    let mut stamps = Vec::new();
    loop {
        let n = match spin_read(&mut tls, &mut buf[len..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        len += n;
        loop {
            let mut headers = [httparse::EMPTY_HEADER; 16];
            let mut req = httparse::Request::new(&mut headers);
            let Ok(httparse::Status::Complete(head)) = req.parse(&buf[..len]) else { break };
            let body_len: usize = req
                .headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("content-length"))
                .and_then(|h| std::str::from_utf8(h.value).ok()?.parse().ok())
                .unwrap_or(0);
            if len < head + body_len {
                break;
            }
            let t = clock.raw();
            let body = &buf[head..head + body_len];
            let cid = hft_engine::json::field(body, b"newClientOrderId").unwrap().and_then(|v| v.text()).unwrap();
            let u = fixed::parse_u64(&cid[1..]).unwrap();
            stamps.push((u, t));
            let resp_body = format!(
                r#"{{"uid":"u{u}","status":"filled","remaining_amount":"0","average":"0.00984500","total":"1511.88","response_type":"FULL","fills":[{{"price":"0.00984500","qty":"153569","trade_id":"{u}"}}]}}"#
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{resp_body}",
                resp_body.len()
            );
            if spin_write_all(&mut tls, resp.as_bytes()).and_then(|_| tls.flush()).is_err() {
                *seen.lock().unwrap() = stamps;
                return;
            }
            buf.copy_within(head + body_len..len, 0);
            len -= head + body_len;
        }
    }
    *seen.lock().unwrap() = stamps;
}

fn run_ws_api(listener: TcpListener, clock: Clock, seen: Stamps) {
    let mut s = accept_ws(&listener);
    let mut buf = vec![0u8; 1 << 16];
    let mut len = 0;
    let mut stamps = Vec::new();
    loop {
        let n = match spin_read(&mut s, &mut buf[len..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        len += n;
        // Masked client frames.
        loop {
            if len < 2 {
                break;
            }
            let short = (buf[1] & 0x7f) as usize;
            let (plen, header) = match short {
                126 => (u16::from_be_bytes([buf[2], buf[3]]) as usize, 8),
                127 => break,
                n => (n, 6),
            };
            if len < header + plen {
                break;
            }
            let t = clock.raw();
            let mask = [buf[header - 4], buf[header - 3], buf[header - 2], buf[header - 1]];
            let mut payload = buf[header..header + plen].to_vec();
            ws::apply_mask(&mut payload, mask);
            stamps.push((stamps.len() as u64, t));
            buf.copy_within(header + plen..len, 0);
            len -= header + plen;
        }
    }
    *seen.lock().unwrap() = stamps;
}
