# hft-engine

The latency-critical path of the Paribu × Binance latency arbitrage, kept free of async runtimes,
allocation and decimal libraries. A library: the hot thread that uses it, and its bridge to the
barter engine, live in `paribu-bot` (see the plan in `paribu-bot/docs/hot-path.md`, to be written
with the integration).

| Module | What |
|---|---|
| `fixed` | `i64` fixed-point decimals: exact parse/format, floor/ceil arithmetic through `i128` |
| `json` | borrowing JSON scanner (spans, no allocation) |
| `ws`, `http1` | WebSocket client framing; HTTP/1.1 keep-alive responses (Content-Length and chunked) |
| `venue::binance_futures` | `bookTicker` parser, `order.place` on a `session.logon` connection, WS-API responses |
| `venue::paribu` | signed `POST /v2/order` (IOC, `response_type: FULL`), fills, the sequenced v2 `orderbook` book |
| `net` | non-blocking plain/TLS connections for a busy-poll loop (rustls unbuffered API); blocking setup helpers |
| `channel`, `clock`, `symbols` | SPSC ring and latest-value hand-offs, TSC clock, symbol → slot table |

## Commands

```bash
cargo test
cargo clippy --all-targets
cargo bench --bench codecs                                  # per-stage cost
cargo run --release --example ttt_rig -- 20000 100 [core]   # tick-to-trade against fake venues on loopback
```

## Measured (2026-11-11, dev box: WSL2, 24 cores, unpinned, release build)

Per stage (`cargo bench`): `bookTicker` scan + parse 128 ns · Paribu book diff 206 ns · Paribu order
encode + HMAC 306 ns · FULL response parse 191 ns · hedge `order.place` + frame 23 ns.

Rig (`ttt_rig 20000 100`, synthetic ticks every 100 µs, an IOC every 10th, fake venues busy-polling):

| ns | p50 | p90 | p99 |
|---|---|---|---|
| tick → order written (in process) | 7,600 | 8,600 | 10,700–15,100 |
| of which tick → order encoded | 1,200 | 1,500 | 2,000 |
| of which TLS send (encrypt + `write()`) | 6,400 | 7,100 | 8,800–12,300 |
| response read → hedge written | 5,800 | 6,300 | 10,900 |

- Allocations on the hot loop: 0 per tick; 2 per order, both inside rustls (one per encrypted
  record, one when the response is decrypted). Moving encryption to the kernel (kTLS) removes
  the first.
- The send is dominated by the loopback `write()`, which runs the receiver's TCP stack inside the
  syscall; on WSL2 that is a VM. Re-measure on the production host, pinned to an isolated core.
- The old engine path (barter → ExecutionManager → reqwest) is not yet measured on this rig: that
  needs a base-URL override in barter-execution's Paribu client.
