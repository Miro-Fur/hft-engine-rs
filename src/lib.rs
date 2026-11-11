//! The latency-critical path of a cross-exchange arbitrage, kept free of async runtimes,
//! allocation and decimal libraries: fixed-point prices ([`fixed`]), a borrowing JSON scanner
//! ([`json`]), WebSocket and HTTP/1 framing ([`ws`], [`http1`]), venue codecs ([`venue`]),
//! lock-free hand-offs ([`channel`]) and a time-stamp-counter clock ([`clock`]).
//!
//! Nothing here depends on barter: converting to and from its types is the caller's job, off the
//! hot path.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations, unused, rust_2024_compatibility, clippy::all)]

pub mod buf;
pub mod channel;
pub mod clock;
pub mod fixed;
pub mod http1;
pub mod json;
pub mod net;
pub mod symbols;
pub mod venue;
pub mod ws;

/// Order side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Side {
    Buy,
    Sell,
}
