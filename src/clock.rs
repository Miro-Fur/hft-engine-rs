//! Timestamps from the CPU's time-stamp counter (`quanta`), a few ns to read, anchored once to
//! the wall clock so they can be stored next to exchange times.

use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct Clock {
    inner: quanta::Clock,
    anchor_raw: u64,
    anchor_unix_ns: i64,
}

impl Default for Clock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock {
    /// Calibrates the counter (quanta does this once per process) and anchors it to UTC now.
    pub fn new() -> Self {
        let inner = quanta::Clock::new();
        let anchor_raw = inner.raw();
        let anchor_unix_ns = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos() as i64);
        Self { inner, anchor_raw, anchor_unix_ns }
    }

    /// A raw counter reading: compare two with [`Clock::nanos_between`].
    #[inline]
    pub fn raw(&self) -> u64 {
        self.inner.raw()
    }

    /// Nanoseconds from `start` to `end`; 0 if `end` is earlier.
    #[inline]
    pub fn nanos_between(&self, start: u64, end: u64) -> u64 {
        if end <= start { 0 } else { self.inner.delta_as_nanos(start, end) }
    }

    /// A raw reading as nanoseconds since the Unix epoch.
    #[inline]
    pub fn unix_ns(&self, raw: u64) -> i64 {
        if raw >= self.anchor_raw {
            self.anchor_unix_ns + self.inner.delta_as_nanos(self.anchor_raw, raw) as i64
        } else {
            self.anchor_unix_ns - self.inner.delta_as_nanos(raw, self.anchor_raw) as i64
        }
    }

    /// Milliseconds since the Unix epoch, now: request timestamps.
    #[inline]
    pub fn unix_ms(&self) -> u64 {
        (self.unix_ns(self.raw()) / 1_000_000) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_the_wall_clock() {
        let clock = Clock::new();
        let a = clock.raw();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let b = clock.raw();
        let ns = clock.nanos_between(a, b);
        assert!((15_000_000..500_000_000).contains(&ns), "{ns}");
        assert_eq!(clock.nanos_between(b, a), 0);
        let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;
        assert!((clock.unix_ms() as i64 - wall).abs() < 50);
        assert!(clock.unix_ns(b) > clock.unix_ns(a));
    }
}
