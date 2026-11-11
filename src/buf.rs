//! [`Cursor`]: appends bytes, numbers and fixed-point decimals to a fixed buffer without
//! allocating. A write that does not fit marks the cursor as overflowed instead of panicking;
//! check [`Cursor::finish`] once at the end.

use crate::fixed;

#[derive(Debug)]
pub struct Cursor<'a> {
    buf: &'a mut [u8],
    pos: usize,
    overflow: bool,
}

impl<'a> Cursor<'a> {
    #[inline]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0, overflow: false }
    }

    /// Bytes written so far.
    #[inline]
    pub fn pos(&self) -> usize {
        self.pos
    }

    /// The bytes written so far.
    #[inline]
    pub fn written(&self) -> &[u8] {
        &self.buf[..self.pos]
    }

    #[inline]
    pub fn put(&mut self, bytes: &[u8]) -> &mut Self {
        match self.buf.get_mut(self.pos..self.pos + bytes.len()) {
            Some(dst) if !self.overflow => {
                dst.copy_from_slice(bytes);
                self.pos += bytes.len();
            }
            _ => self.overflow = true,
        }
        self
    }

    #[inline]
    pub fn put_u64(&mut self, n: u64) -> &mut Self {
        if !self.overflow {
            match fixed::write_u64(&mut self.buf[self.pos..], n) {
                Some(len) => self.pos += len,
                None => self.overflow = true,
            }
        }
        self
    }

    /// `value` in units of `10^-scale`, as its shortest decimal.
    #[inline]
    pub fn put_fixed(&mut self, value: i64, scale: u8) -> &mut Self {
        if !self.overflow {
            match fixed::write(&mut self.buf[self.pos..], value, scale) {
                Some(len) => self.pos += len,
                None => self.overflow = true,
            }
        }
        self
    }

    /// Reserves `len` bytes to be filled in later (e.g. a signature computed over what follows);
    /// returns their offset.
    #[inline]
    pub fn reserve(&mut self, len: usize) -> usize {
        let at = self.pos;
        if self.overflow || self.pos + len > self.buf.len() {
            self.overflow = true;
        } else {
            self.pos += len;
        }
        at
    }

    /// The buffer, for filling reserved bytes.
    #[inline]
    pub fn buf_mut(&mut self) -> &mut [u8] {
        self.buf
    }

    /// The length written, or `None` if anything overflowed.
    #[inline]
    pub fn finish(&self) -> Option<usize> {
        (!self.overflow).then_some(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_mixed_content() {
        let mut buf = [0u8; 64];
        let mut c = Cursor::new(&mut buf);
        c.put(b"price=").put_fixed(12_345, 3).put(b"&ts=").put_u64(17);
        let n = c.finish().unwrap();
        assert_eq!(&buf[..n], b"price=12.345&ts=17");
    }

    #[test]
    fn overflow_is_sticky_and_reported() {
        let mut buf = [0u8; 8];
        let mut c = Cursor::new(&mut buf);
        c.put(b"123456").put(b"789").put(b"0");
        assert_eq!(c.finish(), None);
        assert_eq!(c.pos(), 6);
    }

    #[test]
    fn reserve_then_fill() {
        let mut buf = [0u8; 16];
        let mut c = Cursor::new(&mut buf);
        c.put(b"a=");
        let at = c.reserve(3);
        c.put(b";");
        c.buf_mut()[at..at + 3].copy_from_slice(b"xyz");
        let n = c.finish().unwrap();
        assert_eq!(&buf[..n], b"a=xyz;");
    }
}
