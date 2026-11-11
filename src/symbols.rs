//! Maps an exchange symbol (`b"PEPEUSDT"`, `b"pepe_tl"`) to a dense slot index fixed at setup.

/// Symbols in setup order; a symbol's slot is its position. Lookup compares lengths first, then
/// bytes, which for the few dozen markets a bot trades beats hashing.
#[derive(Debug, Clone, Default)]
pub struct SymbolTable {
    entries: Vec<(Box<[u8]>, u16)>,
}

impl SymbolTable {
    /// `None` if a symbol repeats or there are more than `u16::MAX` of them.
    pub fn new<I, S>(symbols: I) -> Option<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        let mut entries: Vec<(Box<[u8]>, u16)> = Vec::new();
        for (i, s) in symbols.into_iter().enumerate() {
            let s = s.as_ref();
            if entries.iter().any(|(e, _)| &**e == s) {
                return None;
            }
            entries.push((s.into(), u16::try_from(i).ok()?));
        }
        Some(Self { entries })
    }

    #[inline]
    pub fn slot(&self, symbol: &[u8]) -> Option<u16> {
        self.entries.iter().find(|(s, _)| s.len() == symbol.len() && **s == *symbol).map(|(_, i)| *i)
    }

    #[inline]
    pub fn symbol(&self, slot: u16) -> Option<&[u8]> {
        self.entries.get(slot as usize).map(|(s, _)| &**s)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_follow_setup_order() {
        let t = SymbolTable::new(["PEPEUSDT", "HOTUSDT", "1000PEPEUSDT"]).unwrap();
        assert_eq!(t.slot(b"HOTUSDT"), Some(1));
        assert_eq!(t.slot(b"1000PEPEUSDT"), Some(2));
        assert_eq!(t.slot(b"PEPE"), None);
        assert_eq!(t.symbol(0), Some(&b"PEPEUSDT"[..]));
        assert_eq!(t.len(), 3);
    }

    #[test]
    fn duplicates_are_refused() {
        assert!(SymbolTable::new(["A", "B", "A"]).is_none());
    }
}
