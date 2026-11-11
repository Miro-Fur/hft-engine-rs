//! A zero-allocation JSON scanner for the small, flat-ish messages exchanges send.
//!
//! Values are borrowed spans of the input: a string is the raw bytes between its quotes (escape
//! sequences are skipped over correctly but not decoded, which is enough for exchange identifiers,
//! numbers-as-strings and enum tags), a number is its raw text, and an object or array is its
//! whole span including the brackets, to be scanned again with [`fields`] or [`elements`].
//! Malformed input yields `Err(Error)`, never a panic.

/// The input is not the JSON this scanner expected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error {
    /// Byte offset where scanning failed.
    pub at: usize,
}

/// A borrowed JSON value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value<'a> {
    /// Raw bytes between the quotes; escapes not decoded.
    Str(&'a [u8]),
    /// Raw number text.
    Num(&'a [u8]),
    Bool(bool),
    Null,
    /// The whole object, `{` to `}`.
    Object(&'a [u8]),
    /// The whole array, `[` to `]`.
    Array(&'a [u8]),
}

impl<'a> Value<'a> {
    /// A string's bytes, or a number's text: exchanges send numbers either way.
    #[inline]
    pub fn text(self) -> Option<&'a [u8]> {
        match self {
            Value::Str(s) | Value::Num(s) => Some(s),
            _ => None,
        }
    }

    #[inline]
    pub fn object(self) -> Option<&'a [u8]> {
        match self {
            Value::Object(o) => Some(o),
            _ => None,
        }
    }

    #[inline]
    pub fn array(self) -> Option<&'a [u8]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }
}

#[inline]
fn skip_ws(buf: &[u8], mut pos: usize) -> usize {
    while pos < buf.len() && matches!(buf[pos], b' ' | b'\n' | b'\r' | b'\t') {
        pos += 1;
    }
    pos
}

/// `pos` is just past an opening quote; returns the index of the closing quote.
#[inline]
fn string_end(buf: &[u8], mut pos: usize) -> Result<usize, Error> {
    while pos < buf.len() {
        match buf[pos] {
            b'"' => return Ok(pos),
            b'\\' => pos += 2,
            _ => pos += 1,
        }
    }
    Err(Error { at: pos.min(buf.len()) })
}

/// `pos` is at `{` or `[`; returns the index just past the matching bracket.
fn container_end(buf: &[u8], start: usize) -> Result<usize, Error> {
    let mut depth = 0usize;
    let mut pos = start;
    while pos < buf.len() {
        match buf[pos] {
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                depth -= 1;
                if depth == 0 {
                    return Ok(pos + 1);
                }
            }
            b'"' => pos = string_end(buf, pos + 1)?,
            _ => {}
        }
        pos += 1;
    }
    Err(Error { at: buf.len() })
}

/// Reads the value starting at or after `pos`; returns it and the index just past it.
fn value_at(buf: &[u8], pos: usize) -> Result<(Value<'_>, usize), Error> {
    let pos = skip_ws(buf, pos);
    let err = Error { at: pos };
    match *buf.get(pos).ok_or(err)? {
        b'"' => {
            let end = string_end(buf, pos + 1)?;
            Ok((Value::Str(&buf[pos + 1..end]), end + 1))
        }
        b'{' => {
            let end = container_end(buf, pos)?;
            Ok((Value::Object(&buf[pos..end]), end))
        }
        b'[' => {
            let end = container_end(buf, pos)?;
            Ok((Value::Array(&buf[pos..end]), end))
        }
        b't' if buf[pos..].starts_with(b"true") => Ok((Value::Bool(true), pos + 4)),
        b'f' if buf[pos..].starts_with(b"false") => Ok((Value::Bool(false), pos + 5)),
        b'n' if buf[pos..].starts_with(b"null") => Ok((Value::Null, pos + 4)),
        b'-' | b'0'..=b'9' => {
            let mut end = pos + 1;
            while end < buf.len() && matches!(buf[end], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-') {
                end += 1;
            }
            Ok((Value::Num(&buf[pos..end]), end))
        }
        _ => Err(err),
    }
}

/// Parses a whole document's top-level value.
pub fn parse(buf: &[u8]) -> Result<Value<'_>, Error> {
    let (value, end) = value_at(buf, 0)?;
    let end = skip_ws(buf, end);
    if end == buf.len() { Ok(value) } else { Err(Error { at: end }) }
}

/// Iterator over an object's `(key, value)` pairs, in input order.
#[derive(Debug, Clone)]
pub struct Fields<'a> {
    buf: &'a [u8],
    pos: usize,
    first: bool,
    done: bool,
}

/// The fields of an object span (`{...}`, as given by [`Value::Object`]).
pub fn fields(object: &[u8]) -> Fields<'_> {
    let pos = skip_ws(object, 0);
    let ok = object.get(pos) == Some(&b'{');
    Fields { buf: object, pos: pos + 1, first: true, done: !ok }
}

impl<'a> Iterator for Fields<'a> {
    type Item = Result<(&'a [u8], Value<'a>), Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let buf = self.buf;
        let mut pos = skip_ws(buf, self.pos);
        if buf.get(pos) == Some(&b'}') {
            self.done = true;
            return None;
        }
        if !self.first {
            if buf.get(pos) != Some(&b',') {
                self.done = true;
                return Some(Err(Error { at: pos }));
            }
            pos = skip_ws(buf, pos + 1);
        }
        self.first = false;
        let result = (|| {
            if buf.get(pos) != Some(&b'"') {
                return Err(Error { at: pos });
            }
            let key_end = string_end(buf, pos + 1)?;
            let key = &buf[pos + 1..key_end];
            let colon = skip_ws(buf, key_end + 1);
            if buf.get(colon) != Some(&b':') {
                return Err(Error { at: colon });
            }
            let (value, end) = value_at(buf, colon + 1)?;
            Ok((key, value, end))
        })();
        match result {
            Ok((key, value, end)) => {
                self.pos = end;
                Some(Ok((key, value)))
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

/// Iterator over an array's elements.
#[derive(Debug, Clone)]
pub struct Elements<'a> {
    buf: &'a [u8],
    pos: usize,
    first: bool,
    done: bool,
}

/// The elements of an array span (`[...]`, as given by [`Value::Array`]).
pub fn elements(array: &[u8]) -> Elements<'_> {
    let pos = skip_ws(array, 0);
    let ok = array.get(pos) == Some(&b'[');
    Elements { buf: array, pos: pos + 1, first: true, done: !ok }
}

impl<'a> Iterator for Elements<'a> {
    type Item = Result<Value<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let buf = self.buf;
        let mut pos = skip_ws(buf, self.pos);
        if buf.get(pos) == Some(&b']') {
            self.done = true;
            return None;
        }
        if !self.first {
            if buf.get(pos) != Some(&b',') {
                self.done = true;
                return Some(Err(Error { at: pos }));
            }
            pos += 1;
        }
        self.first = false;
        match value_at(buf, pos) {
            Ok((value, end)) => {
                self.pos = end;
                Some(Ok(value))
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

/// The value of `key` in an object span, scanning its fields in order. `Ok(None)` if absent.
pub fn field<'a>(object: &'a [u8], key: &[u8]) -> Result<Option<Value<'a>>, Error> {
    for item in fields(object) {
        let (k, v) = item?;
        if k == key {
            return Ok(Some(v));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_a_nested_document() {
        let doc = br#" {"e":"bookTicker","u":400900217,"neg":-1.5e3,"ok":true,"no":null,
            "esc":"a\"b","arr":[1,"x",{"k":[2]}],"obj":{"in":"}"}} "#;
        let Value::Object(obj) = parse(doc).unwrap() else { panic!() };
        let got: Vec<_> = fields(obj).map(Result::unwrap).collect();
        assert_eq!(got[0], (&b"e"[..], Value::Str(b"bookTicker")));
        assert_eq!(got[1], (&b"u"[..], Value::Num(b"400900217")));
        assert_eq!(got[2], (&b"neg"[..], Value::Num(b"-1.5e3")));
        assert_eq!(got[3], (&b"ok"[..], Value::Bool(true)));
        assert_eq!(got[4], (&b"no"[..], Value::Null));
        assert_eq!(got[5], (&b"esc"[..], Value::Str(br#"a\"b"#)));
        let arr = got[6].1.array().unwrap();
        let elems: Vec<_> = elements(arr).map(Result::unwrap).collect();
        assert_eq!(elems.len(), 3);
        assert_eq!(elems[1], Value::Str(b"x"));
        assert_eq!(field(got[7].1.object().unwrap(), b"in").unwrap(), Some(Value::Str(b"}")));
        assert_eq!(got.len(), 8);
    }

    #[test]
    fn empty_containers() {
        assert_eq!(fields(b"{}").count(), 0);
        assert_eq!(elements(b"[ ]").count(), 0);
    }

    #[test]
    fn malformed_input_is_an_error_not_a_panic() {
        for bad in [&br#"{"a":1"#[..], br#"{"a" 1}"#, br#"{"a":1 "b":2}"#, br#"{"a":"#, br#"{"a":"unterminated}"#, b"{a:1}"] {
            let res: Result<Vec<_>, _> = fields(bad).collect();
            assert!(res.is_err(), "{:?}", std::str::from_utf8(bad));
        }
        assert!(parse(b"[1,2").is_err());
        assert!(parse(b"1 2").is_err());
        assert!(parse(b"").is_err());
    }

    #[test]
    fn missing_field_is_none() {
        assert_eq!(field(br#"{"a":1}"#, b"b").unwrap(), None);
    }
}
