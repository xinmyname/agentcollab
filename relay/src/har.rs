//! Masks HAR files, which keep names and values in separate fields and so need a structural pass.
//!
//! This has its own JSON reader because a general one rejects the lone surrogate escapes that real
//! captures of binary bodies contain, and costs several times more memory per element.

use crate::redact::{MASK, is_sensitive_name, mask_text, strip_invisible};
use std::{borrow::Cow, collections::HashMap};

/// Far deeper than any real HAR file. Bounds the recursion below, which runs on a thread with a 2 MB stack.
const MAX_DEPTH: usize = 500;

const SENSITIVE_HEADERS: [&str; 10] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-functions-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
];

enum Value<'a> {
    /// A number, `true`, `false` or `null`, kept as written.
    Literal(&'a str),
    String(Cow<'a, str>),
    Array(Vec<Value<'a>>),
    Object(Vec<(Cow<'a, str>, Value<'a>)>),
}

/// Returns the masked document, or `None` if it is not valid JSON or is nested too deep.
pub fn redact(text: &str) -> Option<String> {
    let mut reader = Reader { text, at: 0 };
    let value = reader.value(0)?;
    reader.space();
    if reader.at != text.len() {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    write(value, "", &mut out);
    Some(out)
}

struct Reader<'a> {
    text: &'a str,
    at: usize,
}

impl<'a> Reader<'a> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn take(&mut self, byte: u8) -> Option<()> {
        (self.peek()? == byte).then(|| self.at += 1)
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn value(&mut self, depth: usize) -> Option<Value<'a>> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.space();
        match self.peek()? {
            b'"' => self.string().map(Value::String),
            b'[' => {
                let mut items = Vec::new();
                self.list(b']', |r| {
                    items.push(r.value(depth + 1)?);
                    Some(())
                })?;
                Some(Value::Array(items))
            }
            b'{' => {
                let mut entries = Vec::new();
                self.list(b'}', |r| {
                    r.space();
                    let key = r.string()?;
                    r.space();
                    r.take(b':')?;
                    entries.push((key, r.value(depth + 1)?));
                    Some(())
                })?;
                Some(Value::Object(entries))
            }
            _ => self.literal(),
        }
    }

    /// Reads the comma-separated items of an array or object, including its brackets.
    fn list(&mut self, close: u8, mut item: impl FnMut(&mut Self) -> Option<()>) -> Option<()> {
        self.at += 1;
        self.space();
        if self.take(close).is_some() {
            return Some(());
        }
        loop {
            item(self)?;
            self.space();
            if self.take(close).is_some() {
                return Some(());
            }
            self.take(b',')?;
        }
    }

    fn literal(&mut self) -> Option<Value<'a>> {
        let rest = &self.text[self.at..];
        let end = rest.find(|c: char| !c.is_ascii_alphanumeric() && !"+-.".contains(c)).unwrap_or(rest.len());
        let literal = &rest[..end];
        if !matches!(literal, "true" | "false" | "null") && !is_number(literal) {
            return None;
        }
        self.at += end;
        Some(Value::Literal(literal))
    }

    fn string(&mut self) -> Option<Cow<'a, str>> {
        self.take(b'"')?;
        let mut out: Option<String> = None;
        let mut start = self.at;
        loop {
            match self.peek()? {
                b'"' => {
                    let rest = &self.text[start..self.at];
                    self.at += 1;
                    return Some(match out {
                        None => Cow::Borrowed(rest),
                        Some(text) => Cow::Owned(text + rest),
                    });
                }
                b'\\' => {
                    let out = out.get_or_insert_default();
                    out.push_str(&self.text[start..self.at]);
                    self.at += 1;
                    self.escape(out)?;
                    start = self.at;
                }
                0..0x20 => return None,
                _ => self.at += 1,
            }
        }
    }

    fn escape(&mut self, out: &mut String) -> Option<()> {
        let byte = self.peek()?;
        self.at += 1;
        out.push(match byte {
            b'"' | b'\\' | b'/' => byte as char,
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let unit = self.unit()?;
                if (0xd800..0xdc00).contains(&unit) && self.text[self.at..].starts_with("\\u") {
                    let back = self.at;
                    self.at += 2;
                    let low = self.unit()?;
                    if let Some(Ok(c)) = char::decode_utf16([unit, low]).next() {
                        out.push(c);
                        return Some(());
                    }
                    self.at = back;
                }
                // Half of a tag character, which must not be left where it could split a secret.
                if unit == 0xdb40 {
                    return Some(());
                }
                char::from_u32(unit.into()).unwrap_or(char::REPLACEMENT_CHARACTER)
            }
            _ => return None,
        });
        Some(())
    }

    fn unit(&mut self) -> Option<u16> {
        let digits = self.text.get(self.at..self.at + 4)?;
        self.at += 4;
        digits.bytes().all(|b| b.is_ascii_hexdigit()).then(|| u16::from_str_radix(digits, 16).ok())?
    }
}

fn is_number(text: &str) -> bool {
    let digits = |s: &str| s.len() - s.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    let mut rest = text.strip_prefix('-').unwrap_or(text);
    let whole = digits(rest);
    if whole == 0 || (whole > 1 && rest.starts_with('0')) {
        return false;
    }
    rest = &rest[whole..];
    if let Some(fraction) = rest.strip_prefix('.') {
        let n = digits(fraction);
        if n == 0 {
            return false;
        }
        rest = &fraction[n..];
    }
    if let Some(exponent) = rest.strip_prefix(['e', 'E']) {
        let exponent = exponent.strip_prefix(['+', '-']).unwrap_or(exponent);
        return !exponent.is_empty() && digits(exponent) == exponent.len();
    }
    rest.is_empty()
}

/// Writes without indentation: on deeply nested input it would multiply the size many times over.
fn write(value: Value, parent_key: &str, out: &mut String) {
    match value {
        Value::Literal(text) => out.push_str(text),
        Value::String(text) => write_string(&mask_text(&text), out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(item, parent_key, out);
            }
            out.push(']');
        }
        Value::Object(entries) => {
            let entries = clean_keys(entries);
            let get = |key: &str| entries.iter().find(|(k, _)| k == key).map(|(_, v)| v);
            let hide = match (get("name"), get("value")) {
                (Some(Value::String(name)), Some(_)) => {
                    let name = strip_invisible(name);
                    parent_key == "cookies" || SENSITIVE_HEADERS.iter().any(|h| name.eq_ignore_ascii_case(h)) || is_sensitive_name(&name)
                }
                _ => false,
            };
            out.push('{');
            for (i, (key, value)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(&key, out);
                out.push(':');
                if hide && key == "value" {
                    write_string(MASK, out);
                } else {
                    write(value, &key, out);
                }
            }
            out.push('}');
        }
    }
}

/// Removes invisible characters from the property names, so that they cannot be disguised from the
/// checks in `write`. Of properties that then share a name the last one counts, as in any JSON reader.
fn clean_keys<'a>(entries: Vec<(Cow<'a, str>, Value<'a>)>) -> Vec<(String, Value<'a>)> {
    let mut out: Vec<(String, Value)> = Vec::with_capacity(entries.len());
    let mut seen: HashMap<String, usize> = HashMap::new();
    let indexed = entries.len() > 16;
    for (key, value) in entries {
        let key = strip_invisible(&key);
        let found = if indexed { seen.get(&key).copied() } else { out.iter().position(|(k, _)| *k == key) };
        if let Some(i) = found {
            out[i].1 = value;
            continue;
        }
        if indexed {
            seen.insert(key.clone(), out.len());
        }
        out.push((key, value));
    }
    out
}

fn write_string(text: &str, out: &mut String) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0'..='\x1f' => out.push_str(&format!("\\u{:04x}", c as u32)),
            _ => out.push(c),
        }
    }
    out.push('"');
}
