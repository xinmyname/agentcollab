//! Best-effort removal of credentials before anything is stored. This is a safety net: the guest
//! instructions already tell the agent not to send secrets.
//!
//! Input is untrusted and can be megabytes long, so every rule must run in linear time. The regex engine
//! cannot backtrack, but a rule that scans far ahead and then restarts would still be quadratic. A rule
//! may scan far ahead only if it then consumes what it scanned. Otherwise the scan must be bounded.

use crate::har;
use percent_encoding::percent_decode_str;
use regex::Regex;
use std::sync::LazyLock;

pub const MASK: &str = "[REDACTED]";

/// Matches at the end of a longer name too, such as GITHUB_TOKEN or userPassword.
const KEY: &str = "(?i-u:password|passwd|pwd|passphrase|secret|(?:api|access|account|private|admin|secret)[_-]?key|token)";

/// White space including the byte-order mark and no-break spaces, which `\s` does not cover in the same way.
fn is_space(c: char) -> bool {
    matches!(c, '\t'..='\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}')
}
const SPACE: &str = r"\t-\r \x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}";

/// Characters that a reader cannot see but a language model can, which would let one side hide text from
/// the other side's human: tags, zero-width characters and bidirectional controls. U+200C, U+200D and
/// variation selectors stay, because ordinary text needs them. The CLI has its own copy of this list.
fn is_invisible(c: char) -> bool {
    matches!(c, '\u{ad}' | '\u{200b}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
}

pub fn strip_invisible(text: &str) -> String {
    text.chars().filter(|c| !is_invisible(*c)).collect()
}

/// The same for the bytes of damaged UTF-8 or another 8-bit encoding. Checking the end of the output
/// after each byte also catches a sequence that only forms once something inside it has been removed.
fn strip_invisible_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for &byte in data {
        out.push(byte);
        let remove = match out[..] {
            [.., 0xc2, 0xad] => 2,                            // U+00AD
            [_, .., 0xef, 0xbb, 0xbf] => 3,                   // U+FEFF, except as a byte-order mark
            [.., 0xe2, 0x80, 0x8b | 0xaa..=0xae] => 3,        // U+200B, U+202A-202E
            [.., 0xe2, 0x81, 0xa0..=0xa4 | 0xa6..=0xa9] => 3, // U+2060-2064, U+2066-2069
            [.., 0xf3, 0xa0, 0x80 | 0x81, 0x80..=0xbf] => 4,  // U+E0000-E007F
            _ => 0,
        };
        out.truncate(out.len() - remove);
    }
    out
}

static RULES: LazyLock<Vec<(Regex, &str)>> = LazyLock::new(|| {
    [
        (r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?s:.)*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)", "[REDACTED]"),
        (r"(^|[^A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*", "${1}[REDACTED]"),
        // AgentCollab join codes
        (r"(?-u:\b)[0-9a-fA-F]{16}-[0-9a-fA-F]{32}(?-u:\b)", "[REDACTED]"),
        // Header lines, as printed by curl -v or copied from dev tools.
        (
            r#"((?:^|[\r\n'"<>*])[ \t]*(?i-u:(?:proxy-)?(?:authorization|cookie|set-cookie|x-api-key|api-key|x-functions-key|x-auth-token))[ \t]*:[ \t]*)[^\r\n'"]+"#,
            "${1}[REDACTED]",
        ),
        (r"(?-u:\b)((?i-u:Bearer|Basic))[ \t]+[A-Za-z0-9_.~+/=-]{16,}", "${1} [REDACTED]"),
        // Well-known token formats.
        (
            r"(?-u:\b(?:gh[pousr]_\w{20,}|github_pat_\w{20,}|xox[abposr]-[\w-]{10,}|(?:sk|rk|pk)[-_][\w-]{16,}|A(?:KIA|SIA)[A-Z0-9]{16}|AIza[\w-]{30,}|glpat-[\w-]{16,}|npm_\w{30,}))",
            "[REDACTED]",
        ),
    ]
    .into_iter()
    .map(|(pattern, replacement)| (Regex::new(pattern).expect("valid pattern"), replacement))
    .collect()
});

/// Copies `text` with some ranges masked. Ranges must be given in order.
struct Masker<'a> {
    text: &'a str,
    out: String,
    done: usize,
}

impl<'a> Masker<'a> {
    fn new(text: &'a str) -> Self {
        Masker { text, out: String::with_capacity(text.len()), done: 0 }
    }
    fn mask(&mut self, from: usize, to: usize) {
        self.out.push_str(&self.text[self.done..from]);
        self.out.push_str(MASK);
        self.done = to;
    }
    fn finish(mut self) -> String {
        self.out.push_str(&self.text[self.done..]);
        self.out
    }
}

/// Where the next character that satisfies `stop` is, or the end of the text.
fn find_from(text: &str, start: usize, stop: impl Fn(char) -> bool) -> usize {
    text[start..].find(stop).map_or(text.len(), |i| start + i)
}

/// Masks the password in `scheme://user:password@host`. The password may itself contain "/" or "@", so it
/// runs to the last "@".
fn redact_url_passwords(text: &str) -> String {
    let ends_value = |c: char| is_space(c) || c == '"' || c == '\'';
    let mut masker = Masker::new(text);
    let mut at = 0;
    while let Some(i) = text[at..].find("://") {
        let scheme_end = at + i;
        at = scheme_end + 3;
        // A scheme has 1 to 31 characters, and starts with a letter.
        let scheme = text.as_bytes()[..scheme_end].iter().rev().take(32).take_while(|b| b.is_ascii_alphanumeric() || b"+.-".contains(b)).count();
        if !(1..=31).contains(&scheme) || !text.as_bytes()[scheme_end - scheme].is_ascii_alphabetic() {
            continue;
        }
        let user_end = find_from(text, at, |c| matches!(c, ':' | '/' | '@') || ends_value(c));
        let Some(rest) = text[user_end..].strip_prefix(':') else { continue };
        if rest.is_empty() || rest.starts_with(ends_value) || rest.starts_with("//") || starts_with_port(rest) {
            continue;
        }
        let start = user_end + 1;
        let end = find_from(text, start, ends_value);
        if let Some(i) = text[start..end].rfind('@').filter(|i| *i > 0) {
            masker.mask(start, start + i);
        }
        at = end;
    }
    masker.finish()
}

/// Recognizes ports, as in http://localhost:3000/@vite/client.
fn starts_with_port(text: &str) -> bool {
    let digits = text.bytes().take(6).take_while(u8::is_ascii_digit).count();
    (1..=5).contains(&digits) && matches!(text.as_bytes().get(digits), None | Some(b'/' | b'?' | b'#'))
}

/// Masks the values of URL parameters that have sensitive names.
fn redact_parameters(text: &str) -> String {
    let mut masker = Masker::new(text);
    let mut at = 0;
    while let Some(i) = text[at..].find(['?', '&', '#', ';']) {
        let name_start = at + i + 1;
        at = name_start;
        // A name has 1 to 100 characters.
        let ends_name = |c: char| matches!(c, '=' | '?' | '&' | '#' | ';' | '"' | '\'') || is_space(c);
        let Some((length, '=')) = text[name_start..].char_indices().take(101).find(|(_, c)| ends_name(*c)) else { continue };
        let value_start = name_start + length + 1;
        let value_end = find_from(text, value_start, |c| matches!(c, '&' | '#' | '"' | '\'') || is_space(c));
        if length == 0 || value_start == value_end {
            continue;
        }
        let name = &text[name_start..name_start + length];
        if is_sensitive_name(&decode(name)) {
            masker.mask(value_start, value_end);
        }
        at = value_end;
    }
    masker.finish()
}

/// Undoes percent-encoding, unless it is malformed.
fn decode(name: &str) -> String {
    let bytes = name.as_bytes();
    let malformed =
        bytes.iter().enumerate().any(|(i, b)| *b == b'%' && !(bytes.len() > i + 2 && bytes[i + 1..i + 3].iter().all(u8::is_ascii_hexdigit)));
    if malformed {
        return name.to_owned();
    }
    percent_decode_str(name).decode_utf8().map_or_else(|_| name.to_owned(), Into::into)
}

/// Whether what precedes the word "token" makes it a parser's complaint rather than a credential.
fn is_unexpected(before: &str) -> bool {
    const PHRASE: &[u8] = b"unexpected ";
    let before = before.as_bytes();
    before.len() >= PHRASE.len() && before[before.len() - PHRASE.len()..].eq_ignore_ascii_case(PHRASE)
}

pub fn is_sensitive_name(name: &str) -> bool {
    static KEY_AT_END: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!(r"{KEY}\]?\z")).expect("valid pattern"));
    if name.eq_ignore_ascii_case("sig") || name.eq_ignore_ascii_case("code") {
        return true;
    }
    KEY_AT_END.find(name).is_some_and(|m| !(is_token(m.as_str()) && is_unexpected(&name[..m.start()])))
}

fn is_token(text: &str) -> bool {
    text.as_bytes().get(..5).is_some_and(|word| word.eq_ignore_ascii_case(b"token"))
}

/// Finds the end of a quoted value, given how many backslashes precede its opening quote.
fn closing_quote(text: &str, start: usize, quote: u8, depth: usize) -> usize {
    let mut backslashes = 0;
    for (i, c) in text.bytes().enumerate().skip(start) {
        match c {
            b'\\' => {
                backslashes += 1;
                continue;
            }
            b'\n' | b'\r' => return i, // Unterminated: stop at the end of the line.
            // Quotes inside the value are escaped once more than the quotes around it.
            _ if c == quote && (backslashes < depth || (backslashes - depth).is_multiple_of(2 * (depth + 1))) => return i - backslashes.min(depth),
            _ => backslashes = 0,
        }
    }
    text.len()
}

/// Masks the value in `password=x`, `password: x`, `"password": "x"` and similar, including JSON that is
/// itself escaped inside a string. Written as a scanner because a value's end depends on its quoting.
fn redact_assignments(text: &str) -> String {
    static ASSIGNMENT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(&format!(r#"{KEY}(?:\\*["'][{SPACE}]*([:=])[{SPACE}]*|[ \t]*([:=])[ \t]*)"#)).expect("valid pattern"));
    let bytes = text.as_bytes();
    let mut masker = Masker::new(text);
    // Where the next separator and digit are. Kept between matches, so that no stretch is scanned twice.
    let mut separator_at = None;
    let mut digit_at = None;
    let mut at = 0;
    while let Some(found) = ASSIGNMENT.captures_at(text, at) {
        let whole = found.get_match();
        let start = whole.end();
        at = start;
        // "==" and "=>" are code, not assignments.
        if matches!(bytes.get(start), Some(b'=' | b'>')) || (is_token(whole.as_str()) && is_unexpected(&text[..whole.start()])) {
            continue;
        }
        let sign = found.get(1).or(found.get(2)).expect("one of them matched").as_str();
        let depth = bytes[start..].iter().take_while(|b| **b == b'\\').count();
        let (from, to) = match bytes.get(start + depth) {
            Some(&quote @ (b'"' | b'\'')) => {
                let from = start + depth + 1;
                (from, closing_quote(text, from, quote, depth))
            }
            _ if sign == "=" => (start, find_from(text, start, |c| matches!(c, '"' | '\'' | '&' | ';' | ',') || is_space(c))),
            _ => {
                let separator = *separator_at.insert(match separator_at {
                    Some(i) if i >= start => i,
                    _ => find_from(text, start, |c| matches!(c, '"' | '\'' | ',' | ';') || is_space(c)),
                });
                let digit = *digit_at.insert(match digit_at {
                    Some(i) if i >= start => i,
                    _ => find_from(text, start, |c| c.is_ascii_digit()),
                });
                // After a colon, require a digit, so that prose such as "password: required" survives.
                let short = text[start..separator].chars().take(6).map(char::len_utf16).sum::<usize>() < 6;
                if short || digit >= separator || matches!(bytes[start], b'{' | b'[' | b'(') {
                    continue;
                }
                (start, separator)
            }
        };
        // An empty value is useful to see.
        if from < to {
            masker.mask(from, to);
            at = to;
        }
    }
    masker.finish()
}

/// Masks secrets, without first removing the invisible characters that could split one.
fn mask(text: &str) -> String {
    let mut text = text.to_owned();
    for (pattern, replacement) in RULES.iter() {
        if let std::borrow::Cow::Owned(changed) = pattern.replace_all(&text, *replacement) {
            text = changed;
        }
    }
    redact_assignments(&redact_parameters(&redact_url_passwords(&text)))
}

pub fn mask_text(text: &str) -> String {
    mask(&strip_invisible(text))
}

/// The file cannot be masked within the memory available, so it must not be stored.
#[derive(Debug, PartialEq)]
pub struct TooComplex;

/// Parsing costs memory per JSON element, not per byte, and an instance has little to spare. A real 5 MB
/// HAR file is mostly long strings, and has well under this many elements even if it is nothing but headers.
const MAX_JSON_TOKENS: usize = 400_000;

fn require_modest_json(text: &str) -> Result<(), TooComplex> {
    let mut tokens = 0;
    let mut in_string = false;
    let mut bytes = text.bytes();
    while let Some(b) = bytes.next() {
        match b {
            b'\\' if in_string => _ = bytes.next(), // Skip what it escapes.
            b'"' => in_string = !in_string,
            b'[' | b'{' | b':' | b',' if !in_string => tokens += 1,
            _ => {}
        }
        if tokens > MAX_JSON_TOKENS {
            return Err(TooComplex);
        }
    }
    Ok(())
}

fn looks_like_har(text: &str) -> bool {
    let after = |text: &'_ str, token: &str| text.trim_start_matches(is_space).strip_prefix(token).map(str::len);
    let rest = |len: usize| &text[text.len() - len..];
    after(text, "{").and_then(|n| after(rest(n), "\"log\"")).and_then(|n| after(rest(n), ":")).is_some()
}

fn redact_document(text: &str) -> Result<String, TooComplex> {
    let bom = if text.starts_with('\u{feff}') { "\u{feff}" } else { "" };
    let body = strip_invisible(text);
    if looks_like_har(&body) {
        require_modest_json(&body)?;
        if let Some(masked) = har::redact(&body) {
            return Ok(bom.to_owned() + &masked);
        }
        // Not valid JSON: fall through to the plain-text rules.
    }
    Ok(bom.to_owned() + &mask(&body))
}

const BINARY_SIGNATURES: [&[u8]; 7] = [b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"RIFF", b"PK\x03\x04", b"\x1f\x8b", b"%PDF"];

#[derive(Clone, Copy, PartialEq)]
enum Format {
    Binary,
    Utf16Le,
    Utf16Be,
    /// UTF-8, or some other 8-bit encoding.
    Bytes,
}

fn detect_format(data: &[u8]) -> Format {
    if BINARY_SIGNATURES.iter().any(|s| data.starts_with(s)) {
        return Format::Binary;
    }
    if data.starts_with(b"\xff\xfe") {
        return Format::Utf16Le;
    }
    if data.starts_with(b"\xfe\xff") {
        return Format::Utf16Be;
    }
    let mut nuls = [0usize; 2]; // at even and odd offsets
    let mut controls = 0usize;
    for (i, &byte) in data.iter().enumerate() {
        if byte == 0 {
            nuls[i & 1] += 1;
        }
        // Backspace to carriage return, and escape, are normal in logs.
        if byte < 8 || (byte > 13 && byte < 32 && byte != 27) {
            controls += 1;
        }
    }
    // Mostly-ASCII text in UTF-16 has a NUL in nearly every other byte.
    let pairs = data.len() as f64 / 2.0;
    let [even, odd] = nuls.map(|n| n as f64 / pairs);
    if odd > 0.4 && even < 0.05 {
        return Format::Utf16Le;
    }
    if even > 0.4 && odd < 0.05 {
        return Format::Utf16Be;
    }
    // Compressed or encrypted data is about 10% control bytes. Text with a few strays is far below this.
    if controls > 1 && controls as f64 > data.len() as f64 * 0.05 {
        return Format::Binary;
    }
    Format::Bytes
}

/// Redacts text attachments in whatever encoding they use. Binary data is returned unchanged.
/// Fails for a HAR file that is unreasonable to parse.
pub fn redact_file(data: Vec<u8>) -> Result<Vec<u8>, TooComplex> {
    match detect_format(&data) {
        Format::Binary => Ok(data),
        Format::Bytes => match String::from_utf8(data) {
            Ok(text) => redact_document(&text).map(String::into_bytes),
            Err(error) => redact_other_encoding(error.as_bytes()),
        },
        format => redact_utf16(&data, format == Format::Utf16Be),
    }
}

/// Treats damaged UTF-8 and other 8-bit encodings as Latin-1, which maps every byte to a character and back.
fn redact_other_encoding(data: &[u8]) -> Result<Vec<u8>, TooComplex> {
    let clean = strip_invisible_bytes(data);
    let text: String = clean.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&clean).iter().map(|b| *b as char).collect();
    // HAR is defined as UTF-8, so there read any bad bytes as U+FFFD instead of preserving them.
    if looks_like_har(&text) {
        return redact_document(&String::from_utf8_lossy(&clean)).map(String::into_bytes);
    }
    let bom = &clean[..clean.len() - text.chars().count()];
    Ok(bom.iter().copied().chain(mask(&text).chars().map(|c| c as u8)).collect())
}

/// UTF-16 may contain lone surrogates, which a string cannot hold. To keep them, they are swapped for the
/// last 2,048 private-use characters while the text is masked. In the unlikely case that the file uses
/// those as well, lone surrogates become U+FFFD instead.
const STAND_INS: u32 = 0x10f800;

fn redact_utf16(data: &[u8], big_endian: bool) -> Result<Vec<u8>, TooComplex> {
    let (pairs, odd_byte) = data.as_chunks::<2>();
    let units = || pairs.iter().map(|p| if big_endian { u16::from_be_bytes(*p) } else { u16::from_le_bytes(*p) });
    let clash = char::decode_utf16(units()).flatten().any(|c| c as u32 >= STAND_INS);
    let text: String = char::decode_utf16(units())
        .filter_map(|c| match c {
            Ok(c) => Some(c),
            // The first half of a tag, removed so that taking out what follows it cannot complete one.
            Err(e) if e.unpaired_surrogate() == 0xdb40 => None,
            Err(_) if clash => Some(char::REPLACEMENT_CHARACTER),
            Err(e) => char::from_u32(STAND_INS + u32::from(e.unpaired_surrogate()) - 0xd800),
        })
        .collect();
    let masked = redact_document(&text)?;
    let mut out = Vec::with_capacity(masked.len() * 2 + 1);
    let mut push = |unit: u16| out.extend(if big_endian { unit.to_be_bytes() } else { unit.to_le_bytes() });
    for c in masked.chars() {
        match (c as u32).checked_sub(STAND_INS) {
            Some(i) if !clash => push(0xd800 + i as u16),
            _ => c.encode_utf16(&mut [0; 2]).iter().for_each(|unit| push(*unit)),
        }
    }
    out.extend(odd_byte);
    Ok(out)
}

#[cfg(test)]
#[path = "redact_tests.rs"]
mod tests;
