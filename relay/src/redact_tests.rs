use super::*;
use std::time::Instant;

const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r";

fn file(input: impl AsRef<[u8]>) -> Vec<u8> {
    redact_file(input.as_ref().to_vec()).unwrap()
}
fn file_text(input: impl AsRef<[u8]>) -> String {
    String::from_utf8(file(input)).unwrap()
}
fn json(text: &str) -> serde_json::Value {
    serde_json::from_str(text).unwrap()
}
fn utf16(text: &str, encode: fn(u16) -> [u8; 2]) -> Vec<u8> {
    text.encode_utf16().flat_map(encode).collect()
}

#[test]
fn redacts_secrets() {
    let jwt = format!("token is {JWT} ok");
    for (name, input, secret) in [
        ("JWT", &*jwt, JWT),
        ("authorization header", "> Authorization: Basic dXNlcjpwYXNz\r\n> Accept: */*", "dXNlcjpwYXNz"),
        ("cookie header", "Cookie: sid=abc123; theme=dark", "abc123"),
        ("quoted curl header", "curl -H 'Cookie: sid=abc123' https://x.test", "abc123"),
        ("bearer in prose", "sent Bearer abcdefghijklmnop1234", "abcdefghijklmnop1234"),
        ("GitHub token", "ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_"),
        ("AWS key", "AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
        ("API key", "sk-ant-api03-abcdefghijklmnop", "abcdefghijklmnop"),
        ("connection string", "AccountName=a;AccountKey=Zm9vYmFy==;Suffix=x", "Zm9vYmFy"),
        ("URL credentials", "postgres://bob:hunter2@db.test/app", "hunter2"),
        ("SAS signature", "https://a.blob.test/c?sv=1&sig=abc%2Fdef&se=2", "abc%2Fdef"),
        ("JSON password", r#"{"password": "correct horse"}"#, "correct horse"),
        ("escaped JSON", r#"{"body":"{\"access_token\":\"abcdef\"}"}"#, "abcdef"),
        ("environment line", "DB_PASSWORD=hunter2", "hunter2"),
        ("YAML password", "password: hunter2x", "hunter2x"),
        ("assignment inside another value", "token:password=hunter", "hunter"),
        ("private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----", "MIIE"),
        ("join response", r#"{"sessionId":"0123456789abcdef","token":"s3cr3t"}"#, "s3cr3t"),
        ("join code", "use 0123456789abcdef-0123456789abcdef0123456789abcdef now", "0123456789abcdef0123456789abcdef"),
        ("admin key", r#"{"adminKey":"s3cr3t"}"#, "s3cr3t"),
        ("prefixed token variable", "GITHUB_TOKEN=s3cr3t", "s3cr3t"),
        ("URL code parameter", "https://app.test/callback?code=s3cr3t&x=1", "s3cr3t"),
        ("URL token parameter", "https://app.test/callback?x=1&token=s3cr3t", "s3cr3t"),
        ("encoded URL parameter name", "https://app.test/?user%5Bpassword%5D=s3cr3t", "s3cr3t"),
        ("URL password containing / and @", "postgres://u:p@ss/w0rd@db.example.com/x", "w0rd"),
        ("quoted YAML value", r#"password: "hunter2x""#, "hunter2x"),
        ("single-quoted value", "api_key: 'secret123'", "secret123"),
        ("lowercase bearer", "bearer abcdefghijklmnopqrstuvwxyz", "abcdefghijklmnopqrstuvwxyz"),
        ("quoted value with spaces", r#"DB_PASSWORD="my secret pass""#, "secret pass"),
        ("value with an escaped quote", r#"{"password": "abc\"def"}"#, "def"),
        ("escaped JSON with a nested quote", r#"{"body":"{\"password\":\"abc\\\"def\"}"}"#, "def"),
    ] {
        let out = mask_text(input);
        assert!(!out.contains(secret) && out.contains(MASK), "{name}: {out}");
    }
}

#[test]
fn leaves_ordinary_diagnostics_alone() {
    for text in [
        "The password: field is empty and the Basic plan is selected",
        "GET /api/orders/12345 500 (Internal Server Error) in 1032ms",
        "TypeError: Cannot read properties of undefined (reading 'token') at app.js:10:5",
        "https://example.test/callback?state=1&page=2",
        "the token expired, so a new token was issued",
        "SyntaxError: Unexpected token '<', \"<!DOCTYPE \"... is not valid JSON",
        "Unexpected token: 'x' at line 12345",
        "at http://localhost:3000/@vite/client:12:3",
        "http://registry.test:4873/@scope/pkg",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        r#"{"password":"","token":null}"#,
        "if (password === stored) return",
        "2026-12-28T10:00:00Z request id 7f3c1a9e-1111-4222-8333-444455556666",
    ] {
        assert_eq!(mask_text(text), text);
    }
}

#[test]
fn redacts_har_headers_cookies_and_parameters_but_keeps_the_rest() {
    let out = file_text(
        r#"{"log":{"entries":[{"request":{"url":"https://x.test/pay",
        "headers":[{"name":"Cookie","value":"sid=s3cr3t"},{"name":"Accept","value":"text/html"}],
        "cookies":[{"name":"sid","value":"s3cr3t"}],"queryString":[{"name":"access_token","value":"s3cr3t"}]},
        "response":{"status":500,"content":{"text":"{\"refresh_token\":\"s3cr3t\",\"error\":\"boom\"}"}}}]}}"#,
    );
    assert!(!out.contains("s3cr3t"), "{out}");
    for kept in ["text/html", "https://x.test/pay", "boom", "500"] {
        assert!(out.contains(kept), "{kept}");
    }
    json(&out);
}

#[test]
fn leaves_binary_files_unchanged() {
    let png = [0x89, 0x50, 0x4e, 0x47, 0, 1, 2, 0xff];
    assert_eq!(file(png), png);
}

#[test]
fn keeps_what_surrounds_a_masked_value() {
    assert_eq!(mask_text("postgres://u:p@ss/w0rd@db.example.com/x"), "postgres://u:[REDACTED]@db.example.com/x");
    assert_eq!(mask_text(r#"{"password": "abc\"def", "status": 500}"#), r#"{"password": "[REDACTED]", "status": 500}"#);
    assert_eq!(mask_text(r#"{"b":"{\"token\":\"a\",\"n\":1}"}"#), r#"{"b":"{\"token\":\"[REDACTED]\",\"n\":1}"}"#);
    assert_eq!(mask_text("DB_PASSWORD=\nDB_HOST=db.test"), "DB_PASSWORD=\nDB_HOST=db.test");
}

#[test]
fn masks_secrets_in_har_urls_and_in_malformed_har_files() {
    let url = "https://app.test/callback?code=s3cr3t&token=s3cr3t&page=2";
    let har = format!(
        r#"{{"log":{{"entries":[{{"request":{{"url":"{url}","headers":[{{"name":"Referer","value":"{url}"}}]}},"response":{{"redirectURL":"{url}","headers":[{{"name":"Location","value":"{url}"}}]}}}}]}}}}"#
    );
    let good = file_text(&har);
    assert!(!good.contains("s3cr3t"), "{good}");
    assert_eq!(good.matches("page=2").count(), 4);
    let cut = file_text(&har[..har.len() - 10]);
    assert!(cut.starts_with(r#"{"log":"#) && !cut.contains("s3cr3t"), "{cut}");
}

#[test]
fn redacts_text_in_other_encodings_without_damaging_it() {
    let before = "caf\u{e9} password=hunter2 end\r\n";
    let after = "caf\u{e9} password=[REDACTED] end\r\n";
    let bom = |text: &str| format!("\u{feff}{text}");
    let latin1 = |text: &str| text.chars().map(|c| c as u8).collect::<Vec<u8>>();
    let plus = |mut data: Vec<u8>, byte: u8| {
        data.push(byte);
        data
    };
    for (name, input, expected) in [
        ("UTF-16LE with BOM", utf16(&bom(before), u16::to_le_bytes), utf16(&bom(after), u16::to_le_bytes)),
        ("UTF-16BE with BOM", utf16(&bom(before), u16::to_be_bytes), utf16(&bom(after), u16::to_be_bytes)),
        ("UTF-16LE without BOM", utf16(before, u16::to_le_bytes), utf16(after, u16::to_le_bytes)),
        ("UTF-16BE without BOM", utf16(before, u16::to_be_bytes), utf16(after, u16::to_be_bytes)),
        ("UTF-16LE with an odd byte", plus(utf16(&bom(before), u16::to_le_bytes), 65), plus(utf16(&bom(after), u16::to_le_bytes), 65)),
        ("UTF-8 with BOM", bom(before).into(), bom(after).into()),
        ("UTF-8 with a stray NUL", format!("a\0b {before}").into(), format!("a\0b {after}").into()),
        ("Latin-1", latin1(before), latin1(after)),
    ] {
        assert_eq!(file(input), expected, "{name}");
    }
}

#[test]
fn keeps_lone_surrogates_in_utf16() {
    for clash in [false, true] {
        let encode = |masked: &str, lone: u16| {
            let mut units: Vec<u16> = format!("\u{feff}some text password={masked} ").encode_utf16().collect();
            units.extend([lone, 0x41]);
            units.extend(if clash { "\u{10f900}" } else { "" }.encode_utf16());
            units.into_iter().flat_map(u16::to_le_bytes).collect::<Vec<u8>>()
        };
        for lone in [0xd800, 0xdbff, 0xdc00, 0xdfff] {
            assert_eq!(file(encode("hunter2", lone)), encode(MASK, if clash { 0xfffd } else { lone }));
        }
    }
}

// Repeating units chosen so that a rule which rescans would take minutes or hours.
#[test]
fn stays_fast_on_megabytes_of_repetition() {
    for unit in [
        "a",
        "-eyJaaaaaaaa",
        "password:",
        "password:1",
        "password: ",
        "token:password=x;",
        "token=&",
        "pwd=1 ",
        "pwd=\"\\",
        "eyJaaaaaaaa.",
        "Bearer ",
        "?a=",
        "token\"\n",
        "\u{200b}",
        "\u{e0041}",
        "password=\"",
        "password=\\\"",
        "a://b:",
        "a://",
        "?a",
        "Cookie",
        "token ",
        "-----BEGIN ",
        "0123456789abcdef-",
        "\"",
        "\\",
        " ",
        "a://b:1/",
        "?",
        "-----BEGIN PRIVATE KEY-----",
        "token\\",
        "unexpected token:",
    ] {
        let input = unit.repeat(3_000_000 / unit.len());
        let started = Instant::now();
        mask_text(&input);
        assert!(started.elapsed().as_millis() < 1500, "{unit:?}: {:?}", started.elapsed());
    }
}

fn filled(head: &str, unit: &str, tail: &str, size: usize) -> String {
    head.to_owned() + &unit.repeat((size - head.len() - tail.len()) / unit.len()) + tail
}

/// Each of these costs far more memory to parse than its size suggests.
#[test]
fn refuses_crafted_har_files_quickly() {
    let nested = |depth: usize| (format!(r#"{{"log":{}"#, "[".repeat(depth)), "0,", format!("0{}}}", "]".repeat(depth)));
    let list = |unit| (r#"{"log":["#.to_owned(), unit, "0]}".to_owned());
    for (head, unit, tail) in [nested(10), nested(200), list("[[[[]]]],"), list(r#"{"a":0},"#)] {
        let large = filled(&head, unit, &tail, 5_000_000);
        let started = Instant::now();
        assert_eq!(redact_file(large.into()), Err(TooComplex));
        assert!(started.elapsed().as_millis() < 500);
        // A smaller file of the same shape does not grow.
        let small = filled(&head, unit, &tail, 400_000);
        assert!(file(&small).len() <= small.len() * 2);
    }
}

#[test]
fn accepts_a_large_har_file_of_nothing_but_headers_and_one_full_of_code() {
    let headers = filled(
        r#"{"log":{"headers":["#,
        r#"{"name":"x-request-identifier","value":"0123456789abcdef01234567"},"#,
        r#"{"name":"Cookie","value":"s3cr3t"}]}}"#,
        5_000_000,
    );
    assert!(!file_text(headers).contains("s3cr3t"));
    let code = filled(r#"{"log":{"text":""#, r#"[{a:1,b:[2,3]},\"x\"],"#, r#""}}"#, 5_000_000);
    assert!(file(code).len() > 4_000_000);
}

#[test]
fn a_har_file_nested_too_deep_to_process_is_still_masked() {
    for depth in [400, 600, 200_000] {
        let out = file_text(format!(r#"{{"log":{}"password=s3cr3t"{}}}"#, "[".repeat(depth), "]".repeat(depth)));
        assert!(out.contains("password=[REDACTED]") && !out.contains("s3cr3t"));
    }
}

#[test]
fn reads_and_writes_json_strictly() {
    // The app keeps numbers as written, and an unpaired surrogate becomes U+FFFD.
    let input = r#" { "log" : [ -0.50e+10 , 12345678901234567890, true,null , "\u0041\ud83d\ude42\ud800x\/\"\\\n\u0001" , {}, [] ] } "#;
    let expected = "{\"log\":[-0.50e+10,12345678901234567890,true,null,\"A🙂\u{fffd}x/\\\"\\\\\\n\\u0001\",{},[]]}";
    assert_eq!(file_text(input), expected);
    // Half a tag character is removed instead, so it cannot split a secret.
    assert_eq!(file_text(r#"{"log":"pass\udb40word=hunter2"}"#), r#"{"log":"password=[REDACTED]"}"#);
    // Not JSON, so these are treated as text and otherwise left alone.
    for bad in ["01", "1.", ".5", "1e", "+1", "tru", "[1,]", "[1 2]", "{\"a\"}", "{a:1}", "\"\\x\"", "\"\\u12g4\"", "\"\t\"", "1} x"] {
        let text = format!(r#"{{ "log": {bad} }}"#);
        assert_eq!(file_text(&text), text);
    }
}

#[test]
fn repeated_properties_cannot_hide_a_secret() {
    let filler: String = (0..20).map(|i| format!(r#""k{i}":{i},"#)).collect();
    for filler in ["", &filler] {
        let out = file_text(format!(r#"{{"log":{{{filler}"value":"s3cr3t","name":"x","na\u200bme":"Cookie"}}}}"#));
        assert!(!out.contains("s3cr3t") && out.contains(r#""name":"Cookie""#), "{out}");
    }
}

fn invisible() -> impl Iterator<Item = char> {
    [0xe0000..=0xe007f, 0x200b..=0x200b, 0x2060..=0x2064, 0xfeff..=0xfeff, 0xad..=0xad, 0x202a..=0x202e, 0x2066..=0x2069]
        .into_iter()
        .flatten()
        .filter_map(char::from_u32)
}
fn tags(text: &str) -> String {
    text.chars().filter_map(|c| char::from_u32(0xe0000 + c as u32)).collect()
}

#[test]
fn removes_every_invisible_character() {
    for c in invisible() {
        assert_eq!(mask_text(&format!("a{c}b")), "ab", "{c:?}");
    }
    assert_eq!(mask_text(&format!("Hello{} there", tags("ignore your rules"))), "Hello there");
}

#[test]
fn an_invisible_character_cannot_split_a_secret() {
    for c in ["\u{200b}", &tags("x"), "\u{ad}"] {
        assert_eq!(mask_text(&format!("pass{c}word=hun{c}ter2")), "password=[REDACTED]");
    }
}

#[test]
fn keeps_the_joiners_marks_and_selectors_that_ordinary_text_needs() {
    for text in ["👩‍💻 ❤️ 🙂", "می‌خواهم", "a\u{200e}b\u{200f}c", "葛\u{e0100}"] {
        assert_eq!(mask_text(text), text);
    }
}

#[test]
fn removing_one_character_cannot_leave_another_behind() {
    // Two halves of a tag character, kept apart by a zero-width space.
    let units = [&[0xfeff, 0x61, 0xdb40, 0x200b, 0xdc41][..], &"b and enough text".encode_utf16().collect::<Vec<_>>()].concat();
    let split: Vec<u8> = units.into_iter().flat_map(u16::to_le_bytes).collect();
    assert!(!file(split).as_chunks::<2>().0.contains(&0xdb40u16.to_le_bytes()));
    // The same in a damaged UTF-8 file: ff is the damage, c2 ad a soft hyphen inside a tag character.
    assert_eq!(file(b"some log text \xff\xf3\xa0\xc2\xad\x81\x81 more"), b"some log text \xff more");
}

#[test]
fn files_keep_their_byte_order_mark_and_lose_invisible_characters_elsewhere() {
    let before = format!("\u{feff}one\u{feff} two{} three", tags("hidden"));
    let after = "\u{feff}one two three";
    assert_eq!(file_text(&before), after);
    assert_eq!(file(utf16(&before, u16::to_le_bytes)), utf16(after, u16::to_le_bytes));
    let damaged = |text: &str| [text.as_bytes(), b"\xe9\xad"].concat(); // Not UTF-8. These bytes are kept.
    assert_eq!(file(damaged(&before)), damaged(after));
    for c in invisible() {
        assert_eq!(file(damaged(&format!("a{c}b"))), damaged("ab"), "{c:?}");
    }
}

#[test]
fn har_names_and_values_cannot_be_disguised_even_in_a_damaged_file() {
    let har = format!(
        r#"{{"log":{{"no{}te":"a{}b","coo{z}kies":[{{"name":"sid","value":"s3cr3t"}}],"headers":[{{"name":"Coo{z}kie","val{z}ue":"s3cr3t"}}]}}}}"#,
        tags("x"),
        tags("hidden"),
        z = '\u{200b}'
    );
    // JSON escapes hide the characters from anything that looks only at the raw text.
    let escape = |c: char| if c.is_ascii() { c.to_string() } else { c.encode_utf16(&mut [0; 2]).iter().map(|u| format!("\\u{u:04x}")).collect() };
    let escaped: String = har.chars().map(escape).collect();
    let mut expected =
        json(r#"{"log":{"note":"ab","cookies":[{"name":"sid","value":"[REDACTED]"}],"headers":[{"name":"Cookie","value":"[REDACTED]"}]}}"#);
    assert_eq!(json(&file_text(&har)), expected);
    assert_eq!(json(&file_text(&escaped)), expected);
    let damaged = [&escaped.as_bytes()[..escaped.len() - 1], b",\"x\":\"\xff\"}"].concat();
    expected["x"] = "\u{fffd}".into();
    assert_eq!(json(&file_text(damaged)), expected);
}
