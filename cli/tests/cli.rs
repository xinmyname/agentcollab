//! Runs the real command against a stand-in relay that records what it receives.

use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::PathBuf,
    process::{Command, Stdio},
    sync::{Arc, Mutex, atomic},
    thread,
};

const ID: &str = "0123456789abcdef";

struct Request {
    line: String,
    headers: String,
    body: String,
}

struct Fixture {
    url: String,
    home: PathBuf,
    requests: Arc<Mutex<Vec<Request>>>,
    /// The status line and body to answer with.
    reply: Arc<Mutex<(String, String)>>,
}

struct Output {
    ok: bool,
    out: String,
    err: String,
}

impl Fixture {
    fn new() -> Fixture {
        static COUNT: atomic::AtomicUsize = atomic::AtomicUsize::new(0);
        let home = std::env::temp_dir().join(format!("agentcollab-{}-{}", std::process::id(), COUNT.fetch_add(1, atomic::Ordering::SeqCst)));
        fs::create_dir(&home).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let fixture = Fixture {
            url: format!("http://{}", listener.local_addr().unwrap()),
            home,
            requests: Default::default(),
            reply: Arc::new(Mutex::new(("200 OK".into(), "{}".into()))),
        };
        let (requests, reply) = (fixture.requests.clone(), fixture.reply.clone());
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut reader = BufReader::new(stream.unwrap());
                let (mut line, mut headers, mut length) = (String::new(), String::new(), 0);
                reader.read_line(&mut line).unwrap();
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).unwrap();
                    if header.trim().is_empty() {
                        break;
                    }
                    let header = header.to_ascii_lowercase();
                    if let Some(value) = header.strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                    headers += &header;
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                requests.lock().unwrap().push(Request { line, headers, body: String::from_utf8(body).unwrap() });
                let (status, body) = reply.lock().unwrap().clone();
                write!(reader.get_mut(), "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        fixture
    }

    fn ready() -> Fixture {
        let fixture = Fixture::new();
        assert!(fixture.run(&["init", "--url", &fixture.url]).ok);
        fixture
    }

    fn reply(&self, body: Value) {
        self.reply.lock().unwrap().1 = body.to_string();
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_with(args, "")
    }

    fn run_with(&self, args: &[&str], stdin: &str) -> Output {
        self.run_cmd(args, stdin, |_| {})
    }

    fn run_cmd(&self, args: &[&str], stdin: &str, setup: impl FnOnce(&mut Command)) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_agentcollab"));
        command.args(args).env("AGENTCOLLAB_HOME", &self.home).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        setup(&mut command);
        let mut child = command.spawn().unwrap();
        _ = child.stdin.take().unwrap().write_all(stdin.as_bytes()); // The command may not read it.
        let output = child.wait_with_output().unwrap();
        Output { ok: output.status.success(), out: String::from_utf8(output.stdout).unwrap(), err: String::from_utf8(output.stderr).unwrap() }
    }

    fn config(&self) -> Value {
        serde_json::from_slice(&fs::read(self.home.join("config.json")).unwrap()).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        _ = fs::remove_dir_all(&self.home);
    }
}

#[test]
fn init_accepts_https_anywhere_and_http_only_on_this_computer() {
    let f = Fixture::new();
    for bad in ["http://relay.test", "ftp://localhost", "file:///etc/passwd", "localhost:7071", "nonsense", "http://localhost.evil.test"] {
        assert!(!f.run(&["init", "--url", bad]).ok, "{bad}");
    }
    assert!(!f.home.join("config.json").exists());
    for (good, origin) in [
        ("https://relay.test/some/path", "https://relay.test"),
        ("http://localhost:7071", "http://localhost:7071"),
        ("http://127.0.0.1:7071", "http://127.0.0.1:7071"),
        ("http://[::1]:7071", "http://[::1]:7071"),
    ] {
        assert!(f.run(&["init", "--url", good]).ok, "{good}");
        assert_eq!(f.config()["url"], origin);
    }
}

#[test]
fn init_keeps_the_key_when_the_address_changes_and_never_prints_it() {
    let f = Fixture::new();
    let hash = |output: &Output| serde_json::from_str::<Value>(&output.out).unwrap()["admin_key_sha256"].clone();
    let first = f.run(&["init", "--url", &f.url]);
    let key = f.config()["adminKey"].as_str().unwrap().to_owned();
    let second = f.run(&["init", "--url=https://relay.test"]);
    assert_eq!(hash(&first), hash(&second));
    assert_eq!(hash(&first).as_str().unwrap().len(), 64);
    assert!(!(first.out + &second.out).contains(&key));
}

#[cfg(unix)]
#[test]
fn the_key_is_private_to_this_user() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::ready();
    let file = f.home.join("config.json");
    let mode = || fs::metadata(&file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(), 0o600);
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    f.run(&["init", "--url", &f.url]);
    assert_eq!(mode(), 0o600);
}

#[test]
fn send_takes_text_that_starts_with_a_dash_and_text_from_stdin() {
    let f = Fixture::ready();
    for text in ["- item 1", "--wait", "-x"] {
        assert!(f.run(&["send", ID, text]).ok, "{text}");
    }
    assert!(f.run(&["send", ID, "--", "- item 2"]).ok);
    assert!(f.run_with(&["send", ID], "from `stdin`").ok);
    let requests = f.requests.lock().unwrap();
    assert_eq!(requests.iter().map(|r| &*r.body).collect::<Vec<_>>(), ["- item 1", "--wait", "-x", "- item 2", "from `stdin`"]);
    assert!(requests[0].line.starts_with(&format!("POST /sessions/{ID}/messages ")));
    let key = f.config()["adminKey"].as_str().unwrap().to_ascii_lowercase();
    assert!(requests[0].headers.contains(&format!("authorization: bearer {key}")));
}

#[test]
fn bad_arguments_fail_without_contacting_the_relay() {
    let f = Fixture::ready();
    for (args, message) in [
        (&["send", ID, "hello", "world"][..], "quotes around the text"),
        (&["create", "Checkout", "page", "hangs"], "quotes around the text"),
        (&["close", ID, ID], "Too many arguments"),
        (&["list", "x"], "Too many arguments"),
        (&["create"], "Missing TITLE"),
        (&["close"], "Missing SESSION"),
        (&["close", "../x"], "not a session ID"),
        (&["recv", ID, "--wait", "soon"], "whole number"),
        (&["recv", ID, "--wait", "+5"], "whole number"),
        (&["recv", ID, "--wait"], "needs a value"),
        (&["recv", ID, "--wait", "--after", "1"], "needs a value"),
        (&["recv", ID, "--bogus"], "Unknown option"),
        (&["download", ID, ID], "--out"),
        (&["nonsense"], "Unknown command"),
    ] {
        let result = f.run(args);
        assert!(!result.ok && result.err.contains(message), "{args:?}: {}", result.err);
    }
    assert!(f.requests.lock().unwrap().is_empty());
}

#[test]
fn help_works_everywhere_and_commands_need_init_first() {
    let f = Fixture::new();
    for args in [&[][..], &["--help"], &["-h"], &["send", "--help"]] {
        assert!(f.run(args).out.starts_with("Usage:"));
    }
    assert!(f.run(&["list"]).err.contains("Not set up yet"));
    assert!(f.run(&["instructions"]).out.starts_with("# AgentCollab"));
}

#[test]
fn recv_remembers_its_position_and_after_leaves_it_alone() {
    let f = Fixture::ready();
    f.reply(json!({ "state": "open", "next": 4, "messages": [{ "seq": 4, "at": "", "from": "guest", "kind": "text", "text": "hi" }] }));
    f.run(&["recv", ID]);
    f.reply(json!({ "state": "open", "next": 99, "messages": [] }));
    f.run(&["recv", ID, "--after", "99"]);
    f.run(&["recv", ID, "--after", "0"]);
    f.reply(json!({ "state": "open", "next": 4, "messages": [] }));
    f.run(&["recv", ID]);
    let requests = f.requests.lock().unwrap();
    let asked: Vec<&str> = requests.iter().map(|r| r.line.split_once("after=").unwrap().1.split_once('&').unwrap().0).collect();
    assert_eq!(asked, ["0", "99", "0", "4"]);
}

#[test]
fn invisible_characters_are_escaped_by_recv_and_removed_from_the_transcript() {
    let f = Fixture::ready();
    let text = "seen\u{e0068}\u{200b}\u{202e}\u{9b} 👩‍💻";
    f.reply(json!({ "title": "T\u{e0068}", "state": "open", "next": 1, "messages": [{ "seq": 1, "at": "", "from": "guest", "kind": "text", "text": text }] }));
    let out = f.run(&["recv", ID]).out;
    assert!(out.contains(r"seen\udb40\udc68\u200b\u202e\u009b 👩‍💻"), "{out}");
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["messages"][0]["text"], text);
    let transcript = f.run(&["transcript", ID]).out;
    assert!(transcript.starts_with("# T\n") && transcript.contains("> seen 👩‍💻\n"), "{transcript:?}");
}

#[test]
fn files_are_sent_by_name_and_never_overwritten() {
    let f = Fixture::ready();
    let (file, copy) = (f.home.join("a b&é.log"), f.home.join("copy"));
    fs::write(&file, "data").unwrap();
    assert!(f.run(&["attach", ID, file.to_str().unwrap()]).ok);
    let download = ["download", ID, ID, "--out", copy.to_str().unwrap()];
    assert!(f.run(&download).ok);
    assert_eq!(fs::read_to_string(&copy).unwrap(), "{}");
    fs::write(&copy, "mine").unwrap();
    assert!(!f.run(&download).ok);
    assert_eq!(fs::read_to_string(&copy).unwrap(), "mine");
    let requests = f.requests.lock().unwrap();
    assert!(requests[0].line.contains("/attachments?name=a%20b%26%C3%A9.log "));
    assert_eq!(requests[0].body, "data");
}

#[test]
fn refusals_are_reported_and_redirects_are_not_followed() {
    let f = Fixture::ready();
    f.reply(json!({ "error": "session_closed", "message": "This session is closed." }));
    f.reply.lock().unwrap().0 = "410 Gone".into();
    let refused = f.run(&["send", ID, "x"]);
    assert!(!refused.ok);
    assert_eq!(refused.err, "Error: This session is closed. (HTTP 410)\n");
    f.reply.lock().unwrap().0 = format!("302 Found\r\nLocation: {}/elsewhere", f.url);
    assert!(!f.run(&["list"]).ok);
    assert_eq!(f.requests.lock().unwrap().len(), 2);
}

#[test]
fn local_relay_ignores_proxy_environment_variables() {
    let f = Fixture::ready();
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
    let hit = Arc::new(atomic::AtomicBool::new(false));
    let seen = hit.clone();
    thread::spawn(move || {
        if let Ok((mut stream, _)) = proxy.accept() {
            seen.store(true, atomic::Ordering::SeqCst);
            _ = write!(stream, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    let output = f.run_cmd(&["list"], "", |cmd| {
        cmd.env("HTTP_PROXY", &proxy_url)
            .env("http_proxy", &proxy_url)
            .env("ALL_PROXY", &proxy_url)
            .env("all_proxy", &proxy_url)
            .env_remove("NO_PROXY")
            .env_remove("no_proxy");
    });
    assert!(output.ok, "{}", output.err);
    assert_eq!(f.requests.lock().unwrap().len(), 1);
    assert!(!hit.load(atomic::Ordering::SeqCst));
}
