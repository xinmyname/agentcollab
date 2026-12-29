//! Developer-side client for the AgentCollab relay.

use aws_lc_rs::{digest, rand};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{
    env, fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Duration, Instant},
};
use url::Url;

const HELP: &str = "Usage: agentcollab <command>

  init --url URL            Create the admin key and save the relay address
  create TITLE              Start a session and print the invitation
  invite SESSION            Issue a new join code, so the same user can reconnect.
                            Revokes earlier guest access, but keeps the history visible
  list                      List sessions
  recv SESSION [--wait S]   Print new messages from the guest, waiting up to S seconds
       [--after N]          Read from message N, leaving the saved position as it is
  send SESSION [TEXT]       Send a message (from stdin if TEXT is omitted)
  attach SESSION FILE       Send a file
  download SESSION ID --out FILE
  transcript SESSION        Print the whole conversation as Markdown
  close SESSION             End the session
  delete SESSION            Permanently delete the session and its files
  instructions              Print the instructions for the developer's agent
";

const INSTRUCTIONS: &str = include_str!("../../instructions/developer.md");

/// The most positional arguments each command takes.
const ARITY: [(&str, usize); 12] = [
    ("init", 0),
    ("create", 1),
    ("invite", 1),
    ("list", 0),
    ("recv", 1),
    ("send", 2),
    ("attach", 2),
    ("download", 2),
    ("transcript", 1),
    ("close", 1),
    ("delete", 1),
    ("instructions", 0),
];
const TAKES_TEXT: [&str; 2] = ["create", "send"];

/// Every failure ends the program with a message for the user.
type Result<T> = std::result::Result<T, String>;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Config {
    url: String,
    admin_key: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Invite {
    id: String,
    title: String,
    join_code: String,
    join_expires_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Session {
    title: String,
    state: String,
    #[serde(default)]
    created_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Message {
    seq: u64,
    at: String,
    from: String,
    text: String,
    attachment_id: Option<String>,
    #[serde(default)]
    size: u64,
}

// --- Saved files ---------------------------------------------------------------

fn folder() -> Result<PathBuf> {
    match env::var_os("AGENTCOLLAB_HOME") {
        Some(dir) => Ok(dir.into()),
        None => Ok(env::home_dir().ok_or("Cannot find your home folder.")?.join(".config").join("agentcollab")),
    }
}

fn about<E: std::fmt::Display>(path: &Path) -> impl FnOnce(E) -> String {
    let path = path.display().to_string();
    move |error| format!("{path}: {error}")
}

fn read_json<T: for<'a> Deserialize<'a>>(name: &str) -> Result<Option<T>> {
    let path = folder()?.join(name);
    match fs::read(&path) {
        Ok(data) => serde_json::from_slice(&data).map(Some).map_err(about(&path)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(about(&path)(error)),
    }
}

/// Opens a file for writing that only this user can read.
fn private_file(options: &mut fs::OpenOptions, path: &Path) -> io::Result<fs::File> {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(options, 0o600);
    options.write(true).open(path)
}

fn write_private(name: &str, value: &impl Serialize) -> Result<()> {
    let dir = folder()?;
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.recursive(true).create(&dir).map_err(about(&dir))?;
    let path = dir.join(name);
    let write = || -> io::Result<()> {
        let mut file = private_file(fs::OpenOptions::new().create(true).truncate(true), &path)?;
        // The file may have existed with wider permissions.
        #[cfg(unix)]
        file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        file.write_all(format!("{:#}\n", json!(value)).as_bytes())
    };
    write().map_err(about(&path))
}

fn config() -> Result<Config> {
    read_json("config.json")?.ok_or("Not set up yet. Run: agentcollab init --url URL".into())
}

// --- Requests ------------------------------------------------------------------

fn api(method: &str, path: &str, body: Option<&[u8]>) -> Result<Vec<u8>> {
    let Config { url, admin_key } = config()?;
    let mut config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(90)))
        .http_status_as_error(false)
        // The key must not follow a redirect. With none allowed, one is reported as an error.
        .max_redirects(0)
        .max_redirects_will_error(true);
    if !url.to_ascii_lowercase().starts_with("https://") {
        // init allows http:// only for this computer; never send the key in clear text to a proxy.
        config = config.proxy(None);
    }
    let agent: ureq::Agent = config.build().into();
    let request = ureq::http::Request::builder()
        .method(method)
        .uri(format!("{url}{path}"))
        .header("authorization", format!("Bearer {admin_key}"))
        .header("content-type", "application/octet-stream");
    let unreachable = |error: ureq::Error| format!("Cannot reach the relay at {url}: {error}");
    let sent = match (method, body) {
        ("POST", body) => agent.run(request.body(body.unwrap_or_default()).map_err(|e| e.to_string())?),
        _ => agent.run(request.body(()).map_err(|e| e.to_string())?),
    };
    let mut response = sent.map_err(unreachable)?;
    // Above the relay's own limit for a stored attachment.
    let data = response.body_mut().with_config().limit(64 * 1024 * 1024).read_to_vec().map_err(unreachable)?;
    if !response.status().is_success() {
        let detail: Option<Value> = serde_json::from_slice(&data).ok();
        let message = detail.as_ref().and_then(|d| d["message"].as_str()).unwrap_or("Request failed.");
        return Err(format!("{} (HTTP {})", clean(message), response.status().as_u16()));
    }
    Ok(data)
}

fn api_json<T: for<'a> Deserialize<'a>>(method: &str, path: &str, body: Option<&[u8]>) -> Result<T> {
    serde_json::from_slice(&api(method, path, body)?).map_err(|e| format!("The relay sent an unexpected answer: {e}"))
}

// --- Output --------------------------------------------------------------------

/// Characters a terminal does not show, but an agent reading the output would still see: tags, zero-width
/// characters and bidirectional controls. The relay removes them too; this is its list, in redact.rs.
fn is_invisible(c: char) -> bool {
    matches!(c, '\u{ad}' | '\u{200b}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
}

/// Removes control and invisible characters, so guest text cannot drive the terminal or hide anything.
fn clean(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n").chars().filter(|c| matches!(c, '\t' | '\n') || !(c.is_control() || is_invisible(*c))).collect()
}

fn print(text: &str) -> Result<()> {
    match writeln!(io::stdout(), "{text}") {
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => Err(error.to_string()),
        _ => Ok(()),
    }
}

/// JSON escapes only some control characters, so this escapes the rest, one UTF-16 code unit at a time.
fn print_json(value: &Value) -> Result<()> {
    let mut out = String::new();
    for c in format!("{value:#}").chars() {
        if matches!(c, '\u{7f}'..='\u{9f}') || is_invisible(c) {
            c.encode_utf16(&mut [0; 2]).iter().for_each(|unit| out += &format!("\\u{unit:04x}"));
        } else {
            out.push(c);
        }
    }
    print(&out)
}

// --- Commands ------------------------------------------------------------------

fn init(url: Option<&str>) -> Result<()> {
    let url = url.ok_or("Give the relay address: agentcollab init --url URL")?;
    let allowed =
        |url: &Url| url.scheme() == "https" || (url.scheme() == "http" && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")));
    let parsed = Url::parse(url).ok().filter(allowed);
    let origin = parsed.ok_or("The relay address must be an https:// URL. Only this computer may use http://.")?.origin().ascii_serialization();
    // Keep an existing key, so that changing the address does not lock the developer out.
    let admin_key = match read_json::<Config>("config.json")? {
        Some(config) => config.admin_key,
        None => {
            let mut key = [0; 32];
            rand::fill(&mut key).map_err(|_| "The system random source failed.")?;
            BASE64_URL_SAFE_NO_PAD.encode(key)
        }
    };
    let hash: String = digest::digest(&digest::SHA256, admin_key.as_bytes()).as_ref().iter().map(|b| format!("{b:02x}")).collect();
    write_private("config.json", &Config { url: origin.clone(), admin_key })?;
    print_json(&json!({ "url": origin, "config": folder()?.join("config.json"), "admin_key_sha256": hash }))
}

fn print_invite(invite: &Invite) -> Result<()> {
    let url = config()?.url;
    print(&format!(
        "Session: {}
Send the text between the lines to the user, privately. The code works once and expires at {}.

----------------------------------------------------------------------
I'd like your help diagnosing a problem with a web application: \"{}\".
The developer's agent will ask you for information through a relay. Please read the
instructions first, explain to me what will be shared, and join only if I agree.

Instructions: {url}/instructions
Join code (single use): {}
----------------------------------------------------------------------",
        invite.id,
        invite.join_expires_at,
        clean(&invite.title),
        invite.join_code
    ))
}

fn recv(id: &str, wait: u64, after: Option<u64>) -> Result<()> {
    const CURSORS: &str = "cursors.json";
    let cursors = || Ok::<_, String>(read_json::<Map<String, Value>>(CURSORS)?.unwrap_or_default());
    let deadline = Instant::now() + Duration::from_secs(wait.min(u32::MAX.into()));
    let mut next = match after {
        Some(after) => after,
        None => cursors()?.get(id).and_then(Value::as_u64).unwrap_or(0),
    };
    loop {
        let left = deadline.saturating_duration_since(Instant::now()).as_secs_f64().ceil().min(25.0);
        let batch: Value = api_json("GET", &format!("/sessions/{id}/messages?after={next}&wait={left}"), None)?;
        next = batch["next"].as_u64().ok_or("The relay sent an unexpected answer.")?;
        let empty = batch["messages"].as_array().is_none_or(Vec::is_empty);
        if !empty || batch["state"] != "open" || Instant::now() >= deadline {
            if after.is_none() {
                let mut cursors = cursors()?; // Read again, because another session may have moved on meanwhile.
                cursors.insert(id.into(), next.into());
                write_private(CURSORS, &cursors)?;
            }
            return print_json(&batch);
        }
    }
}

fn transcript(id: &str) -> Result<()> {
    #[derive(Deserialize)]
    struct Batch {
        messages: Vec<Message>,
    }
    let session: Session = api_json("GET", &format!("/sessions/{id}"), None)?;
    let batch: Batch = api_json("GET", &format!("/sessions/{id}/messages?after=0&all=true"), None)?;
    let mut out = format!("# {}\n\nSession {id}, {}, created {}", clean(&session.title).replace('\n', " "), session.state, session.created_at);
    for m in batch.messages {
        let file = m.attachment_id.map(|file| format!(" (attachment {file}, {} bytes)", m.size)).unwrap_or_default();
        out += &format!("\n\n## {}. {}, {}\n", m.seq, m.from, m.at);
        // Quoting every line stops message text from imitating a heading or another speaker.
        for line in (clean(&m.text) + &file).split('\n') {
            out += &format!("\n> {line}");
        }
    }
    print(&out)
}

/// Encodes everything that has a meaning in a URL.
fn encode(text: &str) -> String {
    let unreserved = |b: &u8| b.is_ascii_alphanumeric() || b"-_.~".contains(b);
    text.bytes().map(|b| if unreserved(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

// --- Command line ----------------------------------------------------------------

#[derive(Default)]
struct Args {
    url: Option<String>,
    wait: Option<String>,
    after: Option<String>,
    out: Option<String>,
    help: bool,
    positionals: Vec<String>,
}

fn parse(argv: Vec<String>) -> Result<Args> {
    let mut args = Args::default();
    if argv.iter().any(|a| a == "--help" || a == "-h") {
        args.help = true;
        return Ok(args);
    }
    if argv.first().is_some_and(|command| TAKES_TEXT.contains(&command.as_str())) {
        // These have no options, so text such as "- item" is taken as it is. A "--" separator is allowed.
        args.positionals = argv;
        if let Some(separator) = args.positionals.iter().position(|a| a == "--") {
            args.positionals.remove(separator);
        }
        return Ok(args);
    }
    let mut argv = argv.into_iter();
    while let Some(arg) = argv.next() {
        if arg == "--" {
            args.positionals.extend(argv);
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            args.positionals.push(arg);
            continue;
        }
        let (name, value) = match arg.split_once('=') {
            Some((name, value)) => (name, Some(value.to_owned())),
            None => (arg.as_str(), None),
        };
        let option = match name {
            "--url" => &mut args.url,
            "--wait" => &mut args.wait,
            "--after" => &mut args.after,
            "--out" => &mut args.out,
            _ => return Err(format!("Unknown option '{name}'. See: agentcollab --help")),
        };
        // A value that looks like an option is more likely a forgotten one. "--out=-x" is unambiguous.
        *option = Some(value.or_else(|| argv.next().filter(|v| !v.starts_with('-'))).ok_or(format!("{name} needs a value."))?);
    }
    Ok(args)
}

fn count(name: &str, value: Option<&str>) -> Result<Option<u64>> {
    let Some(value) = value else { return Ok(None) };
    let digits = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
    value.parse().ok().filter(|_| digits).map(Some).ok_or(format!("--{name} must be a whole number."))
}

fn run() -> Result<()> {
    let argv =
        env::args_os().skip(1).map(|a| a.into_string().map_err(|_| "Arguments must be valid Unicode.")).collect::<std::result::Result<_, _>>()?;
    let options = parse(argv)?;
    let Some((command, args)) = options.positionals.split_first().filter(|_| !options.help) else { return print(HELP) };
    let Some((_, arity)) = ARITY.iter().find(|(name, _)| name == command) else {
        return Err(format!("Unknown command \"{command}\".\n\n{HELP}"));
    };
    if args.len() > *arity {
        let hint = if TAKES_TEXT.contains(&command.as_str()) { " Put quotes around the text." } else { "" };
        return Err(format!("Too many arguments for \"{command}\".{hint}"));
    }
    let need = |index: usize, name: &str| args.get(index).filter(|a| !a.is_empty()).ok_or(format!("Missing {name}. See: agentcollab --help"));
    let session = || {
        let id = need(0, "SESSION")?;
        let valid = id.len() == 16 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if valid { Ok(id) } else { Err(format!("\"{id}\" is not a session ID.")) }
    };
    match command.as_str() {
        "init" => init(options.url.as_deref()),
        "create" => print_invite(&api_json("POST", "/sessions", Some(need(0, "TITLE")?.as_bytes()))?),
        "invite" => print_invite(&api_json("POST", &format!("/sessions/{}/invite", session()?), None)?),
        "list" => print_json(&api_json("GET", "/sessions", None)?),
        "recv" => {
            let wait = count("wait", options.wait.as_deref())?.unwrap_or(0);
            recv(session()?, wait, count("after", options.after.as_deref())?)
        }
        "send" => {
            let id = session()?;
            let mut text = Vec::new();
            match args.get(1) {
                Some(arg) => text.extend_from_slice(arg.as_bytes()),
                None => _ = io::stdin().read_to_end(&mut text).map_err(|e| e.to_string())?,
            }
            print_json(&api_json("POST", &format!("/sessions/{id}/messages"), Some(&text))?)
        }
        "attach" => {
            let id = session()?;
            let file = Path::new(need(1, "FILE")?);
            let name = file.file_name().unwrap_or_default().to_string_lossy();
            let data = fs::read(file).map_err(about(file))?;
            print_json(&api_json("POST", &format!("/sessions/{id}/attachments?name={}", encode(&name)), Some(&data))?)
        }
        "download" => {
            let id = session()?;
            let file_id = need(1, "ATTACHMENT_ID")?;
            let out = Path::new(options.out.as_deref().ok_or("Say where to save it: --out FILE")?);
            let data = api("GET", &format!("/sessions/{id}/attachments/{}", encode(file_id)), None)?;
            // Refuses to overwrite an existing file.
            private_file(fs::OpenOptions::new().create_new(true), out).and_then(|mut file| file.write_all(&data)).map_err(about(out))?;
            print_json(&json!({ "saved": out }))
        }
        "transcript" => transcript(session()?),
        "close" => print_json(&api_json("POST", &format!("/sessions/{}/close", session()?), None)?),
        "delete" => print_json(&api_json("DELETE", &format!("/sessions/{}", session()?), None)?),
        "instructions" => print(INSTRUCTIONS),
        _ => unreachable!("every command in ARITY is handled"),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("Error: {message}");
            ExitCode::FAILURE
        }
    }
}
