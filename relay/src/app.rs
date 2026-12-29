use crate::{
    config::Limits,
    crypto::{is_hex, matches, new_id, new_join_secret, new_token, random_fraction, sha256},
    redact::{TooComplex, mask_text, redact_file, strip_invisible},
    store::{File, Kind, Message, Party, Session, Status, Store, StoreError, Versioned},
};
use axum::{
    body::Body,
    http::{HeaderMap, Method, Response, header, request::Parts},
};
use chrono::{DateTime, SecondsFormat};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Mutex,
    time::Duration,
};
use tokio::time::{Instant, sleep};

pub struct App {
    pub store: Store,
    /// SHA-256 of the developer's key. Without one, nobody has developer access.
    pub admin_key_hash: String,
    pub guest_instructions: &'static str,
    /// Public origin of the relay. Falls back to the request's own origin.
    pub base_url: Option<String>,
    pub limits: Limits,
    /// The time in milliseconds since 1970. Replaced in tests.
    pub now: Box<dyn Fn() -> i64 + Send + Sync>,
    pub join_attempts: Mutex<JoinAttempts>,
    /// Lets one file be masked at a time, because each can take tens of megabytes and memory is short.
    pub masking: tokio::sync::Mutex<()>,
}

#[derive(Default)]
pub struct JoinAttempts {
    minute: i64,
    by_client: HashMap<String, u32>,
}

#[derive(Debug)]
pub enum Error {
    /// An answer for the caller.
    Refused { status: u16, code: &'static str, message: String },
    /// Something to log, which the caller is not told about.
    Internal(String),
}

impl From<StoreError> for Error {
    fn from(error: StoreError) -> Self {
        Error::Internal(error.to_string())
    }
}

type Result<T> = std::result::Result<T, Error>;
type Reply = Response<Body>;

fn refuse<T>(status: u16, code: &'static str, message: impl Into<String>) -> Result<T> {
    Err(Error::Refused { status, code, message: message.into() })
}

fn unauthorized<T>() -> Result<T> {
    refuse(401, "unauthorized", "Missing or invalid credentials.")
}

fn invalid_code<T>() -> Result<T> {
    refuse(403, "invalid_code", "The join code is invalid, expired or already used. Ask the developer for a new one.")
}

fn no_session<T>() -> Result<T> {
    refuse(404, "not_found", "No such session.")
}

fn respond(status: u16, content_type: &str, body: impl Into<Body>) -> Reply {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CONTENT_SECURITY_POLICY, "default-src 'none'")
        .body(body.into())
        .expect("valid headers")
}

fn json_reply(status: u16, body: &Value) -> Reply {
    respond(status, "application/json; charset=utf-8", format!("{body:#}\n"))
}

pub fn internal_error() -> Reply {
    json_reply(500, &json!({ "error": "internal", "message": "The relay hit an unexpected error." }))
}

fn iso(ms: i64) -> String {
    DateTime::from_timestamp_millis(ms).unwrap_or_default().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Milliseconds since 1970. A damaged date counts as long past, so that it grants nothing.
fn parse_iso(date: &str) -> i64 {
    DateTime::parse_from_rfc3339(date).map_or(0, |d| d.timestamp_millis())
}

/// The caller's secret, or an empty string.
fn bearer(headers: &HeaderMap) -> &str {
    let value = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or_default();
    match value.split_once(' ') {
        Some((scheme, secret)) if scheme.eq_ignore_ascii_case("bearer") && !secret.contains(char::is_whitespace) => secret,
        _ => "",
    }
}

fn client_address(headers: &HeaderMap) -> String {
    // Azure's front end appends the real client address last; earlier entries can be forged.
    let last = headers.get_all("x-forwarded-for").iter().next_back().and_then(|v| v.to_str().ok()).and_then(|v| v.rsplit(',').next());
    let address = last.unwrap_or("local").trim();
    if let Ok(with_port) = address.parse::<SocketAddr>() {
        return with_port.ip().to_string();
    }
    address.trim_matches(['[', ']']).parse::<IpAddr>().map_or_else(|_| address.to_owned(), |ip| ip.to_string())
}

fn query(parts: &Parts, name: &str) -> String {
    let query = parts.uri.query().unwrap_or_default();
    form_urlencoded::parse(query.as_bytes()).find(|(k, _)| k == name).map(|(_, v)| v.into_owned()).unwrap_or_default()
}

fn query_number(parts: &Parts, name: &str) -> Result<u64> {
    match query(parts, name).trim() {
        "" => Ok(0),
        value => value.parse().or_else(|_| refuse(400, "invalid_query", format!("\"{name}\" must be a non-negative integer."))),
    }
}

fn safe_file_name(name: &str) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let clean: String = last.chars().map(|c| if c.is_ascii_alphanumeric() || "_.() -".contains(c) { c } else { '_' }).collect();
    clean.trim_start_matches(['.', ' ']).chars().take(100).collect::<String>().trim().to_owned()
}

async fn read_body(parts: &Parts, body: &mut Body, max: usize, hint: &str) -> Result<Vec<u8>> {
    let too_large = || refuse(413, "too_large", format!("The limit is {max} bytes.{hint}"));
    let declared = parts.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
    if declared.is_some_and(|n| n > max as u64) {
        return too_large();
    }
    // The header can be missing or wrong, so also stop reading once the limit is passed.
    let mut data = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.or_else(|_| refuse(400, "incomplete_body", "The request body did not arrive in full."))?;
        let chunk = frame.into_data().unwrap_or_default();
        if data.len() + chunk.len() > max {
            return too_large();
        }
        data.extend_from_slice(&chunk);
    }
    if data.is_empty() {
        return refuse(400, "empty_body", "The request body is empty.");
    }
    Ok(data)
}

async fn read_text(parts: &Parts, body: &mut Body, max: usize, hint: &str) -> Result<String> {
    let data = read_body(parts, body, max, hint).await?;
    String::from_utf8(data).or_else(|_| refuse(400, "invalid_encoding", "The request body must be UTF-8 text."))
}

/// What an update adds to the conversation.
struct Entry {
    from: Party,
    kind: Kind,
    text: String,
    file: Option<File>,
}

impl Entry {
    fn event(text: impl Into<String>) -> Entry {
        Entry { from: Party::System, kind: Kind::Event, text: text.into(), file: None }
    }
}

impl App {
    // --- Access control ------------------------------------------------------

    fn is_developer(&self, parts: &Parts) -> bool {
        matches(bearer(&parts.headers), &self.admin_key_hash)
    }

    fn require_developer(&self, parts: &Parts) -> Result<()> {
        if self.is_developer(parts) { Ok(()) } else { unauthorized() }
    }

    fn state(&self, s: &Session) -> &'static str {
        match s.status {
            Status::Closed => "closed",
            Status::Open if parse_iso(&s.expires_at) <= (self.now)() => "expired",
            Status::Open => "open",
        }
    }

    fn require_open(&self, s: &Session) -> Result<()> {
        match self.state(s) {
            "open" => Ok(()),
            "expired" => refuse(410, "session_expired", "This session is expired."),
            _ => refuse(410, "session_closed", "This session is closed."),
        }
    }

    /// Identifies the caller. A guest loses all access as soon as the session closes or expires.
    async fn authorize(&self, parts: &Parts, id: &str) -> Result<(Session, Party)> {
        if self.is_developer(parts) {
            return match self.store.get(id).await? {
                Some(found) => Ok((found.session, Party::Developer)),
                None => no_session(),
            };
        }
        let secret = bearer(&parts.headers);
        let found = if secret.is_empty() { None } else { self.store.get(id).await? };
        match found {
            Some(Versioned { session, .. }) if matches(secret, &session.guest_hash) => {
                self.require_open(&session)?;
                Ok((session, Party::Guest))
            }
            _ => unauthorized(),
        }
    }

    // --- Helpers ---------------------------------------------------------------

    /// Applies `change` to the session and appends the entry it returns, retrying when another writer gets
    /// in first. `change` runs against fresh state on every attempt.
    async fn append(&self, id: &str, change: impl Fn(&mut Session) -> Result<Entry>) -> Result<Session> {
        for attempt in 0..10u32 {
            if attempt > 0 {
                sleep(Duration::from_secs_f64(random_fraction() * 0.05 * f64::from(attempt))).await;
            }
            let Some(Versioned { mut session, etag }) = self.store.get(id).await? else { return no_session() };
            let Entry { from, kind, text, file } = change(&mut session)?;
            session.last_seq += 1;
            let message = Message { seq: session.last_seq, at: iso((self.now)()), from, kind, text, file };
            match self.store.commit(&session, &etag, &message).await {
                Err(StoreError::Conflict) => continue,
                result => result?,
            }
            return Ok(session);
        }
        refuse(503, "busy", "The session is busy. Try again.")
    }

    fn require_capacity(&self, s: &Session) -> Result<()> {
        self.require_open(s)?;
        if s.last_seq >= self.limits.messages_per_session {
            return refuse(429, "message_limit", "This session has reached its message limit.");
        }
        Ok(())
    }

    fn require_room(&self, s: &Session) -> Result<()> {
        if s.attachments >= self.limits.attachments_per_session {
            return refuse(429, "attachment_limit", "This session has reached its attachment limit.");
        }
        Ok(())
    }

    fn view(&self, s: &Session) -> Value {
        json!({
            "id": s.id,
            "title": s.title,
            "state": self.state(s),
            "createdAt": s.created_at,
            "expiresAt": s.expires_at,
            "guestJoined": !s.guest_hash.is_empty(),
            "messages": s.last_seq,
        })
    }

    fn invitation(&self, s: &Session, secret: &str) -> Reply {
        let mut body = self.view(s);
        body["joinCode"] = format!("{}-{secret}", s.id).into();
        body["joinExpiresAt"] = s.join_expires_at.as_str().into();
        json_reply(201, &body)
    }

    fn limit_joins(&self, parts: &Parts) -> Result<()> {
        let minute = (self.now)() / 60_000;
        let mut attempts = self.join_attempts.lock().unwrap_or_else(|e| e.into_inner());
        if attempts.minute != minute {
            *attempts = JoinAttempts { minute, by_client: HashMap::new() };
        }
        let count = attempts.by_client.entry(client_address(&parts.headers)).or_default();
        *count += 1;
        if *count > self.limits.join_attempts_per_minute {
            return refuse(429, "rate_limited", "Too many join attempts. Wait a minute.");
        }
        Ok(())
    }

    // --- Endpoints ---------------------------------------------------------------

    async fn create_session(&self, parts: &Parts, body: &mut Body) -> Result<Reply> {
        self.require_developer(parts)?;
        let title = strip_invisible(&read_text(parts, body, self.limits.title_bytes, "").await?).trim().to_owned();
        if title.is_empty() {
            return refuse(400, "invalid_title", "The title is blank.");
        }
        let secret = new_join_secret();
        let now = (self.now)();
        let session = Session {
            id: new_id(),
            title,
            status: Status::Open,
            created_at: iso(now),
            expires_at: iso(now + self.limits.session_ttl_ms),
            join_hash: sha256(&secret),
            join_expires_at: iso(now + self.limits.join_code_ttl_ms),
            guest_hash: String::new(),
            last_seq: 0,
            attachments: 0,
        };
        self.store.create(&session).await?;
        Ok(self.invitation(&session, &secret))
    }

    /// Issues a fresh join code and cuts off any guest who already joined. The new guest sees the earlier
    /// conversation: this is for the same user reconnecting.
    async fn reinvite(&self, parts: &Parts, id: &str) -> Result<Reply> {
        self.require_developer(parts)?;
        let secret = new_join_secret();
        let change = |s: &mut Session| {
            self.require_capacity(s)?;
            s.join_hash = sha256(&secret);
            s.join_expires_at = iso((self.now)() + self.limits.join_code_ttl_ms);
            s.guest_hash.clear();
            Ok(Entry::event("The developer issued a new join code. Earlier guest access was revoked."))
        };
        let session = self.append(id, change).await?;
        Ok(self.invitation(&session, &secret))
    }

    async fn join(&self, parts: &Parts, body: &mut Body) -> Result<Reply> {
        self.limit_joins(parts)?;
        let code = read_text(parts, body, 200, "").await?;
        let (id, secret) = match code.trim_start_matches('\u{feff}').trim().split_once('-') {
            Some((id, secret)) if is_hex(id, 16) && is_hex(secret, 32) => (id, secret),
            _ => return invalid_code(),
        };
        if self.store.get(id).await?.is_none() {
            return invalid_code();
        }
        let token = new_token();
        let change = |s: &mut Session| {
            if self.state(s) != "open" || !matches(secret, &s.join_hash) || parse_iso(&s.join_expires_at) <= (self.now)() {
                return invalid_code();
            }
            s.join_hash.clear();
            s.guest_hash = sha256(&token);
            Ok(Entry::event("The guest agent joined."))
        };
        let session = self.append(id, change).await?;
        Ok(json_reply(200, &json!({ "sessionId": id, "token": token, "title": session.title, "expiresAt": session.expires_at })))
    }

    /// Checks the guest's token again at write time, in case it was replaced since `authorize`.
    fn require_same_guest(&self, parts: &Parts, party: Party, s: &Session) -> Result<()> {
        if party == Party::Guest && !matches(bearer(&parts.headers), &s.guest_hash) {
            return unauthorized();
        }
        Ok(())
    }

    async fn post_message(&self, parts: &Parts, body: &mut Body, id: &str) -> Result<Reply> {
        let (_, party) = self.authorize(parts, id).await?;
        let text = mask_text(&read_text(parts, body, self.limits.message_bytes, " Send longer content as an attachment.").await?);
        if text.is_empty() {
            return refuse(400, "empty_body", "The message has no visible text.");
        }
        if text.encode_utf16().count() > self.limits.stored_message_units {
            return refuse(413, "too_large", "The message is too long once its secrets are masked. Send it as an attachment.");
        }
        let change = |s: &mut Session| {
            self.require_capacity(s)?;
            self.require_same_guest(parts, party, s)?;
            Ok(Entry { from: party, kind: Kind::Text, text: text.clone(), file: None })
        };
        let session = self.append(id, change).await?;
        Ok(json_reply(201, &json!({ "seq": session.last_seq })))
    }

    /// Returns what the other side sent after `after`, holding the request open for up to `wait` seconds.
    async fn get_messages(&self, parts: &Parts, id: &str) -> Result<Reply> {
        let (mut session, party) = self.authorize(parts, id).await?;
        let all = query(parts, "all") == "true";
        let mut next = query_number(parts, "after")?;
        let wait = query_number(parts, "wait")?.min(self.limits.max_wait_seconds);
        let deadline = Instant::now() + Duration::from_secs(wait);
        let mut messages = Vec::new();
        loop {
            if session.last_seq > next {
                messages = self.store.messages(id, next).await?;
                next = messages.last().map_or(next, |m| m.seq);
                messages.retain(|m| all || m.from != party);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if !messages.is_empty() || self.state(&session) != "open" || left.is_zero() {
                break;
            }
            sleep(left.min(Duration::from_millis(self.limits.poll_interval_ms))).await;
            // Checks access again too, so a guest whose session closes stops here.
            (session, _) = self.authorize(parts, id).await?;
        }
        Ok(json_reply(200, &json!({ "state": self.state(&session), "next": next, "messages": messages })))
    }

    async fn post_attachment(&self, parts: &Parts, body: &mut Body, id: &str) -> Result<Reply> {
        let (before, party) = self.authorize(parts, id).await?;
        self.require_capacity(&before)?;
        self.require_room(&before)?;
        let name = safe_file_name(&query(parts, "name"));
        if name.is_empty() {
            return refuse(400, "invalid_name", "Give the file name in the \"name\" query parameter.");
        }
        let body = read_body(parts, body, self.limits.attachment_bytes, "").await?;
        let turn = self.masking.lock().await;
        // Megabytes can take a while, so keep this off the thread that serves everyone else.
        let masked = tokio::task::spawn_blocking(move || redact_file(body)).await.map_err(|e| Error::Internal(format!("masking failed: {e}")))?;
        drop(turn);
        let data = match masked {
            Ok(data) => data,
            Err(TooComplex) => return refuse(413, "too_complex", "This HAR file has too many entries to process. Send a smaller part of it."),
        };
        if data.len() > self.limits.stored_attachment_bytes {
            return refuse(413, "too_large", "The file is too large once its secrets are masked. Send a smaller part of it.");
        }
        let file = File { attachment_id: new_id(), name, size: data.len() as u64 };
        self.store.put_file(id, &file.attachment_id, data).await?;
        let change = |s: &mut Session| {
            self.require_capacity(s)?;
            self.require_room(s)?;
            self.require_same_guest(parts, party, s)?;
            s.attachments += 1;
            Ok(Entry { from: party, kind: Kind::Attachment, text: format!("Attached {}", file.name), file: Some(file.clone()) })
        };
        match self.append(id, change).await {
            Ok(session) => Ok(json_reply(201, &json!({ "seq": session.last_seq, "attachmentId": file.attachment_id }))),
            Err(error) => {
                // Only remove the file on a definite refusal; on an internal error the entry may have been stored.
                if matches!(error, Error::Refused { .. }) {
                    _ = self.store.delete_file(id, &file.attachment_id).await;
                }
                Err(error)
            }
        }
    }

    async fn get_attachment(&self, parts: &Parts, id: &str, file_id: &str) -> Result<Reply> {
        self.authorize(parts, id).await?;
        let Some(data) = self.store.get_file(id, file_id).await? else {
            return refuse(404, "not_found", "No such attachment.");
        };
        // Always a download, never rendered: the content is untrusted.
        let mut reply = respond(200, "application/octet-stream", data);
        reply.headers_mut().insert(header::CONTENT_DISPOSITION, header::HeaderValue::from_static("attachment"));
        Ok(reply)
    }

    /// Either side may end the session.
    async fn close(&self, parts: &Parts, id: &str) -> Result<Reply> {
        let (_, party) = self.authorize(parts, id).await?;
        let change = |s: &mut Session| {
            self.require_open(s)?;
            self.require_same_guest(parts, party, s)?;
            s.status = Status::Closed;
            s.join_hash.clear();
            Ok(Entry::event(format!("The {} closed the session.", if party == Party::Guest { "guest" } else { "developer" })))
        };
        let session = self.append(id, change).await?;
        Ok(json_reply(200, &self.view(&session)))
    }

    fn instructions(&self, parts: &Parts) -> Reply {
        let origin = || {
            let host = parts.uri.authority().map(|a| a.as_str()).or_else(|| parts.headers.get(header::HOST)?.to_str().ok());
            format!("{}://{}", parts.uri.scheme_str().unwrap_or("http"), host.unwrap_or("localhost"))
        };
        let address = self.base_url.clone().unwrap_or_else(origin);
        respond(200, "text/plain; charset=utf-8", self.guest_instructions.replace("{{RELAY_URL}}", &address))
    }

    async fn route(&self, parts: &Parts, body: &mut Body) -> Result<Reply> {
        let segments: Vec<&str> = parts.uri.path().split('/').filter(|s| !s.is_empty()).collect();
        if segments.iter().skip(1).step_by(2).any(|id| segments[0] == "sessions" && !is_hex(id, 16)) {
            return refuse(404, "not_found", "No such endpoint. See GET /instructions.");
        }
        match (&parts.method, &segments[..]) {
            (&Method::GET, [] | ["instructions"]) => Ok(self.instructions(parts)),
            (&Method::POST, ["join"]) => self.join(parts, body).await,
            (&Method::POST, ["sessions"]) => self.create_session(parts, body).await,
            (&Method::GET, ["sessions"]) => {
                self.require_developer(parts)?;
                let sessions: Vec<Value> = self.store.list().await?.iter().map(|s| self.view(s)).collect();
                Ok(json_reply(200, &json!({ "sessions": sessions })))
            }
            (&Method::GET, ["sessions", id]) => Ok(json_reply(200, &self.view(&self.authorize(parts, id).await?.0))),
            (&Method::DELETE, ["sessions", id]) => {
                self.require_developer(parts)?;
                self.store.delete(id).await?;
                Ok(json_reply(200, &json!({ "deleted": id })))
            }
            (&Method::POST, ["sessions", id, "invite"]) => self.reinvite(parts, id).await,
            (&Method::POST, ["sessions", id, "close"]) => self.close(parts, id).await,
            (&Method::GET, ["sessions", id, "messages"]) => self.get_messages(parts, id).await,
            (&Method::POST, ["sessions", id, "messages"]) => self.post_message(parts, body, id).await,
            (&Method::POST, ["sessions", id, "attachments"]) => self.post_attachment(parts, body, id).await,
            (&Method::GET, ["sessions", id, "attachments", file_id]) => self.get_attachment(parts, id, file_id).await,
            _ => refuse(404, "not_found", "No such endpoint. See GET /instructions."),
        }
    }

    /// Answers a request. A refusal can leave some of the body unread.
    pub async fn handle(&self, parts: &Parts, body: &mut Body) -> Reply {
        match self.route(parts, body).await {
            Ok(reply) => reply,
            Err(Error::Refused { status, code, message }) => json_reply(status, &json!({ "error": code, "message": message })),
            Err(Error::Internal(detail)) => {
                eprintln!("Error: {detail}");
                internal_error()
            }
        }
    }

    /// Deletes sessions past the retention period. One failure does not stop the rest.
    pub async fn purge(&self) -> std::result::Result<Purged, StoreError> {
        let mut result = Purged::default();
        for session in self.store.list().await? {
            if parse_iso(&session.created_at) + self.limits.retention_ms > (self.now)() {
                continue;
            }
            match self.store.delete(&session.id).await {
                Ok(()) => result.purged += 1,
                Err(_) => result.failed.push(session.id),
            }
        }
        Ok(result)
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct Purged {
    pub purged: usize,
    pub failed: Vec<String>,
}

#[cfg(test)]
#[path = "app_tests.rs"]
mod tests;
