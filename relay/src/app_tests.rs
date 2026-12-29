//! Runs against the real Azurite emulator, so concurrency and transactions behave as in Azure.
//! Start these with scripts/test.sh, which runs one.

use super::*;
use crate::store::{Point, Store};
use axum::{body::Bytes, http::Request};
use futures_util::{FutureExt, future::join_all, stream};
use std::sync::{
    Arc, Mutex as StdMutex, OnceLock,
    atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering::SeqCst},
};

const ADMIN: &str = "test-admin-key";
const NO_TOKEN: &str = "";

/// A relay with a clock that can be moved.
#[derive(Clone)]
struct Relay {
    app: Arc<App>,
    clock: Arc<AtomicI64>,
}

struct Answer {
    status: u16,
    headers: HeaderMap,
    raw: Vec<u8>,
    body: Value,
}

impl Answer {
    fn text(&self, name: &str) -> &str {
        self.body[name].as_str().unwrap_or_default()
    }
    fn messages(&self, field: &str) -> Vec<&str> {
        self.body["messages"].as_array().unwrap().iter().map(|m| m[field].as_str().unwrap()).collect()
    }
}

fn relay() -> Relay {
    relay_with(|_| {})
}

fn relay_with(change: impl Fn(&mut Limits)) -> Relay {
    let connection = std::env::var("TEST_STORAGE_CONNECTION_STRING").expect("run the tests with scripts/test.sh, which starts a storage emulator");
    let clock = Arc::new(AtomicI64::new(0));
    let mut limits = Limits::default();
    change(&mut limits);
    let app = App {
        store: Store::from_connection_string(&connection).unwrap(),
        admin_key_hash: sha256(ADMIN),
        guest_instructions: "Relay: {{RELAY_URL}}",
        base_url: None,
        limits,
        now: Box::new({
            let clock = clock.clone();
            move || chrono::Utc::now().timestamp_millis() + clock.load(SeqCst)
        }),
        join_attempts: Default::default(),
        masking: Default::default(),
    };
    Relay { app: Arc::new(app), clock }
}

impl Relay {
    async fn send(&self, request: Request<Body>) -> Answer {
        let (parts, mut body) = request.into_parts();
        let (reply, body) = self.app.handle(&parts, &mut body).await.into_parts();
        let raw = body.collect().await.unwrap().to_bytes().to_vec();
        let is_json = reply.headers[header::CONTENT_TYPE].to_str().unwrap().contains("json");
        let body = if is_json { serde_json::from_slice(&raw).unwrap() } else { Value::Null };
        Answer { status: reply.status.as_u16(), headers: reply.headers, raw, body }
    }

    async fn call(&self, method: &str, path: &str, token: &str, body: impl Into<Body>) -> Answer {
        let mut request = Request::builder().method(method).uri(format!("https://relay.test{path}"));
        if token != NO_TOKEN {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        self.send(request.body(body.into()).unwrap()).await
    }
    async fn get(&self, path: &str, token: &str) -> Answer {
        self.call("GET", path, token, "").await
    }
    async fn post(&self, path: &str, token: &str, body: impl Into<Body>) -> Answer {
        self.call("POST", path, token, body).await
    }
    async fn join_from(&self, address: &str) -> u16 {
        let request = Request::post("https://relay.test/join").header("x-forwarded-for", address).body("nonsense".into());
        self.send(request.unwrap()).await.status
    }

    /// Creates a session. Returns its ID and join code.
    async fn open(&self) -> (String, String) {
        let created = self.post("/sessions", ADMIN, "Checkout hangs").await;
        assert_eq!(created.status, 201);
        (created.text("id").into(), created.text("joinCode").into())
    }
    /// Creates a session with a guest. Returns its ID and the guest's token.
    async fn joined(&self) -> (String, String) {
        let (id, code) = self.open().await;
        let joined = self.post("/join", NO_TOKEN, code).await;
        assert_eq!(joined.status, 200);
        (id, joined.text("token").into())
    }

    fn advance(&self, ms: i64) {
        self.clock.store(ms, SeqCst);
    }
    /// Moves to five seconds into the next minute, so that join attempts cannot straddle two.
    fn settle_in_minute(&self) {
        self.advance(65_000 - chrono::Utc::now().timestamp_millis() % 60_000);
    }
    fn hook<F: Future<Output = std::result::Result<(), StoreError>> + Send + 'static>(&self, hook: impl Fn(Point) -> F + Send + Sync + 'static) {
        *self.app.store.hook.lock().unwrap() = Some(Arc::new(move |point| hook(point).boxed()));
    }
    /// Counts the files that are stored from now on.
    fn count_files(&self) -> Arc<AtomicUsize> {
        let count = Arc::new(AtomicUsize::new(0));
        let counter = count.clone();
        self.hook(move |point| {
            if matches!(point, Point::BeforePutFile) {
                counter.fetch_add(1, SeqCst);
            }
            async { Ok(()) }
        });
        count
    }
}

#[tokio::test]
async fn a_full_conversation() {
    let r = relay();
    let (id, guest) = r.joined().await;
    let path = format!("/sessions/{id}/messages");
    assert_eq!(r.post(&path, &guest, "It hangs. Émoji 🙂").await.status, 201);
    let got = r.get(&format!("{path}?after=0"), ADMIN).await;
    assert_eq!(got.messages("from"), ["system", "guest"]);
    assert_eq!(got.messages("text"), ["The guest agent joined.", "It hangs. Émoji 🙂"]);
    r.post(&path, ADMIN, "Any console errors?").await;
    let reply = r.get(&format!("{path}?after=2"), &guest).await;
    assert_eq!(reply.messages("text"), ["Any console errors?"]);
    assert_eq!(reply.body["next"], 3);
    assert_eq!(r.get(&format!("{path}?all=true"), ADMIN).await.messages("text").len(), 3);
}

#[tokio::test]
async fn developer_endpoints_reject_everyone_else() {
    let r = relay();
    let (id, guest) = r.joined().await;
    for token in [NO_TOKEN, "wrong", &guest] {
        assert_eq!(r.post("/sessions", token, "x").await.status, 401);
        assert_eq!(r.get("/sessions", token).await.status, 401);
        assert_eq!(r.call("DELETE", &format!("/sessions/{id}"), token, "").await.status, 401);
        assert_eq!(r.post(&format!("/sessions/{id}/invite"), token, "").await.status, 401);
    }
}

#[tokio::test]
async fn no_admin_key_configured_means_no_developer_access() {
    let mut r = relay();
    Arc::get_mut(&mut r.app).unwrap().admin_key_hash = String::new();
    for token in [NO_TOKEN, " ", "undefined"] {
        assert_eq!(r.get("/sessions", token).await.status, 401);
    }
}

#[tokio::test]
async fn a_guest_cannot_reach_another_session() {
    let r = relay();
    let (a, a_guest) = r.joined().await;
    let (b, b_guest) = r.joined().await;
    assert_eq!(r.get(&format!("/sessions/{b}"), &a_guest).await.status, 401);
    assert_eq!(r.get(&format!("/sessions/{b}/messages"), &a_guest).await.status, 401);
    assert_eq!(r.post(&format!("/sessions/{b}/messages"), &a_guest, "x").await.status, 401);
    assert_eq!(r.post(&format!("/sessions/{b}/close"), &a_guest, "").await.status, 401);
    let file = r.post(&format!("/sessions/{b}/attachments?name=a.txt"), &b_guest, "data").await;
    let file = file.text("attachmentId");
    assert_eq!(r.get(&format!("/sessions/{b}/attachments/{file}"), &a_guest).await.status, 401);
    assert_eq!(r.get(&format!("/sessions/{a}/attachments/{file}"), &a_guest).await.status, 404);
    // Whether a session exists is not revealed.
    assert_eq!(r.get("/sessions/0000000000000000", &a_guest).await.status, 401);
}

#[tokio::test]
async fn a_join_code_works_once_even_when_redeemed_concurrently() {
    let r = relay();
    let (_, code) = r.open().await;
    let mut results: Vec<u16> = join_all((0..6).map(|_| r.post("/join", NO_TOKEN, code.clone()))).await.iter().map(|a| a.status).collect();
    results.sort();
    assert_eq!(results, [200, 403, 403, 403, 403, 403]);
}

#[tokio::test]
async fn a_join_code_expires_and_a_wrong_one_fails() {
    let r = relay();
    let (id, code) = r.open().await;
    assert_eq!(r.post("/join", NO_TOKEN, format!("{id}-{}", "0".repeat(32))).await.status, 403);
    assert_eq!(r.post("/join", NO_TOKEN, "nonsense").await.status, 403);
    r.advance(r.app.limits.join_code_ttl_ms + 1000);
    assert_eq!(r.post("/join", NO_TOKEN, code).await.status, 403);
}

#[tokio::test]
async fn join_attempts_are_limited_per_client_address() {
    let r = relay();
    r.settle_in_minute();
    for _ in 0..r.app.limits.join_attempts_per_minute {
        assert_eq!(r.join_from("6.6.6.6, 1.1.1.1:1234").await, 403);
    }
    assert_eq!(r.join_from("6.6.6.6, 1.1.1.1:1234").await, 429);
    assert_eq!(r.join_from("6.6.6.6, 2.2.2.2:1234").await, 403);
}

#[tokio::test]
async fn join_limits_tell_ipv6_clients_apart_and_ignore_ports() {
    let r = relay_with(|limits| limits.join_attempts_per_minute = 1);
    r.settle_in_minute();
    for (address, status) in [
        ("2001:db8::1234", 403),
        ("2001:db8::5678", 403),
        ("[2001:db8::1234]:443", 429),
        ("[2001:db8::5678]", 429),
        ("3.3.3.3:1", 403),
        ("3.3.3.3:2", 429),
    ] {
        assert_eq!(r.join_from(address).await, status, "{address}");
    }
    // A forged header before the real one is ignored, as a forged entry is.
    let forged = Request::post("https://relay.test/join").header("x-forwarded-for", "9.9.9.9").header("x-forwarded-for", "3.3.3.3").body("x".into());
    assert_eq!(r.send(forged.unwrap()).await.status, 429);
}

#[tokio::test]
async fn a_new_invitation_revokes_the_earlier_guest() {
    let r = relay();
    let (id, guest) = r.joined().await;
    r.post(&format!("/sessions/{id}/messages"), ADMIN, "earlier").await;
    let again = r.post(&format!("/sessions/{id}/invite"), ADMIN, "").await;
    assert_eq!(again.status, 201);
    assert_eq!(r.get(&format!("/sessions/{id}"), &guest).await.status, 401);
    let rejoined = r.post("/join", NO_TOKEN, again.text("joinCode").to_owned()).await;
    assert_eq!(rejoined.status, 200);
    // Deliberate: the same user reconnecting keeps the earlier conversation.
    let history = r.get(&format!("/sessions/{id}/messages?all=true"), rejoined.text("token")).await;
    assert_eq!(history.messages("text")[..2], ["The guest agent joined.", "earlier"]);
}

#[tokio::test]
async fn closing_ends_guest_access_but_keeps_the_log_for_the_developer() {
    let r = relay();
    let (id, guest) = r.joined().await;
    let path = format!("/sessions/{id}/messages");
    r.post(&path, &guest, "hello").await;
    assert_eq!(r.post(&format!("/sessions/{id}/close"), ADMIN, "").await.text("state"), "closed");
    assert_eq!(r.get(&path, &guest).await.status, 410);
    assert_eq!(r.post(&path, &guest, "x").await.status, 410);
    assert_eq!(r.post(&path, ADMIN, "x").await.status, 410);
    assert_eq!(r.get(&format!("{path}?all=true"), ADMIN).await.messages("text").len(), 3);
}

#[tokio::test]
async fn the_guest_can_close_the_session_and_an_unused_code_dies_with_it() {
    let r = relay();
    let (id, guest) = r.joined().await;
    assert_eq!(r.post(&format!("/sessions/{id}/close"), &guest, "").await.status, 200);
    let (other, code) = r.open().await;
    r.post(&format!("/sessions/{other}/close"), ADMIN, "").await;
    assert_eq!(r.post("/join", NO_TOKEN, code).await.status, 403);
}

#[tokio::test]
async fn sessions_expire() {
    let r = relay();
    let (id, guest) = r.joined().await;
    r.advance(r.app.limits.session_ttl_ms + 1000);
    assert_eq!(r.get(&format!("/sessions/{id}/messages"), &guest).await.status, 410);
    assert_eq!(r.get(&format!("/sessions/{id}"), ADMIN).await.text("state"), "expired");
}

#[tokio::test]
async fn waiting_returns_as_soon_as_the_other_side_writes_and_ignores_your_own_messages() {
    let r = relay();
    let (id, guest) = r.joined().await;
    let path = format!("/sessions/{id}/messages");
    let started = Instant::now();
    let waiting = format!("{path}?after=1&wait=20");
    let (got, ()) = tokio::join!(r.get(&waiting, ADMIN), async {
        r.post(&path, ADMIN, "mine").await;
        sleep(Duration::from_millis(1200)).await;
        r.post(&path, &guest, "theirs").await;
    });
    assert_eq!(got.messages("text"), ["theirs"]);
    assert_eq!(got.body["next"], 3);
    assert!(started.elapsed() < Duration::from_secs(6));
}

#[tokio::test]
async fn waiting_gives_up_at_the_deadline_and_stops_when_the_session_closes() {
    let r = relay();
    let (id, guest) = r.joined().await;
    let path = format!("/sessions/{id}/messages?after=1");
    let empty = r.get(&format!("{path}&wait=1"), &guest).await;
    assert_eq!((empty.status, empty.messages("text").len(), &empty.body["next"]), (200, 0, &json!(1)));
    let (waiting, close) = (format!("{path}&wait=20"), format!("/sessions/{id}/close"));
    let (waited, _) = tokio::join!(r.get(&waiting, &guest), r.post(&close, ADMIN, ""));
    assert_eq!(waited.status, 410);
}

#[tokio::test]
async fn a_new_invitation_interrupts_a_waiting_guest() {
    let r = relay();
    let (id, guest) = r.joined().await;
    let waiting = format!("/sessions/{id}/messages?after=1&wait=20");
    let (waited, ()) = tokio::join!(r.get(&waiting, &guest), async {
        sleep(Duration::from_millis(200)).await;
        r.post(&format!("/sessions/{id}/invite"), ADMIN, "").await;
    });
    assert_eq!(waited.status, 401);
}

#[tokio::test]
async fn concurrent_messages_all_arrive_in_order_with_unique_numbers() {
    let r = relay();
    let (id, guest) = r.joined().await;
    let path = format!("/sessions/{id}/messages");
    let sent = join_all((0..8).map(|i| r.post(&path, if i % 2 == 1 { &guest } else { ADMIN }, format!("m{i}")))).await;
    assert_eq!(sent.iter().map(|a| a.status).collect::<Vec<_>>(), [201; 8]);
    let all = r.get(&format!("{path}?all=true"), ADMIN).await;
    let numbers: Vec<u64> = all.body["messages"].as_array().unwrap().iter().map(|m| m["seq"].as_u64().unwrap()).collect();
    assert_eq!(numbers, (1..=9).collect::<Vec<_>>());
}

#[tokio::test]
async fn attachments_round_trip_with_text_redacted_and_names_made_safe() {
    let r = relay();
    let (id, guest) = r.joined().await;
    let path = format!("/sessions/{id}/attachments");
    let png = vec![0x89, 0x50, 0x4e, 0x47, 0, 0xff];
    let image = r.post(&format!("{path}?name=shot.png"), &guest, png.clone()).await;
    let back = r.get(&format!("{path}/{}", image.text("attachmentId")), ADMIN).await;
    assert_eq!(back.raw, png);
    assert_eq!(back.headers["content-disposition"], "attachment");
    let log = r.post(&format!("{path}?name=..%2F..%2F.e%0Avil.log"), &guest, "DB_PASSWORD=hunter2").await;
    assert_eq!(r.get(&format!("{path}/{}", log.text("attachmentId")), ADMIN).await.raw, b"DB_PASSWORD=[REDACTED]");
    let messages = r.get(&format!("/sessions/{id}/messages?after=1"), ADMIN).await;
    assert_eq!(messages.messages("name"), ["shot.png", "e_vil.log"]);
    assert_eq!(messages.body["messages"][0]["size"], 6);
}

#[tokio::test]
async fn messages_are_redacted_before_storage() {
    let r = relay();
    let (id, guest) = r.joined().await;
    let path = format!("/sessions/{id}/messages");
    r.post(&path, &guest, "Cookie: sid=abc123").await;
    assert_eq!(r.get(&path, ADMIN).await.messages("text")[1], "Cookie: [REDACTED]");
}

#[tokio::test]
async fn size_limits_and_bad_input() {
    let r = relay();
    let (id, guest) = r.joined().await;
    let path = format!("/sessions/{id}/messages");
    let limits = &r.app.limits;
    assert_eq!(r.post(&path, &guest, "a".repeat(limits.message_bytes)).await.status, 201);
    assert_eq!(r.post(&path, &guest, "a".repeat(limits.message_bytes + 1)).await.status, 413);
    assert_eq!(r.post(&path, &guest, "").await.status, 400);
    assert_eq!(r.post(&path, &guest, vec![0xff, 0xfe]).await.status, 400);
    assert_eq!(r.get(&format!("{path}?after=-1"), &guest).await.status, 400);
    assert_eq!(r.post(&format!("/sessions/{id}/attachments?name=big"), &guest, vec![0; limits.attachment_bytes + 1]).await.status, 413);
    assert_eq!(r.post(&format!("/sessions/{id}/attachments"), &guest, "x").await.status, 400);
    assert_eq!(r.get("/sessions/x'%20or%20'1", ADMIN).await.status, 404);
    assert_eq!(r.get(&format!("/sessions/{id}/nonsense"), ADMIN).await.status, 404);
}

#[tokio::test]
async fn delete_removes_a_session() {
    let r = relay();
    let (id, guest) = r.joined().await;
    let file = r.post(&format!("/sessions/{id}/attachments?name=a.txt"), &guest, "data").await;
    assert_eq!(r.call("DELETE", &format!("/sessions/{id}"), ADMIN, "").await.status, 200);
    assert_eq!(r.get(&format!("/sessions/{id}"), ADMIN).await.status, 404);
    assert_eq!(r.app.store.get_file(&id, file.text("attachmentId")).await.unwrap(), None);
}

/// A purge reaches every session in the emulator, so this shares one test and only looks at its own.
/// The clock of the other tests' sessions does not matter: a purge only happens here, and spares them.
#[tokio::test]
async fn purge_removes_only_old_sessions_and_one_failure_does_not_stop_it() {
    let r = relay();
    let mut ids = Vec::new();
    for _ in 0..3 {
        ids.push(r.open().await.0);
    }
    // Only this test's sessions may be deleted. The failure of the rest is part of the test.
    let mine = ids.clone();
    r.hook(move |point| {
        let refuse = matches!(&point, Point::BeforeDelete(id) if *id != mine[0] && *id != mine[2]);
        async move { if refuse { Err(StoreError::Other("storage unavailable".into())) } else { Ok(()) } }
    });
    assert_eq!(r.app.purge().await.unwrap(), Purged::default());
    r.advance(r.app.limits.retention_ms + 60_000);
    let result = r.app.purge().await.unwrap();
    assert_eq!(result.purged, 2);
    assert!(result.failed.contains(&ids[1]) && !result.failed.contains(&ids[0]));
    let mut found = Vec::new();
    for id in &ids {
        found.push(r.app.store.get(id).await.unwrap().is_some());
    }
    assert_eq!(found, [false, true, false]);
}

#[tokio::test]
async fn instructions_are_public_and_carry_the_relay_address() {
    let mut r = relay();
    assert_eq!(r.get("/instructions", NO_TOKEN).await.raw, b"Relay: https://relay.test");
    Arc::get_mut(&mut r.app).unwrap().base_url = Some("https://real.test".into());
    assert_eq!(r.get("/", NO_TOKEN).await.raw, b"Relay: https://real.test");
}

#[tokio::test]
async fn nothing_can_be_added_behind_a_delete() {
    let r = relay();
    let (id, guest) = r.joined().await;
    r.post(&format!("/sessions/{id}/messages"), &guest, "hello").await;
    let late = Arc::new(StdMutex::new(Vec::new()));
    r.hook({
        // A second relay on the same storage, because a hook cannot hold the relay that holds it.
        let (other, late, id, guest) = (relay(), late.clone(), id.clone(), guest.clone());
        move |point| {
            let (other, late, id, guest) = (other.clone(), late.clone(), id.clone(), guest.clone());
            async move {
                // Lands after the delete has listed what to remove.
                if matches!(point, Point::MessagesListed) {
                    let message = other.post(&format!("/sessions/{id}/messages"), ADMIN, "late").await.status;
                    let file = other.post(&format!("/sessions/{id}/attachments?name=a.txt"), &guest, "late").await.status;
                    late.lock().unwrap().extend([message, file]);
                }
                Ok(())
            }
        }
    });
    assert_eq!(r.call("DELETE", &format!("/sessions/{id}"), ADMIN, "").await.status, 200);
    assert_eq!(*late.lock().unwrap(), [410, 401]);
    assert!(r.app.store.messages(&id, 0).await.unwrap().is_empty());
}

#[tokio::test]
async fn simultaneous_deletes_all_succeed() {
    let r = relay();
    let (id, guest) = r.joined().await;
    for i in 0..5 {
        r.post(&format!("/sessions/{id}/messages"), &guest, format!("m{i}")).await;
    }
    for _ in 0..3 {
        r.post(&format!("/sessions/{id}/attachments?name=a.txt"), &guest, "data").await;
    }
    let path = format!("/sessions/{id}");
    let results = join_all((0..5).map(|_| r.call("DELETE", &path, ADMIN, ""))).await;
    assert_eq!(results.iter().map(|a| a.status).collect::<Vec<_>>(), [200; 5]);
    assert!(r.app.store.messages(&id, 0).await.unwrap().is_empty());
}

#[tokio::test]
async fn a_message_that_masking_makes_too_long_is_refused_not_failed() {
    let r = relay();
    let (id, guest) = r.joined().await;
    let path = format!("/sessions/{id}/messages");
    assert_eq!(r.post(&path, &guest, "pwd=1 ".repeat(2666)).await.status, 413);
    // "pwd=[REDACTED] " is 15 characters, so this is stored as 32,760 of the 32,768 allowed.
    assert_eq!(r.post(&path, &guest, "pwd=1 ".repeat(2184)).await.status, 201);
}

#[tokio::test]
async fn blank_titles_and_attachment_names_are_refused() {
    let r = relay();
    assert_eq!(r.post("/sessions", ADMIN, "  \n ").await.status, 400);
    let (id, guest) = r.joined().await;
    for name in ["%20%20", "..", ".%20."] {
        assert_eq!(r.post(&format!("/sessions/{id}/attachments?name={name}"), &guest, "x").await.status, 400, "{name}");
    }
}

#[tokio::test]
async fn a_session_stops_accepting_messages_and_attachments_at_its_limits() {
    let r = relay_with(|limits| (limits.messages_per_session, limits.attachments_per_session) = (3, 1));
    let (id, guest) = r.joined().await; // Joining is message 1.
    let (files, messages) = (format!("/sessions/{id}/attachments?name=a.txt"), format!("/sessions/{id}/messages"));
    assert_eq!(r.post(&files, &guest, "x").await.status, 201);
    assert_eq!(r.post(&files, &guest, "x").await.text("error"), "attachment_limit");
    assert_eq!(r.post(&messages, &guest, "x").await.status, 201);
    assert_eq!(r.post(&messages, &guest, "x").await.text("error"), "message_limit");
    // It can still be closed.
    assert_eq!(r.post(&format!("/sessions/{id}/close"), &guest, "").await.status, 200);
}

#[tokio::test]
async fn closed_and_expired_sessions_cannot_be_reopened_or_closed_again() {
    let r = relay();
    let (a, _) = r.joined().await;
    r.post(&format!("/sessions/{a}/close"), ADMIN, "").await;
    let (b, _) = r.joined().await;
    assert_eq!(r.post(&format!("/sessions/{a}/invite"), ADMIN, "").await.status, 410);
    assert_eq!(r.post(&format!("/sessions/{a}/close"), ADMIN, "").await.status, 410);
    r.advance(r.app.limits.session_ttl_ms + 1000);
    assert_eq!(r.post(&format!("/sessions/{b}/invite"), ADMIN, "").await.status, 410);
    assert_eq!(r.post(&format!("/sessions/{b}/close"), ADMIN, "").await.status, 410);
}

#[tokio::test]
async fn a_failed_attachment_leaves_no_file_behind() {
    let r = relay();
    let (id, guest) = r.joined().await;
    let stored = Arc::new(OnceLock::new());
    r.hook({
        let (other, stored, id) = (relay(), stored.clone(), id.clone());
        move |point| {
            let (other, stored, id) = (other.clone(), stored.clone(), id.clone());
            async move {
                if let Point::AfterPutFile(file) = point {
                    assert!(other.app.store.get_file(&id, &file).await?.is_some());
                    stored.set(file).unwrap();
                    other.post(&format!("/sessions/{id}/close"), ADMIN, "").await;
                }
                Ok(())
            }
        }
    });
    assert_eq!(r.post(&format!("/sessions/{id}/attachments?name=a.txt"), &guest, "x").await.status, 410);
    assert_eq!(r.app.store.get_file(&id, stored.get().unwrap()).await.unwrap(), None);
}

#[tokio::test]
async fn oversized_or_unauthorized_bodies_are_refused_without_being_read_through() {
    let r = relay();
    let (id, _) = r.open().await;
    let attachment = format!("/sessions/{id}/attachments?name=a");
    for (path, declared, status) in [("/join", Some("102400"), 413), ("/join", None, 413), (&attachment, None, 401)] {
        let pulled = Arc::new(AtomicUsize::new(0));
        let counter = pulled.clone();
        let chunks = stream::iter((0..100).map(move |_| {
            counter.fetch_add(1, SeqCst);
            Ok::<_, std::io::Error>(Bytes::from_static(&[0; 1024]))
        }));
        let mut request = Request::post(format!("https://relay.test{path}"));
        if let Some(length) = declared {
            request = request.header("content-length", length);
        }
        assert_eq!(r.send(request.body(Body::from_stream(chunks)).unwrap()).await.status, status);
        assert!(pulled.load(SeqCst) <= 3);
    }
}

#[tokio::test]
async fn an_attachment_that_masking_makes_too_large_is_refused_and_not_stored() {
    let r = relay_with(|limits| limits.stored_attachment_bytes = 1000);
    let (id, guest) = r.joined().await;
    let stored = r.count_files();
    let path = format!("/sessions/{id}/attachments?name=a.txt");
    let refused = r.post(&path, &guest, "pwd=1 ".repeat(100)).await; // 600 bytes, 1500 once masked
    assert_eq!((refused.status, refused.text("error"), stored.load(SeqCst)), (413, "too_large", 0));
    assert_eq!(r.post(&path, &guest, "pwd=1 ".repeat(60)).await.status, 201);
    assert_eq!(stored.load(SeqCst), 1);
}

#[tokio::test]
async fn a_har_file_that_is_too_complex_is_refused_and_not_stored() {
    let r = relay();
    let (id, guest) = r.joined().await;
    let stored = r.count_files();
    let har = format!(r#"{{"log":[{}0]}}"#, "[],".repeat(300_000));
    let refused = r.post(&format!("/sessions/{id}/attachments?name=x.har"), &guest, har).await;
    assert_eq!((refused.status, refused.text("error"), stored.load(SeqCst)), (413, "too_complex", 0));
}

#[tokio::test]
async fn invisible_characters_are_removed_from_messages_and_titles() {
    let hidden = "\u{e0068}\u{e0069}\u{200b}";
    let r = relay();
    let (id, guest) = r.joined().await;
    let path = format!("/sessions/{id}/messages");
    assert_eq!(r.post(&path, &guest, hidden).await.text("error"), "empty_body");
    r.post(&path, &guest, format!("seen{hidden}")).await;
    assert_eq!(r.get(&path, ADMIN).await.messages("text").last(), Some(&"seen"));
    assert_eq!(r.post("/sessions", ADMIN, hidden).await.status, 400);
    let created = r.post("/sessions", ADMIN, format!("Checkout{hidden} hangs")).await;
    assert_eq!(created.text("title"), "Checkout hangs");
    assert_eq!(r.get(&format!("/sessions/{}", created.text("id")), ADMIN).await.text("title"), "Checkout hangs");
    assert_eq!(r.post("/join", NO_TOKEN, created.text("joinCode").to_owned()).await.text("title"), "Checkout hangs");
}

#[tokio::test]
async fn long_conversations_are_read_and_deleted_in_full() {
    // More than one transaction can delete.
    let r = relay();
    let (id, code) = r.open().await;
    for i in 0..105 {
        assert_eq!(r.post(&format!("/sessions/{id}/messages"), ADMIN, format!("{i}")).await.status, 201);
    }
    assert_eq!(r.get(&format!("/sessions/{id}/messages?all=true"), ADMIN).await.messages("text").len(), 105);
    assert_eq!(r.call("DELETE", &format!("/sessions/{id}"), ADMIN, "").await.status, 200);
    assert!(r.app.store.messages(&id, 0).await.unwrap().is_empty());
    assert_eq!(r.post("/join", NO_TOKEN, code).await.status, 403);
}

#[tokio::test]
async fn a_lost_storage_reply_does_not_burn_a_join_code_or_duplicate_a_message() {
    let r = relay();
    let drop_once = |target: &'static str| {
        let dropped = Arc::new(AtomicBool::new(false));
        r.hook(move |point| {
            let lost = matches!(&point, Point::AfterReply(path) if path == target) && !dropped.swap(true, SeqCst);
            async move { if lost { Err(StoreError::Other("reply lost".into())) } else { Ok(()) } }
        });
    };

    // Session creation survives a lost reply.
    drop_once("relay");
    let created = r.post("/sessions", ADMIN, "Checkout hangs").await;
    assert_eq!(created.status, 201);
    let (id, code) = (created.text("id").to_owned(), created.text("joinCode").to_owned());

    // Joining survives a lost transaction reply and returns a working token.
    drop_once("$batch");
    let joined = r.post("/join", NO_TOKEN, code).await;
    assert_eq!(joined.status, 200);
    let guest = joined.text("token").to_owned();
    assert_eq!(r.get(&format!("/sessions/{id}"), &guest).await.status, 200);

    // Posting a message survives a lost transaction reply without duplicating it or exposing writeId.
    let path = format!("/sessions/{id}/messages");
    drop_once("$batch");
    let sent = r.post(&path, &guest, "hello once").await;
    assert_eq!((sent.status, &sent.body["seq"]), (201, &json!(2)));
    let all = r.get(&format!("{path}?all=true"), ADMIN).await;
    assert_eq!(all.messages("text"), ["The guest agent joined.", "hello once"]);
    assert!(all.body["messages"].as_array().unwrap().iter().all(|m| m.get("writeId").is_none()));

    // Posting an attachment survives a lost transaction reply without duplicating it or deleting the file.
    drop_once("$batch");
    let attached = r.post(&format!("/sessions/{id}/attachments?name=a.txt"), &guest, "data").await;
    assert_eq!((attached.status, &attached.body["seq"]), (201, &json!(3)));
    assert_eq!(r.get(&format!("/sessions/{id}/attachments/{}", attached.text("attachmentId")), ADMIN).await.raw, b"data");
    assert_eq!(r.get(&format!("{path}?all=true"), ADMIN).await.messages("text").len(), 3);
}

#[tokio::test]
async fn an_attachment_with_an_uncertain_commit_keeps_its_file() {
    let r = relay();
    let (id, guest) = r.joined().await;
    let stored = Arc::new(OnceLock::new());
    r.hook({
        let stored = stored.clone();
        move |point| {
            let lost = match point {
                Point::AfterPutFile(file) => {
                    _ = stored.set(file);
                    false
                }
                Point::AfterReply(path) if path == "$batch" => true,
                _ => false,
            };
            async move { if lost { Err(StoreError::Other("reply lost".into())) } else { Ok(()) } }
        }
    });
    assert_eq!(r.post(&format!("/sessions/{id}/attachments?name=a.txt"), &guest, "keep").await.status, 500);
    // The transaction actually landed before its replies were lost, so the file must still be there.
    assert_eq!(r.app.store.get_file(&id, stored.get().unwrap()).await.unwrap(), Some(b"keep".to_vec()));
}
