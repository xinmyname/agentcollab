//! Sessions and messages in Table Storage, attachments in Blob Storage, through their REST APIs.
//!
//! One table partition per session: a "meta" row plus one row per message. Keeping them together lets a
//! message and the session counters commit in one transaction.

use crate::crypto::new_id;
use aws_lc_rs::hmac;
use base64::{Engine, prelude::BASE64_STANDARD};
use chrono::{TimeDelta, Utc};
use reqwest::{Client, Method, StatusCode, header::HeaderMap};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{collections::HashMap, env, fmt, time::Duration};
use tokio::sync::{Mutex, OnceCell};

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Party {
    Developer,
    Guest,
    System,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Open,
    Closed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Session {
    #[serde(rename = "PartitionKey")]
    pub id: String,
    pub title: String,
    pub status: Status,
    pub created_at: String,
    pub expires_at: String,
    /// Empty when there is no outstanding join code.
    pub join_hash: String,
    pub join_expires_at: String,
    /// Empty until a guest has joined.
    pub guest_hash: String,
    pub last_seq: u64,
    pub attachments: u64,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Text,
    Attachment,
    Event,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Message {
    pub seq: u64,
    pub at: String,
    pub from: Party,
    pub kind: Kind,
    pub text: String,
    #[serde(flatten)]
    pub file: Option<File>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct File {
    pub attachment_id: String,
    pub name: String,
    pub size: u64,
}

pub struct Versioned {
    pub session: Session,
    pub etag: String,
}

#[derive(Debug)]
pub enum StoreError {
    /// Another writer changed the session first. Read it again and retry.
    Conflict,
    /// Storage refused the request.
    Status(u16, String),
    /// Storage could not be reached, or gave an answer that makes no sense.
    Other(String),
}

impl StoreError {
    fn is(&self, statuses: &[u16]) -> bool {
        matches!(self, StoreError::Status(status, _) if statuses.contains(status))
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            StoreError::Conflict => write!(f, "another writer changed the session first"),
            StoreError::Status(status, detail) => write!(f, "storage returned {status} for {detail}"),
            StoreError::Other(detail) => write!(f, "{detail}"),
        }
    }
}

impl From<reqwest::Error> for StoreError {
    fn from(error: reqwest::Error) -> Self {
        // The address is left out because it can carry a signature. The cause says what went wrong.
        let error = error.without_url();
        let cause = std::error::Error::source(&error).map(|e| format!(": {e}")).unwrap_or_default();
        StoreError::Other(format!("storage request failed: {error}{cause}"))
    }
}

impl From<serde_json::Error> for StoreError {
    fn from(error: serde_json::Error) -> Self {
        StoreError::Other(format!("unexpected answer from storage: {error}"))
    }
}

type Result<T> = std::result::Result<T, StoreError>;

const TABLE: &str = "relay";
const CONTAINER: &str = "attachments";
const API_VERSION: &str = "2020-12-06";
const META: &str = "meta";
const JSON: (&str, &str) = ("content-type", "application/json");

/// Encodes query parameters, with spaces as %20 because Table Storage does not promise to accept "+".
fn encode_query<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs).finish().replace('+', "%20")
}

fn message_key(seq: u64) -> String {
    format!("m{seq:08}")
}

fn row_path(id: &str, row_key: &str) -> String {
    format!("{TABLE}(PartitionKey='{id}',RowKey='{row_key}')")
}

fn session_row(session: &Session) -> Result<Value> {
    let mut row = serde_json::to_value(session)?;
    row["RowKey"] = META.into();
    Ok(row)
}

enum Auth {
    /// For the emulator: a signature added to every address, made from the account key.
    Signature(String),
    /// For Azure: tokens for the app's managed identity.
    Identity(Mutex<Option<Token>>),
}

struct Token {
    value: String,
    expires_at: i64,
}

struct Reply {
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name)?.to_str().ok().filter(|v| !v.is_empty())
    }
}

pub struct Store {
    client: Client,
    tables: String,
    blobs: String,
    auth: Auth,
    ready: OnceCell<()>,
    #[cfg(test)]
    pub hook: std::sync::Mutex<Option<Hook>>,
}

/// Points at which tests can step in, to act at an awkward moment or to fail an operation.
#[cfg(test)]
pub enum Point {
    MessagesListed,
    BeforePutFile,
    AfterPutFile(String),
    BeforeDelete(String),
    AfterReply(String),
}
#[cfg(test)]
pub type Hook = std::sync::Arc<dyn Fn(Point) -> futures_util::future::BoxFuture<'static, Result<()>> + Send + Sync>;

impl Store {
    pub fn from_env() -> std::result::Result<Store, String> {
        if let Ok(connection) = env::var("STORAGE_CONNECTION_STRING") {
            return Store::from_connection_string(&connection);
        }
        let account = env::var("STORAGE_ACCOUNT_NAME").map_err(|_| "Set STORAGE_ACCOUNT_NAME or STORAGE_CONNECTION_STRING")?;
        let endpoint = |service| format!("https://{account}.{service}.core.windows.net");
        Ok(Store::new(endpoint("table"), endpoint("blob"), Auth::Identity(Mutex::new(None))))
    }

    /// Only for the emulator and tests. In Azure the app has no account key.
    pub fn from_connection_string(connection: &str) -> std::result::Result<Store, String> {
        // The emulator's public, fixed account.
        const EMULATOR: &str = "AccountName=devstoreaccount1;AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==;BlobEndpoint=http://127.0.0.1:10000/devstoreaccount1;TableEndpoint=http://127.0.0.1:10002/devstoreaccount1";
        let connection = if connection.trim_end_matches(';') == "UseDevelopmentStorage=true" { EMULATOR } else { connection };
        let parts: HashMap<&str, &str> = connection.split(';').filter_map(|part| part.split_once('=')).collect();
        let part = |name: &str| parts.get(name).map(|v| v.trim_end_matches('/')).ok_or(format!("STORAGE_CONNECTION_STRING has no {name}"));
        let signature = account_signature(part("AccountName")?, parts.get("AccountKey").copied().unwrap_or_default())?;
        Ok(Store::new(part("TableEndpoint")?.to_owned(), part("BlobEndpoint")?.to_owned(), Auth::Signature(signature)))
    }

    fn new(tables: String, blobs: String, auth: Auth) -> Store {
        Store {
            client: Client::builder().timeout(Duration::from_secs(30)).build().expect("a valid HTTP client"),
            tables,
            blobs,
            auth,
            ready: OnceCell::new(),
            #[cfg(test)]
            hook: Default::default(),
        }
    }

    #[cfg(test)]
    async fn at(&self, point: Point) -> Result<()> {
        let hook = self.hook.lock().unwrap().clone();
        match hook {
            Some(hook) => hook(point).await,
            None => Ok(()),
        }
    }

    // --- Requests --------------------------------------------------------------

    /// Sends a request, retrying when storage is briefly unavailable. `path` may contain a query.
    async fn send(&self, method: Method, base: &str, path: &str, headers: &[(&str, &str)], body: Vec<u8>) -> Result<Reply> {
        let mut delays = [250, 1000, 4000].into_iter();
        loop {
            let result = self.send_once(method.clone(), base, path, headers, body.clone()).await;
            let transient = match &result {
                Err(StoreError::Status(status, _)) => matches!(status, 408 | 429 | 500 | 502..=504),
                Err(StoreError::Other(_)) => true,
                _ => false,
            };
            match delays.next() {
                Some(delay) if transient => tokio::time::sleep(Duration::from_millis(delay)).await,
                _ => return result,
            }
        }
    }

    async fn send_once(&self, method: Method, base: &str, path: &str, headers: &[(&str, &str)], body: Vec<u8>) -> Result<Reply> {
        let mut url = format!("{base}/{path}");
        let mut bearer = None;
        match &self.auth {
            Auth::Signature(signature) => {
                url.push(if path.contains('?') { '&' } else { '?' });
                url.push_str(signature);
            }
            Auth::Identity(token) => bearer = Some(self.token(token).await?),
        }
        let mut request = self
            .client
            .request(method.clone(), url)
            .header("x-ms-version", API_VERSION)
            .header("x-ms-date", Utc::now().format("%a, %d %b %Y %H:%M:%S GMT").to_string())
            .header("accept", "application/json;odata=nometadata")
            .header("dataserviceversion", "3.0;NetFx")
            .header("content-length", body.len())
            .body(body);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        if let Some(token) = bearer {
            request = request.bearer_auth(token);
        }
        let response = request.send().await?;
        let (status, headers) = (response.status(), response.headers().clone());
        let reply = Reply { headers, body: response.bytes().await?.into() };
        if status.is_success() {
            #[cfg(test)]
            self.at(Point::AfterReply(path.into())).await?;
            return Ok(reply);
        }
        let resource = path.split('?').next().unwrap_or_default();
        let code = reply.header("x-ms-error-code").unwrap_or("no error code");
        Err(StoreError::Status(status.as_u16(), format!("{method} {resource} ({code})")))
    }

    /// Gets a token from the endpoint that Azure Functions gives the app, and keeps it until it is nearly due.
    async fn token(&self, cached: &Mutex<Option<Token>>) -> Result<String> {
        let mut cached = cached.lock().await;
        if let Some(token) = cached.as_ref().filter(|t| t.expires_at - 300 > Utc::now().timestamp()) {
            return Ok(token.value.clone());
        }
        let setting = |name: &str| env::var(name).map_err(|_| StoreError::Other(format!("no managed identity: {name} is not set")));
        let token = self.fetch_token(&setting("IDENTITY_ENDPOINT")?, &setting("IDENTITY_HEADER")?, &setting("AZURE_CLIENT_ID")?).await?;
        let value = token.value.clone();
        *cached = Some(token);
        Ok(value)
    }

    async fn fetch_token(&self, endpoint: &str, header: &str, client_id: &str) -> Result<Token> {
        #[derive(Deserialize)]
        struct Answer {
            access_token: String,
            /// Unix time, as a string or a number.
            expires_on: Value,
        }
        let query = encode_query([("api-version", "2019-08-01"), ("resource", "https://storage.azure.com/"), ("client_id", client_id)]);
        let response = self.client.get(format!("{endpoint}?{query}")).header("x-identity-header", header).send().await?;
        if response.status() != StatusCode::OK {
            return Err(StoreError::Other(format!("the managed identity endpoint returned {}", response.status().as_u16())));
        }
        let answer: Answer = serde_json::from_slice(&response.bytes().await?)?;
        let expires_at = answer.expires_on.as_i64().or_else(|| answer.expires_on.as_str()?.parse().ok()).unwrap_or(0);
        Ok(Token { value: answer.access_token, expires_at })
    }

    /// Runs all the operations or none of them. They must share a partition, and number at most 100.
    async fn transaction(&self, operations: &[(Method, String, Option<&str>, Option<Value>)]) -> Result<()> {
        let boundary = new_id();
        let mut body = format!("--batch_{boundary}\r\nContent-Type: multipart/mixed; boundary=changeset_{boundary}\r\n\r\n");
        for (method, path, etag, row) in operations {
            body += &format!("--changeset_{boundary}\r\nContent-Type: application/http\r\nContent-Transfer-Encoding: binary\r\n\r\n");
            body += &format!(
                "{method} {}/{path} HTTP/1.1\r\nAccept: application/json;odata=nometadata\r\nDataServiceVersion: 3.0;\r\nPrefer: return-no-content\r\n",
                self.tables
            );
            if let Some(etag) = etag {
                body += &format!("If-Match: {etag}\r\n");
            }
            if let Some(row) = row {
                body += &format!("Content-Type: application/json\r\n\r\n{row}\r\n");
            } else {
                body += "\r\n";
            }
        }
        body += &format!("--changeset_{boundary}--\r\n--batch_{boundary}--\r\n");
        let content_type = format!("multipart/mixed; boundary=batch_{boundary}");
        let reply = self.send(Method::POST, &self.tables, "$batch", &[("content-type", &content_type)], body.into_bytes()).await?;
        // The reply itself says 202 whatever happened. Each operation has its own status inside.
        let text = String::from_utf8_lossy(&reply.body);
        let statuses: Vec<u16> = text.lines().filter_map(|line| line.strip_prefix("HTTP/1.1 ")?.get(..3)?.parse().ok()).collect();
        match statuses.iter().find(|s| **s >= 300) {
            Some(status) => Err(StoreError::Status(*status, "a transaction".into())),
            None if statuses.is_empty() => Err(StoreError::Other("storage did not say whether a transaction succeeded".into())),
            None => Ok(()),
        }
    }

    async fn query<T: DeserializeOwned>(&self, filter: &str) -> Result<Vec<T>> {
        #[derive(Deserialize)]
        struct Page<T> {
            value: Vec<T>,
        }
        let mut rows = Vec::new();
        let mut next: Vec<(&str, String)> = Vec::new();
        loop {
            let query = encode_query([("$filter", filter)].into_iter().chain(next.iter().map(|(k, v)| (*k, v.as_str()))));
            let reply = self.send(Method::GET, &self.tables, &format!("{TABLE}()?{query}"), &[], vec![]).await?;
            rows.extend(serde_json::from_slice::<Page<T>>(&reply.body)?.value);
            next = [("NextPartitionKey", "x-ms-continuation-nextpartitionkey"), ("NextRowKey", "x-ms-continuation-nextrowkey")]
                .into_iter()
                .filter_map(|(name, header)| Some((name, reply.header(header)?.to_owned())))
                .collect();
            if next.is_empty() {
                return Ok(rows);
            }
        }
    }

    /// Creates the table and container on first use.
    async fn init(&self) -> Result<()> {
        let exists = |result: Result<Reply>| match result {
            Err(e) if !e.is(&[409]) => Err(e),
            _ => Ok(()),
        };
        self.ready
            .get_or_try_init(|| async {
                let table = json!({ "TableName": TABLE }).to_string().into_bytes();
                exists(self.send(Method::POST, &self.tables, "Tables", &[JSON], table).await)?;
                exists(self.send(Method::PUT, &self.blobs, &format!("{CONTAINER}?restype=container"), &[], vec![]).await)
            })
            .await
            .copied()
    }

    async fn row(&self, id: &str, row_key: &str) -> Result<Option<Value>> {
        match self.send(Method::GET, &self.tables, &row_path(id, row_key), &[], vec![]).await {
            Err(e) if e.is(&[404]) => Ok(None),
            reply => Ok(Some(serde_json::from_slice(&reply?.body)?)),
        }
    }

    // --- Operations ------------------------------------------------------------

    pub async fn create(&self, session: &Session) -> Result<()> {
        self.init().await?;
        let row = session_row(session)?.to_string().into_bytes();
        match self.send(Method::POST, &self.tables, TABLE, &[JSON, ("prefer", "return-no-content")], row).await {
            Ok(_) => Ok(()),
            // A lost reply leaves the row in place; a retry then gets 409.
            Err(e) if e.is(&[409]) => match self.get(&session.id).await? {
                Some(stored) if stored.session.join_hash == session.join_hash => Ok(()),
                _ => Err(e),
            },
            Err(e) => Err(e),
        }
    }

    pub async fn get(&self, id: &str) -> Result<Option<Versioned>> {
        self.init().await?;
        let reply = match self.send(Method::GET, &self.tables, &row_path(id, META), &[], vec![]).await {
            Err(e) if e.is(&[404]) => return Ok(None),
            reply => reply?,
        };
        let etag = reply.header("etag").ok_or(StoreError::Other("storage sent no etag".into()))?.to_owned();
        Ok(Some(Versioned { session: serde_json::from_slice(&reply.body)?, etag }))
    }

    /// Atomically writes the session and its new message, if the session is still at `etag`.
    pub async fn commit(&self, session: &Session, etag: &str, message: &Message) -> Result<()> {
        let key = message_key(message.seq);
        let write_id = new_id();
        let mut row = serde_json::to_value(message)?;
        row["PartitionKey"] = session.id.as_str().into();
        row["RowKey"] = key.as_str().into();
        row["writeId"] = write_id.as_str().into();
        let result = self
            .transaction(&[
                (Method::PUT, row_path(&session.id, META), Some(etag), Some(session_row(session)?)),
                (Method::POST, TABLE.into(), None, Some(row)),
            ])
            .await;
        match result {
            // A lost reply leaves the transaction applied; the retry then gets 409 or 412.
            Err(e) if e.is(&[404, 409, 412]) => match self.row(&session.id, &key).await? {
                Some(stored) if stored["writeId"].as_str() == Some(&write_id) => Ok(()),
                _ => Err(StoreError::Conflict),
            },
            result => result,
        }
    }

    pub async fn messages(&self, id: &str, after: u64) -> Result<Vec<Message>> {
        // The upper bound stops short of the "meta" row.
        let filter = format!("PartitionKey eq '{id}' and RowKey gt '{}' and RowKey lt 'ma'", message_key(after));
        self.query(&filter).await
    }

    pub async fn list(&self) -> Result<Vec<Session>> {
        self.init().await?;
        let mut sessions: Vec<Session> = self.query(&format!("RowKey eq '{META}'")).await?;
        sessions.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(sessions)
    }

    pub async fn put_file(&self, id: &str, file_id: &str, data: Vec<u8>) -> Result<()> {
        #[cfg(test)]
        self.at(Point::BeforePutFile).await?;
        let headers = [("x-ms-blob-type", "BlockBlob"), ("content-type", "application/octet-stream")];
        self.send(Method::PUT, &self.blobs, &format!("{CONTAINER}/{id}/{file_id}"), &headers, data).await?;
        #[cfg(test)]
        self.at(Point::AfterPutFile(file_id.into())).await?;
        Ok(())
    }

    pub async fn get_file(&self, id: &str, file_id: &str) -> Result<Option<Vec<u8>>> {
        match self.send(Method::GET, &self.blobs, &format!("{CONTAINER}/{id}/{file_id}"), &[], vec![]).await {
            Err(e) if e.is(&[404]) => Ok(None),
            reply => Ok(Some(reply?.body)),
        }
    }

    pub async fn delete_file(&self, id: &str, file_id: &str) -> Result<()> {
        self.remove(&self.blobs, &format!("{CONTAINER}/{id}/{file_id}"), &[]).await
    }

    /// Closes the session first, so that nothing can be added behind the delete and outlive it. The meta
    /// row goes last, so an interrupted delete is still listed and can be retried. Safe to run twice at once.
    pub async fn delete(&self, id: &str) -> Result<()> {
        #[cfg(test)]
        self.at(Point::BeforeDelete(id.into())).await?;
        self.seal(id).await?;
        for file_id in self.files(id).await? {
            self.delete_file(id, &file_id).await?;
        }
        let messages = self.messages(id, 0).await?;
        #[cfg(test)]
        self.at(Point::MessagesListed).await?;
        for batch in messages.chunks(100) {
            let rows: Vec<String> = batch.iter().map(|m| row_path(id, &message_key(m.seq))).collect();
            let operations: Vec<_> = rows.iter().map(|row| (Method::DELETE, row.clone(), Some("*"), None)).collect();
            match self.transaction(&operations).await {
                // Another delete got to some of these first, which fails the whole batch.
                Err(e) if e.is(&[404]) => {
                    for row in rows {
                        self.delete_row(&row).await?;
                    }
                }
                result => result?,
            }
        }
        self.delete_row(&row_path(id, META)).await
    }

    /// Closes the session and revokes all guest access. Commits based on earlier state then conflict.
    async fn seal(&self, id: &str) -> Result<()> {
        while let Some(Versioned { mut session, etag }) = self.get(id).await? {
            if session.status == Status::Closed && session.guest_hash.is_empty() && session.join_hash.is_empty() {
                break;
            }
            session.status = Status::Closed;
            session.guest_hash.clear();
            session.join_hash.clear();
            let row = session_row(&session)?.to_string().into_bytes();
            match self.send(Method::PUT, &self.tables, &row_path(id, META), &[JSON, ("if-match", &etag)], row).await {
                // Someone else changed or removed the session: look again.
                Err(e) if e.is(&[404, 412]) => continue,
                result => return result.map(drop),
            }
        }
        Ok(())
    }

    /// Lists the IDs of a session's files.
    async fn files(&self, id: &str) -> Result<Vec<String>> {
        let mut found = Vec::new();
        let mut marker = String::new();
        loop {
            let query = encode_query([("marker", marker.as_str())]);
            let path = format!("{CONTAINER}?restype=container&comp=list&prefix={id}/&{query}");
            let reply = self.send(Method::GET, &self.blobs, &path, &[], vec![]).await?;
            let xml = String::from_utf8_lossy(&reply.body);
            // The app chose these names, which are hexadecimal, so there is nothing to unescape.
            let prefix = format!("<Name>{id}/");
            found.extend(xml.split(&prefix).skip(1).filter_map(|rest| Some(rest.split_once("</Name>")?.0.to_owned())));
            marker =
                xml.split_once("<NextMarker>").and_then(|(_, rest)| rest.split_once("</NextMarker>")).map_or(String::new(), |(m, _)| m.to_owned());
            if marker.is_empty() {
                return Ok(found);
            }
        }
    }

    async fn delete_row(&self, row: &str) -> Result<()> {
        self.remove(&self.tables, row, &[("if-match", "*")]).await
    }

    /// Deletes something that may already be gone.
    async fn remove(&self, base: &str, path: &str, headers: &[(&str, &str)]) -> Result<()> {
        match self.send(Method::DELETE, base, path, headers, vec![]).await {
            Err(e) if !e.is(&[404]) => Err(e),
            _ => Ok(()),
        }
    }
}

/// Makes a shared access signature for the whole account, valid for a year.
fn account_signature(account: &str, key: &str) -> std::result::Result<String, String> {
    let key = BASE64_STANDARD.decode(key).map_err(|_| "AccountKey is not valid base64")?;
    let expiry = (Utc::now() + TimeDelta::days(365)).format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let (permissions, services, types) = ("rwdlacu", "bt", "sco");
    // The blank lines are the start time, allowed addresses, protocol and encryption scope.
    let to_sign = format!("{account}\n{permissions}\n{services}\n{types}\n\n{expiry}\n\n\n{API_VERSION}\n\n");
    let signature = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &key), to_sign.as_bytes());
    let signature = BASE64_STANDARD.encode(signature);
    Ok(encode_query([("sv", API_VERSION), ("ss", services), ("srt", types), ("sp", permissions), ("se", &expiry), ("sig", &signature)]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        thread,
    };

    #[tokio::test]
    async fn identity_token_404_is_not_treated_as_missing_storage_data() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|n| n > 0) {
                    if line.trim().is_empty() {
                        break;
                    }
                    line.clear();
                }
                _ = write!(reader.into_inner(), "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            }
        });
        let store = Store::new(String::new(), String::new(), Auth::Identity(Mutex::new(None)));
        let secret = "super-secret-identity-header";
        let Err(error) = store.fetch_token(&endpoint, secret, "client-id").await else {
            panic!("expected an error from a 404 identity endpoint");
        };
        assert!(!error.is(&[404]));
        assert!(matches!(error, StoreError::Other(_)), "got {error:?}");
        let text = error.to_string();
        assert!(text.contains("404"), "{text}");
        assert!(!text.contains(secret), "{text}");
    }
}
