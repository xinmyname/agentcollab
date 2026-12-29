//! The relay, as a custom handler: the Azure Functions host starts this program and passes requests on to it.

mod app;
mod config;
mod crypto;
mod har;
mod redact;
mod store;

use app::{App, internal_error};
use axum::{
    Json, Router,
    body::Body,
    extract::State,
    http::{Method, Request, StatusCode},
    response::{IntoResponse, Response},
};
use http_body_util::BodyExt;
use serde_json::json;
use std::{env, net::Ipv4Addr, sync::Arc};
use tokio::net::TcpListener;

// One thread is enough, because requests mostly wait. It also keeps memory use down.
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port: u16 = env::var("FUNCTIONS_CUSTOMHANDLER_PORT")
        .map_err(|_| "The Functions host sets FUNCTIONS_CUSTOMHANDLER_PORT. Run it with scripts/dev.sh.")?
        .parse()?;
    // Set by Azure to the app's real hostname, and by Core Tools to localhost:<port>. The request's own
    // address is no substitute, because the host replaces it with this program's internal one.
    let base_url = env::var("WEBSITE_HOSTNAME").ok().map(|name| format!("{}://{name}", if name.starts_with("localhost") { "http" } else { "https" }));
    let app = App {
        store: store::Store::from_env()?,
        admin_key_hash: env::var("ADMIN_KEY_SHA256").unwrap_or_default(),
        guest_instructions: include_str!("../../instructions/guest.md"),
        base_url,
        limits: config::Limits::default(),
        now: Box::new(|| chrono::Utc::now().timestamp_millis()),
        join_attempts: Default::default(),
        masking: Default::default(),
    };
    let router = Router::new().fallback(serve).with_state(Arc::new(app));
    axum::serve(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?, router).await?;
    Ok(())
}

async fn serve(State(app): State<Arc<App>>, request: Request<Body>) -> Response {
    // In a task of its own, so that a caller who disconnects cannot stop an operation halfway.
    let task = tokio::spawn(async move {
        let (parts, mut body) = request.into_parts();
        // The host calls the timer function by its name. It adds this header to everything it passes on from
        // outside, so nobody else can start a purge.
        let from_outside = parts.headers.contains_key("x-forwarded-host");
        let reply = if parts.method == Method::POST && parts.uri.path() == "/purge" && !from_outside {
            purge(&app).await
        } else {
            app.handle(&parts, &mut body).await
        };
        // Discard whatever was left unread, because the host reports a 500 if the reply arrives while it is
        // still sending the body. FUNCTIONS_REQUEST_BODY_SIZE_LIMIT bounds how much there can be.
        while let Some(Ok(_)) = body.frame().await {}
        reply
    });
    task.await.unwrap_or_else(|_| internal_error())
}

/// Runs the daily purge, and answers in the form that the host expects from a function that is not HTTP.
async fn purge(app: &App) -> Response {
    match app.purge().await {
        Ok(result) => {
            if !result.failed.is_empty() {
                eprintln!("Error: could not purge {} sessions, will retry tomorrow: {}", result.failed.len(), result.failed.join(", "));
            }
            let log = format!("Purged {} expired sessions", result.purged);
            Json(json!({ "Outputs": {}, "Logs": [log], "ReturnValue": null })).into_response()
        }
        Err(error) => {
            eprintln!("Error: the purge failed: {error}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}
