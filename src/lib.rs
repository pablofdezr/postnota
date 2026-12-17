//! The site and the API of postnota: notes that can be read once.
//!
//! The browser encrypts and decrypts (`static/crypto.js`). The server stores bytes it cannot read,
//! hands them over once and forgets them.

mod limit;
mod pages;
pub mod store;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64ct::{Base64UrlUnpadded as B64, Encoding};
use limit::Limit;
use serde::{Deserialize, Serialize};
use std::{
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use store::{Hash, New, Opening, State as Note, Store, hash};

/// An encrypted note: 10,000 characters of any language fit.
const MAX_NOTE: usize = 48 * 1024;
const PUBLIC_KEY: usize = 32 + 1568;
const HOUR: i64 = 3600;
const LIFETIMES: [i64; 4] = [HOUR, 24 * HOUR, 7 * 24 * HOUR, 30 * 24 * HOUR];

#[derive(Clone)]
pub struct App(Arc<Inner>);

struct Inner {
    store: Mutex<Store>,
    limit: Mutex<Limit>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic while holding it leaves SQLite as it was: each change is a single statement.
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(i64::MAX)
}

impl App {
    pub fn new(store: Store) -> Self {
        Self(Arc::new(Inner {
            store: Mutex::new(store),
            limit: Mutex::new(Limit::default()),
        }))
    }

    /// Deletes what is due, now and every few seconds.
    pub async fn sweep(self) {
        let mut tick = tokio::time::interval(Duration::from_secs(10));
        loop {
            tick.tick().await;
            if let Err(e) = lock(&self.0.store).sweep(now()) {
                eprintln!("sweep: {e}");
            }
        }
    }

    pub fn router(self) -> Router {
        let api = Router::new()
            .route("/notes", post(create))
            .route("/notes/{id}", get(look).delete(delete))
            .route("/notes/{id}/open", post(open))
            .route("/notes/{id}/done", post(done))
            .route("/notes/{id}/answer", post(answer))
            .route("/health", get(health))
            .fallback(|| async { Failure::NotFound })
            .with_state(self)
            .layer(DefaultBodyLimit::max(MAX_NOTE / 3 * 4 + 4096))
            .layer(middleware::map_response(|mut r: Response| async {
                r.headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                r
            }));
        Router::new()
            .nest("/api", api)
            .merge(pages::routes())
            .layer(middleware::from_fn(
                |req: axum::extract::Request, next: Next| async {
                    let mut r = next.run(req).await;
                    let h = r.headers_mut();
                    for (name, value) in [
                        (
                            header::CONTENT_SECURITY_POLICY,
                            "default-src 'none'; script-src 'self'; style-src 'self'; \
                             font-src 'self'; img-src 'self'; connect-src 'self'; \
                             base-uri 'none'; form-action 'none'; frame-ancestors 'none'; \
                             require-trusted-types-for 'script'; trusted-types 'none'",
                        ),
                        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                        (header::REFERRER_POLICY, "no-referrer"),
                    ] {
                        h.insert(name, HeaderValue::from_static(value));
                    }
                    r
                },
            ))
    }
}

enum Failure {
    Bad(String),
    NotFound,
    Wrong(Option<i64>),
    Waiting,
    Answered,
    Opened(i64),
    Destroyed,
    TooMany,
    Full,
    Internal,
}

impl From<rusqlite::Error> for Failure {
    fn from(e: rusqlite::Error) -> Self {
        eprintln!("store: {e}");
        Self::Internal
    }
}

impl From<JsonRejection> for Failure {
    fn from(e: JsonRejection) -> Self {
        Self::Bad(e.body_text())
    }
}

impl From<Note> for Failure {
    fn from(s: Note) -> Self {
        match s {
            Note::Waiting => Self::Waiting,
            Note::Opened(at) => Self::Opened(at),
            Note::Destroyed => Self::Destroyed,
            Note::Ready => Self::Internal,
        }
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        use serde_json::json;
        let (status, body) = match self {
            Self::Bad(why) => (
                StatusCode::BAD_REQUEST,
                json!({"error": "bad_request", "message": why}),
            ),
            Self::NotFound => (StatusCode::NOT_FOUND, json!({"error": "not_found"})),
            Self::Wrong(left) => (
                StatusCode::FORBIDDEN,
                json!({"error": "wrong_key", "left": left}),
            ),
            Self::Waiting => (StatusCode::CONFLICT, json!({"error": "waiting"})),
            Self::Answered => (StatusCode::CONFLICT, json!({"error": "answered"})),
            Self::Opened(at) => (StatusCode::GONE, json!({"error": "opened", "at": at})),
            Self::Destroyed => (StatusCode::GONE, json!({"error": "destroyed"})),
            Self::TooMany => (StatusCode::TOO_MANY_REQUESTS, json!({"error": "too_many"})),
            Self::Full => (StatusCode::SERVICE_UNAVAILABLE, json!({"error": "full"})),
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": "internal"}),
            ),
        };
        (status, Json(body)).into_response()
    }
}

type Body<T> = Result<Json<T>, JsonRejection>;
type Answer<T> = Result<Json<T>, Failure>;

fn bytes(name: &str, text: &str) -> Result<Vec<u8>, Failure> {
    B64::decode_vec(text).map_err(|_| Failure::Bad(format!("`{name}` is not base64url")))
}

fn exactly<const N: usize>(name: &str, text: &str) -> Result<[u8; N], Failure> {
    bytes(name, text)?
        .try_into()
        .map_err(|_| Failure::Bad(format!("`{name}` must be {N} bytes")))
}

fn encrypted(text: &str) -> Result<Vec<u8>, Failure> {
    let body = bytes("body", text)?;
    if body.is_empty() || body.len() > MAX_NOTE {
        return Err(Failure::Bad("the note is empty or too long".into()));
    }
    Ok(body)
}

impl Inner {
    /// Behind Cloudflare, which is who writes this header. The address is only kept in memory,
    /// for ten minutes at most, to count.
    fn check_limit(&self, h: &HeaderMap) -> Result<(), Failure> {
        let who = h
            .get("cf-connecting-ip")
            .map(HeaderValue::as_bytes)
            .unwrap_or_default();
        if lock(&self.limit).allow(who, now()) {
            Ok(())
        } else {
            Err(Failure::TooMany)
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    /// The encrypted note. Without it, this is a request and `public` says who it is for.
    body: Option<String>,
    public: Option<String>,
    #[serde(default)]
    passphrase: bool,
    /// SHA-256 of what opens it.
    lock: String,
    /// SHA-256 of what deletes it.
    manage: String,
    /// Seconds until it expires.
    lifetime: i64,
}

#[derive(Serialize)]
struct Created {
    id: String,
    expires: i64,
}

async fn create(State(app): State<App>, headers: HeaderMap, body: Body<Create>) -> Answer<Created> {
    let Json(req) = body?;
    if !LIFETIMES.contains(&req.lifetime) {
        return Err(Failure::Bad(format!(
            "`lifetime` must be one of {LIFETIMES:?}"
        )));
    }
    let body = req.body.as_deref().map(encrypted).transpose()?;
    let public = req
        .public
        .as_deref()
        .map(|p| exactly::<PUBLIC_KEY>("public", p))
        .transpose()?;
    if body.is_some() == public.is_some() {
        return Err(Failure::Bad("either `body` or `public`".into()));
    }
    let (opens, manage) = (exactly("lock", &req.lock)?, exactly("manage", &req.manage)?);
    app.0.check_limit(&headers)?;

    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|_| Failure::Internal)?;
    let id = B64::encode_string(&id);
    let expires = now() + req.lifetime;
    let added = lock(&app.0.store).add(&New {
        id: &id,
        public: public.as_ref().map(<[u8; PUBLIC_KEY]>::as_slice),
        body: body.as_deref(),
        passphrase: req.passphrase && body.is_some(),
        lock: &opens,
        manage: &manage,
        expires,
    })?;
    if !added {
        return Err(Failure::Full);
    }
    Ok(Json(Created { id, expires }))
}

#[derive(Serialize)]
struct Seen {
    state: &'static str,
    at: Option<i64>,
    passphrase: bool,
    expires: i64,
    public: Option<String>,
}

/// What can be known without opening it. Link previews get this far and no further.
async fn look(State(app): State<App>, Path(id): Path<String>) -> Answer<Seen> {
    let n = lock(&app.0.store)
        .look(&id, now())?
        .ok_or(Failure::NotFound)?;
    let (state, at) = match n.state {
        Note::Waiting => ("waiting", None),
        Note::Ready => ("ready", None),
        Note::Opened(at) => ("opened", Some(at)),
        Note::Destroyed => ("destroyed", None),
    };
    Ok(Json(Seen {
        state,
        at,
        passphrase: n.passphrase,
        expires: n.expires,
        public: n.public.map(|p| B64::encode_string(&p)),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Open {
    access: String,
    claim: String,
}

#[derive(Serialize)]
struct Opened {
    body: String,
}

fn claim_hash(claim: &str) -> Result<Hash, Failure> {
    Ok(hash(&exactly::<32>("claim", claim)?))
}

async fn open(State(app): State<App>, Path(id): Path<String>, body: Body<Open>) -> Answer<Opened> {
    let Json(req) = body?;
    let access = exactly::<32>("access", &req.access)?;
    let claim = claim_hash(&req.claim)?;
    match lock(&app.0.store).take(&id, &access, &claim, now())? {
        None => Err(Failure::NotFound),
        Some(Opening::Body(b)) => Ok(Json(Opened {
            body: B64::encode_string(&b),
        })),
        Some(Opening::Wrong(left)) => Err(Failure::Wrong(left)),
        Some(Opening::No(state)) => Err(state.into()),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Done {
    claim: String,
}

async fn done(
    State(app): State<App>,
    Path(id): Path<String>,
    body: Body<Done>,
) -> Result<StatusCode, Failure> {
    let Json(req) = body?;
    lock(&app.0.store).done(&id, &claim_hash(&req.claim)?)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    body: String,
}

async fn answer(
    State(app): State<App>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Body<Reply>,
) -> Result<StatusCode, Failure> {
    let Json(req) = body?;
    let body = encrypted(&req.body)?;
    app.0.check_limit(&headers)?;
    match lock(&app.0.store).answer(&id, &body, now())? {
        None => Err(Failure::NotFound),
        Some(false) => Err(Failure::Answered),
        Some(true) => Ok(StatusCode::NO_CONTENT),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delete {
    token: String,
}

async fn delete(
    State(app): State<App>,
    Path(id): Path<String>,
    body: Body<Delete>,
) -> Result<StatusCode, Failure> {
    let Json(req) = body?;
    let token = exactly::<32>("token", &req.token)?;
    if lock(&app.0.store).delete(&id, &token, now())? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(Failure::NotFound)
    }
}

/// Touches the database too: a program that answers but cannot read notes is not well.
async fn health(State(app): State<App>) -> Result<&'static str, Failure> {
    lock(&app.0.store).look("", 0)?;
    Ok("ok")
}
