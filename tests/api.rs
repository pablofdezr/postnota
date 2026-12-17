//! The API from the outside, the way the page uses it.
#![allow(clippy::unwrap_used)]

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use base64ct::{Base64UrlUnpadded as B64, Encoding};
use postnota::{
    App,
    store::{Store, hash},
};
use serde_json::{Value, json};
use tower::ServiceExt;

fn app() -> Router {
    App::new(Store::in_memory().unwrap()).router()
}

async fn send(app: &Router, method: &str, path: &str, body: Value) -> (u16, Value) {
    let req = Request::builder()
        .method(method)
        .uri(format!("/api/notes{path}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.headers()["cache-control"], "no-store");
    let status = res.status().as_u16();
    let b = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

fn b64(b: &[u8]) -> String {
    B64::encode_string(b)
}

/// What opens the note, what deletes it, and two readers.
const ACCESS: [u8; 32] = [1; 32];
const MANAGE: [u8; 32] = [2; 32];
const ME: [u8; 32] = [3; 32];
const OTHER: [u8; 32] = [4; 32];

fn note(passphrase: bool) -> Value {
    json!({"body": b64(b"sealed"), "passphrase": passphrase, "lock": b64(&hash(&ACCESS)),
           "manage": b64(&hash(&MANAGE)), "lifetime": 3600})
}

async fn create(app: &Router, body: Value) -> String {
    let (status, v) = send(app, "POST", "", body).await;
    assert_eq!(status, 200, "{v}");
    format!("/{}", v["id"].as_str().unwrap())
}

async fn open(app: &Router, id: &str, access: &[u8], who: &[u8]) -> (u16, Value) {
    let body = json!({"access": b64(access), "claim": b64(who)});
    send(app, "POST", &format!("{id}/open"), body).await
}

#[tokio::test]
async fn a_note_is_handed_over_once() {
    let app = app();
    let id = create(&app, note(false)).await;
    // Looking, as link previews do, opens nothing.
    for _ in 0..3 {
        let (status, v) = send(&app, "GET", &id, Value::Null).await;
        assert_eq!((status, &v["state"]), (200, &json!("ready")));
        assert!(v.get("body").is_none());
    }
    // A wrong key does not spend it, however many times.
    for _ in 0..20 {
        let (status, v) = open(&app, &id, &[9; 32], &OTHER).await;
        assert_eq!((status, &v["left"]), (403, &Value::Null));
    }
    let (status, v) = open(&app, &id, &ACCESS, &ME).await;
    assert_eq!((status, &v["body"]), (200, &json!(b64(b"sealed"))));
    let (status, v) = open(&app, &id, &ACCESS, &OTHER).await;
    assert_eq!((status, &v["error"]), (410, &json!("opened")));

    let done = json!({"claim": b64(&ME)});
    assert_eq!(send(&app, "POST", &format!("{id}/done"), done).await.0, 204);
    assert_eq!(open(&app, &id, &ACCESS, &ME).await.0, 410);
    let (_, v) = send(&app, "GET", &id, Value::Null).await;
    assert_eq!(v["state"], "opened");
    assert!(v["at"].as_i64().unwrap() > 0);
}

#[tokio::test]
async fn of_many_readers_at_once_only_one_gets_it() {
    let app = app();
    let id = create(&app, note(false)).await;
    let tasks: Vec<_> = (0..50u8)
        .map(|i| {
            let (app, id) = (app.clone(), id.clone());
            tokio::spawn(async move { open(&app, &id, &ACCESS, &[i; 32]).await.0 })
        })
        .collect();
    let mut won = 0;
    for t in tasks {
        won += usize::from(t.await.unwrap() == 200);
    }
    assert_eq!(won, 1);
}

#[tokio::test]
async fn ten_wrong_passphrases_destroy_it() {
    let app = app();
    let id = create(&app, note(true)).await;
    for left in (0..10).rev() {
        let (status, v) = open(&app, &id, &[9; 32], &ME).await;
        assert_eq!((status, &v["left"]), (403, &json!(left)));
    }
    let (status, v) = open(&app, &id, &ACCESS, &ME).await;
    assert_eq!((status, &v["error"]), (410, &json!("destroyed")));
}

#[tokio::test]
async fn a_request_is_answered_once_and_opened_once() {
    let app = app();
    let public = vec![7u8; 1600];
    let ask = json!({"public": b64(&public), "lock": b64(&hash(&ACCESS)),
                     "manage": b64(&hash(&MANAGE)), "lifetime": 86400});
    let id = create(&app, ask).await;
    let (_, v) = send(&app, "GET", &id, Value::Null).await;
    assert_eq!(
        (&v["state"], &v["public"]),
        (&json!("waiting"), &json!(b64(&public)))
    );
    assert_eq!(open(&app, &id, &ACCESS, &ME).await.0, 409);

    let answer = |text: &[u8]| json!({"body": b64(text)});
    let path = format!("{id}/answer");
    assert_eq!(send(&app, "POST", &path, answer(b"one")).await.0, 204);
    assert_eq!(send(&app, "POST", &path, answer(b"two")).await.0, 409);
    let (status, v) = open(&app, &id, &ACCESS, &ME).await;
    assert_eq!((status, &v["body"]), (200, &json!(b64(b"one"))));
    assert_eq!(send(&app, "POST", &path, answer(b"three")).await.0, 409);

    // A note is not a request: nobody can write in it.
    let id = create(&app, note(false)).await;
    assert_eq!(
        send(&app, "POST", &format!("{id}/answer"), answer(b"x"))
            .await
            .0,
        404
    );
}

#[tokio::test]
async fn only_its_people_can_delete_it() {
    let app = app();
    for (token, status) in [(OTHER, 404), (MANAGE, 204), (ACCESS, 204)] {
        let id = create(&app, note(false)).await;
        let (got, _) = send(&app, "DELETE", &id, json!({"token": b64(&token)})).await;
        assert_eq!(got, status);
        let (left, _) = send(&app, "GET", &id, Value::Null).await;
        assert_eq!(left, if status == 204 { 404 } else { 200 });
    }
}

#[tokio::test]
async fn what_does_not_make_sense_is_refused() {
    let app = app();
    let with = |key: &str, value: Value| {
        let mut v = note(false);
        v[key] = value;
        v
    };
    for bad in [
        with("lifetime", json!(5)),
        with("lifetime", json!(i64::MAX)),
        with("lock", json!("AAAA")),
        with("body", json!("not base64!")),
        with("body", json!("")),
        with("body", json!(b64(&vec![0; 48 * 1024 + 1]))),
        with("body", Value::Null),
        with("public", json!(b64(&[7; 1600]))),
        with("surprise", json!(1)),
        json!([]),
    ] {
        assert_eq!(send(&app, "POST", "", bad).await.0, 400);
    }
    assert_eq!(
        send(
            &app,
            "POST",
            "",
            with("body", json!(b64(&vec![0; 48 * 1024])))
        )
        .await
        .0,
        200
    );
    assert_eq!(send(&app, "GET", "/nothing", Value::Null).await.0, 404);
}

#[tokio::test]
async fn pages() {
    let app = app();
    let get = |path: &'static str| {
        let app = app.clone();
        async move {
            app.oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap()
        }
    };
    for path in ["/", "/n/abc", "/r/abc", "/x/abc", "/m/abc"] {
        let r = get(path).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers().contains_key("x-robots-tag"), path != "/");
        assert_eq!(r.headers()["referrer-policy"], "no-referrer");
        assert!(
            r.headers()["content-security-policy"]
                .to_str()
                .unwrap()
                .contains("default-src 'none'")
        );
    }
    for path in [
        "/app.js",
        "/crypto.js",
        "/postcifra.js",
        "/style.css",
        "/logo.svg",
        "/icon.svg",
    ] {
        let r = get(path).await;
        assert_eq!(r.status(), StatusCode::OK, "{path}");
        let b = to_bytes(r.into_body(), usize::MAX).await.unwrap();
        assert!(
            !String::from_utf8(b.to_vec()).unwrap().contains("{v}"),
            "{path}"
        );
    }
    assert_eq!(get("/api/health").await.status(), StatusCode::OK);
}
