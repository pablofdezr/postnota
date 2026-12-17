//! The page and what it needs, all inside the program.

use axum::{
    Router,
    http::{HeaderName, HeaderValue, header},
    response::{Html, IntoResponse},
    routing::get,
};
use std::hash::{DefaultHasher, Hash, Hasher};

const PAGE: &str = include_str!("../static/index.html");
const APP: &str = include_str!("../static/app.js");
/// `no-transform`: so that Cloudflare does not add its analytics to a page where secrets are written.
const PAGE_CACHE: &str = "no-cache, no-transform";
const FOREVER: &str = "public, max-age=31536000, immutable";

const JS: &str = "text/javascript; charset=utf-8";
const SVG: &str = "image/svg+xml";
const FONT: &str = "font/woff2";
const ASSETS: [(&str, &str, &[u8]); 9] = [
    (
        "/style.css",
        "text/css; charset=utf-8",
        include_bytes!("../static/style.css"),
    ),
    ("/crypto.js", JS, include_bytes!("../static/crypto.js")),
    (
        "/postcifra.js",
        JS,
        include_bytes!("../static/postcifra.js"),
    ),
    (
        "/geist.woff2",
        FONT,
        include_bytes!("../static/geist.woff2"),
    ),
    (
        "/geist-mono.woff2",
        FONT,
        include_bytes!("../static/geist-mono.woff2"),
    ),
    (
        "/chevron-down.svg",
        SVG,
        include_bytes!("../static/chevron-down.svg"),
    ),
    ("/icon.svg", SVG, include_bytes!("../static/icon.svg")),
    ("/logo.svg", SVG, include_bytes!("../static/logo.svg")),
    (
        "/logo-dark.svg",
        SVG,
        include_bytes!("../static/logo-dark.svg"),
    ),
];

pub(crate) fn routes() -> Router {
    // The address of each file changes with the contents, so that a visitor never mixes the page
    // of one version with the script of another.
    let mut h = DefaultHasher::new();
    (PAGE, APP, ASSETS).hash(&mut h);
    let version = format!("{:016x}", h.finish());
    let page = PAGE.replace("{v}", &version);
    let app = APP.replace("{v}", &version);

    let mut r = Router::new().route(
        "/app.js",
        get(move || {
            let app = app.clone();
            async move {
                (
                    [(header::CONTENT_TYPE, JS), (header::CACHE_CONTROL, FOREVER)],
                    app,
                )
            }
        }),
    );
    for (path, kind, body) in ASSETS {
        r = r.route(
            path,
            get(move || async move {
                (
                    [
                        (header::CONTENT_TYPE, kind),
                        (header::CACHE_CONTROL, FOREVER),
                    ],
                    body,
                )
            }),
        );
    }
    // The same page for every address: the script looks at which one it is.
    for path in ["/", "/n/{id}", "/r/{id}", "/x/{id}", "/m/{id}"] {
        let page = page.clone();
        r = r.route(
            path,
            get(move || async move {
                let mut res = ([(header::CACHE_CONTROL, PAGE_CACHE)], Html(page)).into_response();
                if path != "/" {
                    res.headers_mut().insert(
                        HeaderName::from_static("x-robots-tag"),
                        HeaderValue::from_static("noindex"),
                    );
                }
                res
            }),
        );
    }
    r
}
