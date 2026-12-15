//! Caching keeps free APIs from being hammered during repeated runs. It must
//! serve a second identical request without touching the network, respect TTL,
//! and never be consulted when the user asks for fresh data.

use std::time::Duration;

use vestigium::cache::Cache;
use vestigium::http::{Fetched, Http};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn second_identical_request_is_served_from_cache() {
    let server = MockServer::start().await;
    // expect(1): a second network call would fail this test on drop.
    Mock::given(method("GET"))
        .and(path("/once"))
        .respond_with(ResponseTemplate::new(200).set_body_string("cached-body"))
        .expect(1)
        .mount(&server)
        .await;

    let cache = Cache::new(3600, true);
    let _ = cache.purge();
    let http = Http::new("vestigium-test".into(), cache, Duration::from_secs(5)).unwrap();

    let url = format!("{}/once", server.uri());
    for _ in 0..2 {
        match http.get(&url, &[], None).await.unwrap() {
            Fetched::Body(b) => assert_eq!(b, "cached-body"),
            other => panic!("unexpected {other:?}"),
        }
    }
}

#[tokio::test]
async fn disabled_read_cache_always_refetches() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/fresh"))
        .respond_with(ResponseTemplate::new(200).set_body_string("live"))
        .expect(2)
        .mount(&server)
        .await;

    // read_enabled=false models --no-cache: writes still happen, reads do not.
    let http = Http::new(
        "vestigium-test".into(),
        Cache::new(3600, false),
        Duration::from_secs(5),
    )
    .unwrap();

    let url = format!("{}/fresh", server.uri());
    for _ in 0..2 {
        assert!(matches!(
            http.get(&url, &[], None).await,
            Ok(Fetched::Body(_))
        ));
    }
}

#[test]
fn expired_entries_are_not_served() {
    let cache = Cache::new(3600, true);
    cache.put("GET https://example.com/ttl", "body");

    // Still fresh under a generous TTL...
    assert_eq!(
        cache
            .get_with_ttl("GET https://example.com/ttl", 3600)
            .as_deref(),
        Some("body")
    );
    // ...and gone under a zero TTL, which is how --no-cache-like behaviour and
    // reference-data expiry are both expressed.
    assert!(
        cache
            .get_with_ttl("GET https://example.com/ttl", 0)
            .is_none()
    );
}

#[test]
#[cfg(unix)]
fn cached_bodies_are_not_world_readable() {
    use std::os::unix::fs::PermissionsExt;

    // Cached responses describe a real person's breach exposure.
    let cache = Cache::new(3600, true);
    cache.put("GET https://example.com/perms", "sensitive");

    let dir = cache.dir().expect("cache dir");
    let mode = std::fs::metadata(dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700, "cache directory is too permissive: {mode:o}");

    let mut checked = false;
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        if entry.path().extension().is_some_and(|e| e == "json") {
            let mode = entry.metadata().unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "cache file is too permissive: {mode:o}");
            checked = true;
        }
    }
    assert!(checked, "no cache file was written to check");
}

#[tokio::test]
async fn uncached_requests_never_touch_the_disk_cache() {
    let server = MockServer::start().await;
    // A response shaped like a credential-bearing record. expect(2) proves the
    // second call was not served from cache either.
    let secret = "hunter2-cleartext-marker-7f3a";
    Mock::given(method("GET"))
        .and(path("/creds"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(format!(r#"{{"result":[{{"password":"{secret}"}}]}}"#)),
        )
        .expect(2)
        .mount(&server)
        .await;

    let http = Http::new(
        "vestigium-test".into(),
        Cache::new(3600, true),
        Duration::from_secs(5),
    )
    .unwrap();

    let url = format!("{}/creds", server.uri());
    for _ in 0..2 {
        let body: Option<serde_json::Value> = http.get_json_uncached(&url, &[]).await.unwrap();
        assert!(body.is_some());
    }

    // Nothing under the request's key, and the marker in no cache file at all.
    let cache = Cache::new(3600, true);
    assert!(cache.get(&format!("GET {url}")).is_none());
    if let Some(dir) = cache.dir() {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let contents = std::fs::read_to_string(entry.path()).unwrap_or_default();
            assert!(
                !contents.contains(secret),
                "cleartext credential written to {}",
                entry.path().display()
            );
        }
    }
}
