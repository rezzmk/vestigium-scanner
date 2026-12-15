//! The HTTP layer is where graceful degradation actually lives: every source
//! inherits its retry, throttling and decode behaviour. These tests pin that
//! behaviour against a mock server.

use std::time::Duration;

use vestigium::cache::Cache;
use vestigium::http::{Fetched, Http, HttpError};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn client() -> std::sync::Arc<Http> {
    // Caching disabled so each test observes real request counts.
    Http::new(
        "vestigium-test".into(),
        Cache::disabled(),
        Duration::from_secs(5),
    )
    .unwrap()
}

#[tokio::test]
async fn not_found_is_an_answer_not_an_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/missing"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;

    let http = client();
    let result = http
        .get(&format!("{}/missing", server.uri()), &[], None)
        .await;
    assert!(matches!(result, Ok(Fetched::NotFound)));

    // And through the JSON helper, 404 surfaces as None rather than an error,
    // so a source can distinguish "no record" from "could not ask".
    let json: Option<serde_json::Value> = http
        .get_json(&format!("{}/missing", server.uri()), &[], None)
        .await
        .expect("404 must not be an error");
    assert!(json.is_none());
}

#[tokio::test]
async fn retries_after_a_429_and_then_succeeds() {
    let server = MockServer::start().await;

    // First call throttles with a 1s retry-after, second succeeds.
    Mock::given(method("GET"))
        .and(path("/throttled"))
        .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "1"))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/throttled"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&server)
        .await;

    let http = client();
    let result = http
        .get(&format!("{}/throttled", server.uri()), &[], None)
        .await;
    match result {
        Ok(Fetched::Body(b)) => assert_eq!(b, "ok"),
        other => panic!("expected a successful retry, got {other:?}"),
    }
}

#[tokio::test]
async fn persistent_429_reports_rate_limited_with_retry_after() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/always-throttled"))
        .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "7"))
        .mount(&server)
        .await;

    let http = client();
    let err = http
        .get(&format!("{}/always-throttled", server.uri()), &[], None)
        .await
        .expect_err("should give up and report throttling");

    match err {
        HttpError::RateLimited { retry_after_secs } => {
            assert_eq!(retry_after_secs, Some(7), "retry-after must be surfaced");
        }
        other => panic!("expected RateLimited, got {other:?}"),
    }
}

#[tokio::test]
async fn retries_a_server_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/flaky"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/flaky"))
        .respond_with(ResponseTemplate::new(200).set_body_string("recovered"))
        .mount(&server)
        .await;

    let http = client();
    match http
        .get(&format!("{}/flaky", server.uri()), &[], None)
        .await
    {
        Ok(Fetched::Body(b)) => assert_eq!(b, "recovered"),
        other => panic!("expected retry to succeed, got {other:?}"),
    }
}

#[tokio::test]
async fn auth_failure_is_distinguished_from_other_errors() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/locked"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;

    let http = client();
    let err = http
        .get(&format!("{}/locked", server.uri()), &[], None)
        .await
        .expect_err("401 is an error");
    assert!(matches!(err, HttpError::Unauthorized), "got {err:?}");
}

#[tokio::test]
async fn malformed_json_is_reported_as_a_decode_failure() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/garbage"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<html>not json at all</html>"))
        .mount(&server)
        .await;

    let http = client();
    let err = http
        .get_json::<serde_json::Value>(&format!("{}/garbage", server.uri()), &[], None)
        .await
        .expect_err("unparseable body is an error");

    match err {
        HttpError::Decode(msg) => {
            // The message must carry a hint of what actually came back.
            assert!(
                msg.contains("html") || msg.contains("expected"),
                "unhelpful: {msg}"
            );
        }
        other => panic!("expected Decode, got {other:?}"),
    }
}

#[tokio::test]
async fn raw_get_preserves_status_codes_instead_of_erroring() {
    // Account-existence checks depend on reading a 404 as a real signal.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/no-such-user"))
        .respond_with(ResponseTemplate::new(404).set_body_string("not found"))
        .mount(&server)
        .await;

    let http = client();
    let (code, body) = http
        .get_raw(
            &format!("{}/no-such-user", server.uri()),
            Duration::from_secs(5),
        )
        .await
        .expect("raw get must not treat 404 as failure");
    assert_eq!(code, 404);
    assert!(body.contains("not found"));
}

#[tokio::test]
async fn offline_client_cannot_reach_the_network() {
    // Backs the --dry-run guarantee structurally rather than by convention.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string("should never be served"))
        .expect(0)
        .mount(&server)
        .await;

    let http = Http::offline("vestigium-test".into());
    let url = server.uri();

    assert!(http.get(&url, &[], None).await.is_err());
    assert!(http.get_raw(&url, Duration::from_secs(1)).await.is_err());
    assert!(
        http.post_json::<serde_json::Value>(&url, &[], &serde_json::json!({}), false)
            .await
            .is_err()
    );
    // MockServer's expect(0) is asserted on drop.
}

#[tokio::test]
async fn post_sends_the_body_and_parses_the_reply() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v2/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "total": 1,
            "entries": [{"database_name": "Example"}]
        })))
        .mount(&server)
        .await;

    let http = client();
    let body = serde_json::json!({"query": "email:\"a@b.com\""});
    let resp: Option<serde_json::Value> = http
        .post_json(&format!("{}/v2/search", server.uri()), &[], &body, false)
        .await
        .expect("post should succeed");
    assert_eq!(resp.unwrap()["total"], 1);
}

#[tokio::test]
async fn exhausted_quota_on_403_is_throttling_not_bad_auth() {
    let server = MockServer::start().await;
    // GitHub's shape for an exhausted quota: 403, remaining 0, reset as epoch.
    let reset = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 1800;
    Mock::given(method("GET"))
        .and(path("/quota"))
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("x-ratelimit-remaining", "0")
                .insert_header("x-ratelimit-reset", reset.to_string().as_str()),
        )
        // A reset half an hour out is reported at once, not slept through.
        .expect(1)
        .mount(&server)
        .await;

    let err = client()
        .get(&format!("{}/quota", server.uri()), &[], None)
        .await
        .expect_err("403 is an error");
    match err {
        HttpError::RateLimited {
            retry_after_secs: Some(s),
        } => {
            assert!(
                (1700..=1800).contains(&s),
                "reset not derived from header: {s}"
            )
        }
        other => panic!("expected RateLimited, got {other:?}"),
    }
}

#[tokio::test]
async fn plain_403_is_still_an_auth_failure() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/forbidden"))
        .respond_with(ResponseTemplate::new(403).insert_header("x-ratelimit-remaining", "42"))
        .mount(&server)
        .await;

    let err = client()
        .get(&format!("{}/forbidden", server.uri()), &[], None)
        .await
        .expect_err("403 is an error");
    assert!(matches!(err, HttpError::Unauthorized), "got {err:?}");
}

#[tokio::test]
async fn api_keys_never_follow_a_redirect_to_another_origin() {
    let api = MockServer::start().await;
    let elsewhere = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/account"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("location", format!("{}/collect", elsewhere.uri()).as_str()),
        )
        .mount(&api)
        .await;
    // Different port, so a different origin: it must never see the request.
    Mock::given(method("GET"))
        .and(path("/collect"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
        .expect(0)
        .mount(&elsewhere)
        .await;

    let err = client()
        .get(
            &format!("{}/account", api.uri()),
            &[("hibp-api-key", "secret-key".to_string())],
            None,
        )
        .await
        .expect_err("cross-origin redirect must not be followed");
    assert!(matches!(err, HttpError::CrossOriginRedirect), "got {err:?}");
}

#[tokio::test]
async fn same_origin_redirects_are_still_followed() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/old"))
        .respond_with(ResponseTemplate::new(301).insert_header("location", "/new"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/new"))
        .respond_with(ResponseTemplate::new(200).set_body_string("moved"))
        .mount(&server)
        .await;

    match client()
        .get(&format!("{}/old", server.uri()), &[], None)
        .await
        .unwrap()
    {
        Fetched::Body(b) => assert_eq!(b, "moved"),
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test]
async fn oversized_api_responses_are_refused() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/huge"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'a'; 33 * 1024 * 1024]))
        .mount(&server)
        .await;
    let err = client()
        .get(&format!("{}/huge", server.uri()), &[], None)
        .await
        .expect_err("33 MiB is over the cap");
    assert!(matches!(err, HttpError::Decode(_)), "got {err:?}");
}

#[tokio::test]
async fn raw_checks_read_only_the_top_of_a_page() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/profile"))
        .respond_with(ResponseTemplate::new(200).set_body_string("x".repeat(100_000)))
        .mount(&server)
        .await;
    let (code, body) = client()
        .get_raw(&format!("{}/profile", server.uri()), Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(code, 200);
    assert_eq!(body.len(), 8192);
}

#[tokio::test]
async fn raw_checks_refuse_hostnames_that_resolve_to_this_machine() {
    // A site-list entry (or a redirect) naming a host that resolves to
    // loopback must not reach local services.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;
    let url = format!("http://localhost:{}/admin", server.address().port());
    let err = client()
        .get_raw(&url, Duration::from_secs(5))
        .await
        .expect_err("localhost must be refused");
    assert!(matches!(err, HttpError::Network(_)), "got {err:?}");
}
