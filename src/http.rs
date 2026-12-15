//! Shared HTTP client: one connection pool, per-host pacing, 429 handling,
//! and transparent response caching.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::header::{HeaderMap, HeaderName, HeaderValue, USER_AGENT};
use reqwest::{Client, StatusCode};
use serde::de::DeserializeOwned;
use tokio::sync::Mutex;

use crate::cache::Cache;

/// Minimum gap between requests to a given host. LeakCheck's public API
/// documents 1 rps; XposedOrNot publishes no limit so it gets a conservative
/// one; Pwned Passwords explicitly has none.
const PACING: &[(&str, u64)] = &[
    ("leakcheck.io", 1_100),
    ("api.xposedornot.com", 700),
    ("haveibeenpwned.com", 1_600),
    ("api.pwnedpasswords.com", 0),
    ("www.gravatar.com", 250),
    ("api.github.com", 800),
    ("api.hunter.io", 300),
    ("emailrep.io", 1_000),
    ("api.dehashed.com", 400),
];

const MAX_RETRIES: usize = 2;

/// Longest throttle window worth sleeping through before giving up.
const MAX_BACKOFF_SECS: u64 = 30;

#[derive(Debug)]
pub enum HttpError {
    /// Throttled by the server.
    RateLimited { retry_after_secs: Option<u64> },
    /// Authentication rejected or missing.
    Unauthorized,
    /// Any other non-success status.
    Status(StatusCode),
    /// Transport failure or timeout.
    Network(String),
    /// Response did not match the schema we expect.
    Decode(String),
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HttpError::RateLimited {
                retry_after_secs: Some(s),
            } => {
                write!(f, "rate limited, retry in {s}s")
            }
            HttpError::RateLimited { .. } => write!(f, "rate limited"),
            HttpError::Unauthorized => write!(f, "authentication rejected"),
            HttpError::Status(s) => write!(f, "HTTP {}", s.as_u16()),
            HttpError::Network(m) => write!(f, "network error: {m}"),
            HttpError::Decode(m) => write!(f, "unexpected response: {m}"),
        }
    }
}

impl std::error::Error for HttpError {}

/// Outcome of a GET that treats 404 as a meaningful "no record" answer.
#[derive(Debug)]
pub enum Fetched {
    Body(String),
    NotFound,
}

pub struct Http {
    client: Client,
    cache: Cache,
    user_agent: String,
    /// Last request time per host, so pacing survives across concurrent sources.
    last_hit: Mutex<HashMap<String, Instant>>,
    offline: bool,
}

impl Http {
    pub fn new(user_agent: String, cache: Cache, timeout: Duration) -> anyhow::Result<Arc<Http>> {
        let client = Client::builder()
            .user_agent(user_agent.clone())
            .timeout(timeout)
            .connect_timeout(Duration::from_secs(10))
            .gzip(true)
            .build()?;
        Ok(Arc::new(Http {
            client,
            cache,
            user_agent,
            last_hit: Mutex::new(HashMap::new()),
            offline: false,
        }))
    }

    /// A client that refuses to touch the network. Backs `--dry-run`, so the
    /// no-network guarantee is structural rather than a promise in the docs.
    pub fn offline(user_agent: String) -> Arc<Http> {
        Arc::new(Http {
            client: Client::new(),
            cache: Cache::disabled(),
            user_agent,
            last_hit: Mutex::new(HashMap::new()),
            offline: true,
        })
    }

    async fn pace(&self, host: &str) {
        let min_gap = PACING
            .iter()
            .find(|(h, _)| *h == host)
            .map(|(_, ms)| *ms)
            .unwrap_or(300);
        if min_gap == 0 {
            return;
        }
        let wait = {
            let mut guard = self.last_hit.lock().await;
            let now = Instant::now();
            let wait = match guard.get(host) {
                Some(prev) => {
                    let elapsed = now.duration_since(*prev).as_millis() as u64;
                    min_gap.saturating_sub(elapsed)
                }
                None => 0,
            };
            // Reserve this slot before releasing the lock so concurrent callers
            // to the same host queue up instead of all firing at once.
            guard.insert(host.to_string(), now + Duration::from_millis(wait));
            wait
        };
        if wait > 0 {
            tokio::time::sleep(Duration::from_millis(wait)).await;
        }
    }

    /// GET a URL, returning the raw body. Caching is keyed on the URL plus any
    /// non-authentication headers; auth headers are deliberately excluded so a
    /// key never lands in a cache filename.
    pub async fn get(
        &self,
        url: &str,
        headers: &[(&str, String)],
        cache_ttl_override: Option<u64>,
    ) -> Result<Fetched, HttpError> {
        self.fetch(url, headers, cache_ttl_override, true).await
    }

    /// GET that neither reads nor writes the on-disk cache. For endpoints whose
    /// bodies carry cleartext credentials: masking them on screen means nothing
    /// if a copy lands in `~/.cache` in the clear.
    pub async fn get_uncached(
        &self,
        url: &str,
        headers: &[(&str, String)],
    ) -> Result<Fetched, HttpError> {
        self.fetch(url, headers, None, false).await
    }

    async fn fetch(
        &self,
        url: &str,
        headers: &[(&str, String)],
        cache_ttl_override: Option<u64>,
        use_cache: bool,
    ) -> Result<Fetched, HttpError> {
        if self.offline {
            return Err(HttpError::Network(
                "offline client: --dry-run makes no network requests".into(),
            ));
        }

        let cache_key = format!("GET {url}");
        let cached = match (use_cache, cache_ttl_override) {
            (false, _) => None,
            (true, Some(ttl)) => self.cache.get_with_ttl(&cache_key, ttl),
            (true, None) => self.cache.get(&cache_key),
        };
        if let Some(body) = cached {
            return Ok(Fetched::Body(body));
        }

        let host = host_of(url);

        let mut hmap = HeaderMap::new();
        hmap.insert(USER_AGENT, HeaderValue::from_str(&self.user_agent).unwrap());
        for (k, v) in headers {
            if let (Ok(name), Ok(value)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                hmap.insert(name, value);
            }
        }

        let mut attempt = 0;
        loop {
            self.pace(&host).await;
            let resp = self.client.get(url).headers(hmap.clone()).send().await;

            match resp {
                Ok(r) => {
                    let status = r.status();
                    if status == StatusCode::NOT_FOUND {
                        return Ok(Fetched::NotFound);
                    }
                    if let Some(retry_after) = throttle_of(&r) {
                        // Only wait out short windows; a quota that resets in
                        // an hour is reported, not slept through.
                        let short = retry_after.is_none_or(|s| s <= MAX_BACKOFF_SECS);
                        if attempt < MAX_RETRIES && short {
                            attempt += 1;
                            let backoff = retry_after.unwrap_or(2 << attempt);
                            tokio::time::sleep(Duration::from_secs(backoff)).await;
                            continue;
                        }
                        return Err(HttpError::RateLimited {
                            retry_after_secs: retry_after,
                        });
                    }
                    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
                        return Err(HttpError::Unauthorized);
                    }
                    if status.is_server_error() && attempt < MAX_RETRIES {
                        attempt += 1;
                        tokio::time::sleep(Duration::from_millis(500 * attempt as u64)).await;
                        continue;
                    }
                    if !status.is_success() {
                        return Err(HttpError::Status(status));
                    }
                    let body = r
                        .text()
                        .await
                        .map_err(|e| HttpError::Network(e.to_string()))?;
                    if use_cache {
                        self.cache.put(&cache_key, &body);
                    }
                    return Ok(Fetched::Body(body));
                }
                Err(e) => {
                    if attempt < MAX_RETRIES && (e.is_timeout() || e.is_connect()) {
                        attempt += 1;
                        tokio::time::sleep(Duration::from_millis(500 * attempt as u64)).await;
                        continue;
                    }
                    return Err(HttpError::Network(short_err(&e)));
                }
            }
        }
    }

    /// POST a JSON body and deserialize the reply.
    ///
    /// `cache` is a parameter rather than always-on because some endpoints
    /// return plaintext credentials, and those must never be written to disk:
    /// the whole point of masking them on screen is defeated if a copy lands in
    /// `~/.cache` in the clear.
    pub async fn post_json<T: DeserializeOwned>(
        &self,
        url: &str,
        headers: &[(&str, String)],
        body: &serde_json::Value,
        cache: bool,
    ) -> Result<Option<T>, HttpError> {
        if self.offline {
            return Err(HttpError::Network(
                "offline client: --dry-run makes no network requests".into(),
            ));
        }

        let cache_key = format!("POST {url} {body}");
        if cache {
            if let Some(cached) = self.cache.get(&cache_key) {
                return serde_json::from_str::<T>(&cached)
                    .map(Some)
                    .map_err(|e| HttpError::Decode(e.to_string()));
            }
        }

        let host = host_of(url);
        let mut hmap = HeaderMap::new();
        hmap.insert(USER_AGENT, HeaderValue::from_str(&self.user_agent).unwrap());
        for (k, v) in headers {
            if let (Ok(name), Ok(value)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                hmap.insert(name, value);
            }
        }

        let mut attempt = 0;
        loop {
            self.pace(&host).await;
            let resp = self
                .client
                .post(url)
                .headers(hmap.clone())
                .json(body)
                .send()
                .await;

            match resp {
                Ok(r) => {
                    let status = r.status();
                    if status == StatusCode::NOT_FOUND {
                        return Ok(None);
                    }
                    if let Some(retry_after) = throttle_of(&r) {
                        // Only wait out short windows; a quota that resets in
                        // an hour is reported, not slept through.
                        let short = retry_after.is_none_or(|s| s <= MAX_BACKOFF_SECS);
                        if attempt < MAX_RETRIES && short {
                            attempt += 1;
                            let backoff = retry_after.unwrap_or(2 << attempt);
                            tokio::time::sleep(Duration::from_secs(backoff)).await;
                            continue;
                        }
                        return Err(HttpError::RateLimited {
                            retry_after_secs: retry_after,
                        });
                    }
                    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
                        return Err(HttpError::Unauthorized);
                    }
                    if status.is_server_error() && attempt < MAX_RETRIES {
                        attempt += 1;
                        tokio::time::sleep(Duration::from_millis(500 * attempt as u64)).await;
                        continue;
                    }
                    if !status.is_success() {
                        return Err(HttpError::Status(status));
                    }
                    let text = r
                        .text()
                        .await
                        .map_err(|e| HttpError::Network(e.to_string()))?;
                    if cache {
                        self.cache.put(&cache_key, &text);
                    }
                    return serde_json::from_str::<T>(&text)
                        .map(Some)
                        .map_err(|e| decode_error(e, &text, cache));
                }
                Err(e) => {
                    if attempt < MAX_RETRIES && (e.is_timeout() || e.is_connect()) {
                        attempt += 1;
                        tokio::time::sleep(Duration::from_millis(500 * attempt as u64)).await;
                        continue;
                    }
                    return Err(HttpError::Network(short_err(&e)));
                }
            }
        }
    }

    /// GET returning the raw body, bypassing JSON parsing. Used by the Pwned
    /// Passwords range endpoint, which replies in plain text.
    pub async fn get_text(&self, url: &str) -> Result<Option<String>, HttpError> {
        match self.get(url, &[], None).await? {
            Fetched::NotFound => Ok(None),
            Fetched::Body(b) => Ok(Some(b)),
        }
    }

    /// GET returning the status code and body without treating any status as
    /// an error. Account-existence checks key off specific codes (a 200 means
    /// "taken", a 404 means "free"), so the usual error mapping would discard
    /// exactly the signal they need.
    pub async fn get_raw(&self, url: &str, timeout: Duration) -> Result<(u16, String), HttpError> {
        if self.offline {
            return Err(HttpError::Network(
                "offline client: --dry-run makes no network requests".into(),
            ));
        }

        let cache_key = format!("RAW {url}");
        if let Some(cached) = self.cache.get(&cache_key) {
            if let Some((code, body)) = cached.split_once('\n') {
                if let Ok(code) = code.parse::<u16>() {
                    return Ok((code, body.to_string()));
                }
            }
        }

        self.pace(&host_of(url)).await;
        let resp = self
            .client
            .get(url)
            .header(USER_AGENT, &self.user_agent)
            .timeout(timeout)
            .send()
            .await
            .map_err(|e| HttpError::Network(short_err(&e)))?;

        let code = resp.status().as_u16();
        // Existence checks match on a short marker string, so a truncated body
        // is enough and avoids pulling whole pages into memory.
        let body: String = resp
            .text()
            .await
            .unwrap_or_default()
            .chars()
            .take(8192)
            .collect();

        self.cache.put(&cache_key, &format!("{code}\n{body}"));
        Ok((code, body))
    }

    /// GET and deserialize. `None` means the server said 404.
    pub async fn get_json<T: DeserializeOwned>(
        &self,
        url: &str,
        headers: &[(&str, String)],
        cache_ttl_override: Option<u64>,
    ) -> Result<Option<T>, HttpError> {
        decode(self.get(url, headers, cache_ttl_override).await?, true)
    }

    /// [`Http::get_json`] without the cache; see [`Http::get_uncached`].
    pub async fn get_json_uncached<T: DeserializeOwned>(
        &self,
        url: &str,
        headers: &[(&str, String)],
    ) -> Result<Option<T>, HttpError> {
        decode(self.get_uncached(url, headers).await?, false)
    }
}

fn decode<T: DeserializeOwned>(fetched: Fetched, echo_body: bool) -> Result<Option<T>, HttpError> {
    match fetched {
        Fetched::NotFound => Ok(None),
        Fetched::Body(body) => serde_json::from_str::<T>(&body)
            .map(Some)
            .map_err(|e| decode_error(e, &body, echo_body)),
    }
}

/// Uncached endpoints are exactly the ones that return cleartext credentials,
/// and errors end up in the printed report, so their bodies are never echoed.
fn decode_error(e: serde_json::Error, body: &str, echo_body: bool) -> HttpError {
    if echo_body {
        HttpError::Decode(format!("{e} (body started {:?})", truncate(body, 120)))
    } else {
        HttpError::Decode(e.to_string())
    }
}

fn truncate(s: &str, n: usize) -> String {
    let s = s.trim();
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}

/// reqwest's Display chains the whole source tree; keep reports readable.
fn short_err(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        "timed out".to_string()
    } else if e.is_connect() {
        "could not connect".to_string()
    } else {
        e.to_string().chars().take(120).collect()
    }
}

fn host_of(url: &str) -> String {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default()
}

/// Is this response a throttle? `Some(retry_after)` if so.
///
/// 429 always is. 403 is when it carries rate-limit signals: GitHub answers an
/// exhausted quota with 403 plus `x-ratelimit-remaining: 0`, and its secondary
/// limits with 403 plus `retry-after`. Without this, an anonymous user who
/// hit the limit was told their token was rejected.
fn throttle_of(r: &reqwest::Response) -> Option<Option<u64>> {
    let header = |name: &str| r.headers().get(name).and_then(|v| v.to_str().ok());
    let retry_after = header("retry-after").and_then(|v| v.trim().parse::<u64>().ok());
    let exhausted = header("x-ratelimit-remaining").is_some_and(|v| v.trim() == "0");
    let reset_in = header("x-ratelimit-reset")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|reset| {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            reset.saturating_sub(now)
        });

    match r.status() {
        StatusCode::TOO_MANY_REQUESTS => Some(retry_after.or(reset_in)),
        StatusCode::FORBIDDEN if exhausted => Some(retry_after.or(reset_in)),
        StatusCode::FORBIDDEN if retry_after.is_some() => Some(retry_after),
        _ => None,
    }
}
