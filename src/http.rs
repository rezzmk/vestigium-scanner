//! Shared HTTP client: one connection pool, per-host pacing, 429 handling,
//! and transparent response caching.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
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

/// Largest API response accepted, measured after decompression. The biggest
/// legitimate one (the HIBP catalogue) is a few MiB; the cap stops a hostile
/// or broken endpoint, or a gzip bomb, from exhausting memory.
const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;

/// Account-existence checks match a short marker near the top of a page.
const RAW_BODY_BYTES: usize = 8192;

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
    /// The server redirected to another origin. API clients refuse to follow
    /// that, because the key headers would be forwarded with the request.
    CrossOriginRedirect,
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
            HttpError::CrossOriginRedirect => write!(
                f,
                "refused a redirect to another origin (the API key was not forwarded)"
            ),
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
    /// For the APIs: carries keys, so it never follows a redirect off-origin.
    client: Client,
    /// For account-existence checks against arbitrary third-party sites:
    /// follows redirects, sends no credentials, and will not connect to
    /// loopback, private or link-local addresses.
    raw_client: Client,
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
            .redirect(same_origin_redirects())
            .build()?;
        let raw_client = Client::builder()
            .user_agent(user_agent.clone())
            .timeout(timeout)
            .connect_timeout(Duration::from_secs(10))
            .gzip(true)
            .redirect(reqwest::redirect::Policy::limited(5))
            .dns_resolver(Arc::new(PublicOnlyResolver))
            .build()?;
        Ok(Arc::new(Http {
            client,
            raw_client,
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
            raw_client: Client::new(),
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
                    // The redirect policy stops at an off-origin hop and hands
                    // back the 3xx itself.
                    if status.is_redirection() {
                        return Err(HttpError::CrossOriginRedirect);
                    }
                    if !status.is_success() {
                        return Err(HttpError::Status(status));
                    }
                    let body = read_capped(r, MAX_BODY_BYTES).await?;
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
                    // The redirect policy stops at an off-origin hop and hands
                    // back the 3xx itself.
                    if status.is_redirection() {
                        return Err(HttpError::CrossOriginRedirect);
                    }
                    if !status.is_success() {
                        return Err(HttpError::Status(status));
                    }
                    let text = read_capped(r, MAX_BODY_BYTES).await?;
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
            .raw_client
            .get(url)
            .header(USER_AGENT, &self.user_agent)
            .timeout(timeout)
            .send()
            .await
            .map_err(|e| HttpError::Network(short_err(&e)))?;

        let code = resp.status().as_u16();
        // Existence checks match on a short marker string, so a truncated body
        // is enough and avoids pulling whole pages into memory.
        let body = read_truncated(resp, RAW_BODY_BYTES).await;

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

/// Read a body, failing if it exceeds `cap` bytes. Reads chunk by chunk so an
/// oversized body is abandoned without being held in memory.
async fn read_capped(mut r: reqwest::Response, cap: usize) -> Result<String, HttpError> {
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = r
        .chunk()
        .await
        .map_err(|e| HttpError::Network(short_err(&e)))?
    {
        if buf.len() + chunk.len() > cap {
            return Err(HttpError::Decode(format!(
                "response larger than {} MiB",
                cap / (1024 * 1024)
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Read at most `cap` bytes of a body and stop, keeping what arrived.
async fn read_truncated(mut r: reqwest::Response, cap: usize) -> String {
    let mut buf: Vec<u8> = Vec::new();
    while let Ok(Some(chunk)) = r.chunk().await {
        let room = cap - buf.len();
        buf.extend_from_slice(&chunk[..chunk.len().min(room)]);
        if buf.len() >= cap {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// API requests carry keys in custom headers (`hibp-api-key`, `x-api-key`…),
/// which reqwest, unlike `Authorization`, does not strip when a redirect
/// crosses hosts. So API redirects are followed only within one origin
/// (scheme, host and port); anything else stops and surfaces as
/// [`HttpError::CrossOriginRedirect`].
fn same_origin_redirects() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many redirects");
        }
        let Some(first) = attempt.previous().first() else {
            return attempt.stop();
        };
        let next = attempt.url();
        let same_origin = next.scheme() == first.scheme()
            && next.host_str() == first.host_str()
            && next.port_or_known_default() == first.port_or_known_default();
        if same_origin {
            attempt.follow()
        } else {
            attempt.stop()
        }
    })
}

/// DNS for the raw client: resolves normally, then drops every address that
/// is not publicly routable. The URLs it fetches come from a dataset
/// downloaded at runtime, so a tampered entry (or a hostname that resolves to
/// 127.0.0.1) must not be able to reach this machine's services, the LAN or
/// a cloud metadata endpoint.
struct PublicOnlyResolver;

impl reqwest::dns::Resolve for PublicOnlyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|a| is_public(a.ip()))
                .collect();
            if addrs.is_empty() {
                return Err(format!("{host} has no publicly routable address").into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Publicly routable unicast. Spelled out because `IpAddr::is_global` is
/// still unstable.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64/10 shared (CGNAT)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0/24 IETF
                || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18/15 benchmarking
                || o[0] >= 240) // 240/4 reserved
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
                || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 link local
                || (seg[0] == 0x2001 && seg[1] == 0x0db8)) // documentation
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_addresses_are_public() {
        for private in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            assert!(
                !is_public(private.parse().unwrap()),
                "{private} treated as public"
            );
        }
        for public in ["1.1.1.1", "140.82.112.3", "2606:4700:4700::1111"] {
            assert!(
                is_public(public.parse().unwrap()),
                "{public} treated as private"
            );
        }
    }
}
