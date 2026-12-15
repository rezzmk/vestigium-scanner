//! Username sweep over the WhatsMyName dataset.
//!
//! An email's local part is often the person's handle elsewhere, so this
//! derives candidate usernames and checks where they are registered. Two
//! caveats drive the design:
//!
//! * A username match is **not** proof of identity — someone else may hold the
//!   same handle. Everything here is reported at low confidence and labelled.
//! * It is hundreds of requests, so it only runs under `--deep`.
//!
//! WhatsMyName is a maintained JSON dataset rather than per-site code, which is
//! why this works where tools with hand-written site modules rot.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;

use super::{Ctx, ProbeError, Requirement, Source};
use crate::model::{Category, Confidence, Finding};
use crate::target::Target;

const DATA_URL: &str =
    "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json";
const DATA_TTL_SECS: u64 = 7 * 86_400;
const CONCURRENCY: usize = 16;
const PER_SITE_TIMEOUT: Duration = Duration::from_secs(8);

pub struct WhatsMyName;

#[derive(Debug, Deserialize)]
struct Dataset {
    #[serde(default)]
    sites: Vec<Site>,
}

#[derive(Debug, Clone, Deserialize)]
struct Site {
    name: String,
    uri_check: String,
    /// Status code that means the account exists.
    e_code: u16,
    /// Body substring that must be present when it exists.
    e_string: String,
    /// Status code that means it does not.
    #[serde(default)]
    m_code: Option<u16>,
    /// Body substring present when it does not exist.
    #[serde(default)]
    m_string: Option<String>,
    /// Human-facing profile URL, where it differs from the endpoint probed.
    #[serde(default)]
    uri_pretty: Option<String>,
    #[serde(default = "default_true")]
    valid: bool,
    #[serde(default)]
    cat: String,
}

fn default_true() -> bool {
    true
}

#[async_trait]
impl Source for WhatsMyName {
    fn id(&self) -> &'static str {
        "wmn"
    }

    fn description(&self) -> &'static str {
        "where the address's username is registered, across ~600 sites"
    }

    fn requirement(&self) -> Requirement {
        Requirement::Free
    }

    fn discloses(&self) -> &'static str {
        "a username derived from the address, to every site checked — not the address itself"
    }

    fn deep_only(&self) -> bool {
        true
    }

    async fn probe(&self, ctx: &Ctx, target: &Target) -> Result<Vec<Finding>, ProbeError> {
        let dataset: Dataset = ctx
            .http
            .get_json(DATA_URL, &[], Some(DATA_TTL_SECS))
            .await?
            .ok_or_else(|| ProbeError::Other("WhatsMyName dataset unavailable".into()))?;

        // Only the primary candidate is swept: multiplying ~600 sites by every
        // derived username would be thousands of requests for rapidly
        // diminishing returns.
        let candidates = target.username_candidates();
        let Some(username) = candidates.first().cloned() else {
            return Ok(Vec::new());
        };

        let total_sites = dataset.sites.len();
        // Some entries probe a GraphQL or POST endpoint with the handle in the
        // request body rather than the URL. Those need request shapes this
        // source does not implement, so they are excluded and counted.
        let usable: Vec<Site> = dataset
            .sites
            .into_iter()
            .filter(|s| s.valid && s.uri_check.contains("{account}"))
            .collect();
        let usable_count = usable.len();
        // The dataset is downloaded at runtime, so its URLs are untrusted:
        // entries that do not resolve to a plain public web URL are dropped.
        let sites: Vec<(Site, String)> = usable
            .into_iter()
            .filter_map(|s| site_url(&s.uri_check, &username).map(|u| (s, u)))
            .collect();
        let rejected = usable_count - sites.len();
        let checked_sites = sites.len();

        let semaphore = Arc::new(tokio::sync::Semaphore::new(CONCURRENCY));
        let mut tasks = Vec::new();

        for (site, url) in sites {
            let http = Arc::clone(&ctx.http);
            let sem = Arc::clone(&semaphore);
            let username = username.clone();
            tasks.push(async move {
                let _permit = sem.acquire().await.ok()?;
                let (code, body) = http.get_raw(&url, PER_SITE_TIMEOUT).await.ok()?;
                if !exists(&site, code, &body) {
                    return None;
                }
                // Report the page a human can open, not the API endpoint probed.
                let display_url = site
                    .uri_pretty
                    .as_ref()
                    .and_then(|p| site_url(p, &username))
                    .unwrap_or(url);
                Some((site, display_url))
            });
        }

        let results = futures::future::join_all(tasks).await;

        let mut findings: Vec<Finding> = results
            .into_iter()
            .flatten()
            .map(|(site, url)| {
                let mut f = Finding::new(
                    self.id(),
                    Category::Profile,
                    format!("{}: {username}", site.name),
                )
                .url(url)
                .detail(
                    "A username derived from the address is registered here. This is not \
                     proof the same person holds it.",
                )
                // Deliberately low: handle collisions are common.
                .confidence(Confidence::Low);
                if !site.cat.is_empty() {
                    f = f.extra("category", site.cat);
                }
                f
            })
            .collect();

        findings.sort_by(|a, b| a.title.cmp(&b.title));

        let mut scope =
            format!("Checked {checked_sites} of {total_sites} sites for the username `{username}`");
        if usable_count < total_sites {
            scope.push_str(&format!(
                "; {} need request shapes this source does not implement",
                total_sites - usable_count
            ));
        }
        if rejected > 0 {
            scope.push_str(&format!(
                "; {rejected} skipped because their URL is not a public web address"
            ));
        }
        let mut summary =
            Finding::new(self.id(), Category::Summary, scope).confidence(Confidence::Low);
        if candidates.len() > 1 {
            summary = summary.detail(format!(
                "Other plausible handles for this address were not swept: {}",
                candidates[1..].join(", ")
            ));
        }
        findings.push(summary);

        Ok(findings)
    }
}

/// Decide whether a response means the account exists.
///
/// The positive signal must match on both code and marker string. The negative
/// markers are checked first because some sites return 200 with a "not found"
/// page, which would otherwise read as a hit.
fn exists(site: &Site, code: u16, body: &str) -> bool {
    if let Some(m_code) = site.m_code {
        if code == m_code && site.m_code != Some(site.e_code) {
            return false;
        }
    }
    if let Some(m_string) = &site.m_string {
        if !m_string.is_empty() && body.contains(m_string.as_str()) {
            return false;
        }
    }
    code == site.e_code && (site.e_string.is_empty() || body.contains(site.e_string.as_str()))
}

/// Fill a site-list URL template with the username, and accept the result
/// only if it is a plain web URL on a public hostname. The username is
/// percent-encoded so it cannot add path segments or query parameters.
/// IP literals and local-only names are refused here; hostnames that merely
/// resolve to a private address are refused by the HTTP client's resolver.
fn site_url(template: &str, username: &str) -> Option<String> {
    let filled = template.replace("{account}", &urlencoding::encode(username));
    let url = reqwest::Url::parse(&filled).ok()?;
    if !matches!(url.scheme(), "https" | "http") || !url.username().is_empty() {
        return None;
    }
    let host = url.host_str()?.to_ascii_lowercase();
    let ip_literal = host.starts_with('[') || host.parse::<std::net::IpAddr>().is_ok();
    if ip_literal {
        return None;
    }
    let local_only = !host.contains('.')
        || [".localhost", ".local", ".internal", ".lan", ".home.arpa"]
            .iter()
            .any(|suffix| host.ends_with(suffix));
    (!local_only).then_some(filled)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site() -> Site {
        Site {
            name: "Example".into(),
            uri_check: "https://example.com/{account}".into(),
            e_code: 200,
            e_string: "profile".into(),
            m_code: Some(404),
            m_string: Some("not found".into()),
            uri_pretty: None,
            valid: true,
            cat: "social".into(),
        }
    }

    #[test]
    fn requires_both_code_and_marker() {
        let s = site();
        assert!(exists(&s, 200, "<div>profile</div>"));
        // Right code, missing marker: not a hit.
        assert!(!exists(&s, 200, "<div>something else</div>"));
        // Right marker, wrong code: not a hit.
        assert!(!exists(&s, 500, "<div>profile</div>"));
    }

    #[test]
    fn negative_markers_beat_a_200() {
        // The case that produces false positives: a soft 404.
        let s = site();
        assert!(!exists(&s, 200, "sorry, not found — profile missing"));
        assert!(!exists(&s, 404, "profile"));
    }

    #[test]
    fn empty_marker_means_code_alone_decides() {
        let mut s = site();
        s.e_string = String::new();
        s.m_string = None;
        assert!(exists(&s, 200, "anything at all"));
        assert!(!exists(&s, 404, "anything at all"));
    }

    #[test]
    fn site_urls_must_be_public_web_addresses() {
        let ok = site_url("https://example.com/user/{account}", "rezzmk");
        assert_eq!(ok.as_deref(), Some("https://example.com/user/rezzmk"));
        for bad in [
            "http://169.254.169.254/latest/{account}",
            "http://127.0.0.1:8080/{account}",
            "http://[::1]/{account}",
            "http://localhost/{account}",
            "http://router.lan/{account}",
            "http://intranet/{account}",
            "file:///etc/{account}",
            "https://user:pw@example.com/{account}",
        ] {
            assert!(site_url(bad, "rezzmk").is_none(), "accepted {bad}");
        }
    }

    #[test]
    fn usernames_cannot_reshape_the_url() {
        let u = site_url("https://example.com/u/{account}", "a/../admin?x=1#f").unwrap();
        assert_eq!(u, "https://example.com/u/a%2F..%2Fadmin%3Fx%3D1%23f");
    }
}
