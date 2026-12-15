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
        let sites: Vec<Site> = dataset
            .sites
            .into_iter()
            .filter(|s| s.valid && s.uri_check.contains("{account}"))
            .collect();
        let checked_sites = sites.len();

        let semaphore = Arc::new(tokio::sync::Semaphore::new(CONCURRENCY));
        let mut tasks = Vec::new();

        for site in sites {
            let http = Arc::clone(&ctx.http);
            let sem = Arc::clone(&semaphore);
            let username = username.clone();
            tasks.push(async move {
                let _permit = sem.acquire().await.ok()?;
                let url = site.uri_check.replace("{account}", &username);
                let (code, body) = http.get_raw(&url, PER_SITE_TIMEOUT).await.ok()?;
                if !exists(&site, code, &body) {
                    return None;
                }
                // Report the page a human can open, not the API endpoint probed.
                let display_url = site
                    .uri_pretty
                    .as_ref()
                    .map(|p| p.replace("{account}", &username))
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
        if checked_sites < total_sites {
            scope.push_str(&format!(
                "; {} need request shapes this source does not implement",
                total_sites - checked_sites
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
}
