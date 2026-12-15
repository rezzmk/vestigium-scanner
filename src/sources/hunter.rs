//! Hunter.io — verifies deliverability and, more interestingly for footprint
//! work, lists the public web pages where the address was crawled.

use async_trait::async_trait;
use serde::Deserialize;

use super::{Ctx, ProbeError, Requirement, Source};
use crate::model::{Category, Confidence, Finding};
use crate::target::Target;

pub struct Hunter;

#[derive(Debug, Deserialize)]
struct Response {
    #[serde(default)]
    data: Option<Data>,
}

#[derive(Debug, Deserialize)]
struct Data {
    #[serde(default)]
    status: String,
    #[serde(default)]
    score: u32,
    #[serde(default)]
    disposable: bool,
    #[serde(default)]
    webmail: bool,
    #[serde(default)]
    accept_all: bool,
    #[serde(default)]
    sources: Vec<WebSource>,
}

#[derive(Debug, Deserialize)]
struct WebSource {
    #[serde(default)]
    domain: String,
    #[serde(default)]
    uri: String,
    #[serde(default)]
    extracted_on: String,
    #[serde(default)]
    last_seen_on: Option<String>,
    #[serde(default)]
    still_on_page: bool,
}

#[async_trait]
impl Source for Hunter {
    fn id(&self) -> &'static str {
        "hunter"
    }

    fn description(&self) -> &'static str {
        "deliverability plus the public web pages this address was crawled from"
    }

    fn requirement(&self) -> Requirement {
        Requirement::Key("hunter")
    }

    fn discloses(&self) -> &'static str {
        "the full email address, in the query string, authenticated with your API key"
    }

    async fn probe(&self, ctx: &Ctx, target: &Target) -> Result<Vec<Finding>, ProbeError> {
        let key = ctx
            .config
            .key("hunter")
            .ok_or_else(|| ProbeError::Other("no Hunter.io API key".into()))?;

        // The key goes in a header, not the query string: URLs end up in proxy
        // and server logs, and form the cache key here.
        let url = format!(
            "https://api.hunter.io/v2/email-verifier?email={}",
            urlencoding::encode(&target.email)
        );
        let auth = [("x-api-key", key.to_string())];
        let Some(r): Option<Response> = ctx.http.get_json(&url, &auth, None).await? else {
            return Ok(Vec::new());
        };
        let Some(d) = r.data else {
            return Ok(Vec::new());
        };

        let mut findings = Vec::new();

        if !d.status.is_empty() {
            let mut traits = Vec::new();
            if d.disposable {
                traits.push("disposable");
            }
            if d.webmail {
                traits.push("webmail provider");
            }
            if d.accept_all {
                traits.push("catch-all domain");
            }
            let mut f = Finding::new(
                self.id(),
                Category::Infrastructure,
                format!("Deliverability: {} (confidence {}%)", d.status, d.score),
            )
            .confidence(Confidence::Medium);
            if !traits.is_empty() {
                f = f.detail(traits.join(", "));
            }
            findings.push(f);
        }

        // Where on the open web this address is published. This is the
        // "what is already public" half of a footprint, as distinct from
        // "what leaked".
        for s in d.sources.iter().take(25) {
            let label = if s.domain.is_empty() {
                "Published on the web".to_string()
            } else {
                format!("Published on {}", s.domain)
            };
            let mut f = Finding::new(self.id(), Category::Profile, label)
                .confidence(if s.still_on_page {
                    Confidence::High
                } else {
                    Confidence::Medium
                })
                .date(
                    s.last_seen_on
                        .clone()
                        .unwrap_or_else(|| s.extracted_on.clone()),
                );
            if !s.uri.is_empty() {
                f = f.url(&s.uri);
            }
            if !s.still_on_page {
                f = f.detail("No longer present at this URL as of Hunter's last crawl");
            }
            findings.push(f);
        }

        Ok(findings)
    }
}
