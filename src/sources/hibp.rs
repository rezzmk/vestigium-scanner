//! Have I Been Pwned.
//!
//! Two very different things live here:
//!
//! * The **breach catalogue** (`/api/v3/breaches`) is free and needs no key —
//!   1,000+ breaches with authoritative dates, record counts and data classes.
//!   It is reference data, not a per-account lookup, and correlation joins
//!   against it to upgrade names reported by the free sources.
//! * The **account endpoints** need a paid key and are the authoritative
//!   per-address answer. Without a key the source reports itself skipped.

use std::collections::HashMap;

use async_trait::async_trait;
use serde::Deserialize;

use super::{Ctx, ProbeError, Requirement, Source};
use crate::http::HttpError;
use crate::model::{Category, Confidence, Finding};
use crate::target::Target;

/// The catalogue changes a few times a week at most.
const CATALOGUE_TTL_SECS: u64 = 7 * 86_400;

pub const CATALOGUE_URL: &str = "https://haveibeenpwned.com/api/v3/breaches";

#[derive(Debug, Clone, Deserialize)]
pub struct CatalogueEntry {
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Title", default)]
    pub title: String,
    #[serde(rename = "Domain", default)]
    pub domain: String,
    #[serde(rename = "BreachDate", default)]
    pub breach_date: String,
    #[serde(rename = "PwnCount", default)]
    pub pwn_count: u64,
    #[serde(rename = "DataClasses", default)]
    pub data_classes: Vec<String>,
    #[serde(rename = "Description", default)]
    pub description: String,
    #[serde(rename = "IsVerified", default)]
    pub is_verified: bool,
    #[serde(rename = "IsSensitive", default)]
    pub is_sensitive: bool,
}

/// The catalogue, indexed by normalized name so other sources' breach names
/// can be looked up against it.
#[derive(Debug, Default, Clone)]
pub struct Catalogue {
    pub by_key: HashMap<String, CatalogueEntry>,
    pub total: usize,
}

impl Catalogue {
    pub fn lookup(&self, canonical: &str) -> Option<&CatalogueEntry> {
        self.by_key.get(canonical)
    }
}

/// Fetch (or reuse a cached copy of) the free breach catalogue. A failure here
/// degrades correlation but must never fail a scan, so callers treat the error
/// as "no enrichment available".
pub async fn load_catalogue(ctx: &Ctx) -> Result<Catalogue, HttpError> {
    let entries: Vec<CatalogueEntry> = ctx
        .http
        .get_json(CATALOGUE_URL, &[], Some(CATALOGUE_TTL_SECS))
        .await?
        .unwrap_or_default();

    let mut by_key = HashMap::new();
    let total = entries.len();
    for e in entries {
        // Index under both the short name ("000webhost") and the domain
        // ("000webhost.com"); other sources use one or the other.
        for key in [
            crate::correlate::canonical_key(&e.name),
            crate::correlate::canonical_key(&e.domain),
            crate::correlate::canonical_key(&e.title),
        ] {
            if !key.is_empty() {
                by_key.entry(key).or_insert_with(|| e.clone());
            }
        }
    }
    Ok(Catalogue { by_key, total })
}

pub struct HibpAccount;

#[derive(Debug, Deserialize)]
struct BreachedAccountEntry {
    #[serde(rename = "Name")]
    name: String,
}

#[derive(Debug, Deserialize)]
struct PasteEntry {
    #[serde(rename = "Source", default)]
    source: String,
    #[serde(rename = "Id", default)]
    id: String,
    #[serde(rename = "Title", default)]
    title: String,
    #[serde(rename = "Date", default)]
    date: Option<String>,
    #[serde(rename = "EmailCount", default)]
    email_count: u64,
}

#[async_trait]
impl Source for HibpAccount {
    fn id(&self) -> &'static str {
        "hibp"
    }

    fn description(&self) -> &'static str {
        "authoritative breach, paste and stealer-log records for the address"
    }

    fn requirement(&self) -> Requirement {
        Requirement::Key("hibp")
    }

    fn discloses(&self) -> &'static str {
        "the full email address, in the URL path, authenticated with your API key"
    }

    async fn probe(&self, ctx: &Ctx, target: &Target) -> Result<Vec<Finding>, ProbeError> {
        let key = ctx
            .config
            .key("hibp")
            .ok_or_else(|| ProbeError::Other("no HIBP API key".into()))?
            .to_string();
        let auth = [("hibp-api-key", key)];
        let encoded = urlencoding::encode(&target.email).to_string();
        let mut findings = Vec::new();

        // Breaches. truncateResponse=false gives the full objects, but we only
        // need names: the catalogue already holds the metadata.
        let url = format!("https://haveibeenpwned.com/api/v3/breachedaccount/{encoded}");
        let breaches: Vec<BreachedAccountEntry> = ctx
            .http
            .get_json(&url, &auth, None)
            .await?
            .unwrap_or_default();
        for b in breaches {
            findings.push(
                Finding::new(self.id(), Category::Breach, &b.name).confidence(Confidence::High),
            );
        }

        // Pastes.
        let url = format!("https://haveibeenpwned.com/api/v3/pasteaccount/{encoded}");
        let pastes: Vec<PasteEntry> = ctx
            .http
            .get_json(&url, &auth, None)
            .await?
            .unwrap_or_default();
        for p in pastes {
            let label = if p.title.is_empty() {
                format!("{} paste {}", p.source, p.id)
            } else {
                format!("{}: {}", p.source, p.title)
            };
            let mut f = Finding::new(self.id(), Category::Paste, label)
                .maybe_date(p.date.map(|d| d.chars().take(10).collect()))
                .confidence(Confidence::High);
            if p.email_count > 0 {
                f = f.records(p.email_count);
            }
            if p.source == "Pastebin" && !p.id.is_empty() {
                f = f.url(format!("https://pastebin.com/{}", p.id));
            }
            findings.push(f);
        }

        // Stealer logs: Pro tier and above. A 403 here means the key is valid
        // but the tier is too low, which is worth distinguishing from failure.
        let url = format!("https://haveibeenpwned.com/api/v3/stealerlogsbyemail/{encoded}");
        match ctx.http.get_json::<Vec<String>>(&url, &auth, None).await {
            Ok(Some(domains)) => {
                for d in domains {
                    findings.push(
                        Finding::new(
                            self.id(),
                            Category::Credential,
                            format!("Stealer log credential for {d}"),
                        )
                        .detail(
                            "Malware on a device logged into this site captured this \
                             address and its password. Treat that password as compromised.",
                        )
                        .confidence(Confidence::High)
                        .extra("kind", "stealer_log")
                        .extra("site", d),
                    );
                }
            }
            Ok(None) => {}
            Err(HttpError::Unauthorized) => {
                findings.push(
                    Finding::new(
                        self.id(),
                        Category::Summary,
                        "Stealer logs not checked (requires HIBP Pro or above)",
                    )
                    .confidence(Confidence::Low),
                );
            }
            Err(e) => return Err(ProbeError::Http(e)),
        }

        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_catalogue_entries() {
        let body = r#"[{"Name":"000webhost","Title":"000webhost","Domain":"000webhost.com",
            "BreachDate":"2015-03-01","PwnCount":14936670,
            "DataClasses":["Email addresses","IP addresses","Names","Passwords"],
            "Description":"In approximately March 2015...","IsVerified":true,"IsSensitive":false}]"#;
        let entries: Vec<CatalogueEntry> = serde_json::from_str(body).unwrap();
        assert_eq!(entries[0].pwn_count, 14_936_670);
        assert_eq!(entries[0].data_classes.len(), 4);
    }
}
