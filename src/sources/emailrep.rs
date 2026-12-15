//! EmailRep — reputation scoring plus, usefully, a list of consumer services
//! the address is known to be registered with.

use async_trait::async_trait;
use serde::Deserialize;

use super::{Ctx, ProbeError, Requirement, Source};
use crate::model::{Category, Confidence, Finding};
use crate::target::Target;

pub struct EmailRep;

#[derive(Debug, Deserialize)]
struct Response {
    #[serde(default)]
    reputation: String,
    #[serde(default)]
    suspicious: bool,
    #[serde(default)]
    references: u64,
    #[serde(default)]
    details: Details,
}

#[derive(Debug, Default, Deserialize)]
struct Details {
    #[serde(default)]
    blacklisted: bool,
    #[serde(default)]
    malicious_activity: bool,
    #[serde(default)]
    credentials_leaked: bool,
    #[serde(default)]
    data_breach: bool,
    #[serde(default)]
    last_seen: Option<String>,
    #[serde(default)]
    disposable: bool,
    #[serde(default)]
    free_provider: bool,
    #[serde(default)]
    deliverable: bool,
    #[serde(default)]
    accept_all: bool,
    #[serde(default)]
    spoofable: bool,
    #[serde(default)]
    profiles: Vec<String>,
}

#[async_trait]
impl Source for EmailRep {
    fn id(&self) -> &'static str {
        "emailrep"
    }

    fn description(&self) -> &'static str {
        "reputation score and the consumer services this address is registered with"
    }

    fn requirement(&self) -> Requirement {
        Requirement::Key("emailrep")
    }

    fn discloses(&self) -> &'static str {
        "the full email address, in the URL path, authenticated with your API key"
    }

    async fn probe(&self, ctx: &Ctx, target: &Target) -> Result<Vec<Finding>, ProbeError> {
        let key = ctx
            .config
            .key("emailrep")
            .ok_or_else(|| ProbeError::Other("no EmailRep API key".into()))?
            .to_string();

        let url = format!("https://emailrep.io/{}", urlencoding::encode(&target.email));
        let Some(r): Option<Response> = ctx
            .http
            .get_json(
                &url,
                &[("key", key), ("accept", "application/json".into())],
                None,
            )
            .await?
        else {
            return Ok(Vec::new());
        };

        let mut findings = Vec::new();

        if !r.reputation.is_empty() {
            let mut flags = Vec::new();
            if r.suspicious {
                flags.push("suspicious");
            }
            if r.details.blacklisted {
                flags.push("blacklisted");
            }
            if r.details.malicious_activity {
                flags.push("malicious activity");
            }
            if r.details.disposable {
                flags.push("disposable");
            }

            let mut f = Finding::new(
                self.id(),
                Category::Reputation,
                format!("Reputation: {}", r.reputation),
            )
            .confidence(Confidence::Medium)
            .extra("references", r.references.to_string());

            if !flags.is_empty() {
                f = f.detail(format!("flagged: {}", flags.join(", ")));
            }
            findings.push(f);
        }

        // Each profile is a service the address is confirmed registered with —
        // the account-existence signal, without the per-site scraping that
        // makes tools like holehe break every few months.
        for p in &r.details.profiles {
            findings.push(
                Finding::new(self.id(), Category::Profile, format!("{p} account"))
                    .detail("EmailRep reports this address registered with the service")
                    .confidence(Confidence::Medium),
            );
        }

        if r.details.credentials_leaked || r.details.data_breach {
            let mut what = Vec::new();
            if r.details.data_breach {
                what.push("appeared in a breach");
            }
            if r.details.credentials_leaked {
                what.push("had credentials leaked");
            }
            let mut f = Finding::new(
                self.id(),
                Category::Summary,
                format!("EmailRep: this address has {}", what.join(" and ")),
            )
            .confidence(Confidence::Medium);
            if let Some(seen) = &r.details.last_seen {
                f = f.detail(format!("last seen in a dataset: {seen}"));
            }
            findings.push(f);
        }

        let mut posture = Vec::new();
        if r.details.free_provider {
            posture.push("free provider");
        }
        if r.details.accept_all {
            posture.push("catch-all domain");
        }
        if r.details.spoofable {
            posture.push("spoofable (weak SPF/DMARC)");
        }
        if !r.details.deliverable {
            posture.push("not deliverable");
        }
        if !posture.is_empty() {
            findings.push(
                Finding::new(
                    self.id(),
                    Category::Infrastructure,
                    format!("Mailbox traits: {}", posture.join(", ")),
                )
                .confidence(Confidence::Medium),
            );
        }

        Ok(findings)
    }
}
