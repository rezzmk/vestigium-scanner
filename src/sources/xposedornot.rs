//! XposedOrNot — the richest source that needs no API key. Returns per-breach
//! detail, an aggregate risk score, and a password-strength breakdown.
//!
//! Note: it answers HTTP 200 for "nothing found" with all-null fields, so the
//! status code says nothing; only the body does.

use async_trait::async_trait;
use serde::Deserialize;

use super::{Ctx, ProbeError, Requirement, Source};
use crate::model::{Category, Confidence, Finding};
use crate::target::Target;

pub struct XposedOrNot;

#[derive(Debug, Deserialize)]
struct Response {
    #[serde(rename = "BreachMetrics")]
    metrics: Option<Metrics>,
    #[serde(rename = "ExposedBreaches")]
    exposed: Option<Exposed>,
    #[serde(rename = "PastesSummary")]
    pastes: Option<PasteSummary>,
}

#[derive(Debug, Deserialize)]
struct Metrics {
    #[serde(default)]
    risk: Vec<Risk>,
    #[serde(default)]
    passwords_strength: Vec<PasswordStrength>,
}

#[derive(Debug, Deserialize)]
struct Risk {
    #[serde(default)]
    risk_label: String,
    #[serde(default)]
    risk_score: u32,
}

/// Counts of how breaches stored this address's password, across all breaches
/// it appears in. A useful credential signal with no key and no password data.
#[derive(Debug, Default, Deserialize)]
struct PasswordStrength {
    #[serde(rename = "PlainText", default)]
    plain_text: u32,
    #[serde(rename = "EasyToCrack", default)]
    easy_to_crack: u32,
    #[serde(rename = "StrongHash", default)]
    strong_hash: u32,
    #[serde(rename = "Unknown", default)]
    unknown: u32,
}

#[derive(Debug, Deserialize)]
struct Exposed {
    #[serde(default)]
    breaches_details: Vec<BreachDetail>,
}

#[derive(Debug, Deserialize)]
struct BreachDetail {
    #[serde(default)]
    breach: String,
    #[serde(default)]
    details: String,
    #[serde(default)]
    domain: String,
    #[serde(default)]
    industry: String,
    /// Semicolon-separated: "Email addresses;Names;Phone numbers".
    #[serde(default)]
    xposed_data: String,
    #[serde(default)]
    xposed_date: String,
    #[serde(default)]
    xposed_records: u64,
    #[serde(default)]
    verified: String,
    #[serde(default)]
    password_risk: String,
}

#[derive(Debug, Deserialize)]
struct PasteSummary {
    #[serde(default)]
    cnt: u32,
}

#[async_trait]
impl Source for XposedOrNot {
    fn id(&self) -> &'static str {
        "xposedornot"
    }

    fn description(&self) -> &'static str {
        "breach analytics: per-breach detail, risk score, password-storage breakdown"
    }

    fn requirement(&self) -> Requirement {
        Requirement::Free
    }

    fn discloses(&self) -> &'static str {
        "the full email address, in the query string"
    }

    async fn probe(&self, ctx: &Ctx, target: &Target) -> Result<Vec<Finding>, ProbeError> {
        let url = format!(
            "https://api.xposedornot.com/v1/breach-analytics?email={}",
            urlencoding::encode(&target.email)
        );
        let Some(resp) = ctx.http.get_json::<Response>(&url, &[], None).await? else {
            return Ok(Vec::new());
        };

        let mut findings = Vec::new();

        if let Some(exposed) = &resp.exposed {
            for b in &exposed.breaches_details {
                if b.breach.is_empty() {
                    continue;
                }
                let classes: Vec<String> = b
                    .xposed_data
                    .split(';')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();

                // "verified: Yes" means the dataset was validated as genuine.
                let confidence = if b.verified.eq_ignore_ascii_case("yes") {
                    Confidence::High
                } else {
                    Confidence::Medium
                };

                let mut f = Finding::new(self.id(), Category::Breach, &b.breach)
                    .date(normalize_date(&b.xposed_date))
                    .data_classes(classes)
                    .confidence(confidence);

                if !b.details.is_empty() {
                    f = f.detail(&b.details);
                }
                if b.xposed_records > 0 {
                    f = f.records(b.xposed_records);
                }
                if !b.domain.is_empty() {
                    f = f.extra("domain", &b.domain);
                }
                if !b.industry.is_empty() {
                    f = f.extra("industry", &b.industry);
                }
                if !b.password_risk.is_empty() && b.password_risk != "unknown" {
                    f = f.extra("password_storage", &b.password_risk);
                }
                findings.push(f);
            }
        }

        if let Some(m) = &resp.metrics {
            if let Some(r) = m.risk.first() {
                if !r.risk_label.is_empty() {
                    findings.push(
                        Finding::new(
                            self.id(),
                            Category::Reputation,
                            format!("Exposure risk: {} ({}/100)", r.risk_label, r.risk_score),
                        )
                        .detail("XposedOrNot's aggregate score over all known breaches for this address")
                        .confidence(Confidence::Medium)
                        .extra("risk_score", r.risk_score.to_string()),
                    );
                }
            }

            if let Some(p) = m.passwords_strength.first() {
                let total = p.plain_text + p.easy_to_crack + p.strong_hash + p.unknown;
                if total > 0 {
                    // Plaintext storage is the signal that matters: those
                    // passwords needed no cracking to be usable.
                    let confidence = if p.plain_text > 0 {
                        Confidence::High
                    } else {
                        Confidence::Medium
                    };
                    findings.push(
                        Finding::new(
                            self.id(),
                            Category::Summary,
                            format!("Password storage across {total} breaches"),
                        )
                        .detail(format!(
                            "{} stored it in plaintext, {} with weak/crackable hashing, {} with a strong hash, {} unknown",
                            p.plain_text, p.easy_to_crack, p.strong_hash, p.unknown
                        ))
                        .confidence(confidence)
                        .extra("plaintext", p.plain_text.to_string())
                        .extra("easy_to_crack", p.easy_to_crack.to_string())
                        .extra("strong_hash", p.strong_hash.to_string()),
                    );
                }
            }
        }

        if let Some(p) = &resp.pastes {
            if p.cnt > 0 {
                findings.push(
                    Finding::new(
                        self.id(),
                        Category::Paste,
                        format!("{} paste(s) containing this address", p.cnt),
                    )
                    .confidence(Confidence::Medium),
                );
            }
        }

        Ok(findings)
    }
}

/// XposedOrNot dates are sometimes a bare year ("2026"), sometimes "2019-05".
fn normalize_date(raw: &str) -> String {
    let raw = raw.trim();
    if raw.len() == 4 && raw.chars().all(|c| c.is_ascii_digit()) {
        format!("{raw}-01")
    } else {
        raw.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn year_only_dates_become_sortable() {
        assert_eq!(normalize_date("2026"), "2026-01");
        assert_eq!(normalize_date("2019-05"), "2019-05");
        assert_eq!(normalize_date(""), "");
    }

    #[test]
    fn parses_the_empty_answer_shape() {
        // Exactly what the API returns for an address it has never seen.
        let body = r#"{"BreachMetrics":null,"BreachesSummary":{"site":""},
            "ExposedBreaches":null,"ExposedPastes":null,"PasteMetrics":null,
            "PastesSummary":{"cnt":0,"domain":"","tmpstmp":""}}"#;
        let r: Response = serde_json::from_str(body).unwrap();
        assert!(r.metrics.is_none());
        assert!(r.exposed.is_none());
        assert_eq!(r.pastes.unwrap().cnt, 0);
    }
}
