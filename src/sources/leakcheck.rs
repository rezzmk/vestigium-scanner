//! LeakCheck public API — free, no key, 1 rps.
//!
//! Two quirks worth knowing. It answers HTTP 200 with `success: false` for
//! "not found". And the `fields` array is a *union* across every source, not
//! per-breach: if one breach leaked a password and another leaked an address,
//! `fields` contains both with no way to tell which came from where. We
//! therefore report `fields` as an aggregate exposure summary and never
//! attribute it to individual breaches.

use async_trait::async_trait;
use serde::Deserialize;

use super::{Ctx, ProbeError, Requirement, Source};
use crate::model::{Category, Confidence, Finding};
use crate::target::Target;

pub struct LeakCheckPublic;

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Response {
    Found {
        #[allow(dead_code)]
        success: bool,
        found: u64,
        #[serde(default)]
        fields: Vec<String>,
        #[serde(default)]
        sources: Vec<SourceEntry>,
    },
    NotFound {
        #[allow(dead_code)]
        success: bool,
        error: String,
    },
}

#[derive(Debug, Deserialize)]
struct SourceEntry {
    #[serde(default)]
    name: String,
    #[serde(default)]
    date: String,
}

/// LeakCheck's raw field names mapped to the vocabulary the rest of the report
/// uses (which follows HIBP's data-class naming).
fn humanize_field(f: &str) -> &str {
    match f {
        "password" => "Passwords",
        "username" => "Usernames",
        "name" => "Names",
        "first_name" => "First names",
        "last_name" => "Last names",
        "middle_name" => "Middle names",
        "profile_name" => "Profile names",
        "phone" => "Phone numbers",
        "address" => "Physical addresses",
        "city" => "Cities",
        "state" => "States",
        "zip" => "Postal codes",
        "country" => "Countries",
        "dob" => "Dates of birth",
        "gender" => "Genders",
        "ip" | "ip1" | "ip2" => "IP addresses",
        "ssn" => "Social security numbers",
        "company_name" => "Employers",
        "id" => "Internal IDs",
        "origin" => "Source dataset labels",
        other => other,
    }
}

#[async_trait]
impl Source for LeakCheckPublic {
    fn id(&self) -> &'static str {
        "leakcheck"
    }

    fn description(&self) -> &'static str {
        "breach sources and exposed data categories (no values)"
    }

    fn requirement(&self) -> Requirement {
        Requirement::Free
    }

    fn discloses(&self) -> &'static str {
        "the full email address, in the query string"
    }

    async fn probe(&self, ctx: &Ctx, target: &Target) -> Result<Vec<Finding>, ProbeError> {
        let url = format!(
            "https://leakcheck.io/api/public?check={}",
            urlencoding::encode(&target.email)
        );
        let Some(resp) = ctx.http.get_json::<Response>(&url, &[], None).await? else {
            return Ok(Vec::new());
        };

        let (found, fields, sources) = match resp {
            // "Not found" is a real answer, but any other error is a failure
            // that must not be reported as "this address is clean".
            Response::NotFound { error, .. } if error == "Not found" => return Ok(Vec::new()),
            Response::NotFound { error, .. } => return Err(ProbeError::Other(error)),
            Response::Found {
                found,
                fields,
                sources,
                ..
            } => (found, fields, sources),
        };

        let mut findings = Vec::new();

        for s in sources {
            if s.name.is_empty() {
                continue;
            }
            findings.push(
                Finding::new(self.id(), Category::Breach, &s.name)
                    .date(s.date)
                    .confidence(Confidence::Medium),
            );
        }

        if !fields.is_empty() {
            let mut classes: Vec<String> = fields
                .iter()
                .map(|f| humanize_field(f).to_string())
                .collect();
            classes.sort();
            classes.dedup();

            findings.push(
                Finding::new(
                    self.id(),
                    Category::Summary,
                    format!("{found} record(s) across LeakCheck's corpus"),
                )
                .detail(
                    "Data categories below are the union across all of this address's \
                     records; LeakCheck's public API does not say which breach leaked which, \
                     so they are not attributed to individual breaches above.",
                )
                .data_classes(classes)
                .confidence(Confidence::High),
            );
        }

        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_not_found_as_an_answer() {
        let body = r#"{"success": false, "error": "Not found"}"#;
        match serde_json::from_str::<Response>(body).unwrap() {
            Response::NotFound { error, .. } => assert_eq!(error, "Not found"),
            _ => panic!("should parse as NotFound"),
        }
    }

    #[test]
    fn parses_a_hit() {
        let body = r#"{"success":true,"found":2,"fields":["password","ip"],
            "sources":[{"name":"Canva.com","date":"2019-05"},{"name":"Stealer Logs","date":""}]}"#;
        match serde_json::from_str::<Response>(body).unwrap() {
            Response::Found {
                found,
                fields,
                sources,
                ..
            } => {
                assert_eq!(found, 2);
                assert_eq!(fields.len(), 2);
                assert_eq!(sources[1].date, "");
            }
            _ => panic!("should parse as Found"),
        }
    }

    #[test]
    fn maps_field_names_to_report_vocabulary() {
        assert_eq!(humanize_field("password"), "Passwords");
        assert_eq!(humanize_field("ip2"), "IP addresses");
        // Unknown fields pass through rather than being dropped.
        assert_eq!(humanize_field("something_new"), "something_new");
    }
}

// ---------------------------------------------------------------------------
// Paid tier
// ---------------------------------------------------------------------------

/// LeakCheck Pro (API v2) returns the full records: per-breach field values
/// including passwords, with each value correctly attributed to its source
/// rather than unioned the way the public endpoint does.
///
/// Like DeHashed, responses are never cached to disk because they carry
/// cleartext credentials.
pub struct LeakCheckPro;

#[derive(Debug, Deserialize)]
struct ProResponse {
    #[serde(default)]
    success: bool,
    #[serde(default)]
    found: u64,
    #[serde(default)]
    result: Vec<ProRecord>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ProRecord {
    #[serde(default)]
    source: Option<ProSource>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    fields: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ProSource {
    #[serde(default)]
    name: String,
    #[serde(default)]
    breach_date: Option<String>,
    #[serde(default)]
    unverified: Option<bool>,
    #[serde(default)]
    passwordless: Option<bool>,
}

#[async_trait]
impl Source for LeakCheckPro {
    fn id(&self) -> &'static str {
        "leakcheck-pro"
    }

    fn provider(&self) -> &'static str {
        "leakcheck"
    }

    fn description(&self) -> &'static str {
        "full breach records including passwords, attributed per breach"
    }

    fn requirement(&self) -> Requirement {
        Requirement::Key("leakcheck")
    }

    fn discloses(&self) -> &'static str {
        "the full email address, in the URL path, authenticated with your API key"
    }

    async fn probe(&self, ctx: &Ctx, target: &Target) -> Result<Vec<Finding>, ProbeError> {
        let key = ctx
            .config
            .key("leakcheck")
            .ok_or_else(|| ProbeError::Other("no LeakCheck API key".into()))?
            .to_string();

        let url = format!(
            "https://leakcheck.io/api/v2/query/{}",
            urlencoding::encode(&target.email)
        );
        // Never cache: these bodies contain cleartext credentials.
        let Some(r): Option<ProResponse> = ctx
            .http
            .get_json_uncached(&url, &[("x-api-key", key)])
            .await?
        else {
            return Ok(Vec::new());
        };

        if !r.success {
            // "Not found" is an answer; anything else is a real failure.
            return match r.error.as_deref() {
                Some("Not found") | None => Ok(Vec::new()),
                Some(other) => Err(ProbeError::Other(other.to_string())),
            };
        }

        let mut findings = Vec::new();
        for rec in r.result {
            let (name, date, unverified, passwordless) = match &rec.source {
                Some(s) => (
                    s.name.clone(),
                    s.breach_date.clone().unwrap_or_default(),
                    s.unverified.unwrap_or(false),
                    s.passwordless.unwrap_or(false),
                ),
                None => (String::from("unnamed dataset"), String::new(), true, false),
            };

            let confidence = if unverified {
                Confidence::Medium
            } else {
                Confidence::High
            };

            let mut classes: Vec<String> = rec
                .fields
                .iter()
                .map(|f| humanize_field(f).to_string())
                .collect();
            classes.sort();
            classes.dedup();

            let mut breach = Finding::new(self.id(), Category::Breach, &name)
                .date(date.clone())
                .data_classes(classes)
                .confidence(confidence);
            if passwordless {
                breach = breach.extra("passwords", "none in this dataset");
            }
            findings.push(breach);

            if let Some(pw) = rec.password.filter(|p| !p.is_empty()) {
                let mut f = Finding::new(
                    self.id(),
                    Category::Credential,
                    format!("Password exposed in {name}"),
                )
                .date(date)
                .confidence(confidence)
                .credential(crate::model::Credential {
                    value: Some(pw),
                    ..Default::default()
                });
                if let Some(u) = rec.username.filter(|u| !u.is_empty()) {
                    f = f.extra("username", u);
                }
                findings.push(f);
            }
        }

        if findings.is_empty() && r.found > 0 {
            findings.push(
                Finding::new(
                    self.id(),
                    Category::Summary,
                    format!("{} record(s) found but no fields returned", r.found),
                )
                .confidence(Confidence::Low),
            );
        }

        Ok(findings)
    }
}

#[cfg(test)]
mod pro_tests {
    use super::*;

    #[test]
    fn parses_pro_records() {
        let body = r#"{"success":true,"found":2,"result":[
            {"source":{"name":"Canva.com","breach_date":"2019-05","unverified":false},
             "password":"hunter2","username":"marcos","fields":["password","username"]},
            {"source":{"name":"Unknown","passwordless":true},"fields":["email"]}]}"#;
        let r: ProResponse = serde_json::from_str(body).unwrap();
        assert!(r.success);
        assert_eq!(r.result.len(), 2);
        assert_eq!(r.result[0].password.as_deref(), Some("hunter2"));
        assert!(r.result[1].password.is_none());
    }

    #[test]
    fn treats_not_found_as_an_empty_answer() {
        let body = r#"{"success":false,"error":"Not found"}"#;
        let r: ProResponse = serde_json::from_str(body).unwrap();
        assert!(!r.success);
        assert_eq!(r.error.as_deref(), Some("Not found"));
    }
}
