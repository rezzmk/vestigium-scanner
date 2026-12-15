//! DeHashed — a paid search over leaked records. Returns actual field values,
//! including passwords and password hashes.
//!
//! Responses are never written to the on-disk cache: masking a password on
//! screen is pointless if a cleartext copy lands in `~/.cache`.

use async_trait::async_trait;
use serde::Deserialize;

use super::{Ctx, ProbeError, Requirement, Source};
use crate::model::{Category, Confidence, Credential, Finding};
use crate::target::Target;

pub struct DeHashed;

/// DeHashed v2 returns most fields as arrays, but older records and some
/// fields come back as bare strings.
#[derive(Debug, Default, Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
    #[default]
    Null,
}

impl OneOrMany {
    fn into_vec(self) -> Vec<String> {
        match self {
            OneOrMany::One(s) if !s.is_empty() => vec![s],
            OneOrMany::One(_) => Vec::new(),
            OneOrMany::Many(v) => v.into_iter().filter(|s| !s.is_empty()).collect(),
            OneOrMany::Null => Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct Response {
    #[serde(default)]
    entries: Option<Vec<Entry>>,
    #[serde(default)]
    total: u64,
}

#[derive(Debug, Deserialize)]
struct Entry {
    #[serde(default)]
    database_name: String,
    #[serde(default)]
    password: OneOrMany,
    #[serde(default)]
    hashed_password: OneOrMany,
    #[serde(default)]
    username: OneOrMany,
    #[serde(default)]
    name: OneOrMany,
    #[serde(default)]
    phone: OneOrMany,
    #[serde(default)]
    address: OneOrMany,
    #[serde(default)]
    ip_address: OneOrMany,
}

#[async_trait]
impl Source for DeHashed {
    fn id(&self) -> &'static str {
        "dehashed"
    }

    fn description(&self) -> &'static str {
        "leaked record values: passwords, hashes, usernames, phones, addresses"
    }

    fn requirement(&self) -> Requirement {
        Requirement::Key("dehashed")
    }

    fn discloses(&self) -> &'static str {
        "the full email address, in a POST body, authenticated with your API key"
    }

    async fn probe(&self, ctx: &Ctx, target: &Target) -> Result<Vec<Finding>, ProbeError> {
        let key = ctx
            .config
            .key("dehashed")
            .ok_or_else(|| ProbeError::Other("no DeHashed API key".into()))?
            .to_string();

        let body = serde_json::json!({
            "query": format!("email:\"{}\"", quote_escape(&target.email)),
            "page": 1,
            "size": 100,
            "de_dupe": true,
        });

        let resp: Option<Response> = ctx
            .http
            .post_json(
                "https://api.dehashed.com/v2/search",
                &[
                    ("dehashed-api-key", key),
                    ("content-type", "application/json".into()),
                ],
                &body,
                // Never cache: these bodies contain cleartext credentials.
                false,
            )
            .await?;

        let Some(resp) = resp else {
            return Ok(Vec::new());
        };
        let entries = resp.entries.unwrap_or_default();

        let mut findings = Vec::new();
        for e in entries {
            let db = if e.database_name.is_empty() {
                "unnamed dataset".to_string()
            } else {
                e.database_name.clone()
            };

            let passwords = e.password.into_vec();
            let hashes = e.hashed_password.into_vec();

            // One credential finding per distinct value, so reuse counting and
            // prevalence lookups operate on real values.
            for p in &passwords {
                findings.push(
                    Finding::new(
                        self.id(),
                        Category::Credential,
                        format!("Password exposed in {db}"),
                    )
                    .confidence(Confidence::High)
                    .credential(Credential {
                        value: Some(p.clone()),
                        ..Default::default()
                    }),
                );
            }
            for h in &hashes {
                findings.push(
                    Finding::new(
                        self.id(),
                        Category::Credential,
                        format!("Password hash exposed in {db}"),
                    )
                    .confidence(Confidence::High)
                    .credential(Credential {
                        hash: Some(h.clone()),
                        algorithm: Some(guess_algorithm(h).to_string()),
                        ..Default::default()
                    }),
                );
            }

            // Everything else about the person, attributed to its dataset.
            let mut attributes: Vec<(&str, Vec<String>)> = vec![
                ("usernames", e.username.into_vec()),
                ("names", e.name.into_vec()),
                ("phones", e.phone.into_vec()),
                ("addresses", e.address.into_vec()),
                ("IP addresses", e.ip_address.into_vec()),
            ];
            attributes.retain(|(_, v)| !v.is_empty());

            if !attributes.is_empty() {
                let mut f = Finding::new(self.id(), Category::Breach, &db)
                    .confidence(Confidence::High)
                    .data_classes(
                        attributes
                            .iter()
                            .map(|(k, _)| capitalize(k))
                            .collect::<Vec<_>>(),
                    );
                for (k, v) in attributes {
                    f = f.extra(k, v.join(", "));
                }
                findings.push(f);
            }
        }

        if resp.total > 0 && findings.is_empty() {
            findings.push(
                Finding::new(
                    self.id(),
                    Category::Summary,
                    format!(
                        "{} record(s) matched but returned no usable fields",
                        resp.total
                    ),
                )
                .confidence(Confidence::Low),
            );
        }

        Ok(findings)
    }
}

/// Escape a value for use inside DeHashed's double-quoted query syntax.
/// `Target::parse` already refuses quotes and backslashes; this keeps the
/// query intact even if that validation is ever loosened.
fn quote_escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Identify a hash by its shape. Length alone cannot distinguish every
/// algorithm, so anything ambiguous is reported as unknown rather than guessed.
fn guess_algorithm(hash: &str) -> &'static str {
    let h = hash.trim();
    if h.starts_with("$2a$") || h.starts_with("$2b$") || h.starts_with("$2y$") {
        return "bcrypt";
    }
    if h.starts_with("$argon2") {
        return "argon2";
    }
    if h.starts_with("$6$") {
        return "sha512crypt";
    }
    if h.starts_with("$5$") {
        return "sha256crypt";
    }
    if h.starts_with("$1$") {
        return "md5crypt";
    }
    if h.starts_with("sha1$") || h.starts_with("pbkdf2") {
        return "pbkdf2/django";
    }
    let hex_only = !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit());
    match (h.len(), hex_only) {
        (32, true) => "MD5 or NTLM",
        (40, true) => "SHA-1",
        (64, true) => "SHA-256",
        (128, true) => "SHA-512",
        _ => "unknown hash",
    }
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_both_string_and_array_fields() {
        let body = r#"{"total":1,"entries":[{"database_name":"X",
            "password":"single","username":["a","b"],"name":null}]}"#;
        let r: Response = serde_json::from_str(body).unwrap();
        let e = &r.entries.as_ref().unwrap()[0];
        assert_eq!(r.total, 1);
        assert_eq!(e.database_name, "X");
    }

    #[test]
    fn one_or_many_normalizes_to_a_vec() {
        assert_eq!(OneOrMany::One("a".into()).into_vec(), vec!["a"]);
        assert_eq!(
            OneOrMany::One(String::new()).into_vec(),
            Vec::<String>::new()
        );
        assert_eq!(OneOrMany::Null.into_vec(), Vec::<String>::new());
        assert_eq!(
            OneOrMany::Many(vec!["a".into(), String::new()]).into_vec(),
            vec!["a"]
        );
    }

    #[test]
    fn identifies_hash_families() {
        assert_eq!(guess_algorithm("$2b$12$abcdefghijklmnopqrstuv"), "bcrypt");
        assert_eq!(
            guess_algorithm("5f4dcc3b5aa765d61d8327deb882cf99"),
            "MD5 or NTLM"
        );
        assert_eq!(guess_algorithm("a".repeat(40).as_str()), "SHA-1");
        assert_eq!(guess_algorithm("$argon2id$v=19$..."), "argon2");
        // Not hex and not a known prefix: say so rather than guess.
        assert_eq!(guess_algorithm("zzzz"), "unknown hash");
    }

    #[test]
    fn query_values_cannot_close_the_quotes() {
        assert_eq!(quote_escape(r#"a"b\c"#), r#"a\"b\\c"#);
    }
}
