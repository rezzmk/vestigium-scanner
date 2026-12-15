//! The address under investigation, plus everything derivable from it locally.

use anyhow::{Context, Result, bail};
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::model::TargetInfo;

#[derive(Debug, Clone)]
pub struct Target {
    /// Exactly what the user typed.
    pub input: String,
    /// Trimmed and lowercased — the form sent to APIs and hashed for Gravatar.
    pub email: String,
    pub local: String,
    pub domain: String,
    /// Provider-canonical form (plus-tag stripped, dots removed for Gmail).
    /// `None` when it is the same as `email`.
    pub canonical_email: Option<String>,
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
}

/// Providers that ignore dots in the local part.
const DOT_INSENSITIVE: &[&str] = &["gmail.com", "googlemail.com"];

/// Providers known to honour `+tag` subaddressing.
const PLUS_ADDRESSING: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "fastmail.com",
    "protonmail.com",
    "proton.me",
    "icloud.com",
    "yahoo.com",
    "zoho.com",
];

impl Target {
    /// Parse and validate. We validate ourselves rather than trusting the
    /// remote APIs: LeakCheck's public endpoint silently falls back to a
    /// *username* search for anything that is not an email, so a typo would
    /// otherwise return confident results about a complete stranger.
    pub fn parse(input: &str) -> Result<Target> {
        let email = input.trim().to_ascii_lowercase();
        if email.is_empty() {
            bail!("no email address given");
        }
        let at = email
            .find('@')
            .with_context(|| format!("`{input}` is not an email address (no @)"))?;
        if email.matches('@').count() != 1 {
            bail!("`{input}` is not an email address (multiple @)");
        }
        let (local, domain) = email.split_at(at);
        let domain = &domain[1..];

        if local.is_empty() {
            bail!("`{input}` has an empty local part");
        }
        if domain.is_empty() || !domain.contains('.') {
            bail!("`{input}` has no valid domain");
        }
        if domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
            bail!("`{input}` has a malformed domain");
        }
        if email.contains(char::is_whitespace) {
            bail!("`{input}` contains whitespace");
        }

        let canonical = canonicalize(local, domain);
        let canonical_email = (canonical != local).then(|| format!("{canonical}@{domain}"));

        Ok(Target {
            input: input.to_string(),
            md5: hex::encode(Md5::digest(email.as_bytes())),
            sha1: hex::encode(Sha1::digest(email.as_bytes())).to_uppercase(),
            sha256: hex::encode(Sha256::digest(email.as_bytes())),
            local: local.to_string(),
            domain: domain.to_string(),
            canonical_email,
            email,
        })
    }

    /// Plausible usernames for this person, most-likely first. Used only for
    /// the opt-in `--deep` sweep; a username match is never proof of identity.
    pub fn username_candidates(&self) -> Vec<String> {
        let base = canonicalize(&self.local, &self.domain);
        let mut out = vec![base.clone()];

        // Strip a trailing numeric suffix: "marcos1987" -> "marcos".
        let trimmed = base.trim_end_matches(|c: char| c.is_ascii_digit());
        if trimmed.len() >= 3 && trimmed != base {
            out.push(trimmed.to_string());
        }

        // Separator-joined handles: "first.last" -> "firstlast", "first_last".
        if base.contains(['.', '_', '-']) {
            let squashed: String = base.chars().filter(|c| !"._-".contains(*c)).collect();
            if squashed.len() >= 3 {
                out.push(squashed);
            }
            if let Some((first, _)) = base.split(['.', '_', '-']).next().zip(Some(())) {
                if first.len() >= 4 {
                    out.push(first.to_string());
                }
            }
        }

        // Order is meaningful: the first candidate is the one the --deep sweep
        // checks, so the full local part must stay first. Dedup in place.
        let mut seen = std::collections::HashSet::new();
        out.retain(|u| u.len() >= 3 && seen.insert(u.clone()));
        out
    }

    /// Is this a shared/role mailbox rather than a person?
    pub fn role_account(&self) -> Option<&'static str> {
        const ROLES: &[&str] = &[
            "admin",
            "administrator",
            "info",
            "support",
            "sales",
            "contact",
            "help",
            "noreply",
            "no-reply",
            "postmaster",
            "webmaster",
            "hostmaster",
            "abuse",
            "security",
            "billing",
            "marketing",
            "hr",
            "jobs",
            "careers",
            "office",
            "team",
            "hello",
            "mail",
            "root",
        ];
        let base = canonicalize(&self.local, &self.domain);
        ROLES.iter().find(|r| **r == base).copied()
    }

    pub fn info(&self) -> TargetInfo {
        TargetInfo {
            input: self.input.clone(),
            email: self.email.clone(),
            local: self.local.clone(),
            domain: self.domain.clone(),
            canonical_email: self.canonical_email.clone(),
        }
    }
}

/// Reduce a local part to the mailbox it actually reaches.
fn canonicalize(local: &str, domain: &str) -> String {
    let mut s = local.to_string();
    if PLUS_ADDRESSING.contains(&domain) {
        if let Some(plus) = s.find('+') {
            s.truncate(plus);
        }
    }
    if DOT_INSENSITIVE.contains(&domain) {
        s = s.replace('.', "");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_emails() {
        for bad in [
            "notanemail",
            "",
            "@example.com",
            "a@",
            "a@b",
            "a@@b.com",
            "a b@example.com",
            "a@.com",
            "a@example..com",
        ] {
            assert!(Target::parse(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn normalizes_case_and_whitespace() {
        let t = Target::parse("  Marcos@Example.COM  ").unwrap();
        assert_eq!(t.email, "marcos@example.com");
        assert_eq!(t.local, "marcos");
        assert_eq!(t.domain, "example.com");
        assert!(t.canonical_email.is_none());
    }

    #[test]
    fn gravatar_md5_matches_published_example() {
        // Gravatar's documented hash for this address.
        let t = Target::parse("test@example.com").unwrap();
        assert_eq!(t.md5, "55502f40dc8b7c769880b10874abc9d0");
    }

    #[test]
    fn canonicalizes_gmail_dots_and_tags() {
        let t = Target::parse("first.last+shopping@gmail.com").unwrap();
        assert_eq!(t.canonical_email.as_deref(), Some("firstlast@gmail.com"));
        // Dots are significant elsewhere.
        let t = Target::parse("first.last@fastmail.com").unwrap();
        assert_eq!(t.canonical_email, None);
        let t = Target::parse("first.last+tag@fastmail.com").unwrap();
        assert_eq!(
            t.canonical_email.as_deref(),
            Some("first.last@fastmail.com")
        );
    }

    #[test]
    fn derives_username_candidates() {
        let t = Target::parse("marcos.caramalho1987@gmail.com").unwrap();
        let u = t.username_candidates();
        assert!(u.contains(&"marcoscaramalho1987".to_string()));
        assert!(u.contains(&"marcoscaramalho".to_string()));
    }

    #[test]
    fn full_local_part_is_the_first_candidate() {
        let t = Target::parse("john.smith1987@example.com").unwrap();
        let u = t.username_candidates();
        assert_eq!(u[0], "john.smith1987");
        assert!(u.contains(&"john".to_string()));
        let unique: std::collections::HashSet<_> = u.iter().collect();
        assert_eq!(unique.len(), u.len(), "duplicate candidates: {u:?}");
    }

    #[test]
    fn spots_role_accounts() {
        assert_eq!(
            Target::parse("admin@acme.com").unwrap().role_account(),
            Some("admin")
        );
        assert_eq!(
            Target::parse("marcos@acme.com").unwrap().role_account(),
            None
        );
    }
}
