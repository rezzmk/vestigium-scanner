//! Credential masking.
//!
//! Passwords are shown masked by default so a report can be read, screenshotted
//! or pasted into a ticket without re-leaking the credential. `--reveal` opts
//! into cleartext explicitly.

use crate::model::{Credential, Finding};
use std::collections::HashMap;

/// Mask a password to its shape: first and last character, length, and
/// character classes. Short values reveal nothing at all.
pub fn mask(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    let n = chars.len();
    if n == 0 {
        return String::new();
    }
    if n <= 4 {
        return "•".repeat(n);
    }
    let keep = if n <= 8 { 1 } else { 2 };
    let head: String = chars.iter().take(keep).collect();
    let tail: String = chars.iter().skip(n - keep).collect();
    format!("{head}{}{tail}", "•".repeat(n - keep * 2))
}

/// Describe a password's composition without disclosing it.
pub fn shape(value: &str) -> String {
    let n = value.chars().count();
    let mut classes = Vec::new();
    if value.chars().any(|c| c.is_ascii_lowercase()) {
        classes.push("a-z");
    }
    if value.chars().any(|c| c.is_ascii_uppercase()) {
        classes.push("A-Z");
    }
    if value.chars().any(|c| c.is_ascii_digit()) {
        classes.push("0-9");
    }
    if value.chars().any(|c| !c.is_ascii_alphanumeric()) {
        classes.push("sym");
    }
    format!("{n} ch, {}", classes.join("+"))
}

/// Render a credential for display, honouring `--reveal`.
pub fn render(cred: &Credential, reveal: bool) -> String {
    let mut parts = Vec::new();

    match (&cred.value, &cred.hash) {
        (Some(v), _) => {
            if reveal {
                parts.push(v.clone());
            } else {
                parts.push(mask(v));
            }
            parts.push(format!("({})", shape(v)));
        }
        (None, Some(h)) => {
            let algo = cred.algorithm.as_deref().unwrap_or("hash");
            parts.push(format!("{algo} only"));
            if reveal {
                parts.push(h.clone());
            } else {
                parts.push(hash_prefix(h));
            }
        }
        (None, None) => parts.push("(no value returned)".into()),
    }

    if let Some(p) = cred.prevalence {
        if p > 0 {
            parts.push(format!("· seen {} times in Pwned Passwords", thousands(p)));
        }
    }
    if let Some(r) = cred.reuse_count {
        if r > 1 {
            parts.push(format!("· reused across {r} records"));
        }
    }

    parts.join(" ")
}

/// Strip cleartext from a report destined for machine output. Called unless
/// the user passed `--reveal`, so piping to a file cannot silently persist
/// credentials.
pub fn scrub_for_json(findings: &mut [Finding]) {
    for f in findings.iter_mut() {
        if let Some(c) = f.credential.as_mut() {
            c.value = None;
            // Unsalted MD5/SHA-1 hashes crack in seconds, so a full hash is
            // as good as the password. Keep only an identifying prefix, as
            // the terminal report does.
            c.hash = c.hash.as_deref().map(hash_prefix);
        }
    }
}

/// Enough of a hash to tell two apart, never enough to crack: at most eight
/// characters, and never more than half of it.
pub fn hash_prefix(hash: &str) -> String {
    let n = hash.chars().count();
    let keep = (n / 2).min(8);
    format!("{}…", hash.chars().take(keep).collect::<String>())
}

/// Count how many of this target's breaches share each password value, so
/// reuse can be reported without printing anything.
pub fn annotate_reuse(findings: &mut [Finding]) {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for f in findings.iter() {
        if let Some(v) = f.credential.as_ref().and_then(|c| c.value.as_ref()) {
            *counts.entry(v.clone()).or_default() += 1;
        }
    }
    for f in findings.iter_mut() {
        if let Some(c) = f.credential.as_mut() {
            if let Some(v) = &c.value {
                c.reuse_count = counts.get(v).copied();
            }
        }
    }
}

pub fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_keep_shape_not_content() {
        assert_eq!(mask("hunter2"), "h•••••2");
        assert_eq!(mask("correcthorsebattery"), "co•••••••••••••••ry");
        assert_eq!(mask("abcd"), "••••");
        assert_eq!(mask("a"), "•");
        assert_eq!(mask(""), "");
    }

    #[test]
    fn mask_never_leaks_more_than_four_characters() {
        let secret = "SuperSecret123!";
        let masked = mask(secret);
        let revealed: String = masked.chars().filter(|c| *c != '•').collect();
        assert!(revealed.chars().count() <= 4, "{masked} leaks too much");
    }

    #[test]
    fn describes_composition() {
        assert_eq!(shape("hunter2"), "7 ch, a-z+0-9");
        assert_eq!(shape("Passw0rd!"), "9 ch, a-z+A-Z+0-9+sym");
    }

    #[test]
    fn render_hides_by_default_and_reveals_on_request() {
        let c = Credential {
            value: Some("hunter2".into()),
            prevalence: Some(27_000),
            ..Default::default()
        };
        let hidden = render(&c, false);
        assert!(!hidden.contains("hunter2"));
        assert!(hidden.contains("h•••••2"));
        assert!(hidden.contains("27,000"));
        assert!(render(&c, true).contains("hunter2"));
    }

    #[test]
    fn json_scrub_drops_cleartext() {
        let mut f = vec![
            crate::model::Finding::new("x", crate::model::Category::Credential, "t").credential(
                Credential {
                    value: Some("hunter2".into()),
                    hash: Some("abc".into()),
                    ..Default::default()
                },
            ),
        ];
        scrub_for_json(&mut f);
        assert!(f[0].credential.as_ref().unwrap().value.is_none());
        assert!(
            f[0].credential.as_ref().unwrap().hash.is_some(),
            "hash kept"
        );
    }

    #[test]
    fn counts_password_reuse() {
        let mk = |v: &str| {
            crate::model::Finding::new("x", crate::model::Category::Credential, "t").credential(
                Credential {
                    value: Some(v.into()),
                    ..Default::default()
                },
            )
        };
        let mut f = vec![mk("same"), mk("same"), mk("other")];
        annotate_reuse(&mut f);
        assert_eq!(f[0].credential.as_ref().unwrap().reuse_count, Some(2));
        assert_eq!(f[2].credential.as_ref().unwrap().reuse_count, Some(1));
    }

    #[test]
    fn formats_thousands() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(1_000), "1,000");
        assert_eq!(thousands(143_606_147), "143,606,147");
    }
}
