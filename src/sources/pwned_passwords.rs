//! Pwned Passwords range lookup.
//!
//! Not a source in the registry sense — it enriches credentials that other
//! sources recovered. Uses k-anonymity: only the first five characters of the
//! password's SHA-1 are sent, and the server returns every suffix sharing that
//! prefix, so the password itself never leaves the machine and the service
//! cannot tell which of the ~800 candidates was being asked about.

use sha1::{Digest, Sha1};

use crate::http::Http;
use crate::model::Finding;

const RANGE_URL: &str = "https://api.pwnedpasswords.com/range";

/// Split a password's SHA-1 into the 5-character prefix that gets sent and the
/// suffix that stays local.
fn split_hash(password: &str) -> (String, String) {
    let digest = hex::encode(Sha1::digest(password.as_bytes())).to_uppercase();
    let (prefix, suffix) = digest.split_at(5);
    (prefix.to_string(), suffix.to_string())
}

/// How many times this password appears in the corpus. `None` means the lookup
/// failed; `Some(0)` means it is genuinely absent.
pub async fn prevalence(http: &Http, password: &str) -> Option<u64> {
    if password.is_empty() {
        return None;
    }
    let (prefix, suffix) = split_hash(password);
    let body = http
        .get_text(&format!("{RANGE_URL}/{prefix}"))
        .await
        .ok()??;
    Some(count_in_range(&body, &suffix))
}

/// Parse the `SUFFIX:COUNT` lines the range endpoint returns.
fn count_in_range(body: &str, suffix: &str) -> u64 {
    for line in body.lines() {
        let Some((found, count)) = line.trim().split_once(':') else {
            continue;
        };
        if found.eq_ignore_ascii_case(suffix) {
            return count.trim().parse().unwrap_or(0);
        }
    }
    0
}

/// Annotate every recovered cleartext credential with its corpus prevalence.
pub async fn annotate(http: &Http, findings: &mut [Finding]) {
    for f in findings.iter_mut() {
        let Some(cred) = f.credential.as_mut() else {
            continue;
        };
        let Some(value) = cred.value.clone() else {
            continue;
        };
        if cred.prevalence.is_some() {
            continue;
        }
        cred.prevalence = prevalence(http, &value).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_and_splits_like_the_api_expects() {
        // Published example: SHA-1 of "P@ssw0rd" starts 21BD1.
        let (prefix, suffix) = split_hash("P@ssw0rd");
        assert_eq!(prefix, "21BD1");
        assert_eq!(prefix.len(), 5);
        assert_eq!(suffix.len(), 35);
        assert!(!format!("{prefix}{suffix}").contains("P@ssw0rd"));
    }

    #[test]
    fn finds_a_matching_suffix() {
        let body = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n\
                    00D4F6E8FA6EECAD2A3AA415EEC418D38EC:2\r\n";
        assert_eq!(
            count_in_range(body, "00D4F6E8FA6EECAD2A3AA415EEC418D38EC"),
            2
        );
        // Case-insensitive, since the API returns uppercase.
        assert_eq!(
            count_in_range(body, "0018a45c4d1def81644b54ab7f969b88d65"),
            1
        );
    }

    #[test]
    fn absent_suffix_is_zero_not_an_error() {
        let body = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n";
        assert_eq!(
            count_in_range(body, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"),
            0
        );
    }

    #[test]
    fn tolerates_malformed_lines() {
        let body = "garbage\n\nABC:notanumber\n0018A45C4D1DEF81644B54AB7F969B88D65:7\n";
        assert_eq!(
            count_in_range(body, "0018A45C4D1DEF81644B54AB7F969B88D65"),
            7
        );
        assert_eq!(count_in_range(body, "ABC"), 0);
    }
}
