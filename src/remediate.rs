//! Turn a report into a prioritized to-do list.
//!
//! A footprint report says *what* leaked; a self-audit needs to say what to do
//! about it. Each rule here looks at one kind of exposure and, when it fires,
//! emits concrete steps plus the evidence that triggered it. Rules key off
//! data classes, credential findings and the stable `extra` tags sources set
//! (`kind`, `spf`, `dmarc`), never off display titles, so rewording a title
//! cannot silently disable a rule.
//!
//! Evidence strings never contain credential values: they name the breach or
//! site, and credentials appear only in their masked form.

use serde::Serialize;

use crate::model::{Breach, Category, Finding, Report};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
        }
    }
}

/// One thing that triggered a rule: a breach, a credential, a DNS check.
#[derive(Debug, Clone, Serialize)]
pub struct Evidence {
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Remediation {
    /// Stable rule id, e.g. `VEST001`. Used as the SARIF rule id.
    pub id: &'static str,
    /// Short kebab-case name.
    pub name: &'static str,
    pub severity: Severity,
    pub title: &'static str,
    /// Why this matters, in one or two sentences.
    pub why: &'static str,
    pub steps: Vec<&'static str>,
    pub evidence: Vec<Evidence>,
}

/// Every rule, for SARIF's rule catalogue. `plan` returns the subset that fired.
pub fn rules() -> Vec<Remediation> {
    vec![
        rule(
            "VEST001",
            "password-exposed",
            Severity::Critical,
            "Change passwords exposed in breaches",
            "A password tied to this address leaked, as cleartext or as a hash that \
             can often be cracked. Anyone holding the dump can try it.",
            vec![
                "Change the password on every site listed below, and on any other site \
                 where you used the same or a similar password.",
                "Use a password manager so every site gets a unique, generated password.",
                "Turn on two-factor authentication, preferring passkeys or an authenticator \
                 app over SMS.",
            ],
        ),
        rule(
            "VEST002",
            "password-reused",
            Severity::Critical,
            "Stop reusing the same password",
            "The same password appears in several breaches, so one leak unlocks \
             every account that shares it. Credential-stuffing tools try exactly this.",
            vec![
                "Treat the reused password as public and retire it everywhere.",
                "Start with email, banking and any account that can reset others.",
                "Give each account a unique generated password from a password manager.",
            ],
        ),
        rule(
            "VEST003",
            "password-in-wordlists",
            Severity::High,
            "Recovered password is in public cracking wordlists",
            "Pwned Passwords has seen this password before, so it is in the lists \
             attackers try first, against any account, not just the breached one.",
            vec![
                "Never use this password again, anywhere.",
                "Replace it with a generated one from a password manager.",
            ],
        ),
        rule(
            "VEST004",
            "stealer-log",
            Severity::Critical,
            "Clean the device that leaked credentials to malware",
            "Infostealer malware captured this address and a password from a browser. \
             The device itself was compromised, and stolen session cookies can bypass \
             passwords and 2FA.",
            vec![
                "Scan the affected device with up-to-date anti-malware, or reinstall it.",
                "From a clean device, change the passwords for the sites listed below.",
                "Sign out of all sessions on those sites to revoke stolen cookies.",
                "Turn on two-factor authentication where it is not already on.",
            ],
        ),
        rule(
            "VEST005",
            "security-questions-exposed",
            Severity::High,
            "Change exposed security-question answers",
            "Security answers leaked; they rarely change, so they keep unlocking \
             account recovery for years.",
            vec![
                "Change the answers on any account that still uses security questions.",
                "Use random answers and store them in your password manager.",
            ],
        ),
        rule(
            "VEST006",
            "paste-exposure",
            Severity::High,
            "Address appeared in a public paste",
            "Pastes are often combo lists or doxxing dumps shared for immediate abuse.",
            vec![
                "Check whether the paste included a password; if so, follow VEST001.",
                "Expect targeted phishing and be wary of unexpected reset emails.",
            ],
        ),
        rule(
            "VEST007",
            "sensitive-breach",
            Severity::High,
            "Membership of a sensitive site is exposed",
            "For dating, adult, medical and similar sites, merely having an account \
             can be used for extortion, regardless of which fields leaked.",
            vec![
                "Delete the account if you no longer use it, and request data erasure.",
                "Be alert to extortion emails that cite this breach; do not pay or reply.",
            ],
        ),
        rule(
            "VEST008",
            "identity-data-exposed",
            Severity::Medium,
            "Identity data leaked: watch for fraud",
            "Dates of birth, addresses and government IDs are the raw material for \
             identity fraud and convincing impersonation.",
            vec![
                "Consider a credit freeze with the major credit bureaus.",
                "Watch statements and credit reports for accounts you did not open.",
            ],
        ),
        rule(
            "VEST009",
            "phone-exposed",
            Severity::Medium,
            "Phone number leaked: protect against SIM swaps",
            "A leaked number invites SMS phishing and SIM-swap attacks that hijack \
             SMS-based 2FA.",
            vec![
                "Set a port-out PIN or SIM lock with your mobile carrier.",
                "Move important accounts from SMS codes to an authenticator app or passkey.",
            ],
        ),
        rule(
            "VEST010",
            "no-spf",
            Severity::High,
            "Domain has no SPF record",
            "Without SPF, receivers cannot tell which servers may send as this domain, \
             so phishing that spoofs it is easier to deliver.",
            vec![
                "Publish an SPF TXT record listing your legitimate senders, ending in \
                 `-all` or `~all`.",
                "Then publish DMARC (see VEST011).",
            ],
        ),
        rule(
            "VEST011",
            "weak-dmarc",
            Severity::Medium,
            "DMARC is missing or not enforced",
            "Without an enforcing DMARC policy (p=quarantine or p=reject), mail \
             spoofing this domain is still delivered.",
            vec![
                "Publish `_dmarc` with `p=none` and a `rua=` address to collect reports.",
                "Once reports show only legitimate senders, move to `p=quarantine`, \
                 then `p=reject`.",
            ],
        ),
        rule(
            "VEST012",
            "targeted-phishing",
            Severity::Low,
            "Expect phishing that cites real breaches",
            "Breach data lets attackers write convincing, personalized lures.",
            vec![
                "Be skeptical of messages that quote old passwords or account details.",
                "Reach services through bookmarks, not links in unexpected emails.",
            ],
        ),
        rule(
            "VEST013",
            "mta-sts-not-enforced",
            Severity::Low,
            "Enforce TLS for inbound mail with MTA-STS",
            "Without an enforcing MTA-STS policy, an attacker on the network path can \
             strip STARTTLS and read or alter mail sent to this domain.",
            vec![
                "Serve a policy at `https://mta-sts.<domain>/.well-known/mta-sts.txt` \
                 listing your MX hosts, starting in `mode: testing`.",
                "Publish `_mta-sts.<domain>` TXT `v=STSv1; id=<serial>`.",
                "Once TLS-RPT reports are clean, switch to `mode: enforce`.",
            ],
        ),
        rule(
            "VEST014",
            "no-tls-rpt",
            Severity::Low,
            "Publish TLS-RPT to hear about delivery failures",
            "TLS-RPT makes senders report TLS failures delivering to this domain, \
             which is how a downgrade attack or broken MTA-STS gets noticed.",
            vec!["Publish `_smtp._tls.<domain>` TXT `v=TLSRPTv1; rua=mailto:<reports address>`."],
        ),
        rule(
            "VEST015",
            "dkim-not-found",
            Severity::Low,
            "Confirm outgoing mail is DKIM-signed",
            "No DKIM key was found under the common selectors. This is inconclusive, \
             since selectors cannot be listed, but unsigned mail weakens DMARC.",
            vec![
                "Check a sent message's `DKIM-Signature` header for its `s=` selector.",
                "If there is none, turn on DKIM signing with your mail provider and \
                 publish its key.",
            ],
        ),
    ]
}

fn rule(
    id: &'static str,
    name: &'static str,
    severity: Severity,
    title: &'static str,
    why: &'static str,
    steps: Vec<&'static str>,
) -> Remediation {
    Remediation {
        id,
        name,
        severity,
        title,
        why,
        steps,
        evidence: Vec::new(),
    }
}

/// The rules that fire for this report, most severe first, each with the
/// evidence that triggered it.
pub fn plan(report: &Report) -> Vec<Remediation> {
    let mut out: Vec<Remediation> = rules()
        .into_iter()
        .filter_map(|mut r| {
            r.evidence = evidence_for(r.id, report);
            (!r.evidence.is_empty()).then_some(r)
        })
        .collect();
    out.sort_by_key(|r| (r.severity, r.id));
    out
}

fn evidence_for(id: &str, report: &Report) -> Vec<Evidence> {
    let creds = || report.findings_in(Category::Credential);
    match id {
        "VEST001" => {
            let mut ev: Vec<Evidence> = creds()
                .filter(|f| !is_stealer(f))
                .filter(|f| {
                    f.credential
                        .as_ref()
                        .is_some_and(|c| c.value.is_some() || c.hash.is_some())
                })
                .map(|f| Evidence {
                    label: f.title.clone(),
                    detail: f.credential.as_ref().and_then(|c| c.algorithm.clone()),
                })
                .collect();
            ev.extend(breaches_with(report, &["passwords", "password hints"]));
            ev
        }
        "VEST002" => creds()
            .filter_map(|f| {
                let n = f.credential.as_ref()?.reuse_count?;
                (n > 1).then(|| Evidence {
                    label: f.title.clone(),
                    detail: Some(format!("same password in {n} records")),
                })
            })
            .collect(),
        "VEST003" => creds()
            .filter_map(|f| {
                let p = f.credential.as_ref()?.prevalence?;
                (p > 0).then(|| Evidence {
                    label: f.title.clone(),
                    detail: Some(format!(
                        "seen {} times in Pwned Passwords",
                        crate::redact::thousands(p)
                    )),
                })
            })
            .collect(),
        "VEST004" => creds()
            .filter(|f| is_stealer(f))
            .map(|f| Evidence {
                label: f
                    .extra
                    .get("site")
                    .cloned()
                    .unwrap_or_else(|| f.title.clone()),
                detail: None,
            })
            .collect(),
        "VEST005" => breaches_with(report, &["security questions and answers"]),
        "VEST006" => report
            .findings_in(Category::Paste)
            .map(|f| Evidence {
                label: f.title.clone(),
                detail: f.date.clone(),
            })
            .collect(),
        "VEST007" => report
            .timeline
            .iter()
            .filter(|b| b.sensitive)
            .map(breach_evidence)
            .collect(),
        "VEST008" => breaches_with(
            report,
            &[
                "dates of birth",
                "physical addresses",
                "government issued ids",
                "social security numbers",
                "passport numbers",
            ],
        ),
        "VEST009" => breaches_with(report, &["phone numbers"]),
        "VEST010" => dns_check(report, "spf", |v| v == "absent"),
        "VEST011" => dns_check(report, "dmarc", |v| v == "absent" || v == "none"),
        "VEST013" => dns_check(report, "mta_sts", |v| v != "enforce"),
        "VEST014" => dns_check(report, "tls_rpt", |v| v == "absent"),
        "VEST015" => dns_check(report, "dkim", |v| v == "not_found"),
        "VEST012" => {
            let n = report.timeline.len();
            if n == 0 {
                Vec::new()
            } else {
                vec![Evidence {
                    label: format!("{n} breach(es) on record for this address"),
                    detail: None,
                }]
            }
        }
        _ => Vec::new(),
    }
}

fn is_stealer(f: &Finding) -> bool {
    f.extra.get("kind").is_some_and(|k| k == "stealer_log")
}

/// Breaches whose data classes include any of `classes` (lowercase, exact).
fn breaches_with(report: &Report, classes: &[&str]) -> Vec<Evidence> {
    report
        .timeline
        .iter()
        .filter(|b| {
            b.data_classes
                .iter()
                .any(|dc| classes.contains(&dc.to_ascii_lowercase().as_str()))
        })
        .map(breach_evidence)
        .collect()
}

fn breach_evidence(b: &Breach) -> Evidence {
    Evidence {
        label: b.title.clone(),
        detail: b.date.clone(),
    }
}

/// Domain-posture evidence. Skipped for consumer mail domains: a Gmail user
/// cannot change gmail.com's DMARC, so telling them to would be noise.
fn dns_check(report: &Report, key: &str, fires: impl Fn(&str) -> bool) -> Vec<Evidence> {
    report
        .findings_in(Category::Infrastructure)
        .filter(|f| !f.extra.contains_key("consumer_domain"))
        .filter_map(|f| {
            let v = f.extra.get(key)?;
            fires(v).then(|| Evidence {
                label: format!("{}: {key} {v}", report.target.domain),
                detail: None,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::*;
    use std::collections::BTreeSet;

    fn empty_report() -> Report {
        Report {
            schema_version: 1,
            tool: "t".into(),
            generated_at: "2026-12-15T00:00:00Z".into(),
            target: TargetInfo {
                input: "a@example.com".into(),
                email: "a@example.com".into(),
                local: "a".into(),
                domain: "example.com".into(),
                canonical_email: None,
            },
            reference_data: ReferenceData {
                hibp_catalogue_breaches: None,
            },
            sources: vec![],
            timeline: vec![],
            findings: vec![],
        }
    }

    fn breach(title: &str, classes: &[&str]) -> Breach {
        Breach {
            canonical: title.to_lowercase(),
            title: title.into(),
            domain: None,
            date: Some("2020-01".into()),
            records: None,
            data_classes: classes.iter().map(|s| s.to_string()).collect(),
            seen_by: BTreeSet::from(["xposedornot".to_string()]),
            confidence: Confidence::High,
            in_hibp_catalogue: true,
            sensitive: false,
            description: None,
        }
    }

    fn ids(r: &Report) -> Vec<&'static str> {
        plan(r).iter().map(|x| x.id).collect()
    }

    #[test]
    fn clean_report_needs_nothing() {
        assert!(plan(&empty_report()).is_empty());
    }

    #[test]
    fn password_breach_fires_rotation_and_phishing() {
        let mut r = empty_report();
        r.timeline
            .push(breach("Example", &["Email addresses", "Passwords"]));
        let got = ids(&r);
        assert_eq!(got, vec!["VEST001", "VEST012"], "critical first");
    }

    #[test]
    fn email_and_ip_addresses_are_not_identity_data() {
        let mut r = empty_report();
        r.timeline
            .push(breach("Example", &["Email addresses", "IP addresses"]));
        assert!(!ids(&r).contains(&"VEST008"));
    }

    #[test]
    fn credential_signals_fire_their_rules() {
        let mut r = empty_report();
        r.findings.push(
            Finding::new("dehashed", Category::Credential, "Password exposed in X").credential(
                Credential {
                    value: Some("secret-value".into()),
                    prevalence: Some(12),
                    reuse_count: Some(3),
                    ..Default::default()
                },
            ),
        );
        r.findings.push(
            Finding::new(
                "hibp",
                Category::Credential,
                "Stealer log credential for a.com",
            )
            .extra("kind", "stealer_log")
            .extra("site", "a.com"),
        );
        let p = plan(&r);
        let got: Vec<_> = p.iter().map(|x| x.id).collect();
        assert_eq!(got, vec!["VEST001", "VEST002", "VEST004", "VEST003"]);
        // Evidence never carries the value.
        let dump = serde_json::to_string(&p).unwrap();
        assert!(!dump.contains("secret-value"));
    }

    #[test]
    fn dns_posture_rules_read_tags_not_titles() {
        let mut r = empty_report();
        r.findings.push(
            Finding::new("dns", Category::Infrastructure, "anything")
                .extra("spf", "present")
                .extra("dmarc", "none"),
        );
        assert_eq!(ids(&r), vec!["VEST011"]);
    }

    #[test]
    fn consumer_domains_get_no_domain_advice() {
        let mut r = empty_report();
        r.findings.push(
            Finding::new("dns", Category::Infrastructure, "anything")
                .extra("spf", "present")
                .extra("dmarc", "none")
                .extra("mta_sts", "absent")
                .extra("consumer_domain", "true"),
        );
        assert!(plan(&r).is_empty(), "the user cannot fix gmail.com's DNS");
    }

    #[test]
    fn transport_rules_fire_on_missing_hardening() {
        let mut r = empty_report();
        r.findings.push(
            Finding::new(
                "dns",
                Category::Infrastructure,
                "Mail transport not hardened",
            )
            .extra("mta_sts", "testing")
            .extra("tls_rpt", "absent")
            .extra("dkim", "not_found"),
        );
        assert_eq!(ids(&r), vec!["VEST013", "VEST014", "VEST015"]);
    }
}
