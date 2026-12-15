//! Mail infrastructure for the address's domain: who actually handles its
//! mail, and whether the domain is defended against spoofing.
//!
//! Deliberately does *not* probe the mailbox over SMTP. `RCPT TO` probing is
//! unreliable against catch-all and greylisting configurations and gets the
//! source IP blocklisted; MX/SPF/DMARC inspection covers the useful part
//! without touching the target's mail server.

use async_trait::async_trait;
use hickory_resolver::proto::rr::RecordType;
use hickory_resolver::{Resolver, name_server::TokioConnectionProvider};

use super::{Ctx, ProbeError, Requirement, Source};
use crate::model::{Category, Confidence, Finding};
use crate::target::Target;

pub struct MailInfrastructure;

/// MX hostname fragments that identify the mail provider behind a domain.
const PROVIDERS: &[(&str, &str)] = &[
    ("google.com", "Google Workspace / Gmail"),
    ("googlemail.com", "Google Workspace / Gmail"),
    ("outlook.com", "Microsoft 365"),
    ("protection.outlook.com", "Microsoft 365"),
    ("protonmail.ch", "Proton Mail"),
    ("protonmail.com", "Proton Mail"),
    ("proton.me", "Proton Mail"),
    ("messagingengine.com", "Fastmail"),
    ("zoho.com", "Zoho Mail"),
    ("yandex.net", "Yandex Mail"),
    ("mail.ru", "Mail.ru"),
    ("icloud.com", "iCloud Mail"),
    ("yahoodns.net", "Yahoo Mail"),
    ("mimecast.com", "Mimecast (filtered)"),
    ("pphosted.com", "Proofpoint (filtered)"),
    ("barracudanetworks.com", "Barracuda (filtered)"),
    ("secureserver.net", "GoDaddy"),
    ("improvmx.com", "ImprovMX (forwarding)"),
    ("forwardemail.net", "ForwardEmail (forwarding)"),
    ("migadu.com", "Migadu"),
    ("mailgun.org", "Mailgun"),
    ("amazonaws.com", "Amazon SES/WorkMail"),
];

/// A small set of the most common disposable-mail domains. Not exhaustive —
/// it flags the obvious cases rather than pretending to be authoritative.
const DISPOSABLE: &[&str] = &[
    "mailinator.com",
    "guerrillamail.com",
    "10minutemail.com",
    "tempmail.com",
    "temp-mail.org",
    "throwawaymail.com",
    "yopmail.com",
    "trashmail.com",
    "sharklasers.com",
    "getnada.com",
    "dispostable.com",
    "maildrop.cc",
    "fakeinbox.com",
    "mailnesia.com",
    "mintemail.com",
    "spamgourmet.com",
    "tempinbox.com",
    "mohmal.com",
    "emailondeck.com",
    "burnermail.io",
];

#[async_trait]
impl Source for MailInfrastructure {
    fn id(&self) -> &'static str {
        "dns"
    }

    fn description(&self) -> &'static str {
        "MX provider, SPF/DMARC posture, disposable and role-account checks"
    }

    fn requirement(&self) -> Requirement {
        Requirement::Free
    }

    fn discloses(&self) -> &'static str {
        "the domain part only, to your DNS resolver — not the address"
    }

    async fn probe(&self, _ctx: &Ctx, target: &Target) -> Result<Vec<Finding>, ProbeError> {
        let mut findings = Vec::new();

        if DISPOSABLE.contains(&target.domain.as_str()) {
            findings.push(
                Finding::new(
                    self.id(),
                    Category::Infrastructure,
                    "Disposable email provider",
                )
                .detail(
                    "This domain is a known throwaway-mail service, so the address is \
                     unlikely to belong to a durable identity.",
                )
                .confidence(Confidence::High),
            );
        }

        if let Some(role) = target.role_account() {
            findings.push(
                Finding::new(
                    self.id(),
                    Category::Infrastructure,
                    format!("Role account (`{role}`)"),
                )
                .detail(
                    "A shared or functional mailbox rather than one person's; breach hits \
                     may involve several people.",
                )
                .confidence(Confidence::High),
            );
        }

        let resolver = Resolver::builder_tokio()
            .map_err(|e| ProbeError::Other(format!("no DNS resolver available: {e}")))?
            .build();

        // MX.
        let fqdn = format!("{}.", target.domain);
        match resolver.mx_lookup(fqdn.clone()).await {
            Ok(mx) => {
                let mut hosts: Vec<(u16, String)> = mx
                    .iter()
                    .map(|r| {
                        (
                            r.preference(),
                            r.exchange()
                                .to_string()
                                .trim_end_matches('.')
                                .to_lowercase(),
                        )
                    })
                    .collect();
                hosts.sort();

                let verdict = classify_mx(&hosts);
                let mut f = match &verdict {
                    MxVerdict::None => {
                        Finding::new(self.id(), Category::Infrastructure, "No MX records")
                            .detail("The domain cannot receive mail as configured.")
                    }
                    MxVerdict::Null => Finding::new(
                        self.id(),
                        Category::Infrastructure,
                        "Null MX — the domain accepts no mail",
                    )
                    .detail(
                        "An RFC 7505 null MX record declares that this domain never \
                         receives mail, so no mailbox exists at this address.",
                    ),
                    MxVerdict::Provider(name) => Finding::new(
                        self.id(),
                        Category::Infrastructure,
                        format!("Mail handled by {name}"),
                    ),
                    MxVerdict::Unrecognised => Finding::new(
                        self.id(),
                        Category::Infrastructure,
                        "Self-hosted or unrecognised mail provider",
                    ),
                };
                // The host list is only informative when there is one.
                if !matches!(verdict, MxVerdict::None | MxVerdict::Null) {
                    let list = hosts
                        .iter()
                        .map(|(p, h)| format!("{p} {h}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    f = f.detail(format!("MX: {list}"));
                }
                findings.push(f.confidence(Confidence::High));
            }
            Err(e) if is_no_records(&e) => {
                findings.push(
                    Finding::new(self.id(), Category::Infrastructure, "No MX records")
                        .detail("The domain cannot receive mail as configured.")
                        .confidence(Confidence::High),
                );
            }
            Err(e) => {
                return Err(ProbeError::Other(format!("MX lookup failed: {e}")));
            }
        }

        // SPF and DMARC, as a single posture finding.
        let spf = txt_records(&resolver, &fqdn)
            .await
            .into_iter()
            .find(|t| t.to_ascii_lowercase().starts_with("v=spf1"));
        let dmarc = txt_records(&resolver, &format!("_dmarc.{fqdn}"))
            .await
            .into_iter()
            .find(|t| t.to_ascii_lowercase().starts_with("v=dmarc1"));

        let dmarc_policy = dmarc.as_ref().and_then(|d| {
            d.split(';')
                .map(str::trim)
                .find_map(|p| p.strip_prefix("p=").map(str::to_string))
        });

        let posture = match (&spf, &dmarc_policy) {
            (Some(_), Some(p)) if p == "reject" || p == "quarantine" => {
                ("Spoofing defences in place", Confidence::High)
            }
            (Some(_), Some(_)) => ("Partial spoofing defences (DMARC p=none)", Confidence::High),
            (Some(_), None) => ("SPF only, no DMARC", Confidence::High),
            (None, _) => ("No SPF record", Confidence::High),
        };

        findings.push(
            Finding::new(self.id(), Category::Infrastructure, posture.0)
                .detail(format!(
                    "SPF: {} · DMARC: {}",
                    if spf.is_some() { "present" } else { "absent" },
                    dmarc_policy
                        .as_deref()
                        .map(|p| format!("p={p}"))
                        .unwrap_or_else(|| "absent".into())
                ))
                .confidence(posture.1)
                // Stable tags for remediation rules, independent of wording.
                .extra("spf", if spf.is_some() { "present" } else { "absent" })
                .extra("dmarc", dmarc_policy.as_deref().unwrap_or("absent")),
        );

        Ok(findings)
    }
}

/// What a domain's MX set says about where its mail goes.
#[derive(Debug, PartialEq, Eq)]
pub enum MxVerdict {
    /// No MX records at all.
    None,
    /// RFC 7505 null MX: the domain declares it accepts no mail.
    Null,
    /// Matched a known provider.
    Provider(&'static str),
    /// Has MX records that match no provider we know.
    Unrecognised,
}

/// Classify an MX set, given `(preference, host)` pairs with trailing dots
/// already stripped.
pub fn classify_mx(hosts: &[(u16, String)]) -> MxVerdict {
    if hosts.is_empty() {
        return MxVerdict::None;
    }
    // A null MX is a lone "." exchange, which becomes an empty host once the
    // trailing dot is trimmed. Catching it here matters: left alone it falls
    // through to the provider lookup and reports as self-hosted, which is the
    // opposite of what a null MX means.
    if hosts.len() == 1 && hosts[0].1.is_empty() {
        return MxVerdict::Null;
    }
    hosts
        .iter()
        .find_map(|(_, h)| {
            PROVIDERS
                .iter()
                .find(|(frag, _)| h.ends_with(frag) || h.contains(frag))
                .map(|(_, name)| MxVerdict::Provider(name))
        })
        .unwrap_or(MxVerdict::Unrecognised)
}

async fn txt_records(resolver: &Resolver<TokioConnectionProvider>, fqdn: &str) -> Vec<String> {
    match resolver.lookup(fqdn.to_string(), RecordType::TXT).await {
        Ok(lookup) => lookup
            .iter()
            .filter_map(|r| r.as_txt())
            .map(|txt| {
                txt.iter()
                    .map(|b| String::from_utf8_lossy(b).to_string())
                    .collect::<String>()
            })
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// "No records of this type" is an answer, not a failure.
fn is_no_records(e: &hickory_resolver::ResolveError) -> bool {
    matches!(e.kind(), hickory_resolver::ResolveErrorKind::Proto(_))
        || e.to_string().contains("no record")
        || e.to_string().contains("No records")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mx(pairs: &[(u16, &str)]) -> Vec<(u16, String)> {
        pairs.iter().map(|(p, h)| (*p, h.to_string())).collect()
    }

    #[test]
    fn null_mx_is_not_mistaken_for_self_hosting() {
        // example.com publishes exactly this. The host is empty because the
        // "." exchange has had its trailing dot trimmed.
        assert_eq!(classify_mx(&mx(&[(0, "")])), MxVerdict::Null);
    }

    #[test]
    fn no_records_is_distinct_from_a_null_mx() {
        assert_eq!(classify_mx(&[]), MxVerdict::None);
    }

    #[test]
    fn identifies_known_providers() {
        assert_eq!(
            classify_mx(&mx(&[(1, "aspmx.l.google.com")])),
            MxVerdict::Provider("Google Workspace / Gmail")
        );
        assert_eq!(
            classify_mx(&mx(&[(10, "acme-com.mail.protection.outlook.com")])),
            MxVerdict::Provider("Microsoft 365")
        );
        // Lowest preference is listed first but any host may identify it.
        assert_eq!(
            classify_mx(&mx(&[
                (5, "mx.selfhosted.example"),
                (10, "in1-smtp.messagingengine.com")
            ])),
            MxVerdict::Provider("Fastmail")
        );
    }

    #[test]
    fn unknown_providers_are_reported_as_unrecognised() {
        assert_eq!(
            classify_mx(&mx(&[(10, "mail.somebodys-own-server.example")])),
            MxVerdict::Unrecognised
        );
    }

    #[test]
    fn multiple_hosts_with_one_empty_is_not_a_null_mx() {
        // A null MX is only valid as the sole record; anything else is a
        // misconfiguration, not a declaration.
        assert_ne!(
            classify_mx(&mx(&[(0, ""), (10, "mail.example.net")])),
            MxVerdict::Null
        );
    }
}
