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
        "MX provider, SPF/DMARC/MTA-STS/TLS-RPT/DKIM/BIMI posture, disposable and role checks"
    }

    fn requirement(&self) -> Requirement {
        Requirement::Free
    }

    fn discloses(&self) -> &'static str {
        "the domain part only, to your DNS resolver — not the address; plus one HTTPS request \
         to the domain's own mta-sts host if it publishes MTA-STS"
    }

    async fn probe(&self, ctx: &Ctx, target: &Target) -> Result<Vec<Finding>, ProbeError> {
        let mut findings = Vec::new();
        let consumer = CONSUMER_DOMAINS.contains(&target.domain.as_str());
        // Transport hardening only means something for a domain that takes mail.
        let mut accepts_mail = false;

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
                accepts_mail = !matches!(verdict, MxVerdict::None | MxVerdict::Null);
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

        if accepts_mail {
            findings.push(transport_posture(ctx, &resolver, &target.domain, consumer).await);
        }

        if consumer {
            // Tag every infrastructure finding: posture of a consumer mail
            // provider is not something the address's owner can change, so
            // remediation rules must not tell them to.
            for f in findings.iter_mut() {
                f.extra.insert("consumer_domain".into(), "true".into());
            }
        }

        Ok(findings)
    }
}

/// Mailbox providers whose domain posture belongs to the provider, not to
/// whoever holds an address there.
const CONSUMER_DOMAINS: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "yahoo.com",
    "ymail.com",
    "icloud.com",
    "me.com",
    "mac.com",
    "aol.com",
    "proton.me",
    "protonmail.com",
    "pm.me",
    "gmx.com",
    "gmx.net",
    "gmx.de",
    "web.de",
    "mail.com",
    "yandex.com",
    "yandex.ru",
    "mail.ru",
    "zoho.com",
    "fastmail.com",
    "tutanota.com",
    "tuta.io",
    "hey.com",
    "qq.com",
    "163.com",
];

/// DKIM keys live at `<selector>._domainkey.<domain>` and selectors cannot be
/// enumerated, so these are the ones the common senders use. A miss is
/// inconclusive, and reported as such.
const DKIM_SELECTORS: &[&str] = &[
    "google",
    "selector1",
    "selector2",
    "default",
    "dkim",
    "mail",
    "k1",
    "k2",
    "s1",
    "s2",
    "fm1",
    "fm2",
    "fm3",
    "protonmail",
    "protonmail2",
    "zoho",
    "mxvault",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StsMode {
    Enforce,
    Testing,
    None,
}

impl StsMode {
    fn label(self) -> &'static str {
        match self {
            StsMode::Enforce => "enforce",
            StsMode::Testing => "testing",
            StsMode::None => "none",
        }
    }
}

pub fn is_sts_record(txt: &str) -> bool {
    has_version(txt, "STSv1")
}

pub fn is_tlsrpt_record(txt: &str) -> bool {
    has_version(txt, "TLSRPTv1")
}

pub fn is_bimi_record(txt: &str) -> bool {
    has_version(txt, "BIMI1")
}

/// A usable DKIM key: `v=DKIM1` is optional, so key off a non-empty `p=`.
/// An empty `p=` is a revoked key and does not count.
pub fn is_dkim_key(txt: &str) -> bool {
    let tags: Vec<(&str, &str)> = txt
        .split(';')
        .filter_map(|t| t.split_once('='))
        .map(|(k, v)| (k.trim(), v.trim()))
        .collect();
    let version_ok = tags
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("v"))
        .is_none_or(|(_, v)| v.eq_ignore_ascii_case("DKIM1"));
    version_ok
        && tags
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("p") && !v.is_empty())
}

fn has_version(txt: &str, version: &str) -> bool {
    txt.split(';')
        .next()
        .and_then(|t| t.split_once('='))
        .is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("v") && v.trim().eq_ignore_ascii_case(version)
        })
}

/// Parse an MTA-STS policy file (RFC 8461 §3.2). `None` if it is malformed.
pub fn parse_sts_policy(body: &str) -> Option<StsMode> {
    let mut version_ok = false;
    let mut mode = None;
    for line in body.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        match (k.trim(), v.trim()) {
            ("version", "STSv1") => version_ok = true,
            ("mode", "enforce") => mode = Some(StsMode::Enforce),
            ("mode", "testing") => mode = Some(StsMode::Testing),
            ("mode", "none") => mode = Some(StsMode::None),
            _ => {}
        }
    }
    if version_ok { mode } else { None }
}

/// MTA-STS, TLS-RPT, DKIM and BIMI as one finding: how well mail to and
/// from the domain is protected in transit and authenticated.
async fn transport_posture(
    ctx: &Ctx,
    resolver: &Resolver<TokioConnectionProvider>,
    domain: &str,
    consumer: bool,
) -> Finding {
    let sts_txt = txt_records(resolver, &format!("_mta-sts.{domain}.")).await;
    let mta_sts = if sts_txt.iter().any(|t| is_sts_record(t)) {
        // The policy itself is only served over HTTPS from the domain's own
        // mta-sts host; the TXT record alone just announces it.
        let url = format!("https://mta-sts.{domain}/.well-known/mta-sts.txt");
        match ctx.http.get_text(&url).await {
            Ok(Some(body)) => parse_sts_policy(&body)
                .map(|m| m.label().to_string())
                .unwrap_or_else(|| "invalid".into()),
            _ => "unreachable".into(),
        }
    } else {
        "absent".into()
    };

    let tls_rpt = txt_records(resolver, &format!("_smtp._tls.{domain}."))
        .await
        .iter()
        .any(|t| is_tlsrpt_record(t));
    let bimi = txt_records(resolver, &format!("default._bimi.{domain}."))
        .await
        .iter()
        .any(|t| is_bimi_record(t));

    let lookups = DKIM_SELECTORS.iter().map(|sel| async move {
        let found = txt_records(resolver, &format!("{sel}._domainkey.{domain}."))
            .await
            .iter()
            .any(|t| is_dkim_key(t));
        found.then_some(*sel)
    });
    let dkim: Vec<&str> = futures::future::join_all(lookups)
        .await
        .into_iter()
        .flatten()
        .collect();

    let enforced = mta_sts == "enforce";
    let (title, confidence) = match (enforced, tls_rpt, dkim.is_empty()) {
        (true, true, false) => ("Mail transport hardened", Confidence::High),
        (false, false, true) => ("Mail transport not hardened", Confidence::Medium),
        _ => ("Mail transport partly hardened", Confidence::Medium),
    };

    let dkim_text = if dkim.is_empty() {
        "not found under common selectors (inconclusive)".to_string()
    } else {
        format!("selector {}", dkim.join(", "))
    };
    let mut detail = format!(
        "MTA-STS: {mta_sts} · TLS-RPT: {} · DKIM: {dkim_text} · BIMI: {}",
        if tls_rpt { "present" } else { "absent" },
        if bimi { "present" } else { "absent" },
    );
    if consumer {
        detail.push_str(" · set by the mail provider, not the address holder");
    }

    Finding::new("dns", Category::Infrastructure, title)
        .detail(detail)
        .confidence(confidence)
        .extra("mta_sts", mta_sts)
        .extra("tls_rpt", if tls_rpt { "present" } else { "absent" })
        .extra(
            "dkim",
            if dkim.is_empty() {
                "not_found"
            } else {
                "found"
            },
        )
        .extra("bimi", if bimi { "present" } else { "absent" })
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

    #[test]
    fn recognises_policy_records() {
        assert!(is_sts_record("v=STSv1; id=20240101"));
        assert!(is_sts_record("V=stsv1;id=1"));
        assert!(!is_sts_record("v=spf1 -all"));
        assert!(is_tlsrpt_record("v=TLSRPTv1; rua=mailto:tls@example.com"));
        assert!(!is_tlsrpt_record("v=STSv1; id=1"));
        assert!(is_bimi_record("v=BIMI1; l=https://example.com/logo.svg"));
        assert!(!is_bimi_record("BIMI1"));
    }

    #[test]
    fn dkim_needs_a_live_key() {
        assert!(is_dkim_key(
            "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GN"
        ));
        // v= is optional in DKIM records.
        assert!(is_dkim_key("k=rsa; p=MIGfMA0GCSqGSIb3"));
        // An empty p= is a revoked key.
        assert!(!is_dkim_key("v=DKIM1; k=rsa; p="));
        assert!(!is_dkim_key("v=spf1 include:_spf.google.com ~all"));
        assert!(!is_dkim_key("v=DKIM2; p=abc"));
    }

    #[test]
    fn parses_mta_sts_policies() {
        let enforce =
            "version: STSv1\r\nmode: enforce\r\nmx: *.mail.example.com\r\nmax_age: 604800\r\n";
        assert_eq!(parse_sts_policy(enforce), Some(StsMode::Enforce));
        assert_eq!(
            parse_sts_policy("version: STSv1\nmode: testing\nmx: mx.example.com\n"),
            Some(StsMode::Testing)
        );
        assert_eq!(
            parse_sts_policy("mode: enforce\n"),
            None,
            "version is required"
        );
        assert_eq!(parse_sts_policy("<html>404</html>"), None);
    }
}
