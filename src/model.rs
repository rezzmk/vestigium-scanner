//! Core data model: findings, correlated breaches, and per-source accounting.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// How much we trust a finding. `High` means an authoritative source confirmed
/// it; `Low` means it is suggestive but could easily be a different person.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Confidence::High => "high",
            Confidence::Medium => "medium",
            Confidence::Low => "low",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// Appearance in a named data breach.
    Breach,
    /// Appearance in a paste dump.
    Paste,
    /// An actual credential (hash or cleartext) tied to the address.
    Credential,
    /// A profile, account, or public identity.
    Profile,
    /// Mail infrastructure and domain posture.
    Infrastructure,
    /// Reputation / risk scoring.
    Reputation,
    /// Aggregate exposure statistics that cannot be attributed to one breach.
    Summary,
}

impl Category {
    pub fn heading(self) -> &'static str {
        match self {
            Category::Breach => "breaches",
            Category::Paste => "pastes",
            Category::Credential => "credentials",
            Category::Profile => "profiles & accounts",
            Category::Infrastructure => "mail infrastructure",
            Category::Reputation => "reputation",
            Category::Summary => "exposure summary",
        }
    }
}

/// A credential recovered from a breach corpus. `value` is only ever populated
/// by sources that return cleartext; it is masked at render time unless the
/// user explicitly passes `--reveal`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Credential {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    /// Times this password appears in the Pwned Passwords corpus.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prevalence: Option<u64>,
    /// How many of this target's breaches share this same value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reuse_count: Option<usize>,
}

/// One atom of intelligence from one source.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub source: String,
    pub category: Category,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Source-provided date, normalized to `YYYY-MM` or `YYYY-MM-DD` when possible.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data_classes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub records: Option<u64>,
    pub confidence: Confidence,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential: Option<Credential>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, String>,
}

impl Finding {
    pub fn new(source: &str, category: Category, title: impl Into<String>) -> Self {
        Finding {
            source: source.to_string(),
            category,
            title: title.into(),
            detail: None,
            url: None,
            date: None,
            data_classes: Vec::new(),
            records: None,
            confidence: Confidence::Medium,
            credential: None,
            extra: BTreeMap::new(),
        }
    }

    pub fn detail(mut self, d: impl Into<String>) -> Self {
        self.detail = Some(d.into());
        self
    }

    pub fn url(mut self, u: impl Into<String>) -> Self {
        self.url = Some(u.into());
        self
    }

    pub fn date(mut self, d: impl Into<String>) -> Self {
        let d = d.into();
        if !d.is_empty() {
            self.date = Some(d);
        }
        self
    }

    pub fn maybe_date(mut self, d: Option<String>) -> Self {
        self.date = d.filter(|s| !s.is_empty());
        self
    }

    pub fn records(mut self, n: u64) -> Self {
        self.records = Some(n);
        self
    }

    pub fn data_classes(mut self, c: Vec<String>) -> Self {
        self.data_classes = c;
        self
    }

    pub fn confidence(mut self, c: Confidence) -> Self {
        self.confidence = c;
        self
    }

    pub fn credential(mut self, c: Credential) -> Self {
        self.credential = Some(c);
        self
    }

    pub fn extra(mut self, k: &str, v: impl Into<String>) -> Self {
        self.extra.insert(k.to_string(), v.into());
        self
    }
}

/// `extra` keys that are machine tags for remediation rules rather than
/// information for a reader. Human renderers skip them.
pub const INTERNAL_EXTRA_KEYS: &[&str] = &[
    "avatar",
    "kind",
    "spf",
    "dmarc",
    "mta_sts",
    "tls_rpt",
    "dkim",
    "bimi",
    "consumer_domain",
];

/// What happened when we asked a source. The whole point of keeping this
/// separate from the findings is so a report can never render "we asked and
/// found nothing" the same way as "we never managed to ask".
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Outcome {
    /// Queried successfully and got results.
    Ok { findings: usize },
    /// Queried successfully; the source has nothing on this address.
    NoData,
    /// Not queried because the user excluded it (--only, --skip, --free-only,
    /// or it needs --deep). Their own choice, so it is not a gap in coverage.
    Filtered { reason: String },
    /// Not queried because it could not be: no API key, no local corpus.
    Skipped { reason: String },
    /// Queried but throttled.
    RateLimited {
        #[serde(skip_serializing_if = "Option::is_none")]
        retry_after_secs: Option<u64>,
    },
    /// Queried and it failed.
    Error { message: String },
}

impl Outcome {
    /// True when the source actually answered, so an empty result is meaningful.
    pub fn answered(&self) -> bool {
        matches!(self, Outcome::Ok { .. } | Outcome::NoData)
    }

    /// True when the source could have answered but did not — a real gap in
    /// coverage, as opposed to one the user deliberately created.
    pub fn is_coverage_gap(&self) -> bool {
        matches!(
            self,
            Outcome::Skipped { .. } | Outcome::RateLimited { .. } | Outcome::Error { .. }
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceReport {
    pub id: String,
    pub requirement: String,
    pub outcome: Outcome,
    pub elapsed_ms: u128,
}

/// A real-world breach incident, merged from however many sources named it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Breach {
    /// Normalized join key.
    pub canonical: String,
    /// Best human-readable title we have.
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub records: Option<u64>,
    pub data_classes: BTreeSet<String>,
    /// Sources that independently named this breach.
    pub seen_by: BTreeSet<String>,
    pub confidence: Confidence,
    /// Confirmed against the HIBP breach catalogue.
    pub in_hibp_catalogue: bool,
    /// HIBP flags breaches whose mere membership is itself sensitive —
    /// dating, adult and medical sites — where disclosure causes harm beyond
    /// the leaked fields.
    pub sensitive: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl Breach {
    /// Distinct providers that named this breach. `seen_by` lists source ids,
    /// and two ids can share a provider; only independent providers count as
    /// corroboration.
    pub fn provider_count(&self) -> usize {
        self.seen_by
            .iter()
            .map(|id| crate::sources::provider_of(id))
            .collect::<BTreeSet<_>>()
            .len()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetInfo {
    pub input: String,
    pub email: String,
    pub local: String,
    pub domain: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonical_email: Option<String>,
}

/// Provenance for the reference data correlation leans on. Without this, a
/// report where the catalogue failed to load is indistinguishable from one
/// where no breach happened to be in it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReferenceData {
    /// Number of breaches in the HIBP catalogue, or `None` if it could not be
    /// loaded — in which case no breach in this report carries catalogue
    /// metadata or confirmation.
    pub hibp_catalogue_breaches: Option<usize>,
}

/// Version of the JSON report shape. Bump on any incompatible change: `diff`
/// refuses to compare reports across versions rather than guess.
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub schema_version: u32,
    pub tool: String,
    pub generated_at: String,
    pub target: TargetInfo,
    pub reference_data: ReferenceData,
    pub sources: Vec<SourceReport>,
    pub timeline: Vec<Breach>,
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn findings_in(&self, c: Category) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(move |f| f.category == c)
    }

    /// Sources that were asked and answered, for honest "nothing found" wording.
    pub fn answered_count(&self) -> usize {
        self.sources.iter().filter(|s| s.outcome.answered()).count()
    }

    /// Sources that represent a genuine gap: asked-for but unavailable.
    /// Excludes ones the user filtered out themselves.
    pub fn unavailable(&self) -> impl Iterator<Item = &SourceReport> {
        self.sources.iter().filter(|s| s.outcome.is_coverage_gap())
    }

    /// Sources eligible to answer, i.e. not excluded by the user's own flags.
    pub fn eligible_count(&self) -> usize {
        self.sources
            .iter()
            .filter(|s| !matches!(s.outcome, Outcome::Filtered { .. }))
            .count()
    }
}
