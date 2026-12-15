//! Compare two scans of the same address and say what changed.
//!
//! This is what makes vestigium usable from a scheduled job: keep last run's
//! JSON, scan again, and fail the job when a new exposure shows up. Reports
//! are compared as written by `--format json` (credentials scrubbed), so
//! credentials are matched by where they were found, not by value: the
//! values are deliberately not in the files.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use serde::Serialize;

use crate::model::{Category, Report, SCHEMA_VERSION};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum FailOn {
    /// Fail only when a new breach appears.
    Breach,
    /// Fail only when a new credential (password, hash, stealer log) appears.
    Credential,
    /// Fail on any new breach, credential or paste.
    Any,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Breach,
    Credential,
    Paste,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Breach => "breach",
            Kind::Credential => "credential",
            Kind::Paste => "paste",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Change {
    pub kind: Kind,
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Delta {
    pub target: String,
    /// The old scan was missing entirely: everything in the new one is new.
    pub first_scan: bool,
    pub added: Vec<Change>,
    pub removed: Vec<Change>,
    /// Sources that answered last time but not this time. "Nothing new" from
    /// a scan with gaps is weaker evidence than it looks.
    pub new_gaps: Vec<String>,
}

impl Delta {
    pub fn fails(&self, on: FailOn) -> bool {
        self.added.iter().any(|c| match on {
            FailOn::Any => true,
            FailOn::Breach => c.kind == Kind::Breach,
            FailOn::Credential => c.kind == Kind::Credential,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.new_gaps.is_empty()
    }
}

/// Load a report written by `--format json`, checking its schema version.
pub fn load(path: &Path) -> Result<Report> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let report: Report = serde_json::from_str(&text)
        .with_context(|| format!("{} is not a vestigium JSON report", path.display()))?;
    if report.schema_version != SCHEMA_VERSION {
        bail!(
            "{} has schema version {}, this build reads {}",
            path.display(),
            report.schema_version,
            SCHEMA_VERSION
        );
    }
    Ok(report)
}

/// What changed between `old` and `new`. With no `old`, every exposure in
/// `new` counts as added.
pub fn diff(old: Option<&Report>, new: &Report) -> Result<Delta> {
    if let Some(old) = old {
        if old.target.email != new.target.email {
            bail!(
                "reports are for different addresses ({} vs {})",
                old.target.email,
                new.target.email
            );
        }
    }

    let before = old.map(exposures).unwrap_or_default();
    let after = exposures(new);

    let mut added = Vec::new();
    let mut removed = Vec::new();
    for (key, (n_after, change)) in &after {
        let n_before = before.get(key).map(|(n, _)| *n).unwrap_or(0);
        for _ in n_before..*n_after {
            added.push(change.clone());
        }
    }
    for (key, (n_before, change)) in &before {
        let n_after = after.get(key).map(|(n, _)| *n).unwrap_or(0);
        for _ in n_after..*n_before {
            removed.push(change.clone());
        }
    }

    let new_gaps = match old {
        Some(old) => new
            .sources
            .iter()
            .filter(|s| s.outcome.is_coverage_gap())
            .filter(|s| {
                old.sources
                    .iter()
                    .any(|o| o.id == s.id && o.outcome.answered())
            })
            .map(|s| s.id.clone())
            .collect(),
        None => Vec::new(),
    };

    Ok(Delta {
        target: new.target.email.clone(),
        first_scan: old.is_none(),
        added,
        removed,
        new_gaps,
    })
}

type Key = (Kind, String);

/// Every exposure in a report, keyed for comparison, with a multiplicity:
/// one database can leak several passwords for the same address.
fn exposures(r: &Report) -> BTreeMap<Key, (usize, Change)> {
    let mut out: BTreeMap<Key, (usize, Change)> = BTreeMap::new();
    let mut add = |key: Key, change: Change| {
        out.entry(key).or_insert((0, change)).0 += 1;
    };

    for b in &r.timeline {
        let mut detail = Vec::new();
        if let Some(d) = &b.date {
            detail.push(d.clone());
        }
        if !b.data_classes.is_empty() {
            detail.push(
                b.data_classes
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", "),
            );
        }
        add(
            (Kind::Breach, b.canonical.clone()),
            Change {
                kind: Kind::Breach,
                label: b.title.clone(),
                detail: (!detail.is_empty()).then(|| detail.join("; ")),
            },
        );
    }

    for f in r.findings_in(Category::Credential) {
        add(
            (Kind::Credential, format!("{}\u{0}{}", f.source, f.title)),
            Change {
                kind: Kind::Credential,
                label: f.title.clone(),
                detail: Some(format!("via {}", f.source)),
            },
        );
    }

    for f in r.findings_in(Category::Paste) {
        let date = f.date.clone().unwrap_or_default();
        add(
            (
                Kind::Paste,
                format!("{}\u{0}{}\u{0}{date}", f.source, f.title),
            ),
            Change {
                kind: Kind::Paste,
                label: f.title.clone(),
                detail: f.date.clone(),
            },
        );
    }

    out
}

/// Human-readable summary of one delta.
pub fn render(d: &Delta) -> String {
    use crate::report::neutralize;
    // Labels come from report files, which came from remote services.
    let mut d = d.clone();
    d.target = neutralize(&d.target);
    for c in d.added.iter_mut().chain(d.removed.iter_mut()) {
        c.label = neutralize(&c.label);
        c.detail = c.detail.as_deref().map(neutralize);
    }
    d.new_gaps = d.new_gaps.iter().map(|g| neutralize(g)).collect();
    let mut o = String::new();
    let head = if d.first_scan {
        format!(
            "{}: no previous scan, {} exposure(s) on record",
            d.target,
            d.added.len()
        )
    } else if d.is_empty() {
        format!("{}: no change", d.target)
    } else {
        format!(
            "{}: {} new, {} no longer reported",
            d.target,
            d.added.len(),
            d.removed.len()
        )
    };
    o.push_str(&head);
    o.push('\n');
    for (sign, list) in [("+", &d.added), ("-", &d.removed)] {
        for c in list {
            o.push_str(&format!("  {sign} {:<10} {}", c.kind.label(), c.label));
            if let Some(det) = &c.detail {
                o.push_str(&format!(" ({det})"));
            }
            o.push('\n');
        }
    }
    if !d.new_gaps.is_empty() {
        o.push_str(&format!(
            "  ! answered last time but not now: {} (no change there proves nothing)\n",
            d.new_gaps.join(", ")
        ));
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::*;
    use std::collections::BTreeSet;

    fn report(email: &str) -> Report {
        Report {
            schema_version: SCHEMA_VERSION,
            tool: "t".into(),
            generated_at: "2026-12-15T00:00:00Z".into(),
            target: TargetInfo {
                input: email.into(),
                email: email.into(),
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

    fn breach(key: &str) -> Breach {
        Breach {
            canonical: key.into(),
            title: key.to_uppercase(),
            domain: None,
            date: Some("2025-01".into()),
            records: None,
            data_classes: BTreeSet::from(["Passwords".to_string()]),
            seen_by: BTreeSet::from(["hibp".to_string()]),
            confidence: Confidence::High,
            in_hibp_catalogue: true,
            sensitive: false,
            description: None,
        }
    }

    fn cred(source: &str, title: &str) -> Finding {
        Finding::new(source, Category::Credential, title)
    }

    #[test]
    fn identical_reports_do_not_fail() {
        let mut r = report("a@example.com");
        r.timeline.push(breach("x"));
        let d = diff(Some(&r), &r).unwrap();
        assert!(d.is_empty());
        assert!(!d.fails(FailOn::Any));
    }

    #[test]
    fn a_new_breach_fails_breach_and_any_but_not_credential() {
        let old = report("a@example.com");
        let mut new = old.clone();
        new.timeline.push(breach("fresh"));
        let d = diff(Some(&old), &new).unwrap();
        assert_eq!(d.added.len(), 1);
        assert!(d.fails(FailOn::Breach));
        assert!(d.fails(FailOn::Any));
        assert!(!d.fails(FailOn::Credential));
    }

    #[test]
    fn a_second_password_from_the_same_database_is_new() {
        let mut old = report("a@example.com");
        old.findings.push(cred("dehashed", "Password exposed in X"));
        let mut new = old.clone();
        new.findings.push(cred("dehashed", "Password exposed in X"));
        let d = diff(Some(&old), &new).unwrap();
        assert_eq!(d.added.len(), 1, "multiplicity must count");
        assert!(d.fails(FailOn::Credential));
    }

    #[test]
    fn disappearing_exposure_is_reported_but_does_not_fail() {
        let mut old = report("a@example.com");
        old.timeline.push(breach("gone"));
        let new = report("a@example.com");
        let d = diff(Some(&old), &new).unwrap();
        assert_eq!(d.removed.len(), 1);
        assert!(!d.fails(FailOn::Any));
    }

    #[test]
    fn first_scan_counts_everything_as_new() {
        let mut new = report("a@example.com");
        new.timeline.push(breach("x"));
        let d = diff(None, &new).unwrap();
        assert!(d.first_scan);
        assert!(d.fails(FailOn::Breach));
    }

    #[test]
    fn different_addresses_are_an_error() {
        let a = report("a@example.com");
        let b = report("b@example.com");
        assert!(diff(Some(&a), &b).is_err());
    }

    #[test]
    fn sources_that_stopped_answering_are_flagged() {
        let mut old = report("a@example.com");
        old.sources.push(SourceReport {
            id: "hibp".into(),
            requirement: "key:hibp".into(),
            outcome: Outcome::NoData,
            elapsed_ms: 1,
        });
        let mut new = old.clone();
        new.sources[0].outcome = Outcome::RateLimited {
            retry_after_secs: None,
        };
        let d = diff(Some(&old), &new).unwrap();
        assert_eq!(d.new_gaps, vec!["hibp".to_string()]);
        assert!(!d.fails(FailOn::Any), "a gap is a warning, not an exposure");
        assert!(render(&d).contains("proves nothing"));
    }

    #[test]
    fn rendered_diff_neutralizes_escape_sequences() {
        let old = report("a@example.com");
        let mut new = old.clone();
        let mut b = breach("evil");
        b.title = "Evil\u{1b}]52;c;Zm9v\u{7}".into();
        new.timeline.push(b);
        let out = render(&diff(Some(&old), &new).unwrap());
        assert!(!out.contains('\u{1b}') && !out.contains('\u{7}'), "{out:?}");
        assert!(out.contains("\\u{1b}"));
    }
}
