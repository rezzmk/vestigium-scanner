//! Report renderers. Every one of them shows credentials only through
//! [`crate::redact::render`], which masks unless the caller asked to reveal,
//! so no output format can become the leak.

pub mod html;
pub mod json;
pub mod markdown;
pub mod sarif;
pub mod terminal;

use crate::model::{Category, Finding, Outcome, Report};

/// What a source's outcome means, in words. Shared by the document formats so
/// they cannot drift apart on the silence-versus-failure distinction.
pub fn outcome_text(o: &Outcome) -> String {
    match o {
        Outcome::Ok { findings } => format!("{findings} finding(s)"),
        Outcome::NoData => "answered: no records for this address".into(),
        Outcome::Filtered { reason } => format!("not run: {reason}"),
        Outcome::Skipped { reason } => format!("unavailable: {reason}"),
        Outcome::RateLimited {
            retry_after_secs: Some(n),
        } => format!("rate limited, retry in {n}s"),
        Outcome::RateLimited { .. } => "rate limited".into(),
        Outcome::Error { message } => format!("error: {message}"),
    }
}

/// Sources the user excluded with their own flags. Listing them one by one
/// buries the ledger, so documents fold them into a single line.
pub fn filtered_count(report: &Report) -> usize {
    report
        .sources
        .iter()
        .filter(|s| matches!(s.outcome, Outcome::Filtered { .. }))
        .count()
}

/// Sources worth a row in a document's coverage table.
pub fn ledger(report: &Report) -> impl Iterator<Item = &crate::model::SourceReport> {
    report
        .sources
        .iter()
        .filter(|s| !matches!(s.outcome, Outcome::Filtered { .. }))
}

/// Non-credential findings worth listing in a document, grouped by category.
pub fn supporting_findings(report: &Report) -> Vec<(Category, Vec<&Finding>)> {
    [
        Category::Profile,
        Category::Paste,
        Category::Reputation,
        Category::Infrastructure,
        Category::Summary,
    ]
    .into_iter()
    .map(|c| (c, report.findings_in(c).collect::<Vec<_>>()))
    .filter(|(_, v)| !v.is_empty())
    .collect()
}

/// `extra` entries meant for a reader, skipping machine tags.
pub fn visible_extras(f: &Finding) -> impl Iterator<Item = (&String, &String)> {
    f.extra
        .iter()
        .filter(|(k, _)| !crate::model::INTERNAL_EXTRA_KEYS.contains(&k.as_str()))
}
