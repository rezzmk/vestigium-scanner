//! Cross-source correlation.
//!
//! Every source names breaches differently — `Mpgh.net`, `MyFitnessPal`,
//! `Doordash-2026`, `Collection 1` — so a naive report shows the same incident
//! three times under three names. This module folds them into one entry per
//! real-world incident, records which sources corroborated it, and joins the
//! result against HIBP's free catalogue for authoritative metadata.

use std::collections::BTreeSet;

use crate::model::{Breach, Category, Confidence, Finding};
use crate::sources::hibp::Catalogue;

/// Public suffixes that appear in breach names and carry no meaning for
/// matching: `Mpgh.net` and `Mpgh` are the same incident.
const STRIPPABLE_TLDS: &[&str] = &[
    "com", "net", "org", "io", "co", "ru", "de", "fr", "uk", "br", "in", "gov", "edu", "me", "tv",
    "cc", "biz", "info", "us", "ca", "au", "nl", "pl", "it", "es", "jp", "cn", "se", "no", "fi",
    "dk", "ch", "at", "be", "cz", "gr",
];

/// Reduce a breach name to a stable join key.
///
/// Lowercases, drops a trailing year, strips a trailing public suffix and then
/// removes every non-alphanumeric character. Deliberately lossy: collisions
/// between genuinely distinct breaches that differ only by TLD are far rarer
/// than the same breach being named inconsistently.
pub fn canonical_key(name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return String::new();
    }

    // Split on separators so "Doordash-2026" and "OGusers 2020" lose the year.
    let mut parts: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|p| !p.is_empty())
        .collect();

    if parts.len() > 1 {
        if let Some(last) = parts.last() {
            let is_year = last.len() == 4
                && last.chars().all(|c| c.is_ascii_digit())
                && last.starts_with(['1', '2']);
            if is_year || STRIPPABLE_TLDS.contains(last) {
                parts.pop();
            }
        }
    }

    parts.concat()
}

/// Build the merged timeline from every breach-category finding.
///
/// Two passes are needed. The first folds together names that normalize
/// identically. The second runs *after* the catalogue join, because sources
/// disagree about which name a breach even has: LeakCheck reports the domain
/// (`Magairports.com`) where XposedOrNot reports the name
/// (`ManchesterAirportsGroup`). Both match the catalogue, but under different
/// index keys, so they only converge once each entry has been re-keyed to the
/// catalogue's authoritative name.
pub fn build_timeline(findings: &[Finding], catalogue: &Catalogue) -> Vec<Breach> {
    let mut merged: Vec<Breach> = Vec::new();

    for f in findings.iter().filter(|f| f.category == Category::Breach) {
        let key = canonical_key(&f.title);
        if key.is_empty() {
            continue;
        }

        if let Some(existing) = merged.iter_mut().find(|b| b.canonical == key) {
            absorb(existing, f);
        } else {
            merged.push(Breach {
                canonical: key,
                title: f.title.clone(),
                domain: f.extra.get("domain").cloned(),
                date: f.date.clone(),
                records: f.records,
                data_classes: f.data_classes.iter().cloned().collect(),
                seen_by: BTreeSet::from([f.source.clone()]),
                confidence: f.confidence,
                in_hibp_catalogue: false,
                sensitive: false,
                description: f.detail.clone(),
            });
        }
    }

    for b in &mut merged {
        enrich(b, catalogue);
    }

    // Second pass: entries re-keyed onto the same catalogue identity are the
    // same incident reported under different names.
    let mut deduped: Vec<Breach> = Vec::with_capacity(merged.len());
    for b in merged {
        match deduped.iter_mut().find(|e| e.canonical == b.canonical) {
            Some(existing) => fold(existing, &b),
            None => deduped.push(b),
        }
    }

    for b in &mut deduped {
        // Independent corroboration raises confidence regardless of catalogue.
        if b.provider_count() >= 2 {
            b.confidence = Confidence::High;
        }
    }

    // Newest first; undated entries sink to the bottom rather than sorting as
    // if they happened in year zero.
    deduped.sort_by(|a, b| match (&a.date, &b.date) {
        (Some(x), Some(y)) => y.cmp(x).then_with(|| a.title.cmp(&b.title)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.title.cmp(&b.title),
    });

    deduped
}

/// Overlay authoritative catalogue metadata and adopt its canonical identity.
fn enrich(b: &mut Breach, catalogue: &Catalogue) {
    let Some(entry) = catalogue.lookup(&b.canonical) else {
        return;
    };
    b.in_hibp_catalogue = true;

    // Re-key to the catalogue's own name so every alias converges here.
    let authoritative = canonical_key(&entry.name);
    if !authoritative.is_empty() {
        b.canonical = authoritative;
    }

    // The catalogue is authoritative: prefer its title, date, counts and data
    // classes over whatever a per-account source reported.
    if !entry.title.is_empty() {
        b.title = entry.title.clone();
    }
    if !entry.breach_date.is_empty() {
        b.date = Some(entry.breach_date.clone());
    }
    if entry.pwn_count > 0 {
        b.records = Some(entry.pwn_count);
    }
    if !entry.domain.is_empty() {
        b.domain = Some(entry.domain.clone());
    }
    for dc in &entry.data_classes {
        b.data_classes.insert(dc.clone());
    }
    if b.description.is_none() && !entry.description.is_empty() {
        b.description = Some(strip_html(&entry.description));
    }
    if entry.is_verified {
        b.confidence = Confidence::High;
    }
    b.sensitive = entry.is_sensitive;
}

/// Merge one already-built breach into another.
fn fold(existing: &mut Breach, other: &Breach) {
    for s in &other.seen_by {
        existing.seen_by.insert(s.clone());
    }
    for dc in &other.data_classes {
        existing.data_classes.insert(dc.clone());
    }
    match (&existing.date, &other.date) {
        (None, Some(d)) => existing.date = Some(d.clone()),
        (Some(cur), Some(new)) if new.len() > cur.len() => existing.date = Some(new.clone()),
        _ => {}
    }
    if existing.records.is_none() {
        existing.records = other.records;
    }
    if existing.domain.is_none() {
        existing.domain = other.domain.clone();
    }
    if existing.description.is_none() {
        existing.description = other.description.clone();
    }
    existing.in_hibp_catalogue |= other.in_hibp_catalogue;
    existing.sensitive |= other.sensitive;
    existing.confidence = existing.confidence.max(other.confidence);
}

fn absorb(existing: &mut Breach, f: &Finding) {
    existing.seen_by.insert(f.source.clone());
    for dc in &f.data_classes {
        existing.data_classes.insert(dc.clone());
    }
    // Prefer the more specific date: "2019-05-24" over "2019-05" over nothing.
    match (&existing.date, &f.date) {
        (None, Some(d)) => existing.date = Some(d.clone()),
        (Some(cur), Some(new)) if new.len() > cur.len() => existing.date = Some(new.clone()),
        _ => {}
    }
    if existing.records.is_none() {
        existing.records = f.records;
    }
    if existing.domain.is_none() {
        existing.domain = f.extra.get("domain").cloned();
    }
    if existing.description.is_none() {
        existing.description = f.detail.clone();
    }
    // Prefer the title that carries capitalisation, e.g. "MyFitnessPal".
    if f.title.chars().any(|c| c.is_ascii_uppercase())
        && !existing
            .title
            .chars()
            .skip(1)
            .any(|c| c.is_ascii_uppercase())
    {
        existing.title = f.title.clone();
    }
    existing.confidence = existing.confidence.max(f.confidence);
}

/// HIBP breach descriptions are HTML fragments.
fn strip_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for c in s.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    out.replace("&quot;", "\"")
        .replace("&amp;", "&")
        .replace("&#39;", "'")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sources::hibp::{Catalogue, CatalogueEntry};
    use std::collections::HashMap;

    #[test]
    fn folds_naming_variants_together() {
        assert_eq!(canonical_key("Mpgh.net"), "mpgh");
        assert_eq!(canonical_key("Mpgh"), "mpgh");
        assert_eq!(canonical_key("MyFitnessPal"), "myfitnesspal");
        assert_eq!(canonical_key("Doordash-2026"), "doordash");
        assert_eq!(canonical_key("OGusers-2020"), "ogusers");
        assert_eq!(canonical_key("Collection 1"), "collection1");
        assert_eq!(canonical_key("Collection-1"), "collection1");
        assert_eq!(canonical_key("000webhost"), "000webhost");
        assert_eq!(canonical_key("FoodWorkercard.wa.gov"), "foodworkercardwa");
        assert_eq!(canonical_key(""), "");
    }

    #[test]
    fn does_not_strip_a_lone_tld_like_name() {
        // A single-token name must survive even if it looks like a suffix.
        assert_eq!(canonical_key("co"), "co");
        assert_eq!(canonical_key("2019"), "2019");
    }

    #[test]
    fn merges_across_sources_and_raises_confidence() {
        let findings = vec![
            Finding::new("leakcheck", Category::Breach, "Mpgh.net").date("2015-10"),
            Finding::new("xposedornot", Category::Breach, "Mpgh")
                .date("2015")
                .data_classes(vec!["Passwords".into()])
                .confidence(Confidence::Medium),
        ];
        let timeline = build_timeline(&findings, &Catalogue::default());
        assert_eq!(timeline.len(), 1, "both names are one incident");
        let b = &timeline[0];
        assert_eq!(b.seen_by.len(), 2);
        assert_eq!(b.confidence, Confidence::High, "two sources corroborate");
        assert_eq!(
            b.date.as_deref(),
            Some("2015-10"),
            "keeps the specific date"
        );
        assert!(b.data_classes.contains("Passwords"));
    }

    #[test]
    fn two_tiers_of_one_provider_are_not_corroboration() {
        let findings = vec![
            Finding::new("leakcheck", Category::Breach, "Mpgh.net").confidence(Confidence::Medium),
            Finding::new("leakcheck-pro", Category::Breach, "Mpgh.net")
                .confidence(Confidence::Medium),
        ];
        let timeline = build_timeline(&findings, &Catalogue::default());
        assert_eq!(timeline.len(), 1);
        let b = &timeline[0];
        assert_eq!(b.seen_by.len(), 2, "both source ids are still listed");
        assert_eq!(b.provider_count(), 1);
        assert_eq!(
            b.confidence,
            Confidence::Medium,
            "one provider is one witness"
        );
    }

    #[test]
    fn catalogue_join_overrides_source_metadata() {
        let mut by_key = HashMap::new();
        by_key.insert(
            "myfitnesspal".to_string(),
            CatalogueEntry {
                name: "MyFitnessPal".into(),
                title: "MyFitnessPal".into(),
                domain: "myfitnesspal.com".into(),
                breach_date: "2018-02-01".into(),
                pwn_count: 143_606_147,
                data_classes: vec!["Email addresses".into(), "Passwords".into()],
                description: "In February 2018, <a href=\"x\">MyFitnessPal</a> suffered...".into(),
                is_verified: true,
                is_sensitive: false,
            },
        );
        let catalogue = Catalogue { by_key, total: 1 };

        let findings = vec![
            Finding::new("leakcheck", Category::Breach, "MyFitnessPal.com")
                .date("2018-03")
                .confidence(Confidence::Low),
        ];
        let timeline = build_timeline(&findings, &catalogue);

        let b = &timeline[0];
        assert!(b.in_hibp_catalogue);
        assert_eq!(b.date.as_deref(), Some("2018-02-01"), "catalogue date wins");
        assert_eq!(b.records, Some(143_606_147));
        assert_eq!(b.confidence, Confidence::High, "catalogue-verified");
        assert!(
            !b.description.as_ref().unwrap().contains('<'),
            "HTML stripped"
        );
    }

    #[test]
    fn unifies_aliases_that_only_the_catalogue_connects() {
        // The real divergence this hit in practice: LeakCheck names a breach by
        // its domain, XposedOrNot by its name. Neither normalizes to the other,
        // so only the catalogue join can tie them together.
        let entry = CatalogueEntry {
            name: "ManchesterAirportsGroup".into(),
            title: "Manchester Airports Group".into(),
            domain: "magairports.com".into(),
            breach_date: "2026-08-27".into(),
            pwn_count: 8_849_657,
            data_classes: vec!["Email addresses".into()],
            description: String::new(),
            is_verified: true,
            is_sensitive: false,
        };
        let mut by_key = HashMap::new();
        by_key.insert("manchesterairportsgroup".to_string(), entry.clone());
        by_key.insert("magairports".to_string(), entry.clone());
        let catalogue = Catalogue { by_key, total: 1 };

        let findings = vec![
            Finding::new("xposedornot", Category::Breach, "ManchesterAirportsGroup"),
            Finding::new("leakcheck", Category::Breach, "Magairports.com"),
        ];
        let timeline = build_timeline(&findings, &catalogue);

        assert_eq!(
            timeline.len(),
            1,
            "domain alias and name alias are one breach"
        );
        assert_eq!(timeline[0].title, "Manchester Airports Group");
        assert_eq!(timeline[0].seen_by.len(), 2);
    }

    #[test]
    fn leaves_unrelated_breaches_alone() {
        // Guard against the re-keying pass over-merging.
        let findings = vec![
            Finding::new("a", Category::Breach, "Dropbox"),
            Finding::new("a", Category::Breach, "Adobe"),
            Finding::new("b", Category::Breach, "Adobe.com"),
        ];
        let t = build_timeline(&findings, &Catalogue::default());
        assert_eq!(t.len(), 2);
    }

    #[test]
    fn undated_breaches_sort_last() {
        let findings = vec![
            Finding::new("s", Category::Breach, "Stealer Logs"),
            Finding::new("s", Category::Breach, "Recent").date("2024-01"),
            Finding::new("s", Category::Breach, "Older").date("2012-01"),
        ];
        let t = build_timeline(&findings, &Catalogue::default());
        assert_eq!(t[0].title, "Recent");
        assert_eq!(t[1].title, "Older");
        assert_eq!(t[2].title, "Stealer Logs");
    }
}
