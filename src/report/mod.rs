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

/// Only http(s) URLs are rendered as links; anything else (`javascript:`,
/// `data:`, `file:`) could run or open something when clicked.
pub fn is_web_url(u: &str) -> bool {
    let l = u.trim_start().to_ascii_lowercase();
    l.starts_with("https://") || l.starts_with("http://")
}

/// `extra` entries meant for a reader, skipping machine tags.
pub fn visible_extras(f: &Finding) -> impl Iterator<Item = (&String, &String)> {
    f.extra
        .iter()
        .filter(|(k, _)| !crate::model::INTERNAL_EXTRA_KEYS.contains(&k.as_str()))
}

/// Is `c` unsafe to print as-is? Control characters carry terminal escape
/// sequences (ESC, CSI, OSC: cursor moves, hidden text, title and clipboard
/// writes), and bidirectional overrides reorder what is displayed.
fn is_dangerous(c: char) -> bool {
    c.is_control()
        || matches!(c as u32, 0x200E | 0x200F | 0x061C | 0x202A..=0x202E | 0x2066..=0x2069)
}

/// Make untrusted prose safe to display. Line breaks and tabs become spaces;
/// every other dangerous character becomes a visible `\u{..}` escape, so the
/// reader sees that something was there instead of having it act.
pub fn neutralize(s: &str) -> String {
    if !s.chars().any(is_dangerous) {
        return s.to_string();
    }
    s.chars()
        .map(|c| match c {
            '\n' | '\r' | '\t' => " ".to_string(),
            c if is_dangerous(c) => c.escape_unicode().to_string(),
            c => c.to_string(),
        })
        .collect()
}

/// For values that must stay exact (a revealed password): escape every
/// dangerous character, line breaks included.
fn neutralize_exact(s: &str) -> String {
    s.chars()
        .map(|c| {
            if is_dangerous(c) {
                c.escape_unicode().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// A copy of the report with every string that came from a remote service,
/// a dump file or the user neutralized. Human-readable renderers draw from
/// this copy only, so no single print site can forget to clean its input.
pub fn sanitized(report: &Report) -> Report {
    let n = |s: &mut String| *s = neutralize(s);
    let n_opt = |s: &mut Option<String>| {
        if let Some(v) = s {
            *v = neutralize(v);
        }
    };

    let mut r = report.clone();
    n(&mut r.tool);
    n(&mut r.generated_at);
    n(&mut r.target.input);
    n(&mut r.target.email);
    n(&mut r.target.local);
    n(&mut r.target.domain);
    n_opt(&mut r.target.canonical_email);

    for s in &mut r.sources {
        n(&mut s.id);
        n(&mut s.requirement);
        match &mut s.outcome {
            Outcome::Filtered { reason } | Outcome::Skipped { reason } => n(reason),
            Outcome::Error { message } => n(message),
            _ => {}
        }
    }

    for b in &mut r.timeline {
        n(&mut b.canonical);
        n(&mut b.title);
        n_opt(&mut b.domain);
        n_opt(&mut b.date);
        n_opt(&mut b.description);
        b.data_classes = b.data_classes.iter().map(|d| neutralize(d)).collect();
        b.seen_by = b.seen_by.iter().map(|d| neutralize(d)).collect();
    }

    for f in &mut r.findings {
        n(&mut f.source);
        n(&mut f.title);
        n_opt(&mut f.detail);
        n_opt(&mut f.url);
        n_opt(&mut f.date);
        for d in &mut f.data_classes {
            n(d);
        }
        f.extra = f
            .extra
            .iter()
            .map(|(k, v)| (neutralize(k), neutralize(v)))
            .collect();
        if let Some(c) = &mut f.credential {
            if let Some(v) = &mut c.value {
                *v = neutralize_exact(v);
            }
            if let Some(h) = &mut c.hash {
                *h = neutralize_exact(h);
            }
            n_opt(&mut c.algorithm);
        }
    }
    r
}
