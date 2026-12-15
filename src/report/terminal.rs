//! Human-readable report.
//!
//! The ordering is deliberate: what we found, then the breach timeline, then
//! supporting detail, and finally the source ledger. That last section is not
//! an afterthought — without it "nothing found" is indistinguishable from
//! "nothing asked", which is the failure mode this tool exists to avoid.

use owo_colors::OwoColorize;

use crate::model::{Category, Confidence, Outcome, Report};
use crate::redact::{render as render_cred, thousands};

pub struct Style {
    pub color: bool,
    pub reveal: bool,
}

/// Paint `s` only when colour is enabled.
macro_rules! paint {
    ($style:expr, $s:expr, $method:ident) => {
        if $style.color {
            $s.$method().to_string()
        } else {
            $s.to_string()
        }
    };
}

pub fn render(report: &Report, style: &Style) -> String {
    // Everything printed below came from remote services; neutralize escape
    // sequences before any of it reaches the terminal.
    let report = &super::sanitized(report);
    let mut out = String::new();
    header(&mut out, report, style);
    summary(&mut out, report, style);
    actions(&mut out, report, style);
    timeline(&mut out, report, style);
    credentials(&mut out, report, style);
    category_block(&mut out, report, Category::Profile, style);
    category_block(&mut out, report, Category::Paste, style);
    category_block(&mut out, report, Category::Infrastructure, style);
    source_ledger(&mut out, report, style);
    out
}

fn rule(out: &mut String, title: &str, style: &Style) {
    let line = format!("── {} ", title.to_uppercase());
    let pad = 72usize.saturating_sub(line.chars().count());
    let full = format!("{line}{}", "─".repeat(pad));
    out.push('\n');
    out.push_str(&paint!(style, full, dimmed));
    out.push('\n');
}

fn header(out: &mut String, report: &Report, style: &Style) {
    out.push_str(&paint!(
        style,
        format!("vestigium · {}", report.target.email),
        bold
    ));
    out.push('\n');
    if let Some(c) = &report.target.canonical_email {
        out.push_str(&format!(
            "{}\n",
            paint!(
                style,
                format!("  also reaches the same mailbox as {c}"),
                dimmed
            )
        ));
    }
    out.push_str(&paint!(
        style,
        format!(
            "  scanned {} · queries to third-party services are logged by them",
            report.generated_at
        ),
        dimmed
    ));
    out.push('\n');
}

fn summary(out: &mut String, report: &Report, style: &Style) {
    rule(out, "exposure summary", style);

    let breaches = report.timeline.len();
    let answered = report.answered_count();
    let eligible = report.eligible_count();

    if breaches == 0 {
        let msg = format!(
            "No breach records found. {answered} of {eligible} eligible source(s) answered."
        );
        out.push_str(&paint!(style, msg, green));
        out.push('\n');
    } else {
        let corroborated = report
            .timeline
            .iter()
            .filter(|b| b.provider_count() >= 2)
            .count();
        let verified = report
            .timeline
            .iter()
            .filter(|b| b.in_hibp_catalogue)
            .count();
        let line = format!(
            "{} distinct breaches ({} corroborated by 2+ providers, {} confirmed in the HIBP catalogue)",
            breaches, corroborated, verified
        );
        out.push_str(&paint!(style, line, red));
        out.push('\n');

        let dated: Vec<&str> = report
            .timeline
            .iter()
            .filter_map(|b| b.date.as_deref())
            .collect();
        if let (Some(newest), Some(oldest)) = (dated.first(), dated.last()) {
            out.push_str(&format!("  spanning {oldest} → {newest}\n"));
        }

        let mut classes: Vec<&str> = report
            .timeline
            .iter()
            .flat_map(|b| b.data_classes.iter().map(String::as_str))
            .collect();
        classes.sort_unstable();
        classes.dedup();
        if !classes.is_empty() {
            out.push_str(&format!("  exposed data: {}\n", classes.join(", ")));
        }
    }

    for f in report.findings_in(Category::Summary) {
        out.push_str(&format!(
            "\n  {} — {}\n",
            paint!(style, f.title, bold),
            f.source
        ));
        if let Some(d) = &f.detail {
            out.push_str(&format!("    {}\n", wrap(d, 68, "    ")));
        }
        if !f.data_classes.is_empty() {
            out.push_str(&format!("    categories: {}\n", f.data_classes.join(", ")));
        }
    }

    for f in report.findings_in(Category::Reputation) {
        out.push_str(&format!(
            "\n  {} — {}\n",
            paint!(style, f.title, bold),
            f.source
        ));
    }
}

fn timeline(out: &mut String, report: &Report, style: &Style) {
    if report.timeline.is_empty() {
        return;
    }
    rule(out, "breach timeline", style);

    for b in &report.timeline {
        let date = b.date.as_deref().unwrap_or("unknown  ");
        let marker = match b.confidence {
            Confidence::High => paint!(style, "●", red),
            Confidence::Medium => paint!(style, "◐", yellow),
            Confidence::Low => paint!(style, "○", dimmed),
        };
        out.push_str(&format!(
            "\n{marker} {}  {}",
            paint!(style, date, dimmed),
            paint!(style, b.title, bold)
        ));
        if let Some(r) = b.records {
            out.push_str(&paint!(
                style,
                format!("  ({} accounts)", thousands(r)),
                dimmed
            ));
        }
        if b.sensitive {
            out.push_str(&paint!(style, "  [sensitive]", magenta));
        }
        out.push('\n');

        if !b.data_classes.is_empty() {
            let classes: Vec<&str> = b.data_classes.iter().map(String::as_str).collect();
            let highlighted = classes
                .iter()
                .map(|c| {
                    if c.contains("Password") && style.color {
                        c.red().to_string()
                    } else {
                        c.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!("    {highlighted}\n"));
        }

        let mut provenance = vec![format!(
            "seen by {}",
            b.seen_by.iter().cloned().collect::<Vec<_>>().join(", ")
        )];
        provenance.push(format!("confidence {}", b.confidence.label()));
        if b.in_hibp_catalogue {
            provenance.push("in HIBP catalogue".to_string());
        }
        out.push_str(&format!(
            "    {}\n",
            paint!(style, provenance.join(" · "), dimmed)
        ));
    }
}

fn credentials(out: &mut String, report: &Report, style: &Style) {
    let creds: Vec<_> = report.findings_in(Category::Credential).collect();
    if creds.is_empty() {
        return;
    }
    rule(out, "credentials", style);
    if !style.reveal {
        out.push_str(&paint!(
            style,
            "Values are masked. Pass --reveal to print them in full.",
            dimmed
        ));
        out.push('\n');
    }
    for f in creds {
        out.push_str(&format!("\n  {}\n", paint!(style, f.title, bold)));
        if let Some(c) = &f.credential {
            out.push_str(&format!("    {}\n", render_cred(c, style.reveal)));
        }
        if let Some(d) = &f.detail {
            out.push_str(&format!(
                "    {}\n",
                paint!(style, wrap(d, 66, "    "), dimmed)
            ));
        }
        out.push_str(&format!(
            "    {}\n",
            paint!(style, format!("via {}", f.source), dimmed)
        ));
    }
}

/// The remediation plan in one line per action; the document formats carry
/// the step-by-step detail.
fn actions(out: &mut String, report: &Report, style: &Style) {
    let plan = crate::remediate::plan(report);
    if plan.is_empty() {
        return;
    }
    rule(out, "what to do", style);
    for r in &plan {
        let sev = format!("{:<8}", r.severity.label());
        let sev = match r.severity {
            crate::remediate::Severity::Critical => paint!(style, sev, red),
            crate::remediate::Severity::High => paint!(style, sev, yellow),
            _ => paint!(style, sev, dimmed),
        };
        out.push_str(&format!(
            "  {sev} {} {}\n",
            r.title,
            paint!(style, format!("({} item(s))", r.evidence.len()), dimmed)
        ));
    }
    out.push_str(&format!(
        "  {}\n",
        paint!(
            style,
            "Step-by-step guidance: --format markdown | html | sarif",
            dimmed
        )
    ));
}

fn category_block(out: &mut String, report: &Report, cat: Category, style: &Style) {
    let items: Vec<_> = report.findings_in(cat).collect();
    if items.is_empty() {
        return;
    }
    rule(out, cat.heading(), style);
    for f in items {
        out.push_str(&format!("\n  {}", paint!(style, f.title, bold)));
        if let Some(d) = &f.date {
            out.push_str(&paint!(style, format!("  {d}"), dimmed));
        }
        out.push('\n');
        if let Some(u) = &f.url {
            out.push_str(&format!("    {}\n", paint!(style, u, blue)));
        }
        if let Some(d) = &f.detail {
            out.push_str(&format!("    {}\n", wrap(d, 66, "    ")));
        }
        for (k, v) in &f.extra {
            if !crate::model::INTERNAL_EXTRA_KEYS.contains(&k.as_str()) {
                out.push_str(&format!(
                    "    {}\n",
                    paint!(style, format!("{k}: {v}"), dimmed)
                ));
            }
        }
        out.push_str(&format!(
            "    {}\n",
            paint!(
                style,
                format!("via {} · confidence {}", f.source, f.confidence.label()),
                dimmed
            )
        ));
    }
}

fn source_ledger(out: &mut String, report: &Report, style: &Style) {
    rule(out, "sources", style);
    for s in &report.sources {
        let (mark, text) = match &s.outcome {
            Outcome::Ok { findings } => {
                (paint!(style, "✓", green), format!("{findings} finding(s)"))
            }
            Outcome::NoData => (
                paint!(style, "·", dimmed),
                "no records for this address".into(),
            ),
            Outcome::Filtered { reason } => {
                (paint!(style, "–", dimmed), format!("not run: {reason}"))
            }
            Outcome::Skipped { reason } => {
                (paint!(style, "–", dimmed), format!("unavailable: {reason}"))
            }
            Outcome::RateLimited { retry_after_secs } => (
                paint!(style, "!", yellow),
                match retry_after_secs {
                    Some(n) => format!("rate limited — retry in {n}s"),
                    None => "rate limited".into(),
                },
            ),
            Outcome::Error { message } => (paint!(style, "✗", red), format!("error: {message}")),
        };
        let timing = if s.elapsed_ms > 0 {
            paint!(style, format!(" ({}ms)", s.elapsed_ms), dimmed)
        } else {
            String::new()
        };
        out.push_str(&format!("  {mark} {:<14} {}{}\n", s.id, text, timing));
    }

    match report.reference_data.hibp_catalogue_breaches {
        Some(n) => out.push_str(&format!(
            "  {}\n",
            paint!(
                style,
                format!("· {:<14} {} breaches, used to confirm and enrich the above", "hibp-catalogue", thousands(n as u64)),
                dimmed
            )
        )),
        None => out.push_str(&format!(
            "  {}\n",
            paint!(
                style,
                format!(
                    "✗ {:<14} unavailable — no breach below carries catalogue confirmation, \n                 dates or record counts",
                    "hibp-catalogue"
                ),
                yellow
            )
        )),
    }

    let unavailable = report.unavailable().count();
    if unavailable > 0 {
        out.push('\n');
        out.push_str(&paint!(
            style,
            format!(
                "  {unavailable} source(s) could not be consulted — absence of findings there \
                 is not evidence of absence."
            ),
            yellow
        ));
        out.push('\n');
    }
}

/// Wrap text to `width`, indenting continuation lines.
fn wrap(text: &str, width: usize, indent: &str) -> String {
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        if !current.is_empty() && current.chars().count() + 1 + word.chars().count() > width {
            lines.push(std::mem::take(&mut current));
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(word);
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines.join(&format!("\n{indent}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wraps_without_losing_words() {
        let text = "one two three four five six seven";
        let wrapped = wrap(text, 12, "  ");
        for word in text.split(' ') {
            assert!(wrapped.contains(word));
        }
        assert!(wrapped.contains('\n'));
    }
}
