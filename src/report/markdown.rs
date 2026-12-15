//! Markdown self-audit: a prioritized to-do list first, then the evidence.
//! Meant to be pasted into a ticket or kept next to a remediation checklist.

use crate::model::{Category, Report};
use crate::redact;
use crate::remediate::{self, Severity};

use super::{
    filtered_count, is_web_url, ledger, outcome_text, supporting_findings, visible_extras,
};

pub fn render(report: &Report, reveal: bool) -> String {
    let report = &super::sanitized(report);
    let plan = remediate::plan(report);
    let mut o = String::new();

    o.push_str(&format!(
        "# Exposure self-audit: {}\n\n",
        inline(&report.target.email)
    ));
    o.push_str(&format!(
        "Generated {} by {}.\n\n",
        inline(&report.generated_at),
        inline(&report.tool)
    ));

    let creds = report.findings_in(Category::Credential).count();
    let count = |s: Severity| plan.iter().filter(|r| r.severity == s).count();
    o.push_str(&format!(
        "**{}** breach(es), **{}** credential finding(s), **{}** of {} eligible source(s) answered. \
         Actions: {} critical, {} high, {} medium, {} low.\n\n",
        report.timeline.len(),
        creds,
        report.answered_count(),
        report.eligible_count(),
        count(Severity::Critical),
        count(Severity::High),
        count(Severity::Medium),
        count(Severity::Low),
    ));
    if !reveal && creds > 0 {
        o.push_str(
            "> Passwords are masked. This file is safe to share as far as credentials go; \
                    it still describes real exposure, so share it with care.\n\n",
        );
    }

    o.push_str("## What to do\n\n");
    if plan.is_empty() {
        o.push_str("Nothing to act on from the sources that answered.\n\n");
    }
    for r in &plan {
        o.push_str(&format!(
            "### {} · {} `{}`\n\n{}\n\n",
            r.severity.label().to_uppercase(),
            inline(r.title),
            r.id,
            inline(r.why)
        ));
        for s in &r.steps {
            o.push_str(&format!("- [ ] {s}\n"));
        }
        o.push_str("\nTriggered by:\n\n");
        for e in &r.evidence {
            match &e.detail {
                Some(d) => o.push_str(&format!("- {} ({})\n", inline(&e.label), inline(d))),
                None => o.push_str(&format!("- {}\n", inline(&e.label))),
            }
        }
        o.push('\n');
    }

    if !report.timeline.is_empty() {
        o.push_str("## Breach timeline\n\n");
        o.push_str("| Date | Breach | Data exposed | Seen by | Confidence |\n");
        o.push_str("|---|---|---|---|---|\n");
        for b in &report.timeline {
            let mut title = cell(&b.title);
            if b.sensitive {
                title.push_str(" ⚠ sensitive");
            }
            o.push_str(&format!(
                "| {} | {} | {} | {} | {} |\n",
                cell(b.date.as_deref().unwrap_or("undated")),
                title,
                cell(
                    &b.data_classes
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                cell(&b.seen_by.iter().cloned().collect::<Vec<_>>().join(", ")),
                b.confidence.label()
            ));
        }
        o.push('\n');
    }

    let creds: Vec<_> = report.findings_in(Category::Credential).collect();
    if !creds.is_empty() {
        o.push_str("## Credentials\n\n");
        for f in creds {
            o.push_str(&format!("- **{}**", inline(&f.title)));
            if let Some(c) = &f.credential {
                o.push_str(&format!(": `{}`", code(&redact::render(c, reveal))));
            }
            o.push_str(&format!(" _(via {})_\n", inline(&f.source)));
        }
        o.push('\n');
    }

    for (cat, items) in supporting_findings(report) {
        o.push_str(&format!("## {}\n\n", capitalize(cat.heading())));
        for f in items {
            o.push_str(&format!("- **{}**", inline(&f.title)));
            if let Some(d) = &f.detail {
                o.push_str(&format!(": {}", inline(d)));
            }
            for (k, v) in visible_extras(f) {
                o.push_str(&format!(" · {}: {}", inline(k), inline(v)));
            }
            // Only web links become clickable; any other scheme (javascript:,
            // data:, file:) is shown as inert text.
            match f.url.as_deref() {
                Some(u) if is_web_url(u) => {
                    o.push_str(&format!(" · <{}>", u.replace(['<', '>', ' '], "")));
                }
                Some(u) => o.push_str(&format!(" · `{}`", code(u))),
                None => {}
            }
            o.push('\n');
        }
        o.push('\n');
    }

    o.push_str("## Coverage\n\n| Source | Result |\n|---|---|\n");
    for s in ledger(report) {
        o.push_str(&format!(
            "| {} | {} |\n",
            cell(&s.id),
            cell(&outcome_text(&s.outcome))
        ));
    }
    let filtered = filtered_count(report);
    if filtered > 0 {
        o.push_str(&format!(
            "\n{filtered} source(s) not run because of the flags used (`--only`, `--skip`, \
             `--free-only`, or `--deep` not set).\n"
        ));
    }
    o.push_str(
        "\nA source that was unavailable or failed is a gap in coverage, not a clean result.\n",
    );
    o
}

/// Escape text for inline Markdown: neutralize characters that would start
/// formatting, links or HTML, and flatten newlines.
fn inline(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '#' | '|' | '!' => {
                out.push('\\');
                out.push(ch);
            }
            '\n' | '\r' => out.push(' '),
            _ => out.push(ch),
        }
    }
    out
}

fn cell(s: &str) -> String {
    inline(s)
}

/// Text inside a code span cannot be escaped, so drop backticks instead.
fn code(s: &str) -> String {
    s.replace('`', "'").replace(['\n', '\r'], " ")
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}
