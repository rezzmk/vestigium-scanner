//! Self-contained HTML self-audit: one file, no external requests (no fonts,
//! scripts or images fetched), every value escaped.

use crate::model::{Category, Report};
use crate::redact;
use crate::remediate::{self, Severity};

use super::{filtered_count, ledger, outcome_text, supporting_findings, visible_extras};

const STYLE: &str = r#"
:root { color-scheme: light dark; --fg:#1d1d1f; --muted:#6e6e73; --bg:#fff; --card:#f5f5f7; --line:#d2d2d7;
  --crit:#c0262d; --high:#c25e00; --med:#8a6d00; --low:#3a6ea5; }
@media (prefers-color-scheme: dark) { :root { --fg:#f5f5f7; --muted:#a1a1a6; --bg:#111113; --card:#1c1c1f; --line:#3a3a3d;
  --crit:#ff6961; --high:#ffa64d; --med:#e6c44d; --low:#7fb2ff; } }
* { box-sizing: border-box; }
body { margin:0; font: 15px/1.55 system-ui, -apple-system, "Segoe UI", sans-serif; color:var(--fg); background:var(--bg); }
main { max-width: 960px; margin: 0 auto; padding: 32px 20px 64px; }
h1 { font-size: 26px; margin: 0 0 4px; } h2 { font-size: 19px; margin: 36px 0 12px; border-bottom:1px solid var(--line); padding-bottom:6px; }
.muted { color: var(--muted); } code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; }
.stats { display:flex; gap:12px; flex-wrap:wrap; margin: 20px 0; }
.stat { background:var(--card); border-radius:10px; padding:10px 14px; min-width:120px; }
.stat b { display:block; font-size:22px; }
.action { background:var(--card); border-radius:10px; padding:14px 18px; margin:12px 0; border-left:4px solid var(--line); }
.action.critical { border-left-color:var(--crit); } .action.high { border-left-color:var(--high); }
.action.medium { border-left-color:var(--med); } .action.low { border-left-color:var(--low); }
.action h3 { margin:0 0 6px; font-size:16px; } .action ul { margin:6px 0; padding-left:20px; }
.sev { font-size:11px; font-weight:700; letter-spacing:.06em; text-transform:uppercase; margin-right:8px; }
.critical .sev { color:var(--crit); } .high .sev { color:var(--high); } .medium .sev { color:var(--med); } .low .sev { color:var(--low); }
table { width:100%; border-collapse: collapse; font-size:14px; }
th, td { text-align:left; padding:7px 8px; border-bottom:1px solid var(--line); vertical-align: top; }
th { color:var(--muted); font-weight:600; }
.note { background:var(--card); border-radius:8px; padding:10px 14px; }
"#;

pub fn render(report: &Report, reveal: bool) -> String {
    let report = &super::sanitized(report);
    let plan = remediate::plan(report);
    let mut o = String::new();
    let email = esc(&report.target.email);

    o.push_str(&format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta name=\"robots\" content=\"noindex\">\n\
         <title>Exposure self-audit: {email}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n<main>\n"
    ));
    o.push_str(&format!("<h1>Exposure self-audit: {email}</h1>\n"));
    o.push_str(&format!(
        "<p class=\"muted\">Generated {} by {}.</p>\n",
        esc(&report.generated_at),
        esc(&report.tool)
    ));

    let creds = report.findings_in(Category::Credential).count();
    let count = |s: Severity| plan.iter().filter(|r| r.severity == s).count();
    o.push_str("<div class=\"stats\">\n");
    for (n, label) in [
        (report.timeline.len(), "breaches"),
        (creds, "credential findings"),
        (count(Severity::Critical), "critical actions"),
        (count(Severity::High), "high actions"),
    ] {
        o.push_str(&format!(
            "<div class=\"stat\"><b>{n}</b><span class=\"muted\">{label}</span></div>\n"
        ));
    }
    o.push_str(&format!(
        "<div class=\"stat\"><b>{}/{}</b><span class=\"muted\">sources answered</span></div>\n</div>\n",
        report.answered_count(),
        report.eligible_count()
    ));
    if !reveal && creds > 0 {
        o.push_str(
            "<p class=\"note\">Passwords are masked. The report still describes real exposure, \
             so share it with care.</p>\n",
        );
    }

    o.push_str("<h2>What to do</h2>\n");
    if plan.is_empty() {
        o.push_str("<p>Nothing to act on from the sources that answered.</p>\n");
    }
    for r in &plan {
        o.push_str(&format!(
            "<section class=\"action {}\">\n<h3><span class=\"sev\">{}</span>{} <code class=\"muted\">{}</code></h3>\n<p>{}</p>\n<ul>\n",
            r.severity.label(),
            r.severity.label(),
            esc(r.title),
            r.id,
            esc(r.why)
        ));
        for s in &r.steps {
            o.push_str(&format!("<li>{}</li>\n", esc(s)));
        }
        o.push_str("</ul>\n<p class=\"muted\">Triggered by: ");
        let ev: Vec<String> = r
            .evidence
            .iter()
            .map(|e| match &e.detail {
                Some(d) => format!("{} ({})", esc(&e.label), esc(d)),
                None => esc(&e.label),
            })
            .collect();
        o.push_str(&ev.join("; "));
        o.push_str("</p>\n</section>\n");
    }

    if !report.timeline.is_empty() {
        o.push_str("<h2>Breach timeline</h2>\n<table>\n<tr><th>Date</th><th>Breach</th><th>Data exposed</th><th>Seen by</th><th>Confidence</th></tr>\n");
        for b in &report.timeline {
            o.push_str(&format!(
                "<tr><td>{}</td><td>{}{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                esc(b.date.as_deref().unwrap_or("undated")),
                esc(&b.title),
                if b.sensitive { " ⚠ sensitive" } else { "" },
                esc(&b
                    .data_classes
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")),
                esc(&b.seen_by.iter().cloned().collect::<Vec<_>>().join(", ")),
                b.confidence.label()
            ));
        }
        o.push_str("</table>\n");
    }

    let cred_findings: Vec<_> = report.findings_in(Category::Credential).collect();
    if !cred_findings.is_empty() {
        o.push_str("<h2>Credentials</h2>\n<table>\n<tr><th>Finding</th><th>Value</th><th>Source</th></tr>\n");
        for f in cred_findings {
            let value = f
                .credential
                .as_ref()
                .map(|c| redact::render(c, reveal))
                .unwrap_or_default();
            o.push_str(&format!(
                "<tr><td>{}</td><td><code>{}</code></td><td>{}</td></tr>\n",
                esc(&f.title),
                esc(&value),
                esc(&f.source)
            ));
        }
        o.push_str("</table>\n");
    }

    for (cat, items) in supporting_findings(report) {
        o.push_str(&format!("<h2>{}</h2>\n<ul>\n", esc(cat.heading())));
        for f in items {
            o.push_str(&format!("<li><b>{}</b>", esc(&f.title)));
            if let Some(d) = &f.detail {
                o.push_str(&format!(": {}", esc(d)));
            }
            for (k, v) in visible_extras(f) {
                o.push_str(&format!(
                    " <span class=\"muted\">· {}: {}</span>",
                    esc(k),
                    esc(v)
                ));
            }
            // Only http(s) links are clickable; anything else could be javascript:.
            if let Some(u) = f.url.as_deref().filter(|u| is_web_url(u)) {
                o.push_str(&format!(
                    " · <a href=\"{}\" rel=\"noreferrer noopener\">link</a>",
                    esc(u)
                ));
            }
            o.push_str("</li>\n");
        }
        o.push_str("</ul>\n");
    }

    o.push_str("<h2>Coverage</h2>\n<table>\n<tr><th>Source</th><th>Result</th></tr>\n");
    for s in ledger(report) {
        o.push_str(&format!(
            "<tr><td>{}</td><td>{}</td></tr>\n",
            esc(&s.id),
            esc(&outcome_text(&s.outcome))
        ));
    }
    o.push_str("</table>\n");
    let filtered = filtered_count(report);
    if filtered > 0 {
        o.push_str(&format!(
            "<p class=\"muted\">{filtered} source(s) not run because of the flags used.</p>\n"
        ));
    }
    o.push_str(
        "<p class=\"muted\">A source that was unavailable or failed is a gap in \
         coverage, not a clean result.</p>\n</main>\n</body>\n</html>\n",
    );
    o
}

fn is_web_url(u: &str) -> bool {
    let l = u.trim_start().to_ascii_lowercase();
    l.starts_with("https://") || l.starts_with("http://")
}

pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}
