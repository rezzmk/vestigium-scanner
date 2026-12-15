//! SARIF 2.1.0 output, so exposure can flow into the same tooling as other
//! security scanners (GitHub code scanning, DefectDojo, IDE viewers).
//!
//! Each remediation rule becomes a SARIF rule, and each piece of evidence a
//! result. Results carry a stable fingerprint so a dashboard can tell a new
//! exposure from one it has already seen. Credential values never appear:
//! evidence is built from breach and site names only.

use anyhow::Result;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::model::Report;
use crate::remediate::{self, Severity};

const SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const INFO_URI: &str = "https://github.com/rezzmk/vestigium-scanner";

pub fn render(report: &Report) -> Result<String> {
    let catalogue = remediate::rules();
    let plan = remediate::plan(report);

    let rules: Vec<Value> = catalogue
        .iter()
        .map(|r| {
            let steps = r
                .steps
                .iter()
                .map(|s| format!("- {s}"))
                .collect::<Vec<_>>()
                .join("\n");
            json!({
                "id": r.id,
                "name": r.name,
                "shortDescription": { "text": r.title },
                "fullDescription": { "text": r.why },
                "help": {
                    "text": format!("{}\n\n{}", r.why, steps.replace('`', "")),
                    "markdown": format!("{}\n\n{}", r.why, steps),
                },
                "defaultConfiguration": { "level": level(r.severity) },
                "properties": {
                    "tags": ["security", "exposure"],
                    "security-severity": security_severity(r.severity),
                    "precision": "high",
                },
            })
        })
        .collect();

    let target = &report.target.email;
    let mut results = Vec::new();
    for r in &plan {
        let index = catalogue.iter().position(|c| c.id == r.id).unwrap_or(0);
        for e in &r.evidence {
            let text = match &e.detail {
                Some(d) => format!("{}: {} ({d})", r.title, e.label),
                None => format!("{}: {}", r.title, e.label),
            };
            let fingerprint = hex::encode(Sha256::digest(
                format!("{}\u{0}{target}\u{0}{}", r.id, e.label).as_bytes(),
            ));
            results.push(json!({
                "ruleId": r.id,
                "ruleIndex": index,
                "level": level(r.severity),
                "message": { "text": text },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": format!("exposure/{}", report.target.domain) }
                    },
                    "logicalLocations": [{
                        "name": target,
                        "kind": "email-address",
                    }],
                }],
                "partialFingerprints": { "vestigiumExposure/v1": &fingerprint[..32] },
            }));
        }
    }

    let doc = json!({
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "vestigium",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": INFO_URI,
                    "rules": rules,
                }
            },
            "invocations": [{
                "executionSuccessful": true,
                "endTimeUtc": report.generated_at,
            }],
            "results": results,
            "properties": {
                "target": target,
                "breaches": report.timeline.len(),
                "sourcesAnswered": report.answered_count(),
                "sourcesEligible": report.eligible_count(),
            },
        }],
    });
    Ok(serde_json::to_string_pretty(&doc)?)
}

fn level(s: Severity) -> &'static str {
    match s {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

/// GitHub's scale: 9.0+ critical, 7.0+ high, 4.0+ medium, else low.
fn security_severity(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "9.5",
        Severity::High => "7.5",
        Severity::Medium => "5.0",
        Severity::Low => "2.0",
    }
}
