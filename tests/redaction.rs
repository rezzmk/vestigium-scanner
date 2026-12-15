//! A recovered password must not escape through the report. These tests drive
//! the real renderers with a report that contains one, and assert on where it
//! can and cannot appear.

use vestigium::model::*;
use vestigium::report;

const SECRET: &str = "Tr0ub4dor&3";

fn report_with_a_password() -> Report {
    Report {
        schema_version: 1,
        tool: "vestigium test".into(),
        generated_at: "2026-12-14T00:00:00Z".into(),
        target: TargetInfo {
            input: "marcos@example.com".into(),
            email: "marcos@example.com".into(),
            local: "marcos".into(),
            domain: "example.com".into(),
            canonical_email: None,
        },
        reference_data: ReferenceData {
            hibp_catalogue_breaches: Some(1062),
        },
        sources: vec![SourceReport {
            id: "dehashed".into(),
            requirement: "key:dehashed".into(),
            outcome: Outcome::Ok { findings: 1 },
            elapsed_ms: 10,
        }],
        timeline: vec![],
        findings: vec![
            Finding::new(
                "dehashed",
                Category::Credential,
                "Password exposed in Example",
            )
            .confidence(Confidence::High)
            .credential(Credential {
                value: Some(SECRET.into()),
                prevalence: Some(1234),
                ..Default::default()
            }),
        ],
    }
}

#[test]
fn terminal_report_masks_by_default() {
    let r = report_with_a_password();
    let out = report::terminal::render(
        &r,
        &report::terminal::Style {
            color: false,
            reveal: false,
        },
    );
    assert!(
        !out.contains(SECRET),
        "cleartext password leaked into the terminal report"
    );
    assert!(out.contains('•'), "no masked form rendered");
    // The shape is still reported, so the finding stays actionable.
    assert!(out.contains("11 ch"), "password shape missing");
    assert!(out.contains("1,234"), "Pwned Passwords prevalence missing");
}

#[test]
fn terminal_report_reveals_on_request() {
    let r = report_with_a_password();
    let out = report::terminal::render(
        &r,
        &report::terminal::Style {
            color: false,
            reveal: true,
        },
    );
    assert!(out.contains(SECRET), "--reveal must print the value");
}

#[test]
fn json_omits_cleartext_unless_revealed() {
    let r = report_with_a_password();

    let plain = report::json::render(&r, false).unwrap();
    assert!(
        !plain.contains(SECRET),
        "cleartext password leaked into JSON output"
    );
    // Redirecting to a file must not silently persist a credential.
    let parsed: serde_json::Value = serde_json::from_str(&plain).unwrap();
    assert!(parsed["findings"][0]["credential"]["value"].is_null());
    assert_eq!(parsed["findings"][0]["credential"]["prevalence"], 1234);

    let revealed = report::json::render(&r, true).unwrap();
    assert!(
        revealed.contains(SECRET),
        "--reveal must include the value in JSON"
    );
}

#[test]
fn json_is_stable_and_self_describing() {
    let r = report_with_a_password();
    let parsed: serde_json::Value =
        serde_json::from_str(&report::json::render(&r, false).unwrap()).unwrap();

    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["target"]["email"], "marcos@example.com");
    // Reference-data provenance travels with the report, so a consumer can tell
    // whether catalogue enrichment was available.
    assert_eq!(parsed["reference_data"]["hibp_catalogue_breaches"], 1062);
    assert_eq!(parsed["sources"][0]["outcome"]["state"], "ok");
}

#[test]
fn source_ledger_distinguishes_silence_from_failure() {
    let mut r = report_with_a_password();
    r.findings.clear();
    r.sources = vec![
        SourceReport {
            id: "xposedornot".into(),
            requirement: "free".into(),
            outcome: Outcome::NoData,
            elapsed_ms: 120,
        },
        SourceReport {
            id: "hibp".into(),
            requirement: "key:hibp".into(),
            outcome: Outcome::Skipped {
                reason: "no API key".into(),
            },
            elapsed_ms: 0,
        },
        SourceReport {
            id: "wmn".into(),
            requirement: "free".into(),
            outcome: Outcome::Filtered {
                reason: "needs --deep".into(),
            },
            elapsed_ms: 0,
        },
        SourceReport {
            id: "leakcheck".into(),
            requirement: "free".into(),
            outcome: Outcome::Error {
                message: "timed out".into(),
            },
            elapsed_ms: 30_000,
        },
    ];

    let out = report::terminal::render(
        &r,
        &report::terminal::Style {
            color: false,
            reveal: false,
        },
    );

    assert!(
        out.contains("no records for this address"),
        "NoData not rendered distinctly"
    );
    assert!(
        out.contains("unavailable: no API key"),
        "skip reason missing"
    );
    assert!(
        out.contains("error: timed out"),
        "error not rendered distinctly"
    );
    // A source the user filtered out is not reported as a coverage gap.
    assert!(
        out.contains("not run: needs --deep"),
        "filter reason missing"
    );
    // The headline must not claim a clean result when sources failed.
    assert!(
        out.contains("not evidence of absence"),
        "report fails to caveat unavailable sources"
    );
    // Only one of three sources actually answered.
    assert_eq!(r.answered_count(), 1);
    assert_eq!(
        r.unavailable().count(),
        2,
        "only the keyless and failed sources are gaps; --deep was the user's own choice"
    );
    assert_eq!(r.eligible_count(), 3, "the filtered source is not eligible");
}

#[test]
fn clean_result_is_stated_against_the_number_that_answered() {
    let mut r = report_with_a_password();
    r.findings.clear();
    r.sources = vec![SourceReport {
        id: "xposedornot".into(),
        requirement: "free".into(),
        outcome: Outcome::NoData,
        elapsed_ms: 50,
    }];
    let out = report::terminal::render(
        &r,
        &report::terminal::Style {
            color: false,
            reveal: false,
        },
    );
    assert!(
        out.contains("No breach records found. 1 of 1 eligible source(s) answered."),
        "clean result must be scoped to what answered:\n{out}"
    );
}

#[test]
fn missing_catalogue_is_announced_not_silently_absent() {
    let mut r = report_with_a_password();
    r.reference_data.hibp_catalogue_breaches = None;
    let out = report::terminal::render(
        &r,
        &report::terminal::Style {
            color: false,
            reveal: false,
        },
    );
    assert!(
        out.contains("unavailable"),
        "a failed catalogue load must be visible in the report:\n{out}"
    );
}

// ---------------------------------------------------------------------------
// Self-audit formats: the masking guarantee must hold for every one of them.

fn report_with_hostile_strings() -> Report {
    let mut r = report_with_a_password();
    r.timeline.push(Breach {
        canonical: "evil".into(),
        title: "<script>alert(1)</script> | **Evil**".into(),
        domain: None,
        date: Some("2024-01".into()),
        records: None,
        data_classes: ["Passwords", "Phone numbers"]
            .into_iter()
            .map(String::from)
            .collect(),
        seen_by: ["xposedornot".to_string()].into_iter().collect(),
        confidence: Confidence::High,
        in_hibp_catalogue: false,
        sensitive: true,
        description: None,
    });
    r.findings.push(
        Finding::new("github", Category::Profile, "GitHub account: x").url("javascript:alert(1)"),
    );
    r
}

#[test]
fn document_formats_mask_by_default() {
    let r = report_with_a_password();
    let outputs = [
        ("markdown", report::markdown::render(&r, false)),
        ("html", report::html::render(&r, false)),
        ("sarif", report::sarif::render(&r).unwrap()),
    ];
    for (name, out) in outputs {
        assert!(
            !out.contains(SECRET),
            "cleartext password leaked into {name}"
        );
        assert!(
            !out.contains("Tr0ub4dor&amp;3"),
            "escaped cleartext leaked into {name}"
        );
    }
}

#[test]
fn document_formats_reveal_on_request() {
    let r = report_with_a_password();
    assert!(report::markdown::render(&r, true).contains(SECRET));
    assert!(report::html::render(&r, true).contains("Tr0ub4dor&amp;3"));
    // SARIF never carries values, even with --reveal: it feeds dashboards.
    assert!(!report::sarif::render(&r).unwrap().contains(SECRET));
}

#[test]
fn document_formats_lead_with_remediation() {
    let r = report_with_a_password();
    let md = report::markdown::render(&r, false);
    let todo = md.find("## What to do").expect("no remediation section");
    let creds = md.find("## Credentials").expect("no credentials section");
    assert!(todo < creds, "actions must come before the evidence");
    assert!(md.contains("VEST001"), "password rotation not recommended");
    assert!(md.contains("- [ ] "), "steps should be a checklist");
}

#[test]
fn html_escapes_everything_from_sources() {
    let out = report::html::render(&report_with_hostile_strings(), false);
    assert!(
        !out.contains("<script>alert"),
        "unescaped markup from a breach title"
    );
    assert!(out.contains("&lt;script&gt;"));
    assert!(
        !out.contains("href=\"javascript:"),
        "non-web URL made clickable"
    );
    // Self-contained: nothing fetched from elsewhere.
    for needle in ["<script src", "<link ", "@import", "<img "] {
        assert!(!out.contains(needle), "external resource: {needle}");
    }
}

#[test]
fn markdown_escapes_table_breaking_characters() {
    let out = report::markdown::render(&report_with_hostile_strings(), false);
    let row = out
        .lines()
        .find(|l| l.contains("alert(1)") && l.starts_with('|'))
        .expect("breach row missing");
    // 5 columns → 6 unescaped pipes; the title's own pipe must be escaped.
    let unescaped = row.matches('|').count() - row.matches("\\|").count();
    assert_eq!(unescaped, 6, "title broke the table: {row}");
    assert!(!out.contains("<script>"));
    assert!(
        !out.contains("<javascript:"),
        "non-web URL rendered as a Markdown autolink"
    );
    assert!(
        out.contains("`javascript:alert(1)`"),
        "URL should still be shown, inert"
    );
}

#[test]
fn sarif_is_well_formed_2_1_0() {
    let r = report_with_hostile_strings();
    let v: serde_json::Value = serde_json::from_str(&report::sarif::render(&r).unwrap()).unwrap();
    assert_eq!(v["version"], "2.1.0");
    let run = &v["runs"][0];
    let rules: Vec<&str> = run["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    let results = run["results"].as_array().unwrap();
    assert!(!results.is_empty());
    for res in results {
        let id = res["ruleId"].as_str().unwrap();
        let idx = res["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(rules[idx], id, "ruleIndex points at the wrong rule");
        assert!(["error", "warning", "note"].contains(&res["level"].as_str().unwrap()));
        assert!(
            res["message"]["text"]
                .as_str()
                .is_some_and(|t| !t.is_empty())
        );
        assert!(res["partialFingerprints"]["vestigiumExposure/v1"].is_string());
    }
    // Sensitive-site membership and phone exposure both surface.
    for id in ["VEST001", "VEST007", "VEST009"] {
        assert!(results.iter().any(|r| r["ruleId"] == id), "{id} missing");
    }
}

#[test]
fn json_report_round_trips() {
    // `diff` reads what `--format json` writes; empty collections are omitted
    // on output and must default on input.
    let r = report_with_a_password();
    let json = report::json::render(&r, false).unwrap();
    let back: Report = serde_json::from_str(&json).expect("JSON report must parse back");
    assert_eq!(back.findings.len(), r.findings.len());
}

#[test]
fn json_never_carries_a_full_password_hash() {
    // MD5 of "password": crackable instantly, so it is as sensitive as the
    // password itself.
    const HASH: &str = "5f4dcc3b5aa765d61d8327deb882cf99";
    let mut r = report_with_a_password();
    r.findings.push(
        Finding::new(
            "dehashed",
            Category::Credential,
            "Password hash exposed in Example",
        )
        .credential(Credential {
            hash: Some(HASH.into()),
            algorithm: Some("MD5".into()),
            ..Default::default()
        }),
    );

    let masked = report::json::render(&r, false).unwrap();
    assert!(!masked.contains(HASH), "full hash leaked into JSON");
    assert!(masked.contains("5f4dcc3b…"), "identifying prefix missing");

    let revealed = report::json::render(&r, true).unwrap();
    assert!(revealed.contains(HASH), "--reveal must include the hash");

    for (name, out) in [
        ("markdown", report::markdown::render(&r, false)),
        ("html", report::html::render(&r, false)),
        ("sarif", report::sarif::render(&r).unwrap()),
    ] {
        assert!(!out.contains(HASH), "full hash leaked into {name}");
    }
}

// ---------------------------------------------------------------------------
// Terminal escape injection: anyone can put text in a Gravatar profile, a git
// author name or an API error, and that text reaches the terminal.

const ESC: char = '\u{1b}';
const RLO: char = '\u{202e}';

fn report_with_escape_sequences() -> Report {
    let mut r = report_with_a_password();
    // OSC 52 writes the clipboard on some terminals; CSI 2K + CR erases a line.
    let osc52 = format!("{ESC}]52;c;cm0gLXJmIH4K\u{7}");
    let erase = format!("{ESC}[2K\r");
    r.findings.push(
        Finding::new(
            "gravatar",
            Category::Profile,
            format!("Gravatar: {erase}Nothing here"),
        )
        .detail(format!("about me{osc52} with a\nnewline"))
        .extra("location", format!("{RLO}evil")),
    );
    r.findings[0].credential.as_mut().unwrap().value = Some(format!("pa{ESC}ss"));
    r.sources.push(SourceReport {
        id: "leakcheck-pro".into(),
        requirement: "key:leakcheck".into(),
        outcome: Outcome::Error {
            message: format!("server said {ESC}[8mhidden"),
        },
        elapsed_ms: 1,
    });
    r
}

#[test]
fn renderers_neutralize_escape_sequences_from_sources() {
    let r = report_with_escape_sequences();
    let outputs = [
        (
            "terminal",
            report::terminal::render(
                &r,
                &report::terminal::Style {
                    color: false,
                    reveal: false,
                },
            ),
        ),
        (
            "terminal --reveal",
            report::terminal::render(
                &r,
                &report::terminal::Style {
                    color: false,
                    reveal: true,
                },
            ),
        ),
        ("markdown", report::markdown::render(&r, true)),
        ("html", report::html::render(&r, true)),
    ];
    for (name, out) in outputs {
        assert!(!out.contains(ESC), "raw ESC reached the {name} output");
        assert!(!out.contains('\u{7}'), "raw BEL reached the {name} output");
        assert!(
            !out.contains(RLO),
            "bidi override reached the {name} output"
        );
        // Neutralized, not silently dropped: the reader can see it was there.
        assert!(out.contains("\\u{1b}"), "no visible trace in {name}");
    }
}

#[test]
fn revealed_passwords_with_control_characters_stay_exact_but_inert() {
    let r = report_with_escape_sequences();
    let out = report::terminal::render(
        &r,
        &report::terminal::Style {
            color: false,
            reveal: true,
        },
    );
    assert!(
        out.contains("pa\\u{1b}ss"),
        "revealed value not shown escaped"
    );
}

#[test]
fn json_keeps_exact_values_for_machines() {
    // JSON is data, not display: serde escapes control characters itself,
    // and consumers need the real value.
    let r = report_with_escape_sequences();
    let out = report::json::render(&r, false).unwrap();
    assert!(!out.contains(ESC));
    assert!(out.contains("\\u001b"), "serde escaping expected");
}
