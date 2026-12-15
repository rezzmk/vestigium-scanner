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
