//! Scan orchestration: decide which sources may run, run them concurrently,
//! and record what happened to each one.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::http::HttpError;
use crate::model::{Finding, Outcome, Report, SourceReport};
use crate::sources::{Ctx, ProbeError, Requirement, Source, registry};
use crate::target::Target;

pub struct ScanOptions {
    pub only: Vec<String>,
    pub skip: Vec<String>,
    pub free_only: bool,
    pub deep: bool,
    pub per_source_timeout: Duration,
}

/// Why a source will not run. Separating this from execution is what lets
/// `--dry-run` show the exact plan without making a request.
pub enum Disposition {
    Run,
    /// Excluded by the user's own flags.
    Filtered(String),
    /// Unable to run for want of a key or a corpus.
    Skip(String),
}

impl Disposition {
    pub fn reason(&self) -> Option<&str> {
        match self {
            Disposition::Run => None,
            Disposition::Filtered(r) | Disposition::Skip(r) => Some(r),
        }
    }
}

pub fn disposition(src: &dyn Source, ctx: &Ctx, opts: &ScanOptions) -> Disposition {
    let id = src.id();

    if !opts.only.is_empty() && !opts.only.iter().any(|s| s == id) {
        return Disposition::Filtered("not selected by --only".into());
    }
    if opts.skip.iter().any(|s| s == id) {
        return Disposition::Filtered("excluded by --skip".into());
    }
    if src.deep_only() && !opts.deep {
        return Disposition::Filtered("needs --deep".into());
    }

    match src.requirement() {
        Requirement::Free => Disposition::Run,
        Requirement::Key(key) => {
            if opts.free_only {
                Disposition::Filtered("paid source, excluded by --free-only".into())
            } else if ctx.config.has_key(key) {
                Disposition::Run
            } else {
                Disposition::Skip(format!(
                    "no API key — set {} (get one at {})",
                    crate::config::Config::env_var(key),
                    crate::config::Config::signup_hint(key)
                ))
            }
        }
        Requirement::LocalCorpus => {
            if ctx.local_dirs.is_empty() {
                Disposition::Skip("no corpus given — pass --local-dir".into())
            } else {
                Disposition::Run
            }
        }
    }
}

/// Run every eligible source concurrently. One source failing never aborts the
/// scan; its failure is recorded and the rest continue.
pub async fn scan(ctx: Arc<Ctx>, target: &Target, opts: &ScanOptions) -> Report {
    let sources = registry();
    let mut tasks = Vec::new();

    for src in sources {
        let disp = disposition(src.as_ref(), &ctx, opts);
        let ctx = Arc::clone(&ctx);
        let target = target.clone();
        let timeout = opts.per_source_timeout;

        tasks.push(async move {
            let id = src.id().to_string();
            let requirement = src.requirement().label();

            let skipped = match disp {
                Disposition::Run => None,
                Disposition::Filtered(reason) => Some(Outcome::Filtered { reason }),
                Disposition::Skip(reason) => Some(Outcome::Skipped { reason }),
            };
            if let Some(outcome) = skipped {
                return (
                    SourceReport {
                        id,
                        requirement,
                        outcome,
                        elapsed_ms: 0,
                    },
                    Vec::new(),
                );
            }

            let started = Instant::now();
            let result = tokio::time::timeout(timeout, src.probe(&ctx, &target)).await;
            let elapsed_ms = started.elapsed().as_millis();

            let (outcome, findings) = match result {
                Err(_) => (
                    Outcome::Error {
                        message: format!("timed out after {}s", timeout.as_secs()),
                    },
                    Vec::new(),
                ),
                Ok(Ok(findings)) if findings.is_empty() => (Outcome::NoData, findings),
                Ok(Ok(findings)) => (
                    Outcome::Ok {
                        findings: findings.len(),
                    },
                    findings,
                ),
                Ok(Err(e)) => (classify(e), Vec::new()),
            };

            (
                SourceReport {
                    id,
                    requirement,
                    outcome,
                    elapsed_ms,
                },
                findings,
            )
        });
    }

    let results = futures::future::join_all(tasks).await;

    let mut sources = Vec::new();
    let mut findings: Vec<Finding> = Vec::new();
    for (report, mut f) in results {
        sources.push(report);
        findings.append(&mut f);
    }

    // Any cleartext credential recovered above gets a prevalence lookup. This
    // uses k-anonymity, so it discloses only a 5-character hash prefix — the
    // password itself never leaves the machine.
    crate::sources::pwned_passwords::annotate(&ctx.http, &mut findings).await;
    crate::redact::annotate_reuse(&mut findings);

    // The catalogue is reference data, not a probe, so a failure here degrades
    // enrichment without being reported as a failed source.
    let catalogue = crate::sources::hibp::load_catalogue(&ctx).await;
    let hibp_catalogue_breaches = catalogue.as_ref().ok().map(|c| c.total);
    let catalogue = catalogue.unwrap_or_default();
    let timeline = crate::correlate::build_timeline(&findings, &catalogue);

    Report {
        schema_version: crate::model::SCHEMA_VERSION,
        tool: format!("vestigium {}", env!("CARGO_PKG_VERSION")),
        generated_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        target: target.info(),
        reference_data: crate::model::ReferenceData {
            hibp_catalogue_breaches,
        },
        sources,
        timeline,
        findings,
    }
}

fn classify(e: ProbeError) -> Outcome {
    match e {
        ProbeError::Http(HttpError::RateLimited { retry_after_secs }) => {
            Outcome::RateLimited { retry_after_secs }
        }
        ProbeError::Http(HttpError::Unauthorized) => Outcome::Error {
            message: "authentication rejected — check the API key".into(),
        },
        other => Outcome::Error {
            message: other.to_string(),
        },
    }
}
