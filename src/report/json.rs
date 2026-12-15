//! Machine-readable output. Cleartext credentials are stripped unless the
//! caller explicitly asked to reveal them, so redirecting to a file cannot
//! silently persist a password.

use anyhow::Result;

use crate::model::Report;
use crate::redact;

pub fn render(report: &Report, reveal: bool) -> Result<String> {
    let mut report = report.clone();
    if !reveal {
        redact::scrub_for_json(&mut report.findings);
    }
    Ok(serde_json::to_string_pretty(&report)?)
}
