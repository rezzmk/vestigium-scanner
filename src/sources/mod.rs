//! Source plugins. Each one knows how to ask exactly one service about an
//! address, and declares up front what it needs and what it discloses.

pub mod dehashed;
pub mod dns;
pub mod emailrep;
pub mod github;
pub mod gravatar;
pub mod hibp;
pub mod hunter;
pub mod leakcheck;
pub mod local;
pub mod pwned_passwords;
pub mod wmn;
pub mod xposedornot;

use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;

use crate::config::Config;
use crate::http::{Http, HttpError};
use crate::model::Finding;
use crate::target::Target;

/// What a source needs before it can run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Requirement {
    /// Works with no credentials.
    Free,
    /// Needs a configured API key.
    Key(&'static str),
    /// Needs `--local-dir` to point at a corpus.
    LocalCorpus,
}

impl Requirement {
    pub fn label(&self) -> String {
        match self {
            Requirement::Free => "free".to_string(),
            Requirement::Key(k) => format!("key:{k}"),
            Requirement::LocalCorpus => "local corpus".to_string(),
        }
    }
}

/// Shared state handed to every probe.
pub struct Ctx {
    pub http: Arc<Http>,
    pub config: Arc<Config>,
    pub local_dirs: Vec<PathBuf>,
}

#[derive(Debug)]
pub enum ProbeError {
    Http(HttpError),
    Other(String),
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProbeError::Http(e) => write!(f, "{e}"),
            ProbeError::Other(m) => write!(f, "{m}"),
        }
    }
}

impl From<HttpError> for ProbeError {
    fn from(e: HttpError) -> Self {
        ProbeError::Http(e)
    }
}

#[async_trait]
pub trait Source: Send + Sync {
    /// Stable identifier used by `--only` / `--skip` and in reports.
    fn id(&self) -> &'static str;

    /// One line on what this source is.
    fn description(&self) -> &'static str;

    /// The organization whose data this source returns. Two sources backed by
    /// the same provider (LeakCheck's public and Pro tiers) are one witness,
    /// not two, so corroboration counts providers rather than source ids.
    fn provider(&self) -> &'static str {
        self.id()
    }

    fn requirement(&self) -> Requirement {
        Requirement::Free
    }

    /// Exactly what leaves this machine when the source runs. Surfaced by
    /// `--dry-run` so the disclosure surface can be inspected before any
    /// request is made.
    fn discloses(&self) -> &'static str;

    /// Only runs under `--deep`; for sources that are noisy or request-heavy.
    fn deep_only(&self) -> bool {
        false
    }

    async fn probe(&self, ctx: &Ctx, target: &Target) -> Result<Vec<Finding>, ProbeError>;
}

/// The provider behind a source id; unknown ids are their own provider.
pub fn provider_of(id: &str) -> String {
    registry()
        .iter()
        .find(|s| s.id() == id)
        .map(|s| s.provider().to_string())
        .unwrap_or_else(|| id.to_string())
}

/// Every source the binary knows about, in report order.
pub fn registry() -> Vec<Box<dyn Source>> {
    vec![
        // Breach aggregators.
        Box::new(xposedornot::XposedOrNot),
        Box::new(leakcheck::LeakCheckPublic),
        Box::new(hibp::HibpAccount),
        Box::new(leakcheck::LeakCheckPro),
        Box::new(dehashed::DeHashed),
        Box::new(local::LocalCorpus),
        // Identity and public presence.
        Box::new(gravatar::Gravatar),
        Box::new(github::GitHub),
        Box::new(hunter::Hunter),
        Box::new(emailrep::EmailRep),
        Box::new(wmn::WhatsMyName),
        // Infrastructure.
        Box::new(dns::MailInfrastructure),
    ]
}
