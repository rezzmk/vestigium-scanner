//! Command-line surface.

use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "vestigium",
    version,
    about = "Assemble an email address's public digital footprint",
    long_about = "Queries breach aggregators, profile services and mail infrastructure for an \
                  email address, then correlates the results into a single timeline.\n\n\
                  Free sources work with no configuration. Paid sources (HIBP, LeakCheck Pro, \
                  DeHashed, Hunter, EmailRep) activate when their API key is present and report \
                  themselves skipped otherwise.\n\n\
                  Use this on addresses you own or are authorised to investigate. Every query \
                  is logged by the service receiving it; `--dry-run` shows exactly what would be \
                  sent, to whom, before anything leaves the machine."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scan an email address.
    Check(CheckArgs),
    /// Scan every address in a file and write one report per address.
    Batch(BatchArgs),
    /// Compare two JSON reports (or two directories of them) and exit
    /// non-zero when a new exposure appears.
    Diff(DiffArgs),
    /// List every source, what it needs, and whether it is configured.
    Sources,
    /// Show resolved configuration and which keys are present.
    Config,
    /// Delete the on-disk response cache.
    Purge,
}

/// Which sources to ask and how. Shared by `check` and `batch`.
#[derive(Debug, Args)]
pub struct ScanFlags {
    /// Include request-heavy, lower-confidence sources (username sweeps).
    #[arg(long)]
    pub deep: bool,

    /// Use only sources that need no API key.
    #[arg(long)]
    pub free_only: bool,

    /// Restrict to these source ids (comma-separated).
    #[arg(long, value_delimiter = ',')]
    pub only: Vec<String>,

    /// Exclude these source ids (comma-separated).
    #[arg(long, value_delimiter = ',')]
    pub skip: Vec<String>,

    /// Search a local corpus of breach dumps you already hold.
    #[arg(long, value_name = "DIR")]
    pub local_dir: Vec<PathBuf>,

    /// Ignore cached responses and re-query every source.
    #[arg(long)]
    pub no_cache: bool,

    /// Per-source timeout in seconds.
    #[arg(long, default_value_t = 30)]
    pub timeout: u64,
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// The email address to investigate.
    pub email: String,

    /// Emit JSON instead of a human report. Same as `--format json`.
    #[arg(long, conflicts_with = "format")]
    pub json: bool,

    /// Output format. `markdown`, `html` and `sarif` produce a self-audit with
    /// prioritized remediation steps.
    #[arg(long, value_enum)]
    pub format: Option<Format>,

    /// Write the report to this file (created 0600) instead of stdout.
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Print recovered passwords in cleartext instead of masked.
    #[arg(long)]
    pub reveal: bool,

    #[command(flatten)]
    pub scan: ScanFlags,

    /// Show which sources would run and what each would disclose, then exit
    /// without making a single network request.
    #[arg(long)]
    pub dry_run: bool,

    /// Never colourise output.
    #[arg(long)]
    pub no_color: bool,
}

#[derive(Debug, Args)]
pub struct BatchArgs {
    /// File with one address per line. Blank lines and `#` comments are
    /// ignored. Only list addresses you own or are authorised to check.
    pub file: PathBuf,

    /// Directory for the reports (created 0700). Each address gets
    /// `<address>.json`, the input for `vestigium diff`.
    #[arg(long, value_name = "DIR")]
    pub out_dir: PathBuf,

    /// Also write each report in this format, next to its JSON.
    #[arg(long, value_enum)]
    pub format: Option<Format>,

    #[command(flatten)]
    pub scan: ScanFlags,
}

#[derive(Debug, Args)]
pub struct DiffArgs {
    /// The earlier report, or a directory of them from `batch`.
    pub old: PathBuf,

    /// The later report, or a directory of them from `batch`.
    pub new: PathBuf,

    /// Which new exposures make the exit code 1.
    #[arg(long, value_enum, default_value_t = crate::diff::FailOn::Any)]
    pub fail_on: crate::diff::FailOn,

    /// Emit the changes as JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    Terminal,
    Json,
    Markdown,
    Html,
    Sarif,
}

impl Format {
    pub fn extension(self) -> &'static str {
        match self {
            Format::Terminal => "txt",
            Format::Json => "json",
            Format::Markdown => "md",
            Format::Html => "html",
            Format::Sarif => "sarif",
        }
    }
}

impl CheckArgs {
    /// The effective format, folding the `--json` shorthand in.
    pub fn effective_format(&self) -> Format {
        match (self.format, self.json) {
            (Some(f), _) => f,
            (None, true) => Format::Json,
            (None, false) => Format::Terminal,
        }
    }
}
