//! Command-line surface.

use clap::{Args, Parser, Subcommand};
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
    /// List every source, what it needs, and whether it is configured.
    Sources,
    /// Show resolved configuration and which keys are present.
    Config,
    /// Delete the on-disk response cache.
    Purge,
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// The email address to investigate.
    pub email: String,

    /// Emit JSON instead of a human report.
    #[arg(long)]
    pub json: bool,

    /// Print recovered passwords in cleartext instead of masked.
    #[arg(long)]
    pub reveal: bool,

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

    /// Show which sources would run and what each would disclose, then exit
    /// without making a single network request.
    #[arg(long)]
    pub dry_run: bool,

    /// Per-source timeout in seconds.
    #[arg(long, default_value_t = 30)]
    pub timeout: u64,

    /// Never colourise output.
    #[arg(long)]
    pub no_color: bool,
}
