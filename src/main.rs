use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::Parser;
use owo_colors::OwoColorize;

use vestigium::cache::Cache;
use vestigium::cli::{BatchArgs, CheckArgs, Cli, Command, DiffArgs, Format, ScanFlags};
use vestigium::config::{self, Config};
use vestigium::diff;
use vestigium::engine::{self, Disposition, ScanOptions};
use vestigium::http::Http;
use vestigium::model::{Category, Report};
use vestigium::output::{file_stem_for, prepare_output_dir, write_private};
use vestigium::report;
use vestigium::sources::{Ctx, Requirement, registry};
use vestigium::target::Target;

/// Exit codes: 0 success, 1 `diff` found a new exposure, 2 any error. Keeping
/// errors off 1 means a CI job can tell "new breach" from "scan broke".
const EXIT_ERROR: u8 = 2;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Check(args) => check(args).await.map(|_| ExitCode::SUCCESS),
        Command::Batch(args) => batch(args).await,
        Command::Diff(args) => diff_cmd(args),
        Command::Sources => list_sources().map(|_| ExitCode::SUCCESS),
        Command::Config => show_config().map(|_| ExitCode::SUCCESS),
        Command::Purge => purge().map(|_| ExitCode::SUCCESS),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

/// Load configuration, surfacing a key-file permission problem on stderr so
/// it is seen whatever the command.
fn load_config() -> Result<Config> {
    let config = Config::load().context("loading configuration")?;
    if let Some(warning) = &config.permission_warning {
        eprintln!("warning: {warning}");
    }
    Ok(config)
}

fn scan_options(flags: &ScanFlags) -> Result<ScanOptions> {
    let norm =
        |v: &[String]| -> Vec<String> { v.iter().map(|s| s.trim().to_ascii_lowercase()).collect() };
    let opts = ScanOptions {
        only: norm(&flags.only),
        skip: norm(&flags.skip),
        free_only: flags.free_only,
        deep: flags.deep,
        per_source_timeout: Duration::from_secs(flags.timeout),
    };
    validate_source_names(&opts)?;
    Ok(opts)
}

fn live_ctx(config: &Arc<Config>, flags: &ScanFlags) -> Result<Arc<Ctx>> {
    let cache = Cache::new(config.cache_ttl_secs, !flags.no_cache);
    let http = Http::new(
        config.user_agent.clone(),
        cache,
        Duration::from_secs(flags.timeout),
    )?;
    Ok(Arc::new(Ctx {
        http,
        config: Arc::clone(config),
        local_dirs: flags.local_dir.clone(),
    }))
}

fn render(report: &Report, format: Format, reveal: bool, color: bool) -> Result<String> {
    Ok(match format {
        Format::Terminal => {
            report::terminal::render(report, &report::terminal::Style { color, reveal })
        }
        Format::Json => report::json::render(report, reveal)? + "\n",
        Format::Markdown => report::markdown::render(report, reveal),
        Format::Html => report::html::render(report, reveal),
        Format::Sarif => report::sarif::render(report)? + "\n",
    })
}

async fn check(args: CheckArgs) -> Result<()> {
    let target = Target::parse(&args.email)?;
    let config = Arc::new(load_config()?);
    let color = !args.no_color && std::env::var_os("NO_COLOR").is_none();
    let opts = scan_options(&args.scan)?;

    if args.dry_run {
        // The offline client cannot make a request even if a source tried.
        let ctx = Ctx {
            http: Http::offline(config.user_agent.clone()),
            config: Arc::clone(&config),
            local_dirs: args.scan.local_dir.clone(),
        };
        return dry_run(&ctx, &target, &opts, color);
    }

    let ctx = live_ctx(&config, &args.scan)?;
    let report = engine::scan(Arc::clone(&ctx), &target, &opts).await;

    // Escape codes have no place in a file.
    let color = color && args.output.is_none();
    let rendered = render(&report, args.effective_format(), args.reveal, color)?;

    match &args.output {
        Some(path) => {
            write_private(path, &rendered)?;
            eprintln!("wrote {}", path.display());
        }
        None => print!("{rendered}"),
    }
    Ok(())
}

/// Addresses from a batch file: trimmed, comments and blanks dropped,
/// duplicates (after normalization) removed, invalid lines reported.
fn read_targets(path: &Path) -> Result<Vec<Target>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        match Target::parse(line) {
            Ok(t) => {
                if seen.insert(t.email.clone()) {
                    out.push(t);
                }
            }
            Err(e) => bail!("{}:{}: {e}", path.display(), i + 1),
        }
    }
    if out.is_empty() {
        bail!("{} lists no addresses", path.display());
    }
    Ok(out)
}

async fn batch(args: BatchArgs) -> Result<ExitCode> {
    let targets = read_targets(&args.file)?;
    let config = Arc::new(load_config()?);
    let opts = scan_options(&args.scan)?;
    // One client for the whole run, so per-host pacing spans every address.
    let ctx = live_ctx(&config, &args.scan)?;
    if let Some(warning) = prepare_output_dir(&args.out_dir)? {
        eprintln!("warning: {warning}");
    }

    eprintln!(
        "scanning {} address(es) into {}",
        targets.len(),
        args.out_dir.display()
    );
    println!(
        "{:<36} {:>8} {:>11} {:>8} {:>5}",
        "ADDRESS", "BREACHES", "CREDENTIALS", "CRITICAL", "GAPS"
    );

    for (i, target) in targets.iter().enumerate() {
        eprintln!("[{}/{}] {}", i + 1, targets.len(), target.email);
        let report = engine::scan(Arc::clone(&ctx), target, &opts).await;

        let stem = file_stem_for(&target.email);
        // JSON is always written: it is what `diff` reads. Never revealed.
        write_private(
            &args.out_dir.join(format!("{stem}.json")),
            &render(&report, Format::Json, false, false)?,
        )?;
        if let Some(f) = args.format.filter(|f| *f != Format::Json) {
            write_private(
                &args.out_dir.join(format!("{stem}.{}", f.extension())),
                &render(&report, f, false, false)?,
            )?;
        }

        let critical = vestigium::remediate::plan(&report)
            .iter()
            .filter(|r| r.severity == vestigium::remediate::Severity::Critical)
            .count();
        println!(
            "{:<36} {:>8} {:>11} {:>8} {:>5}",
            target.email,
            report.timeline.len(),
            report.findings_in(Category::Credential).count(),
            critical,
            report.unavailable().count()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn diff_cmd(args: DiffArgs) -> Result<ExitCode> {
    let pairs = diff_pairs(&args.old, &args.new)?;
    let mut deltas = Vec::new();
    for (old, new) in &pairs {
        let old = old.as_deref().map(diff::load).transpose()?;
        let new = diff::load(new)?;
        deltas.push(diff::diff(old.as_ref(), &new)?);
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&deltas)?);
    } else {
        for d in &deltas {
            print!("{}", diff::render(d));
        }
    }

    let failing = deltas.iter().filter(|d| d.fails(args.fail_on)).count();
    if failing > 0 {
        eprintln!(
            "{failing} address(es) with new exposure (--fail-on {:?})",
            args.fail_on
        );
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

/// Pair up reports to compare: two files, or two `batch` directories matched
/// by file name. An address new to the later directory is compared against
/// nothing, so all of its exposure counts as new.
fn diff_pairs(old: &Path, new: &Path) -> Result<Vec<(Option<PathBuf>, PathBuf)>> {
    match (old.is_dir(), new.is_dir()) {
        (false, false) => Ok(vec![(Some(old.to_path_buf()), new.to_path_buf())]),
        (true, true) => {
            let mut pairs = Vec::new();
            let mut names: Vec<_> = std::fs::read_dir(new)
                .with_context(|| format!("reading {}", new.display()))?
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "json"))
                .collect();
            names.sort();
            for path in names {
                let counterpart = old.join(path.file_name().unwrap_or_default());
                pairs.push((counterpart.is_file().then_some(counterpart), path));
            }
            if pairs.is_empty() {
                bail!("{} has no .json reports", new.display());
            }
            Ok(pairs)
        }
        _ => bail!("compare a file with a file, or a directory with a directory"),
    }
}

/// A typo in `--only` would otherwise silently scan nothing at all.
fn validate_source_names(opts: &ScanOptions) -> Result<()> {
    let known: Vec<&str> = registry().iter().map(|s| s.id()).collect();
    for name in opts.only.iter().chain(opts.skip.iter()) {
        if !known.contains(&name.as_str()) {
            anyhow::bail!(
                "unknown source `{name}` — known sources: {}",
                known.join(", ")
            );
        }
    }
    Ok(())
}

fn dry_run(ctx: &Ctx, target: &Target, opts: &ScanOptions, color: bool) -> Result<()> {
    let paint = |s: String, f: fn(&String) -> String| if color { f(&s) } else { s };

    println!(
        "{}",
        paint(format!("Dry run for {}", target.email), |s| s
            .bold()
            .to_string())
    );
    println!(
        "{}",
        paint(
            "No network requests will be made. This is what a real scan would disclose:".into(),
            |s| s.dimmed().to_string()
        )
    );
    println!();

    println!("  Derived locally (never sent anywhere):");
    println!("    normalized   {}", target.email);
    if let Some(c) = &target.canonical_email {
        println!("    canonical    {c}");
    }
    println!("    md5          {}", target.md5);
    println!("    sha1         {}", target.sha1);
    println!("    sha256       {}", target.sha256);
    if opts.deep {
        println!(
            "    usernames    {}",
            target.username_candidates().join(", ")
        );
    }
    println!();

    let mut will_run = 0;
    for src in registry() {
        match engine::disposition(src.as_ref(), ctx, opts) {
            Disposition::Run => {
                will_run += 1;
                println!(
                    "  {} {:<14} {}",
                    paint(String::from("→"), |s| s.green().to_string()),
                    src.id(),
                    src.discloses()
                );
            }
            other => {
                let reason = other.reason().unwrap_or("excluded");
                println!(
                    "  {} {:<14} {}",
                    paint(String::from("–"), |s| s.dimmed().to_string()),
                    src.id(),
                    paint(format!("will not run: {reason}"), |s| s
                        .dimmed()
                        .to_string())
                );
            }
        }
    }

    println!();
    println!("  {will_run} source(s) would be contacted. Each one logs the query on its own side.");
    Ok(())
}

fn list_sources() -> Result<()> {
    let config = load_config()?;
    println!(
        "{:<14} {:<16} {:<11} DESCRIPTION",
        "SOURCE", "REQUIREMENT", "STATUS"
    );
    for src in registry() {
        let req = src.requirement();
        let status = match &req {
            Requirement::Free => "ready",
            Requirement::Key(k) => {
                if config.has_key(k) {
                    "configured"
                } else {
                    "needs key"
                }
            }
            Requirement::LocalCorpus => "no corpus",
        };
        let mut desc = src.description().to_string();
        if src.deep_only() {
            desc.push_str(" [--deep]");
        }
        println!(
            "{:<14} {:<16} {:<11} {}",
            src.id(),
            req.label(),
            status,
            desc
        );
    }
    Ok(())
}

fn show_config() -> Result<()> {
    let config = load_config()?;
    match &config.config_path {
        Some(p) => println!("config file   {}", p.display()),
        None => println!(
            "config file   none ({})",
            config::config_path()
                .map(|p| format!("create {}", p.display()))
                .unwrap_or_else(|| "no config directory".into())
        ),
    }
    let cache = Cache::new(config.cache_ttl_secs, true);
    println!(
        "cache dir     {}",
        cache
            .dir()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "disabled".into())
    );
    println!("cache ttl     {}s", config.cache_ttl_secs);
    println!("user agent    {}", config.user_agent);
    println!();
    println!("API keys (values are never printed):");
    for (name, env, hint) in config::KNOWN_KEYS {
        match config.key_origin(name) {
            Some(origin) => println!("  {name:<10} present (from {origin})"),
            None => println!("  {name:<10} absent — set {env} or see {hint}"),
        }
    }
    Ok(())
}

fn purge() -> Result<()> {
    let config = load_config()?;
    let cache = Cache::new(config.cache_ttl_secs, true);
    let n = cache.purge()?;
    println!("removed {n} cached response(s)");
    Ok(())
}
