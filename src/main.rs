use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use owo_colors::OwoColorize;

use vestigium::cache::Cache;
use vestigium::cli::{CheckArgs, Cli, Command, Format};
use vestigium::config::{self, Config};
use vestigium::engine::{self, Disposition, ScanOptions};
use vestigium::http::Http;
use vestigium::report;
use vestigium::sources::{Ctx, Requirement, registry};
use vestigium::target::Target;

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Check(args) => check(args).await,
        Command::Sources => list_sources(),
        Command::Config => show_config(),
        Command::Purge => purge(),
    }
}

async fn check(args: CheckArgs) -> Result<()> {
    let target = Target::parse(&args.email)?;
    let config = Arc::new(Config::load().context("loading configuration")?);

    let color = !args.no_color && std::env::var_os("NO_COLOR").is_none();

    let opts = ScanOptions {
        only: args
            .only
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .collect(),
        skip: args
            .skip
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .collect(),
        free_only: args.free_only,
        deep: args.deep,
        per_source_timeout: Duration::from_secs(args.timeout),
    };

    validate_source_names(&opts)?;

    if args.dry_run {
        // The offline client cannot make a request even if a source tried.
        let ctx = Ctx {
            http: Http::offline(config.user_agent.clone()),
            config: Arc::clone(&config),
            local_dirs: args.local_dir.clone(),
        };
        return dry_run(&ctx, &target, &opts, color);
    }

    let cache = Cache::new(config.cache_ttl_secs, !args.no_cache);
    let http = Http::new(
        config.user_agent.clone(),
        cache,
        Duration::from_secs(args.timeout),
    )?;

    let ctx = Arc::new(Ctx {
        http,
        config: Arc::clone(&config),
        local_dirs: args.local_dir.clone(),
    });

    let report = engine::scan(Arc::clone(&ctx), &target, &opts).await;

    let rendered = match args.effective_format() {
        Format::Terminal => {
            let style = report::terminal::Style {
                // Escape codes have no place in a file.
                color: color && args.output.is_none(),
                reveal: args.reveal,
            };
            report::terminal::render(&report, &style)
        }
        Format::Json => report::json::render(&report, args.reveal)? + "\n",
        Format::Markdown => report::markdown::render(&report, args.reveal),
        Format::Html => report::html::render(&report, args.reveal),
        Format::Sarif => report::sarif::render(&report)? + "\n",
    };

    match &args.output {
        Some(path) => {
            write_private(path, &rendered)?;
            eprintln!("wrote {}", path.display());
        }
        None => print!("{rendered}"),
    }

    Ok(())
}

/// Reports describe a real person's exposure, so they are written owner-only
/// (0600 on Unix) rather than with the umask's usual world-readable default.
fn write_private(path: &std::path::Path, contents: &str) -> Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("writing {}", path.display()))?;
    // `mode` only applies on creation; tighten a pre-existing file too.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    f.write_all(contents.as_bytes())?;
    Ok(())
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
    let config = Config::load()?;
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
    let config = Config::load()?;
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
    let config = Config::load()?;
    let cache = Cache::new(config.cache_ttl_secs, true);
    let n = cache.purge()?;
    println!("removed {n} cached response(s)");
    Ok(())
}
