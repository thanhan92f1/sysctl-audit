use clap::{Parser, ValueEnum};
use std::path::PathBuf;
use std::process::ExitCode;
use sysctl_audit::baseline::{self, BaselineFile, Expect, Profile, Severity};
use sysctl_audit::source::{self, Config};
use sysctl_audit::{audit, CheckResult, Source, Status};

#[derive(Copy, Clone, Debug, ValueEnum)]
enum Format {
    Text,
    Json,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum FailOn {
    Info,
    Warning,
    Error,
    Never,
}

/// Audit Linux sysctl settings against a defensive hardening baseline.
///
/// By default the running kernel is read from /proc/sys. With --config (files
/// or sysctl.d directories) or --config-root the configured values are
/// audited instead, falling back to known kernel defaults for unset keys.
///
/// Exit status: 0 no failures at or above --fail-on, 1 failures, 2 error.
#[derive(Parser, Debug)]
#[command(version, about, long_about)]
struct Cli {
    /// Root of the sysctl tree to read in running mode.
    #[arg(long, default_value = "/proc/sys", value_name = "DIR")]
    proc_root: PathBuf,
    /// Audit configuration files or sysctl.d directories instead of the
    /// running kernel (repeatable; directories follow systemd-sysctl order).
    #[arg(long, value_name = "PATH")]
    config: Vec<PathBuf>,
    /// Audit the standard configuration locations (etc/sysctl.d, run/sysctl.d,
    /// usr/lib/sysctl.d, etc/sysctl.conf, ...) below this root, e.g. "/".
    #[arg(long, value_name = "DIR", conflicts_with = "config")]
    config_root: Option<PathBuf>,
    /// Built-in baseline profile.
    #[arg(long, value_enum, default_value_t = Profile::Server)]
    profile: Profile,
    /// Extra baseline TOML file: [[check]] entries replace or extend the
    /// built-in checks, `skip = [...]` removes keys (repeatable).
    #[arg(long, value_name = "FILE")]
    baseline: Vec<PathBuf>,
    /// Do not use the built-in checks (only --baseline files).
    #[arg(long)]
    no_builtin: bool,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Also list passing and skipped checks in text output.
    #[arg(long)]
    show_pass: bool,
    /// Lowest severity of a failed check that makes the exit status 1.
    #[arg(long, value_enum, default_value_t = FailOn::Warning)]
    fail_on: FailOn,
    /// Print the effective baseline as TOML and exit.
    #[arg(long)]
    dump_baseline: bool,
    /// Print a sysctl.d snippet that fixes the failed checks and exit.
    #[arg(long)]
    emit_fix: bool,
}

fn fail_rank(f: FailOn) -> u8 {
    match f {
        FailOn::Info => 0,
        FailOn::Warning => 1,
        FailOn::Error => 2,
        FailOn::Never => 3,
    }
}

fn sev_rank(s: Severity) -> u8 {
    match s {
        Severity::Info => 0,
        Severity::Warning => 1,
        Severity::Error => 2,
    }
}

fn fix_value(e: &Expect) -> Option<String> {
    match e {
        Expect::Eq { value } => Some(value.clone()),
        Expect::In { values } => values.first().cloned(),
        Expect::Ge { value } | Expect::Le { value } => Some(value.to_string()),
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("sysctl-audit: {e}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    let mut checks = if cli.no_builtin {
        Vec::new()
    } else {
        baseline::builtin(cli.profile)
    };
    for b in &cli.baseline {
        let text = std::fs::read_to_string(b).map_err(|e| format!("{}: {e}", b.display()))?;
        let file = BaselineFile::parse(&text).map_err(|e| format!("{}: {e}", b.display()))?;
        baseline::merge(&mut checks, file);
    }
    if cli.dump_baseline {
        emit(&baseline::to_toml(&checks));
        return Ok(ExitCode::SUCCESS);
    }
    if checks.is_empty() {
        return Err("the baseline is empty".into());
    }

    let config_paths = match &cli.config_root {
        Some(root) => source::default_locations(root),
        None => cli.config.clone(),
    };
    let config_mode = cli.config_root.is_some() || !cli.config.is_empty();
    let mut cfg = Config::default();
    if config_mode {
        let files = source::collect_files(&config_paths).map_err(|e| e.to_string())?;
        for f in &files {
            let text = std::fs::read_to_string(f).map_err(|e| format!("{}: {e}", f.display()))?;
            cfg.apply(&f.display().to_string(), &text);
        }
        for w in &cfg.warnings {
            eprintln!("sysctl-audit: warning: {w}");
        }
    } else if !cli.proc_root.is_dir() {
        return Err(format!(
            "{} is not a directory (use --config for configuration files)",
            cli.proc_root.display()
        ));
    }
    let src = if config_mode {
        Source::Config(&cfg)
    } else {
        Source::Proc(&cli.proc_root)
    };
    let results = audit(&checks, &src).map_err(|e| e.to_string())?;

    if cli.emit_fix {
        println!(
            "# Generated by sysctl-audit {} ({:?} profile).",
            env!("CARGO_PKG_VERSION"),
            cli.profile
        );
        println!(
            "# Review, then install as /etc/sysctl.d/90-hardening.conf and run `sysctl --system`."
        );
        for (r, c) in results.iter().zip(&checks) {
            if matches!(r.status, Status::Fail | Status::Unset) {
                if let Some(v) = fix_value(&c.expect) {
                    println!("{} = {v}", c.key);
                }
            }
        }
        return Ok(ExitCode::SUCCESS);
    }

    match cli.format {
        Format::Json => {
            let doc = serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "mode": if config_mode { "config" } else { "running" },
                "profile": format!("{:?}", cli.profile).to_lowercase(),
                "results": results,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&doc).expect("serialisable")
            );
        }
        Format::Text => print_text(&results, cli.show_pass),
    }

    let threshold = fail_rank(cli.fail_on);
    let failed = results
        .iter()
        .any(|r| r.status == Status::Fail && sev_rank(r.severity) >= threshold);
    Ok(if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn emit(text: &str) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    // A closed pipe (`| head`) is not an error worth a panic.
    let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
}

fn print_text(results: &[CheckResult], show_pass: bool) {
    let mut out = String::new();
    for r in results {
        let tag = match r.status {
            Status::Pass if !show_pass => continue,
            Status::Missing | Status::Unset if !show_pass => continue,
            Status::Pass => "PASS".to_string(),
            Status::Fail => format!("FAIL {}", r.severity),
            Status::Missing => "SKIP".to_string(),
            Status::Unset => "UNSET".to_string(),
        };
        let actual = match (&r.actual, r.from_default, r.status) {
            (_, _, Status::Missing) => "not on this kernel".to_string(),
            (_, _, Status::Unset) => "not configured, kernel default unknown".to_string(),
            (Some(a), true, _) => format!("{a} (kernel default)"),
            (Some(a), false, _) => a.clone(),
            (None, _, _) => "-".into(),
        };
        let origin = r
            .origin
            .as_deref()
            .map(|o| format!(" [{o}]"))
            .unwrap_or_default();
        out.push_str(&format!(
            "{tag:<13} {} = {actual} (expected {}){origin}\n",
            r.key, r.expected
        ));
        if r.status == Status::Fail && !r.reason.is_empty() {
            out.push_str(&format!("{:<13} {}\n", "", r.reason));
        }
    }
    emit(&out);
    let count = |s: Status| results.iter().filter(|r| r.status == s).count();
    let fails = |sev: Severity| {
        results
            .iter()
            .filter(|r| r.status == Status::Fail && r.severity == sev)
            .count()
    };
    eprintln!(
        "{} checks: {} pass, {} fail ({} error, {} warning, {} info), {} skipped, {} unset",
        results.len(),
        count(Status::Pass),
        count(Status::Fail),
        fails(Severity::Error),
        fails(Severity::Warning),
        fails(Severity::Info),
        count(Status::Missing),
        count(Status::Unset),
    );
}
