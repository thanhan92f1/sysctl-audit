//! Audit Linux sysctl settings against a defensive hardening baseline.
//!
//! ```
//! use sysctl_audit::{audit, baseline, source::Config, Source, Status};
//!
//! let mut cfg = Config::default();
//! cfg.apply("99-hardening.conf", "kernel.kptr_restrict = 2\nnet.ipv4.tcp_syncookies=0\n");
//! let checks = baseline::builtin(baseline::Profile::Server);
//! let results = audit(&checks, &Source::Config(&cfg)).unwrap();
//! let syn = results.iter().find(|r| r.key == "net.ipv4.tcp_syncookies").unwrap();
//! assert_eq!(syn.status, Status::Fail);
//! ```

pub mod baseline;
pub mod source;

use baseline::{Check, Severity};
use serde::Serialize;
use std::path::Path;

/// Where values are read from.
pub enum Source<'a> {
    /// A /proc/sys tree (the running kernel, or a fixture).
    Proc(&'a Path),
    /// Parsed configuration files.
    Config(&'a source::Config),
}

/// Result of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Value satisfies the baseline.
    Pass,
    /// Value violates the baseline.
    Fail,
    /// Running mode: the key does not exist on this kernel (module not
    /// loaded or feature not built), so it is skipped.
    Missing,
    /// Config mode: the key is not configured and the kernel default is
    /// unknown, so the effective value cannot be predicted.
    Unset,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckResult {
    pub key: String,
    pub status: Status,
    pub severity: Severity,
    pub expected: String,
    /// Actual (or effective) value, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual: Option<String>,
    /// file:line of the effective assignment in config mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// True when the value is the kernel default (config mode, key unset).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub from_default: bool,
    pub reason: String,
}

/// Evaluate every check against a source.
pub fn audit(checks: &[Check], src: &Source<'_>) -> std::io::Result<Vec<CheckResult>> {
    let mut out = Vec::with_capacity(checks.len());
    for c in checks {
        let mut r = CheckResult {
            key: c.key.clone(),
            status: Status::Pass,
            severity: c.severity,
            expected: c.expect.to_string(),
            actual: None,
            origin: None,
            from_default: false,
            reason: c.reason.clone(),
        };
        match src {
            Source::Proc(root) => match source::read_proc(root, &c.key)? {
                None => r.status = Status::Missing,
                Some(v) => {
                    r.status = if c.expect.matches(&v) {
                        Status::Pass
                    } else {
                        Status::Fail
                    };
                    r.actual = Some(baseline::normalise(&v));
                }
            },
            Source::Config(cfg) => match cfg.get(&c.key) {
                Some(s) => {
                    r.status = if c.expect.matches(&s.value) {
                        Status::Pass
                    } else {
                        Status::Fail
                    };
                    r.actual = Some(baseline::normalise(&s.value));
                    r.origin = Some(format!("{}:{}", s.origin.file, s.origin.line));
                }
                None => match &c.default {
                    Some(d) => {
                        r.status = if c.expect.matches(d) {
                            Status::Pass
                        } else {
                            Status::Fail
                        };
                        r.actual = Some(d.clone());
                        r.from_default = true;
                    }
                    None => r.status = Status::Unset,
                },
            },
        }
        out.push(r);
    }
    Ok(out)
}
