//! Hardening checks and the built-in baseline.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Severity of a failed check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
        })
    }
}

/// How the actual value is compared with the expectation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum Expect {
    /// Equal after whitespace normalisation.
    Eq { value: String },
    /// One of the listed values.
    In { values: Vec<String> },
    /// Integer greater than or equal.
    Ge { value: i64 },
    /// Integer less than or equal.
    Le { value: i64 },
}

impl Expect {
    pub fn matches(&self, actual: &str) -> bool {
        let actual = normalise(actual);
        match self {
            Expect::Eq { value } => normalise(value) == actual,
            Expect::In { values } => values.iter().any(|v| normalise(v) == actual),
            Expect::Ge { value } => actual.parse::<i64>().is_ok_and(|a| a >= *value),
            Expect::Le { value } => actual.parse::<i64>().is_ok_and(|a| a <= *value),
        }
    }
}

impl fmt::Display for Expect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Expect::Eq { value } => write!(f, "= {value}"),
            Expect::In { values } => write!(f, "in {{{}}}", values.join(", ")),
            Expect::Ge { value } => write!(f, ">= {value}"),
            Expect::Le { value } => write!(f, "<= {value}"),
        }
    }
}

/// Collapse runs of whitespace (multi-value sysctls such as kernel.printk).
pub fn normalise(v: &str) -> String {
    v.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// One baseline entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Check {
    pub key: String,
    #[serde(flatten)]
    pub expect: Expect,
    #[serde(default = "default_severity")]
    pub severity: Severity,
    /// Kernel default when the key is not set in configuration files, if
    /// it is well known. Used in config mode only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    #[serde(default)]
    pub reason: String,
}

fn default_severity() -> Severity {
    Severity::Warning
}

/// Built-in profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Profile {
    /// Ordinary server or VM: no forwarding, strict reverse path filtering.
    Server,
    /// Router, VPN gateway or firewall: forwarding on, loose rp_filter allowed.
    Router,
    /// Container or Kubernetes node: forwarding and bridge netfilter on.
    ContainerHost,
}

fn eq(v: &str) -> Expect {
    Expect::Eq { value: v.into() }
}

fn any(vs: &[&str]) -> Expect {
    Expect::In {
        values: vs.iter().map(|s| s.to_string()).collect(),
    }
}

fn ge(v: i64) -> Expect {
    Expect::Ge { value: v }
}

fn c(key: &str, expect: Expect, severity: Severity, default: Option<&str>, reason: &str) -> Check {
    Check {
        key: key.into(),
        expect,
        severity,
        default: default.map(str::to_string),
        reason: reason.into(),
    }
}

/// The built-in baseline for a profile.
pub fn builtin(profile: Profile) -> Vec<Check> {
    use Severity::*;
    let forwarding = profile != Profile::Server;
    let rp = if profile == Profile::Server {
        any(&["1"])
    } else {
        any(&["1", "2"])
    };
    let mut v = vec![
        // network: spoofing, redirects, source routing
        c(
            "net.ipv4.conf.all.rp_filter",
            rp.clone(),
            Warning,
            Some("0"),
            "reverse path filtering drops spoofed source addresses",
        ),
        c(
            "net.ipv4.conf.default.rp_filter",
            rp,
            Warning,
            Some("0"),
            "reverse path filtering for interfaces created later",
        ),
        c(
            "net.ipv4.conf.all.accept_redirects",
            eq("0"),
            Warning,
            Some("1"),
            "ICMP redirects can reroute traffic through an attacker",
        ),
        c(
            "net.ipv4.conf.default.accept_redirects",
            eq("0"),
            Warning,
            Some("1"),
            "ICMP redirects for interfaces created later",
        ),
        c(
            "net.ipv4.conf.all.secure_redirects",
            eq("0"),
            Info,
            Some("1"),
            "redirects from listed gateways are still redirects",
        ),
        c(
            "net.ipv6.conf.all.accept_redirects",
            eq("0"),
            Warning,
            Some("1"),
            "ICMPv6 redirects can reroute traffic",
        ),
        c(
            "net.ipv6.conf.default.accept_redirects",
            eq("0"),
            Warning,
            Some("1"),
            "ICMPv6 redirects for interfaces created later",
        ),
        c(
            "net.ipv4.conf.all.accept_source_route",
            eq("0"),
            Warning,
            None,
            "source-routed packets bypass routing policy",
        ),
        c(
            "net.ipv6.conf.all.accept_source_route",
            eq("0"),
            Warning,
            None,
            "source-routed IPv6 packets bypass routing policy",
        ),
        c(
            "net.ipv4.conf.all.log_martians",
            eq("1"),
            Info,
            Some("0"),
            "log packets with impossible source addresses",
        ),
        c(
            "net.ipv4.icmp_echo_ignore_broadcasts",
            eq("1"),
            Warning,
            Some("1"),
            "avoid smurf amplification",
        ),
        c(
            "net.ipv4.icmp_ignore_bogus_error_responses",
            eq("1"),
            Info,
            Some("1"),
            "ignore bogus ICMP error responses",
        ),
        c(
            "net.ipv4.tcp_syncookies",
            eq("1"),
            Warning,
            Some("1"),
            "SYN cookies keep accepting connections during SYN floods",
        ),
        c(
            "net.ipv4.tcp_rfc1337",
            eq("1"),
            Info,
            Some("0"),
            "protect against TIME-WAIT assassination (RFC 1337)",
        ),
        // kernel information leaks and attack surface
        c(
            "kernel.kptr_restrict",
            ge(1),
            Warning,
            Some("0"),
            "hide kernel pointers from unprivileged users",
        ),
        c(
            "kernel.dmesg_restrict",
            eq("1"),
            Warning,
            None,
            "only privileged users may read the kernel log",
        ),
        c(
            "kernel.yama.ptrace_scope",
            ge(1),
            Warning,
            None,
            "restrict ptrace to descendants (Yama)",
        ),
        c(
            "kernel.unprivileged_bpf_disabled",
            ge(1),
            Warning,
            None,
            "unprivileged eBPF is a frequent exploit primitive",
        ),
        c(
            "net.core.bpf_jit_harden",
            eq("2"),
            Info,
            Some("0"),
            "harden the BPF JIT against JIT spraying",
        ),
        c(
            "kernel.perf_event_paranoid",
            ge(2),
            Warning,
            Some("2"),
            "restrict perf events for unprivileged users",
        ),
        c(
            "kernel.randomize_va_space",
            eq("2"),
            Error,
            Some("2"),
            "full address space layout randomisation",
        ),
        c(
            "kernel.kexec_load_disabled",
            eq("1"),
            Info,
            Some("0"),
            "prevent replacing the running kernel with kexec",
        ),
        c(
            "kernel.sysrq",
            any(&["0", "176"]),
            Info,
            None,
            "magic SysRq: disable or limit to sync/remount/reboot",
        ),
        // filesystem
        c(
            "fs.protected_symlinks",
            eq("1"),
            Warning,
            Some("0"),
            "block symlink attacks in world-writable sticky directories",
        ),
        c(
            "fs.protected_hardlinks",
            eq("1"),
            Warning,
            Some("0"),
            "block hardlinks to files the user cannot access",
        ),
        c(
            "fs.protected_fifos",
            ge(1),
            Info,
            Some("0"),
            "restrict FIFOs in world-writable sticky directories",
        ),
        c(
            "fs.protected_regular",
            ge(1),
            Info,
            Some("0"),
            "restrict regular files in world-writable sticky directories",
        ),
        c(
            "fs.suid_dumpable",
            eq("0"),
            Warning,
            Some("0"),
            "no core dumps of setuid programs",
        ),
    ];
    if forwarding {
        v.push(c(
            "net.ipv4.ip_forward",
            eq("1"),
            Error,
            Some("0"),
            "this profile routes packets",
        ));
    } else {
        v.push(c(
            "net.ipv4.ip_forward",
            eq("0"),
            Warning,
            Some("0"),
            "a server that is not a router should not forward packets",
        ));
        v.push(c(
            "net.ipv6.conf.all.forwarding",
            eq("0"),
            Warning,
            Some("0"),
            "a server that is not a router should not forward IPv6 packets",
        ));
        v.push(c(
            "net.ipv4.conf.all.send_redirects",
            eq("0"),
            Info,
            Some("1"),
            "only routers send ICMP redirects",
        ));
        v.push(c(
            "net.ipv4.conf.default.send_redirects",
            eq("0"),
            Info,
            Some("1"),
            "only routers send ICMP redirects",
        ));
    }
    if profile == Profile::ContainerHost {
        v.push(c(
            "net.bridge.bridge-nf-call-iptables",
            eq("1"),
            Warning,
            None,
            "bridged pod traffic must pass through iptables/nftables rules",
        ));
        v.push(c(
            "net.bridge.bridge-nf-call-ip6tables",
            eq("1"),
            Warning,
            None,
            "bridged IPv6 pod traffic must pass through firewall rules",
        ));
    }
    v
}

/// A user-supplied baseline file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineFile {
    #[serde(default, rename = "check")]
    pub checks: Vec<Check>,
    /// Keys of built-in checks to drop.
    #[serde(default)]
    pub skip: Vec<String>,
}

impl BaselineFile {
    pub fn parse(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|e| e.to_string())
    }
}

/// Merge user checks into `base`: same key replaces, new keys are appended,
/// `skip` removes.
pub fn merge(base: &mut Vec<Check>, file: BaselineFile) {
    base.retain(|c| !file.skip.contains(&c.key));
    for check in file.checks {
        match base.iter_mut().find(|c| c.key == check.key) {
            Some(slot) => *slot = check,
            None => base.push(check),
        }
    }
}

/// Render checks as a baseline TOML file.
pub fn to_toml(checks: &[Check]) -> String {
    #[derive(Serialize)]
    struct Out<'a> {
        check: &'a [Check],
    }
    toml::to_string(&Out { check: checks }).expect("serialisable")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expectations() {
        assert!(eq("4 4 1 7").matches("4\t4  1 7\n"));
        assert!(any(&["1", "2"]).matches("2"));
        assert!(!any(&["1", "2"]).matches("0"));
        assert!(ge(2).matches("3"));
        assert!(!ge(2).matches("1"));
        assert!(!ge(2).matches("abc"));
        assert!(Expect::Le { value: 1 }.matches("0"));
        assert_eq!(Expect::Le { value: 1 }.to_string(), "<= 1");
    }

    #[test]
    fn profiles_differ_on_forwarding() {
        let fwd = |p| {
            builtin(p)
                .into_iter()
                .find(|c| c.key == "net.ipv4.ip_forward")
                .unwrap()
                .expect
        };
        assert_eq!(fwd(Profile::Server), eq("0"));
        assert_eq!(fwd(Profile::Router), eq("1"));
        assert!(builtin(Profile::ContainerHost)
            .iter()
            .any(|c| c.key == "net.bridge.bridge-nf-call-iptables"));
    }

    #[test]
    fn keys_are_unique() {
        for p in [Profile::Server, Profile::Router, Profile::ContainerHost] {
            let b = builtin(p);
            let mut keys: Vec<_> = b.iter().map(|c| &c.key).collect();
            keys.sort();
            keys.dedup();
            assert_eq!(keys.len(), b.len());
        }
    }

    #[test]
    fn baseline_file_rejects_unknown_fields() {
        assert!(BaselineFile::parse("nonsense = 1\n").is_err());
        let f =
            BaselineFile::parse("[[check]]\nkey = \"a.b\"\nop = \"eq\"\nvalue = \"1\"\n").unwrap();
        assert_eq!(f.checks[0].severity, Severity::Warning);
    }
}
