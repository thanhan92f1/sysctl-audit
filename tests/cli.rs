use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn fixture(p: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(p)
        .display()
        .to_string()
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sysctl-audit"))
        .args(args)
        .output()
        .expect("run binary")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// Build a fake /proc/sys tree in the cargo temp dir.
fn proc_tree(name: &str, values: &[(&str, &str)]) -> PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&root);
    for (k, v) in values {
        let p: PathBuf = root.join(k.split('.').collect::<PathBuf>());
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, format!("{v}\n")).unwrap();
    }
    root
}

const HARDENED: &[(&str, &str)] = &[
    ("net.ipv4.conf.all.rp_filter", "1"),
    ("net.ipv4.conf.default.rp_filter", "1"),
    ("net.ipv4.conf.all.accept_redirects", "0"),
    ("net.ipv4.conf.default.accept_redirects", "0"),
    ("net.ipv4.conf.all.secure_redirects", "0"),
    ("net.ipv6.conf.all.accept_redirects", "0"),
    ("net.ipv6.conf.default.accept_redirects", "0"),
    ("net.ipv4.conf.all.accept_source_route", "0"),
    ("net.ipv6.conf.all.accept_source_route", "0"),
    ("net.ipv4.conf.all.log_martians", "1"),
    ("net.ipv4.icmp_echo_ignore_broadcasts", "1"),
    ("net.ipv4.icmp_ignore_bogus_error_responses", "1"),
    ("net.ipv4.tcp_syncookies", "1"),
    ("net.ipv4.tcp_rfc1337", "1"),
    ("kernel.kptr_restrict", "2"),
    ("kernel.dmesg_restrict", "1"),
    ("kernel.yama.ptrace_scope", "1"),
    ("kernel.unprivileged_bpf_disabled", "2"),
    ("net.core.bpf_jit_harden", "2"),
    ("kernel.perf_event_paranoid", "3"),
    ("kernel.randomize_va_space", "2"),
    ("kernel.kexec_load_disabled", "1"),
    ("kernel.sysrq", "0"),
    ("fs.protected_symlinks", "1"),
    ("fs.protected_hardlinks", "1"),
    ("fs.protected_fifos", "2"),
    ("fs.protected_regular", "2"),
    ("fs.suid_dumpable", "0"),
    ("net.ipv4.ip_forward", "0"),
    ("net.ipv6.conf.all.forwarding", "0"),
    ("net.ipv4.conf.all.send_redirects", "0"),
    ("net.ipv4.conf.default.send_redirects", "0"),
];

fn with(overrides: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
    let mut v: Vec<_> = HARDENED
        .iter()
        .filter(|(k, _)| !overrides.iter().any(|(o, _)| o == k))
        .copied()
        .collect();
    v.extend(overrides.iter().filter(|(_, v)| !v.is_empty()).copied());
    v
}

#[test]
fn hardened_tree_passes() {
    let root = proc_tree("hardened", HARDENED);
    let out = run(&["--proc-root", root.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    assert_eq!(stdout(&out), "");
    let all = run(&["--proc-root", root.to_str().unwrap(), "--show-pass"]);
    assert_eq!(
        stdout(&all)
            .lines()
            .filter(|l| l.starts_with("PASS"))
            .count(),
        HARDENED.len()
    );
}

#[test]
fn weak_values_fail() {
    let root = proc_tree(
        "weak",
        &with(&[
            ("kernel.randomize_va_space", "0"),
            ("kernel.kptr_restrict", "0"),
        ]),
    );
    let out = run(&["--proc-root", root.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    let text = stdout(&out);
    assert!(
        text.contains("FAIL error    kernel.randomize_va_space = 0 (expected = 2)"),
        "{text}"
    );
    assert!(
        text.contains("FAIL warning  kernel.kptr_restrict = 0 (expected >= 1)"),
        "{text}"
    );
    // only the error counts with --fail-on error
    let root2 = proc_tree("weak-warning", &with(&[("kernel.kptr_restrict", "0")]));
    let out = run(&["--proc-root", root2.to_str().unwrap(), "--fail-on", "error"]);
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn missing_keys_are_skipped() {
    let root = proc_tree("missing", &with(&[("kernel.yama.ptrace_scope", "")]));
    let out = run(&["--proc-root", root.to_str().unwrap(), "--format", "json"]);
    assert_eq!(out.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let r = v["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["key"] == "kernel.yama.ptrace_scope")
        .unwrap();
    assert_eq!(r["status"], "missing");
    assert_eq!(v["mode"], "running");
}

#[test]
fn router_profile_expects_forwarding() {
    let root = proc_tree("router", HARDENED);
    let out = run(&["--proc-root", root.to_str().unwrap(), "--profile", "router"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).contains("net.ipv4.ip_forward = 0 (expected = 1)"));
    let fwd = proc_tree(
        "router-ok",
        &with(&[
            ("net.ipv4.ip_forward", "1"),
            ("net.ipv4.conf.all.rp_filter", "2"),
        ]),
    );
    let out = run(&["--proc-root", fwd.to_str().unwrap(), "--profile", "router"]);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    let k8s = run(&[
        "--proc-root",
        fwd.to_str().unwrap(),
        "--profile",
        "container-host",
        "--format",
        "json",
    ]);
    let v: serde_json::Value = serde_json::from_slice(&k8s.stdout).unwrap();
    assert!(v["results"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["key"] == "net.bridge.bridge-nf-call-iptables" && r["status"] == "missing"));
}

#[test]
fn config_mode_follows_sysctl_d_order() {
    let out = run(&["--config-root", &fixture(""), "--format", "json"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("99-hardening.conf:6: expected key = value")
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["mode"], "config");
    let get = |k: &str| {
        v["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["key"] == k)
            .unwrap()
            .clone()
    };
    // /etc masks the same file name in /usr/lib
    assert_eq!(get("kernel.randomize_va_space")["status"], "pass");
    assert!(get("kernel.randomize_va_space")["origin"]
        .as_str()
        .unwrap()
        .contains("etc"));
    // explicit key beats the glob, the glob covers default.rp_filter
    assert_eq!(get("net.ipv4.conf.all.rp_filter")["actual"], "1");
    assert_eq!(get("net.ipv4.conf.default.rp_filter")["actual"], "2");
    assert_eq!(get("net.ipv4.conf.default.rp_filter")["status"], "fail");
    // slash separated key is normalised
    assert_eq!(get("kernel.kptr_restrict")["status"], "pass");
    assert_eq!(get("net.ipv4.tcp_syncookies")["status"], "fail");
    // unset with known default
    assert_eq!(get("net.ipv4.ip_forward")["from_default"], true);
    // unset with unknown default
    assert_eq!(get("kernel.yama.ptrace_scope")["status"], "unset");
}

#[test]
fn explicit_config_files() {
    let out = run(&[
        "--config",
        &fixture("etc/sysctl.d/99-hardening.conf"),
        "--show-pass",
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).contains("99-hardening.conf:2]"));
}

#[test]
fn extra_baseline_file() {
    let root = proc_tree(
        "baseline",
        &with(&[
            ("net.ipv4.tcp_syncookies", "0"),
            ("vm.mmap_min_addr", "4096"),
        ]),
    );
    let out = run(&[
        "--proc-root",
        root.to_str().unwrap(),
        "--baseline",
        &fixture("extra-baseline.toml"),
        "--format",
        "json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let res = v["results"].as_array().unwrap();
    assert!(!res.iter().any(|r| r["key"] == "kernel.sysrq"));
    let syn = res
        .iter()
        .find(|r| r["key"] == "net.ipv4.tcp_syncookies")
        .unwrap();
    assert_eq!(syn["severity"], "error");
    let mm = res.iter().find(|r| r["key"] == "vm.mmap_min_addr").unwrap();
    assert_eq!(mm["status"], "fail");

    let only = run(&[
        "--proc-root",
        root.to_str().unwrap(),
        "--no-builtin",
        "--baseline",
        &fixture("extra-baseline.toml"),
        "--show-pass",
    ]);
    assert_eq!(
        stdout(&only)
            .lines()
            .filter(|l| !l.starts_with(' '))
            .count(),
        2
    );
}

#[test]
fn errors_exit_two() {
    assert_eq!(
        run(&["--baseline", &fixture("bad-baseline.toml")])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        run(&["--proc-root", &fixture("nope")]).status.code(),
        Some(2)
    );
    assert_eq!(run(&["--no-builtin"]).status.code(), Some(2));
    assert_eq!(
        run(&["--config", &fixture("nope.conf")]).status.code(),
        Some(2)
    );
}

#[test]
fn emit_fix_and_dump() {
    let root = proc_tree(
        "fix",
        &with(&[
            ("kernel.dmesg_restrict", "0"),
            ("net.ipv4.conf.all.rp_filter", "0"),
        ]),
    );
    let out = run(&["--proc-root", root.to_str().unwrap(), "--emit-fix"]);
    assert!(out.status.success());
    let text = stdout(&out);
    assert!(text.contains("kernel.dmesg_restrict = 1\n"));
    assert!(text.contains("net.ipv4.conf.all.rp_filter = 1\n"));
    assert_eq!(text.lines().filter(|l| !l.starts_with('#')).count(), 2);

    let dump = run(&["--dump-baseline", "--profile", "container-host"]);
    assert!(stdout(&dump).contains("net.bridge.bridge-nf-call-iptables"));
}
