# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-28

### Added

- Built-in hardening baseline (32+ checks) for networking (rp_filter,
  redirects, source routing, martians, SYN cookies, RFC 1337), kernel
  information leaks and attack surface (kptr_restrict, dmesg_restrict,
  ptrace_scope, unprivileged eBPF, BPF JIT hardening, perf events, ASLR,
  kexec, SysRq) and filesystem protections.
- `server`, `router` and `container-host` profiles with different forwarding
  and rp_filter expectations.
- Running mode (`/proc/sys`, `--proc-root`) and configuration mode
  (`--config`, `--config-root`) with systemd-sysctl ordering, masking, globs
  and known kernel defaults for unset keys.
- Custom TOML baselines (`--baseline`, `--no-builtin`, `skip`), `--dump-baseline`
  and `--emit-fix` to print a remediation snippet.
- Text and JSON output, `--fail-on`, `--show-pass`.
- Release binaries for Linux (musl), macOS and Windows with SHA256SUMS.

[Unreleased]: https://github.com/thanhan92f1/sysctl-audit/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/sysctl-audit/releases/tag/v0.1.0
