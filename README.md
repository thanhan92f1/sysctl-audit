# sysctl-audit

[![CI](https://github.com/thanhan92f1/sysctl-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhan92f1/sysctl-audit/actions/workflows/ci.yml)

Audit Linux kernel parameters against a defensive hardening baseline: reverse
path filtering, ICMP redirects, source routing, SYN cookies, kernel pointer
and dmesg restrictions, ptrace scope, unprivileged eBPF, ASLR, protected
links and more.

It checks either the **running kernel** (`/proc/sys`) or your
**configuration** (`sysctl.conf` and `sysctl.d` with systemd-sysctl ordering),
so the same tool works on a live host, in an image build and in CI against
your configuration management repository. Read-only: it never changes a
setting, it only tells you (and can print a `sysctl.d` snippet) what to change.

```console
$ sysctl-audit
FAIL warning  net.ipv4.conf.all.rp_filter = 0 (expected in {1})
              reverse path filtering drops spoofed source addresses
FAIL warning  kernel.yama.ptrace_scope = 0 (expected >= 1)
              restrict ptrace to descendants (Yama)
FAIL info     net.core.bpf_jit_harden = 1 (expected = 2)
              harden the BPF JIT against JIT spraying
32 checks: 29 pass, 3 fail (0 error, 2 warning, 1 info), 0 skipped, 0 unset
```

## Install

Download a static binary from the
[releases page](https://github.com/thanhan92f1/sysctl-audit/releases)
(check it against `SHA256SUMS`), or build with Rust 1.80+:

```sh
cargo install --git https://github.com/thanhan92f1/sysctl-audit --tag v0.1.0
```

## Usage

```sh
sysctl-audit                                  # running kernel, server profile
sysctl-audit --profile router                 # forwarding expected, loose rp_filter allowed
sysctl-audit --profile container-host         # Kubernetes/Docker node: forwarding + bridge netfilter
sysctl-audit --show-pass                      # list passing and skipped checks too
sysctl-audit --format json > sysctl.json
sysctl-audit --fail-on error                  # only error-level failures fail the run

# configuration instead of the running kernel
sysctl-audit --config-root /                  # /etc/sysctl.d, /run/sysctl.d, /usr/lib/sysctl.d, /etc/sysctl.conf
sysctl-audit --config-root ./rootfs           # an unpacked image or chroot
sysctl-audit --config ansible/files/sysctl.d --config extra.conf

# remediation snippet for everything that failed
sysctl-audit --emit-fix > 90-hardening.conf
```

In configuration mode a key that is not set anywhere is evaluated with the
well-known kernel default when there is one (shown as `(kernel default)`),
otherwise it is reported as `UNSET`. Directories follow systemd-sysctl
rules: files are applied in file-name order across all directories, a file
name in an earlier directory masks the same name later, explicit keys win
over glob patterns such as `net.ipv4.conf.*.rp_filter`, and `/` separated
keys and the `-` prefix are understood.

In running mode keys that do not exist on the kernel (for example
`net.bridge.*` before `br_netfilter` is loaded) are reported as `SKIP`.

Exit status: `0` no failed check at or above `--fail-on` (default
`warning`), `1` failures, `2` usage or I/O error.

## Profiles

| Profile | Forwarding | rp_filter | Extra |
| --- | --- | --- | --- |
| `server` (default) | `ip_forward = 0`, IPv6 forwarding 0, no `send_redirects` | strict (1) | |
| `router` | `ip_forward = 1` | strict or loose (1, 2) | |
| `container-host` | `ip_forward = 1` | strict or loose (1, 2) | `bridge-nf-call-iptables/ip6tables = 1` |

`sysctl-audit --dump-baseline --profile server` prints the full baseline.

## Custom baselines

Add, override or drop checks with a TOML file (`--baseline`, repeatable;
`--no-builtin` to use only your files):

```toml
skip = ["kernel.sysrq"]            # drop built-in checks by key

[[check]]                          # same key: replaces the built-in check
key = "net.ipv4.tcp_syncookies"
op = "eq"                          # eq | in | ge | le
value = "1"
severity = "error"                 # error | warning | info
reason = "SYN flood protection is mandatory"

[[check]]                          # new key
key = "vm.mmap_min_addr"
op = "ge"
value = 65536
default = "65536"                  # kernel default, used in config mode
reason = "keep NULL-page mappings impossible"
```

`op = "in"` takes `values = ["1", "2"]`.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
