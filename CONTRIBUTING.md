# Contributing

Thanks for your interest in improving sysctl-audit!

## Ground rules

* Open an issue first for larger changes so the approach can be discussed.
* Baseline changes need a source (kernel documentation, CIS, KSPP or a
  distribution default) in the pull request description.
* Every behaviour change needs a test. Tests use fixture trees and must
  never read the real /proc/sys of the machine running them.

## Development

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
```

## Commit and PR style

* Write descriptive commit messages in the imperative mood.
* Update `CHANGELOG.md` under `[Unreleased]` for user-visible changes.
