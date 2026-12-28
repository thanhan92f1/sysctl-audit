# Security policy

## Supported versions

Only the latest released version receives fixes.

## Reporting a vulnerability

Please do **not** open a public issue for security problems.
Report them privately through GitHub's
[private vulnerability reporting](https://github.com/thanhan92f1/sysctl-audit/security/advisories/new)
("Security" tab, "Report a vulnerability").

You can expect an initial answer within a week.

sysctl-audit only reads files. A check that reports a weak setting as
passing, a configuration ordering bug that hides the effective value, or a
crash on crafted configuration files is considered a security issue.
