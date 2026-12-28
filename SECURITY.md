# Security policy

ComposeSignal performs static diagnostics, not certification. It opens only an explicitly selected regular YAML file and does not run Docker or referenced programs. Do not deploy untrusted Compose files based solely on this report.

If you suspect a vulnerability, use GitHub's private vulnerability reporting feature for this repository if available; otherwise open a minimal issue requesting a private communication channel without details of the vulnerability. Do not include credentials, real Compose files, IP addresses, private logs or exploitable secrets in an issue. Provide synthetic reproduction steps and package version where possible.

Output omits raw input values, but rule IDs, counts and line numbers reveal limited structure. Review output before sharing. No report is guaranteed to be fully anonymous.

Currently supported release line: 0.1.x. This is a best-effort community project, not a support SLA.
