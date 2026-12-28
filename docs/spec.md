# ComposeSignal 0.1 specification

A local, static, privacy-first diagnostic for a single explicitly selected Docker Compose YAML file. It does not call Docker, contact registries, run commands, read environment variables, inspect sibling files, resolve includes or change anything.

## Scope
- Python 3.11+; one runtime dependency: PyYAML 6.0.5 (MIT).
- Explicit input file only, ≤1 MiB, regular and not a symlink. Safe YAML node parser, ≤32 nesting levels, ≤32 aliases, ≤20,000 expanded nodes, reject duplicate keys, recursive aliases, custom tags, multiple documents. Recognize bounded merges.
- Deterministic text/JSON reports, fixed messages/rules and source line numbers. Service ordinals rather than raw names, no keys/paths/commands/environment values in outputs. No telemetry.
- Diagnostics: privileged/host namespace, Docker socket and risky host mounts, additional capabilities or disabled confinement, non-loopback published ports and sensitive container targets, overlapping host mappings and host-mode ports, mutable image tags, absent/disabled/malformed healthchecks, startup-only dependencies, required healthy dependency disabled/not defined, missing dependencies, cycles. If a checked field contains unresolved interpolation or includes/extends are present, report incomplete rather than assume.
- Exit 0 below configured threshold; 1 threshold reached; 2 invalid/incomplete analysis. Default threshold error; JSON schema_version 1. This is not a full Compose validator, registry scanner, runtime inventory or guarantee of security.
- No input data shipped; synthetic examples and tests only. New isolated project, no public deployment, no execution of user Compose files, no global installs.

## Definition of done
Unit tests covering rules, negative cases, parser bounds, privacy and CLI exit behavior; wheel build/install and deterministic output verification; English README, rules, examples, MIT, security disclosure and license dependency attribution. CI with read-only permissions and pinned official actions; publish only after internal quality gate.
