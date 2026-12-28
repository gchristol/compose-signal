# ComposeSignal

**Know what a Compose file might do without running it or exposing its secrets.**

ComposeSignal is a small, privacy-first command-line diagnostic for a single explicitly selected Docker Compose YAML file. It highlights risky configuration and common startup problems with source-line evidence, actionable suggestions, and machine-readable results.

It does **not** start containers, talk to the Docker daemon, run commands, resolve environment files, read logs, fetch images, follow references, or modify the file. No API key, account, or telemetry.

## Quick start

Requirements: Python 3.11+ and a supported PyYAML wheel. Docker is not required.

From a checkout:

```sh
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell (instead):
# .venv\Scripts\Activate.ps1

python -m pip install --only-binary=:all: --require-hashes -r requirements.lock -r build-requirements.lock
python -m pip install --no-build-isolation --no-deps .
compose-signal examples/risky.yaml
```

Or install the wheel attached to a reviewed GitHub release in an isolated Python environment. This project is not published to PyPI by default.

The included examples are synthetic diagnostic fixtures, **not runnable deployments**.

```sh
compose-signal compose.yaml
compose-signal compose.yaml --format json --fail-on warning
compose-signal compose.yaml --fail-on none
compose-signal --explain CS104
```

### Example

```text
[ERROR] CS104 Sensitive port is not loopback-bound (service #1, line 6)
  A published port targets a commonly sensitive service without an explicit loopback binding. Effective reachability depends on host and network settings.
  Suggestion: Bind to loopback or a deliberately protected interface, or remove the published port if only internal services need it.
```

Findings use **service ordinals** (the order of the services mapping, starting at 1) and line numbers instead of printing raw service names, image references, paths, environment values or commands. This is designed to make diagnostic output easier to share. It does not guarantee that all metadata is anonymous: counts, positions and rule choices reveal limited configuration structure. Review any report before sharing.

## What it checks

| Area | Examples |
| --- | --- |
| Isolation | Privileged services, host network/PID/IPC, high-impact capabilities, relaxed confinement |
| Exposure | Non-loopback published ports, commonly sensitive **container targets** even when remapped, potential overlapping host ports, host network + ports |
| Host data | Docker engine socket mounts (including read-only), broad/sensitive bind paths, bind-backed named volumes |
| Reproducibility | Missing image tag or latest tag (a tag still is not an immutable digest) |
| Readiness | Missing/disabled explicit healthcheck, suspicious command form, dependency conditions, missing dependencies, cycles |
| Coverage | Unresolved interpolation in checked fields, unsupported forms, external includes/extends and analysis limits |

Read [the rule catalog](docs/rules.md) for severities, limitations and primary references.

## Exit codes and JSON

| Code | Meaning |
| --- | --- |
| 0 | No findings at or above the selected threshold, for the supported checks on this one file |
| 1 | At least one finding meets the threshold |
| 2 | Invalid input or incomplete static coverage, even with `--fail-on none` |

Default threshold: error. Use warning or info for stricter CI. The stable JSON v1 object contains `schema_version`, `scope`, `complete`, `service_count`, `summary` and ordered `findings`. A finding includes stable rule ID, severity, anonymized service ordinal, line, fixed diagnostic/suggestion, reference and optional related service/line.

A complete report only means the supported checks could evaluate their relevant fields. It does not mean this file is valid in every Compose version, or that deploying it is safe.

## Explicit trust boundary

Only the file path you specify is opened: regular, UTF-8, up to 1 MiB, non-symlink final component. YAML parsing uses PyYAML's safe parser/composer and a bounded plain-data decoder; it never invokes YAML constructors. Duplicate keys, recursive aliases, excessive nesting/aliases/nodes, unsupported tags, ambiguous unquoted YAML sexagesimal integers and multiple documents fail safely. Bounded YAML merges are supported; references to inherited values may point to the merge line.

No automatic `.env`, `env_file`, secrets, configs, Dockerfile, sibling override, remote include, cross-file extends or host-state resolution. Inherited mounts and shared service/container namespaces are marked incomplete. Unresolved interpolation in checked fields is unknown even if a default appears in the expression. The tool never reads those referenced files or the process environment to resolve values. It does not inspect environment declarations for credential detection; it avoids displaying source values, not all possible discovery of secrets.

## Limitations

- Static heuristics, not a full Docker Compose schema validator, vulnerability scanner, firewall check, registry scan, runtime healthcheck or deployment guarantee.
- Single explicit document. Overrides, profiles and actual host bindings can change deployment behavior. Potential collisions within or between services may be intentional; IPv6 wildcard overlap depends on platform networking and daemon/network defaults can affect implicit bindings. Dynamic published ports are not treated as definite collisions.
- Port sensitivity is based on known numbers, not service detection. Non-loopback binding alone does not prove Internet exposure.
- Absence of a Compose healthcheck is informational because an image can define one. Healthcheck content is not executed.
- Mount path checks are lexical; no filesystem resolution, link traversal or remote host inspection.
- Image tag checks do not prove immutability or safety. This project does not auto-fix anything.
- Report size is bounded. A coverage gap or report limit cannot silently pass.

## Why another Compose tool?

[Dockge](https://github.com/louislam/dockge) and [LazyDocker](https://github.com/jesseduffield/lazydocker) are useful management interfaces. [compose-lint](https://github.com/tmatens/compose-lint) is a broader security linter which deliberately resolves multiple files and environment inputs. ComposeSignal's narrower approach is intentional: one explicit file, no daemon, no automatic reference resolution, raw values omitted, security **and readiness** heuristics, and honest incomplete coverage. It complements rather than replaces those tools.

## Development

```sh
python -m unittest discover -s tests -v
python -m pip wheel --no-build-isolation --no-deps --no-index --wheel-dir dist .
```

Runtime and build wheel hashes in the lock files come from the pinned releases' official PyPI metadata. CI uses public GitHub-hosted runners with read-only repository permissions. See [CONTRIBUTING](CONTRIBUTING.md), [SECURITY](SECURITY.md), and the [changelog](CHANGELOG.md).

## License

[MIT](LICENSE). Created with AI-assisted development and tested against synthetic examples. PyYAML is MIT licensed; its distribution remains a separately installed dependency, not vendored code.
