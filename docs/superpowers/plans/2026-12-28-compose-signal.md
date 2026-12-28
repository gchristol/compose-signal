# ComposeSignal implementation plan

> **For agentic workers:** use superpowers:executing-plans and test-driven-development, with checkboxes.

**Goal:** Make a single-file, offline Compose preflight that is useful even for sharing diagnostics with others.

**Architecture:** Parse only explicit file into bounded YAML scalar/list/map representation and source line index. Scanner consumes this representation; rule messages are fixed and anonymized. CLI renders summary with exit codes.

**Tech stack:** Python 3.11+, PyYAML 6.0.5, stdlib unittest, setuptools.

**Spec:** docs/spec.md

## Global constraints
- Explicit single regular file, 1 MiB; alias/depth/node limits; no arbitrary object construction or reference resolution.
- No subprocesses, Docker, socket, network, secret extraction or auto-fixing in product.
- Stable findings and privacy; incomplete returns 2, not a silent pass.
- Testing synthetic inputs only, install dependencies in project-local venv.

## Review focus
- Invalid/hostile YAML, duplicate keys, alias cycles/expansion, deeply nested tags.
- Port mapping syntax IPv4/IPv6/wildcards/range/protocol/ephemeral and uncertain interpolation.
- Windows and Unix bind syntax, Docker socket read-only, privileged values.
- Image-supplied healthcheck unknown versus explicitly disabled; missing dependencies and cycles.
- No raw secret-like values, service/path names, commands or YAML error snippets in text/JSON.

## Tasks
- [x] Task 1: Parser: write `tests/test_parser.py`; observe failures; implement `load_bytes`, `load_path`, `Document.line`; verify tests.
- [x] Task 2: Scanner: write `tests/test_scan.py`; observe failures; implement typed port/mount normalization, fixed rule catalog and `scan(document)`; verify tests.
- [x] Task 3: CLI: write `tests/test_cli.py`; observe failures; implement argument parsing, deterministic output and exit codes; verify full suite.
- [x] Task 4: Packaging: pinned dependencies + build and CI, README/rule catalog/examples/security/MIT, reproducible wheel verification and check staged files. Submit for parent review.
