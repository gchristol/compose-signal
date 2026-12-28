# 0.1.0 release verification

Local verification on Linux/CPython 3.14 completed 2026-12-28. The CI workflow also requests Python 3.11 and 3.14 on Ubuntu and Windows; those hosted results are not asserted until CI has run.

- Initial tests ran against stubs and failed as expected (36 tests).
- Parser 14/14 and initial scanner 17/17 passed after implementation.
- Independent read-only review identified lexical path normalization, same-service collision and healthcheck-shape gaps. Seven added regression tests failed before correction; 44/44 then passed.
- Final suite: 47 tests, including bounded service/report size, 200 deterministic malformed-field fixtures, process/socket/file-opening guard, malicious YAML tag/alias bounds, no raw values in text or JSON. Tests use synthetic data only.
- Wheel installed into an independent virtual environment: `pip check` passed, the installed package passed all 47 tests, and CLI smoke tests returned 1 (risky fixture), 0 (safer fixture), 2 (incomplete fixture).
- Two local builds with `SOURCE_DATE_EPOCH=1798416000` and pinned build/runtime dependencies produced identical wheel bytes.

`compose_signal-0.1.0-py3-none-any.whl` SHA-256:
```text
929416fba48867daac84cf281c743b16c034591a7ab74998eb0d58bebeab04c6
```

Build command: `SOURCE_DATE_EPOCH=1798416000 python -m pip wheel --no-cache-dir --no-build-isolation --no-deps --no-index --wheel-dir dist .`

Dependencies: [PyYAML 6.0.5](https://pypi.org/project/PyYAML/6.0.5/) ([upstream release notes](https://github.com/yaml/pyyaml/releases/tag/6.0.5)), and [setuptools 84.2.1](https://pypi.org/project/setuptools/84.2.1/) for building. The lock files list SHA-256 hashes from official PyPI wheel metadata. PyYAML is MIT licensed; not bundled in the wheel. These checks do not establish security certification, general compatibility or a comprehensive vulnerability audit.

## CI configuration regression
The [first public CI run](https://github.com/gchristol/compose-signal/actions/runs/52261965312) failed before starting jobs because the unquoted pip option `--only-binary=:all:` contained a colon followed by a space in a YAML plain scalar. A parser test reproduced the error; the install command was changed to a folded block scalar. The product source and wheel are unchanged. The additional workflow regression test checks parseability, event scope, read-only permissions, pinned action SHAs, matrix, and locked installation.

After this fix, all 48 tests passed against both the source and the unchanged installed wheel; a fresh build matched the original wheel byte-for-byte. Hosted runner success is pending.
