# Contributing

Issues and pull requests are welcome. Use synthetic Compose fixtures only; never upload private application files, credentials, hostnames, internal paths, logs or exported environment variables. If reporting a security concern, see SECURITY.md.

1. Create an isolated Python environment and install the locked wheels per README.
2. Write a failing unit test with a minimal synthetic input.
3. Make the smallest change that passes it.
4. Run `python -m unittest discover -s tests -v`.
5. Document new rule IDs, severity, known limitations and an authoritative reference.

Maintain the scope: no automatic file discovery, environment resolution, network calls, Docker interactions, arbitrary code execution, input values in reports, or automatic fixes. Rules should distinguish facts from heuristics and report uncertainty. Keep dependencies small and locked; use official sources. Ensure contributions are yours to license under MIT.
