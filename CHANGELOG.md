# Changelog

## 0.1.1 - 2026-12-30

- Updated mypy from 2.4.1 to 2.5.0, ruff from 0.17.7 to 0.17.8, and types-PyYAML from 6.0.12.20261206 to 6.0.12.20261226.
- Refreshed `requirements/dev.lock` to match these versions.
- Updated the YAML loader type annotation for compatibility with the new types-PyYAML stubs.
- Docs and licence notices. The homepage states the problem, the gap, the measured findings, and the credits. `NOTICE` and `THIRD_PARTY` record the CWE terms and PyYAML (MIT).

## 0.1.0 - 2026-12-15

First release.

- Rules CAL001 through CAL009, plus CAL900 for a suppression comment that did not apply.
- Scanners for Python (via the standard `ast` module), Java, Go, JavaScript, TypeScript, YAML, JSON, and INI.
- Text, JSON, and SARIF 2.1.0 reports, with relative paths only.
- An agility score with the formula printed in the text report.
- Inline suppression that requires a reason, and a policy-file exemption for the scatter rules CAL001–CAL005.
- A `measure` command for the labelled sample corpus.
- A pre-commit hook.
- A three-machine lab (`VIVEKA-WEB`, `VIVEKA-CA`, `VIVEKA-SQL`) and a measured scan of four pinned public libraries. The numbers are in [VALIDATION.md](VALIDATION.md).
- `make verify`, hash-locked installs, and a Dockerfile pinned by image digest.
- Report text with control characters, ANSI sequences, and bidi overrides removed, and `..` path segments dropped.
- Workflows pinned to full commit SHAs, with `contents: read` by default. CodeQL, OpenSSF Scorecard (`publish_results: false`), Dependabot, and a tag-only release workflow that writes a CycloneDX SBOM and a build-provenance attestation.
