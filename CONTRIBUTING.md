# Contributing

The checker is small on purpose. A change should stay that way.

## What a change has to include

- A rule or behavior change needs a bad sample and a near-miss in `samples/`, and a row in `samples/manifest.json`. The manifest is the oracle the tests and `crypto-agility-lint measure samples` both use.
- A CWE, NIST, OWASP, or ATT&CK id is added only after the current public page for that id has been read. Do not invent an id, and do not cite a draft that has not been published. If a finding does not match a published weakness, leave `cwe` empty.
- Do not copy rule bodies, patterns, or tests from another linter. If you name one, give its name and its licence. Do not reuse its matchers.
- Fixtures use obviously fake values (`b"01234567"`, `aabb`, `viveka.lab`, `192.0.2.10`). Do not commit a real key, token, or hostname.

## Checks

```bash
python -m pip install -e ".[dev]"
ruff check src tests
ruff format --check src tests
mypy
pytest
crypto-agility-lint measure samples
```

Python 3.11 is the floor. If you add a dependency, pin it in `pyproject.toml` and recompile the hash lock:

```bash
pip-compile --generate-hashes --allow-unsafe --resolver=backtracking \
  --output-file=requirements/dev.lock requirements/dev.in
```

`make verify` reruns the linters, the tests, the labelled measure, the lab scan, and the pinned public corpus.

## Style

Modules stay short and typed. The public command is `crypto-agility-lint`. The authorized-use sentence in `crypto_agility_lint.explain.AUTHORIZED_USE` is the one that appears in `--help`, the text report, and the README. Change it in that one place.

The author line is "Vivek Asokan".
