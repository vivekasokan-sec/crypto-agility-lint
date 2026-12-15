# What is a SARIF file?

## Beginner explanation

SARIF (Static Analysis Results Interchange Format) is a JSON shape for static-analysis results. Version 2.1.0 is the one GitHub code scanning and many other tools accept. This tool writes that version so a finding can sit next to other linters without a custom parser.

## A simple example

```bash
crypto-agility-lint scan lab/fixtures --format sarif -o docs/sample-output/lab.sarif
```

Expected: exit code 1, and a JSON object whose `$schema` is `https://json.schemastore.org/sarif-2.1.0.json`. Open [docs/sample-output/lab.sarif](../sample-output/lab.sarif). Each finding is a `result`. The rule id is `CAL00N`. High is SARIF level `error`, medium is `warning`, and low or note is `note`.

The score is not a SARIF result. It is under `runs[0].invocations[0].properties`, with the formula and the authorized-use sentence. Paths are relative. A path is URI-encoded with `/` left as a slash.

## Why it matters

A text report is for a person at a terminal. A SARIF file is for a reviewer who already has a SARIF viewer. The same scan wrote both. If the two disagree, the bug is in the renderer, and that is worth a report.
