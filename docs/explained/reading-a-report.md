# How to read a report

## Beginner explanation

The text report has three parts. The header is the [score](agility-score.md) and how many files were read. The penalty list is the arithmetic. The finding lines are the places to edit.

A finding line is:

```text
path:line:column: RULE [severity] [CWE ids, if any] message
  the source line
```

`path` is relative to the directory you scanned. Column is where the match starts. Severity is high, medium, low, or note. CWE ids appear only when the catalog has one for that primitive. The message says what to change. The indented line is a snippet from your file, with control characters removed so a hostile line cannot draw a second finding.

## A simple example

From the lab scan:

```text
viveka-web/app.py:14:1: CAL002 [medium] [CWE-547, CWE-326] Key length 1024 is hard-coded and is below the SP 800-131A Rev. 2 floor for applying new protection (RSA moduli under 2048 bits). Replace it; do not only relocate the literal.
  RSA_BITS = 1024
```

Read it as: in `app.py` on line 14, rule CAL002, medium, two CWE ids. The length 1024 is both hard-coded (CWE-547) and under the floor (CWE-326). Moving the number into the policy file would clear the "hard-coded" part and would not clear the "too small" part. The message says to replace it.

The process exit code is separate from the score. The default is to exit 1 when any finding is medium or high. A lone CAL004 is low, so it does not fail the process. `--fail-on none` exits 0 when the scan itself worked. `--fail-on high` ignores medium findings for the exit code and still prints them.

## Why it matters

The score can be 0 while you still need the finding list. The lab deducts 110 points and stops at 0, and the 11 lines are the work. Start with high findings (CAL006, CAL007, CAL008, CAL009). Then decide which medium literals belong in the [policy module](policy-module.md) and which ones are test names you will [suppress](suppression.md) with a reason.

JSON has the same findings under `findings`, plus `score` and `policy_files`. SARIF is described in [What is a SARIF file?](sarif.md).
