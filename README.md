# crypto-agility-lint

[![CI](https://github.com/vivekasokan-sec/crypto-agility-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/vivekasokan-sec/crypto-agility-lint/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Lint design choices that make a later cryptographic migration expensive.

Authorized use: run this tool only on source code and configuration you own or are explicitly authorized to assess. It reads files on the local machine and does not contact network services.

## The problem

In 2016, Karthik Bhargavan and Gaëtan Leurent showed that a birthday attack on 64-bit block ciphers can recover an HTTPS cookie when 3DES is still offered. That issue is [CVE-2016-2183](https://nvd.nist.gov/vuln/detail/cve-2016-2183) (SWEET32), with the researchers' write-up at [sweet32.info](https://www.sweet32.info/). On 24 August 2016 OpenSSL wrote that 3DES was still in the DEFAULT cipher list for the 1.0.x releases ([The SWEET32 issue, CVE-2016-2183](https://openssl-library.org/post/2016-08-25-sweet32/)). [Cryptographic agility](docs/explained/why-agility.md) means the algorithm can be changed in one place ([RFC 7696](https://www.rfc-editor.org/info/rfc7696)). A copied suite name, a 256-byte signature slot, or a table with no version field turns that change into a hunt through the code.

## Why it matters now

NIST SP 800-131A Rev. 2 disallows three-key TDEA for encryption after 31 December 2023, and in June 2023 NIST withdrew SP 800-67 Rev. 2, the 3DES specification ([announcement](https://www.nist.gov/news-events/news/2023/06/nist-withdraw-special-publication-800-67-revision-2)). In October 2026 NIST finalised [IR 8547, Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final) (final document dated 27 October 2026). That report describes the move from quantum-vulnerable algorithms to post-quantum signatures and key establishment, and it supports Executive Order 14412 and OMB Memorandum M-26-15, which direct federal agencies to prioritize migration of their most sensitive systems. Teams that still have the algorithm name, the key size, or the buffer width copied through the source will edit many places for that migration.

## The gap

Checks for a broken primitive, and inventories that list which algorithms appear, leave this question open: when a still-acceptable algorithm has to change, how many places must be edited by hand?

## Where this fits

crypto-agility-lint complements those checks. It asks a different question. It reports algorithm names, key sizes, curves, object identifiers, and cipher suites written outside one [policy module](docs/explained/policy-module.md), buffers sized for a classical signature, and schemas or messages with no version field. Each place is a rule from [CAL001 to CAL009](docs/explained/rules.md), written as text, JSON, or a [SARIF file](docs/explained/sarif.md), with an [agility score](docs/explained/agility-score.md). A finding is a design smell. A score of 100 means no such smells were found in the files that were scanned. [How a scan works](docs/explained/how-it-works.md).

## Findings

Numbers below are the runs in [VALIDATION.md](VALIDATION.md), dated 15 December 2026. Reproduce the labelled corpus with `crypto-agility-lint measure samples`.

Labelled corpus (63 files written for these rules; a hit is a file plus a rule id):

Detection rate: 100% (46/46 expected rule hits).
Precision: 100% (46/46 reported rule hits were expected).
Good-file false-positive rate: 0% (0/24 files with an empty expectation produced a finding).

Vivek A built a 3-machine lab: VIVEKA-WEB, VIVEKA-CA, and VIVEKA-SQL (`viveka.lab`, TEST-NET addresses `192.0.2.10`–`192.0.2.12`). The scan of those 7 files scored 0/100 with 11 findings. The policy file and the versioned schema stayed quiet. `hashlib.new(name)` on VIVEKA-WEB stayed quiet on purpose. Rebuild steps are in [docs/lab-setup.md](docs/lab-setup.md).

Four pinned public libraries, one each in Python, Go, Java, and JavaScript, cloned at verify time and not committed: 223 files scanned, 595 findings. A hand check of 32 findings (8 per language, seed 20261215) was **23/32** true selections. The other 9 were an algorithm word in an error string, a filename, or a test title.

![Lab scan on viveka-lab](docs/demo/scan.gif)

One line from that scan ([full text](docs/sample-output/lab.txt)):

```text
viveka-web/app.py:13:9: CAL009 [high] [CWE-327] 3DES is a deprecated or disallowed primitive inside cipher suite TLS_RSA_WITH_3DES_EDE_CBC_SHA. Replace the suite; do not only move it into policy.
  SUITE = "TLS_RSA_WITH_3DES_EDE_CBC_SHA"
```

## Quick start

Python 3.11 or newer. The lab prompt is `viveka@viveka-lab:~$`.

1. Install from a clone of this repository:

```bash
python3 -m pip install -e .
crypto-agility-lint --version
```

Expected output:

```text
crypto-agility-lint 0.1.0
```

For tests and `make verify`, use `python3 -m pip install -e ".[dev]"`. The hash lock is [requirements/dev.lock](requirements/dev.lock).

2. Scan the planted lab files:

```bash
crypto-agility-lint scan lab/fixtures
```

Expected: exit code 1 (a medium or high finding; the tool did not crash), score 0/100, 7 files, 11 findings, and the policy file `viveka-ca/crypto_policy.py`. Exit 2 means the arguments or the config were wrong. Exit 0 means nothing at or above the default threshold, medium. The header contains:

```text
Agility score: 0/100 (crypto choices are structural).
Formula: score = max(0, 100 - sum over rules of min(30, severity_points * finding_count)); severity_points are high=15, medium=8, low=3, note=0
Scanned 7 file(s), skipped 0, 11 finding(s).
```

3. Write JSON or SARIF if you want those files:

```bash
crypto-agility-lint scan lab/fixtures --format sarif -o docs/sample-output/lab.sarif
```

4. Score the labelled corpus. `scan samples` scores the fixtures, which are full of smells, so that score is 0. `measure` scores the checker:

```bash
crypto-agility-lint measure samples
```

Expected output:

```text
crypto-agility-lint measure
files: 63
expected rule hits: 46
true positives: 46
false negatives: 0
unexpected rule hits: 0
Detection rate: 100% (46/46 expected rule hits).
Precision: 100% (46/46 reported rule hits were expected).
good files: 24
good files with findings: 0
Good-file false-positive rate: 0% (0/24 files with an empty expectation produced a finding).
```

A [suppression](docs/explained/suppression.md) hides one finding only when the comment names the rule and gives a reason of at least 12 characters. Questions that come up again are in [docs/faq.md](docs/faq.md). When a command fails, start with [docs/troubleshooting.md](docs/troubleshooting.md).

## Problem background

- CVE-2016-2183 (SWEET32), Bhargavan and Leurent. https://nvd.nist.gov/vuln/detail/cve-2016-2183 and https://www.sweet32.info/
- OpenSSL, "The SWEET32 issue, CVE-2016-2183", 24 Aug 2016. https://openssl-library.org/post/2016-08-25-sweet32/
- NIST SP 800-131A Rev. 2, Transitioning the Use of Cryptographic Algorithms and Key Lengths. https://csrc.nist.gov/pubs/sp/800/131/a/r2/final
- RFC 7696, Guidelines for Cryptographic Algorithm Agility. https://www.rfc-editor.org/info/rfc7696
- NIST IR 8547, Transition to Post-Quantum Cryptography Standards. https://csrc.nist.gov/pubs/ir/8547/final

## Our approach

Looks for places where a still-acceptable algorithm, key size or curve is hard-coded or copied so widely that a later migration could not change it in one edit, and reports each place by rule (CAL001 to CAL009), as text or SARIF. It asks a different question from rule sets that look for broken primitives.

## Third-party components and data

- PyYAML, MIT (runtime dependency). See [THIRD_PARTY](THIRD_PARTY).
- MITRE CWE ids and names, used under the CWE Terms of Use. See [NOTICE](NOTICE).

## Related open-source tools

Bandit (Apache-2.0), Semgrep (LGPL-2.1 engine) and CodeQL look for broken primitives and other weaknesses. This project is not affiliated with them.

Product and project names are trademarks of their owners. This project is not affiliated with or endorsed by them.

## Known limits

The labelled corpus was written for these rules. On that corpus, measured by `crypto-agility-lint measure samples`:

Detection rate: 100% (46/46 expected rule hits).
Precision: 100% (46/46 reported rule hits were expected).
Good-file false-positive rate: 0% (0/24 files with an empty expectation produced a finding).

Those three lines are not a field false-positive rate. On 15 December 2026 a hand check of 32 findings in four pinned public libraries (8 per language, seed 20261215) found **23/32** true selections. The other 9 were an algorithm word inside an error string, a filename, or a test title. Details and the commands are in [VALIDATION.md](VALIDATION.md).

The score formula is:

```text
score = max(0, 100 - sum over rules of min(30, severity_points * finding_count)); severity_points are high=15, medium=8, low=3, note=0
```

A prose string that contains `RSA` is still reported. A name such as `testkey_rsa` is not, because `_` is treated as part of the identifier. `hashlib.new(name)` is a known miss. The full list is in [docs/explained/rules.md](docs/explained/rules.md). Questions that come up more than once are in [docs/faq.md](docs/faq.md). When a command fails, start with [docs/troubleshooting.md](docs/troubleshooting.md).

Built with AI assistance; designed, reviewed and validated by Vivek Asokan, security researcher and red teamer.

[CHANGELOG](CHANGELOG.md) · [CITATION.cff](CITATION.cff) · [CONTRIBUTING](CONTRIBUTING.md) · [ROADMAP](ROADMAP.md) · [SECURITY](SECURITY.md)
