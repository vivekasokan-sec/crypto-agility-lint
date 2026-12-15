# Validation

Date of the runs below: 2026-12-15.

The checker was `crypto-agility-lint` 0.1.0, imported from this tree, on Python 3.12.3. `make verify` repeats the labelled measure, the lab scan, and the public clones.

A finding in this file is an agility smell under the rules in [docs/explained/rules.md](docs/explained/rules.md). It is not a statement that a project is vulnerable.

## Test lab

Vivek A built a 3-machine lab: VIVEKA-WEB (web and TLS), VIVEKA-CA (a policy module and an encoder outside it), and VIVEKA-SQL (a schema with a version column and one without). No other machines were started. The names VIVEKA-DC, VIVEKA-FTS, VIVEKA-CL1, and VIVEKA-CL2 are reserved by the naming scheme and were not built.

```mermaid
flowchart TB
  host["viveka-lab\nDocker Engine 29.1.3\nCompose 2.40.3"]
  host --> web["VIVEKA-WEB\nviveka-web\nweb and TLS"]
  host --> ca["VIVEKA-CA\nviveka-ca\npolicy and encoder"]
  host --> sql["VIVEKA-SQL\nviveka-sql\nschema"]
```

| Machine | Container | Role | Image and OS | Planted |
| --- | --- | --- | --- | --- |
| VIVEKA-WEB | viveka-web | Web and TLS. `web.viveka.lab`, `192.0.2.10`, account `svc-viveka-backup`. | `python:3.12-slim@sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217`. Debian GNU/Linux 13 (trixie), `VERSION_ID=13`, `DEBIAN_VERSION_FULL=13.8`. Python 3.12.16. | `app.py`: `hashlib.sha256`, `TLS_RSA_WITH_3DES_EDE_CBC_SHA`, `RSA_BITS = 1024`, `bytearray(256)`. `listeners.yaml`: `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`. `dynamic.py`: `hashlib.new(name)`, planted as a miss. |
| VIVEKA-CA | viveka-ca | Policy module plus an encoder. `ca.viveka.lab`, `192.0.2.11`, account `viveka.admin`. | Same image, Debian 13, Python 3.12.16. | `crypto_policy.py` marked `crypto-agility: policy`. `issued.py`: OID `1.3.101.112` and `hashlib.md5`. |
| VIVEKA-SQL | viveka-sql | Schema. `sql.viveka.lab`, `192.0.2.12`, account `svc-viveka-backup`. | Same image, Debian 13, Python 3.12.16. | `schema.yaml`: `algorithm` and `signature: binary(256)`, no version. `versioned.yaml`: `format_version` beside `algorithm` and `signature: bytea`. |

Addresses are RFC 5737 TEST-NET-1. Nothing was published.

### Commands that were run

```bash
sudo docker compose -f lab/compose.yml up -d
sudo docker exec viveka-web hostname
sudo docker exec viveka-web python3 --version
sudo docker exec viveka-web cat /etc/os-release
```

The same three commands were run in `viveka-ca` and `viveka-sql`. Observed hostnames: `VIVEKA-WEB`, `VIVEKA-CA`, `VIVEKA-SQL`. Observed Python: `Python 3.12.16`. Observed OS line: `PRETTY_NAME="Debian GNU/Linux 13 (trixie)"`.

The planted files are bind-mounted read-only at `/opt/viveka.lab`. Reading them inside the containers returned:

```text
SUITE = "TLS_RSA_WITH_3DES_EDE_CBC_SHA"
OID = "1.3.101.112"
  signature: binary(256)
```

The scan was of those same files from `lab/fixtures` (the host side of the mount):

```bash
crypto-agility-lint scan lab/fixtures
```

### Lab result

| | |
| --- | --- |
| Files scanned | 7 |
| Files skipped | 0 |
| Findings | 11 |
| Score | 0 (crypto choices are structural) |
| Policy file | `viveka-ca/crypto_policy.py` |

| File | Rule | Why it fired |
| --- | --- | --- |
| viveka-ca/issued.py:5 | CAL004 | OID `1.3.101.112` outside the policy file |
| viveka-ca/issued.py:9 | CAL009 | `hashlib.md5` |
| viveka-sql/schema.yaml:6 | CAL007 | algorithm column, no version field |
| viveka-sql/schema.yaml:7 | CAL006 | `signature binary(256)` |
| viveka-web/app.py:10 | CAL001 | `hashlib.sha256` |
| viveka-web/app.py:13 | CAL005 | suite literal |
| viveka-web/app.py:13 | CAL009 | `3DES` inside that suite |
| viveka-web/app.py:13 | CAL009 | TLS `_SHA` suffix is SHA-1 |
| viveka-web/app.py:14 | CAL002 | `RSA_BITS = 1024`, also CWE-326 |
| viveka-web/app.py:15 | CAL006 | `bytearray(256)` |
| viveka-web/listeners.yaml:5 | CAL005 | suite literal, including a modern suite |

Score arithmetic: CAL001 8 + CAL002 8 + CAL004 3 + CAL005 16 + CAL006 30 (capped) + CAL007 15 + CAL009 30 (capped) = 110, so `max(0, 100 - 110) = 0`.

Quiet on purpose:

- `viveka-ca/crypto_policy.py` names Ed25519, sha256, P-256, a suite, and an OID, and it is a policy file, so CAL001–CAL005 do not fire. It has no deprecated primitive and no fixed buffer.
- `viveka-sql/versioned.yaml` has `format_version` in the same `columns` map.
- `viveka-web/dynamic.py` calls `hashlib.new(name)`. The algorithm is a parameter. That miss is intended.

`docs/expected/lab.json` is the oracle. `python3 scripts/check_lab.py` fails if a live scan differs.

## Labelled corpus

Command:

```bash
crypto-agility-lint measure samples
```

| | |
| --- | --- |
| Files in the manifest | 63 |
| Expected rule hits | 46 |
| True positives | 46 |
| False negatives | 0 |
| Unexpected rule hits | 0 |
| Good files | 24 |
| Good files with a finding | 0 |

Detection rate: 100% (46/46 expected rule hits).
Precision: 100% (46/46 reported rule hits were expected).
Good-file false-positive rate: 0% (0/24 files with an empty expectation produced a finding).

A hit is a file plus a rule id. This corpus was written for these rules. A perfect score here is not a field false-positive rate.

## Public corpus

Four MIT libraries, one language each, cloned at verify time and not committed. Pinned tags:

| Language | Repository | Tag | Commit | Licence |
| --- | --- | --- | --- | --- |
| Python | https://github.com/jpadilla/pyjwt | 2.10.1 | `3ebbb22f30f2b1b41727b269a08b427e9a85d6bb` | MIT |
| Go | https://github.com/golang-jwt/jwt | v5.2.3 | `d83e545cee83663ad15137c8615900a60447baad` | MIT |
| Java | https://github.com/auth0/java-jwt | 4.5.2 | `695fd2bea64b8466b872a9d0c2e7019fee7ac86f` | MIT |
| JavaScript | https://github.com/auth0/node-jsonwebtoken | v9.0.3 | `ed59e76ea37a80f54b833668c02a5271984dcba3` | MIT |

Command, per tree, after `git clone --depth 1 --branch <tag>` and a check that `HEAD` is the commit above:

```bash
crypto-agility-lint scan <clone>
```

`make verify` does the clone and the comparison with `docs/expected/public.json`.

| Language | Files scanned | Skipped | Findings | Score | Rules |
| --- | --- | --- | --- | --- | --- |
| Python | 47 | 1 | 188 | 40 | CAL001 139, CAL003 49 |
| Go | 48 | 0 | 93 | 62 | CAL001 92, CAL002 1 |
| Java | 78 | 0 | 157 | 70 | CAL001 157 |
| JavaScript | 50 | 0 | 157 | 10 | CAL001 138, CAL003 13, CAL002 6 |
| Total | 223 | 1 | 595 | | |

The Python skip is `tests/keys/jwk_empty.json`, an empty file that does not parse. Most findings are algorithm literals in library code and in tests. That is what CAL001 reports. It is not a claim that those tests are insecure.

### Hand check

`random.Random(20261215)` shuffled each language's findings and kept 8. The 32 lines are in `docs/expected/hand-check.json`. Each line was read with two lines of context. A true positive is a real algorithm, curve, import, or key-size selection under the rule, including a test that hard-codes the name. A false positive is a word that is not that selection.

| | True selections | False positives |
| --- | --- | --- |
| Python | 8 | 0 |
| Go | 2 | 6 |
| Java | 8 | 0 |
| JavaScript | 5 | 3 |
| Total | 23 | 9 |

Precision of this sample: **23/32**.

The 9 false positives were:

- Six Go strings whose only algorithm word is in an error or a test message (could not parse an ECDSA key, an RSA sign expects a private key, and the same shape for ECDSA, RSA-PSS, Ed25519, and a key-generation failure).
- Two JavaScript filenames, `rsa-private.pem` and `dsa-private.pem`. A hyphen is a token boundary so that `AES-256-GCM` stays one token, and that same boundary splits a filename.
- One JavaScript test title that mentions RSA in a sentence.

`testkey_rsa` and `jwk_rsa_pub` were findings before `_` was treated as an identifier character. They are not in this sample, and they are not findings after that change. `3DES` inside `TLS_RSA_WITH_3DES_EDE_CBC_SHA` is still CAL009, because suite names are scanned again with `_` as a separator. The lab line is the check for that.

Recall on these four trees was not measured. There is no label set of every algorithm selection in them. The known misses still apply: a parameter such as `hashlib.new(name)`, reflection, macros, and OIDs that are not on the built-in list. The lab file `dynamic.py` is the miss that was planted and stayed quiet.
