# Roadmap

The version in this tree is 0.1.0. The next three versions are the work below. None of them is a promise about a date.

## 0.2.0

- Stop reporting an algorithm word that is only part of a filename (`rsa-private.pem`) or only part of an error string (`Unable to parse ECDSA public key`). Those two classes were 9 of the 32 hand-checked public findings on 2026-12-15. See [VALIDATION.md](VALIDATION.md).
- Accept a suppression in JSON. JSON has no comments, so a JSON file cannot carry `crypto-agility: ignore` today.

## 0.3.0

- Follow an algorithm that is built by concatenation or by a lookup the current matchers skip. `hashlib.new(name)` is not resolved today, and stays that way until this can be done without guessing.
- Print a count of findings per file next to the score. The score formula stays the capped penalty. It is still not divided by repository size.

## 0.4.0

- Let a policy file list the algorithm names a call site may use, so a literal that matches that list can stay at the call site.
- Cover schema and message shapes beyond the YAML mappings and the source structs the 0.1.0 rules already read.
