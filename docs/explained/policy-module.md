# Policy module

## Beginner explanation

A policy module is the one file where algorithm names, key lengths, curves, object identifiers, and cipher suites are allowed to be written down. Everywhere else, those literals are CAL001–CAL005.

A file is a policy module when its name matches `crypto_policy.*` or `crypto-policy.*`, or when it contains the comment:

```text
crypto-agility: policy
```

The globs are in `crypto-agility.example.yml`. JSON has no comments, so a JSON policy file has to use the filename.

## A simple example

`lab/fixtures/viveka-ca/crypto_policy.py` starts with `crypto-agility: policy` and names Ed25519, sha256, P-256, a TLS suite, and an OID. A scan reports none of those. The same OID in `issued.py`, next door, is CAL004. MD5 in that same encoder is still CAL009. A policy file is not a place to hide a broken primitive.

## Why it matters

One file is the unit of agility. A migration edits the policy, and the call sites already take the name from there (`hashlib.new(name)`, or an import of the policy symbol). Copying AES-256-GCM into every call site is a finding even though AES-256-GCM is a current choice. The finding is the copy, not the algorithm.

CAL006 (fixed buffer), CAL007 (schema), CAL008 (message), and CAL009 (deprecated primitive) still fire inside the policy file. Centralizing MD5 does not retire MD5.
