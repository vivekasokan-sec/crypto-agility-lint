# FAQ

## Is a finding a vulnerability?

No. A finding is a design smell that makes a later algorithm change expensive. CAL009 is the exception in tone: DES, 3DES, RC4, and the other names on that rule are primitives you should replace, and that rule is the one that cites CWE-327 or CWE-328 and OWASP Top 10 2021 A02. The public-corpus counts in [VALIDATION.md](../VALIDATION.md) are smell counts. They are not a claim that those projects are vulnerable.

## Why does AES-256-GCM fail?

Because it is written at the call site. CAL001 is about the copy, not about AES being broken. Put the name in the [policy module](explained/policy-module.md) and pass it in. A modern cipher suite written as a literal is CAL005 for the same reason.

## Why is RSA-2048 a finding, while RSA-1024 is a different finding?

RSA-2048 hard-coded at a call site is CAL002 with CWE-547 only. It meets the SP 800-131A Rev. 2 floor for new protection and it is still a scattered constant. RSA-1024 is CAL002 with CWE-547 and CWE-326. The message says to replace it, not only to move it. The floor in these messages is NIST SP 800-131A Rev. 2. See [Rules](explained/rules.md).

## Does a score of 100 mean we are post-quantum ready?

No. 100 means no smells were found in the files that were scanned. The [score](explained/agility-score.md) is a capped penalty. It is not a risk metric, and it is not divided by repository size.

## The policy file still has findings. Did the marker fail?

CAL001–CAL005 are the rules a policy file silences. CAL006–CAL009 still fire. MD5 in the policy module is CAL009 on purpose. A JSON policy file has to be named `crypto_policy.json` or `crypto-policy.json`, because JSON has no comments. See [Policy module](explained/policy-module.md).

## Can I suppress a finding in JSON?

No. JSON has no comments. Rename is not a suppression. The workaround is a YAML or source file, or exclude the path in `.crypto-agility.yml` if the whole file is out of scope. A suppression needs a reason of at least 12 characters. See [Suppression](explained/suppression.md).

## Does the tool upload my code?

No. It reads local files and writes a report to stdout or to the path you gave with `-o`. It does not contact a network service. `make verify` does clone four public repositories, which is a separate download of those projects, not an upload of yours.

## Related open-source tools

Bandit (Apache-2.0), Semgrep (LGPL-2.1 engine) and CodeQL look for broken primitives and other weaknesses. This project is not affiliated with them.

## A test assertion named RS256. Is that a real hit?

Under CAL001, yes. The name is a literal outside the policy module. A migration that renames the algorithm edits that test too. The hand check counted those as true positives. An error string that only mentions ECDSA, and a filename such as `rsa-private.pem`, were counted as false positives. Both are written up in [VALIDATION.md](../VALIDATION.md).

## Why was `hashlib.new(name)` quiet?

The algorithm is a parameter. The tool cannot see what `name` will be. That is a known miss. The lab file `lab/fixtures/viveka-web/dynamic.py` is the planted example.

## What are VIVEKA-DC and the other host names?

They are names in the lab scheme (domain controller, file transfer, two clients). This run built three machines: VIVEKA-WEB, VIVEKA-CA, and VIVEKA-SQL. The others were not started. See [Rebuild the lab](lab-setup.md).
