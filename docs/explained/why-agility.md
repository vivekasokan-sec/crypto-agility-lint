# What cryptographic agility is

## Beginner explanation

Cryptographic agility means the algorithm is a choice you can change, not a value copied through the program. [RFC 7696](https://www.rfc-editor.org/info/rfc7696) (Housley, November 2015) is the short public guide for that idea: put the choice where one edit reaches every caller.

When the choice is copied, a later migration has to find every copy. A fixed 256-byte slot and a database column with no version have the same problem. The new algorithm's signature does not fit, and old rows cannot say which algorithm they used.

## A simple example

This call site has already chosen SHA-256:

```python
return hashlib.sha256(data).digest()
```

This one has not. The name comes from the caller, who can read it from one policy module:

```python
return hashlib.new(name).digest()
```

Both can be correct cryptography. Only the first one has to be edited by hand when the name changes. crypto-agility-lint reports the first one (CAL001) and stays quiet on the second.

## Why it matters

CVE-2016-2183, also called SWEET32, was a birthday attack on 64-bit block ciphers in TLS, including 3DES ([NVD](https://nvd.nist.gov/vuln/detail/cve-2016-2183)). On 24 August 2016 OpenSSL wrote that 3DES was still in the DEFAULT cipher list ([The SWEET32 issue, CVE-2016-2183](https://openssl-library.org/post/2016-08-25-sweet32/)). NIST SP 800-131A Rev. 2 disallows three-key TDEA for encryption after 2023-12-31, and NIST withdrew SP 800-67 Rev. 2, the 3DES specification, in June 2023 ([announcement](https://www.nist.gov/news-events/news/2023/06/nist-withdraw-special-publication-800-67-revision-2)). A suite list that still names 3DES, copied into each service, is the migration this tool is aimed at. NIST SP 800-52 Rev. 2 also says TDEA cipher suites are no longer allowed in TLS, and that dropping a long mandatory suite list makes a configuration easier to change.

The tool reports the copy. It does not break the cipher, and it does not tell you that a modern algorithm is the wrong modern algorithm.
