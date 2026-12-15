# How a scan works

## Beginner explanation

The tool walks the files you name. It does not run them, and it does not open a network connection. For each file it understands, it looks for a short list of shapes: an algorithm written as a literal, a key length, a curve, an object identifier, a cipher suite, a buffer sized for a classical signature, or a schema or message with no version field.

## A simple example

```bash
crypto-agility-lint scan lab/fixtures/viveka-web/app.py
```

Expected: exit code 1, and findings on the SHA-256 call, the 3DES suite, the 1024-bit length, and the 256-byte buffer. The header includes the [agility score](agility-score.md).

## What happens to each file

1. Directories whose names start with a dot, and `SKIP_DIRS` (`.git`, `node_modules`, `vendor`, `dist`, `build`, and the other names in `crypto_agility_lint.constants`), are not entered. Symlinks are not followed.
2. A file over 256 KiB is skipped. A NUL byte in the first 1 KiB is skipped.
3. Python is read with the standard `ast` module. A comment or a docstring that mentions AES is not a finding. Java, Go, JavaScript, and TypeScript are split into comments, strings, and code with a length-preserving lexer, then matched with patterns. YAML, JSON, and INI are parsed. YAML aliases are rejected.
4. If the file is a [policy module](policy-module.md), CAL001–CAL005 from that file are dropped. CAL006–CAL009 stay.
5. A valid [suppression](suppression.md) drops the finding it names. A broken suppression stays visible and adds CAL900.
6. The remaining findings are scored and written as text, JSON, or [SARIF](sarif.md). Messages are one line. ANSI sequences, bidi overrides, and other control bytes are removed. Paths drop `..` segments.

## Why it matters

The limits are the false negatives. An algorithm chosen through a variable, reflection, a protobuf compiler, or a macro is invisible here. Python that does not parse contributes no findings. An empty JSON file is skipped, which is what happened to one file in the public Python corpus ([VALIDATION.md](../../VALIDATION.md)).
