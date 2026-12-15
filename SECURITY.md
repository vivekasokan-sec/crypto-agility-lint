# Security

crypto-agility-lint is a local static checker. It reads the files you pass it, writes a report, and does not contact a network service. It does not execute the code it reads.

## Reporting

Send a report of a vulnerability in this tool to the repository owner, Vivek Asokan, through the private security channel on the host that holds the repository. Do not open a public issue for an unfixed bug in the parser or the report path.

## In scope

- A parser bug that crashes the process, or that uses unbounded memory, on a file under the documented size cap, when the tool is pointed at a tree you are authorized to scan.
- Path handling that reads a file outside the path you passed.
- Report output that extracts a secret the scanner was not asked to look for, beyond the short source snippet it already quotes from a file you pointed it at.

## Out of scope

- A finding in code you asked the tool to scan. That is the output.
- A missing finding. Selection through a variable, reflection, a protobuf compiler, or a macro is outside what the checker can see.
- A high agility score. The score is a capped count of design smells. It is not a statement that the cryptography is strong, current, or post-quantum ready.

## Practice

Run the tool only on source and configuration you own or are authorized to assess. A report quotes lines from those files. Treat the report as sensitive when the tree is sensitive.

## What the tool does with a hostile line

A finding message and snippet are forced onto one line. ANSI CSI and OSC sequences, bidi overrides (U+202A–U+202E and U+2066–U+2069), and other C0 controls are removed before the text, JSON, and SARIF reports are written. A path drops empty, `.`, and `..` segments. Files larger than 256 KiB are skipped. Symlinks are not followed. YAML aliases are rejected instead of expanded. Those limits are local. A huge file under the cap can still cost CPU on the machine that runs the scan.
