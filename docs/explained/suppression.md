# Suppression

## Beginner explanation

A suppression is a comment that hides one finding. The comment has to name the rule and give a reason. A reason shorter than 12 characters, a missing reason, or an unknown rule id does not hide the finding. The tool adds CAL900 so the broken comment is visible. CAL900 is a note and is not scored.

JSON has no comments, so a JSON file cannot carry a suppression.

## A simple example

Same line:

```python
digest = hashlib.sha256(data).digest()  # crypto-agility: ignore CAL001 reason: name is fixed by the archive format
```

The next non-empty line:

```python
# crypto-agility: ignore-next-line CAL001 reason: name is fixed by the archive format
digest = hashlib.sha256(data).digest()
```

The whole file:

```python
# crypto-agility: ignore-file CAL001 reason: this module is the archive reader
```

Several rules:

```python
# crypto-agility: ignore CAL001,CAL002 reason: both come from the archive format
```

`ignore` applies to the line of the comment. `ignore-next-line` applies to the next non-empty line. `ignore-file` applies to every line.

## Why it matters

A suppression with no reason becomes a habit, and the findings disappear. The reason is how a reviewer sees why the exception was accepted. It is an honor system: the tool checks that a reason is present and long enough. It cannot check that the reason is true.

`usedforsecurity=False` on a Python hashlib call is separate. It suppresses CAL009 only, because that flag is the library's own way to say the call is not a security use.
