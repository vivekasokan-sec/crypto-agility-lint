# Agility score

## Beginner explanation

The score starts at 100. Each rule subtracts points for its findings, and each rule can subtract at most 30. The result is never below 0. A note (CAL900) subtracts nothing. A scan that reads no files is not scored. An empty tree is not a perfect score.

```text
score = max(0, 100 - sum over rules of min(30, severity_points * finding_count)); severity_points are high=15, medium=8, low=3, note=0
```

Points per finding: high 15, medium 8, low 3, note 0.

| Score | Label |
| --- | --- |
| 90–100 | few or no agility smells |
| 70–89 | localized smells |
| 40–69 | scattered crypto decisions |
| 0–39 | crypto choices are structural |

## A simple example

The lab has one CAL001 (8), one CAL002 (8), one CAL004 (3), two CAL005 (16), two CAL006 (30, the cap), one CAL007 (15), and three CAL009 (30, the cap). The sum is 110. The score is `max(0, 100 - 110) = 0`.

Two more CAL009 findings would not change the score. The cap is there so one noisy rule cannot, by itself, be the whole story. The text report still lists every finding.

## Why it matters

The score is a capped count of design smells. It is not divided by the number of files. A large repository with the same smells scores the same as a small one. That answers "how much migration work is sitting here". It is the wrong number if you wanted a density.

100 means none of these smells were found in the files that were scanned. It does not mean the cryptography is strong, current, or post-quantum ready. It does not mean there is no hardcoded key, no weak random generator, and no broken certificate check. Those are outside this tool.
