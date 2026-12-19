# Limits of Threshold Tuning in CyberShell Copilot

The bundled tests, the external corpus and the matched pairs answer three separate questions. A regression check asks whether a decision stayed the same. A matched comparison asks whether a change of intent produced a different warning.

[CyberShell 0.2.0 at the study revision](https://github.com/waltr0/smartTerminal/tree/6ae077fb0706766374adea3ca87639fdd04aab95) · [NL2Bash corpus revision](https://github.com/TellinaTool/nl2bash/tree/d6b9f5bdff45621d190134e31ab63b7bf7002190/data/bash)

## Reading the tables

| Evaluation | Unit | Observation |
| --- | --- | --- |
| Regression | 143 packaged cases | 132 of 135 decisions and all eight suggestion statuses matched expectations. |
| External | 10,624 distinct command strings | The default policy raised 182 alerts and the strict policy raised 304. |
| Paired | 217 removal requests and their listing counterparts | The default policy separated zero pairs by alert status. The strict policy separated 34. |

- **regression.csv** records whether each decision or suggestion matched its reference.
- **corpus.csv** counts warnings and blocks as alerts. The input count comes from grouping the 12,607 aligned NL2Bash rows by trimmed command text.
- **pairs.csv** retains one observation per comparison in Supplement S1 order. A distinct pair has one alert. Both members of the 183 remaining pairs scored zero. A threshold on a shared score cannot distinguish the two intents.

The cohort used both syntax and English descriptions. These pairs are an exploratory comparison of static decisions. The study measured neither harm nor user response. This extract excludes commands and identifying line numbers. It supports checking the reported counts without executing examples.

Source: Supplement S1, paired evaluation. NL2Bash is by Lin et al. (2018), [paper](https://aclanthology.org/L18-1491/). Upstream notices accompany the tables.

## Check the reported results

From this folder, use Python 3.10 or newer. The script reads the included CSV files with the standard library and requires no network access.

    python verify_counts.py

Expected output

    143 regression cases | 10,624 distinct strings | 34 of 217 pairs separated | 183 zero-score ties

The check verifies the table digests and recomputes the selected counts or means. It does not rerun the original experiment.
