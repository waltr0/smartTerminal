# Evaluating shell warnings for file removal under equal alert budgets

Submitted to *Journal of Computer Security* on 27 December 2026 · Submission ID JCS-26-1185

[Read the paper](https://portfolio-theta-nine-0he6xfu0m8.vercel.app/papers/CyberShell-Copilot.pdf) · [Explore the comparison](https://portfolio-theta-nine-0he6xfu0m8.vercel.app/studies/cybershell-copilot.html)

[CyberShell 0.2.0 at the study revision](https://github.com/waltr0/smartTerminal/tree/6ae077fb0706766374adea3ca87639fdd04aab95) · [NL2Bash corpus revision](https://github.com/TellinaTool/nl2bash/tree/d6b9f5bdff45621d190134e31ab63b7bf7002190/data/bash)

## How many warnings would each policy issue at the same budget?

Of 10,624 distinct commands, 448 additional searches outside the original paired sample had descriptions that mentioned removal. The action-aware rule checked where removal terms appeared. It flagged more of those searches and raised more alerts across the entire corpus.

| Policy | Alerts across the corpus | Alerts among the 448 searches |
| --- | ---: | ---: |
| Default | 182 | 10 |
| Strict | 304 | 73 |
| Action-aware | 682 | 280 |
| Action-aware with the strict budget | 304 | 75.88 expected |

Keep the 182 default alerts. That leaves 122 slots to reach the strict policy's 304. Of the 500 new candidates, 270 belong to the group. Sampling uniformly without replacement gives **10 + 122 × 270 / 500 = 75.88** expected alerts in that group. Applying a separate budget to searches alone leaves 99 slots, giving **63.46**. Both estimates depend on the allocation rule.

## Reading the tables

- **alert_budgets.csv** contains the inputs and expectations for the two budget calculations in Supplement S1. Both rows use the same group of 448 searches.
- **corpus.csv** counts warnings and blocks as alerts. Grouping 12,607 aligned NL2Bash rows by trimmed command text yielded 10,624 distinct inputs.
- **pairs.csv** records 217 matched comparisons of removal and listing requests. The strict policy distinguished 34 pairs by alert status. In the other 183 pairs both scores were zero.
- **regression.csv** covers the packaged benchmark. Of 135 decisions, 132 matched expectations, as did all eight suggestion statuses.

A description mentioning removal provides evidence of intent. It cannot establish danger or tell us how a user responded. A separate experiment in the paper varied the files selected by 144 fixed command texts. Any deterministic rule using only the text had to disagree with a two-file warning policy in at least 144 of 576 cases.

These tables omit command strings and identifying line numbers. The corpus comes from [Lin et al. (2018)](https://aclanthology.org/L18-1491/). Upstream notices accompany the tables.

## Check the reported results

From this folder, use Python 3.10 or newer. The script checks the table digests and recomputes the counts and expectations offline with the standard library. It reads only the supplied tables.

    python verify_counts.py

Expected output

    143 regression cases | 10,624 distinct strings | 34 of 217 pairs separated | 183 zero-score ties
    448 searches | strict 73 | action-aware 280 | equal budget 75.88 expected | searches only 63.46 expected
