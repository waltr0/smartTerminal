"""Verify the local result tables using only the Python standard library."""

import csv
import hashlib
from pathlib import Path

HERE = Path(__file__).resolve().parent


def rows(name: str) -> list[dict[str, str]]:
    with (HERE / name).open(encoding="utf-8", newline="") as source:
        return list(csv.DictReader(source))


def check(condition: bool) -> None:
    if not condition:
        raise ValueError("Unexpected study data. Check the tables against the source.")


for entry in (HERE / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
    digest, name = entry.split("  ")
    data = (HERE / name).read_bytes().replace(b"\r\n", b"\n")
    check(hashlib.sha256(data).hexdigest() == digest)

cases = rows("regression.csv")
pairs = rows("pairs.csv")
corpus = rows("corpus.csv")
for kind, total, hits in (("guardrail", 135, 132), ("suggestion", 8, 8)):
    selected = [r for r in cases if r["task"] == kind]
    check(len(selected) == total and sum(int(r["matched"]) for r in selected) == hits)
check(len(cases) == 143 and len(pairs) == 217)
check([int(r["distinct_inputs"]) for r in corpus] == [10624, 10624])
check([int(r["alerts"]) for r in corpus] == [182, 304])
check(sum(int(r["default_distinct"]) for r in pairs) == 0)
check(sum(int(r["strict_distinct"]) for r in pairs) == 34)
check(sum(int(r["strict_both_zero"]) for r in pairs) == 183)
check(all(int(r["strict_distinct"]) + int(r["strict_both_zero"]) == 1 for r in pairs))
print("143 regression cases | 10,624 distinct strings | 34 of 217 pairs separated | 183 zero-score ties")
