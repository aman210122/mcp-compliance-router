"""Evaluation harness for the screening and routing logic.

Runs the detector over eval/dataset.jsonl, scores it against labels, and
writes eval/report.md with per-entity precision, recall, and F1, document
classification accuracy, routing-tier accuracy, and a failure analysis
listing every miss and false alarm.

Usage:  python eval/run_eval.py
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from compliance_router.core import classify, screen  # noqa: E402
from compliance_router.policy import Policy  # noqa: E402

ENTITY_TYPES = ["SSN", "MRN", "NAME", "DOB", "ADDRESS", "EMAIL", "PHONE"]
HIGH = {"SSN", "MRN"}


def expected_classification(labels: list[str]) -> str:
    if any(l in HIGH for l in labels):
        return "restricted"
    if labels:
        return "sensitive"
    return "clean"


def f1(p: float, r: float) -> float:
    return 0.0 if (p + r) == 0 else 2 * p * r / (p + r)


def main() -> None:
    policy = Policy()
    rows = [json.loads(line) for line in (ROOT / "eval" / "dataset.jsonl").read_text().splitlines() if line.strip()]

    tp = defaultdict(int)
    fp = defaultdict(int)
    fn = defaultdict(int)
    cls_correct = 0
    tier_correct = 0
    failures: list[str] = []

    for row in rows:
        found_types = {f.type for f in screen(row["text"])}
        gold_types = set(row["labels"])

        for t in ENTITY_TYPES:
            if t in found_types and t in gold_types:
                tp[t] += 1
            elif t in found_types:
                fp[t] += 1
                failures.append(f"- id {row['id']}: false alarm `{t}` in: \"{row['text']}\"")
            elif t in gold_types:
                fn[t] += 1
                failures.append(f"- id {row['id']}: missed `{t}` in: \"{row['text']}\"")

        gold_cls = expected_classification(row["labels"])
        pred_cls = classify(screen(row["text"]))
        if pred_cls == gold_cls:
            cls_correct += 1
        if policy.decide(pred_cls).tier == policy.decide(gold_cls).tier:
            tier_correct += 1

    lines = [
        "# Evaluation report: mcp-compliance-router",
        "",
        f"Dataset: {len(rows)} synthetic examples (eval/dataset.jsonl). All PHI is fabricated.",
        "",
        "## Per-entity detection",
        "",
        "| Entity | TP | FP | FN | Precision | Recall | F1 |",
        "|--------|----|----|----|-----------|--------|----|",
    ]
    macro_p, macro_r, seen = 0.0, 0.0, 0
    for t in ENTITY_TYPES:
        denom_p = tp[t] + fp[t]
        denom_r = tp[t] + fn[t]
        if denom_p == 0 and denom_r == 0:
            continue
        p = tp[t] / denom_p if denom_p else 0.0
        r = tp[t] / denom_r if denom_r else 0.0
        macro_p += p
        macro_r += r
        seen += 1
        lines.append(f"| {t} | {tp[t]} | {fp[t]} | {fn[t]} | {p:.2f} | {r:.2f} | {f1(p, r):.2f} |")
    if seen:
        lines.append(f"| **macro avg** | | | | **{macro_p/seen:.2f}** | **{macro_r/seen:.2f}** | **{f1(macro_p/seen, macro_r/seen):.2f}** |")

    lines += [
        "",
        "## Document-level outcomes",
        "",
        f"- Classification accuracy (clean / sensitive / restricted): **{cls_correct}/{len(rows)}** ({cls_correct/len(rows):.0%})",
        f"- Routing tier accuracy under the policy: **{tier_correct}/{len(rows)}** ({tier_correct/len(rows):.0%})",
        "",
        "## Failure analysis",
        "",
    ]
    lines += failures if failures else ["- No misses or false alarms on this dataset."]
    lines += [
        "",
        "## Notes",
        "",
        "- Detectors are intentionally simple regex heuristics; this report exists to make their limits measurable rather than assumed.",
        "- Known limitation by design: bare person names without an honorific or a patient-context cue are not detected. See README, Design notes.",
        "",
    ]

    out = ROOT / "eval" / "report.md"
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {out}")
    print(f"Classification accuracy: {cls_correct}/{len(rows)}   Routing accuracy: {tier_correct}/{len(rows)}")


if __name__ == "__main__":
    main()
