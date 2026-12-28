"""Compare pinned public-project scans with manually reviewed findings."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

BASE = Path(__file__).parent / "fixtures" / "reference_benchmarks"
ALLOWLIST = BASE / "reviewed_findings.json"


def _key(finding: dict, root_prefix: str) -> tuple[str, str, int]:
    path = str(finding.get("file", ""))
    if path.startswith(root_prefix):
        path = path[len(root_prefix):]
    return str(finding.get("rule", "UNKNOWN")), path, int(finding.get("line") or 0)


def evaluate_project(project: str, spec: dict, reports_dir: Path) -> dict:
    report_path = reports_dir / spec["report"]
    report = json.loads(report_path.read_text(encoding="utf-8"))
    observed = {_key(item, spec["root_prefix"]) for item in report.get("findings", [])}
    reviewed = {
        (item["rule"], item["path"], int(item["line"])): item["classification"]
        for item in spec["findings"]
    }
    expected = set(reviewed)
    true_positive = {key for key, label in reviewed.items() if label == "true_positive"}
    false_positive = {key for key, label in reviewed.items() if label == "false_positive"}
    conditional = {key for key, label in reviewed.items() if label == "conditional"}

    detected_true = observed & true_positive
    detected_false = observed & false_positive
    detected_conditional = observed & conditional
    unexpected = observed - expected
    missing_true = true_positive - observed
    observed_rules = {key[0] for key in observed}
    missing_rules = sorted(set(spec["required_rules"]) - observed_rules)

    tp = len(detected_true)
    fp = len(detected_false) + len(unexpected)
    fn = len(missing_true)
    recall = round(tp / (tp + fn), 4) if tp + fn else 0.0
    precision = round(tp / (tp + fp), 4) if tp + fp else 0.0
    metrics = {
        "project": project,
        "findings": len(observed),
        "true_positive": tp,
        "false_positive": len(detected_false),
        "unexpected_findings": len(unexpected),
        "conditional": len(detected_conditional),
        "false_alerts": fp,
        "false_negative": fn,
        "missing_required_rules": missing_rules,
        "recall": recall,
        "precision": precision,
        "thresholds": {
            "min_recall": spec["min_recall"],
            "max_false_alerts": spec["max_false_alerts"],
        },
    }
    failures = []
    if recall < spec["min_recall"]:
        failures.append(
            f"rappel {recall:.0%} inférieur au seuil {spec['min_recall']:.0%}"
        )
    if fp > spec["max_false_alerts"]:
        failures.append(
            f"{fp} fausses alertes (seuil {spec['max_false_alerts']})"
        )
    if missing_rules:
        failures.append(f"règles attendues absentes : {', '.join(missing_rules)}")
    if unexpected:
        failures.append(f"{len(unexpected)} constat(s) non trié(s) dans la référence")
    metrics["passed"] = not failures
    metrics["failures"] = failures
    return metrics


def evaluate_reference(projects: list[str], reports_dir: Path) -> dict:
    config = json.loads(ALLOWLIST.read_text(encoding="utf-8"))["projects"]
    results = []
    for project in projects:
        if project not in config:
            raise ValueError(f"Projet de référence inconnu : {project}")
        results.append(evaluate_project(project, config[project], reports_dir))
    return {
        "scope": "pinned source snapshots; manual review baseline, not production accuracy",
        "projects": results,
        "passed": all(item["passed"] for item in results),
    }


def render_markdown(report: dict) -> str:
    lines = [
        "## Références publiques — résultats triés",
        "",
        "| Projet | TP | FP | Conditionnels | FN | Rappel | Précision | Porte |",
        "|---|---:|---:|---:|---:|---:|---:|---|",
    ]
    for item in report["projects"]:
        lines.append(
            f"| {item['project']} | {item['true_positive']} | {item['false_positive']} "
            f"| {item['conditional']} | {item['false_negative']} "
            f"| {item['recall']:.0%} | {item['precision']:.0%} "
            f"| {'PASS' if item['passed'] else 'FAIL'} |"
        )
        lines.extend(f"- {item['project']}: {failure}" for failure in item["failures"])
    lines += ["", f"> {report['scope']}."]
    return "\n".join(lines) + "\n"


def check_gate(metrics: dict, min_recall: float, max_false_alerts: int) -> bool:
    return (
        metrics["recall"] >= min_recall
        and metrics["false_alerts"] <= max_false_alerts
        and not metrics["missing_required_rules"]
        and metrics["unexpected_findings"] == 0
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--project", action="append", required=True)
    parser.add_argument("--reports-dir", type=Path, default=Path("artifacts"))
    parser.add_argument("--output", type=Path, default=Path("artifacts/reference-bench.json"))
    args = parser.parse_args()
    report = evaluate_reference(args.project, args.reports_dir)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(render_markdown(report))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
