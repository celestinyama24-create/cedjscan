"""Mesure indépendante du corpus caché (30 cas vulnérables / 30 cas sûrs)."""
from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path

from cedjscan.scanner import scan_directory

ROOT = Path(__file__).parent / "fixtures" / "hidden_bench"
MANIFEST = ROOT / "manifest.json"
THRESHOLDS = {
    "SQLI": {"min_recall": 0.80, "max_false_alerts": 0},
    "CMD": {"min_recall": 0.80, "max_false_alerts": 0},
    "XSS": {"min_recall": 0.75, "max_false_alerts": 0},
    "SSRF": {"min_recall": 0.75, "max_false_alerts": 0},
    "REDIR": {"min_recall": 0.75, "max_false_alerts": 0},
    "COOKIE": {"min_recall": 0.75, "max_false_alerts": 0},
    "IDOR": {"min_recall": 0.75, "max_false_alerts": 0},
}


def _function_ranges(source: str) -> dict[str, tuple[int, int]]:
    tree = ast.parse(source)
    return {
        node.name: (node.lineno, node.end_lineno or node.lineno)
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


def _case_findings(source_path: Path, cases: list[dict]) -> dict[str, set[str]]:
    source = source_path.read_text(encoding="utf-8")
    ranges = _function_ranges(source)
    result = scan_directory(source_path)
    findings_by_case: dict[str, set[str]] = {}
    for case in cases:
        function = case["function"]
        if function not in ranges:
            raise ValueError(f"Fonction de corpus absente : {source_path.name}:{function}")
        start, end = ranges[function]
        findings_by_case[case["id"]] = {
            finding.rule
            for finding in result.findings
            if start <= finding.line <= end
        }
    return findings_by_case


def evaluate_hidden() -> dict:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    vulnerable = manifest["vulnerable"]
    clean = manifest["clean"]
    if len(vulnerable) != 30 or len(clean) != 30:
        raise ValueError(
            f"Le banc caché doit contenir 30/30 cas, reçu {len(vulnerable)}/{len(clean)}"
        )

    vuln_observed = _case_findings(ROOT / "vulnerable.py", vulnerable)
    clean_observed = _case_findings(ROOT / "clean.py", clean)
    families = sorted({case["family"] for case in vulnerable + clean})
    stats = {
        family: {
            "true_positive": 0,
            "false_negative": 0,
            "false_alerts": 0,
            "true_negative": 0,
            "vulnerable_cases": 0,
            "clean_cases": 0,
        }
        for family in families
    }

    for case in vulnerable:
        family = case["family"]
        expected = set(case["expected_rules"])
        observed = vuln_observed[case["id"]]
        stats[family]["vulnerable_cases"] += 1
        if expected & observed:
            stats[family]["true_positive"] += 1
        else:
            stats[family]["false_negative"] += 1
        for rule in observed:
            observed_family = rule.split("-", 1)[0]
            if observed_family in stats and observed_family != family:
                stats[observed_family]["false_alerts"] += 1

    for case in clean:
        expected_family = case["family"]
        observed = clean_observed[case["id"]]
        stats[expected_family]["clean_cases"] += 1
        if not any(rule.startswith(expected_family + "-") for rule in observed):
            stats[expected_family]["true_negative"] += 1
        for rule in observed:
            observed_family = rule.split("-", 1)[0]
            if observed_family in stats:
                stats[observed_family]["false_alerts"] += 1

    family_metrics: dict[str, dict[str, int | float]] = {}
    for family, values in stats.items():
        tp = values["true_positive"]
        fn = values["false_negative"]
        fp = values["false_alerts"]
        family_metrics[family] = {
            **values,
            "recall": round(tp / (tp + fn), 4) if tp + fn else 0.0,
            "precision": round(tp / (tp + fp), 4) if tp + fp else 0.0,
            "false_alert_rate": (
                round(fp / values["clean_cases"], 4) if values["clean_cases"] else 0.0
            ),
        }

    return {
        "scope": "isolated synthetic benchmark; not a production accuracy guarantee",
        "vulnerable_cases": len(vulnerable),
        "clean_cases": len(clean),
        "by_family": family_metrics,
    }


def check_thresholds(report: dict, thresholds: dict | None = None) -> dict:
    limits = thresholds or THRESHOLDS
    failures = []
    for family, required in limits.items():
        observed = report["by_family"].get(family)
        if observed is None:
            failures.append(f"{family}: métriques absentes")
            continue
        if observed["recall"] < required["min_recall"]:
            failures.append(
                f"{family}: rappel {observed['recall']:.0%} "
                f"< {required['min_recall']:.0%}"
            )
        if observed["false_alerts"] > required["max_false_alerts"]:
            failures.append(
                f"{family}: {observed['false_alerts']} fausse(s) alerte(s) "
                f"> {required['max_false_alerts']}"
            )
    return {"passed": not failures, "failures": failures}


def render_markdown(report: dict, gate: dict) -> str:
    lines = [
        "## Banc caché CEDJSCAN — résultats",
        "",
        f"- Cas vulnérables : **{report['vulnerable_cases']}**",
        f"- Cas sûrs : **{report['clean_cases']}**",
        "",
        "| Famille | TP | FN | Fausses alertes | TN | Rappel | Précision |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for family, values in report["by_family"].items():
        lines.append(
            f"| {family} | {values['true_positive']} | {values['false_negative']} "
            f"| {values['false_alerts']} | {values['true_negative']} "
            f"| {values['recall']:.0%} | {values['precision']:.0%} |"
        )
    lines += ["", f"- Porte qualité : **{'PASS' if gate['passed'] else 'FAIL'}**"]
    lines.extend(f"- Échec : {failure}" for failure in gate["failures"])
    lines += ["", f"> {report['scope']}."]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path("artifacts/hidden-bench.json"))
    args = parser.parse_args()
    report = evaluate_hidden()
    gate = check_thresholds(report)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps({"report": report, "gate": gate}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(render_markdown(report, gate))
    return 0 if gate["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
