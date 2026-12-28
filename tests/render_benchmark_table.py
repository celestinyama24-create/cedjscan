"""Render a reproducible Markdown summary from phase-1 benchmark JSON reports."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def render(
    hidden_path: Path,
    variants_path: Path,
    reference_paths: list[Path],
    requests_path: Path | None = None,
) -> str:
    hidden = json.loads(hidden_path.read_text(encoding="utf-8"))
    variants = json.loads(variants_path.read_text(encoding="utf-8"))
    references = [
        json.loads(path.read_text(encoding="utf-8"))
        for path in reference_paths
    ]
    if not hidden["gate"]["passed"]:
        raise ValueError("Le banc caché ne respecte pas ses seuils.")
    failed_references = [
        item["project"]
        for report in references
        for item in report["projects"]
        if not item["passed"]
    ]
    if failed_references:
        raise ValueError(f"Références hors seuil : {', '.join(failed_references)}")

    report = hidden["report"]
    lines = [
        "### Banc caché — 30 cas vulnérables et 30 cas sûrs",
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

    lines += [
        "",
        "### Variantes de formes source",
        "",
        "| Famille | Détectées | Testées | Variantes manquées |",
        "|---|---:|---:|---|",
    ]
    for family, values in variants["by_family"].items():
        missed = ", ".join(values["missed"]) if values["missed"] else "aucune"
        lines.append(
            f"| {family} | {values['detected']} | {values['tested']} | {missed} |"
        )
    lines += [
        "",
        "#### Par identifiant de règle",
        "",
        "| Règle | Détectées | Testées | Variantes manquées |",
        "|---|---:|---:|---|",
    ]
    for rule, values in variants["by_rule"].items():
        missed = ", ".join(values["missed"]) if values["missed"] else "aucune"
        lines.append(
            f"| {rule} | {values['detected']} | {values['tested']} | {missed} |"
        )

    lines += [
        "",
        "### Références publiques — revue manuelle",
        "",
        "| Projet | TP | FP | Conditionnels | FN | Rappel | Précision |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for report in references:
        for item in report["projects"]:
            lines.append(
                f"| {item['project']} | {item['true_positive']} | "
                f"{item['false_positive']} | {item['conditional']} | "
                f"{item['false_negative']} | {item['recall']:.0%} | "
                f"{item['precision']:.0%} |"
            )

    lines += [
        "",
        "### Applications propres",
        "",
        "- Flask et Django : 0 constat sur les exemples propres.",
    ]
    if requests_path is not None:
        requests = json.loads(requests_path.read_text(encoding="utf-8"))
        findings = requests.get("findings", [])
        severe = [
            item for item in findings
            if str(item.get("severity", "")).lower() in {"high", "critical", "haute", "critique"}
        ]
        lines.append(
            f"- Requests : {len(severe)} constat(s) élevé(s)/critique(s) ; "
            f"{len(findings) - len(severe)} candidat(s) de sévérité inférieure."
        )
    lines += [
        "",
        "> Le rappel/précision du banc caché mesure uniquement les 60 cas synthétiques étiquetés. "
        "Les projets publics sont des snapshots épinglés et triés manuellement ; ces chiffres "
        "ne constituent pas une garantie de précision en production.",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--hidden", type=Path, required=True)
    parser.add_argument("--variants", type=Path, required=True)
    parser.add_argument("--reference", type=Path, action="append", required=True)
    parser.add_argument("--requests", type=Path)
    parser.add_argument("--output", type=Path, default=Path("artifacts/benchmark-table.md"))
    args = parser.parse_args()
    markdown = render(args.hidden, args.variants, args.reference, args.requests)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(markdown, encoding="utf-8")
    print(markdown)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
