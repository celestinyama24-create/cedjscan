"""Export SARIF 2.1.0 des résultats CEDJSCAN.

Le format SARIF permet d'afficher les constats directement dans
l'onglet Security de GitHub (Code Scanning) et dans les pull requests.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

SEVERITY_TO_LEVEL = {
    "critique": "error",
    "haute": "error",
    "moyenne": "warning",
    "faible": "note",
    "info": "note",
}

INFORMATION_URI = "https://github.com/celestinyama24-create/cedjscan"


def build_sarif(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Construit un document SARIF 2.1.0 à partir d'un rapport JSON CEDJSCAN."""
    findings = payload.get("findings", [])

    rules: Dict[str, Dict[str, Any]] = {}
    for finding in findings:
        rule_id = finding.get("rule", "UNKNOWN")
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": finding.get("message", "")},
            }

    rule_indexes = {rule_id: index for index, rule_id in enumerate(rules)}
    results = []
    for finding in findings:
        rule_id = finding.get("rule", "UNKNOWN")
        result = {
            "ruleId": rule_id,
            "ruleIndex": rule_indexes[rule_id],
            "level": SEVERITY_TO_LEVEL.get(finding.get("severity", ""), "note"),
            "message": {
                "text": f"{finding.get('message', '')} Correctif : {finding.get('fix', '')}",
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": str(finding.get("file", "")).replace("\\", "/"),
                    },
                    "region": {"startLine": max(int(finding.get("line") or 1), 1)},
                },
            }],
        }
        from .rule_metadata import EXPERIMENTAL_RULES

        result["properties"] = {
            "confidence": finding.get("confidence", "medium"),
            "experimental": rule_id in EXPERIMENTAL_RULES,
        }
        flow = finding.get("dataflow") or []
        if flow:
            thread_locations = []
            for step in flow:
                step_file = str(step.get("file") or finding.get("file", "")).replace("\\", "/")
                step_line = max(int(step.get("line") or finding.get("line") or 1), 1)
                thread_locations.append({
                    "location": {
                        "physicalLocation": {
                            "artifactLocation": {"uri": step_file},
                            "region": {"startLine": step_line},
                        },
                        "message": {"text": str(step.get("label", ""))},
                    },
                    "kinds": [str(step.get("kind", "step"))],
                })
            result["codeFlows"] = [{"threadFlows": [{"locations": thread_locations}]}]
        results.append(result)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "CEDJSCAN",
                    "version": payload.get("version", ""),
                    "informationUri": INFORMATION_URI,
                    "rules": list(rules.values()),
                },
            },
            "columnKind": "lineCodeCharacters",
            "results": results,
        }],
    }


def export_sarif(payload: Dict[str, Any], path: str | Path) -> Path:
    """Écrit le rapport SARIF sur disque et retourne le chemin créé."""
    target = Path(path)
    target.write_text(
        json.dumps(build_sarif(payload), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return target
