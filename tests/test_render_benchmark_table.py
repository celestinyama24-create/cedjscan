from pathlib import Path
import json
import runpy

_render = runpy.run_path(str(Path(__file__).with_name("render_benchmark_table.py")))["render"]


def test_benchmark_table_renderer_combines_hidden_variants_references_and_clean_scan(tmp_path):
    hidden = {
        "gate": {"passed": True},
        "report": {
            "vulnerable_cases": 1,
            "clean_cases": 1,
            "by_family": {
                "SQLI": {
                    "true_positive": 1,
                    "false_negative": 0,
                    "false_alerts": 0,
                    "true_negative": 1,
                    "recall": 1.0,
                    "precision": 1.0,
                }
            },
        },
    }
    variants = {
        "by_family": {
            "SQLI": {"detected": 4, "tested": 5, "missed": ["helper"]}
        },
        "by_rule": {
            "SQLI-002": {"detected": 4, "tested": 5, "missed": ["helper"]}
        }
    }
    references = {
        "projects": [{
            "project": "sample",
            "true_positive": 2,
            "false_positive": 0,
            "conditional": 0,
            "false_negative": 0,
            "recall": 1.0,
            "precision": 1.0,
            "passed": True,
        }]
    }
    requests = {"findings": [{"severity": "info"}]}
    paths = {}
    for name, data in [
        ("hidden.json", hidden),
        ("variants.json", variants),
        ("reference.json", references),
        ("requests.json", requests),
    ]:
        path = tmp_path / name
        path.write_text(json.dumps(data), encoding="utf-8")
        paths[name] = path

    markdown = _render(
        paths["hidden.json"],
        paths["variants.json"],
        [paths["reference.json"]],
        paths["requests.json"],
    )
    assert "Banc caché" in markdown
    assert "helper" in markdown
    assert "sample" in markdown
    assert "Requests : 0 constat(s) élevé(s)/critique(s)" in markdown
