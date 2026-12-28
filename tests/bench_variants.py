"""Generate five source-shape variants for each measured rule family."""
from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path

from cedjscan.scanner import scan_directory

RULES = {
    "SQLI": {"SQLI-001", "SQLI-002"},
    "CMD": {"CMD-001", "CMD-002"},
    "XSS": {"XSS-001", "XSS-002", "XSS-003"},
    "SSRF": {"SSRF-001"},
    "REDIR": {"REDIR-001"},
    "COOKIE": {"COOKIE-001"},
    "IDOR": {"IDOR-001"},
    "SEC": {"SEC-001"},
}

# Each family is exercised through import alias, intermediate variable,
# f-string/direct formatting, helper function, and class-method shapes.
VARIANTS = {
    "SQLI": [
        ("import_alias", "from flask import request as req\ndef run(cursor):\n    value = req.args.get('id')\n    cursor.execute(f'SELECT * FROM users WHERE id = {value}')\n"),
        ("intermediate", "from flask import request\ndef run(cursor):\n    user_id = request.args.get('id')\n    query = 'SELECT * FROM users WHERE id = ' + user_id\n    cursor.execute(query)\n"),
        ("f_string", "from flask import request\ndef run(cursor):\n    cursor.execute(f\"SELECT * FROM users WHERE id = {request.args.get('id')}\")\n"),
        ("helper", "def supplied_id(request):\n    return request.args.get('id')\ndef run(request, cursor):\n    cursor.execute('SELECT * FROM users WHERE id = ' + supplied_id(request))\n"),
        ("class_method", "class Handler:\n    def run(self, request, cursor):\n        value = request.args.get('id')\n        cursor.execute(f'SELECT * FROM users WHERE id = {value}')\n"),
    ],
    "CMD": [
        ("import_alias", "import os as system\ndef run(request):\n    value = request.args.get('cmd')\n    system.system('echo ' + value)\n"),
        ("intermediate", "import subprocess\ndef run(request):\n    value = request.args.get('cmd')\n    command = 'echo ' + value\n    subprocess.run(command, shell=True)\n"),
        ("f_string", "import subprocess\ndef run(request):\n    subprocess.run(f\"echo {request.args.get('cmd')}\", shell=True)\n"),
        ("helper", "import os\ndef supplied(request):\n    return request.args.get('cmd')\ndef run(request):\n    os.system('echo ' + supplied(request))\n"),
        ("class_method", "import subprocess\nclass Handler:\n    def run(self, request):\n        value = request.args.get('cmd')\n        subprocess.Popen('echo ' + value, shell=True)\n"),
    ],
    "XSS": [
        ("import_alias", "from flask import request as req\nfrom markupsafe import Markup\ndef run():\n    return Markup(req.args.get('name'))\n"),
        ("intermediate", "from flask import request\ndef run():\n    name = request.args.get('name')\n    return '<p>' + name + '</p>'\n"),
        ("f_string", "from flask import request, render_template_string\ndef run():\n    return render_template_string(f\"<p>{request.args.get('name')}</p>\")\n"),
        ("helper", "from markupsafe import Markup\ndef supplied(request):\n    return request.args.get('name')\ndef run(request):\n    return Markup(supplied(request))\n"),
        ("class_method", "from markupsafe import Markup\nclass Handler:\n    def run(self, request):\n        value = request.args.get('name')\n        return Markup(value)\n"),
    ],
    "SSRF": [
        ("import_alias", "import requests as client\ndef run(request):\n    url = request.args.get('url')\n    return client.get(url)\n"),
        ("intermediate", "import httpx\ndef run(request):\n    target = request.args.get('url')\n    url = target\n    return httpx.get(url)\n"),
        ("f_string", "import requests\ndef run(request):\n    path = request.args.get('path')\n    return requests.get(f'https://internal.example/{path}')\n"),
        ("helper", "import urllib.request\ndef supplied(request):\n    return request.args.get('url')\ndef run(request):\n    return urllib.request.urlopen(supplied(request))\n"),
        ("class_method", "import requests\nclass Handler:\n    def run(self, request):\n        url = request.args.get('url')\n        return requests.get(url)\n"),
    ],
    "REDIR": [
        ("import_alias", "from flask import request as req, redirect as go\ndef run():\n    return go(req.args.get('next'))\n"),
        ("intermediate", "from flask import request, redirect\ndef run():\n    target = request.args.get('next')\n    destination = target\n    return redirect(destination)\n"),
        ("f_string", "from flask import request, redirect\ndef run():\n    return redirect(f\"/{request.args.get('next')}\")\n"),
        ("helper", "from flask import redirect\ndef supplied(request):\n    return request.args.get('next')\ndef run(request):\n    return redirect(supplied(request))\n"),
        ("class_method", "from flask import redirect\nclass Handler:\n    def run(self, request):\n        target = request.args.get('next')\n        return redirect(target)\n"),
    ],
    "COOKIE": [
        ("import_alias", "from django.http import HttpResponse as Response\ndef run(token):\n    response = Response('ok')\n    response.set_cookie('sessionid', token)\n    return response\n"),
        ("intermediate", "from django.http import HttpResponse\ndef run(token):\n    response = HttpResponse('ok')\n    cookie_value = token\n    response.set_cookie('auth_token', cookie_value)\n    return response\n"),
        ("f_string", "from django.http import JsonResponse\ndef run(token):\n    response = JsonResponse({'ok': True})\n    response.set_cookie('sessionid', f'{token}')\n    return response\n"),
        ("helper", "from django.http import HttpResponse\ndef set_session(response, token):\n    response.set_cookie('sessionid', token)\n    return response\ndef run(token):\n    return set_session(HttpResponse('ok'), token)\n"),
        ("class_method", "from django.http import HttpResponse\nclass Handler:\n    def run(self, token):\n        response = HttpResponse('ok')\n        response.set_cookie('sessionid', token)\n        return response\n"),
    ],
    "IDOR": [
        ("import_alias", "from django.shortcuts import get_object_or_404 as lookup\ndef run(document_id):\n    document = lookup(Document, pk=document_id)\n    document.delete()\n"),
        ("intermediate", "def run(document_id):\n    key = document_id\n    Document.objects.filter(pk=key).delete()\n"),
        ("f_string", "def run(document_id):\n    document = Document.objects.get(pk=document_id)\n    document.title = f'doc-{document_id}'\n    document.save()\n"),
        ("helper", "def supplied_id(request):\n    return request.args.get('id')\ndef run(request):\n    document = Document.query.get(supplied_id(request))\n    document.delete()\n"),
        ("class_method", "class Handler:\n    def run(self, document_id):\n        document = Document.query.filter_by(id=document_id).first_or_404()\n        document.delete()\n"),
    ],
    "SEC": [
        ("import_alias", "from os import getenv as read_env\nSECRET_KEY = read_env('SECRET_KEY', 'hardcoded-secret-value-01')\n"),
        ("intermediate", "DEFAULT_SECRET = 'hardcoded-secret-value-02'\nSECRET_KEY = DEFAULT_SECRET\n"),
        ("f_string", "SECRET_KEY = f'hardcoded-secret-value-03'\n"),
        ("helper", "def default_secret():\n    return 'hardcoded-secret-value-04'\nSECRET_KEY = default_secret()\n"),
        ("class_method", "class Settings:\n    SECRET_KEY = 'hardcoded-secret-value-05'\n"),
    ],}


def generate_variants() -> list[dict]:
    return [
        {
            "family": family,
            "variant": name,
            "filename": f"{family.lower()}_{name}.py",
            "source": source,
            "expected_rules": sorted(RULES[family]),
        }
        for family, variants in VARIANTS.items()
        for name, source in variants
    ]


def evaluate_variants() -> dict:
    variants = generate_variants()
    results = []
    with tempfile.TemporaryDirectory(prefix="cedjscan-variants-") as directory:
        root = Path(directory)
        for variant in variants:
            (root / variant["filename"]).write_text(variant["source"], encoding="utf-8")
        scan = scan_directory(root)
        by_file: dict[str, set[str]] = {}
        for finding in scan.findings:
            by_file.setdefault(Path(finding.file).name, set()).add(finding.rule)
        for variant in variants:
            observed = by_file.get(variant["filename"], set())
            matched = bool(observed.intersection(variant["expected_rules"]))
            results.append({
                "family": variant["family"],
                "variant": variant["variant"],
                "filename": variant["filename"],
                "detected": matched,
                "detected_rules": sorted(observed.intersection(variant["expected_rules"])),
                "observed_rules": sorted(observed),
            })
    by_family = {}
    for family in RULES:
        family_results = [item for item in results if item["family"] == family]
        by_family[family] = {
            "tested": len(family_results),
            "detected": sum(item["detected"] for item in family_results),
            "missed": [item["variant"] for item in family_results if not item["detected"]],
        }
    by_rule = {}
    for family, rules in RULES.items():
        family_results = [item for item in results if item["family"] == family]
        for rule in sorted(rules):
            by_rule[rule] = {
                "tested": len(family_results),
                "detected": sum(rule in item["detected_rules"] for item in family_results),
                "missed": [
                    item["variant"] for item in family_results
                    if rule not in item["detected_rules"]
                ],
            }
    return {
        "total_variants": len(results),
        "by_family": by_family,
        "by_rule": by_rule,
        "variants": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path("artifacts/variants-report.json"))
    args = parser.parse_args()
    report = evaluate_variants()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Variantes générées : {report['total_variants']}")
    for family, values in report["by_family"].items():
        print(
            f"{family}: {values['detected']}/{values['tested']} détectées; "
            f"manquées={values['missed'] or 'aucune'}"
        )
    return 0 if all(values["tested"] >= 5 for values in report["by_family"].values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
