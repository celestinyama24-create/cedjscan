"""Interface en ligne de commande de CEDJSCAN."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .i18n import localize_finding, normalize_language, translate
from .autofix import apply_fix_plan, build_fix_plan
from .config import ConfigError, load_scan_config
from .suppression import SuppressionError
from .dependency_audit import (
    DependencyAuditBatchError,
    DependencyAuditError,
    find_locked_project_files,
    find_requirement_files,
    scan_dependencies,
)
from .scanner import scan_directory
from .report import build_report
from .severity import SEVERITY_ORDER
from .history import default_history_dir, list_history, load_history, save_report
from .git_history import GitHistoryScanError, scan_git_history
from .incremental_scan import IncrementalScanError, changed_files_and_dependents

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def _print_text(result, language: str = "en") -> None:
    if not result.findings:
        print(translate("cli.no_findings", language))
        return
    for finding in result.findings:
        item = localize_finding(finding, language)
        location = f"{item['file']}:{item['line']}" if item["line"] else item["file"]
        severity = translate(f"severity.{item['severity']}", language)
        print(f"[{severity.upper():8}] {location}  {item['rule']}")
        print(f"           {item['message']}")
        flow = item.get("dataflow") or []
        if flow:
            labels = " → ".join(str(step.get("label", "")) for step in flow)
            print(f"           {translate('cli.dataflow', language)} : {labels}")
        print(f"           {translate('cli.confidence', language)} : {translate('confidence.' + item['confidence'], language)}")
        print(f"           {translate('cli.fix', language)} : {item['fix']}")
        print()
    counts = result.counts_by_severity
    summary = ", ".join(
        f"{counts.get(severity, 0)} {translate(f'severity.{severity}', language)}"
        for severity in SEVERITY_ORDER if counts.get(severity)
    )
    print(translate("cli.total", language, count=len(result.findings), summary=summary))

def _print_history(history_dir: Path, language: str = "en") -> None:
    entries = list_history(history_dir)
    if not entries:
        print(translate("cli.history_empty", language, directory=history_dir))
        return
    print(translate("cli.history_title", language, count=len(entries)))
    print(translate("cli.history_directory", language, directory=history_dir))
    print()
    for entry in entries:
        severity = entry["risk_level"]
        severity_label = translate("severity." + severity, language)
        if severity == "aucun":
            severity_label = translate("risk.none", language)
        elif severity not in {"critique", "haute", "moyenne", "faible", "info"}:
            severity_label = str(severity)
        print(
            f"{entry['id']} | {entry['generated_at']} | "
            f"{severity_label} | " + translate("cli.finding_count", language, count=entry["total_findings"])
        )
        print("    " + translate("cli.history_target", language, target=entry["target"]))


def _main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cedjscan",
        description="Analyseur statique de sécurité pour applications web Python (Django / Flask).",
    )
    parser.add_argument("path", nargs="?", help="Fichier ou répertoire à analyser")
    parser.add_argument(
        "--language", "--lang", dest="language", choices=("en", "fr", "es", "de"),
        default=normalize_language(os.environ.get("CEDJSCAN_LANG", os.environ.get("SECU_SCAN_LANG", "en"))),
        help="Langue des messages et des rapports : en, fr, es ou de (défaut : en).",
    )
    parser.add_argument("--json", action="store_true", help="Sortie JSON")
    parser.add_argument(
        "--fix", action="store_true",
        help="Afficher un aperçu diff des corrections automatiques sûres.",
    )
    parser.add_argument(
        "--apply", action="store_true",
        help="Appliquer les corrections sûres proposées (requiert --fix).",
    )
    parser.add_argument(
        "--pdf", metavar="FICHIER",
        help="Enregistrer aussi le rapport au format PDF (nécessite cedjscan[pdf])",
    )
    parser.add_argument(
        "--sarif", metavar="FICHIER",
        help="Enregistrer aussi les résultats au format SARIF 2.1.0 (GitHub Code Scanning)",
    )
    parser.add_argument(
        "--baseline", metavar="RAPPORT", type=Path,
        help="Rapport JSON d'un scan précédent : seuls les nouveaux constats sont signalés",
    )
    parser.add_argument(
        "--min-confidence",
        choices=("low", "medium", "high"),
        default=None,
        help="Niveau de confiance minimal à afficher (priorité sur cedjscan.toml).",
    )
    parser.add_argument(
        "--config", metavar="FICHIER", type=Path,
        help="Fichier cedjscan.toml à utiliser (détection automatique à la racine sinon).",
    )
    parser.add_argument(
        "--client", metavar="NOM", default="",
        help="Nom du client, inscrit dans le rapport (mode audit)",
    )
    parser.add_argument(
        "--engagement", metavar="REF", default="",
        help="Référence de mission, inscrite dans le rapport (mode audit)",
    )
    parser.add_argument(
        "--dependencies", action="store_true",
        help="Auditer les dépendances PyPI avec la base publique OSV et son cache local",
    )
    parser.add_argument(
        "--dependencies-offline", action="store_true",
        help="Utiliser uniquement le cache OSV local (nécessite --dependencies).",
    )
    parser.add_argument(
        "--dependency-cache-dir", type=Path, default=None, metavar="DOSSIER",
        help="Dossier du cache OSV (défaut : cache utilisateur CEDJSCAN).",
    )
    parser.add_argument(
        "--git-history", action="store_true",
        help="Analyser aussi les lignes ajoutées dans les 500 derniers commits Git (dépôt local uniquement).",
    )
    parser.add_argument(
        "--changed-since", metavar="GIT_REF",
        help="Analyser les fichiers modifiés depuis une référence Git et leurs dépendants Python.",
    )
    parser.add_argument(
        "--workers", type=int, default=None, metavar="N",
        help="Nombre de processus d’analyse (1 à 4 ; défaut : automatique). Utilisez 1 pour le mode séquentiel.",
    )
    parser.add_argument(
        "--fail-on", default=None, choices=SEVERITY_ORDER + ("critical", "high", "medium", "low", "none"),
        help="Sévérité minimale qui fait échouer le scan (défaut : haute/high).",
    )
    parser.add_argument("--web", action="store_true", help="Lancer le tableau de bord web local")
    parser.add_argument("--port", type=int, default=5000, help="Port du tableau de bord (défaut : 5000)")
    parser.add_argument(
        "--history", action="store_true",
        help="Afficher l'historique des analyses enregistrées",
    )
    parser.add_argument(
        "--show-history", metavar="ID",
        help="Afficher le rapport JSON d'une analyse de l'historique",
    )
    parser.add_argument(
        "--history-dir", metavar="DOSSIER", type=Path, default=default_history_dir(),
        help="Répertoire de l'historique (défaut : ~/.cedjscan/history ; réutilise ~/.secuscan/history si présent)",
    )
    parser.add_argument(
        "--no-history", action="store_true",
        help="Ne pas enregistrer cette analyse dans l'historique",
    )
    parser.add_argument("--version", action="version", version=f"cedjscan {__version__}")
    args = parser.parse_args(argv)

    if args.workers is not None and not 1 <= args.workers <= 4:
        parser.error("--workers doit être compris entre 1 et 4.")
    if not 1 <= args.port <= 65535:
        parser.error("--port doit être compris entre 1 et 65535.")
    if args.web:
        if (args.path or args.json or args.pdf or args.sarif or args.baseline
                or args.client or args.engagement or args.dependencies or args.dependencies_offline or args.dependency_cache_dir or args.git_history or args.changed_since or args.history
                or args.show_history or args.no_history or args.workers is not None or args.min_confidence is not None or args.fail_on is not None or args.config or args.fix or args.apply):
            parser.error("--web ne se combine pas avec les options d'analyse ou d'historique.")
        try:
            from .web import run_web_server
            run_web_server(args.history_dir, port=args.port)
        except ImportError:
            print(
                'Tableau de bord indisponible. Installez CEDJSCAN avec : pip install -e ".[web]"',
                file=sys.stderr,
            )
            return EXIT_ERROR
        return EXIT_CLEAN
    if args.port != 5000:
        parser.error("--port ne peut être utilisé qu'avec --web.")

    if args.dependencies_offline and not args.dependencies:
        parser.error("--dependencies-offline nécessite --dependencies.")
    if args.dependency_cache_dir is not None and not args.dependencies:
        parser.error("--dependency-cache-dir nécessite --dependencies.")

    if args.history and args.show_history:
        parser.error("--history et --show-history ne peuvent pas être utilisés ensemble.")
    if args.history or args.show_history:
        if args.path or args.json or args.pdf or args.sarif or args.baseline or args.dependencies or args.changed_since or args.no_history or args.workers is not None or args.min_confidence is not None or args.fail_on is not None or args.config or args.fix or args.apply:
            parser.error("Les commandes d'historique ne se combinent pas avec les options d'analyse.")
        try:
            if args.history:
                _print_history(args.history_dir.expanduser(), args.language)
            else:
                report = load_history(args.show_history, args.history_dir)
                print(json.dumps(report, ensure_ascii=False, indent=2))
        except (OSError, ValueError) as exc:
            print(translate("cli.history_error", args.language, error=exc), file=sys.stderr)
            return EXIT_ERROR
        return EXIT_CLEAN

    if args.apply and not args.fix:
        parser.error("--apply nécessite aussi --fix.")
    if not args.path:
        parser.error("Indiquez un fichier ou répertoire à analyser.")
    root = Path(args.path)
    if not root.exists():
        parser.error(translate("cli.path_not_found", args.language, path=root))
    if not root.is_file() and not root.is_dir():
        parser.error(translate("cli.path_unsupported", args.language, path=root))

    if args.changed_since and (args.fix or args.apply):
        parser.error("--changed-since ne se combine pas avec --fix ou --apply.")
    if args.changed_since and not root.is_dir():
        parser.error("--changed-since nécessite un répertoire de dépôt Git.")
    if args.git_history and (args.fix or args.apply):
        parser.error("--git-history ne se combine pas avec --fix ou --apply.")
    if args.git_history and not root.is_dir():
        parser.error("--git-history nécessite le chemin d’un dépôt Git (répertoire).")

    try:
        config = load_scan_config(root, args.config)
        included_paths = changed_files_and_dependents(root, args.changed_since) if args.changed_since else None
        if args.changed_since:
            print(f\"Analyse incrémentale : {len(included_paths)} fichier(s) modifié(s) ou dépendant(s).\", file=sys.stderr)
        scan_options = {\"config\": config, \"included_paths\": included_paths}
        if args.workers is not None:
            scan_options[\"workers\"] = args.workers
        result = scan_directory(root, **scan_options) if args.changed_since else (
            scan_directory(root, config=config)
            if args.workers is None
            else scan_directory(root, config=config, workers=args.workers)
        )
        if args.git_history:
            history_count = scan_git_history(root, result)
            print(f"Historique Git : {history_count} constat(s) supplémentaire(s).", file=sys.stderr)
    except (ConfigError, SuppressionError, GitHistoryScanError, IncrementalScanError) as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_ERROR

    min_confidence = args.min_confidence or config.min_confidence
    fail_on = args.fail_on or config.fail_on

    if args.fix:
        result.filter_confidence(min_confidence)
        try:
            patches = build_fix_plan(result.findings)
            if args.apply:
                written = apply_fix_plan(patches)
                if written:
                    print(
                        f"Corrections appliquées : {len(written)} fichier(s). "
                        "Une nouvelle analyse est exécutée.",
                        file=sys.stderr,
                    )
                    result = (
                        scan_directory(root, config=config)
                        if args.workers is None
                        else scan_directory(root, config=config, workers=args.workers)
                    )
                    result.filter_confidence(min_confidence)
                else:
                    print("Aucune correction automatique sûre à appliquer.", file=sys.stderr)
            elif patches:
                print(
                    "Aperçu des corrections sûres — aucun fichier n'a été modifié. "
                    "Utilisez --fix --apply pour appliquer après vérification.",
                    file=sys.stderr,
                )
                for patch in patches:
                    print(patch.diff, file=sys.stderr, end="")
            else:
                print("Aucune correction automatique sûre proposée.", file=sys.stderr)
        except OSError as exc:
            print(f"Erreur lors de l'application des corrections : {exc}", file=sys.stderr)
            return EXIT_ERROR

    dependency_audit_status: dict[str, object] | None = None
    dependency_audit_incomplete = False
    if args.dependencies:
        requirement_files = find_requirement_files(root)
        locked_files = find_locked_project_files(root)
        dependency_file_count = len(requirement_files) + len(locked_files)
        if not dependency_file_count:
            dependency_audit_status = {"status": "not_run", "reason": "no_supported_files"}
            dependency_audit_incomplete = True
            print(translate("cli.dependencies_no_files", args.language), file=sys.stderr)
        else:
            try:
                if args.dependencies_offline or args.dependency_cache_dir is not None:
                    dependency_result = scan_dependencies(
                        root,
                        offline=args.dependencies_offline,
                        cache_dir=args.dependency_cache_dir,
                    )
                else:
                    dependency_result = scan_dependencies(root)
            except DependencyAuditBatchError as exc:
                result.findings.extend(exc.partial_result.findings)
                dependency_audit_incomplete = True
                partial_warnings = getattr(exc.partial_result, "warnings", [])
                partial_files_checked = getattr(exc.partial_result, "files_checked", exc.checked_count)
                partial_files_total = getattr(exc.partial_result, "files_total", dependency_file_count)
                for warning in partial_warnings:
                    print(f"Avertissement OSV : {warning}", file=sys.stderr)
                if exc.checked_count:
                    dependency_audit_status = {
                        "status": "partial",
                        "files_checked": partial_files_checked,
                        "files_total": partial_files_total,
                        "packages_checked": exc.checked_count,
                        "packages_total": exc.total_count,
                        "failed_packages": exc.errors,
                        "failed_files": exc.errors,
                        "warnings": partial_warnings,
                    }
                    print(
                        translate("cli.dependencies_error", args.language, error=exc),
                        file=sys.stderr,
                    )
                elif exc.errors and all("osv-cache-miss" in error for error in exc.errors):
                    dependency_audit_status = {
                        "status": "not_run",
                        "reason": "offline_cache_missing",
                        "files_checked": partial_files_checked,
                        "files_total": partial_files_total,
                        "packages_checked": 0,
                        "packages_total": exc.total_count,
                        "failed_packages": exc.errors,
                    }
                    print(translate("cli.dependencies_unavailable", args.language), file=sys.stderr)
                else:
                    dependency_audit_status = {
                        "status": "failed",
                        "reason": "all_inputs_failed",
                        "files_checked": partial_files_checked,
                        "files_total": partial_files_total,
                        "packages_checked": exc.checked_count,
                        "packages_total": exc.total_count,
                        "failed_packages": exc.errors,
                        "warnings": partial_warnings,
                    }
                    print(
                        translate("cli.dependencies_error", args.language, error=exc),
                        file=sys.stderr,
                    )
            except DependencyAuditError as exc:
                dependency_audit_status = {"status": "failed", "reason": "dependency_audit_failed"}
                dependency_audit_incomplete = True
                print(translate("cli.dependencies_error", args.language, error=exc), file=sys.stderr)
            else:
                result.findings.extend(dependency_result.findings)
                for warning in dependency_result.warnings:
                    print(f"Avertissement OSV : {warning}", file=sys.stderr)
                dependency_audit_status = {
                    "status": "completed",
                    "files_checked": dependency_result.files_checked,
                    "files_total": dependency_result.files_total,
                    "packages_checked": dependency_result.packages_checked,
                    "packages_total": dependency_result.packages_total,
                    "warnings": dependency_result.warnings,
                }

    result.filter_confidence(min_confidence)

    fixed_keys: list = []
    if args.baseline:
        from .baseline import diff_findings, load_baseline
        try:
            baseline_keys = load_baseline(args.baseline)
        except (OSError, ValueError) as exc:
            print(translate("cli.baseline_error", args.language, error=exc), file=sys.stderr)
            return EXIT_ERROR
        new_findings, fixed_keys = diff_findings(result.findings, baseline_keys)
        result.findings = new_findings

    payload = build_report(result, target=str(root), client=args.client, engagement=args.engagement, language=args.language)
    payload["filters"] = {"min_confidence": min_confidence}
    if dependency_audit_status is not None:
        payload["dependency_audit"] = dependency_audit_status
    if args.baseline:
        payload["baseline"] = {
            "reference": str(args.baseline),
            "new_findings": len(result.findings),
            "fixed_findings": len(fixed_keys),
        }

    if not args.no_history:
        try:
            scan_id = save_report(payload, args.history_dir)
            print(
                translate("cli.history_saved", args.language, scan_id=scan_id),
                file=sys.stderr,
            )
        except OSError as exc:
            print(translate("cli.history_save_error", args.language, error=exc), file=sys.stderr)
            return EXIT_ERROR

    if args.sarif:
        from .sarif import export_sarif
        try:
            sarif_path = export_sarif(payload, args.sarif)
        except OSError as exc:
            print(f"Erreur lors de la création du SARIF : {exc}", file=sys.stderr)
            return EXIT_ERROR
        print(
            f"Rapport SARIF enregistré : {sarif_path}",
            file=sys.stderr if args.json else sys.stdout,
        )

    if args.pdf:
        try:
            from .report_pdf import export_pdf
            pdf_path = export_pdf(payload, args.pdf)
        except ImportError:
            print(
                'Export PDF indisponible. Installez CEDJSCAN avec : pip install -e ".[pdf]"',
                file=sys.stderr,
            )
            return EXIT_ERROR
        except OSError as exc:
            print(f"Erreur lors de la création du PDF : {exc}", file=sys.stderr)
            return EXIT_ERROR
        message = f"Rapport PDF enregistré : {pdf_path}"
        print(message, file=sys.stderr if args.json else sys.stdout)

    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    elif not args.pdf:
        _print_text(result, args.language)

    if args.baseline:
        print(
            f"Ligne de base : {payload['baseline']['new_findings']} nouveau(x) constat(s), "
            f"{payload['baseline']['fixed_findings']} corrigé(s).",
            file=sys.stderr if args.json else sys.stdout,
        )

    severity_aliases = {"critical": "critique", "high": "haute", "medium": "moyenne", "low": "faible"}
    threshold = None if fail_on == "none" else SEVERITY_ORDER.index(severity_aliases.get(fail_on, fail_on))
    should_fail = threshold is not None and any(
        finding.severity in SEVERITY_ORDER[:threshold + 1]
        for finding in result.findings
    )
    # A requested dependency audit that did not run must never produce a clean exit.
    if dependency_audit_incomplete:
        return EXIT_ERROR
    return EXIT_FINDINGS if should_fail else EXIT_CLEAN


def main(argv: Optional[List[str]] = None) -> int:
    """Run the CLI while treating an early-closed stdout pipe as normal."""
    try:
        return _main(argv)
    except BrokenPipeError:
        try:
            sys.stdout.close()
        except OSError:
            pass
        return EXIT_CLEAN


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        # Pipelines may intentionally close stdout early.
        try:
            sys.stdout.close()
        except OSError:
            pass
        sys.exit(EXIT_CLEAN)
