"""Orchestration of per-file and project-wide Python scans."""
from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

from .access_control import scan_access_control
from .config import ScanConfig
from .config_rules import scan_config_file
from .data_exposure import scan_sensitive_response_exposure
from .result_models import ScanResult
from .rule_constants import SEV_INFO
from .template_rules import scan_template_file
from .upload_rules import _flask_upload_size_limit_status
from .suppression import apply_suppressions
from .sql_security import scan_sql_files
from .android_flutter_rules import scan_android_manifest, scan_dart_file
from .secret_detection import scan_secret_text_file


def scan_python_file(
    path: Path,
    result: ScanResult,
    external_function_taint_summaries: dict[tuple[str, str], list[dict[str, object]]] | None,
    visitor_cls: type[Any],
) -> None:
    finding_start = len(result.findings)
    try:
        source = path.read_text(encoding="utf-8-sig", errors="replace")
        tree = ast.parse(source, filename=str(path))
        visitor_cls(str(path), result, external_function_taint_summaries).visit(tree)
        scan_sensitive_response_exposure(tree, str(path), result)
        scan_access_control(tree, str(path), result)
        apply_suppressions(source, str(path), result, finding_start)
    except (SyntaxError, UnicodeError, RecursionError, MemoryError) as exc:
        # Un fichier pathologique ne doit ni interrompre le projet ni laisser
        # des résultats partiels qui pourraient être pris pour une analyse complète.
        del result.findings[finding_start:]
        result.add(
            str(path), getattr(exc, "lineno", 0) or 0, "PARSE-001", SEV_INFO,
            "Fichier non analysable (syntaxe, encodage ou limites de ressources).", "-",
        )
    except OSError:
        del result.findings[finding_start:]
        result.add(
            str(path), 0, "PARSE-001", SEV_INFO,
            "Fichier inaccessible ou impossible à analyser ; son contenu n'a pas pu être contrôlé.",
            "Vérifier les droits de lecture, l'encodage et la structure du fichier, puis relancer l'analyse.",
        )


def scan_directory(
    root: Path, visitor_cls: type[Any], config: ScanConfig | None = None
) -> ScanResult:
    """Analyse un fichier unique ou récursivement un répertoire."""
    result = ScanResult()
    config = config or ScanConfig()
    root = Path(root)
    # Refuser explicitement une racine symbolique : elle peut rediriger
    # l'analyse vers un fichier ou un répertoire extérieur au périmètre choisi.
    if root.is_symlink() or not root.exists():
        return result

    directory_scan = root.is_dir()
    paths = [root] if root.is_file() else sorted(root.rglob("*"))
    python_paths = []
    sql_paths = []
    dart_paths = []
    manifest_paths = []
    secret_paths = []
    for path in paths:
        if directory_scan and path.is_symlink():
            continue
        if not path.is_file():
            continue
        if directory_scan:
            relative_parts = path.relative_to(root).parts
            if any(part.lower() in config.exclude_dirs for part in relative_parts[:-1]):
                continue
        secret_paths.append(path)
        if path.suffix.lower() == ".py":
            python_paths.append(path)
        elif path.suffix.lower() == ".sql":
            sql_paths.append(path)
        elif path.suffix.lower() == ".dart":
            dart_paths.append(path)
        elif path.name == "AndroidManifest.xml":
            manifest_paths.append(path)
        elif path.suffix.lower() in {".html", ".htm", ".jinja", ".jinja2", ".j2"}:
            scan_template_file(path, result)
        elif (
            path.name.startswith(".env")
            or path.suffix.lower() in {".env", ".yaml", ".yml", ".json"}
        ):
            scan_config_file(path, result)

    # Premier passage : calcule les résumés de fonctions pour chaque module.
    # Deuxième passage : applique ces résumés aux appels importés du projet.
    external_summaries: dict[tuple[str, str], list[dict[str, object]]] = {}
    for python_path in python_paths:
        relative = python_path.relative_to(root) if directory_scan else Path(python_path.name)
        module_name = ".".join(relative.with_suffix("").parts)
        if module_name.endswith(".__init__"):
            module_name = module_name[:-9]
        try:
            tree = ast.parse(
                python_path.read_text(encoding="utf-8-sig", errors="replace"),
                filename=str(python_path),
            )
        except (SyntaxError, UnicodeError, OSError, RecursionError, MemoryError):
            continue
        summary_visitor = visitor_cls(str(python_path), ScanResult())
        try:
            summary_visitor.visit(tree)
        except (RecursionError, MemoryError):
            # Le passage de résumé est facultatif : le passage principal
            # signalera proprement PARSE-001 pour ce fichier.
            continue
        for function_name, summaries in summary_visitor.function_taint_summaries.items():
            external_summaries[(module_name, function_name)] = summaries

    for python_path in python_paths:
        scan_python_file(python_path, result, external_summaries, visitor_cls)

    # Une limite Flask peut être définie dans un autre module du projet.
    # On vérifie donc l'ensemble des fichiers Python analysés avant de signaler.
    upload_location = None
    has_size_limit = False
    for python_path in python_paths:
        has_upload, limit_declared, upload_line = _flask_upload_size_limit_status(python_path)
        if has_upload and upload_line is not None and upload_location is None:
            upload_location = (python_path, upload_line)
        if limit_declared:
            has_size_limit = True

    if upload_location is not None and not has_size_limit:
        upload_path, upload_line = upload_location
        result.add(
            str(upload_path), upload_line, "UPLOAD-003", SEV_INFO,
            "Aucune déclaration de limite Flask MAX_CONTENT_LENGTH n'a été repérée dans les fichiers Python analysés pour ce téléversement.",
            "Définir une limite positive avec app.config['MAX_CONTENT_LENGTH'] (par exemple en octets) et appliquer également une limite au niveau du serveur ou du proxy. Une protection externe peut déjà exister ; vérifiez la configuration complète du déploiement.",
        )
    if sql_paths:
        scan_sql_files(sql_paths, result)
    for dart_path in dart_paths:
        scan_dart_file(dart_path, result)
    for manifest_path in manifest_paths:
        scan_android_manifest(manifest_path, result)
    for secret_path in secret_paths:
        scan_secret_text_file(secret_path, result)
    if config.enabled_rules:
        result.findings = [
            finding for finding in result.findings
            if config.enabled_rules.get(finding.rule, True)
        ]
    return result
