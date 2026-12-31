"""Git-aware incremental scan target selection."""
from __future__ import annotations

import ast
import subprocess
from collections import defaultdict, deque
from pathlib import Path


class IncrementalScanError(ValueError):
    """Raised when the Git reference or repository cannot be inspected."""


def _git(root: Path, *args: str) -> str:
    try:
        completed = subprocess.run(
            ["git", "-C", str(root), *args],
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise IncrementalScanError(f"Impossible d'inspecter le dépôt Git : {exc}") from exc
    return completed.stdout


def _module_name(path: Path, root: Path) -> str:
    relative = path.relative_to(root)
    parts = list(relative.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _resolve_module(module: str, modules: dict[str, Path]) -> Path | None:
    candidate = modules.get(module)
    if candidate is not None:
        return candidate
    return modules.get(module + ".__init__")


def _imports(path: Path, root: Path, modules: dict[str, Path]) -> set[Path]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8-sig", errors="replace"))
    except (OSError, SyntaxError, UnicodeError, RecursionError, MemoryError):
        return set()
    package = _module_name(path, root).split(".")
    if path.name != "__init__.py":
        package = package[:-1]
    found: set[Path] = set()
    for node in ast.walk(tree):
        names: list[str] = []
        if isinstance(node, ast.Import):
            names.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                prefix = package[: max(0, len(package) - node.level + 1)]
                base = ".".join([*prefix, base]).strip(".")
            if base:
                names.append(base)
                names.extend(f"{base}.{alias.name}" for alias in node.names if alias.name != "*")
        for name in names:
            target = _resolve_module(name, modules)
            if target is not None and target != path:
                found.add(target)
    return found


def changed_files_and_dependents(root: Path, git_ref: str) -> set[Path]:
    """Return changed, existing source files plus every transitive Python dependent."""
    root = Path(root).resolve()
    if not root.is_dir() or not (root / ".git").exists():
        raise IncrementalScanError("--changed-since nécessite un répertoire de dépôt Git.")
    if not git_ref or git_ref.startswith("-"):
        raise IncrementalScanError("Référence Git invalide pour --changed-since.")
    try:
        _git(root, "rev-parse", "--verify", "--quiet", f"{git_ref}^{{commit}}")
    except IncrementalScanError as exc:
        raise IncrementalScanError(f"Référence Git invalide : {git_ref}") from exc
    status = _git(root, "diff", "--name-status", "--find-renames", git_ref, "--")
    changed: set[Path] = set()
    deleted_python_paths: set[Path] = set()
    renamed_module_aliases: dict[str, Path] = {}
    for line in status.splitlines():
        fields = line.split("\t")
        if len(fields) < 2:
            continue
        status_code = fields[0]
        if status_code.startswith("R") and len(fields) >= 3:
            old_path = root / fields[1]
            candidate = root / fields[2]
            if (
                old_path.suffix.lower() == ".py"
                and candidate.suffix.lower() == ".py"
                and candidate.is_file()
                and not candidate.is_symlink()
            ):
                resolved_candidate = candidate.resolve()
                try:
                    resolved_candidate.relative_to(root)
                except ValueError:
                    pass
                else:
                    renamed_module_aliases[_module_name(old_path, root)] = resolved_candidate
        else:
            candidate = root / fields[-1]
            if status_code.startswith("D") and candidate.suffix.lower() == ".py":
                deleted_python_paths.add(candidate)
                continue
        try:
            candidate.relative_to(root)
        except ValueError:
            continue
        if status_code.startswith("D") or candidate.is_symlink() or not candidate.is_file():
            continue
        resolved = candidate.resolve()
        try:
            resolved.relative_to(root)
        except ValueError:
            continue
        if resolved.suffix.lower() in {".py", ".sql", ".dart", ".html", ".htm", ".jinja", ".jinja2", ".j2", ".yaml", ".yml", ".json"} or resolved.name == "AndroidManifest.xml" or resolved.name.startswith(".env"):
            changed.add(resolved)

    # New untracked files are changes too; ignored files remain excluded by Git.
    for relative in _git(root, "ls-files", "--others", "--exclude-standard").splitlines():
        candidate = root / relative
        try:
            candidate.relative_to(root)
        except ValueError:
            continue
        if candidate.is_symlink() or not candidate.is_file():
            continue
        resolved = candidate.resolve()
        try:
            resolved.relative_to(root)
        except ValueError:
            continue
        if resolved.suffix.lower() in {".py", ".sql", ".dart", ".html", ".htm", ".jinja", ".jinja2", ".j2", ".yaml", ".yml", ".json"} or resolved.name == "AndroidManifest.xml" or resolved.name.startswith(".env"):
            changed.add(resolved)

    python_files = sorted(root.rglob("*.py"))
    python_files = [path.resolve() for path in python_files if not path.is_symlink()]
    modules = {_module_name(path, root): path for path in python_files}
    modules.update(renamed_module_aliases)
    modules.update({_module_name(path, root): path for path in deleted_python_paths})
    reverse: dict[Path, set[Path]] = defaultdict(set)
    for importer in python_files:
        for dependency in _imports(importer, root, modules):
            reverse[dependency].add(importer)

    selected = set(changed)
    queue = deque(
        [path for path in changed if path.suffix.lower() == ".py"]
        + sorted(deleted_python_paths)
    )
    while queue:
        dependency = queue.popleft()
        for dependent in sorted(reverse.get(dependency, set())):
            if dependent not in selected:
                selected.add(dependent)
                queue.append(dependent)
    return selected
