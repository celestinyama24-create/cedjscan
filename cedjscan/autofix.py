"""Conservative, reviewable source fixes for a small set of proven patterns."""
from __future__ import annotations

import ast
import difflib
import os
import re
import stat
import tempfile
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from .result_models import Finding


@dataclass(frozen=True)
class _Edit:
    start: int
    end: int
    replacement: bytes


@dataclass(frozen=True)
class FilePatch:
    path: Path
    original: str
    updated: str
    updated_bytes: bytes
    diff: str
    findings: tuple[Finding, ...]


def _line_offsets(source: str) -> list[int]:
    offsets = [0]
    for line in source.splitlines(keepends=True):
        offsets.append(offsets[-1] + len(line.encode("utf-8")))
    return offsets


def _offset(offsets: list[int], line: int, column: int) -> int:
    return offsets[line - 1] + column


def _span(node: ast.AST, offsets: list[int]) -> tuple[int, int]:
    return (
        _offset(offsets, node.lineno, node.col_offset),
        _offset(offsets, node.end_lineno, node.end_col_offset),
    )


def _source_segment(source: str, node: ast.AST) -> str | None:
    return ast.get_source_segment(source, node)


def _yaml_module_aliases(tree: ast.AST) -> set[str]:
    aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.name == "yaml":
                    aliases.add(item.asname or "yaml")
    return aliases


def _sqlite_module_aliases(tree: ast.AST) -> set[str]:
    aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.name == "sqlite3":
                    aliases.add(item.asname or "sqlite3")
    return aliases


def _is_sqlite_connect(node: ast.AST, aliases: set[str]) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "connect"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id in aliases
    )


def _sqlite_cursor_names(tree: ast.AST, aliases: set[str]) -> set[str]:
    connections: set[str] = set()
    direct_cursors: set[str] = set()
    cursor_origins: dict[str, str] = {}
    assignments: dict[str, int] = defaultdict(int)

    for node in ast.walk(tree):
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            continue
        value = node.value
        if value is None:
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        names = [target.id for target in targets if isinstance(target, ast.Name)]
        for name in names:
            assignments[name] += 1
            if _is_sqlite_connect(value, aliases):
                connections.add(name)
            elif (
                isinstance(value, ast.Call)
                and isinstance(value.func, ast.Attribute)
                and value.func.attr == "cursor"
                and isinstance(value.func.value, ast.Name)
                and value.func.value.id in connections
            ):
                cursor_origins[name] = value.func.value.id
            elif (
                isinstance(value, ast.Call)
                and isinstance(value.func, ast.Attribute)
                and value.func.attr == "cursor"
                and _is_sqlite_connect(value.func.value, aliases)
            ):
                direct_cursors.add(name)

    # Avoid guessing when either the cursor or its connection is reassigned.
    return {
        name
        for name in direct_cursors | set(cursor_origins)
        if assignments[name] == 1
        and (
            name in direct_cursors
            or assignments[cursor_origins[name]] == 1
        )
    }


def _is_sensitive_cookie_key(call: ast.Call) -> bool:
    key: ast.AST | None = call.args[0] if call.args else None
    for keyword in call.keywords:
        if keyword.arg in {"key", "name"}:
            key = keyword.value
    markers = (
        "session", "auth", "token", "userid", "user_id", "jwt",
        "admin", "access", "refresh",
    )
    if isinstance(key, ast.Constant) and isinstance(key.value, str):
        lowered = key.value.lower()
        return any(marker in lowered for marker in markers)
    if isinstance(key, ast.Attribute):
        return key.attr.upper() in {"SESSION_COOKIE_NAME", "SESSION_COOKIE"}
    if isinstance(key, ast.Name):
        lowered = key.id.lower()
        return any(marker in lowered for marker in markers)
    return False


def _call_method(call: ast.Call) -> str | None:
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    if isinstance(call.func, ast.Name):
        return call.func.id
    return None


def _yaml_fix(call: ast.Call, aliases: set[str], offsets: list[int]) -> list[_Edit]:
    if not isinstance(call.func, ast.Attribute):
        return []
    if not isinstance(call.func.value, ast.Name) or call.func.value.id not in aliases:
        return []

    method = call.func.attr
    safe_method = {
        "load": "safe_load",
        "load_all": "safe_load_all",
        "unsafe_load": "safe_load",
        "unsafe_load_all": "safe_load_all",
    }.get(method)
    if safe_method is None:
        return []

    loader = next((kw.value for kw in call.keywords if kw.arg == "Loader"), None)
    if loader is not None:
        # Keep yaml.load(..., Loader=...) valid by changing only an explicit
        # PyYAML Loader/UnsafeLoader reference. Unknown expressions are not guessed.
        if (
            isinstance(loader, ast.Attribute)
            and isinstance(loader.value, ast.Name)
            and loader.value.id in aliases
            and loader.attr in {"Loader", "UnsafeLoader"}
        ):
            start, end = _span(loader, offsets)
            replacement = f"{loader.value.id}.SafeLoader".encode("utf-8")
            return [_Edit(start, end, replacement)]
        return []

    start, end = _span(call.func, offsets)
    attr_start = end - len(method.encode("utf-8"))
    return [_Edit(attr_start, end, safe_method.encode("utf-8"))]


def _tls_fix(call: ast.Call, offsets: list[int]) -> list[_Edit]:
    for keyword in call.keywords:
        if (
            keyword.arg == "verify"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is False
        ):
            start, end = _span(keyword.value, offsets)
            return [_Edit(start, end, b"True")]
    return []


def _cookie_fix(call: ast.Call, offsets: list[int], source_bytes: bytes) -> list[_Edit]:
    if _call_method(call) != "set_cookie" or not _is_sensitive_cookie_key(call):
        return []
    if len(call.args) > 2 or any(keyword.arg is None for keyword in call.keywords):
        return []

    edits: list[_Edit] = []
    present: dict[str, ast.AST] = {}
    for keyword in call.keywords:
        if keyword.arg in {"secure", "httponly"}:
            present[keyword.arg] = keyword.value

    missing: list[str] = []
    for name in ("secure", "httponly"):
        value = present.get(name)
        if value is None:
            missing.append(name)
        elif isinstance(value, ast.Constant) and value.value is False:
            start, end = _span(value, offsets)
            edits.append(_Edit(start, end, b"True"))
        elif not (isinstance(value, ast.Constant) and value.value is True):
            # Do not override a conditional or otherwise dynamic security setting.
            return []

    if missing:
        end_line = call.end_lineno
        end_column = call.end_col_offset
        if end_line is None or end_column is None:
            return []
        close = _offset(offsets, end_line, end_column) - 1
        if source_bytes[close:close + 1] != b")":
            return []
        prefix = b", " if call.args or call.keywords else b""
        additions = ", ".join(f"{name}=True" for name in missing).encode("utf-8")
        edits.append(_Edit(close, close, prefix + additions))
    return edits


def _sqlite_fstring_fix(
    call: ast.Call, cursor_names: set[str], source: str, offsets: list[int]
) -> list[_Edit]:
    if (
        not isinstance(call.func, ast.Attribute)
        or call.func.attr != "execute"
        or not isinstance(call.func.value, ast.Name)
        or call.func.value.id not in cursor_names
        or len(call.args) != 1
        or call.keywords
        or not isinstance(call.args[0], ast.JoinedStr)
    ):
        return []

    joined = call.args[0]
    formatted = [item for item in joined.values if isinstance(item, ast.FormattedValue)]
    if len(formatted) != 1:
        return []
    expression = formatted[0].value
    if not isinstance(expression, (ast.Name, ast.Attribute, ast.Subscript)):
        return []
    if formatted[0].conversion != -1 or formatted[0].format_spec is not None:
        return []

    prefix_parts: list[str] = []
    suffix_parts: list[str] = []
    before = True
    for item in joined.values:
        if isinstance(item, ast.FormattedValue):
            before = False
        elif isinstance(item, ast.Constant) and isinstance(item.value, str):
            (prefix_parts if before else suffix_parts).append(item.value)
        else:
            return []
    prefix = "".join(prefix_parts)
    suffix = "".join(suffix_parts)
    marker = "__CEDJSCAN_PARAMETER__"
    marked = prefix + marker + suffix
    pattern = re.compile(
        r"(?i)\b(?:where|and|or)\s+[a-z_][a-z0-9_.]*\s*=\s*(['\"]?)"
        + re.escape(marker)
        + r"\1(?=\s|$|[);,])"
    )
    match = pattern.search(marked)
    if match is None:
        return []

    quote = match.group(1)
    if quote:
        if not prefix.endswith(quote) or not suffix.startswith(quote):
            return []
        prefix = prefix[:-1]
        suffix = suffix[1:]
    new_sql = prefix + "?" + suffix
    expression_source = _source_segment(source, expression)
    if not expression_source:
        return []

    start, end = _span(joined, offsets)
    end_line = call.end_lineno
    end_column = call.end_col_offset
    if end_line is None or end_column is None:
        return []
    close = _offset(offsets, end_line, end_column) - 1
    if close < 0:
        return []
    return [
        _Edit(start, end, repr(new_sql).encode("utf-8")),
        _Edit(close, close, f", ({expression_source},)".encode("utf-8")),
    ]


def _apply_edits(source_bytes: bytes, edits: list[_Edit]) -> bytes | None:
    unique = {(edit.start, edit.end, edit.replacement): edit for edit in edits}
    ordered = sorted(unique.values(), key=lambda item: (item.start, item.end), reverse=True)
    previous_start = len(source_bytes) + 1
    updated = source_bytes
    for edit in ordered:
        if edit.start < 0 or edit.end < edit.start or edit.end > len(source_bytes):
            return None
        if edit.end > previous_start:
            return None
        updated = updated[:edit.start] + edit.replacement + updated[edit.end:]
        previous_start = edit.start
    return updated


def build_fix_plan(findings: list[Finding]) -> list[FilePatch]:
    """Build only narrow fixes that can be applied and verified by rescanning."""
    grouped: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        if finding.rule in {"DESER-001", "TLS-001", "SQLI-001", "COOKIE-001"}:
            grouped[finding.file].append(finding)

    patches: list[FilePatch] = []
    for filename, file_findings in sorted(grouped.items()):
        path = Path(filename)
        if path.is_symlink() or not path.is_file():
            continue
        try:
            original_bytes = path.read_bytes()
            has_bom = original_bytes.startswith(b"\xef\xbb\xbf")
            source = original_bytes.decode("utf-8-sig" if has_bom else "utf-8")
            tree = ast.parse(source, filename=filename)
        except (OSError, UnicodeError, SyntaxError, RecursionError, MemoryError):
            continue

        offsets = _line_offsets(source)
        yaml_aliases = _yaml_module_aliases(tree)
        sqlite_aliases = _sqlite_module_aliases(tree)
        cursor_names = _sqlite_cursor_names(tree, sqlite_aliases)
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
        edits: list[_Edit] = []
        selected: list[Finding] = []

        for finding in file_findings:
            candidates: list[_Edit] = []
            for call in calls:
                if call.lineno != finding.line:
                    continue
                if finding.rule == "DESER-001":
                    candidates = _yaml_fix(call, yaml_aliases, offsets)
                elif finding.rule == "TLS-001":
                    candidates = _tls_fix(call, offsets)
                elif finding.rule == "COOKIE-001":
                    candidates = _cookie_fix(call, offsets, source.encode("utf-8"))
                elif finding.rule == "SQLI-001":
                    candidates = _sqlite_fstring_fix(call, cursor_names, source, offsets)
                if candidates:
                    break
            if candidates:
                edits.extend(candidates)
                selected.append(finding)

        if not edits:
            continue
        source_bytes = source.encode("utf-8")
        updated_bytes = _apply_edits(source_bytes, edits)
        if updated_bytes is None or updated_bytes == source_bytes:
            continue
        try:
            updated = updated_bytes.decode("utf-8")
            ast.parse(updated, filename=filename)
        except (UnicodeError, SyntaxError, RecursionError, MemoryError):
            continue

        # Verify each proposed change against the real scanner before exposing it.
        try:
            with tempfile.TemporaryDirectory(prefix="cedjscan-fix-check-") as directory:
                temporary_path = Path(directory) / path.name
                temporary_path.write_bytes(
                    (b"\xef\xbb\xbf" if has_bom else b"") + updated_bytes
                )
                from .scanner import scan_directory

                verification = scan_directory(temporary_path)
        except (OSError, RecursionError, MemoryError):
            continue
        remaining = {(item.rule, item.line) for item in verification.findings}
        if any((item.rule, item.line) in remaining for item in selected):
            continue

        stored_bytes = (b"\xef\xbb\xbf" if has_bom else b"") + updated_bytes
        diff = "".join(
            difflib.unified_diff(
                source.splitlines(keepends=True),
                updated.splitlines(keepends=True),
                fromfile=f"a/{path.as_posix()}",
                tofile=f"b/{path.as_posix()}",
            )
        )
        patches.append(
            FilePatch(path, source, updated, stored_bytes, diff, tuple(selected))
        )
    return patches


def apply_fix_plan(patches: list[FilePatch]) -> list[Path]:
    """Write verified patches, replacing each file atomically."""
    written: list[Path] = []
    for patch in patches:
        path = patch.path
        mode = stat.S_IMODE(path.stat().st_mode)
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{path.name}.cedjscan-", dir=path.parent
        )
        temporary_path = Path(temporary_name)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(patch.updated_bytes)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary_path, mode)
            os.replace(temporary_path, path)
            written.append(path)
        except OSError:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
    return written
