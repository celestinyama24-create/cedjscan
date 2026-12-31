"""Enforce cyclomatic complexity and function-size limits with the Python AST."""
from __future__ import annotations

import argparse
import ast
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class FunctionMetric:
    path: str
    name: str
    line: int
    lines: int
    complexity: int


class _ComplexityCounter(ast.NodeVisitor):
    def __init__(self) -> None:
        self.complexity = 1

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:  # noqa: N802
        return

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:  # noqa: N802
        return

    def visit_Lambda(self, node: ast.Lambda) -> None:  # noqa: N802
        return

    def visit_ClassDef(self, node: ast.ClassDef) -> None:  # noqa: N802
        return

    def visit_If(self, node: ast.If) -> None:  # noqa: N802
        self.complexity += 1
        self.generic_visit(node)

    def visit_For(self, node: ast.For) -> None:  # noqa: N802
        self.complexity += 1
        self.generic_visit(node)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:  # noqa: N802
        self.complexity += 1
        self.generic_visit(node)

    def visit_While(self, node: ast.While) -> None:  # noqa: N802
        self.complexity += 1
        self.generic_visit(node)

    def visit_IfExp(self, node: ast.IfExp) -> None:  # noqa: N802
        self.complexity += 1
        self.generic_visit(node)

    def visit_BoolOp(self, node: ast.BoolOp) -> None:  # noqa: N802
        self.complexity += max(0, len(node.values) - 1)
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:  # noqa: N802
        self.complexity += 1
        self.generic_visit(node)

    def visit_comprehension(self, node: ast.comprehension) -> None:  # noqa: N802
        self.complexity += 1 + len(node.ifs)
        self.generic_visit(node)

    def visit_Match(self, node: ast.Match) -> None:  # noqa: N802
        for case in node.cases:
            is_wildcard = isinstance(case.pattern, ast.MatchAs) and case.pattern.name is None
            if not is_wildcard:
                self.complexity += 1
            if case.guard is not None:
                self.complexity += 1
        self.generic_visit(node)


def _function_metrics(path: Path, source: str) -> list[FunctionMetric]:
    tree = ast.parse(source, filename=str(path))
    metrics: list[FunctionMetric] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        counter = _ComplexityCounter()
        for statement in node.body:
            counter.visit(statement)
        start = min(
            [node.lineno, *(decorator.lineno for decorator in node.decorator_list)]
        )
        end = node.end_lineno or node.lineno
        metrics.append(
            FunctionMetric(
                path=path.as_posix(),
                name=node.name,
                line=start,
                lines=end - start + 1,
                complexity=counter.complexity,
            )
        )
    return metrics


def collect_metrics(root: Path) -> list[FunctionMetric]:
    metrics: list[FunctionMetric] = []
    for path in sorted(root.rglob("*.py")):
        if any(part in {".git", ".venv", "__pycache__"} for part in path.parts):
            continue
        try:
            source = path.read_text(encoding="utf-8")
            metrics.extend(_function_metrics(path, source))
        except (OSError, UnicodeError, SyntaxError) as exc:
            raise RuntimeError(f"Impossible de mesurer {path}: {exc}") from exc
    return metrics


def violations(
    metrics: list[FunctionMetric],
    *,
    max_complexity: int = 15,
    max_lines: int = 100,
) -> list[str]:
    failures = []
    for metric in metrics:
        if metric.complexity > max_complexity:
            failures.append(
                f"{metric.path}:{metric.line} {metric.name}: complexité "
                f"{metric.complexity} > {max_complexity}"
            )
        if metric.lines > max_lines:
            failures.append(
                f"{metric.path}:{metric.line} {metric.name}: "
                f"{metric.lines} lignes > {max_lines}"
            )
    return failures


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path, nargs="?", default=Path("cedjscan"))
    parser.add_argument("--max-complexity", type=int, default=15)
    parser.add_argument("--max-lines", type=int, default=100)
    args = parser.parse_args()
    metrics = collect_metrics(args.root)
    failures = violations(
        metrics,
        max_complexity=args.max_complexity,
        max_lines=args.max_lines,
    )
    print(
        f"Fonctions contrôlées : {len(metrics)} ; "
        f"complexité maximale : {args.max_complexity} ; "
        f"longueur maximale : {args.max_lines} lignes."
    )
    if failures:
        print("\n".join(failures))
        print(f"ÉCHEC : {len(failures)} violation(s).")
        return 1
    print("SUCCÈS : toutes les fonctions respectent les seuils.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
