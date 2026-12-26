"""Compatibility namespace for imports from the historical `secuscan` package.

The implementation now lives in :mod:`cedjscan`. This module aliases each
public submodule so existing integrations keep working without maintaining a
second copy of the scanner.
"""
from __future__ import annotations

from importlib import import_module
import sys

from cedjscan import __version__

_COMPAT_MODULES = (
    "access_control",
    "baseline",
    "call_rules",
    "cli",
    "data_exposure",
    "dependency_audit",
    "history",
    "i18n",
    "i18n_extra",
    "report",
    "report_pdf",
    "rule_constants",
    "sarif",
    "scanner",
    "severity",
    "web",
)

for _module_name in _COMPAT_MODULES:
    _module = import_module(f"cedjscan.{_module_name}")
    sys.modules[f"{__name__}.{_module_name}"] = _module
    setattr(sys.modules[__name__], _module_name, _module)

del _module_name, _module
