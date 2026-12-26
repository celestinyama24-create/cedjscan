"""Compatibility alias for :mod:`cedjscan.report_pdf`."""
from importlib import import_module
import sys

_module = import_module("cedjscan.report_pdf")
sys.modules[__name__] = _module
