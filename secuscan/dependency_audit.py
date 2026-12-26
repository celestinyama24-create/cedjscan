"""Compatibility alias for :mod:`cedjscan.dependency_audit`."""
from importlib import import_module
import sys

_module = import_module("cedjscan.dependency_audit")
sys.modules[__name__] = _module
