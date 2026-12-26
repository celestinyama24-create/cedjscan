"""Compatibility alias for :mod:`cedjscan.call_rules`."""
from importlib import import_module
import sys

_module = import_module("cedjscan.call_rules")
sys.modules[__name__] = _module
