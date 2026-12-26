"""Compatibility alias for :mod:`cedjscan.rule_constants`."""
from importlib import import_module
import sys

_module = import_module("cedjscan.rule_constants")
sys.modules[__name__] = _module
