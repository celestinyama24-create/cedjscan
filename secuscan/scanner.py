"""Compatibility alias for :mod:`cedjscan.scanner`."""
from importlib import import_module
import sys

_module = import_module("cedjscan.scanner")
sys.modules[__name__] = _module
