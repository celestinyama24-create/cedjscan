"""Compatibility alias for :mod:`cedjscan.baseline`."""
from importlib import import_module
import sys

_module = import_module("cedjscan.baseline")
sys.modules[__name__] = _module
