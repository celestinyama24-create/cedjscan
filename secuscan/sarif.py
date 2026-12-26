"""Compatibility alias for :mod:`cedjscan.sarif`."""
from importlib import import_module
import sys

_module = import_module("cedjscan.sarif")
sys.modules[__name__] = _module
