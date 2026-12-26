"""Compatibility alias for :mod:`cedjscan.severity`."""
from importlib import import_module
import sys

_module = import_module("cedjscan.severity")
sys.modules[__name__] = _module
