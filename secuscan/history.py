"""Compatibility alias for :mod:`cedjscan.history`."""
from importlib import import_module
import sys

_module = import_module("cedjscan.history")
sys.modules[__name__] = _module
