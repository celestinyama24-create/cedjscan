"""Compatibility alias for :mod:`cedjscan.report`."""
from importlib import import_module
import sys

_module = import_module("cedjscan.report")
sys.modules[__name__] = _module
