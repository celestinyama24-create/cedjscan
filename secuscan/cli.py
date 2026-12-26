"""Compatibility alias for :mod:`cedjscan.cli`."""
from importlib import import_module
import sys

_module = import_module("cedjscan.cli")
sys.modules[__name__] = _module
