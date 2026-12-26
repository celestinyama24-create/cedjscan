"""Compatibility alias for :mod:`cedjscan.web`."""
from importlib import import_module
import sys

_module = import_module("cedjscan.web")
sys.modules[__name__] = _module
