"""Compatibility alias for :mod:`cedjscan.access_control`."""
from importlib import import_module
import sys

_module = import_module("cedjscan.access_control")
sys.modules[__name__] = _module
