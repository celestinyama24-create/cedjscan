"""Compatibility alias for :mod:`cedjscan.data_exposure`."""
from importlib import import_module
import sys

_module = import_module("cedjscan.data_exposure")
sys.modules[__name__] = _module
