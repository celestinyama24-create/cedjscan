"""Compatibility alias for :mod:`cedjscan.i18n`."""
from importlib import import_module
import sys

_module = import_module("cedjscan.i18n")
sys.modules[__name__] = _module
