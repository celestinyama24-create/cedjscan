"""Compatibility alias for :mod:`cedjscan.i18n_extra`."""
from importlib import import_module
import sys

_module = import_module("cedjscan.i18n_extra")
sys.modules[__name__] = _module
