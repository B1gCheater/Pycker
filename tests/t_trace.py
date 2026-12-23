"""Imports that the static --trim scan cannot see.

A plain `--trim` build keeps the pyd `_zoneinfo` but drops the pure-Python
`zoneinfo` package that its C initialization imports, and it cannot see the
runtime string passed to importlib.import_module(). Feeding a
PYCKER_TRACE_IMPORTS recording back with `--trim --imports <file>` fixes both.
"""
import importlib

colorsys = importlib.import_module("colorsys")
assert colorsys.rgb_to_hsv(1.0, 0.0, 0.0) == (0.0, 1.0, 1.0)

import _zoneinfo  # C init imports zoneinfo._common / zoneinfo._tzpath

print("trace ok")
