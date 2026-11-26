"""Load the MemDiver plugins from stock Volatility or from MemDiver.

Use ``memdiver vol3 plugin-dir`` to find the directory to pass to
``vol -p``. Volatility loads the files as ``volatility3.plugins.*``.
MemDiver imports them as ``memdiver.vol3plugins``.

At module level, use the Python 3.8 standard library, ``volatility3``
and relative imports inside this package. Load MemDiver and optional
dependencies only when needed. The import rule is checked by
``tests/test_vol3plugins_import_rules.py``.

Class paths: Volatility saves a layer as ``<module>.<class>`` and finds it again only through
``sys.modules``. A layer class therefore needs one name in both contexts. ``msl_layer.py``
gives its layers the vol-side name ``volatility3.plugins.msl_layer`` even when MemDiver
imports it as ``memdiver.vol3plugins.msl_layer``, so a config saved either way replays
under ``vol -p <this dir> -c config.json``. Any new layer module here needs the same.
"""
