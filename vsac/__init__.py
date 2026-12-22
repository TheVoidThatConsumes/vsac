"""
vsac — the Gossamer Suite's dependency risk and threat-correlation tool.

Deliberately does NOT eagerly import `refresh` here: refresh.py is the
only module allowed to `import requests`, and importing vsac itself
(e.g. `import vsac`) should never pull that in. `from vsac import
refresh` still works fine as an explicit, opt-in import -- it's just
not pre-loaded as a package attribute, so it's correctly left out of
__all__ below rather than listed-but-absent.

`cli` is likewise not imported eagerly: it is an entry-point module, and
importing it from the package __init__ makes `python -m vsac.cli` emit a
runpy RuntimeWarning ("found in sys.modules ... prior to execution").
`from vsac import cli` and the `vsac` console script still work.
"""

from ._version import __version__
from . import cache
from . import cvss
from . import digest
from . import licenses
from . import reachability
from . import scan
from . import slopsquat
from . import parsers
from . import sbom
from . import schema

__all__ = ["__version__", "cache", "cvss", "digest", "licenses", "reachability",
           "scan", "slopsquat", "parsers", "sbom", "schema"]
