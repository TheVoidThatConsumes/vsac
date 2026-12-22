"""
vsac/_version.py — the single source of truth for VSac's version.

pyproject.toml reads this attribute at build time
([tool.setuptools.dynamic] version = {attr = "vsac._version.__version__"}),
and every runtime consumer (CLI --version, SBOM metadata, crates.io
User-Agent) imports it from here. Never hard-code a version literal
anywhere else in the package.
"""

__version__ = "0.3.0"
