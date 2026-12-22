# Releasing VSac

## Version

`vsac/_version.py` is the **single source** of the version:
`__version__ = "x.y.z"`. `pyproject.toml` reads it dynamically
(`[tool.setuptools.dynamic]`), and `vsac --version`, the SBOM metadata,
and the crates.io User-Agent all read the same attribute. Never edit a
version anywhere else.

## Pre-release checklist

1. `git status --porcelain` is clean.
2. `python -m pytest -q` is green locally (CI runs the same suite on
   Python 3.10–3.14).
3. `python -m vsac --version` prints the intended version.
4. Update the changelog section of the GitHub release notes (there is no
   in-repo changelog yet).

## Cut a release

```bash
# 1. Bump the single version source
$EDITOR vsac/_version.py

# 2. Verify + build
python -m pytest -q
python -m build                     # sdist + wheel in dist/

# 3. Smoke-test the wheel in a clean venv
python -m venv /tmp/vsac-release-venv
/tmp/vsac-release-venv/bin/pip install dist/vsac-*.whl
/tmp/vsac-release-venv/bin/vsac --version
/tmp/vsac-release-venv/bin/python -m vsac --help

# 4. Commit, tag, push
git add vsac/_version.py
git commit -m "release: vX.Y.Z"
git tag -a vX.Y.Z -m "VSac X.Y.Z"
git push origin main --tags

# 5. Publish the artifacts (PyPI credentials required)
python -m twine upload dist/*
```

CI builds and smoke-tests the wheel on every push/PR; the release job is
deliberately manual so publishing credentials never live in the repo.
