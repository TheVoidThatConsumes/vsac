"""SBOM regressions: VS-17 (purl/namespace identifiers), plus dedupe end-to-end."""

from __future__ import annotations

import io
import json
import contextlib
from pathlib import Path
from urllib.parse import urlsplit

from vsac import cli, sbom


def test_vs17_scoped_npm_purl_is_encoded():
    purl = sbom._purl("@scope/pkg", "1.0.0", "npm")
    assert purl == "pkg:npm/%40scope/pkg@1.0.0"
    assert "@" not in purl.split("pkg:npm/", 1)[1].split("@1.0.0")[0]


def test_vs17_pypi_purl_is_pep503_normalized():
    assert sbom._purl("my_package", "1.0.0", "PyPI") == "pkg:pypi/my-package@1.0.0"
    assert sbom._purl("My.Package", "1.0.0", "PyPI") == "pkg:pypi/my-package@1.0.0"


def test_vs17_spdx_namespace_is_a_valid_uri_for_spaced_dir(tmp_path):
    doc = sbom.build_sbom([], ecosystem="PyPI", product_name="proj space", fmt="spdx", cache_dir=tmp_path)
    namespace = doc["documentNamespace"]
    assert " " not in namespace
    parsed = urlsplit(namespace)
    assert parsed.scheme == "https" and parsed.netloc == "spdx.org"
    assert parsed.path.startswith("/spdxdocs/proj-space-")


def test_vs17_spdx_external_ref_uses_encoded_purl(tmp_path):
    doc = sbom.build_sbom([("@scope/pkg", "1.0.0")], ecosystem="npm", product_name="proj",
                          fmt="spdx", cache_dir=tmp_path)
    refs = [p for p in doc["packages"] if p["name"] == "@scope/pkg"][0]["externalRefs"]
    assert refs[0]["referenceLocator"] == "pkg:npm/%40scope/pkg@1.0.0"


def test_vs13_cli_sbom_dedupes_duplicate_requirements(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text("requests==2.31.0\n" * 3)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = cli.main(["sbom", str(project), "--cache-dir", str(tmp_path / "cache")])
    assert code == 0
    doc = json.loads(out.getvalue())
    assert len(doc["components"]) == 1


def test_vs13_cli_scan_dedupes_duplicate_requirements(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    (project / "requirements.txt").write_text("requests==2.31.0\n" * 3)
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        cli.main(["scan", str(project), "--cache-dir", str(tmp_path / "cache"), "--json"])
    report = json.loads(out.getvalue())
    assert len(report["findings"]) == 1  # one coverage-gap, not three


# ---------------------------------------------------------------- VS-28

def test_vs28_npm_purl_is_lowercased():
    assert sbom._purl("@Scope/Pkg", "1.0.0", "npm") == "pkg:npm/%40scope/pkg@1.0.0"
