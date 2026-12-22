# VSac (Venom-Sac)

Dependency risk scanner for the [Gossamer Suite](https://github.com/TheVoidThatConsumes/gossamer-suite).

> **Status: early / 0.x.** VSac's local-scan tier (CVE scanning +
> slopsquatting detection), SBOM export, and the first digest-tier signals
> (CISA KEV + EPSS enrichment) are implemented and covered by a pytest
> suite (with CI). **OSSF Malicious Packages correlation, composite risk
> scoring/`--explain-score`, and license-compliance checking are not yet
> implemented.** See [Roadmap](#roadmap) before depending on this for
> anything beyond CVE/slopsquat scanning, enrichment, and SBOM export.

## What it does today

- `vsac refresh <target>` — fetches OSV vulnerability data and registry
  metadata for your project's dependencies into a local cache, plus
  KEV/EPSS enrichment for any CVEs found (CISA's Known Exploited
  Vulnerabilities catalog once, EPSS per CVE). The only command that
  touches the network. Exits `1` if any fetch failed (total or partial;
  the failures are also recorded in the cache and surface on the next
  scan), `2` if there is nothing to refresh or the manifest is a usage
  error.
- `vsac scan <target> [--json] [--gate SEVERITY]` — evaluates cached
  data and reports findings. **Never makes a network call**, by design —
  see [Design](#design-network-isolation) below.
- `vsac sbom <target> [--format cyclonedx|spdx]` — emits an SBOM
  (CycloneDX 1.7, or SPDX 2.3 JSON) from the dependency manifest, printed
  as JSON on stdout. **Never makes a network call**: license fields are
  best-effort enrichment from the refresh cache only, so a BOM works even
  before `refresh` has run.
- `vsac --version` / `python -m vsac` work from a checkout as well as an
  installed wheel.

Findings cover:
- **Known CVEs** (via [OSV](https://osv.dev)), with CVSS-derived severity
  scored exactly for v2, v3.x and v4.0 (v4 uses FIRST's MacroVector
  lookup plus mean-distance interpolation, exact arithmetic and half-up
  rounding, per the CVSS v4.0 spec)
- **Actively exploited CVEs** (CISA KEV), emitted as a separate HIGH
  finding with category `actively-exploited` and KEV provenance
- **EPSS probability** (FIRST.org), attached to the CVE finding as its
  own informational fields (`epss`, `epss_percentile`) with provenance.
  KEV and EPSS are never multiplied into CVSS or into each other
- **Outdated / stale dependencies** (advisory signals, not
  vulnerabilities; the OUTDATED signal is currently PyPI-only)
- **Slopsquatting** — package names matching patterns commonly seen in
  AI-hallucinated dependencies, plus registry-metadata signals: package
  age and release cadence, download counts where the registry provides
  them, maintainer/author identity and change, provenance/trusted-
  publishing indicators where exposed, edit distance to popular package
  names, and exact-vs-normalized name collisions. Each contributing
  signal is listed on the finding (`signals`: name + observation), never
  collapsed into one opaque score; a name missing from the registry stays
  the strongest signal
- **Lookup/coverage signals** — refresh failures, unusable or expired
  cache entries, unpinned dependencies OSV cannot assess, and packages
  missing from the cache. Missing KEV/EPSS data is *not* one of these:
  it is optional enrichment, so it never produces a coverage gap

## Install

```bash
pip install vsac
```

## Usage

```bash
# From a project directory (auto-detects ALL of: requirements.txt,
# pyproject.toml, package.json/package-lock.json, Cargo.toml/Cargo.lock):
vsac refresh .
vsac scan .
vsac scan . --gate MEDIUM --json
vsac sbom .                          # CycloneDX 1.7 JSON on stdout
vsac sbom requirements.txt --format spdx   # or SPDX 2.3 JSON

# Or point at a specific file:
vsac refresh requirements.txt
vsac scan pyproject.toml --json
vsac scan package-lock.json
```

Manifest support:
- **PyPI**: `requirements*.txt`, `pyproject.toml` PEP 621
  `[project.dependencies]`. Poetry-style pyproject is recognized but
  declined (reported as a non-scored finding, not crashed on).
  Python 3.10 note: stdlib `tomllib` only exists on 3.11+; install the
  `tomli` backport to parse TOML manifests there (otherwise they are an
  explicit parse error, never a silently empty scan).
- **npm**: `package-lock.json` (preferred) or `package.json`.
- **rust**: `Cargo.lock` (preferred) or `Cargo.toml`.

A directory containing several ecosystems is scanned across all of them.

Range-only specs (`jsonschema>=4.20,<5.0`) or unpinned lines: `scan` and
`refresh` resolve the concrete version from the running environment
(`importlib.metadata`) by default, because OSV matches exact versions and
the suite self-audit runs VSac where the dependencies are installed.
`--no-resolve-installed` opts out. If the package is not installed, the
dependency stays unpinned and produces a non-scored lookup error — never a
fake clean result.

## Exit codes

`vsac scan`:

- `0` — no finding at or above `--gate` (default `HIGH`), and nothing
  non-scored.
- `1` — any non-scored finding (coverage-gap, declined manifest, unusable/
  expired cache entry, unpinned dependency) **or** any scored finding at
  or above `--gate`. Non-scored findings fail closed regardless of the
  gate.
- `2` — usage/parse error (nothing to scan).

`vsac refresh`: `0` success, `1` any fetch failure, `2` usage/parse error.
`vsac sbom`: `0` success, `2` manifest/usage error (its stdout is the BOM,
not a finding envelope). See `DECISIONS.md` for the full rationale.

## Design: network isolation

`vsac scan` never makes a live network call, full stop — not even to
OSV, CISA, or FIRST.org. All vulnerability, registry, and KEV/EPSS data
comes from a local cache, written only by the separate `vsac refresh`
command. This is deliberate and tested: plain `import vsac` does not
load `requests` at all; it's only pulled in when `refresh` is explicitly
invoked. Cache entries are versioned, validated on read, and expire
after 30 days (a refresh is required rather than silently trusting
stale data). Enrichment lives in its own `KEV.json`/`EPSS.json` cache
documents under the same rules; an expired or malformed enrichment entry
is reported as an INFO lookup-error, never read as "not exploited" or
"EPSS 0".

## Development

```bash
python -m pip install -e ".[dev]"
python -m pytest -q
```

The suite covers every fixed finding, validates `scan --json` output
against the Gossamer finding-envelope schema, and builds/smoke-tests the
wheel. CI runs it on Python 3.10–3.14 plus a wheel build. Release steps
are in [RELEASING.md](RELEASING.md).

## Roadmap

Per the Gossamer Suite's design ledger, in order:
1. ~~Local CVE scanning (OSV-derived local cache)~~ done
2. ~~Slopsquatting detection (name patterns + registry-metadata signals)~~ done
3. ~~SBOM generation (CycloneDX 1.7 / SPDX 2.3)~~ done
4. Digest tier: ~~CISA KEV + EPSS enrichment~~ done; OSSF Malicious
   Packages correlation, composite risk scoring, `--explain-score`
   still pending
5. License compliance (advisory-only)

## Credit

VSac's dependency-file parsers and slopsquatting heuristics are ported
from [XBOM](https://github.com/TheVoidThatConsumes/XBOM) (CC0 1.0 —
no attribution required, credited here as a courtesy).

## License

Apache License, Version 2.0. See [LICENSE](LICENSE).
