# VSac (Venom-Sac)

Dependency risk scanner for the [Gossamer Suite](https://github.com/TheVoidThatConsumes/gossamer-suite).

> **Status: early / 0.x.** VSac's local-scan tier (CVE scanning +
> slopsquatting detection), SBOM export, the first digest-tier signals
> (CISA KEV + EPSS enrichment), the digest-tier consumer for signed
> threat-feed snapshots (`--digest`), and license compliance
> (`vsac licenses`) are implemented and covered by a pytest suite (with
> CI). The threat feed itself is a separate track
> (`gossamer-threat-feed`), not part of this repo. **OSSF Malicious
> Packages correlation and composite risk scoring/`--explain-score` are
> not yet implemented.** See
> [Roadmap](#roadmap) before depending on this for anything beyond
> CVE/slopsquat scanning, enrichment, snapshot matching, SBOM export, and
> license checking.

## What it does today

- `vsac refresh <target>` — fetches OSV vulnerability data and registry
  metadata for your project's dependencies into a local cache, plus
  KEV/EPSS enrichment for any CVEs found (CISA's Known Exploited
  Vulnerabilities catalog once, EPSS per CVE). The only command that
  touches the network. Exits `1` if any fetch failed (total or partial;
  the failures are also recorded in the cache and surface on the next
  scan), `2` if there is nothing to refresh or the manifest is a usage
  error.
- `vsac scan <target> [--json] [--gate SEVERITY] [--digest SNAPSHOT]` —
  evaluates cached data and reports findings. **Never makes a network
  call**, by design — see [Design](#design-network-isolation) below.
  `--digest` additionally matches packages against a signed, local
  threat-feed snapshot (see [Digest-tier snapshot](#digest-tier-snapshot---digest)).
  Known-vulnerability findings carry a `reachability` annotation by
  default (disable with `--no-reachability`).
- `vsac sbom <target> [--format cyclonedx|spdx]` — emits an SBOM
  (CycloneDX 1.7, or SPDX 2.3 JSON) from the dependency manifest, printed
  as JSON on stdout. **Never makes a network call**: license fields are
  best-effort enrichment from the refresh cache only, so a BOM works even
  before `refresh` has run.
- `vsac licenses <target> [--project-license SPDX] [--allow SPDX,...]
  [--deny SPDX,...] [--json] [--gate SEVERITY]` — license-compliance check
  over the same offline cache: normalizes every dependency's declared
  license and compares it with the project's own (detected from
  pyproject.toml/package.json/README, or given explicitly). **Never makes
  a network call.**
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
- **Reachability annotation** (heuristic, offline) on known-vulnerability
  findings: whether the project's source imports the vulnerable package
  (`reachable` / `not_found` / `unknown`) with bounded `file:line`
  evidence. It never changes a CVE's severity: `not_found` is not proof
  (transitive, dynamically imported, or differently-named modules defeat
  the heuristic). `--no-reachability` turns it off on `scan`
- **Outdated / stale dependencies** (advisory signals, not
  vulnerabilities; the OUTDATED signal is currently PyPI-only)
- **Slopsquatting** — package names matching patterns commonly seen in
  AI-hallucinated dependencies, plus registry-metadata signals: package
  age and release cadence (recency-gated), download counts where the
  registry provides them, maintainer/author identity and change,
  provenance/trusted-publishing indicators where exposed, edit distance
  to popular package names, and exact-vs-normalized name collisions.
  Each contributing signal is listed on the finding (`signals`: name +
  observation), never collapsed into one opaque score; a name missing
  from the registry stays the strongest signal. Severity follows the
  signals: proven absence or a name-based signal is HIGH, a lone weak
  metadata signal is MEDIUM, two or more metadata signals are HIGH
- **Threat-feed snapshot matches** (`--digest`) — packages matching a
  signed snapshot entry by ecosystem + normalized name + exact version
  (or artifact digest), reported with the entry's own severity, id,
  summary and source, as `known-vulnerability` or (when the entry says
  so) `malicious-package`
- **Lookup/coverage signals** — refresh failures, unusable or expired
  cache entries, unpinned dependencies OSV cannot assess, and packages
  missing from the cache. Missing KEV/EPSS data is *not* one of these:
  it is optional enrichment, so it never produces a coverage gap
- **License compliance** (`vsac licenses`) — each dependency's declared
  license normalized to SPDX-ish ids and classified against the project
  license: `license-conflict` MEDIUM for an incompatible copyleft or
  explicitly denied license, LOW for a review (weak copyleft such as LGPL,
  or MPL/EPL when not on the allowlist, an unlisted license, or copyleft
  under an Unknown project license), and an INFO `lookup-error` when
  metadata is missing or unusable (never assumed permissive)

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
vsac scan . --no-reachability
vsac scan . --digest threat-feed-snapshot.json --allowed-signers allowed_signers
vsac sbom .                          # CycloneDX 1.7 JSON on stdout
vsac sbom . --reachability           # annotate components with import reachability
vsac sbom requirements.txt --format spdx   # or SPDX 2.3 JSON
vsac licenses .                      # license compliance from the cache
vsac licenses . --project-license MIT --deny GPL-3.0-only --gate MEDIUM
vsac licenses . --allow MPL-2.0 --json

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
not a finding envelope).
`vsac licenses`: the same convention as `vsac scan` (`0` clean under
`--gate`, `1` for a non-scored finding or a scored finding at/above the
gate, `2` usage/parse error). See `DECISIONS.md` for the full rationale.

## Digest-tier snapshot (`--digest`)

`vsac scan <target> --digest <snapshot>` is the consumer side of the digest
tier: it matches scanned packages against entries in a locally stored
threat-feed snapshot. It stays offline (the snapshot is a local file) and is
entirely opt-in: without `--digest`, behavior is unchanged.

The snapshot format is provisional and owned by the threat-feed track
(`gossamer-threat-feed`); the consumer-side validation is VSac's:

```json
{
  "format_version": 1,
  "generated_at": "2026-12-22T00:00:00Z",
  "entries": [
    {
      "ecosystem": "PyPI", "name": "requests", "version": "2.31.0",
      "digest": "sha256:<64 hex>", "severity": "HIGH",
      "id": "VS-FEED-0001", "summary": "…", "source": "…",
      "category": "known-vulnerability"
    }
  ]
}
```

- **Strict validation.** `format_version` is required (a newer version is
  refused, never guessed at), every field is type-checked, strings are
  capped at 4096 characters, entries at 100 000 and the file at 64 MiB.
  Digests are canonicalized to lowercase bare sha256 hex (`sha256:` prefix
  and uppercase accepted on input). Unknown fields are preserved but
  ignored. One malformed entry rejects the whole document.
- **Signed, or explicitly not.** The document's detached OpenSSH signature
  is `<snapshot>.sig`, verified with:

  ```bash
  ssh-keygen -Y verify -f allowed_signers -I <principal> -n file \
      -s snapshot.json.sig < snapshot.json
  ```

  `--allowed-signers FILE` provides the trust anchor; the principal
  defaults to the first principal in that file and can be set with
  `--signer-identity`. Without an allowed_signers file the scan refuses to
  use the snapshot unless you pass `--allow-unsigned` (insecure, meant for
  local testing). A missing `ssh-keygen`, missing `.sig`, bad signature, or
  verifier timeout fails closed with exit `2`; a signature is never assumed
  good.
- **Expiry.** A snapshot whose `generated_at` is older than 30 days (the
  same freshness window as the cache) is refused with exit `2`, as is one
  dated more than a day in the future. Stale threat intel is never silently
  trusted as current.
- **Matching.** An entry matches when ecosystem and normalized package name
  are equal and versions are exactly equal (no semver normalization), or
  when an artifact digest matches the entry's sha256. Each match becomes a
  finding carrying the entry's severity/id/summary and source; no match
  produces no finding. Snapshot findings are scored, so `--gate` applies
  normally. Manifest scanning has no artifact digests yet, so digest
  matching is currently a library-level capability.
- `vsac sbom` does not take `--digest`: its stdout is the BOM document, not
  a findings envelope, and CycloneDX and SPDX 2.3 have no common
  vulnerability channel (see `DECISIONS.md` §19).

## License compliance (`vsac licenses`)

`vsac licenses <target>` checks the licenses of your dependencies against
your project's own license, entirely offline from the `vsac refresh` cache
(same cache, same validation, no network calls).

- **Normalization.** Each dependency's declared license comes from cached
  registry metadata: PyPI `info.license` / `license_expression` plus
  `License ::` Trove classifiers, npm `license`/`licenses` (string, legacy
  object, or list), crates.io per-version `license`. Values are folded to
  SPDX-ish ids; real SPDX expressions (`MIT OR Apache-2.0`, `AND`, `WITH`
  exceptions, parentheses) are parsed, and word forms like
  `GPL-3.0 or later` fold to `GPL-3.0-or-later`; a version-less
  `GPL or later` stays the family id `GPL` (never a guess at 3.0).
  Several independent declarations become `Multiple (...)`, treated as
  AND (comply with all), never as an assumed choice. In a non-expression
  list, `/` and `|` mean OR, `,` and `;` mean AND. Missing, empty or
  unreadable metadata is `Unknown` — never assumed permissive; an
  unparseable operand is kept as `Unknown` rather than dropped, and
  hitting a metadata bound forces a conservative Unknown instead of
  discarding the tail.
- **Classification.** Permissive ids on the allowlist (MIT, Apache-2.0,
  BSD-2/3-Clause, ISC, 0BSD, PSF-2.0, MPL-2.0) are allowed. Strong
  copyleft (GPL/AGPL/SSPL) against a non-copyleft project license is a
  conflict; weak copyleft (LGPL always, and MPL/EPL/CDDL when not on the
  allowlist) is a review, not a conflict; a copyleft dependency under an
  Unknown project license is a review, not a hard conflict. An `OR` is
  satisfied by any allowed branch; an `AND` is as bad as its worst branch.
- **Project license.** Detected from `pyproject.toml` (`license` string,
  `{text = ...}` table, classifiers), then `package.json`, then a README
  license section. `--project-license SPDX` overrides it; the default is
  `Unknown`.
- **Allow/deny.** `--allow` extends the default allowlist; `--deny` wins
  over it. Entries are exact SPDX ids, except family roots (GPL, AGPL,
  LGPL, BSD, MPL, EPL, SSPL, CDDL, CPL, Apache), which match their whole
  family: `--deny GPL` denies `GPL-3.0-only`, `--deny BSD` covers both BSD
  clauses, while `--deny MIT` does not cover `MIT-0`. The same rule applies
  to `--allow`.
- **Version matching.** npm and crates.io metadata is matched to the exact
  requested version. A missing version is `Unknown` — another version's
  (or npm's top-level/latest) license is never borrowed for it.
- **Known limitation.** PyPI's JSON API is per-project, and its `info`
  block describes the latest release, so a pinned PyPI dependency's cached
  license may belong to a newer version. It is reported as advisory data,
  not per-version proof; npm and crates.io do carry per-version licenses.
- **Findings and exit codes.** Conflicts are MEDIUM `license-conflict`,
  reviews LOW `license-conflict`, unknown metadata INFO `lookup-error`.
  The findings are scored, so the default `--gate HIGH` reports but does
  not fail; `--gate MEDIUM`/`--gate INFO` makes them block. A package
  missing from the cache is a non-scored `coverage-gap` (fail closed),
  exactly like `scan`.

## Design: network isolation

`vsac scan` never makes a live network call, full stop — not even to
OSV, CISA, or FIRST.org. All vulnerability, registry, and KEV/EPSS data
comes from a local cache, written only by the separate `vsac refresh`
command; `--digest` reads a local snapshot file and, for its signature,
runs the local `ssh-keygen` binary (not a network call). This is
deliberate and tested: plain `import vsac` does not load `requests` at
all; it's only pulled in when `refresh` is explicitly invoked. Cache
entries are versioned, validated on read, and expire after 30 days (a
refresh is required rather than silently trusting stale data). Enrichment lives in its own `KEV.json`/`EPSS.json` cache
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
4. Digest tier: ~~CISA KEV + EPSS enrichment~~ done; ~~signed
   threat-feed snapshot consumer (`--digest`)~~ done (consumer side —
   the feed itself is the separate `gossamer-threat-feed` track); OSSF
   Malicious Packages correlation, composite risk scoring,
   `--explain-score` still pending
5. ~~License compliance (advisory-only)~~ done (`vsac licenses`)

## Credit

VSac's dependency-file parsers and slopsquatting heuristics are ported
from [XBOM](https://github.com/TheVoidThatConsumes/XBOM) (CC0 1.0 —
no attribution required, credited here as a courtesy).

## License

Apache License, Version 2.0. See [LICENSE](LICENSE).
