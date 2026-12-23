# VSac — Decisions

> Provenance note: this file was reconstructed from the decision records
> embedded in the module docstrings (scan.py, refresh.py, cache.py,
> parsers.py, schema.py, cli.py, slopsquat.py) and the README's exit-code
> contract, because the original DECISIONS.md did not exist in the repo
> while ~20 code sites referenced it. Nothing here is new policy — each
> entry states the locked behavior the code already enforces, and names
> the enforcing site. If a future change updates one of these decisions,
> update BOTH this file and the corresponding docstring.

## 1. Offline-first: `vsac scan` must never touch the network

Not even indirectly. Every fetch function that xbom's `scan_one_package`
called inline now lives in `vsac/refresh.py`, the network-only cache
writer. `vsac scan` is a pure reader of what `refresh` already wrote via
`vsac.cache`. `requests` is the accepted stdlib-first exception, scoped
to exactly `refresh.py`.

- Enforcing sites: `refresh.py` (module docstring), `cache.py` (module
  docstring: "sole boundary between `vsac refresh` (the only writer) and
  `vsac scan` (a reader only)"), `scan.py` (module docstring: "no
  network calls, ever").

## 2. Refresh/scan separation was the fix, not a conditional skip

xbom's violation was *interleaving* fetch + finding logic in one
function. The fix is a full separation of modules, not a runtime check.
Consequence: the per-package ThreadPoolExecutor is gone — it existed
only to parallelize network round-trips.

- Enforcing sites: `scan.py` module docstring.

## 3. coverage-gap: cache incompleteness is a build-breaking condition

Locked, not up for re-litigation as "just treat it like an error":

- `coverage-gap` is **not a severity-scale finding**. It is excluded
  from any aggregate/rollup score and forces a non-zero exit independent
  of every other finding in the scan.
- Its definition is narrow: **"package not in cache"** — a
  cache-completeness concept. It must not be reused for other
  "could not run" conditions (see §5).
- On the envelope: the finding carries `severity: INFO` only to satisfy
  the schema's required field, and is marked `non_scored: true` so the
  controller's fail-closed gate treats it correctly. Consumers key off
  `non_scored`, never off the INFO value.

- Enforcing sites: `scan.py` (module docstring), `schema.py`
  (`_is_non_scored`, `_severity_for`), `cli.py` (exit 1 on any
  coverage-gap or non-scored finding regardless of `--gate`).

## 4. lookup-error: two distinct conditions, two different treatments

- **Refresh failure** (the cache records that an OSV/registry fetch WAS
  attempted and failed): a real severity — MEDIUM, not INFO — because
  it blocks a real assessment and shouldn't be ignorable as pure noise.
  Scored; participates in the gate normally.
- **Declined manifest** (the manifest was recognized but refused by
  policy; no packages were ever extracted): the synthetic finding is a
  `lookup_error` whose `declined_manifest` marker makes it
  `non_scored: true`. The manifest was refused, so no real assessment
  happened — fail closed, like coverage-gap, even though the category is
  different.
- **Unusable cached data** (entry is malformed, from an incompatible
  cache format, or older than `MAX_ENTRY_AGE_DAYS`): `lookup_error` with
  `cache_invalid`, `non_scored: true`. We have data but cannot trust it,
  so it must never evaluate as clean.
- **Unpinned dependency** (no exact version): OSV cannot answer a
  version-specific question. The refresh records `osv_status:
  "unpinned"` (never a fake `"ok"`), and scan emits a `lookup_error`
  with `unpinned`, `non_scored: true`.

- Enforcing sites: `schema.py` (`_is_non_scored`), `cli.py`,
  `cache.py` (`_validate_entry`), `refresh.py` (`_fetch_osv`).

## 5. Manifest-format coverage addendum

Locked scope for `parse_pyproject` (`parsers.py`):

- **PEP 621 `[project.dependencies]`**: parsed. A fixed, bounded spec
  (an array of PEP 508 strings), not an open-ended format.
- **Poetry `[tool.poetry.dependencies]`**: recognized but NOT parsed.
  Its version-constraint syntax (`^1.2.3`, `~1.2`) is not PEP
  508-compatible; parsing it correctly is separate scope. Raises
  `UnsupportedManifestError` — a *stated decline*, not silence. The
  CLI path for this is a synthetic `lookup_error` finding with a
  non-zero exit (see §4), not a bare usage error.
- **Anything else**: raises `ParseError` — nothing VSac recognizes at
  all, same category as a missing/unreadable `requirements.txt`.
- **`[project.optional-dependencies]`**: deliberately NOT parsed in this
  pass; flagged as a separate follow-up rather than folded in
  opportunistically (same anti-scope-creep caution as Poetry).

## 6. Severity defaults for advisory categories (no CVE data)

Known-vulnerability derives severity straight from cached OSV data.
The other categories have no CVE data, so severity is locked per
category (`schema.py` `_ADVISORY_SEVERITY`):

| category          | severity | rationale                                                        |
|-------------------|----------|------------------------------------------------------------------|
| slopsquatting     | HIGH     | active-attack pattern, not hygiene (severity-split since VS-I3 follow-up, below) |
| dependency-outdated | LOW    | fixed version exists, no active exploit                          |
| dependency-stale  | INFO     | hygiene signal, not security                                      |
| lookup-error      | MEDIUM   | blocks real assessment, shouldn't be noise                        |
| coverage-gap      | INFO     | explicitly excluded from the severity scale (see §3)              |

**Amendment (VS-I3 follow-up): slopsquatting is severity-split.** The
category slug does not change, but its severity is no longer
unconditionally HIGH:

| slopsquatting shape                                                   | severity |
|-----------------------------------------------------------------------|----------|
| `registry_status: not_found` (proven absence)                          | HIGH     |
| name-based: `name_distance`/`name_collision` positive, sloppy-name pattern | HIGH |
| metadata-only suspicion, exactly one positive signal                   | MEDIUM   |
| metadata-only suspicion, two or more independent positive signals      | HIGH     |

Rationale: a HIGH that fires on legitimate, popular, long-lived packages
is worse than a MEDIUM that a reviewer sees -- it trains users to ignore
the tool. A MEDIUM is still a scored finding: it is never silently
dropped, and it still gates at `--gate MEDIUM`. The `signals` list on the
finding keeps every decision explainable, and the severity is derived
from that list (`slopsquat._finding_severity`), not from an opaque
score. See §18 for the signal-level rules.

## 7. Exit-code contract

`vsac scan` has a single gate implementation in `cli.py`:

- `--gate {CRITICAL,HIGH,MEDIUM,LOW,INFO}`, default `HIGH`. A scored
  finding at or above the gate exits `1`.
- **Non-scored findings always exit `1` regardless of `--gate`**:
  coverage-gap, declined manifest, unusable/expired cache entry, unpinned
  dependency. "Could not assess" must never pass a gate.
- `0` — clean under the selected gate.
- `1` — a non-scored finding, or a scored finding at/above the gate.
- `2` — usage/parse error (there is nothing to scan here).

This supersedes the older README wording ("exit 1 on any severity
finding"): the gate is explicitly configurable, and MEDIUM/LOW/INFO
findings do not block by default. `vsac refresh` exits `1` when any
fetch failed (see §13); `vsac sbom` is `0`/`2` only (§11).

- Enforcing sites: `cli.py` (`cmd_scan`, `cmd_refresh`, `--gate`),
  README.

## 8. Fail-closed principle

Where a deviation from a "ported with zero drift" baseline is needed to
keep a security signal actually firing, the flagged deviation wins. The
concrete case: xbom's `days_since()` read PyPI's `upload_time` (naive,
no timezone suffix), `fromisoformat()` produced a naive datetime,
subtraction against `datetime.now(timezone.utc)` raised `TypeError`,
and xbom's bare `except Exception` silently swallowed it — the STALE
check never fired, for every PyPI package, always. VSac assumes UTC
for PyPI's naive timestamps instead of leaving the comparison broken.

- Enforcing site: `slopsquat.py` (`days_since`).

## 9. Documented deviations from the xbom port

1. `parse_requirements` no longer calls `sys.exit()` on a bad path —
   parse errors raise `ParseError` and the caller decides (print +
   exit, or orchestrate). Control-flow change only, no change to
   parsing logic. (`parsers.py` module docstring.)
2. The UTC fix in §8. (`slopsquat.py` `days_since`.)

## 10. Digest tier: partially implemented

KEV + EPSS enrichment is implemented (§16). OSSF Malicious Packages
correlation, composite risk scoring, and `--explain-score` are still
future scope. The digest tier's fetches live in `refresh.py`, the same
network-only module as OSV/registry (the module docstring names the
digest tier as the other allowed network site).

## 11. SBOM generation (`vsac sbom`)

Shipped as a data-export command in the same offline-first posture as
`scan` — a port of xbom's `build_sbom` that fixes its one structural
violation (live per-package registry enrichment) and modernizes its
formats:

- **Offline-only, cache-backed license enrichment.** xbom's builder
  called `fetch_npm_registry` / `fetch_crates_registry` /
  `resolve_package` live while assembling the BOM. VSac's builder reads
  only the refresh cache: `cache.get_entry(...).registry_meta` is the
  sole license source. A missing or failed entry yields a component
  with no license fields — never a synthetic "unknown", and never a
  failed BOM because refresh hasn't run yet. `sbom.py` imports nothing
  that touches the network.
- **Formats: CycloneDX 1.7 + SPDX 2.3**, both validated against the
  official schemas. CycloneDX 1.7 is the current spec version (the
  legacy flat `tools` array form is deprecated; the modern
  `tools.components` form is emitted, `serialNumber` in the required
  `urn:uuid:` form). SPDX 2.3 is the widely-consumed JSON SPDX format
  (`filesAnalyzed: false`, purl `externalRefs` with
  `referenceCategory: PACKAGE-MANAGER`). SPDX 3.x JSON is noted but not
  emitted: 2.3 remains the format the tooling/consumer ecosystem
  accepts. Both formats are named in EU CRA (Regulation (EU) 2024/2847,
  Article 13 / Annex I) guidance for machine-readable SBOMs.
- **CRA minimum coverage = top-level dependencies.** The manifest
  parsers produce exactly that, so every component is `scope:
  "required"` (CycloneDX) / `DEPENDS_ON` from the root package (SPDX).
  No transitive-resolution attempt — same scope line as the parsers.
- **stdout IS the BOM; no envelope contract.** Unlike `scan --json`,
  which emits a finding envelope, `sbom`'s stdout is the document
  itself, so the "--json emits a finding envelope" rule does not apply
  (cli.py module docstring). No SBOMs/ directory, no history file —
  xbom's file-writing side effects were dropped; piping stdout is the
  contract.
- **Exit codes: 0 success, 2 manifest/usage error** (message on stderr,
  no partial BOM ever printed — same shape as `refresh`'s parse-error
  path, including a declined Poetry manifest).

- Enforcing sites: `sbom.py` (module docstring, `_purl`, `_cached_license`),
  `cli.py` (`cmd_sbom`), `__init__.py` (sbom imported eagerly — it is
  offline-safe, unlike `refresh`).

## 12. Cache format, validation, expiry, concurrency

The on-disk cache is a versioned document
(`{"format_version": 2, "entries": {...}}`). Decisions:

- **Versioned.** A reader refuses a newer format rather than guessing at
  its shape; the legacy unversioned flat mapping is still read as v1.
- **Validated on read.** An entry missing required fields, carrying an
  unknown status, or with an unparseable `fetched_at` is NOT clean data:
  `cache.lookup()` returns a reason and scan emits a non-scored
  lookup-error (§4).
- **Expiring.** `MAX_ENTRY_AGE_DAYS = 30`; older entries are unusable and
  force a refresh. A cache entry is a snapshot, not a permanent fact.
- **Normalized keys.** PyPI names use PEP 503 (lowercase, `-_.` runs
  collapsed to `-`); npm/crates names are lowercased (crates also
  collapses `-`/`_`, per crates.io's own equivalence). One package, one
  entry.
- **Atomic + locked writes.** Writers hold an `fcntl` lock on a sibling
  `.lock` file across load-merge-write and replace the JSON file via
  temp-file-and-rename. Concurrent refreshes merge; a crash cannot
  truncate the cache.
- **Loaded once per run.** `scan_packages` and `build_sbom` parse the
  cache file once and pass the mapping through; per-package reloading
  made large repos O(deps × cache-size).

- Enforcing sites: `cache.py` (module docstring, `_validate_entry`,
  `MAX_ENTRY_AGE_DAYS`, `CACHE_FORMAT_VERSION`, `_exclusive_lock`,
  `_atomic_write`), `scan.py`, `sbom.py`.

## 13. OSV ecosystem names and unpinned dependencies

- OSV's ecosystem vocabulary is not VSac's. Mapping happens only at the
  OSV boundary in `refresh.py`: `rust` -> `crates.io`; `PyPI` and `npm`
  are already spelled the OSV way. Never send the VSac label.
- A dependency with no exact version cannot be matched against OSV's
  version ranges. `_fetch_osv` returns status `"unpinned"` without
  querying (no name-only guess that could be attributed to the wrong
  version), and the entry records that honestly. Scan turns it into a
  non-scored lookup-error (§4). Recording `"ok"` with no vulns would be a
  false clean result, which is forbidden.

- Enforcing sites: `refresh.py` (`_OSV_ECOSYSTEM`, `_fetch_osv`),
  `scan.py`, `schema.py`.

## 14. Refresh failure exit code

`vsac refresh` exits `1` when any OSV, registry, KEV, or EPSS fetch failed
(after retries) — partial failure included, not just total failure. The
cache is then incomplete for that run and a zero exit would claim a clean
refresh that did not happen. The failures are still written to the cache so
the next scan reports them as lookup-error findings (MEDIUM for OSV/
registry, INFO for optional enrichment; use `--gate MEDIUM`/`--gate INFO`
if those should fail the scan too). A manifest with nothing to refresh
exits `2` (same "No packages found" usage error as scan), and a declined
manifest is also `2`.

- Enforcing sites: `refresh.py` (summary counts), `cli.py` (`cmd_refresh`).

## 15. Installed-version resolution for range/unpinned specs

A manifest range (`jsonschema>=4.20,<5.0`) or a bare line does not
identify one installed version, and OSV matches exact versions. When
VSac runs inside the environment being audited (the suite self-audit
does), the honest concrete answer is the installed distribution's
version via `importlib.metadata.version()`.

- **Default on for `scan` and `refresh`**; `--no-resolve-installed`
  opts out. `sbom` stays manifest-faithful (it exports what the manifest
  declares, not what happens to be installed).
- Exact pins (`==`) are never overridden.
- Not installed (or unknown) -> the dependency stays unpinned: refresh
  records `osv_status: "unpinned"` and scan emits a non-scored
  lookup-error (§4). Never a fake `ok`, never a guessed version.

- Enforcing sites: `parsers.py` (`resolve_installed_version`), `cli.py`
  (`_resolve_installed_versions`, `_detect_targets`, `--no-resolve-installed`).

## 16. KEV and EPSS are separate enrichment signals (VS-I2)

KEV (CISA Known Exploited Vulnerabilities) and EPSS (FIRST.org Exploit
Prediction Scoring System) enrich CVEs already discovered through OSV.
They are separate signals with separate provenance and are **never
multiplied with CVSS or with each other**:

- **KEV is a fact, not a score.** A CVE present in the cached KEV catalog
  emits its own finding (`type: "KEV"`, category `actively-exploited`,
  locked severity **HIGH**, `source: "CISA KEV"`). It is ordered before
  the base CVE finding. It never rewrites the CVE's CVSS-derived severity
  or score.
- **EPSS is a probability.** A cached EPSS score is attached to the CVE
  finding as metadata (`epss`, `epss_percentile`, `epss_source`,
  `epss_date`) with its own provenance. It is informational: it does not
  change the CVSS score or the severity bucket.
- **KEV takes precedence for attention/ordering**, but both signals can
  coexist on one CVE; neither is folded into the other.

Cache and failure semantics:

- Enrichment lives in separate versioned documents beside the package
  caches: `<cache_root>/KEV.json` (the whole catalog as one entry, since
  it is one fetch) and `<cache_root>/EPSS.json` (one entry per CVE). They
  reuse the same `format_version` wrapper, `fetched_at` stamp,
  `MAX_ENTRY_AGE_DAYS` expiry, and locked/atomic writes as §12.
- An entry that is malformed, expired, or records a failed fetch -- or a
  corrupt/unreadable/newer-format enrichment file -- is **never** read as
  "not in KEV" or "EPSS 0". Scan reports it as an `enrichment_error` →
  `lookup-error` finding at **INFO**, scored (not `non_scored`):
  enrichment is optional, so it must not fail closed like a coverage gap,
  but it stays visible and can gate at `--gate INFO`.
- **Missing KEV/EPSS data is not a coverage gap.** §3's coverage-gap is a
  package-cache-completeness concept; enrichment is optional and its
  absence simply means no extra signal.
- A KEV/EPSS fetch failure still makes `vsac refresh` exit `1` (§14) and
  is recorded in the enrichment cache. When a still-fresh KEV catalog
  exists, it is preserved (including its original `fetched_at`, so the max
  age keeps applying) and the failure is recorded in `last_error`; scan
  then keeps the KEV signal AND reports the error. The catalog is fetched
  once per `vsac refresh` run, not once per target in a polyglot repo.

Known limitations (documented, not silently ignored):

- **Multi-CVE alias asymmetry:** one OSV advisory can alias several CVE
  ids. Refresh fetches KEV/EPSS for every alias, while scan dedupes on the
  first CVE id it reports, so enrichment for the unreported aliases is
  simply unused.
- **Error granularity:** `enrichment_error` findings are emitted per
  package scan (at most one per source), not as one global finding per
  refresh run.
- **No EPSS pruning:** `EPSS.json` keeps one entry per CVE ever queried;
  old entries are never removed (they expire individually instead).

- Enforcing sites: `refresh.py` (`_fetch_kev`, `_fetch_epss`,
  `refresh_enrichment`), `cache.py` (`lookup_kev`, `lookup_epss`,
  `put_enrichment_entries`, `_freshness_error`), `scan.py`
  (`_extract_cve_findings`), `schema.py` (`_CATEGORY_MAP`,
  `_severity_for`).

## 17. CVSS-derived severity: exact v2/v3/v4 Base scores (VS-I1)

Known-vulnerability severity is derived from the CVSS vector OSV supplies,
never from substring matching on that vector (the VS-09 "every CVE is INFO"
bug). Each generation is scored exactly:

- **v2 and v3.x** keep their exact FIRST base-score formulas, unchanged.
- **v4.0 is now scored exactly (VS-I1)**, replacing the earlier documented
  conservative severity floor. CVSS v4.0 has no closed-form formula: per
  the FIRST CVSS v4.0 Specification Document §8.2 ("CVSS v4.0 Scoring
  using MacroVectors and Interpolation", Tables 24-30), the Base metrics
  determine a MacroVector (EQ1-EQ6), whose score comes from the 270-entry
  lookup table of §8.3 (the reference calculator's `cvss_lookup.js`), and
  a vector inside a MacroVector is scored by subtracting the mean
  proportional severity distance to the next-lower MacroVector(s). The
  score is computed with exact rational arithmetic and rounded **half-up**
  to one decimal (a tie goes to the higher value, per §8.2 step 3
  "rounded to one decimal place"). FIRST's JavaScript calculator does the
  same arithmetic in binary floating point, so at an exact tie it can
  print 0.1 lower; that difference never changes the qualitative severity
  bucket in practice, and the exact rule is deterministic across
  platforms. Only Base metrics are parsed: well-formed non-Base segments
  are ignored exactly as they are for v3's base score (a Base score
  assumes their worst-case defaults E:A / CR:H / IR:H / AR:H), while
  structural junk, duplicated metrics, and missing/illegal Base metrics
  make the vector unparseable. The implementation is
  `cvss.v4_base_score`.
- **Unparseable, partial or invalid vectors stay `medium`, never INFO.**
  "We saw a severity vector and could not read it" must remain visible;
  `unknown` (-> INFO) is reserved for entries that carry no severity data
  at all. A valid vector that scores 0.0 still maps to `unknown`/INFO
  (CVSS qualitative "None"), as before.

- Enforcing sites: `cvss.py` (`v4_base_score`, `_v4_macrovector`,
  `_V4_MACROVECTOR_SCORES`, `severity_for_vuln`), `schema.py`
  (`_SEVERITY_MAP`), `tests/test_cvss.py`.

## 18. Metadata-based slopsquatting signals (VS-I3)

Slopsquatting detection beyond name patterns and "not found on the
registry" is built from separate, named metadata signals, evaluated
offline from the cached `registry_meta` blob. A signal is
`{name, state, observation}` with `state` one of `positive` (raises
suspicion), `negative` (does not) or `unknown` (the metadata does not
answer the question). Signals never average into a score and never
downgrade each other.

| signal            | observation                                                        | positive when |
|-------------------|--------------------------------------------------------------------|---------------|
| `package_age`     | first release date and age                                         | first release < 90 days ago (clearly future-dated metadata is also positive; sub-tolerance clock skew reads as age zero) |
| `release_cadence` | distinct release days, sliding window                              | >= 5 release days within ANY 14-day window that reaches the last 90 days (or on a young package); a historical burst is not positive |
| `downloads`       | count and source, only when the metadata actually carries one      | count < 100 |
| `maintainers`     | author/maintainer identity count; npm publisher change             | npm `maintainers` list present but empty, or a recent publisher takeover |
| `provenance`      | npm provenance attestation presence across versions                | attestation present on older versions but gone from latest |
| `name_distance`   | NFKC-folded, capped edit distance to a small curated popular-name list | distance <= 1 for names >= 5 characters, or 2 for names >= 6 |
| `name_collision`  | exact name vs normalized name vs registry-reported name             | npm non-canonical exact name, or registry identity mismatch |

Locked rules:

- **`registry_status: not_found` is the strongest signal.** Scan
  short-circuits every metadata heuristic for it and reports its own
  `registry_status` signal; there is nothing cached to evaluate when the
  package does not exist.
- **`unknown` is never `false`.** A field the registry does not expose
  must not read as "0 downloads", "no maintainers" or "no provenance".
  Concretely: PyPI's JSON API has no download counts and no per-package
  trusted-publishing field, so both signals are `unknown` there (never
  zero/false); PyPI's `author`/`maintainer` keys are always present and
  usually null/empty on legacy packages, so unset fields are `unknown`
  too -- only npm's `maintainers` list, which is meaningful when present,
  turns emptiness into a positive. crates.io's cached document has no
  owner list, so maintainer history is `unknown`; only npm exposes
  per-version publishers (`_npmUser`) and attestations
  (`dist.attestations`). Provenance absence alone is `unknown`, not a
  positive: npm does not require attestations, so their absence is not
  evidence of squatting, and a malformed latest manifest is `unknown`
  rather than "attestation missing".
- **Downloads are only read where present.** crates.io's `crate`
  object carries `recent_downloads`/`downloads`; a cached npm document
  that happens to carry `downloads` is supported too. PyPI's JSON has
  none and VSac never invents one.
- **Cadence is recency-gated.** A 14-day publish burst only counts if it
  intersects the most recent `RECENT_CADENCE_DAYS` (90) of activity, or
  the package is young (`package_age` positive). Every long-lived active
  package eventually has SOME historical burst; a burst from years ago is
  normal release history, not a takeover. This was a real false positive
  on `jsonschema` in the suite self-audit, kept as a regression fixture in
  `tests/test_slopsquat.py`.
- **Severity is derived from the signals (§6 amendment).** Any positive
  signal emits the `slopsquatting` finding; it is HIGH when a name-based
  signal (`name_distance`/`name_collision`) is positive or when two or
  more independent metadata signals are, and MEDIUM when exactly one
  metadata signal is. There is no threshold at which a positive signal
  becomes "clean": every one produces a finding, and a MEDIUM gates at
  `--gate MEDIUM`. `not_found` and the sloppy-name pattern carry no
  severity hint and keep the advisory default, HIGH. Signals still do not
  average into a score and never downgrade each other.
- **Bounded and type-checked.** All metadata is remote input: dates are
  capped at `MAX_DATE_ENTRIES`, version maps at `MAX_VERSION_SCAN`,
  names at `MAX_NAME_LEN` for the distance search, the popular-name
  lists at ten entries per ecosystem, every observation at
  `MAX_SIGNAL_OBSERVATION`, and the edit distance at
  `MAX_EDIT_DISTANCE` with an early-abandoning DP. `cache.py`'s
  `_validate_registry_meta` is extended for every newly-read field
  (`info.name/author/maintainer*`, npm `name`/`maintainers`/`downloads`/
  `dist-tags`, crates `crate.name`/`crate.downloads`), so a malformed
  cached entry fails closed as a non-scored lookup-error; library
  callers that bypass the cache still get in-module guards, which turn
  malformed metadata into `unknown`, never a crash and never a false
  negative.

- Enforcing sites: `slopsquat.py` (`evaluate_signals`, `_signal`,
  `_release_cadence_signal`, `_finding_severity`, `_levenshtein_within`,
  `_maintainer_identities`, `_npm_publisher_change`, `_provenance_signal`,
  `_name_collision_signal`, `evaluate`), `scan.py` (not-found signal),
  `schema.py` (`_severity_for`, `signals` passthrough), `cache.py`
  (`_validate_registry_meta`), `tests/test_slopsquat.py`.

## 19. Digest-tier snapshot consumer (VS-I4)

`vsac scan --digest <snapshot>` consumes a signed threat-feed snapshot. The
snapshot **format is provisional and owned by the threat-feed track**
(`gossamer-threat-feed`); the consumer side -- validation, signature
verification, matching, finding translation -- is ours
(`vsac/digest.py`). This is a local-file consumer only: `scan` still never
touches the network (§1); verifying the signature runs the local
`ssh-keygen` binary, which is not a network call.

Format and validation (fail-closed):

- **Versioned.** `format_version` is required. A newer version is refused
  with a "written for a newer snapshot format" error, exactly like a newer
  cache document (§12) -- never guessed at.
- **Strictly type-checked and bounded.** Every interpreted entry field is
  checked; interpreted strings are capped (`MAX_STRING_LEN`), entries are
  capped (`MAX_ENTRIES`), and the whole file is capped
  (`MAX_SNAPSHOT_BYTES`; unknown fields are bounded by it too). Remote
  input stays bounded even when signed -- and `--allow-unsigned` exists,
  which makes the snapshot untrusted input.
- **Digests canonicalized.** Accepted as bare or `sha256:`-prefixed hex in
  any case; stored/compared as lowercase 64-hex with no prefix.
- **Unknown fields preserved but ignored.** The parsed entry keeps them;
  nothing interprets them.
- **One malformed entry rejects the whole document.** Silently skipping it
  could hide exactly the entry that matters. There is no per-entry
  partial-trust mode.
- **Duplicate object keys are rejected.** Python's JSON parser is
  last-wins while other parsers are first-wins; a document that means two
  different things to two consumers is a parser differential, so it is
  refused (`object_pairs_hook`). Hostile JSON that the parser itself
  refuses (a 5000-digit integer on 3.11+, invalid UTF-8, deep nesting) is a
  clean `SnapshotError`, never a bare traceback.

Signature:

- The detached signature is `<snapshot>.sig` (OpenSSH, namespace `file`),
  verified with `ssh-keygen -Y verify -f <allowed_signers> -I <principal>
  -n file -s <snapshot>.sig < <snapshot>`.
- **Default is no trust anchor: refuse.** `--allowed-signers FILE` enables
  verification; `--allow-unsigned` is the explicit, documented opt-out
  (insecure, local testing). There is no implicit "unsigned is fine".
- The principal defaults to the first principal in allowed_signers and is
  overridable with `--signer-identity`; allowed_signers may use a wildcard
  principal instead.
- **Fail closed with exit 2** for: missing ssh-keygen, missing `.sig`,
  missing allowed_signers, bad signature, verifier timeout/OSError. A
  signature is never assumed good.
- Verification runs **before JSON is parsed** -- the signature covers the
  raw bytes, and a hostile file never reaches the parser first.

Expiry:

- `generated_at` older than `MAX_AGE_DAYS` (30, the cache's window, §12) is
  refused with exit 2 -- the documented choice is **fail, not warn**: stale
  threat intel silently producing "no match" is a false clean. A
  `generated_at` more than a day in the future is refused too (clock skew,
  same tolerance as `cache._freshness_error`).

Matching and findings:

- Exact match: canonical ecosystem + normalized package name + exact
  version string (no semver normalization -- a wrong equivalence guess is
  worse than a miss). Ecosystem aliases map to VSac's labels
  (`crates.io`/`cargo` -> `rust`); names reuse `cache.normalize_name`.
- Digest match: the entry's canonical sha256 equals an artifact digest
  supplied by the caller. Manifest scanning has no artifact digests yet,
  so this is a library-level capability today, not a CLI input.
- A match becomes one finding per entry id, carrying the snapshot's own
  severity/id/summary/source, category `known-vulnerability` by default or
  `malicious-package` when the entry declares it (both registered slugs;
  anything else collapses to the default). No match -> no finding.
  Snapshot findings are scored, so `--gate` applies normally; they are
  independent of cache state (a known-bad package is reported even when
  OSV data was never refreshed).
- **`malicious-package` is floored at HIGH.** A confirmed-malicious
  package is an active compromise, so a feed cannot downgrade it below the
  default gate with `severity: low`; every other category stays
  feed-controlled. `known-vulnerability` findings use the feed's severity
  as-is.
- **Human output treats feed strings as untrusted display text.** Control
  characters (ANSI escapes included) are escaped and lone surrogates
  replaced before printing -- `json.dumps` already does the equivalent for
  the JSON path.
- **`vsac sbom` does not accept `--digest`.** Its stdout is the BOM
  document, not a findings envelope (§11), and CycloneDX and SPDX 2.3 have
  no common vulnerability channel -- accepting the flag for one format and
  ignoring it for the other would be worse than not accepting it.

- Enforcing sites: `digest.py` (`load_verified_snapshot`, `_parse_snapshot`,
  `validate_snapshot`, `_validate_entry`, `verify_signature`,
  `_ssh_keygen_verify`, `SnapshotIndex`, `entry_matches`, `findings_for`),
  `cli.py` (`cmd_scan`, `--digest`,
  `--allowed-signers`, `--allow-unsigned`, `--signer-identity`),
  `schema.py` (`_category_for`, `_severity_for`, digest native fields),
  `tests/test_digest.py`.

## 20. Reachability is a heuristic annotation, never a severity change (VS-I5)

Known-vulnerability findings are annotated with a native `reachability`
field answering "does this project's source import the package?" --
offline file I/O only, never network (§1). Three states:

| state       | meaning                                                                 |
|-------------|-------------------------------------------------------------------------|
| `reachable` | an import matched; bounded `path:line` evidence is kept                  |
| `not_found` | relevant source was scanned and nothing matched -- **not** proof of non-exploitability |
| `unknown`   | nothing conclusive could be scanned (no relevant source, unsupported ecosystem, no importable name) |

Locked rules:

- **`not_found` never downgrades or removes a CVE.** A vulnerable
  dependency that the project's own source does not import is still a
  vulnerable dependency: it can be transitive, dev/test-only, imported
  dynamically, or simply missed by the heuristic. The CVE finding keeps
  its CVSS-derived severity, category and id, and gates exactly as
  before. `reachable` does not raise severity either.
- **No separate finding.** Reachability rides on the existing CVE finding
  as a native field (`schema.py` passes it through); it deliberately does
  not emit an extra INFO finding, so the severity scale, summary counts
  and `--gate` semantics are untouched. KEV findings stay a separate fact
  (§16) and are not re-decorated; digest findings (§19) are unaffected.
- **Heuristic matching, normalized per language.** Python top-level
  module (`from foo.bar import x` -> `foo`; `-` -> `_`, case-folded),
  JS/TS package (`@scope/pkg/sub` -> `@scope/pkg`), Rust crate (`-` ->
  `_`), Go module-path prefix. Distribution-name aliasing (PyYAML ->
  `yaml`, beautifulsoup4 -> `bs4`) is a documented false negative: no
  resolver is consulted.
- **Bounded.** `MAX_FILES`, `MAX_FILE_BYTES`, `MAX_EVIDENCE` and
  `MAX_MATCHES` cap the walk, the per-file read, stored evidence and
  counted matches. Hidden directories and `.git`/`node_modules`/venv/
  vendor/build/target trees are pruned; non-regular files (FIFOs,
  devices, sockets, symlinks) are never opened, and binary (a NUL byte
  anywhere), non-UTF-8 and minified files (a line over `MAX_LINE_CHARS`,
  or a `.min.` name) are skipped. A skipped file is never counted as
  scanned clean; `truncated` is tracked per dependency and records that a
  cap was hit, while a file that could not be read is surfaced in
  `reason` instead of silently weakening `not_found`.
- **CLI default.** `vsac scan` annotates by default; `--no-reachability`
  opts out. `vsac sbom` is the reverse (off by default; `--reachability`
  adds a `vsac:reachability` CycloneDX property or an SPDX package
  comment).

- Enforcing sites: `reachability.py` (`scan_project`), `cli.py`
  (`cmd_scan`, `cmd_sbom`, `--reachability`), `schema.py` (native-field
  passthrough), `sbom.py` (`_reachability_properties`),
  `tests/test_reachability.py`.

## 21. License compliance is an offline, cache-only advisory check (VS-I6)

`vsac licenses` is a separate subcommand, not a `scan --licenses` flag, so
scan's output and exit behavior are unchanged. It reads only the refresh
cache, like scan/sbom (§1), and reuses scan's finding envelope and gate
convention (§7).

Normalization (`licenses.py`):

- Declared licenses come from cached registry metadata only: PyPI
  `info.license` + `license_expression` + `License ::` classifiers, npm
  `license`/`licenses` (string, legacy `{"type": ...}` object, or list),
  crates.io per-version `license`. No registry is queried.
- Values are normalized to SPDX-ish ids; `AND`/`OR`/`WITH`/parentheses are
  parsed. A `WITH` exception is ignored for classification (the base
  license governs). Classifier and alias spellings, including deprecated
  Trove names, are folded; an already-SPDX-looking id (`CC-BY-4.0`) is
  preserved rather than forced to Unknown. Word forms such as
  `GPL-3.0 or later` are matched as whole-string aliases (before expression
  parsing) and fold to `GPL-3.0-or-later` -- the "or later" suffix must
  never erase the copyleft signal. A version-less `GPL or later` /
  `AGPL or later` stays the family id (`GPL`/`AGPL`): a bare family name is
  never a version guess. In a non-expression list, `/` and `|` mean OR,
  `,` and `;` mean AND, and the words keep their own meaning.
- Several independent declarations (npm `licenses` list, multiple
  classifiers) become `Multiple (...)` and are classified as AND -- npm's
  list is not an SPDX expression, so a choice is never assumed.
- An operand that cannot be parsed is kept as `Unknown`, never dropped:
  `MIT AND Foo Bar License` is `MIT AND Unknown` (unknown at best), not a
  clean MIT. The same applies inside parenthesized groups.
- Hitting a bound (`MAX_RAW_VALUES`, `MAX_CLASSIFIERS`, the de-dupe cap)
  sets a truncated flag and inserts Unknown ahead of the survivors: the
  discarded tail could hide a copyleft declaration, so the prefix is never
  reported as the complete answer.
- A requested npm/crates version that is absent from the cached document
  yields `Unknown`; another version's license -- or npm's top-level field,
  which npm keeps for the latest release -- is never borrowed for it.
- `Unknown` is the only answer for missing, empty or unusable metadata
  (including explicit non-answers such as `N/A` and `NOASSERTION`) and is
  never permissive.

Known limitation: PyPI's JSON API is per-project and its `info` block
describes the LATEST release, so a pinned PyPI dependency's cached license
may belong to a newer version. VSac reports it as advisory data, not
per-version proof. The alternative -- the per-version endpoint
`/pypi/{name}/{version}/json` -- would change the refresh/cache contract,
so it is documented rather than done here. npm and crates.io documents carry
per-version data and are matched strictly.

Classification:

- **allowed**: on the permissive allowlist (MIT, Apache-2.0,
  BSD-2/3-Clause, ISC, 0BSD, PSF-2.0, MPL-2.0 by default) and not denied; a
  compatible copyleft branch; or an allowed branch of an OR.
- **conflict**: denied, strong copyleft (GPL/AGPL/SSPL) against a
  non-copyleft project license, proprietary, or an AND containing one.
- **review**: weak copyleft (LGPL always; MPL/EPL/CDDL when not on the
  allowlist -- MPL-2.0 is allowed by default, so the docs and behavior
  agree), an unlisted named license, or copyleft under an Unknown project
  license.
- **unknown**: no usable metadata.
- OR semantics: any allowed branch is a valid choice. AND semantics: the
  worst branch, with unknown outranking review.
- Project license priority: `--project-license` > pyproject.toml >
  package.json > README license section > Unknown. Unknown is not evidence
  of conflict, so copyleft becomes review rather than conflict.

Severity and category:

- conflict -> MEDIUM `license-conflict`; review -> LOW `license-conflict`;
  unknown metadata -> INFO `lookup-error`, scored (not non_scored). The
  lookup-error choice reuses the existing "could not assess" convention;
  `license-conflict` is reserved for an actual comparison. A completely
  unknown metadata set therefore never passes silently: it always emits a
  finding and gates at `--gate INFO`.
- A missing cache entry stays `coverage-gap` (non-scored, fail closed) and
  an unusable cache entry stays `lookup-error` + `cache_invalid`, exactly
  as scan (§3/§4). A registry fetch failure remains a scored MEDIUM
  lookup-error (§4).

Cache validation: `cache._validate_registry_meta` type-checks every newly
read field -- PyPI `info.license`/`license_expression` strings, npm
top-level and per-version `license`/`licenses` (string, object, or list of
those, so old packages stay readable), crates per-version
`license`/`license_file` strings. Malformed entries fail closed as
non-scored lookup-errors; because scan reads the same validated entries,
that also applies there (fail-closed, §8).

Bounds: `MAX_LICENSE_FIELD` (512), `MAX_IDS` (16), `MAX_TOKENS` (64),
`MAX_DEPTH` (8), `MAX_CLASSIFIERS` (500), `MAX_RAW_VALUES` (32) -- registry
metadata is remote input (§18/§19).

CLI: `vsac licenses <path> [--ecosystem] [--cache-dir]
[--project-license SPDX] [--allow SPDX,...] [--deny SPDX,...] [--json]
[--gate SEVERITY]`. `--allow` extends the default allowlist; `--deny` wins
over it. Entries are matched exactly after normalization, except family
roots (GPL, AGPL, LGPL, BSD, MPL, EPL, SSPL, CDDL, CPL, Apache), which match
their whole family: `--deny GPL` denies `GPL-3.0-only`, `--deny BSD` covers
both BSD clauses, and `--deny MIT` does not cover `MIT-0`. Family roots are
kept as roots (never alias-expanded to one member, which is what made
`--deny BSD` miss `BSD-2-Clause`), and `--allow` follows the same rule. Exit
codes follow §7.

- Enforcing sites: `licenses.py` (`normalize_license`,
  `license_from_registry`, `classify`, `evaluate_package`,
  `detect_project_license`), `cache.py` (`_validate_registry_meta`,
  `_npm_license_value_ok`), `schema.py` (`_CATEGORY_MAP`, `_severity_for`,
  `_title_for`), `cli.py` (`cmd_licenses`, `_finish_report`),
  `tests/test_licenses.py`.
