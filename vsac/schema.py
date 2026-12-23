"""
vsac/schema.py — translates scan.py's internal finding shape into a
Gossamer finding-envelope-conformant report (schema/finding-envelope.schema.json).

scan.py's output is intentionally NOT envelope-shaped — it's a plain
{"name", "version", "findings": [...]} per package, with internal
finding "type" tags (CVE, supply chain, slopsquatting, lookup_error,
coverage-gap) that don't match the envelope's required
id/severity/category/title/location shape. This module is the only
place that boundary gets crossed.

The advisory category slugs below are registered in the controller's
categories.json (known-vulnerability, actively-exploited, dependency-
outdated, dependency-stale, lookup-error, coverage-gap) -- locked, see
DECISIONS.md.

Digest-tier findings (a match in the signed threat-feed snapshot) are a
special case: their category (known-vulnerability or malicious-package) and
severity come from the validated snapshot entry itself, not from a static
per-type table.

SEVERITY ON ADVISORY FINDINGS: known-vulnerability derives its severity
straight from cached OSV data. actively-exploited (KEV) is locked HIGH: it
is a fact independent of the CVE's CVSS bucket. The remaining categories
have no CVE data to derive severity from, so they use the locked
default-severity table below (see DECISIONS.md for rationale on each
choice):

    slopsquatting          HIGH    (active-attack pattern, not hygiene;
                                    amended for metadata-only findings:
                                    one weak metadata signal is MEDIUM,
                                    two or more are HIGH -- see DECISIONS §18)
    dependency-outdated    LOW     (fixed version exists, no active exploit)
    dependency-stale       INFO    (hygiene signal, not security)
    lookup-error           MEDIUM  (blocks real assessment, shouldn't be noise)
    coverage-gap           INFO    (explicitly excluded from severity scale)

Enrichment errors (KEV/EPSS unusable) map to lookup-error but are
special-cased to INFO: enrichment is optional, so they must not fail
closed like a coverage gap.

License-compliance findings (VS-I6) use the registered license-conflict
category: a conflict is MEDIUM, a weak-copyleft/unlisted license needing
review is LOW, and a dependency with no usable license metadata is an
INFO lookup-error (could not assess -- never a silent pass).

REACHABILITY (VS-I5): a CVE finding may carry the native `reachability`
field (state + bounded source evidence). It is an annotation only -- it
never changes the CVE's severity, category, or id, and `not_found` is
heuristic absence, not proof of non-exploitability. See reachability.py.

Do not let a future refactor read severity="INFO" on coverage-gap as
"this is a low-priority finding" -- it means "this finding doesn't
participate in the severity scale at all," per DECISIONS.md.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

SCHEMA_VERSION = "1.0"
TOOL_NAME = "vsac"
ID_PREFIX = "VS"

# category slug for each internal finding "type" + optional "id" subtype.
_CATEGORY_MAP = {
    ("CVE", None): "known-vulnerability",
    ("KEV", None): "actively-exploited",
    ("supply chain", "OUTDATED"): "dependency-outdated",
    ("supply chain", "STALE"): "dependency-stale",
    ("slopsquatting", None): "slopsquatting",
    ("lookup_error", None): "lookup-error",
    ("enrichment_error", None): "lookup-error",
    ("coverage-gap", None): "coverage-gap",
    ("digest", None): "known-vulnerability",  # fallback; the entry's category wins
    # License compliance: a real comparison that found an incompatibility
    # (or needs review) is license-conflict; "no usable metadata" is the
    # existing "could not assess" lookup-error, never a silent pass.
    ("license", "CONFLICT"): "license-conflict",
    ("license", "REVIEW"): "license-conflict",
    ("license", "UNKNOWN"): "lookup-error",
    ("license", None): "license-conflict",
}

# short code used in the id's middle segment, e.g. VS-CVE-001
_ID_CODE_MAP = {
    ("CVE", None): "CVE",
    ("KEV", None): "KEV",
    ("supply chain", "OUTDATED"): "OUTDATED",
    ("supply chain", "STALE"): "STALE",
    ("slopsquatting", None): "SLOP",
    ("lookup_error", None): "LOOKUP",
    ("enrichment_error", None): "ENRICH",
    ("coverage-gap", None): "GAP",
    ("digest", None): "DIGEST",
    ("license", None): "LIC",
}

# A digest-tier finding's category comes from the (validated) snapshot entry,
# never from arbitrary text: only the two registered slugs below can reach
# the envelope.
_DIGEST_CATEGORIES = {"known-vulnerability", "malicious-package"}

_SEVERITY_MAP = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "unknown": "INFO",
}

# Locked default-severity rule for the four advisory categories (no CVE
# data to derive severity from). known-vulnerability is excluded here —
# its severity comes straight from cached OSV data, handled separately
# in _severity_for(). This table is the citable source of truth; see
# DECISIONS.md for the rationale behind each choice.
_ADVISORY_SEVERITY = {
    "slopsquatting": "HIGH",
    "dependency-outdated": "LOW",
    "dependency-stale": "INFO",
    "lookup-error": "MEDIUM",
    "coverage-gap": "INFO",
    "license-conflict": "MEDIUM",
}


def _category_for(finding: dict) -> str:
    if finding["type"] == "digest":
        # The snapshot entry says whether this is a known vulnerability or a
        # malicious package; anything else collapses to the safe default.
        category = finding.get("category")
        return category if category in _DIGEST_CATEGORIES else "known-vulnerability"
    key = (finding["type"], finding.get("id"))
    if key not in _CATEGORY_MAP:
        key = (finding["type"], None)
    return _CATEGORY_MAP[key]


def _id_code_for(finding: dict) -> str:
    key = (finding["type"], finding.get("id"))
    if key not in _ID_CODE_MAP:
        key = (finding["type"], None)
    return _ID_CODE_MAP[key]


def _severity_for(finding: dict) -> str:
    """
    coverage-gap is not on the severity scale at all per DECISIONS.md --
    it gets INFO purely to satisfy the schema's required field, and
    consuming code must key exclusion logic off the envelope's
    non_scored flag (set in to_findings), never off this value.
    lookup-error similarly isn't a vulnerability finding, but per the
    locked severity-default table it gets a real severity (MEDIUM)
    rather than being INFO-only, since it blocks a real assessment and
    shouldn't be ignorable as pure noise.
    """
    if finding["type"] == "CVE":
        return _SEVERITY_MAP.get(finding.get("severity", "unknown"), "INFO")
    if finding["type"] == "digest":
        # The snapshot's own severity, already validated to the known set
        # when the document was loaded.
        return _SEVERITY_MAP.get(finding.get("severity", "unknown"), "INFO")
    if finding["type"] == "KEV":
        # KEV presence is an actively-exploited fact, not a CVSS bucket:
        # locked HIGH (see DECISIONS.md), independent of the CVE's score.
        return "HIGH"
    if finding["type"] == "enrichment_error":
        # Optional enrichment is unusable. INFO keeps it visible without
        # failing the default gate -- it is not a coverage gap.
        return "INFO"
    if finding["type"] == "license":
        # Internal status -> envelope severity: conflict MEDIUM, review LOW,
        # unknown INFO (it is a could-not-assess note, not a conflict).
        return _SEVERITY_MAP.get(finding.get("severity", "unknown"), "INFO")
    if finding["type"] == "slopsquatting":
        # Amended policy (DECISIONS.md §6/§18): proven absence and
        # name-based signals are HIGH; a lone weak metadata signal is
        # MEDIUM; two or more independent metadata signals are HIGH.
        # Findings without their own severity (not_found, sloppy-name
        # pattern) keep the advisory default, HIGH.
        return _SEVERITY_MAP.get(finding.get("severity", ""), "HIGH")
    category = _category_for(finding)
    return _ADVISORY_SEVERITY.get(category, "INFO")


def _is_non_scored(finding: dict) -> bool:
    """True for findings that must not participate in the severity gate.

    coverage-gap: the package was never evaluated at all (no cache
    entry). Scoring it as INFO would let an unevaluated repo pass the
    gate -- fail closed instead, exactly like the controller's
    gate_passed() non_scored rule (see DECISIONS.md).

    lookup_error + declined_manifest: the manifest was skipped by
    policy (unsupported type), so the package was never assessed.

    lookup_error + cache_invalid: the cache entry was malformed,
    written by an incompatible cache format, or expired -- data exists
    but cannot be trusted, so the package was effectively not assessed.

    lookup_error + unpinned: OSV cannot answer a version-specific
    question without a version; the dependency was not really assessed.

    A lookup_error from an actual refresh fetch failure has none of
    these markers and stays scored (MEDIUM) -- that's a cache-health
    warning about a package we DID attempt to assess.
    """
    if finding["type"] == "coverage-gap":
        return True
    if finding.get("non_scored"):
        return True
    if finding["type"] == "lookup_error":
        return bool(finding.get("declined_manifest")
                    or finding.get("cache_invalid")
                    or finding.get("unpinned"))
    return False


def _title_for(finding: dict, name: str, version: Optional[str]) -> str:
    pkg = f"{name}=={version}" if version else name
    if finding["type"] == "digest":
        return f"{finding.get('id', 'threat-feed entry')} in {pkg}"
    if finding["type"] == "CVE":
        return f"{finding.get('id', 'CVE')} in {pkg}"
    if finding["type"] == "KEV":
        return f"{finding.get('id', 'CVE')} in {pkg} is actively exploited (CISA KEV)"
    if finding["type"] == "enrichment_error":
        return f"{finding.get('id', 'enrichment')} enrichment data unavailable for {pkg}"
    if finding["type"] == "supply chain":
        sub = finding.get("id", "")
        if sub == "OUTDATED":
            return f"{pkg} is outdated"
        if sub == "STALE":
            return f"{pkg} has not been updated in over 2 years"
        return f"Supply-chain signal for {pkg}"
    if finding["type"] == "slopsquatting":
        return f"Possible slopsquatting: {pkg}"
    if finding["type"] == "license":
        subtype = finding.get("id")
        declared = finding.get("license") or "unknown"
        if subtype == "CONFLICT":
            return f"License conflict: {pkg} ({declared})"
        if subtype == "REVIEW":
            return f"License review needed: {pkg} ({declared})"
        return f"License metadata unavailable for {pkg}"
    if finding["type"] == "lookup_error":
        return f"Lookup failed for {pkg} during last refresh"
    if finding["type"] == "coverage-gap":
        return f"{pkg} missing from local cache"
    return f"Finding for {pkg}"


def _location_for(name: str, version: Optional[str], ecosystem: str) -> str:
    """
    Opaque per finding-envelope.schema.json -- vsac's convention is
    "<ecosystem>:<name>@<version-or-unpinned>". Consumers must never
    parse this; it's for equality comparison (history/identity tracking)
    only, per the schema's own description field.

    NOTE: this does not yet include the originating requirements
    file/line -- parsers.py returns (name, version) tuples without
    provenance. If per-line location precision is wanted later, that's
    a parsers.py change (carry the source file alongside each tuple),
    not a schema.py change.
    """
    return f"{ecosystem}:{name}@{version if version else 'unpinned'}"


def to_findings(scan_results: list[dict], ecosystem: str = "PyPI") -> list[dict]:
    """
    Flatten scan.py's [{"name","version","findings":[...]}, ...] output
    into a flat list of envelope-conformant finding dicts, assigning
    sequential, stable-within-this-report ids per finding-type code
    (VS-CVE-001, VS-CVE-002, VS-GAP-001, ...).
    """
    counters: dict[str, int] = {}
    out: list[dict] = []

    for result in scan_results:
        name, version = result["name"], result["version"]
        result_ecosystem = result.get("ecosystem", ecosystem)
        for f in result["findings"]:
            code = _id_code_for(f)
            counters[code] = counters.get(code, 0) + 1
            seq = str(counters[code]).zfill(3)

            envelope_finding = {
                "id": f"{ID_PREFIX}-{code}-{seq}",
                "severity": _severity_for(f),
                "category": _category_for(f),
                "title": _title_for(f, name, version),
                "description": f.get("detail", ""),
                "location": _location_for(name, version, result_ecosystem),
                # --- native fields (schema permits additionalProperties) ---
                "package": name,
                "version": version,
                "ecosystem": result_ecosystem,
            }
            # `cve` is a CVE identifier, nothing else: OUTDATED/STALE's
            # internal subtype id must never leak into this field.
            if f.get("type") in ("CVE", "KEV"):
                envelope_finding["cve"] = f.get("id")
            if f.get("fixed"):
                envelope_finding["fixed"] = f["fixed"]
            if f.get("source"):
                envelope_finding["source"] = f["source"]
            # Reachability (VS-I5) is a native annotation on the
            # known-vulnerability finding: it never rewrites severity.
            if f.get("reachability") is not None:
                envelope_finding["reachability"] = f["reachability"]
            if f.get("type") == "digest":
                # Native fields: the feed's advisory id and the matched
                # artifact digest. They never replace the envelope's own id.
                envelope_finding["advisory_id"] = f.get("advisory_id") or f.get("id")
                envelope_finding["digest"] = f.get("digest")
            # Named, bounded signal observations (slopsquatting metadata
            # heuristics): a native field, kept as a list of
            # {name, state, observation} dicts so each signal stays
            # explainable instead of collapsing into one score.
            if f.get("signals"):
                envelope_finding["signals"] = f["signals"]
            # License compliance (VS-I6) native fields: the normalized
            # declared license and the project license it was compared to.
            if f.get("type") == "license":
                envelope_finding["license"] = f.get("license")
                envelope_finding["project_license"] = f.get("project_license")
            # EPSS rides alongside the CVE finding as its own signal;
            # these fields never replace or rescale the CVSS severity.
            for key in ("kev", "epss", "epss_percentile", "epss_source", "epss_date"):
                if key in f:
                    envelope_finding[key] = f[key]
            if _is_non_scored(f):
                envelope_finding["non_scored"] = True
            out.append(envelope_finding)

    return out


def summarize(findings: list[dict]) -> dict:
    counts = {"total": len(findings), "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0,
              "non_scored_count": 0}
    for f in findings:
        counts[f["severity"]] += 1
        if f.get("non_scored"):
            counts["non_scored_count"] += 1
    return counts


def build_report(scan_results: list[dict], repo: str, ecosystem: str = "PyPI",
                  baseline_commit: Optional[str] = None) -> dict:
    """
    The single entry point: scan.py's raw per-package results in,
    a finding-envelope.schema.json-conformant dict out.
    """
    findings = to_findings(scan_results, ecosystem=ecosystem)

    report = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repo": repo,
        "findings": findings,
        "summary": summarize(findings),
    }
    if baseline_commit:
        report["baseline_commit"] = baseline_commit

    return report