"""
vsac/cli.py — CLI wiring for `vsac refresh`, `vsac scan`, `vsac sbom`, and
`vsac licenses`.

Ties together the layer split: refresh.py (network, cache-writer) ->
scan.py (pure cache-eval) -> schema.py (envelope translation) -> stdout
+ process exit code. This file owns none of that logic itself, only
argument parsing, ecosystem/package-file detection, and output/exit
plumbing. reachability.py (offline source-import heuristic) is applied
here, after cache evaluation, as an annotation on known-vulnerability
findings -- it never adds or re-scores a finding.

licenses.py is the fourth offline evaluator: `vsac licenses` reads cached
registry metadata and compares each dependency's declared license with the
project's own. It shares scan's exit-code convention (_finish_report), so
`--gate` and the non-scored fail-closed rule mean exactly the same thing
for both commands.

Exit codes (checked in this order):
  2 - usage/parse error (bad file, bad args) - argparse/parsers raise
  1 - a non_scored finding (coverage-gap, declined manifest, unusable
      cache entry, unpinned dependency), OR a finding at/above --gate
      severity. --gate defaults to HIGH and only governs scored findings;
      non_scored findings fail closed regardless of --gate.
  0 - clean scan under the selected gate

`vsac scan` never touches the network -- this file does not import
`refresh` inside the scan path, only inside the refresh path, so an
accidental network call from `scan` isn't just a style violation, it's
structurally absent from the code that runs. `vsac licenses` is equally
offline.

`vsac refresh` exits 1 when any OSV/registry fetch failed (the cache still
records the failure; the next scan surfaces it). `vsac sbom` exits 0 on
success / 2 on manifest or usage errors.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

from . import cache, digest, licenses, parsers, reachability, sbom, scan, schema
from ._version import __version__

# The manifest files recognised per ecosystem, in preference order. Used by
# directory auto-detection (first existing file wins) and by --ecosystem.
_ECOSYSTEM_FILES = {
    "PyPI": ("requirements.txt", "pyproject.toml"),
    "npm": ("package-lock.json", "package.json"),
    "rust": ("Cargo.lock", "Cargo.toml"),
}

_ECOSYSTEM_ORDER = ("PyPI", "npm", "rust")

_GATE_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_DEFAULT_GATE = "HIGH"


def _manifest_for_dir(path: Path, ecosystem: str) -> Optional[Path]:
    for filename in _ECOSYSTEM_FILES[ecosystem]:
        candidate = path / filename
        if candidate.exists():
            return candidate
    return None


def _project_root(target: str) -> Path:
    """The project a target belongs to: the directory itself, or a manifest's parent."""
    path = Path(target)
    return path if path.is_dir() else path.parent


def _ecosystem_for_file(path: Path) -> str:
    """Dispatch a single file target by its filename, not by assuming requirements.txt."""
    name = path.name.lower()
    if name in ("package-lock.json", "package.json"):
        return "npm"
    if name in ("cargo.lock", "cargo.toml"):
        return "rust"
    if name == "pyproject.toml":
        return "PyPI"
    if name.startswith("requirements") or name.endswith((".txt", ".in")):
        return "PyPI"
    raise parsers.ParseError(
        f"Unrecognized dependency file: {path} -- expected requirements*.txt, "
        f"pyproject.toml, package-lock.json/package.json, or Cargo.lock/Cargo.toml "
        f"(use --ecosystem to force a parser)"
    )


def _parse_file(path: Path, ecosystem: str) -> list[tuple[str, Optional[str]]]:
    if ecosystem == "PyPI":
        if path.name == "pyproject.toml":
            return parsers.parse_pyproject(path)
        return parsers.parse_requirements(path)
    if ecosystem == "npm":
        return parsers.parse_npm_project(path)
    if ecosystem == "rust":
        return parsers.parse_rust_project(path)
    raise parsers.ParseError(f"Unknown ecosystem: {ecosystem}")


def _parse_file_with_notes(path: Path, ecosystem: str) -> tuple[list[tuple[str, Optional[str]]], list[str]]:
    """Parse a manifest, returning coverage notes for unnameable requirement lines."""
    if ecosystem == "PyPI" and path.name != "pyproject.toml":
        return parsers.parse_requirements_with_notes(path)
    return _parse_file(path, ecosystem), []


def _resolve_installed_versions(packages: list[tuple[str, Optional[str]]]) -> list[tuple[str, Optional[str]]]:
    """
    Fill in a concrete version for range/unpinned specs from the running
    environment. Exact pins are never overridden.
    """
    return [
        (name, version if version is not None else parsers.resolve_installed_version(name))
        for name, version in packages
    ]


def _detect_targets(target: str, ecosystem: Optional[str],
                    resolve_installed: bool = False) -> tuple[list[dict], list[dict]]:
    """
    Resolve what to scan from a target path.

    Returns (targets, declined):
      targets  -- [{"packages", "ecosystem", "source"}, ...], one per
                  detected manifest. A mixed polyglot repo yields ALL of
                  its ecosystems, not just the first one matched.
      declined -- [{"error", "ecosystem", "source"}, ...] for manifests
                  recognised but deliberately unparsed (Poetry-style
                  pyproject). These become non-scored lookup-error
                  findings in scan, and a non-zero exit in refresh/sbom.

    If ecosystem is given explicitly, only that ecosystem is resolved.
    """
    path = Path(target)
    if not path.exists():
        raise parsers.ParseError(f"Path not found: {target}")

    targets: list[dict] = []
    declined: list[dict] = []

    def _attempt(source: Path, eco: str) -> None:
        try:
            packages, notes = _parse_file_with_notes(source, eco)
        except parsers.UnsupportedManifestError as e:
            declined.append({"error": e, "ecosystem": eco, "source": str(source)})
        else:
            if resolve_installed:
                packages = _resolve_installed_versions(packages)
            # Exact (name, version) duplicates are collapsed here so every
            # consumer -- scan findings, SBOM components -- sees one entry.
            targets.append({"packages": parsers.dedupe_packages(packages),
                            "ecosystem": eco, "source": str(source),
                            "notes": notes})

    if ecosystem:
        if path.is_dir():
            manifest = _manifest_for_dir(path, ecosystem)
            if manifest is None:
                looked = ", ".join(_ECOSYSTEM_FILES[ecosystem])
                raise parsers.ParseError(
                    f"No {ecosystem} manifest found under {target} (looked for {looked})"
                )
            _attempt(manifest, ecosystem)
        else:
            _attempt(path, ecosystem)
    elif path.is_file():
        _attempt(path, _ecosystem_for_file(path))
    else:
        for eco in _ECOSYSTEM_ORDER:
            manifest = _manifest_for_dir(path, eco)
            if manifest is not None:
                _attempt(manifest, eco)

    return targets, declined


def cmd_refresh(args: argparse.Namespace) -> int:
    from . import refresh  # imported only here -- refresh is the one path allowed to hit the network

    try:
        targets, declined = _detect_targets(args.target, args.ecosystem,
                                            resolve_installed=not args.no_resolve_installed)
    except parsers.ParseError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2

    for d in declined:
        # refresh has no --json envelope contract to honor (unlike scan) --
        # it's a network op with nothing to fetch for this manifest, so this
        # stays a plain usage-style failure.
        print(f"[!] {d['error']}", file=sys.stderr)

    if not targets:
        print(f"[!] No packages found in {args.target}", file=sys.stderr)
        return 2

    cache_dir = Path(args.cache_dir) if args.cache_dir else cache.DEFAULT_CACHE_DIR
    osv_errors = registry_errors = refreshed = unpinned = 0
    kev_errors = epss_errors = 0
    # Shared across targets: a polyglot repo fetches the KEV catalog once.
    enrichment_state: dict = {}

    for t in targets:
        for note in t.get("notes", []):
            print(f"  [!] {note}", file=sys.stderr)
        if not t["packages"]:
            continue
        print(f"  refreshing {len(t['packages'])} {t['ecosystem']} package(s) "
              f"from {t['source']} -> {cache_dir}")
        result = refresh.refresh_packages(t["packages"], ecosystem=t["ecosystem"],
                                          cache_dir=cache_dir,
                                          enrichment_state=enrichment_state)
        refreshed += result["refreshed"]
        osv_errors += result["osv_errors"]
        registry_errors += result["registry_errors"]
        unpinned += result["unpinned"]
        kev_errors += result.get("kev_errors", 0)
        epss_errors += result.get("epss_errors", 0)

    print(f"  refreshed: {refreshed}")
    if unpinned:
        print(f"  [!] {unpinned} unpinned package(s) -- OSV lookup skipped; "
              f"pin with == for a real assessment", file=sys.stderr)
    if kev_errors or epss_errors:
        print(
            f"  [!] {kev_errors} KEV fetch error(s), {epss_errors} EPSS fetch error(s) -- "
            f"recorded in cache, will surface as enrichment lookup-error findings on scan",
            file=sys.stderr,
        )
    if osv_errors or registry_errors:
        print(
            f"  [!] {osv_errors} OSV fetch error(s), "
            f"{registry_errors} registry fetch error(s) -- "
            f"recorded in cache, will surface as lookup-error findings on scan",
            file=sys.stderr,
        )

    if declined:
        return 2
    if refreshed == 0:
        # Nothing was fetched, so this must not look like a successful
        # refresh. Same "nothing to scan" usage error as cmd_scan.
        print(f"[!] No packages found in {args.target}", file=sys.stderr)
        return 2
    if osv_errors or registry_errors or kev_errors or epss_errors:
        # Any failed fetch (partial or total) means the cache is
        # incomplete for this run; a zero exit would claim a clean
        # refresh that did not happen.
        return 1
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    if args.digest is None and (args.allowed_signers or args.allow_unsigned
                                or args.signer_identity):
        print("[!] --allowed-signers/--allow-unsigned/--signer-identity "
              "require --digest", file=sys.stderr)
        return 2
    if args.signer_identity and not args.allowed_signers:
        print("[!] --signer-identity requires --allowed-signers", file=sys.stderr)
        return 2

    try:
        targets, declined = _detect_targets(args.target, args.ecosystem,
                                            resolve_installed=not args.no_resolve_installed)
    except parsers.ParseError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2

    if not targets and not declined:
        print(f"[!] No packages found in {args.target}", file=sys.stderr)
        return 2

    # Opt-in digest tier: the snapshot is local input, so this stays
    # offline. Verification happens before any JSON is parsed, and every
    # failure (unsigned, bad signature, malformed, expired) is exit 2.
    digest_index = None
    if args.digest is not None:
        try:
            snapshot = digest.load_verified_snapshot(
                args.digest,
                allowed_signers=args.allowed_signers,
                allow_unsigned=args.allow_unsigned,
                identity=args.signer_identity,
            )
        except digest.SnapshotError as e:
            print(f"[!] {e}", file=sys.stderr)
            return 2
        # One index for the whole run, not one normalized scan per package.
        digest_index = digest.SnapshotIndex(snapshot["entries"])
        if args.allowed_signers is None:
            print(f"[!] --allow-unsigned: snapshot signature NOT verified "
                  f"({args.digest})", file=sys.stderr)

    cache_dir = Path(args.cache_dir) if args.cache_dir else cache.DEFAULT_CACHE_DIR

    results: list[dict] = []
    for t in targets:
        for note in t.get("notes", []):
            # A requirement line that could not be named (unnamed VCS/
            # editable/local archive) is still unassessed scope: surface
            # it as a non-scored lookup-error, never silence.
            results.append({
                "name": Path(t["source"]).name or t["source"],
                "version": None,
                "ecosystem": t["ecosystem"],
                "findings": [{"type": "lookup_error", "detail": note, "non_scored": True}],
            })
        if not t["packages"]:
            continue
        scanned = scan.scan_packages(t["packages"], ecosystem=t["ecosystem"], cache_dir=cache_dir)
        for result in scanned:
            result["ecosystem"] = t["ecosystem"]
            if digest_index is not None:
                # Independent of cache state: a known-bad package is worth
                # reporting even when OSV data for it was never refreshed.
                result["findings"].extend(digest_index.findings_for(
                    result["name"], result["version"], t["ecosystem"]))
        results.extend(scanned)

    for d in declined:
        # Recognized-but-declined manifest: a synthetic, non-scored
        # lookup-error scoped to the manifest itself (no packages were
        # extracted). See DECISIONS.md §4/§5.
        results.append({
            "name": Path(d["source"]).name or d["source"],
            "version": None,
            "ecosystem": d["ecosystem"],
            "findings": [{"type": "lookup_error", "detail": str(d["error"]),
                          "declined_manifest": True}],
        })

    # Reachability (VS-I5): annotate known-vulnerability findings with
    # whether the project's source imports the package. Native field on
    # the existing finding only -- never a new finding, never a severity
    # change. not_found is heuristic absence, not proof of non-exploit.
    if args.reachability and targets:
        dep_specs = [(name, t["ecosystem"]) for t in targets for name, _v in t["packages"]]
        if dep_specs and any(f.get("type") == "CVE" for r in results for f in r["findings"]):
            reach = reachability.scan_project(_project_root(args.target), dep_specs)
            for result in results:
                for finding in result["findings"]:
                    if finding.get("type") != "CVE":
                        continue
                    annotation = reach.get((result.get("ecosystem"), result["name"]))
                    if annotation is not None:
                        finding["reachability"] = annotation

    if not results:
        print(f"[!] No packages found in {args.target}", file=sys.stderr)
        return 2

    return _finish_report(results, args)


def _finish_report(results: list[dict], args: argparse.Namespace,
                   heading: str = "vsac scan", notes: Optional[list[str]] = None) -> int:
    """
    Shared output + exit policy for the finding-report commands (scan,
    licenses): build the envelope, print it, and apply the gate. Non-scored
    findings always exit 1 regardless of --gate (DECISIONS.md §7).
    """
    report = schema.build_report(results, repo=str(Path(args.target).resolve()))

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_human(report, heading=heading, notes=notes)

    coverage_gap = scan.has_coverage_gap(results)
    non_scored = any(f.get("non_scored") for f in report["findings"])
    gate_rank = _GATE_RANK[args.gate]
    blocking = [f for f in report["findings"]
                if not f.get("non_scored") and _GATE_RANK[f["severity"]] >= gate_rank]

    if not args.json:
        if coverage_gap:
            gap_count = sum(1 for r in results for f in r["findings"] if f["type"] == "coverage-gap")
            print(
                f"\n[!] {gap_count} coverage-gap finding(s) present "
                f"-- run 'vsac refresh {args.target}' to populate the cache. Exiting non-zero (fail-closed).",
                file=sys.stderr,
            )
        if non_scored:
            print("\n[!] non-scored finding(s) present (unassessed target or unusable data) "
                  "-- exiting non-zero regardless of --gate (fail-closed).", file=sys.stderr)
        elif blocking:
            print(f"\n[!] {len(blocking)} finding(s) at or above --gate {args.gate} "
                  f"-- exiting non-zero.", file=sys.stderr)

    if coverage_gap or non_scored or blocking:
        return 1
    return 0


def cmd_sbom(args: argparse.Namespace) -> int:
    """
    Emit a CycloneDX 1.7 or SPDX 2.3 BOM from the dependency manifest.

    Data-export command, not a findings-report path: stdout is the BOM
    document itself, so the "--json emits a finding envelope" rule does
    not apply here. No cache requirement and no network: registry
    metadata (licenses) is best-effort enrichment from the refresh
    cache only. Exit codes: 0 on success, 2 on manifest/usage errors.
    """
    try:
        targets, declined = _detect_targets(args.target, args.ecosystem)
    except parsers.ParseError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2

    if declined:
        for d in declined:
            print(f"[!] {d['error']}", file=sys.stderr)
        return 2

    if not targets:
        print(f"[!] No packages found in {args.target}", file=sys.stderr)
        return 2

    ecosystems = {t["ecosystem"] for t in targets}
    if len(ecosystems) > 1:
        print(
            f"[!] Multiple ecosystems detected ({', '.join(sorted(ecosystems))}): "
            f"one BOM has one purl vocabulary. Re-run with --ecosystem to pick one.",
            file=sys.stderr,
        )
        return 2

    ecosystem = targets[0]["ecosystem"]
    packages: list[tuple[str, Optional[str]]] = []
    for t in targets:
        for note in t.get("notes", []):
            print(f"[!] {note}", file=sys.stderr)
        packages.extend(t["packages"])
    packages = parsers.dedupe_packages(packages)
    if not packages:
        print(f"[!] No packages found in {args.target}", file=sys.stderr)
        return 2

    target = Path(args.target)
    product_name = target.name if target.is_dir() else target.stem
    # Reachability is off by default for the BOM export; when enabled it
    # annotates each component (CycloneDX property / SPDX comment).
    reach = None
    if args.reachability:
        reach = reachability.scan_project(
            _project_root(args.target), [(name, ecosystem) for name, _v in packages])
    doc = sbom.build_sbom(packages, ecosystem=ecosystem, product_name=product_name,
                          fmt=args.format, cache_dir=args.cache_dir, reachability=reach)
    print(json.dumps(doc, indent=2))
    return 0


def cmd_licenses(args: argparse.Namespace) -> int:
    """
    License-compliance check over the dependency manifest, entirely offline:
    every declared license comes from the registry metadata already in the
    refresh cache (licenses.py). Emits the same finding envelope as scan and
    follows the same --gate/exit-code convention (DECISIONS.md §7).
    """
    try:
        targets, declined = _detect_targets(args.target, args.ecosystem,
                                            resolve_installed=True)
    except parsers.ParseError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2

    if not targets and not declined:
        print(f"[!] No packages found in {args.target}", file=sys.stderr)
        return 2

    if args.project_license is not None:
        project = licenses.project_license(args.project_license, source="--project-license")
    else:
        project = licenses.detect_project_license(_project_root(args.target))

    allow = frozenset(set(licenses.DEFAULT_ALLOW) | set(licenses.parse_spdx_list(args.allow)))
    deny = frozenset(licenses.parse_spdx_list(args.deny))
    cache_dir = Path(args.cache_dir) if args.cache_dir else cache.DEFAULT_CACHE_DIR

    results: list[dict] = []
    for t in targets:
        for note in t.get("notes", []):
            results.append({
                "name": Path(t["source"]).name or t["source"],
                "version": None,
                "ecosystem": t["ecosystem"],
                "findings": [{"type": "lookup_error", "detail": note, "non_scored": True}],
            })
        if not t["packages"]:
            continue
        checked = licenses.evaluate_packages(
            t["packages"], ecosystem=t["ecosystem"], project=project,
            allow=allow, deny=deny, cache_dir=cache_dir)
        for result in checked:
            result["ecosystem"] = t["ecosystem"]
        results.extend(checked)

    for d in declined:
        results.append({
            "name": Path(d["source"]).name or d["source"],
            "version": None,
            "ecosystem": d["ecosystem"],
            "findings": [{"type": "lookup_error", "detail": str(d["error"]),
                          "declined_manifest": True}],
        })

    if not results:
        print(f"[!] No packages found in {args.target}", file=sys.stderr)
        return 2

    return _finish_report(
        results, args, heading="vsac licenses",
        notes=[f"project license: {project['expression']} ({project['source']})"],
    )


def _safe_text(value: object) -> str:
    """
    Render untrusted (feed-controlled) text safely for a terminal.

    Control characters -- notably ANSI escapes -- are escaped so they are
    displayed instead of executed, and lone surrogates are replaced: a
    snapshot id containing one would otherwise raise UnicodeEncodeError on
    a strict UTF-8 stdout. The JSON path needs none of this: json.dumps
    already escapes both.
    """
    out: list[str] = []
    for ch in str(value):
        code = ord(ch)
        if ch in " \t" or ch.isprintable():
            out.append(ch)
        elif 0xD800 <= code <= 0xDFFF:
            out.append("\ufffd")
        elif code < 0x100:
            out.append(f"\\x{code:02x}")
        else:
            out.append(f"\\u{code:04x}")
    return "".join(out)


def _print_human(report: dict, heading: str = "vsac scan",
                 notes: Optional[list[str]] = None) -> None:
    print(f"{heading} — {_safe_text(report['repo'])}")
    for note in notes or []:
        print(f"  {_safe_text(note)}")
    print(f"  {report['summary']['total']} finding(s): "
          f"{report['summary']['CRITICAL']} critical, {report['summary']['HIGH']} high, "
          f"{report['summary']['MEDIUM']} medium, {report['summary']['LOW']} low, "
          f"{report['summary']['INFO']} info")
    print()
    for f in report["findings"]:
        print(f"  [{f['severity']:>8}] {_safe_text(f['id'])}  {_safe_text(f['title'])}")
        if f.get("description"):
            print(f"             {_safe_text(f['description'])}")
        reach = f.get("reachability")
        if reach:
            detail = reach["state"]
            if reach.get("evidence"):
                detail += f" ({', '.join(reach['evidence'])})"
            if reach.get("reason"):
                detail += f" -- {reach['reason']}"
            print(f"             reachability: {_safe_text(detail)}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vsac", description="Venom-Sac — Gossamer Suite dependency risk scanner")
    parser.add_argument("--version", action="version", version=f"vsac {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("target", nargs="?", default=".",
                         help="requirements.txt, pyproject.toml, package.json/package-lock.json, "
                              "Cargo.toml/Cargo.lock, or project dir (default: current directory)")
    common.add_argument("--ecosystem", choices=["PyPI", "npm", "rust"], default=None,
                         help="Force ecosystem instead of auto-detecting from target")
    common.add_argument("--cache-dir", default=None, help="Override cache directory")

    p_refresh = sub.add_parser("refresh", parents=[common], help="Fetch OSV + registry data into local cache (network)")
    p_refresh.add_argument("--no-resolve-installed", action="store_true",
                           help="Do not resolve range/unpinned specs from the running environment")
    p_refresh.set_defaults(func=cmd_refresh)

    p_scan = sub.add_parser("scan", parents=[common], help="Evaluate packages against local cache only (no network)")
    p_scan.add_argument("--json", action="store_true", help="Emit finding-envelope-conformant JSON instead of human output")
    p_scan.add_argument("--no-resolve-installed", action="store_true",
                        help="Do not resolve range/unpinned specs from the running environment")
    p_scan.add_argument("--reachability", action=argparse.BooleanOptionalAction, default=True,
                        help="Annotate known-vulnerability findings with whether the project's "
                             "source imports the package (heuristic, offline; default: on). "
                             "Never changes severity -- not_found is not proof.")
    p_scan.add_argument("--gate", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], default=_DEFAULT_GATE,
                        help=f"Minimum scored severity that fails the scan (default: {_DEFAULT_GATE}). "
                             f"Non-scored findings always fail closed regardless of this.")
    p_scan.add_argument("--digest", metavar="SNAPSHOT", default=None,
                        help="Also match packages against a signed threat-feed snapshot "
                             "(local file; no network). Requires --allowed-signers, "
                             "or --allow-unsigned to skip verification.")
    p_scan.add_argument("--allowed-signers", metavar="FILE", default=None,
                        help="allowed_signers file used to verify the --digest snapshot's "
                             "detached .sig with ssh-keygen -Y verify")
    p_scan.add_argument("--signer-identity", metavar="PRINCIPAL", default=None,
                        help="Signer principal for ssh-keygen -Y verify "
                             "(default: first principal in --allowed-signers)")
    p_scan.add_argument("--allow-unsigned", action="store_true",
                        help="Accept a --digest snapshot without checking its signature "
                             "(insecure; local testing only)")
    p_scan.set_defaults(func=cmd_scan)

    p_sbom = sub.add_parser("sbom", parents=[common],
                            help="Emit a CycloneDX 1.7 or SPDX 2.3 SBOM from the dependency manifest (no network)")
    p_sbom.add_argument("--format", choices=["cyclonedx", "spdx"], default="cyclonedx",
                        help="SBOM format (default: cyclonedx)")
    p_sbom.add_argument("--reachability", action=argparse.BooleanOptionalAction, default=False,
                        help="Annotate BOM components with source-import reachability "
                             "(heuristic, offline; default: off)")
    p_sbom.set_defaults(func=cmd_sbom)

    p_licenses = sub.add_parser("licenses", parents=[common],
                                help="License-compliance check from cached registry metadata (no network)")
    p_licenses.add_argument("--project-license", metavar="SPDX", default=None,
                            help="Project license (SPDX id/expression). Default: detect from "
                                 "pyproject.toml/package.json/README, else Unknown")
    p_licenses.add_argument("--allow", metavar="SPDX,...", default=None,
                            help="Extra allowed license ids, comma-separated "
                                 "(extends the default permissive allowlist)")
    p_licenses.add_argument("--deny", metavar="SPDX,...", default=None,
                            help="Denied license ids, comma-separated (deny wins over allow)")
    p_licenses.add_argument("--json", action="store_true",
                            help="Emit finding-envelope-conformant JSON instead of human output")
    p_licenses.add_argument("--gate", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
                            default=_DEFAULT_GATE,
                            help=f"Minimum scored severity that fails the check "
                                 f"(default: {_DEFAULT_GATE}). Non-scored findings always fail closed.")
    p_licenses.set_defaults(func=cmd_licenses)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
