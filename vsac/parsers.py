"""
vsac/parsers.py — dependency-file parsers (ported from xbom).

parse_requirements, parse_npm_project, parse_rust_project (plus the
looks_like_xbom_report guard parse_requirements relies on) read project
files off disk and return (name, version) tuples. None of these touch the
network or the cache, so they get their own file rather than living
inside scan.py or refresh.py.

Deviations from the xbom originals, all deliberate:
  - parse_requirements no longer calls sys.exit() on a bad path; parse
    errors raise ParseError and the caller decides (print + exit, or
    orchestrate). Control-flow change only.
  - All file reads use utf-8-sig and turn UnicodeDecodeError/OSError into
    ParseError instead of a traceback. A manifest that cannot be decoded
    is a usage error, not a crash.
  - A lockfile that exists but is truncated/invalid JSON/TOML raises
    ParseError instead of silently yielding "no packages found".
  - requirements parsing understands pip's actual line grammar: option
    lines (-r/--index-url/--hash/...), inline comments, environment
    markers, extras, and only treats ==/=== as an exact pin. It never
    mints fake packages out of option flags.
  - npm/Cargo parsers accept either a project directory or the manifest
    file itself, so `vsac scan package-lock.json` does the obvious thing.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterator, Optional
from urllib.parse import urlsplit


class ParseError(Exception):
    """Raised on an unreadable or misidentified dependency file."""


class UnsupportedManifestError(Exception):
    """
    Raised when a manifest is correctly identified but its dependency
    section uses a format VSac deliberately does not parse (currently:
    Poetry's [tool.poetry.dependencies]).

    Deliberately NOT a subclass of ParseError. ParseError means "there is
    nothing to scan here" and callers (cli.py) exit 2 without attempting
    --json output, per the pre-existing usage/parse-error contract.
    UnsupportedManifestError means the opposite: VSac recognizes exactly
    what this is and is choosing not to parse it -- that's real
    information the caller should surface as a normal lookup-error
    finding through the standard --json envelope path, not a crash.
    See DECISIONS.md's manifest-format-coverage addendum.
    """


# Signatures that only ever appear in xbom's own printed/exported output,
# never in a genuine requirements.txt. Used by looks_like_xbom_report() to
# guard against a report file being accidentally re-fed into parse_requirements.
XBOM_REPORT_SIGNATURES = [
    "XBOM — SOFTWARE BILL OF MATERIALS",
    "XBOM — SECURITY SCAN",
    "querying OSV and PyPI for",
    "scanning ",  # "scanning N packages (CVE, supply chain, slopsquatting)..."
    "name corrections applied before scanning",
]

# A URL-ish token (scheme://... or a VCS prefix). Used to keep a magic
# phrase that happens to live inside a URL fragment from being mistaken
# for report prose.
_URL_TOKEN = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.\-]*://|(?:git|hg|svn|bzr)\+)\S*",
                        re.IGNORECASE)


def _read_text(path: Path, what: str) -> str:
    """
    Read a manifest as UTF-8 (BOM tolerated). Every failure mode becomes
    ParseError: missing, unreadable, or not actually UTF-8 text.
    """
    try:
        return path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        raise ParseError(
            f"{what} not found: {path} "
            f"(tip: point vsac at the project directory, or pass the manifest explicitly)"
        )
    except PermissionError:
        raise ParseError(f"Permission denied reading {what}: {path}")
    except UnicodeDecodeError as e:
        raise ParseError(
            f"{what} is not valid UTF-8 text: {path} ({e}) -- "
            f"re-save it as UTF-8 (a BOM is fine) and retry"
        )
    except OSError as e:
        raise ParseError(f"Could not read {what}: {path} ({e})")


def looks_like_xbom_report(raw_text: str) -> bool:
    """
    Return True if raw_text looks like an xbom-generated report rather
    than a genuine requirements file. Reports are for reading, not for
    re-scanning -- feeding one back into parse_requirements produces
    garbage entries (e.g. a bogus 'xbom' component) extracted from
    headers and labels that loosely match the package-name pattern.

    Matching is against comment-stripped content (pip semantics: '#' is
    an inline comment only when preceded by whitespace, so URL fragments
    survive), and URL tokens are blanked before signature matching: a
    magic phrase inside a URL fragment is not report prose.
    """
    content_lines = []
    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        line = _strip_inline_comment(line)
        if line:
            content_lines.append(line)

    for line in content_lines:
        text = _URL_TOKEN.sub(" ", line)
        if any(signature in text for signature in XBOM_REPORT_SIGNATURES):
            return True

    # A long run of "=" or "-" characters is xbom's section-separator
    # style. Only a bare separator LINE counts: "# ---" comment banners are
    # ordinary requirements-file formatting and must not be rejected.
    for line in content_lines:
        if re.fullmatch(r"[=\-]{20,}", line):
            return True

    return False


def _logical_lines(raw_text: str) -> Iterator[str]:
    """Join pip's backslash line continuations into one logical line."""
    buffer = ""
    for raw_line in raw_text.splitlines():
        line = raw_line.rstrip()
        if line.endswith("\\"):
            buffer += line[:-1] + " "
            continue
        yield buffer + line
        buffer = ""
    if buffer:
        yield buffer


def _strip_inline_comment(line: str) -> str:
    # PEP 508 comments start with '#' preceded by whitespace; a bare '#'
    # can be part of a URL fragment (#egg=...), so don't split on that.
    return re.split(r"\s+#", line, maxsplit=1)[0].strip()


_ARCHIVE_SUFFIXES = (".whl", ".tar.gz", ".tgz", ".tar.bz2", ".zip")


def _parse_archive_name(filename: str) -> Optional[tuple[str, Optional[str]]]:
    """Extract (name, version) from a wheel/sdist filename, or None."""
    lower = filename.lower()
    if lower.endswith(".whl"):
        # {distribution}-{version}(-{build})?-{python}-{abi}-{platform}.whl
        parts = filename[: -len(".whl")].split("-")
        if len(parts) >= 2 and parts[0] and parts[1]:
            return (parts[0].lower(), parts[1])
        return None
    for suffix in (".tar.gz", ".tgz", ".tar.bz2", ".zip"):
        if lower.endswith(suffix):
            stem = filename[: -len(suffix)]
            match = re.match(r"^(.+?)-(\d[^-]*)$", stem)
            if match:
                return (match.group(1).lower(), match.group(2))
            return None
    return None


def _looks_like_path_requirement(line: str) -> bool:
    if re.match(r"^(?:\.{0,2}/|/|~/|[A-Za-z]:[\\/])", line):
        return True
    return line.split("#", 1)[0].lower().endswith(_ARCHIVE_SUFFIXES)


# VCS URLs come both as "<vcs>+<transport>://..." (git+https, hg+ssh, ...)
# and as a bare scheme (git://, ssh://, svn://). Both are direct references,
# not package names -- the name must come from #egg= or the repo path.
_VCS_PREFIX = re.compile(r"^(?:(?:git|hg|svn|bzr)\+|(?:git|hg|svn|bzr|ssh)://)", re.IGNORECASE)


def _vcs_package_name(line: str) -> Optional[str]:
    """Package name for a VCS URL: #egg= wins, else the repository basename."""
    egg = re.search(r"#egg=([A-Za-z0-9_.\-]+)", line)
    if egg:
        return egg.group(1).lower()

    parsed = urlsplit(line)
    path = parsed.path if parsed.scheme else line.split("#", 1)[0]
    base = Path(path.rstrip("/")).name
    if base.endswith(".git"):
        base = base[:-4]
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", base or "") and base.lower() not in {
        "git", "hg", "svn", "bzr", "ssh",
    }:
        return base.lower()
    return None


def _parse_path_requirement(line: str) -> Optional[tuple[str, Optional[str]]]:
    path_part = line.split("#", 1)[0].strip()
    if not path_part:
        return None
    return _parse_archive_name(Path(path_part).name)


def _load_toml_module():
    """
    The TOML reader: stdlib tomllib on Python 3.11+, else the optional
    tomli backport, else None (Python 3.10 without tomli).

    Callers must treat None as an explicit limitation -- a ParseError or a
    coverage note -- never as "this manifest has no dependencies". That
    silent-empty distinction is exactly what VS-26 was about.
    """
    try:
        import tomllib
        return tomllib
    except ImportError:
        try:
            import tomli
            return tomli
        except ImportError:
            return None


def _project_identity(project_dir: Path) -> Optional[tuple[str, Optional[str]]]:
    """name/version of a local project, from pyproject.toml or setup.cfg."""
    pyproject = project_dir / "pyproject.toml"
    if pyproject.exists():
        toml = _load_toml_module()
        if toml is not None:
            try:
                data = toml.loads(_read_text(pyproject, "pyproject.toml"))
            except (ParseError, toml.TOMLDecodeError):
                data = {}
            project = data.get("project")
            if isinstance(project, dict) and isinstance(project.get("name"), str):
                version = project.get("version")
                return (project["name"].lower(), version if isinstance(version, str) else None)
            tool = data.get("tool")
            poetry = tool.get("poetry") if isinstance(tool, dict) else None
            if isinstance(poetry, dict) and isinstance(poetry.get("name"), str):
                version = poetry.get("version")
                return (poetry["name"].lower(), version if isinstance(version, str) else None)

    setup_cfg = project_dir / "setup.cfg"
    if setup_cfg.exists():
        import configparser
        cfg = configparser.ConfigParser()
        try:
            cfg.read_string(_read_text(setup_cfg, "setup.cfg"))
        except (ParseError, configparser.Error):
            return None
        if cfg.has_section("metadata") and cfg.get("metadata", "name", fallback=""):
            version = cfg.get("metadata", "version", fallback="") or None
            return (cfg.get("metadata", "name").lower(), version)
    return None


def _parse_editable(spec: str, base_dir: Path, notes: list[str]) -> Optional[tuple[str, Optional[str]]]:
    """
    Resolve `-e/--editable <spec>` to a package identity where possible:
    #egg= wins, then a local project's own name/version. Anything
    unnameable is recorded as a note (surfaced as a non-scored finding by
    the CLI) instead of being dropped silently.
    """
    egg = re.search(r"#egg=([A-Za-z0-9_.\-]+)", spec)
    if egg:
        return (egg.group(1).lower(), None)

    if _VCS_PREFIX.match(spec):
        vcs_name = _vcs_package_name(spec)  # egg wins, else repo basename
        if vcs_name:
            return (vcs_name, None)
        notes.append(f"editable VCS requirement could not be named and was not assessed: {spec}")
        return None

    target = re.sub(r"\[[^\]]*\]$", "", spec.split("#", 1)[0].strip())
    if not target:
        notes.append(f"editable requirement has no target and was not assessed: {spec}")
        return None

    target_path = Path(target)
    if not target_path.is_absolute():
        target_path = base_dir / target_path

    if target_path.is_file():
        parsed = _parse_archive_name(target_path.name)
        if parsed:
            return parsed
        notes.append(f"editable archive requirement could not be named and was not assessed: {spec}")
        return None
    if target_path.is_dir():
        identity = _project_identity(target_path)
        if identity:
            return identity
        if (target_path / "pyproject.toml").exists() and _load_toml_module() is None:
            notes.append(
                f"editable local project has a pyproject.toml but no TOML parser is "
                f"available on this Python (install tomli or use Python 3.11+); "
                f"not assessed: {spec}"
            )
        else:
            notes.append(
                f"editable local project has no discoverable name/version and was not assessed: {spec}"
            )
        return None

    notes.append(f"editable requirement target does not exist and was not assessed: {spec}")
    return None


def parse_requirements_with_notes(req_file) -> tuple[list[tuple[str, Optional[str]]], list[str]]:
    """
    Same as parse_requirements, plus coverage notes for requirement lines
    that could not be turned into a package (unnamed VCS/editable/local
    archives). The CLI surfaces each note as a non-scored lookup-error
    finding, so "skipped" is visible instead of a silent clean scan.
    """
    notes: list[str] = []
    packages = parse_requirements(req_file, _notes=notes)
    return packages, notes


def parse_requirements(req_file, _seen: Optional[set] = None,
                       _notes: Optional[list[str]] = None) -> list[tuple[str, Optional[str]]]:
    """
    Read a requirements file and return a list of (name, version) tuples.

    Only an exact pin (==/===) yields a version; range specifiers
    (>=, ~=, <, ...) yield None, exactly like an unpinned line -- they do
    not identify one installed version. Option lines are handled, not
    parsed as packages: -r/--requirement is followed (recursively),
    editable/local/VCS specs are resolved to a real name where possible,
    and everything else (--index-url, --hash, constraints, ...) is
    skipped. Lines that cannot be named are appended to `_notes` when the
    caller passed one (see parse_requirements_with_notes).
    """
    path = Path(req_file)
    if path.is_dir():
        raise ParseError(
            f"Expected a requirements.txt file, got a directory: {req_file} "
            f"(tip: point vsac at the directory, or pass the requirements.txt inside it)"
        )

    seen = set() if _seen is None else _seen
    resolved = path.resolve()
    if resolved in seen:
        raise ParseError(f"Recursive -r/--requirement reference: {path}")
    seen.add(resolved)

    raw_text = _read_text(path, "requirements file")

    if looks_like_xbom_report(raw_text):
        raise ParseError(
            f"This looks like an xbom/vsac-generated report, not a requirements file: {req_file} "
            f"(point 'scan' at the actual requirements.txt, not a file in reports/)"
        )

    packages: list[tuple[str, Optional[str]]] = []

    def note(message: str) -> None:
        if _notes is not None:
            _notes.append(message)

    for line in _logical_lines(raw_text):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        line = _strip_inline_comment(line)
        if not line:
            continue

        if line.startswith("-"):
            option = re.match(r"^(?:-r|--requirement)(?:\s+|=)(.+)$", line)
            if option:
                ref = Path(option.group(1).strip().strip("\"'"))
                if not ref.is_absolute():
                    ref = path.parent / ref
                packages.extend(parse_requirements(ref, _seen=seen, _notes=_notes))
                continue
            if line.startswith(("-e", "--editable")):
                spec = re.sub(r"^(?:-e|--editable)\s*", "", line)
                parsed = _parse_editable(spec, path.parent, _notes if _notes is not None else [])
                if parsed:
                    packages.append(parsed)
            # Every other option (--index-url, --hash, --extra-index-url,
            # -c, --find-links, ...) is configuration, not a dependency.
            continue

        if _VCS_PREFIX.match(line):
            vcs_name = _vcs_package_name(line)
            if vcs_name:
                packages.append((vcs_name, None))
            else:
                note(f"VCS requirement could not be named and was not assessed: {line}")
            continue

        if re.match(r"^(?:https?|file)://", line, re.IGNORECASE):
            egg = re.search(r"#egg=([A-Za-z0-9_.\-]+)", line)
            if egg:
                packages.append((egg.group(1).lower(), None))
                continue
            parsed = _parse_archive_name(Path(urlsplit(line).path).name)
            if parsed:
                packages.append(parsed)
            else:
                note(f"URL requirement could not be named and was not assessed: {line}")
            continue

        if _looks_like_path_requirement(line):
            parsed = _parse_path_requirement(line)
            if parsed:
                packages.append(parsed)
            else:
                note(f"path requirement could not be named and was not assessed: {line}")
            continue

        # Trailing hash options can share the logical line with the dep.
        line = re.split(r"\s+--hash[=\s]", line, maxsplit=1)[0].strip()
        # Environment markers don't change which package is named.
        line = line.split(";", maxsplit=1)[0].strip()
        if not line:
            continue

        # Package name: PEP 508 allows ASCII letters/digits/._-; taking the
        # unicode-aware "anything that isn't a specifier/extra/URL char"
        # run keeps a non-ASCII name intact (café stays café) instead of
        # truncating it to a fake package (caf).
        name_match = re.match(r"^([A-Za-z0-9][^\s=<>!~;\[\]()#@:/]*)", line)
        if not name_match:
            continue
        name = name_match.group(1).lower()
        rest = line[name_match.end():].strip()

        # Extras sit between the name and the specifier: foo[bar] == 1.0
        rest = re.sub(r"^\[[^\]]*\]", "", rest).strip()

        # Operator whitespace is insignificant: "flask == 2.0" is a pin.
        pin = re.match(r"^===?\s*([^\s,;]+)", rest)
        version = pin.group(1) if pin else None
        if version and version.endswith(".*"):
            # A wildcard pin is a range, not an installed version.
            version = None

        packages.append((name, version))

    return packages


def dedupe_packages(packages: list[tuple[str, Optional[str]]]) -> list[tuple[str, Optional[str]]]:
    """
    Collapse exact (name, version) duplicates, preserving first-seen
    order. requirements.txt commonly lists the same pin more than once
    (transitive includes); without this every finding and every SBOM
    component is emitted once per duplicate.
    """
    seen = set()
    out = []
    for name, version in packages:
        key = (name, version)
        if key in seen:
            continue
        seen.add(key)
        out.append((name, version))
    return out


def resolve_installed_version(name: str) -> Optional[str]:
    """
    Concrete version of an already-installed distribution, or None.

    A manifest that only declares a range ("jsonschema>=4.20,<5.0") does
    not identify an installed version, and OSV matches exact versions.
    When VSac runs inside the environment being audited (the suite's
    self-audit does), importlib.metadata is the honest concrete answer.
    Never invents a version: not installed -> None, which keeps the
    non-scored unpinned path.
    """
    from importlib import metadata
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return None
    except (ValueError, OSError):
        # Malformed metadata or an invalid distribution name must never
        # crash a scan; treat it as "unknown", not as a version.
        return None


def _parse_pep508_dep(dep_str: str) -> Optional[tuple[str, Optional[str]]]:
    """
    Extract (name, version) from a single PEP 508 dependency-specifier
    string, e.g. "requests>=2.31,<3" or "pytest==8.0.0" or
    "foo[extra]>=1 ; python_version >= '3.11'".

    version is the exact pin only (an "==" clause) -- same convention as
    parse_requirements. A range-only spec ("requests>=2.31,<3") yields
    version=None, exactly as an unpinned requirements.txt line would.
    Environment markers (after ";") and extras ("[extra]") are stripped
    since neither affects which package/version is actually installed.
    """
    dep_str = dep_str.split(";", 1)[0].strip()
    dep_str = re.sub(r"\[[^\]]*\]", "", dep_str)  # drop extras, e.g. "foo[extra]" -> "foo"

    m = re.match(r"^([A-Za-z0-9_.\-]+)", dep_str)
    if not m:
        return None
    name = m.group(1).lower()

    pin = re.search(r"==\s*([A-Za-z0-9_.\-]+)", dep_str[len(m.group(1)):])
    version = pin.group(1) if pin else None
    return (name, version)


def parse_pyproject(project_path) -> list[tuple[str, Optional[str]]]:
    """
    Return a list of (name, version) tuples from a PEP 621
    [project.dependencies] array.

    Scope, locked (see DECISIONS.md manifest-format-coverage addendum):
      - PEP 621 [project.dependencies]: parsed. This is a fixed, bounded
        spec -- an array of PEP 508 strings -- not an open-ended format.
      - Poetry's [tool.poetry.dependencies]: recognized but NOT parsed.
        Its version-constraint syntax (^1.2.3, ~1.2) is not PEP
        508-compatible; parsing it correctly is separate scope.
        Raises UnsupportedManifestError rather than silently returning
        [] or crashing -- "declined" is a stated position, not silence.
      - Anything else (no [project.dependencies], no [tool.poetry]):
        raises ParseError -- there is nothing here VSac recognizes at
        all, same category as a missing/unreadable requirements.txt.

    [project.optional-dependencies] is deliberately NOT parsed in this
    pass -- flagged as a natural, separate follow-up rather than folded
    in opportunistically (same DECISIONS.md-style caution against
    scope creep that applies to Poetry).

    accept a directory (containing pyproject.toml) or the file itself.
    TOML note: stdlib tomllib exists on 3.11+; on 3.10 the optional tomli
    backport is used if installed, otherwise this is a ParseError, not a
    silent empty scan.
    """
    toml = _load_toml_module()

    path = Path(project_path)
    pyproject_path = path / "pyproject.toml" if path.is_dir() else path

    if not pyproject_path.exists():
        raise ParseError(f"File not found: {pyproject_path}")

    if toml is None:
        raise ParseError(
            f"Cannot parse {pyproject_path}: this Python has no TOML parser "
            f"(tomllib on 3.11+, or the tomli backport), and VSac does not require "
            f"a third-party TOML dependency. Use a requirements.txt export instead."
        )

    raw_text = _read_text(pyproject_path, "pyproject.toml")

    try:
        data = toml.loads(raw_text)
    except toml.TOMLDecodeError as e:
        raise ParseError(f"Could not parse {pyproject_path} as TOML: {e}")

    project = data.get("project", {})
    deps = project.get("dependencies")

    if deps is not None:
        packages = []
        for dep in deps:
            if not isinstance(dep, str):
                continue
            parsed = _parse_pep508_dep(dep)
            if parsed:
                packages.append(parsed)
        return packages

    if "poetry" in data.get("tool", {}):
        raise UnsupportedManifestError(
            f"{pyproject_path} declares dependencies via [tool.poetry.dependencies] "
            f"(Poetry), which VSac recognizes but does not parse -- Poetry's "
            f"version-constraint syntax (^1.2.3, ~1.2) is not PEP 508-compatible. "
            f"This is a declined manifest format, not an unsupported one; see "
            f"DECISIONS.md. Convert to PEP 621 [project.dependencies], or run "
            f"'vsac scan --ecosystem PyPI requirements.txt' against an exported "
            f"requirements file instead."
        )

    raise ParseError(
        f"{pyproject_path} has neither [project.dependencies] (PEP 621) nor "
        f"[tool.poetry.dependencies] (Poetry) -- VSac found nothing recognizable to scan."
    )


def _project_root(project_path) -> Path:
    """Accept a project directory or one of its manifest files."""
    path = Path(project_path)
    return path.parent if path.is_file() else path


def parse_npm_project(project_path) -> list[tuple[str, Optional[str]]]:
    """
    Return a list of (name, version) tuples for a project's npm
    dependencies. Prefers package-lock.json (fully resolved versions);
    falls back to package.json (version ranges — less precise for a CVE
    scan, since the range doesn't tell you which exact version is
    actually installed, but better than nothing when no lockfile exists).

    Accepts the project directory or either manifest file. A lockfile that
    exists but is truncated/invalid JSON raises ParseError instead of
    being silently treated as "no packages". Returns [] only when neither
    file is present.
    """
    project_root = _project_root(project_path)
    lock_file = project_root / "package-lock.json"
    pkg_file = project_root / "package.json"

    if lock_file.exists():
        raw = _read_text(lock_file, "package-lock.json")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as e:
            raise ParseError(
                f"Could not parse {lock_file} (truncated or invalid JSON): {e} -- "
                f"re-generate it with 'npm install --package-lock-only'"
            )

        if data:
            packages = []
            # npm lockfile v2/v3 format: flat "packages" map keyed by
            # node_modules path, e.g. "node_modules/lodash".
            if "packages" in data:
                for pkg_path, info in data["packages"].items():
                    if not pkg_path or "node_modules/" not in pkg_path:
                        continue
                    name = pkg_path.split("node_modules/")[-1]
                    version = info.get("version")
                    if name and version:
                        packages.append((name, version))
            # npm lockfile v1 format: nested "dependencies" map.
            elif "dependencies" in data:
                for name, info in data["dependencies"].items():
                    version = info.get("version")
                    if version:
                        packages.append((name, version))

            if packages:
                # de-duplicate, keeping first version seen per name
                seen = {}
                for name, version in packages:
                    seen.setdefault(name, version)
                return sorted(seen.items())

    if pkg_file.exists():
        raw = _read_text(pkg_file, "package.json")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as e:
            raise ParseError(f"Could not parse {pkg_file} (truncated or invalid JSON): {e}")

        packages = {}
        for section in ("dependencies", "devDependencies"):
            for name, range_spec in data.get(section, {}).items():
                # Strip range operators (^, ~, >=, etc.) — not a resolved
                # version, just the loosest usable hint when no lockfile
                # is available to pin an exact one.
                cleaned = re.sub(r"^[\^~>=<\s]+", "", range_spec)
                packages[name] = cleaned

        return sorted(packages.items())

    return []


def parse_rust_project(project_path) -> list[tuple[str, Optional[str]]]:
    """
    Return a list of (name, version) tuples for a project's Rust/Cargo
    dependencies. Prefers Cargo.lock (fully resolved versions); falls
    back to Cargo.toml (version ranges, same caveat as npm's package.json
    fallback — a real range if no lockfile exists yet).

    Accepts the project directory or either file. Raises ParseError (not
    a silent []) for an unreadable/truncated lockfile, and when a Cargo
    manifest exists but this Python has no TOML parser (tomllib on 3.11+,
    or the optional tomli backport on 3.10).
    """
    toml = _load_toml_module()

    project_root = _project_root(project_path)
    lock_file = project_root / "Cargo.lock"
    toml_file = project_root / "Cargo.toml"

    if (lock_file.exists() or toml_file.exists()) and toml is None:
        raise ParseError(
            f"Cannot parse Cargo manifests under {project_root}: this Python has no "
            f"TOML parser (tomllib on 3.11+, or the tomli backport), and VSac does not "
            f"require a third-party TOML dependency."
        )

    if lock_file.exists() and toml:
        raw = _read_text(lock_file, "Cargo.lock")
        try:
            data = toml.loads(raw)
        except toml.TOMLDecodeError as e:
            raise ParseError(f"Could not parse {lock_file} (truncated or invalid TOML): {e}")

        if data:
            packages = {}
            for pkg in data.get("package", []):
                name = pkg.get("name")
                version = pkg.get("version")
                if name and version:
                    packages.setdefault(name, version)
            if packages:
                return sorted(packages.items())

    if toml_file.exists() and toml:
        raw = _read_text(toml_file, "Cargo.toml")
        try:
            data = toml.loads(raw)
        except toml.TOMLDecodeError as e:
            raise ParseError(f"Could not parse {toml_file} (truncated or invalid TOML): {e}")

        packages = {}
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            for name, spec in data.get(section, {}).items():
                if isinstance(spec, str):
                    version = re.sub(r"^[\^~>=<\s]+", "", spec)
                elif isinstance(spec, dict):
                    version = spec.get("version", "")
                    version = re.sub(r"^[\^~>=<\s]+", "", version) if version else "unpinned"
                else:
                    version = "unpinned"
                packages[name] = version

        return sorted(packages.items())

    return []
