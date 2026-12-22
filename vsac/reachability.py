"""
vsac/reachability.py -- offline, heuristic import reachability for dependencies.

For a dependency that already produced a known-vulnerability finding, the
question "does this project actually import it?" is answered by scanning
the project's own source files. Purely local file I/O -- no network, ever
-- and deliberately heuristic: this is not a resolver, a call graph, or a
proof of exploitability.

States (per dependency):
  - reachable  -- at least one import of the dependency was found. The
                  first imports are kept as bounded "path:line" evidence.
  - not_found  -- source files for the dependency's language were scanned
                  and no import matched. This is NOT proof the dependency
                  is unused: dynamic imports, generated code, aliasing (a
                  distribution name is not always the import name, e.g.
                  PyYAML -> yaml, beautifulsoup4 -> bs4), template strings
                  and files beyond the bounds below all defeat the scan.
  - unknown    -- nothing conclusive could be scanned: no scannable
                  source files of the relevant language, an unsupported
                  ecosystem, or a dependency name with no importable form.

`not_found` never changes a finding's severity and never removes it: a
CVE in a dependency that was not found in source is still a CVE (it may
be transitive, dev/test-only, imported dynamically, or simply missed by
this heuristic). The state is attached to the known-vulnerability finding
as the native `reachability` field only -- no separate finding is
emitted, so the severity scale and the gate are untouched.

Matching is by import root, normalized per language:
  - Python: top-level module, lowercased, "-" -> "_"
    (`from foo.bar import x` -> foo; `typing-extensions` -> typing_extensions)
  - JS/TS: package name, subpaths stripped, scopes kept
    (`@scope/pkg/sub` -> @scope/pkg; `lodash/fp` -> lodash)
  - Rust: crate name, lowercased, "-" -> "_" (`serde-json` -> serde_json)
  - Go: module path prefix (`github.com/x/y` matches `github.com/x/y/sub`)

Bounds (module constants, monkeypatchable in tests): at most MAX_FILES
source files, MAX_FILE_BYTES per file, MAX_EVIDENCE stored evidence
entries and MAX_MATCHES counted matches per dependency. Only regular
files are read -- FIFOs, devices, sockets and symlinks are skipped by
lstat before any open, and reads use O_NONBLOCK as a second line of
defense. Binary files (a NUL byte anywhere in the file), non-UTF-8 files,
minified files (a line longer than MAX_LINE_CHARS) and the usual build/
vendor/environment directories are skipped. A skipped file is never
counted as "scanned clean"; `truncated` is tracked per dependency, and a
file that could not be read is surfaced in `reason` rather than silently
weakening a not_found.
"""

from __future__ import annotations

import os
import re
import stat
from collections import Counter
from pathlib import Path
from typing import Iterable, Iterator, Optional

# Bounds. Remote-controlled input is the project tree itself, so every
# dimension of the walk is capped rather than trusted.
MAX_FILES = 2000
MAX_FILE_BYTES = 1 << 20      # 1 MiB per source file
MAX_LINE_CHARS = 2000         # any longer line => minified/generated, skip file
MAX_EVIDENCE = 5             # "path:line" entries stored per dependency
MAX_MATCHES = 1000           # matches counted per dependency

# Non-hidden directories that are never the project's own source. Hidden
# directories (.git, .venv, .tox, ...) are pruned separately.
SKIP_DIRS = frozenset({
    "node_modules", "bower_components", "vendor", "third_party",
    "venv", "env", "virtualenv", "__pycache__", "site-packages",
    "build", "dist", "target",
})

_LANG_BY_SUFFIX = {
    ".py": "python", ".pyi": "python",
    ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js",
    ".ts": "js", ".tsx": "js", ".mts": "js", ".cts": "js",
    ".rs": "rust",
    ".go": "go",
}

_LANG_LABEL = {
    "python": "Python",
    "js": "JavaScript/TypeScript",
    "rust": "Rust",
    "go": "Go",
}

# Which source language a dependency ecosystem can possibly be imported
# from. "go" has no manifest parser in VSac yet; the mapping exists so the
# module is usable for Go dependencies as soon as one lands (and by
# library callers today).
_LANGS_BY_ECOSYSTEM = {
    "PyPI": "python",
    "npm": "js",
    "rust": "rust",
    "go": "go",
}


# ------------------------------------------------------------------ normalization

def _normalize(lang: str, name: str) -> str:
    """Case-insensitive import-root normalization (see module docstring)."""
    name = name.strip().lower()
    if lang in ("python", "rust"):
        # A dash is never importable in Python/Rust: the distribution or
        # crate name uses it where the module uses an underscore.
        return name.replace("-", "_")
    return name


def _normalize_dependency(lang: str, name: str) -> str:
    if lang == "python":
        # Only the top-level module is importable; "zope.interface" is
        # imported as "zope".
        name = name.split(".")[0]
    return _normalize(lang, name)


# ------------------------------------------------------------------ import extraction

_PY_FROM = re.compile(r"^[ \t]*from[ \t]+([A-Za-z_][A-Za-z0-9_.]*)[ \t]+import\b")
_PY_IMPORT = re.compile(r"^[ \t]*import[ \t]+(.+?)[ \t]*(?:#.*)?$")


def _python_imports(text: str) -> Iterator[tuple[str, int]]:
    for lineno, line in enumerate(text.splitlines(), 1):
        match = _PY_FROM.match(line)
        if match:
            yield _normalize("python", match.group(1).split(".")[0]), lineno
            continue
        match = _PY_IMPORT.match(line)
        if not match:
            continue
        for part in match.group(1).split(","):
            token = part.strip().split(" as ")[0].strip()
            if not token:
                continue
            top = token.split(".")[0]
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", top):
                yield _normalize("python", top), lineno


_JS_SPECIFIER = re.compile(
    r"""(?:\brequire\s*\(\s*|\bfrom\s+|\bimport\s*\(\s*|\bimport\s+)['"]([^'"\n]+)['"]"""
)


def _js_package(specifier: str) -> Optional[str]:
    spec = specifier.strip()
    if not spec or spec.startswith((".", "/", "#", "node:")):
        return None
    if spec.startswith("@"):
        parts = spec.split("/")
        if len(parts) < 2 or not parts[1]:
            return None
        return f"{parts[0]}/{parts[1]}".lower()
    return spec.split("/")[0].lower()


def _js_imports(text: str) -> Iterator[tuple[str, int]]:
    for lineno, line in enumerate(text.splitlines(), 1):
        for match in _JS_SPECIFIER.finditer(line):
            package = _js_package(match.group(1))
            if package:
                yield package, lineno


_RS_USE = re.compile(
    r"^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?use[ \t]+([A-Za-z_][A-Za-z0-9_]*)"
)
_RS_EXTERN = re.compile(r"^[ \t]*extern[ \t]+crate[ \t]+([A-Za-z_][A-Za-z0-9_]*)")
_RS_LOCAL = frozenset({"crate", "self", "super", "std", "core", "alloc", "proc_macro"})


def _rust_imports(text: str) -> Iterator[tuple[str, int]]:
    for lineno, line in enumerate(text.splitlines(), 1):
        match = _RS_USE.match(line) or _RS_EXTERN.match(line)
        if not match:
            continue
        crate = match.group(1)
        if crate in _RS_LOCAL:
            continue
        yield _normalize("rust", crate), lineno


_GO_IMPORT_BLOCK = re.compile(r"^[ \t]*import[ \t]*\($")
_GO_IMPORT_SINGLE = re.compile(
    r'^[ \t]*import[ \t]+(?:[\w.]+[ \t]+)?"([^"]+)"'
)
_GO_QUOTED = re.compile(r'"([^"]+)"')


def _go_imports(text: str) -> Iterator[tuple[str, int]]:
    in_block = False
    for lineno, line in enumerate(text.splitlines(), 1):
        if in_block:
            if line.strip().startswith(")"):
                in_block = False
                continue
            match = _GO_QUOTED.search(line)
            if match:
                yield match.group(1).lower(), lineno
            continue
        if _GO_IMPORT_BLOCK.match(line):
            in_block = True
            continue
        match = _GO_IMPORT_SINGLE.match(line)
        if match:
            yield match.group(1).lower(), lineno


_EXTRACTORS = {
    "python": _python_imports,
    "js": _js_imports,
    "rust": _rust_imports,
    "go": _go_imports,
}


# ------------------------------------------------------------------ project walk

def _source_files(root: Path) -> Iterator[Path]:
    """Every candidate source file under root, deterministically ordered.

    Candidates only: regular-file/type filtering happens in scan_project,
    where a FIFO or symlink with a source suffix must be skipped without
    ever being opened.
    """
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS and not d.startswith(".")
        )
        for filename in sorted(filenames):
            if Path(filename).suffix.lower() not in _LANG_BY_SUFFIX:
                continue
            if ".min." in filename.lower():
                # Conventional minified-bundle marker: generated noise,
                # never the project's own import surface.
                continue
            yield Path(dirpath) / filename


def _read_bytes(path: Path, limit: int) -> bytes:
    """
    Read at most limit bytes of a regular file.

    O_NONBLOCK is belt-and-braces: the caller already checked S_ISREG via
    lstat, but if that check is ever bypassed a FIFO must not block the
    scan forever (a no-writer FIFO reads as EOF instead of hanging).
    """
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as handle:
        return handle.read(limit)


def _result(state: str, *, reason: Optional[str] = None, evidence: Optional[list] = None,
            matches: int = 0, files_scanned: int = 0, truncated: bool = False) -> dict:
    result = {
        "state": state,
        "evidence": evidence or [],
        "matches": matches,
        "files_scanned": files_scanned,
        "truncated": truncated,
    }
    if reason:
        result["reason"] = reason
    return result


def scan_project(project_root, dependencies: Iterable[tuple[str, str]]) -> dict:
    """
    Scan project_root once for imports of every dependency.

    dependencies: iterable of (name, ecosystem) -- ecosystem is VSac's
    label ("PyPI", "npm", "rust", or "go" for library use).
    Returns {(ecosystem, name): reachability-record} for every requested
    dependency, where the record is the state/evidence dict described in
    the module docstring. The walk happens exactly once for the whole
    dependency set, not once per package.
    """
    root = Path(project_root).resolve()

    seen: set = set()
    lang_of: dict = {}
    index: dict[str, dict[str, list]] = {}
    go_deps: list[tuple[str, tuple]] = []
    results: dict = {}

    for name, ecosystem in dependencies:
        key = (ecosystem, name)
        if key in seen:
            continue
        seen.add(key)
        lang = _LANGS_BY_ECOSYSTEM.get(ecosystem)
        if lang is None:
            results[key] = _result("unknown", reason=f"unsupported ecosystem: {ecosystem}")
            continue
        normalized = _normalize_dependency(lang, name)
        if not normalized:
            results[key] = _result("unknown", reason="dependency name has no importable form")
            continue
        lang_of[key] = lang
        index.setdefault(lang, {}).setdefault(normalized, []).append(key)
        if lang == "go":
            go_deps.append((normalized, key))

    if not lang_of:
        # Nothing is matchable (all unsupported / unnameable): do not walk
        # the tree at all.
        return results

    counts: dict = {}
    evidence: dict = {}
    scanned: Counter = Counter()
    truncated_global = False
    truncated_deps: set = set()
    unreadable = 0
    files_seen = 0

    def record(key: tuple, rel: str, lineno: int) -> None:
        current = counts.get(key, 0)
        if current >= MAX_MATCHES:
            truncated_deps.add(key)
            return
        counts[key] = current + 1
        bucket = evidence.setdefault(key, [])
        if len(bucket) < MAX_EVIDENCE:
            bucket.append(f"{rel}:{lineno}")

    for path in _source_files(root):
        if files_seen >= MAX_FILES:
            truncated_global = True
            break
        # Every candidate counts against the cap, including ones that are
        # then skipped as non-regular/oversized/binary/minified -- otherwise
        # a tree of skipped files would be read without bound.
        files_seen += 1
        try:
            info = path.lstat()
        except OSError:
            unreadable += 1
            continue
        if not stat.S_ISREG(info.st_mode):
            # FIFOs, devices, sockets, symlinks: never open them. lstat
            # (not stat) is what makes a symlink visible as itself.
            continue
        if info.st_size > MAX_FILE_BYTES:
            truncated_global = True
            continue
        try:
            data = _read_bytes(path, MAX_FILE_BYTES + 1)
        except OSError:
            unreadable += 1
            continue
        if len(data) > MAX_FILE_BYTES:
            # Grew past the cap between lstat and read: treat as truncated.
            truncated_global = True
            continue
        if b"\x00" in data:
            # Binary, checked over the whole read (not just a first chunk):
            # a NUL anywhere means this is not trustworthy source text.
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            # Not reliably parseable as source text; skipping beats
            # guessing an encoding and minting phantom imports.
            continue
        if any(len(line) > MAX_LINE_CHARS for line in text.splitlines()):
            continue
        lang = _LANG_BY_SUFFIX[path.suffix.lower()]
        scanned[lang] += 1
        rel = path.relative_to(root).as_posix()

        if lang == "go":
            for import_path, lineno in _go_imports(text):
                for dep_path, key in go_deps:
                    if import_path == dep_path or import_path.startswith(dep_path + "/"):
                        record(key, rel, lineno)
            continue

        lookup = index.get(lang, {})
        for import_name, lineno in _EXTRACTORS[lang](text):
            for key in lookup.get(import_name, ()):
                record(key, rel, lineno)

    unreadable_note = (
        f"{unreadable} source file(s) could not be read; result may be incomplete"
        if unreadable else None
    )
    for key, lang in lang_of.items():
        count = counts.get(key, 0)
        files = scanned.get(lang, 0)
        truncated = truncated_global or key in truncated_deps
        if count:
            results[key] = _result(
                "reachable", evidence=evidence.get(key, []), matches=count,
                files_scanned=files, truncated=truncated,
            )
        elif files == 0:
            reason = f"no scannable {_LANG_LABEL[lang]} source files found in project"
            if unreadable_note:
                reason = f"{reason}; {unreadable_note}"
            results[key] = _result("unknown", reason=reason, truncated=truncated)
        else:
            results[key] = _result("not_found", files_scanned=files,
                                   truncated=truncated, reason=unreadable_note)

    return results
