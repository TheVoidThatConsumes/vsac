"""
vsac/licenses.py — license compliance (VS-I6).

Offline, cache-only: for every dependency in a manifest this module reads the
license the registry declared in the `registry_meta` blob `vsac refresh`
already cached, normalizes it to an SPDX-ish id/expression, and classifies it
against the project's own license. No network calls, no cache writes -- the
same posture as scan.py and sbom.py (DECISIONS.md §1).

Normalization model:

  - A declared value may be a string ("MIT", "MIT OR Apache-2.0", "Apache
    Software License 2.0"), a list (npm's legacy `licenses`, PyPI classifiers),
    or an object (old npm `{"type": "MIT", "url": ...}`). Every shape is
    type-checked; anything unusable normalizes to `Unknown`.
  - SPDX expressions are parsed (`AND`, `OR`, `WITH`, parentheses). A `WITH`
    exception is recorded but the base license governs classification.
  - Registry spellings, Trove classifiers (including deprecated ones) and
    common aliases are folded onto canonical ids. An id that already looks
    like SPDX (`CC-BY-4.0`) is preserved rather than forced to Unknown.
  - Several independent declarations (e.g. two classifiers) become
    `Multiple (...)`: an npm `licenses` list is not an SPDX expression, so it
    is treated conservatively as AND (comply with all of them), never as OR.
    In a non-expression string, `/` and `|` mean OR (a choice), `,` and `;`
    mean AND, and the words keep their own meaning.
  - Hitting a bound (a list longer than MAX_RAW_VALUES, too many
    classifiers, ...) makes the result conservatively Unknown: a discarded
    tail could hide a copyleft declaration, so the surviving prefix is never
    read as the complete answer.
  - A requested version that is absent from the cached npm/crates document
    yields Unknown -- never another version's (or npm's top-level/latest)
    license.

`Unknown` is never permissive: no metadata, empty metadata, or metadata that
cannot be understood is classified `unknown` and surfaced as an INFO
`lookup-error` finding, so a completely unknown metadata set never silently
passes as clean. That choice (lookup-error rather than a license-conflict
INFO note) reuses the existing "we could not assess this" convention:
`license-conflict` is reserved for a real license comparison that happened.

Known limitation: PyPI's JSON API is per-project, and `info` describes the
LATEST release -- for a pinned PyPI dependency the cached license may belong
to a newer version. npm and crates.io documents carry per-version data and
are matched strictly by version. This is documented in DECISIONS.md §21 and
the README rather than hidden.

Classification model:

  allowed  -- id is on the permissive allowlist (MIT, Apache-2.0,
              BSD-2/3-Clause, ISC, 0BSD, PSF-2.0, MPL-2.0 by default) and not
              denied; or a copyleft expression that is compatible with a
              copyleft project license; or one allowed branch of an OR.
              `--allow` extends the default list and `--deny` wins over it;
              an entry naming a family root (GPL, AGPL, LGPL, BSD, MPL,
              EPL, SSPL, CDDL, CPL, Apache) matches the whole family
              (`--deny GPL` denies GPL-3.0-only), while every other entry
              is an exact id (`--deny MIT` does not deny MIT-0).
  conflict -- id is denied, is strong copyleft (GPL/AGPL/SSPL) against a
              non-copyleft project license, is proprietary, or an AND contains
              one.
  review   -- weak copyleft (LGPL always; MPL/EPL/CDDL when not on the
              allowlist -- MPL-2.0 is allowed by default), a named license
              outside the allowlist, or any copyleft when the project license
              is Unknown (documented: Unknown is not evidence of conflict).
  unknown  -- no usable metadata at all.

An OR expression is allowed if any branch is allowed (you may choose that
branch); an AND is as bad as its worst branch. `--allow` extends the default
allowlist, `--deny` wins over it, and a project license can come from
pyproject.toml, package.json, a README license section, or
`--project-license` (in that priority order; default Unknown).

Findings are scored (not non_scored): conflict -> MEDIUM, review -> LOW,
unknown -> INFO. The default `--gate HIGH` therefore reports conflicts without
failing the build unless the user lowers the gate; `--gate MEDIUM` or
`--gate INFO` makes them block. Missing cache entries reuse scan's
`coverage-gap` (non-scored, fail closed) and unusable cache entries reuse
`lookup-error` + `cache_invalid` (non-scored) -- the same conventions as scan.

All registry metadata is remote input, so fields are bounded before use
(MAX_LICENSE_FIELD, MAX_IDS, MAX_TOKENS, MAX_DEPTH, MAX_CLASSIFIERS) and
cache.py's `_validate_registry_meta` type-checks every newly read field: a
malformed cached entry fails closed as a non-scored lookup-error instead of
crashing here or being read as "no license".
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Optional

from . import cache, parsers

UNKNOWN = "Unknown"
MULTIPLE = "Multiple"

# Bounds: registry metadata is remote input (DECISIONS.md §18/§19).
MAX_LICENSE_FIELD = 512
MAX_IDS = 16
MAX_TOKENS = 64
MAX_DEPTH = 8
MAX_CLASSIFIERS = 500
MAX_RAW_VALUES = 32
MAX_README_CHARS = 20000
MAX_DETAIL_LEN = 600

# Permissive default allowlist. --allow extends it; --deny wins over it.
DEFAULT_ALLOW = frozenset({
    "MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause",
    "ISC", "0BSD", "PSF-2.0", "MPL-2.0",
})

# Family roots an allow/deny entry may name; such an entry matches the whole
# family (see _matches_entry), while every other entry is an exact id.
_FAMILY_ROOTS = ("GPL", "AGPL", "LGPL", "BSD", "MPL", "EPL", "SSPL", "CDDL", "CPL", "Apache")
_FAMILY_ROOT_SET = frozenset(_FAMILY_ROOTS)
_FAMILY_ROOT_BY_LOWER = {root.lower(): root for root in _FAMILY_ROOTS}

# ---------------------------------------------------------------- aliases
#
# Every pattern is anchored and matched against a whitespace-collapsed,
# lowercased string with trailing parentheticals removed (classifiers look
# like "GNU General Public License v3 (GPLv3)"). Order matters: "or later"
# forms first, then versioned forms, then the family fallbacks.

_GPL = r"(?:gnu\s+(?:general\s+public\s+license|gpl)|gpl)"
_AGPL = r"(?:gnu\s+affero\s+general\s+public\s+license|agpl)"
_LGPL = r"(?:gnu\s+(?:lesser|library)\s+general\s+public\s+license|lgpl)"

_ALIASES: list[tuple[re.Pattern, str]] = [
    # ---- GNU family: bare family names first (ambiguous, never a version guess)
    (re.compile(r"^" + _GPL + r"$"), "GPL"),
    (re.compile(r"^" + _AGPL + r"$"), "AGPL"),
    (re.compile(r"^" + _LGPL + r"$"), "LGPL"),
    (re.compile(r"^" + _GPL + r"\+$"), "GPL"),
    (re.compile(r"^" + _AGPL + r"\+$"), "AGPL"),
    (re.compile(r"^" + _LGPL + r"\+$"), "LGPL"),
    # "GPL or later" with no version is a family statement, not a guess at 3.0.
    (re.compile(r"^" + _GPL + r"[\s-]*(?:or[\s-]+later)$"), "GPL"),
    (re.compile(r"^" + _AGPL + r"[\s-]*(?:or[\s-]+later)$"), "AGPL"),
    (re.compile(r"^" + _LGPL + r"[\s-]*(?:or[\s-]+later)$"), "LGPL"),
    # ---- GNU family: or-later forms
    (re.compile(r"^" + _GPL + r"(?:[-\s,]*(?:v|version)?[-\s,]*3(?:\.0)?)?"
                r"(?:[\s-]*(?:or[\s-]+later)|\+)$"), "GPL-3.0-or-later"),
    (re.compile(r"^" + _GPL + r"(?:[-\s,]*(?:v|version)?[-\s,]*2(?:\.0)?)?"
                r"(?:[\s-]*(?:or[\s-]+later)|\+)$"), "GPL-2.0-or-later"),
    (re.compile(r"^" + _AGPL + r"(?:[-\s,]*(?:v|version)?[-\s,]*3(?:\.0)?)?"
                r"(?:[\s-]*(?:or[\s-]+later)|\+)$"), "AGPL-3.0-or-later"),
    (re.compile(r"^" + _LGPL + r"(?:[-\s,]*(?:v|version)?[-\s,]*3(?:\.0)?)?"
                r"(?:[\s-]*(?:or[\s-]+later)|\+)$"), "LGPL-3.0-or-later"),
    (re.compile(r"^" + _LGPL + r"(?:[-\s,]*(?:v|version)?[-\s,]*2(?:\.1)?)?"
                r"(?:[\s-]*(?:or[\s-]+later)|\+)$"), "LGPL-2.1-or-later"),
    # ---- GNU family: exact forms
    (re.compile(r"^" + _GPL + r"(?:[-\s,]*(?:v|version)?[-\s,]*3(?:\.0)?)?"
                r"(?:[-\s]*(?:only))?$"), "GPL-3.0-only"),
    (re.compile(r"^" + _GPL + r"(?:[-\s,]*(?:v|version)?[-\s,]*2(?:\.0)?)?"
                r"(?:[-\s]*(?:only))?$"), "GPL-2.0-only"),
    (re.compile(r"^" + _AGPL + r"(?:[-\s,]*(?:v|version)?[-\s,]*3(?:\.0)?)?"
                r"(?:[-\s]*only)?$"), "AGPL-3.0-only"),
    (re.compile(r"^" + _LGPL + r"(?:[-\s,]*(?:v|version)?[-\s,]*3(?:\.0)?)?"
                r"(?:[-\s]*only)?$"), "LGPL-3.0-only"),
    (re.compile(r"^" + _LGPL + r"(?:[-\s,]*(?:v|version)?[-\s,]*2(?:\.1)?)?"
                r"(?:[-\s]*only)?$"), "LGPL-2.1-only"),
    # ---- permissive / source-available
    (re.compile(r"^(?:the\s+)?mit(?:\s+license)?$"), "MIT"),
    (re.compile(r"^expat$"), "MIT"),
    (re.compile(r"^apache(?:[\s-]+software)?(?:[\s-]+license)?"
                r"(?:[-\s,]*(?:v|version)?[-\s,]*2(?:\.0)?)?$"), "Apache-2.0"),
    (re.compile(r"^apache(?:[\s-]+software)?(?:[\s-]+license)?"
                r"[-\s,]*(?:v|version)?[-\s,]*1(?:\.1)?$"), "Apache-1.1"),
    (re.compile(r"^bsd[-\s]?2(?:[-\s]clause)?(?:\s+license)?$"), "BSD-2-Clause"),
    (re.compile(r"^bsd[-\s]?3(?:[-\s]clause)?(?:\s+license)?$"), "BSD-3-Clause"),
    # The deprecated "BSD License" classifier is ambiguous; 3-clause is the
    # OSI-approved default meaning and is documented as best-effort.
    (re.compile(r"^bsd(?:\s+license)?$"), "BSD-3-Clause"),
    (re.compile(r"^(?:the\s+)?isc(?:\s+license)?$"), "ISC"),
    (re.compile(r"^0bsd$"), "0BSD"),
    (re.compile(r"^psf(?:-2\.0)?$|^python software foundation license$"), "PSF-2.0"),
    (re.compile(r"^mpl(?:[-\s]?2(?:\.0)?)?$|^mozilla public license"
                r"(?:[-\s,]*(?:v|version)?[-\s,]*2(?:\.0)?)?$"), "MPL-2.0"),
    (re.compile(r"^mpl[-\s]?1(?:\.1)?$"), "MPL-1.1"),
    (re.compile(r"^zlib$|^zlib/libpng(?:\s+license)?$"), "Zlib"),
    (re.compile(r"^(?:the\s+)?unlicense$"), "Unlicense"),
    (re.compile(r"^cc0(?:-1\.0)?$|^creative commons zero(?: 1\.0)?(?: universal)?$"), "CC0-1.0"),
    (re.compile(r"^wtfpl$"), "WTFPL"),
    (re.compile(r"^artistic(?:[-\s]?2(?:\.0)?)?$"), "Artistic-2.0"),
    (re.compile(r"^epl(?:[-\s]?2(?:\.0)?)?$|^eclipse public license.*2.*$"), "EPL-2.0"),
    (re.compile(r"^sspl(?:[-\s]?1(?:\.0)?)?$|^server side public license.*$"), "SSPL-1.0"),
    (re.compile(r"^public domain$"), "Unlicense"),
    # ---- explicit non-answers
    (re.compile(r"^proprietary$|^other/proprietary license$|^freeware$|^unlicensed$"), "Proprietary"),
    (re.compile(r"^unknown$|^other$|^custom$|^none$|^n/?a$|^see license in .*$"), None),
]

_CANONICAL_IDS = {
    identifier.lower(): identifier
    for identifier in (
        "MIT", "Apache-2.0", "Apache-1.1", "BSD-2-Clause", "BSD-3-Clause",
        "ISC", "0BSD", "PSF-2.0", "MPL-2.0", "MPL-1.1", "Zlib", "Unlicense",
        "CC0-1.0", "WTFPL", "Artistic-2.0", "EPL-2.0", "SSPL-1.0",
        "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later",
        "AGPL-3.0-only", "AGPL-3.0-or-later", "LGPL-2.1-only", "LGPL-3.0-only",
        "GPL", "AGPL", "LGPL", "Proprietary",
    )
}

# Words that are never a license id on their own.
_GENERIC = {
    "license", "licence", "licenses", "licences", "unknown", "other", "custom",
    "none", "n/a", "na", "noassertion", "see", "file", "the", "and", "or",
    "with", "public", "domain", "osi", "approved", "free", "open", "source",
    "later", "only", "exception", "version", "clause",
}

# Explicit non-answers: never a license id, and never split into pieces
# ("N/A" used to fall through to the splitter and become "N OR A").
_NON_ANSWERS = {
    "n/a", "na", "none", "unknown", "other", "custom",
    "noassertion", "no assertion", "not asserted",
}


def _clip(text: object, limit: int = MAX_DETAIL_LEN) -> str:
    collapsed = " ".join(str(text).split())
    if len(collapsed) <= limit:
        return collapsed
    return collapsed[: limit - 3].rstrip() + "..."


def _strip_parentheticals(text: str) -> str:
    while True:
        stripped = re.sub(r"\s*\([^()]*\)\s*$", "", text).strip()
        if stripped == text:
            return text
        text = stripped


def _is_non_answer(text: str) -> bool:
    """
    True for explicit non-answers, even decorated: "N/A (see LICENSE)" and
    "N/A," are still non-answers, not a license expression.
    """
    candidate = _strip_parentheticals(" ".join(text.split())).strip(" .,;:-")
    return candidate.lower() in _NON_ANSWERS


def _normalize_single(text: object) -> Optional[str]:
    """One raw license word/phrase -> canonical SPDX-ish id, or None."""
    if not isinstance(text, str):
        return None
    cleaned = " ".join(text.split()).strip().strip("()").strip()
    if not cleaned:
        return None
    cleaned = _strip_parentheticals(cleaned)
    if not cleaned:
        return None
    if len(cleaned) == 1:
        # A bare letter is never a license id (it is the debris left by
        # splitting a non-answer like "N/A").
        return None
    lower = cleaned.lower()
    for pattern, spdx in _ALIASES:
        if pattern.match(lower):
            return spdx
    # A token that already looks like an SPDX id (CC-BY-4.0, BSL-1.0, ...)
    # is preserved rather than collapsed to Unknown -- never assumed
    # permissive, just not silently discarded.
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9.+-]{0,63}", cleaned) and lower not in _GENERIC:
        return _CANONICAL_IDS.get(lower, cleaned)
    return None


# ---------------------------------------------------------------- expressions

_EXPR_TOKEN = re.compile(
    r"\s*(?:(AND|OR|WITH)\b|([()])|([A-Za-z0-9][A-Za-z0-9.+:-]*))",
    re.IGNORECASE,
)


class _ExprError(Exception):
    pass


def _tokenize(text: str) -> Optional[list[tuple[str, str]]]:
    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(text):
        match = _EXPR_TOKEN.match(text, pos)
        if not match:
            if not text[pos:].strip():
                break
            return None
        pos = match.end()
        if match.group(1):
            tokens.append(("op", match.group(1).upper()))
        elif match.group(2):
            tokens.append((match.group(2), match.group(2)))
        else:
            tokens.append(("id", match.group(3)))
        if len(tokens) > MAX_TOKENS:
            return None
    return tokens or None


def _leaf_id(token: str) -> str:
    normalized = _normalize_single(token)
    if normalized:
        return normalized
    if (len(token) > 1
            and re.fullmatch(r"[A-Za-z][A-Za-z0-9.+-]{0,63}", token)
            and token.lower() not in _GENERIC):
        return token
    return UNKNOWN


def _parse_expression(text: str):
    """Parse an SPDX expression into tuples, or None when it is not one."""
    tokens = _tokenize(text)
    if not tokens:
        return None
    pos = 0
    depth = 0

    def parse_atom():
        nonlocal pos, depth
        if depth > MAX_DEPTH or pos >= len(tokens):
            raise _ExprError
        kind, value = tokens[pos]
        if kind == "(":
            pos += 1
            depth += 1
            node = parse_or()
            depth -= 1
            if pos >= len(tokens) or tokens[pos][0] != ")":
                raise _ExprError
            pos += 1
            return node
        if kind == "id":
            pos += 1
            node = ("lic", _leaf_id(value))
            if pos < len(tokens) and tokens[pos] == ("op", "WITH"):
                pos += 1
                if pos >= len(tokens) or tokens[pos][0] != "id":
                    raise _ExprError
                pos += 1  # exception recorded but ignored: base license governs
            return node
        raise _ExprError

    def parse_and():
        nonlocal pos
        nodes = [parse_atom()]
        while pos < len(tokens) and tokens[pos] == ("op", "AND"):
            pos += 1
            nodes.append(parse_atom())
        return nodes[0] if len(nodes) == 1 else ("and", nodes)

    def parse_or():
        nonlocal pos
        nodes = [parse_and()]
        while pos < len(tokens) and tokens[pos] == ("op", "OR"):
            pos += 1
            nodes.append(parse_and())
        return nodes[0] if len(nodes) == 1 else ("or", nodes)

    try:
        node = parse_or()
    except _ExprError:
        return None
    return node if pos == len(tokens) else None


def _split_multi(text: str) -> tuple[list[str], str]:
    """
    Split a non-expression declaration list at top level only.

    `/` and `|` mean OR (a choice), `,` and `;` mean AND; the words keep
    their own meaning. A mixed string is conservatively AND. Parenthesized
    groups are never split (their inner text is normalized recursively), and
    word separators must be whitespace-delimited so "GPL-3.0-or-later" is
    one id, not "GPL-3.0-" + "later".
    """
    parts: list[str] = []
    separators: list[str] = []
    buffer: list[str] = []
    depth = 0
    index = 0
    while index < len(text):
        char = text[index]
        if char == "(":
            depth += 1
        elif char == ")":
            depth = max(depth - 1, 0)
        elif depth == 0:
            if char in "/|,;":
                parts.append("".join(buffer))
                separators.append(char)
                buffer = []
                index += 1
                continue
            word = re.match(r"(?i)(and|or)(?=\s)", text[index:])
            if word and index > 0 and text[index - 1].isspace():
                parts.append("".join(buffer))
                separators.append(word.group(1).lower())
                buffer = []
                index += len(word.group(0))
                continue
        buffer.append(char)
        index += 1
    parts.append("".join(buffer))

    join = "or" if separators and all(
        separator in ("/", "|", "or") for separator in separators
    ) else "and"
    return [part.strip() for part in parts if part.strip()], join


def _normalize_text(text: str):
    """One raw declaration -> expression tree, or None if nothing usable."""
    collapsed = " ".join(text.split())
    if _is_non_answer(collapsed):
        return None
    cleaned = _strip_parentheticals(collapsed)
    # Whole-string alias first: "GPL-3.0 or later" / "GNU General Public
    # License v3 or later" are one license, not an OR of "GPL-3.0" and the
    # word "later" (which used to erase the copyleft signal).
    if cleaned:
        whole = _normalize_single(cleaned)
        if whole:
            return ("lic", whole)
    node = _parse_expression(collapsed)
    if node is not None:
        return node
    if not cleaned:
        return None
    # Split the ORIGINAL text, not the parenthetical-stripped form: dropping a
    # trailing "(...)" before splitting is how "MIT AND (GPL OR Foo Bar)"
    # used to collapse to a clean MIT.
    parts, join = _split_multi(collapsed)
    nodes = []
    for part in parts:
        part = part.strip()
        inner = part[1:-1].strip() if part.startswith("(") and part.endswith(")") else ""
        node = _normalize_text(inner) if inner else None
        if node is None:
            # An unparseable operand is Unknown, never dropped: dropping it
            # would turn "MIT AND Foo Bar License" into a clean MIT.
            identifier = _normalize_single(part)
            node = ("lic", identifier or UNKNOWN)
        nodes.append(node)
    if not nodes:
        return None
    if len(nodes) == 1:
        return nodes[0]
    return (join, nodes)


def _ids(node) -> list[str]:
    if node[0] == "lic":
        return [node[1]]
    out: list[str] = []
    for child in node[1]:
        for identifier in _ids(child):
            if identifier not in out:
                out.append(identifier)
            if len(out) >= MAX_IDS:
                return out
    return out


def _render(node, nested: bool = False) -> str:
    if node[0] == "lic":
        return node[1]
    separator = " OR " if node[0] == "or" else " AND "
    body = separator.join(_render(child, nested=True) for child in node[1])
    return f"({body})" if nested else body


def _as_license_string(value: object) -> Optional[str]:
    """One value -> bounded license string. Objects/lists are unwrapped."""
    if isinstance(value, dict):
        value = value.get("type") or value.get("name") or value.get("license")
    if not isinstance(value, str):
        return None
    text = " ".join(value.split())
    # A pasted full license text is not an identifier; cap first so a
    # multi-megabyte field is never parsed.
    if not text or len(text) > MAX_LICENSE_FIELD:
        return None
    return text


def _license_values(value: object) -> tuple[list[str], bool]:
    """
    Any registry-ish license value -> (bounded raw strings, truncated?).

    `truncated` is True when a list was longer than MAX_RAW_VALUES: the tail
    could contain a copyleft declaration, so callers must not read the
    surviving prefix as the complete answer.
    """
    out: list[str] = []
    truncated = False

    def add(item: object) -> None:
        text = _as_license_string(item)
        if text and text not in out:
            out.append(text)

    if isinstance(value, list):
        if len(value) > MAX_RAW_VALUES:
            truncated = True
        for item in value[:MAX_RAW_VALUES]:
            add(item)
    else:
        add(value)
    return out, truncated


def _normalize_values(values: list[str], truncated: bool = False) -> dict:
    """Shared normalizer for raw strings (already bounded)."""
    trees = []
    displays = []
    for text in values:
        node = _normalize_text(text)
        # An explicit non-answer ("UNKNOWN", "N/A") is dropped when there
        # might be a real declaration; if nothing else parses the result is
        # still Unknown, because there are no trees at all.
        if node is None or _ids(node) == [UNKNOWN]:
            continue
        trees.append(node)
        displays.append(_render(node))
    if truncated:
        # A bound was hit: the discarded tail may hide a copyleft license, so
        # the answer is at best Unknown -- never "everything we kept is
        # permissive". Unknown goes first so the MAX_IDS cap cannot drop it.
        trees.insert(0, ("lic", UNKNOWN))
        displays.insert(0, UNKNOWN)
    if not trees:
        return {"ids": [], "expression": UNKNOWN, "raw": values, "tree": None,
                "truncated": truncated}
    if len(trees) == 1:
        tree = trees[0]
        expression = _render(tree)
    else:
        # Several independent declarations (npm licenses list, multiple
        # classifiers): conservative AND, never an assumed choice.
        tree = ("and", trees)
        expression = f"{MULTIPLE} ({', '.join(displays)})"
    return {
        "ids": _ids(tree),
        "expression": _clip(expression, 200),
        "raw": values,
        "tree": tree,
        "truncated": truncated,
    }


def normalize_license(value: object) -> dict:
    """
    Normalize any declared license value to:
      {"ids": [...], "expression": str, "raw": [...], "tree": node|None,
       "truncated": bool}

    `expression` is the rendered SPDX-ish expression ("MIT OR Apache-2.0"),
    "Multiple (...)" for several independent declarations, or "Unknown".
    """
    values, truncated = _license_values(value)
    return _normalize_values(values, truncated)


# ---------------------------------------------------------------- extraction


def _pypi_values(meta: dict) -> tuple[list[str], bool]:
    info = meta.get("info")
    if not isinstance(info, dict):
        return [], False
    values: list[str] = []
    truncated = False
    for source in (info.get("license_expression"), info.get("license")):
        raw, cut = _license_values(source)
        values += raw
        truncated = truncated or cut
    classifiers = info.get("classifiers")
    if isinstance(classifiers, list):
        if len(classifiers) > MAX_CLASSIFIERS:
            truncated = True
        for classifier in classifiers[:MAX_CLASSIFIERS]:
            if isinstance(classifier, str) and classifier.startswith("License ::"):
                segment = classifier.split("::")[-1].strip()
                if segment:
                    raw, cut = _license_values(segment)
                    values += raw
                    truncated = truncated or cut
    return values, truncated


def _npm_values(meta: dict, version: Optional[str]) -> tuple[list[str], bool]:
    """
    npm licenses are per-version (`versions[v].license/licenses`) with a
    top-level fallback. When a version is requested it must match exactly:
    another version's license -- or the top-level one, which npm keeps for
    the latest release -- is never borrowed for it.
    """
    values: list[str] = []
    truncated = False
    versions = meta.get("versions")
    if version:
        version_meta = versions.get(version) if isinstance(versions, dict) else None
        if not isinstance(version_meta, dict):
            return [], False
        sources = [version_meta]
    else:
        sources = [meta]
    for source in sources:
        for field in ("license", "licenses"):
            raw, cut = _license_values(source.get(field))
            values += raw
            truncated = truncated or cut
    return values, truncated


def _rust_values(meta: dict, version: Optional[str]) -> tuple[list[str], bool]:
    versions = meta.get("versions")
    if not isinstance(versions, list):
        return [], False
    if version:
        version_meta = next((v for v in versions if isinstance(v, dict) and v.get("num") == version), None)
        if version_meta is None:
            # The requested version is not in the cached document: never
            # report a different version's license for it.
            return [], False
    else:
        version_meta = next((v for v in versions if isinstance(v, dict)), None)
    if version_meta is None:
        return [], False
    return _license_values(version_meta.get("license"))


def license_from_registry(meta: object, ecosystem: str, version: Optional[str] = None) -> dict:
    """
    Collect + normalize the declared license(s) from cached registry metadata.

    Known limitation: PyPI's JSON API is per-project and its `info` block
    describes the LATEST release, so for a pinned PyPI dependency this may
    be a newer version's license. npm and crates.io documents carry
    per-version data and are matched strictly by version above.
    """
    if not isinstance(meta, dict):
        return {"ids": [], "expression": UNKNOWN, "raw": [], "tree": None,
                "truncated": False}
    if ecosystem == "npm":
        values, truncated = _npm_values(meta, version)
    elif ecosystem == "rust":
        values, truncated = _rust_values(meta, version)
    else:
        values, truncated = _pypi_values(meta)
    # De-duplicate across sources while keeping the first-seen order. Hitting
    # the cap sets truncated, so the dropped tail can never disappear.
    deduped: list[str] = []
    for value in values:
        if value in deduped:
            continue
        if len(deduped) >= MAX_RAW_VALUES:
            truncated = True
            break
        deduped.append(value)
    return _normalize_values(deduped, truncated)


# ---------------------------------------------------------------- project license


def _read_text(path: Path) -> Optional[str]:
    try:
        return path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return None


def project_license(expression: str, source: str = "--project-license") -> dict:
    """A project license from an explicit expression/flag."""
    info = normalize_license(expression)
    ids = [identifier for identifier in info["ids"] if identifier != UNKNOWN]
    return {
        "expression": info["expression"] if ids else UNKNOWN,
        "ids": ids,
        "source": source,
    }


def _first_known(candidates: list[str], source: str) -> Optional[dict]:
    for candidate in candidates[:MAX_RAW_VALUES]:
        info = normalize_license(candidate)
        if any(identifier != UNKNOWN for identifier in info["ids"]):
            return {"expression": info["expression"], "ids": info["ids"], "source": source}
    return None


def _from_pyproject(path: Path) -> Optional[dict]:
    toml = parsers._load_toml_module()
    if toml is None:
        return None
    raw = _read_text(path)
    if raw is None:
        return None
    try:
        data = toml.loads(raw)
    except Exception:  # TOMLDecodeError (and tomli's own class)
        return None
    project = data.get("project")
    if not isinstance(project, dict):
        return None

    candidates: list[str] = []
    declared = project.get("license")
    if isinstance(declared, str):
        candidates.append(declared)
    elif isinstance(declared, dict):
        if isinstance(declared.get("text"), str):
            candidates.append(declared["text"])
        if isinstance(declared.get("file"), str):
            file_text = _read_text(path.parent / declared["file"])
            if file_text:
                candidates.append(file_text[:MAX_README_CHARS])
    classifiers = project.get("classifiers")
    if isinstance(classifiers, list):
        for classifier in classifiers[:MAX_CLASSIFIERS]:
            if isinstance(classifier, str) and classifier.startswith("License ::"):
                candidates.append(classifier.split("::")[-1].strip())
    return _first_known(candidates, source=path.name)


def _from_package_json(path: Path) -> Optional[dict]:
    raw = _read_text(path)
    if raw is None:
        return None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    values: list[str] = []
    truncated = False
    for field in ("license", "licenses"):
        raw_values, cut = _license_values(data.get(field))
        values += raw_values
        truncated = truncated or cut
    if truncated:
        # The discarded tail could name a copyleft license: never report the
        # surviving prefix as the project license.
        return {"expression": UNKNOWN, "ids": [], "source": path.name}
    return _first_known(values, source=path.name)


# Ordered so a longer family name wins over the bare acronym inside it.
_README_PATTERNS = (
    r"GNU Affero General Public License|AGPL(?:-?3(?:\.0)?)?",
    r"GNU Lesser General Public License|LGPL(?:-?[23](?:\.\d)?)?",
    r"GNU General Public License|GPL(?:-?[23](?:\.0)?)?",
    r"Mozilla Public License(?: 2\.0)?|MPL-2\.0",
    r"Apache(?: Software)? License(?:,? (?:v|Version) 2\.0)?",
    r"MIT License|MIT",
    r"BSD(?:-[23]-Clause)?(?: License)?",
    r"ISC License|ISC",
    r"The Unlicense|Unlicense",
    r"CC0(?:-1\.0)?",
)


def _from_readme(path: Path) -> Optional[dict]:
    raw = _read_text(path)
    if not raw:
        return None
    raw = raw[:MAX_README_CHARS]
    heading = re.search(r"(?im)^#{1,6}\s*licen[cs]e[^\n]*\n", raw)
    section = raw[heading.end(): heading.end() + 1500] if heading else raw
    for pattern in (
        r"(?i)licensed under (?:the )?([^\n.]{1,120})",
        r"(?i)released under (?:the )?([^\n.]{1,120})",
        r"(?i)licen[cs]e[d]?\s*[:]\s*([^\n.]{1,120})",
    ):
        match = re.search(pattern, section)
        if match:
            info = normalize_license(match.group(1))
            if info["ids"]:
                return {"expression": info["expression"], "ids": info["ids"], "source": path.name}
    for pattern in _README_PATTERNS:
        match = re.search(pattern, section, re.IGNORECASE)
        if match:
            info = normalize_license(match.group(0))
            if info["ids"]:
                return {"expression": info["expression"], "ids": info["ids"], "source": path.name}
    return None


def detect_project_license(project_root) -> dict:
    """
    Best-effort project license, in priority order: pyproject.toml,
    package.json, README. Default Unknown -- never assumed permissive.
    """
    root = Path(project_root)
    for filename, reader in (("pyproject.toml", _from_pyproject),
                             ("package.json", _from_package_json)):
        path = root / filename
        if path.exists():
            found = reader(path)
            if found:
                return found
    for filename in ("README.md", "README.rst", "README.txt", "README"):
        path = root / filename
        if path.exists():
            found = _from_readme(path)
            if found:
                return found
    return {"expression": UNKNOWN, "ids": [], "source": "default"}


# ---------------------------------------------------------------- classification


def _family(identifier: str) -> Optional[str]:
    upper = identifier.upper()
    if upper.startswith("AGPL"):
        return "agpl"
    if upper.startswith("LGPL"):
        return "lgpl"
    if upper.startswith("GPL"):
        return "gpl"
    if upper.startswith("SSPL"):
        return "sspl"
    if upper.startswith(("MPL", "EPL", "CDDL", "CPL")):
        return "weak"
    return None


def _gpl_version_mismatch(dep_id: str, project_ids: list[str]) -> bool:
    dep = re.match(r"GPL-(\d)", dep_id, re.IGNORECASE)
    if not dep:
        return False
    dep_major = int(dep.group(1))
    project_majors = {
        int(m.group(1))
        for m in (re.match(r"GPL-(\d)", p, re.IGNORECASE) for p in project_ids)
        if m
    }
    if not project_majors or dep_major in project_majors:
        return False
    # "or later" can bridge upward: GPL-2.0-or-later under a GPL-3.0 project.
    if dep_id.upper().endswith("-OR-LATER") and dep_major < max(project_majors):
        return False
    return True


def _matches_entry(identifier: str, entries: frozenset) -> bool:
    """
    Allow/deny matching is exact, except that a family-root entry matches the
    whole family: `--deny GPL` denies GPL-3.0-only, `--deny BSD` denies
    BSD-2/3/4-Clause. Roots are never alias-expanded to one member (the old
    bug: `BSD` became BSD-3-Clause and missed BSD-2-Clause), and a non-root
    entry stays exact (`--deny MIT` does not deny MIT-0). The same rule
    applies to --allow. Deny is checked first, so deny wins over allow.
    """
    for entry in entries:
        if identifier == entry:
            return True
        if entry in _FAMILY_ROOT_SET and identifier.startswith(entry + "-"):
            return True
    return False


def _classify_leaf(dep_id: str, project_ids: list[str], project_known: bool,
                   allow: frozenset, deny: frozenset) -> str:
    if dep_id == UNKNOWN:
        return "unknown"
    if _matches_entry(dep_id, deny):
        return "conflict"
    if _matches_entry(dep_id, allow):
        return "allowed"
    family = _family(dep_id)
    if family in ("lgpl", "weak"):
        # LGPL is weak copyleft: linking is normally fine, but the terms
        # differ enough to warrant a human look, never a hard conflict.
        return "review"
    if family is None:
        return "conflict" if dep_id == "Proprietary" else "review"
    if not project_known:
        # Unknown project license is not evidence of a conflict.
        return "review"
    project_families = {_family(p) for p in project_ids}
    copyleft_project = project_families & {"gpl", "agpl", "sspl"}
    if not copyleft_project:
        return "conflict"
    if family == "agpl":
        return "allowed" if "agpl" in project_families else "review"
    if family == "gpl":
        if "agpl" in project_families:
            return "allowed"
        if "gpl" in project_families:
            return "review" if _gpl_version_mismatch(dep_id, project_ids) else "allowed"
        return "review"
    # SSPL
    return "allowed" if "sspl" in project_families else "review"


def _classify_node(node, project_ids: list[str], project_known: bool,
                   allow: frozenset, deny: frozenset) -> str:
    if node[0] == "lic":
        return _classify_leaf(node[1], project_ids, project_known, allow, deny)
    statuses = [_classify_node(child, project_ids, project_known, allow, deny)
                for child in node[1]]
    if node[0] == "or":
        # Any allowed branch is a valid choice; otherwise keep the most
        # informative non-conflict status.
        for status in ("allowed", "review", "unknown"):
            if status in statuses:
                return status
        return "conflict"
    # AND: as bad as the worst branch, with unknown outranking review
    # (an unverified branch is not a reviewed one).
    for status in ("conflict", "unknown", "review"):
        if status in statuses:
            return status
    return "allowed"


def classify(info: dict, project: dict,
             allow: frozenset = DEFAULT_ALLOW, deny: frozenset = frozenset()) -> str:
    """allowed / conflict / review / unknown for one normalized license."""
    tree = info.get("tree")
    if tree is None or not info.get("ids"):
        return "unknown"
    project_ids = [identifier for identifier in (project.get("ids") or [])
                   if identifier != UNKNOWN]
    return _classify_node(tree, project_ids, bool(project_ids), allow, deny)


# ---------------------------------------------------------------- evaluation


def _reason_for(status: str) -> str:
    if status == "conflict":
        return "the dependency license is incompatible with the project license, or explicitly denied"
    if status == "review":
        return ("the dependency license needs a manual look "
                "(weak copyleft, unlisted license, or unknown project license)")
    return "no usable license metadata was found (never assumed permissive)"


def _license_finding(name: str, version: Optional[str], status: str,
                     info: dict, project: dict, extra: str = "") -> dict:
    package = f"{name}=={version}" if version else name
    if status == "conflict":
        subtype, severity = "CONFLICT", "medium"
    elif status == "review":
        subtype, severity = "REVIEW", "low"
    else:
        subtype, severity = "UNKNOWN", "unknown"
    if status == "unknown":
        detail = (f"{package}: no usable license metadata in the cache -- license "
                  f"compliance could not be assessed (never assumed permissive){extra}")
    else:
        detail = (f"{package} declares {info['expression']}; project license is "
                  f"{project['expression']} ({project['source']}): {_reason_for(status)}{extra}")
    return {
        "type": "license",
        "id": subtype,
        "severity": severity,
        "license": info["expression"],
        "project_license": project["expression"],
        "detail": _clip(detail),
    }


def evaluate_package(name: str, version: Optional[str], ecosystem: str = "PyPI",
                     project: Optional[dict] = None,
                     allow: frozenset = DEFAULT_ALLOW, deny: frozenset = frozenset(),
                     cache_dir=cache.DEFAULT_CACHE_DIR,
                     entries: Optional[dict] = None) -> dict:
    """Cache-only license evaluation for one package (no network, no writes)."""
    project = project or {"expression": UNKNOWN, "ids": [], "source": "default"}
    entry, cache_error = cache.lookup(name, version, ecosystem=ecosystem,
                                      cache_dir=cache_dir, entries=entries)

    if entry is None and cache_error is None:
        return {
            "name": name,
            "version": version,
            "findings": [{
                "type": "coverage-gap",
                "detail": (f"no cache entry for {name}=={version or 'unpinned'} -- "
                           f"run 'vsac refresh' before checking licenses"),
            }],
        }

    if cache_error is not None:
        return {
            "name": name,
            "version": version,
            "findings": [{
                "type": "lookup_error",
                "detail": f"cached data for {name}=={version or 'unpinned'} is unusable: {cache_error}",
                "cache_invalid": True,
            }],
        }

    findings: list[dict] = []
    registry_status = entry.get("registry_status")
    if registry_status == "error":
        findings.append({
            "type": "lookup_error",
            "detail": "cached refresh recorded a registry fetch failure for this package",
        })
    else:
        info = license_from_registry(entry.get("registry_meta"), ecosystem, version)
        extra = " (package not found on the registry)" if registry_status == "not_found" else ""
        status = classify(info, project, allow, deny)
        if status != "allowed":
            findings.append(_license_finding(name, version, status, info, project, extra))

    return {"name": name, "version": version, "findings": findings}


def evaluate_packages(packages: list[tuple[str, Optional[str]]], ecosystem: str = "PyPI",
                      project: Optional[dict] = None,
                      allow: frozenset = DEFAULT_ALLOW, deny: frozenset = frozenset(),
                      cache_dir=cache.DEFAULT_CACHE_DIR) -> list[dict]:
    """One cache load per run, then a pure loop -- same shape as scan_packages."""
    entries = cache.load_ecosystem_cache(ecosystem, cache_dir)
    return [evaluate_package(name, version, ecosystem=ecosystem, project=project,
                             allow=allow, deny=deny, cache_dir=cache_dir, entries=entries)
            for name, version in packages]


def _normalize_entry(part: str) -> str:
    """
    One --allow/--deny entry: a family root stays a root ("BSD" must not
    alias to BSD-3-Clause), everything else goes through the SPDX aliases.
    """
    text = " ".join(part.split())
    root = _FAMILY_ROOT_BY_LOWER.get(text.lower())
    if root:
        return root
    return _normalize_single(text) or text


def parse_spdx_list(value: Optional[str]) -> list[str]:
    """Comma-separated --allow/--deny value -> normalized entry list."""
    if not value:
        return []
    out: list[str] = []
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        identifier = _normalize_entry(part)
        if identifier not in out:
            out.append(identifier)
    return out
