"""
vsac/digest.py — digest-tier consumer for the signed threat-feed snapshot.

The threat feed itself (``gossamer-threat-feed``) is a separate track; this
module is the consumer side: it reads a LOCAL snapshot document, verifies its
detached OpenSSH signature, validates it strictly, and matches scanned
packages/artifacts against its entries. It never fetches anything — the
snapshot is a local file the user obtained out of band — so ``vsac scan``
stays offline (DECISIONS.md §1). Verifying the signature shells out to the
local ``ssh-keygen`` binary only; that is not a network call.

Snapshot format (provisional, ``format_version`` 1; the format is owned by
the threat-feed track, the consumer-side validation is ours):

    {
      "format_version": 1,
      "generated_at": "2026-12-22T00:00:00Z",
      "entries": [
        {
          "ecosystem": "PyPI", "name": "requests", "version": "2.31.0",
          "digest": "sha256:<64 hex>", "severity": "HIGH",
          "id": "VS-FEED-0001", "summary": "...", "source": "...",
          "category": "known-vulnerability"   # optional; or malicious-package
        }, ...
      ]
    }

Validation is strict and fail-closed: versioned (a newer ``format_version``
is refused rather than guessed at, like the cache document), every field
type-checked, all strings bounded, the entry count bounded, the whole file
size bounded, and digests canonicalized to lowercase bare sha256 hex
(a ``sha256:`` prefix and uppercase are accepted on input). Unknown fields
are preserved on the parsed entries but never interpreted. One malformed
entry rejects the whole document — silently skipping it could hide exactly
the entry that matters.

Signature: the detached signature is ``<snapshot>.sig``, an OpenSSH
signature (namespace ``file``) verified with ``ssh-keygen -Y verify``
against a user-provided ``allowed_signers`` file:

    ssh-keygen -Y verify -f allowed_signers -I <principal> -n file \\
        -s snapshot.json.sig < snapshot.json

No allowed_signers means no verification: the CLI refuses unless the user
passes ``--allowed-signers`` or explicitly opts out with
``--allow-unsigned``. A missing ``ssh-keygen``, a missing ``.sig``, a bad
signature or a verifier timeout all fail closed (exit 2); a signature is
never assumed good. The principal defaults to the first principal in the
allowed_signers file and can be overridden with ``--signer-identity``.

Expiry: a ``generated_at`` older than ``MAX_AGE_DAYS`` (30, the same
freshness window as the cache) is refused rather than silently trusted as
current; a ``generated_at`` more than a day in the future is refused too
(clock skew), mirroring ``cache._freshness_error``.

Matching: an entry matches a scanned package when the canonical ecosystem
and normalized package name are equal and the version strings are equal
(no semver normalization), or when the entry's sha256 digest equals an
artifact digest supplied by the caller. A match becomes a finding carrying
the snapshot's own severity/id/summary and source, categorized
known-vulnerability (default) or malicious-package when the entry says so.
No match produces no finding.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Optional

from . import cache

# The provisional snapshot format this consumer understands. A newer
# format_version is refused, never guessed at.
SNAPSHOT_FORMAT_VERSION = 1

# Bounds. The snapshot is remote input even when signed, and --allow-unsigned
# exists, so "how big can this get" must always have an answer.
MAX_ENTRIES = 100_000
MAX_STRING_LEN = 4096
MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024

# Same freshness window as cache.MAX_ENTRY_AGE_DAYS: a threat snapshot is a
# snapshot of the world, not a permanent fact.
MAX_AGE_DAYS = 30

# OpenSSH detached-signature settings. The signature is over the exact file
# bytes, in the standard "file" namespace, as `ssh-keygen -Y sign -n file`.
SIGNATURE_NAMESPACE = "file"
SIGNATURE_TIMEOUT_SECONDS = 30
# Used only when the allowed_signers file has no readable principal.
DEFAULT_SIGNER_IDENTITY = "vsac"

_SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")
_VALID_SEVERITIES = {"critical", "high", "medium", "low", "info", "unknown"}
_VALID_CATEGORIES = {"known-vulnerability", "malicious-package"}

# A confirmed-malicious package is an active compromise, not a severity
# judgment a feed can downgrade below the default gate: malicious-package
# findings are floored at HIGH. Every other category stays feed-controlled.
_SEVERITY_RANK = {"unknown": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
MALICIOUS_PACKAGE_MIN_SEVERITY = "high"

# The threat feed may spell ecosystems the OSV/registry way ("crates.io")
# while VSac labels them its own way ("rust"). Matching compares canonical
# labels; unknown labels are kept lowercased and simply never match.
_ECOSYSTEM_ALIASES = {
    "pypi": "PyPI",
    "python": "PyPI",
    "npm": "npm",
    "node": "npm",
    "rust": "rust",
    "cargo": "rust",
    "crates.io": "rust",
}

_REQUIRED_ENTRY_FIELDS = ("ecosystem", "name", "version", "severity", "id", "summary", "source")


class SnapshotError(Exception):
    """The snapshot is unreadable, unsigned, badly signed, malformed or expired."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ------------------------------------------------------------------ parsing
#
# The signature is checked over the raw bytes BEFORE any JSON is parsed
# (load_verified_snapshot), so a hostile file never reaches the parser
# unless the user explicitly accepted it unsigned. What follows is still
# strict: signed does not mean well-formed, and a malformed entry must be
# loud, not skipped.


def _read_bounded(path: Path) -> bytes:
    """Read a whole file, refusing anything over MAX_SNAPSHOT_BYTES."""
    try:
        if not path.is_file():
            raise SnapshotError(f"snapshot not found: {path}")
        size = path.stat().st_size
    except OSError as exc:
        raise SnapshotError(f"snapshot {path} is unreadable ({exc})") from exc
    if size > MAX_SNAPSHOT_BYTES:
        raise SnapshotError(
            f"snapshot {path.name} is {size} bytes (max {MAX_SNAPSHOT_BYTES})"
        )
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_SNAPSHOT_BYTES + 1)
    except OSError as exc:
        raise SnapshotError(f"snapshot {path} is unreadable ({exc})") from exc
    if len(data) > MAX_SNAPSHOT_BYTES:
        raise SnapshotError(
            f"snapshot {path.name} grew past {MAX_SNAPSHOT_BYTES} bytes while being read"
        )
    return data


def _parse_generated_at(value: object) -> datetime:
    if not isinstance(value, str):
        raise SnapshotError("snapshot generated_at must be a string")
    if len(value) > MAX_STRING_LEN:
        raise SnapshotError(f"snapshot generated_at exceeds {MAX_STRING_LEN} characters")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    # Python 3.10's fromisoformat only accepts a colon in the UTC offset;
    # normalize "+0000" so every supported Python parses the same document.
    text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise SnapshotError(f"snapshot generated_at is not ISO 8601: {value!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _check_generated_at(generated_at: datetime, now: datetime) -> None:
    age = now - generated_at
    if age < -timedelta(days=1):
        raise SnapshotError(
            f"snapshot generated_at is in the future ({generated_at.isoformat()})"
        )
    if age > timedelta(days=MAX_AGE_DAYS):
        raise SnapshotError(
            f"snapshot is {age.days} days old (max {MAX_AGE_DAYS}) -- "
            f"obtain a fresh threat-feed snapshot"
        )


def canonical_sha256(value: object) -> Optional[str]:
    """
    Canonical sha256 form: lowercase 64-hex, no prefix.

    Accepts a ``sha256:``-prefixed and/or uppercase digest on input (feeds
    are written by other tooling); returns None for anything that is not a
    sha256 hex digest. Never raises -- callers decide whether that is a
    validation error or just a non-matching lookup.
    """
    if not isinstance(value, str):
        return None
    text = value.strip().lower()
    if text.startswith("sha256:"):
        text = text[len("sha256:"):]
    if not _SHA256_RE.match(text):
        return None
    return text


def _bounded_string(entry: dict, field: str, index: int) -> str:
    value = entry.get(field)
    if not isinstance(value, str):
        raise SnapshotError(f"entries[{index}].{field} must be a string")
    if len(value) > MAX_STRING_LEN:
        raise SnapshotError(
            f"entries[{index}].{field} exceeds {MAX_STRING_LEN} characters"
        )
    return value


def _validate_entry(entry: object, index: int) -> dict:
    if not isinstance(entry, dict):
        raise SnapshotError(f"entries[{index}] is not an object")

    # Preserve the entry as-is (unknown fields included) and canonicalize
    # only the fields this consumer actually interprets.
    out = dict(entry)
    for field in _REQUIRED_ENTRY_FIELDS:
        out[field] = _bounded_string(entry, field, index)

    for field in ("ecosystem", "name", "version", "id", "source"):
        if not out[field].strip():
            raise SnapshotError(f"entries[{index}].{field} must not be empty")

    digest = canonical_sha256(entry.get("digest"))
    if digest is None:
        raise SnapshotError(
            f"entries[{index}].digest is not a sha256 hex digest"
        )
    out["digest"] = digest

    severity = out["severity"].strip().lower()
    if severity not in _VALID_SEVERITIES:
        raise SnapshotError(
            f"entries[{index}].severity is unknown ({out['severity']!r}); "
            f"expected one of {', '.join(sorted(_VALID_SEVERITIES))}"
        )
    out["severity"] = severity

    # Optional extension: the entry's finding category. Defaults to a
    # published vulnerability; an entry can declare a malicious package.
    category = entry.get("category", "known-vulnerability")
    if not isinstance(category, str) or category not in _VALID_CATEGORIES:
        raise SnapshotError(
            f"entries[{index}].category must be one of "
            f"{', '.join(sorted(_VALID_CATEGORIES))}"
        )
    out["category"] = category
    return out


def validate_snapshot(document: object, *, now: Optional[datetime] = None,
                      source: str = "snapshot") -> dict:
    """
    Validate a parsed snapshot document and return it with canonicalized
    fields. Raises SnapshotError with the offending path on any problem.
    """
    if not isinstance(document, dict):
        raise SnapshotError(f"{source} is not a JSON object")

    version = document.get("format_version")
    if isinstance(version, bool) or not isinstance(version, int):
        raise SnapshotError(f"{source} has no integer format_version")
    if version > SNAPSHOT_FORMAT_VERSION:
        raise SnapshotError(
            f"{source} was written for a newer snapshot format "
            f"(format_version {version} > {SNAPSHOT_FORMAT_VERSION})"
        )
    if version != SNAPSHOT_FORMAT_VERSION:
        raise SnapshotError(
            f"{source} has unsupported format_version {version} "
            f"(this vsac understands {SNAPSHOT_FORMAT_VERSION})"
        )

    generated_at = _parse_generated_at(document.get("generated_at"))
    _check_generated_at(generated_at, now if now is not None else _now())

    entries = document.get("entries")
    if not isinstance(entries, list):
        raise SnapshotError(f"{source} has no entries array")
    if len(entries) > MAX_ENTRIES:
        raise SnapshotError(
            f"{source} has {len(entries)} entries (max {MAX_ENTRIES})"
        )

    out = dict(document)  # unknown top-level fields preserved, uninterpreted
    out["format_version"] = version
    out["generated_at"] = document["generated_at"]
    out["entries"] = [_validate_entry(entry, index) for index, entry in enumerate(entries)]
    return out


# CPython 3.11+ refuses int literals over 4300 digits by default; 3.10 has no
# such limit. Enforce the same bound ourselves so every supported Python
# treats the same document identically (and a hostile integer is a clean
# error, never a version-dependent one).
MAX_INT_DIGITS = 4300


class _DuplicateKeyError(ValueError):
    def __init__(self, key: str):
        super().__init__(key)
        self.key = key


class _IntegerTooLargeError(ValueError):
    pass


def _bounded_int(text: str) -> int:
    if len(text.lstrip("-")) > MAX_INT_DIGITS:
        raise _IntegerTooLargeError(text[:32] + "...")
    return int(text)


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict:
    """
    object_pairs_hook that rejects duplicate object keys.

    Python's default is last-wins while other JSON parsers are first-wins;
    a signed document that means two different things to two consumers is
    a parser differential, so it is refused outright.
    """
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise _DuplicateKeyError(key)
        out[key] = value
    return out


def _parse_snapshot(raw: bytes, *, source: str, now: Optional[datetime] = None) -> dict:
    try:
        document = json.loads(raw.decode("utf-8-sig"),
                              object_pairs_hook=_no_duplicate_keys,
                              parse_int=_bounded_int)
    except _DuplicateKeyError as exc:
        raise SnapshotError(f"{source} has a duplicate object key {exc.key!r}") from exc
    except _IntegerTooLargeError as exc:
        raise SnapshotError(
            f"{source} contains an integer with more than {MAX_INT_DIGITS} digits"
        ) from exc
    except (ValueError, RecursionError) as exc:
        # ValueError covers JSONDecodeError, UnicodeDecodeError (a ValueError
        # subclass) and -- on 3.11+ -- the int-digit-limit ValueError raised
        # for a hostile 5000-digit integer. None of these may escape as a
        # bare traceback.
        raise SnapshotError(f"{source} is not valid UTF-8 JSON ({exc})") from exc
    return validate_snapshot(document, now=now, source=source)


def load_snapshot(path, *, now: Optional[datetime] = None) -> dict:
    """Read, parse and validate a snapshot document (no signature check)."""
    path = Path(path)
    return _parse_snapshot(_read_bounded(path), source=f"snapshot {path.name}", now=now)


# ---------------------------------------------------------------- signature


def _first_principal(allowed_signers: Path) -> Optional[str]:
    """First principal of the first non-comment line (a default, not policy)."""
    try:
        with allowed_signers.open(encoding="utf-8", errors="replace") as handle:
            for _ in range(1000):
                line = handle.readline()
                if not line:
                    break
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                principals = stripped.split()[0].split(",")
                return principals[0] if principals else None
    except OSError:
        return None
    return None


def _ssh_keygen_verify(snapshot_bytes: bytes, signature_path: Path,
                       allowed_signers: Path, identity: str,
                       *, timeout: int = SIGNATURE_TIMEOUT_SECONDS) -> None:
    """
    Verify one detached OpenSSH signature via ssh-keygen.

    Fixed argv, no shell, the exact snapshot bytes on stdin, bounded
    runtime. Every failure mode (no verifier, bad signature, timeout,
    OSError) raises SnapshotError -- never "assume good".
    """
    ssh_keygen = shutil.which("ssh-keygen")
    if ssh_keygen is None:
        raise SnapshotError(
            "ssh-keygen was not found, so the snapshot signature cannot be "
            "verified -- install OpenSSH, or pass --allow-unsigned to skip "
            "verification (insecure)"
        )

    argv = [
        ssh_keygen, "-Y", "verify",
        "-f", str(allowed_signers),
        "-I", identity,
        "-n", SIGNATURE_NAMESPACE,
        "-s", str(signature_path),
    ]
    try:
        proc = subprocess.run(
            argv,
            input=snapshot_bytes,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise SnapshotError(
            f"snapshot signature verification timed out after {timeout}s"
        ) from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise SnapshotError(f"snapshot signature verification could not run: {exc}") from exc

    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", "replace").strip()
        if len(stderr) > MAX_STRING_LEN:
            stderr = stderr[:MAX_STRING_LEN] + "..."
        detail = f": {stderr}" if stderr else ""
        raise SnapshotError(
            f"snapshot signature verification failed{detail} "
            f"(command: ssh-keygen -Y verify -f {allowed_signers} -I {identity} "
            f"-n {SIGNATURE_NAMESPACE} -s {signature_path} < <snapshot>)"
        )


Verifier = Callable[[bytes, Path, Path, str], None]


def _verify_bytes(snapshot_bytes: bytes, snapshot_path: Path, allowed_signers,
                  *, identity: Optional[str] = None,
                  verifier: Optional[Verifier] = None) -> None:
    """Verify one in-memory snapshot document against its detached .sig."""
    allowed_signers = Path(allowed_signers)
    signature_path = Path(str(snapshot_path) + ".sig")

    if not signature_path.is_file():
        raise SnapshotError(
            f"no detached signature at {signature_path} -- sign it with "
            f"`ssh-keygen -Y sign -f <key> -n {SIGNATURE_NAMESPACE} {snapshot_path.name}`"
        )
    if not allowed_signers.is_file():
        raise SnapshotError(f"allowed_signers file not found: {allowed_signers}")

    identity = identity or _first_principal(allowed_signers) or DEFAULT_SIGNER_IDENTITY
    (verifier or _ssh_keygen_verify)(snapshot_bytes, signature_path, allowed_signers, identity)


def verify_signature(snapshot_path, allowed_signers, *,
                     identity: Optional[str] = None,
                     verifier: Optional[Verifier] = None) -> None:
    """
    Verify ``<snapshot>.sig`` against allowed_signers -- nothing more.

    This function returns nothing to the caller, not even the bytes it
    verified. A caller that verifies here and then reopens ``snapshot_path``
    to parse it has a verify-then-reopen race: the file can change in
    between. Use :func:`load_verified_snapshot` (verify-and-parse on one
    in-memory copy) for anything that consumes the document.

    ``verifier`` is injectable so tests never need a real signing key; the
    default is the ssh-keygen runner above.
    """
    snapshot_path = Path(snapshot_path)
    raw = _read_bounded(snapshot_path)
    _verify_bytes(raw, snapshot_path, allowed_signers,
                  identity=identity, verifier=verifier)


def load_verified_snapshot(path, *, allowed_signers=None, allow_unsigned: bool = False,
                           identity: Optional[str] = None,
                           verifier: Optional[Verifier] = None,
                           now: Optional[datetime] = None) -> dict:
    """
    Verify (unless explicitly opted out) and then validate a snapshot.

    The file is read once and the SAME bytes are verified and parsed:
    there is no verify-then-reopen window in which the document could
    change. ``--allow-unsigned`` is the explicit, documented escape
    hatch -- it is never the default.
    """
    path = Path(path)
    raw = _read_bounded(path)
    if allowed_signers is not None:
        _verify_bytes(raw, path, allowed_signers, identity=identity, verifier=verifier)
    elif not allow_unsigned:
        raise SnapshotError(
            f"snapshot signature was not checked: pass --allowed-signers FILE "
            f"to verify {path.name}.sig, or --allow-unsigned to accept it "
            f"unsigned (insecure)"
        )
    return _parse_snapshot(raw, source=f"snapshot {path.name}", now=now)


# ----------------------------------------------------------------- matching


def canonical_ecosystem(value: object) -> str:
    """Canonical ecosystem label; unknown labels are kept lowercased."""
    if not isinstance(value, str):
        return ""
    text = value.strip().lower()
    return _ECOSYSTEM_ALIASES.get(text, text)


def _normalized_name(name: object, ecosystem: object) -> str:
    if not isinstance(name, str):
        return ""
    return cache.normalize_name(name, canonical_ecosystem(ecosystem))


def entry_matches(entry: dict, *, ecosystem: str, name: str,
                  version: Optional[str], artifact_digest: Optional[str] = None) -> bool:
    """
    Exact (ecosystem, normalized name, version) or digest match.

    Versions compare as exact strings -- no semver normalization, since a
    wrong "equivalent version" guess is worse than a miss. An unpinned
    scanned package (version None) cannot match by name/version; only a
    digest can match it.
    """
    if artifact_digest is not None:
        wanted = canonical_sha256(artifact_digest)
        if wanted is not None and canonical_sha256(entry.get("digest")) == wanted:
            return True

    if version is None:
        return False
    entry_version = entry.get("version")
    if not isinstance(entry_version, str) or entry_version.strip() != str(version).strip():
        return False
    return (
        canonical_ecosystem(entry.get("ecosystem")) == canonical_ecosystem(ecosystem)
        and _normalized_name(entry.get("name"), entry.get("ecosystem"))
        == _normalized_name(name, ecosystem)
    )


def matching_entries(entries: list[dict], *, ecosystem: str, name: str,
                     version: Optional[str],
                     artifact_digest: Optional[str] = None) -> list[dict]:
    """Every entry matching one scanned package/artifact, in snapshot order."""
    return [
        entry for entry in entries
        if entry_matches(entry, ecosystem=ecosystem, name=name,
                         version=version, artifact_digest=artifact_digest)
    ]


class SnapshotIndex:
    """
    One-pass index over the snapshot entries, used by the CLI.

    The linear form above re-normalizes every entry for every scanned
    package (O(packages x entries), with a regex per comparison). Building
    identity and digest maps once makes a large feed cheap, with exactly
    the same matching rules.
    """

    def __init__(self, entries: list[dict]):
        self.entries = entries
        self._by_identity: dict[tuple[str, str, str], list[dict]] = {}
        self._by_digest: dict[str, list[dict]] = {}
        for entry in entries:
            ecosystem = canonical_ecosystem(entry.get("ecosystem"))
            name = _normalized_name(entry.get("name"), entry.get("ecosystem"))
            version = entry.get("version")
            if isinstance(version, str):
                self._by_identity.setdefault((ecosystem, name, version.strip()), []).append(entry)
            digest = canonical_sha256(entry.get("digest"))
            if digest is not None:
                self._by_digest.setdefault(digest, []).append(entry)

    def matching(self, *, ecosystem: str, name: str, version: Optional[str],
                 artifact_digest: Optional[str] = None) -> list[dict]:
        matches: list[dict] = []
        seen: set[int] = set()

        def _add(candidates: list[dict]) -> None:
            for candidate in candidates:
                if id(candidate) not in seen:
                    seen.add(id(candidate))
                    matches.append(candidate)

        if artifact_digest is not None:
            wanted = canonical_sha256(artifact_digest)
            if wanted is not None:
                _add(self._by_digest.get(wanted, []))
        if version is not None:
            key = (canonical_ecosystem(ecosystem),
                   _normalized_name(name, ecosystem), str(version).strip())
            _add(self._by_identity.get(key, []))
        return matches

    def findings_for(self, name: str, version: Optional[str], ecosystem: str,
                     artifact_digest: Optional[str] = None) -> list[dict]:
        return _findings_from_matches(self.matching(
            ecosystem=ecosystem, name=name, version=version,
            artifact_digest=artifact_digest))


def _findings_from_matches(matches: list[dict]) -> list[dict]:
    """Internal scan-shaped findings, one per matching entry id."""
    findings: list[dict] = []
    seen_ids: set[str] = set()
    for entry in matches:
        entry_id = entry.get("id")
        if not isinstance(entry_id, str) or not entry_id:
            # Public entry point: fail with a clean SnapshotError instead of
            # a KeyError/TypeError traceback on an unvalidated entry.
            raise SnapshotError(
                "snapshot entry has no usable id -- validate the snapshot "
                "with load_snapshot() first"
            )
        if entry_id in seen_ids:
            continue
        seen_ids.add(entry_id)

        category = entry.get("category")
        category = category if category in _VALID_CATEGORIES else "known-vulnerability"

        severity = entry.get("severity", "unknown")
        severity = severity.lower() if isinstance(severity, str) else "unknown"
        if severity not in _SEVERITY_RANK:
            severity = "unknown"
        if (_SEVERITY_RANK[severity]
                < _SEVERITY_RANK[MALICIOUS_PACKAGE_MIN_SEVERITY]
                and category == "malicious-package"):
            severity = MALICIOUS_PACKAGE_MIN_SEVERITY

        findings.append({
            "type": "digest",
            "id": entry_id,
            "advisory_id": entry_id,
            "severity": severity,
            "category": category,
            "source": entry.get("source", ""),
            "digest": canonical_sha256(entry.get("digest")),
            "detail": entry.get("summary", ""),
        })
    return findings


def findings_for(name: str, version: Optional[str], ecosystem: str,
                 entries: list[dict],
                 artifact_digest: Optional[str] = None) -> list[dict]:
    """
    Internal scan-shaped findings for one package. One per matching entry
    id (a duplicated feed entry must not duplicate the finding).

    Precondition: ``entries`` are snapshot entries as returned by
    ``load_snapshot``/``validate_snapshot``. Raw unvalidated entries are
    handled defensively, and an entry without a usable id raises
    SnapshotError rather than crashing.
    """
    return _findings_from_matches(matching_entries(
        entries, ecosystem=ecosystem, name=name, version=version,
        artifact_digest=artifact_digest))
