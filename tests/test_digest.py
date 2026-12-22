"""Digest-tier snapshot consumer regressions (VS-I4).

The snapshot format is provisional and owned by the threat-feed track; these
tests pin the consumer-side contract: strict validation, fail-closed signature
handling, expiry, normalization, matching, and a schema-valid finding
envelope. No live network and no real signing key is required: the signature
verifier is injectable, and the real ssh-keygen round-trip is skipped when
OpenSSH is unavailable.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jsonschema
import pytest

from vsac import cli, digest, schema
from tests.support import make_entry, write_cache

FIXTURES = Path(__file__).parent / "fixtures"
SNAPSHOT_FIXTURE = FIXTURES / "digest-snapshot.json"
ENVELOPE_SCHEMA = json.loads((FIXTURES / "finding-envelope.schema.json").read_text())
CATEGORIES = {c["slug"] for c in json.loads((FIXTURES / "categories.json").read_text())["categories"]}

# The fixture was authored around this instant; expiry tests inject it so the
# suite never depends on the wall clock.
FIXTURE_NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)

requires_ssh_keygen = pytest.mark.skipif(
    shutil.which("ssh-keygen") is None, reason="OpenSSH ssh-keygen not available"
)


# ------------------------------------------------------------------ helpers

def fixture_document() -> dict:
    return json.loads(SNAPSHOT_FIXTURE.read_text(encoding="utf-8"))


def entry(**overrides) -> dict:
    base = {
        "ecosystem": "PyPI",
        "name": "requests",
        "version": "2.31.0",
        "digest": hashlib.sha256(b"requests-2.31.0.tar.gz").hexdigest(),
        "severity": "high",
        "id": "VS-FEED-0001",
        "summary": "test summary",
        "source": "test feed",
    }
    base.update(overrides)
    return base


def document(entries=None, *, generated_at=None, format_version=1) -> dict:
    if generated_at is None:
        generated_at = datetime.now(timezone.utc).isoformat()
    return {
        "format_version": format_version,
        "generated_at": generated_at,
        "entries": [entry()] if entries is None else entries,
    }


def write_snapshot(tmp_path: Path, doc: dict, name: str = "snapshot.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def write_signers(tmp_path: Path, principal: str = "vsac") -> Path:
    path = tmp_path / "allowed_signers"
    path.write_text(
        f'{principal} namespaces="file" '
        f'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestOnlyNotARealKey test key\n',
        encoding="utf-8",
    )
    return path


def project(tmp_path: Path, requirements: str = "requests==2.31.0\n") -> Path:
    proj = tmp_path / "proj"
    proj.mkdir(exist_ok=True)
    (proj / "requirements.txt").write_text(requirements, encoding="utf-8")
    return proj


def scan_cli(proj: Path, *extra: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(["scan", str(proj), "--cache-dir", str(proj.parent / "cache"),
                         "--json", *extra])
    return code, out.getvalue(), err.getvalue()


def raising_verifier(message: str = "signature rejected"):
    def verifier(*args, **kwargs):
        raise digest.SnapshotError(message)
    return verifier


# ------------------------------------------------------------------ fixture

def test_fixture_snapshot_loads_and_preserves_unknown_fields():
    doc = digest.load_snapshot(SNAPSHOT_FIXTURE, now=FIXTURE_NOW)
    assert doc["feed"] == "gossamer-threat-feed test fixture"
    assert len(doc["entries"]) == 3

    requests_entry = doc["entries"][0]
    assert requests_entry["digest"] == hashlib.sha256(b"requests-2.31.0.tar.gz").hexdigest()
    assert requests_entry["severity"] == "high"  # canonicalized, though the fixture says HIGH
    assert requests_entry["extra"] == {"preserved": True}

    lodash_entry = doc["entries"][1]
    assert lodash_entry["digest"] == hashlib.sha256(b"lodash-4.17.21.tgz").hexdigest()
    assert lodash_entry["category"] == "malicious-package"


def test_fixture_snapshot_is_fresh_at_its_authored_instant():
    # Sanity: the committed fixture is within MAX_AGE_DAYS of FIXTURE_NOW,
    # otherwise every test injecting that instant would silently test expiry.
    assert digest.validate_snapshot(fixture_document(), now=FIXTURE_NOW)


# ------------------------------------------------------------------ signature

def test_unsigned_snapshot_is_refused_by_default(tmp_path):
    path = write_snapshot(tmp_path, document())
    with pytest.raises(digest.SnapshotError, match="--allowed-signers"):
        digest.load_verified_snapshot(path)


def test_unsigned_snapshot_cli_exits_2(tmp_path):
    path = write_snapshot(tmp_path, document())
    code, out, err = scan_cli(project(tmp_path), "--digest", str(path))
    assert code == 2
    assert out == ""
    assert "--allowed-signers" in err


def test_allow_unsigned_is_explicit_and_opt_in(tmp_path):
    path = write_snapshot(tmp_path, document())
    snapshot = digest.load_verified_snapshot(path, allow_unsigned=True)
    assert snapshot["entries"][0]["id"] == "VS-FEED-0001"


def test_allow_unsigned_cli_warns_and_reports_match(tmp_path):
    write_cache(tmp_path / "cache", "PyPI", {"requests@2.31.0": make_entry()})
    path = write_snapshot(tmp_path, document())
    code, out, err = scan_cli(project(tmp_path), "--digest", str(path), "--allow-unsigned")
    assert code == 1, "a HIGH snapshot finding must gate at the default HIGH gate"
    assert "NOT verified" in err
    report = json.loads(out)
    finding = next(f for f in report["findings"] if f["category"] == "known-vulnerability")
    assert finding["advisory_id"] == "VS-FEED-0001"


def test_bad_signature_is_refused(tmp_path):
    path = write_snapshot(tmp_path, document())
    signers = write_signers(tmp_path)
    Path(str(path) + ".sig").write_bytes(b"not a signature")
    with pytest.raises(digest.SnapshotError, match="signature rejected"):
        digest.load_verified_snapshot(path, allowed_signers=signers,
                                      verifier=raising_verifier())


def test_bad_signature_cli_exits_2(tmp_path, monkeypatch):
    path = write_snapshot(tmp_path, document())
    signers = write_signers(tmp_path)
    Path(str(path) + ".sig").write_bytes(b"not a signature")
    monkeypatch.setattr(digest, "_ssh_keygen_verify", raising_verifier("bad signature"))
    code, out, err = scan_cli(project(tmp_path), "--digest", str(path),
                              "--allowed-signers", str(signers))
    assert code == 2
    assert out == ""
    assert "bad signature" in err


def test_verifier_is_called_with_identity_from_allowed_signers(tmp_path):
    path = write_snapshot(tmp_path, document())
    signers = write_signers(tmp_path, principal="alice@example.com")
    Path(str(path) + ".sig").write_bytes(b"x")
    seen: dict = {}

    def fake_verifier(snapshot_bytes, signature, allowed, identity):
        seen.update(bytes=snapshot_bytes, signature=signature,
                    allowed=allowed, identity=identity)

    digest.load_verified_snapshot(path, allowed_signers=signers, verifier=fake_verifier)
    assert seen["identity"] == "alice@example.com"
    assert seen["bytes"] == path.read_bytes()
    assert seen["allowed"] == signers


def test_allowed_signers_wins_over_allow_unsigned(tmp_path, monkeypatch):
    """--allow-unsigned must not skip verification when a trust anchor is given."""
    path = write_snapshot(tmp_path, document())
    signers = write_signers(tmp_path)
    Path(str(path) + ".sig").write_bytes(b"x")

    calls: list[str] = []

    def raising_verifier(snapshot_bytes, signature, allowed, identity):
        calls.append(identity)
        raise digest.SnapshotError("verifier ran")

    monkeypatch.setattr(digest, "_ssh_keygen_verify", raising_verifier)
    code, out, err = scan_cli(project(tmp_path), "--digest", str(path),
                              "--allowed-signers", str(signers), "--allow-unsigned")
    assert code == 2
    assert out == ""
    assert "verifier ran" in err
    assert calls == ["vsac"], "the verifier must run even though --allow-unsigned was passed"


def test_missing_detached_signature_is_refused(tmp_path):
    path = write_snapshot(tmp_path, document())
    signers = write_signers(tmp_path)
    with pytest.raises(digest.SnapshotError, match="no detached signature"):
        digest.load_verified_snapshot(path, allowed_signers=signers)


def test_missing_allowed_signers_file_is_refused(tmp_path):
    path = write_snapshot(tmp_path, document())
    Path(str(path) + ".sig").write_bytes(b"x")
    with pytest.raises(digest.SnapshotError, match="allowed_signers file not found"):
        digest.load_verified_snapshot(path, allowed_signers=tmp_path / "absent")


def test_missing_ssh_keygen_fails_closed(tmp_path, monkeypatch):
    path = write_snapshot(tmp_path, document())
    signers = write_signers(tmp_path)
    Path(str(path) + ".sig").write_bytes(b"x")
    monkeypatch.setattr(digest.shutil, "which", lambda name: None)
    with pytest.raises(digest.SnapshotError, match="ssh-keygen"):
        digest.load_verified_snapshot(path, allowed_signers=signers)


def test_signature_is_checked_before_json_is_parsed(tmp_path):
    """A hostile file must not reach the parser before verification."""
    path = tmp_path / "snapshot.json"
    path.write_text("{ definitely not json", encoding="utf-8")
    signers = write_signers(tmp_path)
    Path(str(path) + ".sig").write_bytes(b"x")
    with pytest.raises(digest.SnapshotError, match="signature rejected"):
        digest.load_verified_snapshot(path, allowed_signers=signers,
                                      verifier=raising_verifier())


def test_parsed_bytes_are_the_verified_bytes(tmp_path):
    """No verify-then-reopen window: a rewrite after verification is not parsed."""
    path = write_snapshot(tmp_path, document())
    signers = write_signers(tmp_path)
    Path(str(path) + ".sig").write_bytes(b"x")
    verified = path.read_bytes()

    def verifier(snapshot_bytes, *args):
        assert snapshot_bytes == verified
        # Simulate a concurrent writer swapping the file after verification.
        path.write_text(json.dumps(document(entries=[entry(id="VS-EVIL")])))

    loaded = digest.load_verified_snapshot(path, allowed_signers=signers, verifier=verifier)
    assert loaded["entries"][0]["id"] == "VS-FEED-0001"


def test_ssh_keygen_invocation_is_fixed_argv_without_shell(tmp_path, monkeypatch):
    snapshot = write_snapshot(tmp_path, document())
    signature = Path(str(snapshot) + ".sig")
    signature.write_bytes(b"x")
    signers = write_signers(tmp_path)
    seen: dict = {}

    class Proc:
        returncode = 0
        stderr = b""

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        seen["kwargs"] = kwargs
        return Proc()

    monkeypatch.setattr(digest.shutil, "which", lambda name: "/usr/bin/ssh-keygen")
    monkeypatch.setattr(digest.subprocess, "run", fake_run)

    digest._ssh_keygen_verify(b"snapshot bytes", signature, signers, "vsac")

    assert seen["argv"] == [
        "/usr/bin/ssh-keygen", "-Y", "verify",
        "-f", str(signers), "-I", "vsac", "-n", "file", "-s", str(signature),
    ]
    assert seen["kwargs"].get("shell") is None, "never run a shell"
    assert seen["kwargs"]["input"] == b"snapshot bytes", "the exact bytes are verified"
    assert seen["kwargs"]["timeout"] == digest.SIGNATURE_TIMEOUT_SECONDS
    assert seen["kwargs"]["check"] is False


def test_ssh_keygen_timeout_fails_closed(tmp_path, monkeypatch):
    snapshot = write_snapshot(tmp_path, document())
    signature = Path(str(snapshot) + ".sig")
    signature.write_bytes(b"x")
    signers = write_signers(tmp_path)

    def timing_out(argv, **kwargs):
        raise subprocess.TimeoutExpired(cmd=argv, timeout=1)

    monkeypatch.setattr(digest.shutil, "which", lambda name: "/usr/bin/ssh-keygen")
    monkeypatch.setattr(digest.subprocess, "run", timing_out)
    with pytest.raises(digest.SnapshotError, match="timed out"):
        digest._ssh_keygen_verify(b"snapshot bytes", signature, signers, "vsac")


@requires_ssh_keygen
def test_real_ssh_keygen_roundtrip(tmp_path):
    key = tmp_path / "key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                   check=True, capture_output=True)

    doc = fixture_document()
    doc["generated_at"] = datetime.now(timezone.utc).isoformat()
    snapshot = write_snapshot(tmp_path, doc)
    subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", "file", str(snapshot)],
                   check=True, capture_output=True)

    principal = "vsac-test"
    signers = tmp_path / "allowed_signers"
    signers.write_text(
        f'{principal} namespaces="file" {(tmp_path / "key.pub").read_text().strip()}\n',
        encoding="utf-8",
    )
    loaded = digest.load_verified_snapshot(snapshot, allowed_signers=signers)
    assert loaded["entries"][0]["id"] == "VS-FEED-0001"


@requires_ssh_keygen
def test_real_ssh_keygen_rejects_tampered_snapshot(tmp_path):
    key = tmp_path / "key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                   check=True, capture_output=True)

    doc = fixture_document()
    doc["generated_at"] = datetime.now(timezone.utc).isoformat()
    snapshot = write_snapshot(tmp_path, doc)
    subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", "file", str(snapshot)],
                   check=True, capture_output=True)

    signers = tmp_path / "allowed_signers"
    signers.write_text(
        f'vsac-test namespaces="file" {(tmp_path / "key.pub").read_text().strip()}\n',
        encoding="utf-8",
    )
    tampered = json.loads(snapshot.read_text())
    tampered["entries"][0]["summary"] = "tampered after signing"
    snapshot.write_text(json.dumps(tampered), encoding="utf-8")

    with pytest.raises(digest.SnapshotError, match="verification failed"):
        digest.load_verified_snapshot(snapshot, allowed_signers=signers)


# ------------------------------------------------------------------ validation

def _doc_at_fixture_now(entries) -> dict:
    """A document whose generated_at is pinned, so only the mutation under test can fail."""
    return document(entries, generated_at=FIXTURE_NOW.isoformat())


_MALFORMED = {
    "top-level-not-object": ["not", "an", "object"],
    "format-version-missing": {"generated_at": "2026-12-22T00:00:00Z", "entries": []},
    "format-version-newer": {"format_version": 2, "generated_at": "2026-12-22T00:00:00Z", "entries": []},
    "format-version-string": {"format_version": "1", "generated_at": "2026-12-22T00:00:00Z", "entries": []},
    "format-version-bool": {"format_version": True, "generated_at": "2026-12-22T00:00:00Z", "entries": []},
    "generated-at-missing": {"format_version": 1, "entries": []},
    "generated-at-not-a-date": {"format_version": 1, "generated_at": "yesterday", "entries": []},
    "generated-at-not-a-string": {"format_version": 1, "generated_at": 5, "entries": []},
    "entries-missing": {"format_version": 1, "generated_at": "2026-12-22T00:00:00Z"},
    "entries-not-list": {"format_version": 1, "generated_at": "2026-12-22T00:00:00Z", "entries": {}},
    "entry-not-object": _doc_at_fixture_now(["nope"]),
    "entry-missing-name": _doc_at_fixture_now([{k: v for k, v in entry().items() if k != "name"}]),
    "entry-name-not-string": _doc_at_fixture_now([entry(name=5)]),
    "entry-empty-version": _doc_at_fixture_now([entry(version="")]),
    "entry-digest-not-string": _doc_at_fixture_now([entry(digest=5)]),
    "entry-digest-not-sha256": _doc_at_fixture_now([entry(digest="deadbeef")]),
    "entry-unknown-severity": _doc_at_fixture_now([entry(severity="apocalyptic")]),
    "entry-bad-category": _doc_at_fixture_now([entry(category="surprise")]),
    "entry-oversize-summary": _doc_at_fixture_now([entry(summary="x" * (digest.MAX_STRING_LEN + 1))]),
}


@pytest.mark.parametrize("malformed", list(_MALFORMED.values()), ids=list(_MALFORMED))
def test_malformed_snapshot_is_rejected(malformed):
    with pytest.raises(digest.SnapshotError):
        digest.validate_snapshot(malformed, now=FIXTURE_NOW)


def test_deeply_nested_json_is_rejected_not_a_crash():
    with pytest.raises(digest.SnapshotError):
        digest._parse_snapshot(b"[" * 5000 + b"]" * 5000, source="snapshot")


def test_huge_integer_is_rejected_not_a_crash():
    """3.11+'s int-digit limit raises a bare ValueError; it must be a SnapshotError."""
    raw = (
        '{"format_version": 1, "generated_at": "2026-12-22T00:00:00Z", '
        '"entries": [], "x": ' + "9" * 5000 + "}"
    ).encode()
    with pytest.raises(digest.SnapshotError, match="integer with more than"):
        digest._parse_snapshot(raw, source="snapshot")


def test_huge_integer_cli_exits_2(tmp_path):
    path = tmp_path / "snapshot.json"
    path.write_text(
        '{"format_version": 1, "generated_at": "' + datetime.now(timezone.utc).isoformat()
        + '", "entries": [], "x": ' + "9" * 5000 + "}",
        encoding="utf-8",
    )
    code, out, err = scan_cli(project(tmp_path), "--digest", str(path), "--allow-unsigned")
    assert code == 2
    assert out == ""
    assert "Traceback" not in err


def test_duplicate_json_keys_are_rejected():
    raw = (b'{"format_version": 1, "generated_at": "2026-12-22T00:00:00Z", '
           b'"entries": [], "entries": []}')
    with pytest.raises(digest.SnapshotError, match="duplicate object key"):
        digest._parse_snapshot(raw, source="snapshot")


def test_duplicate_json_keys_inside_an_entry_are_rejected():
    raw = (
        '{"format_version": 1, "generated_at": "2026-12-22T00:00:00Z", "entries": ['
        '{"ecosystem": "PyPI", "name": "first", "name": "second", "version": "1.0", '
        '"digest": "' + "a" * 64 + '", "severity": "high", "id": "X", '
        '"summary": "s", "source": "src"}]}'
    ).encode()
    with pytest.raises(digest.SnapshotError, match="duplicate object key"):
        digest._parse_snapshot(raw, source="snapshot")


def test_entry_cap_is_enforced(monkeypatch):
    monkeypatch.setattr(digest, "MAX_ENTRIES", 2)
    entries = [entry(id=f"VS-FEED-{i:04d}") for i in range(3)]
    with pytest.raises(digest.SnapshotError, match="max 2"):
        digest.validate_snapshot(document(entries=entries), now=FIXTURE_NOW)
    assert len(digest.validate_snapshot(document(entries=entries[:2]), now=FIXTURE_NOW)["entries"]) == 2


def test_snapshot_file_size_cap_is_enforced(tmp_path, monkeypatch):
    path = write_snapshot(tmp_path, document())
    monkeypatch.setattr(digest, "MAX_SNAPSHOT_BYTES", 10)
    with pytest.raises(digest.SnapshotError, match="bytes"):
        digest.load_snapshot(path, now=FIXTURE_NOW)


def test_expired_snapshot_is_refused():
    old = (FIXTURE_NOW - timedelta(days=digest.MAX_AGE_DAYS + 1)).isoformat()
    with pytest.raises(digest.SnapshotError, match="days old"):
        digest.validate_snapshot(document(generated_at=old), now=FIXTURE_NOW)


def test_snapshot_at_the_age_boundary_is_accepted():
    boundary = (FIXTURE_NOW - timedelta(days=digest.MAX_AGE_DAYS)).isoformat()
    assert digest.validate_snapshot(document(generated_at=boundary), now=FIXTURE_NOW)


def test_generated_at_accepts_z_and_offset_without_colon():
    for stamp in ("2026-12-22T00:00:00Z", "2026-12-22T00:00:00+0000",
                  "2026-12-22T00:00:00+00:00", "2026-12-22T00:00:00"):
        assert digest.validate_snapshot(document(generated_at=stamp), now=FIXTURE_NOW)


def test_future_dated_snapshot_is_refused():
    future = (FIXTURE_NOW + timedelta(days=2)).isoformat()
    with pytest.raises(digest.SnapshotError, match="future"):
        digest.validate_snapshot(document(generated_at=future), now=FIXTURE_NOW)


def test_expired_snapshot_cli_exits_2(tmp_path):
    old = (datetime.now(timezone.utc) - timedelta(days=digest.MAX_AGE_DAYS + 1)).isoformat()
    path = write_snapshot(tmp_path, document(generated_at=old))
    code, out, err = scan_cli(project(tmp_path), "--digest", str(path), "--allow-unsigned")
    assert code == 2
    assert out == ""
    assert "days old" in err


def test_missing_snapshot_cli_exits_2(tmp_path):
    code, _, err = scan_cli(project(tmp_path), "--digest", str(tmp_path / "absent.json"),
                           "--allow-unsigned")
    assert code == 2
    assert "snapshot not found" in err


def test_signer_options_require_digest(tmp_path):
    code, _, err = scan_cli(project(tmp_path), "--allowed-signers", str(write_signers(tmp_path)))
    assert code == 2
    assert "require --digest" in err


def test_signer_identity_requires_allowed_signers(tmp_path):
    path = write_snapshot(tmp_path, document())
    code, _, err = scan_cli(project(tmp_path), "--digest", str(path),
                           "--allow-unsigned", "--signer-identity", "alice")
    assert code == 2
    assert "--signer-identity requires --allowed-signers" in err


# ------------------------------------------------------------------ matching

def test_name_normalization_and_ecosystem_aliases():
    entries = [
        entry(name="Typing_Extensions", ecosystem="PyPI", version="4.0.0"),
        entry(name="Serde", ecosystem="crates.io", version="1.0.0", id="VS-FEED-0002"),
    ]
    hits = digest.matching_entries(entries, ecosystem="PyPI",
                                   name="typing-extensions", version="4.0.0")
    assert [hit["id"] for hit in hits] == ["VS-FEED-0001"]

    hits = digest.matching_entries(entries, ecosystem="rust", name="serde", version="1.0.0")
    assert [hit["id"] for hit in hits] == ["VS-FEED-0002"]


def test_version_mismatch_and_unpinned_do_not_match():
    entries = [entry()]
    assert digest.matching_entries(entries, ecosystem="PyPI", name="requests", version="2.32.0") == []
    assert digest.matching_entries(entries, ecosystem="PyPI", name="requests", version=None) == []


def test_digest_match_and_no_match():
    artifact = hashlib.sha256(b"some artifact").hexdigest()
    entries = [entry(digest="SHA256:" + artifact.upper(), name="whatever", version="")]
    # version is empty -> validation would reject it, but raw matching is
    # digest-first and must still canonicalize both sides.
    assert digest.matching_entries(entries, ecosystem="PyPI", name="unrelated", version=None,
                                   artifact_digest=artifact)
    assert digest.matching_entries(entries, ecosystem="PyPI", name="unrelated", version=None,
                                   artifact_digest=hashlib.sha256(b"other").hexdigest()) == []


def test_snapshot_index_agrees_with_linear_matching():
    entries = [
        entry(name="Typing_Extensions", ecosystem="PyPI", version="4.0.0", id="A",
              digest=hashlib.sha256(b"a").hexdigest()),
        entry(name="serde", ecosystem="crates.io", version="1.0.0", id="B",
              digest=hashlib.sha256(b"b").hexdigest()),
        entry(name="requests", ecosystem="PyPI", version="2.31.0", id="C"),
    ]
    index = digest.SnapshotIndex(entries)
    cases = [
        dict(ecosystem="PyPI", name="typing-extensions", version="4.0.0"),
        dict(ecosystem="rust", name="SERDE", version="1.0.0"),
        dict(ecosystem="PyPI", name="requests", version="2.31.0",
             artifact_digest=entries[2]["digest"]),
        dict(ecosystem="PyPI", name="requests", version="9.9.9"),
        dict(ecosystem="npm", name="lodash", version="4.17.21"),
    ]
    for case in cases:
        linear = digest.matching_entries(entries, **case)
        indexed = index.matching(**case)
        assert sorted(e["id"] for e in indexed) == sorted(e["id"] for e in linear)

    # Same entry reached by both digest and identity is reported once.
    assert [e["id"] for e in index.matching(
        ecosystem="PyPI", name="requests", version="2.31.0",
        artifact_digest="sha256:" + entries[2]["digest"].upper())] == ["C"]


def test_no_match_produces_no_finding():
    assert digest.findings_for("flask", "3.0.0", "PyPI", [entry()]) == []


def test_findings_carry_snapshot_fields():
    findings = digest.findings_for("Requests", "2.31.0", "PyPI", [entry()])
    assert len(findings) == 1
    finding = findings[0]
    assert finding["type"] == "digest"
    assert finding["id"] == "VS-FEED-0001"
    assert finding["advisory_id"] == "VS-FEED-0001"
    assert finding["severity"] == "high"
    assert finding["category"] == "known-vulnerability"
    assert finding["source"] == "test feed"
    assert finding["digest"] == hashlib.sha256(b"requests-2.31.0.tar.gz").hexdigest()
    assert finding["detail"] == "test summary"


def test_duplicate_entry_ids_do_not_duplicate_findings():
    findings = digest.findings_for("requests", "2.31.0", "PyPI",
                                   [entry(), entry(summary="duplicate")])
    assert len(findings) == 1


def test_findings_for_rejects_entry_without_usable_id():
    # It matches the package, but carries no id: a clean error, not a KeyError.
    with pytest.raises(digest.SnapshotError, match="no usable id"):
        digest.findings_for("requests", "2.31.0", "PyPI",
                            [{"ecosystem": "PyPI", "name": "requests", "version": "2.31.0"}])


def test_malicious_entry_maps_to_registered_category():
    findings = digest.findings_for("lodash", "4.17.21", "npm", [
        entry(ecosystem="npm", name="lodash", version="4.17.21",
              severity="critical", category="malicious-package"),
    ])
    envelope = schema.to_findings([
        {"name": "lodash", "version": "4.17.21", "ecosystem": "npm", "findings": findings},
    ])
    assert envelope[0]["category"] == "malicious-package"
    assert envelope[0]["category"] in CATEGORIES
    assert envelope[0]["severity"] == "CRITICAL"


def test_malicious_package_severity_is_floored_at_high():
    """A feed cannot downgrade a confirmed-malicious package below the gate."""
    findings = digest.findings_for("evil-pkg", "1.0", "PyPI", [
        entry(name="evil-pkg", version="1.0", severity="low", category="malicious-package"),
    ])
    assert findings[0]["severity"] == "high"
    envelope = schema.to_findings([
        {"name": "evil-pkg", "version": "1.0", "findings": findings},
    ])
    assert envelope[0]["severity"] == "HIGH"


def test_non_malicious_severity_stays_feed_controlled():
    findings = digest.findings_for("requests", "2.31.0", "PyPI", [entry(severity="low")])
    assert findings[0]["severity"] == "low"


# ------------------------------------------------------------------ CLI end-to-end

def test_cli_digest_report_validates_against_envelope(tmp_path):
    write_cache(tmp_path / "cache", "PyPI", {"requests@2.31.0": make_entry()})
    doc = fixture_document()
    doc["generated_at"] = datetime.now(timezone.utc).isoformat()
    path = write_snapshot(tmp_path, doc)

    code, out, _ = scan_cli(project(tmp_path), "--digest", str(path), "--allow-unsigned")
    assert code == 1

    report = json.loads(out)
    jsonschema.validate(instance=report, schema=ENVELOPE_SCHEMA)
    finding = next(f for f in report["findings"] if f["category"] == "known-vulnerability")
    assert finding["severity"] == "HIGH"
    assert finding["source"] == "gossamer-threat-feed test fixture"
    assert finding["advisory_id"] == "VS-FEED-0001"
    assert finding["digest"] == hashlib.sha256(b"requests-2.31.0.tar.gz").hexdigest()


def test_without_digest_behavior_is_unchanged(tmp_path):
    write_cache(tmp_path / "cache", "PyPI", {"requests@2.31.0": make_entry()})
    code, out, _ = scan_cli(project(tmp_path))
    assert code == 0
    assert json.loads(out)["findings"] == []


def test_digest_severity_is_scored_and_gated(tmp_path):
    write_cache(tmp_path / "cache", "PyPI", {"requests@2.31.0": make_entry()})
    path = write_snapshot(tmp_path, document(entries=[entry(severity="low")]))

    assert scan_cli(project(tmp_path), "--digest", str(path), "--allow-unsigned")[0] == 0
    assert scan_cli(project(tmp_path), "--digest", str(path), "--allow-unsigned",
                    "--gate", "LOW")[0] == 1


def test_human_output_sanitizes_feed_strings():
    """ANSI escapes must not execute and a lone surrogate must not crash stdout."""
    report = {
        "repo": "proj",
        "summary": {"total": 1, "CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 0},
        "findings": [{
            "severity": "HIGH",
            "id": "VS-\ud800-EVIL",
            "title": "evil \x1b[31mred\x1b[0m",
            "description": "line\nbreak",
        }],
    }
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        cli._print_human(report)
    text = out.getvalue()
    assert "\x1b" not in text, "raw ANSI escape reached the terminal"
    assert "\ud800" not in text, "lone surrogate reached the terminal"
    assert "\nbreak" not in text, "a feed newline forged a new output line"
    text.encode("utf-8")  # strict UTF-8: must not raise


def test_digest_finding_survives_cache_gap(tmp_path):
    """A known-bad package is reported even when OSV data was never refreshed."""
    path = write_snapshot(tmp_path, document())
    code, out, _ = scan_cli(project(tmp_path), "--digest", str(path), "--allow-unsigned")
    assert code == 1  # coverage-gap is non-scored regardless of the digest finding
    categories = {f["category"] for f in json.loads(out)["findings"]}
    assert {"known-vulnerability", "coverage-gap"} <= categories
