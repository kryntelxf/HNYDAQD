"""Tests for external audit anchoring (synthetic data only)."""

import json
import os
import tempfile

import pytest

from hnydaqd.audit.anchor import (
    ANCHOR_KEY_ENV,
    AnchorMismatchError,
    check_anchors,
    create_anchor,
)
from hnydaqd.audit.anchor import main as anchor_main
from hnydaqd.audit.events import AuditEventType
from hnydaqd.audit.sink import AuditSink

KEY = b"synthetic-anchor-key"


@pytest.fixture(autouse=True)
def _env(monkeypatch) -> None:
    monkeypatch.delenv(ANCHOR_KEY_ENV, raising=False)


def _fill(path: str, count: int, label: str = "u") -> None:
    sink = AuditSink(persist_path=path)
    for i in range(count):
        sink.record(AuditEventType.CONTEXT_BLOCKED, f"{label}{i}", {"i": i})


def test_anchor_still_valid_after_more_records() -> None:
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "audit.jsonl")
        _fill(path, 3)
        anchor = create_anchor(path)
        _fill(path, 4, "later")
        result = check_anchors(path, [anchor])
        assert result.records == 7
        assert result.unauthenticated == 1


def test_tail_truncation_is_detected() -> None:
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "audit.jsonl")
        _fill(path, 5)
        anchor = create_anchor(path)
        with open(path) as handle:
            lines = handle.read().splitlines()
        with open(path, "w") as handle:
            handle.write("\n".join(lines[:3]) + "\n")  # chain itself stays valid
        with pytest.raises(AnchorMismatchError):
            check_anchors(path, [anchor])


def test_consistent_rewrite_of_history_is_detected() -> None:
    with tempfile.TemporaryDirectory() as d:
        original = os.path.join(d, "audit.jsonl")
        forged = os.path.join(d, "forged.jsonl")
        _fill(original, 5, "real")
        anchor = create_anchor(original)
        _fill(forged, 5, "fake")  # a perfectly valid chain with different content
        with pytest.raises(AnchorMismatchError):
            check_anchors(forged, [anchor])


def test_hmac_authenticates_and_rejects_forgery() -> None:
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "audit.jsonl")
        _fill(path, 2)
        anchor = create_anchor(path, KEY)
        assert check_anchors(path, [anchor], KEY).authenticated == 1

        forged = dict(anchor, records=1)
        with pytest.raises(AnchorMismatchError):
            check_anchors(path, [forged], KEY)
        with pytest.raises(AnchorMismatchError):
            check_anchors(path, [anchor], b"wrong-key")


def test_signed_anchor_without_key_is_reported_unauthenticated() -> None:
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "audit.jsonl")
        _fill(path, 2)
        anchor = create_anchor(path, KEY)
        result = check_anchors(path, [anchor], None)
        assert result.authenticated == 0 and result.unauthenticated == 1


def test_multiple_anchors_over_time() -> None:
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "audit.jsonl")
        _fill(path, 2)
        a1 = create_anchor(path)
        _fill(path, 3, "b")
        a2 = create_anchor(path)
        assert check_anchors(path, [a1, a2]).anchors_checked == 2


def test_empty_file_anchor() -> None:
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "audit.jsonl")
        open(path, "w").close()
        anchor = create_anchor(path)
        assert anchor["records"] == 0
        _fill(path, 2)
        assert check_anchors(path, [anchor]).records == 2


def test_anchor_missing_field_is_rejected() -> None:
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "audit.jsonl")
        _fill(path, 1)
        with pytest.raises(AnchorMismatchError):
            check_anchors(path, [{"version": 1}])


def test_cli_create_and_check() -> None:
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "audit.jsonl")
        anchors = os.path.join(d, "anchors.jsonl")
        _fill(path, 3)
        assert anchor_main(["create", path, "--out", anchors]) == 0
        _fill(path, 2, "more")
        assert anchor_main(["check", path, anchors]) == 0
        # Truncate the tail: the CLI must now report tampering.
        with open(path) as handle:
            lines = handle.read().splitlines()
        with open(path, "w") as handle:
            handle.write("\n".join(lines[:2]) + "\n")
        assert anchor_main(["check", path, anchors]) == 1
        assert anchor_main([]) == 2
        assert anchor_main(["check", path]) == 2
        assert anchor_main(["check", os.path.join(d, "none"), anchors]) == 2


def test_cli_uses_hmac_key_from_environment(monkeypatch) -> None:
    monkeypatch.setenv(ANCHOR_KEY_ENV, "synthetic-anchor-key")
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "audit.jsonl")
        anchors = os.path.join(d, "anchors.jsonl")
        _fill(path, 2)
        assert anchor_main(["create", path, "--out", anchors]) == 0
        with open(anchors) as handle:
            assert "hmac" in json.loads(handle.readline())
        assert anchor_main(["check", path, anchors]) == 0
        monkeypatch.setenv(ANCHOR_KEY_ENV, "different-key")
        assert anchor_main(["check", path, anchors]) == 1


def test_create_refuses_a_broken_chain() -> None:
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "audit.jsonl")
        _fill(path, 2)
        with open(path, "a") as handle:
            handle.write("garbage\n")
        with pytest.raises(Exception):
            create_anchor(path)
        assert anchor_main(["create", path]) == 1
