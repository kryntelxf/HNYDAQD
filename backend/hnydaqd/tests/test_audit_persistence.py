"""Tests for the persistent, multi-process-safe audit file (synthetic data)."""

import json
import multiprocessing
import os
import stat
import tempfile

import pytest

from hnydaqd.audit.events import AuditEventType
from hnydaqd.audit.sink import (
    AUDIT_FILE_ENV,
    GENESIS_HASH,
    AuditIntegrityError,
    AuditSink,
    _default_sink,
)
from hnydaqd.audit.verify import main as verify_main
from hnydaqd.audit.verify import verify_audit_file


def _path(directory: str) -> str:
    return os.path.join(directory, "nested", "audit.jsonl")


def _child_writer(path: str, label: str, count: int) -> None:
    sink = AuditSink(persist_path=path)
    for i in range(count):
        sink.record(AuditEventType.CONTEXT_BLOCKED, label, {"i": i})


def test_records_are_persisted_as_a_valid_chain() -> None:
    with tempfile.TemporaryDirectory() as d:
        path = _path(d)
        sink = AuditSink(persist_path=path)
        sink.record(AuditEventType.AUTH_SUCCESS, "u1", {"a": 1})
        sink.record(AuditEventType.ACCESS_DENIED, "u2", {"b": 2})
        result = verify_audit_file(path)
        assert result.records == 2
        with open(path) as handle:
            lines = handle.read().strip().splitlines()
        assert json.loads(lines[0])["previous_hash"] == GENESIS_HASH


def test_file_is_private() -> None:
    with tempfile.TemporaryDirectory() as d:
        path = _path(d)
        AuditSink(persist_path=path).record(AuditEventType.AUTH_SUCCESS, "u")
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_restart_continues_the_same_chain() -> None:
    with tempfile.TemporaryDirectory() as d:
        path = _path(d)
        AuditSink(persist_path=path).record(AuditEventType.AUTH_SUCCESS, "before")
        AuditSink(persist_path=path).record(AuditEventType.AUTH_SUCCESS, "after")
        assert verify_audit_file(path).records == 2


def test_concurrent_processes_share_one_consistent_chain() -> None:
    with tempfile.TemporaryDirectory() as d:
        path = _path(d)
        ctx = multiprocessing.get_context("fork")
        procs = [
            ctx.Process(target=_child_writer, args=(path, f"p{n}", 25)) for n in range(4)
        ]
        for p in procs:
            p.start()
        for p in procs:
            p.join()
            assert p.exitcode == 0
        assert verify_audit_file(path).records == 100


def test_modified_record_is_detected() -> None:
    with tempfile.TemporaryDirectory() as d:
        path = _path(d)
        sink = AuditSink(persist_path=path)
        for i in range(3):
            sink.record(AuditEventType.AUTH_SUCCESS, f"u{i}", {"n": i})
        with open(path) as handle:
            lines = handle.read().splitlines()
        tampered = json.loads(lines[1])
        tampered["details"] = {"n": 999}
        lines[1] = json.dumps(tampered, sort_keys=True)
        with open(path, "w") as handle:
            handle.write("\n".join(lines) + "\n")
        with pytest.raises(AuditIntegrityError):
            verify_audit_file(path)


def test_removed_middle_record_is_detected() -> None:
    with tempfile.TemporaryDirectory() as d:
        path = _path(d)
        sink = AuditSink(persist_path=path)
        for i in range(3):
            sink.record(AuditEventType.AUTH_SUCCESS, f"u{i}")
        with open(path) as handle:
            lines = handle.read().splitlines()
        with open(path, "w") as handle:
            handle.write("\n".join([lines[0], lines[2]]) + "\n")
        with pytest.raises(AuditIntegrityError):
            verify_audit_file(path)


def test_verify_cli_exit_codes() -> None:
    with tempfile.TemporaryDirectory() as d:
        path = _path(d)
        AuditSink(persist_path=path).record(AuditEventType.AUTH_SUCCESS, "u")
        assert verify_main([path]) == 0
        with open(path, "a") as handle:
            handle.write("not json\n")
        assert verify_main([path]) == 1
        assert verify_main([]) == 2
        assert verify_main([os.path.join(d, "missing.jsonl")]) == 2


def test_unwritable_target_never_breaks_the_caller() -> None:
    sink = AuditSink(persist_path="/dev/null/cannot/audit.jsonl")
    record = sink.record(AuditEventType.AUTH_SUCCESS, "u")
    assert record.record_hash
    assert sink.persist_failures == 1
    assert sink.count() == 1


def test_damaged_tail_refuses_to_start_a_new_chain() -> None:
    with tempfile.TemporaryDirectory() as d:
        path = _path(d)
        sink = AuditSink(persist_path=path)
        sink.record(AuditEventType.AUTH_SUCCESS, "u")
        with open(path, "a") as handle:
            handle.write("garbage-without-json\n")
        sink.record(AuditEventType.AUTH_SUCCESS, "u2")
        assert sink.persist_failures == 1  # not silently re-genesised
        with pytest.raises(AuditIntegrityError):
            verify_audit_file(path)


def test_non_json_details_roundtrip() -> None:
    with tempfile.TemporaryDirectory() as d:
        path = _path(d)
        AuditSink(persist_path=path).record(
            AuditEventType.AUTH_SUCCESS, "u", {"obj": object(), "n": 1.5}
        )
        assert verify_audit_file(path).records == 1


def test_memory_is_capped_and_still_verifies() -> None:
    sink = AuditSink(max_memory_records=3)
    for i in range(10):
        sink.record(AuditEventType.AUTH_SUCCESS, f"u{i}")
    assert sink.count() == 3
    assert sink.verify_integrity() is True


def test_persistent_memory_verification_checks_record_hashes() -> None:
    with tempfile.TemporaryDirectory() as d:
        sink = AuditSink(persist_path=_path(d))
        r = sink.record(AuditEventType.AUTH_SUCCESS, "u", {"a": 1})
        r.details = {"a": 2}
        with pytest.raises(AuditIntegrityError):
            sink.verify_integrity()


def test_default_sink_reads_the_environment(monkeypatch) -> None:
    monkeypatch.delenv(AUDIT_FILE_ENV, raising=False)
    assert _default_sink().persistent is False
    monkeypatch.setenv(AUDIT_FILE_ENV, "")
    assert _default_sink().persistent is False
    monkeypatch.setenv(AUDIT_FILE_ENV, "/tmp/hnydaqd-test-audit.jsonl")
    assert _default_sink().persistent is True
