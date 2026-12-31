"""Resume gate for protected checkpoints (DG-1). Pure rule plus static wiring.

The pure part runs here. The database read (`read_resume_protection__no_commit`) and
the live resume path need SQLAlchemy and PostgreSQL, which are not installed. Those are
on the verification backlog. The static part checks only the order of calls in `resume`.
"""

import ast
from pathlib import Path

import pytest

from hnydaqd.policy.checkpoint_resume_rules import checkpoint_resume_allowed

BACKEND = Path(__file__).resolve().parents[2]
RUN_STORE = BACKEND / "onyx" / "chat" / "run_store.py"


@pytest.mark.parametrize("status", ["RELEASED"])
def test_protected_session_with_readable_statuses_resumes(status: str) -> None:
    assert checkpoint_resume_allowed(
        session_protected=True, release_statuses=[status, status]
    )


def test_empty_session_resumes() -> None:
    assert checkpoint_resume_allowed(session_protected=True, release_statuses=[])


def test_discarded_message_refuses_in_protected_session() -> None:
    assert not checkpoint_resume_allowed(
        session_protected=True, release_statuses=["HELD", "DISCARDED"]
    )


def test_discarded_message_refuses_even_when_unprotected() -> None:
    assert not checkpoint_resume_allowed(
        session_protected=False, release_statuses=["DISCARDED"]
    )


def test_missing_status_refuses_in_protected_session() -> None:
    assert not checkpoint_resume_allowed(
        session_protected=True, release_statuses=["HELD", None]
    )


def test_missing_status_refuses_resume_when_unprotected() -> None:
    # NULL refuses in every session: a resume sends content to a model (SD-019).
    assert not checkpoint_resume_allowed(
        session_protected=False, release_statuses=[None, None]
    )


@pytest.mark.parametrize("bad", ["released", "DISCARD", "", "HELD "])
def test_unknown_status_refuses_in_either_session(bad: str) -> None:
    assert not checkpoint_resume_allowed(session_protected=True, release_statuses=[bad])
    assert not checkpoint_resume_allowed(
        session_protected=False, release_statuses=[bad]
    )


def _resume_calls() -> list[str]:
    source = RUN_STORE.read_text()
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "resume":
            names: list[tuple[int, str]] = []
            for call in ast.walk(node):
                if isinstance(call, ast.Call):
                    func = call.func
                    if isinstance(func, ast.Name):
                        names.append((call.lineno, func.id))
            return [name for _line, name in sorted(names)]
    raise AssertionError("resume not found in run_store")


def test_resume_checks_protection_before_claiming_the_checkpoint() -> None:
    calls = _resume_calls()
    assert "read_resume_protection__no_commit" in calls
    assert "checkpoint_resume_allowed" in calls
    claim = calls.index("claim_checkpoint__no_commit")
    assert calls.index("read_resume_protection__no_commit") < claim
    assert calls.index("checkpoint_resume_allowed") < claim
