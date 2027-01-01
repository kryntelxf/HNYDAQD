"""Preview converter: a session-scoped document must sit under an artifact root (G4).

The converter runs as a standalone script, so these tests invoke it directly.
Only denial paths are asserted. A denied request returns before any conversion.
"""

import subprocess
import sys
from pathlib import Path

import pytest

PREVIEW_SCRIPT = (
    Path(__file__).resolve().parents[7]
    / "onyx"
    / "skills"
    / "builtin"
    / "pptx"
    / "scripts"
    / "preview.py"
)


@pytest.fixture
def session(tmp_path: Path) -> Path:
    root = tmp_path / "session"
    (root / "outputs").mkdir(parents=True)
    (root / "attachments").mkdir()
    (root / "cache").mkdir()
    return root


def _preview(session: Path, document: Path) -> str:
    result = subprocess.run(
        [
            sys.executable,
            str(PREVIEW_SCRIPT),
            str(document),
            str(session / "cache"),
            "--session-root",
            str(session),
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return result.stdout.strip()


def test_document_at_session_root_outside_artifact_roots_is_denied(
    session: Path,
) -> None:
    document = session / "secret.pdf"
    document.write_bytes(b"%PDF-private")
    assert _preview(session, document) == "ERROR_ACCESS_DENIED"


def test_output_symlink_to_session_root_document_is_denied(session: Path) -> None:
    (session / "secret.pdf").write_bytes(b"%PDF-private")
    link = session / "outputs" / "preview.pdf"
    link.symlink_to(session / "secret.pdf")
    assert _preview(session, link) == "ERROR_ACCESS_DENIED"


def test_document_outside_the_session_is_denied(session: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside.pdf"
    outside.write_bytes(b"%PDF-other")
    assert _preview(session, outside) == "ERROR_ACCESS_DENIED"
