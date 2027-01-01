"""Bytes from a Craft session stay under outputs/ and attachments/ (G4).

The guard script is the one the Docker and Kubernetes managers run in the
sandbox. These tests run it with ``/bin/sh`` against a real directory tree, so
symlink behavior comes from the filesystem, not from a mock.
"""

import base64
import subprocess
from pathlib import Path
from uuid import uuid4

import pytest

from onyx.server.features.build.sandbox.artifact_paths import (
    ArtifactPathError,
    artifact_guard_script,
    normalize_servable_path,
)

NOT_FOUND = "ERROR_NOT_FOUND"
LIBRARY_TEXT = "PRIVATE LIBRARY"


@pytest.fixture
def session(tmp_path: Path) -> Path:
    """A session root with every symlink shape the guard must judge."""
    managed = tmp_path / "managed" / "user_library"
    managed.mkdir(parents=True)
    (managed / "secret.txt").write_text(LIBRARY_TEXT)

    root = tmp_path / "sessions" / str(uuid4())
    (root / "outputs" / "web").mkdir(parents=True)
    (root / "attachments").mkdir()
    (root / "outputs" / "report.txt").write_text("REPORT")
    (root / "attachments" / "a.txt").write_text("ATTACHED")
    # Same link that regenerate_session_config creates.
    (root / "user_library").symlink_to(managed)
    (root / "outputs" / "escape_file").symlink_to("../user_library/secret.txt")
    (root / "outputs" / "escape_dir").symlink_to("../user_library")
    (root / "outputs" / "internal").symlink_to("../attachments/a.txt")
    return root


def _guard(root: Path, path: str) -> bytes | None:
    """Run the guard for ``path``; return its bytes, or None when denied."""
    script = artifact_guard_script(str(root), path, emit_bytes=True)
    result = subprocess.run(
        ["/bin/sh", "-c", script], capture_output=True, text=True, check=True
    )
    output = result.stdout.strip()
    return None if output == NOT_FOUND else base64.b64decode(output)


def test_normal_output_is_served(session: Path) -> None:
    assert _guard(session, "outputs/report.txt") == b"REPORT"


def test_attachment_is_served(session: Path) -> None:
    assert _guard(session, "attachments/a.txt") == b"ATTACHED"


def test_symlink_that_stays_inside_a_root_is_served(session: Path) -> None:
    assert _guard(session, "outputs/internal") == b"ATTACHED"


def test_user_library_through_the_session_symlink_is_denied(session: Path) -> None:
    assert _guard(session, "user_library/secret.txt") is None


def test_output_symlink_to_a_library_file_is_denied(session: Path) -> None:
    assert _guard(session, "outputs/escape_file") is None


def test_output_symlink_to_the_library_directory_is_denied(session: Path) -> None:
    assert _guard(session, "outputs/escape_dir/secret.txt") is None


def test_directory_is_not_served_as_a_file(session: Path) -> None:
    assert _guard(session, "outputs/web") is None


def test_missing_file_is_not_found(session: Path) -> None:
    assert _guard(session, "outputs/missing.txt") is None


def test_control_the_old_read_followed_the_library_symlink(session: Path) -> None:
    # Negative control: the pre-G4 command (`[ -f ] && base64`) returned the
    # library copy through the output symlink. The denials above close that path.
    quoted = f"{session}/outputs/escape_file"
    result = subprocess.run(
        ["/bin/sh", "-c", f"if [ -f {quoted} ]; then base64 {quoted}; fi"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert base64.b64decode(result.stdout.strip()).decode() == LIBRARY_TEXT


@pytest.mark.parametrize(
    "path",
    [
        "outputs/report.txt",
        "attachments/a.txt",
        "outputs/web/index.html",
    ],
)
def test_servable_paths_are_accepted(path: str) -> None:
    assert normalize_servable_path(path) == path


@pytest.mark.parametrize(
    "path",
    [
        "",
        "../x",
        "outputs/../user_library/secret.txt",
        "/outputs/report.txt",
        "/etc/passwd",
        "user_library/secret.txt",
        "opencode.json",
        "outputs",
        "outputs/",
        "outputs//report.txt",
        "outputs/./report.txt",
        "outputs\\report.txt",
        "outputs/report\x00.txt",
    ],
)
def test_unservable_paths_are_rejected(path: str) -> None:
    with pytest.raises(ArtifactPathError):
        normalize_servable_path(path)


def test_root_name_is_accepted_only_for_directory_downloads() -> None:
    assert normalize_servable_path("outputs", allow_root=True) == "outputs"
    with pytest.raises(ArtifactPathError):
        normalize_servable_path("user_library", allow_root=True)
