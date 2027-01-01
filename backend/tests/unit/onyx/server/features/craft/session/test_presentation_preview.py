from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from onyx.server.features.build.sandbox.artifact_paths import PreviewAccessDenied
from onyx.server.features.build.session.manager import SessionManager


@pytest.mark.parametrize("extension", ["ppt", "PPT"])
def test_powerpoint_preview_is_denied_without_a_grant(extension: str) -> None:
    # No grant store exists, so the PREVIEW gate denies before any conversion.
    manager = SessionManager.__new__(SessionManager)
    manager._resolve_owned_session_and_sandbox = MagicMock(  # type: ignore[method-assign]
        return_value=(SimpleNamespace(), SimpleNamespace(id=uuid4()))
    )
    manager._sandbox_manager = MagicMock()

    with pytest.raises(PreviewAccessDenied):
        manager.get_pptx_preview(
            uuid4(), uuid4(), f"outputs/quarterly review.{extension}"
        )

    manager._sandbox_manager.generate_document_preview.assert_not_called()


def test_powerpoint_preview_rejects_other_extensions() -> None:
    manager = SessionManager.__new__(SessionManager)
    manager._resolve_owned_session_and_sandbox = MagicMock(  # type: ignore[method-assign]
        return_value=(SimpleNamespace(), SimpleNamespace(id=uuid4()))
    )
    manager._sandbox_manager = MagicMock()

    with pytest.raises(
        ValueError,
        match=r"Only \.ppt and \.pptx files are supported for preview",
    ):
        manager.get_pptx_preview(uuid4(), uuid4(), "outputs/presentation.pptx.txt")

    manager._sandbox_manager.generate_document_preview.assert_not_called()


@pytest.mark.parametrize("extension", ["pdf", "ppt", "pptx"])
def test_thumbnail_is_denied_without_a_grant(extension: str) -> None:
    # No converter run and no cache read happen without a PREVIEW grant.
    manager = SessionManager.__new__(SessionManager)
    manager._resolve_owned_session_and_sandbox = MagicMock(  # type: ignore[method-assign]
        return_value=(SimpleNamespace(), SimpleNamespace(id=uuid4()))
    )
    manager._sandbox_manager = MagicMock()

    with pytest.raises(PreviewAccessDenied):
        manager.get_output_thumbnail(uuid4(), uuid4(), f"outputs/report.{extension}")

    manager._sandbox_manager.generate_document_preview.assert_not_called()
    manager._sandbox_manager.read_artifact_file.assert_not_called()


def test_download_artifact_hides_derived_preview_cache() -> None:
    # An ordinary download of a cache entry reads as not found and reads no bytes.
    manager = SessionManager.__new__(SessionManager)
    manager._resolve_owned_session_and_sandbox = MagicMock(  # type: ignore[method-assign]
        return_value=(SimpleNamespace(), SimpleNamespace(id=uuid4()))
    )
    manager._sandbox_manager = MagicMock()

    assert (
        manager.download_artifact(
            uuid4(), uuid4(), "outputs/.pptx-preview/0123456789ab/slide-1.jpg"
        )
        is None
    )
    manager._sandbox_manager.read_artifact_file.assert_not_called()


@pytest.mark.parametrize(
    "path", ["../another/report.pdf", "/report.pdf", "outputs/report.txt"]
)
def test_thumbnail_rejects_unsafe_or_unsupported_source(path: str) -> None:
    manager = SessionManager.__new__(SessionManager)
    manager._resolve_owned_session_and_sandbox = MagicMock(  # type: ignore[method-assign]
        return_value=(SimpleNamespace(), SimpleNamespace(id=uuid4()))
    )
    manager._sandbox_manager = MagicMock()
    with pytest.raises(ValueError):
        manager.get_output_thumbnail(uuid4(), uuid4(), path)
    manager._sandbox_manager.generate_document_preview.assert_not_called()


def test_unowned_thumbnail_does_not_run_converter() -> None:
    manager = SessionManager.__new__(SessionManager)
    manager._resolve_owned_session_and_sandbox = MagicMock(return_value=None)  # type: ignore[method-assign]
    manager._sandbox_manager = MagicMock()
    assert manager.get_output_thumbnail(uuid4(), uuid4(), "outputs/report.pdf") is None
    manager._sandbox_manager.generate_document_preview.assert_not_called()
