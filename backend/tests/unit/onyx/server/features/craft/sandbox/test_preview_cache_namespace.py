"""Derived preview caches must not be served as ordinary artifacts.

The converter writes slide and thumbnail caches under ``outputs/``. Those
paths are servable roots, so the download path must refuse them. It does so
through ``is_derived_preview_path``, which ``download_artifact`` calls.
"""

import pytest

from onyx.server.features.build.sandbox.artifact_paths import is_derived_preview_path


@pytest.mark.parametrize(
    "path",
    [
        "outputs/.pptx-preview/0123456789ab/slide-1.jpg",
        "outputs/.pptx-preview/0123456789ab/.source-revision.json",
        "outputs/.document-thumbnails/0123456789ab/page-1.jpg",
    ],
)
def test_derived_cache_paths_are_denied(path: str) -> None:
    assert is_derived_preview_path(path) is True


@pytest.mark.parametrize(
    "path",
    [
        "outputs/report.pdf",
        "outputs/deck.pptx",
        "outputs/.user-notes.txt",
        "outputs/pptx-preview-notes.md",
        "attachments/.pptx-preview/notes.md",
    ],
)
def test_ordinary_files_are_not_derived_cache(path: str) -> None:
    assert is_derived_preview_path(path) is False
