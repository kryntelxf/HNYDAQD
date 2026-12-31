"""Behavioural regression tests for indexing-time image summarization.

Real: `_process_image_sections`, the HNYDAQD policy, and the Onyx Document and
ImageSection models. Stand-ins (boundaries only): the file store (reads image
bytes) and the vision model call (counted on every call). A forbidden send shows
up as a non-zero call count where the test expects zero.
"""

from types import SimpleNamespace

import pytest

from hnydaqd.policy.metadata import (
    HNYDAQD_CLASSIFICATION_METADATA_KEY as CLS,
    HNYDAQD_MANAGED_METADATA_KEY as MANAGED,
)
from hnydaqd.providers.router import ProviderRoutingError


class FileStore:
    def read_file_record(self, file_id):
        return SimpleNamespace(display_name="synthetic image")

    def read_file(self, file_id):
        return SimpleNamespace(read=lambda: b"synthetic-bytes")


@pytest.fixture()
def vision(monkeypatch):
    import onyx.indexing.indexing_pipeline as ip

    counter = {"calls": 0}

    def summarize(llm, image_data, context_name):
        counter["calls"] += 1
        return "synthetic image summary"

    monkeypatch.setattr(ip, "get_default_file_store", lambda: FileStore())
    monkeypatch.setattr(ip, "summarize_image_with_error_handling", summarize)
    for name in ("HNYDAQD_PRIVATE_LLM_PROVIDERS", "HNYDAQD_ENTERPRISE_SAFE_LLM_PROVIDERS"):
        monkeypatch.delenv(name, raising=False)
    return ip, counter


def _document(metadata):
    from onyx.configs.constants import DocumentSource
    from onyx.connectors.models import Document, ImageSection

    return Document(
        id="doc-img",
        sections=[ImageSection(image_file_id="img-1", link=None)],
        source=DocumentSource.FILE,
        semantic_identifier="synthetic",
        metadata=metadata,
    )


def _llm(provider):
    return SimpleNamespace(
        config=SimpleNamespace(model_provider=provider, api_base=None)
    )


def _managed(level):
    return {MANAGED: "true", CLS: level}


def test_raw_secret_image_is_not_sent_to_external_vision_model(vision) -> None:
    ip, counter = vision
    with pytest.raises(ProviderRoutingError):
        ip._process_image_sections([_document(_managed("RAW_SECRET"))], _llm("openai"))
    assert counter["calls"] == 0


def test_unmanaged_image_is_treated_as_raw_secret(vision) -> None:
    ip, counter = vision
    with pytest.raises(ProviderRoutingError):
        ip._process_image_sections([_document({CLS: "PUBLIC"})], _llm("openai"))
    assert counter["calls"] == 0


def test_internal_image_without_binding_is_refused_before_summarization(
    vision,
) -> None:
    # Without a connector binding, the image is RAW_SECRET. An INTERNAL label cannot
    # lift that, so no vision request is made.
    ip, counter = vision
    with pytest.raises(ProviderRoutingError):
        ip._process_image_sections([_document(_managed("INTERNAL"))], _llm("openai"))
    assert counter["calls"] == 0


def test_raw_secret_image_label_refuses_before_summarization(vision, monkeypatch) -> None:
    ip, counter = vision
    monkeypatch.setenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", "ollama")
    with pytest.raises(ProviderRoutingError):
        ip._process_image_sections([_document(_managed("RAW_SECRET"))], _llm("ollama"))
    assert counter["calls"] == 0


def test_no_llm_means_no_summarization_and_no_guard(vision) -> None:
    ip, counter = vision
    ip._process_image_sections([_document(_managed("RAW_SECRET"))], None)
    assert counter["calls"] == 0
