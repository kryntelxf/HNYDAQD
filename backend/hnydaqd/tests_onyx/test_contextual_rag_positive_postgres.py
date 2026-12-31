"""PostgreSQL positive path for contextual RAG, and its denials.

The real add_document_summaries runs. The LLM is the only boundary, and it counts
calls. A positive run needs four things in PostgreSQL: a bound connector pair, an
active trust record, a document within the trust and provider ceilings, and an active
GENERATION grant for this provider and endpoint. Each denial removes one of them and
expects no model call.
"""

import contextlib
import uuid
from collections.abc import Iterator
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from sqlalchemy.orm import Session

from hnydaqd.config import ClassificationLevel
from hnydaqd.policy.connector_trust import SOURCE_TRUST_CEILINGS, DestinationPurpose
from hnydaqd.policy.metadata import (
    HNYDAQD_CLASSIFICATION_METADATA_KEY as CLS,
)
from hnydaqd.policy.metadata import (
    HNYDAQD_MANAGED_METADATA_KEY as MANAGED,
)
from hnydaqd.providers.router import ProviderRoutingError
from hnydaqd.tests_onyx.pg_grant_fixtures import (
    expire,
    grant_for,
    in_tenant,
    new_endpoint,
    user_with,
)
from onyx.configs.constants import DocumentSource
from onyx.connectors.models import InputType
from onyx.db.enums import (
    AccessType,
    ConnectorCredentialPairStatus,
    Permission,
    ProcessingMode,
)
from onyx.db.hnydaqd_connector_trust import (
    revoke_destination_authorization__no_commit,
    set_connector_trust__no_commit,
)
from onyx.db.models import Connector, ConnectorCredentialPair, Credential
from onyx.indexing.hnydaqd_egress import bind_indexing_cc_pair
from onyx.indexing.indexing_pipeline import add_document_summaries

pytestmark = pytest.mark.usefixtures("tenant", "same_session", "egress_session")


@pytest.fixture(autouse=True)
def _file_source_ceiling(monkeypatch: pytest.MonkeyPatch) -> None:
    """Server-side ceiling for the file source, set the way code review sets it.

    Trust still needs a real record, a real binding, and a real grant.
    """
    monkeypatch.setitem(
        SOURCE_TRUST_CEILINGS, DocumentSource.FILE.value, ClassificationLevel.INTERNAL
    )


_NOW = datetime.now(timezone.utc)
UNBOUND_PAIR_ID = 999_999_999


class CountingLLM:
    def __init__(self, provider: str, api_base: str) -> None:
        self.config = SimpleNamespace(
            model_provider=provider, api_base=api_base, max_input_tokens=100000
        )
        self.calls = 0
        self.seen: list[tuple[object, object]] = []

    def invoke(self, request: object, context: object = None) -> SimpleNamespace:
        self.calls += 1
        self.seen.append((request, context))
        return SimpleNamespace(text="synthetic summary")


class FakeTokenizer:
    def encode(self, text: str) -> list[str]:
        return text.split()

    def decode(self, tokens: list[str]) -> str:
        return " ".join(tokens)


def _chunks() -> list[SimpleNamespace]:
    doc = SimpleNamespace(
        id="doc-1",
        metadata={MANAGED: "true", CLS: "PUBLIC"},
        get_text_content=lambda: "synthetic body text for the document",
    )
    return [
        SimpleNamespace(
            source_document=doc,
            contextual_rag_reserved_tokens=50,
            doc_summary=None,
            chunk_context=None,
            content="synthetic chunk",
        )
    ]


@pytest.fixture
def egress_session(db: Session) -> Iterator[None]:
    @contextlib.contextmanager
    def _yield_db(*_args: object, **_kwargs: object) -> Iterator[Session]:
        yield db

    with patch(
        "onyx.indexing.hnydaqd_egress.get_session_with_current_tenant",
        side_effect=_yield_db,
    ):
        yield


def _cc_pair(db: Session) -> int:
    suffix = uuid.uuid4().hex[:8]
    connector = Connector(
        name=f"rag-{suffix}",
        source=DocumentSource.FILE,
        input_type=InputType.LOAD_STATE,
        connector_specific_config={},
        time_created=_NOW,
        time_updated=_NOW,
        kg_processing_enabled=False,
    )
    db.add(connector)
    credential = Credential(
        name=f"rag-{suffix}",
        source=DocumentSource.FILE,
        credential_json=None,
        admin_public=True,
        curator_public=False,
        is_draft=False,
        time_created=_NOW,
        time_updated=_NOW,
    )
    db.add(credential)
    db.flush()
    pair = ConnectorCredentialPair(
        name=f"rag-{suffix}",
        status=ConnectorCredentialPairStatus.ACTIVE,
        connector_id=connector.id,
        credential_id=credential.id,
        access_type=AccessType.SYNC,
        processing_mode=ProcessingMode.REGULAR,
        in_repeated_error_state=False,
        total_docs_indexed=0,
    )
    db.add(pair)
    db.flush()
    db.commit()
    return pair.id


def _arrange(db: Session, case: str) -> tuple[int, str]:
    """Build the state for one case. Returns the pair id and the LLM endpoint."""
    manager = user_with(db, "rag-manager", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE])
    trust_manager = user_with(
        db, "rag-trust", [Permission.HNYDAQD_CONNECTOR_TRUST_MANAGE]
    )
    api_base = f"{new_endpoint()}/v1"
    pair = _cc_pair(db)
    if case != "no_trust":
        set_connector_trust__no_commit(
            db,
            actor=trust_manager,
            cc_pair_id=pair,
            max_level="PUBLIC",
            reason="pg test trust",
        )
        db.commit()
    if case == "no_grant":
        return pair, api_base

    purpose = (
        DestinationPurpose.TOOL
        if case == "tool_purpose"
        else DestinationPurpose.GENERATION
    )
    if case == "cross_tenant":
        with in_tenant(f"other-{uuid.uuid4().hex[:8]}"):
            other = user_with(
                db, "rag-other", [Permission.HNYDAQD_DESTINATION_AUTH_MANAGE]
            )

            grant_for(
                db,
                other,
                provider="openai",
                endpoint=api_base,
                purpose=purpose,
                max_level="PUBLIC",
            )
    else:
        granted = f"{new_endpoint()}/v1" if case == "wrong_endpoint" else api_base
        grant_for(
            db,
            manager,
            provider="openai",
            endpoint=granted,
            purpose=purpose,
            max_level="PUBLIC",
        )
    if case == "revoked":
        revoke_destination_authorization__no_commit(
            db,
            actor=manager,
            provider="openai",
            endpoint=api_base,
            purpose=DestinationPurpose.GENERATION,
            reason="pg test revoke",
        )
        db.commit()
    if case == "expired":
        expire(db, api_base)
    return pair, api_base


def _summarize(bound_pair: int | None, llm: CountingLLM) -> list[SimpleNamespace]:
    chunks = _chunks()
    with bind_indexing_cc_pair(bound_pair):
        add_document_summaries(chunks, llm, FakeTokenizer(), 1000)  # type: ignore[arg-type]
    return chunks


def test_bound_trusted_granted_document_reaches_the_model_once(db: Session) -> None:
    pair, api_base = _arrange(db, "ready")
    llm = CountingLLM("openai", api_base)

    chunks = _summarize(pair, llm)

    assert llm.calls == 1
    assert chunks[0].doc_summary == "synthetic summary"


@pytest.mark.parametrize(
    "case",
    [
        "no_trust",
        "no_grant",
        "wrong_endpoint",
        "tool_purpose",
        "revoked",
        "expired",
        "cross_tenant",
    ],
)
def test_missing_trust_or_grant_denies_before_the_model(db: Session, case: str) -> None:
    pair, api_base = _arrange(db, case)
    llm = CountingLLM("openai", api_base)

    with pytest.raises(ProviderRoutingError):
        _summarize(pair, llm)

    assert llm.calls == 0


@pytest.mark.parametrize("binding", ["unbound", "invalid"])
def test_missing_or_invalid_binding_denies_before_the_model(
    db: Session, binding: str
) -> None:
    _pair, api_base = _arrange(db, "ready")
    llm = CountingLLM("openai", api_base)
    bound = None if binding == "unbound" else UNBOUND_PAIR_ID

    with pytest.raises(ProviderRoutingError):
        _summarize(bound, llm)

    assert llm.calls == 0
