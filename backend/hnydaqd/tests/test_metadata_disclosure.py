"""Behavioural tests for classification-aware metadata disclosure (pure, synthetic)."""

from dataclasses import dataclass, field

import pytest

from hnydaqd.config import ClassificationLevel as L
from hnydaqd.disclosure.window import default_windowed_ledger
from hnydaqd.dlp.fingerprint import default_registry
from hnydaqd.identity.roles import UserRole
from hnydaqd.policy.metadata import HNYDAQD_CLASSIFICATION_METADATA_KEY as CLS
from hnydaqd.policy.metadata import HNYDAQD_MANAGED_METADATA_KEY as MANAGED
from hnydaqd.policy.metadata_disclosure import (
    UNCLASSIFIED_ROLES_ENV,
    DocumentTrust,
    Field,
    Trust,
    assess_document_trust,
    assess_metadata_mapping,
    can_disclose,
    levels_visible_to,
    unclassified_disclosure_roles,
    visible_document_ids,
    visible_tag_ids,
)
from hnydaqd.policy.retrieval import gate_retrieved_chunks

ACTUAL_ROLES = [UserRole.OWNER, UserRole.SCIENTIST, UserRole.INVESTOR, UserRole.AUDITOR, UserRole.ANONYMOUS]


def _trusted(level):
    return assess_document_trust([(MANAGED, "true"), (CLS, level.value)])


# ---- trust parsing ----------------------------------------------------------

def test_no_control_metadata_is_unclassified() -> None:
    assert assess_document_trust([("author", "x")]).trust is Trust.UNCLASSIFIED
    assert assess_document_trust([]).trust is Trust.UNCLASSIFIED


def test_key_casing_and_whitespace_are_normalised() -> None:
    trust = assess_document_trust([(" HNYDAQD.Managed ", " TRUE "), ("hnydaqd.CLASSIFICATION", " internal ")])
    assert trust == DocumentTrust(Trust.TRUSTED, L.INTERNAL)


@pytest.mark.parametrize(
    "pairs",
    [
        [(CLS, "PUBLIC")],
        [(MANAGED, "false"), (CLS, "PUBLIC")],
        [(MANAGED, "yes"), (CLS, "PUBLIC")],
        [(MANAGED, "true")],
        [(MANAGED, "true"), (CLS, "NOT_A_LEVEL")],
        [(MANAGED, "true"), (MANAGED, "true"), (CLS, "PUBLIC")],
        [(MANAGED, ["true", "true"]), (CLS, "PUBLIC")],
        [(MANAGED, "true"), (CLS, None)],
        [(MANAGED, "true"), (CLS, 3)],
        [(MANAGED, "true"), (CLS, ["PUBLIC", ["RAW_SECRET"]])],
    ],
)
def test_malformed_shapes_are_malformed(pairs) -> None:
    assert assess_document_trust(pairs).trust is Trust.MALFORMED


def test_several_classifications_resolve_to_the_strictest() -> None:
    trust = assess_document_trust([(MANAGED, "true"), (CLS, ["PUBLIC", "CONFIDENTIAL"])])
    assert trust == DocumentTrust(Trust.TRUSTED, L.CONFIDENTIAL)


def test_non_mapping_chunk_metadata_is_malformed() -> None:
    assert assess_metadata_mapping(None).trust is Trust.MALFORMED
    assert assess_metadata_mapping("text").trust is Trust.MALFORMED


# ---- roles ------------------------------------------------------------------

def test_only_the_five_hnydaqd_roles_exist() -> None:
    assert sorted(r.value for r in UserRole) == sorted(["OWNER", "SCIENTIST", "INVESTOR", "AUDITOR", "ANONYMOUS"])


# ---- disclosure matrix ------------------------------------------------------

EXPECTED_TRUSTED = {
    (UserRole.OWNER, L.RAW_SECRET): True,
    (UserRole.OWNER, L.CONFIDENTIAL): True,
    (UserRole.SCIENTIST, L.RAW_SECRET): False,
    (UserRole.SCIENTIST, L.CONFIDENTIAL): True,
    (UserRole.INVESTOR, L.CONFIDENTIAL): False,
    (UserRole.INVESTOR, L.INTERNAL): True,
    (UserRole.AUDITOR, L.INTERNAL): False,
    (UserRole.AUDITOR, L.PUBLIC): True,
    (UserRole.ANONYMOUS, L.INTERNAL): False,
    (UserRole.ANONYMOUS, L.PUBLIC): True,
}


@pytest.mark.parametrize("key", sorted(EXPECTED_TRUSTED, key=lambda k: (k[0].value, k[1].value)))
@pytest.mark.parametrize("field_", [Field.TITLE, Field.LINK, Field.TAGS, Field.DATES, Field.DOCUMENT_ID])
def test_trusted_document_follows_clearance_for_every_identifying_field(key, field_) -> None:
    role, level = key
    assert can_disclose(_trusted(level), role, field_) is EXPECTED_TRUSTED[key]


@pytest.mark.parametrize("role", ACTUAL_ROLES)
def test_malformed_is_hidden_from_every_role_including_owner(role) -> None:
    malformed = DocumentTrust(Trust.MALFORMED)
    for field_ in Field:
        assert can_disclose(malformed, role, field_, frozenset(ACTUAL_ROLES)) is False


@pytest.mark.parametrize("role", ACTUAL_ROLES)
def test_content_hash_is_never_disclosed(role) -> None:
    for trust in (_trusted(L.PUBLIC), DocumentTrust(Trust.UNCLASSIFIED), DocumentTrust(Trust.MALFORMED)):
        assert can_disclose(trust, role, Field.CONTENT_HASH, frozenset(ACTUAL_ROLES)) is False


@pytest.mark.parametrize("role", ACTUAL_ROLES)
def test_unclassified_is_hidden_by_default_for_every_role(role) -> None:
    assert can_disclose(DocumentTrust(Trust.UNCLASSIFIED), role, Field.TITLE) is False


def test_unclassified_follows_only_the_explicit_operator_list() -> None:
    unclassified = DocumentTrust(Trust.UNCLASSIFIED)
    allowed = unclassified_disclosure_roles("INVESTOR, nonsense, ,owner")
    assert allowed == frozenset({UserRole.INVESTOR, UserRole.OWNER})
    assert can_disclose(unclassified, UserRole.INVESTOR, Field.TITLE, allowed) is True
    assert can_disclose(unclassified, UserRole.SCIENTIST, Field.TITLE, allowed) is False
    assert can_disclose(unclassified, UserRole.OWNER, Field.TITLE, allowed) is True


def test_classification_label_never_shown_for_unclassified() -> None:
    everyone = frozenset(ACTUAL_ROLES)
    assert can_disclose(DocumentTrust(Trust.UNCLASSIFIED), UserRole.OWNER, Field.CLASSIFICATION_LABEL, everyone) is False


def test_unknown_role_gets_public_only() -> None:
    assert can_disclose(_trusted(L.INTERNAL), None, Field.TITLE) is False
    assert can_disclose(_trusted(L.PUBLIC), None, Field.TITLE) is True


def test_env_configuration_is_read_when_no_argument_is_given(monkeypatch) -> None:
    monkeypatch.setenv(UNCLASSIFIED_ROLES_ENV, "auditor")
    assert unclassified_disclosure_roles() == frozenset({UserRole.AUDITOR})
    monkeypatch.delenv(UNCLASSIFIED_ROLES_ENV, raising=False)
    assert unclassified_disclosure_roles() == frozenset()


# ---- visible sets -----------------------------------------------------------

def test_mixed_documents_return_exactly_the_visible_ids() -> None:
    trust = {
        "pub": _trusted(L.PUBLIC),
        "int": _trusted(L.INTERNAL),
        "conf": _trusted(L.CONFIDENTIAL),
        "raw": _trusted(L.RAW_SECRET),
        "unmanaged": DocumentTrust(Trust.UNCLASSIFIED),
        "broken": DocumentTrust(Trust.MALFORMED),
    }
    assert visible_document_ids(trust, UserRole.INVESTOR) == {"pub", "int"}
    assert visible_document_ids(trust, UserRole.SCIENTIST) == {"pub", "int", "conf"}
    assert visible_document_ids(trust, UserRole.OWNER) == {"pub", "int", "conf", "raw"}
    assert visible_document_ids(trust, UserRole.OWNER, frozenset({UserRole.OWNER})) == {"pub", "int", "conf", "raw", "unmanaged"}


def test_document_missing_from_trust_map_is_unclassified() -> None:
    assert visible_document_ids({}, UserRole.OWNER) == set()


def test_shared_tag_is_hidden_when_any_accessible_carrier_is_restricted() -> None:
    trust = {"pub": _trusted(L.PUBLIC), "raw": _trusted(L.RAW_SECRET)}
    shared = {1: ["pub", "raw"]}
    assert visible_tag_ids(shared, trust, UserRole.INVESTOR) == set()
    assert visible_tag_ids(shared, trust, UserRole.OWNER) == {1}


def test_tag_only_on_disclosable_documents_stays_visible() -> None:
    trust = {"pub": _trusted(L.PUBLIC), "int": _trusted(L.INTERNAL), "raw": _trusted(L.RAW_SECRET)}
    tag_to_docs = {1: ["pub"], 2: ["int", "pub"], 3: ["raw"], 4: ["unmanaged"]}
    assert visible_tag_ids(tag_to_docs, trust, UserRole.INVESTOR) == {1, 2}


def test_tag_with_no_carrier_is_never_shown() -> None:
    assert visible_tag_ids({5: []}, {}, UserRole.OWNER, frozenset(ACTUAL_ROLES)) == set()


def test_levels_visible_to_each_role_is_exact() -> None:
    assert set(levels_visible_to(UserRole.OWNER)) == {"PUBLIC", "INTERNAL", "CONFIDENTIAL", "HIGHLY_CONFIDENTIAL", "RAW_SECRET"}
    assert set(levels_visible_to(UserRole.SCIENTIST)) == {"PUBLIC", "INTERNAL", "CONFIDENTIAL"}
    assert set(levels_visible_to(UserRole.INVESTOR)) == {"PUBLIC", "INTERNAL"}
    assert set(levels_visible_to(UserRole.AUDITOR)) == {"PUBLIC"}
    assert set(levels_visible_to(UserRole.ANONYMOUS)) == {"PUBLIC"}
    assert set(levels_visible_to(None)) == {"PUBLIC"}


# ---- retrieval gate ---------------------------------------------------------

@dataclass
class Chunk:
    document_id: str
    content: str = "synthetic content"
    metadata: dict = field(default_factory=dict)


@pytest.fixture()
def clean(monkeypatch):
    default_windowed_ledger.clear()
    default_registry.clear()
    monkeypatch.delenv("HNYDAQD_RETRIEVAL_GATE", raising=False)
    monkeypatch.delenv("HNYDAQD_PRIVATE_LLM_PROVIDERS", raising=False)


def test_gate_refuses_malformed_chunks_even_for_owner(
    clean, monkeypatch, verified_local_llm
) -> None:
    chunks = [
        Chunk("good", metadata={MANAGED: "true", CLS: "RAW_SECRET"}),
        Chunk("broken", metadata={MANAGED: "true", CLS: "NOT_A_LEVEL"}),
        Chunk("forged", metadata={CLS: "PUBLIC"}),
    ]
    decision = gate_retrieved_chunks(chunks, user_id="owner", user_role=UserRole.OWNER, llm_providers=["ollama"])
    assert [c.document_id for c in decision.allowed] == ["good"]
    assert decision.blocked_by_level.get("MALFORMED") == 2


def test_gate_keeps_trusted_chunks_on_clearance(clean) -> None:
    chunks = [
        Chunk("int", metadata={MANAGED: "true", CLS: "INTERNAL"}),
        Chunk("raw", metadata={MANAGED: "true", CLS: "RAW_SECRET"}),
    ]
    decision = gate_retrieved_chunks(chunks, user_id="inv", user_role=UserRole.INVESTOR, llm_providers=[])
    assert [c.document_id for c in decision.allowed] == ["int"]


@pytest.fixture
def verified_local_llm(monkeypatch):
    """Test stub only: treat the LLM as a verified local model (PRIVATE).

    Production never returns PRIVATE for an LLM. See test_llm_label_never_private.
    """
    import hnydaqd.policy.retrieval as retrieval_module
    from hnydaqd.providers.router import ProviderType

    monkeypatch.setattr(
        retrieval_module,
        "classify_onyx_llm_provider",
        lambda _provider: ProviderType.PRIVATE,
    )
