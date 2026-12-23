"""Shared PostgreSQL support for the database tests in this package.

Not collected by pytest (no test_ prefix). Two modes:
- HNYDAQD_PG_URL unset and HNYDAQD_PG_REQUIRED != 1: tests are skipped (local runs).
- HNYDAQD_PG_REQUIRED == 1 (the PostgreSQL CI job): missing URL FAILS the test.
  A skip is never allowed in that job.

The schema is created from the full Onyx metadata, because several tables reference
each other (for example document -> hierarchy_node). Creating only a subset fails.
"""

import os
from datetime import datetime, timezone

import pytest

PG_URL_ENV = "HNYDAQD_PG_URL"
PG_REQUIRED_ENV = "HNYDAQD_PG_REQUIRED"
FIXED_TIME = datetime(2026, 1, 1, tzinfo=timezone.utc)


def pg_url_or_skip_or_fail() -> str:
    url = os.environ.get(PG_URL_ENV, "").strip()
    required = os.environ.get(PG_REQUIRED_ENV, "").strip() == "1"
    if not url:
        if required:
            pytest.fail(
                f"{PG_URL_ENV} is not set but {PG_REQUIRED_ENV}=1: "
                "PostgreSQL tests may not be skipped in this job."
            )
        pytest.skip(f"{PG_URL_ENV} not set (PostgreSQL job only)")
    return url


# Tables the disclosure, tag, pagination, and hierarchy tests need. The knowledge-graph
# tables are excluded: two of them define a unique constraint with the same name, which
# makes CREATE fail on PostgreSQL (DuplicateTable). These tests never use those tables.
EXCLUDED_TABLE_PREFIXES = ("kg_",)


def open_session():
    """Create the needed schema on the configured database and return a session."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from onyx.db.models import Base

    engine = create_engine(pg_url_or_skip_or_fail())
    tables = [
        table
        for table in Base.metadata.sorted_tables
        if not table.name.startswith(EXCLUDED_TABLE_PREFIXES)
    ]
    Base.metadata.create_all(engine, tables=tables)
    return sessionmaker(bind=engine)()


def reset(db) -> None:
    from onyx.db.models import (
        Connector,
        Credential,
        ConnectorCredentialPair,
        Document,
        Document__Tag,
        DocumentByConnectorCredentialPair,
        HierarchyNode,
        Tag,
    )

    for model in (
        Document__Tag,
        Tag,
        DocumentByConnectorCredentialPair,
        Document,
        HierarchyNode,
        ConnectorCredentialPair,
        Credential,
        Connector,
    ):
        db.query(model).delete()
    db.commit()


def seed_base(db) -> dict:
    """One connector, credential, and SYNC ACTIVE pair. Returns their ids."""
    from onyx.configs.constants import DocumentSource
    from onyx.connectors.models import InputType
    from onyx.db.enums import AccessType, ConnectorCredentialPairStatus, ProcessingMode
    from onyx.db.models import Connector, Credential, ConnectorCredentialPair

    connector = Connector(
        name="synthetic",
        source=DocumentSource.FILE,
        input_type=InputType.LOAD_STATE,
        connector_specific_config={},
        time_created=FIXED_TIME,
        time_updated=FIXED_TIME,
        kg_processing_enabled=False,
    )
    db.add(connector)
    credential = Credential(
        name="synthetic",
        source=DocumentSource.FILE,
        credential_json=None,
        admin_public=True,
        curator_public=False,
        is_draft=False,
        time_created=FIXED_TIME,
        time_updated=FIXED_TIME,
    )
    db.add(credential)
    db.flush()
    pair = ConnectorCredentialPair(
        name="synthetic-pair",
        status=ConnectorCredentialPairStatus.ACTIVE,
        connector_id=connector.id,
        credential_id=credential.id,
        access_type=AccessType.SYNC,  # <--- PERUBAHAN: PUBLIC -> SYNC
        processing_mode=ProcessingMode.REGULAR,
        in_repeated_error_state=False,
        total_docs_indexed=0,
    )
    db.add(pair)
    db.flush()
    return {"connector_id": connector.id, "credential_id": credential.id}


def add_node(db, raw_id: str, name: str) -> int:
    from onyx.configs.constants import DocumentSource
    from onyx.db.enums import HierarchyNodeType
    from onyx.db.models import HierarchyNode

    node = HierarchyNode(
        raw_node_id=raw_id,
        display_name=name,
        source=DocumentSource.FILE,
        node_type=HierarchyNodeType.FOLDER,
        is_public=True,
    )
    db.add(node)
    db.flush()
    return node.id


def add_document(db, base: dict, doc_id: str, name: str, node_id: int | None,
                 is_public: bool = True, external_emails=None,
                 last_modified: datetime = FIXED_TIME) -> None:
    from onyx.db.models import Document, DocumentByConnectorCredentialPair
    from onyx.kg.models import KGStage

    db.add(Document(
        id=doc_id,
        semantic_id=name,
        link=None,
        from_ingestion_api=False,
        boost=0,
        hidden=False,
        is_public=is_public,
        external_user_emails=list(external_emails or []),
        external_user_group_ids=[],
        kg_stage=KGStage.NOT_STARTED,
        last_modified=last_modified,
        last_synced=None,
        parent_hierarchy_node_id=node_id,
        secondary_only_sync_pending=False,
    ))
    db.flush()
    db.add(DocumentByConnectorCredentialPair(
        id=doc_id,
        connector_id=base["connector_id"],
        credential_id=base["credential_id"],
        has_been_indexed=True,
    ))
    db.flush()


def add_tag(db, doc_id: str, key: str, value: str) -> None:
    from onyx.configs.constants import DocumentSource
    from onyx.db.models import Document__Tag, Tag

    tag = (
        db.query(Tag)
        .filter(Tag.tag_key == key, Tag.tag_value == value,
                Tag.source == DocumentSource.FILE, Tag.is_list.is_(False))
        .one_or_none()
    )
    if tag is None:
        tag = Tag(tag_key=key, tag_value=value, source=DocumentSource.FILE, is_list=False)
        db.add(tag)
        db.flush()
    db.add(Document__Tag(document_id=doc_id, tag_id=tag.id))
    db.flush()


def make_user(email: str, admin: bool = False):
    """In-memory Onyx User. Role resolution reads permissions only, not the database."""
    from onyx.db.enums import Permission
    from onyx.db.models import User

    perms = [Permission.FULL_ADMIN_PANEL_ACCESS.value] if admin else []
    return User(email=email, hashed_password="x", is_active=True,
                is_verified=True, effective_permissions=perms)
