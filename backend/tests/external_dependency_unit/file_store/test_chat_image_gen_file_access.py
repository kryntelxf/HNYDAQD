"""Generated files follow their session and their response message (G1, G2).

`GET /chat/file/{file_id}` serves a `CHAT_IMAGE_GEN` file only when its stamped
session is live, and its stamped response message is readable under the same
release rule as attachments. A file without a response message has no
provenance, so it is denied to everyone, including its owner.
"""

from collections.abc import Generator
from typing import NamedTuple
from uuid import UUID, uuid4

import pytest
from sqlalchemy.orm import Session

from onyx.access.access import user_can_access_chat_file
from onyx.configs.constants import (
    CHAT_SESSION_ID_FILE_METADATA_KEY,
    RESPONSE_MESSAGE_ID_FILE_METADATA_KEY,
    FileOrigin,
    MessageType,
)
from onyx.db.chat import create_chat_session
from onyx.db.enums import ChatSessionSharedStatus
from onyx.db.models import ChatMessage, ChatSession, FileRecord, User
from onyx.file_store.utils import chat_image_gen_metadata
from tests.external_dependency_unit.conftest import create_test_user, delete_test_user


class _Users(NamedTuple):
    owner: User
    intruder: User
    created_file_ids: list[str]


@pytest.fixture
def users(db_session: Session) -> Generator[_Users, None, None]:
    owner = create_test_user(db_session, "img-gen-owner")
    intruder = create_test_user(db_session, "img-gen-intruder")
    created = _Users(owner=owner, intruder=intruder, created_file_ids=[])
    yield created
    db_session.rollback()
    db_session.query(FileRecord).filter(
        FileRecord.file_id.in_(created.created_file_ids)
    ).delete(synchronize_session=False)
    session_ids = [
        row.id
        for row in db_session.query(ChatSession.id)
        .filter(ChatSession.user_id.in_([owner.id, intruder.id]))
        .all()
    ]
    db_session.query(ChatMessage).filter(
        ChatMessage.chat_session_id.in_(session_ids)
    ).delete(synchronize_session=False)
    db_session.query(ChatSession).filter(ChatSession.id.in_(session_ids)).delete(
        synchronize_session=False
    )
    delete_test_user(db_session, owner, intruder)
    db_session.commit()


def _new_session(db_session: Session, user_id: UUID) -> ChatSession:
    return create_chat_session(
        db_session=db_session,
        description="image gen access",
        user_id=user_id,
        persona_id=None,
    )


def _new_response(
    db_session: Session,
    session: ChatSession,
    *,
    release_status: str | None = "RELEASED",
    protection_class: str | None = None,
) -> ChatMessage:
    """Add the assistant message that a generated file would cite."""
    message = ChatMessage(
        chat_session_id=session.id,
        message="here is your image",
        token_count=1,
        message_type=MessageType.ASSISTANT,
        protection_class=protection_class,
        release_status=release_status,
    )
    db_session.add(message)
    db_session.commit()
    return message


def _seed_generated_file(
    db_session: Session, users: _Users, file_metadata: dict[str, object] | None
) -> str:
    file_id = str(uuid4())
    db_session.add(
        FileRecord(
            file_id=file_id,
            display_name="GeneratedImage",
            file_origin=FileOrigin.CHAT_IMAGE_GEN,
            file_type="image/png",
            file_metadata=file_metadata,
            bucket_name="test-bucket",
            object_key=file_id,
        )
    )
    db_session.commit()
    users.created_file_ids.append(file_id)
    return file_id


def _file_for(
    db_session: Session, users: _Users, session: ChatSession, response: ChatMessage
) -> str:
    return _seed_generated_file(
        db_session,
        users,
        chat_image_gen_metadata(session.id, response.id),
    )


# --- Owner, sharing, and session liveness (G2) -------------------------------


def test_owner_can_read_a_released_generated_file(
    db_session: Session, users: _Users
) -> None:
    session = _new_session(db_session, users.owner.id)
    response = _new_response(db_session, session)
    file_id = _file_for(db_session, users, session, response)

    assert user_can_access_chat_file(file_id, users.owner, db_session)


def test_other_user_cannot_read_a_generated_file_from_a_private_session(
    db_session: Session, users: _Users
) -> None:
    session = _new_session(db_session, users.owner.id)
    response = _new_response(db_session, session)
    file_id = _file_for(db_session, users, session, response)

    assert not user_can_access_chat_file(file_id, users.intruder, db_session)


def test_other_user_can_read_a_generated_file_from_a_public_session(
    db_session: Session, users: _Users
) -> None:
    session = _new_session(db_session, users.owner.id)
    session.shared_status = ChatSessionSharedStatus.PUBLIC
    db_session.commit()
    response = _new_response(db_session, session)
    file_id = _file_for(db_session, users, session, response)

    assert user_can_access_chat_file(file_id, users.intruder, db_session)


def test_deleted_public_session_no_longer_shares_its_generated_file(
    db_session: Session, users: _Users
) -> None:
    session = _new_session(db_session, users.owner.id)
    session.shared_status = ChatSessionSharedStatus.PUBLIC
    session.deleted = True
    db_session.commit()
    response = _new_response(db_session, session)
    file_id = _file_for(db_session, users, session, response)

    assert not user_can_access_chat_file(file_id, users.intruder, db_session)


def test_owner_loses_a_generated_file_when_their_session_is_deleted(
    db_session: Session, users: _Users
) -> None:
    session = _new_session(db_session, users.owner.id)
    response = _new_response(db_session, session)
    file_id = _file_for(db_session, users, session, response)
    session.deleted = True
    db_session.commit()

    assert not user_can_access_chat_file(file_id, users.owner, db_session)


# --- Release state of the response message (G1) -----------------------------


@pytest.mark.parametrize(
    ("release_status", "protection_class"),
    [
        ("HELD", None),
        ("DISCARDED", None),
        ("PENDING", None),
        ("RELEASED", "BOGUS"),
    ],
)
def test_owner_cannot_read_a_held_discarded_or_unknown_response(
    db_session: Session,
    users: _Users,
    release_status: str,
    protection_class: str | None,
) -> None:
    session = _new_session(db_session, users.owner.id)
    response = _new_response(
        db_session,
        session,
        release_status=release_status,
        protection_class=protection_class,
    )
    file_id = _file_for(db_session, users, session, response)

    assert not user_can_access_chat_file(file_id, users.owner, db_session)


def test_owner_cannot_read_a_file_whose_response_has_no_release_status(
    db_session: Session, users: _Users
) -> None:
    # Unprotected NULL status shows in chat history, but a generated file needs
    # an explicit RELEASED. Its release is not proven, so it stays hidden.
    session = _new_session(db_session, users.owner.id)
    response = _new_response(db_session, session, release_status=None)
    file_id = _file_for(db_session, users, session, response)

    assert not user_can_access_chat_file(file_id, users.owner, db_session)


def test_released_protected_response_is_readable_by_its_owner(
    db_session: Session, users: _Users
) -> None:
    session = _new_session(db_session, users.owner.id)
    session.protected_context = True
    db_session.commit()
    response = _new_response(
        db_session,
        session,
        release_status="RELEASED",
        protection_class="RAW_SECRET",
    )
    file_id = _file_for(db_session, users, session, response)

    assert user_can_access_chat_file(file_id, users.owner, db_session)


def test_protected_response_without_a_class_stays_hidden(
    db_session: Session, users: _Users
) -> None:
    session = _new_session(db_session, users.owner.id)
    session.protected_context = True
    db_session.commit()
    response = _new_response(
        db_session, session, release_status="RELEASED", protection_class=None
    )
    file_id = _file_for(db_session, users, session, response)

    assert not user_can_access_chat_file(file_id, users.owner, db_session)


# --- Provenance (G1) --------------------------------------------------------


def test_file_without_a_response_message_is_denied_to_its_owner(
    db_session: Session, users: _Users
) -> None:
    session = _new_session(db_session, users.owner.id)
    file_id = _seed_generated_file(
        db_session, users, {CHAT_SESSION_ID_FILE_METADATA_KEY: str(session.id)}
    )

    assert not user_can_access_chat_file(file_id, users.owner, db_session)


def test_response_from_another_session_does_not_grant_access(
    db_session: Session, users: _Users
) -> None:
    session = _new_session(db_session, users.owner.id)
    other_session = _new_session(db_session, users.owner.id)
    foreign_response = _new_response(db_session, other_session)
    file_id = _seed_generated_file(
        db_session,
        users,
        {
            CHAT_SESSION_ID_FILE_METADATA_KEY: str(session.id),
            RESPONSE_MESSAGE_ID_FILE_METADATA_KEY: foreign_response.id,
        },
    )

    assert not user_can_access_chat_file(file_id, users.owner, db_session)


def test_unstamped_generated_file_is_denied_to_every_user(
    db_session: Session, users: _Users
) -> None:
    # B5 closed the legacy path: files written before stamping have no owner.
    file_id = _seed_generated_file(db_session, users, None)

    assert not user_can_access_chat_file(file_id, users.owner, db_session)
    assert not user_can_access_chat_file(file_id, users.intruder, db_session)


def test_malformed_session_stamp_is_denied(db_session: Session, users: _Users) -> None:
    session = _new_session(db_session, users.owner.id)
    response = _new_response(db_session, session)
    file_id = _seed_generated_file(
        db_session,
        users,
        {
            CHAT_SESSION_ID_FILE_METADATA_KEY: "not-a-uuid",
            RESPONSE_MESSAGE_ID_FILE_METADATA_KEY: response.id,
        },
    )

    assert not user_can_access_chat_file(file_id, users.owner, db_session)


def test_non_integer_response_stamp_is_denied(
    db_session: Session, users: _Users
) -> None:
    session = _new_session(db_session, users.owner.id)
    response = _new_response(db_session, session)
    file_id = _seed_generated_file(
        db_session,
        users,
        {
            CHAT_SESSION_ID_FILE_METADATA_KEY: str(session.id),
            RESPONSE_MESSAGE_ID_FILE_METADATA_KEY: str(response.id),
        },
    )

    assert not user_can_access_chat_file(file_id, users.owner, db_session)
