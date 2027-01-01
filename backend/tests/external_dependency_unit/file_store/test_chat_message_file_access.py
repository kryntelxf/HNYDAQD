"""Chat attachments follow their session's live state (G2).

`GET /chat/file/{file_id}` serves a file attached to a ChatMessage when the
message's session is readable. A soft-deleted session grants no access, to its
owner or to a share. The message is RELEASED and unprotected, so only the
session rule decides each case.
"""

from collections.abc import Generator
from typing import NamedTuple
from uuid import uuid4

import pytest
from sqlalchemy.orm import Session

from onyx.access.access import user_can_access_chat_file
from onyx.configs.constants import MessageType
from onyx.db.enums import ChatSessionSharedStatus
from onyx.db.models import ChatMessage, ChatSession, User
from tests.external_dependency_unit.conftest import create_test_user, delete_test_user


class _Users(NamedTuple):
    owner: User
    intruder: User


@pytest.fixture
def users(db_session: Session) -> Generator[_Users, None, None]:
    owner = create_test_user(db_session, "chat-attach-owner")
    intruder = create_test_user(db_session, "chat-attach-intruder")
    yield _Users(owner=owner, intruder=intruder)
    db_session.rollback()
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


def _seed_attachment(
    db_session: Session,
    owner: User,
    *,
    deleted: bool = False,
    public: bool = False,
) -> str:
    """Attach a released file to a message in a new session; return the file id."""
    file_id = str(uuid4())
    session = ChatSession(
        id=uuid4(),
        user_id=owner.id,
        description="attachment access",
        deleted=deleted,
        shared_status=(
            ChatSessionSharedStatus.PUBLIC
            if public
            else ChatSessionSharedStatus.PRIVATE
        ),
    )
    db_session.add(session)
    db_session.flush()
    db_session.add(
        ChatMessage(
            chat_session_id=session.id,
            message="question with attachment",
            token_count=1,
            message_type=MessageType.USER,
            files=[{"id": file_id}],
            protection_class=None,
            release_status="RELEASED",
        )
    )
    db_session.commit()
    return file_id


def test_owner_can_read_an_attachment_of_an_active_session(
    db_session: Session, users: _Users
) -> None:
    file_id = _seed_attachment(db_session, users.owner)

    assert user_can_access_chat_file(file_id, users.owner, db_session)


def test_owner_loses_an_attachment_when_their_session_is_deleted(
    db_session: Session, users: _Users
) -> None:
    file_id = _seed_attachment(db_session, users.owner, deleted=True)

    assert not user_can_access_chat_file(file_id, users.owner, db_session)


def test_other_user_cannot_read_an_attachment_from_a_private_session(
    db_session: Session, users: _Users
) -> None:
    file_id = _seed_attachment(db_session, users.owner)

    assert not user_can_access_chat_file(file_id, users.intruder, db_session)


def test_other_user_can_read_an_attachment_from_an_active_public_session(
    db_session: Session, users: _Users
) -> None:
    file_id = _seed_attachment(db_session, users.owner, public=True)

    assert user_can_access_chat_file(file_id, users.intruder, db_session)


def test_other_user_cannot_read_an_attachment_from_a_deleted_public_session(
    db_session: Session, users: _Users
) -> None:
    file_id = _seed_attachment(db_session, users.owner, public=True, deleted=True)

    assert not user_can_access_chat_file(file_id, users.intruder, db_session)
