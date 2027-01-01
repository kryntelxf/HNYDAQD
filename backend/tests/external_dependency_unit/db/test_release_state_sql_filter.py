"""The SQL release filter hides HELD, DISCARDED, and NULL history in the message read.

The read is get_chat_messages_by_session(release_visible_only=True). It returns
rows straight from the query, so a row missing from the result was removed by
release_display_filter() in SQL, not by Python.
"""

from uuid import UUID, uuid4

from hnydaqd.policy.release_state import display_readable
from sqlalchemy.orm import Session

from onyx.configs.constants import MessageType
from onyx.db.chat import get_chat_messages_by_session
from onyx.db.models import ChatMessage, ChatSession

# label -> (protection_class, release_status)
UNPROTECTED_ROWS: dict[str, tuple[str | None, str | None]] = {
    "null_status": (None, None),
    "held": ("RAW_SECRET", "HELD"),
    "discarded": ("RAW_SECRET", "DISCARDED"),
    "unknown_status": ("PUBLIC", "PENDING"),
    "released_plain": (None, "RELEASED"),
    "released_secret": ("RAW_SECRET", "RELEASED"),
    "unknown_class_released": ("BOGUS", "RELEASED"),
    "unknown_class_null_status": ("BOGUS", None),
}

PROTECTED_ROWS: dict[str, tuple[str | None, str | None]] = {
    "null_status": (None, None),
    "held": ("RAW_SECRET", "HELD"),
    "discarded": ("RAW_SECRET", "DISCARDED"),
    "released_no_class": (None, "RELEASED"),
    "released_secret": ("RAW_SECRET", "RELEASED"),
    "released_public": ("PUBLIC", "RELEASED"),
    "unknown_class_released": ("BOGUS", "RELEASED"),
    # Stored values match exactly; a case variant is not a known class.
    "lowercase_class_released": ("raw_secret", "RELEASED"),
}


def _seed(
    db_session: Session, protected: bool, rows: dict[str, tuple[str | None, str | None]]
) -> UUID:
    chat = ChatSession(
        id=uuid4(), description="release filter probe", protected_context=protected
    )
    db_session.add(chat)
    db_session.flush()
    for label, (protection_class, release_status) in rows.items():
        db_session.add(
            ChatMessage(
                chat_session_id=chat.id,
                message=label,
                token_count=1,
                message_type=MessageType.USER,
                protection_class=protection_class,
                release_status=release_status,
            )
        )
    db_session.flush()
    return chat.id


def _read(
    db_session: Session, chat_id: UUID, *, release_visible_only: bool
) -> set[str]:
    messages = get_chat_messages_by_session(
        chat_id,
        None,
        db_session,
        skip_permission_check=True,
        release_visible_only=release_visible_only,
    )
    return {message.message for message in messages}


def test_unprotected_session_filters_held_discarded_and_unknown_in_sql(
    db_session: Session,
) -> None:
    chat_id = _seed(db_session, False, UNPROTECTED_ROWS)

    # Control: without the filter every seeded row comes back.
    assert _read(db_session, chat_id, release_visible_only=False) == set(
        UNPROTECTED_ROWS
    )

    visible = _read(db_session, chat_id, release_visible_only=True)
    assert visible == {"null_status", "released_plain", "released_secret"}
    # The Python mirror agrees on every seeded row.
    assert visible == {
        label
        for label, (klass, status) in UNPROTECTED_ROWS.items()
        if display_readable(klass, status, session_protected=False)
    }


def test_protected_session_requires_released_status_and_known_class_in_sql(
    db_session: Session,
) -> None:
    chat_id = _seed(db_session, True, PROTECTED_ROWS)

    assert _read(db_session, chat_id, release_visible_only=False) == set(PROTECTED_ROWS)

    visible = _read(db_session, chat_id, release_visible_only=True)
    assert visible == {"released_secret", "released_public"}
    assert visible == {
        label
        for label, (klass, status) in PROTECTED_ROWS.items()
        if display_readable(klass, status, session_protected=True)
    }
