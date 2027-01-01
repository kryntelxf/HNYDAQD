"""Generated chat files need both provenance keys before any query runs (G1).

A file missing either key has no trustworthy provenance. It must be denied
without reaching the database. A complete key pair reaches the release-filtered
query.
"""

from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from onyx.access.access import _user_can_access_chat_image_gen_file
from onyx.configs.constants import (
    CHAT_SESSION_ID_FILE_METADATA_KEY,
    RESPONSE_MESSAGE_ID_FILE_METADATA_KEY,
)


def _user() -> MagicMock:
    user = MagicMock()
    user.id = uuid4()
    return user


@pytest.mark.parametrize(
    "metadata",
    [
        None,
        "not-a-dict",
        {},
        {CHAT_SESSION_ID_FILE_METADATA_KEY: str(uuid4())},
        {RESPONSE_MESSAGE_ID_FILE_METADATA_KEY: 7},
        {
            CHAT_SESSION_ID_FILE_METADATA_KEY: None,
            RESPONSE_MESSAGE_ID_FILE_METADATA_KEY: 7,
        },
        {
            CHAT_SESSION_ID_FILE_METADATA_KEY: str(uuid4()),
            RESPONSE_MESSAGE_ID_FILE_METADATA_KEY: None,
        },
    ],
)
def test_incomplete_provenance_is_denied_without_a_query(metadata: object) -> None:
    db_session = MagicMock()
    assert _user_can_access_chat_image_gen_file(metadata, _user(), db_session) is False
    db_session.execute.assert_not_called()


@pytest.mark.parametrize(
    "metadata",
    [
        {
            CHAT_SESSION_ID_FILE_METADATA_KEY: "not-a-uuid",
            RESPONSE_MESSAGE_ID_FILE_METADATA_KEY: 7,
        },
        {
            CHAT_SESSION_ID_FILE_METADATA_KEY: str(uuid4()),
            RESPONSE_MESSAGE_ID_FILE_METADATA_KEY: "7",
        },
        {
            CHAT_SESSION_ID_FILE_METADATA_KEY: str(uuid4()),
            RESPONSE_MESSAGE_ID_FILE_METADATA_KEY: True,
        },
    ],
)
def test_malformed_provenance_is_denied_without_a_query(metadata: dict) -> None:
    db_session = MagicMock()
    assert _user_can_access_chat_image_gen_file(metadata, _user(), db_session) is False
    db_session.execute.assert_not_called()


def test_complete_provenance_reaches_the_release_filtered_query() -> None:
    db_session = MagicMock()
    db_session.execute.return_value.first.return_value = None
    metadata = {
        CHAT_SESSION_ID_FILE_METADATA_KEY: str(uuid4()),
        RESPONSE_MESSAGE_ID_FILE_METADATA_KEY: 7,
    }
    assert _user_can_access_chat_image_gen_file(metadata, _user(), db_session) is False
    db_session.execute.assert_called_once()
