"""Cache policy for `GET /chat/file/{file_id}` (G6).

Chat file access can be revoked, so the browser must ask the server before it
reuses a copy. The route authorizes before it compares ETags, so a revoked file
returns 404 even when the browser sends a matching If-None-Match.
"""

from io import BytesIO
from types import SimpleNamespace
from typing import cast
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi import Request, Response

from onyx.db.models import User
from onyx.error_handling.error_codes import OnyxErrorCode
from onyx.error_handling.exceptions import OnyxError
from onyx.file_store.serving import RESPONSE_POLICY_VERSION
from onyx.server.query_and_chat.chat_backend import fetch_chat_file

FILE_ID = "chat-file-cache-1"
ETAG = f'"{FILE_ID}-{RESPONSE_POLICY_VERSION}"'
REQUIRED_CACHE_CONTROL = "private, no-cache"


@pytest.fixture
def access(monkeypatch: pytest.MonkeyPatch) -> dict[str, bool]:
    """Patch the access check; the test flips `allowed` to revoke access."""
    state = {"allowed": True}
    monkeypatch.setattr(
        "onyx.server.query_and_chat.chat_backend.get_file_id_by_user_file_id",
        lambda *_: None,
    )
    monkeypatch.setattr(
        "onyx.server.query_and_chat.chat_backend.user_can_access_chat_file",
        lambda *_: state["allowed"],
    )
    file_store = MagicMock()
    file_store.read_file_record.return_value = SimpleNamespace(
        file_type="image/png", display_name="picture"
    )
    file_store.read_file.side_effect = lambda *_, **__: BytesIO(b"payload")
    monkeypatch.setattr(
        "onyx.server.query_and_chat.chat_backend.get_default_file_store",
        lambda: file_store,
    )
    return state


def _call(if_none_match: str | None = None) -> Response:
    headers = {"if-none-match": if_none_match} if if_none_match else {}
    return fetch_chat_file(
        file_id=FILE_ID,
        request=cast(Request, SimpleNamespace(headers=headers)),
        parsed=False,
        user=cast(User, SimpleNamespace(id=uuid4())),
        db_session=MagicMock(),
    )


@pytest.mark.usefixtures("access")
def test_served_bytes_require_revalidation() -> None:
    response = _call()

    assert response.status_code == 200
    assert response.headers["cache-control"] == REQUIRED_CACHE_CONTROL
    assert "immutable" not in response.headers["cache-control"]
    assert "max-age" not in response.headers["cache-control"]


@pytest.mark.usefixtures("access")
def test_not_modified_response_also_requires_revalidation() -> None:
    response = _call(if_none_match=ETAG)

    assert response.status_code == 304
    assert response.headers["cache-control"] == REQUIRED_CACHE_CONTROL
    assert response.headers["etag"] == ETAG


def test_revoked_file_is_not_served_even_with_a_matching_etag(
    access: dict[str, bool],
) -> None:
    # Authorized first, so the client caches the file.
    assert _call().status_code == 200

    # Access is revoked. The browser's matching ETag must not yield a 304.
    access["allowed"] = False

    with pytest.raises(OnyxError) as raised:
        _call(if_none_match=ETAG)

    assert raised.value.error_code == OnyxErrorCode.NOT_FOUND
