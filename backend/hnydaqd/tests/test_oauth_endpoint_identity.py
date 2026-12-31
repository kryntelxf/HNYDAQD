"""Pure tests for the OAuth endpoint identity used by destination grants."""

import pytest

from hnydaqd.config import ClassificationLevel
from hnydaqd.policy.connector_trust import DestinationPurpose
from hnydaqd.policy.tool_destination import (
    CREDENTIAL_LEVEL,
    OAUTH_CREDENTIAL_LEVEL,
    oauth_endpoint_identity,
)


@pytest.mark.parametrize(
    ("url", "identity"),
    [
        ("https://auth.example.test/token", "https://auth.example.test/token"),
        ("https://auth.example.test/token?x=1#frag", "https://auth.example.test/token"),
        ("https://Auth.Example.test:443/token", "https://auth.example.test/token"),
        ("http://auth.example.test:8080/t", "http://auth.example.test:8080/t"),
        ("https://auth.example.test", "https://auth.example.test/"),
        ("https://[::1]:8443/a", "https://[::1]:8443/a"),
    ],
)
def test_identity_drops_query_fragment_and_default_port(
    url: str, identity: str
) -> None:
    assert oauth_endpoint_identity(url) == identity


@pytest.mark.parametrize(
    "url",
    [
        "https://user:secret@auth.example.test/token",
        "https://user@auth.example.test/token",
        "ftp://auth.example.test/token",
        "https:///token",
        "https://auth.example.test:99999/token",
        "not a url",
        "",
    ],
)
def test_identity_refuses_unusable_urls(url: str) -> None:
    assert oauth_endpoint_identity(url) is None


def test_credential_and_oauth_levels_are_raw_secret() -> None:
    assert CREDENTIAL_LEVEL is ClassificationLevel.RAW_SECRET
    assert OAUTH_CREDENTIAL_LEVEL is ClassificationLevel.RAW_SECRET


def test_credential_purpose_is_distinct_from_tool_and_oauth() -> None:
    values = {purpose.value for purpose in DestinationPurpose}
    assert {"tool", "oauth", "credential"} <= values
    assert DestinationPurpose.CREDENTIAL.value == "credential"
