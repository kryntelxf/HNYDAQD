"""Provider-boundary proof: a real HTTP listener receives nothing for denied payloads.

The embedding model is the real EmbeddingModel with its real transport (the OpenAI
SDK for cloud, the model-server HTTP client for local). Only the remote end is a
local listener that records every request body. Every denial has a positive control
on the same listener, so a broken listener cannot pass as proof.
"""

import json
import threading
from collections.abc import Generator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from hnydaqd.providers.router import ProviderRoutingError

from onyx.natural_language_processing.search_nlp_models import (
    STARTUP_EMBED_TEXT,
    EmbeddingModel,
)
from shared_configs.enums import EmbeddingProvider, EmbedTextType

QUERY_MARKER = "query-marker-7731-do-not-send"
ENV_KEYS = (
    "HNYDAQD_PRIVATE_EMBEDDING_PROVIDERS",
    "HNYDAQD_EMBEDDING_MODEL_SERVER_PRIVATE",
    "HNYDAQD_EMBEDDING_MODEL_SERVER_ENDPOINT",
)
_RESPONSE = {
    "object": "list",
    "model": "m",
    "data": [{"object": "embedding", "index": 0, "embedding": [0.1, 0.2]}],
    "embeddings": [[0.1, 0.2]],
    "usage": {"prompt_tokens": 1, "total_tokens": 1},
}


@dataclass
class _Listener:
    port: int
    received: list[bytes] = field(default_factory=list)

    def carries(self, marker: str) -> bool:
        return any(marker.encode() in body for body in self.received)


@pytest.fixture
def listener(monkeypatch: pytest.MonkeyPatch) -> Generator[_Listener, None, None]:
    for key in ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    received: list[bytes] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            received.append(self.rfile.read(length))
            body = json.dumps(_RESPONSE).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield _Listener(port=server.server_address[1], received=received)
    finally:
        server.shutdown()
        server.server_close()


def _local(port: int) -> EmbeddingModel:
    return EmbeddingModel(
        server_host="127.0.0.1",
        server_port=port,
        model_name="local-model",
        normalize=False,
        query_prefix=None,
        passage_prefix=None,
        api_key=None,
        api_url=None,
        provider_type=None,
    )


def _cloud(port: int) -> EmbeddingModel:
    return EmbeddingModel(
        server_host="127.0.0.1",
        server_port=port,
        model_name="text-embedding-3-small",
        normalize=False,
        query_prefix=None,
        passage_prefix=None,
        api_key="test-key",
        api_url=f"http://127.0.0.1:{port}/v1",
        provider_type=EmbeddingProvider.OPENAI,
    )


def _declare_local(monkeypatch: pytest.MonkeyPatch, port: int) -> None:
    monkeypatch.setenv("HNYDAQD_EMBEDDING_MODEL_SERVER_PRIVATE", "true")
    monkeypatch.setenv("HNYDAQD_EMBEDDING_MODEL_SERVER_ENDPOINT", f"127.0.0.1:{port}")


def _encode_query_allowed(model: EmbeddingModel) -> None:
    # The positive control may fail to parse the fake response. Only a routing
    # refusal would mean the gate fired, and that is not allowed here.
    try:
        model.encode([QUERY_MARKER], text_type=EmbedTextType.QUERY)
    except ProviderRoutingError:
        raise
    except Exception:
        pass


# Query embedding: denied payloads never reach the listener.
def test_query_to_undeclared_local_model_is_not_transmitted(
    listener: _Listener,
) -> None:
    with pytest.raises(ProviderRoutingError):
        _local(listener.port).encode([QUERY_MARKER], text_type=EmbedTextType.QUERY)
    assert listener.received == []


def test_query_to_cloud_provider_is_not_transmitted(listener: _Listener) -> None:
    with pytest.raises(ProviderRoutingError):
        _cloud(listener.port).encode([QUERY_MARKER], text_type=EmbedTextType.QUERY)
    assert listener.received == []


def test_query_with_flag_but_no_endpoint_is_not_transmitted(
    listener: _Listener, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HNYDAQD_EMBEDDING_MODEL_SERVER_PRIVATE", "true")
    with pytest.raises(ProviderRoutingError):
        _local(listener.port).encode([QUERY_MARKER], text_type=EmbedTextType.QUERY)
    assert listener.received == []


def test_query_with_mismatched_endpoint_is_not_transmitted(
    listener: _Listener, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HNYDAQD_EMBEDDING_MODEL_SERVER_PRIVATE", "true")
    monkeypatch.setenv("HNYDAQD_EMBEDDING_MODEL_SERVER_ENDPOINT", "10.0.0.9:1")
    with pytest.raises(ProviderRoutingError):
        _local(listener.port).encode([QUERY_MARKER], text_type=EmbedTextType.QUERY)
    assert listener.received == []


# Positive controls: the same listener does receive a permitted query.
def test_control_declared_local_model_receives_the_query(
    listener: _Listener, monkeypatch: pytest.MonkeyPatch
) -> None:
    _declare_local(monkeypatch, listener.port)
    _encode_query_allowed(_local(listener.port))
    assert listener.received
    assert listener.carries(QUERY_MARKER)


def test_private_label_on_cloud_sends_nothing(
    listener: _Listener, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Negative control: a label cannot make a cloud provider PRIVATE.
    monkeypatch.setenv("HNYDAQD_PRIVATE_EMBEDDING_PROVIDERS", "openai")
    with pytest.raises(ProviderRoutingError):
        _cloud(listener.port).encode([QUERY_MARKER], text_type=EmbedTextType.QUERY)
    assert listener.received == []


# Static warm-up: constant text only, local only.
def test_static_path_refuses_user_text_before_transmission(listener: _Listener) -> None:
    with pytest.raises(ValueError):
        _local(listener.port).encode_static_warmup(
            [QUERY_MARKER], text_type=EmbedTextType.QUERY
        )
    assert listener.received == []


def test_static_path_refuses_cloud_before_transmission(listener: _Listener) -> None:
    with pytest.raises(ValueError):
        _cloud(listener.port).encode_static_warmup(
            [STARTUP_EMBED_TEXT], text_type=EmbedTextType.QUERY
        )
    assert listener.received == []


def test_static_startup_text_reaches_undeclared_local_model(
    listener: _Listener,
) -> None:
    # Startup must work without a declaration: the payload is constant public text.
    try:
        _local(listener.port).encode_static_warmup(
            [STARTUP_EMBED_TEXT], text_type=EmbedTextType.QUERY
        )
    except ValueError:
        raise
    except Exception:
        pass
    assert listener.received
    assert listener.carries(STARTUP_EMBED_TEXT)
    assert not listener.carries(QUERY_MARKER)
