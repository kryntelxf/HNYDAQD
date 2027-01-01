"""Pure tests: query embedding policy for cloud, local, and misconfigured models."""

import ast
from pathlib import Path

import pytest

from hnydaqd.policy.query_egress import assert_query_transmission_allowed
from hnydaqd.providers.router import ProviderRoutingError

BACKEND = Path(__file__).resolve().parents[2]
SEARCH_NLP = BACKEND / "onyx" / "natural_language_processing" / "search_nlp_models.py"
LOCAL = "10.0.0.5:9000"
ENV_KEYS = (
    "HNYDAQD_PRIVATE_EMBEDDING_PROVIDERS",
    "HNYDAQD_ENTERPRISE_SAFE_EMBEDDING_PROVIDERS",
    "HNYDAQD_EMBEDDING_MODEL_SERVER_PRIVATE",
    "HNYDAQD_EMBEDDING_MODEL_SERVER_ENDPOINT",
)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ENV_KEYS:
        monkeypatch.delenv(key, raising=False)


def _declare_local(monkeypatch: pytest.MonkeyPatch, endpoint: str) -> None:
    monkeypatch.setenv("HNYDAQD_EMBEDDING_MODEL_SERVER_PRIVATE", "true")
    monkeypatch.setenv("HNYDAQD_EMBEDDING_MODEL_SERVER_ENDPOINT", endpoint)


# Cloud providers
def test_cloud_provider_refuses_query_text() -> None:
    with pytest.raises(ProviderRoutingError):
        assert_query_transmission_allowed("openai", local_endpoint=None)


def test_enterprise_safe_cloud_provider_still_refuses_query_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HNYDAQD_ENTERPRISE_SAFE_EMBEDDING_PROVIDERS", "openai")
    with pytest.raises(ProviderRoutingError):
        assert_query_transmission_allowed("openai", local_endpoint=None)


def test_private_label_on_cloud_provider_refuses_query_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A label alone never grants PRIVATE. Cloud query text stays refused.
    monkeypatch.setenv("HNYDAQD_PRIVATE_EMBEDDING_PROVIDERS", "bifrost")
    with pytest.raises(ProviderRoutingError):
        assert_query_transmission_allowed("bifrost", local_endpoint=None)


# Local model server
def test_undeclared_local_model_refuses_query_text() -> None:
    with pytest.raises(ProviderRoutingError):
        assert_query_transmission_allowed(None, local_endpoint=LOCAL)


def test_declared_local_model_accepts_query_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _declare_local(monkeypatch, LOCAL)
    assert_query_transmission_allowed(None, local_endpoint=LOCAL)


def test_local_declaration_for_another_endpoint_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _declare_local(monkeypatch, "other-host:9000")
    with pytest.raises(ProviderRoutingError):
        assert_query_transmission_allowed(None, local_endpoint=LOCAL)


def test_local_flag_without_endpoint_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HNYDAQD_EMBEDDING_MODEL_SERVER_PRIVATE", "true")
    with pytest.raises(ProviderRoutingError):
        assert_query_transmission_allowed(None, local_endpoint=LOCAL)


def test_local_endpoint_without_flag_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HNYDAQD_EMBEDDING_MODEL_SERVER_ENDPOINT", LOCAL)
    with pytest.raises(ProviderRoutingError):
        assert_query_transmission_allowed(None, local_endpoint=LOCAL)


@pytest.mark.parametrize(
    "declared",
    [
        "indexing-model-server",
        "indexing-model-server:abc",
        "host:0",
        ":9000",
        "h:99999",
    ],
)
def test_malformed_local_endpoint_is_refused(
    monkeypatch: pytest.MonkeyPatch, declared: str
) -> None:
    _declare_local(monkeypatch, declared)
    with pytest.raises(ProviderRoutingError):
        assert_query_transmission_allowed(None, local_endpoint=declared)


def test_public_ip_literal_is_never_private(monkeypatch: pytest.MonkeyPatch) -> None:
    _declare_local(monkeypatch, "8.8.8.8:9000")
    with pytest.raises(ProviderRoutingError):
        assert_query_transmission_allowed(None, local_endpoint="8.8.8.8:9000")


def test_private_ip_literal_can_be_declared(monkeypatch: pytest.MonkeyPatch) -> None:
    _declare_local(monkeypatch, "10.0.0.5:9000")
    assert_query_transmission_allowed(None, local_endpoint="10.0.0.5:9000")


def test_no_endpoint_in_use_is_refused_even_when_declared(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _declare_local(monkeypatch, LOCAL)
    with pytest.raises(ProviderRoutingError):
        assert_query_transmission_allowed(None, local_endpoint=None)


# Source-level placement
def _tree() -> ast.Module:
    return ast.parse(SEARCH_NLP.read_text(encoding="utf-8"))


def _method(tree: ast.Module, cls_name: str, name: str) -> ast.FunctionDef:
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == cls_name:
            for item in node.body:
                if isinstance(item, ast.FunctionDef) and item.name == name:
                    return item
    raise AssertionError(f"{cls_name}.{name} not found")


def test_query_gate_runs_for_every_query_before_dispatch() -> None:
    encode = _method(_tree(), "EmbeddingModel", "encode")
    gate_lines = [
        n.lineno
        for n in ast.walk(encode)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id == "assert_query_transmission_allowed"
    ]
    dispatch_lines = [
        n.lineno
        for n in ast.walk(encode)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "_batch_encode_texts"
    ]
    assert gate_lines and dispatch_lines
    assert max(gate_lines) < min(dispatch_lines)


def test_query_gate_condition_has_no_provider_shortcut() -> None:
    encode = _method(_tree(), "EmbeddingModel", "encode")
    source = ast.get_source_segment(SEARCH_NLP.read_text(encoding="utf-8"), encode)
    assert source is not None
    assert "if text_type == EmbedTextType.QUERY:" in source
    assert "provider_type is not None:\n            assert_query" not in source


def test_direct_provider_calls_are_reachable_only_through_encode() -> None:
    tree = _tree()
    batch = _method(tree, "EmbeddingModel", "_batch_encode_texts")
    inside_batch = {
        n.lineno
        for n in ast.walk(batch)
        if isinstance(n, ast.Attribute) and n.attr == "_make_direct_api_call"
    }
    everywhere = {
        n.lineno
        for n in ast.walk(tree)
        if isinstance(n, ast.Attribute) and n.attr == "_make_direct_api_call"
    }
    assert everywhere == inside_batch


def test_static_path_only_accepts_constant_warm_up_text() -> None:
    tree = _tree()
    method = _method(tree, "EmbeddingModel", "encode_static_warmup")
    source = ast.get_source_segment(SEARCH_NLP.read_text(encoding="utf-8"), method)
    assert source is not None
    assert "text not in STATIC_WARM_UP_TEXTS" in source
    assert "self.provider_type is not None" in source
    membership = source.index("STATIC_WARM_UP_TEXTS")
    dispatch = source.index("_batch_encode_texts(")
    assert membership < dispatch


def test_static_path_is_called_only_from_startup_and_warm_up() -> None:
    allowed = {"warm_up_bi_encoder", "_warm_up", "wait_for_local_embedding_model"}
    offenders: list[str] = []
    for root in (BACKEND / "onyx", BACKEND / "ee"):
        for path in root.rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            if "encode_static_warmup" not in text:
                continue
            tree = ast.parse(text)
            for func in ast.walk(tree):
                if not isinstance(func, ast.FunctionDef | ast.AsyncFunctionDef):
                    continue
                for node in ast.walk(func):
                    if (
                        isinstance(node, ast.Attribute)
                        and node.attr == "encode_static_warmup"
                        and func.name not in allowed
                        and func.name != "encode_static_warmup"
                    ):
                        offenders.append(f"{path.name}:{func.name}")
    assert offenders == []


def test_static_warm_up_constants_match_the_startup_text() -> None:
    tree = _tree()
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Assign):
            names.update(t.id for t in node.targets if isinstance(t, ast.Name))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
    assert {"STARTUP_EMBED_TEXT", "STATIC_WARM_UP_TEXTS"} <= names
