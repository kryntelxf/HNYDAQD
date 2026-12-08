"""Tests for the e2e helper tools (mock LLM and leak checker). Synthetic only."""

import importlib.util
import json
import os
import tempfile
import threading
import urllib.request

import pytest

SCRIPTS = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..", "scripts", "hnydaqd_e2e")
)


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, os.path.join(SCRIPTS, f"{name}.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


mock_llm = _load("mock_llm")
check_leak = _load("check_leak")

SEARCH_TOOL = {
    "type": "function",
    "function": {
        "name": "internal_search",
        "parameters": {
            "type": "object",
            "properties": {"queries": {"type": "array", "items": {"type": "string"}}},
        },
    },
}
WEB_TOOL = {"type": "function", "function": {"name": "web_search", "parameters": {}}}


def _post(port: int, body: dict) -> bytes:
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/v1/chat/completions",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.read()


@pytest.fixture()
def server():
    directory = tempfile.mkdtemp()
    log = os.path.join(directory, "requests.jsonl")
    httpd = mock_llm.make_server(0, log)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd.server_address[1], log
    httpd.shutdown()
    httpd.server_close()


def test_mock_calls_the_internal_search_tool_first(server) -> None:
    port, _ = server
    body = {"messages": [{"role": "user", "content": "find the doc"}], "tools": [WEB_TOOL, SEARCH_TOOL]}
    reply = json.loads(_post(port, body))
    call = reply["choices"][0]["message"]["tool_calls"][0]["function"]
    assert call["name"] == "internal_search"
    assert json.loads(call["arguments"]) == {"queries": ["find the doc"]}


def test_mock_answers_after_a_tool_result(server) -> None:
    port, _ = server
    body = {
        "messages": [
            {"role": "user", "content": "q"},
            {"role": "tool", "content": "retrieved text"},
        ],
        "tools": [SEARCH_TOOL],
    }
    reply = json.loads(_post(port, body))
    assert reply["choices"][0]["message"]["content"]


def test_mock_streaming_ends_with_done(server) -> None:
    port, _ = server
    raw = _post(port, {"messages": [{"role": "user", "content": "hi"}], "stream": True}).decode()
    assert raw.strip().endswith("data: [DONE]")


def test_mock_records_what_the_model_received(server) -> None:
    port, log = server
    marker = "SYNTHETIC-MARKER-12345"
    _post(port, {"messages": [{"role": "tool", "content": f"result {marker}"}]})
    ok, _ = check_leak.check(check_leak.load_requests(log), [], [marker])
    assert ok is True


def test_checker_detects_a_forbidden_marker() -> None:
    requests = [{"body": {"messages": [{"role": "tool", "content": "has SECRET-A inside"}]}}]
    ok, problems = check_leak.check(requests, ["SECRET-A"], [])
    assert ok is False and "FORBIDDEN" in problems[0]


def test_checker_detects_a_missing_required_marker() -> None:
    ok, problems = check_leak.check([{"body": {"messages": []}}], [], ["SHOULD-BE-HERE"])
    assert ok is False and "REQUIRED" in problems[0]


def test_checker_passes_when_expectations_hold() -> None:
    requests = [{"body": {"messages": [{"content": "only INTERNAL-OK"}]}}]
    ok, problems = check_leak.check(requests, ["RAW-SECRET"], ["INTERNAL-OK"])
    assert ok is True and problems == []


def test_checker_cli_exit_codes() -> None:
    directory = tempfile.mkdtemp()
    log = os.path.join(directory, "log.jsonl")
    with open(log, "w") as handle:
        handle.write(json.dumps({"body": {"m": "alpha"}}) + "\n")
    assert check_leak.main([log, "--require", "alpha"]) == 0
    assert check_leak.main([log, "--forbid", "alpha"]) == 1
    assert check_leak.main([log]) == 2
    assert check_leak.main([os.path.join(directory, "none"), "--require", "x"]) == 2


def test_echo_mode_repeats_the_retrieved_text() -> None:
    body = {
        "messages": [
            {"role": "user", "content": "q"},
            {"role": "tool", "content": "retrieved ALPHA text"},
        ],
        "tools": [SEARCH_TOOL],
    }
    kind, answer, _ = mock_llm.decide(body, echo=True)
    assert kind == "text" and "retrieved ALPHA text" in answer
    kind, answer, _ = mock_llm.decide(body, echo=False)
    assert "ALPHA" not in answer


def test_echo_mode_still_calls_the_tool_first() -> None:
    body = {"messages": [{"role": "user", "content": "q"}], "tools": [SEARCH_TOOL]}
    assert mock_llm.decide(body, echo=True)[0] == "tool"
