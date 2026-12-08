#!/usr/bin/env python3
"""Offline OpenAI-compatible mock LLM that RECORDS everything it receives.

Purpose: prove what content actually reaches a model. Point an Onyx LLM provider
at this server, ask a question, then run check_leak.py on the log.

Behavior (deterministic, no real model):
- If the request offers tools and no tool result is present yet, it calls the
  search tool once (so Onyx performs a retrieval).
- Otherwise it returns a short fixed answer (or, with --echo, repeats the
  retrieved text so the output DLP can be tested).
- Every request body is appended to the JSONL log BEFORE responding.

Standard library only. Synthetic data only. Not for production.

    python mock_llm.py --port 8099 --log /tmp/mock_llm_requests.jsonl
"""

import argparse
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_LOCK = threading.Lock()


def pick_search_tool(tools):
    """Choose the internal search tool from an OpenAI-style tools list."""
    names = []
    for tool in tools or []:
        function = tool.get("function", tool)
        names.append((function.get("name", ""), function))
    for preferred in ("internal", "search"):
        for name, function in names:
            if preferred in name.lower() and "web" not in name.lower():
                return name, function
    return None, None


def build_arguments(function, query):
    """Fill the tool's JSON schema generically: strings get the query."""
    schema = (function or {}).get("parameters", {})
    properties = schema.get("properties", {})
    arguments = {}
    for key, spec in properties.items():
        kind = spec.get("type")
        if kind == "string":
            arguments[key] = query
        elif kind == "array":
            arguments[key] = [query]
    return arguments


def last_user_text(messages):
    for message in reversed(messages):
        if message.get("role") == "user":
            content = message.get("content")
            if isinstance(content, str):
                return content
            if isinstance(content, list):
                return " ".join(
                    part.get("text", "") for part in content if isinstance(part, dict)
                )
    return "synthetic query"


def has_tool_result(messages):
    return any(message.get("role") == "tool" for message in messages)


def last_tool_text(messages):
    for message in reversed(messages):
        if message.get("role") == "tool":
            content = message.get("content")
            if isinstance(content, str):
                return content
            if isinstance(content, list):
                return " ".join(
                    part.get("text", "") for part in content if isinstance(part, dict)
                )
    return ""


def decide(body, echo=False):
    """Return ('tool', name, arguments) or ('text', answer, None).

    With echo=True the final answer repeats the retrieved text, which lets an
    end-to-end run test the output DLP (an echoing model is the worst case).
    """
    messages = body.get("messages", [])
    tools = body.get("tools")
    name, function = pick_search_tool(tools)
    if name and not has_tool_result(messages):
        return "tool", name, build_arguments(function, last_user_text(messages))
    if echo and has_tool_result(messages):
        return "text", "Retrieved: " + last_tool_text(messages)[:600], None
    return "text", "This is a fixed mock answer.", None


def chunk(delta, finish=None, model="mock"):
    return {
        "id": "chatcmpl-mock",
        "object": "chat.completion.chunk",
        "created": int(time.time()),
        "model": model,
        "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
    }


class Handler(BaseHTTPRequestHandler):
    log_path = "mock_llm_requests.jsonl"
    echo = False

    def log_message(self, *args):  # keep the console quiet
        pass

    def _send_json(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.rstrip("/").endswith("/models"):
            self._send_json(200, {"object": "list", "data": [{"id": "mock", "object": "model"}]})
        else:
            self._send_json(200, {"status": "ok"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except ValueError:
            body = {}
        with LOG_LOCK:
            with open(self.log_path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps({"path": self.path, "time": time.time(), "body": body}) + "\n")

        if not self.path.rstrip("/").endswith("/chat/completions"):
            self._send_json(404, {"error": "unsupported path"})
            return

        verdict = decide(body, echo=self.echo)
        stream = bool(body.get("stream"))
        if verdict[0] == "tool":
            _, name, arguments = verdict
            call = {
                "index": 0,
                "id": "call_mock_1",
                "type": "function",
                "function": {"name": name, "arguments": json.dumps(arguments)},
            }
            if stream:
                self._send_sse([chunk({"role": "assistant", "tool_calls": [call]}), chunk({}, "tool_calls")])
            else:
                self._send_json(200, self._completion(
                    {"role": "assistant", "content": None, "tool_calls": [dict(call, index=None)]},
                    "tool_calls",
                ))
        else:
            answer = verdict[1]
            if stream:
                self._send_sse([chunk({"role": "assistant", "content": ""}), chunk({"content": answer}), chunk({}, "stop")])
            else:
                self._send_json(200, self._completion({"role": "assistant", "content": answer}, "stop"))

    @staticmethod
    def _completion(message, finish):
        return {
            "id": "chatcmpl-mock",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": "mock",
            "choices": [{"index": 0, "message": message, "finish_reason": finish}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        }

    def _send_sse(self, chunks):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        for item in chunks:
            self.wfile.write(f"data: {json.dumps(item)}\n\n".encode())
        self.wfile.write(b"data: [DONE]\n\n")
        self.wfile.flush()


def make_server(port, log_path, host="127.0.0.1", echo=False):
    handler = type("BoundHandler", (Handler,), {"log_path": log_path, "echo": echo})
    return ThreadingHTTPServer((host, port), handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8099)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--log", default="mock_llm_requests.jsonl")
    parser.add_argument(
        "--echo",
        action="store_true",
        help="final answer repeats the retrieved text (tests output DLP)",
    )
    args = parser.parse_args()
    server = make_server(args.port, args.log, args.host, echo=args.echo)
    print(f"mock LLM listening on {args.host}:{args.port}, logging to {args.log}")
    server.serve_forever()


if __name__ == "__main__":
    main()
