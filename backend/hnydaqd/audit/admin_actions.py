"""Audit trail for privileged (mutating) administrative requests.

Pure ASGI middleware. It records one CONFIG_CHANGED event per successful or
failed POST/PUT/PATCH/DELETE under an admin route (/admin/* or /manage/*),
with the method, path, status code and a PSEUDONYM of the caller.

Deliberately not recorded: request and response bodies, headers, and tokens.
Honest limit: the actor is a hash of the credential, so it links actions from
one session but does not name the user. Naming the user needs a hook in the
permission dependency, which is a follow-up.
"""

from __future__ import annotations

import hashlib
from typing import Any

from hnydaqd.audit.events import AuditEventType
from hnydaqd.audit.sink import default_audit_sink

MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
ADMIN_SEGMENTS = frozenset({"admin", "manage"})


def is_privileged_path(path: str) -> bool:
    """True for /admin/... and /manage/... with an optional /api prefix."""
    segments = [s for s in path.split("/") if s]
    if segments and segments[0] == "api":
        segments = segments[1:]
    return bool(segments) and segments[0] in ADMIN_SEGMENTS


def pseudonymize(credential: str | None) -> str:
    if not credential:
        return "anonymous"
    return hashlib.sha256(credential.encode("utf-8")).hexdigest()[:16]


def _credential(scope: dict[str, Any]) -> str | None:
    for name, value in scope.get("headers", []):
        if name == b"authorization":
            return value.decode("latin-1")
        if name == b"cookie":
            return value.decode("latin-1")
    return None


class AdminActionAuditMiddleware:
    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if (
            scope.get("type") != "http"
            or scope.get("method") not in MUTATING_METHODS
            or not is_privileged_path(scope.get("path", ""))
        ):
            await self.app(scope, receive, send)
            return

        status: dict[str, int] = {"code": 500}

        async def capture_send(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                status["code"] = int(message.get("status", 500))
            await send(message)

        try:
            await self.app(scope, receive, capture_send)
        finally:
            default_audit_sink.record(
                event_type=AuditEventType.CONFIG_CHANGED,
                actor_id=pseudonymize(_credential(scope)),
                details={
                    "method": scope.get("method"),
                    "path": scope.get("path"),
                    "status": status["code"],
                },
            )
