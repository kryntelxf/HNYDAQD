#!/usr/bin/env python3
"""Live smoke test for a running HNYDAQD stack. Standard library only.

Checks against the real API server, real login, and real indexing:
1. The owner (first registered user, made Onyx admin, listed in HNYDAQD_OWNER_EMAILS)
   and an investor (a normal user) log in with real cookies.
2. The owner ingests two documents through the ingestion API: one mapped to INTERNAL,
   one mapped to RAW_SECRET. Each carries a tag.
3. Indexing writes the tags. The script waits until the owner sees them.
4. The owner sees both tags. The investor sees the INTERNAL tag (proving the investor
   view is not empty) and must not see the RAW_SECRET tag. Control keys (hnydaqd.*)
   must never be returned to anyone.

Exit code 0 = all checks passed. Any failure prints FAIL and exits 1.
Writes live_smoke_results.json next to the working directory for the workflow artifact.
"""

from __future__ import annotations

import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ.get("HNYDAQD_LIVE_BASE", "http://localhost").rstrip("/")
OWNER = (os.environ["HNYDAQD_OWNER_EMAIL"], os.environ["HNYDAQD_OWNER_PASSWORD"])
INVESTOR = (os.environ["HNYDAQD_INVESTOR_EMAIL"], os.environ["HNYDAQD_INVESTOR_PASSWORD"])
INGEST_CC_PAIR_INTERNAL = int(os.environ.get("HNYDAQD_INGEST_CC_INTERNAL", "1"))
INGEST_CC_PAIR_RAW = int(os.environ.get("HNYDAQD_INGEST_CC_RAW", "2"))
RESULTS_PATH = os.environ.get("HNYDAQD_LIVE_RESULTS", "live_smoke_results.json")

results: list[dict] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append({"check": name, "ok": bool(ok), "detail": "" if ok else detail})
    print(f"{'PASS' if ok else 'FAIL'}: {name}" + (f" -- {detail}" if detail and not ok else ""))


def session() -> urllib.request.OpenerDirector:
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def call(opener, method: str, path: str, body=None, form=None, timeout: int = 60):
    data, headers = None, {}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    request = urllib.request.Request(BASE + path, data=data, method=method, headers=headers)
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def wait_for_health(timeout_s: int = 1200) -> bool:
    deadline = time.time() + timeout_s
    opener = session()
    while time.time() < deadline:
        try:
            status, _ = call(opener, "GET", "/api/health", timeout=10)
            if status == 200:
                return True
        except Exception:  # noqa: BLE001 - the stack is still starting
            pass
        time.sleep(10)
    return False


def register(email: str, password: str) -> None:
    # 201 = created, 400 = already registered. Both are fine for a rerun.
    status, body = call(session(), "POST", "/api/auth/register",
                        body={"email": email, "password": password})
    if status not in (200, 201, 400):
        raise RuntimeError(f"register {email} failed: {status} {body[:200]!r}")


def login(credentials: tuple[str, str]):
    opener = session()
    status, body = call(opener, "POST", "/api/auth/login",
                        form={"username": credentials[0], "password": credentials[1]})
    if status not in (200, 204):
        raise RuntimeError(f"login {credentials[0]} failed: {status} {body[:200]!r}")
    return opener


def ingest(opener, doc_id: str, title: str, text: str, cc_pair: int, metadata: dict) -> None:
    payload = {
        "document": {
            "id": doc_id,
            "sections": [{"text": text, "link": None}],
            "source": "ingestion_api",
            "semantic_identifier": title,
            "metadata": metadata,
        },
        "cc_pair_id": cc_pair,
    }
    status, body = call(opener, "POST", "/api/onyx-api/ingestion", body=payload, timeout=300)
    if status != 200:
        raise RuntimeError(f"ingest {doc_id} failed: {status} {body[:400]!r}")


def valid_tags(opener) -> set[tuple[str, str]]:
    status, body = call(opener, "GET", "/api/query/valid-tags")
    if status != 200:
        raise RuntimeError(f"valid-tags failed: {status} {body[:300]!r}")
    data = json.loads(body)
    return {(t.get("tag_key"), t.get("tag_value")) for t in data.get("tags", [])}


def wait_until(predicate, timeout_s: int = 900, step_s: int = 15) -> bool:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            if predicate():
                return True
        except Exception:  # noqa: BLE001 - keep polling while indexing settles
            pass
        time.sleep(step_s)
    return False


def main() -> int:
    if not wait_for_health():
        check("stack reachable", False, "health endpoint did not return 200")
        return finish()
    check("stack reachable", True)

    try:
        register(*OWNER)
        register(*INVESTOR)
        owner = login(OWNER)
        investor = login(INVESTOR)
        check("owner and investor log in", True)

        ingest(owner, "live-internal", "live internal doc", "synthetic internal text",
               INGEST_CC_PAIR_INTERNAL, {"project": "alpha"})
        ingest(owner, "live-raw", "live raw doc", "synthetic raw text",
               INGEST_CC_PAIR_RAW, {"project": "secret-codename"})
        check("both documents ingested", True)

        indexed = wait_until(lambda: ("project", "secret-codename") in valid_tags(owner))
        check("indexing wrote the tags", indexed, "owner never saw the RAW tag within the timeout")
        if not indexed:
            return finish()

        owner_tags = valid_tags(owner)
        investor_tags = valid_tags(investor)
        check("owner sees the INTERNAL tag", ("project", "alpha") in owner_tags)
        check("owner sees the RAW_SECRET tag", ("project", "secret-codename") in owner_tags)
        # Guard against a vacuous pass: the investor view must not be empty.
        check("investor view is not empty (sees the INTERNAL tag)",
              ("project", "alpha") in investor_tags,
              f"investor tags: {sorted(investor_tags)}")
        check("investor does NOT see the RAW_SECRET tag",
              ("project", "secret-codename") not in investor_tags,
              f"investor tags: {sorted(investor_tags)}")
        check("no hnydaqd.* control keys returned to owner",
              not any(str(k).lower().startswith("hnydaqd.") for k, _ in owner_tags))
        check("no hnydaqd.* control keys returned to investor",
              not any(str(k).lower().startswith("hnydaqd.") for k, _ in investor_tags))
    except Exception as error:  # noqa: BLE001 - report the failing step, do not hide it
        check("live flow completed", False, f"{type(error).__name__}: {error}")
    return finish()


def finish() -> int:
    failed = [r for r in results if not r["ok"]]
    passed = len(results) - len(failed)
    summary = {"pass": passed, "fail": len(failed), "checks": results}
    with open(RESULTS_PATH, "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2)
    print(f"SUMMARY PASS={passed} FAIL={len(failed)}")
    return 1 if failed or not results else 0


if __name__ == "__main__":
    sys.exit(main())
