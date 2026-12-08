#!/usr/bin/env python3
"""Check what a model actually received, using the mock LLM request log.

    python check_leak.py LOG --forbid MARKER [--forbid MARKER ...] \
                             --require MARKER [--require MARKER ...]

Exit codes: 0 = expectations met, 1 = a forbidden marker reached the model or a
required marker is missing, 2 = unreadable log or bad usage.
Markers are synthetic strings you placed in test documents. Only the log is read;
no marker value is printed unless it is part of your own command line.
"""

import argparse
import json
import sys


def load_requests(path):
    requests = []
    with open(path, "r", encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                requests.append(json.loads(line))
            except ValueError as exc:
                raise ValueError(f"line {number}: not valid JSON") from exc
    return requests


def check(requests, forbid, require):
    """Return (ok, problems). Searches the serialized body of every request."""
    haystack = "\n".join(json.dumps(r.get("body", {}), ensure_ascii=False) for r in requests)
    problems = []
    for marker in forbid:
        if marker in haystack:
            problems.append(f"FORBIDDEN marker reached the model: {marker!r}")
    for marker in require:
        if marker not in haystack:
            problems.append(f"REQUIRED marker never reached the model: {marker!r}")
    return (not problems), problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log")
    parser.add_argument("--forbid", action="append", default=[])
    parser.add_argument("--require", action="append", default=[])
    args = parser.parse_args(argv)
    if not args.forbid and not args.require:
        print("nothing to check: give --forbid and/or --require", file=sys.stderr)
        return 2
    try:
        requests = load_requests(args.log)
    except (OSError, ValueError) as exc:
        print(f"cannot read log: {exc}", file=sys.stderr)
        return 2
    ok, problems = check(requests, args.forbid, args.require)
    print(f"requests inspected: {len(requests)}")
    for problem in problems:
        print(problem)
    print("RESULT: OK" if ok else "RESULT: FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
