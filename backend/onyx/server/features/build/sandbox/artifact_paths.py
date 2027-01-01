"""Paths that a Craft session may serve as bytes (G4).

Only ``outputs/`` and ``attachments/`` under a session are servable. The agent
also reads ``user_library`` through a symlink in the session root, and that copy
is never served. The in-sandbox guard resolves symlinks before it checks the
root, so a link cannot reach past it.
"""

import base64
import binascii
import json
from dataclasses import dataclass

from onyx.server.features.build.configs import ATTACHMENTS_DIRECTORY, OUTPUTS_DIRECTORY

SERVABLE_ROOTS: frozenset[str] = frozenset({OUTPUTS_DIRECTORY, ATTACHMENTS_DIRECTORY})


class ArtifactPathError(ValueError):
    """The path may not be served. Download routes answer it as not found."""


def normalize_servable_path(path: str, *, allow_root: bool = False) -> str:
    """Return ``path`` if it names a servable file or directory, else raise.

    Rejects absolute paths, empty, ``.`` and ``..`` segments, and any root other
    than ``SERVABLE_ROOTS``. ``allow_root`` permits the bare root name, for a
    directory download of ``outputs`` or ``attachments``.
    """
    if not path or path.startswith("/") or "\x00" in path or "\\" in path:
        raise ArtifactPathError("Invalid path")
    segments = path.split("/")
    if any(segment in ("", ".", "..") for segment in segments):
        raise ArtifactPathError("Path traversal is not allowed")
    if segments[0] not in SERVABLE_ROOTS:
        raise ArtifactPathError("Path is outside the downloadable roots")
    if len(segments) == 1 and not allow_root:
        raise ArtifactPathError("Path must name a file under a root")
    return "/".join(segments)


# Root-owned interpreter. PATH puts a sandbox-writable venv first, so never use bare python3.
SANDBOX_PYTHON = "/usr/local/bin/python3"

# Runs inside the sandbox. It opens the target once, then judges the inode that
# was opened, so a symlink swap after the open cannot change what is read.
_GUARD_PROGRAM = r"""
import base64, os, stat, sys
def deny():
    sys.stdout.write("ERROR_NOT_FOUND\n")
    sys.exit(0)
def main():
    root, relative, mode = sys.argv[1], sys.argv[2], sys.argv[3]
    servable = tuple(
        os.path.join(os.path.realpath(root), name) + os.sep
        for name in ("outputs", "attachments")
    )
    if not os.path.isdir("/proc/self/fd"):
        deny()
    try:
        fd = os.open(os.path.join(root, relative), os.O_RDONLY)
    except OSError:
        deny()
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            deny()
        actual = os.readlink("/proc/self/fd/%d" % fd)
        if not actual.startswith(servable):
            deny()
        if mode == "check":
            sys.stdout.write("OK\n")
            return
        chunks = []
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            chunks.append(chunk)
        sys.stdout.write(base64.b64encode(b"".join(chunks)).decode() + "\n")
    finally:
        os.close(fd)
try:
    main()
except SystemExit:
    raise
except BaseException:
    deny()
"""


def artifact_guard_argv(session_root: str, relative: str, *, mode: str) -> list[str]:
    """Return the sandbox command that judges ``relative`` under ``session_root``.

    ``mode`` is ``bytes`` to read the file as base64, or ``check`` to confirm it
    is servable without reading it. Output starts with ``OK`` or
    ``ERROR_NOT_FOUND``. ``relative`` must already pass
    ``normalize_servable_path``. Symlinks resolve at open time, and the check
    applies to the opened inode, so it cannot be raced.
    """
    if mode not in ("bytes", "check"):
        raise ValueError("Unknown guard mode")
    return [SANDBOX_PYTHON, "-I", "-c", _GUARD_PROGRAM, session_root, relative, mode]


def guard_output_is_not_found(output: str) -> bool:
    """True when the guard denied the path, or the file is missing."""
    return output.lstrip().startswith("ERROR_NOT_FOUND")


def decode_guard_bytes(output: str, path: str) -> bytes:
    """Decode the guard's bytes output. Any other output is a denial.

    An empty or malformed result never becomes an empty file.
    """
    text = output.strip()
    if not text or guard_output_is_not_found(text):
        raise ValueError(f"File not found: {path}")
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as e:
        raise ValueError(f"Artifact guard returned malformed output: {path}") from e


# Runs inside the sandbox. It opens the directory once and lists through that
# descriptor. The rule matches the sidecar (sandbox_daemon/filesystem.py): a
# directory is listed when it resolves inside the session, or when it is the
# user library reached through the managed link and resolves under .versions.
# Output is JSON per entry, so names keep every byte-visible character.
_LISTING_PROGRAM = r"""
import json, os, stat, sys
def deny():
    sys.stdout.write("ERROR_NOT_FOUND\n")
    sys.exit(0)
def main():
    session_root, relative, managed_target = sys.argv[1], sys.argv[2], sys.argv[3]
    parts = [] if relative in ("", ".") else relative.split("/")
    if "\x00" in relative or any(p in ("", "..", ".") for p in parts):
        deny()
    if os.path.islink(session_root) or not os.path.isdir(session_root):
        deny()
    session_resolved = os.path.realpath(session_root)
    versions_root = os.path.realpath(os.path.join(os.path.dirname(managed_target), ".versions"))
    library_link = os.path.join(session_root, "user_library")
    try:
        fd = os.open(os.path.join(session_root, *parts), os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        deny()
    try:
        actual = os.readlink("/proc/self/fd/%d" % fd)
        inside = actual == session_resolved or actual.startswith(session_resolved + os.sep)
        via_library = (
            parts[:1] == ["user_library"]
            and os.path.islink(library_link)
            and os.readlink(library_link) == managed_target
            and actual.startswith(versions_root + os.sep)
        )
        if not (inside or via_library):
            deny()
        records = []
        for name in os.listdir(fd):
            try:
                name.encode("utf-8")
            except UnicodeEncodeError:
                continue
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            target = None
            if stat.S_ISLNK(st.st_mode):
                kind = "l"
                target = os.readlink(name, dir_fd=fd)
            elif stat.S_ISDIR(st.st_mode):
                kind = "d"
            elif stat.S_ISREG(st.st_mode):
                kind = "f"
            else:
                kind = "o"
            records.append({"name": name, "kind": kind, "size": st.st_size,
                            "mtime": int(st.st_mtime), "target": target})
        records.sort(key=lambda r: r["name"])
        sys.stdout.write("LISTING_OK\n")
        for record in records:
            sys.stdout.write(json.dumps(record) + "\n")
    finally:
        os.close(fd)
try:
    main()
except SystemExit:
    raise
except BaseException:
    deny()
"""


@dataclass(frozen=True)
class ListingRecord:
    name: str
    kind: str  # "d" directory, "f" regular file, "l" symlink, "o" other
    size: int
    mtime: int
    target: str | None


def listing_argv(session_root: str, relative: str, managed_target: str) -> list[str]:
    """Return the sandbox command that lists ``relative`` under ``session_root``.

    ``relative`` must already be cleaned. Denial prints ``ERROR_NOT_FOUND``.
    A successful run prints ``LISTING_OK`` and then one JSON object per line.
    """
    return [
        SANDBOX_PYTHON,
        "-I",
        "-c",
        _LISTING_PROGRAM,
        session_root,
        relative,
        managed_target,
    ]


_LISTING_KINDS = frozenset({"d", "f", "l", "o"})


def parse_listing_output(output: str, path: str) -> list[ListingRecord]:
    """Parse the listing output. Denial raises ValueError.

    Output without the ``LISTING_OK`` header is malformed. An empty result is an
    empty directory only when that header is present.
    """
    if output.strip() == "ERROR_NOT_FOUND":
        raise ValueError(f"Path not found or not a directory: {path}")
    lines = output.split("\n")
    if lines[0] != "LISTING_OK":
        raise RuntimeError("Listing guard returned malformed output")
    records: list[ListingRecord] = []
    for line in lines[1:]:
        if not line:
            continue
        try:
            data = json.loads(line)
        except ValueError as e:
            raise RuntimeError("Listing guard returned malformed output") from e
        name = data.get("name")
        kind = data.get("kind")
        size = data.get("size")
        mtime = data.get("mtime")
        target = data.get("target")
        if (
            not isinstance(name, str)
            or kind not in _LISTING_KINDS
            or not isinstance(size, int)
            or not isinstance(mtime, int)
            or (target is not None and not isinstance(target, str))
        ):
            raise RuntimeError("Listing guard returned malformed output")
        records.append(ListingRecord(name, kind, size, mtime, target))
    return records


# Derived preview caches written by the converter. They hold rendered bytes of
# source files, so they need PREVIEW authorization, not ordinary artifact access.
DERIVED_PREVIEW_PREFIXES: tuple[str, ...] = (
    "outputs/.pptx-preview/",
    "outputs/.document-thumbnails/",
)


def is_derived_preview_path(relative: str) -> bool:
    """True when ``relative`` names a derived preview cache entry."""
    return relative.startswith(DERIVED_PREVIEW_PREFIXES)


class PreviewAccessDenied(ValueError):
    """Preview or thumbnail bytes need a grant. No grant store exists yet.

    Subclasses ValueError with an "access denied" message, so the existing
    route mappings return 403 without naming the reason.
    """

    def __init__(self) -> None:
        super().__init__("Access denied: preview is unavailable")
