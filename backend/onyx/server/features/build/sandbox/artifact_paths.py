"""Paths that a Craft session may serve as bytes (G4).

Only ``outputs/`` and ``attachments/`` under a session are servable. The agent
also reads ``user_library`` through a symlink in the session root, and that copy
is never served. The in-sandbox guard resolves symlinks before it checks the
root, so a link cannot reach past it.
"""

import base64
import binascii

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
    return ["python3", "-c", _GUARD_PROGRAM, session_root, relative, mode]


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
