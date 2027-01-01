"""Paths that a Craft session may serve as bytes (G4).

Only ``outputs/`` and ``attachments/`` under a session are servable. The agent
also reads ``user_library`` through a symlink in the session root, and that copy
is never served. The in-sandbox guard resolves symlinks before it checks the
root, so a link cannot reach past it.
"""

import shlex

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


def artifact_guard_script(session_root: str, relative: str, *, emit_bytes: bool) -> str:
    """Return a POSIX ``sh`` script that checks ``relative`` in the sandbox.

    The script resolves every symlink in the target, then requires the result to
    lie under a servable root. With ``emit_bytes`` it prints the file as base64;
    otherwise it prints ``OK``. A missing, non-file, or out-of-root target prints
    ``ERROR_NOT_FOUND``. ``relative`` must already pass
    ``normalize_servable_path``.
    """
    roots_pattern = "|".join(f'"$sroot"/{root}/?*' for root in sorted(SERVABLE_ROOTS))
    action = 'base64 -- "$real"' if emit_bytes else "echo OK"
    target = f"{session_root}/{relative}"
    return "\n".join(
        [
            f"sroot=$(readlink -f -- {shlex.quote(session_root)}) || sroot=",
            f"real=$(readlink -f -- {shlex.quote(target)}) || real=",
            'if [ -z "$sroot" ] || [ -z "$real" ]; then echo ERROR_NOT_FOUND; exit 0; fi',
            'case "$real" in',
            f"  {roots_pattern})",
            '    if [ -f "$real" ]; then',
            f"      {action}",
            "    else echo ERROR_NOT_FOUND; fi ;;",
            "  *) echo ERROR_NOT_FOUND ;;",
            "esac",
        ]
    )
