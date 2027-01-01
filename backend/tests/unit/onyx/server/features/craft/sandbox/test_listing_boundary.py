"""Directory listing stays inside the session, or inside the owner's user library.

The listing runs as a sandbox command. These tests run the same command with the
host interpreter, against a temporary session and library layout.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from onyx.server.features.build.sandbox.artifact_paths import (
    SANDBOX_PYTHON,
    listing_argv,
    parse_listing_output,
)


@pytest.fixture
def layout(tmp_path: Path) -> dict[str, Path]:
    workspace = tmp_path / "workspace"
    # Owner library: the managed link points at a version directory, as in production.
    versions = workspace / "managed" / ".versions" / "v1"
    versions.mkdir(parents=True)
    (versions / "lib.txt").write_text("OWNER LIBRARY")
    managed = workspace / "managed" / "user_library"
    managed.symlink_to(versions)

    # Another user's library, used to test cross-user targets.
    other_versions = workspace / "other" / ".versions" / "v1"
    other_versions.mkdir(parents=True)
    (other_versions / "other.txt").write_text("OTHER USER LIBRARY")
    other_managed = workspace / "other" / "user_library"
    other_managed.symlink_to(other_versions)

    # A library-looking directory outside .versions.
    loose = workspace / "loose" / "user_library"
    loose.mkdir(parents=True)
    (loose / "loose.txt").write_text("LOOSE")

    session = workspace / "sessions" / "s1"
    (session / "outputs").mkdir(parents=True)
    (session / "outputs" / "report.txt").write_text("REPORT")
    (session / "outputs" / "nested").mkdir()
    (session / "outputs" / "nested" / "deep.txt").write_text("DEEP")

    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("OUTSIDE SECRET")

    return {
        "session": session,
        "managed": managed,
        "other_managed": other_managed,
        "loose": loose,
        "outside": outside,
        "workspace": workspace,
    }


def _raw(session: Path, relative: str, managed: Path) -> str:
    argv = listing_argv(str(session), relative, str(managed))
    argv[0] = sys.executable  # host interpreter; production uses SANDBOX_PYTHON
    result = subprocess.run(argv, capture_output=True, text=True, check=True)
    return result.stdout


def _names(session: Path, relative: str, managed: Path) -> set[str]:
    return {
        r.name for r in parse_listing_output(_raw(session, relative, managed), relative)
    }


def _denied(session: Path, relative: str, managed: Path) -> bool:
    try:
        parse_listing_output(_raw(session, relative, managed), relative)
    except ValueError:
        return True
    return False


def test_session_root_lists_the_output_directory(layout: dict[str, Path]) -> None:
    assert "outputs" in _names(layout["session"], ".", layout["managed"])


def test_output_subdirectory_is_listed(layout: dict[str, Path]) -> None:
    assert _names(layout["session"], "outputs/nested", layout["managed"]) == {
        "deep.txt"
    }


def test_symlink_that_stays_inside_the_session_is_listed(
    layout: dict[str, Path],
) -> None:
    (layout["session"] / "outputs" / "alias").symlink_to(
        layout["session"] / "outputs" / "nested"
    )
    assert _names(layout["session"], "outputs/alias", layout["managed"]) == {"deep.txt"}


def test_symlink_to_an_outside_directory_is_denied(layout: dict[str, Path]) -> None:
    (layout["session"] / "outputs" / "escape").symlink_to(layout["outside"])
    assert _denied(layout["session"], "outputs/escape", layout["managed"])


def test_broken_symlink_is_denied(layout: dict[str, Path]) -> None:
    (layout["session"] / "outputs" / "broken").symlink_to(layout["session"] / "missing")
    assert _denied(layout["session"], "outputs/broken", layout["managed"])


def test_user_library_is_listed_for_its_owner(layout: dict[str, Path]) -> None:
    (layout["session"] / "user_library").symlink_to(layout["managed"])
    assert _names(layout["session"], "user_library", layout["managed"]) == {"lib.txt"}


def test_user_library_subdirectory_is_listed(layout: dict[str, Path]) -> None:
    (layout["managed"].resolve() / "sub").mkdir()
    (layout["session"] / "user_library").symlink_to(layout["managed"])
    assert _names(layout["session"], "user_library/sub", layout["managed"]) == set()


def test_user_library_link_to_another_user_is_denied(layout: dict[str, Path]) -> None:
    (layout["session"] / "user_library").symlink_to(layout["other_managed"])
    assert _denied(layout["session"], "user_library", layout["managed"])


def test_managed_target_outside_versions_is_denied(layout: dict[str, Path]) -> None:
    (layout["session"] / "user_library").symlink_to(layout["loose"])
    assert _denied(layout["session"], "user_library", layout["loose"])


def test_missing_managed_target_fails_closed(
    layout: dict[str, Path], tmp_path: Path
) -> None:
    missing = tmp_path / "missing" / "user_library"
    (layout["session"] / "user_library").symlink_to(missing)
    assert _denied(layout["session"], "user_library", missing)


def test_session_root_symlink_is_denied(
    layout: dict[str, Path], tmp_path: Path
) -> None:
    link = tmp_path / "link-session"
    link.symlink_to(layout["session"])
    assert _denied(link, ".", layout["managed"])


def test_parent_traversal_is_denied(layout: dict[str, Path]) -> None:
    assert _denied(layout["session"], "../outside", layout["managed"])


def test_root_listing_reports_the_library_link_as_a_link(
    layout: dict[str, Path],
) -> None:
    (layout["session"] / "user_library").symlink_to(layout["managed"])
    records = {
        r.name: r
        for r in parse_listing_output(
            _raw(layout["session"], ".", layout["managed"]), "."
        )
    }
    assert records["user_library"].kind == "l"
    assert records["user_library"].target == str(layout["managed"])


@pytest.mark.parametrize(
    "name",
    [
        "with space.txt",
        "two  spaces.txt",
        " leading space.txt",
        "trailing space.txt ",
        "-dash-first.txt",
        "--",
        "new\nline.txt",
        "arrow -> in name.txt",
        "quote\"and'apostrophe.txt",
        "unicode-ü-文件.txt",
        "tab\tname.txt",
    ],
)
def test_names_survive_the_round_trip_exactly(
    layout: dict[str, Path], name: str
) -> None:
    (layout["session"] / "outputs" / name).write_text("x")
    assert name in _names(layout["session"], "outputs", layout["managed"])


def test_fifo_is_listed_as_other_and_not_opened(layout: dict[str, Path]) -> None:
    fifo = layout["session"] / "outputs" / "pipe"
    os.mkfifo(fifo)
    records = {
        r.name: r
        for r in parse_listing_output(
            _raw(layout["session"], "outputs", layout["managed"]), "outputs"
        )
    }
    assert records["pipe"].kind == "o"


def test_empty_directory_is_an_empty_listing(layout: dict[str, Path]) -> None:
    (layout["session"] / "empty").mkdir()
    assert (
        parse_listing_output(
            _raw(layout["session"], "empty", layout["managed"]), "empty"
        )
        == []
    )


def test_non_utf8_name_is_skipped_without_failing_the_listing(
    layout: dict[str, Path],
) -> None:
    os.mkdir(os.path.join(os.fsencode(str(layout["session"] / "outputs")), b"\xff.bin"))
    names = _names(layout["session"], "outputs", layout["managed"])
    assert "report.txt" in names
    assert not any("\udcff" in n for n in names)


@pytest.mark.parametrize(
    "output", ["", "garbage", "ERROR_NOT_FOUND_NOT_A_HEADER\n{}\n"]
)
def test_output_without_the_header_is_malformed_not_empty(output: str) -> None:
    with pytest.raises(RuntimeError):
        parse_listing_output(output, "outputs")


def test_malformed_record_is_rejected() -> None:
    with pytest.raises(RuntimeError):
        parse_listing_output(
            'LISTING_OK\n{"name": 1, "kind": "d", "size": 0, "mtime": 0, "target": null}\n',
            "x",
        )


def test_denial_raises_value_error_not_an_empty_listing() -> None:
    with pytest.raises(ValueError):
        parse_listing_output("ERROR_NOT_FOUND\n", "outputs")


def test_listing_uses_the_root_owned_isolated_interpreter() -> None:
    argv = listing_argv("/workspace/sessions/s", ".", "/workspace/managed/user_library")
    assert argv[0] == SANDBOX_PYTHON == "/usr/local/bin/python3"
    assert argv[1] == "-I"


def test_control_ls_follows_an_outside_symlink(layout: dict[str, Path]) -> None:
    """Shows the gap the guard closes: plain ls lists the target's contents."""
    (layout["session"] / "outputs" / "escape").symlink_to(layout["outside"])
    result = subprocess.run(
        ["ls", "-la", f"{layout['session'] / 'outputs' / 'escape'}/"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "secret.txt" in result.stdout


def test_control_old_ls_parser_changed_names(layout: dict[str, Path]) -> None:
    """Shows the parser gap the JSON format closes: split and join lost the spacing."""
    name = "two  spaces.txt"
    (layout["session"] / "outputs" / name).write_text("x")
    result = subprocess.run(
        ["ls", "-la", str(layout["session"] / "outputs") + "/"],
        capture_output=True,
        text=True,
        check=True,
    )
    line = next(line for line in result.stdout.splitlines() if line.endswith(name))
    parsed_name = " ".join(line.split()[6:])
    assert parsed_name != name
