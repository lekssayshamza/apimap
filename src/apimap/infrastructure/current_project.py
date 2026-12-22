"""Atomic, workspace-local project selection."""

from uuid import UUID

from apimap.infrastructure.workspace import (
    LocalFile,
    WorkspacePaths,
    is_private,
    read_local_file,
    write_private_file,
)
from apimap.shared.exceptions import ConfigurationError


def selection_snapshot(paths: WorkspacePaths) -> LocalFile | None:
    source = read_local_file(paths.current_project_file)
    if source is not None and not is_private(source.info):
        raise ConfigurationError("Use owner-only permissions on current-project (chmod 600).")
    return source


def read_current_project(paths: WorkspacePaths) -> UUID | None:
    source = selection_snapshot(paths)
    if source is None:
        return None
    try:
        return UUID(source.text.strip())
    except ValueError:
        raise ConfigurationError(
            "The saved project UUID is invalid. Run apimap project use."
        ) from None


def save_current_project(
    paths: WorkspacePaths, project_id: UUID, previous: LocalFile | None
) -> None:
    text = f"{project_id}\n"
    if previous is None or previous.text != text:
        write_private_file(paths.current_project_file, text, previous=previous)


def restore_current_project(
    paths: WorkspacePaths, attempted: UUID, previous: LocalFile | None
) -> None:
    """Compensate for a failed database transaction under the workspace lock."""
    current = selection_snapshot(paths)
    if current is None or current.text != f"{attempted}\n":
        return
    if previous is None:
        paths.current_project_file.unlink()
    elif previous.text != current.text:
        write_private_file(paths.current_project_file, previous.text, previous=current)
