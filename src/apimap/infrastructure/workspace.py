"""XDG workspace paths and private, atomic workspace file handling."""

import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from fcntl import LOCK_EX, LOCK_NB, flock
from pathlib import Path
from tempfile import NamedTemporaryFile

from apimap.shared.exceptions import ConfigurationError


@dataclass(frozen=True)
class WorkspacePaths:
    config: Path
    data: Path
    cache: Path
    state: Path

    @property
    def config_file(self) -> Path:
        return self.config / "config.env"

    @property
    def managed_file(self) -> Path:
        return self.config / "db.env"

    @property
    def credential_key_file(self) -> Path:
        return self.config / "credentials.key"

    @property
    def current_project_file(self) -> Path:
        return self.config / "current-project"


def resolve_workspace() -> WorkspacePaths:
    """Resolve all workspace paths without creating them."""

    def xdg(variable: str, fallback: str) -> Path:
        value = Path(os.environ.get(variable, ""))
        return (value if value.is_absolute() else Path.home() / fallback) / "apimap"

    return WorkspacePaths(
        config=xdg("XDG_CONFIG_HOME", ".config"),
        data=xdg("XDG_DATA_HOME", ".local/share"),
        cache=xdg("XDG_CACHE_HOME", ".cache"),
        state=xdg("XDG_STATE_HOME", ".local/state"),
    )


def is_private(info: os.stat_result) -> bool:
    return info.st_uid == os.getuid() and not info.st_mode & 0o077


@dataclass(frozen=True, repr=False)
class LocalFile:
    text: str
    info: os.stat_result


def read_local_file(path: Path) -> LocalFile | None:
    """Read a regular UTF-8 file without following symlinks or blocking on FIFOs."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError:
        raise ConfigurationError(
            f"Cannot read {path.name}. Check its path and permissions."
        ) from None

    try:
        with os.fdopen(descriptor, encoding="utf-8", newline="") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise ConfigurationError(f"Expected a readable regular file for {path.name}.")
            return LocalFile(stream.read(), info)
    except (OSError, UnicodeError):
        raise ConfigurationError(
            f"Could not load settings from {path.name}. Use a readable UTF-8 configuration file."
        ) from None


def _open_workspace_directory(path: Path) -> int:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if info.st_uid != os.getuid():
            raise ConfigurationError("Workspace directories must be owned by the current user.")
        if stat.S_IMODE(info.st_mode) != 0o700:
            os.fchmod(descriptor, 0o700)
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


@contextmanager
def lock_configuration(paths: WorkspacePaths) -> Iterator[None]:
    """Prepare the private config directory and serialize workspace configuration writes."""
    try:
        paths.config.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor = _open_workspace_directory(paths.config)
    except OSError:
        raise ConfigurationError(
            "Cannot prepare the configuration directory. Check its path."
        ) from None

    try:
        try:
            flock(descriptor, LOCK_EX | LOCK_NB)
        except BlockingIOError:
            raise ConfigurationError(
                "Another APIMAP init or configuration update is running for this workspace."
            ) from None
        yield
        os.fsync(descriptor)
    except OSError:
        raise ConfigurationError(
            "Cannot update workspace directories or configuration files."
        ) from None
    finally:
        os.close(descriptor)


@contextmanager
def initialize_directories(paths: WorkspacePaths) -> Iterator[None]:
    """Prepare private workspace roots and serialize updates made by APIMAP init."""
    with lock_configuration(paths):
        for directory in (paths.data, paths.cache, paths.state):
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.close(_open_workspace_directory(directory))
        yield


def write_private_file(path: Path, text: str, *, previous: LocalFile | None = None) -> None:
    """Publish a 0600 file. Existing settings may be extended only from a matching snapshot."""
    staged: Path | None = None
    try:
        with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            staged = Path(stream.name)
            os.fchmod(stream.fileno(), 0o600)
            stream.write(text.encode("utf-8"))
            stream.flush()
            os.fsync(stream.fileno())

        if previous is None:
            os.link(staged, path)
        else:
            current = read_local_file(path)
            if (
                current is None
                or current.text != previous.text
                or current.info.st_ino != previous.info.st_ino
                or current.info.st_dev != previous.info.st_dev
                or current.info.st_uid != os.getuid()
            ):
                raise ConfigurationError(
                    f"{path.name} changed during initialization. Run init again."
                )
            os.replace(staged, path)
    except FileExistsError:
        raise ConfigurationError(
            f"{path.name} appeared during initialization. Run init again."
        ) from None
    finally:
        if staged is not None:
            staged.unlink(missing_ok=True)
