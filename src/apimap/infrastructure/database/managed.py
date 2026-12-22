"""Configuration and Compose lifecycle for a workspace-owned PostgreSQL service."""

import os
import re
import secrets
import shutil
import subprocess
from dataclasses import dataclass, field
from importlib.resources import as_file, files
from pathlib import Path

from sqlalchemy.engine import URL

from apimap.infrastructure.configuration import parse_dotenv
from apimap.infrastructure.workspace import (
    WorkspacePaths,
    is_private,
    read_local_file,
    write_private_file,
)
from apimap.shared.exceptions import ConfigurationError, DatabaseError, DependencyError

MANAGED_PORT = 55432
_SERVICE = "postgres"


@dataclass(frozen=True)
class ManagedDatabase:
    project: str
    port: int
    password: str = field(repr=False)

    @property
    def url(self) -> URL:
        return URL.create(
            "postgresql+psycopg",
            username="apimap",
            password=self.password,
            host="127.0.0.1",
            port=self.port,
            database="apimap",
            query={"sslmode": "disable", "hostaddr": "127.0.0.1"},
        )


def load_managed(paths: WorkspacePaths) -> ManagedDatabase | None:
    file = read_local_file(paths.managed_file)
    if file is None:
        return None
    try:
        private_directory = is_private(paths.config.lstat()) and not paths.config.is_symlink()
    except OSError:
        private_directory = False
    if not is_private(file.info) or not private_directory:
        raise ConfigurationError(
            "Set the owner-only permissions for the config directory and db.env (700/600)."
        )

    values = parse_dotenv(file.text, "db.env")
    project = values.get("APIMAP_MANAGED_PROJECT", "")
    password = values.get("APIMAP_MANAGED_PASSWORD", "")
    port_text = values.get("APIMAP_MANAGED_PORT", "")
    if (
        set(values) != {"APIMAP_MANAGED_PROJECT", "APIMAP_MANAGED_PASSWORD", "APIMAP_MANAGED_PORT"}
        or not re.fullmatch(r"apimap-[0-9a-f]{16}", project)
        or not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", password)
        or not re.fullmatch(r"[0-9]{4,5}", port_text)
        or not 1024 <= int(port_text) <= 65535
    ):
        raise ConfigurationError(
            "Managed settings in db.env are invalid. Restore its original values."
        )
    return ManagedDatabase(project, int(port_text), password)


def prepare_managed(paths: WorkspacePaths, port: int | None) -> ManagedDatabase:
    deployment = load_managed(paths)
    if deployment is not None:
        if port is not None and deployment.port != port:
            raise ConfigurationError(
                "The managed port is already configured. Rerun init without --port."
            )
        return deployment

    deployment = ManagedDatabase(
        f"apimap-{secrets.token_hex(8)}", port or MANAGED_PORT, secrets.token_urlsafe(32)
    )
    write_private_file(
        paths.managed_file,
        f"APIMAP_MANAGED_PROJECT={deployment.project}\n"
        f"APIMAP_MANAGED_PORT={deployment.port}\n"
        f"APIMAP_MANAGED_PASSWORD={deployment.password}\n",
    )
    return deployment


class Compose:
    """Run Docker against a local Unix socket using only explicitly selected inputs."""

    def __init__(self) -> None:
        docker = shutil.which("docker")
        if docker is None:
            raise DependencyError(
                "Install Docker Engine and the Docker Compose v2 plugin for managed mode."
            )
        self._environment = {
            key: os.environ[key]
            for key in ("PATH", "HOME", "XDG_RUNTIME_DIR", "DOCKER_CONFIG")
            if key in os.environ
        }
        socket = Path("/var/run/docker.sock")
        runtime = Path(os.environ.get("XDG_RUNTIME_DIR", ""))
        if runtime.is_absolute() and (runtime / "docker.sock").is_socket():
            socket = runtime / "docker.sock"
        self._docker = [docker, "--host", f"unix://{socket}"]

    def _run(self, args: list[str], *, timeout: int) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [*self._docker, *args],
            env=self._environment,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
        )

    def check(self) -> None:
        try:
            compose = self._run(["compose", "version", "--short"], timeout=5)
            match = re.match(r"v?(\d+)\.(\d+)", compose.stdout)
            if compose.returncode or not match or tuple(map(int, match.groups())) < (2, 20):
                raise DependencyError("Install Docker Compose v2.20 or newer for managed mode.")
            daemon = self._run(["info", "--format", "{{.ServerVersion}}"], timeout=5)
            if daemon.returncode or not daemon.stdout.strip():
                raise DependencyError(
                    "The local Docker daemon is unavailable. Check daemon status and permissions."
                )
        except (OSError, subprocess.TimeoutExpired):
            raise DependencyError(
                "Could not check Docker. Verify Docker Compose and local daemon access."
            ) from None

    def _service(
        self, paths: WorkspacePaths, deployment: ManagedDatabase, args: list[str], *, timeout: int
    ) -> None:
        self.check()
        compose = files(__package__).joinpath("compose.yaml")
        try:
            with as_file(compose) as compose_file:
                result = self._run(
                    [
                        "compose",
                        "--project-name",
                        deployment.project,
                        "--env-file",
                        str(paths.managed_file),
                        "--file",
                        str(compose_file),
                        *args,
                        _SERVICE,
                    ],
                    timeout=timeout,
                )
        except subprocess.TimeoutExpired:
            raise DatabaseError(
                "Managed PostgreSQL did not finish in time. Check Docker and retry."
            ) from None
        except OSError:
            raise DatabaseError("Could not run Docker Compose for this workspace.") from None
        if result.returncode:
            if (
                "port is already allocated" in result.stderr
                or "address already in use" in result.stderr
            ):
                raise DatabaseError(
                    "The managed localhost port is in use. Free it and retry db start."
                )
            raise DatabaseError(
                "Docker Compose failed to manage PostgreSQL. Check Docker and container health."
            )

    def start(self, paths: WorkspacePaths, deployment: ManagedDatabase, timeout: int) -> None:
        self._service(
            paths,
            deployment,
            ["up", "--detach", "--wait", "--wait-timeout", str(timeout)],
            timeout=timeout + 15,
        )

    def stop(self, paths: WorkspacePaths, deployment: ManagedDatabase) -> None:
        self._service(paths, deployment, ["stop", "--timeout", "15"], timeout=30)
