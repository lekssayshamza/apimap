"""Credential validation, authenticated encryption and private key storage."""

import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from apimap.domain.authentication import AuthMethod as M
from apimap.domain.authentication import Credentials, profile_metadata
from apimap.infrastructure.credential_crypto import (
    CredentialIdentity,
    create_key,
    read_key,
    seal,
    unseal,
)
from apimap.infrastructure.workspace import lock_configuration, resolve_workspace
from apimap.shared.exceptions import ConfigurationError, InputError


@pytest.mark.parametrize(
    ("method", "fields"),
    [
        (M.BEARER, (("token", "signed-token"),)),
        (M.API_KEY, (("X-API-Key", "sensitive-value"),)),
        (M.BASIC, (("username", "álma"), ("password", "a secret with spaces"))),
        (M.HEADERS, (("X-Key", "sensitive-value"), ("X-Role", "private-label"))),
        (M.COOKIE, (("sid", "abc-def="),)),
    ],
)
def test_encrypt_and_mask(method: M, fields: tuple[tuple[str, str], ...]) -> None:
    key = os.urandom(32)
    identity = CredentialIdentity(uuid4(), uuid4(), uuid4(), method)
    credentials = Credentials(method, fields)
    encrypted = seal(key, identity, credentials)
    assert unseal(key, identity, encrypted) == credentials
    assert seal(key, identity, credentials).nonce != encrypted.nonce
    assert all(value not in repr(credentials) + repr(encrypted) for _, value in fields)


@pytest.mark.parametrize(
    ("method", "fields"),
    [
        (M.BEARER, (("token", ""),)),
        (M.BEARER, (("token", "one two"),)),
        (M.BASIC, (("username", "one"),)),
        (M.BASIC, (("username", "one:two"), ("password", "value"))),
        (M.API_KEY, (("Bad Header", "one"),)),
        (M.HEADERS, (("X-Good", "one\r\nX-Bad: two"),)),
        (M.HEADERS, (("X-Key", "one"), ("x-key", "two"))),
        (M.COOKIE, (("sid", "one;other=two"),)),
        *[
            (M.API_KEY, ((name, "sensitive-value"),))
            for name in (
                "Host",
                "Connection",
                "Transfer-Encoding",
                "Content-Length",
                "Proxy-Authorization",
                "X-Forwarded-Host",
                "X-Original-URL",
                "User-Agent",
                "Accept-Encoding",
                "Authorization",
            )
        ],
    ],
)
def test_invalid_credentials(method: M, fields: tuple[tuple[str, str], ...]) -> None:
    with pytest.raises(InputError) as caught:
        Credentials(method, fields)
    assert "sensitive-value" not in str(caught.value)


def test_metadata_validation() -> None:
    assert profile_metadata(" reader ", "Description", "reader") == (
        "reader",
        "Description",
        "reader",
    )
    for name, desc in [("", None), ("bad\nname", None), ("reader", "password=unsafe")]:
        with pytest.raises(InputError):
            profile_metadata(name, desc, None)


def test_ciphertext_and_context_tampering_fail_closed() -> None:
    key = os.urandom(32)
    identity = CredentialIdentity(uuid4(), uuid4(), uuid4(), M.BEARER)
    original = seal(key, identity, Credentials(M.BEARER, (("token", "test-value"),)))
    for wrong in (
        replace(identity, project_id=uuid4()),
        replace(identity, target_id=uuid4()),
        replace(identity, profile_id=uuid4()),
        replace(identity, method=M.COOKIE),
    ):
        with pytest.raises(ConfigurationError):
            unseal(key, wrong, original)
    tampered = bytes([original.ciphertext[0] ^ 1]) + original.ciphertext[1:]
    for invalid in (
        replace(original, ciphertext=tampered),
        replace(original, version=2),
        replace(original, nonce=b"short"),
        replace(
            original,
            ciphertext=AESGCM(key).encrypt(
                original.nonce, b'{"fields":"invalid"}', identity.aad(1)
            ),
        ),
    ):
        with pytest.raises(ConfigurationError):
            unseal(key, identity, invalid)
    with pytest.raises(ConfigurationError):
        unseal(os.urandom(32), identity, original)


def test_private_key_file_and_atomic_no_overwrite() -> None:
    paths = resolve_workspace()
    assert read_key(paths) is None
    with lock_configuration(paths):
        create_key(paths)
        original = paths.credential_key_file.read_bytes()
        with pytest.raises(ConfigurationError, match="appeared"):
            create_key(paths)
    assert paths.config.stat().st_mode & 0o777 == 0o700
    assert paths.credential_key_file.stat().st_mode & 0o777 == 0o600
    assert paths.credential_key_file.read_bytes() == original
    key = read_key(paths)
    assert key is not None and len(key) == 32
    paths.credential_key_file.chmod(0o640)
    with pytest.raises(ConfigurationError, match="0600"):
        read_key(paths)


@pytest.mark.parametrize("kind", ["symlink", "directory", "fifo", "malformed"])
def test_unsafe_key_files(kind: str, tmp_path: Path) -> None:
    paths = resolve_workspace()
    with lock_configuration(paths):
        location = paths.credential_key_file
        if kind == "symlink":
            victim = tmp_path / "victim"
            victim.write_text("other data")
            location.symlink_to(victim)
        elif kind == "directory":
            location.mkdir(mode=0o600)
        elif kind == "fifo":
            os.mkfifo(location, 0o600)
        else:
            location.write_text("malformed-key")
            location.chmod(0o600)
        with pytest.raises(ConfigurationError) as caught:
            read_key(paths)
        assert "malformed-key" not in str(caught.value)


def test_parallel_key_publication_never_overwrites() -> None:
    paths = resolve_workspace()
    with lock_configuration(paths):
        pass

    def provision() -> None:
        try:
            with lock_configuration(paths):
                if read_key(paths) is None:
                    create_key(paths)
        except ConfigurationError as exc:
            assert "configuration update is running" in str(exc)

    with ThreadPoolExecutor(max_workers=4) as pool:
        tuple(pool.map(lambda _: provision(), range(12)))
    original = paths.credential_key_file.stat()
    provision()
    assert paths.credential_key_file.stat().st_ino == original.st_ino
