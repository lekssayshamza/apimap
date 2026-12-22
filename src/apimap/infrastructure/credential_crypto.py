"""Versioned AES-GCM credential encryption bound to catalog identity."""

import json
import os
import stat
from dataclasses import dataclass, field
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from apimap.domain.authentication import AuthMethod, Credentials
from apimap.infrastructure.workspace import WorkspacePaths, write_private_file
from apimap.shared.exceptions import ConfigurationError, InputError

_FORMAT_VERSION = 1


@dataclass(frozen=True)
class CredentialIdentity:
    project_id: UUID
    target_id: UUID
    profile_id: UUID
    method: AuthMethod

    def aad(self, version: int) -> bytes:
        return (
            b"apimap-credential\x00"
            + version.to_bytes(2, "big")
            + self.project_id.bytes
            + self.target_id.bytes
            + self.profile_id.bytes
            + self.method.value.encode("ascii")
        )


@dataclass(frozen=True)
class EncryptedCredential:
    version: int
    nonce: bytes = field(repr=False)
    ciphertext: bytes = field(repr=False)


def seal(key: bytes, identity: CredentialIdentity, credentials: Credentials) -> EncryptedCredential:
    if len(key) != 32:
        raise ConfigurationError("The workspace credential key must contain 32 bytes.")
    if credentials.method != identity.method:
        raise InputError("Credential method differs from the profile method.")
    nonce = os.urandom(12)
    payload = json.dumps(credentials.fields, ensure_ascii=True, separators=(",", ":")).encode()
    return EncryptedCredential(
        _FORMAT_VERSION, nonce, AESGCM(key).encrypt(nonce, payload, identity.aad(_FORMAT_VERSION))
    )


def unseal(key: bytes, identity: CredentialIdentity, encrypted: EncryptedCredential) -> Credentials:
    if encrypted.version != _FORMAT_VERSION:
        raise ConfigurationError("The credential uses an unsupported encryption format.")
    try:
        if len(key) != 32 or len(encrypted.nonce) != 12:
            raise ValueError
        fields = json.loads(
            AESGCM(key).decrypt(
                encrypted.nonce, encrypted.ciphertext, identity.aad(encrypted.version)
            )
        )
        if not isinstance(fields, list) or any(
            not isinstance(pair, list)
            or len(pair) != 2
            or any(not isinstance(value, str) for value in pair)
            for pair in fields
        ):
            raise ValueError
        return Credentials(identity.method, tuple((name, value) for name, value in fields))
    except (InvalidTag, ValueError, InputError, RecursionError):
        raise ConfigurationError(
            "Cannot decrypt the credential. Verify the original workspace key and record."
        ) from None


def read_key(paths: WorkspacePaths) -> bytes | None:
    """Open the private directory and key without following a final-component symlink."""
    try:
        directory = os.open(paths.config, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError:
        raise ConfigurationError(
            "Cannot open the private APIMAP configuration directory."
        ) from None
    try:
        try:
            fd = os.open(
                paths.credential_key_file.name,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=directory,
            )
        except FileNotFoundError:
            return None
        try:
            info = os.fstat(directory)
            if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise ConfigurationError(
                    "The APIMAP configuration directory must be owned and mode 0700."
                )
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1
            ):
                raise ConfigurationError("The credential key must be a private regular 0600 file.")
            raw = os.read(fd, 65)
        finally:
            os.close(fd)
        if len(raw) != 64 or any(byte not in b"0123456789abcdef" for byte in raw):
            raise ConfigurationError(
                "The credential key has an invalid format. Restore the original key."
            )
        return bytes.fromhex(raw.decode("ascii"))
    except OSError:
        raise ConfigurationError(
            "Cannot safely read the credential key. Check ownership and permissions."
        ) from None
    finally:
        os.close(directory)


def require_key(paths: WorkspacePaths) -> bytes:
    key = read_key(paths)
    if key is None:
        raise ConfigurationError(
            "The credential key is missing. Run apimap init for an unused workspace or "
            "restore the original key to decrypt existing credentials."
        )
    return key


def create_key(paths: WorkspacePaths) -> None:
    """Publish a new key atomically while the caller holds the workspace lock."""
    write_private_file(paths.credential_key_file, AESGCM.generate_key(bit_length=256).hex())
