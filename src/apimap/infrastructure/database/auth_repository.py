"""Authentication profile and credential persistence using catalog transactions."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import timedelta
from uuid import UUID, uuid4

from sqlalchemy import select, text

from apimap.domain.authentication import AuthMethod, Profile
from apimap.domain.catalog import Status, Target, TargetContext
from apimap.domain.endpoints import EndpointKey, ReviewStatus
from apimap.infrastructure.credential_crypto import EncryptedCredential
from apimap.infrastructure.database.auth_models import CredentialRow, ProfileRow
from apimap.infrastructure.database.catalog_models import ProjectRow, TargetRow
from apimap.infrastructure.database.catalog_repository import CatalogRepository, catalog_session
from apimap.infrastructure.database.inventory_models import EndpointRow
from apimap.infrastructure.database.session import DatabaseOptions, open_database
from apimap.shared.exceptions import ConfigurationError, InputError


async def encrypted_credentials_exist(options: DatabaseOptions) -> bool:
    async with open_database(options) as database, database.connection() as connection:
        await connection.execute(text("SET TRANSACTION READ ONLY"))
        if await connection.scalar(text("SELECT to_regclass('encrypted_credentials')")) is None:
            return False
        return bool(await connection.scalar(select(select(CredentialRow.id).exists())))


@asynccontextmanager
async def auth_transaction(options: DatabaseOptions) -> AsyncIterator["AuthRepository"]:
    async with catalog_session(options) as session:
        yield AuthRepository(session)


class AuthRepository(CatalogRepository):
    async def approved_get(self, target: Target, key: EndpointKey) -> bool:
        return (
            await self._session.scalar(
                select(EndpointRow.id).where(
                    EndpointRow.project_id == target.project_id,
                    EndpointRow.target_id == target.id,
                    EndpointRow.method == key.method,
                    EndpointRow.path == key.path,
                    EndpointRow.review_status == ReviewStatus.APPROVED,
                )
            )
            is not None
        )

    async def profiles(
        self,
        project_id: UUID,
        *,
        target_id: UUID | None = None,
        profile_id: UUID | None = None,
        name: str | None = None,
    ) -> list[Profile]:
        query = (
            select(ProfileRow, TargetRow.name, TargetRow.status, ProjectRow.status)
            .join(
                TargetRow,
                (TargetRow.project_id == ProfileRow.project_id)
                & (TargetRow.id == ProfileRow.target_id),
            )
            .join(ProjectRow, ProjectRow.id == ProfileRow.project_id)
            .where(ProfileRow.project_id == project_id)
        )
        if target_id is not None:
            query = query.where(ProfileRow.target_id == target_id)
        if profile_id is not None:
            query = query.where(ProfileRow.id == profile_id)
        if name is not None:
            query = query.where(ProfileRow.name == name)
        rows = await self._session.execute(query.order_by(TargetRow.name, ProfileRow.name))
        return [
            Profile(
                row.id,
                row.project_id,
                row.target_id,
                target_name,
                row.name,
                AuthMethod(row.method),
                row.description,
                row.role,
                Status.ARCHIVED
                if Status.ARCHIVED in (target_status, project_status)
                else Status.ACTIVE,
                row.created_at,
                row.updated_at,
            )
            for row, target_name, target_status, project_status in rows
        ]

    async def ensure_name(
        self, target: Target, name: str, *, except_id: UUID | None = None
    ) -> None:
        existing = await self.profiles(target.project_id, target_id=target.id, name=name)
        if any(profile.id != except_id for profile in existing):
            raise InputError("That profile name already exists on this target.")

    async def create_profile(self, profile: Profile, encrypted: EncryptedCredential) -> None:
        self._session.add(
            ProfileRow(
                id=profile.id,
                project_id=profile.project_id,
                target_id=profile.target_id,
                name=profile.name,
                method=profile.method,
                description=profile.description,
                role=profile.role,
                created_at=profile.created_at,
                updated_at=profile.updated_at,
            )
        )
        await self._session.flush()
        self._session.add(
            CredentialRow(
                id=uuid4(),
                project_id=profile.project_id,
                target_id=profile.target_id,
                profile_id=profile.id,
                version=encrypted.version,
                nonce=encrypted.nonce,
                ciphertext=encrypted.ciphertext,
            )
        )

    async def update_profile(
        self, profile: Profile, encrypted: EncryptedCredential | None = None
    ) -> Profile:
        row = (
            await self._session.scalars(
                select(ProfileRow)
                .where(
                    ProfileRow.project_id == profile.project_id,
                    ProfileRow.target_id == profile.target_id,
                    ProfileRow.id == profile.id,
                )
                .with_for_update()
            )
        ).one()
        row.name = profile.name
        row.description = profile.description
        row.role = profile.role
        revision = max(profile.updated_at, row.updated_at + timedelta(microseconds=1))
        row.updated_at = revision
        if encrypted is not None:
            credential = await self._credential(
                TargetContext(profile.project_id, profile.target_id), profile.id
            )
            credential.version = encrypted.version
            credential.nonce = encrypted.nonce
            credential.ciphertext = encrypted.ciphertext
            credential.updated_at = revision
        return replace(profile, updated_at=revision)

    async def _credential(self, owner: TargetContext, profile_id: UUID) -> CredentialRow:
        row = await self._session.scalar(
            select(CredentialRow).where(
                CredentialRow.project_id == owner.project_id,
                CredentialRow.target_id == owner.target_id,
                CredentialRow.profile_id == profile_id,
            )
        )
        if row is None:
            raise ConfigurationError("The profile has no encrypted credential record.")
        return row

    async def encrypted(self, profile: Profile) -> EncryptedCredential:
        return await self.encrypted_for_owner(
            TargetContext(profile.project_id, profile.target_id), profile.id
        )

    async def encrypted_for_owner(
        self, owner: TargetContext, profile_id: UUID
    ) -> EncryptedCredential:
        row = await self._credential(owner, profile_id)
        return EncryptedCredential(row.version, row.nonce, row.ciphertext)

    async def delete_profile(self, profile: Profile) -> None:
        row = (
            await self._session.scalars(
                select(ProfileRow).where(
                    ProfileRow.project_id == profile.project_id,
                    ProfileRow.target_id == profile.target_id,
                    ProfileRow.id == profile.id,
                )
            )
        ).one()
        await self._session.delete(row)
