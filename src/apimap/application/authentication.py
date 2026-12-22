"""Project-scoped profile workflows and one explicitly approved authentication test."""

from dataclasses import dataclass, replace
from datetime import UTC, datetime
from unicodedata import normalize
from uuid import UUID, uuid4

from apimap.application.catalog import CatalogSelection
from apimap.domain.authentication import Credentials, Profile, profile_metadata
from apimap.domain.catalog import Project, Target, TargetContext, identifier_uuid
from apimap.domain.endpoints import EndpointKey, Method, endpoint_scope
from apimap.domain.scope import TargetScope
from apimap.domain.urls import NormalizedURL
from apimap.infrastructure.credential_crypto import CredentialIdentity, require_key, seal, unseal
from apimap.infrastructure.database.auth_repository import AuthRepository, auth_transaction
from apimap.infrastructure.http_transport import HTTPTransport, TransportError, TransportLimits
from apimap.shared.exceptions import InputError, ScopeError


@dataclass(frozen=True)
class AuthTestResult:
    status: int | None
    interpretation: str
    error: TransportError | None


def _identity(profile: Profile) -> CredentialIdentity:
    return CredentialIdentity(profile.project_id, profile.target_id, profile.id, profile.method)


def _test_key(endpoint: str) -> EndpointKey:
    parts = endpoint.split(maxsplit=1)
    if len(parts) != 2:
        raise InputError('Use --endpoint "GET /path" with a concrete approved endpoint.')
    try:
        key = EndpointKey.normalize(*parts)
    except ValueError:
        raise InputError('Use --endpoint "GET /path" with a concrete approved endpoint.') from None
    if key.method != Method.GET or "{" in key.path:
        raise InputError("Authentication tests require a concrete GET endpoint.")
    return key


class Authentication(CatalogSelection):
    async def _profile(
        self,
        repository: AuthRepository,
        project: Project,
        identifier: str,
        target: str | None,
    ) -> Profile:
        target_id = (await self._target(repository, project, target)).id if target else None
        profile_id = identifier_uuid(identifier)
        profiles = await repository.profiles(
            project.id,
            target_id=target_id,
            profile_id=profile_id,
            name=None if profile_id else normalize("NFC", identifier.strip()),
        )
        if not profiles:
            raise InputError("Authentication profile not found in the selected project and target.")
        if len(profiles) != 1:
            raise InputError("Profile name is ambiguous. Pass --target or use the profile UUID.")
        return profiles[0]

    async def add(
        self,
        target_name: str,
        name: str,
        credentials: Credentials,
        *,
        description: str | None = None,
        role: str | None = None,
    ) -> Profile:
        name, description, role = profile_metadata(name, description, role)
        async with auth_transaction(self._options) as repository:
            project = await self._project(repository, write=True, active=True)
            target = await self._target(repository, project, target_name, active=True)
            await repository.ensure_name(target, name)
            now = datetime.now(UTC)
            profile = Profile(
                uuid4(),
                project.id,
                target.id,
                target.name,
                name,
                credentials.method,
                description,
                role,
                target.status,
                now,
                now,
            )
            encrypted = seal(require_key(self._paths), _identity(profile), credentials)
            await repository.create_profile(profile, encrypted)
            repository.audit("auth.profile_created", project.id, target.id, profile_id=profile.id)
            return profile

    async def list_profiles(self, target: str | None = None) -> list[Profile]:
        async with auth_transaction(self._options) as repository:
            project = await self._project(repository)
            target_id = (await self._target(repository, project, target)).id if target else None
            return await repository.profiles(project.id, target_id=target_id)

    async def show(self, identifier: str, target: str | None = None) -> Profile:
        async with auth_transaction(self._options) as repository:
            project = await self._project(repository)
            return await self._profile(repository, project, identifier, target)

    async def update(
        self,
        identifier: str,
        target: str | None = None,
        *,
        name: str | None = None,
        description: str | None = None,
        role: str | None = None,
        credentials: Credentials | None = None,
    ) -> Profile:
        if all(value is None for value in (name, description, role, credentials)):
            raise InputError("Specify metadata changes or request credential replacement.")
        async with auth_transaction(self._options) as repository:
            project = await self._project(repository, write=True, active=True)
            profile = await self._profile(repository, project, identifier, target)
            owner = await self._target(repository, project, profile.target_id, active=True)
            new_name, new_description, new_role = profile_metadata(
                name if name is not None else profile.name,
                description if description is not None else profile.description,
                role if role is not None else profile.role,
            )
            await repository.ensure_name(owner, new_name, except_id=profile.id)
            updated = replace(
                profile,
                name=new_name,
                description=new_description,
                role=new_role,
                updated_at=datetime.now(UTC),
            )
            if credentials is not None:
                encrypted = seal(require_key(self._paths), _identity(profile), credentials)
                await repository.replace_credential(profile, encrypted)
                repository.audit(
                    "auth.credentials_replaced", project.id, owner.id, profile_id=profile.id
                )
            if (new_name, new_description, new_role) != (
                profile.name,
                profile.description,
                profile.role,
            ):
                repository.audit(
                    "auth.metadata_updated", project.id, owner.id, profile_id=profile.id
                )
            await repository.update_profile(updated)
            return updated

    async def delete(self, profile_id: UUID) -> None:
        async with auth_transaction(self._options) as repository:
            project = await self._project(repository, write=True)
            profile = await self._profile(repository, project, str(profile_id), None)
            await repository.delete_profile(profile)
            repository.audit(
                "auth.profile_deleted", project.id, profile.target_id, profile_id=profile.id
            )

    @staticmethod
    async def _check_endpoint(
        repository: AuthRepository, project: Project, target: Target, key: EndpointKey
    ) -> TargetScope:
        if not await repository.approved_get(target, key):
            raise InputError("Approve this GET endpoint in the selected target's inventory first.")
        scope = TargetScope(target, project.status, await repository.rules(target))
        if not endpoint_scope(scope, key).allowed:
            raise ScopeError("The selected endpoint is outside the current target scope.")
        return scope

    async def test(
        self, identifier: str, endpoint: str, *, authorized: bool, target_name: str | None = None
    ) -> AuthTestResult:
        if not authorized:
            raise InputError("Confirm authorization with --confirm-authorized.")
        key = _test_key(endpoint)
        async with auth_transaction(self._options) as repository:
            project = await self._project(repository, write=True, active=True)
            profile = await self._profile(repository, project, identifier, target_name)
            target = await self._target(repository, project, profile.target_id, active=True)
            await self._check_endpoint(repository, project, target, key)
            encrypted = await repository.encrypted(profile)
            credentials = unseal(require_key(self._paths), _identity(profile), encrypted)
            repository.audit("auth.test_authorized", project.id, target.id, profile_id=profile.id)

        context = TargetContext(project.id, target.id)

        async def load_scope(context: TargetContext) -> TargetScope:
            async with auth_transaction(self._options) as repository:
                current_project = await self._project(repository, context.project_id, active=True)
                current_profile = await self._profile(
                    repository, current_project, str(profile.id), str(context.target_id)
                )
                if current_profile.updated_at != profile.updated_at:
                    raise InputError("The authentication profile changed during the test.")
                current_target = await self._target(
                    repository, current_project, context.target_id, active=True
                )
                return await self._check_endpoint(repository, current_project, current_target, key)

        def same_root(current: Target, candidate: NormalizedURL) -> bool:
            return candidate.origin == current.root.origin == target.root.origin

        transport = HTTPTransport(
            load_scope,
            allow_url=same_root,
            limits=TransportLimits(
                max_redirects=3,
                request_budget=4,
                max_concurrency=1,
            ),
        )
        response = await transport.get_authenticated(
            context, target.root.origin + key.path, credentials
        )

        async with auth_transaction(self._options) as repository:
            repository.audit(
                "auth.test_executed", context.project_id, context.target_id, profile_id=profile.id
            )
        status = response.status
        if response.error is not None:
            return AuthTestResult(
                status, "The authentication request could not be verified.", response.error
            )
        if status is not None and 200 <= status < 300:
            message = (
                "The endpoint accepted the request. This establishes no role or privilege level."
            )
        elif status == 401:
            message = "Authentication was rejected or missing."
        elif status == 403:
            message = "Access was forbidden. The response does not establish identity or role."
        else:
            message = (
                "The endpoint returned this status without establishing an authentication outcome."
            )
        return AuthTestResult(status, message, None)
