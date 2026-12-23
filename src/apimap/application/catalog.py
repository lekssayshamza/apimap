"""Lifecycle, project selection, and target scope workflows."""

from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Self
from uuid import UUID

from apimap.application.database import configured_database
from apimap.domain.catalog import (
    Project,
    Status,
    Target,
    TargetContext,
    project_slug,
    validate_description,
    validate_name,
)
from apimap.domain.scope import (
    Category,
    Effect,
    ScopeDecision,
    ScopeRule,
    TargetScope,
    evaluate_scope,
    normalize_pattern,
)
from apimap.domain.urls import parse_url
from apimap.infrastructure.configuration import load_workspace_settings
from apimap.infrastructure.current_project import (
    read_current_project,
    restore_current_project,
    save_current_project,
    selection_snapshot,
)
from apimap.infrastructure.database.catalog_repository import CatalogRepository, catalog_transaction
from apimap.infrastructure.database.session import DatabaseOptions
from apimap.infrastructure.workspace import WorkspacePaths, lock_configuration, resolve_workspace
from apimap.shared.exceptions import InputError


@dataclass(frozen=True)
class Deletion:
    project: Project
    target: Target | None
    target_count: int
    rule_count: int
    endpoint_count: int
    source_count: int
    discovery_count: int
    candidate_count: int
    profile_count: int
    credential_count: int

    @property
    def resource(self) -> Project | Target:
        return self.target if self.target is not None else self.project


@dataclass(frozen=True)
class TargetChanges:
    name: str | None = None
    url: str | None = None
    description: str | None = None
    include_subdomains: bool | None = None
    allow_private_networks: bool | None = None
    allow_loopback: bool | None = None


@dataclass(frozen=True)
class TargetEdit:
    before: Target
    after: Target

    @property
    def changes_scope(self) -> bool:
        return (
            self.before.root != self.after.root
            or self.before.include_subdomains != self.after.include_subdomains
            or self.before.allow_private_networks != self.after.allow_private_networks
            or self.before.allow_loopback != self.after.allow_loopback
        )


class CatalogSelection:
    """Resolve the workspace database, project and target consistently across services."""

    def __init__(
        self, paths: WorkspacePaths, options: DatabaseOptions, project_override: str | None = None
    ) -> None:
        self._paths = paths
        self._options = options
        self._project_override = project_override

    @classmethod
    def from_workspace(cls, project_override: str | None = None) -> Self:
        paths = resolve_workspace()
        target = configured_database(paths, load_workspace_settings(paths))
        return cls(paths, target.options, project_override)

    async def _project(
        self,
        repository: CatalogRepository,
        identifier: str | UUID | None = None,
        *,
        write: bool = False,
        active: bool = False,
    ) -> Project:
        saved = identifier is None and self._project_override is None
        if identifier is None:
            identifier = read_current_project(self._paths) if saved else self._project_override
        if identifier is None:
            raise InputError("Select a project with apimap project use PROJECT or pass --project.")
        project = await repository.project(identifier, write=write)
        if project is None:
            if saved:
                raise InputError(
                    "The saved project no longer exists. Select another project or pass --project."
                )
            raise InputError("Project not found. Use apimap project list to find its slug or UUID.")
        if project.status != Status.ACTIVE and (active or saved):
            if saved:
                raise InputError(
                    "The saved project is archived. Use --project to inspect it or select another."
                )
            raise InputError("The project is archived. Select an active project for changes.")
        return project

    async def _target(
        self,
        repository: CatalogRepository,
        project: Project,
        identifier: str | UUID,
        *,
        active: bool = False,
    ) -> Target:
        target = await repository.target(project.id, identifier)
        if target is None:
            raise InputError(
                "Target not found in this project. Check --project and the target name or UUID."
            )
        if active and target.status != Status.ACTIVE:
            raise InputError("The target is archived. Choose an active target for changes.")
        return target


class Catalog(CatalogSelection):
    """Orchestrate catalog operations without holding transactions across CLI prompts."""

    async def create_project(
        self, name: str, slug: str | None = None, description: str | None = None
    ) -> Project:
        try:
            name = validate_name(name)
            key = project_slug(name, slug)
            detail = validate_description(description)
        except ValueError as error:
            raise InputError(str(error)) from None
        async with catalog_transaction(self._options) as repository:
            project = await repository.create_project(name, key, detail)
            repository.audit("project.created", project.id)
            return project

    async def projects(self, status: Status | None = None) -> list[Project]:
        async with catalog_transaction(self._options) as repository:
            return await repository.projects(status)

    async def project(self, identifier: str) -> Project:
        async with catalog_transaction(self._options) as repository:
            return await self._project(repository, identifier)

    async def use_project(self, identifier: str) -> Project:
        with lock_configuration(self._paths):
            previous = selection_snapshot(self._paths)
            attempted: UUID | None = None
            try:
                async with catalog_transaction(self._options) as repository:
                    selected = await self._project(repository, identifier, write=True, active=True)
                    repository.audit("project.selected", selected.id)
                    attempted = selected.id
                    save_current_project(self._paths, selected.id, previous)
            except BaseException:
                if attempted is not None:
                    restore_current_project(self._paths, attempted, previous)
                raise
            return selected

    async def archive_project(self, identifier: str) -> Project:
        async with catalog_transaction(self._options) as repository:
            project = await self._project(repository, identifier, write=True)
            if project.status == Status.ARCHIVED:
                return project
            archived = await repository.archive_project(project.id)
            repository.audit("project.archived", project.id)
            return archived

    async def create_target(
        self, name: str | None, url: str, description: str | None, include_subdomains: bool
    ) -> Target:
        try:
            root = parse_url(url, target_root=True)
            name = validate_name(root.host if name is None else name, target=True)
            detail = validate_description(description)
        except ValueError as error:
            raise InputError(str(error)) from None
        async with catalog_transaction(self._options) as repository:
            project = await self._project(repository, write=True, active=True)
            target = await repository.create_target(
                project.id, name, root, detail, include_subdomains
            )
            repository.audit("target.created", project.id, target.id)
            if include_subdomains:
                repository.audit("target.subdomains_enabled", project.id, target.id)
            return target

    async def targets(self, status: Status | None = None) -> tuple[Project, list[Target]]:
        async with catalog_transaction(self._options) as repository:
            project = await self._project(repository)
            return project, await repository.targets(project.id, status)

    async def target_scope(self, identifier: str | UUID) -> TargetScope:
        async with catalog_transaction(self._options) as repository:
            project = await self._project(repository)
            target = await self._target(repository, project, identifier)
            return TargetScope(target, project.status, await repository.rules(target))

    async def transport_scope(self, context: TargetContext) -> TargetScope:
        """Load a fresh policy for a target owned by the selected project."""
        scope = await self.target_scope(context.target_id)
        if scope.target.project_id != context.project_id:
            raise InputError("The target does not belong to the requested project.")
        return scope

    async def preview_scope(self, identifier: str, urls: list[str]) -> list[ScopeDecision]:
        scope = await self.target_scope(identifier)
        return [evaluate_scope(scope, url) for url in urls]

    async def plan_edit(self, identifier: str, changes: TargetChanges) -> TargetEdit:
        async with catalog_transaction(self._options) as repository:
            project = await self._project(repository, active=True)
            target = await self._target(repository, project, identifier, active=True)
        try:
            proposed = replace(
                target,
                name=validate_name(changes.name, target=True)
                if changes.name is not None
                else target.name,
                root=parse_url(changes.url, target_root=True)
                if changes.url is not None
                else target.root,
                description=validate_description(changes.description)
                if changes.description is not None
                else target.description,
                include_subdomains=target.include_subdomains
                if changes.include_subdomains is None
                else changes.include_subdomains,
                allow_private_networks=target.allow_private_networks
                if changes.allow_private_networks is None
                else changes.allow_private_networks,
                allow_loopback=target.allow_loopback
                if changes.allow_loopback is None
                else changes.allow_loopback,
            )
        except ValueError as error:
            raise InputError(str(error)) from None
        return TargetEdit(target, proposed)

    async def edit_target(self, edit: TargetEdit, *, confirm_scope: bool) -> Target:
        if (edit.before.project_id, edit.before.id) != (edit.after.project_id, edit.after.id):
            raise InputError("A target edit cannot change its identity or owning project.")
        if edit.changes_scope and not confirm_scope:
            raise InputError("Confirm the proposed scope change before editing this target.")
        async with catalog_transaction(self._options) as repository:
            project = await self._project(repository, write=True, active=True)
            if project.id != edit.before.project_id:
                raise InputError("The target edit belongs to a different project.")
            current = await self._target(repository, project, edit.before.id, active=True)
            if current != edit.before:
                raise InputError(
                    "The target changed while you were reviewing it. Run target edit again."
                )
            if current == edit.after:
                return current
            result = await repository.save_target(edit.after)
            repository.audit("target.edited", project.id, current.id)
            if current.root != result.root:
                repository.audit("target.root_changed", project.id, current.id)
            if current.include_subdomains != result.include_subdomains:
                action = (
                    "target.subdomains_enabled"
                    if result.include_subdomains
                    else "target.subdomains_disabled"
                )
                repository.audit(action, project.id, current.id)
            if current.allow_private_networks != result.allow_private_networks:
                action = (
                    "target.private_networks_enabled"
                    if result.allow_private_networks
                    else "target.private_networks_disabled"
                )
                repository.audit(action, project.id, current.id)
            if current.allow_loopback != result.allow_loopback:
                action = (
                    "target.loopback_enabled"
                    if result.allow_loopback
                    else "target.loopback_disabled"
                )
                repository.audit(action, project.id, current.id)
            return result

    async def archive_target(self, identifier: str) -> Target:
        async with catalog_transaction(self._options) as repository:
            project = await self._project(repository, write=True)
            target = await self._target(repository, project, identifier)
            if target.status == Status.ARCHIVED:
                return target
            archived = await repository.save_target(
                replace(target, status=Status.ARCHIVED, archived_at=datetime.now(UTC))
            )
            repository.audit("target.archived", project.id, target.id)
            return archived

    async def prepare_deletion(
        self, *, project: str | None = None, target: str | None = None
    ) -> Deletion:
        if (project is None) == (target is None):
            raise InputError("Specify exactly one project or target to delete.")
        async with catalog_transaction(self._options) as repository:
            owner = await self._project(repository, project)
            selected = await self._target(repository, owner, target) if target is not None else None
            target_id = selected.id if selected else None
            await repository.ensure_assessment_deletion_allowed(owner.id, target_id)
            counts = await repository.dependent_counts(owner.id, target_id)
            return Deletion(owner, selected, *counts)

    async def delete(self, plan: Deletion, confirmed_id: UUID) -> None:
        if plan.resource.id != confirmed_id:
            raise InputError("Confirmation does not match the resource UUID. Nothing was deleted.")
        async with catalog_transaction(self._options) as repository:
            project = await self._project(repository, plan.project.id, write=True)
            target_id = plan.target.id if plan.target else None
            if target_id is not None:
                target = await self._target(repository, project, target_id)
                if target != plan.target:
                    raise InputError("The target changed. Review the deletion again.")
            if project != plan.project or await repository.dependent_counts(
                project.id, target_id
            ) != (
                plan.target_count,
                plan.rule_count,
                plan.endpoint_count,
                plan.source_count,
                plan.discovery_count,
                plan.candidate_count,
                plan.profile_count,
                plan.credential_count,
            ):
                raise InputError(
                    "The project or its dependent counts changed. Review the deletion again."
                )
            await repository.delete(project.id, target_id)
            action = "target.deleted" if target_id is not None else "project.deleted"
            repository.audit(action, project.id, target_id)

    async def add_rule(
        self,
        identifier: str,
        effect: Effect,
        category: Category,
        pattern: str,
        description: str | None,
    ) -> ScopeRule:
        try:
            normalized = normalize_pattern(category, pattern)
            detail = validate_description(description)
        except ValueError as error:
            raise InputError(str(error)) from None
        async with catalog_transaction(self._options) as repository:
            project = await self._project(repository, write=True, active=True)
            target = await self._target(repository, project, identifier, active=True)
            rule = await repository.create_rule(target, effect, category, normalized, detail)
            await repository.touch_target(target)
            repository.audit("scope.added", project.id, target.id, rule.id)
            return rule

    async def change_rule(
        self, identifier: str, rule_id: UUID, *, enabled: bool | None = None
    ) -> ScopeRule:
        async with catalog_transaction(self._options) as repository:
            project = await self._project(repository, write=True, active=True)
            target = await self._target(repository, project, identifier, active=True)
            rule = await repository.change_rule(target, rule_id, enabled=enabled)
            await repository.touch_target(target)
            action = (
                "scope.removed"
                if enabled is None
                else "scope.enabled"
                if enabled
                else "scope.disabled"
            )
            repository.audit(action, project.id, target.id, rule.id)
            return rule
