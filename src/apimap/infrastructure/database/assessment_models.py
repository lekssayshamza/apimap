"""Assessment persistence on the shared catalog metadata."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    SmallInteger,
    String,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from apimap.infrastructure.database.catalog_models import CatalogBase


class AssessmentProfileRow(CatalogBase):
    __tablename__ = "assessment_profiles"
    __table_args__ = (
        UniqueConstraint("project_id", "id", name="uq_assessment_profiles_ownership"),
        UniqueConstraint("project_id", "name", name="uq_assessment_profiles_name"),
        CheckConstraint("length(btrim(name)) > 0", name="ck_assessment_profiles_name"),
        CheckConstraint("updated_at >= created_at", name="ck_assessment_profiles_timestamps"),
        CheckConstraint(
            "jsonb_typeof(configuration) = 'object' AND "
            "octet_length(configuration::text) <= 131072",
            name="ck_assessment_profiles_configuration",
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    project_id: Mapped[UUID] = mapped_column(
        ForeignKey("projects.id", name="fk_assessment_profiles_project", ondelete="RESTRICT")
    )
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str | None] = mapped_column(String(2000))
    configuration: Mapped[dict[str, object]] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


_ERROR_CHECK = (
    "error_code IS NULL OR (status = 'failed' AND error_code IN "
    "('internal','policy','budget','prerequisite','transport'))"
)
_MODULE_CHECK = (
    "module_id ~ '^[a-z0-9]+(-[a-z0-9]+)*$' AND "
    "module_version ~ '^(0|[1-9][0-9]{0,5})([.](0|[1-9][0-9]{0,5})){2}$'"
)


class ScanRow(CatalogBase):
    __tablename__ = "scans"
    __table_args__ = (
        UniqueConstraint("project_id", "target_id", "id", name="uq_scans_ownership"),
        ForeignKeyConstraint(
            ("project_id", "target_id"),
            ("targets.project_id", "targets.id"),
            name="fk_scans_target",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ("project_id", "assessment_profile_id"),
            ("assessment_profiles.project_id", "assessment_profiles.id"),
            name="fk_scans_profile",
            ondelete="SET NULL (assessment_profile_id)",
        ),
        CheckConstraint("mode IN ('passive','active')", name="ck_scans_mode"),
        CheckConstraint(
            "(status IN ('created','queued') AND started_at IS NULL AND completed_at IS NULL) OR "
            "(status = 'running' AND started_at IS NOT NULL AND completed_at IS NULL) OR "
            "(status = 'completed' AND started_at IS NOT NULL AND completed_at IS NOT NULL) OR "
            "(status IN ('failed','cancelled','interrupted') AND completed_at IS NOT NULL)",
            name="ck_scans_status",
        ),
        CheckConstraint(
            "started_at >= created_at AND completed_at >= coalesce(started_at, created_at)",
            name="ck_scans_timestamps",
        ),
        CheckConstraint(_ERROR_CHECK, name="ck_scans_error"),
        CheckConstraint(
            "jsonb_typeof(configuration_snapshot) = 'object' AND "
            "octet_length(configuration_snapshot::text) <= 524288",
            name="ck_scans_configuration",
        ),
        CheckConstraint(
            "jsonb_typeof(authorization_context) = 'object' AND "
            "octet_length(authorization_context::text) <= 262144",
            name="ck_scans_authorization",
        ),
        Index("ix_scans_target_created", "project_id", "target_id", "created_at", "id"),
        Index("ix_scans_profile", "project_id", "assessment_profile_id"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    project_id: Mapped[UUID] = mapped_column(Uuid)
    target_id: Mapped[UUID] = mapped_column(Uuid)
    assessment_profile_id: Mapped[UUID | None] = mapped_column(Uuid)
    mode: Mapped[str] = mapped_column(String(7))
    status: Mapped[str] = mapped_column(String(11))
    configuration_snapshot: Mapped[dict[str, object]] = mapped_column(JSONB)
    authorization_context: Mapped[dict[str, object]] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error_code: Mapped[str | None] = mapped_column(String(16))


class ScanTaskRow(CatalogBase):
    __tablename__ = "scan_tasks"
    __table_args__ = (
        UniqueConstraint("scan_id", "task_key", name="uq_scan_tasks_key"),
        UniqueConstraint(
            "project_id",
            "target_id",
            "scan_id",
            "id",
            "module_id",
            "module_version",
            name="uq_scan_tasks_ownership",
        ),
        ForeignKeyConstraint(
            ("project_id", "target_id", "scan_id"),
            ("scans.project_id", "scans.target_id", "scans.id"),
            name="fk_scan_tasks_scan",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ("project_id", "target_id", "endpoint_id"),
            ("endpoints.project_id", "endpoints.target_id", "endpoints.id"),
            name="fk_scan_tasks_endpoint",
            ondelete="RESTRICT",
        ),
        CheckConstraint("requests_used BETWEEN 0 AND 10000", name="ck_task_requests"),
        CheckConstraint(_MODULE_CHECK, name="ck_scan_tasks_module"),
        CheckConstraint(
            "(kind = 'target' AND endpoint_id IS NULL) OR "
            "(kind = 'endpoint' AND endpoint_id IS NOT NULL)",
            name="ck_scan_tasks_subject",
        ),
        CheckConstraint(
            "task_key = module_id || '@' || module_version || ':' || "
            "coalesce('endpoint:' || endpoint_id::text, 'target')",
            name="ck_scan_tasks_key",
        ),
        CheckConstraint(
            "(status = 'pending' AND attempt_count BETWEEN 0 AND 15 "
            "AND completed_at IS NULL AND "
            "((attempt_count = 0 AND started_at IS NULL) OR "
            "(attempt_count > 0 AND started_at IS NOT NULL))) OR "
            "(status = 'running' AND attempt_count BETWEEN 1 AND 16 "
            "AND started_at IS NOT NULL AND completed_at IS NULL) OR "
            "(status IN ('completed','failed') AND attempt_count BETWEEN 1 AND 16 "
            "AND started_at IS NOT NULL AND completed_at IS NOT NULL) OR "
            "(status = 'skipped' AND completed_at IS NOT NULL AND "
            "((attempt_count = 0 AND started_at IS NULL) OR "
            "(attempt_count BETWEEN 1 AND 16 AND started_at IS NOT NULL)))",
            name="ck_scan_tasks_status",
        ),
        CheckConstraint("completed_at >= started_at", name="ck_scan_tasks_timestamps"),
        CheckConstraint(_ERROR_CHECK, name="ck_scan_tasks_error"),
        Index("ix_scan_tasks_scan_status", "scan_id", "status", "task_key"),
        Index("ix_scan_tasks_endpoint", "project_id", "target_id", "endpoint_id"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    project_id: Mapped[UUID] = mapped_column(Uuid)
    target_id: Mapped[UUID] = mapped_column(Uuid)
    scan_id: Mapped[UUID] = mapped_column(Uuid)
    endpoint_id: Mapped[UUID | None] = mapped_column(Uuid)
    kind: Mapped[str] = mapped_column(String(8))
    module_id: Mapped[str] = mapped_column(String(63))
    module_version: Mapped[str] = mapped_column(String(20))
    task_key: Mapped[str] = mapped_column(String(130))
    status: Mapped[str] = mapped_column(String(9))
    requests_used: Mapped[int] = mapped_column(SmallInteger, server_default="0")
    attempt_count: Mapped[int] = mapped_column(SmallInteger)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error_code: Mapped[str | None] = mapped_column(String(16))


class CheckExecutionRow(CatalogBase):
    __tablename__ = "check_executions"
    __table_args__ = (
        UniqueConstraint("scan_task_id", "check_key", name="uq_check_executions_key"),
        ForeignKeyConstraint(
            ("project_id", "target_id", "scan_id", "scan_task_id", "module_id", "module_version"),
            (
                "scan_tasks.project_id",
                "scan_tasks.target_id",
                "scan_tasks.scan_id",
                "scan_tasks.id",
                "scan_tasks.module_id",
                "scan_tasks.module_version",
            ),
            name="fk_check_executions_task",
            ondelete="RESTRICT",
        ),
        CheckConstraint("check_key ~ '^[a-z0-9]+(-[a-z0-9]+)*$'", name="ck_check_executions_key"),
        CheckConstraint(
            "status IN ('passed','finding','inconclusive','skipped','error')",
            name="ck_check_executions_status",
        ),
        CheckConstraint("completed_at >= started_at", name="ck_check_executions_timestamps"),
        CheckConstraint(
            "(CASE WHEN jsonb_typeof(result) = 'object' THEN octet_length(result::text) <= "
            "1024 AND result - ARRAY['reason','severity','confidence','http_status','detail"
            "','remediation','advertised_methods','authenticated_http_status'] = "
            "'{}'::jsonb AND "
            "coalesce(result->>'reason' IN ('expectation-met','expectation-"
            "unmet','insufficient-data','prerequisite-unmet','policy-denied','budget-"
            "exhausted','transport-error','internal-error'), false) AND "
            "(result->>'http_status' IS NULL OR (jsonb_typeof(result->'http_status') = "
            "'number' AND result->>'http_status' ~ '^[1-5][0-9]{2}$')) AND (CASE WHEN "
            "status = 'finding' THEN coalesce(result->>'severity' IN "
            "('informational','low','medium','high','critical') AND result->>'confidence' "
            "IN ('low','medium','high'), false) ELSE result->>'severity' IS NULL AND "
            "result->>'confidence' IS NULL END) ELSE false END) AND (result->>'detail' IS "
            "NULL OR result->>'detail' IN ("
            "'Redirects occurred; final response statuses cannot establish "
            "authentication-sensitive access.',"
            "'The anonymous request was denied (401/403) and the authenticated request "
            "succeeded (2xx); authentication-sensitive access behavior was "
            "observed.','Both requests received successful (2xx) responses; statuses "
            "alone do not establish authentication requirements.','The anonymous "
            "request succeeded (2xx) and the authenticated request was denied "
            "(401/403); statuses alone do not establish credential validity.','Both "
            "requests were denied (401/403); statuses alone do not establish credential"
            " validity or the access policy.','The response statuses do not establish "
            "authentication-sensitive access behavior.','The HTTP exchange failed; the "
            "authentication access comparison could not complete.',"
            "'Allow includes valid method tokens whose "
            "semantics this module does not assess.','OPTIONS did not include an Allow "
            "header.','OPTIONS included an empty Allow header.','Allow contains malformed "
            "or duplicate method tokens.','The server reported that OPTIONS is "
            "unsupported.','Allow contained valid method tokens; executability was not "
            "tested.','Potentially risky methods were advertised; executability was not "
            "tested.','The relevant response header is absent.','The header contains "
            "invalid syntax or an invalid required directive.','Multiple policy headers "
            "require combined-policy interpretation.','The inspected syntax and required "
            "directives were recognized.','HSTS max-age is zero, which disables this host "
            "policy.','HSTS requires an HTTPS response from a domain host.','This control "
            "is assessed only on HTML or XHTML documents.','The response status or media "
            "type is insufficient for this check.','The effective script source list "
            "explicitly permits broad script execution.','The policy requires deeper "
            "browser or application-context analysis.','The header is absent; browser "
            "defaults and application needs determine impact.','The effective referrer "
            "policy permits full URLs across origins.','The syntax is recognized; feature "
            "allowlists require application context.','This endpoint is outside the module "
            "selection.','This task does not reference a concrete approved GET "
            "endpoint.','The HTTP exchange failed; response configuration could not be "
            "assessed.','The request budget prevented this assessment request.')) AND "
            "(result->>'remediation' IS NULL OR result->>'remediation' IN ('Review route "
            "method configuration and restrict unnecessary advertised methods.','Configure "
            "a valid positive HSTS max-age on HTTPS responses after reviewing host "
            "coverage.','Define and validate a CSP matching the document''s actual script "
            "and resource requirements.','Serve accurate Content-Type values and configure "
            "X-Content-Type-Options as nosniff.','Choose a valid referrer policy that "
            "limits URL disclosure for this application.','Use valid Permissions-Policy "
            "syntax with feature allowlists appropriate to the app.')) AND (NOT result ? "
            "'advertised_methods' OR CASE WHEN jsonb_typeof(result->'advertised_methods') ="
            " 'array' THEN jsonb_array_length(result->'advertised_methods') <= 9 AND "
            'result->\'advertised_methods\' <@ \'["GET", "HEAD", "POST", "PUT", "DELETE", '
            '"CONNECT", "OPTIONS", "TRACE", "PATCH"]\'::jsonb ELSE false END)'
            " AND (result->>'authenticated_http_status' IS NULL OR "
            "(jsonb_typeof(result->'authenticated_http_status') = 'number' AND "
            "result->>'authenticated_http_status' ~ '^[1-5][0-9]{2}$'))",
            name="ck_check_executions_result",
        ),
        Index("ix_check_executions_scan_status", "scan_id", "status"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    project_id: Mapped[UUID] = mapped_column(Uuid)
    target_id: Mapped[UUID] = mapped_column(Uuid)
    scan_id: Mapped[UUID] = mapped_column(Uuid)
    scan_task_id: Mapped[UUID] = mapped_column(Uuid)
    module_id: Mapped[str] = mapped_column(String(63))
    module_version: Mapped[str] = mapped_column(String(20))
    check_key: Mapped[str] = mapped_column(String(63))
    status: Mapped[str] = mapped_column(String(12))
    result: Mapped[dict[str, object]] = mapped_column(JSONB)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ScanExecutionRow(CatalogBase):
    __tablename__ = "scan_executions"
    __table_args__ = (
        ForeignKeyConstraint(
            ("project_id", "target_id", "scan_id"),
            ("scans.project_id", "scans.target_id", "scans.id"),
            name="fk_scan_executions_scan",
            ondelete="RESTRICT",
        ),
        CheckConstraint("requests_used BETWEEN 0 AND 10000", name="ck_execution_requests"),
        CheckConstraint(
            "(owner_token IS NULL AND acquired_at IS NULL AND heartbeat_at IS NULL "
            "AND expires_at IS NULL) OR (owner_token IS NOT NULL AND acquired_at IS NOT NULL "
            "AND heartbeat_at IS NOT NULL AND expires_at IS NOT NULL "
            "AND heartbeat_at >= acquired_at AND expires_at > heartbeat_at)",
            name="ck_execution_lease",
        ),
        Index("ix_scan_executions_expiry", "expires_at"),
    )

    scan_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    project_id: Mapped[UUID] = mapped_column(Uuid)
    target_id: Mapped[UUID] = mapped_column(Uuid)
    owner_token: Mapped[UUID | None] = mapped_column(Uuid)
    acquired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    authorization_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cancel_requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    requests_used: Mapped[int] = mapped_column(SmallInteger, server_default="0")
