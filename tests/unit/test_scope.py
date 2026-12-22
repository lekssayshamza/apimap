"""Offline URL normalization and scope policy regression tests."""

import socket
from dataclasses import replace
from datetime import UTC, datetime
from uuid import uuid4

import pytest

from apimap.domain.catalog import Status, Target, project_slug, validate_name
from apimap.domain.scope import (
    Category,
    Effect,
    Policy,
    ScopeRule,
    TargetScope,
    evaluate_scope,
    normalize_pattern,
)
from apimap.domain.urls import InvalidURL, parse_url


def scope(root: str = "https://api.example.com", *, subdomains: bool = False) -> TargetScope:
    now = datetime.now(UTC)
    target = Target(
        uuid4(),
        uuid4(),
        "API",
        parse_url(root, target_root=True),
        None,
        Status.ACTIVE,
        subdomains,
        now,
        now,
        None,
    )
    return TargetScope(target, Status.ACTIVE, ())


def with_rule(
    snapshot: TargetScope,
    effect: Effect,
    category: Category,
    pattern: str,
    *,
    enabled: bool = True,
) -> TargetScope:
    rule = ScopeRule(
        uuid4(),
        snapshot.target.project_id,
        snapshot.target.id,
        effect,
        category,
        normalize_pattern(category, pattern),
        enabled,
        datetime.now(UTC),
        None,
    )
    return replace(snapshot, rules=(*snapshot.rules, rule))


@pytest.mark.parametrize(
    ("url", "normal"),
    [
        ("HTTPS://API.EXAMPLE.COM.:0443/users", "https://api.example.com/users"),
        ("https://bücher.example:8443/%7e/café", "https://xn--bcher-kva.example:8443/~/caf%C3%A9"),
        ("https://faß.example", "https://xn--fa-hia.example/"),
        ("http://192.0.2.8.:80/", "http://192.0.2.8/"),
        ("https://[2001:0DB8:0:0::5]:8443/v1", "https://[2001:db8::5]:8443/v1"),
        ("https://api.example.com", "https://api.example.com/"),
        (
            "https://api.example.com/v1?format=json&items=%2F",
            "https://api.example.com/v1?format=json&items=%2F",
        ),
    ],
)
def test_normalization(url: str, normal: str) -> None:
    assert parse_url(url).text == normal
    assert parse_url(normal).text == normal


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/hosts",
        "ftp://api.example.com/v1",
        "javascript:example",
        "https:/api.example.com",
        "https://api.example.com@other.example.com/",
        "https://u:p@api.example.com/",
        "https://api%2eexample.com/",
        "https://api.example.com\\@other.example/",
        "https://api.example.com:/",
        "https://api.example.com:0/",
        "https://api.example.com:65536/",
        "https://api.example.com:abc/",
        "https://[2001:db8::5]unexpected/",
        "https://2001:db8::5/",
        "https://[fe80::1%25eth0]/",
        "https://api..example.com/",
        "https://api.example.com../",
        "https://-api.example.com/",
        "https://api_example.com/",
        "https://127.1/",
        "https://0x7f000001/",
        "https://2130706433/",
        "https://127.000.000.001/",
        "https://\uff11\uff12\uff17.\uff10.\uff10.\uff11/",
        "https://api.example.com/a/../admin",
        "https://api.example.com/a/%2E%2e/admin",
        "https://api.example.com/a/%252e%252e",
        "https://api.example.com/a%2Fadmin",
        "https://api.example.com/a%5Cadmin",
        "https://api.example.com/a//admin",
        "https://api.example.com/a;parameter",
        "https://api.example.com/a%3Bparameter",
        "https://api.example.com/%FF",
        "https://api.example.com/%2",
        "https://api.example.com/%00",
        "https://api.example.com/\uff05",
        "https://api.example.com/#intro",
        "https://api.example.com/has space",
        " https://api.example.com/",
        "https://api.example.com/\nabc",
        "https://api.example.com/?bad=%X",
    ],
)
def test_malformed_or_ambiguous_urls_have_safe_denials(url: str) -> None:
    result = evaluate_scope(scope(), url)
    assert not result.allowed
    assert result.policy == Policy.INVALID_URL
    assert result.normalized_url is None
    assert url not in result.reason


def test_preview_does_not_resolve_or_open_sockets(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("Scope evaluation tried to open a socket or resolve a hostname")

    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    snapshot = scope()
    verdict = evaluate_scope(snapshot, "https://API.EXAMPLE.COM./users")
    assert verdict.allowed and verdict.policy == Policy.ROOT_HOST
    assert verdict.target_id == snapshot.target.id
    assert verdict.normalized_url == "https://api.example.com/users"
    assert (
        evaluate_scope(snapshot, "https://staging.api.example.com/users").policy
        == Policy.HOST_NOT_ALLOWED
    )


@pytest.mark.parametrize(
    ("host", "allowed"),
    [
        ("staging.api.example.com", True),
        ("a.b.api.example.com", True),
        ("evil-api.example.com", False),
        ("api.example.com.evil.example", False),
        ("www.example.com", False),
        ("example.com", False),
    ],
)
def test_subdomains_require_a_real_label_boundary(host: str, allowed: bool) -> None:
    assert evaluate_scope(scope(subdomains=True), f"https://{host}/").allowed is allowed


def test_ip_literals_and_idna_are_compared_as_canonical_hosts() -> None:
    assert evaluate_scope(
        scope("https://bücher.example"), "https://XN--BCHER-KVA.EXAMPLE./"
    ).allowed
    assert not evaluate_scope(scope("https://faß.example"), "https://fass.example/").allowed
    assert evaluate_scope(scope("https://192.0.2.8"), "https://192.0.2.8/").allowed
    assert not evaluate_scope(
        scope("https://192.0.2.8", subdomains=True), "https://host.192.0.2.8/"
    ).allowed
    assert evaluate_scope(scope("https://[2001:db8::8]"), "https://[2001:0DB8:0:0::8]/").allowed
    assert not evaluate_scope(scope("https://[2001:db8::8]"), "https://[2001:db8::9]/").allowed


def test_allow_rules_do_not_expand_scheme_or_port() -> None:
    snapshot = with_rule(
        scope("https://api.example.com:8443"), Effect.ALLOW, Category.HOST, "Staging.Example.Com."
    )
    assert evaluate_scope(snapshot, "https://staging.example.com:8443").policy == Policy.HOST_RULE
    for url in (
        "https://staging.example.com",
        "http://staging.example.com:8443",
        "https://api.example.com",
    ):
        assert evaluate_scope(snapshot, url).policy == Policy.ORIGIN_MISMATCH


def test_exclusions_override_explicit_allows_and_host_exclusion_wins_ties() -> None:
    snapshot = with_rule(
        scope(subdomains=True), Effect.ALLOW, Category.HOST, "internal.api.example.com"
    )
    snapshot = with_rule(snapshot, Effect.ALLOW, Category.PATH, "/admin")
    snapshot = with_rule(snapshot, Effect.EXCLUDE, Category.PATH, "/admin/")
    snapshot = with_rule(snapshot, Effect.EXCLUDE, Category.HOST, "internal.api.example.com")
    host = evaluate_scope(snapshot, "https://internal.api.example.com/admin/users")
    path = evaluate_scope(snapshot, "https://api.example.com/admin/users")
    assert (host.allowed, host.policy, host.rule) == (
        False,
        Policy.HOST_EXCLUSION,
        snapshot.rules[-1],
    )
    assert (path.allowed, path.policy, path.rule) == (
        False,
        Policy.PATH_EXCLUSION,
        snapshot.rules[-2],
    )
    assert not evaluate_scope(snapshot, "https://internal.api.example.com/other").allowed


def test_path_policy_is_segment_bounded_and_more_specific_matches_are_reported() -> None:
    original = scope("https://api.example.com/v1")
    assert evaluate_scope(original, "https://api.example.com/v1/users").allowed
    assert not evaluate_scope(original, "https://api.example.com/v10").allowed
    snapshot = with_rule(original, Effect.ALLOW, Category.PATH, "/v2/")
    snapshot = with_rule(snapshot, Effect.ALLOW, Category.PATH, "/v2/admin")
    assert not evaluate_scope(snapshot, "https://api.example.com/v1").allowed
    verdict = evaluate_scope(snapshot, "https://api.example.com/v2/admin/user")
    assert verdict.allowed and verdict.rule == snapshot.rules[-1]
    snapshot = with_rule(snapshot, Effect.EXCLUDE, Category.PATH, "/v2/admin/")
    assert not evaluate_scope(snapshot, "https://api.example.com/v2/%61dmin/").allowed
    assert evaluate_scope(snapshot, "https://api.example.com/v2/administrator").allowed


def test_disabled_foreign_and_archived_rule_contexts() -> None:
    snapshot = with_rule(scope(), Effect.EXCLUDE, Category.HOST, "api.example.com", enabled=False)
    assert evaluate_scope(snapshot, "https://api.example.com").allowed
    assert (
        evaluate_scope(
            replace(snapshot, project_status=Status.ARCHIVED), "https://api.example.com"
        ).policy
        == Policy.INACTIVE
    )
    assert (
        evaluate_scope(
            replace(snapshot, target=replace(snapshot.target, status=Status.ARCHIVED)),
            "https://api.example.com",
        ).policy
        == Policy.INACTIVE
    )
    other = replace(snapshot.rules[0], project_id=uuid4())
    assert (
        evaluate_scope(replace(snapshot, rules=(other,)), "https://api.example.com").policy
        == Policy.INVALID_SCOPE
    )


@pytest.mark.parametrize(
    ("category", "pattern"),
    [
        (Category.HOST, "*.example.com"),
        (Category.HOST, "https://api.example.com"),
        (Category.HOST, "example.com:443"),
        (Category.PATH, "relative"),
        (Category.PATH, "/admin?query"),
        (Category.PATH, "/admin/../other"),
        (Category.PATH, "/%2fadmin"),
    ],
)
def test_invalid_scope_patterns(category: Category, pattern: str) -> None:
    with pytest.raises(InvalidURL):
        normalize_pattern(category, pattern)


def test_name_and_slug_validation() -> None:
    assert validate_name(" Café ") == "Café"
    assert project_slug("Café / Payments") == "cafe-payments"
    assert project_slug("项目", "example") == "example"
    for slug in ("UPPER", "with spaces", "-start", "end-", str(uuid4())):
        with pytest.raises(ValueError):
            project_slug("Project", slug)
    for name in ("", "  ", "wrong\x1b", "a" * 121):
        with pytest.raises(ValueError):
            validate_name(name)
    with pytest.raises(ValueError):
        validate_name(str(uuid4()), target=True)
    with pytest.raises(InvalidURL):
        parse_url("https://api.example.com/?key=sensitive", target_root=True)
