"""Endpoint identity and scope approval policy with no persistence or network."""

from dataclasses import replace

import pytest
from test_scope import scope, with_rule

from apimap.domain.catalog import Status
from apimap.domain.endpoints import (
    EndpointKey,
    Method,
    endpoint_scope,
    normalize_endpoint_path,
    public_label,
)
from apimap.domain.scope import Category, Effect, Policy
from apimap.domain.urls import InvalidURL


@pytest.mark.parametrize(
    ("value", "method"),
    [
        ("geT", Method.GET),
        ("HEAD", Method.HEAD),
        ("post", Method.POST),
        ("OPTIONS", Method.OPTIONS),
        ("TRACE", Method.TRACE),
        ("connect", Method.CONNECT),
    ],
)
def test_standard_methods(value: str, method: Method) -> None:
    assert EndpointKey.normalize(value, "/users").method is method


@pytest.mark.parametrize(
    "value", ["", " GET ", "GET\n", "G ET", "BREW", "get?", "\uff27\uff25\uff34"]
)
def test_invalid_methods(value: str) -> None:
    with pytest.raises(ValueError, match="HTTP method"):
        EndpointKey.normalize(value, "/")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("/", "/"),
        ("/users/", "/users/"),
        ("/users/{userId}", "/users/{userId}"),
        ("/%75sers/{id}/files/{file}.json", "/users/{id}/files/{file}.json"),
        ("/caf%C3%a9/{id}_{rev}", "/caf%C3%A9/{id}_{rev}"),
        ("/café/{id}", "/caf%C3%A9/{id}"),
    ],
)
def test_safe_endpoint_path_normalization(value: str, expected: str) -> None:
    assert normalize_endpoint_path(value) == expected
    assert normalize_endpoint_path(expected) == expected


@pytest.mark.parametrize(
    "path",
    [
        "",
        "users",
        "https://example.test/users",
        "//example.test/users",
        "/a//b",
        "/users?name=test",
        "/users#main",
        "/../users",
        "/./users",
        "/files/%2e%2e",
        "/files%2Fadmin",
        "/files%5cadmin",
        "/%252e%252e",
        "/a;b",
        "/a\\b",
        "/a\x00b",
        "/{a b}",
        "/{{a}}",
        "/{a",
        "/a}",
        "/{}",
        "/{a/b}",
        "/%7bid%7d",
        "/%FF",
        "/files/%",
        "/" + "x" * 2048,
    ],
)
def test_ambiguous_endpoint_paths_fail(path: str) -> None:
    with pytest.raises(InvalidURL):
        normalize_endpoint_path(path)


def test_identity_preserves_methods_case_sensitive_paths_templates_and_trailing_slashes() -> None:
    original = EndpointKey.normalize("get", "/users")
    assert original == EndpointKey.normalize("GET", "/%75sers")
    assert original != EndpointKey.normalize("GET", "/users/")
    assert original != EndpointKey.normalize("GET", "/Users")
    assert original != EndpointKey.normalize("POST", "/users")
    assert EndpointKey.normalize("GET", "/users/{id}") != EndpointKey.normalize(
        "GET", "/users/{name}"
    )


def test_scope_checks_real_routes_and_all_template_expansions() -> None:
    snapshot = scope("https://api.example.test/v1")
    template = EndpointKey.normalize("GET", "/v1/users/{userId}")
    assert endpoint_scope(snapshot, template).allowed
    assert (
        endpoint_scope(snapshot, EndpointKey.normalize("GET", "/v10/users")).policy
        == Policy.PATH_NOT_ALLOWED
    )

    excluded = with_rule(snapshot, Effect.EXCLUDE, Category.PATH, "/v1/users/root")
    result = endpoint_scope(excluded, template)
    assert not result.allowed and result.policy == Policy.PATH_EXCLUSION
    assert endpoint_scope(excluded, EndpointKey.normalize("GET", "/v1/users/basic")).allowed

    excluded_child = with_rule(snapshot, Effect.EXCLUDE, Category.PATH, "/v1/users/root/deep")
    assert endpoint_scope(excluded_child, template).allowed
    allowed_narrow = with_rule(snapshot, Effect.ALLOW, Category.PATH, "/v1/users/self")
    assert not endpoint_scope(allowed_narrow, template).allowed
    assert endpoint_scope(allowed_narrow, EndpointKey.normalize("GET", "/v1/users/self")).allowed
    assert (
        endpoint_scope(replace(snapshot, project_status=Status.ARCHIVED), template).policy
        == Policy.INACTIVE
    )


def test_public_labels_do_not_echo_credentials() -> None:
    assert public_label(" List users ", limit=32) == "List users"
    for value in (
        "password=hiddenmarker",
        "Bearer hiddenmarker",
        "https://user:hiddenmarker@example.test",
    ):
        with pytest.raises(ValueError) as error:
            public_label(value, limit=120)
        assert "hiddenmarker" not in str(error.value)
