"""Local OpenAPI projection, safe parsing, and reference handling."""

import json
import os
import socket
from pathlib import Path

import pytest

from apimap.domain.endpoints import Method, ParameterLocation
from apimap.infrastructure.openapi import load_openapi
from apimap.infrastructure.openapi_document import MAX_FILE_BYTES
from apimap.shared.exceptions import InputError


def document(paths: dict[str, object], *, version: str = "3.1.0") -> dict[str, object]:
    return {"openapi": version, "info": {"title": "Example API", "version": "1"}, "paths": paths}


def write_json(tmp_path: Path, contents: object) -> Path:
    filename = tmp_path / "api.json"
    filename.write_text(json.dumps(contents), encoding="utf-8")
    return filename


@pytest.mark.parametrize("version", ["3.0.4", "3.1.2"])
def test_projects_operation_metadata_without_secret_values(tmp_path: Path, version: str) -> None:
    contents = document(
        {
            "/users/{id}": {
                "servers": [{"url": "https://user:marker@example.test/alternate"}],
                "parameters": [
                    {"name": "id", "in": "path", "required": True},
                    {"name": "page", "in": "query", "required": True, "example": "marker"},
                ],
                "get": {
                    "summary": "Get user",
                    "operationId": "getUser",
                    "tags": ["users", "users", "token=marker"],
                    "deprecated": True,
                    "parameters": [
                        {"name": "page", "in": "query"},
                        {"name": "x-client", "in": "header", "schema": {"default": "marker"}},
                        {"name": "locale", "in": "cookie"},
                        {"name": "Authorization", "in": "header", "example": "Bearer marker"},
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json; charset=utf-8": {
                                "schema": {
                                    "$ref": "#/components/schemas/CreateUser",
                                    "default": "marker",
                                },
                                "example": {"password": "marker"},
                            },
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "marker",
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        },
                        "4XX": {"description": "marker"},
                    },
                    "security": [{"SecretScheme": []}],
                },
                "delete": {"responses": {"204": {}}},
            },
        },
        version=version,
    )
    bundle = load_openapi(write_json(tmp_path, contents))
    assert bundle.discovered == 2 and bundle.duplicates == 0 and not bundle.issues
    entry, deletion = bundle.registrations
    operation = entry.operation
    assert operation.key.path == "/users/{id}" and operation.key.method is Method.GET
    assert deletion.operation.key.method is Method.DELETE
    assert operation.summary == "Get user" and operation.operation_id == "getUser"
    metadata = operation.metadata
    assert metadata is not None and metadata.deprecated and metadata.tags == ("users",)
    parameters = {
        (parameter.location, parameter.name): parameter for parameter in metadata.parameters
    }
    assert set(parameters) == {
        (ParameterLocation.PATH, "id"),
        (ParameterLocation.QUERY, "page"),
        (ParameterLocation.HEADER, "x-client"),
        (ParameterLocation.COOKIE, "locale"),
    }
    assert not parameters[(ParameterLocation.QUERY, "page")].required
    assert metadata.request_body and metadata.request_body.required
    assert metadata.request_body.content[0].schema_ref == "#/components/schemas/CreateUser"
    assert metadata.request_body.content[0].content_type == "application/json"
    assert [item.status for item in metadata.responses] == ["200", "4XX"]
    assert "marker" not in repr(bundle)
    assert entry.sources[0].location == "#/paths/~1users~1%7Bid%7D/get"
    assert len(entry.sources[0].document_hash or "") == 64


def test_yaml_numeric_responses_and_in_document_references(tmp_path: Path) -> None:
    filename = tmp_path / "api.yaml"
    filename.write_text(
        """openapi: 3.0.4
info:
  title: On
  version: '1'
paths:
  /users/{id}:
    $ref: '#/x-paths/users'
x-paths:
  users:
    parameters:
      - $ref: '#/components/parameters/ref~1id'
    post:
      requestBody:
        $ref: '#/components/requestBodies/body'
      responses:
        200:
          $ref: '#/components/responses/success'
components:
  parameters:
    ref/id:
      name: id
      in: path
      required: true
  requestBodies:
    body:
      content:
        application/json:
          schema:
            $ref: '#/components/schemas/Tree'
  responses:
    success:
      content:
        application/json:
          example: 2026-12-22
  schemas:
    Tree:
      properties:
        children:
          $ref: '#/components/schemas/Tree'
""",
        encoding="utf-8",
    )
    bundle = load_openapi(filename)
    assert not bundle.issues
    (entry,) = bundle.registrations
    assert entry.sources[0].document_title == "On"
    metadata = entry.operation.metadata
    assert metadata is not None and metadata.parameters[0].name == "id"
    assert (
        metadata.request_body
        and metadata.request_body.content[0].schema_ref == "#/components/schemas/Tree"
    )
    assert metadata.responses[0].status == "200"


def test_mixed_operations_and_canonical_alias_provenance(tmp_path: Path) -> None:
    bundle = load_openapi(
        write_json(
            tmp_path,
            document(
                {
                    "/users": {"get": {"summary": "First"}, "post": False},
                    "/%75sers": {"get": {"summary": "Duplicate"}},
                    "/a/../private-marker": {"get": {}},
                    "/ignored": {"parameters": [], "x-logo": "marker"},
                    "/unsupported": {"connect": {}},
                }
            ),
        )
    )
    assert bundle.discovered == 5 and bundle.duplicates == 1
    (entry,) = bundle.registrations
    assert entry.operation.summary == "First" and len(entry.sources) == 2
    assert len({record.identifier for record in entry.sources}) == 2
    assert len(bundle.issues) == 3 and "private-marker" not in repr(bundle.issues)


def test_unresolved_and_circular_refs_never_open_other_files_or_use_network(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    contents = document(
        {
            "/local-file": {"$ref": "../secret-file.json#/paths"},
            "/remote": {"get": {"responses": {"200": {"$ref": "https://example.test/secret"}}}},
            "/cycle": {"get": {"parameters": [{"$ref": "#/components/parameters/a"}]}},
            "/missing": {"get": {"parameters": [{"$ref": "#/components/parameters/none"}]}},
            "/schema": {
                "get": {
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "https://example.test/secret"}
                                },
                            }
                        }
                    }
                }
            },
            "/valid": {"get": {}},
        }
    )
    contents["components"] = {
        "parameters": {
            "a": {"$ref": "#/components/parameters/b"},
            "b": {"$ref": "#/components/parameters/a"},
        }
    }
    filename = write_json(tmp_path, contents)
    real_open = os.open
    opened: list[Path] = []

    def guarded_open(path: Path, flags: int) -> int:
        opened.append(path)
        assert path == filename
        return real_open(path, flags)

    def prohibit(*_: object, **__: object) -> None:
        pytest.fail("The OpenAPI importer attempted a network operation")

    with monkeypatch.context() as patch:
        patch.setattr(os, "open", guarded_open)
        patch.setattr(socket, "getaddrinfo", prohibit)
        patch.setattr(socket, "socket", prohibit)
        result = load_openapi(filename)
    assert opened == [filename]
    assert len(result.registrations) == 1 and len(result.issues) == 5
    reasons = " ".join(issue.reason for issue in result.issues)
    assert "Circular" in reasons and "could not be resolved" in reasons
    assert "secret" not in reasons


@pytest.mark.parametrize(
    ("suffix", "content", "expected"),
    [
        (".json", '{"marker":', "Malformed OpenAPI JSON"),
        (".yaml", "marker: [", "Malformed OpenAPI YAML"),
        (".yaml", "", "must be an object"),
        (".json", "[]", "must be an object"),
        (".json", '{"openapi":"2.0","info":{},"paths":{}}', "Only OpenAPI"),
        (".json", '{"openapi":"3.2.0","info":{},"paths":{}}', "Only OpenAPI"),
        (
            ".json",
            '{"openapi":"3.0.0","info":{"title":"x","version":"1"},"paths":[]}',
            "must be an object",
        ),
        (".json", '{"marker":1,"marker":2}', "Duplicate mapping key"),
        (".yaml", "marker: 1\nmarker: 2\n", "Duplicate mapping key"),
        (".yaml", "marker: !!python/object/apply:builtins.int [1]", "unsupported tag"),
        (".yaml", "marker: &x [ *x ]", "aliases"),
    ],
)
def test_unreadable_unsupported_or_unsafe_documents(
    tmp_path: Path, suffix: str, content: str, expected: str
) -> None:
    filename = tmp_path / f"api{suffix}"
    filename.write_text(content, encoding="utf-8")
    with pytest.raises(InputError, match=expected) as error:
        load_openapi(filename)
    assert "marker" not in str(error.value)


def test_empty_inventory_and_file_restrictions(tmp_path: Path) -> None:
    assert load_openapi(write_json(tmp_path, document({}))).registrations == ()
    filename = tmp_path / "large.yml"
    with filename.open("wb") as stream:
        stream.truncate(MAX_FILE_BYTES + 1)
    with pytest.raises(InputError, match="2 MiB"):
        load_openapi(filename)
    filename.write_bytes(b"openapi: \xff")
    with pytest.raises(InputError, match="UTF-8"):
        load_openapi(filename)
    (tmp_path / "link").symlink_to(filename)
    with pytest.raises(InputError, match="regular local"):
        load_openapi(tmp_path / "link")
    os.mkfifo(tmp_path / "pipe")
    with pytest.raises(InputError, match="regular local"):
        load_openapi(tmp_path / "pipe")
    with pytest.raises(InputError, match="local filesystem"):
        load_openapi(Path("https://example.test/openapi.yaml"))
