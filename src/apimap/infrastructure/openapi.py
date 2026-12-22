"""Project supported OpenAPI operations into bounded endpoint registrations."""

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

from pydantic import ValidationError

from apimap.domain.endpoints import (
    EndpointKey,
    Media,
    Method,
    Operation,
    OperationMetadata,
    Parameter,
    ParameterLocation,
    Registration,
    RequestBody,
    Response,
    SourceRecord,
    SourceType,
    public_label,
)
from apimap.domain.urls import InvalidURL
from apimap.infrastructure.openapi_document import (
    DocumentProblem,
    References,
    object_value,
    read_document,
)
from apimap.shared.exceptions import InputError

_MAX_OPERATIONS = 2_000
_METHODS = {method.value.lower() for method in Method if method != Method.CONNECT}
_SCHEMA_REF = re.compile(r"#/components/schemas/[A-Za-z0-9_.-]+")


@dataclass(frozen=True)
class ImportIssue:
    location: str
    reason: str


@dataclass(frozen=True)
class OpenAPIImport:
    discovered: int
    duplicates: int
    registrations: tuple[Registration, ...]
    issues: tuple[ImportIssue, ...]


def _label(value: object, limit: int) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return public_label(value, limit=limit)
    except ValueError:
        return None


def _flag(node: dict[str, object], key: str) -> bool:
    value = node.get(key, False)
    if not isinstance(value, bool):
        raise DocumentProblem(f"Operation metadata field {key} must be true or false.")
    return value


def _schema_ref(schema: object) -> str | None:
    # Schema bodies and nested references never enter the inventory.
    if not isinstance(schema, dict) or "$ref" not in schema:
        return None
    ref = schema["$ref"]
    if not isinstance(ref, str) or not ref.startswith("#/"):
        raise DocumentProblem("External or malformed schema reference is unsupported.")
    if len(ref) <= 240 and _SCHEMA_REF.fullmatch(ref):
        return ref
    return None


def _content(node: dict[str, object]) -> tuple[Media, ...]:
    result: dict[str, Media] = {}
    for name, value in object_value(node.get("content", {}), "Content").items():
        item = object_value(value, "Media entry")
        media = name.partition(";")[0].strip().lower()
        if media not in result:
            result[media] = Media(content_type=media, schema_ref=_schema_ref(item.get("schema")))
    return tuple(result.values())


def _parameters(raw: object, refs: References) -> dict[tuple[ParameterLocation, str], Parameter]:
    if not isinstance(raw, list) or len(raw) > 128:
        raise DocumentProblem("Parameters must be an array of at most 128 entries per level.")
    result: dict[tuple[ParameterLocation, str], Parameter] = {}
    for value in raw:
        item = refs.resolve(value, "Parameter")
        name = item.get("name")
        location = item.get("in")
        if (
            not isinstance(name, str)
            or not isinstance(location, str)
            or location not in ParameterLocation
        ):
            raise DocumentProblem("A parameter needs a name and a supported location.")
        kind = ParameterLocation(location)
        if kind == ParameterLocation.HEADER and name.lower() in {
            "accept",
            "content-type",
            "authorization",
            "proxy-authorization",
            "cookie",
        }:
            continue
        required = _flag(item, "required")
        if kind == ParameterLocation.PATH and not required:
            raise DocumentProblem("Declared path parameters must be required.")
        identity = (kind, name.lower() if kind == ParameterLocation.HEADER else name)
        if identity in result:
            raise DocumentProblem("Duplicate parameter name and location at the same level.")
        result[identity] = Parameter(
            name=name,
            location=kind,
            required=required,
            schema_ref=_schema_ref(item.get("schema")),
        )
    return result


def _operation(
    key: EndpointKey, node: dict[str, object], item: dict[str, object], refs: References
) -> Operation:
    parameters = _parameters(item.get("parameters", []), refs)
    parameters.update(_parameters(node.get("parameters", []), refs))
    tags = node.get("tags", [])
    if not isinstance(tags, list) or any(not isinstance(tag, str) for tag in tags):
        raise DocumentProblem("Tags must be an array of strings.")
    body = None
    if "requestBody" in node:
        request = refs.resolve(node["requestBody"], "Request body")
        body = RequestBody(required=_flag(request, "required"), content=_content(request))
    responses = tuple(
        Response(status=code, content=_content(refs.resolve(value, "Response")))
        for code, value in object_value(node.get("responses", {}), "Responses").items()
        if not code.startswith("x-")
    )
    return Operation(
        key,
        _label(node.get("summary"), 512),
        _label(node.get("operationId"), 256),
        OperationMetadata(
            parameters=tuple(parameters.values()),
            request_body=body,
            responses=responses,
            tags=tuple(dict.fromkeys(text for tag in tags if (text := _label(tag, 120)))),
            deprecated=_flag(node, "deprecated"),
        ),
    )


def _source(raw_path: str, method: str, digest: str, info: dict[str, object]) -> SourceRecord:
    token = raw_path.replace("~", "~0").replace("/", "~1")
    pointer = "#/paths/" + quote(token, safe="~") + "/" + method
    identity = hashlib.sha256((digest + ":" + pointer).encode("ascii")).hexdigest()
    return SourceRecord(
        SourceType.OPENAPI,
        identity,
        pointer,
        digest,
        _label(info.get("title"), 256),
        _label(info.get("version"), 128),
    )


def _extract(root: dict[str, object], digest: str) -> OpenAPIImport:
    version = root.get("openapi")
    if not isinstance(version, str) or not re.fullmatch(r"3\.[01]\.[0-9]+", version):
        raise DocumentProblem("Only OpenAPI 3.0.x and 3.1.x documents are supported.")
    info = object_value(root.get("info"), "OpenAPI info")
    if not isinstance(info.get("title"), str) or not isinstance(info.get("version"), str):
        raise DocumentProblem("OpenAPI info requires a title and a version string.")
    fallback: dict[str, object] | None = {} if version.startswith("3.1.") else None
    paths = object_value(root.get("paths", fallback), "OpenAPI paths")
    if len(paths) > _MAX_OPERATIONS:
        raise DocumentProblem("The OpenAPI paths object exceeds the 2000-entry limit.")
    refs = References(root)
    grouped: dict[EndpointKey, tuple[Operation, list[SourceRecord]]] = {}
    issues: list[ImportIssue] = []
    discovered = duplicates = 0
    for index, (raw_path, value) in enumerate(paths.items(), 1):
        if raw_path.startswith("x-"):
            continue
        path_label = f"Path entry {index}"
        try:
            item = refs.resolve(value, "Path item")
        except DocumentProblem as error:
            issues.append(ImportIssue(path_label, str(error)))
            continue
        for method, node in item.items():
            if method.lower() not in _METHODS | {"connect"}:
                continue
            discovered += 1
            if discovered > _MAX_OPERATIONS:
                raise DocumentProblem("The document exceeds the 2000-operation import limit.")
            location = f"{path_label}, operation {discovered}"
            try:
                if method not in _METHODS:
                    raise DocumentProblem("Unsupported OpenAPI method or method casing.")
                key = EndpointKey.normalize(method, raw_path)
                location = f"{path_label}, {key.method} operation {discovered}"
                operation = _operation(key, object_value(node, "Operation"), item, refs)
            except ValidationError:
                issues.append(
                    ImportIssue(location, "Operation metadata has an unsupported shape or size.")
                )
                continue
            except (DocumentProblem, InvalidURL) as error:
                issues.append(ImportIssue(location, str(error)))
                continue
            source = _source(raw_path, method, digest, info)
            if key in grouped:
                duplicates += 1
                grouped[key][1].append(source)
            else:
                grouped[key] = (operation, [source])
    registrations = tuple(
        Registration(operation, tuple(sources)) for operation, sources in grouped.values()
    )
    return OpenAPIImport(discovered, duplicates, registrations, tuple(issues))


def load_openapi(path: Path) -> OpenAPIImport:
    data, digest = read_document(path)
    try:
        return _extract(object_value(data, "OpenAPI document"), digest)
    except DocumentProblem as error:
        raise InputError(str(error)) from None
