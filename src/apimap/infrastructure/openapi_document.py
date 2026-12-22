"""Read bounded local OpenAPI documents and resolve in-document JSON pointers."""

import hashlib
import json
import os
import re
import stat
from collections.abc import Hashable, Iterator
from pathlib import Path
from urllib.parse import unquote

import yaml
from yaml.events import AliasEvent
from yaml.nodes import MappingNode, Node, ScalarNode

from apimap.shared.exceptions import InputError

MAX_FILE_BYTES = 2 * 1024 * 1024
_BAD_ESCAPE = re.compile(r"%(?![A-Fa-f0-9]{2})")
_BAD_POINTER_TOKEN = re.compile(r"~(?![01])")


class DocumentProblem(ValueError):
    """A parsing or validation error whose message contains no source values."""


class _OpenAPILoader(yaml.SafeLoader):
    """Bound YAML construction and reject aliases, duplicate keys, and non-JSON tags."""

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._depth = 0
        self._nodes = 0
        # Resolve YAML 1.2-style booleans and keep date strings as data.
        self.yaml_implicit_resolvers = {
            first: [
                (tag, regex)
                for tag, regex in resolvers
                if tag not in {"tag:yaml.org,2002:bool", "tag:yaml.org,2002:timestamp"}
            ]
            for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
        }
        for first in "tTfF":
            self.yaml_implicit_resolvers.setdefault(first, []).append(
                (
                    "tag:yaml.org,2002:bool",
                    re.compile(r"^(?:true|false|True|False|TRUE|FALSE)$"),
                )
            )

    def compose_node(self, parent: Node | None, index: int) -> Node:
        if self.check_event(AliasEvent):
            raise DocumentProblem("YAML aliases and merge keys are unsupported.")
        self._nodes += 1
        if self._depth >= 64 or self._nodes > 100_000:
            raise DocumentProblem("YAML nesting or node count exceeds the import limit.")
        self._depth += 1
        try:
            node = super().compose_node(parent, index)
        finally:
            self._depth -= 1
        if node is None or node.tag not in {
            "tag:yaml.org,2002:map",
            "tag:yaml.org,2002:seq",
            "tag:yaml.org,2002:str",
            "tag:yaml.org,2002:null",
            "tag:yaml.org,2002:bool",
            "tag:yaml.org,2002:int",
            "tag:yaml.org,2002:float",
        }:
            raise DocumentProblem("YAML contains an unsupported tag or merge key.")
        return node

    def construct_mapping(self, node: MappingNode, deep: bool = False) -> dict[Hashable, object]:
        pairs: list[tuple[str, object]] = []
        for key, value in node.value:
            raw: object
            if isinstance(key, ScalarNode) and key.tag == "tag:yaml.org,2002:int":
                # Keep the token spelling for unquoted response keys.
                raw = key.value
            else:
                raw = self.construct_object(key, deep=deep)
            if not isinstance(raw, str):
                raise DocumentProblem("OpenAPI mapping keys must be strings.")
            pairs.append((raw, self.construct_object(value, deep=deep)))
        result: dict[Hashable, object] = {}
        result.update(_unique_mapping(pairs))
        return result


def _unique_mapping(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise DocumentProblem("Duplicate mapping key in the OpenAPI document.")
        result[key] = value
    return result


def _invalid_constant(_: str) -> object:
    raise DocumentProblem("JSON number must be finite.")


def read_document(path: Path) -> tuple[object, str]:
    """Return the decoded data and a SHA-256 fingerprint of the original bytes."""
    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:/", os.fspath(path)):
        raise InputError("OpenAPI import requires a local filesystem path.")
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise InputError("OpenAPI import requires a regular local file.")
            if info.st_size > MAX_FILE_BYTES:
                raise InputError("The OpenAPI file exceeds the 2 MiB limit.")
            content = stream.read(MAX_FILE_BYTES + 1)
    except (OSError, ValueError):
        raise InputError(
            "Cannot read the OpenAPI file. Use a readable regular local file."
        ) from None
    if len(content) > MAX_FILE_BYTES:
        raise InputError("The OpenAPI file exceeds the 2 MiB limit.")
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise InputError("The OpenAPI file must use UTF-8 encoding.") from None
    suffix = path.suffix.lower()
    try:
        data: object
        if suffix == ".json" or (
            suffix not in {".yaml", ".yml"} and text.lstrip().startswith(("{", "["))
        ):
            data = json.loads(
                text, object_pairs_hook=_unique_mapping, parse_constant=_invalid_constant
            )
        else:
            loader = _OpenAPILoader(text)
            try:
                data = loader.get_single_data()
            finally:
                loader.dispose()
    except DocumentProblem as error:
        raise InputError(str(error)) from None
    except json.JSONDecodeError as error:
        raise InputError(
            f"Malformed OpenAPI JSON at line {error.lineno}, column {error.colno}."
        ) from None
    except yaml.MarkedYAMLError as error:
        mark = error.problem_mark
        message = (
            f"Malformed OpenAPI YAML at line {mark.line + 1}, column {mark.column + 1}."
            if mark
            else "Malformed OpenAPI YAML."
        )
        raise InputError(message) from None
    except (yaml.YAMLError, RecursionError, ValueError, OverflowError):
        raise InputError(
            "The OpenAPI document is malformed or exceeds the parsing limits."
        ) from None
    return data, hashlib.sha256(content).hexdigest()


def object_value(value: object, label: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise DocumentProblem(f"{label} must be an object.")
    return value


class References:
    """Resolve only JSON pointers rooted in one already-loaded document."""

    def __init__(self, root: dict[str, object]) -> None:
        self._root = root

    def _pointer(self, pointer: str) -> Iterator[str]:
        if not pointer.startswith("#/") or len(pointer) > 4096 or _BAD_ESCAPE.search(pointer):
            raise DocumentProblem("Only in-document JSON Pointer references are supported.")
        try:
            fragment = unquote(pointer[2:], errors="strict")
        except UnicodeDecodeError:
            raise DocumentProblem("Reference pointer has invalid UTF-8.") from None
        for token in fragment.split("/"):
            if _BAD_POINTER_TOKEN.search(token):
                raise DocumentProblem("Invalid JSON Pointer escape in a reference.")
            yield token.replace("~1", "/").replace("~0", "~")

    def resolve(self, value: object, label: str) -> dict[str, object]:
        node = object_value(value, label)
        visited: set[str] = set()
        while "$ref" in node:
            ref = node["$ref"]
            if not isinstance(ref, str):
                raise DocumentProblem("A reference must be a string.")
            if ref in visited or len(visited) >= 32:
                raise DocumentProblem("Circular reference or reference chain exceeds 32 hops.")
            if node.keys() - {"$ref", "summary", "description"}:
                raise DocumentProblem(
                    "Reference objects with inline structural fields are unsupported."
                )
            visited.add(ref)
            current: object = self._root
            for token in self._pointer(ref):
                if isinstance(current, dict) and token in current:
                    current = current[token]
                elif (
                    isinstance(current, list)
                    and re.fullmatch(r"0|[1-9][0-9]{0,7}", token)
                    and int(token) < len(current)
                ):
                    current = current[int(token)]
                else:
                    raise DocumentProblem("In-document reference could not be resolved.")
            node = object_value(current, "Reference destination")
        return node
