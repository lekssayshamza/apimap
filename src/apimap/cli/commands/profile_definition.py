"""Strict JSON file intake at the profile CLI boundary."""

import json
import os
import stat
from pathlib import Path
from typing import NoReturn

from pydantic import ValidationError

from apimap.domain.assessment.profiles import ProfileDefinition
from apimap.shared.exceptions import InputError

MAX_PROFILE_FILE_BYTES = 256 * 1024


def _unique_members(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise InputError("Profile definition JSON contains a duplicate object member.")
    return result


def _reject_non_integers(_value: str) -> NoReturn:
    raise InputError("Profile definition JSON accepts integer numbers only.")


def read_profile_definition(path: Path) -> ProfileDefinition:
    try:
        # Nonblocking open lets us reject FIFOs before reading from them.
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise InputError("Profile definitions must be read from a regular local file.")
            raw = source.read(MAX_PROFILE_FILE_BYTES + 1)
    except OSError:
        raise InputError("Could not read the profile definition file.") from None
    if len(raw) > MAX_PROFILE_FILE_BYTES:
        raise InputError("Profile definition files may contain at most 256 KiB.")
    try:
        data = raw.decode("utf-8")
        fields = json.loads(
            data,
            object_pairs_hook=_unique_members,
            parse_float=_reject_non_integers,
            parse_constant=_reject_non_integers,
        )
    except (ValueError, RecursionError):
        raise InputError("Profile definitions require well-formed UTF-8 JSON.") from None
    if not isinstance(fields, dict) or not isinstance(fields.get("settings"), dict):
        raise InputError("Profile definitions require a JSON object with settings.")
    if type(fields["settings"].get("max_risk")) is not int:
        raise InputError("The profile maximum risk must be an integer.")
    try:
        # Validate the original JSON so the existing strict schema handles UUIDs and tuples.
        return ProfileDefinition.model_validate_json(data)
    except ValidationError:
        raise InputError("Profile definition does not match its schema or bounds.") from None
