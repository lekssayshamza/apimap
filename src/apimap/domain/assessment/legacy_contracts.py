"""Released declarations for comparing historical snapshots without full contracts."""

from dataclasses import dataclass
from types import MappingProxyType

from apimap.domain.assessment.modules import (
    Capability,
    EndpointSelectionContract,
    ExecutionContract,
    Mode,
    OptionContract,
    Risk,
    TaskKind,
)


@dataclass(frozen=True, slots=True)
class LegacyContract:
    commit: str
    source_path: str
    contract: ExecutionContract


_ENDPOINTS = OptionContract(
    key="endpoints",
    kind="endpoint-uuids",
    default=(),
    minimum=None,
    maximum=None,
    endpoint_selection=EndpointSelectionContract(version=1, max_items=128, unique=True),
)

# These values describe released declarations. Keep them independent of the live registry.
_CATALOG = MappingProxyType(
    {
        ("http-methods-security-headers", "1.0.0"): LegacyContract(
            commit="a0d1ccad3aabca3f0357df716ef3c3d157e8fa93",
            source_path="src/apimap/assessment/http_security.py",
            contract=ExecutionContract(
                contract_version=1,
                module_id="http-methods-security-headers",
                version="1.0.0",
                modes=(Mode.PASSIVE, Mode.ACTIVE),
                risk=Risk.LOW,
                task_kinds=(TaskKind.ENDPOINT,),
                capabilities=(Capability.APPROVED_ENDPOINTS, Capability.SAFE_HTTP),
                options=(_ENDPOINTS,),
                checks=(
                    "http-methods",
                    "strict-transport-security",
                    "content-security-policy",
                    "x-content-type-options",
                    "referrer-policy",
                    "permissions-policy",
                ),
                requires_authentication=False,
                max_authentication_profiles=None,
            ),
        ),
        ("authentication-access-comparison", "1.0.0"): LegacyContract(
            commit="f5f9afad2689440cd1d3fe8cc931e5fdd9734f4c",
            source_path="src/apimap/assessment/authentication_access.py",
            contract=ExecutionContract(
                contract_version=1,
                module_id="authentication-access-comparison",
                version="1.0.0",
                modes=(Mode.ACTIVE,),
                risk=Risk.LOW,
                task_kinds=(TaskKind.ENDPOINT,),
                capabilities=(
                    Capability.APPROVED_ENDPOINTS,
                    Capability.SAFE_HTTP,
                    Capability.SELECTED_AUTHENTICATION,
                ),
                options=(_ENDPOINTS,),
                checks=("authentication-access-comparison",),
                requires_authentication=True,
                max_authentication_profiles=1,
            ),
        ),
    }
)


def legacy_contract(module_id: str, version: str) -> LegacyContract | None:
    """Return the verified descriptor for an exact module identity, if known."""
    return _CATALOG.get((module_id, version))
