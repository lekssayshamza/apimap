"""Destination policy shared by literal URLs and connector DNS results."""

from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network

_PRIVATE_V4 = tuple(ip_network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
_PRIVATE_V6 = ip_network("fc00::/7")
_LOOPBACK_V4 = ip_network("127.0.0.0/8")
_GLOBAL_UNICAST_V6 = ip_network("2000::/3")

# Denials take precedence over exceptions. Include special-purpose allocations
# even where ipaddress classifies particular addresses as globally reachable.
_DENIED_V4 = tuple(
    ip_network(cidr)
    for cidr in (
        "0.0.0.0/8",
        "100.64.0.0/10",
        "168.63.129.16/32",
        "169.254.0.0/16",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.31.196.0/24",
        "192.52.193.0/24",
        "192.88.99.0/24",
        "192.175.48.0/24",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
)
_DENIED_V6 = tuple(
    ip_network(cidr)
    for cidr in (
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",
        "2620:4f:8000::/48",
        "3fff::/20",
        "fd00:ec2::/32",
        "fd20:ce::/32",
    )
)


class DestinationDenied(ValueError):
    """A connection address is invalid or outside the destination policy."""


def validate_address(
    value: str, *, allow_private_networks: bool, allow_loopback: bool
) -> IPv4Address | IPv6Address:
    """Return the canonical socket address only if the target permits it."""
    try:
        address = ip_address(value)
    except ValueError:
        raise DestinationDenied("Invalid destination address.") from None
    if isinstance(address, IPv6Address):
        if address.scope_id is not None:
            raise DestinationDenied("Scoped IPv6 destinations are prohibited.")
        if address.ipv4_mapped is not None:
            address = address.ipv4_mapped

    if isinstance(address, IPv4Address):
        if any(address in net for net in _DENIED_V4):
            permitted = False
        elif address in _LOOPBACK_V4:
            permitted = allow_loopback
        elif any(address in network for network in _PRIVATE_V4):
            permitted = allow_private_networks
        else:
            permitted = address.is_global
    elif any(address in network for network in _DENIED_V6):
        permitted = False
    elif address == IPv6Address("::1"):
        permitted = allow_loopback
    elif address in _PRIVATE_V6:
        permitted = allow_private_networks
    else:
        permitted = address in _GLOBAL_UNICAST_V6 and address.is_global

    if not permitted:
        raise DestinationDenied("A destination address is prohibited by target policy.")
    return address
