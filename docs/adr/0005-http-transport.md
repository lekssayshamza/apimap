# ADR 0005 — Resolver-aware HTTP transport

Status: Accepted

## Context

APIMAP needs one internal path for explicit, scope-authorized HTTP requests. A DNS preflight followed by an unrestricted HTTP connection creates a second opportunity to resolve the hostname. Earlier architecture documents listed HTTPX as a candidate. The connection must consume the address set checked by APIMAP while preserving the URL hostname for TLS.

## Decision

Use aiohttp 3.14 with its supported `AbstractResolver`, `TCPConnector`, and client middleware. The resolver validates the complete system result set and returns numeric endpoints. The connector converts those results to socket addresses and uses them directly through its Happy Eyeballs implementation. The request keeps the original normalized hostname, and aiohttp passes it to the SSL handshake. yarl constructs the encoded request URL from the domain-normalized value. The version range stays on the tested aiohttp minor line.

Create a direct connector per HTTP hop with DNS caching and connection reuse disabled. Validate numeric literals separately, because aiohttp short-circuits DNS for those URLs. Use a one-send client middleware to stop aiohttp's built-in disconnect retry before it can send again. Redirects use application-controlled follow-up requests. The transport loads a new snapshot through its policy callback on each hop and after pacing waits. The callback resolves project and target identity through the catalog. Network I/O happens after the catalog's policy transaction is released.

Store the private and loopback exceptions on the target with default-false PostgreSQL columns. Keep them independent, and record fixed enable and disable audit events in the edit transaction. Leave room for authorized callers while keeping Milestone 4 to a standalone GET transport.

## Verification and consequences

Transport tests fake the host resolver and observe a real socket on a controlled loopback IP. A second connection attempt receives a changed answer set and is denied. TLS tests verify the requested hostname and SNI with a controlled local certificate and exercise untrusted and mismatched certificates. Redirect, cookie, proxy, budget, timeout, and header/body tests exercise local servers. Rerun these tests when changing aiohttp, its connector dependencies, or the normalization code.

Per-hop connection setup trades pooling performance for fresh policy checks and clear socket ownership. Address validation constrains the socket destination available to the client. OS resolution and routing, TLS roots, arbitrary network infrastructure, and policy changes during an in-flight operation remain outside that guarantee. The [transport guide](../HTTP_TRANSPORT.md) documents the residual risks.

References: [aiohttp client reference](https://docs.aiohttp.org/en/stable/client_reference.html), [aiohttp middleware and connector configuration](https://docs.aiohttp.org/en/stable/client_advanced.html), [IANA IPv4 special-purpose address registry](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml), and [IANA IPv6 special-purpose address registry](https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml).
