# Secure HTTP transport

`apimap.infrastructure.http_transport.HTTPTransport` performs one explicitly requested HTTP or HTTPS GET. A caller supplies a `TargetContext` containing project and target UUIDs and the requested URL. Application services can construct the transport with `Catalog.transport_scope` as its policy loader. The catalog uses the selected workspace project or an explicit project override and loads the target, project status, and scope rules in a short read transaction. Create a transport per operation on one event loop so related calls share its budget. Each call returns a `TransportResponse`. Cancellation propagates to the caller and releases the connection and concurrency slot.

The transport is an internal Python interface. Target registration, inspection, editing, scope preview, and inventory commands remain offline with respect to target systems.

## URL authorization and redirects

Each hop passes URL normalization, identity and lifecycle checks, and the existing scope evaluator before it can open a socket. The evaluator requires the target's scheme and effective port, applies host and path rules, and keeps subdomains disabled unless explicitly enabled. Scope is read again for redirects and after a pacing delay. The authentication application adds an inventory approval check for credential-bearing requests.

The transport follows HTTP 301, 302, 303, 307, and 308 responses with a single valid `Location`. Relative references resolve against the current URL, including ordinary relative dot segments. The resulting URL goes through the same parser and scope rules as initial input. Absolute locations must be valid as supplied. Whitespace, fragments, userinfo, ambiguous path encodings, and malformed authorities are rejected. HTTPS-to-HTTP redirects are rejected explicitly. Loop detection compares canonical request URLs, including their query, in memory. The redirect cap also stops chains that keep changing the query.

Each hop uses a fresh aiohttp session and connector with automatic redirects, connection reuse, connector DNS caching, proxy environment lookup, and cookie storage disabled. The ordinary GET interface takes no credentials or header overrides. The separate authenticated GET accepts validated profile credentials, refuses cross-origin redirects, and returns only status and a sanitized error. Both interfaces use the same proxy and TLS policy. The client identifies itself as `APIMAP/<version>`. Certificate chain and hostname verification use the Python SSL context and its configured system trust roots. A host reached via a numeric resolver result retains its original URL hostname for the Host header, TLS SNI, and hostname verification.

## Connection destinations

The connector calls APIMAP's resolver at connection time. The resolver asks the system for TCP addresses in both address families, parses and validates the full returned set, and hands aiohttp only vetted numeric addresses and the requested port. The connector builds the socket addresses from that set and dials directly. There is no second hostname lookup on that path. Tests observe the destination address at the receiving socket on a controlled loopback listener and verify that a changed, mixed answer blocks a subsequent connection. When a URL has a numeric host, aiohttp bypasses its resolver, so APIMAP checks the canonical literal before it creates the connector. IPv4-mapped IPv6 is evaluated as IPv4. An IPv6-mapped literal still uses its numeric equivalent on the socket.

Public IPv4 and IPv6 global unicast are allowed subject to the explicit deny ranges in [`destination.py`](../src/apimap/infrastructure/destination.py). The policy rejects unspecified, link-local, multicast, broadcast, shared carrier-grade NAT, benchmarking, documentation, reserved, and other special-purpose space. It also excludes IPv6 transition or translation space such as 6to4 and the well-known NAT64 prefix, scoped IPv6 addresses, and known cloud platform destinations such as `169.254.169.254`, `100.100.100.200`, `168.63.129.16`, and the `fd00:ec2::/32` and `fd20:ce::/32` prefixes.

- `allow_private_networks` permits RFC 1918 IPv4 and IPv6 unique-local addresses, subject to explicit exclusions.
- `allow_loopback` permits IPv4 `127.0.0.0/8` and IPv6 `::1` independently.

Both exceptions default to false. Use the private exception for an explicitly authorized internal lab or the loopback exception for a service on the same machine. Neither changes the target's URL scope. `target show` displays both. `target edit TARGET --allow-private-networks` and `target edit TARGET --allow-loopback` show the proposed change and require confirmation. Use the corresponding `--no-allow-…` option to revoke an exception. `--yes` confirms an edit in an unattended command. Active project and target ownership are required. Changes are audited with fixed actions.

## Limits and results

`TransportLimits` has these defaults and supported bounds.

| Setting | Default | Supported range |
| --- | ---: | ---: |
| Connection timeout, including resolver and TLS | 5 s | 0.01–30 s |
| Total time per call, including queue, policy reads, pacing, and redirects | 15 s | 0.01–120 s |
| Response body | 1 MiB | 1 byte–8 MiB |
| Redirects followed | 3 | 0–5 |
| Concurrent calls per instance | 4 | 1–16 |
| Minimum interval between admissions for a canonical hostname | 250 ms | 0–10 s |
| Connection attempts admitted per instance | 50 | 1–1,000 |
| Maximum status-line and individual header-field size | 4 KiB | 256 B–8 KiB |
| Maximum header count | 64 | 1–128 |

Every admitted hop, including DNS or connection failures, consumes the budget. A socket connector may try multiple vetted addresses to establish one connection. The transport has no HTTP retries, including on disconnects. There is no automatic response decompression. The client asks for identity encoding and returns an error for other encodings. It reads response data in bounded chunks, discards partial data on overflow, rejects oversized declared lengths, and independently checks actual streamed bytes. Redirect response bodies are discarded.

Results contain the last evaluated URL and redirect history with queries removed, HTTP status if available, a parsed media type, a parsed content length if supplied, bounded body bytes, elapsed time, and a fixed error value when applicable. Response bodies are excluded from the result representation. Cookies, authorization, redirect locations, and arbitrary response headers are omitted. HTTP error status codes remain HTTP responses. The component does not log requests or persist responses. The authenticated interface omits the response body and headers from its result. Callers must treat body bytes and URL paths as untrusted and potentially sensitive.

## Residual risks

- Policy is a snapshot at admission. A change after that snapshot cannot retract an in-flight connection or a request already sent.
- Destination validation covers final addresses presented by the OS resolver. System resolver caches, DNS trust, routing, NAT, network interception, private services reachable through globally numbered space, and a remote server's own outbound behavior remain outside the transport's control. Keep local exceptions narrow and use network egress controls where needed.
- System trust roots govern TLS. HTTP provides no peer authentication or confidentiality. A service can attach state changes to a GET.
- Limits are per transport instance. The transport provides neither a process-wide quota nor a limit on total body bytes retained by its callers. A new instance starts a new budget. An OS resolver worker can finish after its awaiting request times out.
- An offline scope decision checks a URL. It cannot establish where the URL will connect. The transport combines scope with address validation and verified TLS where applicable. These controls do not provide complete SSRF protection.

See [ADR 0005](adr/0005-http-transport.md) for dependency and connector decisions.

## Optional cumulative response allowance

The constructor accepts `max_total_bytes` for a strict consumed-body allowance per
transport instance. It retains the existing per-response maximum. Bounded transports
serialize calls, reject oversized declared lengths, and never read a chunk larger than
the remaining body allowance. Read bytes remain charged when a request fails or is
cancelled. `downloaded_bytes` reports that consumed count. Unbounded instances keep
their existing concurrency and limits. Redirect bodies are discarded without reads.
This allowance bounds application body consumption. Socket buffers and in-flight network
bytes, headers, and TLS framing are outside this accounting.
