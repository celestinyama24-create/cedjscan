# Runtime validation: SSRF DNS rebinding and Flask redirect (2026-12-27)

## Scope

This is a controlled validation of two source-review candidates from pinned public snapshots. It does not change detection rules and does not establish production-wide exploitability.

## SSRF DNS rebinding — reproduced in an isolated local lab

Target snapshot: `gabryelvs/owasp-security-lab`, commit `20cbeab3e0f80bec66f11f843350bc77369a482b`, file `app/vulns/a10_ssrf/secure.py`.

The reviewed code performs these operations:

1. `_is_public_http_url()` calls `socket.gethostbyname(hostname)` and rejects private, loopback, link-local and reserved addresses.
2. If accepted, `import_note()` calls `httpx.get(req.url)`.
3. HTTPX resolves the hostname independently when opening the connection; the address checked in step 1 is not pinned to the connection.

A local-only reproducer copied the relevant validation and request sequence without changing its logic. The lab DNS shim returned `8.8.8.8` (public) to the preflight lookup, then returned `127.0.0.1` to HTTPX's connection lookup. The destination was a temporary HTTP server bound exclusively to loopback on an ephemeral port. No external host or real internal service was contacted.

Observed result:

- Preflight DNS lookup: 1 answer, `8.8.8.8`.
- HTTPX connection lookup: 1 independent resolution, redirected to `127.0.0.1`.
- Local loopback server received the request and returned HTTP 200.
- The endpoint returned the controlled response body.

**Conclusion:** the DNS time-of-check/time-of-use gap is reproducible in the exact validation/request pattern used by the pinned sample. The nominal “secure” sample is not safe against this DNS-rebinding design. This proves the weakness of the code pattern in the controlled harness; it is not evidence that a deployed service was attacked.

Recommended remediation for the sample: validate and connect using the same vetted IP address (including IPv4 and IPv6), while preserving the original hostname for TLS SNI and certificate verification; disable or revalidate redirects; reject every resolved address that is not globally routable. A plain preflight lookup followed by a normal hostname-based HTTP request is insufficient.

## Flask REDIR-001 — browser validation blocked by environment

Target snapshot: `miguelgrinberg/microblog`, commit `a975ef64864354867c88e0ed3a17ba7d17dca752`, file `app/auth/routes.py`, login route.

The route accepts `next_page` when `urlsplit(next_page).netloc == ''`, then passes it to Flask's `redirect()`. This rejects ordinary absolute URLs and scheme-relative URLs with a non-empty network location, but it does not explicitly restrict the scheme.

A local redirect harness reproduced the guard and attempted Chromium navigation for scheme-bearing and backslash-based inputs. Chromium rejected navigation to the local harness with `net::ERR_BLOCKED_BY_ADMINISTRATOR` before the server received any request. Therefore this run did not validate browser behavior and is not counted as either a positive or a negative runtime result.

**Conclusion:** retain the `REDIR-001` candidate for manual review because the source check is incomplete, but do not describe it as a confirmed exploitable browser redirect based on this attempt. Repeat with an approved browser/runtime environment and the pinned application dependencies.

## Reproducibility and limitations

- The SSRF lab used a local ephemeral HTTP server, a deterministic DNS shim, HTTPX 0.28.1, and the reviewed helper/request sequence.
- The Flask browser attempt was blocked by the execution environment's browser policy; no conclusion about actual browser handling is drawn.
- Neither result is a statistical precision/recall measurement.
- No scanner rule or application code in either upstream project was modified.
