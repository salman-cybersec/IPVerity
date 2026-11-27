# IP Reputation Intelligence — Design

## Goal

Add an evidence-led reputation view to IPVerity without presenting an unverified provider opinion as a definitive verdict. Reputation intelligence is separate from geolocation, ASN ownership, proxy/VPN heuristics, and provider comparison.

## Safety and scope

- Query only a single, syntactically valid, globally routable public IPv4 or IPv6 address.
- Reject private, loopback, link-local, multicast, reserved, and otherwise non-global addresses before any network request.
- Do not scan, probe, exploit, or send traffic to the target IP. Reputation checks are read-only lookups against documented intelligence services.
- Never submit proxy credentials, user identity, local history, or unrelated scan data to a reputation provider.
- Do not hardcode API keys. AbuseIPDB credentials are read from the operating system credential manager; `ABUSEIPDB_API_KEY` is supported as an environment-variable fallback. Never place secrets in preferences JSON.
- Respect provider terms, attribution requirements, rate limits, and caching rules. Do not scrape dashboards or bypass access controls.

## Provider adapter contract

Each provider adapter should return a normalized record with:

- `provider`: stable provider identifier.
- `status`: `available`, `not_configured`, `rate_limited`, `unavailable`, or `error`.
- `queried_at`: UTC timestamp for this lookup.
- `source_url` and `attribution`: provider documentation or result reference and required attribution text.
- `evidence_count`: integer only when explicitly supplied by the provider.
- `last_reported_at`: timestamp only when explicitly supplied by the provider.
- `categories`: provider-supplied threat categories, preserved with source attribution.
- `confidence`: provider-supplied confidence only; never invent or infer a numeric confidence value.
- `error_code`: safe, non-secret error classification; never include tokens or request headers.

Adapters must validate response shape, enforce short timeouts, handle non-2xx responses and malformed JSON, and avoid logging secrets or full request URLs containing credentials.

## Aggregation and presentation

- Display each provider independently, including unavailable and not-configured states.
- Preserve the raw meaning of provider evidence; do not silently merge counts or categories across providers.
- Distinguish `reported`, `not reported`, and `no data`. A provider returning no reports is not proof that an IP is safe.
- Do not produce a single global malicious/safe verdict until a documented, testable aggregation model exists.
- If a later score is introduced, show its inputs, weighting, freshness, and limitations. Unknown evidence must remain unknown rather than being treated as zero risk.
- Keep reputation results visually separate from geolocation/provider field comparisons and proxy heuristic scores.

## Reliability and privacy

- Use bounded concurrency and explicit per-provider timeouts.
- Cache only where the provider's terms permit it; show cache age and expiry.
- Avoid persistent storage of provider payloads by default. If reputation history is later added, make retention and deletion controls explicit.
- Never store API secrets in preferences JSON, logs, reports, or Git.
- Add unit tests for public-IP gating, each provider's success and failure modes, malformed payloads, rate limiting, secret redaction, and partial-provider availability.

## Implementation gates

1. Verify each candidate provider's current API documentation, acceptable-use terms, attribution rules, authentication requirements, and rate limits.
2. Select only sources that can be integrated lawfully and reliably for the intended distribution model.
3. Implement and test provider adapters independently before adding UI.
4. Add a source-attributed reputation panel with explicit unknown/unavailable states.
5. Update privacy documentation and dependency/security checks as needed.

This document records the design and current implementation boundaries. The read-only AbuseIPDB adapter is integrated into IP Lookup, with a separate evidence panel and secure Settings controls. The API key is stored through Python keyring's active OS backend; packaged Windows backend discovery is included in the PyInstaller spec. Windows runtime validation is still required.
