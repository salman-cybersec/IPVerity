# IPVerity Owner/Admin Control Plane

## Goal

Extend the existing Owner Control Center and Cloudflare Worker without replacing the current license, device-binding, update-download, or installed-app update flows.

## Roles and trust boundaries

- **Owner**: the existing Worker-secret-backed owner identity. The Owner remains the only authority that can create/revoke Admin access, approve production releases, change global policy, or revoke an Admin session/key.
- **Admin**: a separately generated identity with explicit, least-privilege permissions assigned by the Owner. Admin credentials must never be derived from or reveal the Owner secret.
- **Public user**: a license-bound desktop customer. Public users must never receive Owner/Admin credentials, internal storage credentials, private diagnostics, or unpublished release candidates.

Management keys are represented by hashes only. A generated secret is displayed once; revocation and expiry are server-enforced. Permission grants are explicit and auditable.

## Release lifecycle

staged -> testing -> approved -> published (or rejected). A candidate must retain its exact installer SHA-256, size, version, and revision. Automated checks and manual Windows verification are independent gates. Production publishing must require Owner approval and must publish the exact artifact that passed both gates. Failed candidates must never change the active public release.

## Cloud storage

Storage administration is an Owner capability by default. Admin access is opt-in and permission-scoped. Storage credentials remain in Worker secrets; dashboard responses expose usage and object metadata, never credentials or raw secret values.

## Customer plans and keys

Public users may submit a plan-change request. The request is not itself an entitlement change. Owner/Admin review is required before the license record is changed. License key generation, reveal, rotation, device reset, and revocation must be audited and permission-checked.

## Troubleshooting

Diagnostics should collect bounded, redacted evidence (app version/revision, error category, sanitized stack/log excerpts, and relevant operation IDs). The repair engine must distinguish:

1. Safe, reversible local repairs that can be applied automatically.
2. Repairs requiring explicit user or Owner approval.
3. Issues requiring escalation because evidence is insufficient or the fix is destructive.

Every attempted repair must record the detected cause, proposed action, result, and verification outcome. The system must not claim a fix succeeded until a post-repair check passes.

## Current implementation slice

This change adds additive D1 tables for management keys, management audit events, staged release candidates, troubleshooting reports, and plan-change requests. It does not yet expose these records through public routes or grant Admin access. Subsequent slices must add Owner-only management APIs, Admin sessions and permission enforcement, dashboard UI, private release testing, storage controls, and user-facing troubleshooting in that order.

## Compatibility requirements

- Keep the existing IPVERITY_LICENSE_ADMIN_KEY as the Owner bootstrap credential during migration.
- Do not reset licenses, devices, license bindings, update history, or existing release records.
- Do not change the public update endpoint or force an update as part of the control-plane rollout.
- Do not store plaintext management keys, Worker secrets, or storage credentials in D1 or desktop builds.

## Admin key API slice

The Owner-only endpoints `/v1/owner/admin-keys` (GET/POST) and `/v1/owner/admin-keys/revoke` (POST) are gated by the existing HttpOnly Owner session cookie, same-origin write validation, and the Owner bootstrap secret used only to verify that session. Legacy `x-ipverity-admin-key` headers are deliberately not accepted by these endpoints. Generated Admin credentials use 256 bits of random material, are returned only at creation time, and are persisted as SHA-256 hashes. Permission grants are validated against a fixed allowlist; key creation and revocation append audit events. This slice does not yet enable Admin login or authorize Admin API access; that is a separate follow-up so the key cannot accidentally inherit the existing broad Owner authorization path.
