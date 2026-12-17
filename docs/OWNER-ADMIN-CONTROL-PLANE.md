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


## Admin login and permission-enforcement slice

Admin sign-in is available at `/admin/login`. The browser submits the Owner-issued one-time Admin key to `POST /admin/session`; the Worker hashes the supplied key, checks that its D1 record is active and unexpired, validates the stored permission allowlist, and issues a separate four-hour HttpOnly, Secure, SameSite=Strict `ipverity_admin_session` cookie. The raw key is never returned or stored during login. Login attempts are rate-limited. `POST /admin/logout` clears the Admin cookie, and `GET /v1/admin/session` reports the authenticated role and permission set.

Every Admin session validation reloads the key record from D1. Therefore key expiry or Owner revocation invalidates subsequent requests without waiting for the cookie to expire. Admin session signatures are distinct from Owner session signatures. The legacy shared `x-ipverity-admin-key` header is not accepted as a management session.

Existing management API permissions are enforced server-side:
- `GET /v1/admin/licenses*`: `licenses.read`; license mutations and key reveal: `licenses.manage`.
- `GET /v1/admin/support*`: `support.read`; support ticket status changes: `support.manage`.
- `GET /v1/admin/updates*`: `updates.read`.
- Production release mutations and global update-policy changes remain Owner-only, even when an Admin has `updates.stage` or `updates.test`. Those grants are reserved for the separate release-candidate workflow.
- Cloudflare account-level usage and Owner key management remain Owner-only.

Owner sessions retain full management access. Admins cannot use Owner-only endpoints or inherit Owner credentials. The Admin login page currently confirms authentication; the permission-aware Admin dashboard UI is a subsequent slice.


## Private release staging and QA workflow

The Release QA Center is available at `/admin/releases` after Owner or Admin sign-in. Admin login redirects there automatically. Admins require `updates.stage` to upload candidates and `updates.test` to record QA evidence; Owners retain full access.

Staging uploads the EXE as an unpublished GitHub draft/prerelease asset with a unique candidate tag. The candidate row pins the exact version, monotonically increasing per-version revision, SHA-256, byte size, release notes, and draft asset URL. Staged assets are not inserted into `app_releases`, so the licensed desktop update endpoint cannot discover or download them.

Automated QA and manual Windows QA are separate states. Each result requires evidence and creates an append-only management audit event. A failed result cannot be approved. The Owner approval endpoint checks both statuses server-side. Only the Owner session can approve and publish.

Publishing converts the exact candidate draft release to a public GitHub release, then activates the same SHA-256/size/version/revision tuple in `app_releases`. The existing customer updater continues to read only the active `app_releases` row. A candidate is never public merely because it was uploaded or tested. If draft lookup or GitHub publication fails, the active customer release remains unchanged.

QA results in this slice are operator-recorded evidence; they do not claim that Cloudflare itself executed Windows tests. GitHub CI and hands-on Windows installation, startup, and in-app update checks must be completed by the team before marking the respective gates passed.
