# IPVerity private updater implementation notes

- App bootstrap version: `0.1.1`.
- Publisher shown in Windows installer metadata and executable details: `CypherX Samii Company`.
- The client checks the authenticated private release manifest on startup and every ten minutes.
- Only active licensed devices can check for and download a release.
- Release binaries are stored in a private Cloudflare R2 bucket named `ipverity-updates`.
- The owner publishes a tested Inno Setup EXE from the `/owner/licenses` dashboard. The owner can reactivate an older version for rollback.
- The desktop client validates release metadata and verifies the downloaded EXE SHA-256 and Windows PE header before launching it.
- Existing 0.1.0 installations require one manual installation of 0.1.1 because the updater does not exist in the old binary. Future versions can update through the private channel.
- This publisher metadata is not a digital code signature. Authenticode signing requires a trusted code-signing certificate.
