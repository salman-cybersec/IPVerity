# Owner License Access

The owner license manager is available from any browser.

no PowerShell required.

This note describes the owner-facing experience only. For customer-facing information, see [Support Policy](../../docs/support-policy.md).


## Private automatic software updates

The **Deploy Cloudflare Worker** GitHub Actions workflow now checks for the private Cloudflare R2 bucket named `ipverity-updates` and creates it if it is missing. Keep public bucket access and public development URLs disabled. The Worker binds the bucket as `UPDATES` in `wrangler.toml`; the D1 release manifest stores version, SHA-256, size, release notes and the active-release flag. The GitHub Actions `CLOUDFLARE_API_TOKEN` must include Workers Scripts edit plus Workers R2 Storage Read and Workers R2 Storage Write permissions. The workflow fails before deployment with a clear error if it cannot list or create the bucket.

Run the manual **Deploy Cloudflare Worker** workflow after merging configuration changes. The Worker creates the `app_releases` D1 table automatically (the matching SQL is also in `schema.sql`).

### Publishing a release

1. Merge the updater-enabled desktop build and wait for **Windows Installer Build** to pass.
2. Download the `IPVerity-Windows-Installer-x64` artifact from that successful workflow run.
3. Open `/owner/licenses`, sign in, and use **Software Update Publisher**.
4. Enter the exact app version embedded in that installer (for example `0.1.1`), select the EXE, add release notes, and publish.
5. The owner dashboard marks that version live. Previous packages remain stored and can be reactivated for rollback.

Only an authenticated owner can publish or switch releases. Update manifests require an active device license; downloads require the same authenticated device token. The installer is stored in private R2 and is never exposed as a public GitHub release asset. The client verifies the SHA-256 digest before launching the installer.

### Client behavior

The desktop client checks shortly after startup and every ten minutes while running. If a newer live release exists, the user receives an **Update Available** prompt. Choosing **Yes** downloads and verifies the installer, then starts the existing Inno Setup installer in silent-progress mode. Existing user data is preserved by the installer configuration. Choosing **No** postpones the update until the next app launch.

**One-time bootstrap:** existing IPVerity 0.1.0 installations do not contain the updater code. They must install version 0.1.1 once manually. After that, subsequent releases can be delivered through this private update channel.

### Publisher metadata

The installer publisher and executable CompanyName are set to **CypherX Samii Company**. This populates Windows installer/uninstall publisher metadata and EXE Details. It is not an Authenticode digital signature; Windows SmartScreen may still show an unknown-publisher warning until the executable is signed with a trusted code-signing certificate.
