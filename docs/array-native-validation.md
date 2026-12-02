# Validate the public Array Windows installer

This isolated workflow uses the public Annex repository's ordinary included
Windows runner. It receives only an already reviewed public Array installer,
its source-bound installer/executable hashes, and nonsecret release metadata.
It never checks out private Array source or uses the owner's computer.

After Array's existing build produces the installer and release-artifacts.json,
create .github/release-requests/array-windows-validation.json on the
validation/array-windows branch. Use the actual released values:

~~~json
{
  "schemaVersion": 1,
  "id": "array-windows-0-1-1-validation",
  "product": "array",
  "version": "0.1.1",
  "sourceCommit": "<exact Array source SHA>",
  "installerUrl": "<permanent public HTTPS KI or GitHub installer URL>",
  "installerSha256": "<installer SHA256 from the reviewed release inventory>",
  "executableSha256": "<installed Array.exe SHA256 from that same inventory>",
  "backendOrigin": "https://store.kuykendall.industries",
  "publisherUnsigned": true
}
~~~

Do not commit placeholder values. Changing that one intent on the validation
branch starts Native Array Windows acceptance; documentation edits and normal
Annex release commits do not start it. The workflow is separate from Annex's
native build and cannot publish either product.

The disposable Windows runner downloads and hashes the public NSIS installer,
records its actual unsigned Authenticode status, installs it, and verifies the
installed executable against the same release inventory. A vendor Electron
signature may remain on that executable; it is recorded and never presented
as a KI publisher signature. OS security protections remain enabled.

The installed app must render its real grid, report its packaged version, reach
the canonical backend, and discover sign-in. The existing opt-in native capture
records the actual backend origin, credential-storage availability and renderer
security. An independent anonymous request must obtain the valid native auth
configuration with same-origin OIDC endpoints. Bundled tiles are not proof of
authenticated catalog access. This journey neither injects account credentials
nor claims to exercise the managed updater.

Retain array-windows-native-evidence, including the installation identity,
sanitized native/UI receipts and screenshot. No private source, account snapshot,
installer payload, auth configuration body or credential is uploaded in that
evidence. Actual failures remain failures and must be repaired before release.
Vercel preview deployments remain prohibited.
