## Import into a browser {#import}

Each system keeps certificates in its own place, and some browsers keep a store of their own. Import `sigillr.p12`, or `sigillr.pfx` on Windows, into the browser you will sign in with. A self-signed certificate is offered by the browser when the site names no certificate authority, which is the case here. A browser does not offer an expired certificate.

| System | Browser | Steps |
|---|---|---|
| Linux | Firefox | `pk12util -d sql:<profile directory> -i sigillr.p12` (package `libnss3-tools`); the profile directory is shown on Firefox's `about:profiles` page |
| Linux | Chrome, Chromium, Edge | `pk12util -d sql:$HOME/.pki/nssdb -i sigillr.p12` (package `libnss3-tools`) |
| macOS | Safari, Chrome | `security import sigillr.p12 -k ~/Library/Keychains/login.keychain-db`, or double-click the file |
| macOS | Firefox | import in Firefox's certificate manager, or set `security.osclientcerts.autoload` to `true` to use Keychain |
| Windows | Edge, Chrome | the PowerShell command already put the certificate in your personal store; if you made a `.p12` file with OpenSSL, run `Import-PfxCertificate -FilePath .\sigillr.p12 -CertStoreLocation Cert:\CurrentUser\My` |
| Windows | Firefox | import in Firefox's certificate manager, or set `security.osclientcerts.autoload` to `true` to use the Windows store |

Browsers installed as a Flatpak or a Snap keep their own database, so import from the browser's own certificate manager instead.

After importing, restart the browser, then check that the site sees the certificate.
