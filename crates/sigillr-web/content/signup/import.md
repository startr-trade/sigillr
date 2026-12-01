## Import into a browser {#import}

Each system keeps certificates in its own place, and some browsers keep a store of their own. Import `sigillr.p12`, or `sigillr.pfx` on Windows, into the browser you will sign in with. A self-signed certificate is offered by the browser when the site names no certificate authority, which is the case here. A browser does not offer an expired certificate.

| System | Browser | Steps |
|---|---|---|
| Linux | Firefox | `pk12util -d sql:<profile directory> -i sigillr.p12` (package `libnss3-tools`); the profile directory is shown on Firefox's `about:profiles` page |
| Linux | Chrome, Chromium, Edge | `pk12util -d sql:$HOME/.pki/nssdb -i sigillr.p12` (package `libnss3-tools`) |

Browsers installed as a Flatpak or a Snap keep their own database, so import from the browser's own certificate manager instead.

After importing, restart the browser, then check that the site sees the certificate.
