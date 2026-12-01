## Make a certificate and keep it safe {#intro}

sigillr logs you in with a certificate your browser holds, so before you register you need one. This page shows how to make one on Linux, macOS or Windows, how to put it in your browser, how to check that it works, and how to keep the secrets you will be shown safe.

You make the certificate yourself. sigillr never issues one and never sees or stores your private key. The certificate's subject is not stored either, so put no name or email address in it.

The commands below write `{{host}}` for this instance's sign-in host. The steps run in this order: make the certificate for your system, import it into your browser, then check that the site sees it.

- [Linux](#linux)
- [macOS](#macos)
- [Windows](#windows)
- [Import into a browser](#import)
- [Check that it works](#check)
- [Keep your secrets safe](#safekeeping)
