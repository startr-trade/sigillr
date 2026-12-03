## Keep your secrets safe {#safekeeping}

<!-- short -->
- Keep your private key and its export password offline or in a password manager, and never send them by email or chat.
- Save the authenticator secret shown once in a password manager as well as in your authenticator app.
- Print or write down the recovery codes and store them apart from your certificate.
<!-- /short -->

sigillr cannot recover anything you lose. It never asks for your private key and never stores it, so these three are yours to keep.

### Private key {#private-key}

Your private key never leaves your control. Keep the encrypted `.p12` or `.pfx` file, and delete the loose `sigillr-key.pem` after you have imported it. Keep an offline copy, such as an encrypted drive in a drawer, and put the passphrase in a password manager, apart from the file. Never send the key by email or chat, and never keep it unencrypted in a synced folder.

### Authenticator QR code {#totp-qr}

The QR code is shown once, with its text secret on the same screen. Scan it into an authenticator app and save the text secret in your password manager as a second copy. Do not screenshot it into a photo library that syncs to a cloud: anyone who holds it can pass the second factor.

### Recovery codes {#recovery-codes}

The recovery codes are shown once and each works once. Print them or write them down and store them apart from your certificate. The certificate resets the second factor and the second factor restores the certificate, so an attacker needs both. Do not keep the codes in email.

### If you lose everything {#lose-everything}

If you lose the certificate, the authenticator app, the recovery codes and every passkey, the identity cannot be recovered. sigillr holds nothing that could help, by design.

Never put your name or email address in the certificate subject: it is not published, but it is yours to keep clean.
