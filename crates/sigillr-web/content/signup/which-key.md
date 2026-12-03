## Which key will be used {#which-key}

Any key bound to your identity that is still valid works. Each kind of software picks the key in its own way, and a key you did not choose is one that is not bound or has lapsed.

- **Browser sign-in.** When a site asks for a client certificate, the browser shows its certificate chooser if you have more than one certificate it can offer, and sends the one you pick. With a single certificate some browsers send it without asking. A browser does not offer an expired certificate. If you have several certificates, pick the one you registered.
- **Signed git commits.** Git signs with the key named in `user.signingkey`, and `gpg.format ssh` makes that an SSH key: `git config gpg.format ssh` and `git config user.signingkey ~/.ssh/id_ed25519.pub`. The key must be one you bound on your account page.
- **SSH.** `ssh -i ~/.ssh/id_ed25519 host` or an `IdentityFile` line in `~/.ssh/config` names the key. Without either, `ssh` tries the default keys and the keys in your agent in turn.

To check that the key a tool uses is the one on your account page, compare fingerprints. The account page shows the fingerprint of each key. For an SSH key, `ssh-keygen -lf ~/.ssh/id_ed25519.pub` prints `SHA256:<base64>`, and the lookup also accepts that form. For a certificate, the fingerprint is the SHA-256 of its public key, which this command prints in hex:

```sh
openssl x509 -in sigillr-cert.pem -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256
```
