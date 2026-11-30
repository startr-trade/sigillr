# The instance document

A client that pins a Sigillr instance's TLS key, and a mirror that pins the key its registry is
signed with, both need those values from somewhere they can trust. Every instance publishes them
in one document that anyone can read without a certificate:

```sh
curl https://sigillr.provr.dev/.well-known/sigillr-instance.json
```

The operator prints the same document with `sigillr instance` and publishes it through a second
channel. A pin fetched over the very connection it is meant to protect proves nothing on its
own: someone in the middle of that connection can show you their own document. Compare the two
copies before you trust either.

## What it holds

```json
{
  "format": 1,
  "name": "https://sigillr.example",
  "origin": "https://sigillr.example",
  "oidc_issuer": "https://sigillr.example",
  "registry_clone_url": "https://sigillr.example/registry.git",
  "certificate_host": "https://login.sigillr.example",
  "tls_pins": {
    "public_host": { "current": ["sha256//…="], "next": [] },
    "certificate_host": { "current": ["sha256//…="], "next": ["sha256//…="] }
  },
  "registry_signing_keys": [
    {
      "role": "service",
      "key": "ssh-ed25519 AAAA…",
      "fingerprint": "SHA256:…",
      "allowed_signers_line": "sigillr namespaces=\"git,sigillr-op\" ssh-ed25519 AAAA…"
    }
  ]
}
```

| Field | What it is |
|---|---|
| `format` | `1`, the document's format. |
| `name` | The instance's name: its origin. An instance has no other name. |
| `origin` | The instance's public origin (`SIGILLR_PUBLIC_ORIGIN`, no trailing `/`). Lookup answers carry it as `instance`; a client pins it. |
| `oidc_issuer` | The OpenID Connect issuer: the same origin. |
| `registry_clone_url` | Where the registry is cloned from, for `sigillr sync` and any git client. |
| `certificate_host` | The origin of the certificate login host (`SIGILLR_CERT_ORIGIN`), or `null` when one host serves both. |
| `tls_pins.public_host` | The pins of the public host's TLS key: `current`, the key in use, and `next`, the key it will change to (empty when none is announced). |
| `tls_pins.certificate_host` | The same for the certificate host, or `null` when there is none. |
| `registry_signing_keys` | The keys the registry's commits are signed with: the service key (`role: "service"`) first, then any extra trusted signer (`role: "extra"`). `key` is the OpenSSH public key, `fingerprint` its `SHA256:` fingerprint as `ssh-keygen -lf` prints it, and `allowed_signers_line` the line to put in the `allowed_signers` file a mirror trusts. |

A pin is `sha256//` and the base64 of the SHA-256 of the certificate's SubjectPublicKeyInfo:
the form `curl --pinnedpubkey` and the client library's `pin_server_keys` take.

The document holds only public values. It carries no time, so two copies of the same
configuration are byte for byte equal, and is sent with `Cache-Control: public, max-age=60`.
It follows a certificate change within a minute. When a certificate or key file cannot be read,
the instance answers `503` with the code `instance_unavailable` and `Retry-After: 60`.

## Publishing it through a second channel

The operator prints the document from the instance's own configuration, with the same
environment the service runs with:

```sh
sigillr instance > sigillr-instance.json
```

It opens no database and no connection; it reads the certificate and key files the settings name.
It exits 78 when a setting is missing or invalid, and 1, naming the setting, when a file cannot
be read.

Publish the output somewhere an attacker on the path to your instance does not also control: the
project's repository, a website of your own on another host, or a signed announcement. Say on the
instance's front page where that copy is. Publish it again whenever it changes: before a TLS
certificate is renewed, and before the registry signing key is rotated (see
[Running an instance](running.md)).

## Comparing the two copies

```sh
curl -s https://sigillr.example/.well-known/sigillr-instance.json > served.json
diff served.json published.json
```

No output means they agree. Any difference means one of them is not what the operator published:
do not pin either until you know why.

## Pinning from it

- A client of the lookup API pins `origin` and every pin in `tls_pins.public_host`, `current`
  and `next`, so the change to the next key does not break it. With the
  [client library](client-library.md):

  ```rust,no_run
  # use sigillr_client::Client;
  let client = Client::builder("https://sigillr.example")
      .pin_server_keys(&[
          "sha256//kQ0Dg2NlQ1BqgjWl/9HCtS99SPp2edqtyzC4nHPz1OM=",
          "sha256//EuRJqysZkQ2eFqBiqvs4qZA1vhdR59e8yPJ50XByH/U=",
      ])?
      .build()?;
  # Ok::<(), Box<dyn std::error::Error>>(())
  ```

  With `curl`, give the pins separated by `;`:
  `curl --pinnedpubkey 'sha256//…=;sha256//…=' https://sigillr.example/v1/keys/…`.

- A mirror puts each `allowed_signers_line` in the `allowed_signers` file it gives `sigillr sync`
  (`SIGILLR_SYNC_TRUSTED_SIGNERS`), clones from `registry_clone_url` and pins `origin`. See
  [Verifying the registry](verifying-the-registry.md).

When the next key becomes the current one, the operator moves it from `next` to `current`; fetch
the document again, compare it again, and drop the old pin.
