# Quickstart

| | |
|---|---|
| **Who** | Someone who runs a service for a team or for the public and wants to see Sigillr work first. |
| **What** | One command starts a local Sigillr, registers a certificate you made, and prints the lookup answer. |
| **When** | Before you plan an instance, or to try an upgrade. |
| **Where** | On your own machine only, in Docker. Not a deployment. |
| **Why** | You see an identity bound and looked up. Cost: Docker, `openssl`, `ssh-keygen`, `curl` and three image pulls. |
| **How** | Run `scripts/quickstart.sh` on macOS, Linux or WSL 2, or `scripts\quickstart.ps1` in PowerShell on Windows. |

## What you get

One command starts a local Sigillr on your machine and registers an identity you can look up. It makes a self-signed certificate, signs up with it over mutual TLS, looks its key up, and prints the answer.

The quickstart is a development aid for trying Sigillr out. It is not a deployment: see [why this is not for production](#why-this-is-not-for-production) and [Running an instance](running.md).

## What you need

- Docker with Compose v2.20 or later: Docker Engine 24 or later, or Docker Desktop.
- `openssl`: OpenSSL 1.1.1 or later, or LibreSSL 3.3 or later.
- `ssh-keygen` (OpenSSH).
- `curl` 7.68 or later.

The quickstart is a bash script, `scripts/quickstart.sh`, for macOS and Linux. On Windows there are two ways: run the bash script in WSL 2, or run the PowerShell script `scripts\quickstart.ps1` (see [On Windows](#on-windows)).

## Run it

```sh
git clone https://github.com/startr-trade/sigillr && cd sigillr && scripts/quickstart.sh
```

<video controls preload="none" poster="media/quickstart-poster.png" width="960">
  <source src="media/quickstart.webm" type="video/webm">
  <track kind="captions" src="media/quickstart.vtt" srclang="en" label="English" default>
  Your browser cannot play the recording. The commands are on this page.
</video>

The script runs the image `ghcr.io/startr-trade/sigillr:<version>`, the workspace version in `Cargo.toml`. When that image is not available, build it yourself and point the script at it:

```sh
make image
SIGILLR_QUICKSTART_IMAGE=sigillr:dev scripts/quickstart.sh
```

The script signs up, then logs in once more, which publishes the provisional sign-up: the
quickstart sets `SIGILLR_PROVISIONAL_CONFIRM_AFTER=0s`. The script prints the permanence notice and asks before it registers anything. Pass `--yes` to acknowledge it without a prompt; without a terminal, `--yes` is required.

The first run pulls the PostgreSQL, OpenBao and Sigillr images through your container runtime. After that the quickstart works offline. Running it again reuses everything it made, and only starts, checks and looks up.

## On Windows

`scripts\quickstart.ps1` does the same as the bash script, with the same steps, state files, output and exit codes. It runs in PowerShell 7.2 or later and in Windows PowerShell 5.1. It needs Docker Desktop with Linux containers, and [Git for Windows](https://gitforwindows.org/), which provides `openssl` (the script also looks for it in `C:\Program Files\Git\usr\bin`). `ssh-keygen` comes with Windows' OpenSSH client.

```powershell
git clone https://github.com/startr-trade/sigillr; cd sigillr
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\quickstart.ps1
```

The options are `-UserId ID`, `-Yes`, `-Down` and `-Help`, in place of `--user-id`, `--yes`, `--down` and `--help`; the environment variables are the same. To stop and remove everything: `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\quickstart.ps1 -Down`.

The script needs curl 7.68 or later. Windows' own `curl.exe` (Schannel) and Git for Windows' curl cannot read a PEM client key, so when curl is built with Schannel the script exports the client certificate and key to `client/client.p12` in the state folder, with a random password in `client/p12-password`, and gives curl the PKCS#12 file and `--ssl-no-revoke` (the local certificates have no revocation endpoint). Where curl is built with OpenSSL it uses the PEM files as the bash script does. The two extra files are removed by `-Down` with the rest of the state folder, and the password is never printed.

The release checks the script end to end under PowerShell 7 on Linux, and its Windows-only parts (parsing under Windows PowerShell 5.1, finding the tools, the Schannel client certificate, the message without Docker) on a Windows host. Driving Docker Desktop on Windows with Linux containers is not part of an automatic check. A run with Docker Engine inside WSL 2 on a Windows 10 virtual machine got only as far as Docker: WSL 2 needs the Windows hypervisor, which that machine's nested virtualisation could not start. On a physical Windows 10 or 11 machine with virtualisation turned on in the firmware, Docker Desktop, or Docker Engine in a WSL 2 distribution, gives the script the engine it needs. The Schannel client certificate was checked only from a remote (SSH) session on that machine, where Windows refused to use the key; run the script from a desktop session.

## What you see

```
Sigillr quickstart is running on this machine only (local development aid, not for production).

  Lookup API       https://sigillr.localhost:8443/v1/keys/{fingerprint}   API docs: https://sigillr.localhost:8443/docs
  Sign-in host     https://login.sigillr.localhost:8443   (asks for your certificate)
  user_id          qs-3f9a1c2e
  Certificate      deploy/quickstart/state/client/client.crt   key: deploy/quickstart/state/client/client.key
  Fingerprint      sha256-<64 hex>

The lookup answer for your key:
<the lookup answer, as served>

Look it up yourself:
  curl --resolve sigillr.localhost:8443:127.0.0.1 --cacert deploy/quickstart/state/tls/public.crt \
    https://sigillr.localhost:8443/v1/keys/sha256-<64 hex>
  curl --resolve sigillr.localhost:8443:127.0.0.1 --cacert deploy/quickstart/state/tls/public.crt \
    https://sigillr.localhost:8443/v1/identities/qs-3f9a1c2e

Stop and remove everything: scripts/quickstart.sh --down
```

- **Lookup API** is the public host. Anyone can ask it which identity a key is bound to, without a certificate.
- **Sign-in host** is the certificate host: it asks your browser or client for a certificate.
- **user_id** is the pseudonymous identity you registered: `qs-` and eight random hex digits, unless you chose one with `--user-id`.
- **Certificate** is the self-signed client certificate the script made, and its private key. Both stay on your machine.
- **Fingerprint** is the SHA-256 of the certificate's public key (its SubjectPublicKeyInfo), the name the lookup uses.
- **The lookup answer** is the JSON the public host serves for your key: its status (`active`), its validity, the `user_id` and the registry commit that bound it.

Paths are shown relative to the folder you ran the script from. The port is the one you chose.

## Look it up yourself

The two `curl` commands in the summary ask the public host by fingerprint and by user_id. `--resolve` sends the request to your machine, and `--cacert` trusts the quickstart's own server certificate. The API is described at `https://sigillr.localhost:8443/docs`.

## Options

| Option | Meaning |
|---|---|
| `--user-id ID` | The user_id to register on the first run. A rerun must use the same one |
| `--yes` | Acknowledge the permanence notice without a prompt |
| `--down` | Remove the quickstart's containers, networks, volume and state folder |
| `--help` | Usage and the environment variables |

In PowerShell the options are spelled `-UserId`, `-Yes`, `-Down` and `-Help`.

| Environment | Default | Meaning |
|---|---|---|
| `SIGILLR_QUICKSTART_DIR` | `<repo>/deploy/quickstart/state` | The state folder. Every file the script makes lives here |
| `SIGILLR_QUICKSTART_PORT` | `8443` | The loopback port. It is fixed at the first run, because the registry records the origin |
| `SIGILLR_QUICKSTART_IMAGE` | `ghcr.io/startr-trade/sigillr:<workspace version>` | The Sigillr image, for example `sigillr:dev` after `make image` |
| `SIGILLR_QUICKSTART_PROJECT` | `sigillr-quickstart` | The Compose project name |
| `SIGILLR_QUICKSTART_TIMEOUT` | `120` | Seconds to wait for the service's health check |

The exit codes are 0 when done, 1 when a step failed, 2 for a usage error, a refused user_id, an unacknowledged notice or a changed port or user_id, and 69 when a tool or the container runtime is missing.

## Stop and remove everything

```sh
scripts/quickstart.sh --down
```

This removes the Compose project's containers, its networks and its database volume, and the state folder with every certificate, key and secret in it. Nothing else is touched. `make quickstart` and `make quickstart-down` run the same two commands.

## Troubleshooting

- **Port in use.** Another program listens on 8443 (the kind environment does). Set `SIGILLR_QUICKSTART_PORT`, for example `SIGILLR_QUICKSTART_PORT=18443 scripts/quickstart.sh`.
- **Port changed.** The registry records the origin, with its port, at the first run. Use the port the message names, or run `--down` and start over.
- **Image not found.** The image is not published for this version, or not pulled. Run `make image` and set `SIGILLR_QUICKSTART_IMAGE=sigillr:dev`.
- **Health check timed out.** The script prints the service's last log lines. Fix the cause and run the script again, or raise `SIGILLR_QUICKSTART_TIMEOUT` on a slow machine.
- **A quickstart folder made before version 0.2.0.** `registry init` records the registry's first head in the private store (the server refuses to start without that record), and a registry made before it has none: the script stops and names `sigillr registry adopt`. Run `--down` and start again, or adopt the registry once with `docker compose -p "$project" -f "$compose" run --rm sigillr registry adopt --head <head>`, the head the message prints.
- **Anything else half-done.** Running the script again resumes a partial run. If the state is inconsistent (for example the registry folder was deleted but not the database volume), run `--down` and start over.

## Why this is not for production

- The server certificates and the client certificate are self-signed, and there is no certificate authority.
- The script generates the registry signing key and the database, form-token and sealing secrets into a folder on your machine (mode 0700, private files 0600).
- There is no object store: audit events go only to the service's log, a fallback the service marks as development only.
- The service is published on 127.0.0.1 only, and PostgreSQL has no published port.
- The database password is passed to the PostgreSQL container as an environment variable, which local Docker users can read. It is random and removed with `--down`.
- Two-factor, recovery codes and passkeys work because the quickstart also starts a development OpenBao as the Transit engine. It is a development engine with no persistence: it runs in memory, so restarting it makes a new key, and a two-factor secret or passkey set up before that can no longer be opened. A real instance needs an engine of its own: see [The Transit engine](running.md#the-transit-engine).

Do not register the quickstart certificate on a public instance. A self-signed client certificate is accepted by any Sigillr instance, and a public registry keeps what is published in its history permanently. Its subject says `local development only`, and it expires after 30 days, when the lookup shows it as `expired`.

## What the script runs

These are the commands `scripts/quickstart.sh` runs, in order. Each is made only when its file is missing, so a rerun changes nothing. They use these values:

```sh
dir="$PWD/deploy/quickstart/state"   # SIGILLR_QUICKSTART_DIR, made absolute
port=8443                            # SIGILLR_QUICKSTART_PORT
project=sigillr-quickstart           # SIGILLR_QUICKSTART_PROJECT
compose=deploy/quickstart/compose.yaml
public=sigillr.localhost
login=login.sigillr.localhost
```

Every request goes only to the local instance: `--noproxy '*'`, a `--resolve` to 127.0.0.1, and the quickstart's own server certificate as the only trust.

### The certificates, keys and secrets, each made only when missing

```sh
# doc: public key
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/tls/public.key"
# doc: public certificate
openssl req -config "$dir/openssl.cnf" -new -x509 -key "$dir/tls/public.key" -subj "/CN=sigillr.localhost" -extensions server_public -days 30 -sha256 -out "$dir/tls/public.crt"
# doc: login key
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/tls/login.key"
# doc: login certificate
openssl req -config "$dir/openssl.cnf" -new -x509 -key "$dir/tls/login.key" -subj "/CN=login.sigillr.localhost" -extensions server_login -days 30 -sha256 -out "$dir/tls/login.crt"
# doc: registry signing key
ssh-keygen -q -t ed25519 -N '' -C sigillr-quickstart -f "$dir/secrets/registry-signing-key"
# doc: database password
openssl rand -hex 24 | tr -d '\n' > "$dir/secrets/db-password"
# doc: database URL
printf 'postgres://sigillr:%s@postgres:5432/sigillr' "$(cat "$dir/secrets/db-password")" > "$dir/secrets/database-url"
# doc: form token key
openssl rand -base64 32 | tr -d '\n' > "$dir/secrets/csrf-key"
# doc: sealing key
openssl rand -base64 32 | tr -d '\n' > "$dir/secrets/seal-key"
# doc: client key
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/client/client.key"
# doc: client certificate
openssl req -config "$dir/openssl.cnf" -new -x509 -key "$dir/client/client.key" -subj "/CN=sigillr quickstart - local development only" -extensions client -days 30 -sha256 -out "$dir/client/client.crt"
```

### The registry, the migrations and the service

`registry init` creates the registry and records its root as the first verified head in the private store; it migrates the private store itself, so it runs before the migrations.

```sh
# doc: registry init, and records its first head
docker compose -p "$project" -f "$compose" run --rm sigillr registry init --if-absent
# doc: migrations
docker compose -p "$project" -f "$compose" run --rm sigillr migrate
# doc: start
docker compose -p "$project" -f "$compose" up -d --wait --wait-timeout "$timeout" sigillr
```

### The permanence notice and the sign-up

```sh
# doc: notice
curl -sS --noproxy '*' --resolve "$login:$port:127.0.0.1" --cacert "$dir/tls/login.crt" --cert "$dir/client/client.crt" --key "$dir/client/client.key" -H 'Accept: application/json' -o "$dir/client/notice.json" "https://$login:$port/notice/permanence"
# doc: sign-up
code="$(curl -sS --noproxy '*' --resolve "$login:$port:127.0.0.1" --cacert "$dir/tls/login.crt" --cert "$dir/client/client.crt" --key "$dir/client/client.key" -H 'Content-Type: application/json' -H 'Accept: application/json' --data "@$dir/client/signup-request.json" -o "$dir/client/signup.json" -w '%{http_code}' "https://$login:$port/signup")"
```

### The fingerprint and the lookup

```sh
# doc: client public key
openssl x509 -in "$dir/client/client.crt" -pubkey -noout -out "$dir/client/client.pub.pem"
# doc: client key DER
openssl pkey -pubin -in "$dir/client/client.pub.pem" -outform DER -out "$dir/client/client.spki.der"
# doc: fingerprint
openssl dgst -sha256 -r "$dir/client/client.spki.der" | cut -d' ' -f1 > "$dir/client/fingerprint"
# doc: lookup
code="$(curl -sS --noproxy '*' --resolve "$public:$port:127.0.0.1" --cacert "$dir/tls/public.crt" -o "$dir/client/lookup.json" -w '%{http_code}' "https://$public:$port/v1/keys/sha256-$fp")"
```

### The teardown (`--down`)

```sh
# doc: teardown
docker compose -p "$project" -f "$compose" down -v --remove-orphans
```

The sign-up body, written to `client/signup-request.json` before the sign-up, is `{"user_id":"<id>","notice_version":<n>,"notice_sha256":"<hex>"}`, with the version and hash from the notice.

The certificates are made with this `openssl.cnf`, written to the state folder:

```ini
[ req ]
distinguished_name = dn
prompt = no

[ dn ]

[ server_public ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:sigillr.localhost

[ server_login ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:login.sigillr.localhost

[ client ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
```

### The same, in PowerShell

`scripts/quickstart.ps1` runs the same steps. Its commands, with `$curl`, `$openssl` and `$sshkeygen` the tools it found, `$certArgs` the client certificate as curl takes it (`--cert` and `--key` for an OpenSSL curl, a PKCS#12 file and `--cert-type P12` for a Schannel curl) and `$curlExtra` empty or `--ssl-no-revoke`:

```powershell
# doc: public key
& $openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/tls/public.key"
# doc: public certificate
& $openssl req -config "$dir/openssl.cnf" -new -x509 -key "$dir/tls/public.key" -subj "/CN=sigillr.localhost" -extensions server_public -days 30 -sha256 -out "$dir/tls/public.crt"
# doc: login key
& $openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/tls/login.key"
# doc: login certificate
& $openssl req -config "$dir/openssl.cnf" -new -x509 -key "$dir/tls/login.key" -subj "/CN=login.sigillr.localhost" -extensions server_login -days 30 -sha256 -out "$dir/tls/login.crt"
# doc: registry signing key
& $sshkeygen -q -t ed25519 -N $noPass -C sigillr-quickstart -f "$dir/secrets/registry-signing-key"
# doc: database password
[IO.File]::WriteAllText("$dir/secrets/db-password", (& $openssl rand -hex 24).Trim())
# doc: database URL
[IO.File]::WriteAllText("$dir/secrets/database-url", ('postgres://sigillr:{0}@postgres:5432/sigillr' -f [IO.File]::ReadAllText("$dir/secrets/db-password")))
# doc: form token key
[IO.File]::WriteAllText("$dir/secrets/csrf-key", (& $openssl rand -base64 32).Trim())
# doc: sealing key
[IO.File]::WriteAllText("$dir/secrets/seal-key", (& $openssl rand -base64 32).Trim())
# doc: client key
& $openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/client/client.key"
# doc: client certificate
& $openssl req -config "$dir/openssl.cnf" -new -x509 -key "$dir/client/client.key" -subj "/CN=sigillr quickstart - local development only" -extensions client -days 30 -sha256 -out "$dir/client/client.crt"
# doc: registry init, and records its first head
& docker compose -p $project -f $compose run --rm sigillr registry init --if-absent
# doc: migrations
& docker compose -p $project -f $compose run --rm sigillr migrate
# doc: start
& docker compose -p $project -f $compose up -d --wait --wait-timeout $timeout sigillr
# doc: notice
& $curl -sS --noproxy '*' --resolve "${login}:${port}:127.0.0.1" --cacert "$dir/tls/login.crt" @certArgs @curlExtra -H 'Accept: application/json' -o "$dir/client/notice.json" "https://${login}:${port}/notice/permanence"
# doc: sign-up
$code = & $curl -sS --noproxy '*' --resolve "${login}:${port}:127.0.0.1" --cacert "$dir/tls/login.crt" @certArgs @curlExtra -H 'Content-Type: application/json' -H 'Accept: application/json' --data "@$dir/client/signup-request.json" -o "$dir/client/signup.json" -w '%{http_code}' "https://${login}:${port}/signup"
# doc: client public key
& $openssl x509 -in "$dir/client/client.crt" -pubkey -noout -out "$dir/client/client.pub.pem"
# doc: client key DER
& $openssl pkey -pubin -in "$dir/client/client.pub.pem" -outform DER -out "$dir/client/client.spki.der"
# doc: fingerprint
$fp = (Get-FileHash -Algorithm SHA256 "$dir/client/client.spki.der").Hash.ToLowerInvariant()
# doc: lookup
$code = & $curl -sS --noproxy '*' --resolve "${public}:${port}:127.0.0.1" --cacert "$dir/tls/public.crt" @curlExtra -o "$dir/client/lookup.json" -w '%{http_code}' "https://${public}:${port}/v1/keys/sha256-$fp"
# doc: teardown
& docker compose -p $project -f $compose down -v --remove-orphans
```
