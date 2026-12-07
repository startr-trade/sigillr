# Register in five minutes

You will end with a user_id that anyone can look up, bound to a key that only you hold.

> You need: `openssl`, a web browser (these steps show Firefox), and an instance. To practise, start one on your machine with the [quickstart](quickstart.md).

**At a glance.**

| | |
|---|---|
| **Who** | Someone who holds a key and wants it recognised under a pseudonym. |
| **What** | Binds your key to a user_id; anyone can look the key up. |
| **When** | Once to register, a second login a day later, then about once a year. |
| **Where** | In your browser, on the instance's login host. Your key and user_id are public; all else stays private. |
| **Why** | Recognised without an email address or a name. Cost: what you publish stays public for good, and disabling cannot be undone. |
| **How** | Five steps, three commands and a browser: under 5 minutes, then one login. |

## 1. Make a certificate

Run these three commands in an empty folder:

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out client.key
openssl req -new -x509 -key client.key -subj "/CN=my test certificate" -days 30 -sha256 -out client.crt
openssl pkcs12 -export -inkey client.key -in client.crt -name "sigillr test" -out client.p12
```

The third command packs both into one file for the browser and asks for a password to protect it. This certificate is short-lived on purpose; to make one to keep, see [Making a certificate](certificates.md).

Keep `client.key` private. Nothing in the certificate's name is published, and the subject above says nothing about you.

**Takes:** under 1 minute.

**If it goes wrong:** no characters show as you type the password; type it anyway.

## 2. Load it into your browser

In Firefox, open Settings, then Privacy and Security, then View Certificates. Under Your Certificates choose Import, pick `client.p12` and type the password.

If the instance has its own authority, as the quickstart does, also import `deploy/quickstart/state/tls/public.crt`. Do that under Authorities, and tick "Trust this CA to identify websites".

Other browsers: see [Registering and logging in](registering.md).

**Takes:** about 1 minute.

**If it goes wrong:** step 3 shows no certificate prompt: the import failed or the authority is not trusted.

## 3. Sign up

Open `/signup` on your instance's login address. For the quickstart: `https://login.sigillr.localhost:8443/signup`. Choose your certificate when the browser asks.

The browser asks which certificate to present. That prompt belongs to the browser or system, so this guide shows no picture of it: pick the one you imported.

![The sign-up page showing the fingerprint of your key and a box to choose a user_id](images/screens/sign-up-1280.png)

Read the notice, tick the box, and type a user_id. It has 3 to 32 lowercase letters, digits and single hyphens, and it is never an email address. Then press Register. The registration is provisional: nothing is published yet.

![The permanence notice with the box you tick before anything is published](images/screens/permanence-notice-1280.png)

See [What you publish is permanent](permanence.md) for what the notice says, and [Choosing a user_id and pseudonym](choosing-a-user-id.md) for the rules.

**Takes:** about 1 minute.

**If it goes wrong:** "Nothing was published": tick the notice's box. "This User ID is taken": choose another. "This form has expired": submit again.

## 4. Check your account

Open `/me` on the same address. It lists your user_id and your key's status. At its top,
"At a glance" shows four tiles: two-factor, certificate, bound keys and authorised services. Each
says in words whether it is in order, due soon or needs action, and links to what fixes it.

The site follows your system's light or dark setting. The System, Light and Dark buttons in the
header override it; the choice stays in your browser and is never sent.

![The account page in the light theme, listing your user_id and your key with its status](images/screens/account-1280.png)

The same page looks like this when your system or the header buttons choose the dark theme:

![The same account page in the dark theme](images/screens/account-1280-dark.png)

**Takes:** under 1 minute.

While it is provisional, `/me` says from when it can be published. Log in again from then (a day
later by default), or add a second key. One left alone for 7 days is deleted. On the quickstart the
wait is zero: open `/me` once more.

**If it goes wrong:** a key already registered sends you here: it is bound already.

## 5. Look yourself up

Once published, anyone can ask which identity your key is bound to. First work out its fingerprint:

```sh
openssl x509 -in client.crt -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1
```

Then ask the instance. This is the command for the quickstart's local instance:

```sh
curl --resolve sigillr.localhost:8443:127.0.0.1 --cacert deploy/quickstart/state/tls/public.crt \
  https://sigillr.localhost:8443/v1/keys/sha256-<the 64 hex digits above>
```

The quickstart listens on port 8443 unless you chose another with `SIGILLR_QUICKSTART_PORT`; then put your port in both places of this command, and in the address of step 3.

You get JSON: `status` is `active` and `user_id` is yours. Against a public instance it is just `curl https://<instance>/v1/keys/sha256-<digits>`. See [Looking up keys](looking-up-keys.md).

**Takes:** under 1 minute.

**If it goes wrong:** `curl` fails on the certificate: add `--cacert` with the authority file. A 404 means the registration is not published yet, or the 64 digits are wrong.

## If something goes wrong

- No certificate prompt: the certificate was not imported, or the authority is not trusted.
- The key is already registered: open `/me`.
- The user_id is refused: it looks like an email address, or someone has it.
