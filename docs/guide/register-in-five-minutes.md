# Register in five minutes

You will end with a user_id that anyone can look up, bound to a key that only you hold.

> You need: `openssl`, a web browser (these steps show Firefox), and an instance. To practise, start one on your machine with the [quickstart](quickstart.md).

**At a glance.**

| | |
|---|---|
| **Who** | Someone who holds a key and wants it recognised under a pseudonym. |
| **What** | Binds your key to a user_id. Anyone can look the key up and see the user_id and its status. |
| **When** | Once to register. Again to add a key or recover. |
| **Where** | On the instance's login host, in your browser. Your key and user_id are public; everything private stays on the instance. |
| **Why** | You are recognised without an email address or a name. Cost: what you publish stays in a public history for good. |
| **How** | Five steps, a few commands and a browser: under 5 minutes. |

## 1. Make a certificate

Run these three commands in an empty folder:

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out client.key
openssl req -new -x509 -key client.key -subj "/CN=my test certificate" -days 30 -sha256 -out client.crt
openssl pkcs12 -export -inkey client.key -in client.crt -name "sigillr test" -out client.p12
```

The third command packs the key and the certificate into one file for the browser. It asks you for a password to protect that file.

Keep `client.key` private. Nothing in the certificate's name is stored or published. The subject above says nothing about you.

**Takes:** under 1 minute.

**If it goes wrong:** the third command asks for a password and nothing shows as you type; type it anyway.

## 2. Load it into your browser

In Firefox, open Settings, then Privacy and Security, then View Certificates. Under Your Certificates choose Import, pick `client.p12` and type the password.

If the instance uses its own local authority, as the quickstart does, also import `deploy/quickstart/state/tls/public.crt`. Do that under Authorities, and tick "Trust this CA to identify websites".

Another browser or system: see [Registering and logging in](registering.md).

**Takes:** about 1 minute.

**If it goes wrong:** no certificate prompt appears at step 3: the import failed, or the browser does not trust the instance's authority.

## 3. Sign up

Open the login address of your instance and go to `/signup`. For the quickstart that is `https://login.sigillr.localhost:8443/signup`. Choose your certificate when the browser asks.

The browser asks which certificate to present to the login host. This certificate prompt is a window of the browser or the system, so this guide shows no picture of it: pick the certificate you imported and confirm.

![The sign-up page showing the fingerprint of your key and a box to choose a user_id](images/screens/sign-up-1280.png)

The page shows the fingerprint of your key. Read the notice, tick the box, and type a user_id. It has 3 to 32 lowercase letters, digits and single hyphens, and it is never an email address. Then press Register.

![The permanence notice with the box you tick before anything is published](images/screens/permanence-notice-1280.png)

See [What you publish is permanent](permanence.md) for what the notice says, and [Choosing a user_id and pseudonym](choosing-a-user-id.md) for the rules.

**Takes:** about 1 minute.

**If it goes wrong:** "Nothing was published" means the notice's box is not ticked. "This User ID is taken" means choose another. A refused name links to an appeal. "This form has expired": submit again.

## 4. Check your account

Open `/me` on the same address. It lists your user_id and your key with its status.

![The account page listing your user_id and your key with its status](images/screens/account-1280.png)

**Takes:** under 1 minute.

**If it goes wrong:** if sign-up said your key is already registered, you land here; your account is bound already.

## 5. Look yourself up

Anyone can now ask which identity your key is bound to. First work out the fingerprint of your key:

```sh
openssl x509 -in client.crt -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1
```

Then ask the instance. This is the command for the quickstart's local instance:

```sh
curl --resolve sigillr.localhost:8443:127.0.0.1 --cacert deploy/quickstart/state/tls/public.crt \
  https://sigillr.localhost:8443/v1/keys/sha256-<the 64 hex digits above>
```

You get JSON. `status` is `active`, and `user_id` is yours. Against a public instance the command is just `curl https://<instance>/v1/keys/sha256-<digits>`. The answer is explained in [Looking up keys](looking-up-keys.md).

**Takes:** under 1 minute.

**If it goes wrong:** `curl` fails on the certificate: pass the instance's authority file with `--cacert`. A 404 means the fingerprint is not registered; check the 64 digits.

## If something goes wrong

- The browser shows no certificate prompt: the certificate was not imported, or it does not trust the instance's authority.
- The page says the key is already registered: your key is bound already, so open `/me`.
- The user_id is refused: it looks like an email address, or someone else has it.
